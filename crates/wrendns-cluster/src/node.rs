//! A node's cluster identity on disk (REQ: CLU-001; `spec/12` §3), in `<data_dir>/cluster/`:
//! `cluster.json` (IDs, site, URLs), `node.key` + `node.crt` (its identity), `ca.crt`, and on
//! the node that created the cluster (or any node holding it) `ca.key` and `tokens.json`
//! (hashes of the join-token secrets, never the secrets). Keys are written owner-only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};

use crate::pki::{self, Ca};
use crate::token::{self, Token};

/// REQ: CLU-001 (ADR-155) — how many removed nodes the cluster remembers. A node certificate
/// lasts 90 days ([`pki::NODE_CERT_DAYS`]), so a list this long outlives every certificate it
/// names unless the cluster removes more than a few nodes a week.
pub const MAX_REMOVED: usize = 512;

/// `cluster.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub cluster_id: String,
    pub cluster_name: String,
    pub node_id: String,
    pub site: String,
    pub eligible: bool,
    /// This node's cluster URLs (what peers dial).
    pub advertise: Vec<String>,
    /// URLs of the primary (what this node dials; empty on the primary).
    pub primary_urls: Vec<String>,
    /// REQ: CLU-001 (#356) — where the running node last believed the primary to be, written by
    /// its sweep for the offline `cluster status`. Kept apart from `primary_urls`, the seed from
    /// joining that a restart dials, so the sweep never loses a seed. Empty on the primary.
    #[serde(default)]
    pub live_primary_urls: Vec<String>,
    /// Highest epoch seen (CLU-005).
    pub epoch: u64,
    /// This node's role in `epoch` (ADR-051). Absent in files from before roles existed:
    /// [`Identity::load`] then derives it (the CA holder was the primary).
    #[serde(default)]
    pub role: Option<Role>,
    /// Where the cluster's configuration comes from (ADR-048): `api` or `gitops`.
    #[serde(default = "default_authority")]
    pub config_authority: String,
    /// A witness only votes in elections (ADR-056): never primary, serves no DNS.
    #[serde(default)]
    pub witness: bool,
    /// How the cluster fails over (ADR-056): `manual` or `auto` (from the primary's manifests).
    #[serde(default = "default_failover")]
    pub failover: String,
    /// REQ: CLU-005 (ADR-1141; upstream 0aa534aec, 58b346a32) — the node ID in the certificate of
    /// the node this node joined through (`None` for the node that created the cluster, and for a
    /// node that joined with a build from before this field). While this node has applied no
    /// version (it holds no `nodes.json`), a vote request from that node is answered
    /// ([`crate::failover::answer`]). Absent from `cluster.json` while it is `None`, so an older
    /// build reads the file as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joined_via: Option<String>,
}

/// REQ: CLU-001 (#356) — serializes the read-modify-write of `cluster.json` (the sweep's record of
/// the primary, the authority, the failover mode, a role change), so one writer can't revert
/// another's field. The write itself is atomic (a temporary file, then a rename).
static META_LOCK: Mutex<()> = Mutex::new(());

fn default_authority() -> String {
    "api".into()
}

fn default_failover() -> String {
    "manual".into()
}

/// A node's role (ADR-051).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Primary,
    Replica,
    /// Promoted while no authority-matching node was reachable (ADR-048): coordinates the
    /// cluster but publishes no new configuration.
    Emergency,
}

/// A member in the signed registry (ADR-051): what every node needs to know to find (and
/// promote) the others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: String,
    pub site: String,
    pub eligible: bool,
    pub advertise: Vec<String>,
    /// Unix seconds.
    pub joined: u64,
    /// Votes in elections only (ADR-056).
    #[serde(default)]
    pub witness: bool,
    /// A Kubernetes resolver pod (CLU-009): dropped when no longer heard from.
    #[serde(default)]
    pub ephemeral: bool,
    /// REQ: API-902, CLU-001 (T27.19; ADR-1163) — this node's raw 32-byte Ed25519 guarded-assertion
    /// public key as 64 lowercase hex characters (empty only for N-1 members that predate T27.19).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assertion_key: String,
}

impl NodeRecord {
    /// Whether it votes in automatic failover: eligible nodes and witnesses.
    pub fn voter(&self) -> bool {
        self.eligible || self.witness
    }
}

/// A stored join-token record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TokenRecord {
    hash: String,
    exp: u64,
    /// What a node joining with it may be (tokens from before this field: neither).
    #[serde(default)]
    eligible: bool,
    #[serde(default)]
    witness: bool,
}

/// REQ: CLU-001 (review 05 q1, ADR-051) — what a join token may bring besides a plain
/// member: an eligible node (which gets the cluster key) or a witness (which votes). A
/// leaked plain token then buys membership, not the key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenGrants {
    pub eligible: bool,
    pub witness: bool,
}

/// A join token's ID: the first 12 hex characters of its secret's hash. It names the token
/// in `wrendns cluster token list` and `revoke` without revealing it.
pub fn token_id(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

/// What a joining node sends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinRequest {
    pub secret: String,
    pub csr_pem: String,
    pub advertise: Vec<String>,
    pub site: String,
    pub eligible: bool,
    pub version: String,
    /// Joins as a witness (ADR-056).
    #[serde(default)]
    pub witness: bool,
    /// Joins as an ephemeral member (CLU-009).
    #[serde(default)]
    pub ephemeral: bool,
    /// REQ: API-902, CLU-001 (T27.19; ADR-1163) — the joining node's raw 32-byte Ed25519
    /// guarded-assertion public key as 64 hex characters (empty only from an N-1 joining node).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assertion_key: String,
}

/// What it gets back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResponse {
    pub cluster_id: String,
    pub cluster_name: String,
    pub node_id: String,
    pub cert_pem: String,
    pub ca_pem: String,
    pub primary_urls: Vec<String>,
    /// REQ: CLU-001, CLU-005 (ADR-1141; upstream 18999a0fa) — the node ID in the certificate of
    /// the node that answered, set by the joining side ([`crate::net::join`]) from that
    /// certificate. It is never sent and never read: an `issuer` key in an answer is ignored.
    #[serde(skip)]
    pub issuer: String,
}

/// REQ: API-902, CLU-001 (T27.19; ADR-1163) — this node's private guarded-assertion Ed25519 key
/// (PKCS#8 PEM, mode 0600); never shared in `KeyShare` and never leaves this node.
const ASSERTION_KEY_FILE: &str = "assertion.key";

/// REQ: CLU-001, CLU-005 (ADR-1143; upstream 402a41be4) — the file beside `ca.crt` that says
/// which manifest this node last took its trusted CAs from ([`TrustVersion`]).
const TRUST_MARK: &str = "ca.version";

/// REQ: CLU-001, CLU-005 (ADR-1143) - the file beside `ca.crt` that lists the CAs that once
/// signed here and were replaced (fingerprints, hex): a replayed or forged step can neither make
/// one of them sign again nor trust it again.
const RETIRED_FILE: &str = "ca.retired";

/// REQ: CLU-001 (ADR-1143) - a flag file the recovery command leaves for the running node:
/// [`Identity::take_reset`] tells its follower to forget the configuration version it holds in
/// memory, so the next manifest from the primary is applied.
const RESET_FLAG: &str = "ca.reset";

/// REQ: CLU-001, CLU-005 (ADR-1143) — the version of the manifest a trust step comes from. Trust
/// follows manifests in order: [`Identity::adopt_trust`] takes nothing from a manifest older
/// (epoch first, then seq) than the one it last took the CAs from, and keeps that version in
/// `ca.version`. A mark of another cluster is no mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustVersion {
    pub cluster_id: String,
    pub epoch: u64,
    pub seq: u64,
}

impl TrustVersion {
    fn order(&self) -> (u64, u64) {
        (self.epoch, self.seq)
    }
}

/// What [`Identity::adopt_trust`] did with a manifest's CA bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStep {
    /// The bundle is this node's trust now (`ca.crt` was replaced).
    Changed,
    /// The signing CA switched to a newly promoted CA (retiring the previous one); resets
    /// same-epoch order pinning.
    Switched,
    /// This node trusts that bundle already (or the bundle holds no certificate).
    Unchanged,
    /// The manifest is older than the one this node last took its CAs from: nothing changed.
    Older,
}

/// A node's loaded identity.
#[derive(Debug, Clone)]
pub struct Identity {
    pub dir: PathBuf,
    pub meta: Meta,
    pub key_pem: String,
    pub cert_pem: String,
    pub ca_pem: String,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Writes `data` to `path` atomically; owner-only when `secret`. REQ: CLU-001 (ADR-1143) — the
/// cluster directory's one way to write a file (`rotation` writes through it too): a temporary
/// name per write, and a secret is owner-only from its first byte.
pub(crate) fn write(path: &Path, data: &[u8], secret: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    // A name per write: two streams can store the same thing at once (a key share arrives on
    // both directions of a link).
    static N: AtomicU64 = AtomicU64::new(0);
    // REQ: CLU-001 (ADR-1143) — the temporary file is created new (`O_EXCL`), owner-only from its
    // creation when a secret; one a crash left behind is never reused or written through (the
    // next name is tried), and nothing a peer could have put there is followed.
    let mut attempts = 0;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if secret {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = secret;
        match opts.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                attempts += 1;
            }
            Err(e) => return Err(e),
        }
    };
    // REQ: CLU-001 (ADR-1143) — durable before it is named: the bytes reach the disk, then the
    // rename, then the directory entry, so a power cut leaves the old file or the whole new one.
    let result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Not every platform lets a directory be opened to sync (Windows does not); the file itself
    // is already on disk there.
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(d) = std::fs::File::open(dir)
    {
        d.sync_all()?;
    }
    Ok(())
}

/// REQ: CLU-001, CLU-005 (ADR-066, ADR-1143; upstream 2ab567eb2, 031a30eb5) — the lock for the
/// key and trust files of the cluster directory `dir` (`ca.key`, `ca-next.key`, `ca-pending.key`,
/// `ca-old.key`, `ca.crt`, `ca.version`). The key-share handler ([`Identity::store_ca_key`]), the
/// manifest trust path ([`Identity::adopt_trust`]) and the primary's rotation step
/// (`rotation::step`) each look at a file before they change it; each holds this lock for its
/// whole run, so none sees another half done. It is per directory, and kept here and not in
/// [`Identity`] because every `reload()` returns a new value (a lock on the struct wouldn't be
/// shared by the callers).
pub(crate) fn key_files_lock(dir: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Arc::clone(locks.entry(dir.to_owned()).or_default())
}

/// The host part of each URL (`https://pi.lan:8443` → `pi.lan`), for certificate names.
pub fn hosts(urls: &[String]) -> Vec<String> {
    urls.iter()
        .filter_map(|u| {
            let rest = u.split_once("://").map_or(u.as_str(), |(_, r)| r);
            let authority = rest.split('/').next()?;
            let host = if let Some(v6) = authority.strip_prefix('[') {
                v6.split(']').next()?
            } else {
                authority.rsplit_once(':').map_or(authority, |(h, _)| h)
            };
            (!host.is_empty()).then(|| host.to_owned())
        })
        .collect()
}

pub fn dir_of(data_dir: &Path) -> PathBuf {
    data_dir.join("cluster")
}

impl Identity {
    /// The identity under `data_dir`, if this node is in a cluster.
    pub fn load(data_dir: &Path) -> Result<Option<Self>, String> {
        let dir = dir_of(data_dir);
        let meta_path = dir.join("cluster.json");
        if !meta_path.exists() {
            return Ok(None);
        }
        let read = |n: &str| {
            std::fs::read_to_string(dir.join(n))
                .map_err(|e| format!("{}: {e}", dir.join(n).display()))
        };
        let mut meta: Meta = serde_json::from_str(&read("cluster.json")?)
            .map_err(|e| format!("cluster.json: {e}"))?;
        if meta.role.is_none() {
            meta.role = Some(
                if dir.join("ca.key").exists() && meta.primary_urls.is_empty() {
                    Role::Primary
                } else {
                    Role::Replica
                },
            );
        }
        Ok(Some(Self {
            key_pem: read("node.key")?,
            cert_pem: read("node.crt")?,
            ca_pem: read("ca.crt")?,
            dir,
            meta,
        }))
    }

    /// Whether this node holds the CA key (can issue certificates and sign manifests).
    pub fn holds_ca(&self) -> bool {
        self.dir.join("ca.key").exists()
    }

    /// Whether this node is the primary of the epoch in its `cluster.json` (ADR-051).
    pub fn is_primary(&self) -> bool {
        matches!(self.meta.role, Some(Role::Primary | Role::Emergency))
    }

    /// REQ: CLU-005 (ADR-1141; upstream 0aa534aec) — whether this node holds a member list it took
    /// from a version it applied: `nodes.json` is there, whatever it holds (an empty list, or one
    /// that doesn't parse, counts). Any answer but "not found" counts as there, so a file that
    /// can't be looked at never switches off what a member list shuts. A caller that also reads
    /// [`Self::registry`] reads that first, so a file that appears between the two reads gives a
    /// refusal, not a grant.
    pub fn has_registry(&self) -> bool {
        !matches!(self.dir.join("nodes.json").try_exists(), Ok(false))
    }

    /// REQ: API-902, CLU-001 (T27.19; ADR-1163) — this node's private guarded-assertion Ed25519
    /// key (PKCS#8 PEM), read from `<data_dir>/cluster/assertion.key`.
    pub fn assertion_key_pem(&self) -> Result<String, String> {
        std::fs::read_to_string(self.dir.join(ASSERTION_KEY_FILE))
            .map_err(|e| format!("{ASSERTION_KEY_FILE}: {e}"))
    }

    /// REQ: API-902, CLU-001 (T27.19; ADR-1163) — this node's raw 32-byte Ed25519 assertion public
    /// key as 64 lowercase hex characters, derived from `assertion.key`.
    pub fn assertion_public_key(&self) -> Option<String> {
        let pem = self.assertion_key_pem().ok()?;
        let raw = crate::sync::public_of(&pem).ok()?;
        Some(pki::hex(&raw))
    }

    /// REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — ensures an upgraded pre-T27.19 primary
    /// has a local `assertion.key` when its own `NodeRecord.assertion_key` is still empty.
    ///
    /// Fails closed if `nodes.json` already registers a non-empty `assertion_key` for this node
    /// while `assertion.key` is missing on disk (no silent overwrite; rejoin to rotate).
    /// Returns `Ok(true)` if a new key was generated.
    pub fn ensure_primary_assertion_key(&self) -> Result<bool, String> {
        if !self.is_primary() {
            return Ok(false);
        }
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.dir.join(ASSERTION_KEY_FILE);
        let nodes_path = self.dir.join("nodes.json");
        let existing: Option<Vec<NodeRecord>> = std::fs::read(&nodes_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        if path.exists() {
            if let Some(pk) = self.assertion_public_key()
                && let Some(mut nodes) = existing
                && let Some(me) = nodes.iter_mut().find(|n| n.node_id == self.meta.node_id)
                && me.assertion_key.is_empty()
            {
                me.assertion_key = pk;
                self.save_registry(&nodes)?;
            }
            return Ok(false);
        }
        if let Some(nodes) = &existing
            && nodes
                .iter()
                .any(|n| n.node_id == self.meta.node_id && !n.assertion_key.is_empty())
        {
            return Err(
                "this node's registered assertion.key is missing on disk; rejoin to rotate it"
                    .into(),
            );
        }
        let ak = pki::new_assertion_key().map_err(|e| e.to_string())?;
        write(&path, ak.key_pem.as_bytes(), true).map_err(|e| e.to_string())?;
        if let Some(mut nodes) = existing
            && let Some(me) = nodes.iter_mut().find(|n| n.node_id == self.meta.node_id)
        {
            me.assertion_key = ak.public_hex;
            self.save_registry(&nodes)?;
        }
        Ok(true)
    }

    /// The member registry this node keeps (the primary's `nodes.json`), this node included.
    pub fn registry(&self) -> Vec<NodeRecord> {
        let mut v: Vec<NodeRecord> = std::fs::read(self.dir.join("nodes.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let own_key = self.assertion_public_key();
        if let Some(me) = v.iter_mut().find(|n| n.node_id == self.meta.node_id) {
            if me.assertion_key.is_empty()
                && let Some(pk) = own_key
            {
                me.assertion_key = pk;
            }
        } else {
            v.insert(
                0,
                NodeRecord {
                    node_id: self.meta.node_id.clone(),
                    site: self.meta.site.clone(),
                    eligible: self.meta.eligible,
                    advertise: self.meta.advertise.clone(),
                    joined: 0,
                    witness: self.meta.witness,
                    ephemeral: false,
                    assertion_key: own_key.unwrap_or_default(),
                },
            );
        }
        v
    }

    /// Replaces the registry (a promoted node takes over the one it last received).
    pub fn save_registry(&self, nodes: &[NodeRecord]) -> Result<(), String> {
        let b = serde_json::to_vec_pretty(nodes).map_err(|e| e.to_string())?;
        write(&self.dir.join("nodes.json"), &b, false).map_err(|e| e.to_string())
    }

    /// REQ: CLU-001 (ADR-155, GitHub issue #5) — the IDs of nodes removed from the cluster, oldest
    /// first. Their certificates are still valid until they expire, but no node accepts a stream
    /// from them. The primary adds to the list ([`Self::add_removed`]); every other node keeps
    /// what the manifest carries ([`Self::save_removed`]).
    pub fn removed(&self) -> Vec<String> {
        std::fs::read(self.dir.join("removed.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Replaces the list of removed nodes (what the primary's manifest carries).
    pub fn save_removed(&self, ids: &[String]) -> Result<(), String> {
        let b = serde_json::to_vec_pretty(ids).map_err(|e| e.to_string())?;
        write(&self.dir.join("removed.json"), &b, false).map_err(|e| e.to_string())
    }

    /// Adds `node_id` to the removed nodes (the oldest entries go once there are
    /// [`MAX_REMOVED`]).
    pub fn add_removed(&self, node_id: &str) -> Result<(), String> {
        let mut ids = self.removed();
        if ids.iter().any(|n| n == node_id) {
            return Ok(());
        }
        ids.push(node_id.to_owned());
        if ids.len() > MAX_REMOVED {
            ids.drain(..ids.len() - MAX_REMOVED);
        }
        self.save_removed(&ids)
    }

    /// Stores the CA key received from the primary (eligible nodes, ADR-051), after checking it
    /// belongs to this cluster's CA certificate: the signing CA's key as `ca.key`, and during a
    /// rotation the other CA's as `ca-next.key` (T5.4c).
    pub fn store_ca_key(&self, key_pem: &str) -> Result<bool, String> {
        let public = crate::sync::public_of(key_pem)?;
        // REQ: CLU-001, CLU-005 — not while a trust change moves the key files (see
        // `key_files_lock`): the check below and the write after it must see one state.
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cas = pki::certs_of(&self.reload().ca_pem);
        let Some(pos) = cas
            .iter()
            .position(|c| crate::sync::ca_public_key(c).is_ok_and(|k| k == public))
        else {
            // A rotation's next key can arrive before the manifest that adds its CA: hold it
            // until a verified bundle includes it (`adopt_trust`). It came from the primary
            // over the authenticated channel, and is used only once its CA is trusted.
            // REQ: CLU-005 (ADR-947) — the primary repeats the share every 30 s while the CA
            // isn't trusted yet: rewrite the file only when its key changes.
            let pending = self.dir.join("ca-pending.key");
            let same = std::fs::read_to_string(&pending)
                .ok()
                .and_then(|k| crate::sync::public_of(&k).ok())
                .is_some_and(|k| k == public);
            if !same {
                write(&pending, key_pem.as_bytes(), true).map_err(|e| e.to_string())?;
            }
            return Ok(false);
        };
        let file = if pos == 0 { "ca.key" } else { "ca-next.key" };
        let path = self.dir.join(file);
        if path.exists()
            && std::fs::read_to_string(&path)
                .ok()
                .and_then(|k| crate::sync::public_of(&k).ok())
                .is_some_and(|k| k == public)
        {
            return Ok(false);
        }
        write(&path, key_pem.as_bytes(), true).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Replaces the trusted CAs (`ca.crt`) with `bundle` from a verified manifest of version
    /// `at` (T5.4c). The new bundle must keep a CA this node trusts now, so trust only ever moves
    /// step by step. When a CA held as `ca-next.key` becomes the signing one, its key becomes
    /// `ca.key`.
    ///
    /// REQ: CLU-001, CLU-005 (ADR-1143; upstream 402a41be4) — and trust only moves forward: a
    /// manifest older than the one this node last took its CAs from changes nothing
    /// ([`TrustStep::Older`]). The same version is taken again (sent again, it finishes a step a
    /// crash cut short). The version is recorded in `ca.version` after `ca.crt`, also when the
    /// bundle doesn't change, so a node with no mark (upgraded from a build without one) or with
    /// one a crash left behind has the current one after its next manifest.
    pub fn adopt_trust(
        &self,
        bundle: &str,
        at: &TrustVersion,
        floor: Option<(u64, u64)>,
    ) -> Result<TrustStep, String> {
        self.adopt_trust_with_switch(bundle, at, floor, false)
    }

    /// REQ: CLU-001, CLU-005 (ADR-1158, #335) — like [`Self::adopt_trust`], but when `switch` is
    /// `true` and the caller verified the manifest's signature against a newly promoted CA
    /// (`mine[1..]`, not in `ca.retired`), allows same-epoch `at.seq < mark.seq` so a retiring CA
    /// key cannot pin the trust mark within the current epoch, overwrites `ca.version`, and
    /// returns [`TrustStep::Switched`].
    #[allow(clippy::too_many_lines)] // one atomic key-file-lock trust step (order, switch, key rotation, retire, write)
    pub(crate) fn adopt_trust_with_switch(
        &self,
        bundle: &str,
        at: &TrustVersion,
        floor: Option<(u64, u64)>,
        switch: bool,
    ) -> Result<TrustStep, String> {
        // REQ: CLU-001, CLU-005 — one change of the key files at a time (see `key_files_lock`).
        // The mark is read and written under the same lock.
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        // A mark another cluster left in this directory is no mark.
        let mark = self.trust_mark().filter(|m| m.cluster_id == at.cluster_id);
        let me = self.reload();
        let mine = pki::certs_of(&me.ca_pem);
        let new = pki::certs_of(bundle);
        // REQ: CLU-001 (ADR-1143) - a CA that signed here and was replaced never signs again, and
        // is never trusted again once dropped, whatever manifest says so.
        let hex_of = |c: &str| pki::fingerprint(c).ok().map(|f| pki::hex(&f));
        let mut retired_opt = None;
        let is_switch = if switch && !new.is_empty() {
            // An unreadable list is not an empty one: trust doesn't move while it can't be read.
            let retired = self.retired_cas()?;
            let mine_fps: Vec<Option<String>> = mine.iter().map(|c| hex_of(c)).collect();
            let first_new = hex_of(&new[0]);
            let ok = first_new.as_ref().is_some_and(|h| {
                mine_fps.first() != Some(&Some(h.clone()))
                    && mine_fps
                        .iter()
                        .skip(1)
                        .any(|f| f.as_deref() == Some(h.as_str()))
                    && !retired.contains(h)
            });
            retired_opt = Some(retired);
            ok
        } else {
            false
        };
        if is_switch {
            if mark.as_ref().is_some_and(|m| at.epoch < m.epoch) {
                return Ok(TrustStep::Older);
            }
            if mark.is_none() && floor.is_some_and(|f| at.epoch < f.0) {
                return Ok(TrustStep::Older);
            }
        } else {
            if mark.as_ref().is_some_and(|m| at.order() < m.order()) {
                return Ok(TrustStep::Older);
            }
            // REQ: CLU-001, CLU-005 (ADR-1143) — with no mark (a fresh join, an upgrade, a file lost)
            // the version this node already applied is the floor: nothing older than what it runs is
            // taken. The mark starts from the first manifest taken.
            if mark.is_none() && floor.is_some_and(|f| at.order() < f) {
                return Ok(TrustStep::Older);
            }
        }
        let moves_on = mark.as_ref().is_none_or(|m| at.order() > m.order());
        if new.is_empty() {
            return Ok(TrustStep::Unchanged);
        }
        if bundle.trim() == me.ca_pem.trim() {
            if moves_on {
                self.save_trust_mark(at);
            }
            return Ok(TrustStep::Unchanged);
        }
        // An unreadable list is not an empty one: trust doesn't move while it can't be read.
        let retired = match retired_opt {
            Some(r) => r,
            None => self.retired_cas()?,
        };
        let trusted_now: Vec<Option<String>> = mine.iter().map(|c| hex_of(c)).collect();
        if new.iter().enumerate().any(|(i, c)| {
            hex_of(c).is_some_and(|h| {
                retired.contains(&h) && (i == 0 || !trusted_now.contains(&Some(h.clone())))
            })
        }) {
            return Ok(TrustStep::Older);
        }
        let old: Vec<[u8; 32]> = mine
            .iter()
            .filter_map(|c| pki::fingerprint(c).ok())
            .collect();
        if !new
            .iter()
            .any(|c| pki::fingerprint(c).is_ok_and(|f| old.contains(&f)))
        {
            return Err("the new CA bundle shares no CA with this node's trust".into());
        }
        let signer = crate::sync::ca_public_key(&new[0])?;
        let next = self.dir.join("ca-next.key");
        // A key received before its CA was trusted (see `store_ca_key`).
        let pending = self.dir.join("ca-pending.key");
        if let Some(k) = std::fs::read_to_string(&pending)
            .ok()
            .and_then(|k| crate::sync::public_of(&k).ok())
            && new
                .iter()
                .skip(1)
                .any(|c| crate::sync::ca_public_key(c).is_ok_and(|x| x == k))
        {
            std::fs::rename(&pending, &next).map_err(|e| e.to_string())?;
        }
        let held = |p: &Path| {
            std::fs::read_to_string(p)
                .ok()
                .and_then(|k| crate::sync::public_of(&k).ok())
        };
        // The signing CA changed to the one whose key this node received ahead of time.
        if held(&next).is_some_and(|k| k == signer) {
            let cur = self.dir.join("ca.key");
            if held(&cur).is_some_and(|k| k == signer) {
                // REQ: CLU-001, CLU-005 (upstream 2ab567eb2) — `ca.key` already is the signing
                // CA's key, so `next` is a second copy of it. Rotating `ca.key` into
                // `ca-old.key` would keep that key as the "old" one for good: its CA stays
                // trusted, so nothing would ever remove it.
                let _ = std::fs::remove_file(&next);
            } else {
                if cur.exists() {
                    let _ = std::fs::rename(&cur, self.dir.join("ca-old.key"));
                }
                std::fs::rename(&next, &cur).map_err(|e| e.to_string())?;
            }
        }
        // A CA key whose certificate left the bundle is no longer needed, and neither is a
        // second copy of the signing key (a leftover repair).
        let signing = held(&self.dir.join("ca.key"));
        for f in ["ca-old.key", "ca-next.key", "ca-pending.key"] {
            let p = self.dir.join(f);
            if let Some(k) = held(&p)
                && (signing.as_ref() == Some(&k)
                    || !new
                        .iter()
                        .any(|c| crate::sync::ca_public_key(c).is_ok_and(|x| x == k)))
            {
                let _ = std::fs::remove_file(&p);
            }
        }
        // REQ: CLU-001 (ADR-1143) - the CA that signed until now is written to `ca.retired`
        // BEFORE `ca.crt` changes, and a failure to write it fails the step: a node that lost
        // power between the two still knows the replaced CA, and the step is repeated.
        self.retire_replaced(&me.ca_pem, &new[0])?;
        write(&self.dir.join("ca.crt"), new.concat().as_bytes(), false)
            .map_err(|e| e.to_string())?;
        if is_switch || moves_on {
            self.save_trust_mark(at);
        }
        Ok(if is_switch {
            TrustStep::Switched
        } else {
            TrustStep::Changed
        })
    }

    /// REQ: CLU-001 (ADR-1143) - the CA that signed until now is retired by a step that makes
    /// another one sign: its fingerprint goes into `ca.retired`. An error is the step's failure.
    fn retire_replaced(&self, was_bundle: &str, now_first: &str) -> Result<(), String> {
        let hex_of = |c: &str| pki::fingerprint(c).ok().map(|f| pki::hex(&f));
        let Some(was) = pki::certs_of(was_bundle).into_iter().next() else {
            return Ok(());
        };
        if hex_of(now_first).is_some_and(|now| Some(now) != hex_of(&was)) {
            self.retire_ca(&was)?;
        }
        Ok(())
    }

    /// REQ: CLU-001 (ADR-1143) - records the CA certificate `cert_pem` as one that signed here
    /// and was replaced (the primary's switch, a replica's trust step). Already there: no change.
    pub(crate) fn retire_ca(&self, cert_pem: &str) -> Result<(), String> {
        let was = pki::fingerprint(cert_pem)
            .map(|f| pki::hex(&f))
            .map_err(|e| e.to_string())?;
        let mut all = self.retired_cas()?;
        if all.contains(&was) {
            return Ok(());
        }
        all.push(was);
        let b = serde_json::to_vec(&all).map_err(|e| e.to_string())?;
        write(&self.dir.join(RETIRED_FILE), &b, false).map_err(|e| e.to_string())
    }

    /// REQ: CLU-001 (ADR-1143) - the CAs (fingerprints, hex) that signed here and were replaced.
    /// No file is an empty list; a file that can't be read or doesn't parse is an error, never an
    /// empty list (trust must not move on a list it can't read).
    pub fn retired_cas(&self) -> Result<Vec<String>, String> {
        match std::fs::read(self.dir.join(RETIRED_FILE)) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{RETIRED_FILE}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("{RETIRED_FILE}: {e}")),
        }
    }

    /// REQ: CLU-001, CLU-005 (ADR-1143) — the version of the manifest this node last took its
    /// trusted CAs from (`ca.version`), if it has one. An unreadable file is no mark.
    pub fn trust_mark(&self) -> Option<TrustVersion> {
        std::fs::read(self.dir.join(TRUST_MARK))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    }

    /// Records `at` as the version this node last took its CAs from. Best effort: a mark that
    /// can't be written is as if absent (order is enforced again from the next one written),
    /// which never stops trust from moving.
    fn save_trust_mark(&self, at: &TrustVersion) {
        if let Ok(b) = serde_json::to_vec(at) {
            let _ = write(&self.dir.join(TRUST_MARK), &b, false);
        }
    }

    /// Whether this node holds the key of the CA that signs now (the bundle's first): after a
    /// CA rotation switches, a node that missed the new key must not sign with the old one.
    pub fn signs_now(&self) -> bool {
        let Ok(key) = std::fs::read_to_string(self.dir.join("ca.key")) else {
            return false;
        };
        let signer = pki::certs_of(&self.ca_pem).into_iter().next();
        match (
            crate::sync::public_of(&key),
            signer.map(|c| crate::sync::ca_public_key(&c)),
        ) {
            (Ok(k), Some(Ok(s))) => k == s,
            _ => false,
        }
    }

    /// The next CA's key during a rotation, on nodes holding it (T5.4c).
    pub fn next_ca_key_pem(&self) -> Option<String> {
        std::fs::read_to_string(self.dir.join("ca-next.key")).ok()
    }

    /// This identity as it is on disk now (another task may have updated `cluster.json`).
    #[must_use]
    pub fn reload(&self) -> Self {
        self.dir
            .parent()
            .and_then(|d| Self::load(d).ok().flatten())
            .unwrap_or_else(|| self.clone())
    }

    /// REQ: CLU-001 (ADR-1143) — this identity as it is on disk now, with the signing CA's key
    /// ([`Self::ca_key_pem`]), read under the key-file lock so the bundle and the key are of one
    /// state (a rotation's switch is never seen half done).
    pub fn reload_with_key(&self) -> (Self, Result<String, String>) {
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let id = self.reload();
        let key = id.ca_key_pem();
        (id, key)
    }

    /// REQ: CLU-001 (ADR-1143) — the operator's recovery when a mark (or the version a replica
    /// holds) is wrong (`wrendns cluster rotate-ca --reset-trust-mark`): the mark becomes version
    /// 0 (so the applied-version floor, which counts only when there is no mark, is not used
    /// either), and a flag tells the running follower to forget the version it holds
    /// ([`Self::take_reset`]). The next manifest from the primary is taken and starts a new mark.
    /// Returns whether a mark was there.
    pub fn reset_trust_mark(&self) -> Result<bool, String> {
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let had = self.trust_mark().is_some();
        let zero = TrustVersion {
            cluster_id: self.meta.cluster_id.clone(),
            epoch: 0,
            seq: 0,
        };
        let b = serde_json::to_vec(&zero).map_err(|e| e.to_string())?;
        write(&self.dir.join(TRUST_MARK), &b, false).map_err(|e| e.to_string())?;
        write(&self.dir.join(RESET_FLAG), b"1", false).map_err(|e| e.to_string())?;
        Ok(had)
    }

    /// REQ: CLU-001 (ADR-1143) - whether a reset was asked for since the last call (the flag file
    /// is removed): the follower then forgets the configuration version it holds in memory.
    pub fn take_reset(&self) -> bool {
        let lock = key_files_lock(&self.dir);
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        std::fs::remove_file(self.dir.join(RESET_FLAG)).is_ok()
    }

    /// REQ: CLU-902 (ADR-1125 point 22d) — the cluster's configuration authority as `cluster.json`
    /// holds it now, read alone (not the key or the certificates). `None` when the file cannot be
    /// read or does not parse: the caller decides the cautious side, as no copy from the start is
    /// used in its place.
    pub fn authority(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct Authority {
            #[serde(default = "default_authority")]
            config_authority: String,
        }
        let b = std::fs::read(self.dir.join("cluster.json")).ok()?;
        serde_json::from_slice::<Authority>(&b)
            .ok()
            .map(|a| a.config_authority)
    }

    /// Records the cluster's config authority (from the primary's manifests).
    pub fn save_authority(&self, authority: &str) -> Result<(), String> {
        let _guard = META_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut id = self.reload();
        if id.meta.config_authority == authority {
            return Ok(());
        }
        authority.clone_into(&mut id.meta.config_authority);
        let b = serde_json::to_string_pretty(&id.meta).map_err(|e| e.to_string())?;
        write(&id.dir.join("cluster.json"), b.as_bytes(), false).map_err(|e| e.to_string())
    }

    /// REQ: CLU-001 (#356) — records where the primary is believed to be (`live_primary_urls`), so
    /// the offline `cluster status` names the same primary as the running node. The join seeds
    /// (`primary_urls`) are left as they are. Written only when it changed; returns whether it did.
    pub fn save_primary_urls(&self, urls: &[String]) -> Result<bool, String> {
        let _guard = META_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut id = self.reload();
        if id.meta.live_primary_urls == urls {
            return Ok(false);
        }
        id.meta.live_primary_urls = urls.to_vec();
        let b = serde_json::to_string_pretty(&id.meta).map_err(|e| e.to_string())?;
        write(&id.dir.join("cluster.json"), b.as_bytes(), false).map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Records how the cluster fails over (`manual` or `auto`, ADR-056).
    pub fn save_failover(&self, mode: &str) -> Result<(), String> {
        if !matches!(mode, "manual" | "auto") {
            return Err(format!("failover must be `manual` or `auto`, not `{mode}`"));
        }
        let _guard = META_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let mut id = self.reload();
        if id.meta.failover == mode {
            return Ok(());
        }
        mode.clone_into(&mut id.meta.failover);
        let b = serde_json::to_string_pretty(&id.meta).map_err(|e| e.to_string())?;
        write(&id.dir.join("cluster.json"), b.as_bytes(), false).map_err(|e| e.to_string())
    }

    /// Marks this node a witness (right after joining as one).
    pub fn mark_witness(&mut self) -> Result<(), String> {
        self.meta.witness = true;
        self.meta.eligible = false;
        let b = serde_json::to_string_pretty(&self.meta).map_err(|e| e.to_string())?;
        write(&self.dir.join("cluster.json"), b.as_bytes(), false).map_err(|e| e.to_string())
    }

    /// This node's election ballot (ADR-056): what it voted, and the lease it granted.
    pub fn ballot(&self) -> crate::election::Ballot {
        std::fs::read(self.dir.join("ballot.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Stores the ballot durably before any vote is answered (a vote must survive a crash).
    pub fn save_ballot(&self, b: &crate::election::Ballot) -> Result<(), String> {
        let bytes = serde_json::to_vec(b).map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let _slow = SlowStore(started);
        let path = self.dir.join("ballot.json");
        let tmp = path.with_extension("tmp");
        let e = |e: std::io::Error| e.to_string();
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&tmp).map_err(e)?;
            f.write_all(&bytes).map_err(e)?;
            f.sync_all().map_err(e)?;
        }
        std::fs::rename(&tmp, &path).map_err(e)
    }

    /// Persists a new role and epoch (promotion or fencing).
    pub fn save_role(&mut self, role: Role, epoch: u64) -> Result<(), String> {
        let _guard = META_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        // REQ: CLU-005 (#39) — reload inside META_LOCK so concurrent updates (failover mode,
        // live_primary_urls, authority) are never clobbered by a stale Identity copy.
        let mut id = self.reload();
        id.meta.role = Some(role);
        id.meta.epoch = epoch;
        let b = serde_json::to_string_pretty(&id.meta).map_err(|e| e.to_string())?;
        write(&id.dir.join("cluster.json"), b.as_bytes(), false).map_err(|e| e.to_string())?;
        self.meta = id.meta;
        Ok(())
    }

    /// Signs a node's CSR with the cluster key (renewal, T5.4c): `(node_id, cert_pem)`.
    pub fn issue_for(&self, csr_pem: &str, hosts: &[String]) -> Result<(String, String), String> {
        let ca = self.ca()?;
        pki::issue(&ca, csr_pem, hosts).map_err(|e| e.to_string())
    }

    /// Replaces this node's certificate (same key) after renewal.
    pub fn save_cert(&self, cert_pem: &str) -> Result<(), String> {
        write(&self.dir.join("node.crt"), cert_pem.as_bytes(), false).map_err(|e| e.to_string())
    }

    /// The CA key (primary only), for signing manifests (CLU-003).
    pub fn ca_key_pem(&self) -> Result<String, String> {
        self.ca().map(|c| c.key_pem)
    }

    fn ca(&self) -> Result<Ca, String> {
        // The signing CA is the first of the bundle; `ca.key` is its key.
        let first = pki::certs_of(&self.ca_pem)
            .into_iter()
            .next()
            .unwrap_or_else(|| self.ca_pem.clone());
        let key_pem = std::fs::read_to_string(self.dir.join("ca.key")).map_err(|_| {
            "this node doesn't hold the cluster CA (run this on the primary)".to_owned()
        })?;
        // REQ: CLU-001 (ADR-1143) — never issue or sign from a key that isn't the key of the CA
        // that signs now (the bundle's first): a switch caught half done, or a missed key.
        let matches = crate::sync::public_of(&key_pem)
            .ok()
            .zip(crate::sync::ca_public_key(&first).ok())
            .is_some_and(|(k, c)| k == c);
        if !matches {
            return Err("this node's CA key isn't the key of the CA that signs now".to_owned());
        }
        Ok(Ca {
            cert_pem: first,
            key_pem,
        })
    }

    /// Creates a cluster with this node as its first member and primary.
    pub fn init(
        data_dir: &Path,
        name: &str,
        advertise: Vec<String>,
        site: &str,
    ) -> Result<Self, String> {
        Self::init_with(data_dir, name, advertise, site, "api")
    }

    /// [`Self::init`] with the cluster's config authority (`api` or `gitops`, ADR-048).
    pub fn init_with(
        data_dir: &Path,
        name: &str,
        advertise: Vec<String>,
        site: &str,
        config_authority: &str,
    ) -> Result<Self, String> {
        if !matches!(config_authority, "api" | "gitops") {
            return Err(format!(
                "config authority must be `api` or `gitops`, not `{config_authority}`"
            ));
        }
        let dir = dir_of(data_dir);
        if dir.join("cluster.json").exists() {
            return Err(format!(
                "this node is already in a cluster ({})",
                dir.display()
            ));
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let ca = pki::new_ca(name).map_err(|e| e.to_string())?;
        let key = pki::new_node_key().map_err(|e| e.to_string())?;
        let ak = pki::new_assertion_key().map_err(|e| e.to_string())?;
        let (node_id, cert) =
            pki::issue(&ca, &key.csr_pem, &hosts(&advertise)).map_err(|e| e.to_string())?;
        let meta = Meta {
            cluster_id: pki::hex(&pki::fingerprint(&ca.cert_pem).map_err(|e| e.to_string())?[..8]),
            cluster_name: name.to_owned(),
            node_id,
            site: site.to_owned(),
            eligible: true,
            advertise,
            primary_urls: Vec::new(),
            live_primary_urls: Vec::new(),
            epoch: 1,
            role: Some(Role::Primary),
            config_authority: config_authority.to_owned(),
            witness: false,
            failover: default_failover(),
            joined_via: None,
        };
        let e = |e: std::io::Error| e.to_string();
        // REQ: CLU-001 (ADR-1143) — a trust mark left here belongs to an identity before this one.
        let _ = std::fs::remove_file(dir.join(TRUST_MARK));
        let _ = std::fs::remove_file(dir.join(RETIRED_FILE));
        let _ = std::fs::remove_file(dir.join(RESET_FLAG));
        write(&dir.join("ca.key"), ca.key_pem.as_bytes(), true).map_err(e)?;
        write(&dir.join("ca.crt"), ca.cert_pem.as_bytes(), false).map_err(e)?;
        write(&dir.join("node.key"), key.key_pem.as_bytes(), true).map_err(e)?;
        write(&dir.join("node.crt"), cert.as_bytes(), false).map_err(e)?;
        write(&dir.join(ASSERTION_KEY_FILE), ak.key_pem.as_bytes(), true).map_err(e)?;
        write(&dir.join("tokens.json"), b"[]", true).map_err(e)?;
        write(
            &dir.join("cluster.json"),
            serde_json::to_string_pretty(&meta)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )
        .map_err(e)?;
        Self::load(data_dir)?.ok_or_else(|| "cluster state vanished".to_owned())
    }

    fn token_records(&self) -> Vec<TokenRecord> {
        std::fs::read(self.dir.join("tokens.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// REQ: CLU-001 (review 05-07) — the join tokens still valid: each one's ID (the start
    /// of its secret's hash, [`token_id`]) and when it expires (Unix seconds), soonest first.
    pub fn tokens(&self) -> Vec<(String, u64, TokenGrants)> {
        let t = now();
        let mut v: Vec<(String, u64, TokenGrants)> = self
            .token_records()
            .into_iter()
            .filter(|r| r.exp > t)
            .map(|r| {
                let grants = TokenGrants {
                    eligible: r.eligible,
                    witness: r.witness,
                };
                (token_id(&r.hash).to_owned(), r.exp, grants)
            })
            .collect();
        v.sort_by_key(|(_, exp, _)| *exp);
        v
    }

    /// REQ: CLU-001 (review 05-07) — revokes the join tokens whose secret hash starts with
    /// `id` (a token's ID from [`Self::tokens`], at least 8 characters, or a whole hash);
    /// returns how many. Nodes that already joined keep their membership.
    pub fn revoke_token(&self, id: &str) -> Result<usize, String> {
        let id = id.trim().to_ascii_lowercase();
        if id.len() < 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("give a token's ID (at least 8 hex characters; `wrendns cluster token list` shows them)".into());
        }
        let mut recs = self.token_records();
        let before = recs.len();
        recs.retain(|r| !r.hash.starts_with(&id));
        let removed = before - recs.len();
        if removed > 0 {
            write(
                &self.dir.join("tokens.json"),
                serde_json::to_string(&recs).unwrap_or_default().as_bytes(),
                true,
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(removed)
    }

    /// A join token valid for `ttl_s` for a plain member, listing `urls` (default: this
    /// node's advertise URLs).
    pub fn create_token(&self, ttl_s: u64, urls: Option<Vec<String>>) -> Result<Token, String> {
        self.create_token_for(ttl_s, urls, TokenGrants::default())
    }

    /// A join token that may also bring what `grants` allows (an eligible node, a witness).
    pub fn create_token_for(
        &self,
        ttl_s: u64,
        urls: Option<Vec<String>>,
        grants: TokenGrants,
    ) -> Result<Token, String> {
        let _ = self.ca()?;
        let urls = urls.unwrap_or_else(|| self.meta.advertise.clone());
        if urls.is_empty() {
            return Err(
                "no cluster URLs to put in the token: init with --advertise, or pass --url".into(),
            );
        }
        let secret = token::new_secret();
        let exp = now() + ttl_s;
        let path = self.dir.join("tokens.json");
        let mut recs: Vec<TokenRecord> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let t = now();
        recs.retain(|r| r.exp > t);
        recs.push(TokenRecord {
            hash: Token::secret_hash(&secret),
            exp,
            eligible: grants.eligible,
            witness: grants.witness,
        });
        write(
            &path,
            serde_json::to_string(&recs).unwrap_or_default().as_bytes(),
            true,
        )
        .map_err(|e| e.to_string())?;
        Ok(Token {
            v: 1,
            cluster_id: self.meta.cluster_id.clone(),
            cluster_name: self.meta.cluster_name.clone(),
            ca_fp: pki::hex(&pki::fingerprint(&self.ca_pem).map_err(|e| e.to_string())?),
            urls,
            secret,
            exp,
        })
    }

    /// Checks a join request's secret against the stored tokens (constant time over the
    /// hash) and issues the node's certificate.
    pub fn accept_join(
        &self,
        req: &JoinRequest,
        bootstrap: Option<&str>,
    ) -> Result<JoinResponse, String> {
        let ca = self.ca()?;
        let recs: Vec<TokenRecord> = std::fs::read(self.dir.join("tokens.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let h = Token::secret_hash(&req.secret);
        let t = now();
        let token = recs
            .iter()
            .find(|r| r.exp > t && same(r.hash.as_bytes(), h.as_bytes()));
        let by_token = token.is_some();
        // REQ: CLU-009 — the shared bootstrap secret works like a token that never expires.
        let by_bootstrap = !by_token
            && bootstrap
                .is_some_and(|b| !b.is_empty() && same(b.as_bytes(), req.secret.as_bytes()));
        if !by_token && !by_bootstrap {
            return Err("the join token is unknown or expired".into());
        }
        // REQ: CLU-001, CLU-009 (ADR-051, ADR-058) — standing is decided here, not claimed.
        // The bootstrap secret is in every resolver pod, so a join with it is an ephemeral
        // member whatever it asks for: eligibility (and with it the cluster key) and a
        // witness's vote come only with a join token.
        let ephemeral = req.ephemeral || by_bootstrap;
        // REQ: CLU-001 (review 05 q1) — and the token says whether it may bring an eligible
        // node or a witness; a plain token brings a plain member.
        if let Some(r) = token.filter(|_| !ephemeral) {
            if req.eligible && !req.witness && !r.eligible {
                return Err("this join token can't bring an eligible node: create one with `wrendns cluster token create --eligible`".into());
            }
            if req.witness && !r.witness {
                return Err("this join token can't bring a witness: create one with `wrendns cluster token create --witness`".into());
            }
        }
        // REQ: API-902, CLU-001 (T27.19; ADR-1163) — validate a supplied assertion key (64 hex
        // chars, never matching any CA key in the trust bundle).
        let assertion_key = if req.assertion_key.is_empty() {
            String::new()
        } else {
            let norm = pki::normalize_assertion_key_hex(&req.assertion_key)?;
            if crate::sync::matches_any_ca_key(&norm, &self.ca_pem) {
                return Err("the node's assertion key may not be the cluster CA key".into());
            }
            norm
        };
        let (node_id, cert_pem) =
            pki::issue(&ca, &req.csr_pem, &hosts(&req.advertise)).map_err(|e| e.to_string())?;
        let mut nodes = self.registry();
        if assertion_key.is_empty()
            && nodes
                .iter()
                .any(|n| n.node_id == node_id && !n.assertion_key.is_empty())
        {
            return Err("cannot clear a registered assertion key on rejoin".into());
        }
        nodes.retain(|n| n.node_id != node_id);
        nodes.push(NodeRecord {
            node_id: node_id.clone(),
            site: req.site.clone(),
            eligible: req.eligible && !req.witness && !ephemeral,
            advertise: req.advertise.clone(),
            joined: t,
            witness: req.witness && !ephemeral,
            ephemeral,
            assertion_key,
        });
        self.save_registry(&nodes)?;
        let mut primary_urls = self.meta.advertise.clone();
        primary_urls.extend(self.meta.primary_urls.iter().cloned());
        Ok(JoinResponse {
            cluster_id: self.meta.cluster_id.clone(),
            cluster_name: self.meta.cluster_name.clone(),
            node_id,
            cert_pem,
            ca_pem: self.ca_pem.clone(),
            primary_urls,
            issuer: String::new(),
        })
    }

    /// Stores what a successful join returned.
    pub fn save_joined(
        data_dir: &Path,
        key_pem: &str,
        r: &JoinResponse,
        site: &str,
        eligible: bool,
        advertise: Vec<String>,
    ) -> Result<Self, String> {
        Self::save_joined_with_assertion_key(data_dir, key_pem, None, r, site, eligible, advertise)
    }

    /// REQ: API-902, CLU-001 (T27.19; ADR-1163) — stores what a successful join returned, writing
    /// the node's local `assertion.key` (mode 0600) when provided.
    pub fn save_joined_with_assertion_key(
        data_dir: &Path,
        key_pem: &str,
        assertion_key_pem: Option<&str>,
        r: &JoinResponse,
        site: &str,
        eligible: bool,
        advertise: Vec<String>,
    ) -> Result<Self, String> {
        let dir = dir_of(data_dir);
        if dir.join("cluster.json").exists() {
            return Err(format!(
                "this node is already in a cluster ({})",
                dir.display()
            ));
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let meta = Meta {
            cluster_id: r.cluster_id.clone(),
            cluster_name: r.cluster_name.clone(),
            node_id: r.node_id.clone(),
            site: site.to_owned(),
            eligible,
            advertise,
            primary_urls: r.primary_urls.clone(),
            live_primary_urls: Vec::new(),
            epoch: 1,
            role: Some(Role::Replica),
            config_authority: default_authority(),
            witness: false,
            failover: default_failover(),
            // REQ: CLU-005 (ADR-1141) — the node that answered the join, when its certificate
            // named one.
            joined_via: (!r.issuer.is_empty()).then(|| r.issuer.clone()),
        };
        let e = |e: std::io::Error| e.to_string();
        // REQ: CLU-001 (ADR-1143) — a trust mark left here belongs to an identity before this one.
        let _ = std::fs::remove_file(dir.join(TRUST_MARK));
        let _ = std::fs::remove_file(dir.join(RETIRED_FILE));
        let _ = std::fs::remove_file(dir.join(RESET_FLAG));
        write(&dir.join("ca.crt"), r.ca_pem.as_bytes(), false).map_err(e)?;
        write(&dir.join("node.key"), key_pem.as_bytes(), true).map_err(e)?;
        write(&dir.join("node.crt"), r.cert_pem.as_bytes(), false).map_err(e)?;
        match assertion_key_pem {
            Some(ak_pem) => {
                write(&dir.join(ASSERTION_KEY_FILE), ak_pem.as_bytes(), true).map_err(e)?;
            }
            None => {
                let _ = std::fs::remove_file(dir.join(ASSERTION_KEY_FILE));
            }
        }
        write(
            &dir.join("cluster.json"),
            serde_json::to_string_pretty(&meta)
                .unwrap_or_default()
                .as_bytes(),
            false,
        )
        .map_err(e)?;
        Self::load(data_dir)?.ok_or_else(|| "cluster state vanished".to_owned())
    }
}

/// Compares secrets in time independent of where they differ.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// REQ: CLU-005 (T24.26) — warns when a ballot takes long to store: an fsync of seconds on a
/// slow card holds a vote answer past the asker's deadline, and is the first thing to look at when
/// a primary's lease lapses.
struct SlowStore(std::time::Instant);

impl Drop for SlowStore {
    fn drop(&mut self) {
        let took = self.0.elapsed();
        if took >= std::time::Duration::from_millis(500) {
            // At most one warning a minute, counting the ones held back.
            static LAST_S: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            static HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            use std::sync::atomic::Ordering::Relaxed;
            let now_s = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let last = LAST_S.load(Relaxed);
            if now_s.saturating_sub(last) < 60
                || LAST_S
                    .compare_exchange(last, now_s, Relaxed, Relaxed)
                    .is_err()
            {
                HELD.fetch_add(1, Relaxed);
                return;
            }
            tracing::warn!(
                took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                held_back = HELD.swap(0, Relaxed),
                "cluster: storing the election ballot was slow (disk); votes wait for it"
            );
        }
    }
}

/// Test helper (REQ: CLU-001, CLU-005, ADR-1143): runs `f` on another thread while this one holds
/// the key-file lock of `dir`, and checks that `f` waits for the lock (it holds a handle on it, and
/// has not finished) until the lock is let go. Returns what `f` returned.
#[cfg(test)]
pub(crate) fn waits_for_key_files_lock<T: Send + 'static>(
    dir: &Path,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    use std::time::Duration;
    let lock = key_files_lock(dir);
    let held = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        let r = f();
        let _ = tx.send(());
        r
    });
    // The map of locks and this function hold one handle each; a waiting caller holds a third.
    let mut waited = 0;
    while Arc::strong_count(&lock) < 3 {
        assert!(waited < 5_000, "the caller never reached the key-file lock");
        waited += 1;
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        rx.recv_timeout(Duration::from_millis(100)).is_err(),
        "the caller ran to its end while the key-file lock was held"
    );
    drop(held);
    t.join().unwrap()
}

#[cfg(test)]
#[allow(clippy::many_single_char_names)]
mod tests {
    use super::*;

    /// REQ: CLU-005 (ADR-947) — a next CA key the trust doesn't include yet is held in
    /// `ca-pending.key`, and the primary's repeat (every 30 s) doesn't rewrite the file.
    #[test]
    fn clu_005_b_a_pending_ca_key_is_written_once() {
        let a = tempfile::tempdir().unwrap();
        let id = Identity::init(
            a.path(),
            "home",
            vec!["https://10.0.0.1:8443".into()],
            "home-pi",
        )
        .unwrap();
        let next = pki::new_node_key().unwrap().key_pem;
        assert_eq!(id.store_ca_key(&next), Ok(false));
        let pending = dir_of(a.path()).join("ca-pending.key");
        assert!(pending.exists(), "held until its CA is trusted");
        // The same key with other bytes (a trailing newline) marks the file: a repeat of the same
        // key must leave those bytes alone, since the file already holds that key.
        let marked = format!("{next}\n");
        std::fs::write(&pending, &marked).unwrap();
        assert_eq!(id.store_ca_key(&next), Ok(false));
        assert_eq!(
            std::fs::read_to_string(&pending).unwrap(),
            marked,
            "an unchanged pending key isn't rewritten"
        );
    }

    #[test]
    fn clu_001_init_token_and_join_on_disk() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let p = Identity::init(
            a.path(),
            "home",
            vec!["https://10.30.3.2:8443".into()],
            "home-pi",
        )
        .unwrap();
        assert!(p.holds_ca());
        assert!(
            Identity::init(a.path(), "home", vec![], "x").is_err(),
            "only once"
        );
        let t = p
            .create_token_for(
                3600,
                None,
                TokenGrants {
                    eligible: true,
                    witness: false,
                },
            )
            .unwrap();
        assert_eq!(t.urls, ["https://10.30.3.2:8443"]);
        let key = pki::new_node_key().unwrap();
        let mut req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: t.secret.clone(),
            csr_pem: key.csr_pem.clone(),
            advertise: vec!["https://10.0.0.5:8443".into()],
            site: "k8s".into(),
            eligible: true,
            version: "0.1.0".into(),
            assertion_key: String::new(),
        };
        let resp = p.accept_join(&req, None).unwrap();
        assert_eq!(resp.primary_urls, ["https://10.30.3.2:8443"]);
        let r = Identity::save_joined(
            b.path(),
            &key.key_pem,
            &resp,
            "k8s",
            true,
            req.advertise.clone(),
        )
        .unwrap();
        assert!(!r.holds_ca());
        assert_eq!(r.meta.cluster_id, p.meta.cluster_id);
        assert_ne!(r.meta.node_id, p.meta.node_id);
        assert!(
            r.create_token(60, None).is_err(),
            "replicas don't hold the CA"
        );
        // A wrong secret is refused.
        req.secret = token::new_secret();
        assert!(p.accept_join(&req, None).is_err());
        // Keys are owner-only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.path().join("cluster/ca.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }
    }

    // REQ: CLU-001 (ADR-1143) — a new identity (created, or joined) starts without a trust mark:
    // one left in the directory by an identity before it belongs to that one.
    #[test]
    fn clu_001_a_new_identity_starts_without_a_trust_mark() {
        let stale = br#"{"cluster_id":"0123456789abcdef","epoch":9,"seq":999}"#;
        let a = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir_of(a.path())).unwrap();
        std::fs::write(dir_of(a.path()).join("ca.version"), stale).unwrap();
        let p = Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        assert!(
            !p.dir.join("ca.version").exists(),
            "init kept another identity's mark"
        );
        let t = p
            .create_token_for(60, None, TokenGrants::default())
            .unwrap();
        let key = pki::new_node_key().unwrap();
        let resp = p
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral: false,
                    secret: t.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: "r".into(),
                    eligible: false,
                    version: "0.1.0".into(),
                    assertion_key: String::new(),
                },
                None,
            )
            .unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir_of(b.path())).unwrap();
        std::fs::write(dir_of(b.path()).join("ca.version"), stale).unwrap();
        let r = Identity::save_joined(b.path(), &key.key_pem, &resp, "r", false, vec![]).unwrap();
        assert!(
            !r.dir.join("ca.version").exists(),
            "join kept another identity's mark"
        );
    }

    // REQ: CLU-001, CLU-005 (ADR-1143; upstream 2ab567eb2) — the key share and the trust change
    // each wait for the one key-file lock of the cluster directory: neither sees the other half
    // done (a share that slipped into a switch stored a second copy of the signing key).
    #[test]
    fn clu_001_a_key_share_and_a_trust_change_wait_for_the_key_file_lock() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let (i, key) = (id.clone(), new.key_pem.clone());
        assert_eq!(
            waits_for_key_files_lock(&id.dir, move || i.store_ca_key(&key)),
            Ok(false)
        );
        let (i, bundle) = (id.clone(), format!("{}{}", id.ca_pem, new.cert_pem));
        let at = TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq: 1,
        };
        assert_eq!(
            waits_for_key_files_lock(&id.dir, move || i.adopt_trust(&bundle, &at, None)),
            Ok(TrustStep::Changed)
        );
    }

    // REQ: CLU-001 (ADR-1143) — a leftover second copy of the signing key (`ca-next.key` holding
    // what `ca.key` holds) is dropped by the next trust step, and never kept as `ca-old.key`.
    #[test]
    fn clu_001_a_trust_step_drops_a_stray_copy_of_the_signing_key() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let at = |seq| TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq,
        };
        let trusting = format!("{}{}", id.ca_pem, new.cert_pem);
        let switched = format!("{}{}", new.cert_pem, id.ca_pem);
        assert!(!id.store_ca_key(&new.key_pem).unwrap());
        id.adopt_trust(&trusting, &at(1), None).unwrap();
        id.adopt_trust(&switched, &at(2), None).unwrap();
        // What a share that raced the switch stores: the signing key again, as the next key.
        write(&id.dir.join("ca-next.key"), new.key_pem.as_bytes(), true).unwrap();
        id.adopt_trust(&new.cert_pem, &at(3), None).unwrap();
        for f in ["ca-old.key", "ca-next.key", "ca-pending.key"] {
            assert!(!id.dir.join(f).exists(), "{f} is left");
        }
        assert!(id.reload().signs_now());
    }

    // REQ: CLU-001 (ADR-1143; upstream 3cdda4a9d) - a node never issues or signs from a key that
    // isn't the key of the CA that signs now: a switch caught half done (the key moved, the bundle
    // not yet), or a key a node missed.
    #[test]
    fn clu_001_nothing_is_issued_from_a_key_that_isnt_the_signing_cas() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        assert!(id.ca_key_pem().is_ok());
        let other = pki::new_ca_labeled("home", "other").unwrap();
        write(&id.dir.join("ca.key"), other.key_pem.as_bytes(), true).unwrap();
        let key = pki::new_node_key().unwrap();
        assert!(id.ca_key_pem().is_err());
        assert!(id.issue_for(&key.csr_pem, &[]).is_err());
        let t = id.create_token(60, None);
        assert!(t.is_err(), "a token was made without the signing key");
    }

    // REQ: CLU-001 (ADR-1143) - the operator's recovery: removing the mark lets the next manifest
    // from the primary be taken (a mark ahead of every real manifest refuses them all).
    #[test]
    fn clu_001_resetting_the_trust_mark_lets_the_next_manifest_in() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let at = |seq| TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq,
        };
        let bundle = format!("{}{}", id.ca_pem, new.cert_pem);
        assert_eq!(
            id.adopt_trust(&id.ca_pem, &at(900), None),
            Ok(TrustStep::Unchanged)
        );
        assert_eq!(id.adopt_trust(&bundle, &at(5), None), Ok(TrustStep::Older));
        assert_eq!(id.reset_trust_mark(), Ok(true));
        assert_eq!(
            id.adopt_trust(&bundle, &at(5), None),
            Ok(TrustStep::Changed)
        );
        assert_eq!(id.trust_mark().map(|m| m.seq), Some(5));
    }

    // REQ: CLU-001 (ADR-1143) - a CA that signed here and was replaced never signs again and is
    // never trusted again once dropped, whatever a manifest says (its key may have leaked).
    #[test]
    fn clu_001_a_replaced_ca_never_signs_or_gets_trusted_again() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let old = id.ca_pem.clone();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let at = |seq| TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq,
        };
        let step = |b: String, seq| id.adopt_trust(&b, &at(seq), None).unwrap();
        assert_eq!(
            step(format!("{old}{}", new.cert_pem), 1),
            TrustStep::Changed
        );
        assert_eq!(
            step(format!("{}{old}", new.cert_pem), 2),
            TrustStep::Changed
        );
        assert_eq!(id.retired_cas().unwrap().len(), 1);
        // Back to the old CA first, with no mark to say it is older: refused.
        assert_eq!(step(format!("{old}{}", new.cert_pem), 3), TrustStep::Older);
        assert_eq!(step(old.clone(), 4), TrustStep::Older);
        assert_eq!(step(new.cert_pem.clone(), 5), TrustStep::Changed);
        // Dropped: it can't be added back beside the new one.
        assert_eq!(step(format!("{}{old}", new.cert_pem), 6), TrustStep::Older);
        assert_eq!(pki::certs_of(&id.reload().ca_pem).len(), 1);
    }

    // REQ: CLU-001 (ADR-1143) - `ca.retired` is read as "no file is empty, an unreadable or broken
    // file is an error": trust does not move on a list it can't read, and a list that can't be
    // written fails the step before `ca.crt` changes.
    #[test]
    fn clu_001_an_unreadable_retired_list_stops_trust_from_moving() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity::init(d.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let at = TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq: 1,
        };
        let bundle = format!("{}{}", new.cert_pem, id.ca_pem);
        assert_eq!(id.retired_cas(), Ok(Vec::new()));
        for broken in ["not json", ""] {
            std::fs::write(id.dir.join("ca.retired"), broken).unwrap();
            assert!(id.retired_cas().is_err());
            assert!(id.adopt_trust(&bundle, &at, None).is_err());
            assert_eq!(id.reload().ca_pem, id.ca_pem, "trust moved");
        }
        // A list that can't be written (a directory in its place): the step fails, ca.crt stays.
        std::fs::remove_file(id.dir.join("ca.retired")).unwrap();
        std::fs::create_dir(id.dir.join("ca.retired")).unwrap();
        assert!(id.adopt_trust(&bundle, &at, None).is_err());
        assert_eq!(
            id.reload().ca_pem,
            id.ca_pem,
            "ca.crt changed before ca.retired"
        );
    }

    #[test]
    fn clu_001_hosts_from_urls() {
        assert_eq!(
            hosts(&[
                "https://pi.lan:8443".into(),
                "https://[fd00::1]:8443/x".into(),
                "10.0.0.1:8443".into()
            ]),
            ["pi.lan", "fd00::1", "10.0.0.1"]
        );
    }

    // REQ: CLU-001 (#356) — the primary a replica records in `cluster.json` follows the primary it
    // learns of, not the one it joined through; a change is written, a repeat is not.
    #[test]
    fn clu_001_primary_urls_recorded_in_cluster_json_follow_the_live_primary() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let p = Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let t = p
            .create_token_for(60, None, TokenGrants::default())
            .unwrap();
        let key = pki::new_node_key().unwrap();
        let req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: t.secret,
            csr_pem: key.csr_pem.clone(),
            advertise: vec![],
            site: "r".into(),
            eligible: false,
            version: "0.1.0".into(),
            assertion_key: String::new(),
        };
        let resp = p.accept_join(&req, None).unwrap();
        let r = Identity::save_joined(b.path(), &key.key_pem, &resp, "r", false, vec![]).unwrap();
        let recorded = |id: &Identity| id.reload().meta.live_primary_urls;
        let moved = vec!["https://new-primary:8443".to_owned()];
        assert!(
            r.save_primary_urls(&moved).unwrap(),
            "a new primary is written"
        );
        assert_eq!(recorded(&r), moved);
        assert!(
            !r.save_primary_urls(&moved).unwrap(),
            "the same primary is not rewritten"
        );
        let back = vec!["https://p:8443".to_owned()];
        assert!(r.save_primary_urls(&back).unwrap());
        assert_eq!(recorded(&r), back);
        // The join seed a restart dials is never replaced, not even by an empty record.
        assert!(r.save_primary_urls(&[]).unwrap());
        assert_eq!(r.reload().meta.primary_urls, ["https://p:8443"]);
        assert_eq!(r.reload().meta.live_primary_urls, Vec::<String>::new());
    }

    // REQ: CLU-005 (ADR-1141) — a joined node keeps the ID of the node whose certificate it joined
    // through, in `cluster.json`, from the join on and through every rewrite of that file. The
    // node that created the cluster, and a join whose answer names no node, have none and write no
    // such key; a file from before the field loads.
    #[test]
    fn clu_005_joined_via_is_kept_in_cluster_json_and_absent_when_there_is_none() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let p = Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let t = p
            .create_token_for(60, None, TokenGrants::default())
            .unwrap();
        let key = pki::new_node_key().unwrap();
        let req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: t.secret,
            csr_pem: key.csr_pem.clone(),
            advertise: vec![],
            site: "r".into(),
            eligible: false,
            version: "0.1.0".into(),
            assertion_key: String::new(),
        };
        let mut resp = p.accept_join(&req, None).unwrap();
        resp.issuer = "0123456789abcdef".into();
        let r = Identity::save_joined(b.path(), &key.key_pem, &resp, "r", false, vec![]).unwrap();
        assert_eq!(r.meta.joined_via.as_deref(), Some("0123456789abcdef"));
        let via = |id: &Identity| id.reload().meta.joined_via;
        let kept = Some("0123456789abcdef".to_owned());
        assert_eq!(via(&r), kept);
        r.save_failover("auto").unwrap();
        assert_eq!(via(&r), kept, "after save_failover");
        r.save_authority("gitops").unwrap();
        assert_eq!(via(&r), kept, "after save_authority");
        let mut r = r.reload();
        r.save_role(Role::Emergency, 3).unwrap();
        assert_eq!(via(&r), kept, "after save_role");
        let mut r = r.reload();
        r.mark_witness().unwrap();
        assert_eq!(via(&r), kept, "after mark_witness");
        let text = |id: &Identity| std::fs::read_to_string(id.dir.join("cluster.json")).unwrap();
        assert!(!text(&p).contains("joined_via"), "{}", text(&p));
        assert_eq!(p.meta.joined_via, None);
        // A file from before the field (the key absent) loads with none.
        assert!(
            Identity::load(a.path())
                .unwrap()
                .unwrap()
                .meta
                .joined_via
                .is_none()
        );
    }

    // REQ: CLU-001 (ADR-1141; upstream 18999a0fa) — an `issuer` in a join answer is never read, and
    // never sent: the field is skipped in both directions.
    #[test]
    fn clu_001_the_join_response_carries_no_issuer_on_the_wire_and_reads_none() {
        let a = tempfile::tempdir().unwrap();
        let p = Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let t = p
            .create_token_for(60, None, TokenGrants::default())
            .unwrap();
        let req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: t.secret,
            csr_pem: pki::new_node_key().unwrap().csr_pem,
            advertise: vec![],
            site: "r".into(),
            eligible: false,
            version: "0.1.0".into(),
            assertion_key: String::new(),
        };
        let mut resp = p.accept_join(&req, None).unwrap();
        assert_eq!(resp.issuer, "", "the answering side sets none");
        resp.issuer = "0123456789abcdef".into();
        let wire = serde_json::to_string(&resp).unwrap();
        assert!(!wire.contains("issuer"), "{wire}");
        // A hostile answer that carries one anyway: ignored where it is parsed.
        let mut hostile: serde_json::Value = serde_json::from_str(&wire).unwrap();
        hostile["issuer"] = "someone-elses-id".into();
        let parsed: JoinResponse =
            serde_json::from_slice(&serde_json::to_vec(&hostile).unwrap()).unwrap();
        assert_eq!(parsed.issuer, "", "an issuer in an answer is not read");
        assert_eq!(parsed.node_id, resp.node_id, "the rest of the answer is");
    }

    // REQ: CLU-005 (ADR-1141) — a node holds a member list when `nodes.json` is there, whatever
    // the file holds.
    #[test]
    fn clu_005_a_member_list_file_of_any_kind_counts_as_a_member_list() {
        let a = tempfile::tempdir().unwrap();
        let p = Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let file = p.dir.join("nodes.json");
        assert!(!p.has_registry(), "a node that has none");
        std::fs::write(&file, b"[]").unwrap();
        assert!(p.has_registry(), "an empty list");
        std::fs::write(&file, b"{ not json").unwrap();
        assert!(p.has_registry(), "text that isn't a list");
        std::fs::remove_file(&file).unwrap();
        p.save_registry(&p.registry()).unwrap();
        assert!(p.has_registry(), "a list that was saved");
    }

    // REQ: CLU-005 (#39) — saving a role from a stale `Identity` handle must not revert
    // concurrent `failover` or `live_primary_urls` updates in `cluster.json`.
    #[test]
    fn clu_005_save_role_preserves_concurrent_failover_mode() {
        let a = tempfile::tempdir().unwrap();
        let mut stale =
            Identity::init(a.path(), "home", vec!["https://p:8443".into()], "x").unwrap();
        let fresh = stale.reload();
        fresh.save_failover("auto").unwrap();
        let urls = vec!["https://new-p:8443".to_owned()];
        assert!(fresh.save_primary_urls(&urls).unwrap());

        stale.save_role(Role::Replica, 4).unwrap();
        let after = stale.reload();
        assert_eq!(after.meta.role, Some(Role::Replica));
        assert_eq!(after.meta.epoch, 4);
        assert_eq!(after.meta.failover, "auto");
        assert_eq!(after.meta.live_primary_urls, urls);
        assert_eq!(stale.meta.failover, "auto");
        assert_eq!(stale.meta.live_primary_urls, urls);
    }

    // REQ: API-902, CLU-001 (T27.19; ADR-1163) — init and join write distinct owner-only
    // assertion.key files, validate supplied public keys, reject the CA key, and refuse
    // clearing a registered key on rejoin.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn clu_001_t27_19_init_and_join_register_distinct_assertion_keys() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let p =
            Identity::init(a.path(), "home", vec!["https://127.0.0.1:8443".into()], "p").unwrap();
        let p_pub = p
            .assertion_public_key()
            .expect("init creates assertion.key");
        assert_eq!(p_pub.len(), 64);
        assert_eq!(
            p.registry()
                .iter()
                .find(|n| n.node_id == p.meta.node_id)
                .unwrap()
                .assertion_key,
            p_pub
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(p.dir.join(ASSERTION_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "assertion.key must be 0600");
        }

        let t = p
            .create_token_for(
                60,
                None,
                TokenGrants {
                    eligible: true,
                    witness: false,
                },
            )
            .unwrap();
        let nk = pki::new_node_key().unwrap();
        let ak = pki::new_assertion_key().unwrap();
        // Invalid hex rejected.
        let bad_hex = JoinRequest {
            secret: t.secret.clone(),
            csr_pem: nk.csr_pem.clone(),
            advertise: vec![],
            site: "r".into(),
            eligible: true,
            version: "1.1.0".into(),
            witness: false,
            ephemeral: false,
            assertion_key: "not-hex".into(),
        };
        assert!(p.accept_join(&bad_hex, None).is_err());

        // CA public key rejected as an assertion key.
        let ca_pub_hex = pki::hex(&crate::sync::ca_public_key(&p.ca_pem).unwrap());
        let ca_reuse = JoinRequest {
            assertion_key: ca_pub_hex,
            ..bad_hex.clone()
        };
        assert!(
            p.accept_join(&ca_reuse, None)
                .unwrap_err()
                .contains("CA key")
        );

        // Uppercase valid hex is normalized lowercase on registration.
        let ok_req = JoinRequest {
            assertion_key: ak.public_hex.to_ascii_uppercase(),
            ..bad_hex
        };
        let resp = p.accept_join(&ok_req, None).unwrap();
        let r = Identity::save_joined_with_assertion_key(
            b.path(),
            &nk.key_pem,
            Some(&ak.key_pem),
            &resp,
            "r",
            true,
            vec![],
        )
        .unwrap();
        assert_eq!(
            r.assertion_public_key().as_deref(),
            Some(ak.public_hex.as_str())
        );
        assert_ne!(p_pub, ak.public_hex);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(r.dir.join(ASSERTION_KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "joined assertion.key must be 0600");
        }
        let rec = p
            .registry()
            .into_iter()
            .find(|n| n.node_id == resp.node_id)
            .unwrap();
        assert_eq!(rec.assertion_key, ak.public_hex);

        // Rejoining with the same CSR and an empty assertion_key is refused (no downgrade).
        let downgrade = JoinRequest {
            assertion_key: String::new(),
            ..ok_req.clone()
        };
        assert!(
            p.accept_join(&downgrade, None)
                .unwrap_err()
                .contains("cannot clear")
        );

        // Rejoining with a fresh assertion_key rotates the registered key and invalidates the old.
        let ak2 = pki::new_assertion_key().unwrap();
        let rotate = JoinRequest {
            assertion_key: ak2.public_hex.clone(),
            ..ok_req
        };
        let resp2 = p.accept_join(&rotate, None).unwrap();
        assert_eq!(resp2.node_id, resp.node_id);
        let rec2 = p
            .registry()
            .into_iter()
            .find(|n| n.node_id == resp.node_id)
            .unwrap();
        assert_eq!(rec2.assertion_key, ak2.public_hex);
        let sig_old = crate::sync::sign_bytes(b"payload", &ak.key_pem).unwrap();
        let sig_new = crate::sync::sign_bytes(b"payload", &ak2.key_pem).unwrap();
        assert!(!crate::sync::verify_ed25519_hex(
            b"payload",
            &sig_old,
            &rec2.assertion_key
        ));
        assert!(crate::sync::verify_ed25519_hex(
            b"payload",
            &sig_new,
            &rec2.assertion_key
        ));
    }

    // REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — an upgraded pre-T27.19 primary without
    // assertion.key and with an empty registry entry generates one; if a key is already registered
    // while assertion.key is missing on disk, it fails closed instead of silently rotating.
    #[test]
    fn clu_001_t27_19_ensure_primary_assertion_key_upgrade_and_fail_closed() {
        let a = tempfile::tempdir().unwrap();
        let p =
            Identity::init(a.path(), "home", vec!["https://127.0.0.1:8443".into()], "p").unwrap();
        let key_path = p.dir.join(ASSERTION_KEY_FILE);
        // Simulate a pre-T27.19 primary: no assertion.key, empty NodeRecord.assertion_key.
        std::fs::remove_file(&key_path).unwrap();
        let mut reg = p.registry();
        reg[0].assertion_key.clear();
        p.save_registry(&reg).unwrap();
        assert!(p.ensure_primary_assertion_key().unwrap());
        let generated = p.assertion_public_key().unwrap();
        assert_eq!(generated.len(), 64);
        assert_eq!(
            p.registry()
                .iter()
                .find(|n| n.node_id == p.meta.node_id)
                .unwrap()
                .assertion_key,
            generated
        );
        // Calling again is a no-op.
        assert!(!p.ensure_primary_assertion_key().unwrap());
        assert_eq!(
            p.assertion_public_key().as_deref(),
            Some(generated.as_str())
        );

        // Now remove assertion.key while nodes.json still holds the registered key -> fail closed.
        std::fs::remove_file(&key_path).unwrap();
        let err = p.ensure_primary_assertion_key().unwrap_err();
        assert!(err.contains("missing on disk"), "{err}");
        assert!(!key_path.exists(), "must not silently overwrite");
    }
}
