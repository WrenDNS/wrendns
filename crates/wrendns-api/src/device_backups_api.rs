// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1131 point 16, ADR-1135) — encrypted
//! configuration backups of external devices (UniFi first): sorted canonical JSON, secret-field
//! omission from diffs, ChaCha20-Poly1305 sealing under the node's stored-secrets key, admin-only
//! read/diff/snapshot routes, never open to agents, never restored.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};
use zeroize::Zeroizing;

use crate::Backend;
use crate::auth::routes::{principal, reason, remote};
use crate::auth::{Auth, Role};
use crate::problem::{Code, Problem};

/// BLAKE3 `derive_key` context for deriving the device-backup AEAD subkey from the node's
/// stored-secrets `NodeKey` (ADR-903 §3, ADR-1135 point 4).
pub const BACKUP_AEAD_CONTEXT: &str = "wrendns device config backup aead v1";

/// Maximum stored versions per `(router, device_key)` (T50.1 AC3, ADR-1135 point 4).
pub const MAX_VERSIONS_PER_DEVICE: usize = wrendns_store::state::MAX_DEVICE_BACKUP_VERSIONS;

/// AAD prefix version byte for encrypted device configuration backups.
const AAD_PREFIX: &[u8] = b"wrendns-device-backup\x01";

/// Maximum diff lines returned in a single response before truncating.
const MAX_DIFF_LINES: usize = 2_000;

/// Context lines kept around each changed line in a unified diff.
const DIFF_CONTEXT: usize = 3;

type Ctx = (Arc<dyn Backend>, Arc<Auth>);

/// REQ: DSC-001 (T50.1 AC1, ADR-1135 point 3) — exact/substring secret-field detector.
///
/// UniFi prefixes secret configuration keys with `x_` (`x_passphrase`, `x_ssh_password`,
/// `x_iapp_key`, `x_radius_secret`, `x_ipsec_pre_shared_key`, `x_wireguard_private_key`, etc.).
/// Any key starting with `x_` OR containing any of the secret tokens below (case-insensitive) is
/// treated as a secret field and omitted completely from diff output.
const SECRET_FIELD_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "private_key",
    "priv_key",
    "psk",
    "pre_shared_key",
    "shared_key",
    "api_key",
    "apikey",
    "auth_key",
    "token",
    "credential",
    "community",
    "cert_key",
    "tls_key",
    "wireguard_key",
    "openvpn_key",
    "radius_key",
    "ssh_key",
    "auth_pass",
    "priv_pass",
];

pub fn is_secret_field(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("x_") {
        return true;
    }
    SECRET_FIELD_TOKENS.iter().any(|tok| lower.contains(tok))
}

/// REQ: DSC-001 (T50.1 AC2, ADR-1135 point 2) — volatile runtime telemetry/counter fields that
/// change on every poll even when device configuration is unchanged. Stripped before sorting,
/// hashing, and storing so an unchanged configuration never produces a new version.
pub fn is_volatile_field(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "uptime"
            | "_uptime"
            | "last_seen"
            | "stat"
            | "rx_bytes"
            | "tx_bytes"
            | "rx_packets"
            | "tx_packets"
            | "rx_dropped"
            | "tx_dropped"
            | "rx_errors"
            | "tx_errors"
            | "rx_rate"
            | "tx_rate"
            | "num_sta"
            | "user-num_sta"
            | "guest-num_sta"
            | "sys_stats"
            | "system-stats"
            | "temperatures"
            | "general_temperature"
            | "fan_level"
            | "loadavg_1"
            | "loadavg_5"
            | "loadavg_15"
            | "mem_used"
            | "cpu"
            | "satisfaction"
            | "bytes"
            | "tx_retries"
            | "connect_request_ip"
            | "connect_request_port"
            | "inform_ip"
            | "inform_url"
            | "last_uplink"
            | "uplink_depth"
            | "downlink_table"
            | "lldp_table"
            | "port_table"
            | "vap_table"
            | "radio_table_stats"
            | "speedtest-status"
            | "next_interval"
            | "state"
    )
}

/// Deterministic sort key for elements inside UniFi JSON arrays (`_id`, `mac`, `key`, `name`, else
/// canonical serialized JSON).
fn array_item_sort_key(v: &Value) -> String {
    if let Some(obj) = v.as_object() {
        for field in ["_id", "mac", "key", "name", "id"] {
            if let Some(s) = obj.get(field).and_then(Value::as_str)
                && !s.is_empty()
            {
                return format!("0:{field}:{s}");
            }
        }
    }
    format!("1:{}", serde_json::to_string(v).unwrap_or_default())
}

/// REQ: DSC-001 (T50.1 AC2, ADR-1135 point 2) — strips volatile runtime fields, recursively sorts
/// every object's keys, and deterministically sorts arrays of objects.
pub fn canonicalize_unifi_config(raw: &Value) -> Value {
    match raw {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                if is_volatile_field(k) {
                    continue;
                }
                sorted.insert(k.clone(), canonicalize_unifi_config(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let mut canon: Vec<Value> = items.iter().map(canonicalize_unifi_config).collect();
            if canon.iter().all(Value::is_object) {
                canon.sort_by_cached_key(array_item_sort_key);
            }
            Value::Array(canon)
        }
        other => other.clone(),
    }
}

/// REQ: DSC-001 (T50.1 AC1, ADR-1135 point 3) — recursively removes every object key matching
/// [`is_secret_field`] so no secret field key or value can ever appear in a diff.
pub fn strip_secret_fields(canonical: &Value) -> Value {
    match canonical {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_secret_field(k) {
                    continue;
                }
                out.insert(k.clone(), strip_secret_fields(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_secret_fields).collect()),
        other => other.clone(),
    }
}

/// Computes a deterministic BLAKE3 digest of all secret fields stripped from `canonical`, so diffs
/// can report `secretsChanged: bool` without revealing any secret key or value.
pub fn secret_fields_digest(canonical: &Value) -> [u8; 32] {
    fn collect(v: &Value, prefix: &str, out: &mut BTreeMap<String, String>) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    if is_secret_field(k) {
                        out.insert(path, serde_json::to_string(val).unwrap_or_default());
                    } else {
                        collect(val, &path, out);
                    }
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    collect(item, &format!("{prefix}[{idx}]"), out);
                }
            }
            _ => {}
        }
    }
    let mut entries = BTreeMap::new();
    collect(canonical, "", &mut entries);
    let mut hasher = blake3::Hasher::new();
    for (k, v) in entries {
        hasher.update(k.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(v.as_bytes());
        hasher.update(&[0xffu8]);
    }
    *hasher.finalize().as_bytes()
}

/// Canonical pretty-printed JSON bytes + BLAKE3 content digest and secret-fields digest.
pub fn prepare_snapshot(raw: &Value) -> (Vec<u8>, [u8; 32], [u8; 32], u64) {
    let canonical = canonicalize_unifi_config(raw);
    let bytes = serde_json::to_vec_pretty(&canonical).unwrap_or_default();
    let content_hash = *blake3::hash(&bytes).as_bytes();
    let secrets_hash = secret_fields_digest(&canonical);
    let redacted = strip_secret_fields(&canonical);
    let redacted_bytes = serde_json::to_vec_pretty(&redacted)
        .map_or(0, |b| u64::try_from(b.len()).unwrap_or(u64::MAX));
    (bytes, content_hash, secrets_hash, redacted_bytes)
}

fn backup_aad(router: &str, device_key: &str, version: u64, content_hash: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        AAD_PREFIX.len() + router.len() + device_key.len() + 10 + content_hash.len(),
    );
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(router.as_bytes());
    aad.push(0);
    aad.extend_from_slice(device_key.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(content_hash);
    aad
}

/// REQ: OPS-014, DSC-001 (T50.1, ADR-1135 point 4) — seals plaintext snapshot bytes with
/// ChaCha20-Poly1305 under `subkey` and random 96-bit nonce, binding `(router, device_key,
/// version, content_hash)` as AAD. Returns `(nonce, ciphertext)`.
pub fn seal_backup(
    subkey: &[u8; 32],
    router: &str,
    device_key: &str,
    version: u64,
    content_hash: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut nonce_bytes = [0u8; aead::NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| "no randomness for device backup nonce".to_owned())?;
    let unbound = UnboundKey::new(&aead::CHACHA20_POLY1305, subkey)
        .map_err(|_| "invalid device backup key".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = backup_aad(router, device_key, version, content_hash);
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&aad_bytes),
        &mut buf,
    )
    .map_err(|_| "failed to encrypt device backup".to_owned())?;
    Ok((nonce_bytes.to_vec(), buf))
}

/// REQ: OPS-014, DSC-001 (T50.1, ADR-1135 point 4) — decrypts and verifies a sealed device backup.
pub fn open_backup(
    subkey: &[u8; 32],
    router: &str,
    device_key: &str,
    version: u64,
    content_hash: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let nonce_arr: [u8; aead::NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| "corrupt device backup nonce length".to_owned())?;
    let unbound = UnboundKey::new(&aead::CHACHA20_POLY1305, subkey)
        .map_err(|_| "invalid device backup key".to_owned())?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = backup_aad(router, device_key, version, content_hash);
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(&aad_bytes),
            &mut buf,
        )
        .map_err(|_| "device backup failed integrity check or key mismatch".to_owned())?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// One line in a redacted configuration backup diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupDiffLine {
    /// `context`, `add`, `remove`, or `hunk`.
    pub kind: String,
    /// Line text (never contains any secret field).
    pub text: String,
}

/// Summary of redacted diff computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedDiff {
    pub lines: Vec<DeviceBackupDiffLine>,
    pub added_lines: u32,
    pub removed_lines: u32,
    pub secrets_changed: bool,
    pub truncated: bool,
}

/// REQ: DSC-001 (T50.1 AC1, ADR-1135 point 3) — computes a context-trimmed unified line diff
/// between two canonical snapshots after completely stripping all secret fields from both inputs.
pub fn diff_redacted_json(from_canonical: &Value, to_canonical: &Value) -> ComputedDiff {
    let secrets_changed =
        secret_fields_digest(from_canonical) != secret_fields_digest(to_canonical);
    let from_redacted = strip_secret_fields(from_canonical);
    let to_redacted = strip_secret_fields(to_canonical);
    let a_str = serde_json::to_string_pretty(&from_redacted).unwrap_or_default();
    let b_str = serde_json::to_string_pretty(&to_redacted).unwrap_or_default();
    let a: Vec<&str> = a_str.lines().collect();
    let b: Vec<&str> = b_str.lines().collect();

    let ops = line_diff_ops(&a, &b);
    let mut added_lines = 0u32;
    let mut removed_lines = 0u32;
    for op in &ops {
        match op {
            DiffOp::Add(_) => added_lines = added_lines.saturating_add(1),
            DiffOp::Remove(_) => removed_lines = removed_lines.saturating_add(1),
            DiffOp::Same(_) => {}
        }
    }

    // Emit only changed regions with DIFF_CONTEXT lines of surrounding context.
    let mut keep = vec![false; ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, DiffOp::Same(_)) {
            let start = idx.saturating_sub(DIFF_CONTEXT);
            let end = (idx + DIFF_CONTEXT + 1).min(ops.len());
            for flag in &mut keep[start..end] {
                *flag = true;
            }
        }
    }

    let mut out = Vec::new();
    let mut truncated = false;
    let mut prev_kept = false;
    let mut any_emitted = false;
    for (idx, op) in ops.iter().enumerate() {
        if !keep[idx] {
            prev_kept = false;
            continue;
        }
        if !prev_kept && any_emitted {
            if out.len() >= MAX_DIFF_LINES {
                truncated = true;
                break;
            }
            out.push(DeviceBackupDiffLine {
                kind: "hunk".into(),
                text: "...".into(),
            });
        }
        if out.len() >= MAX_DIFF_LINES {
            truncated = true;
            break;
        }
        let line = match op {
            DiffOp::Same(s) => DeviceBackupDiffLine {
                kind: "context".into(),
                text: (*s).to_owned(),
            },
            DiffOp::Add(s) => DeviceBackupDiffLine {
                kind: "add".into(),
                text: (*s).to_owned(),
            },
            DiffOp::Remove(s) => DeviceBackupDiffLine {
                kind: "remove".into(),
                text: (*s).to_owned(),
            },
        };
        out.push(line);
        prev_kept = true;
        any_emitted = true;
    }

    ComputedDiff {
        lines: out,
        added_lines,
        removed_lines,
        secrets_changed,
        truncated,
    }
}

#[derive(Debug, Clone, Copy)]
enum DiffOp<'a> {
    Same(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

const MAX_LCS_CELLS: usize = 2_000_000;

/// Bounded LCS line diff (trims common prefix/suffix first; falls back to block replace on huge
/// unrelated diffs so memory stays strictly bounded).
fn line_diff_ops<'a>(left: &[&'a str], right: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0usize;
    while prefix < left.len() && prefix < right.len() && left[prefix] == right[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (left.len() - prefix)
        && suffix < (right.len() - prefix)
        && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut out = Vec::with_capacity(left.len().max(right.len()));
    for line in &left[..prefix] {
        out.push(DiffOp::Same(line));
    }
    let a_mid = &left[prefix..left.len() - suffix];
    let b_mid = &right[prefix..right.len() - suffix];
    if a_mid.is_empty() {
        for line in b_mid {
            out.push(DiffOp::Add(line));
        }
    } else if b_mid.is_empty() {
        for line in a_mid {
            out.push(DiffOp::Remove(line));
        }
    } else if a_mid.len().saturating_mul(b_mid.len()) <= MAX_LCS_CELLS {
        let rows = a_mid.len();
        let cols = b_mid.len();
        let stride = cols + 1;
        let mut dp = vec![0u32; (rows + 1) * stride];
        for row in (0..rows).rev() {
            for col in (0..cols).rev() {
                dp[row * stride + col] = if a_mid[row] == b_mid[col] {
                    dp[(row + 1) * stride + (col + 1)] + 1
                } else {
                    dp[(row + 1) * stride + col].max(dp[row * stride + (col + 1)])
                };
            }
        }
        let (mut row, mut col) = (0usize, 0usize);
        while row < rows && col < cols {
            if a_mid[row] == b_mid[col] {
                out.push(DiffOp::Same(a_mid[row]));
                row += 1;
                col += 1;
            } else if dp[(row + 1) * stride + col] >= dp[row * stride + (col + 1)] {
                out.push(DiffOp::Remove(a_mid[row]));
                row += 1;
            } else {
                out.push(DiffOp::Add(b_mid[col]));
                col += 1;
            }
        }
        while row < rows {
            out.push(DiffOp::Remove(a_mid[row]));
            row += 1;
        }
        while col < cols {
            out.push(DiffOp::Add(b_mid[col]));
            col += 1;
        }
    } else {
        for line in a_mid {
            out.push(DiffOp::Remove(line));
        }
        for line in b_mid {
            out.push(DiffOp::Add(line));
        }
    }
    for line in &left[left.len() - suffix..] {
        out.push(DiffOp::Same(line));
    }
    out
}

// -- API models & admin-only routes --------------------------------------------------------------

/// Metadata for one stored encrypted device configuration version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupVersionInfo {
    /// Device key (`"controller"` for the UniFi site settings, or normalized MAC).
    pub device_key: String,
    /// Human-readable device label.
    pub device_label: String,
    /// Monotonic version number for this `(router, deviceKey)`.
    pub version: u64,
    /// Unix timestamp (seconds) when the snapshot was stored.
    pub taken_at: u64,
    /// Approximate byte size of the redacted JSON snapshot.
    pub redacted_bytes: u64,
}

/// Summary of one device's backup history under a router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupDeviceSummary {
    pub device_key: String,
    pub device_label: String,
    pub version_count: u32,
    pub latest_version: u64,
    pub latest_taken_at: u64,
}

/// Response for `GET /api/v1/routers/{name}/config-backups`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupListResponse {
    pub router: String,
    pub config_backup_enabled: bool,
    pub secrets_locked: bool,
    pub max_versions: u32,
    #[serde(default)]
    pub devices: Vec<DeviceBackupDeviceSummary>,
    #[serde(default)]
    pub versions: Vec<DeviceBackupVersionInfo>,
}

/// Query parameters for `GET /api/v1/routers/{name}/config-backups/diff`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
#[into_params(parameter_in = Query)]
pub struct DeviceBackupDiffQuery {
    /// Device key (`"controller"` by default).
    pub device: Option<String>,
    /// Earlier version number.
    pub from: u64,
    /// Later version number.
    pub to: u64,
}

/// Response for `GET /api/v1/routers/{name}/config-backups/diff`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupDiffResponse {
    pub router: String,
    pub device_key: String,
    pub from_version: u64,
    pub to_version: u64,
    pub from_taken_at: u64,
    pub to_taken_at: u64,
    /// True if any omitted secret field changed between the two snapshots (values are never shown).
    pub secrets_changed: bool,
    pub added_lines: u32,
    pub removed_lines: u32,
    pub truncated: bool,
    #[serde(default)]
    pub lines: Vec<DeviceBackupDiffLine>,
}

/// Response for `POST /api/v1/routers/{name}/config-backups/snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupSnapshotResponse {
    pub router: String,
    /// Number of devices (including the controller) whose configuration changed and stored a new
    /// version.
    pub stored_count: u32,
    /// Number of devices checked whose configuration was unchanged (no new version stored).
    pub unchanged_count: u32,
    /// Latest controller version number after the snapshot, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_version: Option<u64>,
}

/// Response for `DELETE /api/v1/routers/{name}/config-backups`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceBackupDeleteResponse {
    pub router: String,
    pub deleted: u64,
}

fn no_store_json<T: Serialize>(body: T) -> Response {
    let mut resp = Json(body).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn require_human_admin(ext: &axum::http::Extensions) -> Result<crate::auth::Principal, Problem> {
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agent tokens cannot access device configuration backups",
        )
        .hint("Device configuration backups hold encrypted device secrets and are admin-only."));
    }
    if p.role != Role::Admin {
        return Err(Problem::new(
            Code::Forbidden,
            "only an administrator can read or snapshot device configuration backups",
        ));
    }
    Ok(p)
}

/// Admin-only routes for encrypted device configuration backups (never agents, never restored).
pub(crate) fn admin_routes(backend: Arc<dyn Backend>, auth: Arc<Auth>) -> Router {
    Router::new()
        .route(
            "/api/v1/routers/{name}/config-backups",
            get(list_router_config_backups).delete(delete_router_config_backups),
        )
        .route(
            "/api/v1/routers/{name}/config-backups/diff",
            get(diff_router_config_backups),
        )
        .route(
            "/api/v1/routers/{name}/config-backups/snapshot",
            post(snapshot_router_config_backup),
        )
        .with_state((backend, auth))
}

/// List stored encrypted configuration backup versions for a UniFi router.
///
/// DSC-001, API-901 (T50.1, T50.2; ADR-1131 point 16, ADR-1135). Admin only; never open to agent
/// tokens. Returns version metadata only (never decrypted secrets).
#[utoipa::path(
    get,
    path = "/api/v1/routers/{name}/config-backups",
    tag = "config",
    params(("name" = String, Path, description = "Configured UniFi router name.")),
    responses(
        (status = 200, body = DeviceBackupListResponse, description = "Backup versions for this router."),
        (status = 403, body = Problem, description = "Admin only; agents get `agent_not_allowed`."),
        (status = 404, body = Problem, description = "No router with that name."),
    )
)]
pub(crate) async fn list_router_config_backups(
    State((backend, _auth)): State<Ctx>,
    Path(name): Path<String>,
    ext: axum::http::Extensions,
) -> Response {
    if let Err(e) = require_human_admin(&ext) {
        return e.into_response();
    }
    match backend.list_device_backups(&name).await {
        Ok(list) => no_store_json(list),
        Err(e) => e.into_response(),
    }
}

/// Diff two stored configuration backup versions for a UniFi router/device (secret fields omitted).
///
/// DSC-001, API-901 (T50.1 AC1, T50.2; ADR-1135). Admin only; never open to agent tokens. Secret
/// fields are stripped completely before computing the diff; `secretsChanged` indicates whether
/// any omitted secret changed.
#[utoipa::path(
    get,
    path = "/api/v1/routers/{name}/config-backups/diff",
    tag = "config",
    params(
        ("name" = String, Path, description = "Configured UniFi router name."),
        DeviceBackupDiffQuery,
    ),
    responses(
        (status = 200, body = DeviceBackupDiffResponse, description = "Redacted unified diff between the two versions."),
        (status = 403, body = Problem, description = "Admin only; agents get `agent_not_allowed`."),
        (status = 404, body = Problem, description = "Router or backup version not found."),
        (status = 503, body = Problem, description = "Secrets store is locked."),
    )
)]
pub(crate) async fn diff_router_config_backups(
    State((backend, _auth)): State<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<DeviceBackupDiffQuery>,
    ext: axum::http::Extensions,
) -> Response {
    if let Err(e) = require_human_admin(&ext) {
        return e.into_response();
    }
    let device = q
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("controller");
    match backend
        .diff_device_backups(&name, device, q.from, q.to)
        .await
    {
        Ok(diff) => no_store_json(diff),
        Err(e) => e.into_response(),
    }
}

/// Take an on-demand read-only encrypted configuration snapshot of a UniFi router.
///
/// DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1135). Admin only; never open to agent tokens.
/// Unchanged configurations store no new version; at most 50 versions are kept per device.
/// Audited as `router.config_backup.snapshot`.
#[utoipa::path(
    post,
    path = "/api/v1/routers/{name}/config-backups/snapshot",
    tag = "config",
    params(("name" = String, Path, description = "Configured UniFi router name.")),
    responses(
        (status = 200, body = DeviceBackupSnapshotResponse, description = "Snapshot result."),
        (status = 403, body = Problem, description = "Admin only; agents get `agent_not_allowed`."),
        (status = 404, body = Problem, description = "Router not found."),
        (status = 422, body = Problem, description = "Router is not a UniFi router."),
        (status = 503, body = Problem, description = "Secrets store locked or UniFi controller unreachable."),
    )
)]
pub(crate) async fn snapshot_router_config_backup(
    State((backend, auth)): State<Ctx>,
    Path(name): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match require_human_admin(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    match backend.snapshot_device_backups(&name).await {
        Ok(res) => {
            auth.record(
                &actor,
                "router.config_backup.snapshot",
                &name,
                &serde_json::json!({
                    "storedCount": res.stored_count,
                    "unchangedCount": res.unchanged_count,
                    "controllerVersion": res.controller_version,
                }),
            );
            no_store_json(res)
        }
        Err(e) => e.into_response(),
    }
}

/// Delete all stored encrypted configuration backups for a router on this node.
///
/// DSC-001, API-901 (T50.1, ADR-1135). Admin only; never open to agent tokens. Audited as
/// `router.config_backup.delete`.
#[utoipa::path(
    delete,
    path = "/api/v1/routers/{name}/config-backups",
    tag = "config",
    params(("name" = String, Path, description = "Configured router name.")),
    responses(
        (status = 200, body = DeviceBackupDeleteResponse, description = "Deleted backup count."),
        (status = 403, body = Problem, description = "Admin only; agents get `agent_not_allowed`."),
    )
)]
pub(crate) async fn delete_router_config_backups(
    State((backend, auth)): State<Ctx>,
    Path(name): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match require_human_admin(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    match backend.delete_device_backups(&name).await {
        Ok(deleted) => {
            auth.record(
                &actor,
                "router.config_backup.delete",
                &name,
                &serde_json::json!({"deleted": deleted}),
            );
            no_store_json(DeviceBackupDeleteResponse {
                router: name,
                deleted,
            })
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// REQ: DSC-001 (T50.1 AC1, ADR-1135 point 3) — no secret field key or value ever appears in
    /// a diff, even when secret values change, while `secrets_changed` reports the change safely.
    #[test]
    fn dsc_001_t50_1_ac1_no_secret_field_shown_in_diff() {
        let v1 = canonicalize_unifi_config(&json!({
            "wlanconf": [{
                "_id": "w1",
                "name": "HomeWiFi",
                "vlan": 10,
                "x_passphrase": "super-secret-wifi-password-1",
                "x_iapp_key": "deadbeef1111",
                "radius_secret": "radius-secret-old"
            }],
            "setting": [{
                "key": "mgmt",
                "x_ssh_password": "ssh-password-old",
                "snmp_community": "private-comm-old",
                "wireguard_key": "wg-priv-old",
                "led_enabled": true
            }]
        }));
        let v2 = canonicalize_unifi_config(&json!({
            "wlanconf": [{
                "_id": "w1",
                "name": "HomeWiFi",
                "vlan": 20,
                "x_passphrase": "super-secret-wifi-password-2",
                "x_iapp_key": "deadbeef2222",
                "radius_secret": "radius-secret-new"
            }],
            "setting": [{
                "key": "mgmt",
                "x_ssh_password": "ssh-password-new",
                "snmp_community": "private-comm-new",
                "wireguard_key": "wg-priv-new",
                "led_enabled": true
            }]
        }));

        let diff = diff_redacted_json(&v1, &v2);
        assert!(
            diff.secrets_changed,
            "secret rotation should flag secrets_changed"
        );
        assert_eq!(diff.added_lines, 1);
        assert_eq!(diff.removed_lines, 1);
        let rendered: String = diff
            .lines
            .iter()
            .map(|l| l.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(rendered.contains("\"vlan\": 10"), "{rendered}");
        assert!(rendered.contains("\"vlan\": 20"), "{rendered}");
        for (idx, forbidden) in [
            "x_passphrase",
            "x_iapp_key",
            "radius_secret",
            "x_ssh_password",
            "snmp_community",
            "wireguard_key",
            "super-secret-wifi-password",
            "deadbeef",
            "radius-secret",
            "ssh-password",
            "private-comm",
            "wg-priv",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !rendered.contains(forbidden),
                "redacted fixture entry #{idx} leaked into diff"
            );
        }

        // Changing ONLY non-secret fields keeps `secrets_changed == false`.
        let mut v3 = v1.clone();
        v3["wlanconf"][0]["vlan"] = json!(30);
        let diff_no_secret = diff_redacted_json(&v1, &v3);
        assert!(!diff_no_secret.secrets_changed);
        assert_eq!(diff_no_secret.added_lines, 1);
    }

    /// REQ: DSC-001 (T50.1 AC2, ADR-1135 point 2) — key order, array order, and volatile runtime
    /// fields produce identical canonical hashes so an unchanged config stores no new version.
    #[test]
    fn dsc_001_t50_1_ac2_canonical_sorting_and_volatile_stripping_are_stable() {
        let a = json!({
            "networkconf": [
                {"_id": "n2", "name": "IoT", "vlan": 20, "uptime": 100},
                {"_id": "n1", "name": "LAN", "vlan": 1, "last_seen": 1_700_000_001}
            ],
            "device": {
                "mac": "aa:bb:cc:dd:ee:01",
                "rx_bytes": 12345,
                "temperatures": [{"name": "CPU", "value": 52}],
                "config_network": {"type": "static", "ip": "192.0.2.1"}
            }
        });
        let b = json!({
            "device": {
                "config_network": {"ip": "192.0.2.1", "type": "static"},
                "mac": "aa:bb:cc:dd:ee:01",
                "rx_bytes": 99_999_999,
                "temperatures": [{"name": "CPU", "value": 64}]
            },
            "networkconf": [
                {"vlan": 1, "_id": "n1", "name": "LAN", "last_seen": 1_700_009_999},
                {"vlan": 20, "name": "IoT", "_id": "n2", "uptime": 99999}
            ]
        });
        let (bytes_a, hash_a, sec_a, _) = prepare_snapshot(&a);
        let (bytes_b, hash_b, sec_b, _) = prepare_snapshot(&b);
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(hash_a, hash_b);
        assert_eq!(sec_a, sec_b);
    }

    /// REQ: OPS-014, DSC-001 (T50.1, ADR-1135 point 4) — ChaCha20-Poly1305 seal/open round-trips
    /// cleanly and rejects tampered ciphertext or mismatched AAD metadata.
    #[test]
    fn ops_014_t50_1_seal_and_open_verify_aad_and_tamper() {
        let subkey = blake3::derive_key(BACKUP_AEAD_CONTEXT, &[42u8; 32]);
        let payload = br#"{"wlanconf":[{"x_passphrase":"secret"}]}"#;
        let hash = *blake3::hash(payload).as_bytes();
        let (nonce, ct) = seal_backup(&subkey, "udm", "controller", 1, &hash, payload).unwrap();
        assert_ne!(ct.as_slice(), payload);

        let opened = open_backup(&subkey, "udm", "controller", 1, &hash, &nonce, &ct).unwrap();
        assert_eq!(opened.as_slice(), payload);

        // Wrong router / version / key / tampered ciphertext must fail.
        assert!(open_backup(&subkey, "other", "controller", 1, &hash, &nonce, &ct).is_err());
        assert!(open_backup(&subkey, "udm", "controller", 2, &hash, &nonce, &ct).is_err());
        let wrong_key = blake3::derive_key(BACKUP_AEAD_CONTEXT, &[99u8; 32]);
        assert!(open_backup(&wrong_key, "udm", "controller", 1, &hash, &nonce, &ct).is_err());
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xff;
        assert!(open_backup(&subkey, "udm", "controller", 1, &hash, &nonce, &bad_ct).is_err());
    }
}
