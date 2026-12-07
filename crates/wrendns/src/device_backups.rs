// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1131 point 16, ADR-1135) — encrypted
//! read-only UniFi configuration backups: fetches site settings and adopted hardware config
//! slices over the router's existing TLS/auth config, canonicalizes sorted JSON, encrypts at rest
//! with the node's stored-secrets `NodeKey` (`BACKUP_AEAD_CONTEXT`), deduplicates unchanged
//! snapshots (AC2), caps strictly at 50 versions per device (AC3), and produces secret-omitted
//! diffs (AC1). Never restores and never writes to any device.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value};
use tracing::{debug, warn};
use wrendns_api::device_backups_api::{
    BACKUP_AEAD_CONTEXT, DeviceBackupDeviceSummary, DeviceBackupDiffResponse,
    DeviceBackupListResponse, DeviceBackupSnapshotResponse, DeviceBackupVersionInfo,
    MAX_VERSIONS_PER_DEVICE, diff_redacted_json, open_backup, prepare_snapshot, seal_backup,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{RouterConfig, RouterKind};
use wrendns_store::state::{DeviceBackupMeta, DeviceBackupRow, State};

use crate::http::Sources;
use crate::routers::{UnifiSession, call_capped, http_client, mac_key, unifi_connect};
use crate::secrets::Keys;

/// Maximum bytes accepted per UniFi configuration endpoint response (4 MiB, same cap as ADR-912).
const MAX_BACKUP_ANSWER: u64 = 4 << 20;

/// Read-only UniFi controller configuration endpoints captured in a controller snapshot.
const UNIFI_CONFIG_ENDPOINTS: &[(&str, &str)] = &[
    ("setting", "rest/setting"),
    ("networkconf", "rest/networkconf"),
    ("wlanconf", "rest/wlanconf"),
    ("firewallrule", "rest/firewallrule"),
    ("firewallgroup", "rest/firewallgroup"),
    ("portconf", "rest/portconf"),
    ("routing", "rest/routing"),
    ("portforward", "rest/portforward"),
];

/// Static configuration keys retained from each UniFi `stat/device` row (volatile telemetry,
/// counters, uptime, and client stats are omitted).
const DEVICE_CONFIG_KEYS: &[&str] = &[
    "mac",
    "name",
    "model",
    "type",
    "version",
    "adopted",
    "config_network",
    "port_overrides",
    "radio_table",
    "vlan",
    "led_override",
    "led_override_color",
    "led_override_color_brightness",
    "mgmt_network_id",
    "stp_priority",
    "stp_version",
    "jumboframe_enabled",
    "flowctrl_enabled",
    "snmp_contact",
    "snmp_location",
];

fn state_of(src: &Sources) -> Result<Arc<State>, Problem> {
    src.auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state store is not ready yet"))
}

fn router_config(src: &Sources, name: &str) -> Result<RouterConfig, Problem> {
    let cfg = src.config.load();
    cfg.router
        .iter()
        .find(|r| r.name.as_str() == name)
        .cloned()
        .ok_or_else(|| Problem::not_found(format!("no router named `{name}`")))
}

fn secrets_keys(src: &Sources) -> Result<Arc<Keys>, Problem> {
    src.secrets.keys().map_err(|why| {
        Problem::new(
            Code::SecretsLocked,
            format!("stored secrets are locked, so encrypted device backups cannot be read or written: {why}"),
        )
        .hint("Unlock or configure the node's secrets key (docs/secrets.md).")
    })
}

/// Extracts `(device_key, device_label, config_slice)` pairs from UniFi `stat/device` rows.
pub(crate) fn extract_unifi_device_configs(v: &Value) -> Vec<(String, String, Value)> {
    let Some(rows) = v.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let Some(raw_mac) = obj.get("mac").and_then(Value::as_str) else {
            continue;
        };
        let mac = mac_key(raw_mac);
        if mac.is_empty() {
            continue;
        }
        let label = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || {
                    let model = obj
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("UniFi device");
                    format!("{model} ({mac})")
                },
                |n| format!("{n} ({mac})"),
            );
        let mut slice = Map::new();
        for &k in DEVICE_CONFIG_KEYS {
            if let Some(val) = obj.get(k) {
                slice.insert(k.to_owned(), val.clone());
            }
        }
        out.push((mac, label, Value::Object(slice)));
    }
    out
}

/// Fetches controller settings and adopted hardware configs from `session` (strictly read-only
/// `GET` requests).
async fn fetch_unifi_snapshots(
    client: &wrendns_filter::fetch::Client,
    session: &UnifiSession,
) -> Result<Vec<(String, String, Value)>, String> {
    let api = format!("{}/api/s/{}", session.root, session.site);
    let mut controller = Map::new();
    let mut succeeded = 0usize;
    let mut last_err = String::new();
    for &(key, path) in UNIFI_CONFIG_ENDPOINTS {
        let url = format!("{api}/{path}");
        let req = session.auth.get(&url)?;
        match call_capped(client, req, MAX_BACKUP_ANSWER).await {
            Ok((status, _, body)) if status.is_success() => {
                let data = body.get("data").cloned().unwrap_or(Value::Null);
                controller.insert(key.to_owned(), data);
                succeeded += 1;
            }
            Ok((status, _, _)) => {
                last_err = format!("{path}: HTTP {status}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    if succeeded == 0 {
        return Err(if last_err.is_empty() {
            "UniFi controller returned no configuration data".to_owned()
        } else {
            last_err
        });
    }

    let mut snaps = vec![(
        "controller".to_owned(),
        format!("Controller ({})", session.site),
        Value::Object(controller),
    )];

    // Optional per-device config slices from `stat/device`.
    let dev_url = format!("{api}/stat/device");
    if let Ok(req) = session.auth.get(&dev_url)
        && let Ok((status, _, body)) = call_capped(client, req, MAX_BACKUP_ANSWER).await
        && status.is_success()
    {
        snaps.extend(extract_unifi_device_configs(&body));
    }

    Ok(snaps)
}

/// Encrypts and stores one snapshot if its canonical content hash differs from the latest stored
/// version for `(router, device_key)`. Returns `Ok(Some(version))` when stored, `Ok(None)` when
/// unchanged.
pub(crate) fn store_snapshot(
    state: &State,
    keys: &Keys,
    router: &str,
    device_key: &str,
    device_label: &str,
    raw: &Value,
    taken_at: u64,
) -> Result<Option<u64>, Problem> {
    let (plain, content_hash, secrets_hash, redacted_bytes) = prepare_snapshot(raw);
    let head = state
        .latest_device_backup_head(router, device_key)
        .map_err(|e| Problem::internal(format!("reading latest device backup: {e}")))?;
    if let Some((_, ref latest_hash)) = head
        && latest_hash.as_slice() == content_hash.as_slice()
    {
        return Ok(None);
    }
    let next_version = head.map_or(1, |(v, _)| v.saturating_add(1));
    let subkey = keys.current.subkey(BACKUP_AEAD_CONTEXT);
    let (nonce, ciphertext) = seal_backup(
        &subkey,
        router,
        device_key,
        next_version,
        &content_hash,
        &plain,
    )
    .map_err(Problem::internal)?;
    let row = DeviceBackupRow {
        meta: DeviceBackupMeta {
            router: router.to_owned(),
            device_key: device_key.to_owned(),
            device_label: device_label.to_owned(),
            version: next_version,
            taken_at,
            content_hash: content_hash.to_vec(),
            secrets_hash: secrets_hash.to_vec(),
            redacted_bytes,
            key_id: keys.current.key_id().to_vec(),
        },
        nonce,
        ciphertext,
    };
    let stored = state
        .insert_device_backup(&row, MAX_VERSIONS_PER_DEVICE)
        .map_err(|e| Problem::internal(format!("storing device backup: {e}")))?;
    Ok(stored.then_some(next_version))
}

fn decrypt_row(keys: &Keys, row: &DeviceBackupRow) -> Result<Value, Problem> {
    let try_key = |k: &crate::secrets::NodeKey| {
        let subkey = k.subkey(BACKUP_AEAD_CONTEXT);
        open_backup(
            &subkey,
            &row.meta.router,
            &row.meta.device_key,
            row.meta.version,
            &row.meta.content_hash,
            &row.nonce,
            &row.ciphertext,
        )
    };
    let plain = match try_key(&keys.current) {
        Ok(p) => p,
        Err(first_err) => {
            if let Some(prev) = &keys.previous {
                try_key(prev).map_err(|_| {
                    Problem::new(
                        Code::SecretsLocked,
                        format!(
                            "stored device backup v{} could not be decrypted: {first_err}",
                            row.meta.version
                        ),
                    )
                })?
            } else {
                return Err(Problem::new(
                    Code::SecretsLocked,
                    format!(
                        "stored device backup v{} could not be decrypted: {first_err}",
                        row.meta.version
                    ),
                ));
            }
        }
    };
    serde_json::from_slice(&plain)
        .map_err(|e| Problem::internal(format!("corrupt device backup JSON: {e}")))
}

/// REQ: DSC-001, API-901 (T50.1, T50.2; ADR-1135) — list backup versions for `router`.
pub(crate) fn list(src: &Sources, router: &str) -> Result<DeviceBackupListResponse, Problem> {
    let rc = router_config(src, router)?;
    let state = state_of(src)?;
    let secrets_locked = src.secrets.keys().is_err();
    let rows = state
        .list_device_backups(router, None)
        .map_err(|e| Problem::internal(format!("listing device backups: {e}")))?;
    let mut by_device: BTreeMap<String, DeviceBackupDeviceSummary> = BTreeMap::new();
    let mut versions = Vec::with_capacity(rows.len());
    for m in rows {
        let entry =
            by_device
                .entry(m.device_key.clone())
                .or_insert_with(|| DeviceBackupDeviceSummary {
                    device_key: m.device_key.clone(),
                    device_label: m.device_label.clone(),
                    version_count: 0,
                    latest_version: m.version,
                    latest_taken_at: m.taken_at,
                });
        entry.version_count = entry.version_count.saturating_add(1);
        if m.version >= entry.latest_version {
            entry.latest_version = m.version;
            entry.latest_taken_at = m.taken_at;
            entry.device_label.clone_from(&m.device_label);
        }
        versions.push(DeviceBackupVersionInfo {
            device_key: m.device_key,
            device_label: m.device_label,
            version: m.version,
            taken_at: m.taken_at,
            redacted_bytes: m.redacted_bytes,
        });
    }
    Ok(DeviceBackupListResponse {
        router: router.to_owned(),
        config_backup_enabled: rc.config_backup,
        secrets_locked,
        max_versions: u32::try_from(MAX_VERSIONS_PER_DEVICE).unwrap_or(50),
        devices: by_device.into_values().collect(),
        versions,
    })
}

/// REQ: DSC-001, API-901 (T50.1 AC1, T50.2; ADR-1135) — decrypts `from` and `to`, omits every
/// secret field, and returns the unified diff.
pub(crate) fn diff(
    src: &Sources,
    router: &str,
    device_key: &str,
    from: u64,
    to: u64,
) -> Result<DeviceBackupDiffResponse, Problem> {
    let _ = router_config(src, router)?;
    let state = state_of(src)?;
    let keys = secrets_keys(src)?;
    let row_from = state
        .get_device_backup(router, device_key, from)
        .map_err(|e| Problem::internal(format!("reading device backup v{from}: {e}")))?
        .ok_or_else(|| {
            Problem::not_found(format!(
                "no backup version {from} for `{router}` / `{device_key}`"
            ))
        })?;
    let row_to = state
        .get_device_backup(router, device_key, to)
        .map_err(|e| Problem::internal(format!("reading device backup v{to}: {e}")))?
        .ok_or_else(|| {
            Problem::not_found(format!(
                "no backup version {to} for `{router}` / `{device_key}`"
            ))
        })?;
    let val_from = decrypt_row(&keys, &row_from)?;
    let val_to = decrypt_row(&keys, &row_to)?;
    let computed = diff_redacted_json(&val_from, &val_to);
    Ok(DeviceBackupDiffResponse {
        router: router.to_owned(),
        device_key: device_key.to_owned(),
        from_version: from,
        to_version: to,
        from_taken_at: row_from.meta.taken_at,
        to_taken_at: row_to.meta.taken_at,
        secrets_changed: computed.secrets_changed,
        added_lines: computed.added_lines,
        removed_lines: computed.removed_lines,
        truncated: computed.truncated,
        lines: computed.lines,
    })
}

/// REQ: DSC-001, OPS-014 (T50.1, T50.2; ADR-1135) — on-demand admin snapshot of a UniFi router.
pub(crate) async fn snapshot_router(
    src: Arc<Sources>,
    router: String,
) -> Result<DeviceBackupSnapshotResponse, Problem> {
    let rc = router_config(&src, &router)?;
    if rc.kind != RouterKind::Unifi {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!(
                "router `{router}` is not a UniFi router; configuration backups support UniFi only"
            ),
        ));
    }
    let state = state_of(&src)?;
    let keys = secrets_keys(&src)?;
    let resolver: Arc<dyn wrendns_filter::fetch::Resolve> = crate::node_resolver::shared();
    let client = http_client(&rc, &resolver)
        .map_err(|e| Problem::unavailable(format!("building HTTP client for `{router}`: {e}")))?;
    let session = unifi_connect(&client, &rc, &src.secrets)
        .await
        .map_err(|e| Problem::unavailable(format!("connecting to UniFi `{router}`: {e}")))?;
    let snaps = fetch_unifi_snapshots(&client, &session)
        .await
        .map_err(|e| {
            Problem::unavailable(format!("reading UniFi `{router}` configuration: {e}"))
        })?;
    let now = crate::pipeline::unix_now();
    let router_name = router.clone();
    tokio::task::spawn_blocking(move || {
        let mut stored_count = 0u32;
        let mut unchanged_count = 0u32;
        let mut controller_version = None;
        for (dk, label, raw) in snaps {
            if let Some(v) = store_snapshot(&state, &keys, &router_name, &dk, &label, &raw, now)? {
                stored_count = stored_count.saturating_add(1);
                if dk == "controller" {
                    controller_version = Some(v);
                }
            } else {
                unchanged_count = unchanged_count.saturating_add(1);
                if dk == "controller" {
                    controller_version = state
                        .latest_device_backup_head(&router_name, "controller")
                        .ok()
                        .flatten()
                        .map(|(v, _)| v);
                }
            }
        }
        Ok(DeviceBackupSnapshotResponse {
            router: router_name,
            stored_count,
            unchanged_count,
            controller_version,
        })
    })
    .await
    .map_err(|e| Problem::internal(format!("device backup task failed: {e}")))?
}

/// Deletes all stored backups for `router`.
pub(crate) fn delete_for_router(src: &Sources, router: &str) -> Result<u64, Problem> {
    let state = state_of(src)?;
    let n = state
        .delete_device_backups(router)
        .map_err(|e| Problem::internal(format!("deleting device backups: {e}")))?;
    Ok(u64::try_from(n).unwrap_or(u64::MAX))
}

/// Automatic background snapshot run after a successful UniFi poll when `router.config_backup` is
/// `true`. Never blocks DNS or router polling; logs and skips cleanly if secrets are locked.
pub(crate) async fn auto_snapshot(
    src: Arc<Sources>,
    rc: RouterConfig,
    session: UnifiSession,
    resolver: Arc<dyn wrendns_filter::fetch::Resolve>,
) {
    let Ok(state) = state_of(&src) else {
        return;
    };
    let Ok(keys) = src.secrets.keys() else {
        debug!(router = %rc.name, "skipping automatic UniFi config backup: secrets store locked");
        return;
    };
    let Ok(client) = http_client(&rc, &resolver) else {
        return;
    };
    let snaps = match fetch_unifi_snapshots(&client, &session).await {
        Ok(s) => s,
        Err(e) => {
            warn!(router = %rc.name, error = %e, "automatic UniFi config backup read failed");
            return;
        }
    };
    let now = crate::pipeline::unix_now();
    let name = rc.name.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        let mut stored = 0u32;
        for (dk, label, raw) in snaps {
            match store_snapshot(&state, &keys, &name, &dk, &label, &raw, now) {
                Ok(Some(_)) => stored = stored.saturating_add(1),
                Ok(None) => {}
                Err(e) => {
                    warn!(router = %name, device = %dk, error = %e.detail, "storing UniFi config backup failed");
                }
            }
        }
        if stored > 0 {
            debug!(router = %name, stored, "stored updated UniFi configuration snapshot(s)");
        }
    })
    .await;
}
