// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923, FLT-006, DNS-901 (T36.8a, ADR-1177) - the API's calls on device keys, on the node that takes
//! the writes: the upgrade gate, the plan of a dry run, the write, and the reload that puts it in
//! force. Who may call is checked by `wrendns_api::device_keys_api::check`.

use std::sync::Arc;

use wrendns_api::device_keys_api::{
    DeviceKeyAction, DeviceKeyChange, DeviceKeyInfo, DeviceKeyOp, DeviceKeyTransport, DeviceKeys,
    no_device, no_key,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_config::device_key::{DeviceKey, KeySecret, MAX_KEYS, MAX_KEYS_PER_DEVICE};
use wrendns_store::state::State;

use crate::device_keys::{self, KeyError, KeyInfo, Made, Transport};
use crate::http::Sources;

const fn transport(t: DeviceKeyTransport) -> Transport {
    match t {
        DeviceKeyTransport::Dot => Transport::Dot,
        DeviceKeyTransport::Doh => Transport::Doh,
    }
}

fn shown(k: &KeyInfo) -> DeviceKeyInfo {
    DeviceKeyInfo {
        key_id: k.key_id.clone(),
        transport: match k.transport {
            Transport::Dot => DeviceKeyTransport::Dot,
            Transport::Doh => DeviceKeyTransport::Doh,
        },
        created: k.created,
        until: (k.until != 0).then_some(k.until),
        revoked_in_cloud: false,
    }
}

/// REQ: CLD-923 (spec/14 §6.6) - the keys that the cloud left out of the last set because they were
/// revoked once, as every full member has them in its copy of the cloud state.
fn revoked_in_cloud(src: &Sources) -> Vec<String> {
    src.cluster
        .as_deref()
        .and_then(|c| crate::cloud::sync::identity_of(src, c).ok())
        .filter(crate::cloud::identity::Identity::has_binding)
        .and_then(|id| id.load_binding().ok().flatten())
        .and_then(|b| b.state.device_keys)
        .map(|k| k.revoked_in_cloud)
        .unwrap_or_default()
}

fn problem(e: KeyError, id: &str) -> Problem {
    let conflict = |why: String, hint: &str| Problem::new(Code::Conflict, why).hint(hint);
    match e {
        KeyError::NoDevice => no_device(id),
        KeyError::NoKey => no_key(),
        KeyError::DeviceFull => conflict(
            format!("the device has {MAX_KEYS_PER_DEVICE} keys, the most a device may have"),
            "Revoke one that is no longer used, or rotate one with a grace of 0.",
        ),
        KeyError::ClusterFull => conflict(
            format!("the cluster has {MAX_KEYS} device keys, the most it may have"),
            "Revoke keys that are no longer used.",
        ),
        KeyError::Rotated => conflict(
            "the key was rotated already and ends when its grace is over".to_owned(),
            "Rotate the new key, or revoke this one.",
        ),
        KeyError::Random => Problem::internal("the system gave no random bytes for a key"),
        KeyError::Store(e) => Problem::internal(e.to_string()),
    }
}

/// The device's name, when `cfg` has the registry ID.
fn name_of<'a>(cfg: &'a Config, id: &str) -> Option<&'a str> {
    cfg.client
        .iter()
        .find(|c| c.id.as_ref().is_some_and(|x| x.as_str() == id))
        .map(|c| c.name.as_str())
}

/// REQ: CLD-923 - the keys of `id` in the configuration in force on this node.
pub(crate) fn keys(src: &Sources, id: &str) -> Result<DeviceKeys, Problem> {
    let cfg = src.config.load();
    if name_of(&cfg, id).is_none() {
        return Err(no_device(id));
    }
    let now = wrendns_verdict::unix_now();
    let in_cloud = revoked_in_cloud(src);
    let hex = |k: &DeviceKey| format!("{:032x}", u128::from_be_bytes(k.key_id));
    let of = |k: &DeviceKey| DeviceKeyInfo {
        revoked_in_cloud: in_cloud.contains(&hex(k)),
        key_id: hex(k),
        transport: match k.secret {
            KeySecret::Label(_) => DeviceKeyTransport::Dot,
            KeySecret::DohSha256(_) => DeviceKeyTransport::Doh,
        },
        created: k.created,
        until: (k.until != 0).then_some(k.until),
    };
    let mut keys: Vec<DeviceKeyInfo> = cfg
        .device_key
        .iter()
        .filter(|k| &*k.device == id && (k.until == 0 || now < k.until))
        .map(of)
        .collect();
    keys.sort_by(|a, b| (a.created, &a.key_id).cmp(&(b.created, &b.key_id)));
    Ok(DeviceKeys {
        id: id.to_owned(),
        keys,
        max: u32::try_from(MAX_KEYS_PER_DEVICE).unwrap_or(u32::MAX),
    })
}

const fn what(t: Transport) -> &'static str {
    match t {
        Transport::Dot => "DoT label",
        Transport::Doh => "DoH key",
    }
}

/// What `op` does, in one sentence.
fn summary(op: &DeviceKeyOp, name: &str, t: Transport) -> String {
    let what = what(t);
    match &op.action {
        DeviceKeyAction::Create { .. } => {
            format!("A new {what} for {name}. Its value is shown once.")
        }
        DeviceKeyAction::Rotate { grace_secs: 0, .. } => format!(
            "A new {what} for {name}. Its value is shown once, and the old one ends at once."
        ),
        DeviceKeyAction::Rotate { grace_secs, .. } => format!(
            "A new {what} for {name}. Its value is shown once, and the old one works for {grace_secs} seconds more."
        ),
        DeviceKeyAction::Revoke { .. } => {
            format!("The {what} of {name} is refused from now on.")
        }
    }
}

/// The write itself, on `state`.
fn apply(
    state: &State,
    cfg: &Config,
    op: &DeviceKeyOp,
    now: u64,
) -> Result<DeviceKeyChange, Problem> {
    let name = name_of(cfg, &op.id).ok_or_else(|| no_device(&op.id))?;
    let held = device_keys::list(state, now).map_err(|e| problem(e, &op.id))?;
    // The key must be one of the device that the path names.
    let t = match &op.action {
        DeviceKeyAction::Create { transport: t } => transport(*t),
        DeviceKeyAction::Rotate { key_id, .. } | DeviceKeyAction::Revoke { key_id } => held
            .iter()
            .find(|k| k.key_id == *key_id && k.device == op.id)
            .map(|k| k.transport)
            .ok_or_else(no_key)?,
    };
    let mut change = DeviceKeyChange {
        id: op.id.clone(),
        applied: false,
        summary: summary(op, name, t),
        config_version: None,
        key: None,
        value: None,
    };
    if op.dry_run {
        // A plan that the call would refuse is refused.
        match &op.action {
            DeviceKeyAction::Create { .. } => device_keys::may_create(state, cfg, &op.id, now),
            DeviceKeyAction::Rotate { key_id, grace_secs } => {
                device_keys::may_rotate(state, cfg, key_id, *grace_secs, now)
            }
            DeviceKeyAction::Revoke { .. } => Ok(()),
        }
        .map_err(|e| problem(e, &op.id))?;
        return Ok(change);
    }
    let made = |m: Made, change: &mut DeviceKeyChange| {
        change.config_version = Some(m.version);
        change.key = Some(shown(&m.info));
        change.value = Some(m.value);
    };
    match &op.action {
        DeviceKeyAction::Create { .. } => {
            let m = device_keys::create(state, cfg, &op.id, t, now, &op.by);
            made(m.map_err(|e| problem(e, &op.id))?, &mut change);
        }
        DeviceKeyAction::Rotate { key_id, grace_secs } => {
            let m = device_keys::rotate(state, cfg, key_id, *grace_secs, now, &op.by);
            made(m.map_err(|e| problem(e, &op.id))?, &mut change);
        }
        DeviceKeyAction::Revoke { key_id } => {
            let (k, version) =
                device_keys::revoke(state, key_id, now, &op.by).map_err(|e| problem(e, &op.id))?;
            change.config_version = Some(version);
            change.key = Some(shown(&k));
        }
    }
    change.applied = true;
    Ok(change)
}

/// REQ: CLD-923 - runs one call on this node (the primary, or a standalone node).
pub(crate) async fn run(src: &Arc<Sources>, op: DeviceKeyOp) -> Result<DeviceKeyChange, Problem> {
    // REQ: CLU-010 - a member whose build does not know device keys would refuse a new key, so it
    // waits for every member. A revocation takes power away and never waits.
    if !matches!(op.action, DeviceKeyAction::Revoke { .. }) {
        crate::upgrade_gate::enforce(
            src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::DeviceKeys,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then repeat this. DNS is unaffected.")
        })?;
    }
    // One write at a time, as for the devices: the registry a key is judged against is the one in
    // force when it is stored.
    let one_at_a_time = src.config_writes.lock().await;
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
    let cfg = src.config.load_full();
    let change =
        tokio::task::spawn_blocking(move || apply(&state, &cfg, &op, wrendns_verdict::unix_now()))
            .await
            .map_err(|e| Problem::internal(format!("request worker failed: {e}")))??;
    if change.applied {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ok = src.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false);
        drop(one_at_a_time);
        if !ok {
            return Err(Problem::internal(
                "the change was saved but the configuration couldn't be applied; the server log says why",
            ));
        }
    }
    Ok(change)
}
