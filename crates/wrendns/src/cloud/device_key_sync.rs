// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923 (T36.8a; spec/14 §6.6; ADR-1177) — what the primary tells the broker about the device
//! keys, so that the broker passes a known DoT label to home and refuses the others.
//!
//! The node always sends its **whole** set, and before it every key that it has revoked. So a frame
//! that was lost needs no memory of its own, and a label of another key never stands in the way
//! (`label` cannot be the answer to a whole set). Both frames go by one counter in the cluster's
//! cloud state: a change takes two numbers, the revocation's and then the set's. The upper half of
//! that counter is the primary's epoch, so a new primary is above every earlier one, also when the
//! last push of the cloud state never reached it.
//!
//! **What leaves the node:** key IDs and DoT labels. While sync is off, nothing about a DoH key, and
//! never a DoH key, its hash, a device's name or an address.

use std::sync::Arc;

use wrendns_api::auth::Actor;
use wrendns_cluster::net::Cluster;
use wrendns_tunnel::cloud::{
    DeviceKeyEntry, DeviceKeyRegistered, DeviceKeyResult, DeviceKeyRevoked,
};

use super::binding::{CloudState, KeySetState};
use super::identity::Fingerprint;
use super::sync::{self, CommitMeta};
use crate::device_keys::Told;
use crate::http::Sources;

/// `DeviceKeyResult.result`: the set, or the revocation, is recorded.
pub(crate) const RECORDED: &str = "keys_recorded";
/// The cloud holds a newer set: this cluster was restored from a backup, for example.
pub(crate) const STALE: &str = "keys_stale";
/// `DeviceKeyResult.reason`: the generation is more than a day ahead of the cloud's clock.
const GENERATION_AHEAD: &str = "generation_ahead";
/// `DeviceKeyResult.reason`: the cloud takes no more keys of this cluster.
const KEY_LIMIT: &str = "key_limit";

/// The two frames for the state of now, without their request IDs.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Frames {
    /// `None` when no key was ever revoked.
    pub(crate) revoked: Option<DeviceKeyRevoked>,
    pub(crate) set: DeviceKeyRegistered,
}

/// A fingerprint of what is told, in one order whatever the store's.
fn digest(t: &Told) -> String {
    let mut b = Vec::new();
    for (id, label) in &t.labels {
        b.extend_from_slice(id);
        b.extend_from_slice(label.as_bytes());
    }
    b.push(0);
    for id in &t.revoked {
        b.extend_from_slice(id);
    }
    Fingerprint::of_spki(&b).to_hex()
}

/// The first set's number of the primary at `epoch`. Each primary has 2^31 changes to itself.
fn floor(epoch: u64) -> u64 {
    (epoch.min(u64::from(u32::MAX)) << 32) + 2
}

/// The state to store before `t` goes out, or `None` when the stored one is of `t` and of this
/// primary already (and when there never was a key: a cluster without keys tells nothing).
fn next(cur: Option<&KeySetState>, t: &Told, epoch: u64, now: u64) -> Option<KeySetState> {
    let digest = digest(t);
    let Some(cur) = cur else {
        let none = t.labels.is_empty() && t.revoked.is_empty();
        return (!none).then(|| KeySetState {
            generation: now.max(1),
            seq: floor(epoch),
            digest,
            ..KeySetState::default()
        });
    };
    // A generation from a clock that was wrong is made anew once the clock is right (§6.4).
    let anew = now.max(cur.held_generation.saturating_add(1));
    let ahead = cur.reason.as_deref() == Some(GENERATION_AHEAD) && anew < cur.generation;
    if cur.digest == digest && !ahead && cur.seq >= floor(epoch) {
        return None;
    }
    let live = |id: &String| {
        t.labels
            .iter()
            .any(|(k, _)| super::runtime::hex_bytes(k) == *id)
    };
    Some(KeySetState {
        generation: if ahead { anew } else { cur.generation },
        seq: cur.seq.saturating_add(2).max(floor(epoch)),
        digest,
        result: None,
        reason: None,
        held_generation: 0,
        revoked_in_cloud: cur
            .revoked_in_cloud
            .iter()
            .filter(|i| live(i))
            .cloned()
            .collect(),
    })
}

fn frames(s: &KeySetState, t: &Told) -> Frames {
    Frames {
        revoked: (!t.revoked.is_empty()).then(|| DeviceKeyRevoked {
            request_id: Vec::new(),
            generation: s.generation,
            seq: s.seq.saturating_sub(1),
            key_ids: t.revoked.iter().map(|i| i.to_vec()).collect(),
        }),
        set: DeviceKeyRegistered {
            request_id: Vec::new(),
            generation: s.generation,
            seq: s.seq,
            replace_all: true,
            entries: t
                .labels
                .iter()
                .map(|(id, label)| DeviceKeyEntry {
                    key_id: id.to_vec(),
                    dot_label: label.clone(),
                })
                .collect(),
        },
    }
}

/// What the primary has to tell now; its number is stored before it is used, so that no later set
/// has the same one. `None` when there is nothing to tell, or the cluster is unlinking.
pub(crate) async fn due(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    now: u64,
) -> Result<Option<Frames>, String> {
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or("the state database isn't open yet")?;
    let epoch = sync::write_epoch(cluster, true).map_err(|e| sync::not_primary_msg(e, true))?;
    let (src_bg, c) = (Arc::clone(src), Arc::clone(cluster));
    let read = tokio::task::spawn_blocking(move || {
        let id = sync::identity_of(&src_bg, &c)?;
        let file = id.load_binding().map_err(|e| e.to_string())?;
        let told = crate::device_keys::told(&state, &src_bg.config.load(), now)?;
        Ok::<_, String>((file, told))
    });
    let (file, told) = read.await.map_err(|e| e.to_string())??;
    let Some(state) = file.map(|f| f.state).filter(|s| s.unlink.is_none()) else {
        return Ok(None);
    };
    if next(state.device_keys.as_ref(), &told, epoch, now).is_none() {
        return Ok(state.device_keys.as_ref().map(|s| frames(s, &told)));
    }
    let meta = CommitMeta {
        actor: Actor::system("cloud"),
        action: "cloud.device_keys",
        detail: serde_json::json!({
            "labels": told.labels.len(), "revoked": told.revoked.len(),
        }),
        allow_emergency: true,
    };
    let t = told.clone();
    let stored = sync::commit_binding(src, cluster, meta, move |cur| {
        let Some(cur) = cur.filter(|c| c.unlink.is_none()) else {
            return Ok(None);
        };
        Ok(
            next(cur.device_keys.as_ref(), &t, epoch, now).map(|k| CloudState {
                device_keys: Some(k),
                ..cur.clone()
            }),
        )
    })
    .await?;
    Ok(stored.state.device_keys.as_ref().map(|s| frames(s, &told)))
}

/// The state after the cloud's answer `res` to the set of `order` (`generation`, `seq`), or `None` when it
/// changes nothing. An answer counts only for the set that it was given for: after "Start again", or a
/// change of the keys, the stored state is of another set already, and a late "stale" is not about it.
pub(crate) fn answered(
    k: &KeySetState,
    order: (u64, u64),
    res: DeviceKeyResult,
    revoked_in_cloud: Vec<String>,
) -> Option<KeySetState> {
    if (k.generation, k.seq) != order {
        return None;
    }
    let said = KeySetState {
        reason: (!res.reason.is_empty()).then_some(res.reason),
        revoked_in_cloud: if res.result == RECORDED {
            revoked_in_cloud
        } else {
            k.revoked_in_cloud.clone()
        },
        result: Some(res.result),
        held_generation: res.held_generation,
        ..k.clone()
    };
    (said != *k).then_some(said)
}

/// REQ: CLD-923 (T36.8a AC 8; §6.6) — "Start again from this cluster's policy": the whole set under a new
/// generation, so that a cluster restored from a backup is heard again.
pub(crate) fn started_again(k: &KeySetState, now: u64) -> KeySetState {
    KeySetState {
        generation: super::view_sync::generation_after(k.generation, k.held_generation, now),
        // Of nothing: the next look makes the frames anew, with the next numbers.
        digest: super::view_sync::UNKNOWN.to_owned(),
        result: None,
        reason: None,
        ..k.clone()
    }
}

/// The panel's word: `recorded`, `waiting` (not told yet, or the cloud does not see enough of the
/// cluster's nodes yet), `stale`, `limit` or `refused`; `None` while the cluster never had a key.
pub(crate) fn state_word(state: &CloudState) -> Option<&'static str> {
    let k = state.device_keys.as_ref()?;
    Some(match (k.result.as_deref(), k.reason.as_deref()) {
        (Some(RECORDED), _) => "recorded",
        (Some(STALE), _) => "stale",
        (None, _) | (_, Some(super::cluster_key::NOT_PRIMARY)) => "waiting",
        (_, Some(KEY_LIMIT)) => "limit",
        _ => "refused",
    })
}
