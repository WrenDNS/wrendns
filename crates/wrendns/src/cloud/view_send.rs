// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4) — the work behind [`super::view_sync`]'s decisions: the view of
//! the version that the cluster has published, stored before it is used, signed with the cluster
//! signing key; the Accepted statement; and the statement that sync is off. It reads and writes
//! files on a blocking thread, never on the query path.

use std::sync::Arc;

use wrendns_api::auth::Actor;
use wrendns_cluster::net::Cluster;
use wrendns_cluster::sync::ClusterManifest;
use wrendns_tunnel::cloud::{
    ACCEPTED_DOMAIN, AcceptedSigned, AcceptedStatement, CloudSyncOff, CloudSyncSigned, CloudView,
    CloudViewSigned, CloudViewStatus, Owner, SYNC_DOMAIN, VIEW_DOMAIN, object_bytes, signing_input,
    view_bytes,
};

use super::binding::{CloudState, ViewAnswer, ViewMark, ViewState};
use super::cluster_key;
use super::identity::Fingerprint;
use super::runtime::{decode_hex_16, hex_bytes};
use super::sync::{self, CommitMeta};
use super::view_sync::{self, Said, Version};
use super::{view::Built, view_source};
use crate::http::Sources;

/// What the primary has now.
#[derive(Debug)]
pub(crate) struct Now {
    pub(crate) view: ViewState,
    /// Every member that the view waits for has its version.
    pub(crate) all_have: bool,
}

fn meta(action: &'static str, detail: serde_json::Value) -> CommitMeta {
    CommitMeta {
        actor: Actor::system("cloud"),
        action,
        detail,
        allow_emergency: false,
    }
}

pub(super) fn owner_of(state: &CloudState, cluster: &Cluster) -> Result<Owner, String> {
    let o = cluster_key::Owner::of(state, &cluster.identity.meta.cluster_id);
    let o = o.ok_or("malformed owner")?;
    Ok(Owner {
        tenant_id: o.tenant_id.to_vec(),
        cluster_id: o.cluster_id.to_vec(),
    })
}

/// The view without what changes by itself, as the preview shows it.
fn digest(b: Built) -> String {
    let mut v = b.view;
    (v.generation, v.epoch, v.seq, v.created) = (0, 0, 0, 0);
    v.tenant_id.clear();
    v.cluster_id.clear();
    Fingerprint::of_spki(&view_bytes(&v)).to_hex()
}

/// The version that this primary has published, when it is the one of `cfg`. An emergency primary
/// publishes no new policy, and a version that only the canaries have is not published for the cloud.
fn published(cluster: &Cluster, cfg: &wrendns_config::Config) -> Option<(u64, u64)> {
    let m: ClusterManifest = serde_json::from_slice(&cluster.published()?.json).ok()?;
    (!m.emergency && crate::replication::holds(&m, cfg)).then_some((m.epoch, m.seq))
}

/// Whether every member that serves DNS has the version `(epoch, seq)`: the registry's, so that one
/// that is switched off counts too. Resolver pods come and go, and a witness has no policy.
fn all_have(cluster: &Cluster, version: (u64, u64)) -> bool {
    missing(cluster, version).is_empty()
}

/// The members that have not the version `(epoch, seq)`, by name.
pub(crate) fn missing(cluster: &Cluster, version: (u64, u64)) -> Vec<String> {
    let own = cluster.identity.meta.node_id.as_str();
    let heard = cluster.members();
    cluster
        .identity
        .registry()
        .iter()
        .filter(|n| n.node_id != own && !n.witness && !n.ephemeral)
        .filter(|n| !cluster.is_removed(&n.node_id))
        .filter(|n| {
            !heard.iter().any(|m| {
                m.node_id == n.node_id
                    && (m.applied_epoch, m.applied_seq) >= (Some(version.0), version.1)
            })
        })
        .map(|n| n.site.clone())
        .collect()
}

pub(super) fn load(src: &Sources, cluster: &Cluster) -> Result<Option<CloudState>, String> {
    let id = sync::identity_of(src, cluster)?;
    let file = id.load_binding().map_err(|e| e.to_string())?;
    Ok(file.map(|f| f.state).filter(|s| s.unlink.is_none()))
}

fn store(
    src: &Sources,
    cluster: &Arc<Cluster>,
    m: &CommitMeta,
    f: impl FnOnce(Option<&ViewState>) -> Option<ViewState>,
) -> Result<Option<ViewState>, String> {
    let epoch = sync::write_epoch(cluster, false).map_err(|e| sync::not_primary_msg(e, false))?;
    let (file, changed) = sync::commit_local(src, cluster, epoch, m, |cur| {
        let Some(cur) = cur.filter(|c| c.unlink.is_none()) else {
            return Ok(None);
        };
        Ok(f(cur.view.as_ref()).map(|v| CloudState {
            view: Some(v),
            ..cur.clone()
        }))
    })?;
    if changed {
        sync::push_later(cluster, &file);
    }
    Ok(file.state.view)
}

/// Brings the stored state up to the switch and to the published version. A view's place in the order
/// is stored before it is used, so no other view can ever have it. `None`: the cluster is not
/// linked, or sync was never on. Call on a blocking thread.
pub(crate) fn prepare(
    src: &Sources,
    cluster: &Arc<Cluster>,
    now: u64,
    request_id: &str,
) -> Result<Option<Now>, String> {
    let (cfg, file) = (src.config.load_full(), src.file_config.load_full());
    let on = cfg.cloud.sync.enabled;
    let Some(state) = load(src, cluster)? else {
        return Ok(None);
    };
    let mut view = state.view.clone();
    if view_sync::switched(view.as_ref(), on, now, request_id).is_some() {
        let m = meta("cloud.sync_switched", serde_json::json!({ "on": on }));
        view = store(src, cluster, &m, |cur| {
            view_sync::switched(cur, on, now, request_id)
        })?;
    }
    if view
        .as_ref()
        .is_some_and(|v| view_sync::clock_corrected(v, now).is_some())
    {
        let m = meta("cloud.sync_clock", serde_json::json!({}));
        view = store(src, cluster, &m, |cur| {
            view_sync::clock_corrected(cur?, now)
        })?;
    }
    let Some(mut v) = view else {
        return Ok(None);
    };
    if !on || v.off.is_some() {
        return Ok(Some(Now {
            view: v,
            all_have: false,
        }));
    }
    // REQ: CLD-924 — a view of the build before did not count its lists: counted from the view itself,
    // while it can be made again. Until then it goes only to a cloud that takes lists. After an
    // upgrade it can often not be made again, and stays so until the next view takes its place; the
    // page does not take it for a view with a list by that alone.
    if v.newest.as_ref().is_some_and(|m| m.lists.is_none())
        && let Some(made) = newest(src, cluster, &v)?
    {
        let count = made.lists.len();
        let m = meta("cloud.sync_view", serde_json::json!({ "lists": count }));
        let stored = store(src, cluster, &m, |cur| {
            let mut next = cur?.clone();
            next.newest.as_mut()?.lists = Some(count);
            Some(next)
        })?;
        v = stored.ok_or("the cloud view was not stored")?;
    }
    let Some(version) = published(cluster, &cfg) else {
        // The newest view stays what it is until this configuration has a version.
        let all_have = has_newest(cluster, &v);
        return Ok(Some(Now { view: v, all_have }));
    };
    let owner = owner_of(&state, cluster)?;
    let running = view_source::running(src);
    let of = view_source::view_of(&cfg, &file, &owner, (0, 0, 0), now, &running)?;
    let digest = digest(of);
    if view_sync::version(&v, version.0, version.1, &digest) == Version::New {
        let order = (v.generation, version.0, version.1);
        let made = view_source::view_of(&cfg, &file, &owner, order, now, &running)?.view;
        let mark = ViewMark {
            generation: order.0,
            epoch: order.1,
            seq: order.2,
            created: now,
            digest,
            sha256: Fingerprint::of_spki(&view_bytes(&made)).to_hex(),
            lists: Some(made.lists.len()),
        };
        let m = meta(
            "cloud.sync_view",
            serde_json::json!({ "epoch": order.1, "seq": order.2, "entries": made.entries.len(), "lists": made.lists.len() }),
        );
        let stored = store(src, cluster, &m, |cur| {
            // The switch can have moved since: then this view is of no generation any more.
            let cur = cur.filter(|c| c.off.is_none() && c.generation == mark.generation)?;
            Some(ViewState {
                newest: Some(mark),
                answer: None,
                ..cur.clone()
            })
        })?;
        v = stored.ok_or("the cloud view was not stored")?;
    }
    let all_have = has_newest(cluster, &v);
    Ok(Some(Now { view: v, all_have }))
}

/// Tests: the newest view's mark as [`forget_list_count`] leaves it, and with the hash of bytes that this
/// build does not make: after an upgrade.
#[cfg(test)]
pub(crate) fn of_the_build_before(src: &Sources, cluster: &Arc<Cluster>) {
    let m = meta("cloud.sync_view", serde_json::json!({}));
    store(src, cluster, &m, |cur| {
        let mut next = cur?.clone();
        let newest = next.newest.as_mut()?;
        (newest.lists, newest.sha256) = (None, "1".repeat(64));
        Some(next)
    })
    .unwrap();
}

/// Tests: the newest view's mark as the build before stored it, without a count of its lists.
#[cfg(test)]
pub(crate) fn forget_list_count(src: &Sources, cluster: &Arc<Cluster>) {
    let m = meta("cloud.sync_view", serde_json::json!({}));
    store(src, cluster, &m, |cur| {
        let mut next = cur?.clone();
        next.newest.as_mut()?.lists = None;
        Some(next)
    })
    .unwrap();
}

fn has_newest(cluster: &Cluster, v: &ViewState) -> bool {
    let m = v.newest.as_ref();
    m.is_some_and(|m| all_have(cluster, (m.epoch, m.seq)))
}

fn signed(cluster: &Cluster, domain: &str, bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    // Read from disk each time: the key can have been replaced since the start.
    let pem = cluster.identity.reload_with_key().1?;
    cluster_key::sign(&pem, &signing_input(domain, bytes))
}

/// The newest view of `v` as it was stored, or `None` when the policy has moved on since: the next
/// version's view is then the one that counts.
pub(crate) fn newest(
    src: &Sources,
    cluster: &Cluster,
    v: &ViewState,
) -> Result<Option<CloudViewSigned>, String> {
    let (Some(m), Some(state)) = (&v.newest, load(src, cluster)?) else {
        return Ok(None);
    };
    let owner = owner_of(&state, cluster)?;
    let (cfg, file) = (src.config.load_full(), src.file_config.load_full());
    let order = (m.generation, m.epoch, m.seq);
    let running = view_source::running(src);
    // With its own time, so the bytes are the ones that were stored.
    let made = view_source::view_of(&cfg, &file, &owner, order, m.created, &running)?.view;
    let sha = Fingerprint::of_spki(&view_bytes(&made)).to_hex();
    Ok((sha == m.sha256).then_some(made))
}

/// The bytes of the blob `cloud_view` for the newest view of `v` ([`newest`]).
pub(crate) fn blob(
    src: &Sources,
    cluster: &Cluster,
    v: &ViewState,
) -> Result<Option<Vec<u8>>, String> {
    let Some(made) = newest(src, cluster, v)? else {
        return Ok(None);
    };
    let bytes = view_bytes(&made);
    let (sig, spki) = signed(cluster, VIEW_DOMAIN, &bytes)?;
    Ok(Some(object_bytes(&CloudView {
        signed: bytes,
        sig,
        signer_spki_sha256: spki,
    })))
}

/// The statement that every member holds the newest view of `v`.
pub(crate) fn accepted(
    src: &Sources,
    cluster: &Cluster,
    v: &ViewState,
    now: u64,
) -> Result<AcceptedStatement, String> {
    let m = v.newest.as_ref().ok_or("no view")?;
    let owner = owner_of(&load(src, cluster)?.ok_or("not linked")?, cluster)?;
    let bytes = object_bytes(&AcceptedSigned {
        tenant_id: owner.tenant_id,
        cluster_id: owner.cluster_id,
        generation: m.generation,
        epoch: m.epoch,
        seq: m.seq,
        view_sha256: view_source::unhex(&m.sha256)
            .map(|h| h.to_vec())
            .ok_or("malformed view hash")?,
        issued: now,
    });
    let (sig, _) = signed(cluster, ACCEPTED_DOMAIN, &bytes)?;
    Ok(AcceptedStatement { signed: bytes, sig })
}

/// The statement that sync is off, while the cloud has not answered it.
pub(crate) fn off(
    src: &Sources,
    cluster: &Cluster,
    v: &ViewState,
) -> Result<Option<CloudSyncOff>, String> {
    let Some(o) = v.off.as_ref().filter(|o| o.result.is_none()) else {
        return Ok(None);
    };
    let owner = owner_of(&load(src, cluster)?.ok_or("not linked")?, cluster)?;
    let bytes = object_bytes(&CloudSyncSigned {
        tenant_id: owner.tenant_id,
        cluster_id: owner.cluster_id,
        generation: v.generation,
        issued: o.issued,
    });
    let (sig, _) = signed(cluster, SYNC_DOMAIN, &bytes)?;
    Ok(Some(CloudSyncOff {
        request_id: decode_hex_16(&o.request_id)
            .ok_or("malformed request")?
            .to_vec(),
        signed: bytes,
        sig,
    }))
}

/// A status as [`view_sync::heard`] reads it.
pub(crate) fn said(s: &CloudViewStatus, now: u64) -> Said {
    let text = |t: &str| (!t.is_empty()).then(|| t.to_owned());
    Said {
        order: (s.generation, s.epoch, s.seq),
        sha256: hex_bytes(&s.view_sha256),
        held_generation: s.held_generation,
        answer: ViewAnswer {
            result: s.result.clone(),
            reason: text(&s.reason),
            limit: text(&s.limit),
            limit_value: s.limit_value,
            actual_value: s.actual_value,
            detail: text(&s.detail),
            judged_after: s.judged_after,
            at: now,
        },
    }
}

/// Keeps the cloud's word on a view.
pub(crate) fn heard(src: &Sources, cluster: &Arc<Cluster>, s: &Said) -> Result<(), String> {
    let m = meta(
        "cloud.sync_status",
        serde_json::json!({ "result": s.answer.result, "reason": s.answer.reason }),
    );
    store(src, cluster, &m, |cur| view_sync::heard(cur?, s)).map(|_| ())
}

/// Keeps the cloud's answer to "sync is off".
pub(crate) fn off_answered(
    src: &Sources,
    cluster: &Arc<Cluster>,
    id: &str,
    result: &str,
) -> Result<(), String> {
    let m = meta("cloud.sync_off", serde_json::json!({ "result": result }));
    store(src, cluster, &m, |cur| {
        view_sync::off_answered(cur?, id, result)
    })
    .map(|_| ())
}
