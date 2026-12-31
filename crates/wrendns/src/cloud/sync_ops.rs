// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4; ADR-1191) — `[cloud.sync]` for the API: what goes and what stays
//! home, the preview, and the change. An admin agrees to the view that the page showed: a change that
//! lets more leave the house names the preview's fingerprint, and is refused when the policy is
//! another one by now.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wrendns_api::cloud_api::CloudCaller;
use wrendns_api::cloud_sync_api::{
    CloudSyncDevice, CloudSyncEntry, CloudSyncList, CloudSyncLocal, CloudSyncOmitted,
    CloudSyncPreview, CloudSyncPreviewList, CloudSyncPreviewRequest, CloudSyncProgress,
    CloudSyncRequest, CloudSyncSendRequest, CloudSyncStatus, CloudSyncVersion,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{CloudSyncTick, Config, SafeString};
use wrendns_filter::snapshot::ManifestList;
use wrendns_tunnel::cloud::{
    CLOUD_VIEW_V1, CloudViewSigned, LIST_TEXT_V1, Owner, privacy_level, view_bytes,
};
use wrendns_tunnel::status::State;

use super::binding::{CloudState, ViewMark};
use super::identity::Fingerprint;
use super::runtime::hex_bytes;
use super::view::{Built, Internal, code, shared_by_itself, source_digest, ticked};
use super::{device_key_sync, sync, view_send, view_source, view_sync};
use crate::http::Sources;
use crate::managed::{CLOUD_SETTINGS, cloud_file_sets, stored_cloud};

/// The view of `cfg` with nothing in it that changes by itself: no order, no time, no owner. Two of
/// them are equal exactly when the same policy would be sent.
fn plain_view(
    cfg: &Config,
    file: &Config,
    now: u64,
    running: &[ManifestList],
) -> Result<Built, String> {
    let nobody = Owner {
        tenant_id: Vec::new(),
        cluster_id: Vec::new(),
    };
    let mut b = view_source::view_of(cfg, file, &nobody, (0, 0, 0), now, running)?;
    b.view.created = 0;
    Ok(b)
}

/// Of the view and of what the ticks are for: an address that changed since the preview is another
/// one, also while the text of the old one is still here.
fn fingerprint(cfg: &Config, v: &CloudViewSigned) -> String {
    let mut b = view_bytes(v);
    let mut ticks: Vec<_> = cfg.cloud.sync.lists.iter().collect();
    ticks.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    for t in ticks {
        b.push(0);
        b.extend_from_slice(t.name.as_bytes());
        b.push(0);
        b.extend_from_slice(t.source.as_bytes());
    }
    Fingerprint::of_spki(&b).to_hex()
}

fn omitted(v: &CloudViewSigned) -> Vec<CloudSyncOmitted> {
    v.omitted
        .iter()
        .map(|o| CloudSyncOmitted {
            kind: o.kind.clone(),
            code: o.code.clone(),
            count: o.count,
            groups: o.groups.clone(),
        })
        .collect()
}

/// The policy's lists, by name: those that go and those that stay.
fn lists(cfg: &Config, b: &Built) -> Vec<CloudSyncList> {
    let known = wrendns_config::categories::expand_lists(cfg).list;
    let internal = Internal::of(cfg);
    let by_itself =
        |n: &str| (known.iter()).any(|l| l.name.as_str() == n && shared_by_itself(l, &internal));
    let mut out: Vec<CloudSyncList> = b
        .view
        .lists
        .iter()
        .map(|l| CloudSyncList {
            name: l.name.clone(),
            state: if by_itself(&l.name) {
                "public"
            } else {
                "ticked"
            }
            .to_owned(),
            bytes: Some(l.size),
        })
        .collect();
    out.extend(b.kept.iter().map(|(name, why)| {
        CloudSyncList {
            name: name.clone(),
            state: match *why {
                code::LIST_NOT_SHARED => "private",
                code::LIST_LICENCE => "licence",
                _ => "unavailable",
            }
            .to_owned(),
            bytes: None,
        }
    }));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn shown(cfg: &Config, v: &CloudViewSigned) -> CloudSyncPreview {
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    CloudSyncPreview {
        fingerprint: fingerprint(cfg, v),
        bytes: view_bytes(v).len() as u64,
        list_bytes: v.lists.iter().map(|l| l.size).sum(),
        node_version: v.node_version.clone(),
        timezone: v.timezone.clone(),
        privacy_level: privacy_level(v.privacy_level),
        entries: v
            .entries
            .iter()
            .map(|e| CloudSyncEntry {
                kind: e.kind.clone(),
                name: e.name.clone(),
                origin: if e.origin == 1 { "api" } else { "file" }.to_owned(),
                body: serde_json::from_slice(&e.body).unwrap_or_default(),
            })
            .collect(),
        lists: v
            .lists
            .iter()
            .map(|l| CloudSyncPreviewList {
                name: l.name.clone(),
                kind: l.kind.clone(),
                match_mode: l.match_mode.clone(),
                format: l.format.clone(),
                mode: l.mode.clone(),
                sha256: hex_bytes(&l.source_sha256),
                bytes: l.size,
            })
            .collect(),
        devices: v
            .devices
            .iter()
            .map(|d| CloudSyncDevice {
                device_id: d.device_id.clone(),
                groups: d.groups.clone(),
                dot_labels: count(d.keys.iter().filter(|k| !k.dot_label.is_empty()).count()),
                doh_keys: count(d.keys.iter().filter(|k| !k.doh_sha256.is_empty()).count()),
            })
            .collect(),
        safe_search: v.safe_search.iter().map(|e| e.name.clone()).collect(),
        omitted: omitted(v),
        stays_home: CloudSyncLocal {
            device_names: v
                .devices
                .iter()
                .filter_map(|d| {
                    let c = cfg
                        .client
                        .iter()
                        .find(|c| c.id.as_deref() == Some(&d.device_id))?;
                    Some((d.device_id.clone(), c.name.to_string()))
                })
                .collect(),
            list_sources: (cfg.cloud.sync.lists.iter())
                .map(|t| (t.name.to_string(), t.source.to_string()))
                .collect(),
        },
    }
}

/// The cluster's cloud state while it is linked. Reads files: call on a blocking thread.
fn cloud_state(src: &Sources) -> Option<CloudState> {
    let id = sync::identity_of(src, src.cluster.as_ref()?).ok();
    id.filter(super::identity::Identity::has_binding)
        .and_then(|i| i.load_binding().ok().flatten())
        .map(|f| f.state)
        .filter(|s| s.unlink.is_none())
}

fn linked(src: &Sources) -> bool {
    cloud_state(src).is_some()
}

fn version(m: &ViewMark) -> CloudSyncVersion {
    CloudSyncVersion {
        generation: m.generation,
        epoch: m.epoch,
        seq: m.seq,
        made: (m.created > 0).then_some(m.created),
    }
}

/// Where the newest copy is, for the page.
fn progress(src: &Sources, s: &CloudState, enabled: bool, now: u64) -> CloudSyncProgress {
    let state = view_sync::state_word(s.view.as_ref(), enabled);
    let keys_stale = device_key_sync::state_word(s) == Some("stale");
    let mut out = CloudSyncProgress {
        state: state.to_owned(),
        can_start_again: state == "stale" || keys_stale,
        ..CloudSyncProgress::default()
    };
    let Some(v) = &s.view else {
        return out;
    };
    out.newest = v.newest.as_ref().map(version);
    out.served = v.served.as_ref().map(version);
    if let Some(a) = &v.answer {
        out.answered = Some(a.at);
        out.reason.clone_from(&a.reason);
        out.detail.clone_from(&a.detail);
        if a.limit.is_some() {
            out.limit.clone_from(&a.limit);
            (out.limit_value, out.actual_value) = (Some(a.limit_value), Some(a.actual_value));
        }
        if a.result == view_sync::RECEIVED {
            (out.judged_after, out.judged_later) = view_sync::judged(a.judged_after, now);
        }
    }
    // Only the primary hears every member.
    if state == "waiting_members"
        && let (Some(m), Some(c)) = (&v.newest, src.cluster.as_deref())
        && c.is_primary()
    {
        out.waiting_for = view_send::missing(c, (m.epoch, m.seq));
    }
    out
}

/// REQ: CLD-922 (§6.4) — `cloud_view_stale` and `cloud_view_unsupported`: degraded, and DNS at home is not
/// touched by either.
pub(crate) fn health_reasons(src: &Sources) -> Vec<(&'static str, String)> {
    if !src.config.load().cloud.sync.enabled {
        return Vec::new();
    }
    let Some(v) = cloud_state(src).and_then(|s| s.view) else {
        return Vec::new();
    };
    let Some(code) = view_sync::health_code(view_sync::state_word(Some(&v), true)) else {
        return Vec::new();
    };
    let text = if code == "cloud_view_stale" {
        "WrenDNS Cloud holds a later policy than this cluster, as after a restore from a backup. Roaming devices keep that one until an admin starts again from this cluster's policy.".to_owned()
    } else {
        let what = v.answer.and_then(|a| a.detail);
        let what = what.map_or_else(|| "a part of this policy".to_owned(), |d| format!("`{d}`"));
        format!(
            "WrenDNS Cloud does not know {what} yet. Roaming devices keep the last policy that it accepted."
        )
    };
    vec![(code, text)]
}

/// REQ: CLD-922 (§3 "The broker's features") — whether the cloud on this node's tunnel offers the policy sync;
/// `None` while there is no tunnel to say it.
fn offered(src: &Sources) -> Option<bool> {
    let s = src.cloud.status_snapshot()?;
    (s.state == State::Up).then(|| s.broker_features.iter().any(|f| f == CLOUD_VIEW_V1))
}

/// Refuses to turn the sync on where the cloud does not offer it: a switch that does nothing would mislead.
/// Turning it off is always possible.
fn not_in_vain(src: &Sources, enabled: Option<bool>) -> Result<(), Problem> {
    if enabled == Some(true) && offered(src) == Some(false) {
        return Err(Problem::new(
            Code::Conflict,
            "WrenDNS Cloud does not offer the policy sync yet; nothing was changed",
        ));
    }
    Ok(())
}

fn status_now(src: &Sources) -> CloudSyncStatus {
    let (cfg, file) = (src.config.load_full(), src.file_config.load_full());
    let state = cloud_state(src);
    let mut out = CloudSyncStatus {
        linked: state.is_some(),
        enabled: cfg.cloud.sync.enabled,
        enabled_by_file: cloud_file_sets(&file, "cloud.sync.enabled"),
        lists_by_file: cloud_file_sets(&file, "cloud.sync.lists"),
        ticked: (cfg.list.iter())
            .filter(|l| ticked(&cfg, l))
            .map(|l| l.name.to_string())
            .collect(),
        ..CloudSyncStatus::default()
    };
    let now = crate::pipeline::unix_now();
    out.offered = offered(src);
    // REQ: CLD-924 (ADR-1192 point 8) — said by this node's own tunnel, where the cloud offers the sync.
    out.lists_taken = src
        .cloud
        .status_snapshot()
        .filter(|_| out.offered == Some(true))
        .map(|s| s.broker_features.iter().any(|f| f == LIST_TEXT_V1));
    let made = plain_view(&cfg, &file, now, &view_source::running(src));
    // REQ: CLD-924 — a view of the build before has no count of its lists, and after an upgrade it can
    // often not be made again to count them. The view of this configuration then says whether there
    // is a list.
    let names_a_list = made.as_ref().is_ok_and(|b| !b.view.lists.is_empty());
    out.progress = state.map(|s| {
        let mut p = progress(src, &s, out.enabled, now);
        if out.offered == Some(false) {
            // Nothing is on its way. What the cloud said that it holds is still to be deleted.
            let held = s.view.as_ref().is_some_and(|v| v.held_generation > 0);
            if out.enabled {
                "not_offered".clone_into(&mut p.state);
            } else if !held {
                "off".clone_into(&mut p.state);
            }
        }
        let kept = out.lists_taken == Some(false)
            && s.view.as_ref().is_some_and(|v| {
                let uncounted = v.newest.as_ref().is_some_and(|m| m.lists.is_none());
                !view_sync::taken(v, false) && (!uncounted || names_a_list)
            });
        if kept && out.enabled && p.state != "stale" {
            "lists_not_taken".clone_into(&mut p.state);
        }
        p
    });
    match made {
        Ok(b) => {
            out.lists = lists(&cfg, &b);
            out.omitted = omitted(&b.view);
        }
        Err(why) => out.problem = Some(why),
    }
    out
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Problem::internal(format!("the cloud sync worker failed: {e}")))?
}

pub(crate) async fn status(src: Arc<Sources>) -> Result<CloudSyncStatus, Problem> {
    blocking(move || Ok(status_now(&src))).await
}

/// The lists of a request as names, each checked.
fn names(lists: &[String]) -> Result<Vec<SafeString>, Problem> {
    let max = wrendns_config::MAX_CLOUD_SYNC_LISTS;
    if lists.len() > max {
        return Err(Problem::invalid(format!("`lists`: at most {max} lists")));
    }
    let mut out: Vec<SafeString> = Vec::new();
    for (i, l) in lists.iter().enumerate() {
        match SafeString::new(l.as_str()) {
            Ok(n) if !n.trim().is_empty() && !out.contains(&n) => out.push(n),
            _ => {
                let why = format!("`lists[{i}]`: a list's name, each one once");
                return Err(Problem::invalid(why));
            }
        }
    }
    Ok(out)
}

/// The ticks for `names`, each for the source that its list has in `cfg`.
fn ticks(cfg: &Config, names: &[SafeString]) -> Result<Vec<CloudSyncTick>, Problem> {
    let tick = |n: &SafeString| {
        let l = cfg.list.iter().find(|l| l.name == *n);
        let source = l.and_then(|l| SafeString::new(source_digest(l)).ok());
        source.map_or_else(
            || Err(Problem::invalid(format!("`lists`: there is no list `{n}`"))),
            |source| {
                Ok(CloudSyncTick {
                    name: n.clone(),
                    source,
                })
            },
        )
    };
    names.iter().map(tick).collect()
}

pub(crate) async fn preview(
    src: Arc<Sources>,
    req: CloudSyncPreviewRequest,
) -> Result<CloudSyncPreview, Problem> {
    let wanted = req.lists.as_deref().map(names).transpose()?;
    blocking(move || {
        let mut cfg = (*src.config.load_full()).clone();
        if let Some(l) = &wanted {
            cfg.cloud.sync.lists = ticks(&cfg, l)?;
        }
        let file = src.file_config.load_full();
        let b = plain_view(
            &cfg,
            &file,
            crate::pipeline::unix_now(),
            &view_source::running(&src),
        )
        .map_err(|why| Problem::new(Code::Conflict, why))?;
        Ok(shown(&cfg, &b.view))
    })
    .await
}

fn stale_preview() -> Problem {
    Problem::new(
        Code::PreviewStale,
        "the policy is not the one of the preview any more; nothing was changed",
    )
    .hint("Look at the new preview, then agree again.")
}

/// REQ: CLD-922, CLD-923 (§6.4 "Order", §6.6; T36.8a AC 8) — offers a refused view again, or starts again
/// from this cluster's policy: a new generation for the view and for the device keys. Never by
/// itself, because a node that wrongly believes it is current must not overrule the others.
pub(crate) async fn send(
    src: Arc<Sources>,
    caller: CloudCaller,
    req: CloudSyncSendRequest,
) -> Result<CloudSyncStatus, Problem> {
    let cluster = src.cluster.clone().filter(|c| c.is_primary());
    let cluster = cluster.ok_or_else(|| {
        Problem::new(
            Code::NotPrimary,
            "only the cluster primary can send the policy",
        )
    })?;
    // No change of the policy between the check of the preview and the new generation.
    let lock = src.config_writes.lock().await;
    let on = src.config.load().cloud.sync.enabled;
    if req.start_again && on {
        let Some(seen) = req.preview.clone() else {
            return Err(Problem::invalid(
                "`preview`: send the fingerprint of the preview that you looked at",
            ));
        };
        let s = Arc::clone(&src);
        blocking(move || {
            let (cfg, file) = (s.config.load_full(), s.file_config.load_full());
            let b = plain_view(
                &cfg,
                &file,
                crate::pipeline::unix_now(),
                &view_source::running(&s),
            )
            .map_err(|why| Problem::new(Code::Conflict, why))?;
            if fingerprint(&cfg, &b.view) == seen {
                Ok(())
            } else {
                Err(stale_preview())
            }
        })
        .await?;
    }
    let meta = sync::CommitMeta {
        actor: caller.actor,
        action: if req.start_again {
            "cloud.sync_start_again"
        } else {
            "cloud.sync_try_again"
        },
        detail: serde_json::json!({}),
        allow_emergency: false,
    };
    let (now, again) = (crate::pipeline::unix_now(), req.start_again);
    let changed = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&changed);
    let done = sync::commit_binding(&src, &cluster, meta, move |cur| {
        let Some(cur) = cur.filter(|c| c.unlink.is_none()) else {
            return Ok(None);
        };
        let mut next = cur.clone();
        if again {
            if on {
                next.view = cur.view.as_ref().map(|v| view_sync::started_again(v, now));
            }
            let keys = cur.device_keys.as_ref();
            next.device_keys = keys.map(|k| device_key_sync::started_again(k, now));
        } else if on {
            let tried = cur.view.as_ref().and_then(view_sync::tried_again);
            next.view = tried.or_else(|| cur.view.clone());
        }
        let is = next != *cur;
        told.store(is, Ordering::Relaxed);
        Ok(is.then_some(next))
    })
    .await;
    drop(lock);
    done.map_err(|why| Problem::new(Code::Conflict, why))?;
    if !changed.load(Ordering::Relaxed) {
        let why = if again {
            "nothing was sent from this cluster yet, so there is nothing to start again"
        } else {
            "the cloud did not refuse the newest copy"
        };
        return Err(Problem::new(Code::Conflict, why));
    }
    src.cloud.view_again();
    status(src).await
}

pub(crate) async fn update(
    src: Arc<Sources>,
    caller: CloudCaller,
    req: CloudSyncRequest,
    recent: bool,
) -> Result<CloudSyncStatus, Problem> {
    let wanted = req.lists.as_deref().map(names).transpose()?;
    let lists_by_file = cloud_file_sets(&src.file_config.load(), "cloud.sync.lists");
    {
        let file = src.file_config.load();
        for (key, asked) in [
            ("enabled", req.enabled.is_some()),
            ("lists", wanted.is_some()),
        ] {
            if asked && cloud_file_sets(&file, &format!("cloud.sync.{key}")) {
                let why = format!(
                    "`[cloud.sync] {key}` is set by the configuration files, which take precedence over stored settings"
                );
                return Err(Problem::new(Code::Conflict, why));
            }
        }
    }
    if src.cluster.as_deref().is_some_and(|c| !c.is_primary()) {
        return Err(Problem::new(
            Code::NotPrimary,
            "only the cluster primary can change the policy sync",
        ));
    }
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
    {
        let _lock = src.config_writes.lock().await;
        let s = Arc::clone(&src);
        blocking(move || {
            let before = s.config.load_full();
            let mut after = (*before).clone();
            if let Some(on) = req.enabled {
                after.cloud.sync.enabled = on;
            }
            if let Some(l) = &wanted {
                after.cloud.sync.lists = ticks(&before, l)?;
            } else {
                // One that is not for its list any more goes with the next change.
                after.cloud.sync.lists.retain(|t| {
                    let of_name = before.list.iter().find(|l| l.name == t.name);
                    of_name.is_some_and(|l| ticked(&before, l))
                });
            }
            if req.enabled == Some(true) && !linked(&s) {
                return Err(Problem::new(
                    Code::Conflict,
                    "link the cluster to WrenDNS Cloud first",
                ));
            }
            not_in_vain(&s, req.enabled)?;
            // Under the lock, with the policy that is in force now.
            if req.widens(&status_now(&s)) {
                let Some(seen) = &req.preview else {
                    return Err(Problem::invalid(
                        "`preview`: this lets more leave the house; send the fingerprint of the preview that you looked at",
                    ));
                };
                if !recent {
                    return Err(Problem::new(
                        Code::ReauthRequired,
                        "this lets more leave the house and needs a new sign-in",
                    ));
                }
                let file = s.file_config.load_full();
                let now = plain_view(&after, &file, crate::pipeline::unix_now(), &view_source::running(&s))
                    .map_err(|why| Problem::new(Code::Conflict, why))?;
                if fingerprint(&after, &now.view) != *seen {
                    return Err(stale_preview());
                }
            }
            crate::upgrade_gate::enforce_cloud(s.cluster.as_deref(), &before, &after)
                .map_err(|why| Problem::new(Code::UpgradeRequired, why))?;
            let mut next = stored_cloud(&state);
            if let Some(on) = req.enabled {
                next.sync.enabled = on;
            }
            if !lists_by_file {
                next.sync.lists.clone_from(&after.cloud.sync.lists);
            }
            let val = serde_json::to_string(&next).map_err(|e| Problem::internal(e.to_string()))?;
            let now = crate::pipeline::unix_now();
            let by = caller.actor.name.clone();
            state
                .put_managed(CLOUD_SETTINGS, "default", &val, None, None, now, &by)
                .map(|_| ())
                .map_err(|e| Problem::internal(e.to_string()))
        })
        .await?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        if src.reload.send(tx).await.is_ok() {
            let _ = rx.await;
        }
        src.cloud.refresh_config(&src.config.load_full());
    }
    status(src).await
}
