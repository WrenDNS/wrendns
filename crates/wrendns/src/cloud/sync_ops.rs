// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4; ADR-1191) — `[cloud.sync]` for the API: what goes and what stays
//! home, the preview, and the change. An admin agrees to the view that the page showed: a change that
//! lets more leave the house names the preview's fingerprint, and is refused when the policy is
//! another one by now.

use std::sync::Arc;

use wrendns_api::cloud_api::CloudCaller;
use wrendns_api::cloud_sync_api::{
    CloudSyncDevice, CloudSyncEntry, CloudSyncList, CloudSyncLocal, CloudSyncOmitted,
    CloudSyncPreview, CloudSyncPreviewList, CloudSyncPreviewRequest, CloudSyncRequest,
    CloudSyncStatus,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{CloudSyncTick, Config, SafeString};
use wrendns_tunnel::cloud::{CloudViewSigned, Owner, privacy_level, view_bytes};

use super::identity::Fingerprint;
use super::runtime::hex_bytes;
use super::view::{Built, Internal, code, shared_by_itself, source_digest, ticked};
use super::{sync, view_source};
use crate::http::Sources;
use crate::managed::{CLOUD_SETTINGS, cloud_file_sets, stored_cloud};

/// The view of `cfg` with nothing in it that changes by itself: no order, no time, no owner. Two of
/// them are equal exactly when the same policy would be sent.
fn plain_view(cfg: &Config, file: &Config, now: u64) -> Result<Built, String> {
    let nobody = Owner {
        tenant_id: Vec::new(),
        cluster_id: Vec::new(),
    };
    let mut b = view_source::view_of(cfg, file, &nobody, (0, 0, 0), now)?;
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
            state: if *why == code::LIST_NOT_SHARED {
                "private"
            } else {
                "unavailable"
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

/// Reads files: call on a blocking thread.
fn linked(src: &Sources) -> bool {
    let Some(c) = src.cluster.as_ref() else {
        return false;
    };
    let id = sync::identity_of(src, c).ok();
    id.filter(super::identity::Identity::has_binding)
        .and_then(|i| i.load_binding().ok().flatten())
        .is_some_and(|f| f.state.unlink.is_none())
}

fn status_now(src: &Sources) -> CloudSyncStatus {
    let (cfg, file) = (src.config.load_full(), src.file_config.load_full());
    let mut out = CloudSyncStatus {
        linked: linked(src),
        enabled: cfg.cloud.sync.enabled,
        enabled_by_file: cloud_file_sets(&file, "cloud.sync.enabled"),
        lists_by_file: cloud_file_sets(&file, "cloud.sync.lists"),
        ticked: (cfg.list.iter())
            .filter(|l| ticked(&cfg, l))
            .map(|l| l.name.to_string())
            .collect(),
        ..CloudSyncStatus::default()
    };
    match plain_view(&cfg, &file, crate::pipeline::unix_now()) {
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
        let b = plain_view(&cfg, &file, crate::pipeline::unix_now())
            .map_err(|why| Problem::new(Code::Conflict, why))?;
        Ok(shown(&cfg, &b.view))
    })
    .await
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
                let now = plain_view(&after, &file, crate::pipeline::unix_now())
                    .map_err(|why| Problem::new(Code::Conflict, why))?;
                if fingerprint(&after, &now.view) != *seen {
                    return Err(Problem::new(
                        Code::PreviewStale,
                        "the policy is not the one of the preview any more; nothing was changed",
                    )
                    .hint("Look at the new preview, then agree again."));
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
