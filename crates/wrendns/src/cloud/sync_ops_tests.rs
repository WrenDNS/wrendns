// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4) — the change of `[cloud.sync]`: what an admin agrees to is what
//! was shown.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::sync::Arc;

use wrendns_api::auth::{Actor, Auth, Settings};
use wrendns_api::cloud_api::CloudCaller;
use wrendns_api::cloud_sync_api::{CloudSyncPreviewRequest, CloudSyncRequest, CloudSyncStatus};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_store::state::State;

use super::cluster_key_tests::link;
use super::cluster_ops_tests::{NodeHarness, start_primary};
use super::sync_ops::{preview, status, update};

/// A primary with a state database, a typed list and a rule.
async fn node(file: &str) -> NodeHarness {
    let (p, _) = start_primary("pi-a").await;
    let s = State::open(&p.dir.path().join("state.db")).unwrap();
    let auth = Auth::new(Arc::new(s), Settings::default());
    assert!(p.src.auth.set(Arc::new(auth)).is_ok());
    let more = wrendns_config::Loader::new()
        .toml_str(
            "t",
            format!(
                "[[list]]\nname = \"typed\"\nrules = [\"||a.example^\"]\n\
                 [[rule]]\nid = \"r\"\naction = \"block\"\ndomain = \"x.example\"\n{file}"
            ),
        )
        .load()
        .unwrap()
        .config;
    let mut cfg = (**p.src.config.load()).clone();
    (cfg.list, cfg.rule, cfg.cloud) = (more.list, more.rule, more.cloud);
    cfg.file_set = more.file_set;
    p.src.file_config.store(Arc::new(cfg.clone()));
    p.src.config.store(Arc::new(cfg));
    p
}

/// What a reload does with the stored section. The harness has no server that would.
fn reload(p: &NodeHarness) {
    let stored = crate::managed::stored_cloud(p.src.auth.get().unwrap().state());
    change(p, |c| c.cloud = stored);
}

fn change(p: &NodeHarness, f: impl FnOnce(&mut Config)) {
    let mut cfg = (**p.src.config.load()).clone();
    f(&mut cfg);
    p.src.config.store(Arc::new(cfg));
}

async fn put(p: &NodeHarness, req: CloudSyncRequest) -> Result<CloudSyncStatus, Problem> {
    let caller = CloudCaller {
        actor: Actor::system("admin"),
        remote: None,
        relayed: false,
    };
    update(Arc::clone(&p.src), caller, req).await?;
    reload(p);
    status(Arc::clone(&p.src)).await
}

async fn seen(p: &NodeHarness, lists: &[&str]) -> String {
    let lists = Some(lists.iter().map(ToString::to_string).collect());
    let req = CloudSyncPreviewRequest { lists };
    preview(Arc::clone(&p.src), req).await.unwrap().fingerprint
}

fn on(preview: Option<String>) -> CloudSyncRequest {
    CloudSyncRequest {
        enabled: Some(true),
        preview,
        ..CloudSyncRequest::default()
    }
}

fn tick(lists: &[&str], preview: Option<String>) -> CloudSyncRequest {
    CloudSyncRequest {
        lists: Some(lists.iter().map(ToString::to_string).collect()),
        preview,
        ..CloudSyncRequest::default()
    }
}

// Off by default; on only when linked and with the fingerprint of what would be sent now; off again
// with nothing asked.
#[tokio::test]
async fn cld_922_an_admin_agrees_to_what_was_shown() {
    let p = node("").await;
    let s = status(Arc::clone(&p.src)).await.unwrap();
    assert!(!s.enabled && !s.linked, "{s:?}");
    assert_eq!(s.lists[0].state, "private");

    let shown = seen(&p, &[]).await;
    let e = put(&p, on(Some(shown.clone()))).await.unwrap_err();
    assert!(e.detail.contains("link the cluster"), "{}", e.detail);
    link(&p).await;

    let e = put(&p, on(None)).await.unwrap_err();
    assert!(e.detail.contains("`preview`"), "{}", e.detail);
    // Another rule since the preview.
    change(&p, |c| {
        c.rule[0].domain = wrendns_config::SafeString::new("y.example").unwrap();
    });
    let e = put(&p, on(Some(shown))).await.unwrap_err();
    assert_eq!(e.code, Code::PreviewStale);
    assert!(!status(Arc::clone(&p.src)).await.unwrap().enabled);

    let shown = seen(&p, &[]).await;
    assert!(put(&p, on(Some(shown))).await.unwrap().enabled);
    // Another tick lets more go, also while it is on; the preview is one with that tick.
    let without = seen(&p, &[]).await;
    let e = put(&p, tick(&["typed"], None)).await.unwrap_err();
    assert!(e.detail.contains("`preview`"), "{}", e.detail);
    let with = seen(&p, &["typed"]).await;
    let s = put(&p, tick(&["typed"], Some(with))).await.unwrap();
    assert_eq!((s.ticked.len(), s.enabled), (1, true));
    // This node has no text of it yet: that is said, and the fingerprint is another one all the same.
    assert_eq!(s.lists[0].state, "unavailable");
    assert_ne!(without, seen(&p, &["typed"]).await);

    let off = CloudSyncRequest {
        enabled: Some(false),
        lists: Some(vec![]),
        preview: None,
    };
    let s = put(&p, off).await.unwrap();
    assert!(!s.enabled && s.ticked.is_empty());
    p.stop.send(true).ok();
}

// The preview is the whole view: each entry with its fields, and no name of a device.
#[tokio::test]
async fn cld_922_the_preview_shows_every_entry() {
    let p = node("").await;
    let v = preview(Arc::clone(&p.src), CloudSyncPreviewRequest::default())
        .await
        .unwrap();
    let kinds: Vec<_> = v.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["filter", "group", "rule", "special"]);
    assert_eq!(v.entries[2].body["domain"], "x.example");
    assert!(v.bytes > 0);
    assert_eq!(v.omitted[0].code, "list_not_shared");
    let again = preview(Arc::clone(&p.src), CloudSyncPreviewRequest::default());
    assert_eq!(again.await.unwrap(), v, "nothing in it changes by itself");
    p.stop.send(true).ok();
}

// A file that sets a key wins, and says so.
#[tokio::test]
async fn cld_922_a_key_that_a_file_sets_is_locked() {
    let p = node("[cloud.sync]\nenabled = false\n").await;
    link(&p).await;
    let s = status(Arc::clone(&p.src)).await.unwrap();
    assert!(s.enabled_by_file && !s.lists_by_file);
    let e = put(&p, on(Some(seen(&p, &[]).await))).await.unwrap_err();
    assert!(e.detail.contains("configuration files"), "{}", e.detail);
    p.stop.send(true).ok();
}
