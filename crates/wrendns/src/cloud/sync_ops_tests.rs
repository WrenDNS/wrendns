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
    // As the API: a request with a preview comes with a new sign-in.
    let recent = req.preview.is_some();
    update(Arc::clone(&p.src), caller, req, recent).await?;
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

// ADR-1191 point 10: whoever may write lists cannot use an admin's tick for another text: not by
// pointing the list elsewhere, nor by making another list of the same name.
#[tokio::test]
async fn cld_922_an_operator_or_an_agent_never_moves_a_tick() {
    use wrendns_api::{Backend as _, ManagedKind, ManagedWrite};
    let p = node("").await;
    link(&p).await;
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&p.src),
    };
    let write = async |agent: Option<&str>, body: Option<serde_json::Value>| {
        let done = backend
            .write_managed(ManagedWrite {
                kind: ManagedKind::List,
                name: "typed".into(),
                body,
                dry_run: false,
                expect: None,
                by: "someone".into(),
                simulate: None,
                role: Some(wrendns_api::auth::Role::Operator),
                role_name: None,
                session: agent.is_none(),
                agent: agent.map(str::to_owned),
                origin: None,
                node_view: None,
            })
            .await;
        // Saved; the harness has no server for the reload.
        if let Err(e) = done {
            assert!(e.detail.contains("was saved"), "{}", e.detail);
        }
        let file = p.src.file_config.load_full();
        let mut cfg = (**p.src.config.load()).clone();
        cfg.list = crate::managed::effective(&file).list;
        p.src.config.store(Arc::new(cfg));
    };
    let state = async || {
        let s = status(Arc::clone(&p.src)).await.unwrap();
        let of = s.lists.iter().find(|l| l.name == "typed");
        (s.ticked.len(), of.map(|l| l.state.clone()))
    };
    let allow = async || {
        let with = seen(&p, &["typed"]).await;
        put(&p, tick(&["typed"], Some(with))).await.unwrap();
        assert_eq!(state().await.0, 1);
    };
    let secret = serde_json::json!({"url": "https://lists.example.org/a.txt?key=1"});
    for agent in [None, Some("bot")] {
        allow().await;
        write(agent, Some(secret.clone())).await;
        assert_eq!(state().await, (0, Some("private".into())), "{agent:?}");
        allow().await;
        // Deleted, and another list of that name.
        write(agent, None).await;
        let other = serde_json::json!({"rules": ["||private.example^"]});
        write(agent, Some(other)).await;
        assert_eq!(state().await, (0, Some("private".into())), "{agent:?}");
    }
    // The next change of an admin takes the old tick away, and does not bring it back.
    let keep = put(&p, tick(&["typed"], None)).await.unwrap_err();
    assert!(keep.detail.contains("`preview`"), "{}", keep.detail);
    p.stop.send(true).ok();
}

// The preview's fingerprint is of the source too: a list that points elsewhere since then is not
// allowed by an agreement to the old one.
#[tokio::test]
async fn cld_922_the_agreement_is_for_the_source_that_was_shown() {
    let p = node("").await;
    link(&p).await;
    let with = seen(&p, &["typed"]).await;
    let other = "[[list]]\nname = \"typed\"\nurl = \"https://lists.example.org/a.txt?key=1\"\n";
    let list = toml::from_str::<Config>(other).unwrap().list;
    change(&p, |c| c.list = list);
    let e = put(&p, tick(&["typed"], Some(with))).await.unwrap_err();
    assert_eq!(e.code, Code::PreviewStale);
    // And a request that widens without the sign-in is refused under the lock.
    let caller = CloudCaller {
        actor: Actor::system("admin"),
        remote: None,
        relayed: false,
    };
    let now = seen(&p, &["typed"]).await;
    let req = tick(&["typed"], Some(now));
    let e = update(Arc::clone(&p.src), caller, req, false).await;
    assert_eq!(e.unwrap_err().code, Code::ReauthRequired);
    p.stop.send(true).ok();
}

// A device has its local name beside the ID, in the part that stays home.
#[tokio::test]
async fn cld_922_the_preview_names_devices_for_the_admin_only() {
    let p = node("").await;
    let id = "dev_00000000000000000000000000000001";
    change(&p, |c| {
        let t =
            format!("[[client]]\nname = \"Annas phone\"\nid = \"{id}\"\nmatch = [\"192.0.2.1\"]\n");
        c.client = toml::from_str::<Config>(&t).unwrap().client;
        c.device_key = vec![wrendns_config::device_key::DeviceKey {
            key_id: [1; 16],
            device: id.into(),
            secret: wrendns_config::device_key::KeySecret::DohSha256([2; 32]),
            created: 1,
            until: 0,
        }];
    });
    let mut v = preview(Arc::clone(&p.src), CloudSyncPreviewRequest::default())
        .await
        .unwrap();
    assert_eq!(v.devices[0].device_id, id);
    assert_eq!(v.devices[0].doh_keys, 1);
    let home = std::mem::take(&mut v.stays_home);
    assert_eq!(home.device_names[id], "Annas phone");
    assert!(!serde_json::to_string(&v).unwrap().contains("Anna"));
    p.stop.send(true).ok();
}
