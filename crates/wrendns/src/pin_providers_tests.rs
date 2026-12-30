// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-016, CLU-013 (ADR-1235) — a pin, an aborted rollout and the release of a pin keep the
//! sign-in providers of now, on the primary and on a replica.

use super::*;
use crate::credential_tests::Harness;

/// Which providers `cfg` has from the UI: ID, role for everyone else, and the group rules.
fn providers(cfg: &Config) -> Vec<(String, Option<wrendns_config::UserRole>, usize)> {
    let mut v: Vec<_> = cfg
        .auth
        .oidc
        .managed_provider
        .iter()
        .map(|p| (p.id.to_string(), p.default_role, p.role.len()))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn put(h: &Harness, id: &str, role: &str, groups: &[&str], ts: u64) {
    let rules: Vec<_> = groups
        .iter()
        .map(|g| serde_json::json!({"group": g, "role": "admin"}))
        .collect();
    let body = serde_json::json!({
        "issuer": "https://idp.example", "client_id": "wrendns", "name": id,
        "default_role": role, "role": rules,
    });
    let kind = crate::managed::OIDC_PROVIDER;
    let state = h.auth.state();
    state
        .put_managed(kind, id, &body.to_string(), None, None, ts, "t")
        .unwrap();
}

/// What a replica that has applied the version published now serves.
fn on_replica(p: &Primary, m: &ClusterManifest) -> Config {
    let dir = tempfile::tempdir().unwrap();
    let mut file = Config::default();
    file.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let urls = vec!["https://127.0.0.1:1".to_owned()];
    let mut id = node::Identity::init(dir.path(), "home", urls, "n").unwrap();
    id.save_role(node::Role::Replica, 1).unwrap();
    let (from, to) = (
        p.store.as_ref().unwrap(),
        BlobStore::open(dir.path()).unwrap(),
    );
    for b in std::iter::once(&m.config).chain(&m.node_managed) {
        to.put(b, &from.read(b).unwrap()).unwrap();
    }
    let applied = node::dir_of(dir.path()).join(APPLIED);
    std::fs::write(applied, serde_json::to_vec(m).unwrap()).unwrap();
    effective(&file)
}

/// REQ: API-016, CLU-013 (ADR-1235) — a removed provider, a lower role for everyone else and a dropped
/// group rule stay so, and a provider added since stays, after a pin to the version from before, after
/// an abort that goes back to it, and after the release.
#[tokio::test]
async fn api_016_a_pin_keeps_the_sign_in_providers_of_now() {
    use wrendns_config::UserRole::{Admin, Viewer};
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let nodes = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
    let h = crate::credential_tests::harness_in("", Some(Arc::clone(&nodes.primary)));
    let urls = vec!["https://127.0.0.1:1".to_owned()];
    node::Identity::init(h.dir_path(), "home", urls, "n").unwrap();
    put(&h, "home", "admin", &["dns-admins", "ops"], 1);
    put(&h, "old", "admin", &[], 1);
    let mut p = Primary::open(Arc::clone(&nodes.primary), Arc::clone(&h.src), false).unwrap();
    let (_, epoch) = nodes.primary.role();
    assert!(p.pass(epoch).await);
    let before = (epoch, p.last.seq);
    let published = || -> ClusterManifest {
        serde_json::from_slice(&nodes.primary.published().unwrap().json).unwrap()
    };
    let first = [
        ("home".to_owned(), Some(Admin), 2),
        ("old".to_owned(), Some(Admin), 0),
    ];
    assert_eq!(providers(&on_replica(&p, &published())), first);

    let state = h.auth.state();
    let kind = crate::managed::OIDC_PROVIDER;
    state.delete_managed(kind, "old", None).unwrap();
    put(&h, "home", "viewer", &["dns-admins"], 2);
    put(&h, "new", "viewer", &[], 2);
    assert!(p.pass(epoch).await);
    let now = [
        ("home".to_owned(), Some(Viewer), 1),
        ("new".to_owned(), Some(Viewer), 0),
    ];
    let file = h.src.file_config.load_full();
    for outcome in [rollout::outcome::PINNED_TO, rollout::outcome::ABORTED] {
        p.pin(epoch, before, "admin", "test", outcome, None)
            .await
            .unwrap();
        assert!(pinned_file(&p), "pinned");
        assert_eq!(providers(&on_replica(&p, &published())), now, "{outcome}");
        assert_eq!(providers(&effective(&file)), now, "{outcome}: primary");
        // And in the passes after it.
        assert!(p.pass(epoch).await);
        assert_eq!(providers(&on_replica(&p, &published())), now, "{outcome}");
    }
    p.unpin("admin").await.unwrap();
    assert!(p.pass(epoch).await);
    assert!(!pinned_file(&p), "released");
    assert_eq!(providers(&on_replica(&p, &published())), now);
    assert_eq!(providers(&effective(&file)), now);
    let _ = nodes.stop.send(true);
}

fn pinned_file(p: &Primary) -> bool {
    p.cdir.join(rollout::PINNED).is_file()
}

/// REQ: API-016, CLU-013 (ADR-1235) — a pinned primary that can't read its own entries has no provider
/// from the UI, not the pinned version's.
#[test]
fn api_016_an_earlier_provider_never_stands_in_for_an_unreadable_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.auth.oidc.managed_provider = vec![
        serde_json::from_value(serde_json::json!({
            "id": "old", "issuer": "https://idp.example", "client_id": "wrendns",
            "default_role": "admin",
        }))
        .unwrap(),
    ];
    let path = dir.path().join("state.db");
    for broken in [false, true] {
        if broken {
            std::fs::write(&path, "not a database, and long enough to be read as one").unwrap();
        }
        let mut c = cfg.clone();
        crate::node_managed::providers_of_now(&mut c, &path);
        assert_eq!(providers(&c), [], "{broken}");
    }
}
