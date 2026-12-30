// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-003, CLU-010 (issue #558; ADR-1234) — companion tokens in a cluster: two nodes
//! with their own databases, joined over a real mutual-TLS stream, and the replica's own API as the
//! way in. The identity sync runs only where a test calls for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth::CompanionTokenState;
use wrendns_cluster::gate::own_features;

use crate::credential_tests::Harness;
use crate::identity_forward_tests::{Two, as_session, as_token, sign_in};
use crate::secrets_api_tests::{GATE, pair, pair_both_features};

const HUB: &str = r#"
[[companion]]
id = "hub"
label = "Hub"
upstream = "https://hub.home.example.net"
address = ["192.0.2.40"]
scopes = ["companion:self", "dns:queries:read"]
pages = [{ id = "home", label = "Overview", path = "/" }]
"#;
pub(crate) const ISSUE: &str = "/api/v1/companions/hub/token";
pub(crate) const KEYS: &str = "/api/v1/companions/self/keys";
const PULL: &str = "/api/v1/companions/self/token/rotated";
const TOKENS: &str = "companion.tokens";

pub(crate) async fn two() -> Two {
    let t = Two::with(
        pair("1.2.0", "1.2.0").await,
        HUB,
        true,
        Duration::from_secs(20),
    );
    // The primary asks the members for their addresses and keys; they answer a member that they know,
    // which the member list in the primary's first version brings.
    let members = t.nodes.primary.identity.registry();
    t.nodes.replica.identity.save_registry(&members).unwrap();
    crate::http::serve_peers(&t.replica.src);
    t
}

fn stored(h: &Harness) -> Option<String> {
    h.auth.state().meta_get(TOKENS).unwrap()
}

fn state(h: &Harness) -> Option<CompanionTokenState> {
    h.auth.companion_token_states().get("hub").copied()
}

/// What `h` answers a companion that calls with `token`.
async fn call(h: &Harness, token: &str, method: &str, uri: &str) -> (u16, Value) {
    let (s, v) = as_token(h, token, method, uri, Value::Null).await;
    (s.as_u16(), v)
}

async fn works(h: &Harness, token: &str) -> bool {
    let (s, v) = call(h, token, "GET", KEYS).await;
    let refused = v["code"] == "token_invalid" || (s == 503 && v["code"] == "unavailable");
    assert!(s == 200 || refused, "{s} {v}");
    s == 200
}

fn token_of(bundle: &Value) -> String {
    bundle["token"].as_str().expect("a token").to_owned()
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

/// REQ: API-906, CLU-003 — a bundle made on a replica: the primary makes and keeps its token, names
/// both members in it, and the token works on both nodes before the identity sync and after it.
#[tokio::test]
async fn api_906_a_bundle_made_on_a_replica_works_on_every_node() {
    let t = two().await;
    let bundle = t.ok("POST", ISSUE, Value::Null).await;
    let token = token_of(&bundle);
    assert_eq!(bundle["companion_id"], "hub");
    assert_eq!(bundle["members"].as_array().unwrap().len(), 2, "{bundle}");
    assert_eq!(bundle["jwks"]["keys"].as_array().unwrap().len(), 2);
    let made = stored(&t.primary).expect("kept on the primary");
    assert!(made.contains(&token[4..20]));
    assert!(stored(&t.replica).is_none(), "the sync brings it");
    for (synced, h) in [(false, &t.replica), (false, &t.primary), (true, &t.replica)] {
        if synced {
            t.sync();
        }
        assert!(works(h, &token).await, "synced: {synced}");
    }
    assert!(works(&t.primary, &token).await);
    for h in [&t.primary, &t.replica] {
        assert!(!h.audit_text().contains(&token[21..]), "no secret there");
    }
    assert!(t.primary.audit_text().contains("companion.token_rotated"));
    // The registry's issuer is the primary's, on both nodes.
    let me = call(&t.replica, &token, "GET", "/api/v1/companions/self").await;
    assert_eq!(me.1["issuer"], bundle["issuer"], "{}", me.1);
    t.stop();
}

/// REQ: API-906, CLU-003 — pairing again from the replica: the new token works everywhere at once, the
/// old one ends on the primary at once and on the replica with the sync.
#[tokio::test]
async fn api_906_pairing_again_from_a_replica_replaces_the_token() {
    let t = two().await;
    let first = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    t.sync();
    assert!(works(&t.replica, &first).await);
    let second = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    assert!(works(&t.primary, &second).await && works(&t.replica, &second).await);
    assert!(!works(&t.primary, &first).await);
    t.sync();
    for h in [&t.primary, &t.replica] {
        assert!(works(h, &second).await);
        assert!(!works(h, &first).await);
    }
    t.stop();
}

/// REQ: API-906, CLU-003 — without the primary there is no bundle: 503, and nothing was changed.
#[tokio::test]
async fn api_906_no_bundle_without_the_primary() {
    let t = two().await;
    let token = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    t.sync();
    let before = stored(&t.primary);
    t.stop();
    until("the replica loses the primary", || {
        t.nodes.replica.reachable_primary().is_none()
    })
    .await;
    let (s, v) = t.ask("POST", ISSUE, Value::Null).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("nothing was changed")
    );
    assert!(v.get("token").is_none(), "{v}");
    assert_eq!(stored(&t.primary), before);
    assert!(works(&t.replica, &token).await, "the paired one goes on");
    assert!(!works(&t.replica, &format!("wdt_{}_x", "A".repeat(16))).await);
}

/// REQ: API-906, CLU-003 — the primary took the request and gave no answer: 504, no bundle.
#[tokio::test]
async fn api_906_no_bundle_without_an_answer() {
    let nodes = pair("1.2.0", "1.2.0").await;
    let took = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&took);
    nodes.primary.set_rpc_handler(Arc::new(move |_, kind, _| {
        if kind == crate::identity_forward::KIND {
            n.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(std::future::pending())
    }));
    let t = Two::with(nodes, HUB, false, Duration::from_millis(300));
    let (s, v) = t.ask("POST", ISSUE, Value::Null).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{v}");
    assert_eq!(v["code"], "outcome_unknown", "{v}");
    assert!(v.get("token").is_none(), "{v}");
    assert!(
        v["hint"].as_str().unwrap().contains("make a new one"),
        "{v}"
    );
    assert_eq!(took.load(Ordering::SeqCst), 1);
    assert!(stored(&t.replica).is_none());
    t.stop();
}

/// REQ: API-906, CLU-010 — an older primary: one that forwards nothing, and one that forwards identity
/// changes but not this one. The replica says where to make the bundle and sends nothing.
#[tokio::test]
async fn api_906_an_older_primary_keeps_the_409() {
    let _turn = GATE.lock().await;
    let before: Vec<String> = own_features()
        .into_iter()
        .filter(|f| f != "companion_tokens")
        .collect();
    for features in [Vec::new(), before] {
        let old = pair_both_features("1.1.0", "1.2.0", Some(features), None).await;
        let t = Two::with(old, HUB, true, Duration::from_secs(5));
        let (s, v) = t.ask("POST", ISSUE, Value::Null).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert!(v["hint"].as_str().unwrap().contains("attic.example"), "{v}");
        assert!(stored(&t.primary).is_none() && stored(&t.replica).is_none());
        assert!(!t.primary.audit_text().contains("identity.forwarded"));
        t.stop();
    }
}

/// REQ: API-906, CLU-003 — a companion that calls only the replica is paired on every node: the replica
/// shows it at once, tells the primary, and the sync takes it on. The replica itself stores nothing,
/// not even when its configuration changes the companion.
#[tokio::test]
async fn api_906_the_first_call_marks_the_companion_as_paired_everywhere() {
    let t = two().await;
    let token = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    t.sync();
    let copy = stored(&t.replica);
    assert_eq!(state(&t.primary), Some(CompanionTokenState::AwaitingPair));
    assert_eq!(state(&t.replica), Some(CompanionTokenState::AwaitingPair));
    assert!(works(&t.replica, &token).await);
    assert_eq!(state(&t.replica), Some(CompanionTokenState::Paired));
    until("the primary hears of it", || {
        state(&t.primary) == Some(CompanionTokenState::Paired)
    })
    .await;
    let policy = wrendns_api::auth::CompanionTokenPolicy {
        enabled: false,
        scopes: vec!["companion:self".into()],
        link: false,
    };
    t.replica
        .auth
        .sync_companion_tokens([("hub".to_owned(), policy)].into())
        .unwrap();
    let (s, v) = call(&t.replica, &token, "GET", KEYS).await;
    assert_eq!((s, v["code"].as_str()), (401, Some("companion_disabled")));
    assert_eq!(stored(&t.replica), copy, "the primary's copy, untouched");
    t.sync();
    assert!(
        !stored(&t.replica)
            .unwrap()
            .contains("\"awaiting_pair\":true")
    );
    t.stop();
}

/// REQ: API-906 (§8.5) — a rotated token is pulled once in the whole cluster, also through a replica;
/// a second pull on the other node revokes both tokens there and here.
#[tokio::test]
async fn api_906_a_rotated_token_is_pulled_once_in_the_cluster() {
    let t = two().await;
    let old = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    assert!(works(&t.primary, &old).await);
    let now = crate::companion_keys::now_secs();
    let rotate = || {
        let scopes = ["companion:self".to_owned()];
        t.primary
            .auth
            .rotate_companion_token_on_member_removal("hub", &scopes, now)
            .unwrap()
    };
    rotate();
    t.sync();
    let (s, v) = call(&t.replica, &old, "GET", KEYS).await;
    assert_eq!((s, v["code"].as_str()), (401, Some("token_rotated")));
    let (s, v) = call(&t.replica, &old, "POST", PULL).await;
    assert_eq!(s, 200, "{v}");
    let new = token_of(&v);
    for h in [&t.primary, &t.replica] {
        assert!(works(h, &new).await);
        assert!(!h.audit_text().contains(&new[21..]));
    }
    // Before the sync, by whoever else holds the old token.
    let (s, v) = call(&t.replica, &old, "POST", PULL).await;
    assert_eq!((s, v["code"].as_str()), (409, Some("token_already_pulled")));
    t.sync();
    for h in [&t.primary, &t.replica] {
        assert!(!works(h, &new).await && !works(h, &old).await);
    }

    // Without the primary nobody gets it, and it still waits.
    let old = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    rotate();
    t.sync();
    let waiting = stored(&t.primary);
    t.stop();
    until("the replica loses the primary", || {
        t.nodes.replica.reachable_primary().is_none()
    })
    .await;
    let (s, v) = call(&t.replica, &old, "POST", PULL).await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(stored(&t.primary), waiting);
}

/// A removal of `node` that the replica asks the primary for. Whether it took place.
async fn remove(t: &Two, node: &str, dry_run: bool) -> bool {
    let peer = t.nodes.replica.identity.meta.node_id.clone();
    let body = json!({"node": node, "force": true, "dry_run": dry_run, "by": "root"});
    let answer = crate::node_removal::handle(
        Arc::clone(&t.primary.src),
        Arc::clone(&t.nodes.primary),
        peer,
        body.to_string().into_bytes(),
    )
    .await
    .unwrap();
    let v: Value = serde_json::from_slice(&answer).unwrap();
    v.to_string().contains("\"removed\":true")
}

/// REQ: API-906 (§8.5) — only the primary makes new tokens after a member's removal, once, and only for a
/// removal that took place: not for a dry run or a refused one that a replica asked for.
#[tokio::test]
async fn api_906_only_a_removal_on_the_primary_rotates_the_tokens() {
    let t = two().await;
    let token = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    t.sync();
    let before = stored(&t.primary);
    let own = t.nodes.replica.identity.meta.node_id.clone();
    crate::companion_keys::on_member_removed(&t.replica.src, "0011");
    assert_eq!(stored(&t.replica), before);
    for (node, dry_run) in [(own.as_str(), true), ("nobody", false)] {
        assert!(!remove(&t, node, dry_run).await);
        assert_eq!(stored(&t.primary), before, "{node}, dry run: {dry_run}");
    }
    assert!(remove(&t, &own, false).await);
    let after = stored(&t.primary);
    assert_ne!(after, before);
    let (s, v) = call(&t.primary, &token, "GET", KEYS).await;
    assert_eq!((s, v["code"].as_str()), (401, Some("token_rotated")));
    // Told twice, and looked at by the publisher: still the one rotation.
    crate::companion_keys::on_member_removed(&t.primary.src, &own);
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    assert_eq!(stored(&t.primary), after);
    let (s, v) = call(&t.primary, &token, "POST", PULL).await;
    assert_eq!(s, 200, "{v}");
    t.stop();
}

/// REQ: API-906, CLU-005 (ADR-1234) — a primary that has lost its lease and an emergency primary change no
/// companion token, because the cluster would not get it: no bundle, no pull, no rotation. The first
/// refuses a node's removal as well. The second takes it, and the next primary makes up the rotation.
#[tokio::test]
async fn api_906_a_primary_whose_tokens_go_nowhere_changes_none() {
    use wrendns_cluster::node::Role;
    for emergency in [false, true] {
        let t = two().await;
        let token = token_of(&t.ok("POST", ISSUE, Value::Null).await);
        assert!(crate::companion_keys::rotate_owed(&t.primary.src));
        let scopes = ["companion:self".to_owned()];
        t.primary
            .auth
            .rotate_companion_token_on_member_removal(
                "hub",
                &scopes,
                crate::companion_keys::now_secs(),
            )
            .unwrap();
        t.sync();
        let before = stored(&t.primary);
        let cluster = &t.nodes.primary;
        if emergency {
            cluster.set_role(Role::Emergency, cluster.role().1).unwrap();
        } else {
            cluster.begin_lease();
        }
        for h in [&t.primary, &t.replica] {
            let (s, v) = call(h, &token, "POST", PULL).await;
            assert_eq!(s, 503, "emergency: {emergency}: {v}");
            let root = sign_in(h, "root");
            let (s, v) = as_session(h, &root, "POST", ISSUE, Value::Null).await;
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
            assert!(v.get("token").is_none(), "{v}");
        }
        let own = t.nodes.replica.identity.meta.node_id.clone();
        assert_eq!(remove(&t, &own, false).await, emergency);
        assert!(!crate::companion_keys::rotate_owed(&t.primary.src));
        assert_eq!(stored(&t.primary), before, "emergency: {emergency}");
        if emergency {
            cluster
                .set_role(Role::Primary, cluster.role().1 + 1)
                .unwrap();
            assert!(crate::companion_keys::rotate_owed(&t.primary.src));
            let after = stored(&t.primary);
            assert_ne!(after, before, "made up");
            assert!(crate::companion_keys::rotate_owed(&t.primary.src));
            assert_eq!(stored(&t.primary), after, "once");
        }
        t.stop();
    }
}

/// REQ: API-906, CLU-010 (ADR-1234) — after an upgrade the nodes removed long ago are no reason for new
/// tokens.
#[tokio::test]
async fn api_906_older_removals_rotate_nothing() {
    let t = two().await;
    let token = token_of(&t.ok("POST", ISSUE, Value::Null).await);
    t.nodes.primary.identity.add_removed("0011").unwrap();
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    assert!(works(&t.primary, &token).await);
    t.nodes.primary.identity.add_removed("0022").unwrap();
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    let (_, v) = call(&t.primary, &token, "GET", KEYS).await;
    assert_eq!(v["code"], "token_rotated", "a new one does");
    t.stop();
}

/// REQ: API-906 (ADR-1234) — the removed nodes are on record before the first companion is: a removal that
/// is still owed when it has been paired rotates its token.
#[tokio::test]
async fn api_906_removals_are_recorded_without_a_companion() {
    let t = Two::new().await;
    let identity = &t.nodes.primary.identity;
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    assert!(stored(&t.primary).unwrap().contains("\"rotated_for\":[]"));
    identity.add_removed("0011").unwrap();
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    assert!(
        stored(&t.primary)
            .unwrap()
            .contains("\"rotated_for\":[\"0011\"]")
    );

    let mut cfg = (*t.primary.src.config.load_full()).clone();
    cfg.companion =
        crate::credential_tests::config(&crate::credential_tests::planted_toml(HUB)).companion;
    t.primary.src.config.store(Arc::new(cfg));
    let now = crate::companion_keys::now_secs();
    let scopes = ["companion:self".to_owned()];
    let token = t.primary.auth.issue_companion_token("hub", &scopes, now);
    let token = token.unwrap();
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    assert!(
        works(&t.primary, &token).await,
        "the earlier removal is done"
    );
    identity.add_removed("0022").unwrap();
    assert!(crate::companion_keys::rotate_owed(&t.primary.src));
    let (_, v) = call(&t.primary, &token, "GET", KEYS).await;
    assert_eq!(v["code"], "token_rotated");
    t.stop();
}

/// REQ: CLU-003, API-906 (ADR-1234) — the running replication: a demoted node changes no identity from that
/// moment, though it has followed nobody yet; promoted again it does. The publisher makes up an owed
/// rotation by itself.
#[tokio::test]
async fn clu_003_a_demoted_node_changes_no_identity() {
    use wrendns_cluster::node::Role;
    let t = two().await;
    t.ok("POST", ISSUE, Value::Null).await;
    let (h, cluster) = (&t.primary, &t.nodes.primary);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    crate::replication::start(cluster, Vec::new(), &h.src, h.src.reload.clone(), &stopped);
    let settled = || stored(h).unwrap().contains("rotated_for");
    until("the publisher looks at the removed nodes", settled).await;
    let before = stored(h);
    cluster.identity.add_removed("0011").unwrap();
    until("the owed rotation", || stored(h) != before).await;

    cluster.set_role(Role::Replica, cluster.role().1).unwrap();
    until("the demotion", || h.auth.identity_primary().is_some()).await;
    let root = sign_in(h, "root");
    let body = json!({"name": "x", "scope": "read"});
    let (s, v) = as_session(h, &root, "POST", "/api/v1/tokens", body.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    cluster
        .set_role(Role::Primary, cluster.role().1 + 1)
        .unwrap();
    until("the promotion", || h.auth.identity_primary().is_none()).await;
    let (s, v) = as_session(h, &root, "POST", "/api/v1/tokens", body).await;
    assert!(s.is_success(), "{v}");
    let _ = stop.send(true);
    t.stop();
}

/// REQ: API-906 — the Companions page names the members that don't hold the current token, on both
/// nodes: before the sync the replica, and the primary when only a replica has one (what a bundle made
/// on a replica left behind before this).
#[tokio::test]
async fn api_906_the_origins_status_names_the_members_without_the_token() {
    let t = two().await;
    let missing = async |h: &Harness| -> Value {
        let s = sign_in(h, "root");
        let uri = "/api/v1/companions/origins";
        let (st, v) = as_session(h, &s, "GET", uri, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        v["tokenMissing"]["hub"].clone()
    };
    assert_eq!(missing(&t.primary).await, Value::Null, "never paired");
    t.ok("POST", ISSUE, Value::Null).await;
    for h in [&t.primary, &t.replica] {
        assert_eq!(missing(h).await.as_array().map(Vec::len), Some(1));
    }
    t.sync();
    assert_eq!(missing(&t.primary).await, Value::Null);
    t.primary.auth.state().meta_set(TOKENS, None).unwrap();
    assert_eq!(missing(&t.replica).await.as_array().map(Vec::len), Some(1));
    t.stop();
}

/// REQ: CLU-003 — a restarted replica knows its primary from the last version it applied, before the
/// next one arrives: a node that never followed one doesn't.
#[test]
fn clu_003_a_restarted_replica_knows_its_primary() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = wrendns_config::Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    assert_eq!(crate::replication::last_identity_primary(&cfg), None);
    let cluster = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cluster).unwrap();
    let mut m = wrendns_cluster::sync::ClusterManifest {
        primary: "0011".into(),
        ..Default::default()
    };
    let write = |m: &wrendns_cluster::sync::ClusterManifest| {
        std::fs::write(
            cluster.join(crate::replication::APPLIED),
            serde_json::to_vec(m).unwrap(),
        )
        .unwrap();
    };
    write(&m);
    let state = wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap();
    let auth =
        wrendns_api::auth::Auth::new(Arc::new(state), wrendns_api::auth::Settings::default());
    let at_start = || crate::replication::identity_primary_at_start(&cfg, &auth);
    assert_eq!(at_start(), None);
    // REQ: API-906 (ADR-1236 point 9) — a restored store with a primary's tokens, without a version.
    auth.companion_tokens_coming("a hash").unwrap();
    assert_eq!(at_start().as_deref(), Some(""));
    auth.sync_companion_tokens([].into()).unwrap();
    assert_eq!(at_start(), None, "the tokens are its own again");
    // A primary that was demoted and restarted before it followed anybody.
    std::fs::write(cluster.join("published.json"), "{}").unwrap();
    assert_eq!(at_start().as_deref(), Some(""));
    m.identities = Some(wrendns_cluster::sync::blob_ref("identities.json", b"{}"));
    write(&m);
    assert_eq!(
        crate::replication::last_identity_primary(&cfg).as_deref(),
        Some("0011")
    );
}
