// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-003 (issue #555; ADR-1236 points 9 and 10) — what a missing entry says of a stored
//! companion token. A replica stores the primary's tokens before the configuration that came with them
//! is in force, so it must not tell a healthy companion that it is switched off.

use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::auth::{Auth, Settings};
use wrendns_api::problem::Code;
use wrendns_cluster::node::Role;
use wrendns_cluster::sync::{BlobStore, ClusterManifest, blob_ref};
use wrendns_config::Config;

use crate::companion_links_tests::present;
use crate::companion_pairing_tests::{ISSUE, KEYS, two};
use crate::companions_tests::{Fixture, admin_caller, sample_companion_json};
use crate::credential_tests::Harness;
use crate::identity_forward_tests::{Two, as_token};

/// Records a version of the primary as the last one that `h` applied: with or without the companion, and
/// with the identities `ids`. What `h` serves from it.
fn adopt(h: &Harness, companion: bool, ids: &[u8]) -> Config {
    let mut cfg = (**h.src.config.load()).clone();
    if !companion {
        cfg.companion.clear();
    }
    let dir = std::path::PathBuf::from(cfg.node.data_dir.as_str());
    let shared = serde_json::to_vec(&json!({ "companion": cfg.companion })).unwrap();
    let config = blob_ref("config.json", &shared);
    let store = BlobStore::open(&dir).unwrap();
    store.put(&config, &shared).unwrap();
    let identities = blob_ref("identities.json", ids);
    store.put(&identities, ids).unwrap();
    let m = ClusterManifest {
        config,
        identities: Some(identities),
        ..Default::default()
    };
    let at = wrendns_cluster::node::dir_of(&dir);
    std::fs::create_dir_all(&at).unwrap();
    let applied = at.join(crate::replication::APPLIED);
    std::fs::write(applied, serde_json::to_vec(&m).unwrap()).unwrap();
    cfg
}

/// The start and each reload do this with the configuration that is in force.
fn in_force(t: &Two, auth: &Auth, cfg: &Config) {
    crate::replication::sync_companion_tokens(Some(&t.nodes.replica), auth, cfg);
}

/// The primary's identities reach the replica's store, as the first half of applying a version.
fn tokens_arrive(t: &Two, ids: &[u8]) {
    let hash = blob_ref("identities.json", ids).hash;
    t.replica.auth.companion_tokens_coming(&hash).unwrap();
    t.sync();
    t.replica.auth.forget_companion_answers();
}

async fn call(h: &Harness, token: &str) -> (u16, Option<String>) {
    let (s, v) = as_token(h, token, "GET", KEYS, Value::Null).await;
    (s.as_u16(), v["code"].as_str().map(str::to_owned))
}

fn refused(code: &str) -> (u16, Option<String>) {
    (401, Some(code.to_owned()))
}

/// A replica that has the token and not yet the entry asks the primary, and the companion goes on. With
/// the version in force it answers by itself. Only a version without the entry, as new as the tokens,
/// refuses.
#[tokio::test]
async fn api_906_a_replica_judges_a_missing_entry_only_in_step() {
    let t = two().await;
    let old = adopt(&t.replica, false, b"ids 0");
    in_force(&t, &t.replica.auth, &old);
    let bundle = t.ok("POST", ISSUE, Value::Null).await;
    let token = bundle["token"].as_str().unwrap().to_owned();
    // Known to the primary only, and the entry isn't here: the primary's word counts.
    assert_eq!(call(&t.replica, &token).await.0, 200);

    // First half of the version: the token is here, the entry isn't. A reload for another reason.
    tokens_arrive(&t, b"ids 1");
    in_force(&t, &t.replica.auth, &old);
    assert_eq!(
        call(&t.replica, &token).await.0,
        200,
        "the primary is asked"
    );

    // The version is recorded, and it can't be merged: the node goes on without the entry.
    let new = adopt(&t.replica, true, b"ids 1");
    in_force(&t, &t.replica.auth, &old);
    t.replica.auth.forget_companion_answers();
    assert_eq!(call(&t.replica, &token).await.0, 200);

    // In force. And a later version without the entry.
    in_force(&t, &t.replica.auth, &new);
    assert_eq!(call(&t.replica, &token).await.0, 200);
    let gone = adopt(&t.replica, false, b"ids 1");
    in_force(&t, &t.replica.auth, &gone);
    let off = refused("companion_disabled");
    assert_eq!(call(&t.replica, &token).await, off);

    // Tokens newer than that version, and the primary is away: this node can't tell, and refuses nothing.
    tokens_arrive(&t, b"ids 2");
    t.stop();
    for _ in 0..200 {
        if t.nodes.replica.reachable_primary().is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let cannot_tell = (503, Some("unavailable".to_owned()));
    assert_eq!(call(&t.replica, &token).await, cannot_tell);
    let made_up = format!("wdt_{}_x", "A".repeat(16));
    assert_eq!(call(&t.replica, &made_up).await, cannot_tell);
}

/// The primary applies the rule to the question of a replica: a companion that was taken out of its files.
#[tokio::test]
async fn api_906_the_primary_judges_a_missing_entry_for_a_replica() {
    let t = two().await;
    let bundle = t.ok("POST", ISSUE, Value::Null).await;
    let token = bundle["token"].as_str().unwrap().to_owned();
    let primary = Some(&*t.nodes.primary);
    crate::replication::sync_companion_tokens(primary, &t.primary.auth, &Config::default());
    let off = refused("companion_disabled");
    assert_eq!(call(&t.primary, &token).await, off);
    assert_eq!(call(&t.replica, &token).await, off);
    t.stop();
}

/// A restart between the two halves of a version, and one after it: the mark is in the store. A node that
/// makes the tokens itself, after a failover, has no mark, and is in step with nothing once it follows
/// another primary.
#[tokio::test]
async fn api_906_a_restart_and_a_failover_keep_the_age_of_the_tokens() {
    let t = two().await;
    let bundle = t.ok("POST", ISSUE, Value::Null).await;
    let token = bundle["token"].as_str().unwrap().to_owned();
    let restarted = || {
        let auth = Auth::new(Arc::clone(t.replica.auth.state()), Settings::default());
        auth.set_identity_primary(Some("attic".into()));
        auth
    };
    let old = adopt(&t.replica, false, b"ids 0");
    tokens_arrive(&t, b"ids 1");
    let auth = restarted();
    in_force(&t, &auth, &old);
    assert_eq!(present(&auth, &token), Err(Code::Unavailable));

    let gone = adopt(&t.replica, false, b"ids 1");
    let auth = restarted();
    in_force(&t, &auth, &gone);
    assert_eq!(present(&auth, &token), Err(Code::CompanionDisabled));

    // Promoted: the rule applies with its own configuration. Then demoted, with the old version.
    auth.set_identity_primary(None);
    auth.sync_companion_tokens(crate::companion_keys::token_policies(&gone))
        .unwrap();
    assert_eq!(present(&auth, &token), Err(Code::CompanionDisabled));
    let auth = restarted();
    in_force(&t, &auth, &gone);
    assert_eq!(present(&auth, &token), Err(Code::Unavailable));
    t.stop();
}

const NOTE: &str = "companion.tokens_from";

fn note(auth: &Auth) -> Option<String> {
    auth.state().meta_get(NOTE).unwrap()
}

/// The primary's identities as it publishes them.
fn document(t: &Two) -> Vec<u8> {
    serde_json::to_vec(&t.primary.auth.state().export_identities().unwrap()).unwrap()
}

async fn paired(t: &Two) -> String {
    let bundle = t.ok("POST", ISSUE, Value::Null).await;
    bundle["token"].as_str().unwrap().to_owned()
}

/// The replica takes a version's identities in, by the function that a version goes through.
async fn import(t: &Two, doc: &[u8]) {
    let cfg = t.replica.src.config.load_full();
    let store = BlobStore::open(std::path::Path::new(cfg.node.data_dir.as_str())).unwrap();
    let b = blob_ref("identities.json", doc);
    store.put(&b, doc).unwrap();
    crate::replication::import_identities(&t.replica.src, &store, &b, "attic")
        .await
        .unwrap();
}

/// An upgraded replica that is up to date gets no version, and its store has no note: the last version it
/// applied tells, when it has the very same tokens. Another version's doesn't.
#[tokio::test]
async fn api_906_an_upgraded_replica_finds_where_its_tokens_are_from() {
    let t = two().await;
    let before = document(&t);
    let token = paired(&t).await;
    let doc = document(&t);
    t.sync();
    let auth = &t.replica.auth;
    for (applied, from, want) in [
        (&before, None, Code::Unavailable),
        (&doc, Some(blob_ref("", &doc).hash), Code::CompanionDisabled),
    ] {
        let gone = adopt(&t.replica, false, applied);
        in_force(&t, auth, &gone);
        assert_eq!(note(auth), from);
        assert_eq!(present(auth, &token), Err(want));
    }
    t.stop();
}

/// A replica that was a primary for a while: the same document is taken in again, since the node may
/// have changed its tokens, and the note is back. A note that is missing for another reason is written
/// without a new import.
#[tokio::test]
async fn api_906_a_demotion_with_unchanged_identities_is_in_step_again() {
    let t = two().await;
    let token = paired(&t).await;
    let doc = document(&t);
    let hash = Some(blob_ref("", &doc).hash);
    let gone = adopt(&t.replica, false, &doc);
    let (auth, src) = (&t.replica.auth, &t.replica.src);
    import(&t, &doc).await;
    in_force(&t, auth, &gone);
    assert_eq!(present(auth, &token), Err(Code::CompanionDisabled));

    let role = |r| crate::replication::identities_follow_role(&t.nodes.replica, src, r, false);
    role(Role::Primary);
    auth.sync_companion_tokens([].into()).unwrap();
    assert_eq!(note(auth), None);
    let now = crate::companion_keys::now_secs();
    let own = auth.issue_companion_token("hub", &[], now).unwrap();
    role(Role::Replica);
    in_force(&t, auth, &gone);
    assert_eq!(
        present(auth, &own),
        Err(Code::Unavailable),
        "not from there"
    );
    import(&t, &doc).await;
    in_force(&t, auth, &gone);
    assert_eq!(note(auth), hash);
    assert_eq!(present(auth, &token), Err(Code::CompanionDisabled));

    auth.state().meta_set(NOTE, None).unwrap();
    import(&t, &doc).await;
    assert_eq!(note(auth), hash);
    t.stop();
}

/// A replica that takes over while its tokens are newer than its configuration. As an emergency primary
/// it still can't tell, and keeps the note. As the primary its own configuration decides.
#[tokio::test]
async fn api_906_a_missing_entry_is_judged_again_at_a_change_of_role() {
    let t = two().await;
    let token = paired(&t).await;
    let old = adopt(&t.replica, false, b"ids 0");
    tokens_arrive(&t, b"ids 1");
    let (auth, cluster) = (&t.replica.auth, &t.nodes.replica);
    for (role, want) in [
        (Role::Emergency, Code::Unavailable),
        (Role::Primary, Code::CompanionDisabled),
    ] {
        cluster.set_role(role, cluster.role().1).unwrap();
        crate::replication::identities_follow_role(cluster, &t.replica.src, role, false);
        in_force(&t, auth, &old);
        assert_eq!(present(auth, &token), Err(want), "{role:?}");
        assert_eq!(note(auth).is_some(), role == Role::Emergency);
    }
    // An emergency primary in step tells as a replica does.
    tokens_arrive(&t, b"ids 1");
    let gone = adopt(&t.replica, false, b"ids 1");
    cluster.set_role(Role::Emergency, cluster.role().1).unwrap();
    in_force(&t, auth, &gone);
    assert_eq!(present(auth, &token), Err(Code::CompanionDisabled));
    t.stop();
}

/// The primary's word is kept for a while. When the companion leaves the configuration it is asked
/// again, and doesn't let the companion in for the rest of that time.
#[tokio::test]
async fn api_906_a_removal_ends_the_kept_answer() {
    let t = two().await;
    in_force(&t, &t.replica.auth, &t.replica.src.config.load());
    let token = paired(&t).await;
    assert_eq!(call(&t.replica, &token).await.0, 200, "asked, and kept");
    let gone = adopt(&t.replica, false, b"ids 1");
    let primary = Some(&*t.nodes.primary);
    crate::replication::sync_companion_tokens(primary, &t.primary.auth, &gone);
    assert_eq!(
        call(&t.replica, &token).await.0,
        200,
        "still the kept answer"
    );
    in_force(&t, &t.replica.auth, &gone);
    let off = refused("companion_disabled");
    assert_eq!(call(&t.replica, &token).await, off);
    t.stop();
}

/// REQ: API-906 (ADR-1236 point 10) — an entry that a person adds starts without a pairing, also when the
/// store has a token from an earlier entry of the files with that ID. An entry of the files that comes
/// back keeps its pairing.
#[tokio::test]
async fn api_906_a_new_entry_takes_over_no_token_of_an_earlier_one() {
    let entry = || sample_companion_json("films", "films.home.example.net", "192.0.2.50");
    let fx = Fixture::new(|_, _| {});
    let auth = Arc::clone(fx.src.auth.get().unwrap());
    let now = crate::companion_keys::now_secs();
    let token = auth
        .issue_companion_token("films", &["companion:self".to_owned()], now)
        .unwrap();
    let mut file = Config::default();
    for there in [true, false, true] {
        file.companion.clear();
        if there {
            file.companion
                .push(serde_json::from_value(entry()).unwrap());
        }
        crate::replication::sync_companion_tokens(None, &auth, &file);
        let want = if there {
            Ok(())
        } else {
            Err(Code::CompanionDisabled)
        };
        assert_eq!(present(&auth, &token), want);
    }
    crate::replication::sync_companion_tokens(None, &auth, &Config::default());
    let caller = admin_caller();
    fx.put(&caller, vec![entry()]).await.unwrap();
    assert_eq!(present(&auth, &token), Err(Code::CompanionRemoved));

    // An ordinary change of the entry ends nothing.
    let token = auth.issue_companion_token("films", &[], now).unwrap();
    let mut moved = entry();
    moved["address"] = json!(["192.0.2.51"]);
    fx.put(&caller, vec![moved]).await.unwrap();
    assert_eq!(present(&auth, &token), Ok(()));
    fx.reload.abort();
}
