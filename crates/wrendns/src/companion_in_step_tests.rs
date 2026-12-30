// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-003 (issue #555; ADR-1236 points 9 and 10) — what a missing entry says of a stored
//! companion token. A replica stores the primary's tokens before the configuration that came with them
//! is in force, so it must not tell a healthy companion that it is switched off.

use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::auth::{Auth, Settings};
use wrendns_api::problem::Code;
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
    let m = ClusterManifest {
        config,
        identities: Some(blob_ref("identities.json", ids)),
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

    // Tokens newer than that version, and the primary is away: unknown, not switched off.
    tokens_arrive(&t, b"ids 2");
    t.stop();
    for _ in 0..200 {
        if t.nodes.replica.reachable_primary().is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(call(&t.replica, &token).await, refused("token_invalid"));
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
    assert_eq!(present(&auth, &token), Err(Code::TokenInvalid));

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
    assert_eq!(present(&auth, &token), Err(Code::TokenInvalid));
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
