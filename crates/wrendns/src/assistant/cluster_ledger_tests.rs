// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, CLU-004, CLU-010, CLU-015 (T59.2(b) AC7, AC8) - persistence, node-managed
//! replication/promotion, and two-node cluster RPC tests for the assistant cost ledgers.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use serde_json::json;
use tokio::time::Instant;
use wrendns_api::auth::{Auth, Settings as AuthSettings};
use wrendns_cluster::node::Identity;
use wrendns_config::{AssistantConfig, AssistantEffort, AssistantModel, Config};
use wrendns_store::state::State;
use zeroize::Zeroizing;

use super::call::{Plan, call_with};
use super::client::{ApiKey, Client, Endpoint};
use super::cluster_ledger::{
    ClusterBooks, KIND_LEDGER, KIND_USAGE, NodeBooks, federated_status, handle_ledger,
    handle_usage, local_status,
};
use super::fake::{Fake, Reply, text_reply};
use super::ledger::{AllowanceReport, Caps, Refusal};
use super::price::NANO;
use super::request::{self, Prefix};
use super::store;
use crate::http::Sources;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn assistant_cfg(enabled: bool, month_usd: Option<f64>, day_usd: Option<f64>) -> Config {
    Config {
        assistant: AssistantConfig {
            enabled,
            monthly_cap_usd: month_usd,
            daily_budget_usd: day_usd,
            ..AssistantConfig::default()
        },
        ..Config::default()
    }
}

fn make_sources(dir: &std::path::Path, cfg: Config) -> (Arc<Sources>, Arc<State>) {
    let state_path = dir.join("state.db");
    let state = Arc::new(State::open(&state_path).unwrap());
    let mut src = crate::http::tests::sources_in(dir);
    src.config = ArcSwap::from_pointee(cfg);
    let _ = src.auth.set(Arc::new(Auth::new(
        Arc::clone(&state),
        AuthSettings::default(),
    )));
    (Arc::new(src), state)
}

fn make_plan(caps: Caps, person: &str) -> Plan {
    let prefix = Prefix::new(
        vec![json!({
            "name": "ask_user",
            "description": "Ask.",
            "input_schema": {"type": "object", "properties": {}, "additionalProperties": false}
        })],
        "You help with DNS.",
    );
    Plan {
        person: person.into(),
        model: "claude-sonnet-5-5".into(),
        max_tokens: request::MAX_TOKENS,
        body: request::body(
            &prefix,
            AssistantModel::Sonnet55,
            AssistantEffort::Medium,
            &[json!({"role": "user", "content": "Why was example.test blocked?"})],
        ),
        conversation_spent: 0,
        conversation_budget: NANO,
        caps,
        deadline: Instant::now() + Duration::from_secs(60),
    }
}

#[test]
fn agt_904_ledger_persists_across_restart_and_settles_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.db");
    let now = now_unix();
    let caps = Caps {
        month: 20 * NANO,
        day: 5 * NANO,
    };

    // Before restart: one settled spend and one orphaned open reservation left behind.
    {
        let state = State::open(&state_path).unwrap();
        let books = NodeBooks::default();
        let id1 = books
            .reserve_primary(&state, now, "alice", 2 * NANO, caps, "node-a", None)
            .unwrap();
        assert_eq!(
            books.settle_primary(&state, now, id1, "node-a", Some(NANO / 2)),
            NANO / 2
        );
        let _orphan = books
            .reserve_primary(&state, now, "bob", 3 * NANO, caps, "node-a", None)
            .unwrap();
        assert!(store::version(&state) >= 3);
    }

    // After restart: a fresh NodeBooks loads state.db and settles the orphan at full amount.
    let state = State::open(&state_path).unwrap();
    let books = NodeBooks::default();
    let snap = books.snapshot_primary(&state, now + 5);
    assert_eq!(snap.month_spent, NANO / 2 + 3 * NANO);
    assert_eq!(snap.month_reserved, 0);
    assert_eq!(snap.open_reservations, 0);
    assert_eq!(snap.today.get("alice").copied(), Some(NANO / 2));
    assert_eq!(snap.today.get("bob").copied(), Some(3 * NANO));
}

#[test]
fn agt_904_local_allowance_persists_across_restart_once_per_month() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.db");
    let now = now_unix();
    // 10% of $10 monthly cap = $1.00 allowance.
    let caps = Caps {
        month: 10 * NANO,
        day: 5 * NANO,
    };

    {
        let state = State::open(&state_path).unwrap();
        let books = NodeBooks::default();
        let id = books
            .reserve_allowance(&state, now, "alice", 600_000_000, caps)
            .unwrap();
        assert_eq!(
            books.settle_allowance(&state, now, id, Some(600_000_000)),
            600_000_000
        );
    }

    // After restart, the $0.60 already spent is still charged against the $1.00 allowance.
    let state = State::open(&state_path).unwrap();
    let books = NodeBooks::default();
    let err = books
        .reserve_allowance(&state, now + 10, "alice", 500_000_000, caps)
        .unwrap_err();
    assert!(matches!(err, Refusal::Allowance { .. }), "got {err:?}");

    // Demotion / clearing stale primary ledger MUST preserve this node's local allowance.
    let cluster_dir = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cluster_dir).unwrap();
    crate::node_managed::clear_stale(&state_path, &cluster_dir);
    let err_after_clear = books
        .reserve_allowance(&state, now + 20, "alice", 500_000_000, caps)
        .unwrap_err();
    assert!(
        matches!(err_after_clear, Refusal::Allowance { .. }),
        "allowance survived clear_stale: {err_after_clear:?}"
    );
}

#[test]
fn agt_904_ledger_replicates_in_node_managed_and_survives_promotion() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let path_a = dir_a.path().join("state.db");
    let path_b = dir_b.path().join("state.db");
    let now = now_unix();
    let caps = Caps {
        month: 20 * NANO,
        day: 5 * NANO,
    };

    let state_a = State::open(&path_a).unwrap();
    let before_cfg_ver = state_a.config_version().unwrap();
    let books_a = NodeBooks::default();

    // Record a settled charge and an open reservation on primary A.
    let id1 = books_a
        .reserve_primary(&state_a, now, "alice", 2 * NANO, caps, "node-a", None)
        .unwrap();
    books_a.settle_primary(&state_a, now, id1, "node-a", Some(NANO));
    let _open = books_a
        .reserve_primary(&state_a, now, "bob", NANO / 2, caps, "node-a", None)
        .unwrap();

    assert_eq!(
        state_a.config_version().unwrap(),
        before_cfg_ver,
        "spending must not bump config_version"
    );
    assert!(store::version(&state_a) >= 3);

    // Export node-managed blob from A; verify it contains assistant_ledger.
    let blob = crate::node_managed::export(&state_a);
    let entries = crate::node_managed::parse(&blob).unwrap();
    assert!(
        entries.iter().any(|e| e.kind == store::KIND),
        "blob should include {}",
        store::KIND
    );

    // On replica B: local allowance exists before promotion.
    let state_b = State::open(&path_b).unwrap();
    let books_b = NodeBooks::default();
    let al_id = books_b
        .reserve_allowance(&state_b, now, "carol", 200_000_000, caps)
        .unwrap();
    books_b.settle_allowance(&state_b, now, al_id, Some(200_000_000));

    // Seed an old stale ledger on B, then clear_stale (demotion): ledger clears, allowance stays.
    store::save_ledger(&state_b, &store::of_entries(&entries).unwrap()).unwrap();
    let cluster_b = wrendns_cluster::node::dir_of(dir_b.path());
    std::fs::create_dir_all(&cluster_b).unwrap();
    crate::node_managed::clear_stale(&path_b, &cluster_b);
    assert!(store::load_ledger(&state_b).is_none());
    assert!(store::load_allowance(&state_b).is_some());

    // Promote B: seed_once imports A's ledger, settles orphaned open reservation, and leaves
    // config_version untouched.
    let cfg_ver_b = state_b.config_version().unwrap();
    assert!(crate::node_managed::seed_once(
        &path_b, &cluster_b, "hash-1", &blob
    ));
    assert_eq!(state_b.config_version().unwrap(), cfg_ver_b);

    let books_b_after = NodeBooks::default();
    let snap_b = books_b_after.snapshot_primary(&state_b, now + 2);
    assert_eq!(snap_b.month_spent, NANO + NANO / 2);
    assert_eq!(snap_b.month_reserved, 0);
    assert_eq!(snap_b.today.get("alice").copied(), Some(NANO));
    assert_eq!(snap_b.today.get("bob").copied(), Some(NANO / 2));

    // B's own allowance survived promotion too.
    let (al_snap, _) = books_b_after.allowance_snapshot_and_flag(Some(&state_b), now + 2);
    assert_eq!(al_snap.month_spent, 200_000_000);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agt_904_cluster_rpc_reserves_settles_refuses_and_falls_back_to_allowance() {
    let p_dir = tempfile::tempdir().unwrap();
    let r_dir = tempfile::tempdir().unwrap();
    let pair =
        crate::secrets_api_tests::pair(crate::build_info::VERSION, crate::build_info::VERSION)
            .await;

    let (mut p_src_val, p_state) = {
        let (s, st) = make_sources(p_dir.path(), assistant_cfg(true, Some(10.0), Some(2.0)));
        (Arc::try_unwrap(s).ok().unwrap(), st)
    };
    p_src_val.cluster = Some(Arc::clone(&pair.primary));
    let p_src = Arc::new(p_src_val);

    let (mut r_src_val, r_state) = {
        let (s, st) = make_sources(r_dir.path(), assistant_cfg(true, Some(10.0), Some(2.0)));
        (Arc::try_unwrap(s).ok().unwrap(), st)
    };
    r_src_val.cluster = Some(Arc::clone(&pair.replica));
    let r_src = Arc::new(r_src_val);

    // Register assistant RPC dispatch on primary.
    let p_src_rpc = Arc::clone(&p_src);
    let p_cl_rpc = Arc::clone(&pair.primary);
    pair.primary
        .set_rpc_handler(Arc::new(move |peer, kind, body| {
            let src = Arc::clone(&p_src_rpc);
            let cl = Arc::clone(&p_cl_rpc);
            Box::pin(async move {
                if kind == KIND_LEDGER {
                    return handle_ledger(src, cl, peer, body).await;
                }
                if kind == KIND_USAGE {
                    return handle_usage(src, cl, peer, body).await;
                }
                Err(format!("unknown call `{kind}`"))
            })
        }));

    // 1. Replica runs a model call via ClusterBooks against the Fake Anthropic server.
    let fake = Fake::start(
        "planted-cluster-key",
        vec![Reply::Sse(text_reply(
            "claude-sonnet-5-5",
            "All clear.",
            100,
            50,
        ))],
    )
    .await;
    let client = Client::new(
        Endpoint::from_base(&fake.base()).unwrap(),
        crate::node_resolver::shared(),
    )
    .unwrap();
    let key = ApiKey::new(Zeroizing::new("planted-cluster-key".to_owned()));
    let r_books = ClusterBooks::new(Arc::clone(&r_src));
    let now = now_unix();
    let plan = make_plan(Caps::from_usd(10.0, 2.0), "alice");
    let mut on = |_: &super::sse::Event| {};
    let done = call_with(&client, &key, &r_books, &plan, &|| now, &mut on)
        .await
        .expect("replica call should reserve and settle on primary");
    assert!(done.cost.nanos > 0);

    // Live usage matches on both primary and replica.
    let p_status = local_status(Arc::clone(&p_src), now).await;
    let r_status = federated_status(Arc::clone(&r_src), Arc::clone(&pair.replica), now).await;
    assert!(!r_status.usage.allowance_in_use);
    assert!((p_status.usage.month_spent_usd - r_status.usage.month_spent_usd).abs() < 1e-9);
    assert!(p_status.usage.month_spent_usd > 0.0);

    // 2. Unknown / non-full-member peer is refused by handle_ledger and handle_usage.
    let err_ledger = handle_ledger(
        Arc::clone(&p_src),
        Arc::clone(&pair.primary),
        "unknown-ephemeral-peer".into(),
        b"{}".to_vec(),
    )
    .await
    .unwrap_err();
    assert!(err_ledger.contains("full member"), "got {err_ledger}");
    let err_usage = handle_usage(
        Arc::clone(&p_src),
        Arc::clone(&pair.primary),
        "unknown-ephemeral-peer".into(),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(err_usage.contains("full member"), "got {err_usage}");

    // Witness identity is also refused by handle_ledger and ClusterBooks::reserve.
    let w_dir = tempfile::tempdir().unwrap();
    let mut w_id =
        Identity::init(w_dir.path(), "w", vec!["https://127.0.0.1:1".into()], "s").unwrap();
    w_id.meta.witness = true;
    let w_cl = wrendns_cluster::net::Cluster::new(w_id, crate::build_info::VERSION);
    let err_w = handle_ledger(
        Arc::clone(&p_src),
        Arc::clone(&w_cl),
        pair.replica.identity.meta.node_id.clone(),
        b"{}".to_vec(),
    )
    .await
    .unwrap_err();
    assert_ne!(err_w, "");

    let (mut w_src_val, _) = {
        let (s, st) = make_sources(w_dir.path(), assistant_cfg(true, Some(10.0), Some(2.0)));
        (Arc::try_unwrap(s).ok().unwrap(), st)
    };
    w_src_val.cluster = Some(w_cl);
    let w_books = ClusterBooks::new(Arc::new(w_src_val));
    let err_w_reserve = call_with(&client, &key, &w_books, &plan, &|| now, &mut on)
        .await
        .expect_err("witness node must refuse assistant calls");
    assert!(
        matches!(err_w_reserve, super::call::Failure::Call { .. }),
        "expected unavailable error on witness, got {err_w_reserve:?}"
    );

    // 3. Explicit primary refusal (disabled) MUST NOT fall back to local allowance.
    p_src
        .config
        .store(Arc::new(assistant_cfg(false, Some(10.0), Some(2.0))));
    let disabled_err = call_with(&client, &key, &r_books, &plan, &|| now, &mut on)
        .await
        .expect_err("disabled primary must refuse replica call");
    assert!(
        !matches!(
            disabled_err,
            super::call::Failure::Refused(Refusal::Allowance { .. })
        ),
        "must not fall back to local allowance: {disabled_err:?}"
    );
    let r_local = super::cluster_ledger::books_of(&r_src)
        .allowance_snapshot_and_flag(Some(&r_state), now)
        .0;
    assert_eq!(r_local.month_spent, 0);

    // Re-enable primary and verify idempotent allowance reporting.
    p_src
        .config
        .store(Arc::new(assistant_cfg(true, Some(10.0), Some(2.0))));
    let r_node_books = super::cluster_ledger::books_of(&r_src);
    let tight_caps = Caps {
        month: 10 * NANO,
        // Per-person daily budget of $0.50 stops one person during offline fallback too.
        day: 500_000_000,
    };
    let al_id = r_node_books
        .reserve_allowance(&r_state, now, "bob", 400_000_000, tight_caps)
        .unwrap();
    r_node_books.settle_allowance(&r_state, now, al_id, Some(400_000_000));
    let day_err = r_node_books
        .reserve_allowance(&r_state, now, "bob", 200_000_000, tight_caps)
        .unwrap_err();
    assert!(matches!(day_err, Refusal::Day { .. }), "got {day_err:?}");

    // Report offline allowance twice via primary RPC; spending is counted only once.
    let before_sync = super::cluster_ledger::books_of(&p_src).snapshot_primary(&p_state, now);
    assert!(r_books.sync_allowance_to_primary(now).await.unwrap());
    let after_first = super::cluster_ledger::books_of(&p_src).snapshot_primary(&p_state, now);
    assert_eq!(
        after_first.month_spent,
        before_sync.month_spent + 400_000_000
    );
    assert_eq!(after_first.today.get("bob").copied(), Some(400_000_000));
    // Second sync (even sending the same report again directly) is idempotent.
    assert!(r_books.sync_allowance_to_primary(now).await.unwrap());
    let after_second = super::cluster_ledger::books_of(&p_src).snapshot_primary(&p_state, now);
    assert_eq!(after_second.month_spent, after_first.month_spent);
    assert_eq!(after_second.today.get("bob").copied(), Some(400_000_000));

    // Also confirm direct AllowanceReport replay via NodeBooks is idempotent.
    let cal = super::ledger::Calendar::at(now);
    let mut day_spent = std::collections::BTreeMap::new();
    day_spent.insert("bob".to_owned(), 400_000_000);
    let report = AllowanceReport {
        month: cal.month,
        month_spent: 400_000_000,
        day: cal.day,
        day_spent,
    };
    assert!(
        !super::cluster_ledger::books_of(&p_src).report_allowance_primary(
            &p_state,
            now,
            &pair.replica.identity.meta.node_id,
            &report
        )
    );

    // 4. Primary unreachable: shutting down primary triggers local allowance fallback on replica.
    let _ = pair.stop.send(true);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while pair.replica.reachable_primary().is_some() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let offline_status = federated_status(Arc::clone(&r_src), Arc::clone(&pair.replica), now).await;
    assert!(offline_status.usage.allowance_in_use);

    let fake2 = Fake::start(
        "planted-cluster-key",
        vec![Reply::Sse(text_reply(
            "claude-sonnet-5-5",
            "Offline reply.",
            50,
            20,
        ))],
    )
    .await;
    let client2 = Client::new(
        Endpoint::from_base(&fake2.base()).unwrap(),
        crate::node_resolver::shared(),
    )
    .unwrap();
    // (a) With a $20.00 monthly cap ($2.00 allowance, $1.60 left after bob's $0.40), alice's
    // offline call fits, hits fake2, and persists into r_state.
    let roomy_plan = make_plan(Caps::from_usd(20.0, 2.0), "alice");
    let offline_ok = call_with(&client2, &key, &r_books, &roomy_plan, &|| now, &mut on)
        .await
        .expect("offline call within remaining 10% allowance should succeed");
    assert!(offline_ok.cost.nanos > 0);
    assert_eq!(fake2.count(), 1);
    let persisted = store::load_allowance(&r_state)
        .expect("local allowance should persist in r_state")
        .snapshot(now);
    assert_eq!(persisted.month_spent, 400_000_000 + offline_ok.cost.nanos);

    // (b) With a $10.00 monthly cap ($1.00 allowance, under $0.825 left after bob's $0.40 and
    // alice's offline call), the next call is refused before contacting fake2.
    let offline_call = call_with(&client2, &key, &r_books, &plan, &|| now, &mut on)
        .await
        .expect_err("remaining 10% allowance should bound offline spending");
    assert!(
        matches!(
            offline_call,
            super::call::Failure::Refused(Refusal::Allowance { .. })
        ),
        "expected Refusal::Allowance, got {offline_call:?}"
    );
    assert_eq!(fake2.count(), 1, "refused offline call must not hit fake2");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn agt_904_cluster_rpc_binds_reservations_to_peer_and_clamps_cost() {
    let p_dir = tempfile::tempdir().unwrap();
    let pair =
        crate::secrets_api_tests::pair(crate::build_info::VERSION, crate::build_info::VERSION)
            .await;
    let (mut p_src_val, p_state) = {
        let (s, st) = make_sources(p_dir.path(), assistant_cfg(true, Some(10.0), Some(2.0)));
        (Arc::try_unwrap(s).ok().unwrap(), st)
    };
    p_src_val.cluster = Some(Arc::clone(&pair.primary));
    let p_src = Arc::new(p_src_val);
    let now = now_unix();
    let primary_id = pair.primary.identity.meta.node_id.clone();
    let replica_id = pair.replica.identity.meta.node_id.clone();
    let books = super::cluster_ledger::books_of(&p_src);
    let caps = Caps::from_usd(10.0, 2.0);

    // Primary reserves locally (owned by primary_id).
    let primary_res = books
        .reserve_primary(&p_state, now, "alice", NANO, caps, &primary_id, None)
        .unwrap();

    // Replica attempts to release or zero out the primary's reservation over handle_ledger.
    let rel_body = serde_json::to_vec(&json!({ "op": "release", "id": primary_res })).unwrap();
    let _ = handle_ledger(
        Arc::clone(&p_src),
        Arc::clone(&pair.primary),
        replica_id.clone(),
        rel_body,
    )
    .await
    .unwrap();
    let zero_body = serde_json::to_vec(&json!({
        "op": "settle",
        "id": primary_res,
        "cost": 0,
    }))
    .unwrap();
    let zero_reply: serde_json::Value = serde_json::from_slice(
        &handle_ledger(
            Arc::clone(&p_src),
            Arc::clone(&pair.primary),
            replica_id.clone(),
            zero_body,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(zero_reply["charged"], 0);
    let after_forged = books.snapshot_primary(&p_state, now);
    assert_eq!(after_forged.open_reservations, 1);
    assert_eq!(after_forged.month_reserved, NANO);
    assert_eq!(after_forged.month_spent, 0);

    // Replica reserves its own entry and tries to settle it with u64::MAX -> clamped to NANO.
    let reserve_body = serde_json::to_vec(&json!({
        "op": "reserve",
        "person": "bob",
        "amount": NANO,
        "caps": { "month": 10 * NANO, "day": 2 * NANO },
    }))
    .unwrap();
    let res_reply: serde_json::Value = serde_json::from_slice(
        &handle_ledger(
            Arc::clone(&p_src),
            Arc::clone(&pair.primary),
            replica_id.clone(),
            reserve_body,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let replica_res = res_reply["id"].as_u64().unwrap();
    let big_settle = serde_json::to_vec(&json!({
        "op": "settle",
        "id": replica_res,
        "cost": u64::MAX,
    }))
    .unwrap();
    let settle_reply: serde_json::Value = serde_json::from_slice(
        &handle_ledger(
            Arc::clone(&p_src),
            Arc::clone(&pair.primary),
            replica_id.clone(),
            big_settle,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(settle_reply["charged"], NANO);

    // Replica sends an inflated ReportAllowance -> clamped to 10% of $10 ($1.00).
    let cal = super::ledger::Calendar::at(now);
    let report_body = serde_json::to_vec(&json!({
        "op": "reportAllowance",
        "report": {
            "month": cal.month,
            "monthSpent": u64::MAX,
            "day": cal.day,
            "daySpent": { "bob": u64::MAX },
        },
    }))
    .unwrap();
    let _ = handle_ledger(
        Arc::clone(&p_src),
        Arc::clone(&pair.primary),
        replica_id,
        report_body,
    )
    .await
    .unwrap();
    let final_snap = books.snapshot_primary(&p_state, now);
    // $1.00 from clamped replica settle + $1.00 from clamped allowance report (10% of $10).
    assert_eq!(final_snap.month_spent, 2 * NANO);
    assert_eq!(final_snap.today.get("bob").copied(), Some(2 * NANO));
}
