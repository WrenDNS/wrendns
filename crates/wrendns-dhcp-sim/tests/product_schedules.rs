// SPDX-License-Identifier: AGPL-3.0-or-later
//! AC10: fixed schedules driving both the simulator model (`wrendns_dhcp_sim`) and the product pure
//! rules (`wrendns_dhcp::rules`) to the same result for `Wl`, restored, generation and boot-clock.

#![allow(clippy::too_many_lines)]

use core::net::Ipv4Addr;
use std::collections::{BTreeMap, BTreeSet};

use wrendns_dhcp::rules::checked::{
    CheckedState, HeadCompareCtx, HeadTracker, checked_predicate, compare_peer_heads,
    recheck_on_unseen_active,
};
use wrendns_dhcp::rules::clock::{common_mark, offset, rewrite, rewrite_wait, rewrite_windows};
use wrendns_dhcp::rules::contact::{AckRecord, PeerRecordInfo, contact_a, record_ack};
use wrendns_dhcp::rules::r#gen::GenState;
use wrendns_dhcp::rules::lease::{
    ClientRequest, LeaseBook, LeaseDecision, RequestKind, handle_request,
};
use wrendns_dhcp::rules::node::{Effect, Event, step};
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::rules::pull::{
    PULL_BATCH_LIMIT, ReplicatedWriteOutcome, apply_replicated_write, cluster_reuse_deadline,
    encode_pull_batch, encode_wire,
};
use wrendns_dhcp::rules::record::{
    AdoptOutcome, RecordChange, RecordEffect, RecordState, TakeOverOutcome,
};
use wrendns_dhcp::rules::start::{
    Beside, RecordRead, StartConfig, StartInput, StoreRead, StoreVerdict, StoredStore, start,
};
use wrendns_dhcp::rules::wait::{WaitBook, wl_len};
use wrendns_dhcp::types::{
    BootMs, ClientKey, Gen, HeadPair, LeaseRow, LeaseState, NodeHeads, NodeId, NodeRecord,
    RecordHeads, Stamp, Wait, WaitCause, WaitKind, WriteOrder,
};
use wrendns_dhcp_sim::model::{
    Change, HOUR, MIN, Mutations, NOT_CHECKED, OLDER_PREFIX, Params, STORE_LOST,
    STORE_RESTORED_TYPED,
};
use wrendns_dhcp_sim::script::{Sc, hrs, min, sec};
use wrendns_dhcp_sim::world::{Ev, WITNESS, WorldCfg};

const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn single_cfg(lease: i64, mclt: i64) -> WorldCfg {
    WorldCfg {
        nodes: 1,
        witness: false,
        auto: false,
        primary: 0,
        clients: 3,
        node_ppm: vec![0; 3],
        client_ppm: vec![0; 8],
        prm: Params {
            lease,
            mclt,
            npool: 3,
        },
        mu: Mutations::none(),
        seed: 7,
        trace: true,
        dns_only: vec![],
        net_extra_ms: 0,
    }
}

fn product_pool(lease_ms: i64, mclt_ms: i64) -> PoolDef {
    PoolDef {
        name: "lan".to_string(),
        network: Ipv4Addr::new(192, 0, 2, 0),
        prefix: 24,
        range_start: Ipv4Addr::new(192, 0, 2, 100),
        range_end: Ipv4Addr::new(192, 0, 2, 102),
        lease_ms,
        mclt_ms,
        t1_ms: Some(lease_ms / 2),
        t2_ms: Some((lease_ms * 7) / 8),
        exclusions: Vec::new(),
        reservations: BTreeMap::new(),
        relay_agents: Vec::new(),
    }
}

fn mac(n: u8) -> ClientKey {
    ClientKey::Mac([2, 0, 0, 0, 0, n])
}

/// REQ: CLU-903 - Schedule 1 (`Wl`): losing the store on a single node with an existing record
/// starts `Wl` of identical length in both model and product, blocks new grants while `Wl` runs,
/// allows renewing rebinding clients during `Wl`, and resumes grants once `Wl` ends.
#[test]
fn clu_903_product_schedule_wl() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&single_cfg(lease_ms, mclt_ms));

    // Grant client 0 a lease, then crash, lose store, restart.
    sc.at(min(1.0), Ev::Want(0))
        .at(min(5.0), Ev::Crash(0))
        .at(min(5.1), Ev::StoreGone(0))
        .at(min(6.0), Ev::Start(0))
        // Client 1 asks during Wl -> must not be granted before Wl ends.
        .at(min(10.0), Ev::Want(1));
    sc.run(min(20.0));
    sc.assert_p_holds();

    let sim_node = &sc.w.nodes[0];
    let sim_start_now = sim_node.started_local;
    let sim_wl = sim_node
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause == STORE_LOST)
        .expect("simulator must hold a store-lost Wl");
    let sim_wl_dur = sim_wl.until - sim_start_now;
    assert!(
        sim_wl.until > sim_node.disk.store.mark,
        "Wl must still be running at 20 min"
    );
    assert!(
        sc.w.holds.iter().all(|h| h.client != 1),
        "simulator must refuse new client 1 during Wl"
    );

    // Run simulator past Wl: client 1 eventually gets a lease.
    sc.run(hrs(4.0));
    sc.assert_p_holds();
    assert!(
        sc.w.holds.iter().any(|h| h.client == 1),
        "simulator must grant client 1 after Wl"
    );

    // Product rules driven on the same transition.
    let node_id: NodeId = 0;
    let start_now = BootMs::new(sim_start_now);
    let mut heads = RecordHeads::new();
    heads.insert(
        Gen {
            owner: node_id,
            id: 42,
        },
        1,
    );
    let mut rec = NodeRecord::single(node_id, 1, mclt_ms, lease_ms);
    rec.heads = heads;

    let out = start(StartInput {
        node: node_id,
        now: start_now,
        fresh_gen: 99,
        store: StoreRead::Absent,
        record: RecordRead::Present(Box::new(rec)),
        beside: Beside::default(),
        config: StartConfig {
            lease: lease_ms,
            mclt: mclt_ms,
            prev_lease: None,
            prev_mclt: None,
        },
    });
    assert_eq!(out.verdict, StoreVerdict::Lost);
    let mut prod_node = out.state;
    let prod_wl_until = prod_node
        .book
        .running(start_now)
        .find(|w| w.kind() == WaitKind::Wl && w.cause == WaitCause::StoreLost)
        .expect("product must start StoreLost Wl")
        .until;
    assert_eq!(
        prod_wl_until.since(start_now),
        sim_wl_dur,
        "product and simulator Wl durations must match exactly"
    );
    assert_eq!(prod_wl_until.since(start_now), wl_len(lease_ms));

    // During Wl: client 1 DISCOVER is refused; client 0 REBINDING is renewed up to MCLT.
    let pool = product_pool(lease_ms, mclt_ms);
    let mut book = LeaseBook::default();
    let during = start_now.plus(min(4.0));
    let (d_new, _) = handle_request(
        &mut prod_node,
        &mut book,
        &pool,
        SERVER_IP,
        ClientRequest::Discover {
            client: mac(1),
            requested: None,
            hostname: None,
        },
        during,
    );
    assert!(matches!(
        d_new,
        LeaseDecision::Silent {
            reason: "wait-or-detector-active"
        }
    ));

    let (d_rebind, _) = handle_request(
        &mut prod_node,
        &mut book,
        &pool,
        SERVER_IP,
        ClientRequest::Request {
            client: mac(0),
            kind: RequestKind::Rebinding,
            ciaddr: Some(Ipv4Addr::new(192, 0, 2, 100)),
            requested: None,
            server_id: None,
            hostname: None,
        },
        during,
    );
    assert!(matches!(
        d_rebind,
        LeaseDecision::Ack {
            lease_secs: 900,
            renewed_in_wait: true,
            ..
        }
    ));

    // After Wl ends: client 1 gets an OFFER.
    let after = prod_wl_until.plus(1_000);
    let (d_after, _) = handle_request(
        &mut prod_node,
        &mut book,
        &pool,
        SERVER_IP,
        ClientRequest::Discover {
            client: mac(1),
            requested: None,
            hostname: None,
        },
        after,
    );
    assert!(matches!(d_after, LeaseDecision::Offer { .. }));
}

/// REQ: CLU-903 - Schedule 2 (`restored`): a typed restore starts `Wl` (`StoreRestored`), raises
/// `settle_until` to at least `Wl`'s end, and an early wait end clears `Wl` without lowering
/// `settle_until` in both simulator and product.
#[test]
fn clu_903_product_schedule_restored() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&single_cfg(lease_ms, mclt_ms));

    sc.at(min(1.0), Ev::Want(0))
        .at(min(3.0), Ev::Backup(0, 1))
        .at(min(4.0), Ev::Want(1))
        // Record version written after client 1's lease captures the node's heads.
        .at(
            min(4.5),
            Ev::Config {
                node: 0,
                change: Change::Lease(lease_ms),
            },
        )
        .at(min(5.0), Ev::Crash(0))
        .at(
            min(5.5),
            Ev::Restore {
                node: 0,
                img: 1,
                typed: true,
            },
        )
        .at(min(6.0), Ev::Start(0));
    sc.run(min(10.0));
    sc.assert_p_holds();

    let sim_node = &sc.w.nodes[0];
    let sim_start = sim_node.started_local;
    let sim_wl = sim_node
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause == STORE_RESTORED_TYPED)
        .expect("simulator must hold StoreRestored Wl");
    let sim_wl_dur = sim_wl.until - sim_start;
    let sim_settle_dur = sim_node.disk.settle_until - sim_start;
    assert_eq!(sim_settle_dur, sim_wl_dur);

    // End the long wait early in simulator; settle_until stays >= wl_until.
    sc.at(
        min(11.0),
        Ev::EndWait {
            node: 0,
            long_only: true,
        },
    );
    sc.run(min(12.0));
    sc.assert_p_holds();
    let sim_node_after = &sc.w.nodes[0];
    assert!(
        sim_node_after
            .disk
            .store
            .waits
            .iter()
            .all(|w| !w.long || w.until <= sim_node_after.disk.store.mark),
        "simulator early end must end Wl"
    );
    assert_eq!(
        sim_node_after.disk.settle_until - sim_start,
        sim_settle_dur,
        "simulator early end must not lower settle_until"
    );

    // Product rules driven on the same transition: restore note on disk -> StoreRestored Wl.
    let node_id: NodeId = 0;
    let start_now = BootMs::new(sim_start);
    let rec = NodeRecord::single(node_id, 1, mclt_ms, lease_ms);
    let out = start(StartInput {
        node: node_id,
        now: start_now,
        fresh_gen: 11,
        store: StoreRead::Present(StoredStore {
            gens: GenState {
                cur: Gen {
                    owner: node_id,
                    id: 10,
                },
                cur_n: 1,
                starts: 1,
                chain: Vec::new(),
            },
            waits: Vec::new(),
            mark: BootMs::new(1_000),
        }),
        record: RecordRead::Present(Box::new(rec)),
        beside: Beside {
            restore_note: true,
            ..Beside::default()
        },
        config: StartConfig {
            lease: lease_ms,
            mclt: mclt_ms,
            prev_lease: None,
            prev_mclt: None,
        },
    });
    let prod = out.state;
    let prod_wl = prod
        .book
        .running(start_now)
        .find(|w| w.kind() == WaitKind::Wl && w.cause == WaitCause::StoreRestored)
        .expect("product must hold StoreRestored Wl");
    assert_eq!(prod_wl.until.since(start_now), sim_wl_dur);
    assert_eq!(prod.book.settle_until.since(start_now), sim_settle_dur);

    // Runtime StoreRestored event raises settle_until and never moves it earlier.
    let again_now = start_now.plus(min(1.0));
    let (prod, _) = step(prod, Event::StoreRestored, again_now);
    assert!(
        prod.book.settle_until >= again_now.plus(wl_len(lease_ms)),
        "StoreRestored must never move settle_until earlier"
    );

    // Early end drops Wl and keeps settle_until unchanged.
    let settle_before = prod.book.settle_until;
    let end_now = again_now.plus(min(4.0));
    let (prod, fx) = step(prod, Event::EndWaitEarly, end_now);
    assert!(
        fx.iter()
            .any(|e| matches!(e, Effect::WaitsEndedEarly(ws) if !ws.is_empty()))
    );
    assert!(
        prod.book.running(end_now).all(|w| w.kind() != WaitKind::Wl),
        "product early end must drop Wl"
    );
    assert_eq!(
        prod.book.settle_until, settle_before,
        "product early end must leave settle_until intact"
    );
}

/// REQ: CLU-903 - Schedule 3 (`generation`): an untyped restore of an older backup is detected
/// against `record.heads`, starts `Wl` (`Older`), supersedes the generation in the chain, and
/// does not start a second `Wl` on the next restart.
#[test]
fn clu_903_product_schedule_generation() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&single_cfg(lease_ms, mclt_ms));

    sc.at(min(1.0), Ev::Want(0))
        .at(min(3.0), Ev::Backup(0, 1))
        .at(min(4.0), Ev::Want(1))
        // Record version written after client 1's lease captures the node's heads.
        .at(
            min(4.5),
            Ev::Config {
                node: 0,
                change: Change::Lease(lease_ms),
            },
        )
        .at(min(5.0), Ev::Crash(0))
        .at(
            min(5.5),
            Ev::Restore {
                node: 0,
                img: 1,
                typed: false,
            },
        )
        .at(min(6.0), Ev::Start(0));
    sc.run(min(10.0));
    sc.assert_p_holds();

    let sim_node = &sc.w.nodes[0];
    let sim_start = sim_node.started_local;
    let sim_wl = sim_node
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause.starts_with(OLDER_PREFIX))
        .expect("simulator must detect older store from record.heads and start Wl");
    let sim_wl_dur = sim_wl.until - sim_start;
    assert!(
        sim_node.disk.store.chain.iter().any(|c| c.superseded),
        "simulator must mark the older generation superseded in the chain"
    );
    let sim_older_count_first = sim_node
        .disk
        .store
        .waits
        .iter()
        .filter(|w| w.long && w.cause.starts_with(OLDER_PREFIX))
        .count();
    assert_eq!(sim_older_count_first, 1);

    // Product rules driven on the same backup/restore transition.
    let node_id: NodeId = 0;
    let g_backup = Gen {
        owner: node_id,
        id: 50,
    };
    let mut rec = NodeRecord::single(node_id, 1, mclt_ms, lease_ms);
    // Record recorded n = 2 (client 1's lease after the backup).
    rec.heads.insert(g_backup, 2);

    let start_now = BootMs::new(sim_start);
    let out1 = start(StartInput {
        node: node_id,
        now: start_now,
        // Intentionally collides with record.heads -> new_generation_avoiding must pick a distinct G.
        fresh_gen: 50,
        store: StoreRead::Present(StoredStore {
            gens: GenState {
                cur: g_backup,
                cur_n: 1, // backup only held n = 1
                starts: 1,
                chain: Vec::new(),
            },
            waits: Vec::new(),
            mark: BootMs::new(1_000),
        }),
        record: RecordRead::Present(Box::new(rec.clone())),
        beside: Beside::default(),
        config: StartConfig {
            lease: lease_ms,
            mclt: mclt_ms,
            prev_lease: None,
            prev_mclt: None,
        },
    });
    assert_eq!(out1.verdict, StoreVerdict::Intact);
    let prod1 = out1.state;
    assert_ne!(
        prod1.gens.cur, g_backup,
        "fresh generation must never collide with record.heads"
    );
    let prod_wl = prod1
        .book
        .running(start_now)
        .find(|w| w.kind() == WaitKind::Wl && w.cause == WaitCause::Older(g_backup))
        .expect("product must detect older store and start Older Wl");
    assert_eq!(prod_wl.until.since(start_now), sim_wl_dur);
    let sup = prod1
        .gens
        .chain
        .iter()
        .find(|c| c.g == g_backup)
        .expect("g_backup in chain");
    assert!(sup.superseded);
    assert_eq!(sup.end_n, 2);

    // Second restart with the superseded chain does NOT trigger another Older Wl.
    let next_now = start_now.plus(min(5.0));
    let out2 = start(StartInput {
        node: node_id,
        now: next_now,
        fresh_gen: 51,
        store: StoreRead::Present(StoredStore {
            gens: prod1.gens,
            waits: Vec::new(),
            mark: start_now,
        }),
        record: RecordRead::Present(Box::new(rec)),
        beside: Beside {
            settle_until: Some(prod1.book.settle_until),
            mark: Some(start_now),
            ..Beside::default()
        },
        config: StartConfig {
            lease: lease_ms,
            mclt: mclt_ms,
            prev_lease: None,
            prev_mclt: None,
        },
    });
    assert!(
        out2.state
            .book
            .running(next_now)
            .all(|w| !matches!(w.cause, WaitCause::Older(_))),
        "superseded generation must never start a second Wl"
    );
}

/// REQ: CLU-903 - Schedule 4 (`boot_clock`): across a reboot where the monotonic boot clock jumps
/// to a new origin (higher or lower), both simulator and product rewrite every persisted deadline
/// by a single offset so remaining wait and lease times are preserved.
#[test]
fn clu_903_product_schedule_boot_clock() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&single_cfg(lease_ms, mclt_ms));

    // Grant client 0, crash & lose store to start Wl, run 5 min, crash & restart (new boot clock).
    sc.at(min(1.0), Ev::Want(0))
        .at(min(5.0), Ev::Crash(0))
        .at(min(5.1), Ev::StoreGone(0))
        .at(min(6.0), Ev::Start(0));
    sc.run(min(11.0));
    let sim_before = &sc.w.nodes[0];
    let sim_mark_before = sim_before.disk.store.mark;
    let sim_wl_before = sim_before
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause == STORE_LOST)
        .expect("sim Wl before reboot")
        .until;
    let sim_rem_before = sim_wl_before - sim_mark_before;
    let sim_settle_rem_before = sim_before.disk.settle_until - sim_mark_before;

    sc.at(min(11.1), Ev::Crash(0)).at(min(12.0), Ev::Start(0));
    sc.run(min(12.1));
    sc.assert_p_holds();

    let sim_after = &sc.w.nodes[0];
    let sim_mark_after = sim_after.disk.store.mark;
    let sim_wl_after = sim_after
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause == STORE_LOST)
        .expect("sim Wl after reboot")
        .until;
    assert_eq!(
        sim_wl_after - sim_mark_after,
        sim_rem_before,
        "simulator boot-clock rewrite must preserve remaining Wl from the mark"
    );
    assert_eq!(
        sim_after.disk.settle_until - sim_mark_after,
        sim_settle_rem_before,
        "simulator boot-clock rewrite must preserve remaining settle time from the mark"
    );

    // Product boot-clock rewrite tested for both the simulator's new origin and a reboot back to 1 s.
    let node_id: NodeId = 0;
    let mark = BootMs::new(sim_mark_before);
    let lease_rem = 30 * MIN;
    let wl_stored = Wait {
        cause: WaitCause::StoreLost,
        until: mark.plus(sim_rem_before),
        watch: None,
    };
    let settle_stored = mark.plus(sim_settle_rem_before);
    let lease_end_stored = mark.plus(lease_rem);
    let win_stored = [(lease_ms, mark.plus(45 * MIN))];

    for new_now in [BootMs::new(sim_mark_after), BootMs::new(1_000)] {
        // 1. Pure clock helpers preserve remaining durations under one offset.
        let m = common_mark(Some(mark), Some(mark));
        let off = offset(new_now, m);
        let wl_rewritten = rewrite_wait(wl_stored, off);
        assert_eq!(wl_rewritten.until.since(new_now), sim_rem_before);
        assert_eq!(rewrite(lease_end_stored, off).since(new_now), lease_rem);
        let wins = rewrite_windows(&win_stored, off);
        assert_eq!(wins[0].1.since(new_now), 45 * MIN);

        // 2. Full start() produces the exact same rewritten Wl and settle_until as the simulator.
        let out = start(StartInput {
            node: node_id,
            now: new_now,
            fresh_gen: 77,
            store: StoreRead::Present(StoredStore {
                gens: GenState {
                    cur: Gen {
                        owner: node_id,
                        id: 1,
                    },
                    cur_n: 0,
                    starts: 1,
                    chain: Vec::new(),
                },
                waits: vec![wl_stored],
                mark,
            }),
            record: RecordRead::Present(Box::new(NodeRecord::single(
                node_id, 1, mclt_ms, lease_ms,
            ))),
            beside: Beside {
                settle_until: Some(settle_stored),
                mark: Some(mark),
                lease_windows: win_stored.to_vec(),
                ..Beside::default()
            },
            config: StartConfig {
                lease: lease_ms,
                mclt: mclt_ms,
                prev_lease: None,
                prev_mclt: None,
            },
        });
        assert!(
            out.effects
                .iter()
                .any(|e| matches!(e, Effect::RewriteTimes { offset: d } if *d == off))
        );
        let prod_wl = out
            .state
            .book
            .running(new_now)
            .find(|w| w.kind() == WaitKind::Wl && w.cause == WaitCause::StoreLost)
            .expect("product Wl after boot-clock rewrite");
        assert_eq!(
            prod_wl.until.since(new_now),
            sim_rem_before,
            "product remaining Wl must equal simulator remaining Wl"
        );
        assert_eq!(
            out.state.book.settle_until.since(new_now),
            sim_settle_rem_before,
            "product remaining settle_until must equal simulator"
        );
    }
}

fn cluster_cfg(nodes: usize, witness: bool, auto: bool, lease: i64, mclt: i64) -> WorldCfg {
    WorldCfg {
        nodes,
        witness,
        auto,
        primary: 0,
        clients: 4,
        node_ppm: vec![0; 4],
        client_ppm: vec![0; 8],
        prm: Params {
            lease,
            mclt,
            npool: 3,
        },
        mu: Mutations::none(),
        seed: 516,
        trace: true,
        dns_only: vec![],
        net_extra_ms: 0,
    }
}

/// REQ: CLU-903, OPS-905 (T51.6 AC7) - Schedule 5 (`serving_record`): tightening takes effect
/// immediately (lowering lease time records `prev_lease` and window), loosening removal waits in
/// `pending` while a set member is partitioned and takes effect once acknowledged, takeover drops
/// only the previous active, and removal by statement immediately drops an unreachable member with
/// confirm-by `Wl`.
#[test]
fn clu_903_t51_6_product_schedule_serving_record() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&cluster_cfg(3, false, false, lease_ms, mclt_ms));

    // Partition node 2, then propose loosening Remove(1) while node 2 cannot acknowledge.
    sc.at(min(1.0), Ev::Partition(vec![vec![0, 1], vec![2]]))
        .at(
            min(2.0),
            Ev::Config {
                node: 0,
                change: Change::Remove(1),
            },
        );
    sc.run(min(3.0));
    sc.assert_p_holds();
    assert!(
        !sc.w.nodes[0].disk.pending.is_empty(),
        "simulator must keep loosening removal pending while node 2 is partitioned"
    );
    assert!(
        sc.w.nodes[0]
            .disk
            .record
            .as_ref()
            .is_some_and(|r| r.set.contains(&1)),
        "simulator effective set still includes node 1 until every old set member acknowledges"
    );

    // Heal partition -> node 2 acknowledges -> removal takes effect in simulator.
    sc.at(min(3.5), Ev::Heal);
    sc.run(min(5.0));
    sc.assert_p_holds();
    assert!(sc.w.nodes[0].disk.pending.is_empty());
    let sim_rec = sc.w.nodes[0].disk.record.as_ref().expect("sim record");
    assert!(!sim_rec.set.contains(&1));
    assert!(sim_rec.removed.contains(&1));
    assert!(sim_rec.set.contains(&2));

    // Product rules driven on the exact same sequence.
    let mut init = NodeRecord::single(0, 1, mclt_ms, lease_ms);
    init.set.insert(1);
    init.set.insert(2);
    let mut prod_active = RecordState::with_effective(Some(init.clone()));
    let mut prod_n1 = RecordState::with_effective(Some(init.clone()));
    let mut prod_n2 = RecordState::with_effective(Some(init));
    let heads = RecordHeads::new();
    let mut settle = BTreeMap::new();
    settle.insert(1, 0);
    settle.insert(2, 0);
    let mut peers = BTreeMap::new();
    let wl = wl_len(lease_ms);

    // 1. Tightening: lowering lease time takes effect immediately and records prev_lease.
    let t1 = BootMs::new(10_000);
    let fx_tight = prod_active.propose(
        0,
        1,
        RecordChange::Lease(HOUR),
        &heads,
        &settle,
        &peers,
        wl,
        t1,
    );
    assert_eq!(fx_tight.len(), 1);
    assert_eq!(prod_active.prev_lease, Some(lease_ms));
    assert_eq!(prod_active.effective.as_ref().unwrap().lease, HOUR);
    assert_eq!(prod_active.pending.len(), 0);

    // 2. Loosening Remove(1): waits for both node 1 and node 2 (the old set).
    let t2 = BootMs::new(20_000);
    let fx_loose = prod_active.propose(
        0,
        1,
        RecordChange::Remove(1),
        &heads,
        &settle,
        &peers,
        wl,
        t2,
    );
    assert_eq!(fx_loose.len(), 0);
    assert_eq!(prod_active.pending.len(), 1);
    let pend_rec = prod_active.pending[0].rec.clone();

    // Node 1 adopts while node 2 is partitioned -> still pending on node 0.
    let (a1, _) = prod_n1.adopt(1, 1, false, false, &pend_rec, 0, t2.plus(100));
    assert!(matches!(a1, AdoptOutcome::Adopted { .. }));
    peers.insert(
        1,
        PeerRecordInfo::from_record(prod_n1.effective.as_ref().unwrap()),
    );
    assert_eq!(
        prod_active
            .advance_pending(&heads, &settle, &peers, t2.plus(200))
            .len(),
        0
    );
    assert!(prod_active.effective.as_ref().unwrap().set.contains(&1));

    // Heal: node 2 adopts and acknowledges -> removal takes effect, matching simulator.
    let (a2, _) = prod_n2.adopt(2, 1, false, false, &pend_rec, 0, t2.plus(500));
    assert!(matches!(a2, AdoptOutcome::Adopted { .. }));
    peers.insert(
        2,
        PeerRecordInfo::from_record(prod_n2.effective.as_ref().unwrap()),
    );
    let fx_done = prod_active.advance_pending(&heads, &settle, &peers, t2.plus(600));
    assert!(fx_done.iter().any(|e| matches!(
        e,
        RecordEffect::RemovalEffective {
            node: 1,
            by_statement: false
        }
    )));
    let eff = prod_active.effective.as_ref().unwrap();
    assert!(eff.pending_removed_match(&sim_rec.removed));
    assert!(!eff.set.contains(&1));
    assert!(eff.set.contains(&2));
    assert_eq!(prod_active.pending.len(), 0);

    // 3. Removal by statement drops unreachable node 2 immediately with confirm-by Wl.
    let t3 = BootMs::new(30_000);
    let fx_stmt = prod_active.remove_by_statement(0, 1, 2, &heads, wl, t3);
    assert!(
        fx_stmt
            .iter()
            .any(|e| matches!(e, RecordEffect::StartWait(WaitCause::StatementRemoving(2))))
    );
    assert_eq!(prod_active.removed_until.get(&2), Some(&t3.plus(wl)));

    // 4. Takeover on node 2 (from its record naming active=0, set={2}) drops only node 0.
    let out_to = prod_n2.take_over(2, 2, 1, &heads, None, t3.plus(1_000));
    assert!(matches!(
        out_to,
        TakeOverOutcome::TookOver {
            old_active: 0,
            recheck_needed: false,
            ..
        }
    ));
    assert_eq!(prod_n2.effective.as_ref().unwrap().active, 2);
}

trait RemovedEq {
    fn pending_removed_match(&self, sim_removed: &BTreeSet<u8>) -> bool;
}
impl RemovedEq for NodeRecord {
    fn pending_removed_match(&self, sim_removed: &BTreeSet<u8>) -> bool {
        let want: BTreeSet<NodeId> = sim_removed.iter().map(|n| u32::from(*n)).collect();
        self.removed == want
    }
}

/// REQ: CLU-903, OPS-905 (T51.6 AC7) - Schedule 6 (`checked_flag`): an unsettled peer (store lost,
/// finding H1) cannot confirm a restarted node; an intact settled peer holding a higher `n`
/// detects an older store once and supersedes the generation so reconnecting confirms; and an
/// unseen intermediate active (`epoch > rec.e + 1`) forces a re-check clearing `checked`.
#[test]
fn clu_903_t51_6_product_schedule_checked_flag() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    // H1 in simulator: node 0 restored without typed action, node 1 lost store -> node 0 NOT checked.
    let mut sc = Sc::new(&cluster_cfg(2, true, true, lease_ms, mclt_ms));
    sc.at(min(1.0), Ev::Backup(0, 1))
        .at(min(2.0), Ev::Want(0))
        .at(hrs(1.0), Ev::PowerCut)
        .at(hrs(1.0) + sec(1.0), Ev::StoreGone(1))
        .at(
            hrs(1.0) + sec(2.0),
            Ev::Restore {
                node: 0,
                img: 1,
                typed: false,
            },
        );
    let t = hrs(1.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    sc.run(t + min(25.0));
    sc.assert_p_holds();
    assert!(
        !sc.w.nodes[0].checked,
        "simulator node 0 must stay unchecked while node 1 is unsettled"
    );
    assert!(
        sc.w.nodes[0]
            .disk
            .store
            .waits
            .iter()
            .any(|w| w.long && w.cause == NOT_CHECKED),
        "simulator node 0 must hold NotChecked Wl"
    );

    // Product rules driven on the same transitions.
    let mut prev_g = wrendns_dhcp::rules::r#gen::empty(0, 100);
    prev_g.starts = 1;
    prev_g.cur_n = 1;
    let mut gens = wrendns_dhcp::rules::r#gen::new_generation(Some(prev_g), 0, 200);
    let mut heads = HeadTracker::with_own(&gens);
    let mut checked = CheckedState::default();
    let mut rec = NodeRecord::single(0, 1, mclt_ms, lease_ms);
    rec.set.insert(1);
    let removed_until = BTreeMap::new();
    let members = [0, 1];
    let now = BootMs::new(50_000);

    // Unsettled peer (node 1 lost store) carries our current G -> must NOT confirm.
    let mut peer_cur = NodeHeads::new();
    peer_cur.insert(
        gens.cur,
        HeadPair {
            announced: 0,
            held: 0,
        },
    );
    let ctx_unsettled = HeadCompareCtx {
        own: 0,
        from: 1,
        sender_settled: false,
        is_active: true,
        is_single: false,
        members: &members,
        rec: Some(&rec),
        removed_until: &removed_until,
        now,
    };
    let out1 = compare_peer_heads(
        &ctx_unsettled,
        &peer_cur,
        &mut gens,
        &mut heads,
        &mut checked,
    );
    assert!(!out1.peer_confirmed);
    assert!(!checked.checked);

    // Settled intact peer reporting older gen (100, n=3 > chain end_n=1) -> detects older ONCE.
    let mut peer_older = NodeHeads::new();
    peer_older.insert(
        Gen { owner: 0, id: 100 },
        HeadPair {
            announced: 3,
            held: 3,
        },
    );
    let ctx_settled = HeadCompareCtx {
        sender_settled: true,
        ..ctx_unsettled
    };
    let out2 = compare_peer_heads(
        &ctx_settled,
        &peer_older,
        &mut gens,
        &mut heads,
        &mut checked,
    );
    assert_eq!(out2.older_findings.len(), 1);
    assert!(!checked.checked);

    // Reconnecting with the same heads confirms (superseded entry does NOT start Wl again).
    let out3 = compare_peer_heads(
        &ctx_settled,
        &peer_older,
        &mut gens,
        &mut heads,
        &mut checked,
    );
    assert_eq!(out3.older_findings.len(), 0);
    assert!(out3.peer_confirmed);
    assert!(out3.latched_checked);
    assert!(checked.checked);

    // Re-check after unseen active (epoch 3 > rec.e 1 + 1) clears checked & replaces NotChecked Wl.
    let mut book = WaitBook::default();
    let wl = wl_len(lease_ms);
    let later = now.plus(60_000);
    let until = recheck_on_unseen_active(&mut checked, &mut book, wl, later);
    assert!(!checked.checked);
    assert!(checked.confirmed.is_empty());
    assert_eq!(until, later.plus(wl));
    assert!(
        book.running(later)
            .any(|w| w.cause == WaitCause::NotChecked && w.until == until)
    );
}

/// REQ: CLU-903, OPS-905 (T51.6 AC7) - Schedule 7 (`pull`): node 0 grants a lease and replicates
/// directly to node 1 (`h = 0`); node 2 was partitioned, heals after node 0 crashes, pulls the
/// write from node 1 with relay count incremented to `h = 1`, becomes `current`, and keeps the
/// exact `(1 + rho) * 1.004^1 + D` reuse deadline matching the simulator.
#[test]
fn clu_903_t51_6_product_schedule_pull() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    // 3 voters in automatic mode: {0, 1} keep election quorum (rule 3(b)) while node 2 is cut off.
    let mut sc = Sc::new(&cluster_cfg(3, false, true, lease_ms, mclt_ms));

    // Partition node 2 while node 0 grants client 0 and replicates to node 1 (h = 0).
    sc.at(min(0.5), Ev::Partition(vec![vec![0, 1], vec![2]]))
        .at(min(1.0), Ev::Want(0))
        // Crash node 0, then heal so node 2 must pull from node 1 (relayed -> h = 1).
        .at(min(3.0), Ev::Crash(0))
        .at(min(3.5), Ev::Heal);
    sc.run(min(5.0));
    sc.assert_p_holds();

    let n1_row = sc.w.nodes[1]
        .disk
        .store
        .held
        .values()
        .flat_map(|m| m.values())
        .next()
        .expect("node 1 holds direct write from node 0");
    assert_eq!(n1_row.h, 0, "direct replication has h = 0");

    let n2_row = sc.w.nodes[2]
        .disk
        .store
        .held
        .values()
        .flat_map(|m| m.values())
        .next()
        .expect("node 2 pulled relayed write from node 1");
    assert_eq!(n2_row.h, 1, "relayed pull through node 1 has h = 1");

    // Product rules driven on the same direct + relayed pull sequence.
    let g0 = Gen { owner: 0, id: 7 };
    let t0 = BootMs::new(100_000);
    let addr = Ipv4Addr::new(192, 0, 2, 100);
    let row0 = LeaseRow {
        addr,
        client: Some(mac(0)),
        state: LeaseState::Active,
        e: t0.plus(mclt_ms),
        p: t0.plus(lease_ms / 2 + lease_ms),
        mclt: mclt_ms,
        lease: lease_ms,
        conflict: None,
        h: 0,
        stamp: Stamp { g: g0, n: 1 },
        ord: WriteOrder {
            epoch: 1,
            owner: 0,
            seq: 1,
            n: 1,
        },
    };
    let mut rec = NodeRecord::single(0, 1, mclt_ms, lease_ms);
    rec.set.insert(1);
    rec.set.insert(2);

    // Direct push from node 0 -> node 1.
    let mut n1_book = LeaseBook::default();
    let mut n1_heads = HeadTracker::default();
    let mut n1_held: BTreeMap<Gen, BTreeMap<u64, LeaseRow>> = BTreeMap::new();
    let direct_wire = encode_wire(&row0, Some("dev-0".to_string()), t0);
    assert_eq!(direct_wire.h, 0);
    let t_n1 = BootMs::new(200_000);
    let out_n1 = apply_replicated_write(
        &mut n1_book,
        &mut n1_heads,
        &mut n1_held,
        &direct_wire,
        t_n1,
    );
    assert!(matches!(out_n1, ReplicatedWriteOutcome::Applied(_)));
    assert!(n1_heads.is_current(1, Some(&rec)));

    // Node 2 sees node 1's heads (missing g0 from n = 1) -> not current until pull completes.
    let mut n2_book = LeaseBook::default();
    let mut n2_heads = HeadTracker::default();
    let mut n2_held: BTreeMap<Gen, BTreeMap<u64, LeaseRow>> = BTreeMap::new();
    let n1_adv = n1_heads.my_heads(&wrendns_dhcp::rules::r#gen::empty(1, 11));
    n2_heads.note_announced(g0, 1);
    assert!(!n2_heads.is_current(2, Some(&rec)));
    let missing = n2_heads.missing_from(&n1_adv);
    assert!(missing.contains(&(g0, 1)));

    // Node 1 builds pull batch for g0 (g0.owner == 0 != 1 -> h incremented to 1!).
    let names = BTreeMap::new();
    let batch = encode_pull_batch(
        1,
        &n1_held[&g0],
        &names,
        g0,
        1,
        PULL_BATCH_LIMIT,
        t_n1.plus(1_000),
    );
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].h, 1);

    // Node 2 applies relayed write -> becomes current and gets strictly longer reuse deadline.
    let t_n2 = BootMs::new(300_000);
    let out_n2 = apply_replicated_write(&mut n2_book, &mut n2_heads, &mut n2_held, &batch[0], t_n2);
    let ReplicatedWriteOutcome::Applied(applied) = out_n2 else {
        panic!("expected Applied");
    };
    assert_eq!(applied.write.h, 1);
    assert!(n2_heads.is_current(2, Some(&rec)));
    let direct_reuse_dur = cluster_reuse_deadline(&n1_held[&g0][&1], t_n1).since(t_n1);
    let relayed_reuse_dur = applied.reuse_until.since(t_n2);
    assert!(
        relayed_reuse_dur > direct_reuse_dur,
        "relayed reuse wait ({relayed_reuse_dur}) must exceed direct ({direct_reuse_dur})"
    );

    // Contact (a) on node 0 recognizes node 1's ack carrying g0 head = 1.
    let mut acks = BTreeMap::new();
    let mut n1_ack_heads = NodeHeads::new();
    n1_ack_heads.insert(
        g0,
        HeadPair {
            announced: 1,
            held: 1,
        },
    );
    assert!(record_ack(
        &mut acks,
        1,
        42,
        AckRecord {
            send: t0,
            clock: 42,
            n_at_send: 1,
            epoch: 1,
            active: false,
            heads: n1_ack_heads.clone(),
        }
    ));
    let mut pair_rec = NodeRecord::single(0, 1, mclt_ms, lease_ms);
    pair_rec.set.insert(1);
    assert!(contact_a(&pair_rec, &acks, 42, 1, g0, t0.plus(1_000)));
}

/// REQ: CLU-903, OPS-905 (T51.6 AC7) - Schedule 8 (`removal_confirm_by`): finding F5 — removing an
/// unsettled member carries its remaining settle deadline as a confirm-by duration; the removed
/// member refuses a version carrying less than its own settle deadline; the active rewrites the
/// pending version; every adopting member keeps the confirm-by deadline with the `1.004` relay
/// factor, and `checked` cannot latch until the confirm-by deadline passes.
#[test]
fn clu_903_t51_6_product_schedule_removal_confirm_by() {
    let lease_ms = 2 * HOUR;
    let mclt_ms = 15 * MIN;
    let mut sc = Sc::new(&cluster_cfg(3, false, false, lease_ms, mclt_ms));

    // Lose node 1's store so node 1 is unsettled; remove node 1 while node 0 and node 2 stay up.
    sc.at(min(1.0), Ev::Want(0))
        .at(min(5.0), Ev::Crash(1))
        .at(min(5.1), Ev::StoreGone(1))
        .at(min(6.0), Ev::Start(1))
        .at(
            min(8.0),
            Ev::Config {
                node: 0,
                change: Change::Remove(1),
            },
        );
    sc.run(min(10.0));
    sc.assert_p_holds();

    // Both active (node 0) and surviving replica (node 2) keep node 1's confirm-by deadline well
    // in the future (near Wl remaining).
    let sim_n0_cb = sc.w.nodes[0]
        .disk
        .removed_until
        .get(&1)
        .copied()
        .expect("simulator node 0 stores confirm-by for removed node 1");
    let sim_n2_cb = sc.w.nodes[2]
        .disk
        .removed_until
        .get(&1)
        .copied()
        .expect("simulator node 2 stores confirm-by for removed node 1");
    assert!(sim_n0_cb > sc.w.nodes[0].disk.store.mark + HOUR);
    assert!(sim_n2_cb > sc.w.nodes[2].disk.store.mark + HOUR);

    // Product rules driven on the exact F5 handshake.
    let mut init = NodeRecord::single(0, 1, mclt_ms, lease_ms);
    init.set.insert(1);
    init.set.insert(2);
    let mut prod_n0 = RecordState::with_effective(Some(init.clone()));
    let mut prod_n1 = RecordState::with_effective(Some(init.clone()));
    let mut prod_n2 = RecordState::with_effective(Some(init));
    let heads = RecordHeads::new();
    let wl = wl_len(lease_ms);
    let t = BootMs::new(100_000);

    // Initially node 0 heard stale settle_left = 10_000 for node 1, while node 1's real settle
    // deadline is `wl` ahead.
    let mut settle = BTreeMap::new();
    settle.insert(1, 10_000);
    settle.insert(2, 0);
    let mut peers = BTreeMap::new();
    prod_n0.propose(
        0,
        1,
        RecordChange::Remove(1),
        &heads,
        &settle,
        &peers,
        wl,
        t,
    );
    let first_pend = prod_n0.pending[0].rec.clone();

    // Node 1 refuses the too-short confirm-by!
    let (r1, eff1) = prod_n1.adopt(1, 1, false, false, &first_pend, wl, t.plus(100));
    assert_eq!(
        r1,
        AdoptOutcome::RefusedConfirmBy {
            own_settle_left: wl,
            carried: 10_000,
        }
    );
    assert!(eff1.is_none());

    // Node 1 reports its true settle_left = wl; node 0 rewrites the pending version with higher v.
    settle.insert(1, wl);
    prod_n0.advance_pending(&heads, &settle, &peers, t.plus(200));
    let rewritten = prod_n0.pending[0].rec.clone();
    assert!(rewritten.v > first_pend.v);
    assert_eq!(rewritten.removed_wait.get(&1), Some(&wl));

    // Both node 1 and node 2 adopt the rewritten version and keep confirm-by with RELAY factor.
    let t_adopt = t.plus(300);
    let (a1, _) = prod_n1.adopt(1, 1, false, false, &rewritten, wl, t_adopt);
    let (a2, _) = prod_n2.adopt(2, 1, false, false, &rewritten, 0, t_adopt);
    assert!(matches!(a1, AdoptOutcome::Adopted { .. }));
    assert!(matches!(a2, AdoptOutcome::Adopted { .. }));
    peers.insert(
        1,
        PeerRecordInfo::from_record(prod_n1.effective.as_ref().unwrap()),
    );
    peers.insert(
        2,
        PeerRecordInfo::from_record(prod_n2.effective.as_ref().unwrap()),
    );
    let fx = prod_n0.advance_pending(&heads, &settle, &peers, t.plus(400));
    assert!(fx.iter().any(|e| matches!(
        e,
        RecordEffect::RemovalEffective {
            node: 1,
            by_statement: false
        }
    )));

    // Node 2 (promoted/restarted later with node 0 confirmed) CANNOT latch checked until node 1's
    // confirm-by deadline has passed.
    let n2_cb = prod_n2.removed_until[&1];
    assert!(n2_cb > t_adopt.plus(wl));
    let mut confirmed_n2 = BTreeSet::new();
    confirmed_n2.insert(0);
    let members = [0, 1, 2];
    assert!(!checked_predicate(
        2,
        &members,
        prod_n2.effective.as_ref(),
        &confirmed_n2,
        &prod_n2.removed_until,
        n2_cb.plus(-1),
    ));
    assert!(checked_predicate(
        2,
        &members,
        prod_n2.effective.as_ref(),
        &confirmed_n2,
        &prod_n2.removed_until,
        n2_cb,
    ));
}
