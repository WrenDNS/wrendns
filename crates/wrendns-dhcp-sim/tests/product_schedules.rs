// SPDX-License-Identifier: AGPL-3.0-or-later
//! AC10: fixed schedules driving both the simulator model (`wrendns_dhcp_sim`) and the product pure
//! rules (`wrendns_dhcp::rules`) to the same result for `Wl`, restored, generation and boot-clock.

#![allow(clippy::too_many_lines)]

use core::net::Ipv4Addr;
use std::collections::BTreeMap;

use wrendns_dhcp::rules::clock::{common_mark, offset, rewrite, rewrite_wait, rewrite_windows};
use wrendns_dhcp::rules::r#gen::GenState;
use wrendns_dhcp::rules::lease::{
    ClientRequest, LeaseBook, LeaseDecision, RequestKind, handle_request,
};
use wrendns_dhcp::rules::node::{Effect, Event, step};
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::rules::start::{
    Beside, RecordRead, StartConfig, StartInput, StoreRead, StoreVerdict, StoredStore, start,
};
use wrendns_dhcp::rules::wait::wl_len;
use wrendns_dhcp::types::{
    BootMs, ClientKey, Gen, NodeId, NodeRecord, RecordHeads, Wait, WaitCause, WaitKind,
};
use wrendns_dhcp_sim::model::{
    Change, HOUR, MIN, Mutations, OLDER_PREFIX, Params, STORE_LOST, STORE_RESTORED_TYPED,
};
use wrendns_dhcp_sim::script::{Sc, hrs, min};
use wrendns_dhcp_sim::world::{Ev, WorldCfg};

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
