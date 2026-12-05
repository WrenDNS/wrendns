// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-903, CLU-005 (T51.7 AC2, AC2a, AC3) — explicit product-rule proofs for:
//! - AC2 exceptions listed in `FINDINGS.md`: `ContactBNoStoredVersion` and `NoWindowsInRecord`;
//! - AC2a: a partitioned active extends no lease (decision 16(a));
//! - AC3: all four liveness schedules of `docs/design/dhcp.md` section 11.

#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use wrendns_dhcp::rules::contact::{ElectSnapshot, PeerRecordInfo, contact_b_with_mut};
use wrendns_dhcp::rules::lease::{
    ClusterRequestAction, ClusterRequestInput, HolderMatch, RequestKind,
    decide_cluster_request_with_mut,
};
use wrendns_dhcp::rules::record::{RecordChange, RecordState};
use wrendns_dhcp::rules::sim_mut::{SimMut, SimMutation};
use wrendns_dhcp::types::{BootMs, HOUR, MIN, NodeRecord, RecordHeads};
use wrendns_dhcp_sim::model::{Addr, Ms, Mutations, Params, STORE_LOST};
use wrendns_dhcp_sim::script::{Sc, hrs, min, sec};
use wrendns_dhcp_sim::world::{CState, Ev, World, WorldCfg};

fn bound_addr(w: &World, c: usize) -> Option<Addr> {
    match w.clients[c].st {
        CState::Bound { addr, .. } => Some(addr),
        _ => None,
    }
}

fn max_hold_end(w: &World, c: usize) -> Option<Ms> {
    let cid = c as u8;
    w.holds
        .iter()
        .filter(|h| h.client == cid)
        .map(|h| h.until)
        .max()
}

fn pair_witness_cfg(mu: Mutations) -> WorldCfg {
    WorldCfg {
        nodes: 2,
        witness: true,
        auto: true,
        primary: 0,
        clients: 4,
        node_ppm: vec![0; 3],
        client_ppm: vec![0; 8],
        prm: Params {
            lease: 2 * HOUR,
            mclt: 15 * MIN,
            npool: 4,
        },
        mu,
        seed: 7001,
        trace: true,
        dns_only: vec![],
        net_extra_ms: 0,
    }
}

fn three_manual_cfg(mu: Mutations) -> WorldCfg {
    WorldCfg {
        nodes: 3,
        witness: false,
        auto: false,
        primary: 0,
        clients: 4,
        node_ppm: vec![0; 3],
        client_ppm: vec![0; 8],
        prm: Params {
            lease: 2 * HOUR,
            mclt: 15 * MIN,
            npool: 4,
        },
        mu,
        seed: 7002,
        trace: true,
        dns_only: vec![],
        net_extra_ms: 0,
    }
}

/// REQ: CLU-903 (T51.7 AC2) — explicit test for `ContactBNoStoredVersion` (one of the two
/// mutations listed in `FINDINGS.md` not caught by random schedules): rule 3 (b) requires every
/// node in `rec.set` to have stored a version with `automatic == true` and the same voter set.
/// Without that check (`ContactBNoStoredVersion`), an automatic primary claims contact (b) even
/// while its peer in `set` still runs on an old manual record or a different voter set.
#[test]
fn clu_903_t51_7_ac2_contact_b_no_stored_version_mechanism() {
    let mut voters = BTreeSet::new();
    voters.insert(0);
    voters.insert(1);
    voters.insert(2);

    let mut rec = NodeRecord::single(0, 2, 15 * MIN, 24 * HOUR);
    rec.set.insert(1);
    rec.automatic = true;
    rec.voters = voters.clone();

    let now = BootMs::new(10_000);
    let elect = ElectSnapshot {
        clock: 77,
        epoch: 2,
        voters: voters.clone(),
        lease_until: BootMs::new(20_000),
    };

    // Case 1: peer 1 has stored only a manual record (mode switch not yet stored on peer 1).
    let mut peer_recs = BTreeMap::new();
    peer_recs.insert(
        1,
        PeerRecordInfo {
            e: 1,
            v: 1,
            automatic: false,
            voters: voters.clone(),
        },
    );
    assert!(
        !contact_b_with_mut(&rec, Some(&elect), &peer_recs, 77, 2, now, SimMut::NONE),
        "rule 3(b) must refuse contact when peer has not stored automatic mode"
    );
    assert!(
        contact_b_with_mut(
            &rec,
            Some(&elect),
            &peer_recs,
            77,
            2,
            now,
            SimMut::of(SimMutation::ContactBNoStoredVersion)
        ),
        "ContactBNoStoredVersion mutation must bypass the stored-version check"
    );

    // Case 2: peer 1 stored automatic mode, but for a DIFFERENT voter set.
    let mut other_voters = voters.clone();
    other_voters.insert(3);
    peer_recs.insert(
        1,
        PeerRecordInfo {
            e: 2,
            v: 1,
            automatic: true,
            voters: other_voters,
        },
    );
    assert!(
        !contact_b_with_mut(&rec, Some(&elect), &peer_recs, 77, 2, now, SimMut::NONE),
        "rule 3(b) must refuse contact when peer stored a different voter set"
    );
    assert!(
        contact_b_with_mut(
            &rec,
            Some(&elect),
            &peer_recs,
            77,
            2,
            now,
            SimMut::of(SimMutation::ContactBNoStoredVersion)
        ),
        "ContactBNoStoredVersion mutation must bypass the voter-set check"
    );

    // Case 3: once peer 1 stores automatic + matching voter set, rule 3(b) holds cleanly.
    peer_recs.insert(
        1,
        PeerRecordInfo {
            e: 2,
            v: 1,
            automatic: true,
            voters,
        },
    );
    assert!(contact_b_with_mut(
        &rec,
        Some(&elect),
        &peer_recs,
        77,
        2,
        now,
        SimMut::NONE
    ));
}

/// REQ: CLU-903 (T51.7 AC2, ADR-1132 point 19) — explicit product-rule mechanism test for
/// `NoWindowsInRecord` (kept as defence in depth): lowering lease time / MCLT attaches the
/// remaining superseded windows to outgoing records, and `NoWindowsInRecord` strips them.
#[test]
fn clu_903_t51_7_ac2_no_windows_in_record_mechanism() {
    let rec = NodeRecord::single(0, 1, 15 * MIN, 24 * HOUR);
    let mut rs = RecordState::with_effective(Some(rec));
    let heads = RecordHeads::new();
    let empty_settle = BTreeMap::new();
    let empty_peers = BTreeMap::new();
    let t0 = BootMs::new(10_000);

    // Lower lease time from 24h to 2h (tightening -> immediate, opens a 24h * 1.01 window).
    let fx = rs.propose(
        0,
        1,
        RecordChange::Lease(2 * HOUR),
        &heads,
        &empty_settle,
        &empty_peers,
        24 * HOUR,
        t0,
    );
    assert!(!fx.is_empty());

    let t1 = t0.plus(60_000);
    let normal = rs.outgoing_records_with_mut(t1, SimMut::NONE);
    assert_eq!(normal.len(), 1);
    assert!(
        normal[0]
            .l_win
            .iter()
            .any(|&(v, rem)| v == 24 * HOUR && rem > 23 * HOUR),
        "outgoing record must carry the running 24h window: {:?}",
        normal[0].l_win
    );

    let mutated = rs.outgoing_records_with_mut(t1, SimMut::of(SimMutation::NoWindowsInRecord));
    assert_eq!(mutated.len(), 1);
    assert!(
        mutated[0].l_win.is_empty() && mutated[0].mclt_win.is_empty(),
        "NoWindowsInRecord must strip windows from outgoing records"
    );
}

/// REQ: CLU-903 (T51.7 AC2a, decision 16(a)) — a partitioned active extends NO lease (neither
/// RENEWING nor REBINDING moves any end later without contact), both in the pure product request
/// rule and in a full cluster partition schedule.
#[test]
fn clu_903_t51_7_ac2a_partitioned_active_extends_no_lease_decision_16() {
    // 1. Direct product-rule check on RENEWING & REBINDING without contact.
    for kind in [RequestKind::Renewing, RequestKind::Rebinding] {
        for full_store in [true, false] {
            let input = ClusterRequestInput {
                in_range: true,
                in_conflict: false,
                full_store,
                has_contact: false,
                has_right: false,
                reusable: false,
                kind,
                holder: HolderMatch::SameClient,
            };
            assert_eq!(
                decide_cluster_request_with_mut(input, SimMut::NONE),
                ClusterRequestAction::Silent,
                "partitioned active without contact must not extend ({kind:?}, full={full_store})"
            );
            assert!(
                matches!(
                    decide_cluster_request_with_mut(
                        input,
                        SimMut::of(SimMutation::ExtendWithoutContact)
                    ),
                    ClusterRequestAction::Extend { .. }
                ),
                "ExtendWithoutContact mutation must break decision 16(a)"
            );
        }
    }

    // 2. Full cluster schedule: 3-node manual cluster, client 0 holds a lease, active n0 is
    //    partitioned from both replicas -> after isolation delay I, n0 stops answering renewals
    //    and client 0's lease end never advances while partitioned.
    let mut sc = Sc::new(&three_manual_cfg(Mutations::none()));
    sc.at(min(1.0), Ev::Want(0))
        // Allow initial grant + replication so client 0 has a 2h lease, then cut n0 from n1 and n2.
        .at(min(20.0), Ev::Partition(vec![vec![0], vec![1, 2]]));
    sc.run(min(21.0));
    let end_before_partition =
        max_hold_end(&sc.w, 0).expect("client 0 holds a lease before partition");
    // Run well past T1 (1h) and T2 (1h45m) while n0 remains cut off and nobody else is promoted.
    sc.run(hrs(2.5));
    sc.assert_p_holds();
    // Client 0's lease must not have been extended past end_before_partition.
    let end_after_partition = max_hold_end(&sc.w, 0).expect("client 0 had an initial hold");
    assert!(
        end_after_partition <= end_before_partition,
        "partitioned active extended client 0 past {end_before_partition}: {end_after_partition}"
    );
}

/// REQ: CLU-903, CLU-005 (T51.7 AC3, design §11 liveness 1) — old active dies; the winner, alone
/// with the witness, takes over automatically and serves new clients after W.
#[test]
fn clu_903_t51_7_ac3_liveness_1_dead_active_winner_with_witness_serves_after_w() {
    let mut sc = Sc::new(&pair_witness_cfg(Mutations::none()));
    sc.at(min(1.0), Ev::Want(0))
        // Primary n0 dies permanently at 20 min.
        .at(min(20.0), Ev::Crash(0))
        // New client 1 asks after election + W (~16 min) has passed.
        .at(min(40.0), Ev::Want(1));
    sc.run(min(50.0));
    sc.assert_p_holds();
    let c0_addr = bound_addr(&sc.w, 0);
    let c1_addr = bound_addr(&sc.w, 1);
    assert!(
        c0_addr.is_some(),
        "existing client 0 kept its lease via rebinding"
    );
    assert!(
        c1_addr.is_some(),
        "new client 1 must be served by election winner n1 after W"
    );
    assert!(
        sc.w.holds.iter().any(|h| h.by == 1 && h.client == 1),
        "new client 1 must be granted specifically by winner n1"
    );
    assert_ne!(
        c0_addr, c1_addr,
        "distinct clients must hold distinct addresses"
    );
}

/// REQ: CLU-903 (T51.7 AC3, design §11 liveness 2) — three serving nodes in manual mode: a
/// promotion happens while one node (n2) still reaches the old active (n0), and the new active
/// (n1) reaches the right and serves new clients after W.
#[test]
fn clu_903_t51_7_ac3_liveness_2_three_manual_promotion_while_peer_reaches_old_active() {
    let mut sc = Sc::new(&three_manual_cfg(Mutations::none()));
    sc.at(min(1.0), Ev::Want(0))
        // Partition n0 from n1 only; n2 still reaches BOTH n0 and n1.
        .at(
            min(20.0),
            Ev::Link {
                from: 0,
                to: 1,
                up: false,
            },
        )
        .at(
            min(20.0),
            Ev::Link {
                from: 1,
                to: 0,
                up: false,
            },
        )
        // Operator promotes n1 at epoch 2.
        .at(min(21.0), Ev::PromoteOnline(1))
        // New client 1 asks after W (~16 min) has passed.
        .at(min(42.0), Ev::Want(1));
    sc.run(min(50.0));
    sc.assert_p_holds();
    assert!(
        sc.w.holds.iter().any(|h| h.by == 1 && h.client == 1),
        "new manual active n1 must reach the right and grant client 1 even while n2 still reaches old active n0"
    );
    assert!(
        bound_addr(&sc.w, 1).is_some(),
        "new client 1 must hold a lease once n1 holds the right"
    );
}

/// REQ: CLU-903 (T51.7 AC3, design §11 liveness 3) — a node with a lost store that reconnects
/// every few seconds leaves Wl once, at its first deadline, and serves new clients afterwards.
#[test]
fn clu_903_t51_7_ac3_liveness_3_lost_store_reconnecting_leaves_wl_once() {
    let mut sc = Sc::new(&three_manual_cfg(Mutations::none()));
    sc.at(min(1.0), Ev::Want(0))
        // Active n0 loses its store and restarts -> starts store-lost Wl (~2h 1m for 2h lease).
        .at(min(10.0), Ev::Crash(0))
        .at(min(10.1), Ev::StoreGone(0))
        .at(min(11.0), Ev::Start(0));
    sc.run(min(12.0));
    sc.assert_p_holds();
    let first_wl_until = sc.w.nodes[0]
        .disk
        .store
        .waits
        .iter()
        .find(|w| w.long && w.cause == STORE_LOST)
        .expect("n0 must start StoreLost Wl on restart with lost store")
        .until;

    // Flap n0's links to both peers repeatedly (every 20 s for 30 min) while Wl is running.
    for i in 0..90 {
        let t_cut = min(15.0) + i * sec(20.0);
        let t_heal = t_cut + sec(8.0);
        sc.at(t_cut, Ev::Partition(vec![vec![0], vec![1, 2]]))
            .at(t_heal, Ev::Heal);
    }
    // Ask for a new client shortly after the FIRST Wl deadline (well before last_flap + Wl).
    let ask_t = min(11.0) + (first_wl_until - sc.w.nodes[0].started_local) + min(5.0);
    sc.at(ask_t, Ev::Want(1));
    sc.run(ask_t + min(5.0));
    sc.assert_p_holds();

    // Verify StoreLost Wl deadline never moved later during the 90 reconnect cycles.
    for w in &sc.w.nodes[0].disk.store.waits {
        if w.long && w.cause == STORE_LOST {
            assert!(
                w.until <= first_wl_until,
                "StoreLost Wl deadline slid from {first_wl_until} to {}",
                w.until
            );
        }
    }
    assert!(
        bound_addr(&sc.w, 1).is_some(),
        "node with lost store must leave Wl at its first deadline and serve client 1 despite 90 reconnects"
    );
}

/// REQ: CLU-903 (T51.7 AC3, design §11 liveness 4) — after the primary dies, the restarted
/// survivor (not checked, in Wl) renews every client that rebinds while giving nothing new.
#[test]
fn clu_903_t51_7_ac3_liveness_4_restarted_survivor_renews_every_rebinding_client() {
    let mut sc = Sc::new(&pair_witness_cfg(Mutations::none()));
    sc.at(min(1.0), Ev::Want(0))
        .at(min(2.0), Ev::Want(1))
        // Primary n0 dies permanently at 20 min; survivor n1 also restarts at 22 min (power blip),
        // so n1 is unchecked and enters not-checked Wl (~2h 1m).
        .at(min(20.0), Ev::Crash(0))
        .at(min(22.0), Ev::Crash(1))
        .at(min(23.0), Ev::Start(1))
        // New client 2 asks during Wl -> must NOT get a lease yet.
        .at(min(45.0), Ev::Want(2));
    sc.run(min(90.0));
    sc.assert_p_holds();
    let c0_addr = bound_addr(&sc.w, 0);
    let c1_addr = bound_addr(&sc.w, 1);
    assert!(
        c0_addr.is_some() && c1_addr.is_some(),
        "both existing clients must hold leases before rebind"
    );
    let c0_initial_end = max_hold_end(&sc.w, 0).expect("client 0 initial hold");
    let c1_initial_end = max_hold_end(&sc.w, 1).expect("client 1 initial hold");
    assert!(
        bound_addr(&sc.w, 2).is_none(),
        "restarted unchecked survivor must not grant new client 2 during Wl"
    );
    // Run past the 2h original lease end (to 2h 30m): both c0 and c1 rebind at T2 and must be
    // renewed by the restarted survivor (keeping their addresses past their initial lease end!).
    sc.run(min(150.0));
    sc.assert_p_holds();
    assert_eq!(
        bound_addr(&sc.w, 0),
        c0_addr,
        "client 0 must keep its address via rebind renewal from restarted survivor"
    );
    assert_eq!(
        bound_addr(&sc.w, 1),
        c1_addr,
        "client 1 must keep its address via rebind renewal from restarted survivor"
    );
    assert!(
        max_hold_end(&sc.w, 0).expect("c0 hold") > c0_initial_end,
        "client 0 hold must have been extended by restarted survivor"
    );
    assert!(
        max_hold_end(&sc.w, 1).expect("c1 hold") > c1_initial_end,
        "client 1 hold must have been extended by restarted survivor"
    );
}
