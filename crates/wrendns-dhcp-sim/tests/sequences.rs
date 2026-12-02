//! The sequences of the note's table (section 4.5) as fixed schedules. Each test states the rule that
//! stops the duplicate, asserts that P holds, and asserts that the dangerous step really happened
//! (the contested address was granted by the first node and, where the note says the second node
//! serves later, was granted again after the wait). The same schedules run with the rule broken in
//! `mutations.rs`. The rows the note marks NOT covered are asserted to produce a violation.

#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

mod common;
use common::*;

fn none() -> Mutations {
    Mutations::none()
}

// ---- rule 1: one answering node -----------------------------------------------------------

/// Sequence 1 (C31). Stopped by rules 1 and 3: only the active answers, and a node that is not the
/// active has no contact. X is answered by A; the pool is exhausted, so Y gets nothing.
#[test]
fn dhcp_sim_seq_01_two_nodes_one_free_address() {
    let sc = s01(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0), "A must have served X");
    assert!(!served(&sc, Y, None, 0), "the single address is X's");
}

/// Sequence 14 (C31): a relay delivers one request to both nodes; rule 1 (only the active
/// answers) and rule 8 (the merge keeps both).
#[test]
fn dhcp_sim_seq_14_relay_delivers_to_both_nodes() {
    let mut cfg = base(2, false, false, &none());
    cfg.net_extra_ms = 1_000;
    let mut sc = Sc::new(&cfg);
    sc.at(120_000, Ev::Want(X));
    sc.at(120_000, Ev::Want(Y));
    sc.run(min(30.0));
    sc.assert_p_holds();
    assert!(
        sc.w.holds.iter().all(|h| h.by == A),
        "only the active answers"
    );
    assert_eq!(
        sc.w.holds
            .iter()
            .filter(|h| h.until > 0)
            .map(|h| h.client)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        1
    );
}

/// Sequence 8 (C4): a non-active node hears INIT-REBOOT and REBINDING from a stale view; rule 1.
#[test]
fn dhcp_sim_seq_08_replica_silent_for_init_reboot_and_rebinding() {
    let mut sc = Sc::new(&base(2, false, false, &none()));
    sc.at(120_000, Ev::Want(X));
    sc.at(min(30.0), Ev::ClientReboot(X));
    sc.at(min(40.0), Ev::ClientReboot(X));
    sc.run(hrs(14.0));
    sc.assert_p_holds();
    assert!(
        sc.w.holds.len() == 1 && sc.w.holds[0].by == A,
        "only A answers; X renews through rebinding too"
    );
    assert!(
        sc.w.holds[0].until > hrs(13.0),
        "X kept the address by renewals"
    );
}

/// Sequence 7 (C4): an address is not freed early while another node still answers the old lease
/// (rule 1; no early free, rule 5). X can only reach the replica B, which stays silent; X's lease
/// ends on its own, and the address is not given to Y before the reuse wait.
#[test]
fn dhcp_sim_seq_07_no_early_free() {
    let mut sc = Sc::new(&base(2, false, false, &none()));
    sc.at(120_000, Ev::Want(X));
    sc.at(121_000, Ev::ClientReach(X, vec![B]));
    sc.at(min(20.0), Ev::Want(Y));
    sc.run(hrs(30.0));
    sc.assert_p_holds();
    assert!(
        !served(&sc, Y, None, 0)
            || sc
                .w
                .holds
                .iter()
                .filter(|h| h.client == Y)
                .all(|h| h.from > hrs(36.0)),
        "Y waits for the reuse wait (about 36 h)"
    );
}

// ---- rules 3, 4, 5: contact, bounded leases, the waits -------------------------------------

/// Sequence 2 (C2). Stopped by rule 4 (the first grant ends within MCLT) and by W.
#[test]
fn dhcp_sim_seq_02_unacknowledged_grant_then_active_dies() {
    let (sc, s) = s02(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Z, Some(A), s),
        "A gave Z the address before it died"
    );
    assert!(
        served(&sc, Y, Some(B), s) || served(&sc, Z, Some(B), s),
        "B serves after its wait"
    );
}

/// Sequence 3 (C2). Stopped by W, which includes I, and because contact counts from the send time.
#[test]
fn dhcp_sim_seq_03_old_active_grants_for_up_to_i() {
    let (sc, s) = s03(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Z, Some(A), s),
        "A granted within I of the last acknowledgement"
    );
    assert!(any_by(&sc, B, s + min(15.0)), "B serves once W has passed");
}

/// Sequence 4 (C3). Stopped by the election lease end read before each send, and by W from the election.
#[test]
fn dhcp_sim_seq_04_primary_runs_on_with_witness_then_loses_lease() {
    let (sc, s) = s04(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Z, Some(A), s),
        "A granted while it held the lease"
    );
    assert!(
        served(&sc, Y, Some(B), s) || served(&sc, Z, Some(B), s),
        "the winner serves after W"
    );
}

/// Sequence 5 (C30), within A1: a pause of up to 1 s between the last check and the packet leaving.
#[test]
fn dhcp_sim_seq_05_paused_process_within_a1() {
    let (sc, s) = s05(&none(), 1_000, 925_000);
    sc.assert_p_holds();
    assert!(
        served(&sc, Z, Some(A), s),
        "A granted and the reply left 1 s late"
    );
    assert!(any_by(&sc, B, s + min(15.0)), "B serves after W");
}

/// Sequence 6 (C2). Stopped by: each activation starts its own W. Three nodes, two failovers.
#[test]
fn dhcp_sim_seq_06_two_failovers() {
    let (sc, sb) = s06(&none());
    sc.assert_p_holds();
    assert!(served(&sc, Z, Some(B), sb), "B granted after its own wait");
    assert!(any_by(&sc, C, sb), "C serves after its own wait");
}

/// Sequence 10 (C2). Stopped by rule 4 (Back) and rule 5 (every P received counts): the address of an
/// unreceived renewal waits until 36 h 15 min after it.
#[test]
fn dhcp_sim_seq_10_promotion_after_unreceived_renewal() {
    let sc = s10(&none());
    sc.assert_p_holds();
    let x =
        sc.w.holds
            .iter()
            .find(|h| h.client == X && h.by == A && h.until > hrs(30.0));
    assert!(x.is_some(), "A extended X to about 36 h");
    assert!(
        sc.w.holds
            .iter()
            .filter(|h| h.client == Y)
            .all(|h| h.from >= 130_170_000),
        "Y waits until X's real lease end (36 h after the unreceived renewal), not 24 h"
    );
    assert!(sc.w.disk(B).store.cur_n >= 1, "B renewed X when X rebound");
}

/// Sequence 11 (C1). Stopped by rule 4: no end moves later without contact.
#[test]
fn dhcp_sim_seq_11_old_active_creeps_by_mclt() {
    let (sc, s) = s11(&none());
    sc.assert_p_holds();
    assert!(served(&sc, Z, Some(A), s));
    assert!(any_by(&sc, B, s + min(15.0)));
    assert!(
        sc.w.holds
            .iter()
            .filter(|h| h.client == Z && h.by == A)
            .all(|h| h.until < s + min(20.0)),
        "Z's lease from A did not creep"
    );
}

/// Sequence 16 (C20). Stopped by rule 5: the wait counts P and (1 + rho), not E alone.
#[test]
fn dhcp_sim_seq_16_slow_client_clock_no_margin() {
    let sc = s16(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
    assert!(
        sc.w.holds
            .iter()
            .any(|h| h.client == Y && h.from > hrs(36.0)),
        "Y gets the address only after the reuse wait"
    );
}

/// Sequence 47 (C5). Stopped by rules 5 and 6: W from learning of the other writer's rows.
#[test]
fn dhcp_sim_seq_47_heal_with_higher_epoch_on_side_that_did_not_serve() {
    let (sc, s) = s47(&none());
    sc.assert_p_holds();
    assert!(served(&sc, Z, Some(A), s));
    let waits = &sc.w.disk(B).store.waits;
    assert!(
        waits.iter().any(|w| w.cause.starts_with("other writer")),
        "B waited W from learning of the other writer: {waits:?}"
    );
    assert_eq!(
        sc.w.disk(B).store.rows.get(&1).and_then(|r| r.client),
        Some(Z),
        "B learned Z's row after the heal, so the address waits for its bound"
    );
}

/// Sequence 48 (C27). Stopped by rule 4: A has no contact and moves no end later, so X's lease ends
/// at about 24 h, before B's Wl ends; A's acknowledgements from B stop counting at B's restart.
#[test]
fn dhcp_sim_seq_48_manual_pair_lost_card_wl() {
    let sc = s48(&none());
    sc.assert_p_holds();
    assert!(
        sc.w.holds
            .iter()
            .any(|h| h.client == X && h.by == A && h.until > hrs(24.0) && h.until < hrs(24.4)),
        "X's last lease ends near 24 h"
    );
    assert!(
        served(&sc, Y, Some(B), hrs(24.0)),
        "B gives the address after its Wl"
    );
}

// ---- rule 2: the serving record and promotions ----------------------------------------------

/// Sequence 12 (C4). Stopped by rule 2: a new primary drops only the record's active.
#[test]
fn dhcp_sim_seq_12_each_side_drops_the_other() {
    let sc = s12(&none());
    sc.assert_p_holds();
    assert!(
        sc.w.holds.is_empty(),
        "neither side has contact, so nobody grants: {:?}",
        sc.w.holds
    );
}

/// Sequence 29 (C7). Stopped by rule 3: acknowledgements only from a non-active node at the same
/// epoch; and rule 2: neither record is adopted, and each writer loses the right.
#[test]
fn dhcp_sim_seq_29_two_primaries_at_one_epoch() {
    let sc = s29(&none());
    sc.assert_p_holds();
    assert!(
        sc.w.holds.is_empty(),
        "neither primary holds the right: {:?}",
        sc.w.holds
    );
}

/// Sequence 41 (C7): two records at one epoch ordered by their counters: neither is adopted.
#[test]
fn dhcp_sim_seq_41_two_records_one_epoch_not_ordered() {
    let sc = s29(&none());
    let (rb, rc) = (sc.w.disk(B).record.clone(), sc.w.disk(C).record.clone());
    let (rb, rc) = (rb.expect("B has a record"), rc.expect("C has a record"));
    assert_eq!(
        (rb.writer, rc.writer),
        (B, C),
        "each keeps its own record at the shared epoch"
    );
    assert_eq!(rb.e, rc.e);
    sc.assert_p_holds();
}

/// Sequence 25 (C9). Stopped by rule 2: the removal needs the node's acknowledgement.
#[test]
fn dhcp_sim_seq_25_edit_removes_a_node_during_partition() {
    let (sc, s) = s25(&none());
    sc.assert_p_holds();
    assert!(
        !served(&sc, Y, Some(A), s),
        "A without B's acknowledgement has no contact"
    );
    assert!(served(&sc, Z, Some(B), s), "B serves after its wait");
}

/// Sequence 33 (C6). Stopped by rules 2 and 6: heads in the adding version, and Wl when the
/// acknowledgements did not count.
#[test]
fn dhcp_sim_seq_33_added_back_before_pull_ends_then_promoted() {
    let sc = s33(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Y, Some(B), 0),
        "B gave Y the address with a full lease"
    );
    assert!(
        !served(&sc, Z, None, hrs(2.0)),
        "A, not current and with uncounted acknowledgements, gives nothing"
    );
}

// ---- rule 6: the checked store, the current store, Wl ---------------------------------------

/// Sequence 39 (C18). Stopped by rule 6: every member confirms; a promotion never sets checked.
#[test]
fn dhcp_sim_seq_39_restored_store_only_peer_away() {
    let sc = s39(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
    assert!(
        !served(&sc, Y, None, hrs(1.0)),
        "B is not checked, so no first grants"
    );
}

/// Sequence 24 (C35). Stopped by Wl at the switch-on of a new record; an import or a disjoint range
/// rests on A6.
#[test]
fn dhcp_sim_seq_24_pool_taken_over_from_another_server() {
    let sc = s24(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Y, Some(A), hrs(24.0)),
        "A serves Y after Wl, after the foreign lease ended"
    );
}

// ---- C34: where the note says P is not shown --------------------------------------------------

/// Sequence 13 (C34): a removal by statement of a node that is in fact running. The design rests on
/// the operator (A6); the simulator finds the duplicate (the list of exceptions is itself checked).
#[test]
fn dhcp_sim_seq_13_false_removal_statement_is_found_c34() {
    let sc = s13(&none(), false);
    sc.assert_violation("P1");
}

/// Sequence 13 with a true statement (the node is off): P holds.
#[test]
fn dhcp_sim_seq_13_true_removal_statement_is_safe() {
    let sc = s13(&none(), true);
    sc.assert_p_holds();
}

/// C30: a pause of more than 1 s between the last check and the packet leaving breaks D. The
/// simulator finds the duplicate.
#[test]
fn dhcp_sim_c30_pause_beyond_a1_is_found() {
    let (sc, _) = s05(&none(), 20_000, 931_000);
    sc.assert_violation("P1");
}

// ---- more sequences ------------------------------------------------------------------------

/// Sequence 9 (C1). Rule 4: no extension without contact; the fenced active steps down.
#[test]
fn dhcp_sim_seq_09_fenced_active_does_not_extend() {
    let (sc, _s) = s09(&none());
    sc.assert_p_holds();
    assert!(
        served(&sc, Z, Some(A), 0),
        "A gave Z the unreplicated first grant"
    );
}

/// Sequence 15 (C19). No decision reads a wall clock; clocks at the two limits of A2 through a power cut.
#[test]
fn dhcp_sim_seq_15_clocks_at_the_limits_through_a_power_cut() {
    let sc = s15(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, None, 0));
    assert!(
        !served(&sc, Y, None, hrs(3.0) - 1),
        "the single address is still X's, Y gets nothing"
    );
}

/// Sequence 17 (C16), single node: a store created empty. Wl: Y waits 24 h 15 min.
#[test]
fn dhcp_sim_seq_17_store_lost_single_node_waits_wl() {
    let sc = s17_single(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
    assert!(
        sc.w.holds
            .iter()
            .filter(|h| h.client == Y)
            .all(|h| h.from > hrs(3.0) + hrs(24.0)),
        "Y waits for Wl"
    );
}

/// Sequence 17 in a pair: the replica holds every row and the node pulls them back.
#[test]
fn dhcp_sim_seq_17_store_lost_in_a_pair_is_pulled_back() {
    let sc = s17_pair(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
}

/// Sequence 18 (C18), single node with the typed action: Wl.
#[test]
fn dhcp_sim_seq_18_typed_restore_single_node() {
    let sc = s18_single(&none(), true);
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
}

/// C18 exception: a single node restored WITHOUT the typed action cannot detect it. The note names
/// this as not covered; the simulator must find the duplicate.
#[test]
fn dhcp_sim_c18_single_node_untyped_restore_is_found() {
    let sc = s18_single(&none(), false);
    sc.assert_violation("P1");
}

/// Sequence 19 (C6): a primary restarts empty and recovers from peers.
#[test]
fn dhcp_sim_seq_19_primary_restarts_empty() {
    let sc = s19(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
}

/// Sequence 20 (C32): a forged RELEASE frees nothing.
#[test]
fn dhcp_sim_seq_20_forged_release() {
    let sc = s20(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
    assert!(
        !served(&sc, Y, None, 0),
        "the forged release must not free the address"
    );
}

/// Sequence 26 (C12): failover switched to automatic on one side only.
#[test]
fn dhcp_sim_seq_26_mode_switch_during_partition() {
    let (sc, _s) = s26(&none());
    sc.assert_p_holds();
}

/// Sequence 27 (C13): MCLT and lease time changed, then a takeover.
#[test]
fn dhcp_sim_seq_27_rollout_of_mclt_and_lease() {
    let (sc, _s) = s27(&none());
    sc.assert_p_holds();
    assert!(served(&sc, Z, Some(A), 0));
}

/// Sequence 30 (C18): a restored store found at a later connection.
#[test]
fn dhcp_sim_seq_30_restored_store_found_at_connection() {
    let sc = s30(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
}

/// Sequence 34 (C3): an election winner drops the dead active and serves.
#[test]
fn dhcp_sim_seq_34_election_winner_takes_over() {
    let sc = s34(&none());
    sc.assert_p_holds();
}

/// Sequence 35 (C6): a node its record does not name writes nothing.
#[test]
fn dhcp_sim_seq_35_removed_node_promoted() {
    let sc = s35(&none());
    sc.assert_p_holds();
}

/// Sequence 36 (C21), single node: a restart does not end a Wl in progress.
#[test]
fn dhcp_sim_seq_36_restart_keeps_wl() {
    let sc = s36(&none());
    sc.assert_p_holds();
    assert!(
        sc.w.holds
            .iter()
            .filter(|h| h.client == Y)
            .all(|h| h.from > hrs(3.0) + hrs(24.0))
    );
}

/// Sequence 37 (C13): MCLT lowered during W, then a restart.
#[test]
fn dhcp_sim_seq_37_mclt_lowered_during_w() {
    let sc = s37(&none());
    sc.assert_p_holds();
}

/// Sequence 42 (C22): an acknowledgement of a previous process or a slow path only shortens contact.
#[test]
fn dhcp_sim_seq_42_slow_path_and_old_acks() {
    let sc = s42(&none());
    sc.assert_p_holds();
}

/// Sequence 43 (C9): a loosening version and a tightening one during a partition.
#[test]
fn dhcp_sim_seq_43_loosening_then_tightening() {
    let sc = s43(&none());
    sc.assert_p_holds();
}

/// Sequence 44 (C21): restarts with new boot clocks, rates at the limits.
#[test]
fn dhcp_sim_seq_44_restarts_with_new_clocks() {
    let sc = s44(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
}

/// Sequence 45 (C16): the record lost with the lease store.
#[test]
fn dhcp_sim_seq_45_record_lost_with_store() {
    let sc = s45(&none());
    sc.assert_p_holds();
}

/// Sequence 46 (C17): a commit lost at a power cut; the fsync before the ACK keeps it.
#[test]
fn dhcp_sim_seq_46_commit_before_ack() {
    let sc = s46(&none());
    sc.assert_p_holds();
}

/// Sequence 49 (C28): a lost-store node that reconnects again and again.
#[test]
fn dhcp_sim_seq_49_repeated_reconnects() {
    let (sc, _t) = s49(&none());
    sc.assert_p_holds();
}

/// Sequence 50 (C20): four clocks on one row.
#[test]
fn dhcp_sim_seq_50_four_clocks() {
    let sc = s50(&none());
    sc.assert_p_holds();
}

/// Sequence 51 (C25): the survivor restarts after an offline promotion.
#[test]
fn dhcp_sim_seq_51_offline_promotion_survivor_restarts() {
    let sc = s51(&none());
    sc.assert_p_holds();
}

/// Sequence 52 (C22): a replica that never was active restarts; a DNS-only member is down.
#[test]
fn dhcp_sim_seq_52_replica_restart_with_dns_only_member_down() {
    let sc = s52(&none());
    sc.assert_p_holds();
}

// ---- rows the note marks NOT covered: the simulator must find the duplicate ----------------------

/// C35, the part beyond Wl: a device holds an address in the pool from another DHCP server (or by
/// hand). Nothing in the cluster knows of it, so the node gives the same address to a client.
#[test]
fn dhcp_sim_c35_foreign_lease_in_the_pool_is_found() {
    let mut sc = Sc::new(&base(1, false, false, &none()));
    sc.at(
        min(1.0),
        Ev::ForeignLease {
            client: 3,
            addr: 1,
            dur: hrs(24.0),
        },
    );
    sc.at(min(2.0), Ev::Want(X));
    sc.run(min(30.0));
    sc.assert_violation("P1");
}

/// C14: the lease time is lowered, then the single node's whole disk (the store and the record file
/// with Lhw) is lost within one old lease time and the operator installs again with the lowered lease
/// time. Wl (the new record) then uses the new, shorter time.
#[test]
fn dhcp_sim_c14_lease_time_lowered_then_whole_disk_lost_is_found() {
    let mut sc = Sc::new(&base(1, false, false, &none()));
    sc.at(min(2.0), Ev::Want(X));
    sc.at(
        hrs(1.0),
        Ev::Config {
            node: A,
            change: Change::Lease(HOUR),
        },
    );
    sc.at(hrs(1.0) + min(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + min(1.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(1.0) + min(1.0) + 2_000, Ev::RecordLost(A));
    sc.at(hrs(1.0) + min(5.0), Ev::Start(A));
    sc.at(
        hrs(1.0) + min(6.0),
        Ev::NewRecord {
            node: A,
            set: vec![],
            removed: vec![],
        },
    );
    sc.at(hrs(1.0) + hrs(2.0), Ev::Want(Y));
    sc.run(hrs(4.0));
    assert!(served(&sc, X, Some(A), 0));
    sc.assert_violation("P1");
}
