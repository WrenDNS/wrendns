// SPDX-License-Identifier: AGPL-3.0-or-later
//! Finding H1 (FINDINGS.md): a lost store on the replica confirms a restored store on the active,
//! which then gives an address that is still held. Rule 6 now counts only the confirmation of a
//! settled member; `UnsettledConfirms` is the old behaviour.

use wrendns_dhcp_sim::model::{Mutation, Mutations};
use wrendns_dhcp_sim::script::*;
use wrendns_dhcp_sim::world::{Ev, WITNESS, WorldCfg};

fn mu_of(muts: &[Mutation]) -> Mutations {
    muts.iter().fold(Mutations::none(), |a, m| a.with(*m))
}

fn cfg_pair(npool: u8, muts: &[Mutation]) -> WorldCfg {
    WorldCfg {
        mu: mu_of(muts),
        clients: 2,
        prm: wrendns_dhcp_sim::Params {
            npool,
            ..Default::default()
        },
        ..WorldCfg::default()
    }
}

/// The schedule of H1: B (node 0) active, C (node 1) replica, a witness, automatic failover. X
/// renews address a (the whole pool) to about 24 h with C's fresh acknowledgement. A power cut. C's
/// store is lost; B's store comes back from an image taken before X's grant, without the typed
/// "lease store restored" action. B starts first, takes a new G, C confirms it (before rule 6 counted
/// only settled members), B waits only W and gives a to Y while X still holds it.
pub fn h1_schedule(c_store_lost: bool, typed: bool) -> Sc {
    h1_schedule_with(c_store_lost, typed, &[])
}

/// The same with mutations switched on.
pub fn h1_schedule_with(c_store_lost: bool, typed: bool, muts: &[Mutation]) -> Sc {
    let mut sc = Sc::new(&cfg_pair(1, muts));
    let (x, y) = (0, 1);
    sc.at(min(1.0), Ev::Backup(0, 1));
    sc.at(min(2.0), Ev::Want(x));
    sc.at(hrs(3.0), Ev::PowerCut);
    if c_store_lost {
        sc.at(hrs(3.0) + sec(1.0), Ev::StoreGone(1));
    }
    sc.at(
        hrs(3.0) + sec(2.0),
        Ev::Restore {
            node: 0,
            img: 1,
            typed,
        },
    );
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    // Y asks well after W (15 min 27 s) has ended on B.
    sc.at(t + min(25.0), Ev::Want(y));
    sc.run(t + min(45.0));
    sc
}

/// With rule 6 as designed: C lost its store, so it is not settled and does not confirm B; B is not
/// checked and waits Wl.
#[test]
fn dhcp_sim_h1_settled_rule_stops_it() {
    let sc = h1_schedule(true, false);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1, "Y must not have been given a");
    assert!(
        sc.trace_has("starts Wl (not checked)"),
        "B waits Wl, not checked"
    );
}

/// The old behaviour (a member that lost its store confirms): the duplicate of finding H1.
#[test]
fn dhcp_sim_h1_unsettled_member_confirms_duplicate() {
    let sc = h1_schedule_with(true, false, &[Mutation::UnsettledConfirms]);
    eprintln!("{}", sc.w.report());
    assert!(sc.grants() >= 2, "X and Y must both have been granted");
    sc.assert_violation("P1");
    let v = sc.w.viol.first().expect("a violation");
    assert_eq!(v.by, Some(0), "B gave the second grant");
    assert!(v.why.contains("checked true"), "{}", v.why);
    assert!(v.why.contains("Wl of this process: []"), "{}", v.why);
    assert!(v.why.contains("confirmed by {1}"), "{}", v.why);
}

/// The control: the same schedule with C's store intact is stopped by rule 6 (the comparison finds
/// the restored store older and waits Wl).
#[test]
fn dhcp_sim_h1_control_intact_replica_stops_it() {
    let sc = h1_schedule(false, false);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1, "Y must not have been given a");
}

/// The control with the typed action: Wl stops it, as the note states.
#[test]
fn dhcp_sim_h1_control_typed_action_stops_it() {
    let sc = h1_schedule(true, true);
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1, "Y must not have been given a");
}

/// A second power cut after the first (seed 6348's shape): the earlier process already ran from the
/// image, so an entry that C learned from it would confirm the image (the first tried fix failed
/// here). The settle deadline is stored and continues across the restarts.
pub fn h1_second_power_cut(muts: &[Mutation]) -> Sc {
    let mut sc = Sc::new(&cfg_pair(1, muts));
    sc.at(min(1.0), Ev::Backup(0, 1));
    sc.at(min(2.0), Ev::Want(0));
    sc.at(hrs(3.0), Ev::PowerCut);
    sc.at(hrs(3.0) + sec(1.0), Ev::StoreGone(1));
    sc.at(
        hrs(3.0) + sec(2.0),
        Ev::Restore {
            node: 0,
            img: 1,
            typed: false,
        },
    );
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    let t2 = t + min(30.0);
    sc.at(t2, Ev::PowerCut);
    let t3 = t2 + min(1.0);
    sc.at(t3, Ev::Start(0))
        .at(t3, Ev::Start(WITNESS))
        .at(t3, Ev::Start(1));
    sc.at(t + min(56.0), Ev::Want(1));
    sc.run(t + min(80.0));
    sc
}

#[test]
fn dhcp_sim_h1_second_power_cut() {
    let sc = h1_second_power_cut(&[]);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1, "Y must not have been given a");
}

#[test]
fn dhcp_sim_h1_second_power_cut_unsettled_confirms_duplicate() {
    let sc = h1_second_power_cut(&[Mutation::UnsettledConfirms]);
    sc.assert_violation("P1");
}

/// Three nodes (0, 1, 2), automatic: node 0 restored without the typed action, node 1's store
/// lost, node 2's store lost too when `also_lose_2`.
pub fn h1_three_nodes(also_lose_2: bool, muts: &[Mutation]) -> Sc {
    let cfg = WorldCfg {
        nodes: 3,
        witness: false,
        ..cfg_pair(1, muts)
    };
    let mut sc = Sc::new(&cfg);
    sc.at(min(1.0), Ev::Backup(0, 1));
    sc.at(min(2.0), Ev::Want(0));
    sc.at(hrs(3.0), Ev::PowerCut);
    sc.at(hrs(3.0) + sec(1.0), Ev::StoreGone(1));
    if also_lose_2 {
        sc.at(hrs(3.0) + sec(1.5), Ev::StoreGone(2));
    }
    sc.at(
        hrs(3.0) + sec(2.0),
        Ev::Restore {
            node: 0,
            img: 1,
            typed: false,
        },
    );
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t + sec(1.0), Ev::Start(1))
        .at(t + sec(2.0), Ev::Start(2));
    sc.at(t + min(25.0), Ev::Want(1));
    sc.run(t + min(45.0));
    sc
}

/// Node 2 holds the newer rows and is settled: node 0 is found older (Wl).
#[test]
fn dhcp_sim_h1_three_nodes_one_intact() {
    let sc = h1_three_nodes(false, &[]);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
}

/// Nodes 1 and 2 both lost their stores: neither is settled, so node 0 is not checked and waits Wl.
#[test]
fn dhcp_sim_h1_three_nodes_both_lost() {
    let sc = h1_three_nodes(true, &[]);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1);
}

#[test]
fn dhcp_sim_h1_three_nodes_both_lost_unsettled_confirms_duplicate() {
    let sc = h1_three_nodes(true, &[Mutation::UnsettledConfirms]);
    sc.assert_violation("P1");
}

/// Cost control: a power cut with every store intact. Everyone is settled, so the node is checked
/// and Y gets the second (free) address within W + 1 min of the starts: no Wl anywhere.
#[test]
fn dhcp_sim_h1_cost_power_cut_all_stores_intact() {
    let mut sc = Sc::new(&cfg_pair(2, &[]));
    sc.at(min(2.0), Ev::Want(0));
    sc.at(hrs(3.0), Ev::PowerCut);
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    // W is about 15 min 27 s; Y asks 16 min 27 s after the starts.
    sc.at(t + min(16.5), Ev::Want(1));
    sc.run(t + min(18.0));
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 2, "Y got the free address within W + 1 min");
    for cause in ["(store lost)", "(store restored", "(older "] {
        assert!(!sc.trace_has(cause), "no Wl for: {cause}");
    }
}

/// Liveness: C lost its store; B restarts after C's settle deadline has passed and is checked, so
/// it waits W only.
#[test]
fn dhcp_sim_h1_liveness_after_the_settle_deadline() {
    let mut sc = Sc::new(&cfg_pair(2, &[]));
    sc.at(min(2.0), Ev::Want(0));
    sc.at(hrs(1.0), Ev::PowerCut);
    sc.at(hrs(1.0) + sec(1.0), Ev::StoreGone(1));
    let t = hrs(1.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    // 26 h later (C's Wl ended 24 h 15 min after its start) node 0 restarts alone.
    let t2 = t + hrs(26.0);
    sc.at(t2 - sec(1.0), Ev::Crash(0));
    sc.at(t2, Ev::Start(0));
    sc.at(t2 + min(16.5), Ev::Want(1));
    sc.run(t2 + min(18.0));
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 2, "node 0 is checked again and waits W only");
}

/// RECLOSS alone (rule 6, "lost"): the H1 schedule, but the replica's whole disk is lost (store,
/// record file, settle deadline and first-start marker go together). B (node 0) is restored without
/// the typed action from an image taken before X's grant. C (node 1) starts with an empty store and
/// no record; it adopts B's record on contact. A store created empty at a start that finds no
/// marker is lost (rule 6), so C is not settled and does not confirm B's new G; under
/// `LostOnlyWithRecord` the store counts as lost only while the record exists, C is settled at
/// once, confirms B's G, and B waits W only: X and Y hold the address together. The image is older
/// than the first contact of B and C, so B's store has never heard of a generation of C: no
/// comparison of heads can show C's store lost (a store lost after B knew its generations is found
/// older, which is a Wl of its own: H1's schedules).
pub fn recloss_alone(muts: &[Mutation]) -> Sc {
    // Not `Sc::new`: that runs the start-up (30 s) first, and the image must be taken before C's
    // first message reaches B (about 3 s after the start): B's restored store has then never heard
    // of any generation of C, so no comparison of heads can show C's lost store older, and only
    // rule 6's "lost" can.
    let mut sc = Sc {
        w: wrendns_dhcp_sim::world::World::new(&cfg_pair(1, muts)),
    };
    sc.at(sec(1.0), Ev::Backup(0, 1));
    // B is active from its start and waits W (15 min) before its first grant.
    sc.at(min(20.0), Ev::Want(0));
    sc.at(hrs(3.0), Ev::PowerCut);
    sc.at(hrs(3.0) + sec(1.0), Ev::DiskLost(1));
    sc.at(
        hrs(3.0) + sec(2.0),
        Ev::Restore {
            node: 0,
            img: 1,
            typed: false,
        },
    );
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(0))
        .at(t, Ev::Start(WITNESS))
        .at(t + sec(1.0), Ev::Start(1));
    sc.at(t + min(25.0), Ev::Want(1));
    sc.run(t + min(45.0));
    sc
}

#[test]
fn dhcp_sim_recloss_alone_holds_by_default() {
    let sc = recloss_alone(&[]);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
}

/// Without the rule (a store created empty is lost only while the record exists) the duplicate
/// follows with no other rule broken.
#[test]
fn dhcp_sim_recloss_alone_breaks_with_the_record_loss_not_a_lost_store() {
    let sc = recloss_alone(&[Mutation::LostOnlyWithRecord]);
    sc.assert_violation("P1");
}

/// A whole-disk loss counts as a lost store: Wl at the next start, not settled for a Wl.
#[test]
fn dhcp_sim_disk_lost_is_a_lost_store() {
    let mut sc = recloss_alone(&[]);
    assert!(
        sc.trace_has("n1   starts Wl (store lost)"),
        "{}",
        sc.w.report()
    );
    let e = sc.w.explain(1);
    assert!(e.contains("settled false"), "C is not settled: {e}");
}

/// Rule 6, "Checked is a flag every start clears" (third round): if a start keeps the flag, the
/// restored store of the H1 schedule (sequence 53) is checked from its first moment and grants
/// after W, whatever the members say. Two variants: the replica's store lost, and the second power
/// cut. The schedules stop it by default.
#[test]
fn dhcp_sim_h1_checked_flag_survives_a_start_duplicate() {
    h1_schedule(true, false).assert_p_holds();
    let sc = h1_schedule_with(true, false, &[Mutation::CheckedSurvivesStart]);
    sc.assert_violation("P1");
    let sc = h1_second_power_cut(&[Mutation::CheckedSurvivesStart]);
    sc.assert_violation("P1");
}
