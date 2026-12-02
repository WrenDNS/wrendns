//! The open finding H1 of the latest review (see the report): a lost store on the replica confirms a
//! restored store on the active, which then gives an address that is still held.

use wrendns_dhcp_sim::model::{Mutation, Mutations};
use wrendns_dhcp_sim::script::*;
use wrendns_dhcp_sim::world::{Ev, WITNESS, WorldCfg};

/// The schedule of H1: B (node 0) active, C (node 1) replica, a witness, automatic failover. X
/// renews address a (the whole pool) to about 24 h with C's fresh acknowledgement. A power cut. C's
/// store is lost; B's store comes back from an image taken before X's grant, without the typed
/// "lease store restored" action. B starts first, takes a new G, C confirms it, B waits only W and
/// gives a to Y while X still holds it.
pub fn h1_schedule(c_store_lost: bool, typed: bool) -> Sc {
    h1_schedule_with(c_store_lost, typed, &[])
}

/// The same with the fixes of FINDINGS.md switched on.
pub fn h1_schedule_with(c_store_lost: bool, typed: bool, fixes: &[Mutation]) -> Sc {
    let mut mu = Mutations::none();
    for f in fixes {
        mu = mu.with(*f);
    }
    let cfg = WorldCfg {
        mu,
        clients: 2,
        prm: wrendns_dhcp_sim::Params {
            npool: 1,
            ..Default::default()
        },
        ..WorldCfg::default()
    };
    let mut sc = Sc::new(&cfg);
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

#[test]
fn dhcp_sim_h1_lost_store_confirms_restored_store_duplicate() {
    let sc = h1_schedule(true, false);
    eprintln!("{}", sc.w.report());
    assert!(sc.grants() >= 2, "X and Y must both have been granted");
    sc.assert_violation("P1");
    // The reason, as the note's rules give it: B is checked and current, started no Wl, and gave a
    // first grant after W only; C holds no entry for the generation of B's chain.
    let v = sc.w.viol.first().expect("a violation");
    assert_eq!(v.by, Some(0), "B gave the second grant");
    assert!(v.why.contains("checked true"), "{}", v.why);
    assert!(
        v.why.contains("Wl started by this node: []"),
        "B started no Wl: {}",
        v.why
    );
    assert!(
        v.why.contains("confirmed by {1}"),
        "C confirmed B: {}",
        v.why
    );
    // C's only entry for the generation of B's chain (the restored image) comes from B's own
    // process in this run.
    let g_image = sc.w.disk(0).store.chain.last().expect("B's chain").g;
    let learned = sc.w.disk(1).store.learned.get(&g_image).copied();
    assert_eq!(
        learned.map(|(src, _)| src),
        Some(0),
        "C learned the image's generation from B"
    );
}

/// The suggested fix for H1 (`Mutation::H1Fix`): a member confirms a node only when it holds an
/// entry for the node's previous generation, so a member that lost its store confirms nobody.
#[test]
fn dhcp_sim_h1_fix_stops_it() {
    let sc = h1_schedule_with(true, false, &[Mutation::H1Fix]);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1, "Y must not have been given a");
}

/// With the fix on, the control with C's store intact still stops H1 as before.
#[test]
fn dhcp_sim_h1_fix_keeps_normal_confirmation() {
    let sc = h1_schedule_with(false, false, &[Mutation::H1Fix]);
    sc.assert_p_holds();
    assert_eq!(sc.grants(), 1);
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
