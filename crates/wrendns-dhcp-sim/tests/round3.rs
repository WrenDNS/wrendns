//! The third simulator round (FINDINGS.md): the rule changes and the schedule of each.
//!
//! * The checked flag (rule 6) is a flag: a later removal with a confirm-by time ahead does not
//!   clear it on a running node. The cost test fails on a model that works "checked" out again at
//!   each use.
//! * The record carries the heads of the node that stored it (rule 2): a store restored without the
//!   typed action is shown by the node's own record.
//! * The pool's previous lease time (rule 2, C14 and its mirror F6) has its own schedules in
//!   `sequences.rs` and, for the seeds, in `random.rs`.
//! * The windows in the record: a mechanism test (no duplicate needs them).
//!
//! Names: A = node 0 (the first active), B = node 1, C = node 2; X = client 0, Y = client 1.

#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

mod common;
use common::*;

fn none() -> Mutations {
    Mutations::none()
}

fn pool2(nodes: usize, mu: &Mutations) -> Sc {
    let mut cfg = base(nodes, false, false, mu);
    cfg.prm.npool = 2;
    Sc::new(&cfg)
}

/// Cost test (finding 3). Manual pair, two addresses. A is active and checked. B loses its store and
/// restarts, so B is not settled for about 24 h 15 min. B's removal is acknowledged (B accepts it:
/// its own settle deadline is not later than the confirm-by time the version carries), with a
/// confirm-by time about 24 h ahead. Y asks for a new address a minute later. A is checked (the flag
/// was set long before and a later version clears nothing), so it gives Y the second address after
/// no wait at all: "an acknowledged removal costs nobody a wait that the removed node's staying
/// would not have cost". A model that works "checked" out again at each use makes A wait the
/// confirm-by time.
fn removal_cost(mu: &Mutations) -> Sc {
    let mut sc = pool2(2, mu);
    sc.at(min(2.0), Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(B));
    sc.at(hrs(1.0) + sec(1.0), Ev::StoreGone(B));
    sc.at(hrs(1.0) + min(1.0), Ev::Start(B));
    sc.at(
        hrs(1.0) + min(3.0),
        Ev::Config {
            node: A,
            change: Change::Remove(B),
        },
    );
    sc.at(hrs(1.0) + min(5.0), Ev::Want(Y));
    sc.run(hrs(1.0) + min(20.0));
    sc
}

#[test]
fn dhcp_sim_round3_removal_of_an_unsettled_member_costs_a_checked_active_no_wait() {
    let sc = removal_cost(&none());
    sc.assert_p_holds();
    assert!(served(&sc, X, Some(A), 0));
    // the removal took effect, with a confirm-by time of about a day
    assert!(
        sc.w.nodes[A as usize]
            .removal_log
            .iter()
            .any(|l| l.node == B && !l.statement),
        "the removal of B did not take effect:\n{}",
        sc.w.report()
    );
    assert!(
        served(&sc, Y, Some(A), hrs(1.0)),
        "A, checked and running, did not give Y the second address within W:\n{}",
        sc.w.report()
    );
}

/// Heads in the record (seed 12423 as the first search drew it). Manual pair. A gives X an address
/// and extends it to 24 h with B's acknowledgement. B is then removed (acknowledged while settled),
/// so A's set is empty. A's store is restored without the typed action from an image taken before
/// X's grant. A's record file is in place, and the version that removed B (stored after X's rows)
/// carries A's heads: A's store shows less than its own record, so it is older and A waits Wl. With
/// `NoHeadsInRecord` A waits W only and gives X's address to Y.
fn heads_in_record(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(min(1.0), Ev::Backup(A, 1));
    sc.at(min(2.0), Ev::Want(X));
    sc.at(
        hrs(1.0),
        Ev::Config {
            node: A,
            change: Change::Remove(B),
        },
    );
    // B is switched off after its removal (it holds X's rows and is away).
    sc.at(hrs(1.0) + min(5.0), Ev::Crash(B));
    sc.at(hrs(1.0) + min(10.0), Ev::Crash(A));
    sc.at(
        hrs(1.0) + min(10.0) + sec(1.0),
        Ev::Restore {
            node: A,
            img: 1,
            typed: false,
        },
    );
    sc.at(hrs(1.0) + min(20.0), Ev::Start(A));
    sc.at(hrs(3.0), Ev::Want(Y));
    sc.run(hrs(6.0));
    assert!(served(&sc, X, Some(A), 0));
    sc
}

#[test]
fn dhcp_sim_round3_restore_after_a_removal_is_shown_by_the_heads_in_the_record() {
    let sc = heads_in_record(&none());
    sc.assert_p_holds();
    assert!(
        sc.trace_count("its own record's heads hold") >= 1,
        "A did not find its store older from its record:\n{}",
        sc.w.report()
    );
}

#[test]
fn dhcp_sim_round3_restore_after_a_removal_fails_without_heads_in_the_record() {
    heads_in_record(&Mutations::of(Mutation::NoHeadsInRecord)).assert_violation("P1");
}

/// The windows in the record (rule 2): "The record carries the windows still running as durations,
/// so a node that adopts it gets them back." A three-node pool, C removed at the start (it joins
/// later). A lowers the lease time from 24 h to 1 h; C's whole disk is lost (its record, its
/// history of windows and its store) and C is added by A: it adopts A's record and, with the
/// windows, holds the old 24 h value in its history. No schedule of this crate needs it for a
/// duplicate (the previous lease time of rule 2 reaches C through the version that lowers it), so
/// this is a mechanism test.
fn windows_adopted(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    sc.at(
        min(1.0),
        Ev::Config {
            node: A,
            change: Change::Remove(C),
        },
    );
    sc.at(min(1.5), Ev::Partition(vec![vec![A, B], vec![C]]));
    sc.at(
        min(10.0),
        Ev::Config {
            node: A,
            change: Change::Lease(HOUR),
        },
    );
    sc.at(min(15.0), Ev::Crash(C));
    sc.at(min(16.0), Ev::DiskLost(C));
    sc.at(min(21.0), Ev::Heal);
    sc.at(min(22.0), Ev::Start(C));
    sc.at(
        min(25.0),
        Ev::Config {
            node: A,
            change: Change::Add(C),
        },
    );
    sc.run(min(45.0));
    sc
}

#[test]
fn dhcp_sim_round3_a_node_that_adopts_the_record_gets_the_windows() {
    let c = C as usize;
    let sc = windows_adopted(&none());
    sc.assert_p_holds();
    assert!(
        sc.w.disk(c as u8)
            .l_hist
            .iter()
            .any(|(v, _)| *v == 24 * HOUR),
        "C has no window of the old lease time after adopting the record:\n{}",
        sc.w.report()
    );
    let sc = windows_adopted(&Mutations::of(Mutation::NoWindowsInRecord));
    assert!(
        sc.w.disk(c as u8)
            .l_hist
            .iter()
            .all(|(v, _)| *v != 24 * HOUR),
        "with NoWindowsInRecord C still has the window"
    );
}
