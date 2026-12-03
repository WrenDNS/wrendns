// SPDX-License-Identifier: AGPL-3.0-or-later
//! Finding F5 (FINDINGS.md): the removal of a member that is not settled. Rule 2: a version that
//! removes a node carries a confirm-by time for it; rule 6: a removed member stops counting for
//! "checked" only at that time. Sequence 57 is seed 13882 (`tests/random.rs`); sequence 58 is the
//! schedule below (S5b), which the narrower fix, "the active keeps its Wl", does not stop.
//!
//! Names: A = node 0 (the first active), B = node 1, C = node 2; X = client 0, Y = client 1.

#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

mod common;
use common::*;

/// Manual, three nodes, one address. C starts out removed (it joins later). A gives X the address
/// for 24 h (B acknowledges). A power cut: A's store comes back from an image taken before X's
/// grant without the typed action; B's store is lost. B is not settled, so A is not checked. C
/// joins (A adds it; it lacks X's row). B is removed (by its acknowledgement, or by a statement
/// when `statement`). A restarts; C is promoted and Y asks for an address.
pub fn s5b(mu: &Mutations, statement: bool) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    sc.at(
        min(1.0),
        Ev::Config {
            node: A,
            change: Change::Remove(C),
        },
    );
    // C is cut off from the start: it never receives a row, as a node that has not joined yet.
    sc.at(min(1.5), Ev::Partition(vec![vec![A, B], vec![C]]));
    sc.at(min(2.0), Ev::Backup(A, 1));
    sc.at(min(3.0), Ev::Want(X));
    sc.at(hrs(3.0), Ev::PowerCut);
    sc.at(hrs(3.0) + sec(1.0), Ev::StoreGone(B));
    sc.at(
        hrs(3.0) + sec(2.0),
        Ev::Restore {
            node: A,
            img: 1,
            typed: false,
        },
    );
    let t = hrs(3.0) + min(5.0);
    sc.at(t, Ev::Start(A))
        .at(t + sec(1.0), Ev::Start(B))
        .at(t + sec(2.0), Ev::Start(C));
    sc.at(t + min(9.0), Ev::Heal);
    sc.at(
        t + min(10.0),
        Ev::Config {
            node: A,
            change: Change::Add(C),
        },
    );
    if statement {
        sc.at(t + min(19.0), Ev::Crash(B));
        sc.at(
            t + min(20.0),
            Ev::RemoveByStatement {
                active: A,
                target: B,
            },
        );
    } else {
        sc.at(
            t + min(20.0),
            Ev::Config {
                node: A,
                change: Change::Remove(B),
            },
        );
    }
    sc.at(t + min(30.0), Ev::Crash(A));
    sc.at(t + min(30.0) + sec(1.0), Ev::Start(A));
    sc.at(t + min(31.0), Ev::PromoteOnline(C));
    sc.at(t + min(55.0), Ev::Want(Y));
    sc.run(t + min(75.0));
    sc
}

#[test]
fn dhcp_sim_seq_58_s5b_holds_by_default() {
    let sc = s5b(&Mutations::none(), false);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
}

#[test]
fn dhcp_sim_seq_58_s5b_removal_at_once_breaks() {
    let sc = s5b(&Mutations::of(Mutation::RemovedConfirmsAtOnce), false);
    sc.assert_violation("P1");
}

#[test]
fn dhcp_sim_seq_58_s5b_confirm_by_kept_by_the_active_only_breaks() {
    let sc = s5b(&Mutations::of(Mutation::ConfirmByActiveOnly), false);
    sc.assert_violation("P1");
}

#[test]
fn dhcp_sim_seq_58_s5b_statement_holds_by_default() {
    let sc = s5b(&Mutations::none(), true);
    eprintln!("{}", sc.w.report());
    sc.assert_p_holds();
}

#[test]
fn dhcp_sim_seq_58_s5b_statement_removal_at_once_breaks() {
    let sc = s5b(&Mutations::of(Mutation::RemovedConfirmsAtOnce), true);
    sc.assert_violation("P1");
}
