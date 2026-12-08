// SPDX-License-Identifier: AGPL-3.0-or-later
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

// ---------------------------------------------------------------------------------------------
// The check of round 3 (finding 1): a single node RAISES its lease time and its whole disk, the
// configuration file included, is lost; it is rebuilt from a configuration backup taken before
// the raise.

/// A single node with the lease time 1 h. A backup of the configuration is taken at 10 min (it
/// holds L = 1 h and no previous value). At 1 h the lease time is raised to 24 h; X gets an address
/// and, a renewal later, a 24 h lease. At 3 h the process dies and the disk goes: `how` says how.
/// The node starts again, the operator switches on a new record, and after its Wl Y asks.
#[derive(Clone, Copy, PartialEq)]
enum How {
    /// The whole disk lost, the configuration restored from the backup taken before the raise.
    OldBackup,
    /// The whole disk lost, the configuration restored from a backup taken after the raise.
    NewBackup,
    /// Only the store and the record file lost (the configuration file survives).
    StoreAndRecordOnly,
}

fn raise_then_disk_lost(how: How, mu: &Mutations) -> Sc {
    let mut cfg = base(1, false, false, mu);
    cfg.prm.lease = HOUR;
    let mut sc = Sc::new(&cfg);
    sc.at(min(10.0), Ev::ConfigBackup(A, 1));
    sc.at(
        hrs(1.0),
        Ev::Config {
            node: A,
            change: Change::Lease(24 * HOUR),
        },
    );
    sc.at(hrs(1.0) + min(1.0), Ev::Want(X));
    sc.at(hrs(2.0), Ev::ConfigBackup(A, 2));
    sc.at(hrs(3.0), Ev::Crash(A));
    match how {
        How::StoreAndRecordOnly => {
            sc.at(hrs(3.0) + sec(1.0), Ev::StoreGone(A));
            sc.at(hrs(3.0) + sec(2.0), Ev::RecordLost(A));
        }
        _ => {
            sc.at(hrs(3.0) + sec(1.0), Ev::DiskLost(A));
            let img = if how == How::OldBackup { 1 } else { 2 };
            sc.at(hrs(3.0) + sec(2.0), Ev::ConfigRestore { node: A, img });
        }
    }
    sc.at(hrs(3.0) + min(5.0), Ev::Start(A));
    sc.at(
        hrs(3.0) + min(6.0),
        Ev::NewRecord {
            node: A,
            set: vec![],
            removed: vec![],
        },
    );
    // Wl is 1 h 1 min for L = 1 h (24 h 15 min for 24 h)
    sc.at(hrs(3.0) + min(6.0) + hrs(1.0) + min(10.0), Ev::Want(Y));
    sc.run(hrs(6.0));
    sc
}

/// The configuration restored from a backup older than the raise holds L = 1 h and no previous
/// value, so Wl is 1 h 1 min while X holds a 24 h lease: a duplicate that the note lists (rows C13
/// and C14, A6: a configuration restored from a backup older than the last raise of a lease time, on
/// a node with no other member). The model must show it, not hide it.
#[test]
fn dhcp_sim_round3_old_configuration_backup_after_a_raise_gives_a_duplicate() {
    let sc = raise_then_disk_lost(How::OldBackup, &none());
    assert!(served(&sc, X, Some(A), 0), "X was served");
    sc.assert_violation("P1");
}

#[test]
fn dhcp_sim_round3_a_newer_configuration_backup_or_a_kept_configuration_holds() {
    for how in [How::NewBackup, How::StoreAndRecordOnly] {
        let sc = raise_then_disk_lost(how, &none());
        assert!(served(&sc, X, Some(A), 0), "X was served");
        sc.assert_p_holds();
        assert!(!served(&sc, Y, None, 0), "Y waits for the 24 h Wl");
    }
}

// ---------------------------------------------------------------------------------------------
// Finding 4: the previous value stays until an active clears it.

/// A manual pair; B is down when the lease time is lowered from 24 h to 1 h at 1 h and until after
/// A has cleared the previous value (A's window ends 24 h 4 min after the lowering). B starts at
/// 30 h with its old record, adopts the lowered version and must not keep a previous value for
/// ever: the configuration log that brings the lowering brings the clearing too.
#[test]
fn dhcp_sim_round3_a_node_that_was_down_gets_the_clearing_with_the_lowering() {
    let mut sc = Sc::new(&base(2, false, false, &none()));
    sc.at(hrs(0.5), Ev::Crash(B));
    sc.at(
        hrs(1.0),
        Ev::Config {
            node: A,
            change: Change::Lease(HOUR),
        },
    );
    sc.at(hrs(30.0), Ev::Start(B));
    sc.run(hrs(31.0));
    let a = sc.w.disk(A);
    assert_eq!(a.prev_lease, None, "A cleared its own previous lease time");
    let b = sc.w.disk(B);
    assert_eq!(b.record.as_ref().map(|r| r.lease), Some(HOUR));
    assert_eq!(
        b.prev_lease,
        None,
        "B kept the previous lease time that the log had cleared:\n{}",
        sc.w.report()
    );
}

/// Finding 4: an active with no window of the previous value (its record file was lost) starts one
/// at its activation, not at its first tick: right after the new record is switched on the window
/// ends the previous value x (1 + rho) after the record's own stamp.
#[test]
fn dhcp_sim_round3_a_window_with_no_record_starts_at_the_activation() {
    let mut sc = Sc::new(&base(1, false, false, &none()));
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
    let nr = hrs(1.0) + min(6.0);
    sc.at(
        nr,
        Ev::NewRecord {
            node: A,
            set: vec![],
            removed: vec![],
        },
    );
    // stop 1 ms after the new record, before any tick
    sc.run(nr + 1);
    let d = sc.w.disk(A);
    let win = d
        .l_hist
        .iter()
        .find(|(v, _)| *v == 24 * HOUR)
        .copied()
        .expect("a window of the previous lease time");
    assert_eq!(
        win.1 - d.rec_mark,
        ((24 * HOUR) as f64 * 1.01) as i64,
        "the window must start at the activation (the new record)"
    );
}

// ---------------------------------------------------------------------------------------------
// Finding 2: the heads in a version are the writer's, and a node that adopts it keeps them.

/// A manual pair. A writes a version (a changed MCLT) after it gave X an address; B adopts it. B's
/// copy carries A's heads (which hold A's *G* at the row's *n*), not B's own: that is what shows a
/// node a lost store after it adopted a record that another node wrote (rule 2).
#[test]
fn dhcp_sim_round3_an_adopted_version_keeps_the_writers_heads() {
    let mut sc = Sc::new(&base(2, false, false, &none()));
    sc.at(min(2.0), Ev::Want(X));
    sc.at(
        hrs(1.0),
        Ev::Config {
            node: A,
            change: Change::Mclt(10 * MIN),
        },
    );
    sc.run(hrs(1.0) + min(5.0));
    let a = sc.w.disk(A).record.clone().expect("A's record");
    let b = sc.w.disk(B).record.clone().expect("B's record");
    assert_eq!((a.e, a.v), (b.e, b.v), "B adopted A's version");
    assert_eq!(a.writer, A);
    let a_g = sc.w.disk(A).store.cur_g;
    assert!(
        a.heads.get(&a_g).copied().unwrap_or(0) > 0,
        "A's heads hold its own G with the rows"
    );
    assert_eq!(a.heads, b.heads, "B keeps the heads of the writer");
}
