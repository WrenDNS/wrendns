// SPDX-License-Identifier: AGPL-3.0-or-later
//! More sequences of the table, in the same style as `mod.rs`.
#![allow(
    dead_code,
    unused_imports,
    unreachable_pub,
    clippy::pedantic,
    clippy::nursery,
    clippy::too_many_lines
)]

use super::*;

/// Sequence 9 (C1): an active loses its role (fenced by the new epoch at the heal) and must not
/// extend a grant nobody acknowledged. Z reaches only A.
pub fn s09(mu: &Mutations) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 3_000,
            promote_at: 400,
            y_at: min(16.0),
            crash_a: false,
            pause: None,
            heal_at: Some(20_000),
            edge: false,
            run: min(40.0),
        },
    )
}

/// A single node: X holds the address for 24 h.
pub fn single_x(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(1, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc
}

/// Sequence 17 (C16), single node: a store unreadable or created empty at a start. Wl.
pub fn s17_single(mu: &Mutations) -> Sc {
    let mut sc = single_x(mu);
    sc.at(hrs(3.0), Ev::Crash(A));
    sc.at(hrs(3.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(3.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(3.0) + min(20.0), Ev::Want(Y));
    sc.run(hrs(26.0));
    sc
}

/// Sequence 17 in a pair: the replica holds every row, the restarted node pulls them back.
pub fn s17_pair(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(3.0), Ev::Crash(A));
    sc.at(hrs(3.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(3.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(3.0) + min(20.0), Ev::Want(Y));
    sc.run(hrs(20.0));
    sc
}

/// Sequence 18 (C18), single node: a store restored from an old backup. With the typed action: Wl;
/// without it a single node cannot detect it (the note's own exception).
pub fn s18_single(mu: &Mutations, typed: bool) -> Sc {
    let mut sc = Sc::new(&base(1, false, false, mu));
    sc.at(60_000, Ev::Backup(A, 1));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(
        hrs(1.0) + 1_000,
        Ev::Restore {
            node: A,
            img: 1,
            typed,
        },
    );
    sc.at(hrs(1.0) + min(10.0), Ev::Start(A));
    sc.at(hrs(1.0) + min(20.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 20 (C32): a forged RELEASE (an identifier that does not hold the lease).
pub fn s20(mu: &Mutations) -> Sc {
    let mut sc = single_x(mu);
    sc.at(
        hrs(1.0),
        Ev::ForgedRelease {
            addr: 1,
            claimed: 77,
        },
    );
    sc.at(hrs(1.0) + min(1.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 36 (C21): a restart does not end a Wl in progress (single node, so there is no W).
pub fn s36(mu: &Mutations) -> Sc {
    let mut sc = single_x(mu);
    sc.at(hrs(3.0), Ev::Crash(A));
    sc.at(hrs(3.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(3.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(4.0), Ev::Crash(A));
    sc.at(hrs(4.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(4.0) + min(20.0), Ev::Want(Y));
    sc.run(hrs(20.0));
    sc
}

/// Sequence 46 (C17): a commit confirmed to the client and then lost at a power cut (single node).
pub fn s46(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(1, false, false, mu));
    let t = tk(A, hrs(1.0)) + 2_000;
    sc.at(t, Ev::Want(X));
    sc.at(t + 500, Ev::PowerCut);
    sc.at(t + min(1.0), Ev::Start(A));
    sc.at(t + min(3.0), Ev::Want(Y));
    sc.run(t + min(30.0));
    sc
}

/// Sequence 52 (C22): a replica that never was active restarts; a DNS-only member is down.
pub fn s52(mu: &Mutations) -> Sc {
    let mut cfg = base(2, false, false, mu);
    cfg.dns_only = vec![2];
    let mut sc = Sc::new(&cfg);
    sc.at(hrs(1.0), Ev::Crash(B));
    sc.at(hrs(1.0) + 5_000, Ev::Start(B));
    sc.at(hrs(1.0) + min(5.0), Ev::Crash(A));
    sc.at(hrs(1.0) + min(6.0), Ev::PromoteOnline(B));
    sc.at(hrs(1.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 51 (C25): the primary dies, the survivor restarts (an offline promotion) and renews
/// every client that rebinds although the store is not checked.
pub fn s51(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0), Ev::Crash(B));
    sc.at(hrs(1.0) + 1_000, Ev::PromoteOffline(B));
    sc.at(hrs(1.0) + 10_000, Ev::Start(B));
    sc.at(hrs(2.0), Ev::Want(Y));
    sc.run(hrs(26.0));
    sc
}

/// Sequence 45 (C16): the record lost with the lease store: a node with no record answers nothing.
pub fn s45(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 1_000, Ev::RecordLost(A));
    sc.at(hrs(1.0) + 2_000, Ev::StoreGone(A));
    sc.at(hrs(1.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(1.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 35 (C6): a node that acknowledged its removal is promoted after the active dies: a node
/// its record does not name writes no version.
pub fn s35(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    sc.at(
        min(10.0),
        Ev::Config {
            node: A,
            change: Change::Remove(C),
        },
    );
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 10_000, Ev::PromoteOnline(C));
    sc.at(hrs(1.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 43 (C9): a loosening version, then a tightening one, during a partition; each is
/// classified against the last version that took effect and takes effect in order.
pub fn s43(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    let s = tk(A, hrs(1.0));
    sc.at(s + 300, Ev::Partition(vec![vec![A, B], vec![C]]));
    sc.at(
        s + 20_000,
        Ev::Config {
            node: A,
            change: Change::Remove(C),
        },
    );
    sc.at(
        s + 25_000,
        Ev::Config {
            node: A,
            change: Change::Mclt(5 * MIN),
        },
    );
    sc.at(s + min(2.0), Ev::Want(Y));
    sc.run(s + min(30.0));
    sc
}

/// Sequence 34 (C3): an election winner drops the dead active and gets the right (liveness).
pub fn s34(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, true, true, mu));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + min(1.0), Ev::Want(Y));
    sc.run(hrs(1.0) + min(30.0));
    sc
}

/// Sequence 49 (C28): a node with a lost store reconnects again and again.
pub fn s49(mu: &Mutations) -> (Sc, i64) {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(1.0) + min(1.0), Ev::Start(A));
    let t = hrs(1.0) + min(3.0);
    for k in 0..30 {
        sc.at(
            t + k * 20_000,
            Ev::Link {
                from: B,
                to: A,
                up: false,
            },
        );
        sc.at(
            t + k * 20_000 + 10_000,
            Ev::Link {
                from: B,
                to: A,
                up: true,
            },
        );
    }
    sc.run(t + min(12.0));
    (sc, t)
}

/// Sequence 50 (C20): a row written by A, stored by C and pulled by B: four clocks.
pub fn s50(mu: &Mutations) -> Sc {
    let mut cfg = base(3, false, false, mu);
    cfg.node_ppm = vec![3000, -3000, 1500];
    cfg.client_ppm = vec![-3000, 0, 0, 0];
    let mut sc = Sc::new(&cfg);
    let s = tk(A, 100_000);
    sc.at(
        s + 300,
        Ev::Link {
            from: A,
            to: B,
            up: false,
        },
    );
    sc.at(
        s + 300,
        Ev::Link {
            from: B,
            to: A,
            up: false,
        },
    );
    sc.at(s + 10_000, Ev::Want(X));
    sc.run(s + min(5.0));
    sc
}

/// Sequence 30 (C18): a restored store found only at the start: the comparison runs on every
/// connection. A restarts from an old image while B is away; when B returns the comparison finds the
/// store older.
pub fn s30(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(60_000, Ev::Backup(A, 1));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0), Ev::Crash(B));
    sc.at(
        hrs(1.0) + 1_000,
        Ev::Restore {
            node: A,
            img: 1,
            typed: false,
        },
    );
    sc.at(hrs(1.0) + min(10.0), Ev::Start(A));
    sc.at(hrs(2.0), Ev::Start(B));
    sc.at(hrs(2.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(4.0));
    sc
}

/// Sequence 19 (C6): a primary restarts empty and recovers from a peer that missed updates.
pub fn s19(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    sc.at(60_000, Ev::Partition(vec![vec![A, B], vec![C]]));
    sc.at(120_000, Ev::Want(X));
    sc.at(min(30.0), Ev::Heal);
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 1_000, Ev::StoreGone(A));
    sc.at(hrs(1.0) + min(1.0), Ev::Start(A));
    sc.at(hrs(1.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 42 (C22): an acknowledgement from a previous process, or a slow path, only shortens
/// contact.
pub fn s42(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(
        hrs(1.0) - 60_000,
        Ev::SlowLink {
            from: B,
            to: A,
            extra: 14_000,
        },
    );
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 2_000, Ev::Start(A));
    sc.at(hrs(1.0) + min(30.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 44 (C21): restarts with new boot clocks and clock rates at the limits of A2.
pub fn s44(mu: &Mutations) -> Sc {
    let mut cfg = base(2, false, false, mu);
    cfg.node_ppm = vec![3000, -3000];
    cfg.client_ppm = vec![3000, -3000, 0, 0];
    let mut sc = Sc::new(&cfg);
    sc.at(120_000, Ev::Want(X));
    for k in 1..4 {
        sc.at(hrs(k as f64), Ev::Crash(A));
        sc.at(hrs(k as f64) + 5_000, Ev::Start(A));
    }
    sc.at(hrs(5.0), Ev::Want(Y));
    sc.run(hrs(30.0));
    sc
}

/// Sequence 15 (C19): clocks at any offset, stepped or wrong at boot: no decision reads a wall
/// clock. The model has none; every start of a process gets a new, unrelated boot clock offset, and
/// the two nodes run at the two limits of A2, through a power cut.
pub fn s15(mu: &Mutations) -> Sc {
    let mut cfg = base(2, true, true, mu);
    cfg.node_ppm = vec![3000, -3000];
    let mut sc = Sc::new(&cfg);
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(2.0), Ev::PowerCut);
    sc.at(hrs(2.0) + min(5.0), Ev::Start(WITNESS));
    sc.at(hrs(2.0) + min(5.0), Ev::Start(A));
    sc.at(hrs(2.0) + min(5.0) + 1_000, Ev::Start(B));
    sc.at(hrs(3.0), Ev::Want(Y));
    sc.run(hrs(30.0));
    sc
}

/// Sequence 27 (C13): MCLT and lease time changed during a rollout, then a takeover.
pub fn s27(mu: &Mutations) -> (Sc, i64) {
    let mut sc = Sc::new(&base(2, false, false, mu));
    let s = tk(A, hrs(1.0));
    sc.at(
        s - 60_000,
        Ev::Config {
            node: A,
            change: Change::Mclt(5 * MIN),
        },
    );
    sc.at(
        s - 50_000,
        Ev::Config {
            node: A,
            change: Change::Lease(12 * HOUR),
        },
    );
    sc.at(s + 300, Ev::Partition(vec![vec![A], vec![B]]));
    sc.at(s + 2_000, Ev::ClientReach(Z, vec![A]));
    sc.at(s + 3_000, Ev::Want(Z));
    sc.at(s + 5_000, Ev::Crash(A));
    sc.at(s + 10_000, Ev::PromoteOnline(B));
    sc.at(s + min(10.0), Ev::Want(Y));
    sc.run(s + min(60.0));
    (sc, s)
}

/// Sequence 37 (C13): MCLT lowered during W, then a restart.
pub fn s37(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 10_000, Ev::PromoteOnline(B));
    sc.at(
        hrs(1.0) + 60_000,
        Ev::Config {
            node: B,
            change: Change::Mclt(5 * MIN),
        },
    );
    sc.at(hrs(1.0) + 120_000, Ev::Crash(B));
    sc.at(hrs(1.0) + 130_000, Ev::Start(B));
    sc.at(hrs(1.0) + min(14.0), Ev::Want(Y));
    sc.run(hrs(2.0));
    sc
}

/// Sequence 26 (C12): failover switched to automatic on one side of a partition, a promotion on the
/// other.
pub fn s26(mu: &Mutations) -> (Sc, i64) {
    let mut sc = Sc::new(&base(2, true, false, mu));
    let s = tk(A, hrs(1.0));
    sc.at(s - 1000, Ev::ClientReach(Y, vec![A]));
    sc.at(s - 1000, Ev::ClientReach(Z, vec![B]));
    sc.at(s + 300, Ev::Partition(vec![vec![A], vec![B, WITNESS]]));
    sc.at(
        s + 10_000,
        Ev::SetElection {
            auto: true,
            voters: 1,
        },
    );
    sc.at(
        s + 10_000,
        Ev::Config {
            node: A,
            change: Change::Mode(true, 1),
        },
    );
    sc.at(s + 20_000, Ev::PromoteOnline(B));
    sc.at(s + 30_000, Ev::Want(Y));
    sc.at(s + min(20.0), Ev::Want(Z));
    sc.run(s + min(50.0));
    (sc, s)
}
