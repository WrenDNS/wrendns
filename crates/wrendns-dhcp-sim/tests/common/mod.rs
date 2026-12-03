// SPDX-License-Identifier: AGPL-3.0-or-later
//! The schedules of the note's sequence table (section 4.5), shared by `sequences.rs` (the rules
//! hold: P is not violated) and `mutations.rs` (the same schedule with the named rule broken: the
//! simulator must find the violation). Names: A = node 0 (the first active), B = node 1, C = node 2;
//! X = client 0, Y = client 1, Z = client 2; the pool is one address unless a schedule says more.
#![allow(
    dead_code,
    unused_imports,
    unreachable_pub,
    clippy::pedantic,
    clippy::nursery,
    clippy::too_many_lines
)]

pub use wrendns_dhcp_sim::model::{Change, HOUR, MIN, Mutation, Mutations, Params, SEC};
pub use wrendns_dhcp_sim::script::{Sc, hrs, min, sec};
pub use wrendns_dhcp_sim::world::{Ev, WITNESS, WorldCfg};

pub const A: u8 = 0;
pub const B: u8 = 1;
pub const C: u8 = 2;
pub const X: u8 = 0;
pub const Y: u8 = 1;
pub const Z: u8 = 2;

/// A world of `nodes` nodes with one address in the pool and four clients.
pub fn base(nodes: usize, witness: bool, auto: bool, mu: &Mutations) -> WorldCfg {
    WorldCfg {
        nodes,
        witness,
        auto,
        clients: 4,
        prm: Params {
            npool: 1,
            ..Params::default()
        },
        mu: mu.clone(),
        ..WorldCfg::default()
    }
}

/// The first tick of node `id` at or after `near` (the node sends its keep-alive then).
pub fn tk(id: u8, near: i64) -> i64 {
    let base = 5000 * (1 + i64::from(id)) / 3;
    let k = (near - base + 4999) / 5000;
    base + k * 5000
}

/// Whether client `c` was granted an address by node `by` (None: any node) at or after `after`.
pub fn served(sc: &Sc, c: u8, by: Option<u8>, after: i64) -> bool {
    sc.w.holds
        .iter()
        .any(|h| h.client == c && h.from >= after && by.is_none_or(|n| h.by == n))
}

/// Any grant by node `n` at or after `after`.
pub fn any_by(sc: &Sc, n: u8, after: i64) -> bool {
    sc.w.holds.iter().any(|h| h.by == n && h.from >= after)
}

// ---------------------------------------------------------------------------------------------
// The unreplicated first grant of an active that is then cut off or dies (sequences 2, 3, 4, 5, 11,
// 28, 47): the active's last keep-alive was acknowledged at `s`; the partition follows at once, so
// the active keeps contact for up to I and gives a first grant that the other node never hears of.

pub struct U {
    pub z_at: i64,
    pub promote_at: i64,
    pub y_at: i64,
    pub crash_a: bool,
    pub pause: Option<i64>,
    pub heal_at: Option<i64>,
    /// Clocks at the limits of A2: A slow (-3000 ppm), B fast (+3000), client Z slow (-3000).
    pub edge: bool,
    pub run: i64,
}

/// Manual pair; the schedule above; B is promoted online.
pub fn unrep_pair(mu: &Mutations, u: &U) -> (Sc, i64) {
    let mut cfg = base(2, false, false, mu);
    if u.edge {
        cfg.node_ppm = vec![-3000, 3000, 0];
        cfg.client_ppm = vec![0, 0, -3000, 0];
    }
    let mut sc = Sc::new(&cfg);
    let s = tk(A, hrs(1.0));
    sc.at(s + 300, Ev::Partition(vec![vec![A], vec![B]]));
    sc.at(s + u.z_at - 1000, Ev::ClientReach(Z, vec![A]));
    if let Some(p) = u.pause {
        sc.at(s + u.z_at - 500, Ev::PauseReply { node: A, ms: p });
    }
    sc.at(s + u.z_at, Ev::Want(Z));
    if u.crash_a {
        sc.at(s + 5000, Ev::Crash(A));
    }
    sc.at(s + u.promote_at, Ev::PromoteOnline(B));
    if let Some(h) = u.heal_at {
        sc.at(s + h, Ev::Heal);
    }
    sc.at(s + u.y_at, Ev::Want(Y));
    sc.run(s + u.run);
    (sc, s)
}

/// Sequence 2 (C2): a lease given and not acknowledged, then the active dies.
pub fn s02(mu: &Mutations) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 3_000,
            promote_at: 10_000,
            y_at: 60_000,
            crash_a: true,
            pause: None,
            heal_at: None,
            edge: false,
            run: min(25.0),
        },
    )
}

/// Sequence 3 (C2): the old active grants for up to I after the new one last heard it.
pub fn s03(mu: &Mutations) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 14_500,
            promote_at: 400,
            y_at: 912_500,
            crash_a: false,
            pause: None,
            heal_at: None,
            edge: false,
            run: min(30.0),
        },
    )
}

/// Sequence 5 (C30): a paused process sends an old decision. `pause` is the delay before the reply
/// leaves the host; A1 allows 1 s.
pub fn s05(mu: &Mutations, pause: i64, y_at: i64) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 14_500,
            promote_at: 400,
            y_at,
            crash_a: false,
            pause: Some(pause),
            heal_at: None,
            edge: false,
            run: min(30.0),
        },
    )
}

/// Sequence 11 (C1): the old active creeps by "MCLT from now" after a promotion.
pub fn s11(mu: &Mutations) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 3_000,
            promote_at: 400,
            y_at: min(16.0),
            crash_a: false,
            pause: None,
            heal_at: None,
            edge: false,
            run: min(40.0),
        },
    )
}

/// Sequence 47 (C5): a partition heals while the new active waits; it learns of the other writer.
pub fn s47(mu: &Mutations) -> (Sc, i64) {
    unrep_pair(
        mu,
        &U {
            z_at: 3_000,
            promote_at: 400,
            y_at: min(16.0),
            crash_a: false,
            pause: None,
            heal_at: Some(min(5.0)),
            edge: false,
            run: min(45.0),
        },
    )
}

/// Automatic pair with a witness; A is cut off from B and the witness.
pub fn unrep_auto(mu: &Mutations, z_at: i64, y_at: i64, run: i64) -> (Sc, i64) {
    unrep_auto_edge(mu, z_at, y_at, run, false)
}

/// The same with the clocks at the limits of A2 when `edge`: A slow, the others fast, Z slow.
pub fn unrep_auto_edge(mu: &Mutations, z_at: i64, y_at: i64, run: i64, edge: bool) -> (Sc, i64) {
    let mut cfg = base(2, true, true, mu);
    if edge {
        cfg.node_ppm = vec![-3000, 3000, 0];
        cfg.client_ppm = vec![0, 0, -3000, 0];
    }
    let mut sc = Sc::new(&cfg);
    let s = tk(A, hrs(1.0));
    sc.at(s + 300, Ev::Partition(vec![vec![A], vec![B, WITNESS]]));
    sc.at(s + 300, Ev::ClientReach(Z, vec![A]));
    sc.at(s + z_at, Ev::Want(Z));
    sc.at(s + y_at, Ev::Want(Y));
    sc.run(s + run);
    (sc, s)
}

/// Sequence 4 (C3): the old primary runs on with a witness, then loses its lease.
pub fn s04(mu: &Mutations) -> (Sc, i64) {
    unrep_auto(mu, 3_000, 60_000, min(30.0))
}

/// Sequence 28 (C29): a stale `may_publish()` flag while the cluster runtime stalls: the lease end is
/// what the DHCP thread reads.
pub fn s28(mu: &Mutations) -> (Sc, i64) {
    unrep_auto(mu, min(5.0), min(16.0), min(40.0))
}

/// Sequence 6 (C2): two failovers; each activation starts its own W. Three nodes, manual.
pub fn s06(mu: &Mutations) -> (Sc, i64) {
    let mut sc = Sc::new(&base(3, false, false, mu));
    let t1 = tk(B, hrs(1.0));
    sc.at(t1 - 1000, Ev::Crash(A));
    sc.at(t1, Ev::PromoteOnline(B));
    let sb = tk(B, t1 + min(20.0));
    sc.at(
        sb + 300,
        Ev::Link {
            from: B,
            to: C,
            up: false,
        },
    );
    sc.at(sb + 2_000, Ev::ClientReach(Z, vec![B]));
    sc.at(sb + 3_000, Ev::Want(Z));
    sc.at(sb + 5_000, Ev::Crash(B));
    sc.at(sb + 10_000, Ev::PromoteOnline(C));
    sc.at(sb + 60_000, Ev::Want(Y));
    sc.run(sb + min(40.0));
    (sc, sb)
}

/// Sequence 10 (C2): a promotion after a renewal the replica never received. Rule 5 counts every P:
/// the address waits until 36 h 15 min after the last renewal, not 24 h 15 min.
pub fn s10(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(43_769_000, Ev::Partition(vec![vec![A], vec![B]]));
    sc.at(43_780_000, Ev::Crash(A));
    sc.at(43_790_000, Ev::PromoteOnline(B));
    sc.at(87_000_000, Ev::Want(Y));
    sc.run(135_000_000);
    sc
}

/// Sequence 16 (C20): a slow client clock, and an address freed at E with no margin.
pub fn s16(mu: &Mutations) -> Sc {
    let mut cfg = base(2, false, false, mu);
    cfg.client_ppm = vec![-3000, 0, 0, 0];
    let mut sc = Sc::new(&cfg);
    sc.at(120_000, Ev::Want(X));
    sc.at(121_000, Ev::ClientReach(X, vec![]));
    sc.at(1_021_500, Ev::Want(Y));
    sc.run(144_000_000);
    sc
}

/// Sequence 1 and 14 (C31): both nodes hear both clients at once; X reaches A, Y reaches B.
pub fn s01(mu: &Mutations) -> Sc {
    let mut cfg = base(2, false, false, mu);
    cfg.net_extra_ms = 2_000;
    let mut sc = Sc::new(&cfg);
    sc.at(60_000, Ev::ClientReach(X, vec![A]));
    sc.at(60_000, Ev::ClientReach(Y, vec![B]));
    sc.at(120_000, Ev::Want(X));
    sc.at(120_000, Ev::Want(Y));
    sc.run(min(30.0));
    sc
}

/// Sequence 12 (C4): each side of a partition drops the other. Three nodes, manual.
pub fn s12(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    let s0 = hrs(1.0);
    sc.at(s0 - 1000, Ev::ClientReach(Y, vec![B]));
    sc.at(s0 - 1000, Ev::ClientReach(Z, vec![C]));
    sc.at(s0, Ev::Partition(vec![vec![A, C], vec![B]]));
    sc.at(s0 + 10_000, Ev::PromoteOnline(B));
    sc.at(s0 + 70_000, Ev::PromoteOnline(C));
    sc.at(s0 + min(25.0), Ev::Want(Y));
    sc.at(s0 + min(25.0), Ev::Want(Z));
    sc.run(s0 + min(60.0));
    sc
}

/// Sequence 29 and 41 (C7): two primaries at one epoch. Three nodes, manual; A dies.
pub fn s29(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(3, false, false, mu));
    let t0 = hrs(1.0);
    sc.at(t0 - 1000, Ev::ClientReach(Y, vec![B]));
    sc.at(t0 - 1000, Ev::ClientReach(Z, vec![C]));
    sc.at(t0, Ev::Crash(A));
    sc.at(t0 + 10_000, Ev::PromoteOnline(B));
    sc.at(t0 + 10_000, Ev::PromoteOnline(C));
    sc.at(t0 + min(30.0), Ev::Want(Y));
    sc.at(t0 + min(30.0), Ev::Want(Z));
    sc.run(t0 + min(60.0));
    sc
}

/// Sequence 24 (C35): a pool taken over from another server whose client holds a lease; the
/// guarded switch-on of a new record waits Wl.
pub fn s24(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(
        60_000,
        Ev::ForeignLease {
            client: 9,
            addr: 1,
            dur: hrs(24.0),
        },
    );
    sc.at(
        61_000,
        Ev::NewRecord {
            node: A,
            set: vec![B],
            removed: vec![],
        },
    );
    sc.at(62_000, Ev::Want(Y));
    sc.run(hrs(27.0));
    sc
}

/// Sequence 25 (C9): a configuration edit removes a node; the set changes only by a version the
/// removed node acknowledged.
pub fn s25(mu: &Mutations) -> (Sc, i64) {
    let mut sc = Sc::new(&base(2, false, false, mu));
    let s = tk(A, hrs(1.0));
    sc.at(s - 1000, Ev::ClientReach(Y, vec![A]));
    sc.at(s - 1000, Ev::ClientReach(Z, vec![B]));
    sc.at(s + 300, Ev::Partition(vec![vec![A], vec![B]]));
    sc.at(s + 1_000, Ev::PromoteOnline(B));
    sc.at(
        s + 30_000,
        Ev::Config {
            node: A,
            change: Change::Remove(B),
        },
    );
    sc.at(s + 60_000, Ev::Want(Y));
    sc.at(s + min(20.0), Ev::Want(Z));
    sc.run(s + min(40.0));
    (sc, s)
}

/// Sequence 33 (C6): a successor with an empty set gives full leases, adds the old active back, and
/// dies before that node's pull ends; the old active is promoted.
pub fn s33(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 10_000, Ev::PromoteOnline(B));
    sc.at(hrs(1.0) + min(20.0), Ev::Want(Y));
    sc.at(hrs(2.0) - 1000, Ev::BlockPulls(true));
    sc.at(hrs(2.0), Ev::Start(A));
    sc.at(hrs(2.0) + min(1.0), Ev::Crash(B));
    sc.at(hrs(2.0) + min(2.0), Ev::PromoteOnline(A));
    sc.at(hrs(2.0) + min(30.0), Ev::Want(Z));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 39 (C18): a store restored from an image whose only peer is away; a promotion then
/// empties the set. Every member must confirm; a promotion never sets checked.
pub fn s39(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(60_000, Ev::Backup(B, 1));
    sc.at(120_000, Ev::Want(X));
    sc.at(hrs(1.0), Ev::Crash(A));
    sc.at(hrs(1.0) + 1_000, Ev::Crash(B));
    sc.at(
        hrs(1.0) + 2_000,
        Ev::Restore {
            node: B,
            img: 1,
            typed: false,
        },
    );
    sc.at(hrs(1.0) + min(10.0), Ev::Start(B));
    sc.at(hrs(1.0) + min(12.0), Ev::PromoteOnline(B));
    sc.at(hrs(2.0), Ev::Want(Y));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 48 (C27): a manual pair, L = 24 h. A renews X; B's card dies and a partition starts; B
/// restarts empty, is promoted and waits Wl; A has no contact and moves no end later.
pub fn s48(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(120_000, Ev::Want(X));
    sc.at(601_000, Ev::ClientReach(X, vec![A]));
    sc.at(600_000, Ev::Partition(vec![vec![A], vec![B]]));
    sc.at(600_000, Ev::Crash(B));
    sc.at(600_000, Ev::StoreGone(B));
    sc.at(1_200_000, Ev::Start(B));
    sc.at(1_260_000, Ev::PromoteOnline(B));
    sc.at(88_700_000, Ev::Want(Y));
    sc.run(92_000_000);
    sc
}

/// Sequence 13 (C34): a removal by statement of a node that is in fact running (a false statement):
/// the design rests on the operator (A6), so the simulator DOES find the duplicate. A true
/// statement (the node is off) is safe.
pub fn s13(mu: &Mutations, true_statement: bool) -> Sc {
    let mut cfg = base(2, false, false, mu);
    cfg.prm.npool = 2;
    let mut sc = Sc::new(&cfg);
    sc.at(60_000, Ev::ClientReach(Y, vec![B]));
    sc.at(60_000, Ev::ClientReach(Z, vec![A]));
    sc.at(min(2.0), Ev::Want(X));
    let t = hrs(1.0);
    sc.at(t, Ev::Partition(vec![vec![A], vec![B]]));
    if true_statement {
        sc.at(t, Ev::Crash(B));
    } else {
        sc.at(t + 1_000, Ev::PromoteOnline(B));
    }
    sc.at(
        t + 10_000,
        Ev::RemoveByStatement {
            active: A,
            target: B,
        },
    );
    if !true_statement {
        sc.at(t + min(20.0), Ev::Want(Y));
    }
    sc.at(hrs(26.0), Ev::Want(Z));
    sc.run(hrs(28.0));
    sc
}

/// Sequence 54 (C36): a pair with a witness (A = node 0 active, B = node 1). A is cut off; B is
/// elected, drops A (its set is empty), gives Y an address, extends it to 24 h and dies. The cut
/// heals; A is elected again at an epoch above its record's epoch + 1 and has never heard of B's
/// rows. Rule 6: A is not checked (B is gone) and waits Wl, so Z waits.
pub fn s54(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, true, true, mu));
    sc.at(min(2.0), Ev::Partition(vec![vec![A], vec![B, WITNESS]]));
    sc.at(min(25.0), Ev::Want(Y));
    sc.at(min(40.0), Ev::Crash(B));
    sc.at(min(41.0), Ev::Heal);
    sc.at(min(65.0), Ev::Want(Z));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 55 (C36): three nodes (A, B, C), automatic. A is cut off; B is elected with C and drops
/// A; Y gets an address that B extends to 24 h with C's acknowledgement; B dies. After the heal C
/// votes for A and dies before its heads reach A. A is elected at an epoch above its record's epoch
/// + 1, and waits only W without the re-check; with it A is not checked and waits Wl.
pub fn s55(mu: &Mutations, c_dies_at: i64) -> Sc {
    let mut sc = Sc::new(&base(3, false, true, mu));
    sc.at(min(2.0), Ev::Partition(vec![vec![A], vec![B, C]]));
    sc.at(min(25.0), Ev::Want(Y));
    sc.at(min(40.0), Ev::Crash(B));
    // The heal falls between two keep-alives of C (every 5 s from 5/3 s on a 5 s grid).
    let heal = min(41.0) + 200;
    sc.at(heal, Ev::Heal);
    sc.at(heal + c_dies_at, Ev::Crash(C));
    sc.at(min(65.0), Ev::Want(Z));
    sc.run(hrs(3.0));
    sc
}

/// Sequence 56 (C37, finding RECLOSS), a manual pair: A is active and gives X an address for 24 h; B
/// is promoted and A becomes its replica. A loses its store and its record file; B's store becomes
/// unreadable and B restarts with an empty one (B runs Wl, "store lost"). A restarts with no record
/// and takes B's. B dies for good; A is promoted offline and waits W. Rule 6 (a store created empty
/// at any start but the first is lost): A runs Wl, so Y waits.
pub fn s56(mu: &Mutations) -> Sc {
    let mut sc = Sc::new(&base(2, false, false, mu));
    sc.at(min(2.0), Ev::Want(X));
    sc.at(hrs(1.0), Ev::PromoteOnline(B));
    sc.at(hrs(2.0), Ev::Crash(A));
    sc.at(hrs(2.0) + 500, Ev::StoreGone(A));
    sc.at(hrs(2.0) + 600, Ev::RecordLost(A));
    sc.at(hrs(2.0) + min(10.0), Ev::StoreBroken(B));
    sc.at(hrs(2.0) + min(10.0) + 14_000, Ev::Crash(B));
    sc.at(hrs(2.0) + min(20.0), Ev::Start(A));
    sc.at(hrs(2.0) + min(35.0), Ev::Start(B));
    sc.at(hrs(5.0), Ev::Crash(A));
    sc.at(hrs(5.0) + 500, Ev::PromoteOffline(A));
    sc.at(hrs(5.0) + min(10.0), Ev::Start(A));
    sc.at(hrs(6.0), Ev::Want(Y));
    sc.run(hrs(8.0));
    sc
}

mod more;
pub use more::*;
