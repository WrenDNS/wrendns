//! Seeded random schedules inside the assumptions A1 to A6. The count comes from the environment
//! variable `DHCP_SIM_SCHEDULES` (default 10,000 in a release build, 300 in a debug build), the
//! first seed from `DHCP_SIM_SEED` (default 1), the threads from `DHCP_SIM_THREADS` (default 6) and
//! `DHCP_SIM_MUT` may switch on mutations for the whole run (names of `Mutation`, comma separated; for
//! example `UnsettledConfirms`, to see the old H1 break again).
//!
//! A schedule that violates a property is shrunk (whole groups of events are dropped while the same
//! violation remains) and printed as a minimal trace. Every distinct violation is classified from
//! the shrunk schedule and the run itself:
//!
//! - `KNOWN-C18`: an untyped restore on a single node, or on the one node left after every other was
//!   removed (the note's row C18, not covered);
//! - `KNOWN-C18-REMOVED`: the same after every other node was removed (by a statement or an
//!   acknowledged removal; the removed node may have lost its store, see FINDINGS.md, F5);
//! - `KNOWN-C14`: a lowered lease time, then the record file (with Lhw) lost on the node that gave the
//!   second grant (row C14, not covered);
//! - `KNOWN-C18-ALL`: every serving node was restored without the typed action (the note: a cluster
//!   cannot detect every node restored to one consistent point);
//! - `H1` and `H1-OLDWL`: the H1 shape still violates (it must not: rule 6 only counts a settled
//!   member; a remaining one is a new break and the test fails);
//! - `UNCLASSIFIED`: anything else (a remaining or new break of the rules, a model bug or an
//!   assumption break); the test fails on these (and on any violation that is not P1).
//!
//! The fixes of FINDINGS.md (settled members, re-check after an unseen active, a store created empty
//! is lost after the first start) are the default; their mutations are `UnsettledConfirms`,
//! `NoRecheckAfterUnseenActive` and `LostOnlyWithRecord`.

#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::too_many_lines,
    clippy::assigning_clones
)]

mod common;
use common::*;
use std::collections::BTreeMap;
use wrendns_dhcp_sim::model::Violation;
use wrendns_dhcp_sim::rng::Rng;

/// A group of events that shrinking drops or keeps together (a crash and its restart).
#[derive(Clone, Debug)]
struct Grp {
    evs: Vec<(i64, Ev)>,
}

#[derive(Clone, Debug)]
struct Spec {
    nodes: usize,
    witness: bool,
    auto: bool,
    npool: u8,
    node_ppm: Vec<i64>,
    client_ppm: Vec<i64>,
    seed: u64,
    groups: Vec<Grp>,
    end: i64,
}

/// The mutations switched on for the whole run (`DHCP_SIM_MUT`).
fn fixes() -> Vec<Mutation> {
    let v = std::env::var("DHCP_SIM_MUT").unwrap_or_default();
    let mut out = Vec::new();
    for w in v.split(',') {
        match w.trim() {
            "UnsettledConfirms" => out.push(Mutation::UnsettledConfirms),
            "NoRecheckAfterUnseenActive" => out.push(Mutation::NoRecheckAfterUnseenActive),
            "LostOnlyWithRecord" => out.push(Mutation::LostOnlyWithRecord),
            "NoSettleCarry" => out.push(Mutation::NoSettleCarry),
            _ => {}
        }
    }
    out
}

fn cfg_of(s: &Spec, trace: bool, extra: &[Mutation]) -> WorldCfg {
    let mut mu = Mutations::none();
    for m in fixes().into_iter().chain(extra.iter().copied()) {
        mu = mu.with(m);
    }
    let mut c = base(s.nodes, s.witness, s.auto, &mu);
    c.prm.npool = s.npool;
    c.node_ppm = s.node_ppm.clone();
    c.client_ppm = s.client_ppm.clone();
    c.seed = s.seed;
    c.trace = trace;
    c
}

fn run_with(s: &Spec, trace: bool, extra: &[Mutation]) -> Sc {
    let mut sc = Sc::new(&cfg_of(s, trace, extra));
    for g in &s.groups {
        for (t, e) in &g.evs {
            sc.at(*t, e.clone());
        }
    }
    sc.run(s.end);
    sc
}

fn run(s: &Spec, trace: bool) -> Sc {
    run_with(s, trace, &[])
}

fn gen_spec(seed: u64) -> Spec {
    let mut r = Rng::new(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let nodes = [1usize, 2, 2, 2, 3, 3][r.pick(6)];
    let auto = nodes >= 2 && r.chance(0.5);
    let witness = nodes == 2 && auto && r.chance(0.7);
    let ppm = |r: &mut Rng| {
        if r.chance(0.5) {
            r.range(-3000, 3000)
        } else {
            [3000, -3000, 0][r.pick(3)]
        }
    };
    let node_ppm: Vec<i64> = (0..3).map(|_| ppm(&mut r)).collect();
    let client_ppm: Vec<i64> = (0..8).map(|_| ppm(&mut r)).collect();
    let npool = if r.chance(0.7) { 1 } else { 2 };
    let horizon = hrs(r.range(3, 40) as f64);
    let ids: Vec<u8> = (0..nodes as u8).collect();
    let all: Vec<u8> = if witness {
        ids.iter().copied().chain([WITNESS]).collect()
    } else {
        ids.clone()
    };
    let mut down_until = vec![0i64; nodes];
    let mut imgs = vec![0u8; nodes];
    let mut dead = vec![false; nodes];
    let mut removals = 0;
    let mut groups: Vec<Grp> = Vec::new();
    let mut t = 100_000i64;
    let mut partitioned_until = 0i64;
    let mut manual_now = !auto;
    while t < horizon {
        t += r.range(1_000, 40 * 60_000);
        let up: Vec<u8> = ids
            .iter()
            .copied()
            .filter(|n| !dead[*n as usize] && down_until[*n as usize] <= t)
            .collect();
        // a node that probably is the active: the first one, or any
        let likely = |r: &mut Rng, up: &[u8]| -> u8 {
            if !up.is_empty() && r.chance(0.5) {
                up[0]
            } else {
                ids[r.pick(ids.len())]
            }
        };
        let k = r.below(1000);
        if k < 300 {
            groups.push(Grp {
                evs: vec![(t, Ev::Want(r.below(4) as u8))],
            });
        } else if k < 370 {
            let c = r.below(4) as u8;
            let e = match r.below(4) {
                0 => Ev::ClientRelease(c),
                1 => Ev::ClientDecline(c),
                _ => Ev::ClientReboot(c),
            };
            groups.push(Grp { evs: vec![(t, e)] });
        } else if k < 410 {
            let c = r.below(4) as u8;
            let reach: Vec<u8> = ids.iter().copied().filter(|_| r.chance(0.6)).collect();
            groups.push(Grp {
                evs: vec![(t, Ev::ClientReach(c, reach))],
            });
        } else if k < 530 && !up.is_empty() {
            // a crash and a restart, sometimes with the store lost, restored or the record lost
            let n = up[r.pick(up.len())];
            let back = t + r.range(1_000, 40 * 60_000);
            down_until[n as usize] = back + 5_000;
            let mut evs = vec![(t, Ev::Crash(n))];
            let q = r.below(100);
            if q < 10 {
                evs.push((t + 500, Ev::StoreGone(n)));
                if r.chance(0.3) {
                    evs.push((t + 600, Ev::RecordLost(n)));
                    if r.chance(0.7) {
                        // the operator switches on a new record (rule 2)
                        let set: Vec<u8> = ids
                            .iter()
                            .copied()
                            .filter(|m| *m != n && !dead[*m as usize])
                            .collect();
                        evs.push((
                            back + 30_000,
                            Ev::NewRecord {
                                node: n,
                                set,
                                removed: vec![],
                            },
                        ));
                    }
                }
            } else if q < 24 && imgs[n as usize] > 0 {
                evs.push((
                    t + 500,
                    Ev::Restore {
                        node: n,
                        img: 1 + r.below(u64::from(imgs[n as usize])) as u8,
                        typed: r.chance(0.4),
                    },
                ));
            } else if q < 34 && nodes >= 2 && manual_now {
                evs.push((t + 500, Ev::PromoteOffline(n)));
            }
            evs.push((back, Ev::Start(n)));
            groups.push(Grp { evs });
        } else if k < 590 {
            // a power cut: everything down, everything back, each node with its own fault
            let back = t + r.range(10_000, 20 * 60_000);
            let mut evs = vec![(t, Ev::PowerCut)];
            #[derive(Clone, Copy, PartialEq)]
            enum F {
                None,
                Lost(bool),
                Restored(bool),
            }
            let mut fault = vec![F::None; nodes];
            for n in &ids {
                let q = r.below(100);
                fault[*n as usize] = if q < 15 {
                    F::Lost(r.chance(0.25))
                } else if q < 35 && imgs[*n as usize] > 0 {
                    F::Restored(r.chance(0.4))
                } else {
                    F::None
                };
            }
            if nodes >= 2 && r.chance(0.2) {
                // the shape of finding H1: one node restored from an image without the typed
                // action, another one's store lost, in one outage
                let a = ids[r.pick(ids.len())];
                let b = ids[(a as usize + 1 + r.pick(nodes - 1)) % nodes];
                if imgs[a as usize] > 0 {
                    fault[a as usize] = F::Restored(false);
                    fault[b as usize] = F::Lost(false);
                }
            }
            for n in &ids {
                match fault[*n as usize] {
                    F::None => {}
                    F::Lost(rec) => {
                        evs.push((t + 1_000, Ev::StoreGone(*n)));
                        if rec {
                            evs.push((t + 1_100, Ev::RecordLost(*n)));
                        }
                    }
                    F::Restored(typed) => evs.push((
                        t + 1_000,
                        Ev::Restore {
                            node: *n,
                            img: 1 + r.below(u64::from(imgs[*n as usize])) as u8,
                            typed,
                        },
                    )),
                }
            }
            let mut order: Vec<u8> = all
                .iter()
                .copied()
                .filter(|x| *x == WITNESS || !dead[*x as usize])
                .collect();
            let i = r.pick(order.len());
            order.swap(0, i);
            for (j, x) in order.iter().enumerate() {
                evs.push((back + j as i64 * r.range(0, 120_000), Ev::Start(*x)));
            }
            for d in down_until.iter_mut() {
                *d = back + 130_000 * 3;
            }
            groups.push(Grp { evs });
        } else if k < 660 && nodes >= 2 && t > partitioned_until {
            let len = r.range(1_000, 3 * 3_600_000);
            partitioned_until = t + len + 1_000;
            let aligned = r.chance(0.5);
            let pt = if aligned {
                tk(ids[r.pick(ids.len())], t) + 300
            } else {
                t
            };
            let cut = r.range(1, all.len() as i64) as usize;
            let mut sh = all.clone();
            for i in (1..sh.len()).rev() {
                sh.swap(i, r.pick(i + 1));
            }
            let (l, rr) = sh.split_at(cut);
            partitioned_until = partitioned_until.max(pt + len + 1_000);
            groups.push(Grp {
                evs: vec![
                    (pt, Ev::Partition(vec![l.to_vec(), rr.to_vec()])),
                    (pt + len, Ev::Heal),
                ],
            });
            t = t.max(pt);
        } else if k < 690 && nodes >= 2 && manual_now {
            groups.push(Grp {
                evs: vec![(t, Ev::PromoteOnline(ids[r.pick(ids.len())]))],
            });
        } else if k < 720 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::PauseReply {
                        node: ids[r.pick(ids.len())],
                        ms: r.range(10, 1_000),
                    },
                )],
            });
        } else if k < 750 {
            groups.push(Grp {
                evs: vec![
                    (t, Ev::Loss(r.range(0, 30) as f64 / 100.0)),
                    (t + r.range(1_000, 600_000), Ev::Loss(0.0)),
                ],
            });
        } else if k < 790 {
            let n = ids[r.pick(ids.len())];
            if imgs[n as usize] < 2 && !dead[n as usize] && down_until[n as usize] <= t {
                imgs[n as usize] += 1;
                groups.push(Grp {
                    evs: vec![(t, Ev::Backup(n, imgs[n as usize]))],
                });
            }
        } else if k < 820 && nodes >= 2 {
            let a = ids[r.pick(ids.len())];
            let b = ids[r.pick(ids.len())];
            if a != b {
                groups.push(Grp {
                    evs: vec![
                        (
                            t,
                            Ev::Link {
                                from: a,
                                to: b,
                                up: false,
                            },
                        ),
                        (
                            t + r.range(1_000, 600_000),
                            Ev::Link {
                                from: a,
                                to: b,
                                up: true,
                            },
                        ),
                    ],
                });
            }
        } else if k < 840 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::Config {
                        node: likely(&mut r, &up),
                        change: Change::Mclt(r.range(5, 30) * MIN),
                    },
                )],
            });
        } else if k < 860 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::SlowLink {
                        from: ids[r.pick(ids.len())],
                        to: ids[r.pick(ids.len())],
                        extra: r.range(10, 800),
                    },
                )],
            });
        } else if k < 875 && witness {
            groups.push(Grp {
                evs: vec![
                    (t, Ev::Crash(WITNESS)),
                    (t + r.range(10_000, 30 * 60_000), Ev::Start(WITNESS)),
                ],
            });
        } else if k < 890 && !up.is_empty() {
            // C15: the store breaks while running, the process dies, restarts
            let n = up[r.pick(up.len())];
            let back = t + r.range(20_000, 30 * 60_000);
            down_until[n as usize] = back + 5_000;
            groups.push(Grp {
                evs: vec![
                    (t, Ev::StoreBroken(n)),
                    (t + r.range(1_000, 15_000), Ev::Crash(n)),
                    (back, Ev::Start(n)),
                ],
            });
        } else if k < 900 {
            groups.push(Grp {
                evs: vec![
                    (t, Ev::BlockPulls(true)),
                    (t + r.range(1_000, 20 * 60_000), Ev::BlockPulls(false)),
                ],
            });
        } else if k < 915 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::ForgedRelease {
                        addr: 1 + r.below(u64::from(npool)) as u8,
                        claimed: r.below(4) as u8,
                    },
                )],
            });
        } else if k < 930 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::Config {
                        node: likely(&mut r, &up),
                        change: Change::Lease(r.range(2, 24) * HOUR),
                    },
                )],
            });
        } else if k < 945 && nodes >= 2 {
            // C11 to C13: a node leaves the set after its acknowledgement, comes back later
            let n2 = ids[r.pick(ids.len())];
            let node = likely(&mut r, &up);
            if n2 != node {
                groups.push(Grp {
                    evs: vec![
                        (
                            t,
                            Ev::Config {
                                node,
                                change: Change::Remove(n2),
                            },
                        ),
                        (
                            t + r.range(60_000, 3 * 3_600_000),
                            Ev::Config {
                                node: likely(&mut r, &up),
                                change: Change::Add(n2),
                            },
                        ),
                    ],
                });
            }
        } else if k < 955 && nodes >= 2 && auto && manual_now == !auto {
            // C14: the failover mode changes (a loosening, then back)
            let node = likely(&mut r, &up);
            let back = t + r.range(60_000, 2 * 3_600_000);
            groups.push(Grp {
                evs: vec![
                    (
                        t,
                        Ev::SetElection {
                            auto: false,
                            voters: 1,
                        },
                    ),
                    (
                        t + 1_000,
                        Ev::Config {
                            node,
                            change: Change::Mode(false, 1),
                        },
                    ),
                    (
                        back,
                        Ev::SetElection {
                            auto: true,
                            voters: 1,
                        },
                    ),
                    (
                        back + 1_000,
                        Ev::Config {
                            node: likely(&mut r, &up),
                            change: Change::Mode(true, 1),
                        },
                    ),
                ],
            });
            t = t.max(back + 2_000);
        } else if k < 965 && nodes >= 2 && removals == 0 && up.len() >= 2 {
            // A6: a removal by statement of a node that is really switched off for good
            let target = up[r.pick(up.len())];
            let others: Vec<u8> = up.iter().copied().filter(|m| *m != target).collect();
            let active = others[r.pick(others.len())];
            removals += 1;
            dead[target as usize] = true;
            groups.push(Grp {
                evs: vec![
                    (t, Ev::Crash(target)),
                    (
                        t + r.range(60_000, 30 * 60_000),
                        Ev::RemoveByStatement { active, target },
                    ),
                ],
            });
        } else if k < 975 && !up.is_empty() {
            // a new record switched on by a primary, the set every node it reaches (rule 2)
            let node = up[r.pick(up.len())];
            let set: Vec<u8> = ids
                .iter()
                .copied()
                .filter(|m| *m != node && !dead[*m as usize])
                .collect();
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::NewRecord {
                        node,
                        set,
                        removed: vec![],
                    },
                )],
            });
        }
    }
    let _ = &mut manual_now;
    Spec {
        nodes,
        witness,
        auto,
        npool,
        node_ppm,
        client_ppm,
        seed,
        groups,
        end: horizon + hrs(40.0),
    }
}

fn code_of(s: &Spec) -> Option<&'static str> {
    let sc = run(s, false);
    sc.w.viol.first().map(|v| v.code)
}

fn shrink(mut s: Spec, code: &'static str) -> Spec {
    // stop the run just after the first violation (a variant that violates later is dropped)
    if let Some(v) = run(&s, false).w.viol.first() {
        s.end = v.real + 1_000;
    }
    // drop chunks of groups (halves, quarters, ...) and then single groups, while the same
    // violation remains
    let mut chunk = (s.groups.len() / 2).max(1);
    loop {
        let mut i = 0;
        while i < s.groups.len() {
            let mut t = s.clone();
            let end = (i + chunk).min(t.groups.len());
            t.groups.drain(i..end);
            if code_of(&t) == Some(code) {
                s = t;
            } else {
                i += chunk;
            }
        }
        if chunk == 1 {
            break;
        }
        chunk /= 2;
    }
    if let Some(v) = run(&s, false).w.viol.first() {
        s.end = v.real + 1_000;
    }
    s
}

/// The events of a schedule in time order.
fn flat(s: &Spec) -> Vec<(i64, Ev)> {
    let mut evs: Vec<(i64, Ev)> = s
        .groups
        .iter()
        .flat_map(|g| g.evs.iter().cloned())
        .collect();
    evs.sort_by_key(|(t, _)| *t);
    evs
}

/// Per node, the intervals in which it is down: from a crash or power cut to the next start.
fn downtimes(s: &Spec) -> Vec<Vec<(i64, i64)>> {
    let mut out = vec![Vec::new(); s.nodes];
    let mut open: Vec<Option<i64>> = vec![None; s.nodes];
    for (t, e) in flat(s) {
        match e {
            Ev::Crash(n) if (n as usize) < s.nodes => {
                if open[n as usize].is_none() {
                    open[n as usize] = Some(t);
                }
            }
            Ev::PowerCut => {
                for o in open.iter_mut() {
                    if o.is_none() {
                        *o = Some(t);
                    }
                }
            }
            Ev::Start(n) if (n as usize) < s.nodes => {
                if let Some(c) = open[n as usize].take() {
                    out[n as usize].push((c, t));
                }
            }
            _ => {}
        }
    }
    for (n, o) in open.iter().enumerate() {
        if let Some(c) = o {
            out[n].push((*c, i64::MAX));
        }
    }
    out
}

/// The H1 shape: the node that gave the second grant was restored from an image without the typed
/// action, another node's store was lost in the same outage, and the grantor started no Wl.
fn is_h1(s: &Spec, v: &Violation, strict: bool) -> bool {
    if s.nodes < 2 {
        return false;
    }
    let Some(by) = v.by else { return false };
    if strict && !v.why.contains("Wl of this process: []") {
        return false;
    }
    let dt = downtimes(s);
    let evs = flat(s);
    let iv = |n: u8, t: i64| {
        dt[n as usize]
            .iter()
            .find(|(a, b)| *a <= t && t <= *b)
            .copied()
    };
    for (tr, e) in &evs {
        let Ev::Restore {
            node, typed: false, ..
        } = e
        else {
            continue;
        };
        if *node != by {
            continue;
        }
        let Some((ra, rb)) = iv(*node, *tr) else {
            continue;
        };
        // the grantor's own store or record was not lost again after the restore
        if evs.iter().any(|(t, e)| {
            *t > *tr
                && matches!(e, Ev::StoreGone(n) | Ev::RecordLost(n) | Ev::StoreBroken(n) if *n == *node)
        }) {
            continue;
        }
        for (tg, g) in &evs {
            let (Ev::StoreGone(o) | Ev::StoreBroken(o)) = g else {
                continue;
            };
            if *o == *node {
                continue;
            }
            // the outage the lost store belongs to: the first one that ends at or after the event
            let next = dt[*o as usize].iter().find(|(_, b)| *b >= *tg).copied();
            let _ = iv;
            if next.is_some_and(|(oa, ob)| oa < rb && ra < ob) {
                return true;
            }
        }
    }
    false
}

fn classify(s: &Spec, v: &Violation) -> &'static str {
    if v.code != "P1" {
        return "UNCLASSIFIED (audit)";
    }
    let evs = flat(s);
    let untyped_restore = evs
        .iter()
        .any(|(_, e)| matches!(e, Ev::Restore { typed: false, .. }));
    if s.nodes == 1 && untyped_restore {
        return "KNOWN-C18 (a single node restored without the typed action)";
    }
    // every other node was removed (by a true statement or an acknowledged removal): the survivor
    // is a single node again, and a single node cannot see a restore (row C18)
    if untyped_restore && s.nodes >= 2 {
        let sc = run(s, false);
        let alone = v.by.is_some_and(|by| {
            sc.w.disk(by).record.as_ref().is_some_and(|r| {
                (0..s.nodes as u8)
                    .filter(|o| *o != by)
                    .all(|o| r.removed.contains(&o))
            })
        });
        let by_statement = evs
            .iter()
            .filter_map(|(_, e)| match e {
                Ev::RemoveByStatement { target, .. } => Some(*target),
                _ => None,
            })
            .collect::<Vec<u8>>();
        let all_stated = (0..s.nodes as u8)
            .filter(|o| Some(*o) != v.by)
            .all(|o| by_statement.contains(&o));
        if alone || all_stated {
            return "KNOWN-C18-REMOVED (every other node was removed: a single node restored without the typed action)";
        }
    }
    if evs.iter().any(|(_, e)| {
        matches!(
            e,
            Ev::Config {
                change: Change::Lease(_),
                ..
            }
        )
    }) && evs
        .iter()
        .any(|(_, e)| matches!(e, Ev::RecordLost(n) if Some(*n) == v.by))
    {
        return "KNOWN-C14 (a lowered lease time, then the record file lost with Lhw on the node that gave the second grant)";
    }
    if is_h1(s, v, true) {
        return "H1 (restore without the typed action, another store lost in the same outage)";
    }
    if is_h1(s, v, false) {
        return "H1-OLDWL (the H1 shape, but a Wl the grantor began before the other node's grant is still running; the grantor's Wl is older than the other grant)";
    }
    if untyped_restore
        && (0..s.nodes as u8).all(|n| {
            evs.iter()
                .any(|(_, e)| matches!(e, Ev::Restore { node, typed: false, .. } if *node == n))
        })
    {
        return "KNOWN-C18-ALL (every serving node restored without the typed action)";
    }
    "UNCLASSIFIED"
}

fn describe(s: &Spec) -> String {
    let mut o = format!(
        "{} node(s), witness {}, {} failover, {} address(es), node ppm {:?}\n",
        s.nodes,
        s.witness,
        if s.auto { "automatic" } else { "manual" },
        s.npool,
        &s.node_ppm[..s.nodes]
    );
    for (t, e) in flat(s) {
        o.push_str(&format!("  at {:>9.1}s  {e:?}\n", t as f64 / 1000.0));
    }
    o
}

type Found = BTreeMap<String, (u64, String)>;

/// Runs the seeds `first + k` for k = lane, lane + lanes, ...; returns the distinct violations, the
/// counts per class, the number of grants and the number of violating schedules.
fn lane(
    first: u64,
    count: u64,
    lane: u64,
    lanes: u64,
) -> (Found, BTreeMap<String, u64>, usize, u64) {
    let mut seen: Found = BTreeMap::new();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let (mut grants, mut found) = (0usize, 0u64);
    let mut k = lane;
    while k < count {
        let seed = first + k;
        k += lanes;
        let s = gen_spec(seed);
        let sc = run(&s, false);
        grants += sc.grants();
        let Some(v) = sc.w.viol.first() else { continue };
        found += 1;
        let code = v.code;
        let small = shrink(s, code);
        let sv = run(&small, false).w.viol.first().cloned();
        let Some(sv) = sv else { continue };
        let class = classify(&small, &sv);
        *counts
            .entry(class.split(' ').next().unwrap_or("?").to_string())
            .or_default() += 1;
        let key = format!("{code} {class} {}", small.groups.len());
        if seen.contains_key(&key) {
            continue;
        }
        let rep = run(&small, true).w.report();
        let text = format!("seed {seed}: {code}, {class}\n{}\n{rep}", describe(&small));
        seen.insert(key, (seed, text));
    }
    (seen, counts, grants, found)
}

#[test]
fn dhcp_sim_random_schedules() {
    let env = |n: &str, d: u64| {
        std::env::var(n)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let default = if cfg!(debug_assertions) { 300 } else { 10_000 };
    let count = env("DHCP_SIM_SCHEDULES", default);
    let first = env("DHCP_SIM_SEED", 1);
    let lanes = env("DHCP_SIM_THREADS", 6);
    let started = std::time::Instant::now();
    let hs: Vec<_> = (0..lanes)
        .map(|l| std::thread::spawn(move || lane(first, count, l, lanes)))
        .collect();
    let mut seen: Found = BTreeMap::new();
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let (mut grants, mut found) = (0usize, 0u64);
    for h in hs {
        let (s, c, g, f) = h.join().expect("a lane panicked");
        for (k, v) in s {
            let e = seen.entry(k).or_insert(v.clone());
            if v.0 < e.0 {
                *e = v;
            }
        }
        for (k, n) in c {
            *counts.entry(k).or_default() += n;
        }
        grants += g;
        found += f;
    }
    eprintln!(
        "RANDOM: {count} schedules from seed {first} on {lanes} threads in {:.1}s, {grants} grants, {found} with a violation {counts:?}, fixes {:?}",
        started.elapsed().as_secs_f64(),
        fixes()
    );
    for (k, (seed, text)) in &seen {
        eprintln!("=== distinct violation [{k}] first seen at seed {seed}\n{text}");
    }
    let bad: Vec<_> = seen
        .iter()
        .filter(|(k, _)| k.contains(" UNCLASSIFIED") || k.contains(" H1"))
        .collect();
    assert!(
        bad.is_empty(),
        "{} unclassified violation(s); see the traces above",
        bad.len()
    );
}

/// The seeds of the three findings: each must pass with the rules as designed and fail with its
/// break switched on (RECLOSS and B2571 are each covered by the settled rule too, so the old break
/// needs `UnsettledConfirms` with it).
fn seed_breaks(seed: u64, breaks: &[Mutation]) {
    let s = gen_spec(seed);
    assert!(
        !run_with(&s, false, &[]).w.has_code("P1"),
        "seed {seed} violates P1 with the rules as designed"
    );
    assert!(
        run_with(&s, false, breaks).w.has_code("P1"),
        "seed {seed} must violate P1 with {breaks:?}"
    );
}

#[test]
fn dhcp_sim_seeds_h1_fail_when_unsettled_members_confirm() {
    for seed in [58, 258, 1085, 2252, 4763, 6348] {
        seed_breaks(seed, &[Mutation::UnsettledConfirms]);
    }
}

#[test]
#[ignore = "slow: seed 4003 takes about 20 s in a release build"]
fn dhcp_sim_seed_4003_h1_variant() {
    seed_breaks(4003, &[Mutation::UnsettledConfirms]);
}

#[test]
fn dhcp_sim_seeds_recloss_fail_when_the_record_loss_is_not_a_lost_store() {
    for seed in [1614, 1650, 2845, 4892] {
        seed_breaks(
            seed,
            &[Mutation::LostOnlyWithRecord, Mutation::UnsettledConfirms],
        );
    }
}

#[test]
fn dhcp_sim_seed_6549_b2571_fails_without_the_recheck() {
    seed_breaks(
        6549,
        &[
            Mutation::NoRecheckAfterUnseenActive,
            Mutation::UnsettledConfirms,
        ],
    );
}

/// Seed 4439: a member restored from an old image after it lost its store. The settle deadline lives
/// in a file of its own, so the restore does not bring back an older (earlier) value.
#[test]
fn dhcp_sim_seed_4439_settle_deadline_survives_a_store_restore() {
    let s = gen_spec(4439);
    assert!(!run_with(&s, false, &[]).w.has_code("P1"));
}

/// Seed 13882 is a remaining break (FINDINGS.md, F5): an admin removes a member that lost its store
/// (not settled); the removal ends the not-checked Wl and the active gives an address that the
/// removed member had given from rows it lost. The test records that the simulator finds it.
#[test]
fn dhcp_sim_seed_13882_removal_of_an_unsettled_member_is_found() {
    let s = gen_spec(13882);
    assert!(run_with(&s, false, &[]).w.has_code("P1"));
}
