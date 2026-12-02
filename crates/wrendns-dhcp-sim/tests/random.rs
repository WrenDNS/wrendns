//! Seeded random schedules inside the assumptions A1 to A6. The count comes from the environment
//! variable `DHCP_SIM_SCHEDULES` (default 2,000), the first seed from `DHCP_SIM_SEED` (default 1).
//! A schedule that violates a property is shrunk (whole groups of events are dropped while the same
//! violation remains) and printed as a minimal trace. Every distinct violation is classified:
//!
//! - `H1`: a restore from an image without the typed action, with a lost store elsewhere (finding H1);
//! - `KNOWN`: an exception the note names (an untyped restore on a single node, row C18);
//! - `NEW`: anything else; the test fails on these.

#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::too_many_lines,
    clippy::assigning_clones
)]

mod common;
use common::*;
use std::collections::BTreeMap;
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

fn cfg_of(s: &Spec, trace: bool) -> WorldCfg {
    let mut c = base(s.nodes, s.witness, s.auto, &Mutations::none());
    c.prm.npool = s.npool;
    c.node_ppm = s.node_ppm.clone();
    c.client_ppm = s.client_ppm.clone();
    c.seed = s.seed;
    c.trace = trace;
    c
}

fn run(s: &Spec, trace: bool) -> Sc {
    let mut sc = Sc::new(&cfg_of(s, trace));
    for g in &s.groups {
        for (t, e) in &g.evs {
            sc.at(*t, e.clone());
        }
    }
    sc.run(s.end);
    sc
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
    let mut have_backup = vec![false; nodes];
    let mut groups: Vec<Grp> = Vec::new();
    let mut t = 100_000i64;
    let mut partitioned_until = 0i64;
    while t < horizon {
        t += r.range(1_000, 40 * 60_000);
        let up: Vec<u8> = ids
            .iter()
            .copied()
            .filter(|n| down_until[*n as usize] <= t)
            .collect();
        let k = r.below(100);
        if k < 34 {
            groups.push(Grp {
                evs: vec![(t, Ev::Want(r.below(4) as u8))],
            });
        } else if k < 42 {
            let c = r.below(4) as u8;
            let e = match r.below(3) {
                0 => Ev::ClientRelease(c),
                1 => Ev::ClientDecline(c),
                _ => Ev::ClientReboot(c),
            };
            groups.push(Grp { evs: vec![(t, e)] });
        } else if k < 47 {
            let c = r.below(4) as u8;
            let reach: Vec<u8> = ids.iter().copied().filter(|_| r.chance(0.6)).collect();
            groups.push(Grp {
                evs: vec![(t, Ev::ClientReach(c, reach))],
            });
        } else if k < 60 && !up.is_empty() {
            // a crash and a restart, sometimes with the store lost, restored or the record lost
            let n = up[r.pick(up.len())];
            let back = t + r.range(1_000, 40 * 60_000);
            down_until[n as usize] = back + 5_000;
            let mut evs = vec![(t, Ev::Crash(n))];
            let q = r.below(100);
            if q < 12 {
                evs.push((t + 500, Ev::StoreGone(n)));
                if r.chance(0.3) {
                    evs.push((t + 600, Ev::RecordLost(n)));
                }
            } else if q < 22 && have_backup[n as usize] {
                evs.push((
                    t + 500,
                    Ev::Restore {
                        node: n,
                        img: 1,
                        typed: r.chance(0.5),
                    },
                ));
            }
            evs.push((back, Ev::Start(n)));
            groups.push(Grp { evs });
        } else if k < 66 {
            // a power cut: everything down, everything back, maybe with one store lost or restored
            let back = t + r.range(10_000, 20 * 60_000);
            let mut evs = vec![(t, Ev::PowerCut)];
            let q = r.below(100);
            let n = ids[r.pick(ids.len())];
            if q < 25 {
                evs.push((t + 1_000, Ev::StoreGone(n)));
            } else if q < 45 && have_backup[n as usize] {
                evs.push((
                    t + 1_000,
                    Ev::Restore {
                        node: n,
                        img: 1,
                        typed: r.chance(0.5),
                    },
                ));
            }
            let mut order = all.clone();
            let i = r.pick(order.len());
            order.swap(0, i);
            for (j, x) in order.iter().enumerate() {
                evs.push((back + j as i64 * r.range(0, 120_000), Ev::Start(*x)));
            }
            for d in down_until.iter_mut() {
                *d = back + 130_000 * 3;
            }
            groups.push(Grp { evs });
        } else if k < 74 && nodes >= 2 && t > partitioned_until {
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
        } else if k < 78 && nodes >= 2 && !auto {
            groups.push(Grp {
                evs: vec![(t, Ev::PromoteOnline(ids[r.pick(ids.len())]))],
            });
        } else if k < 82 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::PauseReply {
                        node: ids[r.pick(ids.len())],
                        ms: r.range(10, 1_000),
                    },
                )],
            });
        } else if k < 86 {
            groups.push(Grp {
                evs: vec![
                    (t, Ev::Loss(r.range(0, 30) as f64 / 100.0)),
                    (t + r.range(1_000, 600_000), Ev::Loss(0.0)),
                ],
            });
        } else if k < 90 {
            let n = ids[r.pick(ids.len())];
            if !have_backup[n as usize] && down_until[n as usize] <= t {
                have_backup[n as usize] = true;
                groups.push(Grp {
                    evs: vec![(t, Ev::Backup(n, 1))],
                });
            }
        } else if k < 94 && nodes >= 2 {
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
        } else if k < 97 {
            groups.push(Grp {
                evs: vec![(
                    t,
                    Ev::Config {
                        node: ids[r.pick(ids.len())],
                        change: Change::Mclt(r.range(5, 30) * MIN),
                    },
                )],
            });
        } else {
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
        }
    }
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
    let mut i = 0;
    while i < s.groups.len() {
        let mut t = s.clone();
        t.groups.remove(i);
        if code_of(&t) == Some(code) {
            s = t;
        } else {
            i += 1;
        }
    }
    // shorten the run to just after the first violation
    let sc = run(&s, false);
    if let Some(v) = sc.w.viol.first() {
        s.end = v.real + 1_000;
    }
    s
}

fn classify(s: &Spec) -> &'static str {
    let untyped: Vec<u8> = s
        .groups
        .iter()
        .flat_map(|g| g.evs.iter())
        .filter_map(|(_, e)| {
            if let Ev::Restore {
                node, typed: false, ..
            } = e
            {
                Some(*node)
            } else {
                None
            }
        })
        .collect();
    if untyped.is_empty() {
        return "NEW";
    }
    if s.nodes == 1 {
        return "KNOWN (C18, a single node restored without the typed action)";
    }
    let lost_elsewhere = s
        .groups
        .iter()
        .flat_map(|g| g.evs.iter())
        .any(|(_, e)| matches!(e, Ev::StoreGone(n) if !untyped.contains(n)));
    if lost_elsewhere {
        "H1 (restore without the typed action, a store lost on the other node)"
    } else {
        "KNOWN-LIKE (restore without the typed action, no store lost elsewhere; the comparison of heads should find it: check)"
    }
}

fn describe(s: &Spec) -> String {
    let mut evs: Vec<(i64, &Ev)> = s
        .groups
        .iter()
        .flat_map(|g| g.evs.iter().map(|(t, e)| (*t, e)))
        .collect();
    evs.sort_by_key(|(t, _)| *t);
    let mut o = format!(
        "{} node(s), witness {}, {} failover, {} address(es), node ppm {:?}\n",
        s.nodes,
        s.witness,
        if s.auto { "automatic" } else { "manual" },
        s.npool,
        &s.node_ppm[..s.nodes]
    );
    for (t, e) in evs {
        o.push_str(&format!("  at {:>9.1}s  {e:?}\n", t as f64 / 1000.0));
    }
    o
}


type Found = BTreeMap<String, (u64, String)>;

/// Runs the seeds `first + k` for k = lane, lane + lanes, ...; returns the distinct violations, the
/// counts per class, the number of grants and the number of violating schedules.
fn lane(first: u64, count: u64, lane: u64, lanes: u64) -> (Found, BTreeMap<String, u64>, usize, u64) {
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
        let class = classify(&small);
        *counts.entry(class.split(' ').next().unwrap_or("?").to_string()).or_default() += 1;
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
    let env = |n: &str, d: u64| std::env::var(n).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let count = env("DHCP_SIM_SCHEDULES", 2_000);
    let first = env("DHCP_SIM_SEED", 1);
    let lanes = env("DHCP_SIM_THREADS", 6);
    let started = std::time::Instant::now();
    let hs: Vec<_> = (0..lanes).map(|l| std::thread::spawn(move || lane(first, count, l, lanes))).collect();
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
        "RANDOM: {count} schedules from seed {first} on {lanes} threads in {:.1}s, {grants} grants, {found} with a violation {counts:?}",
        started.elapsed().as_secs_f64()
    );
    for (k, (seed, text)) in &seen {
        eprintln!("=== distinct violation [{k}] first seen at seed {seed}\n{text}");
    }
    let new: Vec<_> = seen.iter().filter(|(k, _)| k.contains(" NEW ")).collect();
    assert!(new.is_empty(), "{} new violation(s); see the traces above", new.len());
}
