// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::pedantic, clippy::nursery, clippy::too_many_lines)]

mod common;
use common::*;
use std::collections::BTreeMap;

type F = Box<dyn Fn(&Mutations) -> bool>;

fn schedules() -> Vec<(&'static str, F)> {
    let mut v: Vec<(&'static str, F)> = Vec::new();
    macro_rules! t {
        ($n:expr, $f:expr) => {
            v.push(($n, Box::new(move |mu: &Mutations| $f(mu))));
        };
    }
    t!("01", |m| s01(m).w.violated());
    t!("02", |m| s02(m).0.w.violated());
    t!("03", |m| s03(m).0.w.violated());
    t!("04", |m| s04(m).0.w.violated());
    t!("05", |m| s05(m, 900, 14_500 + 1_000 + min(15.0))
        .0
        .w
        .violated());
    t!("06", |m| s06(m).0.w.violated());
    t!("09", |m| s09(m).0.w.violated());
    t!("10", |m| s10(m).w.violated());
    t!("11", |m| s11(m).0.w.violated());
    t!("12", |m| s12(m).w.violated());
    t!("13f", |m| s13(m, false).w.violated());
    t!("13t", |m| s13(m, true).w.violated());
    t!("15", |m| s15(m).w.violated());
    t!("16", |m| s16(m).w.violated());
    t!("17s", |m| s17_single(m).w.violated());
    t!("17p", |m| s17_pair(m).w.violated());
    t!("18t", |m| s18_single(m, true).w.violated());
    t!("19", |m| s19(m).w.violated());
    t!("20", |m| s20(m).w.violated());
    t!("24", |m| s24(m).w.violated());
    t!("25", |m| s25(m).0.w.violated());
    t!("26", |m| s26(m).0.w.violated());
    t!("27", |m| s27(m).0.w.violated());
    t!("28", |m| s28(m).0.w.violated());
    t!("29", |m| s29(m).w.violated());
    t!("30", |m| s30(m).w.violated());
    t!("33", |m| s33(m).w.violated());
    t!("34", |m| s34(m).w.violated());
    t!("35", |m| s35(m).w.violated());
    t!("36", |m| s36(m).w.violated());
    t!("37", |m| s37(m).w.violated());
    t!("39", |m| s39(m).w.violated());
    t!("42", |m| s42(m).w.violated());
    t!("43", |m| s43(m).w.violated());
    t!("44", |m| s44(m).w.violated());
    t!("45", |m| s45(m).w.violated());
    t!("46", |m| s46(m).w.violated());
    t!("47", |m| s47(m).0.w.violated());
    t!("48", |m| s48(m).w.violated());
    t!("49", |m| s49(m).0.w.violated());
    t!("50", |m| s50(m).w.violated());
    t!("51", |m| s51(m).w.violated());
    t!("52", |m| s52(m).w.violated());
    v
}

#[test]
#[ignore = "slow: prints the mutation matrix"]
fn twins() {
    use Mutation::*;
    let combos: Vec<Vec<Mutation>> = vec![
        vec![ReplicaAnswers, NoContactCheck],
        vec![AckFromActive, IgnoreRival],
        vec![ReleaseFromAnyone, ReleaseFreesNow],
        vec![NoOlderDetection, AckIgnoresHeads],
        vec![NoFencing, AdoptRecordAtSameEpoch],
        vec![NoRelayFactor, NoRho, WithoutI],
        vec![NoWindows, BackUsesCurrentMclt],
        vec![RestartKeepsBack, UncheckedExtendsAnyKind],
        vec![WFromActivation, NoAbandonWait],
        vec![NoSupersession, MergeKeepsLastWriter],
        vec![HeadsWithoutOwnG, RecordRebuiltAtStart],
        vec![NoRho, NoRelayFactor, WithoutI, NoReuseWait],
    ];
    let sch = schedules();
    for c in combos {
        let mut mu = Mutations::none();
        for m in &c {
            mu = mu.with(*m);
        }
        let hit: Vec<&str> = sch
            .iter()
            .filter(|(_, f)| f(&mu))
            .map(|(n, _)| *n)
            .collect();
        eprintln!("TWIN {c:?}: {hit:?}");
    }
}

#[test]
#[ignore = "slow: prints the mutation matrix"]
fn catalog() {
    use Mutation::*;
    let all = [
        ReplicaAnswers,
        NoContactCheck,
        AckAnyAge,
        KeepAcksAcrossRestart,
        AckFromActive,
        AckIgnoresHeads,
        ExtendWithoutContact,
        NoW,
        WFromActivation,
        WithoutI,
        NoWl,
        NoReuseWait,
        ReuseIgnoresP,
        NoAbandonWait,
        NoCheckedRequirement,
        NoCurrentRequirement,
        NoOlderDetection,
        RestartKeepsBack,
        UncheckedExtendsAnyKind,
        LooseningImmediate,
        NoFencing,
        DropEveryone,
        IgnoreElectionLease,
        NoWindows,
        BackUsesCurrentMclt,
        ReleaseFromAnyone,
        ReleaseFreesNow,
        WaitsNotKeptAcrossRestart,
        NoFsync,
        AdoptRecordAtSameEpoch,
        RecordRebuiltAtStart,
        NoRelayFactor,
        NoRho,
        RemovalNeedsNoAck,
        MergeKeepsLastWriter,
        HeadsWithoutOwnG,
        IgnoreRival,
        NoSupersession,
        ContactBNoStoredVersion,
    ];
    let sch = schedules();
    let mut base_hits = vec![];
    for (n, f) in &sch {
        if f(&Mutations::none()) {
            base_hits.push(*n);
        }
    }
    eprintln!("BASELINE violations: {base_hits:?}");
    let mut out: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for m in all {
        let mu = Mutations::none().with(m);
        let hit: Vec<&str> = sch
            .iter()
            .filter(|(_, f)| f(&mu))
            .map(|(n, _)| *n)
            .collect();
        out.insert(format!("{m:?}"), hit);
    }
    for (k, v) in out {
        eprintln!("MUT {k}: {v:?}");
    }
}
