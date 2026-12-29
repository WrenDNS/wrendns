// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, CLU-004 (T48.1, ADR-1169) — ensure the E0 flows spike crate is not linked into
//! `wrendns` or `wrendns-cmdb` and pulls in no DNS, API, cluster, or network crate.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!("../../../Cargo.lock");
const FORBIDDEN: &[&str] = &[
    "wrendns",
    "wrendns-api",
    "wrendns-cache",
    "wrendns-cluster",
    "wrendns-cmdb",
    "wrendns-config",
    "wrendns-dhcp",
    "wrendns-filter",
    "wrendns-net",
    "wrendns-observation",
    "wrendns-policy",
    "wrendns-proto",
    "wrendns-recursor",
    "wrendns-store",
    "wrendns-telemetry",
    "wrendns-upstream",
];

fn graph() -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for block in LOCK.split("[[package]]").skip(1) {
        let mut name = None;
        let mut deps = Vec::new();
        let mut in_deps = false;
        for line in block.lines() {
            let line = line.trim();
            if let Some(n) = line.strip_prefix("name = ") {
                name = Some(n.trim_matches('"').to_owned());
            } else if line.starts_with("dependencies = [") {
                in_deps = true;
            } else if in_deps && line.starts_with(']') {
                in_deps = false;
            } else if in_deps {
                let d = line.trim_end_matches(',').trim_matches('"');
                deps.push(d.split(' ').next().unwrap().to_owned());
            }
        }
        out.entry(name.unwrap()).or_default().extend(deps);
    }
    out
}

fn reach(g: &BTreeMap<String, Vec<String>>, from: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![from.to_owned()];
    while let Some(n) = todo.pop() {
        for d in g.get(&n).into_iter().flatten() {
            if seen.insert(d.clone()) {
                todo.push(d.clone());
            }
        }
    }
    seen
}

#[test]
fn dsc_001_t48_1_flows_spike_not_linked_by_wrendns_or_cmdb() {
    let g = graph();
    assert!(
        g.contains_key("wrendns-flows"),
        "wrendns-flows must appear in Cargo.lock"
    );
    for (name, deps) in &g {
        assert!(
            name == "wrendns-flows" || !deps.iter().any(|d| d == "wrendns-flows"),
            "{name} depends on wrendns-flows during E0 spike"
        );
    }
    let reachable = reach(&g, "wrendns-flows");
    for forbidden in FORBIDDEN {
        assert!(
            !reachable.contains(*forbidden),
            "wrendns-flows unexpectedly depends on {forbidden}"
        );
    }
    assert!(reachable.contains("wrendns-sqlite"));
}
