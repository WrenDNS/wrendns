// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; ADR-1118 notes (a) and (e)) - the companion links the observation crate
//! and the shared SQLite base and nothing of the node: not `wrendns`, `wrendns-api`, `wrendns-net`,
//! `wrendns-proto`, `wrendns-filter`, `wrendns-config`, `wrendns-store` or the cluster crates,
//! directly or through any other crate. Read from `Cargo.lock`, so a new dependency that pulls one
//! in fails here. (And the node does not link the companion: nothing depends on `wrendns-cmdb`.)

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!("../../../Cargo.lock");
const FORBIDDEN: &[&str] = &[
    "wrendns",
    "wrendns-api",
    "wrendns-net",
    "wrendns-proto",
    "wrendns-filter",
    "wrendns-config",
    "wrendns-store",
    "wrendns-cluster",
    "wrendns-telemetry",
    "wrendns-dhcp",
];

/// Every package's name and the names of its dependencies (the version suffix dropped).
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
fn dsc_918_the_companion_links_nothing_of_the_node() {
    let g = graph();
    assert!(
        g.contains_key("wrendns-cmdb"),
        "the companion is in the lockfile"
    );
    let all = reach(&g, "wrendns-cmdb");
    for f in FORBIDDEN {
        assert!(!all.contains(*f), "wrendns-cmdb depends on {f}");
    }
    assert!(all.contains("wrendns-observation") && all.contains("wrendns-sqlite"));
}

#[test]
fn dsc_918_the_node_does_not_link_the_companion() {
    let g = graph();
    for (name, deps) in &g {
        // (The companion's dev-dependency on itself, which turns its test feature on, is no link
        // from the node.)
        assert!(
            name == "wrendns-cmdb" || !deps.iter().any(|d| d == "wrendns-cmdb"),
            "{name} depends on wrendns-cmdb: the companion must not be linked into the node"
        );
    }
    // The shared SQLite base reaches no other part of WrenDNS.
    let sq = reach(&g, "wrendns-sqlite");
    assert!(!sq.iter().any(|d| d.starts_with("wrendns")), "{sq:?}");
}
