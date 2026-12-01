// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a AC 4; ADR-1118 point 4 and note (a)) — the crate the companion links
//! depends, directly or through any other crate, on no part of the node's DNS path or runtime:
//! not `wrendns-net`, `wrendns-proto`, `wrendns-filter`, the node (`wrendns`) or tokio. Read from
//! `Cargo.lock`, so a new dependency that pulls one in fails here.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!("../../../Cargo.lock");
const FORBIDDEN: &[&str] = &[
    "wrendns",
    "wrendns-net",
    "wrendns-proto",
    "wrendns-filter",
    "wrendns-config",
    "tokio",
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
        // Two versions of one crate: the union of their dependencies is enough here.
        out.entry(name.unwrap()).or_default().extend(deps);
    }
    out
}

#[test]
fn dsc_918_no_dns_path_or_runtime_dependency() {
    let g = graph();
    assert!(
        g.contains_key("wrendns-observation"),
        "the crate is in Cargo.lock"
    );
    let mut seen = BTreeSet::new();
    let mut todo = vec!["wrendns-observation".to_owned()];
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        todo.extend(g.get(&p).cloned().unwrap_or_default());
    }
    seen.remove("wrendns-observation");
    for f in FORBIDDEN {
        assert!(!seen.contains(*f), "wrendns-observation depends on {f}");
    }
    assert!(
        !seen.iter().any(|p| p.starts_with("wrendns")),
        "no workspace crate at all: {seen:?}"
    );
}

#[test]
fn dsc_918_config_re_exports_safe_string() {
    // wrendns-config depends on this crate (for SafeString), never the other way round.
    let g = graph();
    assert!(
        g["wrendns-config"]
            .iter()
            .any(|d| d == "wrendns-observation"),
        "wrendns-config re-exports SafeString from wrendns-observation"
    );
}
