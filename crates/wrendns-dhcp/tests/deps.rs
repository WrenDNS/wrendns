// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008 (ADR-1132) - `wrendns-dhcp` is a pure library: it links no async runtime, no
//! `wrendns-*` crate and no third-party crate. The test reads the crate's manifest and the
//! workspace lock file and walks the dependency graph from the crate.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!("../../../Cargo.lock");
const MANIFEST: &str = include_str!("../Cargo.toml");

/// The only crate this crate may link: itself.
const ALLOWED: &[&str] = &["wrendns-dhcp"];

/// `name -> dependency names` from the lock file (a name may be followed by a version and a source).
fn graph() -> BTreeMap<String, Vec<String>> {
    let mut g = BTreeMap::new();
    let mut cur: Option<String> = None;
    let mut in_deps = false;
    for line in LOCK.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            cur = None;
            in_deps = false;
        } else if let Some(v) = line.strip_prefix("name = ") {
            let name = v.trim_matches('"').to_string();
            g.entry(name.clone()).or_insert_with(Vec::new);
            cur = Some(name);
        } else if line.starts_with("dependencies = [") {
            in_deps = true;
        } else if in_deps && line == "]" {
            in_deps = false;
        } else if in_deps {
            let dep = line
                .trim_end_matches(',')
                .trim_matches('"')
                .split(' ')
                .next()
                .unwrap()
                .to_string();
            g.get_mut(cur.as_ref().unwrap()).unwrap().push(dep);
        }
    }
    g
}

#[test]
fn ops_008_dhcp_crate_links_no_runtime() {
    // The manifest declares no dependency of any kind.
    let mut section = String::new();
    for line in MANIFEST.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            section = l.to_string();
        } else if !l.is_empty() && !l.starts_with('#') && section.contains("dependencies") {
            panic!("wrendns-dhcp declares a dependency: {l}");
        }
    }

    // The lock file's graph from the crate reaches nothing else.
    let g = graph();
    let mut seen = BTreeSet::new();
    let mut todo = vec!["wrendns-dhcp".to_string()];
    while let Some(n) = todo.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        todo.extend(g.get(&n).cloned().unwrap_or_default());
    }
    let extra: Vec<_> = seen
        .iter()
        .filter(|n| !ALLOWED.contains(&n.as_str()))
        .collect();
    assert!(extra.is_empty(), "wrendns-dhcp links {extra:?}");
    for banned in ["tokio", "mio", "socket2"] {
        assert!(!seen.contains(banned), "{banned} is linked");
    }
    assert!(
        seen.iter()
            .all(|n| !n.starts_with("wrendns-") || n == "wrendns-dhcp"),
        "a wrendns crate is linked"
    );
    assert!(
        g.contains_key("wrendns-dhcp"),
        "the crate is in the lock file"
    );
}
