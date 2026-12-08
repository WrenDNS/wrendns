// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008 (ADR-1132) - `wrendns-dhcp` is a pure library: it links no async runtime, no
//! `wrendns-*` crate and no third-party crate. The test reads the crate's manifest and the
//! workspace lock file and walks the dependency graph from the crate.

#![allow(clippy::unwrap_used, clippy::expect_used)]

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

/// REQ: CLU-903 (T51.7) — `wrendns-dhcp-sim` is not product code and must never link into any
/// binary or product crate, and `sim-mutations` must never be enabled outside `wrendns-dhcp-sim`.
#[test]
fn clu_903_dhcp_sim_links_into_no_binary_and_no_sim_mutations_in_server() {
    let g = graph();
    for (pkg, deps) in &g {
        if pkg == "wrendns-dhcp-sim" {
            continue;
        }
        assert!(
            !deps.iter().any(|d| d == "wrendns-dhcp-sim"),
            "workspace package `{pkg}` depends on wrendns-dhcp-sim!"
        );
    }

    let crates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/ directory");
    for entry in std::fs::read_dir(crates_dir).expect("read crates/") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "wrendns-dhcp" || name == "wrendns-dhcp-sim" {
            continue;
        }
        let manifest_path = entry.path().join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let manifest = std::fs::read_to_string(&manifest_path).expect("read Cargo.toml");
        assert!(
            !manifest.contains("wrendns-dhcp-sim"),
            "{} must not reference wrendns-dhcp-sim",
            manifest_path.display()
        );
        // `wrendns-cluster` has its own ADR-056 `sim-mutations` dev-dependency feature; no crate
        // depending on `wrendns-dhcp` (and never the `wrendns` binary) may enable `sim-mutations`.
        if name == "wrendns" || manifest.contains("wrendns-dhcp") {
            assert!(
                !manifest.contains("sim-mutations"),
                "{} must not enable sim-mutations",
                manifest_path.display()
            );
        }
    }
}
