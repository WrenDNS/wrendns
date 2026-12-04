// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-903, OPS-008 - the rule transitions read no clock, draw no number, touch no file, open
//! no socket and start no thread. The test reads each source file under `src/rules` and refuses
//! the names that would do any of those.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;

/// Names that must not appear in the rules' code. Built from parts so this file does not hold them
/// in one piece.
fn forbidden() -> Vec<String> {
    let parts: [(&str, &str); 19] = [
        ("std::", "time"),
        ("Instant", "::now"),
        ("System", "Time"),
        ("std::", "fs"),
        ("std::", "net::Udp"),
        ("std::", "net::Tcp"),
        ("std::", "thread"),
        ("std::", "process"),
        ("std::", "env"),
        ("std::", "io"),
        ("ra", "nd::"),
        ("get", "random"),
        ("tok", "io"),
        ("Random", "State"),
        ("std::", "net"),
        ("lib", "c::"),
        ("sock", "et"),
        ("std::", "{"),
        ("core::", "{"),
    ];
    parts.iter().map(|(a, b)| format!("{a}{b}")).collect()
}

fn rs_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(rs_files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("rules")
}

#[test]
fn clu_903_rules_read_no_clock() {
    let bad = forbidden();
    let mut files = 0;
    for path in rs_files(&rules_dir()) {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        files += 1;
        let text = fs::read_to_string(&path).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for b in &bad {
                assert!(
                    !code.contains(b.as_str()),
                    "{}:{}: `{}` in the rules",
                    path.display(),
                    n + 1,
                    b
                );
            }
        }
    }
    assert!(files >= 7, "the rules files were not found");
}

#[test]
fn clu_903_rules_take_now_as_an_argument() {
    // Every function that moves time gets it as a BootMs argument: the clock module and the node
    // step name it in their signatures.
    let clock = fs::read_to_string(rules_dir().join("clock.rs")).unwrap();
    assert!(clock.contains("now: BootMs"));
    let node = fs::read_to_string(rules_dir().join("node.rs")).unwrap();
    assert!(node.contains("now: BootMs"));
}
