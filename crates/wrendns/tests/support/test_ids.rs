// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903 (ADR-1125 point 18c) — the ids the update helper's root tests drop to, shared by
//! `src/updatehelper/tests/children.rs` and `tests/update_helper_children.rs` (each includes this
//! file with `#[path]`). An id must be mapped in this process's user namespace for both the user
//! and the group: `setgid` and `setuid` to an id that is not mapped fail with `EINVAL` (a runner
//! whose root lives in a container's user namespace maps 65536 ids or fewer). It must also be
//! unused: not 0, 65535 or 4294967295, no `/etc/passwd` or `/etc/group` entry, and no live
//! process with it as any of its user or group ids. The caller's preferred block is kept when it
//! qualifies; else the first that does, searched from a place the seed picks. With none, the
//! test fails with a sentence that says so: it never skips.

use std::collections::BTreeSet;

/// Ids that are never chosen: root, the 16-bit "no id" and the 32-bit one.
const NEVER: [u64; 3] = [0, 65_535, 4_294_967_295];
/// The most blocks looked at in one range.
const TRIES: u64 = 200_000;

/// The ranges `[first, end)` of ids inside this namespace, from a `uid_map` or `gid_map` text
/// (`inside outside count` per line). `None` (no file: a kernel without user namespaces) is
/// every id.
fn ranges(map: Option<&str>) -> Vec<(u64, u64)> {
    let Some(text) = map else {
        return vec![(0, 1 << 32)];
    };
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace().map(|v| v.parse::<u64>().ok());
            match (f.next(), f.next(), f.next()) {
                (Some(Some(inside)), Some(Some(_)), Some(Some(count))) => {
                    Some((inside, inside + count))
                }
                _ => None,
            }
        })
        .collect()
}

/// A block of `count` ids from `preferred`, or the first that qualifies, searched in the ranges
/// both maps share from a place `seed` picks (at or above 1000 first, then anywhere): each id
/// mapped for the user and the group, not one of [`NEVER`] and not in `taken`.
pub(crate) fn choose(
    uid_map: Option<&str>,
    gid_map: Option<&str>,
    taken: &BTreeSet<u64>,
    preferred: u32,
    count: u32,
    seed: u32,
) -> Result<u32, String> {
    let count = u64::from(count.max(1));
    let (users, groups) = (ranges(uid_map), ranges(gid_map));
    let inside = |r: &[(u64, u64)], id: u64| r.iter().any(|&(s, e)| s <= id && id < e);
    let usable = |base: u64| {
        (base..base + count).all(|id| {
            !NEVER.contains(&id)
                && !taken.contains(&id)
                && inside(&users, id)
                && inside(&groups, id)
        })
    };
    let fits = |base: u64| u32::try_from(base + count - 1).is_ok();
    let preferred = u64::from(preferred);
    if fits(preferred) && usable(preferred) {
        return u32::try_from(preferred).map_err(|e| e.to_string());
    }
    let mut shared = Vec::new();
    for &(us, ue) in &users {
        for &(gs, ge) in &groups {
            let (s, e) = (us.max(gs), ue.min(ge).min(1 << 32));
            if e > s {
                shared.push((s, e));
            }
        }
    }
    for floor in [1000, 1] {
        for &(s, e) in &shared {
            let s = s.max(floor);
            if e < s + count {
                continue;
            }
            // The bases `s..=e - count`, from a place the seed picks, `count` apart, wrapping.
            let n = e - count - s + 1;
            let start = (u64::from(seed) * count) % n;
            for k in 0..n.div_ceil(count).min(TRIES) {
                let base = s + (start + k * count) % n;
                if fits(base) && usable(base) {
                    return u32::try_from(base).map_err(|e| e.to_string());
                }
            }
        }
    }
    let show = |m: Option<&str>| {
        m.map_or_else(
            || "none".to_owned(),
            |t| t.split_whitespace().collect::<Vec<_>>().join(" "),
        )
    };
    Err(format!(
        "no block of {count} unused id(s) is mapped for both the user and the group in this \
         user namespace (uid_map: {}; gid_map: {}): the tests that drop to another uid cannot \
         run here (an unused id is not 0, 65535 or 4294967295, has no /etc/passwd or /etc/group \
         entry and no live process)",
        show(uid_map),
        show(gid_map)
    ))
}

/// The ids named in the third field of `/etc/passwd` or `/etc/group` lines.
fn listed(path: &str, into: &mut BTreeSet<u64>) {
    for l in std::fs::read_to_string(path).unwrap_or_default().lines() {
        if let Some(id) = l.split(':').nth(2).and_then(|v| v.parse().ok()) {
            into.insert(id);
        }
    }
}

/// Every user and group id of every live process.
fn live(into: &mut BTreeSet<u64>) {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return;
    };
    for e in dir.flatten() {
        let Ok(status) = std::fs::read_to_string(e.path().join("status")) else {
            continue;
        };
        for l in status.lines() {
            if let Some(ids) = l.strip_prefix("Uid:").or_else(|| l.strip_prefix("Gid:")) {
                into.extend(ids.split_whitespace().filter_map(|v| v.parse::<u64>().ok()));
            }
        }
    }
}

/// The first of `count` consecutive unused ids mapped for both the user and the group here
/// (see the module's note), `preferred` when it qualifies. Panics with the reason when there is
/// none.
pub(crate) fn unused_ids(preferred: u32, count: u32) -> u32 {
    let mut taken = BTreeSet::new();
    listed("/etc/passwd", &mut taken);
    listed("/etc/group", &mut taken);
    live(&mut taken);
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok();
    let gid_map = std::fs::read_to_string("/proc/self/gid_map").ok();
    choose(
        uid_map.as_deref(),
        gid_map.as_deref(),
        &taken,
        preferred,
        count,
        std::process::id(),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}
