// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2) - the stamps, the gaps between primaries, and the hourly keys.

use super::*;

fn link(state: LinkState, changed: Stamp, line: u64) -> Link {
    Link {
        state,
        token: Some(TokenHash {
            id: "AAAAAAAAAAAAAAAA".into(),
            hash: "00".into(),
        }),
        code: None,
        changed,
        line,
        ..Link::offered(
            "d".into(),
            "Sam's account".into(),
            "root".into(),
            1,
            CodeHash {
                hash: String::new(),
                until: 0,
            },
        )
    }
}

/// Rows whose lines begin after the versions given, numbered from 1.
fn rows(stamp: Stamp, begins: &[Stamp], links: &[(&str, Link)]) -> Rows {
    Rows {
        stamp,
        lines: (1..)
            .zip(begins)
            .map(|(id, after)| Line { id, after: *after })
            .collect(),
        links: links
            .iter()
            .map(|(id, l)| ((*id).to_owned(), l.clone()))
            .collect(),
        ..Rows::default()
    }
}

fn ended(changed: Stamp, line: u64) -> Link {
    let mut l = link(LinkState::Active, changed, line);
    l.end(5, EndReason::Revoked);
    l
}

fn lost(new: &Rows, old: &Rows) -> Vec<(String, LostKind)> {
    let l = new.lost_to(old).into_iter();
    l.map(|l| (l.link, l.kind)).collect()
}

const START: Stamp = Stamp(0, 0);

// REQ: CLU-901 (AC 4) - a revoke and an exchange that the new primary never saw are reported; what it
// did see, and changed or dropped on purpose, is not.
#[test]
fn clu_901_only_writes_outside_the_history_are_lost() {
    let seen = link(LinkState::Active, Stamp(1, 3), 1);
    // The new primary began after (1, 4), and ended `seen` later: the old copy is out of date, not lost.
    let new = rows(
        Stamp(2, 6),
        &[START, Stamp(1, 4)],
        &[("kept", seen.clone()), ("seen", ended(Stamp(2, 6), 2))],
    );
    let old = rows(
        Stamp(1, 6),
        &[START],
        &[
            ("kept", ended(Stamp(1, 5), 1)),
            ("seen", seen),
            ("fresh", link(LinkState::Pending, Stamp(1, 6), 1)),
            // Dropped by the primary long ago; this node was away.
            ("dropped", link(LinkState::Active, Stamp(1, 2), 1)),
        ],
    );
    let want = [
        ("fresh".to_owned(), LostKind::Linked),
        ("kept".to_owned(), LostKind::Ended),
    ];
    assert_eq!(lost(&new, &old), want);
    // Two changes of primary while the node was away: the same.
    let mut later = new;
    later.begin_line(3, Stamp(2, 9));
    later.stamp = Stamp(3, 10);
    assert_eq!(lost(&later, &old), want);
}

// REQ: CLU-901 (ADR-1220 point 2) - the same stamp, given out twice by a primary that was restored in
// between: the line tells the two writes apart, whatever came first.
#[test]
fn clu_901_one_stamp_of_two_lines_is_two_writes() {
    let live = link(LinkState::Active, Stamp(1, 2), 1);
    let new = rows(Stamp(1, 11), &[START, Stamp(1, 3)], &[("a", live)]);
    let old = rows(Stamp(1, 10), &[START], &[("a", ended(Stamp(1, 4), 1))]);
    assert_eq!(lost(&new, &old), [("a".to_owned(), LostKind::Ended)]);
    // Without a restore, a restart alone begins a line too, and loses nothing.
    let new = rows(Stamp(1, 11), &[START, Stamp(1, 10)], &[]);
    let old = rows(
        Stamp(1, 10),
        &[START],
        &[("a", link(LinkState::Active, Stamp(1, 4), 1))],
    );
    assert_eq!(lost(&new, &old), []);
}

// REQ: CLU-901 - the lines kept are bounded, and a write older than all of them is settled.
#[test]
fn clu_901_old_lines_are_forgotten_as_settled() {
    let mut r = rows(START, &[], &[]);
    for i in 1..=u64::try_from(MAX_LINES).unwrap() + 5 {
        r.begin_line(i, Stamp(1, i));
        r.stamp = Stamp(1, i + 1);
    }
    assert_eq!(r.lines.len(), MAX_LINES);
    assert!(
        r.has_seen(Stamp(1, 3), 2),
        "its line is gone, and it is old"
    );
    assert!(!r.has_seen(Stamp(1, 900), 7_777), "a line never heard of");
}

// REQ: CLU-901 (ADR-1220 point 7) - with no room for all, the ends of links stay and new links go.
#[test]
fn clu_901_ends_of_links_are_kept_before_new_links() {
    let entry = |i: usize, kind| Lost {
        link: format!("{i}"),
        kind,
        row: link(LinkState::Active, START, 1),
    };
    let mut r = Rows::default();
    r.keep_lost((0..MAX_LOST).map(|i| entry(i, LostKind::Linked)).collect());
    r.keep_lost((500..510).map(|i| entry(i, LostKind::Ended)).collect());
    r.keep_lost((500..510).map(|i| entry(i, LostKind::Ended)).collect());
    let ends = r.lost.iter().filter(|l| l.kind == LostKind::Ended).count();
    assert_eq!((r.lost.len(), ends), (MAX_LOST, 10));
}

// REQ: CLU-901, API-908 (ADR-1123 point 10) - one key an hour for the seven days a read covers, never
// made again, and none on a node without links.
#[test]
fn clu_901_hourly_keys_are_made_once_and_only_with_a_link() {
    let mut n = 0;
    let mut random = || {
        n += 1;
        format!("k{n}")
    };
    let mut r = rows(Stamp(1, 1), &[START], &[]);
    let now = 1_800_000_000;
    r.rotate_keys(now, &mut random);
    assert!(r.hour_keys.is_empty());
    r.links
        .insert("a".into(), link(LinkState::Offered, Stamp(1, 1), 1));
    r.rotate_keys(now, &mut random);
    assert_eq!(r.hour_keys.len(), usize::try_from(KEY_HOURS).unwrap());
    let before = r.hour_keys.clone();
    r.rotate_keys(now + 3599 - now % 3600, &mut random);
    assert_eq!(r.hour_keys, before, "the same hour");
    r.rotate_keys(now + 3600, &mut random);
    assert_eq!(r.hour_keys.len(), before.len());
    let kept = before.iter().skip(1);
    assert!(kept.clone().all(|(h, k)| r.hour_keys.get(h) == Some(k)));
}

// REQ: CLU-901 - what is dropped is the oldest ended link, never one that is in use.
#[test]
fn clu_901_only_the_oldest_ended_rows_are_dropped() {
    let mut r = rows(
        Stamp(1, 1),
        &[START],
        &[("live", link(LinkState::Active, Stamp(1, 1), 1))],
    );
    for i in 0..=MAX_ENDED {
        let mut l = link(LinkState::Active, Stamp(1, 1), 1);
        l.end(u64::try_from(i).unwrap(), EndReason::Revoked);
        r.links.insert(format!("e{i:04}"), l);
    }
    r.trim();
    assert_eq!(r.links.len(), MAX_ENDED + 1);
    assert!(r.links.contains_key("live") && !r.links.contains_key("e0000"));
}
