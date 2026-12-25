// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2) - the stamps, the gaps between primaries, and the hourly keys.

use super::*;

pub(crate) fn link(device: &str, state: LinkState, changed: Stamp) -> Link {
    Link {
        device: device.into(),
        label: "Sam's account".into(),
        managed: false,
        state,
        created: 1,
        created_by: "root".into(),
        token: Some(TokenHash {
            id: "AAAAAAAAAAAAAAAA".into(),
            hash: "00".into(),
        }),
        install_conflict: false,
        ended: None,
        changed,
    }
}

fn rows(stamp: Stamp, links: &[(&str, Link)]) -> Rows {
    Rows {
        stamp,
        links: links
            .iter()
            .map(|(id, l)| ((*id).to_owned(), l.clone()))
            .collect(),
        ..Rows::default()
    }
}

fn ended(changed: Stamp) -> Link {
    let mut l = link("d", LinkState::Active, changed);
    l.end(5, EndReason::Revoked);
    l
}

// REQ: CLU-901 (AC 4) - a revoke and an exchange that the new primary never saw are reported; what it
// did see, and changed or dropped on purpose, is not.
#[test]
fn clu_901_only_writes_inside_a_gap_are_lost() {
    let seen = link("d", LinkState::Active, Stamp(1, 3));
    let mut new = rows(
        Stamp(1, 4),
        &[("kept", seen.clone()), ("seen", seen.clone())],
    );
    new.take_over(2, Stamp(1, 4));
    assert_eq!(new.stamp, Stamp(2, 5));
    // The new primary ends `seen` later: the old copy of it is out of date, not lost.
    new.links.insert("seen".into(), ended(Stamp(2, 6)));

    let old = rows(
        Stamp(1, 6),
        &[
            ("kept", ended(Stamp(1, 5))),
            ("seen", seen.clone()),
            ("fresh", link("d", LinkState::Pending, Stamp(1, 6))),
            // Dropped by the primary long ago; this node was away.
            ("dropped", link("d", LinkState::Active, Stamp(1, 2))),
        ],
    );
    let lost: Vec<_> = new
        .lost_to(&old)
        .into_iter()
        .map(|l| (l.link, l.kind))
        .collect();
    assert_eq!(
        lost,
        [
            ("fresh".to_owned(), LostKind::Linked),
            ("kept".to_owned(), LostKind::Ended)
        ]
    );
}

// REQ: CLU-901 - two changes of primary while a node was away: its rows are still judged against the
// primary that followed it.
#[test]
fn clu_901_a_second_change_of_primary_hides_no_lost_write() {
    let row = link("d", LinkState::Active, Stamp(1, 3));
    let mut new = rows(Stamp(1, 4), &[("a", row)]);
    new.take_over(2, Stamp(1, 4));
    new.stamp = Stamp(2, 9);
    new.take_over(3, Stamp(2, 9));
    let old = rows(Stamp(1, 5), &[("a", ended(Stamp(1, 5)))]);
    assert_eq!(new.lost_to(&old).len(), 1);
}

// REQ: CLU-901 - a primary restored from a backup goes above its members in the same epoch, and the
// revoke that the backup did not have is a lost write.
#[test]
fn clu_901_a_restored_primary_goes_above_its_members() {
    let mut new = rows(
        Stamp(1, 5),
        &[("a", link("d", LinkState::Active, Stamp(1, 2)))],
    );
    new.take_over(1, Stamp(1, 9));
    assert_eq!(new.stamp, Stamp(1, 10));
    let old = rows(Stamp(1, 9), &[("a", ended(Stamp(1, 8)))]);
    assert_eq!(new.lost_to(&old).len(), 1);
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
    let mut r = rows(Stamp(1, 1), &[]);
    let now = 1_800_000_000;
    r.rotate_keys(now, &mut random);
    assert!(r.hour_keys.is_empty());
    r.links
        .insert("a".into(), link("d", LinkState::Offered, Stamp(1, 1)));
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
        &[("live", link("d", LinkState::Active, Stamp(1, 1)))],
    );
    for i in 0..=MAX_ENDED {
        let mut l = link("d", LinkState::Active, Stamp(1, 1));
        l.end(u64::try_from(i).unwrap(), EndReason::Revoked);
        r.links.insert(format!("e{i:04}"), l);
    }
    r.trim();
    assert_eq!(r.links.len(), MAX_ENDED + 1);
    assert!(r.links.contains_key("live") && !r.links.contains_key("e0000"));
}
