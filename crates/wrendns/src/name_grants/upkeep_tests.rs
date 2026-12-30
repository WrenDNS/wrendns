// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237 point 8; design section 5) - one look at a grant.

use super::super::store::{NextKey, Set};
use super::*;

const NOW: u64 = 1_800_000_000;
const MAC: &str = "02:00:5e:10:00:01";
const OTHER: &str = "02:00:5e:10:00:02";

fn row() -> Row {
    serde_json::from_value(json!({
        "key": "k", "issuer": "i", "label": "films", "name": "Films", "created": 1, "by": "root",
        "mac": MAC, "set": Set { addresses: vec!["10.20.0.80".parse().unwrap()], ttl: 60, ..Set::default() },
    }))
    .unwrap()
}

fn at(r: &mut Row, silent: u64, holder: Option<&str>, taken: Option<&str>) -> Next {
    let heard = Heard {
        at: NOW - silent,
        counter: 1,
        from: 0,
    };
    look(r, heard, holder, None, taken.map(str::to_owned), NOW)
}

#[test]
fn api_917_silence_stops_the_records_after_seven_days() {
    let mut r = row();
    assert_eq!(at(&mut r, SILENT - 1, Some(MAC), None), Next::Stays);
    assert_eq!(
        at(&mut r, SILENT, Some(MAC), None),
        Next::Changed("name_grant.silent")
    );
    assert_eq!(r.stopped, Some(Stopped::Silent));
    assert!(r.set.is_some(), "kept for its next call");
    assert_eq!(at(&mut r, ENDS - 1, None, None), Next::Stays);
    assert_eq!(at(&mut r, ENDS, None, None), Next::Ends);
}

#[test]
fn api_917_another_device_with_the_address_stops_them_at_once() {
    assert_eq!(
        at(&mut row(), GONE, Some(OTHER), None),
        Next::Stays,
        "not silent"
    );
    assert_eq!(
        at(&mut row(), GONE + 1, Some(&MAC.to_uppercase()), None),
        Next::Stays
    );
    assert_eq!(at(&mut row(), GONE + 1, None, None), Next::Stays);
    let mut r = row();
    let lost = Next::Changed("name_grant.address_lost");
    assert_eq!(at(&mut r, GONE + 1, Some(OTHER), None), lost);
    assert_eq!(
        (r.stopped, r.findings.len()),
        (Some(Stopped::AddressLost), 1)
    );
    // It never said its MAC: the one that the router knew when it called counts.
    let mut r = row();
    r.mac = None;
    assert_eq!(at(&mut r, GONE + 1, Some(OTHER), None), Next::Stays);
    let heard = Heard {
        at: NOW - GONE - 1,
        counter: 1,
        from: 0,
    };
    assert_eq!(look(&mut r, heard, Some(OTHER), Some(MAC), None, NOW), lost);
}

/// REQ: API-917 (section 3) - under a changed domain a name can be somebody else's.
#[test]
fn api_917_a_taken_name_stops_and_a_free_one_comes_back() {
    let mut r = row();
    assert_eq!(
        at(&mut r, 1, None, Some("x")),
        Next::Changed("name_grant.name_taken")
    );
    assert_eq!(r.stopped, Some(Stopped::NameTaken));
    assert_eq!(at(&mut r, 1, None, Some("x")), Next::Stays);
    assert_eq!(
        at(&mut r, 1, None, None),
        Next::Changed("name_grant.name_free")
    );
    assert!(r.answered().is_some() && r.findings.is_empty());
}

#[test]
fn api_917_an_unused_new_key_lapses() {
    let mut r = row();
    r.next_key = Some(NextKey {
        key: "n".into(),
        at: NOW - KEY_LAPSES,
    });
    assert_eq!(at(&mut r, 1, None, None), Next::Stays);
    r.next_key.as_mut().unwrap().at -= 1;
    assert_eq!(
        at(&mut r, 1, None, None),
        Next::Changed("name_grant.key_lapsed")
    );
    assert!(r.next_key.is_none());
}

/// REQ: API-917, CLU-003 (ADR-1237 point 21) - a new primary counts 7 and 90 days on from the row, and what is
/// judged by minutes from when it began to listen.
#[test]
fn api_917_a_new_primary_counts_silence_on() {
    let mut r = row();
    r.seen = NOW - SILENT;
    let h = r.heard_before(NOW);
    assert_eq!((h.at, h.quiet_for(NOW)), (NOW - SILENT, 0));
    let mut early = r.clone();
    let recent = Heard {
        at: NOW - GONE - 1,
        ..h
    };
    let other = Some(OTHER);
    assert_eq!(
        look(&mut early, recent, other, None, None, NOW),
        Next::Stays,
        "it had no chance to call here"
    );
    assert_eq!(
        look(&mut early, recent, other, None, None, NOW + GONE + 1),
        Next::Changed("name_grant.address_lost")
    );
    assert_eq!(
        look(&mut r, h, Some(MAC), None, None, NOW),
        Next::Changed("name_grant.silent")
    );
    r.seen = NOW - ENDS;
    let h = r.heard_before(NOW);
    assert_eq!(look(&mut r, h, None, None, None, NOW), Next::Ends);
}
