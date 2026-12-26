// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2) - this node's copy: what it answers for a token, what it refuses to
//! replace, and what a log may show of it.

#![allow(clippy::many_single_char_names)] // stores, states and tokens, by letter

use std::sync::atomic::{AtomicU8, Ordering};

use super::super::rows::{CodeHash, EndReason, LinkState, TokenHash};
use super::*;

fn state() -> State {
    State::in_memory().unwrap()
}

/// A token and its row.
fn token() -> (String, TokenHash) {
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    let hash = crypto::hex(&crypto::secret_hash(&secret));
    (format!("tt_{id}_{secret}"), TokenHash { id, hash })
}

fn row(t: TokenHash) -> Link {
    Link {
        state: LinkState::Active,
        token: Some(t),
        code: None,
        changed: Stamp::default(),
        line: 0,
        ..Link::offered(
            "dev_1".into(),
            "Sam".into(),
            "root".into(),
            1,
            CodeHash {
                hash: String::new(),
                until: 0,
            },
        )
    }
}

fn add(s: &LinkStore, st: &State, id: &str, l: Link) {
    s.change(st, 1, |r| {
        r.links.insert(id.into(), l);
        Ok(())
    })
    .unwrap();
}

/// A store whose currency the test sets: 0 current, 1 stale, 2 cut off.
fn on_member(st: &State) -> (LinkStore, Arc<AtomicU8>) {
    let s = LinkStore::load(st);
    let c = Arc::new(AtomicU8::new(0));
    let c2 = Arc::clone(&c);
    s.set_currency(move || match c2.load(Ordering::SeqCst) {
        0 => Currency::Current,
        1 => Currency::Stale,
        _ => Currency::CutOff,
    });
    (s, c)
}

// REQ: CLU-901 (AC 2) - a member that is not current never says 401 to a token it does not know, and
// one cut off for 15 minutes takes no token, known or not.
#[test]
fn clu_901_stale_member_answers_503() {
    let st = state();
    let (s, currency) = on_member(&st);
    let (known, t) = token();
    let (other, _) = token();
    add(&s, &st, "l1", row(t));

    assert_eq!(s.authenticate(&known).unwrap().id, "l1");
    let p = s.authenticate(&other).unwrap_err();
    assert_eq!((p.code, p.reason_of()), (Code::Unauthorized, None));

    currency.store(1, Ordering::SeqCst);
    assert_eq!(s.authenticate(&known).unwrap().id, "l1");
    for t in [other.as_str(), "", "tt_", "tt_AAAAAAAAAAAAAAAA_x"] {
        let p = s.authenticate(t).unwrap_err();
        assert_eq!(
            (p.status, p.reason_of()),
            (503, Some("identities_stale")),
            "{t}"
        );
    }
}

#[test]
fn clu_901_cut_off_member_stops_after_15_minutes() {
    let st = state();
    let (s, currency) = on_member(&st);
    let (known, t) = token();
    add(&s, &st, "l1", row(t));
    currency.store(2, Ordering::SeqCst);
    let p = s.authenticate(&known).unwrap_err();
    assert_eq!((p.status, p.reason_of()), (503, Some("identities_stale")));
}

// REQ: API-907 (ADR-1123 point 7) - a wrong secret, a link that ended and a link never confirmed look the
// same as a token that never existed.
#[test]
fn clu_901_an_ended_link_is_an_unknown_token() {
    let st = state();
    let s = LinkStore::load(&st);
    let (known, t) = token();
    add(&s, &st, "l1", row(t));
    let wrong = format!(
        "{}{}",
        &known[..known.len() - 1],
        if known.ends_with('A') { 'B' } else { 'A' }
    );
    let a = s.authenticate(&wrong).unwrap_err();
    s.change(&st, 1, |r| {
        r.links.get_mut("l1").unwrap().end(9, EndReason::Revoked);
        Ok(())
    })
    .unwrap();
    let b = s.authenticate(&known).unwrap_err();
    let c = s.authenticate("not a token").unwrap_err();
    let said = |p| serde_json::to_string(&p).unwrap();
    let a = said(a);
    assert_eq!(a, said(b));
    assert_eq!(a, said(c));
    let kept = s.held().unwrap();
    assert!(!kept.text().contains("hash"), "an ended row keeps no hash");
}

// REQ: CLU-901 (ADR-1220) - rows that do not read: no token counts, no write replaces them, and they are
// still there afterwards. The primary's own document does replace them on a member.
#[test]
fn clu_901_unreadable_rows_are_never_replaced_by_a_write() {
    let st = state();
    let good = {
        let s = LinkStore::load(&st);
        let (_, t) = token();
        add(&s, &st, "l1", row(t));
        s.held().unwrap().text().to_owned()
    };
    st.meta_set(KEY, Some("{\"stamp\":[1,")).unwrap();
    let s = LinkStore::load(&st);
    assert_eq!(s.authenticate("tt_x").unwrap_err().status, 503);
    let r = s.change(&st, 1, |r| {
        r.links.clear();
        Ok(())
    });
    assert_eq!(r.unwrap_err().status, 503);
    assert_eq!(st.meta_get(KEY).unwrap().unwrap(), "{\"stamp\":[1,");
    assert!(s.take(&st, good, |_, _| Ok(())).unwrap());
    assert_eq!(s.held().unwrap().rows.links.len(), 1);
}

// REQ: CLU-901 - a member takes a later document, or another one with the same stamp, and never an
// older one; a new primary's first write records what it may have missed.
#[test]
fn clu_901_a_member_takes_only_later_rows() {
    let (a, b) = (state(), state());
    let (p, m) = (LinkStore::load(&a), LinkStore::load(&b));
    let (_, t) = token();
    add(&p, &a, "l1", row(t.clone()));
    let first = p.held().unwrap().text().to_owned();
    assert!(m.take(&b, first.clone(), |_, _| Ok(())).unwrap());
    assert!(!m.take(&b, first.clone(), |_, _| Ok(())).unwrap(), "again");
    add(&p, &a, "l2", row(t));
    let second = p.held().unwrap().text().to_owned();
    assert!(m.take(&b, second.clone(), |_, _| Ok(())).unwrap());
    assert!(!m.take(&b, first, |_, _| Ok(())).unwrap(), "older");
    assert_eq!(m.held().unwrap().version, p.held().unwrap().version);
    // What must be kept could not be: the old rows stay.
    add(&p, &a, "l3", row(token().1));
    let third = p.held().unwrap().text().to_owned();
    assert!(m.take(&b, third, |_, _| Err("disk".into())).is_err());
    assert_eq!(m.held().unwrap().text(), second);

    m.change(&b, 2, |r| {
        r.links.remove("l2");
        Ok(())
    })
    .unwrap();
    let rows = &m.held().unwrap().rows;
    assert_eq!(rows.stamp, Stamp(2, 3));
    // The primary's line, and this node's own, from the version it had.
    let after: Vec<_> = rows.lines.iter().map(|l| l.after).collect();
    assert_eq!(after, [Stamp(0, 0), Stamp(1, 2)]);
    assert!(rows.has_seen(Stamp(1, 2), rows.lines[0].id));
    assert!(!rows.has_seen(Stamp(1, 3), rows.lines[0].id));
    let late = m.change(&b, 1, |r| {
        r.links.clear();
        Ok(())
    });
    assert_eq!(late.unwrap_err().reason_of(), Some("primary_unreachable"));
}

// REQ: API-907 - neither a token nor its hash reaches a log through the rows.
#[test]
fn clu_901_the_rows_debug_shows_no_hash() {
    let st = state();
    let s = LinkStore::load(&st);
    let (secret, t) = token();
    let hash = t.hash.clone();
    add(&s, &st, "l1", row(t));
    let shown = format!("{:?} {:?}", s, s.authenticate(&secret).unwrap());
    assert!(
        !shown.contains(&hash) && !shown.contains(&secret[20..]),
        "{shown}"
    );
}

// REQ: CLU-901 (ADR-1220 points 2 and 8) - a primary restored in the same epoch that writes before it has
// heard any member: its write takes the stamp of the revoke that its backup lacks. The revoke is
// still a lost write, and not a write that the primary has seen.
#[test]
fn clu_901_a_write_before_the_members_are_heard_hides_no_revoke() {
    let (a, b) = (state(), state());
    let before = LinkStore::load(&a);
    add(&before, &a, "l1", row(token().1));
    let backup = before.held().unwrap().text().to_owned();
    before
        .change(&a, 1, |r| {
            r.links.get_mut("l1").unwrap().end(9, EndReason::Revoked);
            Ok(())
        })
        .unwrap();
    for i in 2..6 {
        add(&before, &a, &format!("l{i}"), row(token().1));
    }
    let member = LinkStore::load(&b);
    let latest = before.held().unwrap();
    member
        .take(&b, latest.text().to_owned(), |_, _| Ok(()))
        .unwrap();

    a.meta_set(KEY, Some(&backup)).unwrap();
    let restored = LinkStore::load(&a);
    add(&restored, &a, "new", row(token().1));
    let seen = latest.version.stamp;
    restored
        .change(&a, 1, |r| {
            r.raise_above(seen);
            Ok(())
        })
        .unwrap();
    let mut lost = Vec::new();
    let text = restored.held().unwrap().text().to_owned();
    member
        .take(&b, text, |old, new| {
            lost = new.lost_to(old);
            Ok(())
        })
        .unwrap();
    let ended: Vec<_> = lost
        .iter()
        .filter(|l| l.kind == super::super::rows::LostKind::Ended)
        .map(|l| l.link.as_str())
        .collect();
    assert_eq!(ended, ["l1"], "the revoke was dropped without a word");
}

// REQ: API-908 (AC 8) - 12 reads in any 60 seconds; a refused one counts too, so a computer that goes on asking stays
// refused, and one that waits as long as it was told is served. A 503 of a cut-off member counts like any answer.
#[test]
fn api_908_read_limit_counts_every_answer() {
    let st = state();
    let (s, currency) = on_member(&st);
    let (known, t) = token();
    add(&s, &st, "l1", row(t));
    currency.store(2, Ordering::SeqCst);
    for i in 0..12 {
        assert_eq!(s.count_read(&known, 100 + i), Ok(()));
    }
    // The calls at 100 to 111 are in the window. This one drops the first and is the last of the twelve.
    assert_eq!(s.count_read(&known, 120), Err(101 + 60 - 120));
    assert_eq!(s.count_read(&known, 121), Err(102 + 60 - 121));
    assert_eq!(s.count_read(&known, 162), Ok(()));
    let (other, _) = token();
    for _ in 0..30 {
        assert_eq!(s.count_read(&other, 121), Ok(()), "unknown here");
    }
}

// REQ: DSC-922 (T42.7) - a node that was the primary forgets the report of a link when it learns that the link
// ended, and keeps that of a link that did not.
#[test]
fn dsc_922_a_former_primary_forgets_an_ended_links_report() {
    use super::super::report::{DeviceReport, keep};
    use super::super::rows::Reported;
    let (st, new) = (state(), state());
    let old = LinkStore::load(&st);
    for id in ["l1", "l2"] {
        let mut l = row(token().1);
        l.report = Some(Reported {
            at: 1,
            macs: Vec::new(),
            serial: None,
            conflicts: Vec::new(),
        });
        add(&old, &st, id, l);
        keep(&st, id, &DeviceReport::default(), 1, 1).unwrap();
    }
    let text = old.held().unwrap().text().to_owned();
    let primary = LinkStore::load(&new);
    assert!(primary.take(&new, text, |_, _| Ok(())).unwrap());
    primary
        .change(&new, 2, |r| {
            r.links.get_mut("l1").unwrap().end(5, EndReason::Revoked);
            Ok(())
        })
        .unwrap();
    let text = primary.held().unwrap().text().to_owned();
    assert!(old.take(&st, text, |_, _| Ok(())).unwrap());
    let kept = st.meta_keys("device_links.report.").unwrap();
    assert_eq!(kept, ["device_links.report.l2"]);
}
