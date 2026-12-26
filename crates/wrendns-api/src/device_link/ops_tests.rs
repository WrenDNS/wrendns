// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2) - who may do what, and the primary's own check of a link token.

use super::super::rows::{CodeHash, DeviceAnswers, Link, Stamp, TokenHash};
use super::*;

fn link(state: LinkState) -> Link {
    Link {
        state,
        token: Some(TokenHash {
            id: "tok".into(),
            hash: "00".into(),
        }),
        code: None,
        install: Some(INSTALL.into()),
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

fn with(l: Link) -> Rows {
    let mut r = Rows::default();
    r.links.insert("l1".into(), l);
    r
}

fn token(device: &str, link: &str, token: &str) -> TokenOf {
    TokenOf {
        device: device.into(),
        link: link.into(),
        token: token.into(),
    }
}

fn own() -> TokenOf {
    token("dev_1", "l1", "tok")
}

/// Performs `op` as whoever may.
fn act(r: &mut Rows, op: &LinkOp, now: u64) -> Result<Vec<Entry>, Problem> {
    run(r, op, now).map(|o| o.entries)
}

fn run(r: &mut Rows, op: &LinkOp, now: u64) -> Result<Outcome, Problem> {
    let callers = [
        Caller::Session {
            name: "root".into(),
            role: Role::Admin,
        },
        Caller::Code,
        Caller::Node,
        Caller::Device {
            name: device_actor("dev_1", "l1"),
        },
    ];
    let w = callers
        .into_iter()
        .map(|caller| LinkWrite {
            op: op.clone(),
            caller,
            remote: Some("192.0.2.7".into()),
            node: "pi".into(),
        })
        .find(|w| w.allowed().is_ok())
        .unwrap();
    perform(r, &w, now)
}

fn code(r: Result<(), Problem>) -> (u16, Option<Code>, Option<String>) {
    match r {
        Ok(()) => (200, None, None),
        Err(p) => (p.status, Some(p.code), p.reason_of().map(str::to_owned)),
    }
}

// REQ: CLU-901 (AC 5) - the primary's check: a link that ended, another device's, an earlier token, a
// managed link, a link being removed, and one that two installs use.
#[test]
fn clu_901_primary_rechecks_the_link() {
    let unlink = |t| LinkOp::Unlink { token: t };
    let report = |t| LinkOp::Report {
        token: t,
        install: Some(INSTALL.into()),
        report: Box::default(),
    };
    let active = with(link(LinkState::Active));
    assert_eq!(code(recheck(&active, &unlink(own()))).0, 200);
    assert_eq!(code(recheck(&active, &report(own()))).0, 200);
    for t in [
        token("dev_2", "l1", "tok"),
        token("dev_1", "l2", "tok"),
        token("dev_1", "l1", "earlier"),
    ] {
        for op in [unlink(t.clone()), report(t.clone())] {
            assert_eq!(code(recheck(&active, &op)).0, 401, "{t:?}");
        }
    }
    let mut over = link(LinkState::Active);
    over.end(5, EndReason::Revoked);
    // A row that wrongly kept its token is still over.
    over.token = link(LinkState::Active).token;
    let over = with(over);
    assert_eq!(code(recheck(&over, &unlink(own()))).0, 401);
    assert_eq!(code(recheck(&over, &report(own()))).0, 401);

    let removing = with(link(LinkState::Removing));
    assert_eq!(code(recheck(&removing, &unlink(own()))).0, 200);
    assert_eq!(
        code(recheck(&removing, &report(own()))),
        (403, Some(Code::LinkNotActive), Some("removing".into()))
    );

    let mut child = with(link(LinkState::Active));
    child.devices.insert(
        "dev_1".into(),
        DeviceAnswers {
            shared_use: true,
            child_use: true,
        },
    );
    assert_eq!(
        code(recheck(&child, &unlink(own()))).1,
        Some(Code::ManagedLink)
    );
    child.links.get_mut("l1").unwrap().state = LinkState::Removing;
    assert_eq!(code(recheck(&child, &unlink(own()))).0, 200);

    let mut two = link(LinkState::Active);
    two.install_conflict = true;
    let two = with(two);
    assert_eq!(
        code(recheck(&two, &report(own()))),
        (403, Some(Code::Forbidden), Some("install_conflict".into()))
    );
    assert_eq!(code(recheck(&two, &unlink(own()))).0, 200);
}

// REQ: API-907 (ADR-1123 points 2 and 4) - a member's word is not enough: the caller's kind decides, a
// link writes only for itself, and only an administrator's session changes a link.
#[test]
fn clu_901_the_caller_decides_what_may_be_forwarded() {
    let revoke = LinkOp::Revoke {
        device: "dev_1".into(),
        link: "l1".into(),
    };
    let unlink = LinkOp::Unlink { token: own() };
    let lost = LinkOp::KeepLost { lost: Vec::new() };
    let session = |role| Caller::Session {
        name: "root".into(),
        role,
    };
    let device = |l: &str| Caller::Device {
        name: device_actor("dev_1", l),
    };
    let allowed = |op: &LinkOp, caller| {
        LinkWrite {
            op: op.clone(),
            caller,
            remote: None,
            node: "pi".into(),
        }
        .allowed()
        .is_ok()
    };
    assert!(allowed(&revoke, session(Role::Admin)));
    assert!(allowed(&unlink, device("l1")));
    assert!(allowed(&lost, Caller::Node));
    for (op, caller) in [
        (&revoke, session(Role::Operator)),
        (&revoke, device("l1")),
        (&revoke, Caller::Node),
        (&unlink, session(Role::Admin)),
        (&unlink, device("l2")),
        (&unlink, Caller::Node),
        (&lost, session(Role::Admin)),
        (&lost, device("l1")),
    ] {
        assert!(!allowed(op, caller.clone()), "{op:?} by {caller:?}");
    }
}

// REQ: CLU-901 (AC 4, spec/12 §5 rule 3) - a lost revoke changes nothing by itself; re-applied, it ends
// the link; a lost exchange brings its token back, unless the link was ended since.
#[test]
fn clu_901_a_lost_write_waits_for_an_administrator() {
    let mut ended = link(LinkState::Active);
    ended.end(5, EndReason::Revoked);
    let lost = |kind, row| Lost {
        link: "l1".into(),
        kind,
        row,
    };
    let reapply = |r: &Rows| LinkOp::Reapply {
        device: "dev_1".into(),
        link: "l1".into(),
        kind: r.lost[0].kind,
        seen: lost_version(r, &r.lost[0]),
    };
    let keep = |l: Lost| LinkOp::KeepLost { lost: vec![l] };

    let mut r = with(link(LinkState::Active));
    act(&mut r, &keep(lost(LostKind::Ended, ended.clone())), 10).unwrap();
    act(&mut r, &keep(lost(LostKind::Ended, ended.clone())), 10).unwrap();
    assert_eq!((r.lost.len(), r.links["l1"].live()), (1, true));
    let other = LinkOp::Reapply {
        device: "dev_2".into(),
        link: "l1".into(),
        kind: LostKind::Ended,
        seen: lost_version(&r, &r.lost[0]),
    };
    assert_eq!(act(&mut r, &other, 10).unwrap_err().status, 404);
    // An administrator settles the change that they saw. The link was removed since: they look again.
    let stale = reapply(&r);
    r.links.get_mut("l1").unwrap().state = LinkState::Removing;
    let drop_it = LinkOp::Dismiss {
        device: "dev_1".into(),
        link: "l1".into(),
        kind: LostKind::Ended,
        seen: "0011223344556677".into(),
    };
    for op in [stale, drop_it] {
        assert_eq!(act(&mut r, &op, 10).unwrap_err().status, 409);
        assert_eq!((r.lost.len(), r.links["l1"].live()), (1, true));
    }
    let op = reapply(&r);
    let e = act(&mut r, &op, 10).unwrap();
    assert_eq!(e[0].action, "device.link.revoke");
    assert_eq!((r.lost.len(), r.links["l1"].live()), (0, false));
    // It is over here: nothing is left to decide.
    act(&mut r, &keep(lost(LostKind::Ended, ended)), 10).unwrap();
    let row = link(LinkState::Pending);
    act(&mut r, &keep(lost(LostKind::Linked, row.clone())), 10).unwrap();
    assert_eq!(r.lost.len(), 0);

    let mut r = Rows::default();
    act(&mut r, &keep(lost(LostKind::Linked, row.clone())), 10).unwrap();
    assert!(r.links.is_empty());
    let op = reapply(&r);
    act(&mut r, &op, 10).unwrap();
    assert_eq!(r.links["l1"].token, row.token);
}

const T0: u64 = 1_800_000_000;
/// The published vector (design section 0, Install identity).
const INSTALL: &str = "75220fe445c159c36f208590f1322991f619bd09695727d5c756b083761226ed";

fn make(link: &str, managed: bool, answers: Option<(bool, bool)>) -> LinkOp {
    LinkOp::Make {
        device: "dev_1".into(),
        link: link.into(),
        new: NewLink {
            label: format!("profile {link}"),
            managed,
            answers: answers.map(|(shared_use, child_use)| DeviceAnswers {
                shared_use,
                child_use,
            }),
            ends_at: None,
            user_may_stop_dns: false,
            code: CodeHash {
                hash: format!("code-{link}"),
                until: T0 + 900,
            },
        },
    }
}

fn open(link: &str, install: &str, token: &str) -> LinkOp {
    LinkOp::Exchange(Box::new(Exchange {
        code: format!("code-{link}"),
        install: install.into(),
        token: TokenHash {
            id: token.into(),
            hash: "00".into(),
        },
        claimed: Claimed {
            os_family: "linux".into(),
            app_version: "1.0.0".into(),
            ..Claimed::default()
        },
        attributed: true,
    }))
}

fn confirm(link: &str, typed: Option<&str>) -> LinkOp {
    LinkOp::Confirm {
        device: "dev_1".into(),
        link: link.into(),
        fingerprint: typed.map(str::to_owned),
    }
}

/// A device whose link `l1` waits for an administrator.
fn pending() -> Rows {
    let mut r = Rows::default();
    act(&mut r, &make("l1", false, Some((false, false))), T0).unwrap();
    act(&mut r, &open("l1", INSTALL, "t1"), T0 + 10).unwrap();
    r
}

fn status(r: Result<Vec<Entry>, Problem>) -> (u16, Option<String>) {
    match r {
        Ok(_) => (200, None),
        Err(p) => (p.status, p.field_of().map(str::to_owned)),
    }
}

// REQ: API-909 (AC 5) - the published vector, and the confirm with the fingerprint typed in any case.
#[test]
fn api_909_install_fingerprint() {
    let id = b"wren-test-install-id-0001";
    let hash = ring::digest::digest(&ring::digest::SHA256, id);
    assert_eq!(crate::auth::crypto::hex(hash.as_ref()), INSTALL);
    assert_eq!(fingerprint(INSTALL).unwrap(), "OURA-7ZCF");
    for (typed, want) in [
        (Some("OURA-7ZCF"), 200),
        (Some("oura7zcf"), 200),
        (None, 200),
        (Some("OURA-7ZCG"), 400),
        (Some(""), 400),
    ] {
        let mut r = pending();
        let got = status(act(&mut r, &confirm("l1", typed), T0 + 20));
        let field = (want == 400).then(|| "fingerprint".to_owned());
        assert_eq!(got, (want, field), "{typed:?}");
        let active = r.links["l1"].state == LinkState::Active;
        assert_eq!(active, want == 200);
    }
}

// REQ: API-909 (AC 2) - a sixth unused code and a ninth link are refused, and codes that ran out make room.
#[test]
fn api_909_limits_per_device() {
    let mut r = Rows::default();
    act(&mut r, &make("c0", false, Some((false, false))), T0).unwrap();
    for i in 1..MAX_CODES {
        act(&mut r, &make(&format!("c{i}"), false, None), T0).unwrap();
    }
    assert_eq!(status(act(&mut r, &make("c9", false, None), T0)).0, 409);
    assert_eq!(
        status(act(&mut r, &make("c9", false, None), T0 + 900)).0,
        200
    );

    let mut r = Rows::default();
    for i in 0..MAX_LINKS {
        let id = format!("l{i}");
        let answers = (i == 0).then_some((false, false));
        act(&mut r, &make(&id, false, answers), T0).unwrap();
        act(&mut r, &open(&id, INSTALL, &id), T0).unwrap();
    }
    assert_eq!(status(act(&mut r, &make("l9", false, None), T0)).0, 409);

    // Codes made while there was room can't open more links than the limit.
    let mut r = Rows::default();
    for i in 0..MAX_LINKS {
        let id = format!("l{i}");
        let answers = (i == 0).then_some((false, false));
        act(&mut r, &make(&id, false, answers), T0).unwrap();
        if i < MAX_LINKS - 2 {
            act(&mut r, &open(&id, INSTALL, &id), T0).unwrap();
        }
    }
    assert_eq!(r.live_of("dev_1").count(), MAX_LINKS - 2);
    assert_eq!(status(act(&mut r, &make("l9", false, None), T0)).0, 409);
    assert_eq!(
        status(act(&mut r, &make("l9", false, None), T0 + 900)).0,
        200
    );
}

// REQ: API-909 (AC 3) - the same code and install while the link waits: a new token, the old one ends, and the
// lapse stays. Another install, a code that ran out and a repeat after the confirm are refused; the
// last leaves a finding.
#[test]
fn api_909_repeat_rules() {
    let mut r = pending();
    act(&mut r, &open("l1", INSTALL, "t2"), T0 + 500).unwrap();
    let l = &r.links["l1"];
    assert_eq!(l.token.as_ref().unwrap().id, "t2");
    assert_eq!((l.linked, l.sources.len()), (T0 + 10, 2));
    let old = LinkOp::Report {
        token: token("dev_1", "l1", "t1"),
        install: None,
        report: Box::default(),
    };
    assert_eq!(status(act(&mut r, &old, T0 + 501)).0, 401);
    let other = open("l1", &INSTALL.replace('7', "8"), "t3");
    assert_eq!(status(act(&mut r, &other, T0 + 501)).0, 401);
    assert_eq!(
        status(act(&mut r, &open("l1", INSTALL, "t3"), T0 + 900)).0,
        401
    );
    assert_eq!(status(act(&mut r, &open("no", INSTALL, "t3"), T0)).0, 401);
    act(&mut r, &confirm("l1", None), T0 + 600).unwrap();
    let late = run(&mut r, &open("l1", INSTALL, "t3"), T0 + 700).unwrap();
    assert!(late.refused && r.links["l1"].late_repeat);
    assert_eq!(r.links["l1"].token.as_ref().unwrap().id, "t2");
}

// REQ: API-909 (AC 6) - 24 hours without a confirm, 14 days of removal and an end date each end the link, on
// every node by its own clock and in the audit log by its reason.
#[test]
fn api_909_link_ends() {
    let reason = |r: &mut Rows, now| {
        assert!(needs_tidy(r, &[], now) && !needs_tidy(r, &[], now - 1));
        assert!(r.links["l1"].over(now - 1).is_none());
        let e = act(r, &LinkOp::Tidy { gone: Vec::new() }, now).unwrap();
        assert_eq!((e.len(), e[0].action), (1, "device.link.revoke"));
        let l = &r.links["l1"];
        assert!(l.token.is_none() && l.install.is_none() && l.claimed.is_none());
        e[0].detail["reason"].as_str().unwrap().to_owned()
    };
    // The code runs out first, and leaves the link as it is.
    let settled = |r: &mut Rows| act(r, &LinkOp::Tidy { gone: Vec::new() }, T0 + 1_000).unwrap();
    let mut r = pending();
    assert_eq!(settled(&mut r).len(), 0);
    assert_eq!(reason(&mut r, T0 + 10 + 86_400), "unconfirmed");

    let mut r = pending();
    act(&mut r, &confirm("l1", None), T0 + 20).unwrap();
    settled(&mut r);
    let remove = LinkOp::Remove {
        device: "dev_1".into(),
        link: "l1".into(),
    };
    act(&mut r, &remove, T0 + 2_000).unwrap();
    assert_eq!(status(act(&mut r, &remove, T0 + 2_001)).0, 409);
    assert_eq!(reason(&mut r, T0 + 2_000 + 14 * 86_400), "removed");

    let mut r = pending();
    r.links.get_mut("l1").unwrap().ends_at = Some(T0 + 5_000);
    settled(&mut r);
    assert_eq!(reason(&mut r, T0 + 5_000), "ended");

    // An administrator completes a removal at once.
    let mut r = pending();
    act(&mut r, &remove, T0 + 20).unwrap();
    let revoke = LinkOp::Revoke {
        device: "dev_1".into(),
        link: "l1".into(),
    };
    let e = act(&mut r, &revoke, T0 + 30).unwrap();
    assert_eq!(e[0].detail["reason"], "removed");
}

// REQ: API-909 (AC 11) - why a link is managed, and what a second link does to `sharedUse`.
#[test]
fn api_909_managed_decision_and_shared_use() {
    let mut r = pending();
    let shared = |r: &Rows| r.devices["dev_1"].shared_use;
    let set = |shared_use, child_use| LinkOp::Answers {
        device: "dev_1".into(),
        shared_use,
        child_use,
    };
    assert_eq!(r.managed_reason("l1"), None);
    // A second link whose code nobody used does not count; one that waits does.
    act(&mut r, &make("l2", true, None), T0 + 20).unwrap();
    assert!(!shared(&r));
    assert_eq!(r.managed_reason("l1"), None);
    act(&mut r, &open("l2", INSTALL, "t2"), T0 + 30).unwrap();
    assert!(shared(&r));
    assert_eq!(r.managed_reason("l2"), Some(ManagedReason::Own));
    assert_eq!(
        r.managed_reason("l1"),
        Some(ManagedReason::OtherLinkManaged)
    );
    let refused = status(act(&mut r, &set(Some(false), None), T0 + 40));
    assert_eq!(refused, (400, Some("sharedUse".into())));
    // It stays shared when the second link is over, until an administrator says otherwise.
    let revoke = LinkOp::Revoke {
        device: "dev_1".into(),
        link: "l2".into(),
    };
    act(&mut r, &revoke, T0 + 50).unwrap();
    assert!(shared(&r));
    assert_eq!(r.managed_reason("l1"), None);
    act(&mut r, &set(Some(false), Some(true)), T0 + 60).unwrap();
    assert!(!shared(&r));
    assert_eq!(
        r.managed_reason("l1"),
        Some(ManagedReason::ChildUsesComputer)
    );
    // The answers come with the first link and with no other.
    let again = status(act(&mut r, &make("l3", false, Some((true, true))), T0 + 70));
    assert_eq!(again, (400, Some("sharedUse".into())));
    let none = status(act(&mut Rows::default(), &make("l1", false, None), T0));
    assert_eq!(none, (400, Some("sharedUse".into())));
}

// REQ: API-909 (AC 19) - the switch is off on a new link, only a managed link has it, and a change is
// audited with the old and the new value.
#[test]
fn api_909_the_stop_switch_is_for_managed_links() {
    let set = |allow| LinkOp::MayStopDns {
        device: "dev_1".into(),
        link: "l1".into(),
        allow,
    };
    let mut r = pending();
    let field = Some("userMayStopDns".to_owned());
    assert_eq!(
        status(act(&mut r, &set(true), T0 + 20)),
        (400, field.clone())
    );
    r.links.get_mut("l1").unwrap().managed = true;
    assert!(!r.links["l1"].user_may_stop_dns);
    let e = act(&mut r, &set(true), T0 + 20).unwrap();
    let want = json!({ "old": false, "new": true });
    assert_eq!(
        (e[0].action, &e[0].detail["userMayStopDns"]),
        ("device.link.update", &want)
    );
    assert_eq!(act(&mut r, &set(true), T0 + 21).unwrap().len(), 0);
    let mut op = make("l2", false, None);
    if let LinkOp::Make { new, .. } = &mut op {
        new.user_may_stop_dns = true;
    }
    assert_eq!(status(act(&mut r, &op, T0 + 22)), (400, field));
}

// REQ: API-909, API-907 - the links of a removed device end with it, and only those; a code sent in clear is
// spent, and one that a computer used already ends nothing.
#[test]
fn api_909_removed_devices_and_exposed_codes() {
    let mut r = pending();
    let gone = vec!["dev_2".to_owned()];
    assert!(!needs_tidy(&r, &gone, T0 + 20));
    let gone = vec!["dev_1".to_owned()];
    assert!(needs_tidy(&r, &gone, T0 + 20));
    let e = act(&mut r, &LinkOp::Tidy { gone }, T0 + 20).unwrap();
    assert_eq!(e[0].detail["reason"], "device_deleted");
    assert!(r.devices.is_empty());

    let spent = |id: &str| LinkOp::ExposeCode {
        code: format!("code-{id}"),
    };
    let mut r = pending();
    assert_eq!(act(&mut r, &spent("l1"), T0 + 20).unwrap().len(), 0);
    act(&mut r, &make("l2", false, None), T0 + 20).unwrap();
    assert_eq!(act(&mut r, &spent("l2"), T0 + 21).unwrap().len(), 1);
    assert_eq!(
        status(act(&mut r, &open("l2", INSTALL, "t"), T0 + 22)).0,
        401
    );
}
