// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2) - who may do what, and the primary's own check of a link token.

use super::super::rows::{DeviceAnswers, Link, Stamp, TokenHash};
use super::*;

fn link(state: LinkState) -> Link {
    Link {
        device: "dev_1".into(),
        label: "Sam".into(),
        managed: false,
        state,
        created: 1,
        created_by: "root".into(),
        token: Some(TokenHash {
            id: "tok".into(),
            hash: "00".into(),
        }),
        install_conflict: false,
        ended: None,
        changed: Stamp::default(),
        line: 0,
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
    let report = |t| LinkOp::Report { token: t };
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
    let reapply = |kind| LinkOp::Reapply {
        device: "dev_1".into(),
        link: "l1".into(),
        kind,
    };
    let keep = |l: Lost| LinkOp::KeepLost { lost: vec![l] };

    let mut r = with(link(LinkState::Active));
    perform(&mut r, &keep(lost(LostKind::Ended, ended.clone())), 10).unwrap();
    perform(&mut r, &keep(lost(LostKind::Ended, ended.clone())), 10).unwrap();
    assert_eq!((r.lost.len(), r.links["l1"].live()), (1, true));
    let other = LinkOp::Reapply {
        device: "dev_2".into(),
        link: "l1".into(),
        kind: LostKind::Ended,
    };
    assert_eq!(perform(&mut r, &other, 10).unwrap_err().status, 404);
    let e = perform(&mut r, &reapply(LostKind::Ended), 10).unwrap();
    assert_eq!(e[0].action, "device.link.revoke");
    assert_eq!((r.lost.len(), r.links["l1"].live()), (0, false));
    // It is over here: nothing is left to decide.
    perform(&mut r, &keep(lost(LostKind::Ended, ended)), 10).unwrap();
    let row = link(LinkState::Pending);
    perform(&mut r, &keep(lost(LostKind::Linked, row.clone())), 10).unwrap();
    assert_eq!(r.lost.len(), 0);

    let mut r = Rows::default();
    perform(&mut r, &keep(lost(LostKind::Linked, row.clone())), 10).unwrap();
    assert!(r.links.is_empty());
    perform(&mut r, &reapply(LostKind::Linked), 10).unwrap();
    assert_eq!(r.links["l1"].token, row.token);
}
