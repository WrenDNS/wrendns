// SPDX-License-Identifier: AGPL-3.0-or-later
//! The node's side of updates from the UI (REQ: OPS-903, CLU-902, API-910; T43.4).

use std::collections::HashMap;
use std::sync::Arc;

use wrendns_cluster::net::{MaintenanceWindow, Member, UpdateMark};
use wrendns_cluster::node::{NodeRecord, Role};
use wrendns_cluster::wire::{UpdateJobMsg, UpdateRolloutMsg, UpdateStepMsg};

use super::order::{Order, Reason, Snapshot, check_job_verb, check_step, observe_claims};
use super::view::{HelperState, Probe, StatusView, derive, read_status};
use super::*;
use crate::updatehelper::UNITS_VERSION;

const NOW: u64 = 1_796_040_000_000;
const JOB_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const JOB_C: &str = "cccccccccccccccccccccccccccccccc";

fn rec(id: &str, eligible: bool, witness: bool, ephemeral: bool) -> NodeRecord {
    NodeRecord {
        node_id: id.into(),
        site: "home".into(),
        eligible,
        advertise: vec![],
        joined: 1,
        witness,
        ephemeral,
        assertion_key: String::new(),
    }
}

fn member(id: &str, primary: bool, epoch: u64) -> Member {
    Member {
        node_id: id.into(),
        primary,
        epoch,
        connected: true,
        last_seen_ms: NOW,
        ready: true,
        eligible: true,
        config_source: "file".into(),
        ..Member::default()
    }
}

/// The record the primary pi-a stamps at epoch 5: pi-c done, pi-b the current step (2), awaiting
/// its install (no job yet).
fn record() -> UpdateRolloutMsg {
    UpdateRolloutMsg {
        id: "r1".into(),
        epoch: 5,
        rev: 3,
        state: "running".into(),
        current: 2,
        steps: vec![
            UpdateStepMsg {
                number: 1,
                node_id: "pi-c".into(),
                state: "updated".into(),
                job_id: JOB_C.into(),
                skipped: false,
                ..UpdateStepMsg::default()
            },
            UpdateStepMsg {
                number: 2,
                node_id: "pi-b".into(),
                state: "running".into(),
                job_id: String::new(),
                skipped: false,
                ..UpdateStepMsg::default()
            },
        ],
        ..UpdateRolloutMsg::default()
    }
}

/// [`snap`] once pi-b reported its step's job (`JOB_B`): the record the job verbs are judged by.
fn job_snap() -> Snapshot {
    let mut s = snap();
    s.members[0].update.rollout.as_mut().unwrap().steps[1].job_id = JOB_B.into();
    s
}

/// pi-b, a replica at epoch 5; pi-a the primary carrying the record; pi-c a replica serving DNS.
fn snap() -> Snapshot {
    let mut a = member("pi-a", true, 5);
    a.update.rollout = Some(record());
    Snapshot {
        me: "pi-b".into(),
        clustered: true,
        epoch: 5,
        role: Role::Replica,
        lease: false,
        authority_gitops: false,
        members: vec![a, member("pi-c", false, 5)],
        registry: vec![
            rec("pi-a", true, false, false),
            rec("pi-b", true, false, false),
            rec("pi-c", true, false, false),
            rec("wit", false, true, false),
            rec("pod", true, false, true),
            rec("plain", false, false, false),
        ],
        own_record: None,
        from_ui: true,
        now_ms: NOW,
        claims: HashMap::new(),
    }
}

fn order() -> Order {
    Order {
        rollout: "r1".into(),
        step: 2,
        job: None,
        target_version: "1.4.0".into(),
        target_commit: "abc1234".into(),
        epoch: 5,
        sent_ms: NOW - 1_000,
        by: "alice".into(),
    }
}

fn job_order() -> Order {
    Order {
        job: Some(JOB_B.into()),
        ..order()
    }
}

fn mid(m: &mut Member, state: &str, id: &str) {
    m.update.job = Some(UpdateJobMsg {
        id: id.into(),
        state: state.into(),
        ..UpdateJobMsg::default()
    });
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1124 point 11) — the registered, eligible member that announces
// primary at the stored epoch is taken, with its record naming this node's step; every other
// sender, epoch, age, record and claim is refused with its reason (`step_refused`).
#[test]
fn clu_902_orders_are_taken_only_from_the_known_primary() {
    let s = snap();
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));
    assert_eq!(
        check_job_verb(&job_snap(), "pi-a", &job_order()),
        Ok(JOB_B.to_owned())
    );

    // Signed by a replica's identity.
    assert_eq!(check_step(&s, "pi-c", &order()), Err(Reason::NotPrimary));
    // An older epoch.
    let old = Order {
        epoch: 4,
        ..order()
    };
    assert_eq!(check_step(&s, "pi-a", &old), Err(Reason::EpochMismatch));
    // Older than 30 s, and further than 30 s ahead.
    let stale = Order {
        sent_ms: NOW - 30_001,
        ..order()
    };
    assert_eq!(check_step(&s, "pi-a", &stale), Err(Reason::Stale));
    let ahead = Order {
        sent_ms: NOW + 30_001,
        ..order()
    };
    assert_eq!(check_step(&s, "pi-a", &ahead), Err(Reason::Stale));
    assert_eq!(
        check_step(
            &s,
            "pi-a",
            &Order {
                sent_ms: NOW - 29_000,
                ..order()
            }
        ),
        Ok(())
    );
}

// REQ: CLU-902 (T43.4 AC 4) — a candidate that holds this node's vote at a new epoch but is not
// confirmed primary: this node's epoch moved on, nobody announces primary at it yet.
#[test]
fn clu_902_a_candidate_holding_a_vote_is_not_primary() {
    let mut s = snap();
    s.epoch = 6;
    let o = Order {
        epoch: 6,
        ..order()
    };
    assert_eq!(check_step(&s, "pi-c", &o), Err(Reason::NoPrimary));
    // pi-a still announces at 5: not the primary at 6.
    assert_eq!(check_step(&s, "pi-a", &o), Err(Reason::NoPrimary));
}

// REQ: CLU-902 (T43.4 AC 4, design 6.1) — in manual failover (and in automatic, the rule is the
// same heartbeat's): a member that does not announce primary at this node's stored epoch, and two
// members that both do, give no order.
#[test]
fn clu_902_manual_failover_needs_exactly_one_announcing_member() {
    let mut s = snap();
    // pi-a announces at an older epoch than the stored one.
    s.members[0].epoch = 4;
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::NoPrimary));
    // Two members announce primary at the stored epoch.
    let mut s = snap();
    s.members[1].primary = true;
    s.members[1].update.rollout = Some(record());
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::TwoPrimaries));
    assert_eq!(check_step(&s, "pi-c", &order()), Err(Reason::TwoPrimaries));
    // A primary whose stream is gone, or that went silent, is not one.
    let mut s = snap();
    s.members[0].connected = false;
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::NoPrimary));
    let mut s = snap();
    s.members[0].last_seen_ms = NOW - 60_000;
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::NoPrimary));
}

// REQ: CLU-902 (T43.4 AC 4) — in both modes, a member this node's registry lists as a witness,
// as ephemeral, or as not eligible, or does not list, is refused even when it announces primary.
#[test]
fn clu_902_witness_ephemeral_and_ineligible_members_never_order() {
    for (id, why) in [
        ("wit", Reason::Witness),
        ("pod", Reason::Ephemeral),
        ("plain", Reason::NotEligible),
        ("stranger", Reason::NotRegistered),
    ] {
        let mut s = snap();
        let mut m = member(id, true, 5);
        m.update.rollout = Some(record());
        s.members = vec![m, member("pi-c", false, 5)];
        assert_eq!(check_step(&s, id, &order()), Err(why.clone()), "{id}");
        assert_eq!(check_job_verb(&s, id, &job_order()), Err(why), "{id}");
    }
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1124 point 11) — an emergency primary (a GitOps cluster's member
// that is not Git-managed) never orders updates; a Git-managed primary does.
#[test]
fn clu_902_an_emergency_primary_never_orders() {
    let mut s = snap();
    s.authority_gitops = true;
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::EmergencyPrimary)
    );
    s.members[0].config_source = "gitops".into();
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));
}

// REQ: CLU-902 (T43.4 AC 4) — a step the record does not name for this node (another number,
// another rollout, another epoch's stamp, no record, this node skipped) is refused.
#[test]
fn clu_902_a_step_the_record_does_not_name_is_refused() {
    let s = snap();
    let other_step = Order { step: 1, ..order() };
    assert_eq!(
        check_step(&s, "pi-a", &other_step),
        Err(Reason::NotThisStep)
    );
    let other_rollout = Order {
        rollout: "r2".into(),
        ..order()
    };
    assert_eq!(
        check_step(&s, "pi-a", &other_rollout),
        Err(Reason::NoRecord)
    );
    let mut s2 = snap();
    s2.members[0].update.rollout.as_mut().unwrap().epoch = 4;
    assert_eq!(check_step(&s2, "pi-a", &order()), Err(Reason::NoRecord));
    let mut s3 = snap();
    s3.members[0].update.rollout = None;
    assert_eq!(check_step(&s3, "pi-a", &order()), Err(Reason::NoRecord));
    let mut s4 = snap();
    s4.members[0].update.rollout.as_mut().unwrap().current = 1;
    assert_eq!(check_step(&s4, "pi-a", &order()), Err(Reason::NotThisStep));
    let mut s5 = snap();
    s5.members[0].update.rollout.as_mut().unwrap().steps[1].skipped = true;
    assert_eq!(check_step(&s5, "pi-a", &order()), Err(Reason::NotThisStep));
}

// REQ: CLU-902 (T43.4 AC 4) — `update.commit` and `update.restore` for a job ID the record does
// not name (or none) change nothing: refused before the helper is asked.
#[test]
fn clu_902_a_job_verb_for_another_job_is_refused() {
    let s = job_snap();
    for job in [
        Some(JOB_C.to_owned()),
        Some("d".repeat(32)),
        None,
        Some(String::new()),
    ] {
        let o = Order {
            job: job.clone(),
            ..order()
        };
        assert_eq!(
            check_job_verb(&s, "pi-a", &o),
            Err(Reason::JobNotNamed),
            "{job:?}"
        );
    }
    // The same job ID from a replica is still refused for the sender.
    assert_eq!(
        check_job_verb(&s, "pi-c", &job_order()),
        Err(Reason::NotPrimary)
    );
}

// REQ: CLU-902 (T43.4 AC 4) — another member's heartbeat showing a job `downloading`, or one in
// probation (any mid-job state), refuses the step; a terminal job does not.
#[test]
fn clu_902_another_member_mid_job_refuses_the_step() {
    for state in [
        "downloading",
        "verifying",
        "installing",
        "waiting_ready",
        "probation",
    ] {
        let mut s = snap();
        mid(&mut s.members[1], state, JOB_C);
        assert_eq!(
            check_step(&s, "pi-a", &order()),
            Err(Reason::MemberMidJob("pi-c".into())),
            "{state}"
        );
    }
    for state in ["committed", "restored", "refused", "failed"] {
        let mut s = snap();
        mid(&mut s.members[1], state, JOB_C);
        assert_eq!(check_step(&s, "pi-a", &order()), Ok(()), "{state}");
    }
    // The primary's own claim counts too.
    let mut s = snap();
    mid(&mut s.members[0], "probation", "e".repeat(32).as_str());
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::MemberMidJob("pi-a".into()))
    );
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1124 points 11 and 17) — a member the stamped record marks skipped
// that reports probation, and a claim for one job ID first seen more than 3 hours ago by this
// node's clock, do not make the node refuse.
#[test]
fn clu_902_skipped_members_and_old_claims_are_ignored() {
    let mut s = snap();
    let mut d = member("pi-d", false, 5);
    mid(&mut d, "probation", "d".repeat(32).as_str());
    s.registry.push(rec("pi-d", true, false, false));
    s.members.push(d);
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::MemberMidJob("pi-d".into()))
    );
    s.members[0]
        .update
        .rollout
        .as_mut()
        .unwrap()
        .steps
        .push(UpdateStepMsg {
            number: 3,
            node_id: "pi-d".into(),
            state: "skipped".into(),
            job_id: String::new(),
            skipped: true,
            ..UpdateStepMsg::default()
        });
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));

    // A claim first seen 3 hours ago is ignored; one first seen just under is not.
    let mut s = snap();
    mid(&mut s.members[1], "downloading", JOB_C);
    let key = ("pi-c".to_owned(), JOB_C.to_owned());
    s.claims.insert(key.clone(), NOW - order::CLAIM_MAX_MS + 1);
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::MemberMidJob("pi-c".into()))
    );
    s.claims.insert(key, NOW - order::CLAIM_MAX_MS);
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));
}

// REQ: CLU-902 (ADR-1124 point 11) — the first sighting of each claim is kept while it is made, a
// new job ID starts its own clock, and an ended claim is forgotten.
#[test]
fn clu_902_claims_are_clocked_from_their_first_sighting() {
    let mut claims = HashMap::new();
    let mut c = member("pi-c", false, 5);
    mid(&mut c, "downloading", JOB_C);
    observe_claims(&mut claims, std::slice::from_ref(&c), 1_000);
    observe_claims(&mut claims, std::slice::from_ref(&c), 9_000);
    assert_eq!(claims[&("pi-c".to_owned(), JOB_C.to_owned())], 1_000);
    mid(&mut c, "probation", "f".repeat(32).as_str());
    observe_claims(&mut claims, std::slice::from_ref(&c), 10_000);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[&("pi-c".to_owned(), "f".repeat(32))], 10_000);
    mid(&mut c, "committed", "f".repeat(32).as_str());
    observe_claims(&mut claims, std::slice::from_ref(&c), 11_000);
    assert!(claims.is_empty());
}

// REQ: CLU-902 (T43.4 AC 4, design 6.1) — the step is refused when no other full member serves DNS
// out of maintenance: the others down, not ready, in maintenance, or only a witness or a pod.
#[test]
fn clu_902_no_other_member_serving_dns_refuses_the_step() {
    type Change = fn(&mut Member);
    let cases: [(&str, Change); 3] = [
        ("not ready", |m| m.ready = false),
        ("disconnected", |m| m.connected = false),
        ("in maintenance", |m| {
            m.maintenance = Some(MaintenanceWindow {
                until_ms: NOW + 60_000,
                since_ms: NOW - 1,
                reason: "x".into(),
                by: "op".into(),
                ..MaintenanceWindow::default()
            });
        }),
    ];
    for (what, f) in cases {
        let mut s = snap();
        // The primary is the only other DNS node besides pi-c; take it out as well.
        s.members[0].ready = false;
        f(&mut s.members[1]);
        assert_eq!(
            check_step(&s, "pi-a", &order()),
            Err(Reason::NoOtherDns),
            "{what}"
        );
    }
    // The primary serving is enough.
    let mut s = snap();
    s.members[1].ready = false;
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));
    // A witness and an ephemeral pod that serve do not count.
    let mut s = snap();
    s.members[0].ready = false;
    s.members[1] = member("wit", false, 5);
    s.members.push(member("pod", false, 5));
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::NoOtherDns));
}

// REQ: API-910, CLU-902 (T43.4 AC 5) — the switch the UI sets off (or the files') makes the node
// refuse the cluster's order.
#[test]
fn api_910_from_ui_off_refuses_the_order() {
    let mut s = snap();
    s.from_ui = false;
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::UpdatesOff));
}

// REQ: CLU-902 (ADR-1124 point 11) — the primary's own step in place is taken only while it is the
// primary (not an emergency one) holding its lease, at its epoch, by its own record.
#[test]
fn clu_902_the_primarys_own_order() {
    let mut s = snap();
    s.me = "pi-a".into();
    s.role = Role::Primary;
    s.lease = true;
    s.members = vec![member("pi-b", false, 5), member("pi-c", false, 5)];
    let mut r = record();
    r.steps[1].node_id = "pi-a".into();
    s.own_record = Some(r);
    assert_eq!(check_step(&s, "pi-a", &order()), Ok(()));
    for (role, lease, epoch) in [
        (Role::Emergency, true, 5),
        (Role::Replica, true, 5),
        (Role::Primary, false, 5),
        (Role::Primary, true, 4),
    ] {
        let mut t = s.clone();
        t.role = role;
        t.lease = lease;
        let o = Order { epoch, ..order() };
        assert_eq!(
            check_step(&t, "pi-a", &o),
            Err(Reason::NotPrimaryHere),
            "{role:?} {lease} {epoch}"
        );
    }
}

fn status_json(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let p = dir.join("status.json");
    std::fs::write(&p, body).unwrap();
    p
}

// REQ: OPS-903 (T43.4) — `status.json` is read leniently (a newer helper's fields skipped), and a
// file that does not parse, or is too large, reads as none.
#[test]
fn ops_903_status_json_is_read_leniently() {
    let dir = tempfile::tempdir().unwrap();
    let p = status_json(
        dir.path(),
        r#"{"version":1,"helper_version":"1.4.0","units":1,"switches":{"marker":true,"file":false,"environment":false,"future":1},
            "index":"https://example.org/r.json","index_date":"2026-11-29","job":{"id":"aa","verb":"install","origin":"helper",
            "state":"probation","code":null,"sentence":"","from_version":"1.3.0","from_commit":"x","to_version":"1.4.0",
            "to_commit":"y","started":100,"ended":null,"probation_until":5500,"new_field":true},"last_refusal":null,"more":[]}"#,
    );
    let v = read_status(&p).unwrap();
    assert!(v.switches.marker);
    let job = v.job.as_ref().unwrap();
    assert_eq!(job.probation(), Some(5500));
    assert!(job.mid_job());
    std::fs::write(&p, "not json").unwrap();
    assert_eq!(read_status(&p), None);
    std::fs::write(&p, vec![b' '; 300 * 1024]).unwrap();
    assert_eq!(read_status(&p), None);
    assert_eq!(read_status(&dir.path().join("missing.json")), None);
}

// REQ: OPS-903, CLU-902 (T43.4 AC 2, the node's part) — a job the helper restored is reported as
// `restored` with the helper's code (`start_failed`, `service_failed`) in the heartbeat and the API,
// and a committed one with no probation's end.
#[test]
fn ops_903_a_restored_job_is_reported_with_its_code() {
    let dir = tempfile::tempdir().unwrap();
    for code in ["start_failed", "service_failed"] {
        let p = status_json(
            dir.path(),
            &format!(
                r#"{{"version":1,"helper_version":"1.3.0","units":1,"job":{{"id":"aa","origin":"helper","state":"restored",
                "code":"{code}","sentence":"x","from_version":"1.3.0","to_version":"1.4.0","started":100,"ended":200}}}}"#
            ),
        );
        let v = derive(true, true, Probe::Answered, read_status(&p), true, None);
        let j = job_msg(&v).unwrap();
        assert_eq!((j.state.as_str(), j.code.as_str()), ("restored", code));
        assert_eq!(j.probation_until_s, 0);
        assert!(!v.job().unwrap().mid_job());
        let api = api_status(&v).job.unwrap();
        assert_eq!(api.code.as_deref(), Some(code));
        assert_eq!(v.probation_until(), None);
    }
}

fn status_with(units: u32, marker: bool, file: bool, environment: bool) -> StatusView {
    StatusView {
        version: 1,
        helper_version: "1.4.0".into(),
        units,
        switches: view::Switches {
            marker,
            file,
            environment,
        },
        ..StatusView::default()
    }
}

// REQ: OPS-903, CLU-902 (T43.4 AC 3, AC 5, design 6.2) — the helper's state as the heartbeat
// carries it: no socket is absent, a failed connection unreachable, any switch off (by which, the
// node's own included), old units outdated, else present; a container is always absent.
#[test]
fn ops_903_the_helper_state_and_its_switches() {
    let st = |s: Option<StatusView>, sock: bool, probe: Probe, ui: bool| {
        derive(true, sock, probe, s, ui, None)
    };
    assert_eq!(
        st(None, false, Probe::Unknown, true).state,
        HelperState::Absent
    );
    assert_eq!(
        derive(
            false,
            true,
            Probe::Answered,
            Some(status_with(UNITS_VERSION, false, false, false)),
            true,
            None
        )
        .state,
        HelperState::Absent
    );
    assert_eq!(
        st(
            Some(status_with(UNITS_VERSION, false, false, false)),
            true,
            Probe::Failed,
            true
        )
        .state,
        HelperState::Unreachable
    );
    let off = st(
        Some(status_with(UNITS_VERSION, false, true, false)),
        true,
        Probe::Answered,
        true,
    );
    assert_eq!(off.state, HelperState::Off);
    assert_eq!(off.off_by, vec!["file"]);
    let off = st(
        Some(status_with(UNITS_VERSION, true, false, true)),
        true,
        Probe::Answered,
        false,
    );
    assert_eq!(off.off_by, vec!["marker", "environment", "ui"]);
    assert_eq!(
        st(
            Some(status_with(0, false, false, false)),
            true,
            Probe::Answered,
            true
        )
        .state,
        HelperState::UnitsOutdated
    );
    // REQ: OPS-903 (ADR-1125 point 30) — units version 2 (no restart of a tripped socket) is
    // outdated for this binary too.
    assert_eq!(
        st(
            Some(status_with(2, false, false, false)),
            true,
            Probe::Answered,
            true
        )
        .state,
        HelperState::UnitsOutdated
    );
    // REQ: OPS-903 (ADR-1125 point 26) — units version 1 (its services start without
    // CAP_SETUID) is outdated for this binary: the node shows the root command that writes
    // version 2.
    assert_eq!(
        st(
            Some(status_with(1, false, false, false)),
            true,
            Probe::Answered,
            true
        )
        .state,
        HelperState::UnitsOutdated
    );
    let present = st(
        Some(status_with(UNITS_VERSION, false, false, false)),
        true,
        Probe::Answered,
        true,
    );
    assert_eq!(present.state, HelperState::Present);
    let msg = helper_msg(&present);
    assert_eq!(msg.state, "present");
    assert_eq!(msg.helper_version, "1.4.0");
    assert_eq!(msg.units, UNITS_VERSION);
    let api = api_status(&off);
    assert!(api.switches.marker && api.switches.environment && !api.switches.file);
    assert!(!api.from_ui);
}

// REQ: OPS-903 (T43.4 AC 7, design 7.2) — `how()` for a native node: the one-time command when the
// helper is absent (with `--channel edge` on edge, kept for nodes on older builds), the sockets'
// restart command when it is unreachable, the root lock's wording when root turned it off, the
// switch's when only the UI did; containers and Helm keep today's text.
#[test]
fn ops_903_how_words_the_step_by_the_helper() {
    let v = |s: Option<StatusView>, sock: bool, probe: Probe, ui: bool| {
        derive(true, sock, probe, s, ui, None)
    };
    let absent = v(None, false, Probe::Unknown, true);
    let edge = how("native", "edge", Some(&absent));
    assert!(
        edge.contains("Run this once on it: sudo wrendns self-update --channel edge --restart"),
        "{edge}"
    );
    assert!(edge.contains("update helper"), "{edge}");
    let stable = how("native", "stable", Some(&absent));
    assert!(
        stable.contains("sudo wrendns self-update --restart"),
        "{stable}"
    );
    assert!(!stable.contains("--channel"), "{stable}");
    let unreachable = v(
        Some(status_with(UNITS_VERSION, false, false, false)),
        true,
        Probe::Failed,
        true,
    );
    let t = how("native", "stable", Some(&unreachable));
    assert!(
        t.contains("sudo systemctl restart wrendns-update.socket wrendns-update-job.socket"),
        "{t}"
    );
    // REQ: OPS-903 (ADR-1125 point 30) — the note says a tripped socket comes back by itself and
    // where root sees the sockets' state.
    assert!(
        t.contains("starts again by itself within about a minute"),
        "{t}"
    );
    assert!(t.contains("sudo wrendns update-helper status"), "{t}");
    let locked = v(
        Some(status_with(UNITS_VERSION, true, false, false)),
        true,
        Probe::Answered,
        true,
    );
    let t = how("native", "stable", Some(&locked));
    assert!(t.contains("locked off on this node by root"), "{t}");
    assert!(t.contains("sudo wrendns update-helper disable"), "{t}");
    let ui_off = v(
        Some(status_with(UNITS_VERSION, false, false, false)),
        true,
        Probe::Answered,
        false,
    );
    let t = how("native", "stable", Some(&ui_off));
    assert!(t.contains("Allow updates from the web UI"), "{t}");
    let outdated = v(
        Some(status_with(0, false, false, false)),
        true,
        Probe::Answered,
        true,
    );
    assert!(how("native", "edge", Some(&outdated)).contains("--channel edge --restart"));
    let present = v(
        Some(status_with(UNITS_VERSION, false, false, false)),
        true,
        Probe::Answered,
        true,
    );
    let t = how("native", "stable", Some(&present));
    assert!(t.contains("update helper is installed"));
    // REQ: OPS-903 (ADR-1125 point 31) - with the helper present the button is the way: the sentence
    // names it, and the command is not part of it.
    assert!(t.contains("Update cluster"), "{t}");
    assert!(!t.contains("self-update"), "{t}");
    assert_eq!(
        how("container", "edge", Some(&absent)),
        crate::updates::how("container", "edge")
    );
    assert_eq!(
        how("helm", "stable", None),
        crate::updates::how("helm", "stable")
    );
    assert_eq!(
        how("native", "stable", None),
        crate::updates::how("native", "stable")
    );
}

/// A fake helper socket: answers each connection with the next line of `answers` and records the
/// request lines it got.
fn fake_helper(
    path: &std::path::Path,
    answers: Vec<&'static str>,
) -> Arc<std::sync::Mutex<Vec<String>>> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let got = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let seen = Arc::clone(&got);
    tokio::spawn(async move {
        for a in answers {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let (r, mut w) = s.into_split();
            let mut line = String::new();
            let _ = tokio::io::BufReader::new(r).read_line(&mut line).await;
            seen.lock().unwrap().push(line.trim_end().to_owned());
            if !a.is_empty() {
                let _ = w.write_all(format!("{a}\n").as_bytes()).await;
            }
        }
    });
    got
}

fn test_paths(dir: &std::path::Path) -> Paths {
    Paths {
        main_socket: dir.join("main.sock"),
        job_socket: dir.join("job.sock"),
        status: dir.join("status.json"),
        busy_reads: 3,
        busy_every: std::time::Duration::from_millis(20),
    }
}

// REQ: OPS-903, CLU-902 (T43.4 AC 1, the library part) — the node's install call sends the closed
// request (`install` with `expect`, nothing else), returns the helper's job ID, its refusal with
// the code, and `helper_missing` with no socket.
#[tokio::test]
async fn ops_903_the_install_call_asks_the_helper() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    assert_eq!(
        install_at(&p, "1.4.0").await,
        Err(InstallError::NoAnswer(client::AskError::Missing))
    );
    let got = fake_helper(
        &p.main_socket,
        vec![
            r#"{"ok":true,"job":"0123456789abcdef0123456789abcdef"}"#,
            r#"{"ok":false,"code":"disabled","sentence":"updates from the UI are off on this node"}"#,
            "",
        ],
    );
    assert_eq!(
        install_at(&p, "1.4.0").await.unwrap(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        install_at(&p, "1.4.0").await,
        Err(InstallError::Refused {
            code: "disabled".into(),
            sentence: "updates from the UI are off on this node".into()
        })
    );
    assert_eq!(
        install_at(&p, "1.4.0").await,
        Err(InstallError::NoAnswer(client::AskError::NoAnswer))
    );
    let lines = got.lock().unwrap().clone();
    assert_eq!(lines.len(), 3);
    for l in lines {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&l).unwrap(),
            serde_json::json!({"op": "install", "expect": "1.4.0"})
        );
    }
}

// REQ: OPS-903 (T43.4) — a socket that is there and refuses connections reads as unreachable.
#[tokio::test]
async fn ops_903_a_refusing_socket_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("main.sock");
    // A listener bound then dropped leaves the socket file with nobody accepting.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let e = client::ask(&path, &client::status_line(), client::STATUS_WAIT)
        .await
        .unwrap_err();
    assert!(matches!(e, client::AskError::Unreachable(_)), "{e:?}");
    assert_eq!(e.code(), "helper_unreachable");
}

fn sources_with(
    dir: &std::path::Path,
    cluster: Option<Arc<wrendns_cluster::net::Cluster>>,
    serving: bool,
) -> Arc<crate::http::Sources> {
    let mut src = crate::http::tests::sources_in(dir);
    src.cluster = cluster;
    let r = crate::readiness::Readiness::new(false);
    if serving {
        r.set_bound();
    }
    src.readiness = Arc::new(r);
    let db = Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).unwrap());
    let _ = src.auth.set(Arc::new(wrendns_api::auth::Auth::new(
        db,
        wrendns_api::auth::Settings::default(),
    )));
    Arc::new(src)
}

fn lone_primary(dir: &std::path::Path) -> Arc<wrendns_cluster::net::Cluster> {
    let id = wrendns_cluster::node::Identity::init_with(
        &dir.join("node"),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "attic",
        "api",
    )
    .unwrap();
    wrendns_cluster::net::Cluster::new(id, crate::build_info::VERSION)
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1125 point 22c) — a refused order through the RPC handler: answered
// `step_refused` with the reason, audited `update.step_refused` with the sender, and nothing asked
// of the helper (the order of a stranger, a bad body, and the node's own order with no record);
// only the node's own order's refusal reaches the heartbeat's order field.
#[tokio::test]
async fn clu_902_a_refused_order_is_audited_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    let body = serde_json::to_vec(&Order {
        sent_ms: crate::maintenance::now_ms(),
        epoch: c.role().1,
        ..order()
    })
    .unwrap();
    let a = order::handle(
        Arc::clone(&src),
        Arc::clone(&c),
        "stranger".into(),
        order::KIND_STEP.into(),
        body.clone(),
    )
    .await
    .unwrap();
    let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
    assert_eq!(a["ok"], false);
    assert_eq!(a["code"], "step_refused");
    assert_eq!(a["reason"], "not_registered");
    assert_eq!(
        c.local_state().update.order,
        None,
        "a stranger writes no mark"
    );

    let me = c.identity.meta.node_id.clone();
    let a = order::handle(
        Arc::clone(&src),
        Arc::clone(&c),
        me.clone(),
        order::KIND_RESTORE.into(),
        body,
    )
    .await
    .unwrap();
    let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
    assert_eq!(a["reason"], "no_record", "{a}");
    let mark = c.local_state().update.order.unwrap();
    assert_eq!(
        (
            mark.outcome.as_str(),
            mark.code.as_str(),
            mark.rollout_id.as_str()
        ),
        ("refused", "no_record", "r1")
    );
    let a = order::handle(
        Arc::clone(&src),
        Arc::clone(&c),
        me,
        order::KIND_COMMIT.into(),
        br#"{"rollout":"r1","url":"https://x.example/"}"#.to_vec(),
    )
    .await
    .unwrap();
    let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
    assert_eq!(a["reason"], "bad_order", "{a}");

    let rows = src
        .auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 10, Some("update.step_refused"), None)
        .unwrap();
    assert_eq!(rows.len(), 3);
    // The actor is the sending node only: `by` is the sender's word (ADR-1125 point 19k).
    assert!(rows.iter().any(|r| r.detail.contains("not_registered")
        && r.detail.contains("\"sender\":\"stranger\"")
        && r.actor.contains("node stranger")
        && !r.actor.contains("alice")));
    assert!(
        rows.iter()
            .any(|r| r.detail.contains("no_record") && r.detail.contains("update.restore"))
    );
}

// REQ: OPS-903 (T43.4, design 4.6) — the node sends `ready` from its main process once it serves,
// for the job `status.json` shows waiting, on the job socket and only once; reports the helper and
// its job in the heartbeat and the API; and words `how()` by it.
#[tokio::test]
async fn ops_903_the_node_sends_ready_once_it_serves() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    let job = "0123456789abcdef0123456789abcdef";
    std::fs::write(
        &p.status,
        format!(
            r#"{{"version":1,"helper_version":"1.4.0","units":{UNITS_VERSION},"switches":{{"marker":false,"file":false,"environment":false}},
            "job":{{"id":"{job}","origin":"helper","state":"waiting_ready","from_version":"1.3.0","to_version":"1.4.0","started":100}}}}"#
        ),
    )
    .unwrap();
    let main = fake_helper(
        &p.main_socket,
        vec![r#"{"ok":true,"status":null,"note":null}"#; 20],
    );
    let jobs = fake_helper(&p.job_socket, vec![r#"{"ok":true}"#; 5]);
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_with(Arc::clone(&src), p.clone(), true, stop));
    for _ in 0..100 {
        if !jobs.lock().unwrap().is_empty() && c.local_state().update.job.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    stop_tx.send(true).unwrap();
    task.await.unwrap();
    let sent: Vec<serde_json::Value> = jobs
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(sent, vec![serde_json::json!({"op": "ready", "job": job})]);
    assert!(main.lock().unwrap().iter().all(|l| {
        serde_json::from_str::<serde_json::Value>(l).unwrap() == serde_json::json!({"op": "status"})
    }));
    let u = c.local_state().update;
    assert_eq!(u.helper.unwrap().state, "present");
    let j = u.job.unwrap();
    assert_eq!((j.id.as_str(), j.state.as_str()), (job, "waiting_ready"));
    let st = src.update.lock().unwrap().clone();
    assert_eq!(st.helper.unwrap().state, "present");
    assert!(st.how.contains("update helper is installed"), "{}", st.how);
}

// REQ: OPS-903, CLU-902 (T43.4 AC 3) — a node that is not serving yet sends no `ready`; one whose
// helper job is past the start check sends none either.
#[tokio::test]
async fn ops_903_no_ready_before_serving_or_outside_the_start_check() {
    for (serving, state) in [(false, "waiting_ready"), (true, "probation")] {
        let dir = tempfile::tempdir().unwrap();
        let p = test_paths(dir.path());
        std::fs::write(
            &p.status,
            format!(
                r#"{{"version":1,"units":1,"job":{{"id":"aa","state":"{state}","from_version":"1","started":1,"probation_until":99}}}}"#
            ),
        )
        .unwrap();
        let jobs = fake_helper(&p.job_socket, vec![r#"{"ok":true}"#; 5]);
        let src = sources_with(dir.path(), None, serving);
        let (stop_tx, stop) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_with(Arc::clone(&src), p, true, stop));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        stop_tx.send(true).unwrap();
        task.await.unwrap();
        assert!(jobs.lock().unwrap().is_empty(), "{serving} {state}");
        let st = src.update.lock().unwrap().clone();
        let h = st.helper.unwrap();
        assert_eq!(h.state, "absent", "no main socket here");
        if state == "probation" {
            assert_eq!(h.job.unwrap().probation_until_unix_seconds, Some(99));
        }
    }
}

// REQ: CLU-902 (T43.4) — the update fields reach a peer through a real heartbeat path's mark: the
// mark set here is what the next heartbeat carries.
#[test]
fn clu_902_set_update_marks_the_local_state() {
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    c.set_update(|u| {
        *u = UpdateMark {
            helper: Some(helper_msg(&derive(
                true,
                false,
                Probe::Unknown,
                None,
                true,
                None,
            ))),
            ..UpdateMark::default()
        };
    });
    assert_eq!(c.local_state().update.helper.unwrap().state, "absent");
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1124 point 11, design 6.1) — a node that is itself the primary (or
// an emergency primary) takes no order from a peer, even one that announces primary at the same
// epoch, is eligible, and carries a record naming this node's step: on the primary only its own
// order applies.
#[test]
fn clu_902_a_primary_takes_no_order_from_a_peer() {
    for role in [Role::Primary, Role::Emergency] {
        let mut s = job_snap();
        s.role = role;
        s.lease = true;
        assert_eq!(
            check_step(&s, "pi-a", &order()),
            Err(Reason::PrimaryHere),
            "{role:?}"
        );
        assert_eq!(
            check_job_verb(&s, "pi-a", &job_order()),
            Err(Reason::PrimaryHere),
            "{role:?}"
        );
    }
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1125 point 19d) — an emergency primary is recognised from its
// heartbeat's flag too (a promotion after its Hello), whatever the cluster's authority this node
// holds.
#[test]
fn clu_902_an_emergency_primary_by_its_heartbeat_never_orders() {
    let mut s = snap();
    s.members[0].emergency = true;
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::EmergencyPrimary)
    );
    s.members[0].config_source = "gitops".into();
    s.authority_gitops = true;
    assert_eq!(
        check_step(&s, "pi-a", &order()),
        Err(Reason::EmergencyPrimary)
    );
}

// REQ: CLU-902 (ADR-1125 point 19d) — the cluster's configuration authority is read as it is on
// disk at each order: one learned after the process started (a joiner, an authority change) makes
// a non-Git-managed primary an emergency one at once.
#[test]
fn clu_902_the_authority_learned_after_start_counts() {
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    assert!(!order::snapshot(&src, &c).authority_gitops);
    c.identity.save_authority("gitops").unwrap();
    assert!(order::snapshot(&src, &c).authority_gitops);
}

// REQ: CLU-902 (design 6.7, ADR-1125 point 19e) — after Cancel (or a stop, a pause, the end) no
// new step starts, and a step under way (its job reported) or ended never reaches the helper again.
#[test]
fn clu_902_a_rollout_not_running_or_a_step_under_way_starts_nothing() {
    for state in [
        "cancelled",
        "stopped",
        "paused",
        "finished",
        "finished_with_skips",
        "",
    ] {
        let mut s = snap();
        s.members[0].update.rollout.as_mut().unwrap().state = state.into();
        assert_eq!(
            check_step(&s, "pi-a", &order()),
            Err(Reason::RolloutNotRunning),
            "{state}"
        );
    }
    // The job verbs still reach a cancelled rollout's step in progress (design 6.7: it finishes).
    let mut s = job_snap();
    s.members[0].update.rollout.as_mut().unwrap().state = "cancelled".into();
    assert_eq!(
        check_job_verb(&s, "pi-a", &job_order()),
        Ok(JOB_B.to_owned())
    );
    // A step whose job is reported, or which ended, is not awaiting its install.
    assert_eq!(
        check_step(&job_snap(), "pi-a", &order()),
        Err(Reason::NotThisStep)
    );
    for state in order::STEP_ENDED {
        let mut s = snap();
        s.members[0].update.rollout.as_mut().unwrap().steps[1].state = state.into();
        assert_eq!(
            check_step(&s, "pi-a", &order()),
            Err(Reason::NotThisStep),
            "{state}"
        );
    }
}

// REQ: CLU-902 (T43.4 AC 4, ADR-1125 point 19d) — a member that can never be primary (a witness,
// an ephemeral pod, an ineligible or unregistered member) announcing primary at this node's epoch
// does not count: it neither vetoes the known primary's order nor becomes one.
#[test]
fn clu_902_members_that_cannot_be_primary_do_not_count_as_announcing() {
    for id in ["wit", "pod", "plain", "stranger"] {
        let mut s = snap();
        s.members.push(member(id, true, 5));
        assert_eq!(check_step(&s, "pi-a", &order()), Ok(()), "{id}");
    }
    // Two members that may be primary both announcing still give no order.
    let mut s = snap();
    s.members[1].primary = true;
    assert_eq!(check_step(&s, "pi-a", &order()), Err(Reason::TwoPrimaries));
}

// REQ: CLU-902 (ADR-1125 point 19k) — an order whose strings are over their bounds does not parse
// (`bad_order`): a sender cannot fill the audit with a long `by`.
#[test]
fn clu_902_an_orders_strings_are_bounded() {
    let ok = serde_json::to_vec(&order()).unwrap();
    assert!(order::parse(&ok).is_some());
    let at_bound = Order {
        by: "a".repeat(order::ORDER_BY_MAX),
        rollout: "r".repeat(order::ORDER_FIELD_MAX),
        ..order()
    };
    assert!(order::parse(&serde_json::to_vec(&at_bound).unwrap()).is_some());
    let long_by = Order {
        by: "a".repeat(order::ORDER_BY_MAX + 1),
        ..order()
    };
    assert!(order::parse(&serde_json::to_vec(&long_by).unwrap()).is_none());
    for f in [
        Order {
            rollout: "r".repeat(65),
            ..order()
        },
        Order {
            job: Some("j".repeat(65)),
            ..order()
        },
        Order {
            target_version: "1".repeat(65),
            ..order()
        },
        Order {
            target_commit: "c".repeat(65),
            ..order()
        },
    ] {
        assert!(order::parse(&serde_json::to_vec(&f).unwrap()).is_none());
    }
}

// REQ: CLU-902 (ADR-1125 points 19k and 22f) — a refusal is audited at most once a minute per
// sender, order kind and reason; the next row counts the ones left out; another sender, kind or
// reason has its own minute.
#[test]
fn clu_902_refusal_audits_are_limited_per_sender_and_reason() {
    let due = |n| {
        Some(order::Due {
            left_out: n,
            left_out_dropped: 0,
        })
    };
    let s = order::KIND_STEP;
    let mut l = order::RefusalLimit::default();
    assert_eq!(l.due("pi-c", s, "not_primary", 1_000), due(0));
    assert_eq!(l.due("pi-c", s, "not_primary", 2_000), None);
    assert_eq!(l.due("pi-c", s, "not_primary", 60_999), None);
    assert_eq!(l.due("pi-c", s, "stale_order", 3_000), due(0));
    assert_eq!(l.due("pi-d", s, "not_primary", 3_000), due(0));
    assert_eq!(l.due("pi-c", s, "not_primary", 61_000), due(2));
    assert_eq!(l.due("pi-c", s, "not_primary", 61_001), None);
    // The kind is part of the key: a refused `restore` is not hidden by a refused step.
    assert_eq!(
        l.due("pi-c", order::KIND_RESTORE, "not_primary", 61_002),
        due(0)
    );
}

// REQ: CLU-902 (ADR-1125 point 22f) — the refusal table is capped at `KEEP` keys even when every
// key is younger than a minute (the oldest goes, its count carried to the next row), and the member
// of `member_mid_job` is not part of the key, so the members cannot multiply the keys.
#[test]
fn clu_902_the_refusal_table_is_capped() {
    let s = order::KIND_STEP;
    let mut l = order::RefusalLimit::default();
    assert!(l.due("pi-c", s, "member_mid_job:pi-d", 1_000).is_some());
    assert_eq!(l.due("pi-c", s, "member_mid_job:pi-e", 1_001), None);
    assert_eq!(l.len(), 1);
    let mut dropped = 0;
    for i in 0..order::RefusalLimit::KEEP + 10 {
        let d = l.due(&format!("m{i}"), s, "not_primary", 2_000 + i as u64);
        dropped += d.expect("a new key").left_out_dropped;
        assert!(l.len() <= order::RefusalLimit::KEEP, "{i}: {}", l.len());
    }
    assert_eq!(dropped, 1, "the dropped key's left-out count reaches a row");
}

// REQ: CLU-902 (ADR-1125 points 22e and 22f) — the limits belong to the process's `Sources` and
// count by their own clock: two nodes (two tests) never share a minute, and a minute later a row
// is due again; the helper is asked `commit` or `restore` for one job once at a time and at most
// once each 4 s.
#[test]
fn clu_902_the_order_limits_are_per_process_with_their_own_clock() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let clock = Arc::new(AtomicU64::new(1_000));
    let c2 = Arc::clone(&clock);
    let a = order::Limits::with_clock(Box::new(move || c2.load(Ordering::Relaxed)));
    let b = order::Limits::default();
    let s = order::KIND_STEP;
    assert!(a.refusal_due("stranger", s, "not_registered").is_some());
    assert!(b.refusal_due("stranger", s, "not_registered").is_some());
    assert!(a.refusal_due("stranger", s, "not_registered").is_none());
    clock.store(61_000, Ordering::Relaxed);
    assert_eq!(
        a.refusal_due("stranger", s, "not_registered")
            .map(|d| d.left_out),
        Some(1)
    );
    let g = a
        .begin_ask(order::KIND_COMMIT, JOB_B)
        .expect("the first ask");
    assert!(a.begin_ask(order::KIND_COMMIT, JOB_B).is_none(), "waiting");
    assert!(
        a.begin_ask(order::KIND_RESTORE, JOB_B).is_some(),
        "another verb"
    );
    drop(g);
    assert!(a.begin_ask(order::KIND_COMMIT, JOB_B).is_none(), "4 s");
    clock.store(61_000 + order::JOB_ASK_EVERY_MS, Ordering::Relaxed);
    assert!(a.begin_ask(order::KIND_COMMIT, JOB_B).is_some());
}

// REQ: CLU-902 (ADR-1125 point 22c) — a refusal reaches the heartbeat's order field only for this
// node's own order or one from the member it knows as primary; on a node that is itself primary,
// only its own.
#[test]
fn clu_902_only_the_known_primarys_refusals_are_marked() {
    let s = snap();
    assert!(order::marks(&s, "pi-a"));
    assert!(order::marks(&s, "pi-b"));
    for peer in ["pi-c", "wit", "pod", "plain", "stranger"] {
        assert!(!order::marks(&s, peer), "{peer}");
    }
    let mut s = snap();
    s.members[1].primary = true;
    assert!(!order::marks(&s, "pi-a"), "two announce: no known primary");
    for role in [Role::Primary, Role::Emergency] {
        let mut s = snap();
        s.role = role;
        assert!(!order::marks(&s, "pi-a"), "{role:?}");
        assert!(order::marks(&s, "pi-b"));
    }
}

// REQ: CLU-902 (ADR-1125 point 22d) — a body that does not parse and a stale order are refused
// before anything is read from disk (no snapshot); the authority is read from `cluster.json` alone
// (a node whose key cannot be read still sees an authority learned later), and one that cannot be
// read is taken as Git, never the copy from the start.
#[tokio::test]
async fn clu_902_cheap_refusals_read_nothing_and_the_authority_is_read_alone() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    let stale = serde_json::to_vec(&Order {
        sent_ms: crate::maintenance::now_ms() - 120_000,
        ..order()
    })
    .unwrap();
    for (body, reason) in [
        (b"{\"rollout\":".to_vec(), "bad_order"),
        (stale, "stale_order"),
    ] {
        let a = order::handle(
            Arc::clone(&src),
            Arc::clone(&c),
            "pi-x".into(),
            order::KIND_STEP.into(),
            body,
        )
        .await
        .unwrap();
        let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(a["reason"], reason);
    }
    assert_eq!(src.update_limits.snapshots.load(Ordering::Relaxed), 0);
    assert_eq!(c.local_state().update.order, None);
    // The key and the certificates are not read: with the key gone, a Git authority written after
    // the start still counts.
    c.identity.save_authority("gitops").unwrap();
    std::fs::remove_file(dir.path().join("node/cluster/node.key")).unwrap();
    assert!(order::snapshot(&src, &c).authority_gitops);
    assert_eq!(src.update_limits.snapshots.load(Ordering::Relaxed), 1);
    std::fs::write(dir.path().join("node/cluster/cluster.json"), b"{").unwrap();
    assert!(
        order::snapshot(&src, &c).authority_gitops,
        "unreadable: the cautious side"
    );
}

// REQ: CLU-902 (ADR-1125 points 19k and 22c) — a flood of refused orders from one sender writes one
// audit row a minute and never touches the heartbeat's order field (each change of it would send a
// heartbeat on every stream).
#[tokio::test]
async fn clu_902_a_flood_of_refused_orders_writes_one_row() {
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    for step in 1..=20 {
        let body = serde_json::to_vec(&Order {
            sent_ms: crate::maintenance::now_ms(),
            step,
            ..order()
        })
        .unwrap();
        let a = order::handle(
            Arc::clone(&src),
            Arc::clone(&c),
            "flooder".into(),
            order::KIND_STEP.into(),
            body,
        )
        .await
        .unwrap();
        let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(a["reason"], "not_registered");
        assert_eq!(c.local_state().update.order, None);
    }
    let rows = src
        .auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 50, Some("update.step_refused"), None)
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|r| r.detail.contains("\"sender\":\"flooder\""))
            .count(),
        1
    );
}

// REQ: CLU-902, OPS-903 (ADR-1125 point 19k) — the helper's refusal of an order the node took is
// audited as `update.step_refused` with the reason `helper_refused` and the helper's code, and
// reaches the heartbeat's order field: the `update.node.install` row (`asked`) is not left alone.
#[tokio::test]
async fn clu_902_a_helper_refusal_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    let answer: Result<serde_json::Value, client::AskError> = Ok(serde_json::json!({
        "ok": false, "code": "rate_limited", "sentence": "at most one request a minute"
    }));
    order::note_answer(
        &src,
        Some(&c),
        "pi-a",
        &order(),
        order::KIND_STEP,
        &answer,
        "job",
    )
    .await;
    let mark = c.local_state().update.order.unwrap();
    assert_eq!(
        (mark.outcome.as_str(), mark.code.as_str()),
        ("helper_refused", "rate_limited")
    );
    let rows = src
        .auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 10, Some("update.step_refused"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].detail.contains("\"reason\":\"helper_refused\""));
    assert!(rows[0].detail.contains("\"code\":\"rate_limited\""));
    // REQ: CLU-902 (ADR-1125 point 22e) — the same refusal again within the minute writes no row.
    order::note_answer(
        &src,
        Some(&c),
        "pi-a",
        &order(),
        order::KIND_STEP,
        &answer,
        "job",
    )
    .await;
    assert_eq!(
        src.auth
            .get()
            .unwrap()
            .state()
            .audit_page(None, 10, Some("update.step_refused"), None)
            .unwrap()
            .len(),
        1
    );
    // An answer that is not a refusal writes nothing more.
    let fine: Result<serde_json::Value, client::AskError> =
        Ok(serde_json::json!({"ok": true, "job": JOB_B}));
    order::note_answer(
        &src,
        Some(&c),
        "pi-a",
        &order(),
        order::KIND_STEP,
        &fine,
        "job",
    )
    .await;
    let rows = src
        .auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 10, Some("update.step_refused"), None)
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(c.local_state().update.order.unwrap().job_id, JOB_B);
}

// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 19f) — before the cluster's streams open, the
// node seeds its heartbeat's job from `status.json`, so a node its helper just restarted is mid-job
// from its first heartbeat; nothing on a container or Helm install, nor without a job.
#[test]
fn clu_902_the_first_heartbeat_carries_the_helpers_job() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    std::fs::write(
        &p.status,
        r#"{"version":1,"units":1,"job":{"id":"0123456789abcdef0123456789abcdef","state":"waiting_ready","from_version":"1.3.0","to_version":"1.4.0","started":100}}"#,
    )
    .unwrap();
    let c = lone_primary(dir.path());
    seed_at(&p, false, &c);
    assert_eq!(c.local_state().update.job, None);
    seed_at(&p, true, &c);
    let j = c.local_state().update.job.unwrap();
    assert_eq!(
        (j.id.as_str(), j.state.as_str()),
        ("0123456789abcdef0123456789abcdef", "waiting_ready")
    );
    let other = tempfile::tempdir().unwrap();
    let c2 = lone_primary(other.path());
    seed_at(&test_paths(other.path()), true, &c2);
    assert_eq!(c2.local_state().update.job, None);
}

// REQ: CLU-902 (ADR-1124 point 13, design 6.4 step 2, ADR-1125 point 21j) — which of the helper's
// answers to an install end the step's window: a refusal, a missing or unreachable socket; never
// `busy` (a job is already under way) nor a connection that ended without an answer or timed out.
#[test]
fn clu_902_which_install_answers_end_the_steps_window() {
    let ans = |v: serde_json::Value| -> Result<serde_json::Value, client::AskError> { Ok(v) };
    assert!(!order::refusal_ends_window(&ans(serde_json::json!({
        "ok": false, "code": "busy", "sentence": "a job is under way"
    }))));
    assert!(order::refusal_ends_window(&ans(serde_json::json!({
        "ok": false, "code": "disabled", "sentence": "off"
    }))));
    assert!(!order::refusal_ends_window(&ans(
        serde_json::json!({"ok": true, "job": JOB_B})
    )));
    assert!(order::refusal_ends_window(&Err(client::AskError::Missing)));
    assert!(order::refusal_ends_window(&Err(
        client::AskError::Unreachable("refused".into())
    )));
    assert!(!order::refusal_ends_window(&Err(
        client::AskError::NoAnswer
    )));
    assert!(!order::refusal_ends_window(&Err(client::AskError::Bad(
        "no answer in time".into()
    ))));
}

/// Waits (at most 5 s) until `f` holds.
async fn until(f: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if f() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    f()
}

// REQ: CLU-902, OPS-903 (T43.5 AC 15, design 6.5) — a single node's own order, through its own
// handler: judged against its own record (a step the record does not name asks nothing and writes
// no window); its step's window, owned by the rollout, written before its own helper is asked the
// closed `install` line; the helper's `busy` keeps the window, its refusal ends it.
#[tokio::test]
async fn clu_902_a_single_nodes_own_order() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    let src = sources_with(dir.path(), None, true);
    let single = UpdateRolloutMsg {
        id: "r1".into(),
        epoch: 1,
        rev: 2,
        state: "running".into(),
        current: 1,
        steps: vec![UpdateStepMsg {
            number: 1,
            node_id: "local".into(),
            state: "ordered".into(),
            ..UpdateStepMsg::default()
        }],
        ..UpdateRolloutMsg::default()
    };
    let body = |step: u32| {
        serde_json::to_vec(&Order {
            step,
            epoch: 1,
            sent_ms: crate::maintenance::now_ms(),
            ..order()
        })
        .unwrap()
    };
    let got = fake_helper(
        &p.main_socket,
        vec![
            r#"{"ok":false,"code":"busy","sentence":"a job is under way"}"#,
            r#"{"ok":false,"code":"disabled","sentence":"updates are off"}"#,
        ],
    );
    let ask = |step: u32| {
        order::handle_local_at(
            Arc::clone(&src),
            "local".into(),
            single.clone(),
            order::KIND_STEP.into(),
            body(step),
            p.clone(),
        )
    };
    let window = || src.maintenance.current(crate::maintenance::now_ms());
    let a = ask(2).await;
    assert_eq!(
        (a["code"].as_str(), a["reason"].as_str()),
        (Some("step_refused"), Some("not_this_step")),
        "{a}"
    );
    assert!(window().is_none(), "no window for a step not named");
    assert!(got.lock().unwrap().is_empty(), "nothing asked");
    let a = ask(1).await;
    assert_eq!(a, serde_json::json!({"ok": true, "outcome": "asked"}));
    let w = window().expect("the step's window");
    assert_eq!(w.update.as_deref(), Some("r1"));
    assert!(until(|| got.lock().unwrap().len() == 1).await);
    assert_eq!(got.lock().unwrap()[0], client::install_line("1.4.0"));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        window().is_some(),
        "busy: a job is under way, the window stays"
    );
    let a = ask(1).await;
    assert_eq!(a["ok"], true);
    assert!(until(|| got.lock().unwrap().len() == 2).await);
    assert!(until(|| window().is_none()).await, "the refusal ends it");
}

// REQ: CLU-902 (ADR-1125 point 22e) — a `commit` repeated for the same job within 4 s is refused
// `order_repeated` without asking the helper again or writing a second `update.node.commit` row,
// and leaves the first answer's order mark; `extend` is never limited.
#[tokio::test]
async fn clu_902_a_repeated_commit_asks_the_helper_once() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    let src = sources_with(dir.path(), None, true);
    let single = UpdateRolloutMsg {
        id: "r1".into(),
        epoch: 1,
        rev: 2,
        state: "running".into(),
        current: 1,
        steps: vec![UpdateStepMsg {
            number: 1,
            node_id: "local".into(),
            state: "committing".into(),
            job_id: JOB_B.into(),
            ..UpdateStepMsg::default()
        }],
        ..UpdateRolloutMsg::default()
    };
    let got = fake_helper(&p.job_socket, vec![r#"{"ok":true}"#; 4]);
    let ask = |kind: &'static str| {
        let body = serde_json::to_vec(&Order {
            step: 1,
            epoch: 1,
            job: Some(JOB_B.into()),
            sent_ms: crate::maintenance::now_ms(),
            ..order()
        })
        .unwrap();
        order::handle_local_at(
            Arc::clone(&src),
            "local".into(),
            single.clone(),
            kind.into(),
            body,
            p.clone(),
        )
    };
    let a = ask(order::KIND_COMMIT).await;
    assert_eq!(a["ok"], true, "{a}");
    let a = ask(order::KIND_COMMIT).await;
    assert_eq!(
        (a["code"].as_str(), a["reason"].as_str()),
        (Some("step_refused"), Some("order_repeated")),
        "{a}"
    );
    assert_eq!(got.lock().unwrap().len(), 1, "the helper was asked once");
    let auth = src.auth.get().unwrap();
    let commits = auth
        .state()
        .audit_page(None, 10, Some("update.node.commit"), None)
        .unwrap();
    assert_eq!(commits.len(), 1);
    // `extend` twice: both reach the helper.
    assert_eq!(ask(order::KIND_EXTEND).await["ok"], true);
    assert_eq!(ask(order::KIND_EXTEND).await["ok"], true);
    assert_eq!(got.lock().unwrap().len(), 3);
}

// REQ: CLU-902 (ADR-1125 points 21j and 22b) — after `busy`, the window ends only when every read of
// `status.json` over the re-read time still names a job from before the window: an ended job of
// the last update, then this step's job appearing on a later read (its install was still in its
// checks under the helper's lock), keeps the window; the old job alone ends it.
#[tokio::test]
async fn clu_902_busy_reads_the_status_again_before_ending_the_window() {
    use crate::update_node::order::{busy_settles, start_step_window_at};
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    let src = sources_with(dir.path(), None, true);
    let now = crate::maintenance::now_ms();
    let o = Order {
        sent_ms: now,
        ..order()
    };
    start_step_window_at(&src, &o, now).unwrap();
    let job = |state: &str, started_s: u64| {
        format!(
            r#"{{"version":1,"units":1,"job":{{"id":"{JOB_B}","state":"{state}","from_version":"1.3.0","to_version":"1.4.0","started":{started_s}}}}}"#
        )
    };
    let old = job("committed", now / 1000 - 86_400);
    std::fs::write(&p.status, &old).unwrap();
    let writer = {
        let (path, new) = (p.status.clone(), job("downloading", now / 1000));
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            std::fs::write(path, new).unwrap();
        })
    };
    let every = std::time::Duration::from_millis(50);
    assert!(!busy_settles(&src, "r1", &p.status, 10, every).await);
    writer.await.unwrap();
    assert!(src.maintenance.current(now).is_some());
    std::fs::write(&p.status, &old).unwrap();
    assert!(busy_settles(&src, "r1", &p.status, 3, every).await);
    assert!(u128::from(order::BUSY_READS) * order::BUSY_EVERY.as_millis() >= 10_000);
}

// REQ: CLU-902, OPS-010 (ADR-1125 point 23a) — a repeated `update.step` that moves the kept window's
// end writes no new window: `Maintenance::extend`, not `start` (no second `maintenance.entered`
// marker, no "started" line, the starts count unchanged), and the window's start stays.
#[tokio::test]
async fn clu_902_a_repeated_step_order_extends_the_window_without_a_new_one() {
    use crate::update_node::order::{STEP_WINDOW_MS, start_step_window_at};
    let dir = tempfile::tempdir().unwrap();
    let src = sources_with(dir.path(), None, true);
    let now = crate::maintenance::now_ms();
    let o = Order {
        sent_ms: now,
        ..order()
    };
    start_step_window_at(&src, &o, now).unwrap();
    assert_eq!(src.maintenance.starts(), 1);
    let first = src.maintenance.current(now).unwrap();
    start_step_window_at(&src, &o, now + 60_000).unwrap();
    let w = src.maintenance.current(now).unwrap();
    assert_eq!(src.maintenance.starts(), 1, "extended, not started again");
    assert_eq!(w.since_ms, first.since_ms, "the window's start stays");
    assert_eq!(w.until_ms, now + 60_000 + STEP_WINDOW_MS);
    // On disk too: a restart reads the later end.
    let on_disk: crate::maintenance::Window =
        serde_json::from_slice(&std::fs::read(dir.path().join("maintenance.json")).unwrap())
            .unwrap();
    assert_eq!(on_disk.until_ms, w.until_ms);
    // An end already later is left as it is.
    start_step_window_at(&src, &o, now + 30_000).unwrap();
    assert_eq!(src.maintenance.current(now).unwrap().until_ms, w.until_ms);
    src.maintenance.end().unwrap();
    assert!(
        !src.maintenance.extend(now + 1).unwrap(),
        "no window: nothing written"
    );
    assert!(src.maintenance.current(now).is_none());
}

// REQ: CLU-902 (ADR-1125 point 23b) — a well-formed, fresh order from a member that cannot be the
// one this node knows as primary is refused from memory: no snapshot (no read of `cluster.json` and
// `nodes.json` each), the reason the full check gives, from a registry read at most once in 5 s.
#[tokio::test]
async fn clu_902_an_order_from_a_member_that_cannot_be_primary_reads_no_snapshot() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let c = lone_primary(dir.path());
    let src = sources_with(dir.path(), Some(Arc::clone(&c)), true);
    for step in 1..=5 {
        let body = serde_json::to_vec(&Order {
            sent_ms: crate::maintenance::now_ms(),
            epoch: c.role().1,
            step,
            ..order()
        })
        .unwrap();
        let a = order::handle(
            Arc::clone(&src),
            Arc::clone(&c),
            "stranger".into(),
            order::KIND_STEP.into(),
            body,
        )
        .await
        .unwrap();
        let a: serde_json::Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(a["reason"], "not_registered", "{a}");
    }
    assert_eq!(src.update_limits.snapshots.load(Ordering::Relaxed), 0);
    assert_eq!(src.update_limits.registry_reads.load(Ordering::Relaxed), 1);
    // The memory test itself: only a connected member announcing primary at the highest epoch
    // seen, on a node that is not primary, goes on to the full check.
    let s = snap();
    let could = |role: Role, epoch: u64, peer: &str| {
        order::could_be_known_primary(&s.members, &s.me, role, epoch, peer, s.now_ms)
    };
    assert!(could(Role::Replica, s.epoch, "pi-a"));
    for peer in ["pi-c", "stranger", s.me.as_str()] {
        assert!(!could(Role::Replica, s.epoch, peer), "{peer}");
    }
    assert!(!could(Role::Replica, s.epoch + 1, "pi-a"));
    for role in [Role::Primary, Role::Emergency] {
        assert!(!could(role, s.epoch, "pi-a"), "{role:?}");
    }
}

// REQ: CLU-902 (ADR-1125 points 21j, 22b and 23c) — through `take`: the helper answers `busy` to the
// step's install while its `status.json` names a job from before the step's window: after the reads
// the window ends (nothing of that job would end it).
#[tokio::test]
async fn clu_902_take_with_busy_and_an_older_job_ends_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let p = test_paths(dir.path());
    let src = sources_with(dir.path(), None, true);
    let now = crate::maintenance::now_ms();
    let single = UpdateRolloutMsg {
        id: "r1".into(),
        epoch: 1,
        rev: 2,
        state: "running".into(),
        current: 1,
        steps: vec![UpdateStepMsg {
            number: 1,
            node_id: "local".into(),
            state: "ordered".into(),
            ..UpdateStepMsg::default()
        }],
        ..UpdateRolloutMsg::default()
    };
    let old = format!(
        r#"{{"version":1,"units":1,"job":{{"id":"{JOB_B}","state":"committed","from_version":"1.3.0","to_version":"1.4.0","started":{}}}}}"#,
        now / 1000 - 86_400
    );
    std::fs::write(&p.status, old).unwrap();
    let got = fake_helper(
        &p.main_socket,
        vec![r#"{"ok":false,"code":"busy","sentence":"a job is under way"}"#],
    );
    let body = serde_json::to_vec(&Order {
        step: 1,
        epoch: 1,
        sent_ms: now,
        ..order()
    })
    .unwrap();
    let a = order::handle_local_at(
        Arc::clone(&src),
        "local".into(),
        single,
        order::KIND_STEP.into(),
        body,
        p.clone(),
    )
    .await;
    assert_eq!(a, serde_json::json!({"ok": true, "outcome": "asked"}));
    let window = || src.maintenance.current(crate::maintenance::now_ms());
    assert!(window().is_some(), "written before the helper is asked");
    assert!(until(|| got.lock().unwrap().len() == 1).await);
    assert!(
        until(|| window().is_none()).await,
        "busy with a job from before the window: it ends"
    );
}
