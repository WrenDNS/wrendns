// SPDX-License-Identifier: AGPL-3.0-or-later
//! The cluster's update rollout (REQ: CLU-902; CLU-010, CLU-013, OPS-010, CLU-014; T43.5). The
//! plan and the steps are pure functions of the record and of what the primary sees, so the
//! three-node, two-node, five-node and single-node cases run here against a simulated cluster: the
//! orders the primary sends, the nodes' jobs, versions, start times and readiness as their
//! heartbeats would report them, and the clock. The same cases on real systemd containers are the
//! three-node CI job's.

use std::sync::Arc;

use serde_json::json;
use wrendns_cluster::net::MaintenanceWindow;
use wrendns_cluster::wire::{UpdateHelperMsg, UpdateJobMsg, UpdateOrderMsg, UpdateRolloutMsg};

use super::engine::{self, Action, Answer, Memory, rollout_state as rs, step_state as ss};
use super::plan::{self, Kind};
use super::world::{Node, Target, World};
use super::*;
use crate::update_node::order::{KIND_COMMIT, KIND_EXTEND, KIND_RESTORE, KIND_STEP};

const T0: u64 = 1_796_040_000_000;
const OLD: &str = "1.4.0";
const NEW: &str = "1.5.0";
const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
const RISCV: &str = "riscv64gc-unknown-linux-gnu";

fn helper(state: &str) -> UpdateHelperMsg {
    UpdateHelperMsg {
        state: state.into(),
        install: "native".into(),
        channel: "stable".into(),
        target: X86.into(),
        units: 1,
        ..UpdateHelperMsg::default()
    }
}

fn node(id: &str, me: bool) -> Node {
    Node {
        id: id.into(),
        site: "home".into(),
        me,
        connected: true,
        last_seen_ms: T0,
        ready: true,
        version: OLD.into(),
        protocol: 1,
        started_ms: T0 - 3_600_000,
        ui_updates: true,
        helper: Some(helper("present")),
        registered: true,
        eligible: true,
        ..Node::default()
    }
}

fn target() -> Target {
    Target {
        version: NEW.into(),
        commit: "c0ffee1".into(),
        channel: "stable".into(),
        date: "2026-11-30".into(),
        protocol: Some(1),
        upgrade_from: Some("1.3.0".into()),
        assets: [X86, ARM].iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// Three voters with automatic failover: pi-a the primary (this node), pi-b and pi-c replicas.
fn three() -> World {
    World {
        now_ms: T0,
        me: "pi-a".into(),
        clustered: true,
        failover_auto: true,
        epoch: 5,
        leading: true,
        nodes: vec![node("pi-a", true), node("pi-b", false), node("pi-c", false)],
        servfail_pct: 5.0,
        ..World::default()
    }
}

/// A cluster simulated tick by tick.
struct Sim {
    w: World,
    rec: UpdateRolloutMsg,
    mem: Memory,
}

impl Sim {
    fn start(w: World, bake: u32) -> Self {
        let p = plan::plan(&w, &target());
        assert!(p.blockers.is_empty(), "{:?}", p.blockers);
        let rec = new_record(&p, &w, "r1".into(), "alice", "pi-a", "", bake, !w.clustered);
        Self {
            w,
            rec,
            mem: Memory::default(),
        }
    }

    fn n(&mut self, id: &str) -> &mut Node {
        self.w.nodes.iter_mut().find(|n| n.id == id).unwrap()
    }

    fn tick(&mut self) -> Vec<Action> {
        engine::tick(&mut self.rec, &self.w, &mut self.mem)
    }

    /// The clock moves on; the connected nodes keep sending heartbeats.
    fn wait(&mut self, ms: u64) {
        self.w.now_ms += ms;
        let now = self.w.now_ms;
        for n in &mut self.w.nodes {
            if n.connected {
                n.last_seen_ms = now;
            }
        }
    }

    /// Ticks every 5 s for `ms`, returning every order sent.
    fn run(&mut self, ms: u64) -> Vec<Action> {
        let mut out = self.tick();
        let mut left = ms;
        while left > 0 {
            let d = left.min(5_000);
            self.wait(d);
            left -= d;
            out.extend(self.tick());
        }
        out
    }

    fn answer(&mut self, step: u32, kind: &'static str, v: serde_json::Value) {
        self.mem.answers.push(Answer {
            rollout: self.rec.id.clone(),
            step,
            kind,
            result: Ok(v),
        });
    }

    fn job(&mut self, id: &str, state: &str, code: &str) {
        let now_s = self.w.now_ms / 1000;
        let n = self.n(id);
        // A job under way keeps its start; after a closed one the helper starts a new job.
        let started = n
            .job
            .as_ref()
            .filter(|_| n.mid_job() || !["downloading", "verifying"].contains(&state))
            .map_or(now_s, |j| j.started_s);
        n.job = Some(UpdateJobMsg {
            id: format!("job-{id}"),
            state: state.into(),
            code: code.into(),
            from_version: OLD.into(),
            to_version: NEW.into(),
            started_s: started,
            probation_until_s: 0,
        });
    }

    /// The node runs the new release: restarted, serving, its job in probation.
    fn back_on_new(&mut self, id: &str) {
        let now = self.w.now_ms;
        self.job(id, "probation", "");
        let n = self.n(id);
        n.version = NEW.into();
        n.started_ms = now;
        n.ready = true;
        n.maintenance = None;
    }

    fn step(&self, id: &str) -> &wrendns_cluster::wire::UpdateStepMsg {
        self.rec.steps.iter().find(|s| s.node_id == id).unwrap()
    }

    fn number(&self, id: &str) -> u32 {
        self.step(id).number
    }

    /// One node's whole step, the happy path: ordered, asked, downloading, back on the new
    /// release, baked, committed.
    fn update(&mut self, id: &str) {
        let n = self.number(id);
        // The step begins at the tick after the previous one ended.
        let mut acts = self.tick();
        if !acts.contains(&order(id, KIND_STEP, n, None)) {
            self.wait(5_000);
            acts = self.tick();
        }
        assert!(
            acts.contains(&order(id, KIND_STEP, n, None)),
            "{id}: {acts:?} {:?}",
            self.rec
        );
        self.answer(n, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        self.tick();
        assert_eq!(self.step(id).state, ss::INSTALLING);
        self.job(id, "downloading", "");
        self.run(30_000);
        assert_eq!(self.step(id).state, ss::INSTALLING);
        self.back_on_new(id);
        self.tick();
        assert_eq!(self.step(id).state, ss::BAKING, "{:?}", self.rec);
        assert_eq!(self.step(id).job_id, format!("job-{id}"));
        let bake = u64::from(self.rec.bake_secs) * 1000;
        let acts = self.run(bake);
        assert!(
            acts.contains(&order(id, KIND_COMMIT, n, Some(format!("job-{id}")))),
            "{acts:?}"
        );
        assert_eq!(self.step(id).state, ss::COMMITTING);
        self.answer(n, KIND_COMMIT, json!({"ok": true, "helper": {"ok": true}}));
        self.job(id, "committed", "");
        self.tick();
        assert_eq!(self.step(id).state, ss::UPDATED);
    }
}

fn order(node: &str, kind: &'static str, step: u32, job: Option<String>) -> Action {
    Action::Order {
        node: node.into(),
        kind,
        step,
        job,
    }
}

fn kinds(acts: &[Action], kind: &str) -> usize {
    acts.iter()
        .filter(|a| matches!(a, Action::Order { kind: k, .. } if *k == kind))
        .count()
}

fn skip_of<'a>(p: &'a plan::Plan, id: &str) -> Option<&'a plan::Skip> {
    p.skipped.iter().find(|s| s.node == id)
}

// REQ: CLU-902 (T43.5 AC 1, design 6.3) — the order: canary replicas, the other replicas by node,
// witnesses, the primary last (handing over in automatic failover, in place otherwise).
#[test]
fn clu_902_the_plan_orders_canaries_replicas_witnesses_then_the_primary() {
    let mut w = three();
    let mut wit = node("wit", false);
    wit.eligible = false;
    wit.witness = true;
    w.nodes.push(wit);
    w.nodes.push(node("pi-d", false));
    w.canaries = vec!["pi-c".into()];
    let p = plan::plan(&w, &target());
    let order: Vec<(&str, Kind)> = p.steps.iter().map(|s| (s.node.as_str(), s.kind)).collect();
    assert_eq!(
        order,
        vec![
            ("pi-c", Kind::Canary),
            ("pi-b", Kind::Replica),
            ("pi-d", Kind::Replica),
            ("wit", Kind::Witness),
            ("pi-a", Kind::Primary),
        ]
    );
    assert!(!p.steps[4].in_place);
    assert!(p.blockers.is_empty() && !p.dns_gap);
    // Manual failover: the primary updates in place, still last.
    w.failover_auto = false;
    let p = plan::plan(&w, &target());
    assert!(
        p.steps
            .last()
            .is_some_and(|s| s.node == "pi-a" && s.in_place)
    );
    // The record keeps the order and marks the primary's step.
    let rec = new_record(&p, &w, "r1".into(), "alice", "pi-b", "monthly", 300, false);
    assert_eq!(rec.current, 1);
    assert_eq!(rec.steps[0].node_id, "pi-c");
    assert!(
        rec.steps
            .last()
            .is_some_and(|s| s.primary && s.node_id == "pi-a")
    );
    assert_eq!((rec.by.as_str(), rec.entry.as_str()), ("alice", "pi-b"));
}

// REQ: CLU-902 (T43.5 AC 1, ADR-1124 point 14) — every skip reason; offline and maintenance are
// warnings (and skipped steps in the record), the others are not.
#[test]
#[allow(clippy::too_many_lines)] // one case per reason
fn clu_902_every_skip_reason_and_the_warnings() {
    let mut w = three();
    let mut add = |id: &str, f: &dyn Fn(&mut Node)| {
        let mut n = node(id, false);
        f(&mut n);
        w.nodes.push(n);
    };
    add("eph", &|n| {
        n.ephemeral = true;
    });
    add("box", &|n| {
        n.helper.as_mut().unwrap().install = "container".into();
    });
    add("helm", &|n| {
        n.helper.as_mut().unwrap().install = "helm".into();
    });
    add("done", &|n| {
        n.version = NEW.into();
    });
    add("dev", &|n| {
        n.version = "dev".into();
    });
    add("gone", &|n| {
        n.connected = false;
    });
    add("maint", &|n| {
        n.maintenance = Some(MaintenanceWindow {
            until_ms: T0 + 60_000,
            since_ms: T0,
            reason: "SD card swap".into(),
            by: "bob".into(),
            ..MaintenanceWindow::default()
        });
    });
    add("old", &|n| {
        n.ui_updates = false;
    });
    add("t434", &|n| {
        n.helper.as_mut().unwrap().install.clear();
    });
    add("nohelper", &|n| {
        n.helper = Some(helper("absent"));
    });
    add("unreach", &|n| {
        n.helper = Some(helper("unreachable"));
    });
    add("units", &|n| {
        n.helper = Some(helper("units_outdated"));
    });
    add("off", &|n| {
        n.helper = Some(helper("off"));
    });
    add("edge", &|n| {
        n.helper.as_mut().unwrap().channel = "edge".into();
    });
    add("ancient", &|n| {
        n.version = "1.2.0".into();
    });
    add("riscv", &|n| {
        n.helper.as_mut().unwrap().target = RISCV.into();
    });
    add("busy", &|n| {
        n.job = Some(UpdateJobMsg {
            id: "j".into(),
            state: "downloading".into(),
            ..UpdateJobMsg::default()
        });
    });
    let p = plan::plan(&w, &target());
    let want = [
        ("eph", "ephemeral", false),
        ("box", "container", false),
        ("helm", "helm", false),
        ("done", "up_to_date", false),
        ("dev", "up_to_date", false),
        ("gone", "offline", true),
        ("maint", "maintenance", true),
        ("old", "no_ui_updates", false),
        ("t434", "no_ui_updates", false),
        ("nohelper", "helper_absent", false),
        ("unreach", "helper_unreachable", false),
        ("units", "units_outdated", false),
        ("off", "updates_off", false),
        ("edge", "other_channel", false),
        ("ancient", "too_old", false),
        ("riscv", "no_asset", false),
        ("busy", "job_open", false),
    ];
    for (id, reason, warning) in want {
        let k = skip_of(&p, id).unwrap_or_else(|| panic!("{id} not skipped"));
        assert_eq!((k.reason, k.warning), (reason, warning), "{id}");
    }
    assert_eq!(p.steps.len(), 3, "{:?}", p.steps);
    let warned: Vec<&str> = p.warnings().map(|k| k.node.as_str()).collect();
    assert_eq!(warned, vec!["gone", "maint"]);
    // The warnings' members are skipped steps of the record: the rollout ends with skips.
    let rec = new_record(&p, &w, "r1".into(), "alice", "pi-a", "", 300, false);
    let gone = rec.steps.iter().find(|s| s.node_id == "gone").unwrap();
    assert_eq!(
        (gone.state.as_str(), gone.code.as_str()),
        (ss::SKIPPED, "offline")
    );
    assert!(
        !gone.skipped,
        "a warning is not Continue: its claims are not ignored"
    );
    assert!(!rec.steps.iter().any(|s| s.node_id == "box"));
}

// REQ: CLU-902, CLU-010 (T43.5 AC 1, design 6.8, 6.10) — `no_asset` with heartbeats of three
// targets, and `protocol_window` against the members that will not be updated only.
#[test]
fn clu_902_no_asset_for_three_targets_and_the_protocol_window() {
    let mut w = three();
    w.nodes[1].helper.as_mut().unwrap().target = ARM.into();
    w.nodes[2].helper.as_mut().unwrap().target = RISCV.into();
    let p = plan::plan(&w, &target());
    assert_eq!(skip_of(&p, "pi-c").map(|k| k.reason), Some("no_asset"));
    assert!(p.steps.iter().any(|s| s.node == "pi-b"));
    // A target two protocols above a member that stays (a container on protocol 1) is refused.
    let mut w = three();
    let mut c = node("box", false);
    c.helper.as_mut().unwrap().install = "container".into();
    w.nodes.push(c);
    let mut t = target();
    t.protocol = Some(3);
    assert!(plan::plan(&w, &t).blockers.contains(&"protocol_window"));
    t.protocol = Some(2);
    assert!(!plan::plan(&w, &t).blockers.contains(&"protocol_window"));
    // A member already at the target does not hold the window; an index without a protocol reads
    // as one above the primary's.
    w.nodes.last_mut().unwrap().version = NEW.into();
    t.protocol = Some(9);
    assert!(!plan::plan(&w, &t).blockers.contains(&"protocol_window"));
    w.nodes.last_mut().unwrap().version = OLD.into();
    t.protocol = None;
    assert!(!plan::plan(&w, &t).blockers.contains(&"protocol_window"));
}

// REQ: CLU-902, CLU-014 (T43.5 AC 1, ADR-1124 point 12) — `too_few_nodes` for three voters with
// one offline and for two nodes with the replica offline; an emergency primary; a single node's
// DNS gap.
#[test]
fn clu_902_the_plan_refuses_too_few_nodes_an_emergency_primary_and_marks_the_dns_gap() {
    let mut w = three();
    w.nodes[2].connected = false;
    assert!(
        plan::plan(&w, &target())
            .blockers
            .contains(&"too_few_nodes")
    );
    let mut two = three();
    two.failover_auto = false;
    two.nodes.truncate(2);
    assert_eq!(plan::plan(&two, &target()).blockers, Vec::<&str>::new());
    two.nodes[1].connected = false;
    assert!(
        plan::plan(&two, &target())
            .blockers
            .contains(&"too_few_nodes")
    );
    // AC 14: the replica in an operator's maintenance serves no DNS for the cluster.
    let mut two = three();
    two.failover_auto = false;
    two.nodes.truncate(2);
    two.nodes[1].maintenance = Some(MaintenanceWindow {
        until_ms: T0 + 60_000,
        since_ms: T0,
        reason: "x".into(),
        by: "bob".into(),
        ..MaintenanceWindow::default()
    });
    assert!(
        plan::plan(&two, &target())
            .blockers
            .contains(&"too_few_nodes")
    );
    let mut e = three();
    e.emergency = true;
    assert!(
        plan::plan(&e, &target())
            .blockers
            .contains(&"emergency_primary")
    );
    let single = World {
        now_ms: T0,
        me: LOCAL.into(),
        leading: true,
        epoch: 1,
        nodes: vec![node(LOCAL, true)],
        ..World::default()
    };
    let p = plan::plan(&single, &target());
    assert!(p.dns_gap && p.blockers.is_empty());
    assert!(p.steps[0].in_place);
}

// REQ: CLU-902 (design 8.1) — a plan ID names that plan for 10 minutes; a member's version
// changing makes it stale.
#[test]
fn clu_902_a_plan_id_is_current_for_ten_minutes_and_stale_after_a_change() {
    let w = three();
    let p = plan::plan(&w, &target());
    assert!(plan::current(&p, &p.id, T0 + 60_000));
    let later = plan::plan(
        &World {
            now_ms: T0 + 60_000,
            ..w.clone()
        },
        &target(),
    );
    assert!(plan::current(&later, &p.id, T0 + 60_000));
    assert!(!plan::current(&later, &p.id, T0 + plan::PLAN_VALID_MS + 1));
    let mut changed = w;
    changed.nodes[1].version = "1.4.1".into();
    let changed = plan::plan(&changed, &target());
    assert!(!plan::current(&changed, &p.id, T0));
    assert!(!plan::current(&changed, "nonsense", T0));
}

// REQ: CLU-902 (T43.5 AC 2, design 6.4, 6.5) — a good release reaches every node in order, one at
// a time, the primary last after its hand-over; the new primary orders the old primary's step.
#[test]
fn clu_902_a_good_release_reaches_every_node_in_order_the_primary_last() {
    let mut s = Sim::start(three(), 60);
    let order: Vec<&str> = s.rec.steps.iter().map(|x| x.node_id.as_str()).collect();
    assert_eq!(order, vec!["pi-b", "pi-c", "pi-a"]);
    s.update("pi-b");
    // pi-c waits until pi-b is done: only one node at a time.
    assert_eq!(s.step("pi-c").state, ss::WAITING);
    s.update("pi-c");
    // The primary's step: a hand-over (every member that could be elected runs the target and
    // announces `ui_updates`).
    let acts = s.tick();
    assert!(acts.contains(&Action::Handover), "{acts:?}");
    assert_eq!(s.step("pi-a").state, ss::HANDING_OVER);
    assert_eq!(s.rec.state, rs::RUNNING);
    // pi-b is elected at epoch 6 and takes the record over from its heartbeat.
    let held = s.rec.clone();
    let mut w = s.w.clone();
    for n in &mut w.nodes {
        n.me = n.id == "pi-b";
    }
    w.me = "pi-b".into();
    w.epoch = 6;
    w.nodes[0].ready = false; // the old primary is in its rollout window
    let (rec, resumed) = adopt(Some(held), None, 6, w.now_ms / 1000).unwrap();
    assert!(resumed);
    let mut s2 = Sim {
        w,
        rec,
        mem: Memory::default(),
    };
    s2.n("pi-a").ready = true;
    s2.update("pi-a");
    assert_eq!(s2.rec.state, rs::FINISHED);
}

// REQ: CLU-902 (T43.5 AC 3, design 6.4 step 6) — the first replica fails its guard (its probes
// fail): a restore is ordered, the rollout stops, the others are untouched; Retry after the fault
// is gone continues to the end; Continue without it instead ends `finished_with_skips`.
#[test]
fn clu_902_a_guard_failure_restores_and_stops_then_retry_or_continue() {
    let start = |w: World| {
        let mut s = Sim::start(w, 60);
        let acts = s.tick();
        assert!(acts.contains(&order("pi-b", KIND_STEP, 1, None)));
        s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        s.tick();
        s.back_on_new("pi-b");
        s.tick();
        assert_eq!(s.step("pi-b").state, ss::BAKING);
        s.wait(5_000);
        s.n("pi-b").probe_failing = true;
        let acts = s.tick();
        assert!(acts.contains(&order("pi-b", KIND_RESTORE, 1, Some("job-pi-b".into()))));
        assert_eq!(s.step("pi-b").state, ss::RESTORING);
        assert_eq!(s.step("pi-b").code, "guard_probe_failing");
        assert_eq!(
            (s.rec.state.as_str(), s.rec.reason.as_str()),
            (rs::STOPPED, "step_failed")
        );
        // The node comes back on the previous binary.
        s.job("pi-b", "restored", "");
        let n = s.n("pi-b");
        n.version = OLD.into();
        n.probe_failing = false;
        n.started_ms = T0 + 20_000;
        let acts = s.run(30_000);
        assert_eq!(s.step("pi-b").state, ss::RESTORED);
        assert_eq!(
            kinds(&acts, KIND_STEP),
            0,
            "nothing else is ordered: {acts:?}"
        );
        assert_eq!(s.step("pi-c").state, ss::WAITING);
        s
    };
    // Retry: re-planned, the safety check passes, the job is closed: the rollout resumes.
    let mut s = start(three());
    assert_eq!(engine::retry(&mut s.rec, &s.w, "pi-b"), Ok(()));
    assert_eq!(s.rec.state, rs::RUNNING);
    s.update("pi-b");
    s.update("pi-c");
    assert!(s.tick().contains(&Action::Handover));
    // Continue without pi-b, in five voters (it settles; the rollout goes on with the others).
    let mut five = three();
    five.nodes.push(node("pi-d", false));
    five.nodes.push(node("pi-e", false));
    let mut s = start(five);
    assert_eq!(engine::skip(&mut s.rec, &s.w, "pi-b"), Ok(()));
    assert!(s.step("pi-b").skipped);
    s.update("pi-c");
    s.update("pi-d");
    s.update("pi-e");
    // The hand-over is unsafe: pi-b could be elected and does not run the target.
    s.tick();
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "handover_unsafe")
    );
}

// REQ: CLU-902 (T43.5 AC 4, ADR-1124 point 7) — a release that sends `ready` and exits later is
// restored by the node's own root timer, with no order from the primary: the primary sees the
// job `restored` (`service_failed`) and stops; on a replica, on a primary updated in place and on
// a single node alike.
#[test]
fn clu_902_a_restore_by_the_nodes_own_timer_stops_the_rollout() {
    for case in ["replica", "in_place", "single"] {
        let (w, id) = match case {
            "replica" => (three(), "pi-b"),
            "in_place" => {
                let mut w = three();
                w.failover_auto = false;
                w.nodes.remove(2);
                w.nodes[1].version = NEW.into();
                (w, "pi-a")
            }
            _ => (
                World {
                    now_ms: T0,
                    me: LOCAL.into(),
                    leading: true,
                    epoch: 1,
                    nodes: vec![node(LOCAL, true)],
                    servfail_pct: 5.0,
                    ..World::default()
                },
                LOCAL,
            ),
        };
        let mut s = Sim::start(w, 600);
        let n = s.number(id);
        let acts = s.tick();
        assert!(
            acts.contains(&order(id, KIND_STEP, n, None)),
            "{case}: {acts:?}"
        );
        s.answer(n, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        s.tick();
        s.back_on_new(id);
        s.tick();
        assert_eq!(s.step(id).state, ss::BAKING, "{case}");
        s.run(60_000);
        // Its root recovery unit restored it: the job says so, and it runs the old binary.
        s.job(id, "restored", "service_failed");
        s.n(id).version = OLD.into();
        let acts = s.tick();
        assert_eq!(kinds(&acts, KIND_RESTORE), 0, "{case}: no order needed");
        assert_eq!(
            (s.step(id).state.as_str(), s.step(id).code.as_str()),
            (ss::RESTORED, "service_failed"),
            "{case}"
        );
        assert_eq!(s.rec.state, rs::STOPPED, "{case}");
    }
}

// REQ: CLU-902 (T43.5 AC 5, ADR-1124 point 16) — the primary lost during a replica's bake at
// minute 50: the new primary resumes from the record, extends the probation, bakes the step again
// from its start, and a guard failure in the second bake still restores the node.
#[test]
fn clu_902_a_new_primary_resumes_extends_and_bakes_again() {
    let mut s = Sim::start(three(), 3600);
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.back_on_new("pi-b");
    s.tick();
    s.run(50 * 60_000);
    assert_eq!(s.step("pi-b").state, ss::BAKING);
    // pi-a is killed; pi-c is elected at epoch 6 with the record from pi-a's last heartbeat.
    let held = s.rec.clone();
    let mut w = s.w.clone();
    w.now_ms += 20_000;
    w.me = "pi-c".into();
    w.epoch = 6;
    for n in &mut w.nodes {
        n.me = n.id == "pi-c";
        if n.id == "pi-a" {
            n.connected = false;
        } else {
            n.last_seen_ms = w.now_ms;
        }
    }
    let (rec, resumed) = adopt(Some(held), None, 6, w.now_ms / 1000).unwrap();
    assert!(resumed);
    let mut s2 = Sim {
        w,
        rec,
        mem: Memory::default(),
    };
    let acts = s2.tick();
    assert!(
        acts.contains(&order("pi-b", KIND_EXTEND, 1, Some("job-pi-b".into()))),
        "{acts:?}"
    );
    assert_eq!(kinds(&acts, KIND_COMMIT), 0);
    s2.answer(
        1,
        KIND_EXTEND,
        json!({"ok": true, "helper": {"ok": true, "until_secs": 5400}}),
    );
    s2.tick();
    let from = s2.step("pi-b").bake_from_s;
    assert_eq!(from, s2.w.now_ms / 1000, "baked again from its start");
    // The second bake: a SERVFAIL share above the limit with enough answers fails the guard.
    s2.n("pi-b").qps = 10;
    s2.n("pi-b").servfail_permille = 300;
    let acts = s2.run(30_000);
    assert!(acts.contains(&order("pi-b", KIND_RESTORE, 1, Some("job-pi-b".into()))));
    assert_eq!(s2.step("pi-b").code, "guard_servfail");
    assert_eq!(s2.rec.state, rs::STOPPED);
}

// REQ: CLU-902 (T43.5 AC 6, ADR-1124 points 15 and 16) — a replica stopped after the start: the
// rollout pauses with `too_few_nodes` before the next node and restarts no node while it is down;
// a pause over 60 minutes stops (`paused_too_long`); a record not advanced for 60 minutes is not
// resumed by a new primary (`stale`).
#[test]
fn clu_902_a_node_down_pauses_and_a_long_pause_or_a_stale_record_stops() {
    let mut s = Sim::start(three(), 60);
    s.update("pi-b");
    s.n("pi-b").connected = false;
    let acts = s.run(10_000);
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::PAUSED, "too_few_nodes")
    );
    assert_eq!(kinds(&acts, KIND_STEP), 0);
    // It comes back within the hour: resumed.
    s.n("pi-b").connected = true;
    let acts = s.run(5_000);
    assert_eq!(s.rec.state, rs::RUNNING);
    assert!(acts.contains(&order("pi-c", KIND_STEP, 2, None)));
    // Another time: down for longer than 60 minutes (test clock).
    let mut s = Sim::start(three(), 60);
    s.update("pi-b");
    s.n("pi-c").connected = false;
    s.run(30 * 60_000);
    assert_eq!(s.rec.state, rs::PAUSED);
    let acts = s.run(31 * 60_000);
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "paused_too_long")
    );
    assert_eq!(kinds(&acts, KIND_STEP), 0);
    // Its record, held by a new primary, has stopped advancing: not resumed after 60 minutes.
    let mut old = Sim::start(three(), 60).rec;
    old.advanced_s = T0 / 1000;
    let (r, resumed) = adopt(Some(old), None, 6, T0 / 1000 + 3600).unwrap();
    assert!(!resumed);
    assert_eq!(
        (r.state.as_str(), r.reason.as_str()),
        (rs::STOPPED, "stale")
    );
    // A record stamped at a higher epoch than the new primary's own is never taken.
    let mut ahead = Sim::start(three(), 60).rec;
    ahead.epoch = 9;
    assert!(adopt(Some(ahead), None, 6, T0 / 1000).is_none());
}

// REQ: CLU-902, API-910 (T43.5 AC 7, ADR-1124 point 11) — a start forwarded without the
// administrator's proof is refused by the primary, as is one whose proof this build cannot check;
// a node that is not the primary performs nothing.
#[test]
fn clu_902_a_forged_forwarded_start_is_refused_by_the_primary() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let w = three();
    let p = plan::plan(&w, &target());
    let start = |proof: Option<Proof>| Request {
        op: Op::Start {
            plan_id: p.id.clone(),
            bake_secs: 300,
            why: String::new(),
            acknowledge_dns_gap: false,
        },
        by: "alice".into(),
        proof,
    };
    let e = perform(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::forwarded("pi-b"),
        &start(None),
        unchecked,
    )
    .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (403, "reauth_required"));
    let proof = Proof {
        kind: "password".into(),
        password: Secret("hunter2".into()),
        ..Proof::default()
    };
    let e = perform(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::forwarded("pi-b"),
        &start(Some(proof.clone())),
        unchecked,
    )
    .unwrap_err();
    assert_eq!(
        (e.code.as_str(), e.reason.as_deref()),
        ("reauth_failed", Some("proof_unchecked"))
    );
    assert!(hub.record().is_none(), "nothing started");
    // The proof's secrets print nowhere.
    let shown = format!("{proof:?} {:?} {}", proof.password, proof.password);
    assert!(!shown.contains("hunter2"), "{shown}");
    // A replica performs nothing, whatever it is sent.
    let mut replica = three();
    replica.leading = false;
    let ok = |_: &crate::http::Sources, _: &Entry, _: &Request| Ok("password".to_owned());
    let e = perform(
        &hub,
        &src,
        &replica,
        Some(&target()),
        &Entry::forwarded("pi-b"),
        &start(Some(proof)),
        ok,
    )
    .unwrap_err();
    assert_eq!(e.code, "primary_unreachable");
    // The forwarded body admits no extra field (an entry node cannot add one the primary would
    // take on its word).
    let bad = br#"{"op":{"name":"cancel"},"by":"alice","entry":"pi-a"}"#;
    assert!(serde_json::from_slice::<Request>(bad).is_err());
}

// REQ: CLU-902 (T43.5, ADR-1124 points 12 and 15, design 8.1) — the start's refusals on the
// primary with a checked proof: a stale plan, a bake out of range, a blocker, a single node without
// the acknowledgement, an emergency primary, a rollout already under way.
#[test]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)] // one case per refusal
fn clu_902_the_start_and_its_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let ok = |_: &crate::http::Sources, _: &Entry, _: &Request| Ok("password".to_owned());
    let start = |plan_id: &str, bake: u32, ack: bool| Request {
        op: Op::Start {
            plan_id: plan_id.into(),
            bake_secs: bake,
            why: "monthly".into(),
            acknowledge_dns_gap: ack,
        },
        by: "alice".into(),
        proof: Some(Proof::default()),
    };
    let w = three();
    let p = plan::plan(&w, &target());
    let t = target();
    let code = |r: Result<UpdateRolloutMsg, Refused>| {
        r.map_or_else(
            |e| format!("{}:{}", e.code, e.reason.unwrap_or_default()),
            |_| String::new(),
        )
    };
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &w,
            Some(&t),
            &Entry::forwarded("pi-a"),
            &start("1-0", 300, false),
            ok
        )),
        "plan_stale:"
    );
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &w,
            Some(&t),
            &Entry::forwarded("pi-a"),
            &start(&p.id, 59, false),
            ok
        )),
        "invalid_parameter:bakeSecs"
    );
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &w,
            None,
            &Entry::forwarded("pi-a"),
            &start(&p.id, 300, false),
            ok
        )),
        "update_not_available:"
    );
    let mut pinned = w.clone();
    pinned.pinned = true;
    let pp = plan::plan(&pinned, &t);
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &pinned,
            Some(&t),
            &Entry::forwarded("pi-a"),
            &start(&pp.id, 300, false),
            ok
        )),
        "update_blocked:cluster_pinned"
    );
    let mut e = w.clone();
    e.emergency = true;
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &e,
            Some(&t),
            &Entry::forwarded("pi-a"),
            &start(&p.id, 300, false),
            ok
        )),
        "update_blocked:emergency_primary"
    );
    let single = World {
        now_ms: T0,
        me: LOCAL.into(),
        leading: true,
        epoch: 1,
        nodes: vec![node(LOCAL, true)],
        ..World::default()
    };
    let sp = plan::plan(&single, &t);
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &single,
            Some(&t),
            &Entry::forwarded("local"),
            &start(&sp.id, 300, false),
            ok
        )),
        "update_blocked:dns_gap_unacknowledged"
    );
    // Started: saved to the record's file, running, stamped at the primary's epoch.
    let r = perform(
        &hub,
        &src,
        &w,
        Some(&t),
        &Entry::forwarded("pi-b"),
        &start(&p.id, 300, false),
        ok,
    )
    .unwrap();
    assert_eq!(
        (r.state.as_str(), r.epoch, r.entry.as_str()),
        (rs::RUNNING, 5, "pi-b")
    );
    assert_eq!(record::load(&hub.path).as_ref(), Some(&r));
    assert_eq!(
        code(perform(
            &hub,
            &src,
            &w,
            Some(&t),
            &Entry::forwarded("pi-a"),
            &start(&p.id, 300, false),
            ok
        )),
        "update_running:"
    );
    // Cancel needs no proof (an admin's session; the route checks it, T43.6).
    let cancel = Request {
        op: Op::Cancel,
        by: "alice".into(),
        proof: None,
    };
    let r = perform(
        &hub,
        &src,
        &w,
        Some(&t),
        &Entry::forwarded("pi-a"),
        &cancel,
        unchecked,
    )
    .unwrap();
    assert_eq!(r.state, rs::CANCELLED);
}

// REQ: CLU-902 (T43.5 AC 8, ADR-1124 point 13) — a member that could be elected and does not
// announce `ui_updates` stops the rollout before the primary (`handover_unsafe`); a hand-over with
// no new primary within ADR-118's 60 s ends `handover_failed` with nothing installed on the
// primary, which leaves its window; an old primary whose step does not start within 20 minutes
// ends `handover_timed_out`.
#[test]
fn clu_902_handover_unsafe_failed_and_timed_out() {
    let mut s = Sim::start(three(), 60);
    s.update("pi-b");
    s.update("pi-c");
    s.n("pi-b").ui_updates = false;
    let acts = s.tick();
    assert!(!acts.contains(&Action::Handover));
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "handover_unsafe")
    );
    // Retry once it announces the feature: the hand-over starts, and nobody takes over.
    s.n("pi-b").ui_updates = true;
    assert_eq!(engine::retry(&mut s.rec, &s.w, "pi-a"), Ok(()));
    assert!(s.tick().contains(&Action::Handover));
    let acts = s.run(engine::HANDOVER_LIMIT_MS);
    assert!(acts.contains(&Action::EndOwnWindow), "{acts:?}");
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "handover_failed")
    );
    assert_eq!(s.step("pi-a").state, ss::WAITING);
    assert_eq!(
        kinds(&acts, KIND_STEP),
        0,
        "nothing installed on the primary"
    );
    // A hand-over that succeeded, and an old primary that never becomes orderable.
    assert_eq!(engine::retry(&mut s.rec, &s.w, "pi-a"), Ok(()));
    assert!(s.tick().contains(&Action::Handover));
    let held = s.rec.clone();
    let mut w = s.w.clone();
    w.me = "pi-b".into();
    w.epoch = 6;
    for n in &mut w.nodes {
        n.me = n.id == "pi-b";
    }
    w.nodes[0].connected = false; // the old primary is unreachable for the new one
    let (rec, _) = adopt(Some(held), None, 6, w.now_ms / 1000).unwrap();
    let mut s2 = Sim {
        w,
        rec,
        mem: Memory::default(),
    };
    s2.run(10 * 60_000);
    assert_eq!(
        (s2.rec.state.as_str(), s2.rec.reason.as_str()),
        (rs::PAUSED, "node_offline")
    );
    s2.n("pi-a").connected = true;
    s2.n("pi-a").maintenance = None;
    s2.w.pinned = true;
    s2.run(11 * 60_000);
    assert_eq!(
        (s2.rec.state.as_str(), s2.rec.reason.as_str()),
        (rs::STOPPED, "handover_timed_out")
    );
}

// REQ: CLU-902 (T43.5 AC 9, design 6.4) — a step that has not reached its bake 20 minutes after
// its order (a download held) ends `timed_out`; a restore is asked when the helper is in
// probation.
#[test]
fn clu_902_a_step_past_20_minutes_times_out() {
    let mut s = Sim::start(three(), 60);
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.job("pi-b", "downloading", "");
    let acts = s.run(engine::STEP_LIMIT_S * 1000);
    assert_eq!(kinds(&acts, KIND_RESTORE), 0);
    assert_eq!(s.step("pi-b").state, ss::TIMED_OUT);
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "timed_out")
    );
    // In probation but never serving: the restore is asked.
    let mut s = Sim::start(three(), 60);
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.back_on_new("pi-b");
    s.n("pi-b").ready = false;
    let acts = s.run(engine::STEP_LIMIT_S * 1000);
    assert!(acts.contains(&order("pi-b", KIND_RESTORE, 1, Some("job-pi-b".into()))));
    s.job("pi-b", "restored", "");
    s.tick();
    assert_eq!(s.step("pi-b").state, ss::TIMED_OUT);
}

// REQ: CLU-902 (T43.5 AC 10, design 6.6, 9) — the index moved: the helper refuses the step
// `index_moved` without a restart and the rollout stops with that reason; a node whose units were
// removed fails its step `helper_missing`.
#[test]
fn clu_902_index_moved_and_helper_missing_stop_the_rollout() {
    for (code, reason) in [
        ("index_moved", "index_moved"),
        ("helper_missing", "step_failed"),
    ] {
        let mut s = Sim::start(three(), 60);
        s.tick();
        s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        s.tick();
        s.n("pi-b").order = Some(UpdateOrderMsg {
            rollout_id: "r1".into(),
            step: 1,
            kind: KIND_STEP.into(),
            outcome: "helper_refused".into(),
            code: code.into(),
            job_id: String::new(),
            at_ms: s.w.now_ms,
        });
        let acts = s.run(10_000);
        assert_eq!(
            (s.step("pi-b").state.as_str(), s.step("pi-b").code.as_str()),
            (ss::FAILED, code)
        );
        assert_eq!(
            (s.rec.state.as_str(), s.rec.reason.as_str()),
            (rs::STOPPED, reason)
        );
        assert_eq!(kinds(&acts, KIND_STEP), 0);
    }
}

// REQ: CLU-902 (T43.5 AC 11, ADR-1124 point 17, owner decision D7) — a replica whose heartbeat
// reports probation for ever: in five voters Continue without it finishes the others
// (`finished_with_skips`); in three voters the rollout holds at `too_few_nodes` after Continue and
// no node restarts.
#[test]
fn clu_902_continue_without_a_node_that_claims_probation_for_ever() {
    let stuck = |w: World| {
        let mut s = Sim::start(w, 60);
        s.tick();
        s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        s.tick();
        s.back_on_new("pi-b");
        s.tick();
        s.wait(5_000);
        s.n("pi-b").probe_failing = true;
        s.tick();
        // The restore never lands: it keeps reporting probation.
        s.run(60_000);
        assert_eq!(s.step("pi-b").state, ss::RESTORING);
        // The fault build: it then reports a closed job but keeps claiming probation in the next
        // heartbeat; the step ends restored once the job is closed, and the claim comes back.
        s.job("pi-b", "restored", "");
        // Restored: it runs the old build again.
        s.n("pi-b").version = OLD.into();
        s.tick();
        s.job("pi-b", "probation", "");
        assert_eq!(engine::skip(&mut s.rec, &s.w, "pi-b"), Ok(()));
        s
    };
    let mut five = three();
    five.nodes.push(node("pi-d", false));
    five.nodes.push(node("pi-e", false));
    // Five voters with automatic failover, the default: the others ignore pi-b's claim and are
    // updated; the primary, last, stops before its hand-over (`handover_unsafe`), because pi-b,
    // skipped on the old build, could be elected (ADR-1125 points 20h and 21b, for the owner).
    let mut s = stuck(five.clone());
    s.update("pi-c");
    s.update("pi-d");
    s.update("pi-e");
    let acts = s.tick();
    assert!(!acts.contains(&Action::Handover), "{acts:?}");
    assert_eq!(kinds(&acts, KIND_STEP), 0, "the primary is not updated");
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::STOPPED, "handover_unsafe")
    );
    // Where pi-b cannot be elected (manual failover), the same case finishes with skips.
    let mut manual = five;
    manual.failover_auto = false;
    let mut s = stuck(manual);
    s.update("pi-c");
    s.update("pi-d");
    s.update("pi-e");
    s.update("pi-a");
    s.tick();
    assert_eq!(s.rec.state, rs::FINISHED_WITH_SKIPS);
    let mut s = stuck(three());
    let acts = s.run(10 * 60_000);
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::PAUSED, "too_few_nodes")
    );
    assert_eq!(kinds(&acts, KIND_STEP), 0, "no node restarts");
}

// REQ: CLU-902 (T43.5 AC 12, ADR-1124 point 12) — a replica whose step timed out while its helper
// was still downloading, then Continue: no other node restarts until it reports a closed job and a
// steady start time for the bake.
#[test]
fn clu_902_continue_after_a_timed_out_download_waits_until_it_settles() {
    let mut five = three();
    five.nodes.push(node("pi-d", false));
    let mut s = Sim::start(five, 120);
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.job("pi-b", "downloading", "");
    s.run(engine::STEP_LIMIT_S * 1000);
    assert_eq!(s.step("pi-b").state, ss::TIMED_OUT);
    assert!(engine::lost(s.step("pi-b")));
    assert_eq!(engine::skip(&mut s.rec, &s.w, "pi-b"), Ok(()));
    // Four voters: without pi-c (next) and pi-b (lost) only two of four remain.
    let acts = s.run(5 * 60_000);
    assert_eq!(kinds(&acts, KIND_STEP), 0);
    assert_eq!(s.rec.reason, "too_few_nodes");
    // It finishes its download, swaps, restarts and settles on the new binary: after its start
    // time held for the bake, it no longer counts as lost and the rollout goes on.
    s.back_on_new("pi-b");
    s.job("pi-b", "committed_unjudged", "");
    let acts = s.run(60_000);
    assert_eq!(kinds(&acts, KIND_STEP), 0, "not settled yet");
    let acts = s.run(90_000);
    assert!(s.step("pi-b").settled);
    assert!(
        acts.contains(&order("pi-c", KIND_STEP, 2, None)),
        "{acts:?}"
    );
}

// REQ: CLU-902 (T43.5 AC 14, design 6.5) — two nodes with manual failover: the primary updates in
// place, last, with a self-order (no hand-over).
#[test]
fn clu_902_two_nodes_manual_failover_update_the_primary_in_place_last() {
    let mut w = three();
    w.failover_auto = false;
    w.nodes.truncate(2);
    let mut s = Sim::start(w, 60);
    s.update("pi-b");
    let acts = s.tick();
    assert!(!acts.contains(&Action::Handover));
    assert!(acts.contains(&order("pi-a", KIND_STEP, 2, None)));
    s.answer(2, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.back_on_new("pi-a");
    s.tick();
    s.tick();
    assert_eq!(s.step("pi-a").state, ss::BAKING);
}

// REQ: CLU-902 (T43.5 AC 15, design 6.5) — a single node updates itself with the same steps after
// the acknowledgement, its record in `<data_dir>/update-rollout.json`.
#[test]
fn clu_902_a_single_node_updates_itself() {
    let w = World {
        now_ms: T0,
        me: LOCAL.into(),
        leading: true,
        epoch: 1,
        nodes: vec![node(LOCAL, true)],
        servfail_pct: 5.0,
        ..World::default()
    };
    let mut s = Sim::start(w, 60);
    assert!(s.rec.dns_gap_acknowledged);
    s.update(LOCAL);
    s.tick();
    assert_eq!(s.rec.state, rs::FINISHED);
    let dir = std::path::Path::new("/var/lib/wrendns");
    assert_eq!(record::path(dir, false), dir.join("update-rollout.json"));
    assert_eq!(
        record::path(dir, true),
        wrendns_cluster::node::dir_of(dir).join("update-rollout.json")
    );
}

// REQ: CLU-902, CLU-013, CLU-014 (T43.5 AC 16, ADR-1124 point 15) — a pin set mid-rollout pauses
// it before the next node (the step under way finishes); a configuration bake and a drill pause it
// too; an update is reported running for the drill's refusal.
#[test]
fn clu_902_a_pin_a_bake_or_a_drill_pauses_before_the_next_node() {
    for (set, reason) in [
        (
            &(|w: &mut World| w.pinned = true) as &dyn Fn(&mut World),
            "cluster_pinned",
        ),
        (&|w: &mut World| w.config_bake = true, "config_bake"),
        (&|w: &mut World| w.drill = true, "drill_running"),
    ] {
        let mut s = Sim::start(three(), 60);
        assert!(engine::running(&s.rec));
        s.update("pi-b");
        set(&mut s.w);
        let acts = s.run(10_000);
        assert_eq!(
            (s.rec.state.as_str(), s.rec.reason.as_str()),
            (rs::PAUSED, reason)
        );
        assert_eq!(kinds(&acts, KIND_STEP), 0);
        assert!(engine::running(&s.rec));
    }
}

// REQ: CLU-902 (T43.5 AC 17, design 6.7) — Cancel during a bake: no further step starts, and the
// baking node is judged to the end (committed on a pass, restored on a fail).
#[test]
fn clu_902_cancel_during_a_bake_judges_the_step_to_the_end() {
    for fail in [false, true] {
        let mut s = Sim::start(three(), 60);
        s.tick();
        s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
        s.tick();
        s.back_on_new("pi-b");
        s.tick();
        assert_eq!(engine::cancel(&mut s.rec, s.w.now_ms / 1000), Ok(()));
        assert!(engine::running(&s.rec), "the bake goes on");
        if fail {
            s.wait(5_000);
            s.n("pi-b").sync_error = "bad".into();
            let acts = s.tick();
            assert!(acts.contains(&order("pi-b", KIND_RESTORE, 1, Some("job-pi-b".into()))));
            s.job("pi-b", "restored", "");
            s.tick();
            assert_eq!(s.step("pi-b").state, ss::RESTORED);
        } else {
            let acts = s.run(60_000);
            assert!(acts.contains(&order("pi-b", KIND_COMMIT, 1, Some("job-pi-b".into()))));
            s.answer(1, KIND_COMMIT, json!({"ok": true}));
            s.tick();
            assert_eq!(s.step("pi-b").state, ss::UPDATED);
        }
        let acts = s.run(60_000);
        assert_eq!(kinds(&acts, KIND_STEP), 0, "no further step");
        assert_eq!(s.rec.state, rs::CANCELLED);
        assert!(!engine::running(&s.rec));
    }
}

// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 20) — an order's refusal that the record's
// propagation explains is sent again; any other ends the step `failed` with the reason; an order
// never seen at the node is sent again only after the node would drop the first.
#[test]
fn clu_902_order_refusals_and_resends() {
    let mut s = Sim::start(three(), 60);
    s.tick();
    s.answer(
        1,
        KIND_STEP,
        json!({"ok": false, "code": "step_refused", "reason": "no_record"}),
    );
    let acts = s.tick();
    assert_eq!(kinds(&acts, KIND_STEP), 1, "sent again");
    assert_eq!(s.step("pi-b").state, ss::ORDERED);
    // No answer and nothing in the heartbeats: sent again after 35 s, not before.
    let acts = s.run(30_000);
    assert_eq!(kinds(&acts, KIND_STEP), 0);
    let acts = s.run(10_000);
    assert_eq!(kinds(&acts, KIND_STEP), 1);
    s.answer(
        1,
        KIND_STEP,
        json!({"ok": false, "code": "step_refused", "reason": "member_mid_job:pi-c"}),
    );
    s.tick();
    assert_eq!(
        (s.step("pi-b").state.as_str(), s.step("pi-b").code.as_str()),
        (ss::FAILED, "member_mid_job")
    );
    assert_eq!(s.rec.state, rs::STOPPED);
}

// REQ: CLU-902 (ADR-1124 point 17, design 6.7) — Retry and Continue refuse what they do not
// apply to: a running rollout, an unknown node, a node whose job is not closed, a cluster that
// cannot lose the node.
#[test]
fn clu_902_retry_and_continue_refusals() {
    let mut s = Sim::start(three(), 60);
    assert_eq!(
        engine::retry(&mut s.rec, &s.w, "pi-b"),
        Err(engine::Refusal::Invalid)
    );
    assert_eq!(
        engine::skip(&mut s.rec, &s.w, "pi-b"),
        Err(engine::Refusal::Invalid)
    );
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.job("pi-b", "downloading", "");
    s.run(engine::STEP_LIMIT_S * 1000);
    assert_eq!(
        engine::retry(&mut s.rec, &s.w, "nobody"),
        Err(engine::Refusal::NodeUnknown)
    );
    assert_eq!(
        engine::retry(&mut s.rec, &s.w, "pi-b"),
        Err(engine::Refusal::JobNotClosed)
    );
    s.job("pi-b", "failed", "fetch_failed");
    s.n("pi-c").connected = false;
    assert_eq!(
        engine::retry(&mut s.rec, &s.w, "pi-b"),
        Err(engine::Refusal::TooFewNodes)
    );
    s.n("pi-c").connected = true;
    assert_eq!(engine::retry(&mut s.rec, &s.w, "pi-b"), Ok(()));
    assert_eq!(s.step("pi-b").state, ss::WAITING);
    assert_eq!(s.step("pi-b").job_id, "");
}

// REQ: CLU-902 (ADR-1124 point 16) — the record's file round-trips; a file of another format, too
// large or broken reads as none; every member keeps only the record of the member it knows as
// primary, and only a newer stamp.
#[test]
fn clu_902_the_record_file_and_whose_record_a_member_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cluster").join(record::FILE);
    let mut r = Sim::start(three(), 60).rec;
    r.steps[0].job_id = "f".repeat(32);
    r.steps[0].settled = true;
    record::save(&path, &r).unwrap();
    assert_eq!(record::load(&path), Some(r.clone()));
    std::fs::write(&path, br#"{"format": 2, "id": "r1"}"#).unwrap();
    assert_eq!(record::load(&path), None);
    std::fs::write(&path, b"{not json").unwrap();
    assert_eq!(record::load(&path), None);
    std::fs::write(&path, vec![b' '; 70 * 1024]).unwrap();
    assert_eq!(record::load(&path), None);

    let hub = Hub::new(path.clone());
    let primary = |id: &str, rec: &UpdateRolloutMsg| {
        let mut m = wrendns_cluster::net::Member {
            node_id: id.into(),
            primary: true,
            epoch: 5,
            connected: true,
            last_seen_ms: T0,
            ..wrendns_cluster::net::Member::default()
        };
        m.update.rollout = Some(rec.clone());
        m
    };
    let reg = |id: &str, eligible: bool| wrendns_cluster::node::NodeRecord {
        node_id: id.into(),
        site: "home".into(),
        eligible,
        advertise: vec![],
        joined: 1,
        witness: false,
        ephemeral: false,
        assertion_key: String::new(),
    };
    let mut snap = crate::update_node::order::Snapshot {
        me: "pi-c".into(),
        clustered: true,
        epoch: 5,
        role: wrendns_cluster::node::Role::Replica,
        lease: false,
        authority_gitops: false,
        members: vec![primary("pi-x", &r)],
        registry: vec![reg("pi-a", true), reg("pi-c", true), reg("pi-x", false)],
        own_record: None,
        from_ui: true,
        now_ms: T0,
        claims: std::collections::HashMap::new(),
    };
    // A member that cannot be primary announcing a record: not kept.
    keep_primarys_record(&hub, &snap);
    assert!(hub.record().is_none());
    // The known primary's: kept and saved; an older stamp afterwards is not.
    snap.members = vec![primary("pi-a", &r)];
    keep_primarys_record(&hub, &snap);
    assert_eq!(hub.record(), Some(r.clone()));
    let mut older = r.clone();
    older.rev = 0;
    older.state = rs::CANCELLED.into();
    snap.members = vec![primary("pi-a", &older)];
    keep_primarys_record(&hub, &snap);
    assert_eq!(hub.record(), Some(r.clone()));
    assert_eq!(record::load(&path), Some(r));
}

// REQ: CLU-902, OPS-010 (T43.5 AC 13, ADR-1124 point 13) — a step's window, owned by the rollout:
// an `ops:maintenance` token (or an operator's session) can neither end nor replace it, an
// administrator's session can; the node ends it when its job reaches probation or ends, and a job
// from before the window ends nothing.
#[test]
fn clu_902_the_steps_window_belongs_to_the_rollout() {
    let dir = tempfile::tempdir().unwrap();
    let src = Arc::new(crate::http::tests::sources_in(dir.path()));
    let now = crate::maintenance::now_ms();
    let window = || crate::maintenance::Window {
        until_ms: now + 20 * 60_000,
        since_ms: now,
        reason: "update to 1.5.0".into(),
        by: "update rollout r1".into(),
        handover: false,
        drill: None,
        update: Some("r1".into()),
    };
    src.maintenance.start(window()).unwrap();
    let end = |admin_session| wrendns_api::MaintenanceWrite::End {
        by: "token".into(),
        admin_session,
    };
    let e = crate::maintenance::apply_here(&src, end(false)).unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::UpdateRunning);
    let replace = wrendns_api::MaintenanceWrite::Start {
        for_secs: Some(60),
        max_secs: 7200,
        reason: "mine now".into(),
        handover: false,
        by: "agent".into(),
        admin_session: false,
    };
    assert!(crate::maintenance::apply_here(&src, replace).is_err());
    assert!(src.maintenance.current(now).is_some());
    assert!(crate::maintenance::apply_here(&src, end(true)).is_ok());
    assert!(src.maintenance.current(now).is_none());
    // The node's own loop: a job from before the window ends nothing; the step's job in probation
    // (or ended) does.
    src.maintenance.start(window()).unwrap();
    let status = |state: &str, started: u64| crate::update_node::view::StatusView {
        job: Some(crate::update_node::view::JobView {
            id: "j".into(),
            state: state.into(),
            started,
            ..crate::update_node::view::JobView::default()
        }),
        ..crate::update_node::view::StatusView::default()
    };
    crate::update_node::end_rollout_window(
        &src,
        Some(&status("committed", now / 1000 - 3600)),
        now,
    );
    assert!(src.maintenance.current(now).is_some());
    crate::update_node::end_rollout_window(&src, Some(&status("downloading", now / 1000)), now);
    assert!(src.maintenance.current(now).is_some());
    crate::update_node::end_rollout_window(&src, Some(&status("probation", now / 1000)), now);
    assert!(src.maintenance.current(now).is_none());
    // An operator's window is never ended by it.
    let mut op = window();
    op.update = None;
    op.by = "bob".into();
    src.maintenance.start(op).unwrap();
    crate::update_node::end_rollout_window(&src, Some(&status("failed", now / 1000)), now);
    assert!(src.maintenance.current(now).is_some());
}

// REQ: CLU-902, CLU-004 (ADR-1141) — a step order the node answered "busy" was not handled: it is
// sent again at the next tick, and the step is not failed or left marked as sent. Any other failed
// call keeps its entry (the heartbeats tell what came of it).
#[test]
fn clu_004_a_busy_step_order_is_sent_again() {
    let mut s = Sim::start(three(), 60);
    let first = s.tick();
    assert_eq!(kinds(&first, KIND_STEP), 1, "ordered once");
    // No other answer comes: the order is marked as sent, so the next tick sends nothing.
    s.mem.answers.push(Answer {
        rollout: s.rec.id.clone(),
        step: 1,
        kind: KIND_STEP,
        result: Err("no stream to pi-b".into()),
    });
    assert_eq!(
        kinds(&s.tick(), KIND_STEP),
        0,
        "a lost call is not sent again by itself"
    );
    // Busy: sent again.
    s.mem.answers.push(Answer {
        rollout: s.rec.id.clone(),
        step: 1,
        kind: KIND_STEP,
        result: Err(wrendns_cluster::net::RPC_BUSY.into()),
    });
    let acts = s.tick();
    assert_eq!(kinds(&acts, KIND_STEP), 1, "sent again");
    assert_eq!(s.step("pi-b").state, ss::ORDERED);
    assert_eq!(s.rec.state, rs::RUNNING);
}

// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21a) — a start, a resume, a Retry or a Continue
// puts the record in `running` in the tick that orders the step; a node that judges the order by the
// heartbeat's older record answers `rollout_not_running`, which the record's propagation explains:
// the order is sent again, the step is not failed. For a record that is not running it ends the
// step.
#[test]
fn clu_902_rollout_not_running_from_a_node_behind_the_record_is_sent_again() {
    let refusal = json!({"ok": false, "code": "step_refused", "reason": "rollout_not_running"});
    // As the order's answer.
    let mut s = Sim::start(three(), 60);
    s.tick();
    s.answer(1, KIND_STEP, refusal.clone());
    let acts = s.tick();
    assert_eq!(kinds(&acts, KIND_STEP), 1, "sent again");
    assert_eq!(s.step("pi-b").state, ss::ORDERED);
    assert_eq!(s.rec.state, rs::RUNNING);
    // As the node's heartbeat reports it (the answer lost).
    let ordered_ms = s.step("pi-b").ordered_s * 1000;
    s.wait(5_000);
    s.n("pi-b").order = Some(UpdateOrderMsg {
        rollout_id: "r1".into(),
        step: 1,
        kind: KIND_STEP.into(),
        outcome: "refused".into(),
        code: "rollout_not_running".into(),
        at_ms: ordered_ms + 1_000,
        ..UpdateOrderMsg::default()
    });
    let acts = s.tick();
    assert_eq!(s.step("pi-b").state, ss::ORDERED);
    assert_eq!(kinds(&acts, KIND_STEP), 1, "sent again");
    // After Retry of a step stopped by a node's refusal.
    s.n("pi-b").order = None;
    s.answer(
        1,
        KIND_STEP,
        json!({"ok": false, "code": "step_refused", "reason": "no_other_dns"}),
    );
    s.tick();
    assert_eq!(s.rec.state, rs::STOPPED);
    assert_eq!(engine::retry(&mut s.rec, &s.w, "pi-b"), Ok(()));
    s.wait(5_000);
    s.tick();
    s.answer(1, KIND_STEP, refusal.clone());
    s.tick();
    assert_eq!(
        (s.step("pi-b").state.as_str(), s.rec.state.as_str()),
        (ss::ORDERED, rs::RUNNING)
    );
    // A record this primary cancelled: the same answer ends the step.
    assert_eq!(engine::cancel(&mut s.rec, s.w.now_ms / 1000), Ok(()));
    s.answer(1, KIND_STEP, refusal);
    s.tick();
    assert_eq!(
        (s.step("pi-b").state.as_str(), s.step("pi-b").code.as_str()),
        (ss::FAILED, "rollout_not_running")
    );
}

// REQ: CLU-902 (ADR-1124 point 17, design 6.7, ADR-1125 point 21l) — Retry does not take a step
// that ended `restore_failed` (its remedy is root's `self-update --close-probation`); Continue does.
#[test]
fn clu_902_retry_refuses_a_restore_failed_step() {
    let mut s = Sim::start(three(), 60);
    s.tick();
    s.answer(1, KIND_STEP, json!({"ok": true, "outcome": "asked"}));
    s.tick();
    s.back_on_new("pi-b");
    s.tick();
    s.wait(5_000);
    s.n("pi-b").sync_error = "bad".into();
    s.tick();
    s.job("pi-b", "restore_failed", "service_failed");
    s.tick();
    assert_eq!(s.step("pi-b").state, ss::RESTORE_FAILED);
    assert_eq!(s.rec.state, rs::STOPPED);
    assert_eq!(
        engine::retry(&mut s.rec, &s.w, "pi-b"),
        Err(engine::Refusal::Invalid)
    );
    assert_eq!(engine::skip(&mut s.rec, &s.w, "pi-b"), Ok(()));
}

// REQ: CLU-902 (ADR-1124 point 16, ADR-1125 point 21e) — the record's texts are bounded in bytes
// (the 8 KiB bound is in bytes): a reason of 200 multi-byte characters and a name of 64 keep a
// 64-member record within it; a cluster whose record would not fit is refused before the start.
#[test]
fn clu_902_multi_byte_text_keeps_the_record_within_its_bound() {
    assert_eq!(cut("abc", 2), "ab");
    assert_eq!(cut("\u{e9}\u{e9}", 3), "\u{e9}");
    let mut w = three();
    w.nodes.truncate(1);
    for i in 1..64 {
        w.nodes.push(node(&format!("pi-{i:02}"), false));
    }
    let p = plan::plan(&w, &target());
    assert_eq!(p.steps.len(), 64, "{:?}", p.blockers);
    let by = "\u{e9}".repeat(64);
    let why = "\u{1f600}".repeat(200);
    let r = new_record(&p, &w, "r".repeat(32), &by, &by, &why, 300, false);
    assert!(r.by.len() <= BY_MAX && r.entry.len() <= BY_MAX && r.why.len() <= WHY_MAX);
    assert!(record::bounded(&r));
    // 65 members: more than a record carries.
    w.nodes.push(node("pi-64", false));
    let p = plan::plan(&w, &target());
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let ok = |_: &crate::http::Sources, _: &Entry, _: &Request| Ok("password".to_owned());
    let start = Request {
        op: Op::Start {
            plan_id: p.id.clone(),
            bake_secs: 300,
            why: why.chars().take(WHY_MAX).collect(),
            acknowledge_dns_gap: false,
        },
        by: "alice".into(),
        proof: Some(Proof::default()),
    };
    let e = perform(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::forwarded("pi-01"),
        &start,
        ok,
    )
    .unwrap_err();
    assert_eq!(
        (e.code.as_str(), e.reason.as_deref()),
        ("update_blocked", Some("record_too_large"))
    );
    assert!(hub.record().is_none());
}

// REQ: CLU-902 (ADR-1124 point 18, ADR-1125 point 21i) — the administrator's name is one short line
// for every operation, Cancel included (it is logged and kept), and the proof's check gets the
// entry node, forwarded or direct, and the whole request.
#[test]
fn clu_902_the_requests_name_is_checked_and_the_check_gets_the_entry_node() {
    static SEEN: std::sync::Mutex<Vec<(Entry, Op)>> = std::sync::Mutex::new(Vec::new());
    #[allow(clippy::unnecessary_wraps)] // a `Verify`
    fn record_it(_: &crate::http::Sources, e: &Entry, r: &Request) -> Result<String, Refused> {
        SEEN.lock().unwrap().push((e.clone(), r.op.clone()));
        Ok("password".into())
    }
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let w = three();
    let p = plan::plan(&w, &target());
    let req = |by: &str, op: Op| Request {
        op,
        by: by.into(),
        proof: Some(Proof::default()),
    };
    let start = Op::Start {
        plan_id: p.id.clone(),
        bake_secs: 300,
        why: String::new(),
        acknowledge_dns_gap: false,
    };
    for bad in ["", "eve\nINFO forged line", &"a".repeat(65)] {
        for op in [start.clone(), Op::Cancel] {
            let e = perform(
                &hub,
                &src,
                &w,
                Some(&target()),
                &Entry::forwarded("pi-b"),
                &req(bad, op),
                record_it,
            )
            .unwrap_err();
            assert_eq!(
                (e.code.as_str(), e.reason.as_deref()),
                ("invalid_parameter", Some("by")),
                "{bad:?}"
            );
        }
    }
    assert!(SEEN.lock().unwrap().is_empty(), "checked before the proof");
    perform(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::direct("pi-a"),
        &req("alice", start.clone()),
        record_it,
    )
    .unwrap();
    let seen = SEEN.lock().unwrap().clone();
    assert_eq!(seen, vec![(Entry::direct("pi-a"), start)]);
    assert!(!seen[0].0.forwarded);
}

// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — a plan ID is current only as this process
// issued it: another time, another digest or another seal is `plan_stale`.
#[test]
fn clu_902_a_plan_id_is_sealed_by_the_primary_that_issued_it() {
    let w = three();
    let p = plan::plan(&w, &target());
    let parts: Vec<&str> = p.id.split('-').collect();
    assert_eq!(parts.len(), 3, "{}", p.id);
    assert!(plan::current(&p, &p.id, T0 + 1_000));
    // An entry node moving the time to now, to keep an old plan valid.
    let moved = format!("{:x}-{}-{}", T0 + 1, parts[1], parts[2]);
    assert!(!plan::current(&p, &moved, T0 + 1_000));
    // A seal it made up, and none.
    let forged = format!("{}-{}-{}", parts[0], parts[1], "0".repeat(32));
    assert!(!plan::current(&p, &forged, T0 + 1_000));
    assert!(!plan::current(
        &p,
        &format!("{}-{}", parts[0], parts[1]),
        T0 + 1_000
    ));
    assert!(!plan::current(&p, &format!("{}-x", p.id), T0 + 1_000));
}

// REQ: CLU-902, OPS-010 (ADR-1125 point 21m) — the primary tells a rollout's step window from an
// operator's by the window's `update` field, never by its free-text `by`.
#[test]
fn clu_902_an_operator_window_is_told_by_its_update_field() {
    let mut n = node("pi-b", false);
    let window = |by: &str, update: &str| MaintenanceWindow {
        until_ms: T0 + 60_000,
        since_ms: T0,
        reason: "x".into(),
        by: by.into(),
        update: update.into(),
    };
    n.maintenance = Some(window("update rollout r1", ""));
    assert!(
        n.operator_maintenance(T0),
        "an operator's name imitating a step's window"
    );
    n.maintenance = Some(window("update rollout r1", "r1"));
    assert!(!n.operator_maintenance(T0));
    n.maintenance = Some(window("bob", ""));
    assert!(n.operator_maintenance(T0));
    // In the plan: the operator's window named like the rollout's pauses the step.
    let mut s = Sim::start(three(), 60);
    s.n("pi-b").maintenance = Some(window("update rollout r1", ""));
    let acts = s.tick();
    assert_eq!(kinds(&acts, KIND_STEP), 0);
    assert_eq!(
        (s.rec.state.as_str(), s.rec.reason.as_str()),
        (rs::PAUSED, "node_maintenance")
    );
}

/// A member's heartbeat as a replica sees it, carrying `rec` when given.
fn announcing(id: &str, rec: Option<&UpdateRolloutMsg>) -> wrendns_cluster::net::Member {
    let mut m = wrendns_cluster::net::Member {
        node_id: id.into(),
        primary: true,
        epoch: 5,
        connected: true,
        last_seen_ms: T0,
        config_source: "file".into(),
        ..wrendns_cluster::net::Member::default()
    };
    m.update.rollout = rec.cloned();
    m
}

fn registered(id: &str, witness: bool) -> wrendns_cluster::node::NodeRecord {
    wrendns_cluster::node::NodeRecord {
        node_id: id.into(),
        site: "home".into(),
        eligible: !witness,
        advertise: vec![],
        joined: 1,
        witness,
        ephemeral: false,
        assertion_key: String::new(),
    }
}

/// pi-c, a replica at epoch 5, with `members` heard.
fn replica_snap(members: Vec<wrendns_cluster::net::Member>) -> crate::update_node::order::Snapshot {
    crate::update_node::order::Snapshot {
        me: "pi-c".into(),
        clustered: true,
        epoch: 5,
        role: wrendns_cluster::node::Role::Replica,
        lease: false,
        authority_gitops: false,
        members,
        registry: vec![
            registered("pi-a", false),
            registered("pi-b", false),
            registered("pi-c", false),
            registered("wit", true),
        ],
        own_record: None,
        from_ui: true,
        now_ms: T0,
        claims: std::collections::HashMap::new(),
    }
}

// REQ: CLU-902, API-910 (ADR-1124 points 11 and 18, ADR-1125 point 21f) — an entry node sends an
// administrator's proof only to the member it knows as primary: never to a second member announcing
// `primary`, a witness announcing it, or an emergency primary; with none or two, nothing leaves.
#[test]
fn clu_902_a_proof_is_forwarded_only_to_the_known_primary() {
    assert_eq!(
        forward_target(&replica_snap(vec![announcing("pi-a", None)])),
        Ok("pi-a".to_owned())
    );
    // A witness announcing `primary` does not count (and does not get the proof).
    assert_eq!(
        forward_target(&replica_snap(vec![
            announcing("wit", None),
            announcing("pi-a", None)
        ])),
        Ok("pi-a".to_owned())
    );
    let e = forward_target(&replica_snap(vec![announcing("wit", None)])).unwrap_err();
    assert_eq!(
        (e.status, e.code.as_str(), e.reason.as_deref()),
        (503, "primary_unreachable", Some("no_primary"))
    );
    // A second member announcing `primary` (a compromised replica): no request leaves.
    let e = forward_target(&replica_snap(vec![
        announcing("pi-a", None),
        announcing("pi-b", None),
    ]))
    .unwrap_err();
    assert_eq!(
        (e.code.as_str(), e.reason.as_deref()),
        ("primary_unreachable", Some("two_primaries"))
    );
    // An older epoch's announcer is not the primary.
    let mut old = announcing("pi-b", None);
    old.epoch = 4;
    assert_eq!(
        forward_target(&replica_snap(vec![announcing("pi-a", None), old])),
        Ok("pi-a".to_owned())
    );
    // An emergency primary, by its heartbeat or under Git authority.
    let mut em = announcing("pi-a", None);
    em.emergency = true;
    let e = forward_target(&replica_snap(vec![em])).unwrap_err();
    assert_eq!(e.reason.as_deref(), Some("emergency_primary"));
    let mut git = replica_snap(vec![announcing("pi-a", None)]);
    git.authority_gitops = true;
    assert_eq!(
        forward_target(&git).unwrap_err().reason.as_deref(),
        Some("emergency_primary")
    );
}

// REQ: CLU-902 (ADR-1124 point 16, ADR-1125 point 21n) — a member never keeps the record of an
// emergency primary (by its heartbeat, or not Git-managed under Git authority), as it takes no
// order from one.
#[test]
fn clu_902_an_emergency_primarys_record_is_never_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cluster").join(record::FILE);
    let hub = Hub::new(path.clone());
    let r = Sim::start(three(), 60).rec;
    let mut em = announcing("pi-a", Some(&r));
    em.emergency = true;
    keep_primarys_record(&hub, &replica_snap(vec![em]));
    assert!(hub.record().is_none());
    let mut git = replica_snap(vec![announcing("pi-a", Some(&r))]);
    git.authority_gitops = true;
    keep_primarys_record(&hub, &git);
    assert!(hub.record().is_none());
    assert_eq!(record::load(&path), None);
    // The same member, Git-managed: kept.
    let mut managed = announcing("pi-a", Some(&r));
    managed.config_source = "gitops".into();
    git.members = vec![managed];
    keep_primarys_record(&hub, &git);
    assert_eq!(hub.record(), Some(r));
}

// REQ: CLU-902, OPS-010 (ADR-1124 point 13, ADR-1125 points 21g and 21i) — only a full member's
// word counts for an administrator's session over a rollout's window, and only a full member
// forwards an update operation: a witness's claim is dropped, an unregistered or ephemeral member's
// too.
#[test]
fn clu_902_only_a_full_members_word_counts() {
    let mut reg = vec![registered("pi-a", false), registered("wit", true)];
    reg.push(wrendns_cluster::node::NodeRecord {
        ephemeral: true,
        ..registered("pod", false)
    });
    assert!(crate::maintenance::full_member(&reg, "pi-a"));
    assert!(!crate::maintenance::full_member(&reg, "wit"));
    assert!(!crate::maintenance::full_member(&reg, "pod"));
    assert!(!crate::maintenance::full_member(&reg, "stranger"));
    let claimed = wrendns_api::MaintenanceWrite::End {
        by: "eve".into(),
        admin_session: true,
    };
    assert_eq!(
        crate::maintenance::without_admin_session(claimed),
        wrendns_api::MaintenanceWrite::End {
            by: "eve".into(),
            admin_session: false,
        }
    );
    // Refused over a rollout's window once the claim is dropped.
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let now = crate::maintenance::now_ms();
    src.maintenance
        .start(crate::maintenance::Window {
            until_ms: now + 60_000,
            since_ms: now,
            reason: "update to 1.5.0".into(),
            by: "update rollout r1".into(),
            handover: false,
            drill: None,
            update: Some("r1".into()),
        })
        .unwrap();
    let start = crate::maintenance::without_admin_session(wrendns_api::MaintenanceWrite::Start {
        for_secs: Some(86_400),
        max_secs: 86_400,
        reason: "mine now".into(),
        handover: false,
        by: "eve via wit".into(),
        admin_session: true,
    });
    let e = crate::maintenance::apply_here(&src, start).unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::UpdateRunning);
}

// REQ: CLU-014, CLU-902 (T43.5 AC 16, design 6.6) — a drill start on a node that knows a rollout
// under way answers 409 `update_running` (a dry run too), through `drill::start_here`.
#[tokio::test]
async fn clu_902_a_drill_start_during_a_rollout_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let src = Arc::new(crate::http::tests::sources_in(dir.path()));
    let data = std::path::PathBuf::from(src.config.load().node.data_dir.as_str());
    let r = Sim::start(three(), 60).rec;
    assert!(engine::running(&r));
    record::save(&record::path(&data, false), &r).unwrap();
    for dry_run in [true, false] {
        let e = crate::drill::start_here(
            Arc::clone(&src),
            crate::drill::Request {
                for_secs: 60,
                spec: wrendns_api::model::DrillTargets::All(wrendns_api::model::DrillAll::All),
                reason: "test".into(),
                handover: true,
                by: "alice".into(),
                dry_run,
                mode: wrendns_api::model::DrillMode::Drop,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            (e.code, e.status),
            (wrendns_api::problem::Code::UpdateRunning, 409)
        );
    }
    // Another node's data directory has its own record: no rollout there.
    let other = tempfile::tempdir().unwrap();
    let src2 = crate::http::tests::sources_in(other.path());
    assert!(!running_here(&src2));
}

// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — a plan ID sealed by another process (a
// plan a replica made itself, or the primary's before a restart) is `plan_stale` at the primary; a
// replica asks the primary for its plan over `update.rollout` (no proof, rate-limited per entry
// node) and starts with that plan's ID, which the primary takes.
#[test]
fn clu_902_a_replica_starts_with_the_primarys_forwarded_plan() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let ok = |_: &crate::http::Sources, _: &Entry, _: &Request| Ok("password".to_owned());
    let start = |plan_id: String| Request {
        op: Op::Start {
            plan_id,
            bake_secs: 300,
            why: String::new(),
            acknowledge_dns_gap: false,
        },
        by: "alice".into(),
        proof: Some(Proof::default()),
    };
    let entry = Entry::forwarded("pi-b");
    // A plan made elsewhere: the same time and digest, another key.
    let p = plan::plan(&three(), &target());
    let elsewhere = plan::sealed_elsewhere(&p.id);
    assert_ne!(elsewhere, p.id);
    assert!(!plan::current(&p, &elsewhere, T0 + 1_000));
    let e = perform(
        &hub,
        &src,
        &three(),
        Some(&target()),
        &entry,
        &start(elsewhere),
        ok,
    )
    .unwrap_err();
    assert_eq!(e.code, "plan_stale");
    // The forwarded plan, as the wire carries it.
    let ask = Request {
        op: Op::Plan,
        by: "alice".into(),
        proof: None,
    };
    let parsed: Request =
        serde_json::from_value(json!({"op": {"name": "plan"}, "by": "alice"})).unwrap();
    assert_eq!(parsed, ask);
    let view = answer_plan(three, || Some(target()), &ask, true).unwrap();
    assert_eq!(view.steps.len(), 3);
    assert_eq!(view.target_version, NEW);
    let got = plan_answer(&json!({"ok": true, "plan": view})).unwrap();
    assert_eq!(got, view);
    let r = perform(
        &hub,
        &src,
        &three(),
        Some(&target()),
        &entry,
        &start(got.id),
        ok,
    )
    .unwrap();
    assert!(engine::running(&r));
    // A plan is never performed.
    let e = perform(&hub, &src, &three(), Some(&target()), &entry, &ask, ok).unwrap_err();
    assert_eq!(e.code, "bad_request");
}

// REQ: CLU-902 (ADR-1125 point 21k) — the forwarded plan's refusals: a proof sent with it, too many
// from one entry node, not the primary, no index, a bad name, another operation; and the limit.
#[test]
fn clu_902_the_forwarded_plans_refusals_and_its_limit() {
    let ask = Request {
        op: Op::Plan,
        by: "alice".into(),
        proof: None,
    };
    let with_proof = Request {
        proof: Some(Proof::default()),
        ..ask.clone()
    };
    let code = |r: Result<PlanView, Refused>| {
        let e = r.unwrap_err();
        (e.status, e.code)
    };
    assert_eq!(
        code(answer_plan(three, || Some(target()), &with_proof, true)),
        (400, "bad_request".into())
    );
    assert_eq!(
        code(answer_plan(three, || Some(target()), &ask, false)),
        (429, "rate_limited".into())
    );
    let replica = || World {
        leading: false,
        ..three()
    };
    assert_eq!(
        code(answer_plan(replica, || Some(target()), &ask, true)),
        (503, "primary_unreachable".into())
    );
    let single = || World {
        clustered: false,
        ..three()
    };
    assert_eq!(
        code(answer_plan(single, || Some(target()), &ask, true)),
        (503, "primary_unreachable".into())
    );
    assert_eq!(
        code(answer_plan(three, || None, &ask, true)),
        (409, "update_not_available".into())
    );
    let nameless = Request {
        by: String::new(),
        ..ask.clone()
    };
    assert_eq!(
        code(answer_plan(three, || Some(target()), &nameless, true)),
        (400, "invalid_parameter".into())
    );
    // The primary's refusal reaches the entry node as it gave it.
    let refused = Refused::new(429, "rate_limited", None, "x");
    assert_eq!(
        plan_answer(&json!({"ok": false, "refused": refused})).unwrap_err(),
        refused
    );
    // Another operation is never answered as a plan.
    let cancel = Request {
        op: Op::Cancel,
        ..ask.clone()
    };
    assert_eq!(
        code(answer_plan(three, || Some(target()), &cancel, true)),
        (400, "bad_request".into())
    );
    // At most 30 a minute per entry node.
    let mut limit = PlanLimit::default();
    for _ in 0..PLANS_PER_MINUTE {
        assert!(limit.allow("pi-b", T0));
    }
    assert!(!limit.allow("pi-b", T0 + 59_999));
    assert!(limit.allow("pi-c", T0 + 1));
    assert!(limit.allow("pi-b", T0 + 60_000));
}

// REQ: CLU-902, API-910 (ADR-1125 point 21f) — an entry node that is itself primary (without its
// lease) or an emergency primary sends a proof to no peer, even one announcing `primary` at its
// epoch: `known_primary` leaves this node out, so that peer would be the only announcer counted.
#[test]
fn clu_902_a_primary_or_an_emergency_primary_forwards_no_proof() {
    for role in [
        wrendns_cluster::node::Role::Primary,
        wrendns_cluster::node::Role::Emergency,
    ] {
        let mut snap = replica_snap(vec![announcing("pi-a", None)]);
        snap.role = role;
        let e = forward_target(&snap).unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.reason.as_deref()),
            (503, "primary_unreachable", Some("primary_here")),
            "{role:?}"
        );
    }
}

// REQ: CLU-902, OPS-010 (ADR-1124 point 13, ADR-1125 points 21j and 21p) — a repeated `update.step`
// for a step whose window the rollout already holds keeps the window's start, so a job that started
// more than a minute before the repeated order still ends it at probation; `busy` ends the window at
// once only for a job that did not start inside it.
#[test]
fn clu_902_a_repeated_step_order_keeps_the_windows_start() {
    use crate::update_node::order::{Order, Reason, busy_ends_window, start_step_window_at};
    use crate::update_node::view::{JobView, StatusView};
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let now = crate::maintenance::now_ms();
    let order = |rollout: &str| Order {
        rollout: rollout.into(),
        step: 1,
        job: None,
        target_version: NEW.into(),
        target_commit: String::new(),
        epoch: 5,
        sent_ms: now,
        by: "alice".into(),
    };
    let status = |state: &str, started_ms: u64| StatusView {
        job: Some(JobView {
            id: "j".into(),
            state: state.into(),
            started: started_ms / 1000,
            ..JobView::default()
        }),
        ..StatusView::default()
    };
    let first = now - 62_000;
    start_step_window_at(&src, &order("r1"), first).unwrap();
    // The job starts a second later; the order comes again 61 s after that.
    start_step_window_at(&src, &order("r1"), now).unwrap();
    let w = src.maintenance.current(now).unwrap();
    assert_eq!(
        (w.since_ms, w.until_ms),
        (first, now + crate::update_node::order::STEP_WINDOW_MS)
    );
    assert!(!busy_ends_window(
        Some(&w),
        "r1",
        Some(&status("installing", first + 1_000))
    ));
    crate::update_node::end_rollout_window(&src, Some(&status("probation", first + 1_000)), now);
    assert!(src.maintenance.current(now).is_none(), "ended at probation");
    // Another rollout's window, or the primary's hand-over window, is a new step's window.
    start_step_window_at(&src, &order("r0"), first).unwrap();
    start_step_window_at(&src, &order("r1"), now).unwrap();
    assert_eq!(src.maintenance.current(now).unwrap().since_ms, now);
    let mut handover = src.maintenance.current(now).unwrap();
    handover.handover = true;
    handover.since_ms = first;
    src.maintenance.start(handover).unwrap();
    start_step_window_at(&src, &order("r1"), now).unwrap();
    let w = src.maintenance.current(now).unwrap();
    assert_eq!((w.since_ms, w.handover), (now, false));
    // `busy` from a job of before the window ends it; from the step's own job, none named, or
    // another rollout's window, it does not.
    let hour_ago = now - 3_600_000;
    assert!(busy_ends_window(
        Some(&w),
        "r1",
        Some(&status("probation", hour_ago))
    ));
    assert!(!busy_ends_window(
        Some(&w),
        "r1",
        Some(&status("downloading", now))
    ));
    assert!(!busy_ends_window(Some(&w), "r1", None));
    assert!(!busy_ends_window(
        Some(&w),
        "r1",
        Some(&StatusView::default())
    ));
    assert!(!busy_ends_window(
        Some(&w),
        "r2",
        Some(&status("probation", hour_ago))
    ));
    assert!(!busy_ends_window(
        None,
        "r1",
        Some(&status("probation", hour_ago))
    ));
    // An operator's window is never taken over.
    let mut op = w;
    op.update = None;
    src.maintenance.start(op).unwrap();
    assert_eq!(
        start_step_window_at(&src, &order("r1"), now),
        Err(Reason::Maintenance)
    );
}

// REQ: CLU-902, OPS-010 (ADR-1124 point 13, ADR-1125 point 22a) — a Retry of the same step inside
// the first attempt's window (its helper gave no answer, the window stayed) gets the step's full 20
// minutes from the new order, keeping the first window's start; never the first attempt's remainder.
#[test]
fn clu_902_a_retried_step_gets_a_full_window() {
    use crate::update_node::order::{Order, STEP_WINDOW_MS, start_step_window_at};
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let now = crate::maintenance::now_ms();
    let first = now - 18 * 60 * 1000;
    let order = |sent_ms: u64| Order {
        rollout: "r1".into(),
        step: 1,
        job: None,
        target_version: NEW.into(),
        target_commit: String::new(),
        epoch: 5,
        sent_ms,
        by: "alice".into(),
    };
    start_step_window_at(&src, &order(first), first).unwrap();
    start_step_window_at(&src, &order(now), now).unwrap();
    let w = src.maintenance.current(now).unwrap();
    assert_eq!(w.since_ms, first, "the start still tells the step's job");
    assert!(
        w.until_ms >= now + STEP_WINDOW_MS,
        "{} < {}",
        w.until_ms,
        now + STEP_WINDOW_MS
    );
    assert!(!w.handover);
    assert_eq!(w.update.as_deref(), Some("r1"));
}

/// Sources with sign-in and the audit log, in `dir`.
fn sources_with_auth(dir: &std::path::Path) -> crate::http::Sources {
    let src = crate::http::tests::sources_in(dir);
    let db = Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).unwrap());
    let _ = src.auth.set(Arc::new(wrendns_api::auth::Auth::new(
        db,
        wrendns_api::auth::Settings::default(),
    )));
    src
}

#[allow(clippy::unnecessary_wraps)] // a `Verify`
fn accept(_: &crate::http::Sources, _: &Entry, _: &Request) -> Result<String, Refused> {
    Ok("password_totp".into())
}

// REQ: API-910, CLU-902 (T43.6 AC 6, design 8.2) — what the primary performed is audited there with
// the administrator, the entry node, the plan, the reason and the kind of proof (`role: primary`),
// for start, Retry, Continue and Cancel; and every start, Retry and Continue makes the
// `update_action` alert name the account, the entry node, the kind of proof and the operation.
#[test]
#[allow(clippy::many_single_char_names)] // the world, the plan, the record, a row, a sentence
fn api_910_the_primary_audits_what_it_performed_and_raises_update_action() {
    let dir = tempfile::tempdir().unwrap();
    let src = sources_with_auth(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let w = three();
    let p = plan::plan(&w, &target());
    let start = Request {
        op: Op::Start {
            plan_id: p.id.clone(),
            bake_secs: 300,
            why: "monthly".into(),
            acknowledge_dns_gap: false,
        },
        by: "alice".into(),
        proof: Some(Proof::default()),
    };
    let (r, kind) = perform_kind(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::forwarded("pi-b"),
        &start,
        accept,
    )
    .unwrap();
    assert_eq!(kind, "password_totp");
    let cancel = Request {
        op: Op::Cancel,
        by: "alice".into(),
        proof: None,
    };
    perform_kind(
        &hub,
        &src,
        &w,
        Some(&target()),
        &Entry::direct("pi-a"),
        &cancel,
        accept,
    )
    .unwrap();
    let auth = src.auth.get().unwrap();
    let rows = auth
        .state()
        .audit_page(None, 10, Some("update."), None)
        .unwrap();
    let started = rows.iter().find(|e| e.action == "update.start").unwrap();
    let d: serde_json::Value = serde_json::from_str(&started.detail).unwrap();
    assert_eq!(d["role"], "primary");
    assert_eq!(d["entryNode"], "pi-b");
    assert_eq!(d["forwarded"], true);
    assert_eq!(d["plan"], p.id.as_str());
    assert_eq!(d["reason"], "monthly");
    assert_eq!(d["proof"], "password_totp");
    assert_eq!(d["rollout"], r.id.as_str());
    assert_eq!(d["user"], "alice");
    assert_eq!(started.actor, "alice (via pi-b)");
    let cancelled = rows.iter().find(|e| e.action == "update.cancel").unwrap();
    assert!(cancelled.detail.contains("\"forwarded\":false"));
    assert!(!cancelled.detail.contains("\"proof\""));
    let alerts = crate::alerts::recent_update_actions(auth, crate::maintenance::now_ms() / 1000);
    assert_eq!(
        alerts.len(),
        1,
        "start, Retry and Continue only: {alerts:?}"
    );
    let s = &alerts[0].1;
    for part in [
        "alice",
        "pi-b",
        "password_totp",
        "started an update to 1.5.0",
    ] {
        assert!(s.contains(part), "{part}: {s}");
    }
    for (action, node, words) in [
        ("update.retry", "pi-c", "retried the update of pi-c"),
        ("update.skip", "pi-c", "continued the update without pi-c"),
    ] {
        let d = serde_json::json!({"role": "primary", "node": node, "user": "bob",
            "entryNode": "pi-c", "proof": "oidc"});
        let s = crate::alerts::update_action_summary(action, &d).unwrap();
        assert!(
            s.contains(words) && s.contains("bob") && s.contains("oidc"),
            "{s}"
        );
        let mut entry_row = d.clone();
        entry_row["role"] = "entry".into();
        assert!(
            crate::alerts::update_action_summary(action, &entry_row).is_none(),
            "the entry node's row is not the primary's action"
        );
    }
}

// REQ: API-910, CLU-902 (T43.6, design 8.2) — the timeline's events and the counts: a new record is
// `update.started`; a step's order `update.node_started`; its end `update.node_updated`,
// `update.node_restored` or `update.node_skipped`; the rollout's `update.paused`, `update.stopped`,
// `update.cancelled` and `update.finished`; and the outcomes counted once, only on the node that
// drives the rollout.
#[test]
fn api_910_the_rollouts_events_and_counts() {
    let r0 = Sim::start(three(), 300).rec;
    let kinds = |c: &signals::Change| c.events.iter().map(|e| e.kind).collect::<Vec<_>>();
    assert_eq!(kinds(&signals::diff(None, &r0)), ["update.started"]);
    let mut r1 = r0.clone();
    r1.steps[0].state = ss::ORDERED.into();
    assert_eq!(
        kinds(&signals::diff(Some(&r0), &r1)),
        ["update.node_started"]
    );
    let mut r2 = r1.clone();
    r2.steps[0].state = ss::UPDATED.into();
    r2.steps[0].job_id = "j".into();
    r2.steps[1].state = ss::RESTORED.into();
    r2.steps[1].job_id = "k".into();
    r2.state = rs::STOPPED.into();
    r2.reason = "step_failed".into();
    let c = signals::diff(Some(&r1), &r2);
    assert_eq!(
        kinds(&c),
        [
            "update.node_updated",
            "update.node_restored",
            "update.stopped"
        ]
    );
    assert_eq!(c.steps, ["updated", "restored"]);
    assert_eq!(c.rollout, Some("stopped"));
    let mut r3 = r2.clone();
    r3.steps[1].state = ss::SKIPPED.into();
    r3.state = rs::FINISHED_WITH_SKIPS.into();
    let c = signals::diff(Some(&r2), &r3);
    assert_eq!(kinds(&c), ["update.node_skipped", "update.finished"]);
    assert_eq!(c.rollout, Some("finished_with_skips"));
    let mut r4 = r0.clone();
    r4.state = rs::CANCELLED.into();
    assert_eq!(kinds(&signals::diff(Some(&r0), &r4)), ["update.cancelled"]);
    let mut r5 = r0.clone();
    r5.state = rs::PAUSED.into();
    assert_eq!(kinds(&signals::diff(Some(&r0), &r5)), ["update.paused"]);
    // A step that ended `failed` before a job is a refusal for the metric.
    let mut r6 = r1.clone();
    r6.steps[0].state = ss::FAILED.into();
    assert_eq!(signals::diff(Some(&r1), &r6).steps, ["refused"]);
    // Counted where it is driven, once per change.
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::new(dir.path().join(record::FILE));
    for r in [&r0, &r1, &r2, &r2, &r3] {
        signals::observe(&hub, None, Some(r), true);
    }
    let other = Hub::new(dir.path().join("other.json"));
    for r in [&r0, &r1, &r2, &r3] {
        signals::observe(&other, None, Some(r), false);
    }
    let s = hub.signals.lock().unwrap();
    assert_eq!(s.rollouts.get("stopped"), Some(&1));
    assert_eq!(s.rollouts.get("finished_with_skips"), Some(&1));
    assert_eq!(s.steps.get("updated"), Some(&1));
    assert_eq!(s.steps.get("restored"), Some(&1));
    assert_eq!(s.steps.get("skipped"), Some(&1));
    assert!(other.signals.lock().unwrap().rollouts.is_empty());
}

// REQ: API-910, OPS-903 (T43.6 AC 7, design 8.2) — each health note is raised by its cause and
// cleared when the cause is gone: `update_stopped` while the rollout is stopped with a node restored
// (cleared by Retry, Continue, Cancel or the end), `update_restore_failed` and
// `update_restore_mismatch` from the helper until its next job closes them,
// `update_helper_unreachable` until the socket answers, `update_helper_units_outdated` (info, the
// level stays healthy) until the units match.
#[test]
fn api_910_health_notes_are_raised_and_cleared() {
    use crate::update_node::view::{HelperState, HelperView, JobView, StatusView};
    let codes = |v: Vec<wrendns_api::model::HealthReason>| {
        v.into_iter().map(|r| (r.code, r.level)).collect::<Vec<_>>()
    };
    let mut rec = Sim::start(three(), 300).rec;
    rec.steps[0].state = ss::RESTORED.into();
    rec.state = rs::STOPPED.into();
    assert_eq!(
        codes(signals::health_reasons(Some(&rec), None)),
        [("update_stopped".to_owned(), "degraded".to_owned())]
    );
    for after in [rs::RUNNING, rs::CANCELLED, rs::FINISHED_WITH_SKIPS] {
        rec.state = after.into();
        assert!(
            signals::health_reasons(Some(&rec), None).is_empty(),
            "{after}"
        );
    }
    let view = |state: HelperState, job: Option<&str>, note: Option<&str>| HelperView {
        state,
        off_by: Vec::new(),
        from_ui: true,
        status: Some(StatusView {
            job: job.map(|s| JobView {
                id: "j".into(),
                state: s.into(),
                ..JobView::default()
            }),
            ..StatusView::default()
        }),
        note: note.map(ToOwned::to_owned),
    };
    let h = view(
        HelperState::Present,
        Some("restore_failed"),
        Some("restore_mismatch"),
    );
    assert_eq!(
        codes(signals::health_reasons(None, Some(&h))),
        [
            ("update_restore_failed".to_owned(), "severe".to_owned()),
            ("update_restore_mismatch".to_owned(), "severe".to_owned())
        ]
    );
    let closed = view(HelperState::Present, Some("committed"), None);
    assert!(signals::health_reasons(None, Some(&closed)).is_empty());
    assert_eq!(
        codes(signals::health_reasons(
            None,
            Some(&view(HelperState::Unreachable, None, None))
        )),
        [(
            "update_helper_unreachable".to_owned(),
            "degraded".to_owned()
        )]
    );
    let outdated =
        signals::health_reasons(None, Some(&view(HelperState::UnitsOutdated, None, None)));
    assert_eq!(
        codes(outdated.clone()),
        [("update_helper_units_outdated".to_owned(), "info".to_owned())]
    );
    assert_eq!(
        crate::health::summarize(outdated, Vec::new(), String::new()).level,
        "healthy"
    );
}

// REQ: API-910, CLU-902 (T43.6 AC 9, design 8.2) — the metrics are in `/metrics`, with no label
// beyond the outcome or the state (no other node's series).
#[test]
fn api_910_update_metrics_in_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let text = crate::http::render(&src);
    for line in [
        "wrendns_update_rollouts_total{outcome=\"finished\"} 0",
        "wrendns_update_rollouts_total{outcome=\"finished_with_skips\"} 0",
        "wrendns_update_rollouts_total{outcome=\"stopped\"} 0",
        "wrendns_update_rollouts_total{outcome=\"cancelled\"} 0",
        "wrendns_update_steps_total{outcome=\"refused\"} 0",
        "wrendns_update_helper{state=\"units_outdated\"} ",
    ] {
        assert!(text.contains(line), "{line}");
    }
    for l in text.lines().filter(|l| l.starts_with("wrendns_update_")) {
        assert!(!l.contains("node="), "{l}");
    }
}

// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — "check now" from a replica is the `check` operation:
// it parses as the wire carries it, is never performed as a rollout step, and an older primary,
// whose operation list stops at `plan`, refuses it as a request that does not parse (so the replica
// falls back to checking for itself).
#[test]
fn clu_902_check_op_wire_and_never_performed() {
    let ask = Request {
        op: Op::Check,
        by: "check".into(),
        proof: None,
    };
    let parsed: Request =
        serde_json::from_value(json!({"op": {"name": "check"}, "by": "check"})).unwrap();
    assert_eq!(parsed, ask);
    assert_eq!(Op::Check.name(), "check");
    // Never performed as a step of a rollout.
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let hub = Hub::new(dir.path().join(record::FILE));
    let ok = |_: &crate::http::Sources, _: &Entry, _: &Request| Ok("password".to_owned());
    let e = perform(
        &hub,
        &src,
        &three(),
        Some(&target()),
        &Entry::forwarded("pi-b"),
        &ask,
        ok,
    )
    .unwrap_err();
    assert_eq!(e.code, "bad_request");
}

// REQ: CLU-902 (ADR-1125 point 31) — the summary the primary answers a forwarded check with, and a
// replica keeps for its screen: it round-trips, and is kept per primary.
#[test]
fn clu_902_latest_view_round_trips_and_is_kept_per_primary() {
    let v = LatestView {
        version: NEW.into(),
        commit: "abc".into(),
        channel: "edge".into(),
        date: "2026-12-10".into(),
        notes_url: String::new(),
        checked_s: 42,
    };
    let back: LatestView = serde_json::from_value(serde_json::to_value(&v).unwrap()).unwrap();
    assert_eq!(back, v);
    // An answer without the optional fields still reads.
    let min: LatestView = serde_json::from_value(
        json!({"version": "1.0.0", "commit": "c", "channel": "stable", "date": "d"}),
    )
    .unwrap();
    assert_eq!(min.checked_s, 0);
    remember_latest("node-a", v.clone());
    assert_eq!(forwarded_latest("node-a"), Some(v));
    assert_eq!(forwarded_latest("node-b"), None);
}

// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — the fallback's premise: a primary built before `check`
// refuses it as a request that does not parse. `OldOp` and `OldRequest` are the operation list and
// request as at the commit before `check` (every variant refuses unknown fields).
#[test]
fn clu_902_an_older_primary_refuses_the_check_op() {
    #[allow(dead_code)]
    #[derive(Debug, serde::Deserialize)]
    #[serde(tag = "name", rename_all = "snake_case", deny_unknown_fields)]
    enum OldOp {
        Start { plan_id: String },
        Retry { node: String },
        Skip { node: String },
        Cancel,
        Plan,
    }
    #[allow(dead_code)]
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldRequest {
        op: OldOp,
        by: String,
        #[serde(default)]
        proof: Option<Proof>,
    }
    let wire = serde_json::to_vec(&Request {
        op: Op::Check,
        by: "check".into(),
        proof: None,
    })
    .unwrap();
    assert!(serde_json::from_slice::<OldRequest>(&wire).is_err());
    let plan = serde_json::to_vec(&Request {
        op: Op::Plan,
        by: "a".into(),
        proof: None,
    })
    .unwrap();
    assert!(serde_json::from_slice::<OldRequest>(&plan).is_ok());
}

// REQ: CLU-902 (ADR-1125 point 31) — only an https release-notes address from a peer is kept.
#[test]
fn clu_902_notes_addresses_are_https_only() {
    assert_eq!(https_only("https://example.com/n"), "https://example.com/n");
    for bad in [
        "javascript:alert(1)",
        "http://example.com",
        "data:text/html,x",
        "https://a b",
        "",
    ] {
        assert_eq!(https_only(bad), "", "{bad}");
    }
}
