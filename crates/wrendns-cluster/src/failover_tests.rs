// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-005 (ADR-1141; upstream ADR-228, issue 144) — a node that joined a cluster and has
//! applied no version yet grants votes to the node it joined through, and to nobody else. These
//! tests use the real [`answer_at`], [`step`] and [`elected`] on real identities, with no network:
//! both sides of an election run on one simulated clock.

use std::path::Path;

use super::*;
use crate::election::{LEASE_MS, Phase};
use crate::node::{JoinRequest, TokenGrants};
use crate::pki;

/// What a test node joins as.
#[derive(Clone, Copy)]
enum Kind {
    Eligible,
    Witness,
    /// A resolver pod: an ephemeral member that never votes.
    Pod,
    /// A plain member: a join token that brings nothing.
    Plain,
}

/// The first node of a cluster, in `dir`.
fn first_node(dir: &Path) -> Identity {
    Identity::init(dir, "home", vec!["https://127.0.0.1:1".into()], "k8s").unwrap()
}

/// A node of `kind` that joined the cluster of `primary`, stored in `dir`, and has applied no
/// version. `issuer` is what the net layer reads from the answering node's certificate (`None`: a
/// node that joined with a build from before the field).
fn joined(primary: &Identity, dir: &Path, kind: Kind, issuer: Option<&str>) -> Identity {
    let (eligible, witness, ephemeral) = match kind {
        Kind::Eligible => (true, false, false),
        Kind::Witness => (false, true, false),
        Kind::Pod => (false, false, true),
        Kind::Plain => (false, false, false),
    };
    let key = pki::new_node_key().unwrap();
    let token = primary
        .create_token_for(600, None, TokenGrants { eligible, witness })
        .unwrap();
    let req = JoinRequest {
        witness,
        ephemeral,
        secret: if ephemeral {
            "pod-secret".into()
        } else {
            token.secret
        },
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let mut resp = primary.accept_join(&req, Some("pod-secret")).unwrap();
    resp.issuer = issuer.unwrap_or_default().to_owned();
    let mut id = Identity::save_joined(dir, &key.key_pem, &resp, "pi", eligible, vec![]).unwrap();
    if witness {
        id.mark_witness().unwrap();
    }
    id
}

fn record(node_id: &str, eligible: bool, witness: bool) -> NodeRecord {
    NodeRecord {
        node_id: node_id.into(),
        site: "pi".into(),
        eligible,
        advertise: vec![],
        joined: 1,
        witness,
        ephemeral: false,
        assertion_key: String::new(),
    }
}

fn ask_body(candidate: &str, epoch: u64, pre: bool) -> Vec<u8> {
    serde_json::to_vec(&Ask {
        epoch,
        candidate: candidate.into(),
        round: epoch,
        pre,
        applied: (0, 0),
        fallback: None,
    })
    .unwrap()
}

/// `peer` (the stream's certificate) sends `voter` a vote request for `candidate` at `now`.
fn asks(
    voter: &Cluster,
    peer: &str,
    candidate: &str,
    epoch: u64,
    pre: bool,
    now: u64,
) -> Result<Reply, String> {
    answer_at(voter, peer, &ask_body(candidate, epoch, pre), now)
        .map(|b| serde_json::from_slice(&b).unwrap())
}

fn granted(r: Result<Reply, String>) -> bool {
    r.is_ok_and(|r| r.granted)
}

/// Checks that `r` is the refusal of a node that can't ask for votes.
fn refusal(r: Result<Reply, String>, why: &str) {
    let e = r.expect_err(why);
    assert_eq!(e, NOT_ELIGIBLE, "{why}");
}

/// The epoch and candidate a voter's ballot holds on disk.
fn voted_for(voter: &Cluster) -> (u64, String) {
    let b = voter.identity.ballot();
    (b.epoch, b.candidate)
}

fn no_vote() -> (u64, String) {
    (0, String::new())
}

// REQ: CLU-005 (ADR-1141) — the rule on plain facts: the nodes the member list names as eligible,
// and, only for a node that votes and holds no member list, the one node it joined through. A
// witness or a plain member on the list may not ask, and a node that doesn't vote never takes the
// second case.
#[test]
fn clu_005_the_rule_names_one_node_and_only_for_a_node_that_votes() {
    let listed = [
        record("a", true, false),
        record("w", false, true),
        record("m", false, false),
    ];
    let ask = |has_registry: bool, votes: bool, via: Option<&str>, peer: &str| {
        may_ask_for_votes(&listed, has_registry, votes, via, peer)
    };
    assert!(ask(true, true, None, "a"));
    assert!(!ask(true, true, None, "w"), "a witness");
    assert!(!ask(true, true, None, "m"), "a plain member");
    assert!(!ask(true, true, None, "nobody"));
    assert!(!ask(true, true, Some("nobody"), "nobody"), "a list decides");
    assert!(ask(false, true, Some("p"), "p"));
    assert!(!ask(false, true, Some("p"), "q"));
    assert!(!ask(false, true, None, "p"), "joined with an older build");
    assert!(
        !ask(false, false, Some("p"), "p"),
        "a node that doesn't vote"
    );
    assert!(ask(false, false, None, "a"), "the list still applies");
}

// REQ: CLU-005 (ADR-1141; issue 144) — a node that joined through the primary and has applied no
// version grants the primary's pre-vote, vote and renewals; a witness does the same. One vote per
// epoch is unchanged: a second candidate for the same epoch is refused.
#[test]
fn clu_005_a_node_that_has_applied_no_version_grants_the_node_it_joined_through() {
    let (pd, rd, wd) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let primary = first_node(pd.path());
    let p = primary.meta.node_id.clone();
    let r = joined(&primary, rd.path(), Kind::Eligible, Some(&p));
    assert_eq!(r.meta.joined_via.as_deref(), Some(p.as_str()));
    assert!(!r.has_registry(), "it has applied no version");
    let voter = Cluster::new(r, "0.1.0");
    // A voter that has applied no version is still in manual mode: it grants the primary it
    // follows its renewals (ADR-960), which is what the first lease is.
    voter.hear_primary(&p, 1);

    assert!(
        granted(asks(&voter, &p, &p, 1, true, 1_000)),
        "the pre-vote"
    );
    assert_eq!(voted_for(&voter), no_vote(), "a pre-vote changes nothing");
    assert!(granted(asks(&voter, &p, &p, 1, false, 1_000)), "the lease");
    assert_eq!(voted_for(&voter), (1, p.clone()));
    assert!(
        granted(asks(&voter, &p, &p, 1, false, 6_000)),
        "a renewal is granted again"
    );

    let w = joined(&primary, wd.path(), Kind::Witness, Some(&p));
    let witness = Cluster::new(w, "0.1.0");
    witness.hear_primary(&p, 1);
    assert!(granted(asks(&witness, &p, &p, 1, false, 1_000)));
    assert_eq!(voted_for(&witness), (1, p));
}

// REQ: CLU-005 (ADR-1141; issue 144) — and it still refuses anyone else: another eligible node, a
// pod, a plain member, a witness. A node that joined through another node, or with an older build,
// refuses the primary; a node that doesn't vote refuses even the node it joined through. A refused
// request moves no ballot.
#[test]
fn clu_005_that_node_still_refuses_anyone_else() {
    let (pd, vd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let primary = first_node(pd.path());
    let p = primary.meta.node_id.clone();
    let voter = Cluster::new(
        joined(&primary, vd.path(), Kind::Eligible, Some(&p)),
        "0.1.0",
    );
    for (who, kind) in [
        ("another eligible node", Kind::Eligible),
        ("a witness", Kind::Witness),
        ("a pod", Kind::Pod),
        ("a plain member", Kind::Plain),
    ] {
        let d = tempfile::tempdir().unwrap();
        let other = joined(&primary, d.path(), kind, Some(&p)).meta.node_id;
        for pre in [true, false] {
            refusal(asks(&voter, &other, &other, 2, pre, 1_000), who);
        }
    }
    assert_eq!(voted_for(&voter), no_vote(), "no ballot moved");

    for (who, via) in [
        ("joined through another node", Some("0123456789abcdef")),
        ("joined with an older build", None),
    ] {
        let d = tempfile::tempdir().unwrap();
        let n = Cluster::new(joined(&primary, d.path(), Kind::Eligible, via), "0.1.0");
        refusal(asks(&n, &p, &p, 2, false, 1_000), who);
        assert_eq!(voted_for(&n), no_vote(), "{who}");
    }
    for (who, kind) in [("a pod", Kind::Pod), ("a plain member", Kind::Plain)] {
        let d = tempfile::tempdir().unwrap();
        let n = Cluster::new(joined(&primary, d.path(), kind, Some(&p)), "0.1.0");
        refusal(asks(&n, &p, &p, 2, false, 1_000), who);
        assert_eq!(voted_for(&n), no_vote(), "{who}");
    }
}

/// The primary's vote request to a node that joined through it, after `edit` changed what the node
/// holds: whether the node holds a member list then, and its answer.
fn after(edit: impl Fn(&Identity, &str)) -> (bool, Result<Reply, String>) {
    let (pd, rd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let primary = first_node(pd.path());
    let p = primary.meta.node_id.clone();
    let voter = Cluster::new(
        joined(&primary, rd.path(), Kind::Eligible, Some(&p)),
        "0.1.0",
    );
    voter.hear_primary(&p, 1);
    edit(&voter.identity, &p);
    (
        voter.identity.has_registry(),
        asks(&voter, &p, &p, 1, false, 1_000),
    )
}

// REQ: CLU-005 (ADR-1141; issue 144) — the node it joined through counts only while the node has
// no member list. Once `nodes.json` is there, whatever it holds, the list decides: a voter with a
// registry still refuses a node the registry does not name as eligible.
#[test]
fn clu_005_the_node_it_joined_through_counts_only_while_the_node_has_no_registry() {
    let (has, r) = after(|_, _| {});
    assert!(
        !has && granted(r),
        "no member list: the node it joined through"
    );

    let (has, r) = after(|id, _| {
        id.save_registry(&[record(&id.meta.node_id, true, false)])
            .unwrap();
    });
    assert!(has);
    refusal(r, "a list that omits the primary");
    let (has, r) = after(|id, p| {
        id.save_registry(&[
            record(p, false, false),
            record(&id.meta.node_id, true, false),
        ])
        .unwrap();
    });
    assert!(has);
    refusal(r, "a list with the primary as a plain member");
    let (has, r) = after(|id, p| {
        id.save_registry(&[
            record(p, true, false),
            record(&id.meta.node_id, true, false),
        ])
        .unwrap();
    });
    assert!(
        has && granted(r),
        "a list that names the primary: by the list"
    );

    let (has, r) = after(|id, _| std::fs::write(id.dir.join("nodes.json"), b"{ not json").unwrap());
    assert!(has, "a file that doesn't parse counts as a member list");
    refusal(r, "a file that doesn't parse");
    let (has, r) = after(|id, _| std::fs::write(id.dir.join("nodes.json"), b"[]").unwrap());
    assert!(has, "an empty list counts as a member list");
    refusal(r, "an empty list");
    let (has, r) = after(|id, _| std::fs::create_dir(id.dir.join("nodes.json")).unwrap());
    assert!(has, "a directory in its place counts as a member list");
    refusal(r, "a directory in its place");
}

/// An election's run: when the primary won (`None`: it didn't) and what the voters refused with.
struct Run {
    won_at: Option<u64>,
    refused: Vec<String>,
}

/// Runs `primary`'s election on a simulated clock, 250 ms a tick from `from_ms` to `until_ms`. Each
/// vote request goes to the voter it names, which answers with [`answer_at`] at the same time, and
/// the reply goes back to the elector at once; a win is taken up with [`elected`].
fn run_election(
    primary: &Arc<Cluster>,
    voters: &[&Arc<Cluster>],
    from_ms: u64,
    until_ms: u64,
) -> Run {
    let id = primary.identity.reload();
    let me = id.meta.node_id.clone();
    let mut state = PrimaryState::default();
    let mut run = Run {
        won_at: None,
        refused: Vec::new(),
    };
    let mut now = from_ms;
    while now <= until_ms {
        let mut replies = vec![None];
        while let Some(reply) = replies.pop() {
            for out in step(primary, &id, reply, now, &mut state) {
                match out {
                    Out::Send { to, ask } => {
                        let Some(v) = voters.iter().find(|v| v.identity.meta.node_id == to) else {
                            continue;
                        };
                        match answer_at(v, &me, &serde_json::to_vec(&ask).unwrap(), now) {
                            Ok(b) => replies.push(Some((to, serde_json::from_slice(&b).unwrap()))),
                            Err(e) if !run.refused.contains(&e) => run.refused.push(e),
                            Err(_) => {}
                        }
                    }
                    Out::Elected { epoch } => {
                        elected(primary, &id, epoch);
                        run.won_at.get_or_insert(now);
                    }
                    Out::StepDown { .. } | Out::Persist => {}
                }
            }
        }
        // A primary that resumes its epoch (ADR-056) wins no election: it holds the lease once a
        // majority has granted it, and may publish from then on.
        if primary.may_publish() {
            run.won_at.get_or_insert(now);
        }
        now += 250;
    }
    run
}

// REQ: CLU-005 (ADR-1141; issue 144) — a fresh cluster with automatic failover on and voters that
// joined before the first version: the primary is elected (its pre-vote, its vote) and may
// publish; both voters' ballots name it. A second candidate gets nothing from them.
#[test]
fn clu_005_voters_that_joined_before_the_first_version_elect_the_primary() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let primary = first_node(dirs[0].path());
    let via = primary.meta.node_id.clone();
    let eligible = Cluster::new(
        joined(&primary, dirs[1].path(), Kind::Eligible, Some(&via)),
        "0.1.0",
    );
    let witness = Cluster::new(
        joined(&primary, dirs[2].path(), Kind::Witness, Some(&via)),
        "0.1.0",
    );
    // The voters hold a stream from the primary: it is the primary they follow, in epoch 1.
    eligible.hear_primary(&via, 1);
    witness.hear_primary(&via, 1);
    primary.save_failover("auto").unwrap();
    let pc = Cluster::new(primary.reload(), "0.1.0");
    assert!(
        !pc.may_publish(),
        "ADR-056: nothing is published without a lease"
    );
    let run = run_election(&pc, &[&eligible, &witness], 1_000, 41_000);
    assert!(
        run.won_at.is_some(),
        "not elected in 40 simulated seconds; the voters said: {:?}",
        run.refused
    );
    assert_eq!(pc.role().0, Role::Primary);
    assert!(pc.may_publish(), "it publishes once it holds the lease");
    for v in [&eligible, &witness] {
        assert_eq!(
            voted_for(v),
            (pc.role().1, via.clone()),
            "a voter's ballot on disk"
        );
    }

    // A second candidate is refused, inside the lease and after it.
    let dir = tempfile::tempdir().unwrap();
    let second = joined(&primary, dir.path(), Kind::Eligible, Some(&via))
        .meta
        .node_id;
    let epoch = pc.role().1 + 1;
    let won = run.won_at.unwrap_or_default();
    for at in [won + 1_000, won + 60_000] {
        for voter in [&eligible, &witness] {
            for pre in [true, false] {
                refusal(
                    asks(voter, &second, &second, epoch, pre, at),
                    "a second candidate",
                );
            }
        }
    }
    drop(dirs);
}

// REQ: CLU-005 (ADR-1141) — voters that joined with an older build (no `joined_via`) still wait
// for a version: the primary is not elected before they hold a member list.
#[test]
fn clu_005_voters_that_joined_with_an_older_build_still_wait_for_a_version() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let primary = first_node(dirs[0].path());
    let eligible = Cluster::new(
        joined(&primary, dirs[1].path(), Kind::Eligible, None),
        "0.1.0",
    );
    let witness = Cluster::new(
        joined(&primary, dirs[2].path(), Kind::Witness, None),
        "0.1.0",
    );
    primary.save_failover("auto").unwrap();
    let pc = Cluster::new(primary.reload(), "0.1.0");
    let run = run_election(&pc, &[&eligible, &witness], 1_000, 21_000);
    assert!(run.won_at.is_none());
    assert_eq!(voted_for(&eligible), no_vote());
    assert_eq!(voted_for(&witness), no_vote());
}

// REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — a node that wins an election but can't store the
// role it won (its `cluster.json` can't be written: here the file is a directory, which no write
// gets past) steps down instead of renewing a lease it can't use, the Cluster page stops showing
// it, and the wait before it stands again doubles with each failure in a row. When the disk
// heals, taking up a win stores the role and starts the wait over.
#[test]
fn clu_005_a_winner_that_cannot_store_its_role_steps_down_and_waits_before_standing_again() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let primary = first_node(dirs[0].path());
    let via = primary.meta.node_id.clone();
    let _eligible = joined(&primary, dirs[1].path(), Kind::Eligible, Some(&via));
    let _witness = joined(&primary, dirs[2].path(), Kind::Witness, Some(&via));
    primary.save_failover("auto").unwrap();
    let pc = Cluster::new(primary.reload(), "0.1.0");
    let id = pc.identity.reload();
    // The elector exists once a step has run.
    let mut state = PrimaryState::default();
    step(&pc, &id, None, 1_000, &mut state);
    let before = pc.role();
    let role_file = pc.identity.dir.join("cluster.json");
    let backup = std::fs::read(&role_file).unwrap();
    std::fs::remove_file(&role_file).unwrap();
    std::fs::create_dir(&role_file).unwrap();

    let lead = |epoch: u64, now: u64| {
        let mut g = pc.election.lock().unwrap();
        let el = g.as_mut().unwrap();
        el.phase = Phase::Leader {
            epoch,
            round: 1,
            round_started_ms: now,
            grants: std::collections::BTreeSet::new(),
            lease_until_ms: now + LEASE_MS,
        };
        el.tick(now, 0);
    };
    let leading = || {
        pc.election
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Elector::leading)
    };
    for (i, wait_ms) in [30_000_u64, 60_000].into_iter().enumerate() {
        let now = 2_000 + i as u64 * 100_000;
        lead(5, now);
        assert_eq!(leading(), Some(5));
        elected(&pc, &id, 5);
        assert_eq!(
            leading(),
            None,
            "the elector still leads a role it couldn't store"
        );
        assert_eq!(pc.role(), before, "no won epoch was stored");
        assert!(
            pc.failover_view().leading.is_none(),
            "the page shows no lease"
        );
        assert_eq!(pc.lease_snapshot(), crate::election::LeaseSnapshot::CLEARED);
        // It asks nobody until the wait is over.
        let mut g = pc.election.lock().unwrap();
        let el = g.as_mut().unwrap();
        assert!(
            el.tick(now + wait_ms - 1_000, 0)
                .iter()
                .all(|o| !matches!(o, Out::Send { .. })),
            "wait {wait_ms}"
        );
    }

    let stepped = pc
        .events()
        .into_iter()
        .filter(|e| e.kind == "stepped_down")
        .count();
    assert_eq!(stepped, 2, "each step-down is in the timeline");

    // The disk heals: a won election is stored, and the wait starts over.
    std::fs::remove_dir(&role_file).unwrap();
    std::fs::write(&role_file, backup).unwrap();
    lead(5, 300_000);
    elected(&pc, &id, 5);
    assert_eq!(pc.role().1, 5, "the epoch it won is stored");
    assert_eq!(
        pc.election.lock().unwrap().as_ref().map(Elector::leading),
        Some(Some(5))
    );
    drop(dirs);
}

// REQ: CLU-005 (ADR-1141; upstream a351bf722, issue 121) — the event log has a vote when this
// node's vote changes (a new epoch or candidate), not each time the primary renews the lease that
// vote gave it: renewals come every 5 s, and any event in between used to make each one another
// "voted" line.
#[test]
fn clu_005_a_renewal_is_not_recorded_as_another_vote() {
    let (pd, vd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let primary = first_node(pd.path());
    let p = primary.meta.node_id.clone();
    let voter = Cluster::new(
        joined(&primary, vd.path(), Kind::Eligible, Some(&p)),
        "0.1.0",
    );
    voter.hear_primary(&p, 1);
    let recorded = || voter.events().iter().filter(|e| e.kind == "voted").count();
    assert!(granted(asks(&voter, &p, &p, 1, false, 1_000)));
    assert_eq!(recorded(), 1);
    // The primary renews three times, with other events in between: the same vote.
    for i in 0..3_u64 {
        voter.event("sync_failed", &p, "version 7: something in between");
        assert!(granted(asks(&voter, &p, &p, 1, false, 6_000 + i * 5_000)));
    }
    assert_eq!(recorded(), 1, "a renewal isn't another vote");
}

// REQ: CLU-005 (ADR-1141) — a step-down for a win that can't be taken up is in the event log
// (`stepped_down`), and a win on a node without the cluster key steps down the same way instead
// of leaving the elector leading.
#[test]
fn clu_005_a_win_without_the_cluster_key_steps_down_and_is_in_the_timeline() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let primary = first_node(dirs[0].path());
    let via = primary.meta.node_id.clone();
    let _eligible = joined(&primary, dirs[1].path(), Kind::Eligible, Some(&via));
    let _witness = joined(&primary, dirs[2].path(), Kind::Witness, Some(&via));
    primary.save_failover("auto").unwrap();
    let pc = Cluster::new(primary.reload(), "0.1.0");
    let id = pc.identity.reload();
    let mut state = PrimaryState::default();
    step(&pc, &id, None, 1_000, &mut state);
    {
        let mut g = pc.election.lock().unwrap();
        let el = g.as_mut().unwrap();
        el.phase = Phase::Leader {
            epoch: 5,
            round: 1,
            round_started_ms: 2_000,
            grants: std::collections::BTreeSet::new(),
            lease_until_ms: 2_000 + LEASE_MS,
        };
        el.tick(2_000, 0);
    }
    // The key file goes away: the win can't be taken up.
    std::fs::remove_file(id.dir.join("ca.key")).unwrap();
    let id = pc.identity.reload();
    assert!(!id.holds_ca());
    elected(&pc, &id, 5);
    assert_eq!(
        pc.election
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Elector::leading),
        None,
        "the elector still leads a win it can't take up"
    );
    let stepped: Vec<_> = pc
        .events()
        .into_iter()
        .filter(|e| e.kind == "stepped_down")
        .collect();
    assert_eq!(stepped.len(), 1, "{stepped:?}");
    assert!(
        stepped[0].detail.contains("cluster key"),
        "{}",
        stepped[0].detail
    );
    drop(dirs);
}

// REQ: CLU-005 (#39) — both a higher-epoch rejected vote reply in `step` and a granted
// higher-epoch vote ask in `answer_at` immediately demote `cluster.role` (without deadlocking).
#[test]
fn clu_005_higher_epoch_vote_reply_and_ask_demote_cluster_role() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let primary = first_node(dirs[0].path());
    let via = primary.meta.node_id.clone();
    let eligible = joined(&primary, dirs[1].path(), Kind::Eligible, Some(&via));
    let _witness = joined(&primary, dirs[2].path(), Kind::Witness, Some(&via));
    let reg = primary.registry();
    primary.save_failover("auto").unwrap();
    eligible.save_registry(&reg).unwrap();
    eligible.save_failover("auto").unwrap();

    let pc = Cluster::new(primary.reload(), "0.1.0");
    pc.set_role(Role::Primary, 3).unwrap();
    let id = pc.identity.reload();
    let mut state = PrimaryState::default();
    step(&pc, &id, None, 1_000, &mut state);
    let reply = Reply {
        round: 1,
        granted: false,
        epoch: 7,
    };
    step(
        &pc,
        &id,
        Some((eligible.meta.node_id.clone(), reply)),
        2_000,
        &mut state,
    );
    assert_eq!(pc.role(), (Role::Replica, 7));

    let vc = Cluster::new(eligible.reload(), "0.1.0");
    vc.set_role(Role::Primary, 3).unwrap();
    let vid = vc.identity.reload();
    let mut vstate = PrimaryState::default();
    step(&vc, &vid, None, 1_000, &mut vstate);
    let ask = serde_json::to_vec(&Ask {
        epoch: 9,
        candidate: via.clone(),
        round: 9,
        pre: false,
        applied: (3, 0),
        fallback: None,
    })
    .unwrap();
    let reply: Reply =
        serde_json::from_slice(&answer_at(&vc, &via, &ask, 3_000 + LEASE_MS).unwrap()).unwrap();
    assert!(reply.granted);
    assert_eq!(vc.role(), (Role::Replica, 9));
    drop(dirs);
}

// REQ: CLU-005 (#39) — a winning vote reply and a voter heartbeat echoing that epoch must never
// demote the candidate/winner, a replica granting a vote must not bump its role early, and a late
// `elected(4)` after fencing to epoch 5 must not roll back to primary at epoch 4.
#[test]
fn clu_005_winning_vote_reply_and_peer_heartbeat_at_same_epoch_do_not_demote_winner() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let p = first_node(dirs[0].path());
    let pid = p.meta.node_id.clone();
    let e = joined(&p, dirs[1].path(), Kind::Eligible, Some(&pid));
    let eid_str = e.meta.node_id.clone();
    let _w = joined(&p, dirs[2].path(), Kind::Witness, Some(&pid));
    let reg = p.registry();
    p.save_failover("auto").unwrap();
    e.save_registry(&reg).unwrap();
    e.save_failover("auto").unwrap();

    // 1. Winning vote reply at epoch 4 must not self-fence cluster.role() before elected().
    // `p` holds ca.key so `can_lead` is true.
    let ec = Cluster::new(p.reload(), "0.1.0");
    ec.set_role(Role::Replica, 3).unwrap();
    let cid = ec.identity.reload();
    let mut state = PrimaryState::default();
    step(&ec, &cid, None, 1_000, &mut state);
    {
        let mut g = ec.election.lock().unwrap();
        let el = g.as_mut().unwrap();
        el.phase = Phase::Candidate {
            epoch: 4,
            round: 10,
            started_ms: 1_500,
            grants: std::collections::BTreeSet::from([pid.clone()]),
        };
    }
    let outs = step(
        &ec,
        &cid,
        Some((
            eid_str.clone(),
            Reply {
                round: 10,
                granted: true,
                epoch: 4,
            },
        )),
        2_000,
        &mut state,
    );
    assert!(
        outs.iter().any(|o| matches!(o, Out::Elected { epoch: 4 })),
        "winning vote reply must emit Out::Elected {{ epoch: 4 }}: {outs:?}"
    );
    assert_eq!(
        ec.election
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Elector::leading),
        Some(4)
    );
    assert_eq!(ec.role(), (Role::Replica, 3));

    // 2. Heartbeat echoing epoch 4 before elected() must not demote or clear the lease.
    assert!(!ec.observe_peer_epoch(&eid_str, 4));
    assert_eq!(
        ec.election
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Elector::leading),
        Some(4)
    );
    assert_eq!(ec.role(), (Role::Replica, 3));

    // 3. elected(4) promotes to (Primary, 4); another echo at epoch 4 is ignored.
    elected(&ec, &cid, 4);
    assert_eq!(ec.role(), (Role::Primary, 4));
    assert!(!ec.observe_peer_epoch(&eid_str, 4));
    assert_eq!(ec.role(), (Role::Primary, 4));

    // 4. A Replica voter at (Replica, 3) granting Ask { epoch: 4 } does not bump its role early.
    let vc = Cluster::new(e.reload(), "0.1.0");
    vc.set_role(Role::Replica, 3).unwrap();
    let vid = vc.identity.reload();
    let mut vstate = PrimaryState::default();
    step(&vc, &vid, None, 1_000, &mut vstate);
    let ask = serde_json::to_vec(&Ask {
        epoch: 4,
        candidate: pid.clone(),
        round: 10,
        pre: false,
        applied: (3, 0),
        fallback: None,
    })
    .unwrap();
    let reply: Reply =
        serde_json::from_slice(&answer_at(&vc, &pid, &ask, 3_000 + LEASE_MS).unwrap()).unwrap();
    assert!(reply.granted);
    assert_eq!(vc.role(), (Role::Replica, 3));

    // 5. A genuinely higher epoch (5) before a late elected(4) must not be rolled back.
    assert!(ec.observe_peer_epoch(&eid_str, 5));
    assert_eq!(ec.role(), (Role::Replica, 5));
    elected(&ec, &cid, 4);
    assert_eq!(ec.role(), (Role::Replica, 5));
    drop(dirs);
}
