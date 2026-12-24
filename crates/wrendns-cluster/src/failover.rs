//! Automatic failover at runtime (REQ: CLU-005; ADR-056): runs [`crate::election`] over the
//! cluster channel.
//!
//! It's on when the cluster's failover mode is `auto` (set on the primary, carried in signed
//! manifests) and the registry has at least three voters (eligible nodes plus witnesses), this
//! node among them. Otherwise the cluster stays in manual mode (ADR-051) and nothing here
//! changes roles.
//!
//! - Votes travel as RPCs (`elect.ask`) on the streams. A candidate can only ask for itself:
//!   the peer ID comes from the stream's certificate.
//! - The ballot is written to disk (fsync) before a vote is answered.
//! - The primary publishes only while its lease is valid ([`Cluster::may_publish`]). A primary
//!   that can't renew stops publishing before anyone else can be elected. DNS keeps answering
//!   throughout (CLU-004): none of this is on the query path.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::election::{
    Ask, Ballot, Choice, Contender, Elector, LEASE_MS, Out, Reply, choose_fallback,
};
use crate::net::{Cluster, Member};
use crate::node::{Identity, NodeRecord, Role};

/// The vote RPC.
pub const KIND: &str = "elect.ask";
/// REQ: CLU-005 (ADR-154, GitHub issue #3) — a Git-managed node asks an emergency primary to
/// hand over (automatic failover under the `GitOps` authority).
pub const HANDOVER_KIND: &str = "elect.handover";
/// How often the election advances.
const TICK: Duration = Duration::from_millis(250);
/// How long a vote request may take.
const ASK_DEADLINE: Duration = Duration::from_secs(2);
/// How often the registry and mode are re-read.
const RELOAD: Duration = Duration::from_secs(5);

/// The cluster's voters (eligible nodes and witnesses), sorted.
pub fn voters(id: &Identity) -> Vec<String> {
    voters_of(&id.registry())
}

/// The voters of a registry already read (one read of `nodes.json` per tick, not one per use).
fn voters_of(registry: &[crate::node::NodeRecord]) -> Vec<String> {
    let mut v: Vec<String> = registry
        .iter()
        .filter(|n| n.voter())
        .map(|n| n.node_id.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Counts the electors built in this process (see `Elector::start_rounds_at`).
static ELECTOR_GEN: AtomicU64 = AtomicU64::new(0);

/// Whether automatic failover runs on this node: `auto` mode, three or more voters, and this
/// node one of them.
pub fn active(id: &Identity) -> bool {
    let v = voters(id);
    id.meta.failover == "auto" && v.len() >= 3 && v.contains(&id.meta.node_id)
}

/// REQ: CLU-005 (review 05-05) — leases are timed on the election clock, which never steps:
/// on the wall clock, NTP setting a Pi's time after boot made every lease it granted look
/// expired at once.
fn now_ms() -> u64 {
    crate::clock::now_ms()
}

/// This node's ballot on this process's election clock ([`Ballot::adopt`]). A ballot moved
/// from another clock is stored at once, so later reads don't extend its lease again.
fn load_ballot(cluster: &Cluster, now: u64) -> Ballot {
    let mut b = cluster.identity.ballot();
    if b.adopt(crate::clock::id(), now)
        && let Err(e) = cluster.identity.save_ballot(&b)
    {
        warn!("cluster: can't store this node's ballot: {e}");
    }
    b
}

/// REQ: CLU-005 (T10.7) — what a voter answers a node it won't give a vote to (the candidate side
/// recognises it by this text).
pub const NOT_ELIGIBLE: &str = "only an eligible node can ask for votes";

/// REQ: CLU-005 (ADR-1141; upstream 523fb0bdc, issue 144) — whether `peer`, the node a vote request
/// came from, may ask this node for votes. True for a node the member list (`registry`) names as an
/// eligible node and not a witness. True also for the node this node joined through (`joined_via`),
/// while this node holds no member list (`has_registry` false: it has applied no version) and
/// votes itself (`is_voter`: an eligible node or a witness): a node's list comes in the first
/// version it applies, and the primary can publish that version only once its voters grant it a
/// lease. Once a member list exists the list decides alone, and a node that doesn't vote never
/// takes the second case. One vote per epoch, the stored ballot and the lease refusal are
/// unchanged.
fn may_ask_for_votes(
    registry: &[NodeRecord],
    has_registry: bool,
    is_voter: bool,
    joined_via: Option<&str>,
    peer: &str,
) -> bool {
    registry
        .iter()
        .any(|n| n.node_id == peer && n.eligible && !n.witness)
        || (!has_registry && is_voter && joined_via == Some(peer))
}

/// Answers `peer`'s vote request. Without a running election (a witness, or a node in manual
/// mode) the stored ballot answers, with nothing applied.
pub fn answer(cluster: &Cluster, peer: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    answer_at(cluster, peer, body, now_ms())
}

/// [`answer`] with the time on the election clock given, so a test drives both sides of an
/// election on one clock.
fn answer_at(cluster: &Cluster, peer: &str, body: &[u8], now: u64) -> Result<Vec<u8>, String> {
    let ask: Ask = serde_json::from_slice(body).map_err(|e| format!("bad vote request: {e}"))?;
    if ask.candidate != peer {
        return Err("a node can only ask for votes for itself".into());
    }
    // REQ: CLU-005 (T10.7, ADR-1141) — only a node the registry lists as eligible may stand (or,
    // for a node that votes and has applied no version, the node it joined through): a resolver
    // pod or a witness asking is refused before the ballot moves (a granted vote would bind
    // this node to it for the epoch, and a high epoch would fence the primary). The registry is
    // read first and its file's presence after, so a version applied in between refuses.
    let id = &cluster.identity;
    let registry = id.registry();
    let has_registry = id.has_registry();
    let is_voter = id.meta.eligible || id.meta.witness;
    if !may_ask_for_votes(
        &registry,
        has_registry,
        is_voter,
        id.meta.joined_via.as_deref(),
        peer,
    ) {
        return Err(NOT_ELIGIBLE.into());
    }
    let mut guard = cluster
        .election
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // REQ: CLU-005 (ADR-1141; upstream a351bf722, issue 121) — whether this node's vote changed (a
    // new epoch or candidate): a renewal only extends the lease the vote granted, and isn't
    // another vote in the event log.
    let vote_of = |b: &Ballot| (b.epoch, b.candidate.clone());
    let (reply, ballot, voted) = if let Some(el) = guard.as_mut() {
        let before = vote_of(&el.ballot);
        // Stored (or refused) before the vote leaves this node.
        let reply = answer_with_election(el, &ask, now, |b| cluster.identity.save_ballot(b))?;
        let voted = vote_of(&el.ballot) != before;
        // REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — an ask at a higher epoch steps down a
        // leader inside `on_ask`; refresh the snapshot under the election lock before returning.
        cluster.set_lease_snapshot(el.lease_snapshot(crate::clock::id()));
        (reply, None, voted)
    } else {
        let mut b = load_ballot(cluster, now);
        let before = b.clone();
        // A renewal: the asker is the primary this node follows, in the epoch it follows.
        let renewal = ask.epoch == cluster.role().1
            && cluster
                .members()
                .iter()
                .any(|m| m.primary && m.node_id == ask.candidate && m.epoch == ask.epoch);
        let reply = decide_without_election(&mut b, &ask, now, renewal);
        let voted = vote_of(&b) != vote_of(&before);
        (reply, (b != before).then_some(b), voted)
    };
    if let Some(b) = ballot {
        // Durable before the vote leaves this node.
        cluster.identity.save_ballot(&b)?;
    }
    drop(guard);
    // REQ: CLU-005 (#39) — demote `cluster.role` immediately after releasing `election` lock so a
    // restarted primary doesn't keep advertising its stale epoch/role after granting a newer vote.
    if reply.granted && !ask.pre && cluster.is_primary() && ask.epoch > cluster.role().1 {
        cluster.observe_peer_epoch(peer, ask.epoch);
    }
    if reply.granted && !ask.pre && voted {
        cluster.note_vote(&ask.candidate, ask.epoch);
    }
    serde_json::to_vec(&reply).map_err(|e| e.to_string())
}

/// REQ: CLU-005 (fork #264) - the running election's answer to `ask`: decides it, and keeps the
/// decision only when a ballot that changed is stored. When `store` fails the ballot and the phase
/// are put back as they were and the answer is an error: nothing was granted. Without this the
/// ballot in memory would run ahead of the disk, and the next ask of the same candidate (a retry)
/// would be granted with no vote on disk, which a restart could then forget (a second vote for the
/// epoch: I1 of `docs/design/election-fallback.md`).
fn answer_with_election(
    el: &mut Elector,
    ask: &Ask,
    now: u64,
    store: impl FnOnce(&Ballot) -> Result<(), String>,
) -> Result<Reply, String> {
    // The whole elector: `on_ask` also moves the naming, the window and the epoch seen, and a
    // refused answer must leave none of them changed.
    let saved = el.clone();
    let (reply, outs) = el.on_ask(ask, now);
    if outs.contains(&Out::Persist)
        && let Err(e) = store(&el.ballot)
    {
        *el = saved;
        return Err(e);
    }
    Ok(reply)
}

/// REQ: CLU-005 (fork #264) - a node whose own ballot could not be stored sends nothing this turn.
/// `outs` came from a turn that changed the ballot (it holds `Out::Persist`): the node's vote for
/// itself, or for the epoch it leads. Its asks must not leave before that vote is on disk, or
/// others could vote for it, and a restart that forgot the vote could give the epoch to another node
/// (one vote per voter per epoch). So the `Send`s are dropped, the ballot is put back as it was
/// before the turn (`before`), and a pre-vote or real round that the turn started is given up:
/// the node tries again after `retry_ms`. A leader keeps its phase: its lease comes only from rounds
/// that went out, and none did, so it stops being writable when its last lease ends (a leader's
/// lease rests on a stored ballot). Other outputs (`Elected`, `StepDown`) stay.
pub fn withhold_unstored(
    el: &mut Elector,
    before: &Ballot,
    mut outs: Vec<Out>,
    now: u64,
    retry_ms: u64,
) -> Vec<Out> {
    outs.retain(|o| !matches!(o, Out::Send { .. } | Out::Persist));
    el.ballot = before.clone();
    el.give_up_round(now, retry_ms);
    outs
}

/// REQ: CLU-005 (ADR-960) — a node with no running election (manual mode, or not a voter)
/// grants no real vote: with `auto` just turned off on a primary that now writes without a
/// lease, a vote from here could make a second primary. A pre-vote changes nothing, so it is
/// still answered.
fn decide_without_election(b: &mut Ballot, ask: &Ask, now: u64, renewal: bool) -> Reply {
    // A renewal (`renewal`: the primary this node follows, in its current epoch) is granted: it is what
    // lets a primary that has just adopted `auto` get its lease, so it can publish the record
    // that turns the replicas to `auto`. A vote for a higher epoch is refused.
    if ask.pre || renewal {
        b.decide(ask, now, (0, 0))
    } else {
        Reply {
            round: ask.round,
            granted: false,
            epoch: b.epoch,
        }
    }
}

/// Whether a primary resumes its epoch under a new election (see `step`).
fn resumes_as_primary(role: Role, epoch: u64, can_lead: bool) -> bool {
    matches!(role, Role::Primary | Role::Emergency) && epoch > 0 && can_lead
}

/// REQ: CLU-005 (ADR-154, GitHub issue #3) — why an emergency primary refuses to hand over, on
/// plain facts (`None`: it agrees). `role` is this node's; `peer_can_take_over` is whether the
/// asker is an eligible voter, Git-managed, and up.
fn handover_refusal(
    auto: bool,
    gitops: bool,
    role: Role,
    peer_can_take_over: bool,
) -> Option<&'static str> {
    if !auto {
        Some("automatic failover is off: promote the node instead")
    } else if !gitops {
        Some("the configuration doesn't come from Git: nothing needs taking over")
    } else if role != Role::Emergency {
        Some("this node isn't an emergency primary")
    } else if !peer_can_take_over {
        Some(
            "only an eligible, Git-managed node that is up can ask an emergency primary to hand over",
        )
    } else {
        None
    }
}

/// REQ: CLU-005 (ADR-154, GitHub issue #3) — `peer`, a Git-managed eligible node, asks this
/// emergency primary to hand over. The primary stops renewing its lease; the nodes that aren't
/// Git-managed hold back ([`Cluster::defers_to_git_node`]), so the election picks `peer`. If no
/// one takes over within the give-up time the primary keeps its role (ADR-118). The peer ID
/// comes from the stream's certificate; its Git-managed claim is its Hello's, which only a
/// registry-eligible node (one that already holds the cluster key) could abuse.
pub fn answer_handover(cluster: &Cluster, peer: &str) -> Result<Vec<u8>, String> {
    let id = cluster.identity.reload();
    let now = crate::net::wall_ms();
    let eligible = id
        .registry()
        .iter()
        .any(|n| n.node_id == peer && n.eligible && !n.witness);
    let git_and_up = cluster
        .members()
        .iter()
        .any(|m| m.node_id == peer && m.config_source == "gitops" && m.up(now));
    if let Some(why) = handover_refusal(
        active(&id),
        id.meta.config_authority == "gitops",
        cluster.role().0,
        eligible && git_and_up,
    ) {
        return Err(why.to_owned());
    }
    cluster.start_handover(peer);
    Ok(b"handing over".to_vec())
}

/// REQ: CLU-005 (ADR-154, GitHub issue #3) — asks the emergency primary `primary` to hand over
/// to this (Git-managed) node.
pub async fn ask_handover(cluster: &Cluster, primary: &str) -> Result<(), String> {
    cluster
        .call(primary, HANDOVER_KIND, Vec::new(), ASK_DEADLINE)
        .await
        .map(|_| ())
}

/// The election loop: until `stop`, keeps this node's role in step with the votes.
pub async fn run(cluster: Arc<Cluster>, mut stop: watch::Receiver<bool>) {
    let (tx, mut rx) = mpsc::channel::<(String, Reply)>(64);
    let mut tick = tokio::time::interval(TICK);
    let mut id = cluster.identity.reload();
    let mut reloaded = tokio::time::Instant::now();
    let mut stamp = meta_stamp(&cluster);
    let mut primary = PrimaryState::default();
    loop {
        let reply = tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => None,
            Some(r) = rx.recv() => Some(r),
        };
        // REQ: CLU-005 (ADR-960) — a change to `cluster.json` (`set-failover`, a signed record
        // adopted from the primary) is taken up on this tick, not at the next reload: a running
        // primary starts renewing its lease within one tick of the mode turning `auto`.
        let now_stamp = meta_stamp(&cluster);
        if reloaded.elapsed() >= RELOAD || now_stamp != stamp {
            id = cluster.identity.reload();
            reloaded = tokio::time::Instant::now();
            stamp = now_stamp;
        }
        let outs = step(&cluster, &id, reply, now_ms(), &mut primary);
        dispatch(&cluster, &id, outs, &tx);
    }
}

/// When `cluster.json` last changed (one `stat` per tick, on the cluster task).
fn meta_stamp(cluster: &Cluster) -> Option<std::time::SystemTime> {
    std::fs::metadata(cluster.identity.dir.join("cluster.json"))
        .and_then(|m| m.modified())
        .ok()
}

/// REQ: CLU-005 (fork #264) - durable before any request for votes leaves this node: stores the
/// ballot when the turn changed it, and when that fails withholds the turn's asks
/// ([`withhold_unstored`]).
fn store_or_withhold(
    cluster: &Cluster,
    el: &mut Elector,
    before: &Ballot,
    outs: Vec<Out>,
    now: u64,
    retry_ms: u64,
) -> Vec<Out> {
    if outs.contains(&Out::Persist)
        && let Err(e) = cluster.identity.save_ballot(&el.ballot)
    {
        warn!(
            "cluster: can't store this node's ballot, so no vote request leaves it this turn: {e}"
        );
        return withhold_unstored(el, before, outs, now, retry_ms);
    }
    outs
}

/// One turn of the election, under its lock: returns what to send and do.
#[allow(clippy::too_many_lines)] // one election turn: reload, elector init, observe, reply, tick, view, fence
fn step(
    cluster: &Cluster,
    id: &Identity,
    reply: Option<(String, Reply)>,
    now: u64,
    primary: &mut PrimaryState,
) -> Vec<Out> {
    let mut guard = cluster
        .election
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !active(id) {
        // Manual mode: roles change only by `promote` (ADR-051).
        *guard = None;
        // REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — dropped elector clears the lease snapshot
        // under the election lock.
        cluster.set_lease_snapshot(crate::election::LeaseSnapshot::CLEARED);
        drop(guard);
        // REQ: CLU-005 (T24.26): leaving automatic mode ends a lapse without a "renewed" claim.
        cluster.end_lease_lapse_for_manual_mode();
        cluster.set_lease_ok(true);
        manual_view(cluster, id, primary, now);
        return Vec::new();
    }
    let registry = id.registry();
    let voters = voters_of(&registry);
    // Only a node holding the cluster key may stand: a winner must be able to sign.
    let can_lead = id.meta.eligible && !id.meta.witness && id.holds_ca();
    if guard
        .as_ref()
        .is_none_or(|e| e.voters != voters || e.eligible != can_lead)
    {
        // REQ: CLU-005 (T24.26, ADR-990) — renewals extend a lease in memory only, so a new elector
        // starts from the running one's ballot, or from a stored one with a full lease from now.
        let previous = guard.as_ref().map(|e| e.ballot.clone());
        let ballot = Ballot::for_new_elector(previous, load_ballot(cluster, now), now);
        let mut el = Elector::new(&id.meta.node_id, voters, can_lead, ballot);
        // A reply to the previous elector may still arrive: number this one's rounds apart.
        el.start_rounds_at(1 + (ELECTOR_GEN.fetch_add(1, Ordering::Relaxed) << 20));
        // REQ: CLU-005 (ADR-947) — a node that isn't the primary waits one lease period before its
        // first try: no lease exists yet, so without the wait it would stand against a primary that is
        // up and about to take its lease. The primary itself doesn't wait: it stands at once and
        // takes the lease (waiting too let a replica win the race, in the three-node run).
        if !cluster.is_primary() {
            el.defer_first_try(now + LEASE_MS);
        }
        // REQ: CLU-005 (ADR-960) — a node stands only after it has seen a lease from another
        // primary lapse. A primary that never held a lease under `auto` is never deposed.
        el.stand_only_after_a_lease();
        // A primary resumes its epoch whenever its election starts: after a restart, and when
        // `auto` is turned on under it while it runs. It renews at once and writes again once a
        // majority grants it. A primary that is stale (a newer epoch exists) is refused by the
        // voters and steps down, as in any election.
        let (role, epoch) = cluster.role();
        if matches!(role, Role::Primary | Role::Emergency) && epoch > 0 && !can_lead {
            warn!(
                epoch,
                "cluster: this primary can't lead under automatic failover (not eligible, or without the cluster key) and stops publishing until another node is elected"
            );
        }
        if resumes_as_primary(role, epoch, can_lead) {
            el.resume(epoch);
            // The primary was writing in manual mode; it pauses for the first round (a lease it
            // never held can't be assumed) and says so once, not as a lost lease.
            cluster.begin_lease();
            info!(
                epoch,
                "cluster: this primary adopts automatic failover and renews its lease"
            );
        }
        info!(voters = el.voters.len(), can_lead, "automatic failover on");
        // REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — rebuilt or resumed elector clears the lease
        // snapshot until a majority grants a fresh round.
        cluster.set_lease_snapshot(el.lease_snapshot(crate::clock::id()));
        *guard = Some(el);
    }
    let Some(el) = guard.as_mut() else {
        return Vec::new();
    };
    let stored_ballot = el.ballot.clone();
    let local = cluster.local_state();
    el.applied = (local.epoch, local.applied_seq);
    // REQ: OPS-010 (ADR-118) — in maintenance this node votes but doesn't stand; a primary
    // handing over stops renewing, unless no one took over within the give-up time.
    // REQ: CLU-005 (ADR-154) — and under the GitOps authority a node that isn't Git-managed
    // leaves the election to one that is, while one is up (it votes either way).
    // "A primary is up" is the election's own evidence, the lease this node granted that is still
    // running: a member's `primary` flag comes from its Hello, and stays stale when a node is
    // elected on a stream that was already open (CI hit it: the deference clock ran out while an
    // emergency primary held the lease, and a node that isn't Git-managed won the handover).
    let lease_held = el.ballot.lease_held_by_other(&el.id, now);
    el.standing = !cluster.in_maintenance() && !cluster.defers_to_git_node(id, lease_held);
    if el.leading().is_some() {
        cluster.give_up_handover(crate::net::wall_ms());
    }
    el.stepping_down = cluster.stepping_down();
    // ADR-051 — only voters' epochs count (see `Cluster::may_announce_epoch`).
    let seen = cluster
        .members()
        .iter()
        .filter(|m| cluster.may_announce_epoch(&m.node_id))
        .map(|m| m.epoch)
        .fold(cluster.role().1, u64::max);
    let mut outs = el.observe(seen, now);
    let mut fence_from = None;
    if let Some((from, r)) = reply {
        cluster.note_voter_reply(&from, r.granted, r.epoch);
        outs.extend(el.on_reply(&from, &r, now));
        if !r.granted
            && r.epoch > cluster.role().1
            && !matches!(
                el.phase,
                crate::election::Phase::Leader { epoch, .. }
                    | crate::election::Phase::Candidate { epoch, .. }
                    if r.epoch <= epoch
            )
        {
            fence_from = Some((from.clone(), r.epoch));
        }
        // REQ: CLU-005 (ADR-1130, 3b) - the grant times on the election clock, which the choice of
        // the fallback needs (the wall-clock `last_grant_ms` jumps when NTP sets the time).
        if r.granted && el.leading().is_some() {
            primary.granted_ms.insert(from, now);
        }
    }
    name_for_tick(cluster, id, &registry, el, primary, now);
    let jitter = rand::random::<u64>() % (LEASE_MS / 2);
    // REQ: CLU-005 (T24.26) — the round a leader is about to leave, for the debug line below.
    let before = leader_round(el);
    outs.extend(el.tick(now, jitter));
    log_round(el, before, now);
    let outs = store_or_withhold(cluster, el, &stored_ballot, outs, now, jitter);
    // REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — update the DHCP-readable lease snapshot under
    // the election lock after every turn.
    cluster.set_lease_snapshot(el.lease_snapshot(crate::clock::id()));
    // A primary writes only while its lease holds.
    cluster.set_lease_ok(!cluster.is_primary() || el.writable(now));
    let (fb_name, fb_since, fb_epoch) = fallback_known(el, primary, now);
    cluster.set_failover_view(FailoverView {
        active: true,
        voters: el.voters.clone(),
        leading: el.leading(),
        lease_ms_left: match el.phase {
            crate::election::Phase::Leader { lease_until_ms, .. } => {
                lease_until_ms.saturating_sub(now)
            }
            _ => 0,
        },
        ballot_epoch: el.ballot.epoch,
        ballot_for: el.ballot.candidate.clone(),
        own_choice: el.leading().is_some(),
        fallback: fb_name,
        fallback_since_ms: fb_since,
        fallback_heard_epoch: fb_epoch,
    });
    // REQ: CLU-005 (#39) — release `election` lock before `observe_peer_epoch` (which acquires it).
    drop(guard);
    if let Some((peer, epoch)) = fence_from {
        cluster.observe_peer_epoch(&peer, epoch);
    }
    outs
}

/// REQ: CLU-005 (T24.26) — debug lines for a leader's renewal rounds: when one is sent, and when
/// it is left, with the grants it had (`before` is the round at the start of the turn).
fn log_round(el: &Elector, before: Option<(u64, usize, u64)>, now: u64) {
    let after = leader_round(el);
    if let (Some((round, grants, started)), Some((next, ..))) = (before, after)
        && round != next
    {
        debug!(
            round,
            grants,
            need = el.voters.len() / 2 + 1,
            voters = el.voters.len(),
            round_age_ms = now.saturating_sub(started),
            lease_ms_left = lease_left(el, now),
            "cluster: lease renewal round ended"
        );
    }
    if let Some((round, ..)) = after
        && before.is_none_or(|(r, ..)| r != round)
    {
        debug!(round, "cluster: lease renewal round sent");
    }
}

/// `(round, grants so far, started_ms)` of a leader's current renewal round.
fn leader_round(el: &Elector) -> Option<(u64, usize, u64)> {
    match &el.phase {
        crate::election::Phase::Leader {
            round,
            grants,
            round_started_ms,
            ..
        } => Some((*round, grants.len(), *round_started_ms)),
        _ => None,
    }
}

/// How long a leader's lease still runs.
fn lease_left(el: &Elector, now: u64) -> u64 {
    match el.phase {
        crate::election::Phase::Leader { lease_until_ms, .. } => lease_until_ms.saturating_sub(now),
        _ => 0,
    }
}

/// Sends vote requests (their replies come back on `tx`) and applies role changes.
fn dispatch(
    cluster: &Arc<Cluster>,
    id: &Identity,
    outs: Vec<Out>,
    tx: &mpsc::Sender<(String, Reply)>,
) {
    for o in outs {
        match o {
            Out::Send { to, ask } => {
                let (c, tx) = (Arc::clone(cluster), tx.clone());
                tokio::spawn(async move {
                    let body = serde_json::to_vec(&ask).unwrap_or_default();
                    let sent = tokio::time::Instant::now();
                    // REQ: CLU-005 (T24.26) — each vote request and renewal logs how long its
                    // answer took (debug), so a lapse shows which voter was slow or silent.
                    match c.call(&to, KIND, body, ASK_DEADLINE).await {
                        Ok(b) => match serde_json::from_slice::<Reply>(&b) {
                            Ok(r) => {
                                let took_ms =
                                    u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX);
                                c.record_elect_ask_rtt(took_ms, true);
                                debug!(
                                    voter = %to,
                                    round = ask.round,
                                    pre = ask.pre,
                                    granted = r.granted,
                                    took_ms,
                                    "cluster: vote answer"
                                );
                                let _ = tx.send((to, r)).await;
                            }
                            Err(e) => {
                                let took_ms =
                                    u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX);
                                c.record_elect_ask_rtt(took_ms, false);
                                debug!(voter = %to, "cluster: vote answer unreadable: {e}");
                            }
                        },
                        Err(e) => {
                            let took_ms =
                                u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX);
                            c.record_elect_ask_rtt(took_ms, false);
                            debug!(
                                voter = %to,
                                round = ask.round,
                                pre = ask.pre,
                                took_ms,
                                "cluster: no vote answer: {e}"
                            );
                        }
                    }
                });
            }
            Out::Elected { epoch } => elected(cluster, id, epoch),
            Out::StepDown { epoch } => {
                cluster.set_lease_ok(false);
                cluster.event(
                    "stepped_down",
                    &id.meta.node_id,
                    if cluster.stepping_down() && cluster.in_maintenance() {
                        format!("handed over for maintenance: a newer epoch than {epoch} exists")
                    } else if cluster.stepping_down() {
                        format!(
                            "handed over to a Git-managed node: a newer epoch than {epoch} exists"
                        )
                    } else {
                        format!("a newer epoch than {epoch} exists")
                    },
                );
                // A handover asked for by a Git-managed node ends with the step-down, so a later
                // election doesn't find this node still refusing to renew.
                cluster.end_handover();
            }
            Out::Persist => {}
        }
    }
}

/// REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — a win this node can't take up (`why`): the elector
/// stops leading, the lease is no longer renewed, the lease snapshot and the Cluster page's
/// failover line are cleared, a `stepped_down` event says so, and the node does not stand again
/// for a wait that doubles with each failure in a row.
fn step_down_unusable_win(cluster: &Cluster, id: &Identity, epoch: u64, why: &str) {
    let wait = cluster
        .election
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_mut()
        .and_then(|el| el.role_not_stored(epoch));
    cluster.set_lease_ok(false);
    // Not the elector's snapshot only: the page and the DHCP thread read these too.
    cluster.set_lease_snapshot(crate::election::LeaseSnapshot::CLEARED);
    let mut view = cluster.failover_view();
    view.leading = None;
    view.lease_ms_left = 0;
    cluster.set_failover_view(view);
    if let Some(ms) = wait {
        warn!(
            epoch,
            "cluster: {why}: stepping down, and not standing again for {} s",
            ms / 1000
        );
        cluster.event(
            "stepped_down",
            &id.meta.node_id,
            format!(
                "{why}: gave up epoch {epoch}, and doesn't stand again for {} s",
                ms / 1000
            ),
        );
    } else {
        warn!("cluster: {why}");
    }
}

/// Becomes the primary of `epoch` after winning it.
fn elected(cluster: &Cluster, id: &Identity, epoch: u64) {
    if !id.holds_ca() {
        // REQ: CLU-005 (ADR-1141) — a win that can't be taken up leaves the elector leading
        // and renewing a lease nobody can use: it steps down and waits, as when the role can't be
        // stored.
        step_down_unusable_win(
            cluster,
            id,
            epoch,
            "won the election but doesn't hold the cluster key yet",
        );
        return;
    }
    // ADR-048 — a GitOps cluster's node that isn't GitOps-managed coordinates only.
    let gitops = id.meta.config_authority == "gitops";
    let role = if gitops && cluster.config_source() != "gitops" {
        Role::Emergency
    } else {
        Role::Primary
    };
    match cluster.apply_elected_role(role, epoch) {
        Ok(true) => {
            info!(epoch, ?role, "cluster: elected primary");
            cluster.event(
                "elected",
                &id.meta.node_id,
                format!("epoch {epoch} by vote"),
            );
        }
        Ok(false) => {
            debug!(
                epoch,
                "cluster: election win superseded by a newer epoch before role was stored"
            );
        }
        Err(e) => {
            // REQ: CLU-005 (ADR-1141; upstream 0c620ee03) — a node whose role can't be stored isn't
            // the primary: it stops leading and waits before it stands again. Left leading, it
            // renewed a lease that kept every other node from being elected, with nobody
            // publishing.
            step_down_unusable_win(
                cluster,
                id,
                epoch,
                &format!("elected but can't store the new role ({e})"),
            );
        }
    }
}

/// REQ: CLU-009 (T24.33) — the last vote reply a voter gave this node, on the wall clock.
#[derive(Debug, Clone, Default)]
pub struct VoterReply {
    /// When the reply came (Unix ms).
    pub at_ms: u64,
    pub granted: bool,
    /// The epoch the voter reported.
    pub epoch: u64,
    /// When it last granted a vote or lease renewal (Unix ms).
    pub last_grant_ms: Option<u64>,
}

/// What the Cluster page shows about the election (ADR-056).
#[derive(Debug, Clone, Default)]
pub struct FailoverView {
    pub active: bool,
    pub voters: Vec<String>,
    /// The epoch this node leads, when it's the elected primary.
    pub leading: Option<u64>,
    /// How long this primary's lease still runs (0 when it isn't leading).
    pub lease_ms_left: u64,
    pub ballot_epoch: u64,
    pub ballot_for: String,
    /// REQ: CLU-005 (ADR-1130, 3g) - the replica named as the election's fallback: the one this
    /// node names (when it is the primary, also in manual failover), or the one it last heard in a
    /// renewal it granted (a replica, only while that naming matches its ballot). `None`: none.
    pub fallback: Option<String>,
    /// Whether `fallback` is this node's own choice as the leading primary (or the manual-mode
    /// primary), not a naming heard from another primary: only that goes into a heartbeat.
    pub own_choice: bool,
    /// When the name was given (on the primary) or first heard (on a replica), in Unix ms.
    pub fallback_since_ms: Option<u64>,
    /// On a replica: the epoch of the primary whose renewal named the fallback.
    pub fallback_heard_epoch: Option<u64>,
}

/// REQ: CLU-005 (ADR-1130, 3b) - what the primary keeps between ticks to name its fallback.
#[derive(Debug, Default)]
struct PrimaryState {
    choice: Choice,
    /// When this node was first seen leading (election clock).
    led_since_ms: Option<u64>,
    /// When each voter last granted this node a reply (election clock).
    granted_ms: BTreeMap<String, u64>,
}

/// REQ: CLU-005 (ADR-1130, 3b) - the primary names its fallback once per tick, before `tick` builds
/// the renewal that carries the name; a node that does not lead names nobody.
fn name_for_tick(
    cluster: &Cluster,
    id: &Identity,
    registry: &[crate::node::NodeRecord],
    el: &mut Elector,
    primary: &mut PrimaryState,
    now: u64,
) {
    if el.leading().is_some() {
        el.fallback = name_fallback(cluster, id, registry, primary, true, now);
    } else {
        *primary = PrimaryState::default();
        el.fallback = None;
    }
}

/// REQ: CLU-005 (ADR-1130, 3f) - manual mode: nobody stands, but a primary still names the replica
/// that would be the fallback, for the Cluster page (heartbeats carry it).
fn manual_view(cluster: &Cluster, id: &Identity, primary: &mut PrimaryState, now: u64) {
    let name = if cluster.is_primary() {
        name_fallback(cluster, id, &id.registry(), primary, false, now)
    } else {
        *primary = PrimaryState::default();
        None
    };
    let since = name
        .as_ref()
        .map(|_| wall_since(now, primary.choice.since_ms));
    cluster.set_failover_view(FailoverView {
        own_choice: true,
        fallback: name,
        fallback_since_ms: since,
        ..FailoverView::default()
    });
}

/// REQ: CLU-005 (ADR-1130, 3g) - the fallback as this node knows it, with since when (Unix ms) and
/// the epoch heard: the one it names (a primary), or the one it last heard in a renewal it granted
/// (a replica, while that naming matches its ballot).
fn fallback_known(
    el: &Elector,
    primary: &PrimaryState,
    now: u64,
) -> (Option<String>, Option<u64>, Option<u64>) {
    if el.leading().is_some() {
        let name = primary.choice.fallback.clone();
        let since = name
            .as_ref()
            .map(|_| wall_since(now, primary.choice.since_ms));
        (name, since, None)
    } else if let Some(n) = el.valid_naming()
        && n.fallback.is_some()
    {
        (
            n.fallback.clone(),
            Some(wall_since(now, n.heard_ms)),
            Some(n.epoch),
        )
    } else {
        (None, None, None)
    }
}

/// The wall-clock time (Unix ms) of a moment on the election clock.
fn wall_since(now: u64, then: u64) -> u64 {
    crate::net::wall_ms().saturating_sub(now.saturating_sub(then))
}

/// REQ: CLU-005 (ADR-1130, 3b) - the replicas the primary may name: eligible and not a witness in
/// the registry (the test of `answer`), not this node, up, not in maintenance, and `present` in
/// the election. Pure but for `present`, so the rules are tested without a network.
pub fn contenders(
    registry: &[crate::node::NodeRecord],
    members: &[Member],
    self_id: &str,
    gitops: bool,
    wall_now: u64,
    present: impl Fn(&str) -> bool,
) -> Vec<Contender> {
    members
        .iter()
        .filter(|m| m.node_id != self_id)
        .filter(|m| {
            registry
                .iter()
                .any(|n| n.node_id == m.node_id && n.eligible && !n.witness)
        })
        .filter(|m| m.up(wall_now) && m.in_maintenance(wall_now).is_none())
        .filter(|m| present(&m.node_id))
        .map(|m| Contender {
            id: m.node_id.clone(),
            applied: (m.applied_epoch.unwrap_or(m.epoch), m.applied_seq),
            git_first: gitops && m.config_source == "gitops",
        })
        .collect()
}

/// REQ: CLU-005 (ADR-1130, 3b) - chooses the fallback for this tick and records the event when the
/// name changes. `require_grants` is false in manual mode, which has no renewals: a replica is
/// then present when it is up.
fn name_fallback(
    cluster: &Cluster,
    id: &Identity,
    registry: &[crate::node::NodeRecord],
    st: &mut PrimaryState,
    require_grants: bool,
    now: u64,
) -> Option<String> {
    let led_since = *st.led_since_ms.get_or_insert(now);
    // "Present in the election": it granted a renewal within a lease, or this primary has led for
    // less than one lease (nobody had a chance to grant yet).
    let recent_lead = now.saturating_sub(led_since) < LEASE_MS;
    let granted = &st.granted_ms;
    let gitops = id.meta.config_authority == "gitops";
    let list = contenders(
        registry,
        &cluster.members(),
        &id.meta.node_id,
        gitops,
        crate::net::wall_ms(),
        |n| {
            !require_grants
                || recent_lead
                || granted
                    .get(n)
                    .is_some_and(|t| now.saturating_sub(*t) <= LEASE_MS)
        },
    );
    let next = choose_fallback(&st.choice, &list, now);
    if next.fallback != st.choice.fallback {
        match &next.fallback {
            Some(n) => {
                let why = if list.iter().any(|c| c.id == *n && c.git_first) {
                    "Git-managed"
                } else {
                    "most caught up"
                };
                cluster.event("fallback_named", &id.meta.node_id, format!("{n} is the fallback: {why}"));
            }
            None => cluster.event(
                "fallback_named",
                &id.meta.node_id,
                "no replica can be the fallback: none is up, eligible, out of maintenance and granting",
            ),
        }
    }
    st.choice = next;
    st.choice.fallback.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::election::Phase;

    // REQ: CLU-005 (ADR-960) — a node in manual mode refuses a real vote but answers a pre-vote.
    #[test]
    fn clu_005_t21_7_manual_mode_refuses_real_votes() {
        let ask = |pre| Ask {
            epoch: 2,
            candidate: "c".into(),
            round: 1,
            pre,
            applied: (0, 0),
            fallback: None,
        };
        let mut b = Ballot::default();
        let r = decide_without_election(&mut b, &ask(false), 1_000, false);
        assert!(!r.granted);
        assert_eq!(b, Ballot::default(), "the ballot moved");
        assert!(decide_without_election(&mut b, &ask(true), 1_000, false).granted);
        // A renewal (the caller found the asker to be the primary this node follows, in its
        // epoch) is granted even on an empty ballot, which is the state of a replica that never
        // voted; a vote for another epoch or another candidate is refused.
        let mk = |epoch, candidate: &str| Ask {
            epoch,
            candidate: candidate.into(),
            round: 1,
            pre: false,
            applied: (0, 0),
            fallback: None,
        };
        let mut b = Ballot::default();
        assert!(decide_without_election(&mut b, &mk(1, "a"), 1_000, true).granted);
        assert_eq!(b.epoch, 1);
        assert!(!decide_without_election(&mut b, &mk(2, "a"), 1_000, false).granted);
        assert!(!decide_without_election(&mut b, &mk(1, "c"), 1_000, false).granted);
    }

    // REQ: CLU-005 (ADR-960) — a primary resumes whatever its stored ballot says.
    #[test]
    fn clu_005_t21_7_a_primary_resumes_whatever_its_ballot() {
        assert!(resumes_as_primary(Role::Primary, 1, true));
        assert!(resumes_as_primary(Role::Emergency, 4, true));
        assert!(!resumes_as_primary(Role::Replica, 1, true));
        assert!(!resumes_as_primary(Role::Primary, 0, true));
        assert!(!resumes_as_primary(Role::Primary, 1, false));
    }

    fn voter(id: &str) -> Elector {
        let ids: Vec<String> = ["x", "y", "z"].iter().map(|v| (*v).to_owned()).collect();
        Elector::new(id, ids, true, Ballot::default())
    }

    fn real_ask(epoch: u64, who: &str) -> Ask {
        Ask {
            epoch,
            candidate: who.into(),
            round: 1,
            pre: false,
            applied: (0, 0),
            fallback: None,
        }
    }

    // REQ: CLU-005 (fork #264) - when the node's own ballot can't be stored, the asks of that turn
    // don't leave it: the sends are dropped, the ballot is as it was, the round is given up, and
    // the node can still vote once in the epoch it asked for (one vote per voter per epoch).
    #[test]
    fn clu_005_fork_264_a_ballot_that_cannot_be_stored_sends_nothing() {
        let mut x = voter("x");
        let before = x.ballot.clone();
        let _ = x.tick(0, 0);
        let Phase::PreCandidate { round, .. } = x.phase else {
            panic!("a pre-vote")
        };
        let granted = Reply {
            round,
            granted: true,
            epoch: 0,
        };
        // The real round starts: its own vote changes the ballot, and its asks go to y and z.
        let outs = x.on_reply("y", &granted, 10);
        assert!(outs.contains(&Out::Persist));
        assert_eq!(
            outs.iter()
                .filter(|o| matches!(o, Out::Send { ask, .. } if !ask.pre))
                .count(),
            2
        );
        assert_eq!(x.ballot.candidate, "x");
        // The store fails.
        let outs = withhold_unstored(&mut x, &before, outs, 10, 1_000);
        assert!(
            outs.iter()
                .all(|o| !matches!(o, Out::Send { .. } | Out::Persist)),
            "{outs:?}"
        );
        assert_eq!(
            x.ballot, before,
            "the vote for itself is gone with the asks"
        );
        assert_eq!(x.phase, Phase::Follower, "the candidacy is given up");
        // It doesn't try again before the retry, and can still vote once in epoch 1.
        assert!(x.tick(500, 0).is_empty(), "waits for its retry");
        let (r, _) = x.on_ask(&real_ask(1, "z"), 600);
        assert!(r.granted, "its vote for epoch 1 is still free");
        let (r, _) = x.on_ask(&real_ask(1, "y"), 601);
        assert!(!r.granted, "and only once");
        // After the retry it stands again, for the next epoch.
        let outs = x.tick(1_200 + LEASE_MS, 0);
        assert!(
            outs.iter().any(|o| matches!(o, Out::Send { .. })),
            "{outs:?}"
        );
    }

    // REQ: CLU-005 (fork #264) - an answer whose vote can't be stored grants nothing, and the next
    // ask of the same candidate is not granted from memory either; once the store works it is.
    #[test]
    fn clu_005_fork_264_an_answer_whose_vote_cannot_be_stored_grants_nothing() {
        let mut y = voter("y");
        let failing = |_: &Ballot| Err("disk full".to_owned());
        for t in [1_000, 2_000] {
            let r = answer_with_election(&mut y, &real_ask(1, "z"), t, failing);
            assert_eq!(r, Err("disk full".to_owned()));
            assert_eq!(y.ballot, Ballot::default(), "the vote isn't kept in memory");
        }
        // A pre-vote changes nothing and needs no store.
        let pre = Ask {
            pre: true,
            ..real_ask(1, "z")
        };
        assert!(
            answer_with_election(&mut y, &pre, 2_500, failing)
                .unwrap()
                .granted
        );
        // The store works again: the vote is granted, stored, and kept.
        let stored = std::cell::RefCell::new(None);
        let r = answer_with_election(&mut y, &real_ask(1, "z"), 3_000, |b| {
            *stored.borrow_mut() = Some(b.clone());
            Ok(())
        })
        .unwrap();
        assert!(r.granted);
        assert_eq!(
            stored.borrow().as_ref().map(|b| b.candidate.as_str()),
            Some("z")
        );
        assert_eq!((y.ballot.epoch, y.ballot.candidate.as_str()), (1, "z"));
    }

    // REQ: CLU-005 (fork #264, ADR-1130) - an answer that is refused because its vote could not be
    // stored leaves the whole elector as it was: the naming, the window and the epoch seen too.
    #[test]
    fn clu_005_fork_264_a_refused_answer_leaves_the_naming_and_the_window_alone() {
        let mut y = voter("y");
        let named = Ask {
            fallback: Some("q".into()),
            ..real_ask(5, "z")
        };
        let r = answer_with_election(&mut y, &named, 1_000, |_| Err("disk full".to_owned()));
        assert_eq!(r, Err("disk full".to_owned()));
        assert!(y.naming.is_none(), "no naming from a refused ask");
        assert_eq!(y.max_epoch, 0, "no epoch seen from a refused ask");
        assert_eq!(y.ballot, Ballot::default());
    }

    fn record(id: &str, eligible: bool, witness: bool) -> crate::node::NodeRecord {
        crate::node::NodeRecord {
            node_id: id.into(),
            site: String::new(),
            eligible,
            advertise: Vec::new(),
            joined: 0,
            witness,
            ephemeral: false,
            assertion_key: String::new(),
        }
    }

    fn member(id: &str, epoch: u64, applied_epoch: Option<u64>, seq: u64) -> Member {
        Member {
            node_id: id.into(),
            last_seen_ms: 1_000_000,
            epoch,
            applied_epoch,
            applied_seq: seq,
            ..Member::default()
        }
    }

    // REQ: CLU-005 (ADR-1130, 3b) - a witness, a node that is down, one in maintenance, the primary
    // itself and a replica that granted nothing for a lease are never contenders.
    #[test]
    fn clu_005_fallback_a_witness_is_never_named() {
        let registry = [
            record("a", true, false),
            record("b", true, false),
            record("c", true, false),
            record("d", true, false),
            record("e", true, false),
            record("w", false, true),
        ];
        let mut members = vec![
            member("b", 1, Some(1), 5),
            member("c", 1, Some(1), 5),
            member("d", 1, Some(1), 5),
            member("e", 1, Some(1), 5),
            member("w", 1, Some(1), 9),
        ];
        members[1].last_seen_ms = 0; // c: not heard for a long time
        members[2].maintenance = Some(crate::net::MaintenanceWindow {
            since_ms: 0,
            until_ms: u64::MAX,
            ..Default::default()
        });
        // (`members[2]` is d)
        let wall = 1_001_000;
        let list = contenders(&registry, &members, "a", false, wall, |_| true);
        let ids: Vec<&str> = list.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["b", "e"],
            "no witness, no down node, none in maintenance"
        );
        // A replica that granted nothing for a lease is not present: it is renamed.
        let present = |n: &str| n != "b";
        let list = contenders(&registry, &members, "a", false, wall, present);
        assert_eq!(
            list.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["e"]
        );
        let held = Choice {
            fallback: Some("b".into()),
            since_ms: 0,
            behind_since_ms: None,
        };
        assert_eq!(
            choose_fallback(&held, &list, 5).fallback.as_deref(),
            Some("e")
        );
    }

    // REQ: CLU-005 (ADR-1130, 3b) - the rank is the data epoch and the applied seq the vote check
    // compares, not `Member::epoch` (the larger of the role epoch and the data epoch).
    #[test]
    fn clu_005_fallback_the_rank_uses_the_data_epoch() {
        let registry = [
            record("a", true, false),
            record("b", true, false),
            record("c", true, false),
        ];
        // Both report epoch 5 (a role epoch). b's data is from epoch 2 with seq 90; c's from epoch
        // 3 with seq 1: c is the more caught up, as the vote check sees it.
        let members = [member("b", 5, Some(2), 90), member("c", 5, Some(3), 1)];
        let list = contenders(&registry, &members, "a", false, 1_000_500, |_| true);
        assert_eq!(list[0].applied, (2, 90));
        assert_eq!(list[1].applied, (3, 1));
        assert_eq!(
            choose_fallback(&Choice::default(), &list, 0)
                .fallback
                .as_deref(),
            Some("c")
        );
        // A node that does not send the field is ranked by `Member::epoch`.
        let members = [member("b", 5, None, 90), member("c", 5, Some(3), 1)];
        let list = contenders(&registry, &members, "a", false, 1_000_500, |_| true);
        assert_eq!(list[0].applied, (5, 90));
    }

    // REQ: CLU-005 (ADR-1130, 3b) - under a `gitops` authority a Git-managed replica is flagged to
    // rank first; under a `file` authority nobody is.
    #[test]
    fn clu_005_fallback_gitops_flags_the_git_managed_contender() {
        let registry = [
            record("a", true, false),
            record("b", true, false),
            record("c", true, false),
        ];
        let mut c = member("c", 1, Some(1), 1);
        c.config_source = "gitops".into();
        let members = [member("b", 1, Some(1), 9), c];
        let git = contenders(&registry, &members, "a", true, 1_000_500, |_| true);
        assert_eq!(
            git.iter().map(|c| c.git_first).collect::<Vec<_>>(),
            [false, true]
        );
        assert_eq!(
            choose_fallback(&Choice::default(), &git, 0)
                .fallback
                .as_deref(),
            Some("c")
        );
        let file = contenders(&registry, &members, "a", false, 1_000_500, |_| true);
        assert!(file.iter().all(|c| !c.git_first));
    }

    /// REQ: CLU-005 (ADR-154, GitHub issue #3) — an emergency primary hands over only under
    /// automatic failover and the `GitOps` authority, only when it is an emergency primary, and
    /// only to an eligible, Git-managed node that is up; every refusal says why.
    #[test]
    fn clu_005_an_emergency_primary_hands_over_only_to_a_node_that_can_publish() {
        let emergency = Role::Emergency;
        assert_eq!(handover_refusal(true, true, emergency, true), None);
        let refusals = [
            handover_refusal(false, true, emergency, true),
            handover_refusal(true, false, emergency, true),
            handover_refusal(true, true, Role::Primary, true),
            handover_refusal(true, true, emergency, false),
        ];
        assert!(handover_refusal(true, true, Role::Replica, true).is_some());
        for (i, r) in refusals.iter().enumerate() {
            assert!(r.is_some(), "case {i} was agreed to");
            for (j, other) in refusals.iter().enumerate() {
                assert!(
                    i == j || r != other,
                    "cases {i} and {j} give the same reason"
                );
            }
        }
        // The reasons name the way out where there is one.
        assert!(refusals[0].is_some_and(|r| r.contains("promote")));
    }

    fn auto_three_voter_cluster() -> (tempfile::TempDir, Arc<Cluster>, Identity, String) {
        let dir = tempfile::tempdir().unwrap();
        let mut id = Identity::init(dir.path(), "test", vec![], "").unwrap();
        let me = id.meta.node_id.clone();
        id.save_registry(&[
            record(&me, true, false),
            record("node-b", true, false),
            record("witness-w", false, true),
        ])
        .unwrap();
        id.save_failover("auto").unwrap();
        id = id.reload();
        let cluster = Cluster::new(id.clone(), "0.1.0");
        (dir, cluster, id, me)
    }

    /// Drives a freshly created 3-voter primary cluster through one renewal round so it holds a
    /// live leadership lease snapshot at `now`, returning `(epoch, expected_lease_until)`.
    fn elect_primary_with_live_snapshot(
        cluster: &Cluster,
        id: &Identity,
        primary: &mut PrimaryState,
        now: u64,
    ) -> (u64, u64) {
        let outs = step(cluster, id, None, now, primary);
        assert_eq!(
            cluster.lease_snapshot().lease_until_ms,
            0,
            "resumed primary has zero snapshot before a majority grants"
        );
        let ask = outs
            .iter()
            .find_map(|o| match o {
                Out::Send { ask, .. } => Some(ask.clone()),
                _ => None,
            })
            .expect("resumed primary sends a renewal round");
        let reply = Reply {
            round: ask.round,
            granted: true,
            epoch: ask.epoch,
        };
        let _ = step(
            cluster,
            id,
            Some(("node-b".into(), reply)),
            now + 50,
            primary,
        );
        let expected_until = now + LEASE_MS - crate::election::MARGIN_MS;
        let snap = cluster.lease_snapshot();
        assert_eq!(snap.clock_id, crate::clock::id());
        assert_eq!(snap.epoch, ask.epoch);
        assert_eq!(snap.lease_until_ms, expected_until);
        (ask.epoch, expected_until)
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — elector snapshot populates when a majority
    /// grants a Leader round, hashes voters deterministically independent of order, and validates
    /// `clock_id`, epoch, `voters_hash`, and boot-clock expiry.
    #[test]
    fn clu_903_lease_snapshot_populated_on_leader_and_matches_voters_hash() {
        let (_dir, cluster, id, me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let now = 10_000;
        let (epoch, until) = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, now);
        let snap = cluster.lease_snapshot();
        let h_a = crate::election::voters_hash([me.as_str(), "node-b", "witness-w"]);
        let h_b = crate::election::voters_hash(["witness-w", me.as_str(), "node-b", "node-b"]);
        assert_eq!(h_a, h_b, "voters_hash is order- and duplicate-independent");
        assert_eq!(snap.voters_hash, h_a);
        assert!(snap.is_live(crate::clock::id(), epoch, h_a, until - 1));
        assert!(!snap.is_live(crate::clock::id(), epoch, h_a, until));
        assert!(!snap.is_live(crate::clock::id().wrapping_add(1), epoch, h_a, now));
        assert!(!snap.is_live(crate::clock::id(), epoch + 1, h_a, now));
        let other_voters = crate::election::voters_hash([me.as_str(), "node-b", "node-c"]);
        assert!(!snap.is_live(crate::clock::id(), epoch, other_voters, now));
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 1: observing a higher epoch from a voter
    /// via `observe_peer_epoch` clears the snapshot and steps down the elector immediately before
    /// the next failover tick; a non-voter is ignored.
    #[test]
    fn clu_903_lease_snapshot_cleared_on_observe_peer_epoch() {
        let (_dir, cluster, id, _me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let (epoch, _) = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        // Unknown / non-voter peer must NOT clear the snapshot.
        assert!(!cluster.observe_peer_epoch("resolver-pod", epoch + 5));
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        // Voter peer with higher epoch fences immediately.
        assert!(cluster.observe_peer_epoch("node-b", epoch + 1));
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
        assert_eq!(cluster.role(), (Role::Replica, epoch + 1));
        let guard = cluster.election.lock().unwrap();
        assert_eq!(
            guard.as_ref().map(crate::election::Elector::leading),
            Some(None),
            "elector stepped down immediately inside observe_peer_epoch"
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 2: receiving a higher-epoch `elect.ask`
    /// in `failover::answer` steps down the leader and clears the snapshot immediately under the
    /// election lock.
    #[test]
    fn clu_903_lease_snapshot_cleared_on_higher_epoch_ask_in_answer() {
        let (_dir, cluster, id, _me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let (epoch, _) = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        // Advance past the self-granted ballot lease so `node-b`'s higher-epoch ask is granted.
        {
            let mut guard = cluster.election.lock().unwrap();
            if let Some(el) = guard.as_mut() {
                el.ballot.lease_until_ms = 0;
            }
        }
        let ask = Ask {
            epoch: epoch + 1,
            candidate: "node-b".into(),
            round: 99,
            pre: false,
            applied: (epoch + 1, 0),
            fallback: None,
        };
        let body = serde_json::to_vec(&ask).unwrap();
        let reply_bytes = answer(&cluster, "node-b", &body).unwrap();
        let reply: Reply = serde_json::from_slice(&reply_bytes).unwrap();
        assert!(reply.granted);
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 3: receiving a refused `Reply` carrying a
    /// higher epoch in `failover::step` steps down the leader and clears the snapshot.
    #[test]
    fn clu_903_lease_snapshot_cleared_on_higher_epoch_reply_in_step() {
        let (_dir, cluster, id, _me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let (epoch, _) = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        let refusal = Reply {
            round: 1,
            granted: false,
            epoch: epoch + 1,
        };
        let outs = step(
            &cluster,
            &id,
            Some(("node-b".into(), refusal)),
            10_500,
            &mut primary,
        );
        assert!(
            outs.iter()
                .any(|o| matches!(o, Out::StepDown { epoch: e } if *e == epoch))
        );
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 4: dropping the elector when leaving
    /// automatic mode (`!active(id)`) clears the snapshot.
    #[test]
    fn clu_903_lease_snapshot_cleared_when_elector_dropped_for_manual_mode() {
        let (_dir, cluster, mut id, _me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let _ = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        id.save_failover("manual").unwrap();
        id = id.reload();
        let outs = step(&cluster, &id, None, 11_000, &mut primary);
        assert_eq!(outs, Vec::<Out>::new());
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 5: rebuilding the elector when the voter
    /// set changes clears the snapshot until the new voter set grants a fresh round.
    #[test]
    fn clu_903_lease_snapshot_cleared_when_elector_rebuilt_for_voter_change() {
        let (_dir, cluster, mut id, me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let _ = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        // Add a fourth voter: `step` rebuilds the elector and resumes with `lease_until_ms == 0`.
        id.save_registry(&[
            record(&me, true, false),
            record("node-b", true, false),
            record("node-c", true, false),
            record("witness-w", false, true),
        ])
        .unwrap();
        id = id.reload();
        let _ = step(&cluster, &id, None, 11_000, &mut primary);
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 6: `Elector::resume`, `Follower`,
    /// `PreCandidate`, and `Candidate` phases all yield a cleared snapshot.
    #[test]
    fn clu_903_lease_snapshot_cleared_on_resume_and_non_leader_phases() {
        let mut el = voter("x");
        assert_eq!(
            el.lease_snapshot(42),
            crate::election::LeaseSnapshot::CLEARED
        );
        // PreCandidate phase (from tick after election timeout).
        let _ = el.tick(30_000, 0);
        assert!(matches!(
            el.phase,
            crate::election::Phase::PreCandidate { .. }
        ));
        assert_eq!(
            el.lease_snapshot(42),
            crate::election::LeaseSnapshot::CLEARED
        );
        // Candidate phase (after a majority pre-vote grant from voter "y").
        let crate::election::Phase::PreCandidate {
            round: pre_round, ..
        } = el.phase
        else {
            unreachable!()
        };
        let _ = el.on_reply(
            "y",
            &Reply {
                round: pre_round,
                granted: true,
                epoch: 0,
            },
            30_050,
        );
        assert!(matches!(el.phase, crate::election::Phase::Candidate { .. }));
        assert_eq!(
            el.lease_snapshot(42),
            crate::election::LeaseSnapshot::CLEARED
        );
        // Resumed primary has `lease_until_ms == 0` -> cleared until renewed.
        el.resume(5);
        assert_eq!(
            el.lease_snapshot(42),
            crate::election::LeaseSnapshot::CLEARED
        );
    }

    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — path 7: demoting role via `Cluster::set_role`
    /// clears the lease snapshot immediately.
    #[test]
    fn clu_903_lease_snapshot_cleared_on_set_role_demotion() {
        let (_dir, cluster, id, _me) = auto_three_voter_cluster();
        let mut primary = PrimaryState::default();
        let (epoch, _) = elect_primary_with_live_snapshot(&cluster, &id, &mut primary, 10_000);
        assert!(cluster.lease_snapshot().lease_until_ms > 0);
        cluster.set_role(Role::Replica, epoch + 1).unwrap();
        assert_eq!(
            cluster.lease_snapshot(),
            crate::election::LeaseSnapshot::CLEARED
        );
    }
}

#[cfg(test)]
#[path = "failover_tests.rs"]
mod vote_tests;
