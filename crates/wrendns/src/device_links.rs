// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; ADR-1123 points 4, 5 and 16, ADR-1220) - device links between the nodes of a
//! cluster, on a path of their own.
//!
//! - The **primary** writes ([`write`]) and names the version of its rows on its heartbeat, which
//!   goes out at once when the version changes. Nothing here takes the configuration-write lock,
//!   and nothing waits for a rollout, so a pinned and an emergency primary publish too.
//! - A **member** reads the rows from the primary when that version is not its own ([`tick`]), and
//!   says whether it is current from the heartbeats alone (`wrendns_cluster::links`).
//! - A **new primary** goes above every version it hears of. A member that holds a write from the
//!   gap keeps it, and hands it to the primary, where an administrator decides (`spec/12` §5 rule 3).
//!
//! Nothing here is on the DNS path, and a failure changes no answer (CLU-004).

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{debug, warn};
use wrendns_api::auth::{Auth, crypto};
use wrendns_api::device_link::ops::{self, Caller, LinkOp, LinkWrite};
use wrendns_api::device_link::rows::{Lost, Stamp, add_lost};
use wrendns_api::device_link::store::{Currency, LinkStore, unknown};
use wrendns_api::problem::Problem;
use wrendns_cluster::links::{Currency as Heard, LinksHead};
use wrendns_cluster::net::{Cluster, Member};
use wrendns_cluster::wire::DEVICE_LINKS_FETCH;
use wrendns_store::state::State;

use crate::cloud::sync::{current_primary_epoch, is_full_member, write_epoch};
use crate::http::Sources;

/// The `reason` of a 503 when no primary took a write.
pub(crate) const NO_PRIMARY: &str = "primary_unreachable";
/// How often a member looks at the primary's version, and the primary at its members'.
const TICK: Duration = Duration::from_millis(500);
/// The same on a node that is in no cluster: it has only the hour's key to make.
const TICK_ALONE: Duration = Duration::from_secs(10);
const FETCH_DEADLINE: Duration = Duration::from_secs(5);
/// The longest wait after failed reads: well inside the 30-second bound.
const BACKOFF_MAX: Duration = Duration::from_secs(8);
/// Where a member keeps the writes it has to hand over, in `state.db`.
const LOST_KEY: &str = "device_links.lost";

pub(crate) fn no_primary(why: &str) -> Problem {
    Problem::unavailable(why)
        .reason(NO_PRIMARY)
        .hint("Try again when the cluster's primary is back. DNS keeps answering.")
}

fn head(links: &LinkStore) -> Option<LinksHead> {
    let v = links.held().ok()?.version;
    Some(LinksHead {
        epoch: v.stamp.0,
        seq: v.stamp.1,
        digest: v.digest,
    })
}

/// Tells the links on `auth` how to know whether they are the latest, and the cluster what they are.
pub(crate) fn attach(src: &Sources, auth: &Auth) {
    let Some(cluster) = &src.cluster else {
        return;
    };
    let c = Arc::clone(cluster);
    auth.links().set_currency(move || match c.links_currency() {
        Heard::Current => Currency::Current,
        Heard::Stale => Currency::Stale,
        Heard::CutOff => Currency::CutOff,
    });
    cluster.set_links_head(head(auth.links()));
}

/// The epoch in which this node may write; 0 on a standalone node.
fn epoch(cluster: Option<&Arc<Cluster>>) -> Result<u64, Problem> {
    cluster.map_or(Ok(0), |c| {
        write_epoch(c, true)
            .map_err(|_| no_primary("this node isn't taking changes to device links"))
    })
}

fn hour_key() -> String {
    crypto::hex(&rand::random::<[u8; 16]>())
}

/// REQ: CLU-901, API-907 (T42.2) - performs `w` on this node, which takes the writes: who may do it, the
/// link token's own state, the rows, their version, and the audit log.
pub(crate) async fn write(src: &Arc<Sources>, w: LinkWrite) -> Result<(), Problem> {
    w.allowed()?;
    let auth = src
        .auth
        .get()
        .cloned()
        .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
    let cluster = src.cluster.clone();
    tokio::task::spawn_blocking(move || {
        let now = wrendns_verdict::unix_now();
        let epoch = epoch(cluster.as_ref())?;
        let out = auth.links().change(auth.state(), epoch, |rows| {
            let out = ops::perform(rows, &w, now)?;
            rows.rotate_keys(now, hour_key);
            Ok(out)
        })?;
        if let Some(c) = &cluster {
            c.set_links_head(head(auth.links()));
        }
        let actor = w.actor();
        for mut e in out.entries {
            e.detail["node"] = w.node.clone().into();
            auth.record(&actor, e.action, &e.target, &e.detail);
        }
        if out.refused {
            return Err(unknown());
        }
        Ok(())
    })
    .await
    .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
}

/// REQ: CLU-901 - a full member reads the primary's rows.
pub(crate) fn answer_fetch(
    src: &Sources,
    cluster: &Cluster,
    peer: &str,
) -> Result<Vec<u8>, String> {
    if !cluster.is_primary() {
        return Err("only the primary hands out the device links".into());
    }
    if !is_full_member(cluster, peer) {
        return Err("only a full member holds the device links".into());
    }
    let auth = src.auth.get().ok_or("the state database isn't open yet")?;
    let held = auth.links().held().map_err(|p| p.detail)?;
    Ok(held.text().as_bytes().to_vec())
}

/// The primary this node takes rows from: reachable, allowed to be primary, and of the highest epoch
/// seen (as `Cluster::links_currency` judges a heartbeat).
fn live_primary(cluster: &Cluster) -> Option<Member> {
    let reachable = cluster.reachable_peers();
    let top = cluster.elected_epoch();
    cluster.members().into_iter().find(|m| {
        m.primary
            && m.epoch >= top
            && reachable.contains(&m.node_id)
            && cluster.may_be_primary(&m.node_id)
            && current_primary_epoch(cluster, &m.node_id).is_some()
    })
}

fn waiting(state: &State) -> Vec<Lost> {
    state
        .meta_get(LOST_KEY)
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Reads the primary's rows and puts them in force here. What they lack is kept first.
async fn fetch(auth: &Arc<Auth>, cluster: &Arc<Cluster>, primary: &Member) -> Result<(), String> {
    let raw = cluster
        .call(
            &primary.node_id,
            DEVICE_LINKS_FETCH,
            Vec::new(),
            FETCH_DEADLINE,
        )
        .await?;
    let text = String::from_utf8(raw).map_err(|_| "the device links aren't text".to_owned())?;
    let (auth, cluster, primary) = (Arc::clone(auth), Arc::clone(cluster), primary.clone());
    tokio::task::spawn_blocking(move || {
        // It may have been deposed while it answered.
        if live_primary(&cluster).is_none_or(|p| p.node_id != primary.node_id) {
            return Err("the primary changed".to_owned());
        }
        let state = auth.state();
        auth.links().take(state, text, |old, new| {
            let found = new.lost_to(old);
            if found.is_empty() {
                return Ok(());
            }
            for l in &found {
                warn!(link = %l.link, kind = ?l.kind, "the primary never saw this change to a device link: it waits under Conflicts");
            }
            let mut lost = waiting(state);
            add_lost(&mut lost, found);
            let text = serde_json::to_string(&lost).map_err(|e| e.to_string())?;
            state
                .meta_set(LOST_KEY, Some(&text))
                .map_err(|e| e.to_string())
        })?;
        cluster.set_links_head(head(auth.links()));
        Ok(())
    })
    .await
    .map_err(|e| format!("the device-link worker failed: {e}"))?
}

/// `w` from this node itself: on the node that takes the writes, or sent to it.
async fn send(src: &Arc<Sources>, w: LinkWrite) -> Result<(), Problem> {
    match &src.cluster {
        Some(c) if !c.is_primary() => {
            crate::forward::device_link(Arc::clone(c), c.reachable_primary(), w).await
        }
        _ => write(src, w).await,
    }
}

/// This node, as the caller of its own writes.
fn by_node(src: &Sources, op: LinkOp) -> LinkWrite {
    LinkWrite {
        op,
        caller: Caller::Node,
        remote: None,
        node: src.cluster.as_ref().map_or_else(
            || src.config.load().node.name.to_string(),
            |c| c.identity.meta.node_id.clone(),
        ),
    }
}

/// REQ: API-907 (ADR-1123 point 6) - ends the links whose token crossed the network in clear. Until a
/// primary has done it, this node refuses the token and tries again.
async fn end_exposed(src: &Arc<Sources>, auth: &Auth, pause: &mut Pause) {
    let tokens = auth.links().still_exposed(auth.state());
    if tokens.is_empty() || !pause.over() {
        return;
    }
    let mut ok = true;
    for token in tokens {
        let link = token.link.clone();
        match send(src, by_node(src, LinkOp::Expose { token })).await {
            Ok(()) => {
                warn!(%link, "a link token crossed the network in clear over plain HTTP: the link was ended");
            }
            // The primary ended it already; its rows are on their way here.
            Err(p) if p.status == 401 => {}
            Err(p) => {
                ok = false;
                debug!(%link, "an exposed device link can't be ended yet: {}", p.detail);
            }
        }
    }
    pause.after(ok);
}

/// Hands the kept writes to the primary (or takes them here, on a node that became it), and forgets
/// them once it has them.
async fn hand_over(src: &Arc<Sources>, auth: &Arc<Auth>, st: &mut Progress) {
    if st.handed || !st.send.over() {
        return;
    }
    let a = Arc::clone(auth);
    let Ok(lost) = tokio::task::spawn_blocking(move || waiting(a.state())).await else {
        return;
    };
    if lost.is_empty() {
        st.handed = true;
        return;
    }
    let sent = send(src, by_node(src, LinkOp::KeepLost { lost })).await;
    st.send.after(sent.is_ok());
    if let Err(p) = sent {
        debug!(
            "the kept changes to device links stay here for now: {}",
            p.detail
        );
        return;
    }
    let a = Arc::clone(auth);
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(e) = a.state().meta_set(LOST_KEY, None) {
            warn!("the kept changes to device links can't be cleared: {e}");
        }
    })
    .await;
}

/// The primary's part: goes above any version a member names, after an election or a restore, and
/// makes the hour's key.
fn lead(auth: &Auth, cluster: &Cluster) -> Result<(), Problem> {
    let Ok(epoch) = write_epoch(cluster, true) else {
        return Ok(());
    };
    let held = auth.links().held()?;
    let own = held.version.stamp;
    let seen = cluster
        .members()
        .iter()
        .filter_map(|m| m.links_head)
        .map(|h| Stamp(h.epoch, h.seq))
        // A version of a later epoch than this primary's own is not for it to follow.
        .filter(|s| s.0 <= epoch)
        .max()
        .unwrap_or_default();
    // Without a link anywhere, nothing is ever written.
    if own.max(seen) == Stamp::default() {
        return Ok(());
    }
    let now = wrendns_verdict::unix_now();
    if epoch <= own.0 && seen <= own && !held.rows.keys_due(now) {
        return Ok(());
    }
    auth.links().change(auth.state(), epoch, |rows| {
        if seen > rows.stamp {
            rows.raise_above(seen);
        }
        rows.rotate_keys(now, hour_key);
        Ok(())
    })
}

/// The pause after calls that failed: 2, 4, then [`BACKOFF_MAX`] seconds.
#[derive(Debug, Default)]
struct Pause {
    failures: u32,
    until: Option<Instant>,
}

impl Pause {
    fn over(&self) -> bool {
        self.until.is_none_or(|t| Instant::now() >= t)
    }

    /// Notes how a call went.
    fn after(&mut self, ok: bool) {
        if ok {
            *self = Self::default();
            return;
        }
        self.failures = self.failures.saturating_add(1);
        let wait = Duration::from_secs(1 << self.failures.min(3)).min(BACKOFF_MAX);
        self.until = Some(Instant::now() + wait);
    }
}

/// What a node remembers between two ticks.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    /// Between reads of the primary's rows.
    read: Pause,
    /// Between the writes this node makes for itself.
    send: Pause,
    /// No kept write waits to be handed over (unknown at start, and after a read).
    handed: bool,
}

/// One pass on this node.
pub(crate) async fn tick(src: &Arc<Sources>, cluster: &Arc<Cluster>, st: &mut Progress) {
    let Some(auth) = src.auth.get().cloned() else {
        return;
    };
    end_exposed(src, &auth, &mut st.send).await;
    // The primary marks itself current as of now, so that it has a time to count from when it is not.
    let _ = cluster.links_currency();
    cluster.set_links_head(head(auth.links()));
    if cluster.is_primary() {
        let (a, c) = (Arc::clone(&auth), Arc::clone(cluster));
        if let Ok(Err(p)) = tokio::task::spawn_blocking(move || lead(&a, &c)).await {
            debug!("the device links can't be published: {}", p.detail);
        }
        cluster.set_links_head(head(auth.links()));
        hand_over(src, &auth, st).await;
        return;
    }
    // Nothing to read, by what the heartbeats said: the usual case, without a look at the disk.
    let own = head(auth.links());
    let differs = |m: &Member| m.primary && m.links_head.is_some() && m.links_head != own;
    if !cluster.members().iter().any(differs) {
        st.read = Pause::default();
        hand_over(src, &auth, st).await;
        return;
    }
    if !st.read.over() {
        return;
    }
    let c = Arc::clone(cluster);
    let Ok(Some(primary)) = tokio::task::spawn_blocking(move || live_primary(&c)).await else {
        return;
    };
    if !differs(&primary) {
        return;
    }
    st.handed = false;
    let read = fetch(&auth, cluster, &primary).await;
    st.read.after(read.is_ok());
    if let Err(why) = read {
        debug!(primary = %primary.node_id, "reading the device links failed: {why}");
        return;
    }
    hand_over(src, &auth, st).await;
}

/// One pass on a node of its own.
async fn tick_alone(src: &Arc<Sources>, st: &mut Progress) {
    let Some(auth) = src.auth.get().cloned() else {
        return;
    };
    end_exposed(src, &auth, &mut st.send).await;
    let done = tokio::task::spawn_blocking(move || {
        let now = wrendns_verdict::unix_now();
        if !auth.links().held()?.rows.keys_due(now) {
            return Ok(());
        }
        auth.links().change(auth.state(), 0, |rows| {
            rows.rotate_keys(now, hour_key);
            Ok(())
        })
    });
    if let Ok(Err(p)) = done.await {
        let p: Problem = p;
        debug!("the device links can't be kept up: {}", p.detail);
    }
}

/// Keeps this node's device links: with the cluster's on a full member, and by itself on a node alone.
pub(crate) fn spawn(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    let cluster = src.cluster.clone();
    if cluster
        .as_ref()
        .is_some_and(|c| c.identity.meta.witness || c.is_ephemeral())
    {
        return;
    }
    let every = if cluster.is_some() { TICK } else { TICK_ALONE };
    tokio::spawn(async move {
        let mut st = Progress::default();
        loop {
            match &cluster {
                Some(c) => tick(&src, c, &mut st).await,
                None => tick_alone(&src, &mut st).await,
            }
            let auth = src.auth.get().cloned();
            let woken = async {
                match &auth {
                    Some(a) => a.links().woken().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(every) => {}
                () = woken => {}
            }
        }
    });
}

#[cfg(test)]
#[path = "device_links_tests.rs"]
mod tests;
