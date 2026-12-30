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

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{debug, warn};
use wrendns_api::auth::{Auth, crypto};
use wrendns_api::device_link::api::{Addresses, LinkDevice, SelfFacts, SourceView, join_addresses};
use wrendns_api::device_link::ops::{self, Caller, LinkNow, LinkOp, LinkWrite};
use wrendns_api::device_link::report::{self, KnownMac, Stored};
use wrendns_api::device_link::rows::{Lost, Stamp, add_lost};
use wrendns_api::device_link::store::{Currency, LinkStore, unknown};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::links::{Currency as Heard, LinksHead};
use wrendns_cluster::net::{Cluster, Member};
use wrendns_cluster::wire::DEVICE_LINKS_FETCH;
use wrendns_store::state::State;

use crate::cloud::sync::{current_primary_epoch, is_full_member, write_epoch};
use crate::discovery::thread::RETENTION_SECS;
use crate::http::Sources;
use crate::link_seen::Host;

/// The `reason` of a 503 when no primary took a write.
pub(crate) const NO_PRIMARY: &str = "primary_unreachable";
/// How often a member looks at the primary's version, and the primary at its members'.
const TICK: Duration = Duration::from_millis(500);
/// The same on a node that is in no cluster: it has only the hour's key to make.
const TICK_ALONE: Duration = Duration::from_secs(10);
/// How often the calls of linked computers go to the primary.
const USES_EVERY: Duration = Duration::from_secs(60);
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
pub(crate) async fn write(src: &Arc<Sources>, w: LinkWrite) -> Result<Option<LinkNow>, Problem> {
    w.allowed()?;
    let mut w = w;
    if w.node.is_empty() {
        w.node = this_node(src);
    }
    // REQ: CLU-010 - an older member answers 404 to a linked computer, so the first link waits for every
    // member. Everything that ends a link never waits.
    if matches!(w.op, LinkOp::Make { .. }) {
        crate::upgrade_gate::enforce(
            src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::DeviceLinks,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then repeat this. DNS is unaffected.")
        })?;
        // The registry this node holds decides, not the member that sent the call.
        if let LinkOp::Make { device: id, .. } = &w.op
            && device(src, id).is_none_or(|d| d.id != *id)
        {
            return Err(Problem::not_found(
                "no configured device has this registry ID",
            ));
        }
    }
    let auth = src
        .auth
        .get()
        .cloned()
        .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
    let cluster = src.cluster.clone();
    let known = if matches!(w.op, LinkOp::Report { .. }) {
        known_macs(&src.config.load())
    } else {
        Vec::new()
    };
    tokio::task::spawn_blocking(move || {
        let now = wrendns_verdict::unix_now();
        let epoch = epoch(cluster.as_ref())?;
        let out = auth.links().change(auth.state(), epoch, |rows| {
            let out = if let LinkOp::Report { token, report, .. } = &w.op {
                let out = report::accept(rows, &w, &known, now)?;
                report::keep(auth.state(), &token.link, report, now, RETENTION_SECS)?;
                out
            } else {
                ops::perform(rows, &w, now)?
            };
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
        Ok(out.link)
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
async fn send(src: &Arc<Sources>, w: LinkWrite) -> Result<Option<LinkNow>, Problem> {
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
        node: this_node(src),
    }
}

pub(crate) fn this_node(src: &Sources) -> String {
    src.cluster.as_ref().map_or_else(
        || src.config.load().node.name.to_string(),
        |c| c.identity.meta.node_id.clone(),
    )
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
            Ok(_) => {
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

/// REQ: API-909 (ADR-1123 points 13 and 15) - passes on the calls that linked computers made here: once a
/// minute, and at once when another install used a token.
async fn pass_uses(src: &Arc<Sources>, auth: &Auth, st: &mut Progress) {
    let due = st.uses.is_none_or(|t| t.elapsed() >= USES_EVERY) || auth.links().install_waits();
    if !due || !st.send.over() {
        return;
    }
    let uses = auth.links().take_uses();
    if uses.is_empty() {
        return;
    }
    st.uses = Some(Instant::now());
    let sent = send(src, by_node(src, LinkOp::Used { uses: uses.clone() })).await;
    st.send.after(sent.is_ok());
    if sent.is_err() {
        auth.links().return_uses(uses);
    }
}

/// Where the configuration's build leaves the devices that somebody removed, in `state.db`.
const GONE_KEY: &str = "device_links.gone";

/// REQ: API-909 - after a build of the configuration on the node that takes the writes: which devices
/// with links are gone from it. Only a `whole` build may say so, and only when no stored row still
/// holds the device: one that fell back, or a row that does not read, is no removal
/// ([`crate::device_keys::tidy`] has the same rule).
pub(crate) fn note_gone_at(cfg: &wrendns_config::Config, whole: bool) {
    let path = std::path::Path::new(cfg.node.data_dir.as_str()).join("state.db");
    if !path.is_file() {
        return;
    }
    let Ok(state) = State::open(&path) else {
        return;
    };
    let gone = whole.then(|| gone_from(&state, cfg)).flatten();
    let text = gone
        .filter(|g| !g.is_empty())
        .and_then(|g| serde_json::to_string(&g).ok());
    if state.meta_get(GONE_KEY).ok().flatten() != text
        && let Err(e) = state.meta_set(GONE_KEY, text.as_deref())
    {
        warn!("the removed devices can't be noted, so their links stay for now: {e}");
    }
}

/// The devices of links that `cfg` does not have and no stored row holds; `None`: it can't tell.
fn gone_from(state: &State, cfg: &wrendns_config::Config) -> Option<Vec<String>> {
    let links = LinkStore::load(state);
    let held = links.held().ok()?;
    let stored = crate::device_keys::still_stored(state, cfg)?;
    let mut devices: Vec<&String> = held.rows.devices.keys().collect();
    devices.extend(
        held.rows
            .links
            .values()
            .filter(|l| l.ended.is_none())
            .map(|l| &l.device),
    );
    devices.sort_unstable();
    devices.dedup();
    let here = |id: &str| {
        cfg.client
            .iter()
            .any(|c| c.id.as_ref().is_some_and(|x| x.as_str() == id))
    };
    Some(
        devices
            .into_iter()
            .filter(|d| !here(d) && !stored.iter().any(|b| b.contains(d.as_str())))
            .cloned()
            .collect(),
    )
}

/// The primary (or a node alone) writes down what is over: links past their time, and those of
/// devices that a whole build found gone and that are not in force either.
async fn tidy(src: &Arc<Sources>, auth: &Arc<Auth>) {
    let (a, s) = (Arc::clone(auth), Arc::clone(src));
    let due = tokio::task::spawn_blocking(move || {
        let held = a.links().held().ok()?;
        let gone: Vec<String> = a
            .state()
            .meta_get(GONE_KEY)
            .ok()
            .flatten()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let gone: Vec<String> = gone
            .into_iter()
            .filter(|d| device(&s, d).is_none())
            .collect();
        ops::needs_tidy(&held.rows, &gone, wrendns_verdict::unix_now()).then_some(gone)
    })
    .await;
    if let Ok(Some(gone)) = due
        && let Err(p) = write(src, by_node(src, LinkOp::Tidy { gone })).await
    {
        debug!(
            "links that are over can't be written down yet: {}",
            p.detail
        );
    }
}

/// The configured device that `segment` names, by its registry ID first.
pub(crate) fn device(src: &Sources, segment: &str) -> Option<LinkDevice> {
    let cfg = src.config.load();
    let by_id =
        |c: &&wrendns_config::ClientConfig| c.id.as_ref().is_some_and(|x| x.as_str() == segment);
    let c = cfg
        .client
        .iter()
        .find(by_id)
        .or_else(|| cfg.client.iter().find(|c| c.name.as_str() == segment))?;
    Some(LinkDevice {
        id: c.id.as_ref()?.to_string(),
        name: c.name.to_string(),
        last_query: src
            .device_last_seen
            .merged_last_seen(&crate::device_last_seen::device_key(c)),
    })
}

/// REQ: API-909, API-908 (design section 0, When a source attributes; ADR-1223) - whether this node's own
/// identification gives `ip` to the device `id` as one computer: its MAC first, then an address marked as
/// fixed, then, for a device known by its client ID alone, an address where that ID was seen lately.
pub(crate) fn source(src: &Sources, id: &str, ip: IpAddr) -> SourceView {
    let cfg = src.config.load();
    let ip = ip.to_canonical();
    let mac = src.pipeline.neighbors.get(ip);
    let hosts: Vec<Host> = cfg.client.iter().map(|c| Host::of(c, &cfg)).collect();
    let owner = mac
        .and_then(|m| hosts.iter().position(|h| h.macs.contains(&m)))
        .or_else(|| hosts.iter().position(|h| h.fixed.contains(&ip)));
    let own = hosts.iter().position(|h| *h.id == *id);
    let per_host = own.is_some_and(|i| hosts[i].per_host());
    // Another device's address, marked or not, is never offered to this one.
    let others = |c: &wrendns_config::ClientConfig| {
        let one = |k: &wrendns_config::SafeString| {
            let k = wrendns_config::MatchKey::parse(k).ok()?;
            Some(k.one_address()?.to_canonical())
        };
        c.match_keys.iter().any(|k| one(k) == Some(ip))
    };
    let named = cfg.client.iter().position(others);
    let sighted = owner.is_none()
        && own.is_some_and(|i| by_id_alone(&hosts[i]))
        && src.link_seen.sighted(id, ip, wrendns_verdict::unix_now());
    SourceView {
        attributed: own.is_some() && (owner == own || sighted),
        per_host,
        mac: mac.map(crate::explain::mac_text),
        randomised: mac.is_some_and(|m| m[0] & 2 != 0),
        other: owner.or(named).is_some_and(|w| Some(w) != own),
    }
}

/// The device's one mark is its client ID, which a call to the API does not carry.
fn by_id_alone(h: &Host) -> bool {
    h.by_id && h.macs.is_empty() && h.fixed.is_empty()
}

/// REQ: DSC-922 (T42.7) - the MACs that the configured devices are matched by, to compare a report with.
fn known_macs(cfg: &wrendns_config::Config) -> Vec<KnownMac> {
    let mut out = Vec::new();
    for h in cfg.client.iter().map(|c| Host::of(c, cfg)) {
        if h.id.is_empty() {
            continue;
        }
        out.extend(h.macs.iter().map(|m| {
            let mac = wrendns_observation::normalise::Mac(*m).to_string();
            (mac, h.id.to_string())
        }));
    }
    out
}

/// The cluster RPC by which a full member reads a linked computer's last report from the primary.
pub(crate) const KIND_REPORT: &str = "device.links.report";

/// REQ: DSC-922 (T42.7) - the last report of the link `link` of `device`. The node that takes the writes has it;
/// another asks that node.
pub(crate) async fn report(
    src: &Arc<Sources>,
    device: String,
    link: String,
) -> Result<Option<Stored>, Problem> {
    let Some(c) = src.cluster.as_ref().filter(|c| !c.is_primary()) else {
        return own_report(src, device, link).await;
    };
    let away =
        || no_primary("the primary, which keeps what a linked computer reported, can't be read");
    let c2 = Arc::clone(c);
    let primary = tokio::task::spawn_blocking(move || live_primary(&c2))
        .await
        .ok()
        .flatten()
        .ok_or_else(away)?;
    let ask = serde_json::to_vec(&(device, link)).map_err(|e| Problem::internal(e.to_string()))?;
    let raw = c
        .call(&primary.node_id, KIND_REPORT, ask, FETCH_DEADLINE)
        .await
        .map_err(|_| away())?;
    serde_json::from_slice(&raw).map_err(|_| away())
}

async fn own_report(
    src: &Sources,
    device: String,
    link: String,
) -> Result<Option<Stored>, Problem> {
    let auth = src
        .auth
        .get()
        .cloned()
        .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
    tokio::task::spawn_blocking(move || {
        let held = auth.links().held()?;
        let now = wrendns_verdict::unix_now();
        report::last(
            auth.state(),
            &held.rows,
            &device,
            &link,
            now,
            RETENTION_SECS,
        )
    })
    .await
    .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
}

/// The primary's answer to [`KIND_REPORT`]: to a full member only.
pub(crate) async fn answer_report(
    src: &Sources,
    cluster: &Cluster,
    peer: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !cluster.is_primary() {
        return Err("only the primary keeps the device reports".into());
    }
    if !is_full_member(cluster, peer) {
        return Err("only a full member reads a device report".into());
    }
    let (device, link) = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let r = own_report(src, device, link).await.map_err(|p| p.detail)?;
    serde_json::to_vec(&r).map_err(|e| e.to_string())
}

/// The cluster RPC by which a node asks another what it saw of a device.
pub(crate) const KIND_SEEN: &str = "device.links.seen";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Asked {
    device: String,
    /// The address of the call, when its client ID may have come from there.
    from: Option<IpAddr>,
    /// Queries at this second or later count.
    since: u64,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Saw {
    sighted: bool,
    asked: bool,
}

fn saw(src: &Sources, a: &Asked) -> Saw {
    let now = wrendns_verdict::unix_now();
    Saw {
        sighted: a
            .from
            .is_some_and(|ip| src.link_seen.sighted(&a.device, ip, now)),
        asked: src.link_seen.asked_since(&a.device, a.since),
    }
}

/// The members that answer DNS and are not among `heard`: those that this node met, and those that it only
/// knows from the registry, for after a start it has not met them all.
pub(crate) fn silent(c: &wrendns_cluster::net::Cluster, heard: &[String]) -> Vec<String> {
    let met = c.members().into_iter().map(|m| m.node_id);
    let known = c.identity.registry().into_iter().map(|n| n.node_id);
    let mut all: Vec<String> = met
        .chain(known)
        .filter(|n| *n != c.identity.meta.node_id)
        .filter(|n| !heard.contains(n) && !c.is_witness(n) && !c.is_removed(n))
        .collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// The cluster RPC by which a member has the primary ask the members that it has no stream to: without
/// automatic failover, members are linked to the primary only.
pub(crate) const KIND_PASS_ON: &str = "device.links.pass_on";

/// A read for other members.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PassOn {
    kind: String,
    body: String,
    nodes: Vec<String>,
}

/// REQ: API-908 (ADR-1225) - asks every member that answers DNS, through the primary where there is no other way:
/// the answers, and the members that gave none.
pub(crate) async fn ask_all(
    c: &wrendns_cluster::net::Cluster,
    kind: &'static str,
    body: Vec<u8>,
    wait: Duration,
) -> (Vec<(String, Vec<u8>)>, Vec<String>) {
    let answers = c.call_all(kind, &body, wait).await;
    let tried: Vec<String> = answers.iter().map(|(p, _)| p.clone()).collect();
    let mut out: Vec<(String, Vec<u8>)> = answers
        .into_iter()
        .filter_map(|(p, a)| Some((p, a.ok()?)))
        .collect();
    let heard = |out: &[(String, Vec<u8>)]| out.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
    // One that was asked and did not answer is not asked again.
    let nodes = silent(c, &tried);
    if let Some(primary) = c.reachable_primary().filter(|_| !nodes.is_empty())
        && let Ok(body) = String::from_utf8(body)
        && let Ok(b) = serde_json::to_vec(&PassOn {
            kind: kind.to_owned(),
            body,
            nodes: nodes.clone(),
        })
        && let Ok(a) = c
            .call(&primary, KIND_PASS_ON, b, wait + Duration::from_secs(1))
            .await
        && let Ok(more) = serde_json::from_slice::<Vec<(String, String)>>(&a)
    {
        let asked = more.into_iter().filter(|(p, _)| nodes.contains(p));
        out.extend(asked.map(|(p, a)| (p, a.into_bytes())));
    }
    let silent = silent(c, &heard(&out));
    (out, silent)
}

/// The answer to another member's [`KIND_PASS_ON`]: only these reads, and only to members.
pub(crate) async fn answer_pass_on(
    c: &Arc<wrendns_cluster::net::Cluster>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let p: PassOn = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let (kind, wait) = match p.kind.as_str() {
        KIND_SEEN => (KIND_SEEN, Duration::from_secs(2)),
        crate::device_blocks::KIND_BLOCKED => (
            crate::device_blocks::KIND_BLOCKED,
            crate::device_blocks::WAIT,
        ),
        _ => return Err("this read is not passed on".into()),
    };
    let peers = c.reachable_peers();
    let mut calls = tokio::task::JoinSet::new();
    for n in p.nodes.into_iter().filter(|n| peers.contains(n)) {
        let (c, body) = (Arc::clone(c), p.body.clone().into_bytes());
        calls.spawn(async move {
            let a = c.call(&n, kind, body, wait).await.ok()?;
            Some((n, String::from_utf8(a).ok()?))
        });
    }
    let mut answers: Vec<(String, String)> = Vec::new();
    while let Some(a) = calls.join_next().await {
        answers.extend(a.ok().flatten());
    }
    serde_json::to_vec(&answers).map_err(|e| e.to_string())
}

/// The answer to another node's [`KIND_SEEN`].
pub(crate) fn answer_seen(src: &Sources, body: &[u8]) -> Result<Vec<u8>, String> {
    let a: Asked = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    serde_json::to_vec(&saw(src, &a)).map_err(|e| e.to_string())
}

/// REQ: API-908 (T42.5, ADR-1223) - what the cluster knows of the device `id`, whose computer calls from `ip`.
pub(crate) async fn facts(src: &Arc<Sources>, id: &str, ip: IpAddr) -> SelfFacts {
    let cfg = src.config.load_full();
    let mut out = SelfFacts {
        node: this_node(src),
        resolvers: resolvers(src, &cfg),
        ..SelfFacts::default()
    };
    let Some(at) = cfg
        .client
        .iter()
        .position(|c| c.id.as_ref().is_some_and(|x| x.as_str() == id))
    else {
        return out;
    };
    let host = Host::of(&cfg.client[at], &cfg);
    let view = source(src, id, ip);
    let now = wrendns_verdict::unix_now();
    let ask = Asked {
        device: id.to_owned(),
        // An address of another device's own is not this one's, whatever ID came from there.
        from: (by_id_alone(&host) && !view.other).then_some(ip),
        since: crate::link_seen::recent_from(now),
    };
    let mut seen = saw(src, &ask);
    let mut missing = false;
    if let Some(c) = &src.cluster {
        let (answers, silent) = match serde_json::to_vec(&ask) {
            Ok(b) => ask_all(c, KIND_SEEN, b, Duration::from_secs(2)).await,
            Err(_) => (Vec::new(), silent(c, &[])),
        };
        missing = !silent.is_empty();
        for (_, a) in answers {
            match serde_json::from_slice::<Saw>(&a) {
                Ok(s) => {
                    seen.sighted |= s.sighted;
                    seen.asked |= s.asked;
                }
                Err(_) => missing = true,
            }
        }
    }
    out.matched = view.attributed || (ask.from.is_some() && seen.sighted);
    out.recent = if let Some(why) = crate::device_blocks::why_not(&cfg, at) {
        Err(why)
    } else if missing && !seen.asked {
        Err("incomplete")
    } else {
        Ok(src.link_seen.tell(id, seen.asked, now))
    };
    let state = src.pipeline.current();
    let clients = &state.policy.clients;
    let who = crate::explain::resolve_identity(
        clients,
        &src.pipeline.neighbors,
        &src.pipeline.workloads,
        ip,
        None,
        None,
    )
    .ident;
    let own = |i: wrendns_policy::Identity| i.client.is_some_and(|c| usize::from(c) == at);
    out.by = if out.matched && !view.attributed {
        Some("client_id")
    } else {
        by_name(who.source, own(who), out.matched)
    }
    .map(str::to_owned);
    // Its group now: its own, or that of the network it calls from.
    let me = wrendns_policy::Identity {
        client: u16::try_from(at).ok(),
        net: who.net.filter(|_| own(who) || out.matched),
        ..who
    };
    let group = &clients.primary_group(me).name;
    out.group = cfg
        .group
        .iter()
        .find(|g| *g.name.as_str() == **group)
        .and_then(|g| g.display_name.as_ref())
        .map(ToString::to_string);
    out
}

/// The kind of the matcher that recognised a call. `None` when it is another device's: that there is one is
/// not this computer's to know.
fn by_name(s: wrendns_policy::IdSource, own: bool, matched: bool) -> Option<&'static str> {
    use wrendns_policy::IdSource as S;
    match s {
        S::Default => Some(if matched { "client_id" } else { "default" }),
        S::Workload => Some("workload"),
        _ if !own => None,
        S::ClientId => Some("client_id"),
        S::EdnsMac | S::NeighborMac => Some("mac"),
        S::Ip => Some("address"),
        S::Cidr => Some("network"),
        S::Hostname => Some("router_name"),
    }
}

/// REQ: API-908 (AC 14) - the addresses the devices should use for DNS: the setting, or every member's plain DNS
/// listeners.
fn resolvers(src: &Sources, cfg: &wrendns_config::Config) -> Vec<IpAddr> {
    if !cfg.clients.resolvers.is_empty() {
        return cfg.clients.resolvers.clone();
    }
    let held = src.auth.get().and_then(|a| a.links().held().ok());
    let mut out: Vec<IpAddr> = Vec::new();
    let known = held.iter().flat_map(|h| h.rows.members.values());
    let own = own_dns(cfg);
    for ip in known.flat_map(|a| a.dns.iter()).chain(&own) {
        if out.len() < 16 && !out.contains(ip) {
            out.push(*ip);
        }
    }
    out
}

/// Where this node answers plain DNS on port 53, as another computer reaches it.
fn own_dns(cfg: &wrendns_config::Config) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for l in &cfg.listen {
        let plain = l.proto == wrendns_config::ListenProto::Udp && l.addr.port() == 53;
        if !plain || l.addr.ip().is_loopback() {
            continue;
        }
        let ips = if l.addr.ip().is_unspecified() {
            crate::api_tls::outward_addresses()
                .into_iter()
                .filter(|ip| ip.is_ipv4() == l.addr.is_ipv4())
                .collect()
        } else {
            vec![l.addr.ip().to_canonical()]
        };
        for ip in ips {
            if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// REQ: API-908 (T42.5, ADR-1224) - once a minute: this node's keys, by what linked computers read of it.
async fn keep_keys(src: &Arc<Sources>, auth: &Arc<Auth>, st: &mut Progress) {
    if st.keys.is_some_and(|t| t.elapsed() < MEMBERS_EVERY) {
        return;
    }
    st.keys = Some(Instant::now());
    let (src, auth) = (Arc::clone(src), Arc::clone(auth));
    let mut count = std::mem::take(&mut st.readable);
    let up = crate::api_pins::uptime();
    let done = tokio::task::spawn_blocking(move || {
        let Ok(held) = auth.links().held() else {
            return count;
        };
        let linked = held.rows.links.values().any(|l| l.ended.is_none());
        let published = linked.then(|| {
            let mine = held.rows.members.get(&this_node(&src));
            mine.map(|a| a.pins.clone()).unwrap_or_default()
        });
        let now = wrendns_verdict::unix_now();
        let cfg = src.config.load();
        match crate::api_pins::pass(&cfg, published.as_deref(), now, &mut count, up) {
            Ok(true) => tracing::info!("the API's announced key is in use now"),
            Ok(false) => {}
            Err(e) => warn!("the API's keys can't be looked after: {e}"),
        }
        count
    })
    .await;
    st.readable = done.unwrap_or_default();
}

/// How often the primary asks the members where they are reached.
const MEMBERS_EVERY: Duration = Duration::from_secs(60);

/// REQ: API-908 (ADR-1123 point 14, ADR-1223) - the node that takes the writes keeps every member's addresses and
/// pins with the links, so that a computer is told of a member that is down. A member that does not
/// answer keeps what it said last; one that left the cluster is dropped.
async fn keep_members(src: &Arc<Sources>, auth: &Auth, st: &mut Progress) {
    let due = st.members.is_none_or(|t| t.elapsed() >= MEMBERS_EVERY);
    let Ok(held) = auth.links().held() else {
        return;
    };
    if !due || !held.rows.links.values().any(|l| l.ended.is_none()) {
        return;
    }
    st.members = Some(Instant::now());
    let mut now = std::collections::BTreeMap::from([(this_node(src), own_addresses(src))]);
    if let Some(c) = &src.cluster {
        for (peer, a) in c
            .call_all(KIND_ADDRESSES, &[], Duration::from_secs(2))
            .await
        {
            if let Some(a) = a.ok().and_then(|b| serde_json::from_slice(&b).ok()) {
                now.insert(peer, a);
            }
        }
        for m in c.members() {
            if let Some(old) = held.rows.members.get(&m.node_id) {
                now.entry(m.node_id).or_insert_with(|| old.clone());
            }
        }
    }
    now.retain(|_, a| !a.api.is_empty() || !a.dns.is_empty());
    if now != held.rows.members
        && let Err(p) = write(src, by_node(src, LinkOp::Members { members: now })).await
    {
        debug!("the members' addresses can't be kept: {}", p.detail);
    }
}

/// The cluster RPC by which a node asks another for its [`own_addresses`].
pub(crate) const KIND_ADDRESSES: &str = "device.links.addresses";

/// This node's API addresses over HTTPS, and the pin of its certificate's key; no pin when its
/// certificate is the administrator's own, which the computer checks by its chain.
pub(crate) fn own_addresses(src: &Sources) -> Addresses {
    let cfg = src.config.load();
    let (api, _, _) = crate::companion_keys::local_launch_origins(
        &cfg,
        &crate::companion_keys::node_name_of(src),
        true,
    );
    // The first four, as a member's list had before it could hold more (issue 559).
    let api = api
        .into_iter()
        .take(4)
        .filter(|a| a.starts_with("https://") && a.len() <= 128)
        .collect();
    // REQ: API-908 (T42.5) - the key in use and those announced.
    let pins = crate::api_pins::told(&cfg);
    Addresses {
        api,
        pins,
        dns: own_dns(&cfg),
    }
}

/// Every member's addresses and pins: this node's, what the members say now, and what those that do not
/// answer said last.
pub(crate) async fn addresses(src: &Sources) -> Addresses {
    let mut all = vec![own_addresses(src)];
    if let Some(c) = &src.cluster {
        for (_, a) in c
            .call_all(KIND_ADDRESSES, &[], Duration::from_secs(2))
            .await
        {
            all.extend(
                a.ok()
                    .and_then(|b| serde_json::from_slice::<Addresses>(&b).ok()),
            );
        }
        if let Some(Ok(h)) = src.auth.get().map(|a| a.links().held()) {
            all.extend(h.rows.members.values().cloned());
        }
    }
    join_addresses(&all)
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
    /// When the calls of linked computers were last passed on.
    uses: Option<Instant>,
    /// When the members were last asked where they are reached.
    members: Option<Instant>,
    /// When this node's own keys were last looked after.
    keys: Option<Instant>,
    /// For how long linked computers could read this node's next pin.
    readable: crate::api_pins::Count,
    /// No kept write waits to be handed over (unknown at start, and after a read).
    handed: bool,
}

/// One pass on this node.
pub(crate) async fn tick(src: &Arc<Sources>, cluster: &Arc<Cluster>, st: &mut Progress) {
    let Some(auth) = src.auth.get().cloned() else {
        return;
    };
    end_exposed(src, &auth, &mut st.send).await;
    pass_uses(src, &auth, st).await;
    keep_keys(src, &auth, st).await;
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
        tidy(src, &auth).await;
        keep_members(src, &auth, st).await;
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
    pass_uses(src, &auth, st).await;
    keep_keys(src, &auth, st).await;
    tidy(src, &auth).await;
    keep_members(src, &auth, st).await;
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
        // REQ: DSC-922 (T42.7) - a stop between a link's end and this may have left its report.
        if let Some(auth) = src.auth.get().cloned() {
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(held) = auth.links().held() {
                    report::sweep(auth.state(), &held.rows);
                }
            })
            .await;
        }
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

#[cfg(test)]
#[path = "device_links_api_tests.rs"]
mod api_tests;
