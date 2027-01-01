// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-921, API-906, CLU-010, NFR-001 (issue #630, ADR-1254; companion contract v1 section 20) -
//! the port forwards of the gateway, for a paired companion with the right and for an administrator.
//!
//! The router poll reads `rest/portforward` (UniFi only) and keeps the last good list in memory;
//! nothing is stored on disk and nothing here is on the path of a query. The settings backup is not
//! read and not needed. Nothing of the list goes to the log: only that a read failed.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use wrendns_api::edge_facts::{
    CompanionEdgeFacts, EdgeFactsKind, EdgePortForward, EdgePortForwards, EdgePortProtocol,
    EdgePortRange, EdgeReadSource, EdgeReadState, EdgeRouter, EdgeSourceKind, EdgeSources,
    MAX_INTERFACE, MAX_NAME, MAX_PORT_FORWARDS, MAX_PORT_RANGES, MAX_ROUTERS, MAX_SOURCE, SCHEMA,
    VALID_FOR_SECS,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::RouterKind;
use wrendns_config::companion::{CompanionConfig, CompanionEdgeFacts as Setting};

use crate::assistant::safe_name::{is_bidi_control, is_hidden_or_control};
use crate::http::Sources;

/// The most of the gateway's answer that is read.
pub(crate) const MAX_ANSWER_BYTES: u64 = 4 << 20;
/// A list older than this is not given any more.
pub(crate) const MAX_AGE_SECS: u64 = 24 * 3600;
/// How long the port forwards are read after an administrator asked for them.
pub(crate) const ASKED_FOR: Duration = Duration::from_mins(15);

/// One read's result: the list and whether entries were left out; `None` when the read failed.
pub(crate) type Read = Option<(Vec<EdgePortForward>, bool)>;

/// What the reads of one router have left.
#[derive(Debug, Clone, Default)]
pub(crate) struct Held {
    /// The last good list.
    pub(crate) entries: Option<Arc<Vec<EdgePortForward>>>,
    pub(crate) truncated: bool,
    /// When that list was read (Unix seconds).
    pub(crate) read_unix: Option<u64>,
    /// The last try failed.
    pub(crate) failed: bool,
}

impl Held {
    /// Takes one read that finished at `at`. A failed one leaves the last good list.
    pub(crate) fn apply(&mut self, read: Read, at: u64) {
        match read {
            Some((entries, truncated)) => {
                self.entries = Some(Arc::new(entries));
                self.truncated = truncated;
                self.read_unix = Some(at);
                self.failed = false;
            }
            None => self.failed = true,
        }
    }
}

/// A text of the gateway, cut to `max` characters, without control characters and without the
/// bidirectional and invisible ones, as other outside text.
fn text(v: Option<&Value>, max: usize) -> Option<String> {
    let s: String = v?
        .as_str()?
        .chars()
        .filter(|c| !is_bidi_control(*c) && !is_hidden_or_control(*c))
        .take(max)
        .collect();
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn port(s: &str) -> Option<u16> {
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|p| *p > 0)
}

/// `80`, `8000-8010` or a list of both with commas. `None` when any part isn't one of these.
fn ports(v: Option<&Value>) -> Option<Vec<EdgePortRange>> {
    let s = v?.as_str()?;
    let mut out = Vec::new();
    for part in s.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (from, to) = (port(a)?, port(b)?);
        if from > to || out.len() == MAX_PORT_RANGES {
            return None;
        }
        out.push(EdgePortRange { from, to });
    }
    Some(out)
}

/// The limit to some sources, and whether the gateway's fields say it clearly.
fn sources(v: &Value) -> (EdgeSources, bool) {
    let unknown = (EdgeSources::default(), false);
    let src = v.get("src");
    if src.is_some_and(|s| !s.is_string()) {
        return unknown;
    }
    let src = text(src, MAX_SOURCE);
    let named = src.as_deref().filter(|s| !s.eq_ignore_ascii_case("any"));
    let switch = match v.get("src_limiting_enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return unknown,
    };
    let open = EdgeSources {
        limited: Some(false),
        by: None,
        value: None,
    };
    let limited = |by, value| EdgeSources {
        limited: Some(true),
        by: Some(by),
        value,
    };
    match switch {
        Some(true) => match v.get("src_limiting_type").and_then(Value::as_str) {
            Some("firewall_group") => (limited(EdgeSourceKind::FirewallGroup, None), true),
            Some("ip") | None => match named {
                Some(s) => (limited(EdgeSourceKind::Address, Some(s.to_owned())), true),
                None => (limited(EdgeSourceKind::Other, None), false),
            },
            Some(_) => (limited(EdgeSourceKind::Other, None), false),
        },
        // Switched off, but an address is still named: the two don't agree.
        Some(false) if named.is_some() => unknown,
        Some(false) => (open, true),
        // No switch (an older gateway): `src` alone says it.
        None => match (named, src.is_some()) {
            (Some(s), _) => (limited(EdgeSourceKind::Address, Some(s.to_owned())), true),
            (None, true) => (open, true),
            (None, false) => unknown,
        },
    }
}

/// REQ: API-921 - one entry of the gateway's list. Nothing is left out for being odd: what can't be
/// read is `null` and the entry is `unclear`.
fn entry_of(v: &Value) -> EdgePortForward {
    let name = text(v.get("name"), MAX_NAME);
    let enabled = v.get("enabled").and_then(Value::as_bool);
    let protocol = match v.get("proto").and_then(Value::as_str) {
        Some("tcp") => Some(EdgePortProtocol::Tcp),
        Some("udp") => Some(EdgePortProtocol::Udp),
        Some("tcp_udp") => Some(EdgePortProtocol::TcpUdp),
        _ => None,
    };
    let outside_ports = ports(v.get("dst_port"));
    let inside_ports = ports(v.get("fwd_port"));
    let inside_address = v
        .get("fwd")
        .and_then(Value::as_str)
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string());
    let (sources, sources_clear) = sources(v);
    // An older gateway has no interface here, which says nothing wrong of the entry.
    let raw_interface = v.get("pfwd_interface");
    let interface = text(raw_interface, MAX_INTERFACE);
    let interface_clear = raw_interface.is_none() || interface.is_some();
    let unclear = name.is_none()
        || enabled.is_none()
        || protocol.is_none()
        || outside_ports.is_none()
        || inside_ports.is_none()
        || inside_address.is_none()
        || !sources_clear
        || !interface_clear;
    EdgePortForward {
        name,
        enabled,
        protocol,
        outside_ports,
        inside_address,
        inside_ports,
        sources,
        interface,
        unclear,
    }
}

/// The list in a `rest/portforward` answer. `None` when the answer has no list: that is a failed
/// read, not an empty list.
pub(crate) fn parse(v: &Value) -> Read {
    let rows = v.get("data")?.as_array()?;
    let rc = v.pointer("/meta/rc").and_then(Value::as_str);
    if rc.is_some_and(|rc| rc != "ok") {
        return None;
    }
    let entries = rows.iter().take(MAX_PORT_FORWARDS).map(entry_of).collect();
    Some((entries, rows.len() > MAX_PORT_FORWARDS))
}

/// The entry of `id` as the node judges its right (as `node_facts::entry`: during a start-up hold the
/// key is out of the configuration in force, and an `off` must hold).
pub(crate) fn entry(src: &Sources, id: &str) -> Option<CompanionConfig> {
    judged(src)
        .companion
        .iter()
        .find(|c| c.id.as_str() == id)
        .cloned()
}

fn judged(src: &Sources) -> Arc<wrendns_config::Config> {
    let held = crate::upgrade_gate::HOLD
        .held_features()
        .contains(&Feature::CompanionEdgeFacts);
    held.then(|| src.unheld.load_full())
        .flatten()
        .unwrap_or_else(|| src.config.load_full())
}

/// REQ: API-921, CLU-010 (ADR-1254) - whether `c` has the right on this node now. As for the node
/// facts, the default is given only while every member is known to have `edge_facts`.
pub(crate) fn allowed(src: &Sources, c: &CompanionConfig) -> bool {
    c.edge_facts_allowed() && (c.edge_facts != Setting::Automatic || every_member_knows(src))
}

fn every_member_knows(src: &Sources) -> bool {
    let Some(cluster) = src.cluster.as_deref() else {
        return true;
    };
    let members = cluster
        .members()
        .into_iter()
        .map(|m| (m.node_id, m.version, m.features))
        .collect();
    src.companions
        .edge_facts_known
        .get(members, Instant::now(), || {
            crate::upgrade_gate::known(Some(cluster), Feature::CompanionEdgeFacts)
        })
}

/// Whether some companion that is switched on has the right: then the port forwards are read.
pub(crate) fn any_allowed(src: &Sources) -> bool {
    judged(src)
        .companion
        .iter()
        .any(|c| c.enabled && allowed(src, c))
}

fn kind_text(k: RouterKind) -> &'static str {
    match k {
        RouterKind::Unifi => "unifi",
        RouterKind::Opnsense => "opnsense",
        RouterKind::HomeAssistant => "home_assistant",
    }
}

/// What is said of one router. `here`: this node reads it itself.
pub(crate) fn view(name: &str, kind: RouterKind, held: &Held, here: bool, now: u64) -> EdgeRouter {
    let readable = kind == RouterKind::Unifi;
    let mut out = EdgePortForwards {
        readable,
        state: EdgeReadState::NotSupported,
        read_time: None,
        source: if here {
            EdgeReadSource::ThisNode
        } else {
            EdgeReadSource::None
        },
        entries: None,
        truncated: false,
    };
    if readable {
        out.state = EdgeReadState::NotReadYet;
        if here {
            let fresh = held
                .read_unix
                .is_some_and(|at| now.saturating_sub(at) <= MAX_AGE_SECS);
            if fresh {
                out.entries = held.entries.as_deref().cloned();
                out.truncated = held.truncated;
            }
            out.read_time = held.read_unix.map(crate::companion_keys::rfc3339_utc);
            if held.failed || (held.read_unix.is_some() && !fresh) {
                out.state = EdgeReadState::Failed;
            } else if held.read_unix.is_some() {
                out.state = EdgeReadState::Ok;
            }
        }
    }
    EdgeRouter {
        name: name.to_owned(),
        kind: kind_text(kind).to_owned(),
        port_forwards: out,
    }
}

/// This node's own reads, one entry for each router of the configuration. With `page` an
/// administrator looks, so the routers are read for a while.
pub(crate) fn own(src: &Sources, page: bool) -> Vec<EdgeRouter> {
    if page {
        src.routers.ask_forwards(Instant::now());
    }
    let cfg = src.config.load_full();
    let primary = src.cluster.as_ref().is_none_or(|c| c.is_primary());
    let now = crate::companion_keys::now_secs();
    cfg.router
        .iter()
        .take(MAX_ROUTERS)
        .map(|r| {
            let here = !cfg.cluster.ephemeral && crate::routers::read_here(r, primary);
            let name = r.name.to_string();
            view(&name, r.kind, &src.routers.forwards(&name), here, now)
        })
        .collect()
}

/// Takes the primary's read for each router that this node doesn't read itself.
pub(crate) fn merge(own: &mut [EdgeRouter], theirs: &[EdgeRouter]) {
    for r in own {
        if r.port_forwards.source != EdgeReadSource::None || !r.port_forwards.readable {
            continue;
        }
        let from = theirs.iter().find(|t| {
            t.name == r.name
                && t.kind == r.kind
                && t.port_forwards.source == EdgeReadSource::ThisNode
        });
        if let Some(t) = from {
            r.port_forwards = t.port_forwards.clone();
            r.port_forwards.source = EdgeReadSource::Primary;
        }
    }
}

/// What a replica last got from the primary, with the time (Unix seconds).
pub(crate) type Kept = Option<(u64, Vec<EdgeRouter>)>;

/// REQ: API-921 - completes `own` with the primary's answer and keeps it. Without an answer (it
/// can't be asked, doesn't know the read or answers with more than the cluster channel takes) the
/// last one is given for at most 24 hours, and each router that is not read here says `failed`.
pub(crate) fn from_primary(
    own: &mut [EdgeRouter],
    reply: Option<Vec<EdgeRouter>>,
    kept: &mut Kept,
    now: u64,
) {
    if let Some(theirs) = reply {
        merge(own, &theirs);
        *kept = Some((now, theirs));
        return;
    }
    let cutoff = now.saturating_sub(MAX_AGE_SECS);
    if kept.as_ref().is_some_and(|(at, _)| *at < cutoff) {
        *kept = None;
    }
    let not_here: Vec<bool> = own
        .iter()
        .map(|r| r.port_forwards.readable && r.port_forwards.source == EdgeReadSource::None)
        .collect();
    if let Some((_, theirs)) = kept {
        merge(own, theirs);
    }
    // The times are all of one form, so their order as text is their order in time.
    let oldest = crate::companion_keys::rfc3339_utc(cutoff);
    for (r, _) in own.iter_mut().zip(not_here).filter(|(_, n)| *n) {
        let p = &mut r.port_forwards;
        p.state = EdgeReadState::Failed;
        if p.read_time.as_ref().is_some_and(|t| *t < oldest) {
            p.entries = None;
            p.truncated = false;
        }
    }
}

/// [`own`], with what only the primary reads asked of the primary.
async fn routers(src: &Sources, page: bool) -> Vec<EdgeRouter> {
    let mut out = own(src, page);
    let missing = out
        .iter()
        .any(|r| r.port_forwards.readable && r.port_forwards.source == EdgeReadSource::None);
    if missing
        && let Some(cluster) = src.cluster.as_deref()
        && !cluster.is_primary()
    {
        let reply = crate::federated::primary_edge_routers(cluster, page).await;
        let mut kept = src
            .routers
            .primary_forwards
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        from_primary(
            &mut out,
            reply,
            &mut kept,
            crate::companion_keys::now_secs(),
        );
    }
    out
}

/// REQ: API-921 - the answer of this node. With `as_companion` the companion `id` must have the
/// right; an administrator (the companion's card) also has the routers read.
pub(crate) async fn build(
    src: &Sources,
    id: &str,
    as_companion: bool,
) -> Result<CompanionEdgeFacts, Problem> {
    let Some(found) = entry(src, id).filter(|c| !c.link) else {
        let code = if as_companion {
            Code::CompanionRemoved
        } else {
            Code::CompanionNotFound
        };
        return Err(Problem::new(
            code,
            format!("no companion `{id}` that can read the edge facts"),
        ));
    };
    if as_companion && !allowed(src, &found) {
        return Err(Problem::new(
            Code::CompanionEdgeFactsOff,
            "this companion may not read which ports the gateway opens to the internet",
        )
        .hint("An administrator turns it on at the companion's entry in Settings, Companions."));
    }
    let registry_id = crate::companion_keys::ensure_registry_id(src)?;
    Ok(CompanionEdgeFacts {
        schema: SCHEMA.to_owned(),
        issuer: format!("wrendns:reg:{registry_id}"),
        node: crate::companion_keys::node_name_of(src),
        time: crate::companion_keys::rfc3339_utc(crate::companion_keys::now_secs()),
        valid_for_s: VALID_FOR_SECS,
        kinds: vec![EdgeFactsKind::PortForwards],
        routers: routers(src, !as_companion).await,
        truncated: src.config.load().router.len() > MAX_ROUTERS,
    })
}

/// REQ: API-921 - the router `name` for its page.
pub(crate) async fn router(src: &Sources, name: &str) -> Result<EdgeRouter, Problem> {
    routers(src, true)
        .await
        .into_iter()
        .find(|r| r.name == name)
        .ok_or_else(|| Problem::new(Code::NotFound, format!("no router `{name}`")))
}

#[cfg(test)]
#[path = "edge_facts_tests.rs"]
mod tests;
