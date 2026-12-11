// SPDX-License-Identifier: AGPL-3.0-or-later
//! One resolver for every fetch the node makes itself (T26.8, ADR-1122 section 7, issue 207).
//!
//! REQ: UPS-009, OBS-902, API-901 - the update check, the GeoIP download, the list downloader, the
//! HTTP alert and sink endpoints, the SMTP server, the provider and router clients and the RFC 2136 client all find the
//! address of their server through [`NodeResolver`]. The order, with `bypass` on (the default,
//! `[filter] own_fetches_bypass_lists`):
//!
//! 1. the `bootstrap` servers the configured upstreams name (there is no global key; see ADR-1127);
//! 2. the configured upstreams, asked directly with no filter and no policy, the way a cache miss
//!    reaches them, whenever at least one is configured;
//! 3. the system's name servers minus our own listeners (`/etc/resolv.conf`, read at each lookup);
//! 4. the OS resolver, as the last resort.
//!
//! With the switch off only steps 3 and 4 run, which is how the list downloader behaved before. In
//! both cases an answer that is a block answer (an unspecified address, or one of this node's own
//! addresses) is not an address, and a failure is named: when the filter snapshot blocks the host
//! the error says `blocked_by_own_list(host, list)` and the GeoIP card, the Lists page and the log
//! show it with the action "Allow this name".
//!
//! Not through it (ADR-1127 consequences): the TCP and TLS syslog sink, the router certificate probe
//! and the redirect probe connect with the OS resolver, as they reach names the admin's own network
//! answers.
//!
//! The state is process-wide and set at start and at every reload ([`configure`]): a fetch
//! never waits for the DNS path and the DNS path never waits for a fetch (AGENTS.md rule 5). A
//! process that never called [`configure`] (a tool or a test) asks the OS resolver, as before.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use std::sync::LazyLock;
use wrendns_config::Config;
use wrendns_filter::fetch::Resolve;
use wrendns_proto::{Section, records, rtype};
use wrendns_upstream::{Bootstrap, Question, Upstream};

use crate::pipeline::Pipeline;

/// The code a failed fetch reports when our own block list is the cause.
pub(crate) const BLOCKED_CODE: &str = "blocked_by_own_list";

/// How long one configured upstream has to answer one question.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Where the system's name servers come from.
#[derive(Clone)]
enum System {
    /// `/etc/resolv.conf`, read at each lookup.
    File(PathBuf),
    /// Fixed servers (tests).
    #[cfg(test)]
    Fixed(Vec<SocketAddr>),
}

/// Whether the filter blocks a host, and by which list.
type Explainer = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// What the resolver reads; replaced as a whole.
#[derive(Clone)]
pub(crate) struct State {
    /// `[filter] own_fetches_bypass_lists`.
    bypass: bool,
    /// The bootstrap servers the configured upstreams name.
    bootstrap: Vec<SocketAddr>,
    upstreams: Vec<Arc<Upstream>>,
    /// Our own listeners: never asked, and not an answer.
    listen: Vec<SocketAddr>,
    system: System,
    explain: Option<Explainer>,
    /// What the OS resolver answers (tests: no real lookup).
    #[cfg(test)]
    os: Option<Vec<IpAddr>>,
}

impl State {
    fn unconfigured() -> Self {
        Self {
            bypass: true,
            bootstrap: Vec::new(),
            upstreams: Vec::new(),
            listen: Vec::new(),
            system: System::File(PathBuf::from("/etc/resolv.conf")),
            explain: None,
            #[cfg(test)]
            os: None,
        }
    }

    fn system_servers(&self) -> Vec<SocketAddr> {
        match &self.system {
            System::File(p) => Bootstrap::from_resolv_conf(p, &self.listen)
                .servers()
                .to_vec(),
            #[cfg(test)]
            System::Fixed(v) => v.clone(),
        }
    }

    async fn os_lookup(&self, host: &str) -> Vec<IpAddr> {
        #[cfg(test)]
        if let Some(fixed) = &self.os {
            return fixed.clone();
        }
        tokio::net::lookup_host((host, 0))
            .await
            .map(|a| a.map(|a| a.ip()).collect())
            .unwrap_or_default()
    }

    /// Our own addresses, which a name must not resolve to: an unspecified address is a block
    /// answer, and so is one this node listens on (other than loopback, where a test or a stub
    /// legitimately lives).
    fn is_block_answer(&self, ip: IpAddr) -> bool {
        ip.is_unspecified()
            || self
                .listen
                .iter()
                .any(|l| l.ip() == ip && !ip.is_loopback() && !l.ip().is_unspecified())
    }
}

static STATE: LazyLock<ArcSwap<State>> =
    LazyLock::new(|| ArcSwap::from_pointee(State::unconfigured()));

/// Sets the resolver from the configuration in force and the running pipeline: at start and at
/// every reload, on every role.
pub(crate) fn configure(cfg: &Config, pipeline: &Arc<Pipeline>) {
    let router = Arc::clone(&pipeline.current().router);
    let mut bootstrap: Vec<SocketAddr> = Vec::new();
    for u in &cfg.upstream {
        for ip in &u.bootstrap {
            let sa = SocketAddr::new(*ip, 53);
            if !bootstrap.contains(&sa) {
                bootstrap.push(sa);
            }
        }
    }
    let explain_pipeline = Arc::clone(pipeline);
    let explain: Explainer = Arc::new(move |host| block_list_of(&explain_pipeline, host));
    STATE.store(Arc::new(State {
        bypass: cfg.filter.own_fetches_bypass_lists,
        bootstrap,
        upstreams: router.upstreams().to_vec(),
        listen: cfg.listen.iter().map(|l| l.addr).collect(),
        system: System::File(PathBuf::from("/etc/resolv.conf")),
        explain: Some(explain),
        #[cfg(test)]
        os: None,
    }));
}

/// The list that blocks `host` for the default group, off the DNS path (the `explain` walk).
fn block_list_of(pipeline: &Pipeline, host: &str) -> Option<String> {
    let req = crate::explain::Request {
        name: host,
        qtype: 1,
        client: IpAddr::V4(Ipv4Addr::LOCALHOST),
        mac: None,
        client_id: None,
    };
    let e = pipeline.explain(&req, |_| None).ok()?;
    (e.outcome == crate::explain::Outcome::Blocked)
        .then(|| e.block.map(|b| b.list))
        .flatten()
}

/// A block named by its host and list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) host: String,
    pub(crate) list: String,
}

impl Block {
    /// The marker a resolver error carries: `blocked_by_own_list(host, list)`.
    pub(crate) fn marker(&self) -> String {
        // `%` and `)` in the list's name are escaped, so the marker ends at its own `)`.
        let list = self.list.replace('%', "%25").replace(')', "%29");
        format!("{BLOCKED_CODE}({}, {list})", self.host)
    }

    /// Reads the marker out of an error message.
    pub(crate) fn parse(message: &str) -> Option<Self> {
        let start = message.find(BLOCKED_CODE)? + BLOCKED_CODE.len();
        let rest = message[start..].strip_prefix('(')?;
        let end = rest.find(')')?;
        let (host, list) = rest[..end].split_once(", ")?;
        Some(Self {
            host: host.to_owned(),
            list: list.replace("%29", ")").replace("%25", "%"),
        })
    }
}

/// After a failed fetch of `url`: the block that explains it, from the resolver's own marker or,
/// when the failure came later (the block answer pointed at this node and its certificate was
/// refused), from the filter snapshot's match for the host.
pub(crate) fn named_block(url: &str, message: &str) -> Option<Block> {
    named_block_in(&STATE.load(), url, message)
}

fn named_block_in(st: &State, url: &str, message: &str) -> Option<Block> {
    if let Some(b) = Block::parse(message) {
        return Some(b);
    }
    // A server that answered with an HTTP status was reached: the block is not the cause.
    if message.contains("HTTP ") {
        return None;
    }
    let host = host_of(url)?;
    let list = st.explain.as_ref()?(&host)?;
    Some(Block { host, list })
}

/// The host of an `https://host[:port]/path` URL.
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if let Some(v6) = auth.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        auth.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The resolver every client of the node's own fetches is built on.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct NodeResolver;

/// The shared form clients take.
pub(crate) fn shared() -> Arc<dyn Resolve> {
    Arc::new(NodeResolver)
}

impl Resolve for NodeResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move { resolve(&STATE.load_full(), host).await })
    }
}

/// Resolves `host` with the order of the module's documentation.
async fn resolve(st: &State, host: &str) -> Result<Vec<IpAddr>, String> {
    let keep = |ips: Vec<IpAddr>| -> Vec<IpAddr> {
        ips.into_iter()
            .filter(|ip| !st.is_block_answer(*ip))
            .collect()
    };
    if st.bypass {
        // 1. The bootstrap servers the upstreams name.
        if !st.bootstrap.is_empty() {
            let b = Bootstrap::new(st.bootstrap.clone());
            if let Ok(ips) = b.resolve(host).await {
                let ips = keep(ips);
                if !ips.is_empty() {
                    return Ok(ips);
                }
            }
        }
        // 2. The configured upstreams, directly.
        let ips = ask_upstreams(st, host).await;
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    // 3. The system's servers minus our own listeners.
    let servers = st.system_servers();
    if !servers.is_empty()
        && let Ok(ips) = Bootstrap::new(servers).resolve(host).await
    {
        let ips = keep(ips);
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    // 4. The OS resolver.
    let os = keep(st.os_lookup(host).await);
    if !os.is_empty() {
        return Ok(os);
    }
    let why = format!("cannot resolve {host}");
    match st.explain.as_ref().and_then(|e| e(host)) {
        Some(list) => {
            let note = format!("this node's own block list `{list}` blocks it");
            let block = Block {
                host: host.to_owned(),
                list,
            };
            Err(format!("{}: {why}: {note}", block.marker()))
        }
        None => Err(why),
    }
}

/// Asks the configured upstreams in turn (A and AAAA together) until one gives an address that is
/// not a block answer: an upstream that filters and answers `0.0.0.0` does not end the search.
async fn ask_upstreams(st: &State, host: &str) -> Vec<IpAddr> {
    let Ok(name) = wrendns_proto::NameBuf::from_presentation(host) else {
        return Vec::new();
    };
    let ask = |u: &Arc<Upstream>, qtype: u16| {
        let q = Question {
            name,
            qtype,
            qclass: 1,
            dnssec_ok: false,
            checking_disabled: false,
            client_subnet: 0,
        };
        let u = Arc::clone(u);
        async move {
            u.exchange(&q, UPSTREAM_TIMEOUT)
                .await
                .map(|r| addresses(&r))
                .unwrap_or_default()
        }
    };
    for u in &st.upstreams {
        let (a, aaaa) = tokio::join!(ask(u, rtype::A), ask(u, rtype::AAAA));
        let ips: Vec<IpAddr> = a
            .into_iter()
            .chain(aaaa)
            .filter(|ip| !st.is_block_answer(*ip))
            .collect();
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// The A and AAAA addresses of an answer.
fn addresses(resp: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(iter) = records(resp) {
        for r in iter.flatten() {
            if r.section != Section::Answer {
                continue;
            }
            let rd = r.rdata(resp);
            match (r.rtype, rd.len()) {
                (rtype::A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]))),
                (rtype::AAAA, 16) => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(rd);
                    out.push(IpAddr::V6(Ipv6Addr::from(o)));
                }
                _ => {}
            }
        }
    }
    out
}

/// REQ: UPS-009, OPS-903 (ADR-1125 point 17a) - a resolver with a state of its own that never
/// reads the process-wide state [`configure`] sets, nor the node's configuration: no bootstrap
/// servers, no upstreams, no listeners and no filter, so it asks only the system's name servers
/// (`/etc/resolv.conf`, root's file, read at each lookup) and then the OS resolver (steps 3 and 4
/// of the module's order). The update helper's fetch child, which runs as `wrendns-upd` at the
/// request of a node that may be compromised, resolves through this one, which reads no node
/// configuration and no process state. Where `resolv.conf` names the node itself, the node's DNS
/// answers are what the child gets, so the address is not trusted: the TLS certificate check and
/// the release signatures are what is trusted. A release host the node's own lists block makes
/// the fetch fail (`fetch_failed`), which the administrator fixes by allowing the name.
pub(crate) struct Unconfigured(State);

/// The resolver of the update helper's fetch child ([`Unconfigured`]).
pub(crate) fn unconfigured() -> Unconfigured {
    Unconfigured(State::unconfigured())
}

#[cfg(test)]
impl Unconfigured {
    /// True while the state is the fixed one [`unconfigured`] builds: no part of it came from a
    /// configuration or a pipeline.
    pub(crate) fn reads_no_node_state(&self) -> bool {
        let s = &self.0;
        s.bypass
            && s.bootstrap.is_empty()
            && s.upstreams.is_empty()
            && s.listen.is_empty()
            && s.explain.is_none()
            && matches!(&s.system, System::File(p) if p.as_path() == std::path::Path::new("/etc/resolv.conf"))
    }
}

impl Resolve for Unconfigured {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(resolve(&self.0, host))
    }
}

/// Answers a test sets for [`resolve_unstripped`].
#[cfg(test)]
pub(crate) static TEST_NAMES: std::sync::Mutex<Vec<(String, Option<Vec<IpAddr>>)>> =
    std::sync::Mutex::new(Vec::new());

/// REQ: API-906 (T31.20, section 7.2) - resolves `host` the way [`NodeResolver`] does, but keeps an
/// answer that is one of this node's own listener addresses instead of stripping it as a block
/// answer. The companion registry needs to see exactly that answer, to refuse a name that points
/// at a cluster member.
#[cfg(not(test))]
pub(crate) async fn resolve_unstripped(host: &str) -> Result<Vec<IpAddr>, String> {
    let mut st = (*STATE.load_full()).clone();
    st.listen.clear();
    resolve(&st, host).await
}

/// The test build never reaches the network: a name a test did not set does not resolve.
#[cfg(test)]
#[allow(clippy::unused_async)]
pub(crate) async fn resolve_unstripped(host: &str) -> Result<Vec<IpAddr>, String> {
    let answers = TEST_NAMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match answers.iter().find(|(h, _)| h == host) {
        Some((_, Some(ips))) => Ok(ips.clone()),
        _ => Err(format!("cannot resolve {host}")),
    }
}

/// REQ: UPS-009 (T26.8) - resolves `host` for a socket-address client (RFC 2136, which connects
/// to `server:port` itself).
pub(crate) async fn resolve_host(host: &str) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    resolve(&STATE.load_full(), host).await
}

#[cfg(test)]
#[path = "node_resolver_tests.rs"]
mod tests;
