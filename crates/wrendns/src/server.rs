//! Server lifecycle: startup, hot reload on SIGHUP, graceful shutdown.
//!
//! REQ: OPS-007 (drain on shutdown), OPS-009 (reload without dropping queries).

use crate::lists::Lists;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wrendns_cache::{Cache, CachePolicy};
use wrendns_config::{Config, ListenProto, Listener, Loader};
use wrendns_net::{
    CertStore, DohConfig, DohServer, TcpConfig, TcpServer, Transport, UdpConfig, UdpListener,
};
use wrendns_policy::LocalData;
use wrendns_upstream::Router;

use crate::http;
use crate::pipeline::{Handler, Pipeline, Policy, Settings};

mod evidence;
mod listener_window;
pub(crate) use evidence::Evidence;
pub(crate) use listener_window::{
    COMMIT_FAILED, ListenerCmd, ListenerHandle, StagedListener, WindowError,
};

/// Loads and validates config from `files` + environment plus what the UI/API stored
/// (ADR-040), logging every problem.
/// REQ: NFR-001 (T10.2) — drops the executable's resident pages after work that runs once
/// (`wrendns_net::trim_executable_pages`), off the query path.
pub(crate) fn trim_code_pages(after: &'static str) {
    std::thread::spawn(move || {
        wrendns_net::background_thread();
        let bytes = wrendns_net::trim_executable_pages();
        tracing::debug!(after, mib = bytes >> 20, "released code pages");
    });
}

pub(crate) fn load(files: &[PathBuf]) -> Option<Config> {
    load_files(files).map(|c| {
        let eff = crate::replication::effective(&c);
        warn_ui_gates(&c, &eff);
        eff
    })
}

/// REQ: DNS-901 (ADR-1090 points 1 and 2) — the gate warnings the files' own check cannot see: an
/// explicit `require_client_id = false` that the web UI set (the effective settings have it, the
/// files do not). The files' warnings were logged when they were loaded.
fn warn_ui_gates(file: &Config, effective: &Config) {
    let host = crate::gate_host::read();
    let in_file = wrendns_config::gate_warnings(file, host);
    for w in wrendns_config::gate_warnings(effective, host) {
        if !in_file.contains(&w) {
            warn!("config: {w} (set through the web UI)");
        }
    }
}

/// REQ: DSC-919 (second review of T42.1) - `cfg`, the start's build of `files`, once the server
/// holds the data directory: with every device's registry ID ([`crate::replication::ids_at_start`]).
pub(crate) fn with_ids_at_start(files: &[PathBuf], cfg: Config) -> Config {
    match load_files_quiet(files) {
        Some(file) => crate::replication::ids_at_start(&file, cfg, crate::client_ids::mints()),
        None => cfg,
    }
}

/// Loads and validates `files` + environment only (without what the UI/API stored).
pub(crate) fn load_files(files: &[PathBuf]) -> Option<Config> {
    load_files_logging(files, true)
}

/// Like [`load_files`], logging only errors: for re-checking the node's own files on every
/// replicated change, where its warnings (a replica's file has no upstreams, by design)
/// would repeat what start-up already said.
pub(crate) fn load_files_quiet(files: &[PathBuf]) -> Option<Config> {
    load_files_logging(files, false)
}

fn load_files_logging(files: &[PathBuf], warnings: bool) -> Option<Config> {
    // REQ: DNS-901 (ADR-1090 point 2) — the host's addresses are read at every load, for the
    // check and its warnings only. What the listeners were bound with is recorded by the bind
    // (`Listeners::apply`), so a failed or read-only load never changes it.
    let host = crate::gate_host::read();
    match files
        .iter()
        .fold(Loader::new(), Loader::file)
        .process_env()
        .host_facts(host)
        .load()
    {
        Ok(l) => {
            if warnings {
                for w in &l.warnings {
                    warn!("config: {w}");
                }
            }
            let mut config = l.config;
            // REQ: OPS-006 (ADR-1028) — the pre-rename data directory, until it is moved.
            crate::legacy::adopt_data_dir(&mut config, warnings);
            Some(config)
        }
        Err(errors) => {
            for e in &errors {
                error!("config: {e}");
            }
            None
        }
    }
}

/// Worker threads per UDP listener.
pub(crate) fn workers(cfg: &Config) -> usize {
    match cfg.node.workers {
        0 => wrendns_net::default_workers(),
        n => usize::from(n),
    }
}

fn cache_policy(c: &wrendns_config::CacheConfig, workers: usize) -> CachePolicy {
    CachePolicy {
        max_bytes: usize::try_from(c.max_bytes.bytes()).unwrap_or(usize::MAX),
        max_entries: c.max_entries as usize,
        min_ttl: c.min_ttl,
        max_ttl: c.max_ttl,
        negative_ttl_max: c.negative_ttl_max,
        servfail_ttl: c.servfail_ttl,
        serve_stale: c.serve_stale,
        stale_max_age: c.stale_max_age,
        stale_answer_ttl: c.stale_answer_ttl,
        prefetch: c.prefetch,
        prefetch_threshold_pct: c.prefetch_threshold_pct,
        prefetch_min_hits: c.prefetch_min_hits,
        // spec/03 §4: power of two >= 4 × workers, at least 64.
        shards: (workers * 4).max(64),
    }
}

/// Builds everything a reload can replace: upstreams/routes and policy (incl. local records).
pub(crate) fn build_dynamic(
    cfg: &Config,
    reuse: Option<Arc<Router>>,
) -> Result<(Arc<Router>, Policy), Vec<String>> {
    let router = match reuse {
        Some(r) => r,
        None => Arc::new(Router::from_config(cfg).map_err(|errs| {
            errs.into_iter()
                .map(|e| format!("upstreams: {e}"))
                .collect::<Vec<_>>()
        })?),
    };
    let (local, report) = LocalData::from_config(cfg);
    for w in &report.warnings {
        warn!("local records: {w}");
    }
    if !report.errors.is_empty() {
        return Err(report
            .errors
            .into_iter()
            .map(|e| format!("local records: {e}"))
            .collect());
    }
    for up in router.upstreams() {
        info!(name = %up.name, endpoint = %up.endpoint, "upstream");
    }
    if !local.is_empty() {
        info!(records = local.len(), "local records loaded");
    }
    let zones = load_zones(cfg)?;
    let mut policy = Policy::from_config(cfg, local);
    policy.zones = Arc::new(zones);
    Ok((router, policy))
}

/// REQ: OBS-024 (T13.1) — the policy and router a configuration would run with, built without
/// side effects or log lines (simulations build one per request, beside the serving state).
pub(crate) fn build_candidate(cfg: &Config) -> Result<(Arc<Router>, Policy), Vec<String>> {
    let router = Arc::new(Router::from_config(cfg).map_err(|errs| {
        errs.into_iter()
            .map(|e| format!("upstreams: {e}"))
            .collect::<Vec<_>>()
    })?);
    let (local, report) = LocalData::from_config(cfg);
    if !report.errors.is_empty() {
        return Err(report
            .errors
            .into_iter()
            .map(|e| format!("local records: {e}"))
            .collect());
    }
    let zones = load_zones(cfg)?;
    let mut policy = Policy::from_config(cfg, local);
    policy.zones = Arc::new(zones);
    Ok((router, policy))
}

/// REQ: DNS-018 (T7.22) — `[[zone]]`: each zone's file and records, most specific first.
pub(crate) fn load_zones(cfg: &Config) -> Result<Vec<crate::pipeline::Zone>, Vec<String>> {
    let mut zones = Vec::new();
    let mut errors = Vec::new();
    for (i, z) in cfg.zone.iter().enumerate() {
        let Ok(apex) = wrendns_proto::NameBuf::from_presentation(z.name.as_str()) else {
            errors.push(format!("zone[{i}]: `{}` isn't a name", z.name.as_str()));
            continue;
        };
        let mut data = LocalData::default();
        let ttl = cfg.local.default_ttl;
        let mut apex_records = Vec::new();
        if let Some(f) = &z.file {
            match std::fs::read_to_string(f.as_str()) {
                Ok(text) => {
                    let mut im = crate::import::parse_zone(&text, Some(z.name.as_str()));
                    apex_records = std::mem::take(&mut im.apex);
                    for k in &im.skipped {
                        if !k.contains("SOA") && !k.contains(" NS") {
                            warn!(zone = %z.name.as_str(), "zone file: skipped {k}");
                        }
                    }
                    for r in &im.records {
                        if let Err(e) = data.add(&r.name, &r.rtype, &r.value, r.ttl.unwrap_or(ttl))
                        {
                            errors.push(format!("zone[{i}] {}: {e}", f.as_str()));
                        }
                    }
                }
                Err(e) => errors.push(format!("zone[{i}].file: {}: {e}", f.as_str())),
            }
        }
        for (j, r) in z.record.iter().enumerate() {
            if let Err(e) = data.add(&r.name, &r.rtype, &r.value, r.ttl.unwrap_or(ttl)) {
                errors.push(format!("zone[{i}].record[{j}]: {e}"));
            }
        }
        info!(zone = %z.name.as_str(), records = data.len(), "zone loaded");
        let (soa, ns, own) = apex_soa_ns(&apex, &apex_records, z.negative_ttl);
        zones.push(crate::pipeline::Zone {
            apex,
            data,
            groups: z.groups.iter().map(|g| g.as_str().into()).collect(),
            negative_ttl: z.negative_ttl,
            soa,
            ns,
            own_soa: own.0,
            own_ns: own.1,
            ttl,
        });
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    // Most specific first; group views before the zone for everyone.
    zones.sort_by_key(|z| (std::cmp::Reverse(z.apex.wire_len()), z.groups.is_empty()));
    Ok(zones)
}

/// A zone-file name: `@` is the apex, a name without a final dot is relative to it.
fn zone_name(token: &str, apex: &wrendns_proto::NameBuf) -> Option<wrendns_proto::NameBuf> {
    let text = if token == "@" {
        apex.display().to_string()
    } else if token.ends_with('.') {
        token.to_owned()
    } else {
        format!("{token}.{}", apex.display())
    };
    wrendns_proto::NameBuf::from_presentation(text.trim_end_matches('.')).ok()
}

/// The apex's SOA RDATA, its name servers, and whether each came from the zone file.
type ApexSoaNs = (Vec<u8>, Vec<wrendns_proto::NameBuf>, (bool, bool));

/// REQ: DNS-018 (T9.18) — a zone's SOA RDATA and name servers: the zone file's apex records,
/// or made up as resolvers serving local zones do (`localhost.`, `hostmaster.<apex>`, the
/// negative TTL as MINIMUM). REQ: DNS-911 — the flags say which are the file's: a made-up one names
/// the nodes to clients at home, when their names are known.
fn apex_soa_ns(
    apex: &wrendns_proto::NameBuf,
    records: &[(String, Vec<String>)],
    negative_ttl: u32,
) -> ApexSoaNs {
    let localhost = wrendns_proto::NameBuf::from_presentation("localhost").unwrap_or_default();
    let file_soa = records.iter().find(|(t, _)| t == "SOA").and_then(|(_, d)| {
        let [mname, rname, nums @ ..] = d.as_slice() else {
            return None;
        };
        let nums: Vec<u32> = nums.iter().map(|n| n.parse().ok()).collect::<Option<_>>()?;
        if nums.len() != 5 {
            return None;
        }
        let mut out = zone_name(mname, apex)?.as_wire().to_vec();
        out.extend_from_slice(zone_name(rname, apex)?.as_wire());
        for n in nums {
            out.extend_from_slice(&n.to_be_bytes());
        }
        Some(out)
    });
    let own_soa = file_soa.is_some();
    let soa = file_soa.unwrap_or_else(|| {
        let hostmaster = zone_name("hostmaster", apex).unwrap_or_default();
        let serial = u32::try_from(crate::pipeline::unix_now()).unwrap_or(1);
        let mut out = localhost.as_wire().to_vec();
        out.extend_from_slice(hostmaster.as_wire());
        for n in [serial, 3600, 600, 86_400, negative_ttl] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out
    });
    let mut ns: Vec<wrendns_proto::NameBuf> = records
        .iter()
        .filter(|(t, _)| t == "NS")
        .filter_map(|(_, d)| zone_name(d.first()?, apex))
        .collect();
    let own_ns = !ns.is_empty();
    if ns.is_empty() {
        ns.push(localhost);
    }
    (soa, ns, (own_soa, own_ns))
}

/// REQ: FLT-006, DNS-001 (T24.32, ADR-1000) — the IP to MAC map for MAC-keyed clients: the kernel's
/// neighbor table (every interface, so every VLAN the node is directly on), then, for an address the
/// table doesn't hold, the MAC the router's DHCP leases give it. A device behind a router never has
/// a neighbor entry of its own (the table shows the router's MAC for the router's address only), so
/// the leases are the only source of its MAC. The kernel's entry wins where both exist; an offline
/// lease is not a device on the network now and is left out.
pub(crate) fn merged_macs(
    kernel: &[wrendns_net::Neighbor],
    leases: &crate::devices::Leases,
) -> Vec<(std::net::IpAddr, [u8; 6])> {
    let mut out: Vec<(std::net::IpAddr, [u8; 6])> = kernel.iter().map(|n| (n.ip, n.mac)).collect();
    let have: std::collections::HashSet<std::net::IpAddr> =
        out.iter().map(|(ip, _)| ip.to_canonical()).collect();
    for l in leases.values().filter(|l| !l.offline) {
        let Some(mac) = crate::discovery::sources::parse_mac(&l.mac).filter(|m| *m != [0; 6])
        else {
            continue;
        };
        let v6 = l.ipv6.iter().map(|a| std::net::IpAddr::V6(*a));
        for ip in std::iter::once(std::net::IpAddr::V4(l.ip)).chain(v6) {
            if !have.contains(&ip.to_canonical()) {
                out.push((ip, mac));
            }
        }
    }
    out
}

/// REQ: FLT-006 — keeps the IP → MAC map fresh while any client is identified by MAC.
fn spawn_neighbor_refresh(pipeline: Arc<Pipeline>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut warned = false;
        // The last good kernel read: a transient read error keeps it instead of wiping the map.
        let mut last_kernel = Vec::new();
        loop {
            if pipeline.current().policy.clients.uses_macs() {
                let kernel = match tokio::task::spawn_blocking(wrendns_net::neighbors).await {
                    Ok(Ok(n)) => {
                        warned = false;
                        last_kernel.clone_from(&n);
                        n
                    }
                    Ok(Err(e)) => {
                        if !warned {
                            warn!(
                                "cannot read the neighbor table (MAC-based clients match only from router leases): {e}"
                            );
                            warned = true;
                        }
                        last_kernel.clone()
                    }
                    Err(_) => last_kernel.clone(),
                };
                let leases = pipeline.router_leases.load();
                let dhcp = pipeline.dhcp_leases.load();
                let mut combined = merged_macs(&kernel, &leases);
                if !dhcp.is_empty() {
                    let have: std::collections::HashSet<std::net::IpAddr> =
                        combined.iter().map(|(ip, _)| ip.to_canonical()).collect();
                    for l in dhcp.values().filter(|l| !l.offline) {
                        let Some(mac) =
                            crate::discovery::sources::parse_mac(&l.mac).filter(|m| *m != [0; 6])
                        else {
                            continue;
                        };
                        let ip = std::net::IpAddr::V4(l.ip);
                        if !have.contains(&ip.to_canonical()) {
                            combined.push((ip, mac));
                        }
                    }
                }
                pipeline.neighbors.replace(combined);
            }
            tokio::time::sleep(every).await;
        }
    })
}

/// REQ: DNS-906 (T40.5) — reads the root's DNSKEY set through the default upstream group when a
/// reading is due and the anchors are followed (validation on, no anchors file). Checked once a
/// minute; the schedule itself is RFC 5011's (`Rollover::due`).
async fn rollover_task(pipeline: Arc<Pipeline>, mut stop: tokio::sync::watch::Receiver<bool>) {
    use wrendns_upstream::rfc5011::{Mode, unix_now};
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = stop.changed() => return,
        }
        let r = &pipeline.rollover;
        if r.mode() != Mode::Following {
            continue;
        }
        let now = unix_now();
        if !r.due(now) {
            continue;
        }
        let Some(group) = pipeline.rollover_group() else {
            continue;
        };
        if let Err(e) = r.read_through(&group, Duration::from_secs(10), now).await {
            tracing::warn!(error = %e, "DNSSEC: reading the root DNSKEY set failed; trying again in an hour");
        }
    }
}

/// REQ: DNS-909 (T40.8) — the servers the root zone is fetched from.
fn root_copy_servers(ipv6: bool) -> Vec<SocketAddr> {
    // The browser tests must not ask real root servers: an e2e build takes another address.
    #[cfg(feature = "e2e")]
    if let Some(a) = std::env::var("WRENDNS_E2E_ROOT_SERVER")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return vec![a];
    }
    wrendns_upstream::rootzone::servers(ipv6)
}

/// REQ: DNS-909 (T40.8) — keeps the local copy of the root zone while a `recursive://` upstream
/// uses one: a due refresh asks the transfer servers, from that upstream's source address. It
/// runs beside the queries and never holds one up.
async fn root_copy_task(pipeline: Arc<Pipeline>, mut stop: tokio::sync::watch::Receiver<bool>) {
    use wrendns_upstream::rfc5011::unix_now;
    let zone = Arc::clone(wrendns_upstream::rootzone::shared());
    loop {
        let router = Arc::clone(&pipeline.current().router);
        let user = router
            .upstreams()
            .iter()
            .filter_map(|u| u.recursive_settings())
            .find(|s| s.root_copy.is_some());
        zone.enable(user.is_some());
        if let Some(s) = user {
            let anchors = pipeline.rollover.root_anchors();
            zone.follow_anchors(&anchors, unix_now());
            if zone.due(unix_now()) {
                let servers = root_copy_servers(s.ipv6);
                let done = tokio::select! {
                    r = zone.refresh(&servers, s.source.as_deref(), &anchors) => r,
                    _ = stop.changed() => return,
                };
                if let Err(e) = done {
                    warn!(error = %e, "root zone copy: no server gave a good one; the root servers are asked as usual");
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
            _ = stop.changed() => return,
        }
    }
}

fn spawn_health_checks(router: &Router) -> JoinHandle<()> {
    tokio::spawn(wrendns_upstream::active_health_checks(
        router.upstreams().to_vec(),
        wrendns_upstream::HEALTH_CHECK_INTERVAL,
    ))
}

/// The running DNS listeners: UDP keyed by address, stream listeners (TCP, DoT, DoH) by their
/// whole config entry.
struct Listeners {
    udp: Vec<(SocketAddr, UdpListener)>,
    streams: Vec<(Listener, Stream)>,
    workers: usize,
    handler: Arc<Handler>,
    rt: tokio::runtime::Handle,
    /// The host facts each encrypted listener was bound with, by `proto://addr`.
    bound_facts: std::collections::HashMap<String, wrendns_config::HostFacts>,
    /// Set by the last apply: a listener that was to get its device key gate could not, so its
    /// old ungated socket was closed (REQ: DNS-901).
    gate_failed: bool,
    /// REQ: API-902, CLU-004 (T27.14a) — the sockets bound for a pending listener change, none of
    /// them in `udp` or `streams` (`listener_window.rs`).
    staged: Option<listener_window::StagedSet>,
    /// The file took the listeners over while a change was pending: a commit answers `cancelled`.
    window_cancelled: bool,
    /// Tests only: runs after the apply closed a socket and before it binds the replacement.
    #[cfg(test)]
    after_close: Option<Box<dyn FnMut() + Send + Sync>>,
}

/// A TCP-based listener, and the certificate watcher of a TLS one.
enum Stream {
    /// Plain TCP or DoT.
    Tcp(TcpServer, Option<JoinHandle<()>>),
    Doh(DohServer, JoinHandle<()>),
    /// REQ: DNS-004 (T7.7) — DNS over QUIC.
    Doq(wrendns_net::DoqServer, JoinHandle<()>),
    /// REQ: DNS-004 (T7.8) — DoH over HTTP/3.
    Doh3(wrendns_net::Doh3Server, JoinHandle<()>),
}

impl Stream {
    async fn shutdown(self) {
        match self {
            Self::Tcp(s, watch) => {
                if let Some(w) = watch {
                    w.abort();
                }
                s.shutdown().await;
            }
            Self::Doh(s, watch) => {
                watch.abort();
                s.shutdown().await;
            }
            Self::Doq(s, watch) => {
                watch.abort();
                s.shutdown().await;
            }
            Self::Doh3(s, watch) => {
                watch.abort();
                s.shutdown().await;
            }
        }
    }
}

/// REQ: FLT-010 (T7.10) — every 15 s: which schedules are on. A change rebuilds the filter's
/// list masks (no recompile) and turns block-everything on or off for the groups concerned.
async fn schedule_ticker(
    sources: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut compiled_for: Option<Arc<Config>> = None;
    let mut compiled = Vec::new();
    loop {
        let cfg = sources.config.load_full();
        if compiled_for.as_ref().is_none_or(|c| !Arc::ptr_eq(c, &cfg)) {
            let (ok, bad) = wrendns_config::schedule::compile_all(&cfg);
            // REQ: FLT-010 - validation refuses these, but by the time zones it found then.
            for b in bad {
                warn!(schedule = %b.name, "a schedule is never on: {}", b.why);
            }
            compiled = ok;
            compiled_for = Some(Arc::clone(&cfg));
        }
        let clients = Arc::clone(&sources.pipeline.current().policy.clients);
        let now = i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX);
        let state = crate::pipeline::ScheduleNow::compute(&cfg, &compiled, clients.groups(), now);
        if **sources.pipeline.schedules.load() != state {
            let on: Vec<&str> = compiled
                .iter()
                .filter(|s| s.is_on(now))
                .map(|s| s.name.as_str())
                .collect();
            info!(on = ?on, "schedules changed");
            sources.pipeline.schedules.store(Arc::new(state));
            sources.pipeline.set_filter(None);
        }
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
    }
}

/// REQ: DNS-004 (T7.8) — the `Alt-Svc` an HTTP/2 DoH listener sends when an HTTP/3 DoH listener is
/// configured: clients that speak HTTP/3 switch to it for the same name.
fn alt_svc(listen: &[Listener]) -> Option<String> {
    listen
        .iter()
        .find(|l| l.proto == ListenProto::Doh3)
        .map(|l| format!("h3=\":{}\"; ma=86400", l.addr.port()))
}

/// REQ: DNS-002/003 — re-reads the certificate files every 10 s (cert-manager renewals). The
/// API listener's own files too (API-003, ADR-149).
pub(crate) fn watch_cert(store: Arc<CertStore>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.tick().await;
        loop {
            tick.tick().await;
            match store.reload_if_changed() {
                Ok(true) => info!(cert = %store.cert_path().display(), "TLS certificate reloaded"),
                Ok(false) => {}
                Err(e) => warn!("TLS certificate reload failed (keeping the previous one): {e}"),
            }
        }
    })
}

/// REQ: DNS-901 — a stream listener as it is bound: its effective gate written into the setting, so
/// a reload that leaves the file alone but changes what the default resolves to (the host gained or
/// lost a public IPv4 address) rebinds the listener with the new gate.
fn bound_form(l: &Listener, host: wrendns_config::HostFacts) -> Listener {
    let mut b = l.clone();
    if l.proto.needs_tls() {
        b.require_client_id = Some(l.gated(host));
    }
    b
}

impl Listeners {
    /// Makes the running set match `listen`: binds additions first, then closes removals, so a
    /// changed address never leaves a gap (`spec/08` §5). A stream listener whose settings
    /// changed on the same address is closed just before its replacement binds.
    ///
    /// REQ: DNS-901 — a listener that fails to apply never stops the others. A change that turns
    /// the device key gate ON for a listener whose new socket cannot be made (an unreadable
    /// certificate, a bind that fails) closes the old, ungated socket: it never keeps answering
    /// without the gate. A change that turns the gate off keeps the old gated socket. The result
    /// of every encrypted listener is published ([`crate::gate_host::publish`]) whatever happened.
    async fn apply(&mut self, listen: &[Listener]) -> io::Result<()> {
        // One reading of the host for the whole apply: every listener is bound, compared and
        // recorded with the same facts.
        let host = crate::gate_host::read();
        self.gate_failed = false;
        if let Some(set) = self.staged.as_mut() {
            set.note_applied(listen);
        }
        let mut first_err: Option<io::Error> = None;
        for l in listen {
            if let Err(e) = self.apply_one(l, listen, host).await {
                error!(listener = %crate::gate_host::key(l), "{e}");
                // REQ: API-902 — a commit names the OS error of a swap that failed.
                if let Some(set) = self.staged.as_mut() {
                    set.note_apply_error(l, &e);
                }
                first_err.get_or_insert(e);
            }
        }
        let (kept, gone): (Vec<_>, Vec<_>) = self.udp.drain(..).partition(|(a, _)| {
            listen
                .iter()
                .any(|l| l.proto == ListenProto::Udp && l.addr == *a)
        });
        self.udp = kept;
        for (addr, l) in gone {
            info!(%addr, "closing udp listener");
            l.shutdown();
        }
        // A stream whose address is still listed stays: a replacement that failed was handled
        // above (closed when it would have left the gate off), and is reported below.
        let (kept, gone): (Vec<_>, Vec<_>) = self.streams.drain(..).partition(|(c, _)| {
            listen
                .iter()
                .any(|l| l.proto == c.proto && l.addr == c.addr)
        });
        self.streams = kept;
        for (c, s) in gone {
            info!(addr = %c.addr, proto = ?c.proto, "closing listener");
            tokio::spawn(s.shutdown()); // drains its connections in the background
        }
        self.publish(listen, host);
        match first_err {
            None => {
                // REQ: DNS-901 — only now, with every listener bound, are these the facts in force.
                crate::gate_host::set_bound(host);
                Ok(())
            }
            Some(e) => Err(e),
        }
    }

    /// Applies one listener entry (see [`Listeners::apply`]).
    async fn apply_one(
        &mut self,
        l: &Listener,
        listen: &[Listener],
        host: wrendns_config::HostFacts,
    ) -> io::Result<()> {
        let ctx = |e: io::Error| io::Error::new(e.kind(), format!("{:?} {}: {e}", l.proto, l.addr));
        match l.proto {
            ListenProto::Udp if !self.udp.iter().any(|(a, _)| *a == l.addr) => {
                // REQ: API-902 (T27.14a) — a socket staged for this address is adopted, not bound again.
                if let Some(listener) = self.adopt_udp(l.addr) {
                    info!(addr = %listener.local_addr(), "adopted a staged udp listener");
                    self.udp.push((l.addr, listener));
                    return Ok(());
                }
                let listener = UdpListener::spawn(
                    &UdpConfig::new(l.addr, self.workers),
                    &self.handler,
                    &self.rt,
                )
                .map_err(ctx)?;
                info!(addr = %listener.local_addr(), workers = self.workers, "listening (udp)");
                self.udp.push((l.addr, listener));
            }
            ListenProto::Tcp
            | ListenProto::Dot
            | ListenProto::Doh
            | ListenProto::Doq
            | ListenProto::Doh3
                if !self.streams.iter().any(|(c, _)| *c == bound_form(l, host)) =>
            {
                let old = self
                    .streams
                    .iter()
                    .position(|(c, _)| c.proto == l.proto && c.addr == l.addr);
                // REQ: API-902 (T27.14a) — a socket staged with this bound form is adopted, not
                // bound again; whatever ran on the address before closes.
                if let Some(stream) = self.adopt_stream(&bound_form(l, host)) {
                    info!(addr = %stream.local_addr(), proto = ?l.proto, "adopted a staged listener");
                    if let Some(i) = old {
                        let (_, s) = self.streams.remove(i);
                        tokio::spawn(s.shutdown());
                    }
                    self.streams.push((bound_form(l, host), stream));
                    return Ok(());
                }
                let mut after_quic_close = false;
                if old.is_none() {
                    after_quic_close = self.close_overlapping_removed(l, listen).await;
                }
                // The old socket answers without a device key and the new one would not: if the
                // new one cannot be made, the old one must not survive.
                let fail_closed = l.proto.needs_tls()
                    && l.gated(host)
                    && old.is_some_and(|i| self.streams[i].0.require_client_id != Some(true));
                // The certificate is loaded before the old socket is closed: a file that
                // cannot be read leaves the running listener (and its in-memory certificate)
                // as it was, rather than dropping it, unless that listener is ungated and this
                // change gates it.
                if let Some(t) = &l.tls
                    && let Err(e) = CertStore::load(t.cert.as_str(), t.key.as_str())
                {
                    if fail_closed && let Some(i) = old {
                        let (_, s) = self.streams.remove(i);
                        warn!(
                            listener = %crate::gate_host::key(l),
                            "closing the listener: its device key gate was turned on and its certificate cannot be loaded, so it must not keep answering without the gate"
                        );
                        s.shutdown().await;
                        self.gate_failed = true;
                    }
                    return Err(ctx(e));
                }
                // Same protocol and address with other settings: replace it.
                if let Some(i) = old {
                    let (c, s) = self.streams.remove(i);
                    s.shutdown().await;
                    after_quic_close = matches!(c.proto, ListenProto::Doq | ListenProto::Doh3);
                    self.seam_after_close();
                }
                match self
                    .bind_stream_settled(l, host, alt_svc(listen).as_deref(), after_quic_close)
                    .await
                {
                    Ok(stream) => self.streams.push((bound_form(l, host), stream)),
                    Err(e) => {
                        // The old socket is already closed; say that the gate did not arrive.
                        self.gate_failed |= fail_closed;
                        return Err(ctx(e));
                    }
                }
            }
            ListenProto::Udp
            | ListenProto::Tcp
            | ListenProto::Dot
            | ListenProto::Doh
            | ListenProto::Doq
            | ListenProto::Doh3 => {}
        }
        Ok(())
    }

    /// REQ: DNS-901 — records what each encrypted listener is after the apply: the gate of its
    /// socket (`None`: nothing bound), the host facts it was bound with and whether it matches
    /// the configuration. The API, the probes and the health report read this, not the config.
    fn publish(&mut self, listen: &[Listener], host: wrendns_config::HostFacts) {
        let mut states = Vec::new();
        let mut facts = std::collections::HashMap::new();
        for l in listen.iter().filter(|l| l.proto.needs_tls()) {
            let key = crate::gate_host::key(l);
            let running = self
                .streams
                .iter()
                .find(|(c, _)| c.proto == l.proto && c.addr == l.addr);
            let matches = running.is_some_and(|(c, _)| *c == bound_form(l, host));
            // A socket that was replaced (or is unchanged) is recorded with this apply's facts;
            // one that failed to be replaced keeps the facts it was bound with.
            let bound = if matches {
                host
            } else {
                self.bound_facts.get(&key).copied().unwrap_or(host)
            };
            states.push(crate::gate_host::ListenerState {
                gated: running.map(|(c, _)| c.require_client_id == Some(true)),
                key: key.clone(),
                facts: bound,
                matches,
            });
            facts.insert(key, bound);
        }
        self.bound_facts = facts;
        crate::gate_host::publish(states);
    }

    fn bind_stream(
        &self,
        l: &Listener,
        host: wrendns_config::HostFacts,
        alt_svc: Option<&str>,
    ) -> io::Result<Stream> {
        Self::bind_stream_with(l, host, alt_svc, Arc::clone(&self.handler))
    }

    /// [`Listeners::bind_stream`] serving `handler` (a staged socket's has the evidence counter in
    /// front of the shared one, `server/evidence.rs`).
    fn bind_stream_with<H: wrendns_net::QueryHandler>(
        l: &Listener,
        host: wrendns_config::HostFacts,
        alt_svc: Option<&str>,
        handler: Arc<H>,
    ) -> io::Result<Stream> {
        // REQ: CLD-927 (ADR-1180 point 7) — the certificate of the node's DNS site for its names, and
        // for every name where the listener has no files.
        let hosted = crate::cloud::hosted_cert::shared();
        let store = match &l.tls {
            Some(t) => Some(CertStore::load_beside(
                t.cert.as_str(),
                t.key.as_str(),
                hosted,
            )?),
            // REQ: CLD-903 (ADR-1232) - the cluster's own certificate, which comes and changes while it runs.
            None if let Some(c) = &l.certificate => {
                Some(CertStore::issued(crate::acme::store::serving(c), hosted))
            }
            None if l.proto.needs_tls() => Some(CertStore::hosted_only(hosted)),
            None => None,
        };
        // REQ: DNS-901 (ADR-1090 points 1 and 2) — an upgrade can turn the gate on for a listener
        // whose file never set it: say so, naming the listener, the setting and the rule.
        let gated = l.gated(host);
        if l.gated_by_default(host) {
            warn!(
                listener = %format!("{:?}://{}", l.proto, l.addr),
                setting = "require_client_id",
                "require_client_id is not set, so the default applies and it is {}: queries without a known device key are refused (counted in wrendns_client_id_refused_total); set require_client_id = true to keep it, or false to open the listener",
                l.default_gate(host).describe()
            );
        }
        match (l.proto, store) {
            (ListenProto::Doh, Some(store)) => {
                let mut cfg = DohConfig::new(l.addr, Arc::clone(&store));
                if let Some(p) = &l.path {
                    p.as_str().trim_end_matches('/').clone_into(&mut cfg.path);
                }
                cfg.proxy_protocol = l.proxy_protocol;
                cfg.require_client_id = gated;
                cfg.alt_svc = alt_svc.map(str::to_owned);
                // REQ: CLD-931 (ADR-1185 points 5 and 6)
                cfg.ui_names = Some(crate::cloud::hosted_cert::shared_ui());
                if crate::cloud::ui_at_home::passes(l, gated) {
                    cfg.ui = Some(crate::cloud::ui_at_home::shared());
                }
                if let Some(n) = l.max_connections {
                    cfg.max_connections = n as usize;
                }
                if let Some(n) = l.max_connections_per_address {
                    cfg.max_connections_per_address = n as usize;
                }
                let s = DohServer::bind(cfg, handler)?;
                info!(addr = %s.local_addr(), proxy_protocol = l.proxy_protocol, "listening (doh)");
                Ok(Stream::Doh(s, watch_cert(store)))
            }
            (ListenProto::Doh3, Some(store)) => {
                // REQ: CLD-931 (ADR-1185 point 7) — the web UI has no HTTP/3.
                let no_ui = store.never_for(crate::cloud::hosted_cert::shared_ui());
                let mut cfg = wrendns_net::Doh3Config::new(l.addr, no_ui);
                cfg.require_client_id = gated;
                if let Some(p) = &l.path {
                    p.as_str().trim_end_matches('/').clone_into(&mut cfg.path);
                }
                if let Some(n) = l.max_connections {
                    cfg.max_connections = n as usize;
                }
                if let Some(n) = l.max_connections_per_address {
                    cfg.max_connections_per_address = n as usize;
                }
                let s = wrendns_net::Doh3Server::bind(&cfg, handler)?;
                info!(addr = %s.local_addr(), "listening (doh3)");
                Ok(Stream::Doh3(s, watch_cert(store)))
            }
            (ListenProto::Doq, Some(store)) => {
                let mut cfg = wrendns_net::DoqConfig::new(l.addr, Arc::clone(&store));
                cfg.require_client_id = gated;
                if let Some(n) = l.max_connections {
                    cfg.max_connections = n as usize;
                }
                if let Some(n) = l.max_connections_per_address {
                    cfg.max_connections_per_address = n as usize;
                }
                let s = wrendns_net::DoqServer::bind(&cfg, handler)?;
                info!(addr = %s.local_addr(), "listening (doq)");
                Ok(Stream::Doq(s, watch_cert(store)))
            }
            (proto, store) => {
                let mut cfg = TcpConfig::new(l.addr);
                cfg.proxy_protocol = l.proxy_protocol;
                cfg.require_client_id = gated;
                if let Some(n) = l.max_connections {
                    cfg.max_connections = n as usize;
                }
                if let Some(n) = l.max_connections_per_address {
                    cfg.max_connections_per_address = n as usize;
                }
                if proto == ListenProto::Dot {
                    cfg.transport = Transport::Dot;
                    cfg.tls.clone_from(&store);
                }
                let s = TcpServer::bind(cfg, handler)?;
                let label = if proto == ListenProto::Dot {
                    "dot"
                } else {
                    "tcp"
                };
                info!(addr = %s.local_addr(), proxy_protocol = l.proxy_protocol, "listening ({label})");
                Ok(Stream::Tcp(s, store.map(watch_cert)))
            }
        }
    }

    fn stats(&self) -> ListenerStats {
        ListenerStats {
            udp: self
                .udp
                .iter()
                .flat_map(|(_, l)| l.stats().iter().cloned())
                .collect(),
            tcp: self
                .streams
                .iter()
                .filter_map(|(_, s)| match s {
                    Stream::Tcp(t, _) => Some(t.stats_handle()),
                    Stream::Doh(..) | Stream::Doq(..) | Stream::Doh3(..) => None,
                })
                .collect(),
            doh: self
                .streams
                .iter()
                .filter_map(|(_, s)| match s {
                    Stream::Doh(d, _) => Some(d.stats_handle()),
                    Stream::Doh3(d, _) => Some(d.stats_handle()),
                    Stream::Tcp(..) | Stream::Doq(..) => None,
                })
                .collect(),
            doq: self
                .streams
                .iter()
                .filter_map(|(_, s)| match s {
                    Stream::Doq(d, _) => Some(d.stats_handle()),
                    Stream::Tcp(..) | Stream::Doh(..) | Stream::Doh3(..) => None,
                })
                .collect(),
        }
    }
}

/// Listener counters for `/metrics`.
struct ListenerStats {
    udp: Vec<Arc<wrendns_net::WorkerStats>>,
    tcp: Vec<Arc<wrendns_net::TcpStats>>,
    doh: Vec<Arc<wrendns_net::DohStats>>,
    doq: Vec<Arc<wrendns_net::DoqStats>>,
}

/// `[telemetry]` without what a reload applies (the event sinks and the OTLP destination,
/// interval and headers): what is left is read once, at start.
fn telemetry_at_start(t: &wrendns_config::TelemetryConfig) -> wrendns_config::TelemetryConfig {
    let mut t = t.clone();
    t.sink.clear();
    t.managed_sink.clear();
    t.managed_otlp = None;
    t.managed_sink_left_out.clear();
    t.managed_otlp_left_out = None;
    t.managed_sink_hidden.clear();
    t.otlp.endpoint = None;
    t.otlp.headers.clear();
    t.otlp.header_refs.clear();
    t.otlp.interval_secs = 0;
    // REQ: OBS-013, OBS-005, OBS-003 (T27.5, ADR-1007) — anomaly detection, the per-client series
    // and the query log's privacy level follow a reload; the rest of the query log doesn't.
    t.anomaly = wrendns_config::AnomalyConfig::default();
    t.metrics.per_client = false;
    t.metrics.per_client_cap = 0;
    t.qlog.privacy_level = 0;
    t.qlog.record_answers = true;
    t
}

/// Settings a reload can't change without a restart; returns what differs.
fn restart_only_changes(old: &Config, new: &Config) -> Vec<&'static str> {
    let mut v = Vec::new();
    if old.cache != new.cache {
        v.push("[cache]");
    }
    // REQ: API-016 (T23.11) — sinks and the OTLP destination apply on reload; the rest of
    // `[telemetry]` (and the trace settings) are read once, at start.
    if telemetry_at_start(&old.telemetry) != telemetry_at_start(&new.telemetry) {
        v.push("[telemetry]");
    }
    // REQ: OPS-011 — the log files are opened once, at start.
    if old.support != new.support {
        v.push("[support]");
    }
    // REQ: OPS-012 (T27.11, ADR-1006) — the update check's loop starts with the value it had.
    // REQ: API-910 (T43.4) — `from_ui` is read at each update order: it applies on reload.
    // REQ: OPS-004 (ADR-1125 point 31) — `check_interval_secs` is read by the loop while it waits:
    // it applies on reload too, so it is not listed here.
    if old.updates.check != new.updates.check || old.updates.index_url != new.updates.index_url {
        v.push("[updates]");
    }
    // REQ: OPS-012 — the watchdog thread reads its settings once, at start.
    if old.watchdog != new.watchdog {
        v.push("[watchdog]");
    }
    if old.node != new.node {
        v.push("[node]");
    }
    // REQ: FLT-901 (T24.29): `entry_budget` and `ads_tier` apply on a reload (the category lists
    // are derived from the configuration each time), and so does `own_fetches_bypass_lists`
    // (REQ: UPS-009, T26.8: the node's own resolver is set again at each reload); the rest of
    // `[filter]` is read at start.
    let fixed = |f: &wrendns_config::FilterConfig| {
        let d = wrendns_config::FilterConfig::default();
        wrendns_config::FilterConfig {
            entry_budget: d.entry_budget,
            ads_tier: d.ads_tier,
            own_fetches_bypass_lists: d.own_fetches_bypass_lists,
            ..f.clone()
        }
    };
    if fixed(&old.filter) != fixed(&new.filter) {
        v.push("[filter]");
    }
    if old.dns != new.dns {
        v.push("[dns]");
    }
    if old.clients.neighbor_table != new.clients.neighbor_table
        || old.clients.neighbor_refresh_secs != new.clients.neighbor_refresh_secs
    {
        v.push("[clients] neighbor_table / neighbor_refresh_secs");
    }
    if old.clients.mdns != new.clients.mdns || old.clients.mdns_port != new.clients.mdns_port {
        v.push("[clients] mdns / mdns_port");
    }
    // The API listener is started once (API-003, ADR-149).
    if old.api.enabled != new.api.enabled
        || old.api.listen != new.api.listen
        || old.api.tls != new.api.tls
        || old.api.http_redirect != new.api.http_redirect
    {
        v.push("[api] enabled / listen / tls / http_redirect");
    }
    v
}

/// REQ: OBS-003 — the query-log writer, fed by the aggregator thread. A failure to start
/// it is logged and DNS carries on without a query log (`spec/02` §8.5).
pub(crate) fn query_log(
    cfg: &Config,
    marker: Option<wrendns_store::qlog::device::Marker>,
) -> (
    Option<Box<dyn wrendns_telemetry::ring::Sink>>,
    Option<Arc<wrendns_store::qlog::Stats>>,
) {
    let q = &cfg.telemetry.qlog;
    if !q.enabled {
        return (None, None);
    }
    // REQ: CLU-007 — in ship mode the local log is only a buffer: bounded, and closed on a
    // timer so the shipper can deliver it (ADR-055).
    let ship = cfg.telemetry.mode == wrendns_config::TelemetryMode::Ship;
    let settings = wrendns_store::qlog::Settings {
        dir: std::path::Path::new(cfg.node.data_dir.as_str()).join("qlog"),
        // Cluster node IDs come with membership (T5.x); a standalone node is 0.
        node: 0,
        privacy: q.privacy_level,
        flush_interval: Duration::from_secs(u64::from(q.flush_interval_secs.max(1))),
        fsync: q.fsync,
        retention_days: q.retention_days,
        retention_bytes: if ship {
            q.retention_bytes
                .bytes()
                .min(cfg.telemetry.ship.buffer_bytes.bytes())
        } else {
            q.retention_bytes.bytes()
        },
        rotate_after: ship
            .then(|| Duration::from_secs(u64::from(cfg.telemetry.ship.interval_secs))),
        // REQ: OBS-902 (T26.7, ADR-1122 section 2) — the answer address, and (in ship mode) version 1
        // segments until the target reads version 2 (CLU-010).
        record_answers: q.record_answers,
        ship,
    };
    match wrendns_store::qlog::Builder::spawn(settings) {
        Ok(mut b) => {
            if let Some(m) = marker {
                b.set_marker(m);
            }
            let stats = b.stats();
            (Some(Box::new(b)), Some(stats))
        }
        Err(e) => {
            warn!("query log disabled: cannot start its writer: {e}");
            (None, None)
        }
    }
}

/// The query pipeline for `cfg` (settings derived from config).
fn build_pipeline(
    cfg: &Config,
    cache: Arc<Cache>,
    router: Arc<Router>,
    policy: Policy,
) -> Arc<Pipeline> {
    let settings = Settings {
        edns_payload: cfg.dns.edns_payload,
        stale_answer_timeout: Duration::from_millis(u64::from(
            cfg.cache.stale_answer_client_timeout_ms,
        )),
        // `ring_slots` events of ~128 bytes (ADR-026).
        ring_bytes: usize::try_from(cfg.telemetry.ring_slots).unwrap_or(4096) * 128,
        ..Settings::default()
    };
    let p = Pipeline::new(settings, cache, router, policy);
    // REQ: DNS-906 (T40.5) — the RFC 5011 state lives in the data directory.
    p.rollover
        .persist_to(std::path::Path::new(cfg.node.data_dir.as_str()));
    p.set_dnssec(cfg);
    // REQ: OBS-019 (T11.4)
    p.set_upstream_check(cfg);
    p.set_edns(cfg);
    p
}

/// REQ: OBS-005 — per-client query series are opt-in and capped (`[telemetry.metrics]`).
/// REQ: OBS-022 (T12.1, ADR-111) — the exclusions the aggregator applies from its next drain
/// (at start and on every reload, a replica's included).
pub(crate) fn exclusions(cfg: &Config) -> Option<wrendns_telemetry::exclude::Exclusions> {
    let x = &cfg.exclusions;
    if !x.active() {
        return None;
    }
    let names = x.names.iter().filter_map(|n| {
        let bare = n.trim().trim_start_matches("*.");
        wrendns_proto::NameBuf::from_presentation(bare)
            .ok()
            .map(|b| b.as_wire().to_vec())
    });
    let nets: Vec<(std::net::IpAddr, u8)> = x.clients.iter().map(|c| (c.addr, c.prefix)).collect();
    Some(wrendns_telemetry::exclude::Exclusions::new(names, &nets))
}

/// REQ: OBS-903 (T24.35, ADR-1014) — what stays out of the query log only, from
/// `[exclusions.log]`; applied by the aggregator from its next drain (at start and on every
/// reload). Device names become the configured clients' references (`client_ref`: index + 1);
/// a name no client has matches nothing. `own_lookups` adds loopback and this node's own addresses.
pub(crate) fn log_exclusions(cfg: &Config) -> Option<wrendns_telemetry::exclude::LogExclusions> {
    log_exclusions_with(cfg, &own_addresses(cfg))
}

pub(crate) fn log_exclusions_with(
    cfg: &Config,
    own: &[std::net::IpAddr],
) -> Option<wrendns_telemetry::exclude::LogExclusions> {
    use wrendns_config::MatchKind;
    let x = &cfg.exclusions;
    if !x.log_active() {
        return None;
    }
    let wire = |n: &str| {
        let bare = n.trim().trim_start_matches("*.");
        wrendns_proto::NameBuf::from_presentation(bare)
            .ok()
            .map(|b| b.as_wire().to_vec())
    };
    // REQ: OBS-903 (T58.3, ADR-1148 point 4) — `names` carry a match kind: `exact` the name,
    // `subdomains` (the default) the name and everything under it, `regex` a pattern.
    let kinded = |k: MatchKind| {
        x.log
            .names
            .iter()
            .filter(move |n| n.match_kind == k)
            .filter_map(|n| wire(&n.name))
    };
    let exact: Vec<Vec<u8>> = x
        .log
        .domains
        .iter()
        .filter(|d| !d.trim().starts_with("*."))
        .filter_map(|d| wire(d))
        .chain(kinded(MatchKind::Exact))
        .chain(kinded(MatchKind::Subdomains))
        .collect();
    let under: Vec<Vec<u8>> = x
        .log
        .domains
        .iter()
        .filter(|d| d.trim().starts_with("*."))
        .filter_map(|d| wire(d))
        .chain(kinded(MatchKind::Subdomains))
        .collect();
    let patterns = wrendns_config::NameSet::build(
        x.log
            .names
            .iter()
            .filter(|n| n.match_kind == MatchKind::Regex)
            .map(|n| n.name.as_str()),
    )
    .ok()
    .flatten();
    let mut nets: Vec<(std::net::IpAddr, u8)> = Vec::new();
    let mut refs: Vec<u32> = Vec::new();
    for c in &x.log.clients {
        if let Ok(cidr) = wrendns_config::Cidr::parse(c) {
            nets.push((cidr.addr, cidr.prefix));
        } else {
            let want = c.trim();
            refs.extend(
                cfg.client
                    .iter()
                    .enumerate()
                    .filter(|(_, k)| k.name.trim().eq_ignore_ascii_case(want))
                    .filter_map(|(i, _)| u32::try_from(i).ok().map(|i| i + 1)),
            );
        }
    }
    if x.log.own_lookups {
        nets.push((std::net::Ipv4Addr::new(127, 0, 0, 0).into(), 8));
        nets.push((std::net::Ipv6Addr::LOCALHOST.into(), 128));
        nets.extend(
            own.iter()
                .map(|ip| (*ip, if ip.is_ipv4() { 32 } else { 128 })),
        );
    }
    let out = wrendns_telemetry::exclude::LogExclusions::new(exact, under, &nets, refs);
    Some(match patterns {
        Some(set) => out.with_matcher(wrendns_telemetry::exclude::NameMatcher::new(move |w| {
            set.is_match_wire(w)
        })),
        None => out,
    })
}

/// This node's own addresses, as far as it can know them without asking the network: the
/// addresses its listeners are bound to (not wildcards), `WRENDNS_NODE_IPS` (the Helm chart sets
/// it), and the local address the kernel would use to reach the outside (a connected UDP socket
/// sends nothing).
fn own_addresses(cfg: &Config) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = cfg
        .listen
        .iter()
        .map(|l| l.addr.ip())
        .filter(|ip| !ip.is_unspecified())
        .collect();
    if let Ok(v) = std::env::var("WRENDNS_NODE_IPS") {
        out.extend(
            v.split([',', ' '])
                .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok()),
        );
    }
    for (bind, target) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        if let Ok(sock) = std::net::UdpSocket::bind(bind)
            && sock.connect(target).is_ok()
            && let Ok(a) = sock.local_addr()
            && !a.ip().is_unspecified()
        {
            out.push(a.ip());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// REQ: OBS-901 (T26.2, ADR-958) — the live map's sampler, from `[map]` (`None`: off, and the
/// aggregator thread keeps no window). The slow threshold follows `[slo] latency_ms` unless
/// `[map] warn_latency_ms` is set.
pub(crate) fn map_sampler(cfg: &Config) -> Option<wrendns_telemetry::map::Settings> {
    cfg.map.enabled.then(|| wrendns_telemetry::map::Settings {
        event_rate: cfg.map.event_rate,
        slow_us: cfg
            .map
            .warn_latency_ms
            .unwrap_or(cfg.slo.latency_ms)
            .saturating_mul(1000),
    })
}

/// REQ: OBS-903, DSC-919 — tells the readers of events the devices of `cfg` by their places. The next
/// step is [`Pipeline::reload`] with `cfg`: from then on events carry its number.
fn expect_devices(
    cfg: &Config,
    pipeline: &Pipeline,
    last_seen: &crate::device_last_seen::DeviceLastSeen,
) {
    let number = pipeline.next_number();
    set_client_metrics(cfg, pipeline, number);
    last_seen.expect(number, cfg);
}

/// `number` is that of the configuration `cfg` ([`wrendns_telemetry::numbered`]).
fn set_client_metrics(cfg: &Config, pipeline: &Pipeline, number: u16) {
    pipeline.telemetry.set_exclusions(exclusions(cfg));
    // REQ: OBS-903 — what stays out of the query log only.
    let devices = cfg.client.iter();
    let devices = devices.map(|c| c.name.trim().to_ascii_lowercase().into());
    pipeline
        .telemetry
        .set_log_exclusions(number, log_exclusions(cfg), devices.collect());
    // REQ: OBS-901 — the map's sampler follows `[map]`, at start and on every reload.
    pipeline.telemetry.set_map(map_sampler(cfg));
    let m = &cfg.telemetry.metrics;
    let mut agg = pipeline.telemetry.aggregates();
    agg.exported.client_cap = if m.per_client {
        usize::try_from(m.per_client_cap).unwrap_or(usize::MAX)
    } else {
        0
    };
    // REQ: OBS-016 (ADR-105) — the time buckets count answers slower than the latency
    // objective's threshold.
    agg.slo_latency_us = u64::from(cfg.slo.latency_ms) * 1000;
    agg.internal = internal_names(cfg);
}

/// REQ: OBS-037 (ADR-152) — the names the internal top list takes: reverse lookups of private
/// addresses, `cluster.local` when Kubernetes is on, and `[telemetry] internal_names`.
pub(crate) fn internal_names(cfg: &Config) -> wrendns_telemetry::internal::InternalNames {
    let cluster = cfg.kubernetes.enabled.then_some("cluster.local");
    let names = cfg
        .telemetry
        .internal_names
        .iter()
        .map(|n| n.trim().trim_start_matches("*."))
        .chain(cluster)
        .filter_map(|n| {
            wrendns_proto::NameBuf::from_presentation(n)
                .ok()
                .map(|b| b.as_wire().to_vec())
        });
    wrendns_telemetry::internal::InternalNames::new(names, true)
}

fn register_auth_hooks(
    cfg: &Config,
    sources: &Arc<http::Sources>,
    auth: &Arc<wrendns_api::auth::Auth>,
) {
    // REQ: CLU-003 — a restarted replica is one before the primary's next version arrives: until then
    // nothing may be changed here that the sync would undo. (`supervise` does the same at each change
    // of the role, once the API is up.)
    if let Some(c) = sources.cluster.as_deref()
        && !c.is_primary()
        && !c.is_ephemeral()
    {
        auth.set_identity_primary(crate::replication::identity_primary_at_start(cfg, auth));
    }
    crate::replication::sync_companion_tokens(sources.cluster.as_deref(), auth, cfg);
    crate::companion_blocks::clear_links(auth, cfg);
    // REQ: CLU-901 (T42.2) - before the API answers: a member must not say that a token is unknown.
    crate::device_links::attach(sources, auth);
    // REQ: CLU-003 (ADR-045 amended 2026-12-19) — a replica sends identity changes to the primary.
    if let Some(c) = &sources.cluster {
        auth.set_identity_forwarder(Some(Arc::new(
            crate::identity_forward::ClusterForwarder::new(Arc::clone(c)),
        )));
        auth.set_companion_asker(Some(Arc::new(crate::companion_tokens::ClusterAsker(
            Arc::clone(c),
        ))));
    }
    let _ = sources.auth.set(Arc::clone(auth));
    // Promoted since the look above, when nobody could tell this `Auth` yet.
    if sources
        .cluster
        .as_deref()
        .is_some_and(wrendns_cluster::net::Cluster::is_primary)
    {
        auth.set_identity_primary(None);
    }
    // REQ: OBS-906 (T55.1, ADR-1139 point 10) — bounded, non-blocking audit feed to event sinks.
    let mgr = Arc::clone(&sources.sinks);
    auth.state()
        .set_audit_hook(Arc::new(move |entry| mgr.on_audit(entry)));
}

/// Starts the metrics and API listeners; both stop when `stop` turns true. Returns the API TLS
/// certificate store when HTTPS is configured, so the cloud tunnel's relayed UI acceptor can reuse
/// it without re-reading disk.
async fn start_http(
    cfg: &Config,
    sources: &Arc<http::Sources>,
    stop: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<Option<crate::api_tls::ApiTlsSetup>> {
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|s| *s).await;
    };
    if cfg.telemetry.metrics.enabled {
        let addr = cfg.telemetry.metrics.listen;
        let app = http::router(Arc::clone(sources));
        let bound = http::serve(addr, app, stopped(stop.clone()))
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("metrics {addr}: {e}")))?;
        info!(addr = %bound, "serving /metrics, /healthz, /readyz, /livez");
    }
    // REQ: API-001 — the REST API (and its OpenAPI document) on its own listener.
    // REQ: API-003 — behind sign-in. Rule 5: if state.db can't be opened, the API stays off
    // and DNS keeps answering.
    if cfg.api.enabled {
        let (c, store) = (cfg.clone(), Arc::clone(&sources.secrets));
        let auth =
            match tokio::task::spawn_blocking(move || crate::auth_setup::open(&c, &store)).await {
                Ok(Ok(a)) => a,
                Ok(Err(e)) => {
                    error!("api disabled: cannot open the user database: {e}");
                    return Ok(None);
                }
                Err(e) => {
                    error!("api disabled: {e}");
                    return Ok(None);
                }
            };
        let _purge =
            crate::auth_setup::spawn_purge(Arc::clone(&auth), cfg.auth.audit_retention_days);
        let addr = cfg.api.listen;
        auth.agents()
            .set(cfg.agents.enabled, cfg.agents.rate_per_minute);
        auth.agents()
            .set_require_approval(cfg.agents.require_approval);
        register_auth_hooks(cfg, sources, &auth);
        // REQ: DSC-919 (second review of T42.1) - the devices' registry IDs were given before this
        // (`with_ids_at_start`, once the server held the data directory, a first start's
        // `state.db` made for them): the configuration served here already has them.
        // REQ: DSC-925 (T44.0) - when each device's name changed, from the configuration in force at
        // start (a restore's marker, a file edited while the node was down).
        {
            let (src, cfg) = (Arc::clone(sources), sources.config.load_full());
            let _ = tokio::task::spawn_blocking(move || {
                crate::client_names::reconcile_in(&src, &cfg);
            })
            .await;
        }
        // REQ: DSC-001 (T25.2) — the `[discovery]` section as the files set it, at start. The files'
        // own copy is audited, never `cfg`, which may already hold what the API stored.
        let file = sources.file_config.load_full();
        audit_discovery(sources, None, &file);
        audit_cmdb(sources, None, &file);
        // REQ: FLT-005 (ADR-067) — expired quick rules are removed and audit-logged.
        crate::api_backend::spawn_rule_sweep(Arc::clone(sources), Arc::clone(&auth), stop.clone());
        // REQ: API-007, DSC-901 (T35.1, ADR-1032) — names stored with HTML codes are decoded once, on the
        // primary (audited, replicated like any write); file entries are only reported.
        crate::names_repair::spawn(Arc::clone(sources), stop.clone());
        let app = http::api_router(Arc::clone(sources), Arc::clone(&auth));
        // REQ: API-902 (T27.13, ADR-956) — the guarded-changes engine: the API's routes reach it
        // through `Sources`, and the cluster channel's forwarded requests do too.
        start_guarded(sources, &auth, &app, cfg, stop.clone());
        // REQ: API-003 (ADR-149) — HTTPS on the listener itself. Without a certificate the API
        // stays off rather than serving sign-ins in the clear; DNS keeps answering.
        let tls = match &cfg.api.tls {
            None => None,
            Some(t) => match crate::api_tls::setup(cfg, t) {
                Ok(s) => Some(s),
                Err(e) => {
                    error!("api disabled: its TLS certificate ([api] tls): {e}");
                    return Ok(None);
                }
            },
        };
        // REQ: CLD-931 (ADR-1185 point 5) — and behind a DoH listener with `ui`, by its hosted names; only
        // where the admin has the UI on the network with HTTPS already.
        if tls.is_some() && !addr.ip().to_canonical().is_loopback() {
            crate::cloud::ui_at_home::shared().open(app.clone(), Some(Arc::clone(sources)));
        }
        let bound = match &tls {
            Some(t) => {
                crate::api_tls::serve_api(addr, app, t, Arc::clone(sources), stopped(stop.clone()))
                    .await
            }
            None => http::serve_api(addr, app, Arc::clone(sources), stopped(stop.clone())).await,
        }
        .map_err(|e| io::Error::new(e.kind(), format!("api {addr}: {e}")))?;
        let scheme = if tls.is_some() { "https" } else { "http" };
        info!(addr = %bound, scheme, "serving the API at /api/v1 (OpenAPI: /api/v1/openapi.json)");
        // REQ: API-003 (T24.44, ADR-1053) — the plain-HTTP redirect to the HTTPS address. A bind
        // failure (port 80 without CAP_NET_BIND_SERVICE, or taken) is logged and nothing else is
        // affected: DNS and the API are already serving.
        if let (Some(r), true) = (cfg.api.http_redirect, tls.is_some()) {
            let app = crate::http_redirect::router(sources, bound);
            match http::serve(r, app, stopped(stop.clone())).await {
                Ok(b) => {
                    info!(addr = %b, "redirecting plain HTTP to https ([api] http_redirect)");
                }
                Err(e) => {
                    warn!(
                        "[api] http_redirect {r}: {e} (port 80 needs CAP_NET_BIND_SERVICE); plain HTTP is not redirected"
                    );
                }
            }
        }
        return Ok(tls);
    }
    Ok(None)
}

/// REQ: API-902 (T27.13, ADR-956 §4) — builds the guarded engine and starts the probation watch: the
/// entries a start put on probation become active once the node is healthy (the API listener is
/// bound, its own DNS answers and, for the secrets key, the store is unlocked) within
/// `max(confirm_window_secs, 180)` seconds. DNS never waits for it (CLU-004).
fn start_guarded(
    sources: &Arc<http::Sources>,
    auth: &Arc<wrendns_api::auth::Auth>,
    app: &axum::Router,
    cfg: &Config,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let node = crate::guarded::node_label(cfg);
    crate::guarded::set_this_node(&node);
    let host = crate::guarded::prod::ProdHost::new(Arc::clone(sources), app.clone(), auth);
    let engine = crate::guarded::Engine::new(
        node.clone(),
        Arc::clone(auth.state()),
        host.clone(),
        crate::guarded::appliers::rows(),
        crate::guarded::restart::detect_process(),
    );
    host.set_engine(&engine);
    if sources.guarded.set(engine).is_err() {
        return;
    }
    // REQ: API-902 (ADR-957 step 10) — a removal queued by an offline clear on this replica.
    crate::guarded::prod::spawn_removals(
        Arc::clone(&host),
        Arc::clone(auth.state()),
        node.clone(),
        stop.clone(),
    );
    crate::guarded::probation::spawn_watch(
        Arc::clone(sources),
        Arc::clone(auth.state()),
        node,
        PathBuf::from(cfg.node.data_dir.as_str()),
        cfg.clone(),
        crate::guarded::probation::healthy_deadline_secs(cfg),
        stop,
    );
}

/// Runs until SIGTERM/SIGINT. SIGHUP reloads config from `files`.
// The startup sequence and the main loop read best in one place.
#[allow(clippy::too_many_lines)]
pub(crate) async fn serve(files: Vec<PathBuf>, mut cfg: Config) -> io::Result<()> {
    // REQ: DSC-908 (T36.10a, ADR-1104 point 5) - a primary that starts with locations holds them
    // out of what it serves and publishes until the members have been heard and all know them.
    let primary = crate::replication::is_clustered_primary(&cfg);
    let before_hold = cfg.clone();
    // REQ: CLD-904 (T36.10b) - the same hold covers the DNS providers (the set of gated tables the
    // configuration uses and the last published version did not already carry).
    let already = crate::replication::published_features(&cfg);
    if crate::upgrade_gate::HOLD.at_start_for(&mut cfg, primary, &already) {
        warn!(
            "locations and DNS providers: held until every cluster member is heard from and knows them; DNS is served without them"
        );
    }
    let unheld_at_start = crate::upgrade_gate::HOLD.active().then_some(before_hold);
    // REQ: OPS-007 — before any listener binds: a SIGTERM that comes once the node answers is
    // held until the loop below and drained, instead of ending the process at once.
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    // spec/04 §7: tag outbound queries so a forwarding loop back to us is detectable.
    wrendns_upstream::set_node_tag(rand::random());
    let workers = workers(&cfg);
    let (router, policy) = build_dynamic(&cfg, None).map_err(|errs| {
        for e in &errs {
            error!("{e}");
        }
        io::Error::other("invalid configuration")
    })?;
    let mut health = spawn_health_checks(&router);
    let neighbor_refresh = cfg
        .clients
        .neighbor_table
        .then_some(Duration::from_secs(u64::from(
            cfg.clients.neighbor_refresh_secs,
        )));
    let cache = Arc::new(Cache::new(cache_policy(&cfg.cache, workers)));
    let pipeline = build_pipeline(&cfg, Arc::clone(&cache), router, policy);
    // REQ: OBS-007 (T7.18) — dnstap (read at startup).
    if let Some(tap) = crate::dnstap::start(&cfg) {
        let _ = pipeline.dnstap.set(tap);
    }
    // REQ: DNS-009 — start warm: reload the cache dumped at the last shutdown.
    let warm = cfg
        .cache
        .persist
        .then(|| load_cache(&cfg, &cache, &pipeline));
    // REQ: OBS-002 — one aggregator thread drains the event rings (`spec/06` §2). It never
    // touches the query path: a stalled aggregator only means dropped (counted) events.
    // REQ: API-908 (T42.5) - what a linked computer's read needs; T42.6: whose a blocked row is.
    let link_seen = Arc::new(crate::link_seen::LinkSeen::new(&cfg));
    let marker = crate::device_blocks::marker(Arc::clone(&link_seen), Arc::clone(&pipeline));
    let (qlog, qlog_stats) = query_log(&cfg, Some(marker));
    set_client_metrics(&cfg, &pipeline, pipeline.current().number);
    // REQ: OBS-008 — the live tail is fed by the same aggregator pass as the query log.
    let tail = crate::tail::Tail::new(cfg.telemetry.qlog.privacy_level);
    // REQ: OBS-013 — the anomaly engine rides the same aggregator pass (off the query path).
    let anomalies = crate::anomaly::Anomalies::start(&cfg);
    // REQ: OBS-003 (review 04-05) — level 1's names are hashed with this node's (or, once a
    // primary's version arrives, the cluster's) key.
    crate::privacy::init(std::path::Path::new(cfg.node.data_dir.as_str()));
    // REQ: OBS-033 — change markers: this start, and a new build.
    let annotations = crate::annotations::init(
        std::path::Path::new(cfg.node.data_dir.as_str()),
        crate::annotations::now_ms(),
    );
    annotations.started(
        crate::build_info::VERSION,
        crate::build_info::COMMIT,
        crate::datadir::unclean_start(),
        crate::annotations::now_ms(),
    );
    // REQ: OBS-009 (review 04-04) — the in-memory analytics follow the privacy level.
    pipeline
        .telemetry
        .set_privacy(cfg.telemetry.qlog.privacy_level);
    let anomaly_sink = anomalies
        .as_ref()
        .map(|a| Box::new(a.sink()) as Box<dyn wrendns_telemetry::ring::Sink>);
    // REQ: OPS-014 (ADR-903 §2–3) — the secrets store: nothing is read yet (the first use, or
    // the blocking load below, opens it). DNS never waits for it.
    let secrets = Arc::new(crate::secrets::SecretStore::new(&cfg));
    // REQ: OBS-010 (T7.13) — event sinks (file, syslog, webhook) on the same pass.
    let (events, sink_manager) = crate::sinks::start(
        &cfg,
        &pipeline,
        &tokio::runtime::Handle::current(),
        Some(&secrets),
    );
    // REQ: OBS-018 (T11.5) — shadow lists and over-blocking suspects, on the same pass.
    let shadow = Arc::new(crate::shadow::Shadow::new(
        cfg.telemetry.qlog.privacy_level,
        pipeline.telemetry.ts_us(std::time::Instant::now()),
    ));
    let shadow_sink = Box::new(crate::shadow::ShadowSink::new(
        Arc::clone(&shadow),
        Arc::clone(&pipeline),
    )) as Box<dyn wrendns_telemetry::ring::Sink>;
    // REQ: OBS-017 (T11.6) — latency exemplars and queries to trace, on the same pass.
    let traces = Arc::new(crate::traces::Traces::default());
    let trace_sink = Box::new(crate::traces::TraceSink::new(
        Arc::clone(&traces),
        Arc::clone(&pipeline.telemetry),
        &cfg,
    )) as Box<dyn wrendns_telemetry::ring::Sink>;
    // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — per-device/matcher last seen off the query path.
    let device_last_seen = Arc::new(crate::device_last_seen::DeviceLastSeen::new(&cfg));
    let last_seen_sink = Box::new(crate::device_last_seen::DeviceSeenSink::new(
        Arc::clone(&device_last_seen),
        Arc::clone(&pipeline),
    )) as Box<dyn wrendns_telemetry::ring::Sink>;
    let link_seen_sink = Box::new(crate::link_seen::LinkSeenSink {
        store: Arc::clone(&link_seen),
        pipeline: Arc::clone(&pipeline),
    }) as Box<dyn wrendns_telemetry::ring::Sink>;
    let extra: Vec<Box<dyn wrendns_telemetry::ring::Sink>> = anomaly_sink
        .into_iter()
        .chain([
            events,
            shadow_sink,
            trace_sink,
            last_seen_sink,
            link_seen_sink,
        ])
        .collect();
    let extra =
        Some(Box::new(crate::tail::Fanout(extra)) as Box<dyn wrendns_telemetry::ring::Sink>);
    let sink = crate::tail::combine(
        qlog,
        tail.as_deref().map(|t| (t, &pipeline.telemetry)),
        extra,
    );
    // REQ: FLT-017 (ADR-150) — with Kubernetes on, the analytics wait briefly for pod addresses
    // from the first query, before the first table arrives, and the workloads' counts carry on.
    if crate::kubernetes::wanted(&cfg) {
        pipeline
            .telemetry
            .set_workload_keys(Some(wrendns_telemetry::workload::Keys::new()));
        crate::kubernetes::restore_counts(cfg.node.data_dir.as_str(), &pipeline.telemetry);
    }
    let _aggregator = pipeline
        .telemetry
        .spawn_aggregator(Duration::from_millis(25), sink)?;
    // REQ: OBS-004 (T6.16) — the current and previous hour's top lists come back after a
    // restart, from the query log (in the background; DNS doesn't wait).
    crate::replay::spawn(&cfg, &pipeline);
    let mut listeners = Listeners {
        udp: Vec::new(),
        streams: Vec::new(),
        workers,
        handler: Arc::new(Handler(Arc::clone(&pipeline))),
        rt: tokio::runtime::Handle::current(),
        bound_facts: std::collections::HashMap::new(),
        gate_failed: false,
        staged: None,
        window_cancelled: false,
        #[cfg(test)]
        after_close: None,
    };
    // REQ: CLD-926 — before the listeners, so that none of them starts without it.
    crate::cloud::hosted_cert::load_at_start(std::path::Path::new(cfg.node.data_dir.as_str()));
    crate::acme::store::load_at_start(&cfg);
    listeners.apply(&cfg.listen).await?;

    // REQ: OBS-004, `spec/06` §3 — rollups on disk, fed once a minute off the query path.
    let (rollups, _rollup_writer) = crate::rollups::start(&cfg, &pipeline);

    // REQ: OBS-005, OPS-006 — metrics and health probes. An ephemeral resolver pod is ready
    // only once it has the cluster's configuration too, so it never serves unfiltered (CLU-009).
    let readiness = Arc::new(crate::readiness::Readiness::new(cfg.cluster.ephemeral));
    let stats = listeners.stats();
    let (reload_tx, mut reload_rx) =
        tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<bool>>(8);
    // REQ: API-902 (T27.14a) — the guarded engine's way to the listeners.
    let (listener_tx, mut listener_rx) = tokio::sync::mpsc::channel::<ListenerCmd>(8);
    let (stop_http, http_stopped) = tokio::sync::watch::channel(false);
    // REQ: CLU-009 — create or join the cluster on first start (the Helm chart's controller
    // and resolver pods). A resolver pod that can't join exits, so Kubernetes retries it.
    if let Err(e) = crate::cluster::bootstrap(&cfg, Duration::from_secs(120)).await {
        if cfg.cluster.ephemeral {
            return Err(io::Error::other(format!("cluster: {e}")));
        }
        warn!("cluster: {e}; running standalone");
    }
    // REQ: CLU-001, CLU-004 — the cluster channel runs beside DNS and never gates it.
    let cluster = crate::cluster::start(&cfg, &http_stopped);
    // REQ: OBS-006 (T41.3, issue #155) — `sinks::start` ran before `cluster::start`; attach
    // `wrendns.cluster.name` to `otlp_logs` sinks now without restarting them.
    if let Some(c) = cluster.as_deref() {
        sink_manager.set_otlp_resource(&cfg, Some(c.identity.meta.cluster_name.as_str()));
    }
    // REQ: OPS-010 — a maintenance window from before a restart takes effect before the node
    // first reports ready: the operator or the clock, not a reboot, says when it's back.
    let maintenance = Arc::new(crate::maintenance::Maintenance::open(
        std::path::Path::new(cfg.node.data_dir.as_str()),
        Arc::clone(&readiness),
        cluster.clone(),
        crate::maintenance::now_ms(),
    ));
    // REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — what this node runs with, for a change
    // to its per-node sections that waits for a restart.
    crate::node_settings::remember_start(&cfg);
    let sources = Arc::new(http::Sources {
        metrics: Arc::clone(&pipeline.metrics),
        cache: Arc::clone(&cache),
        pipeline: Arc::clone(&pipeline),
        udp: ArcSwap::from_pointee(stats.udp),
        tcp: ArcSwap::from_pointee(stats.tcp),
        doh: ArcSwap::from_pointee(stats.doh),
        doq: ArcSwap::from_pointee(stats.doq),
        readiness: Arc::clone(&readiness),
        maintenance,
        drills: Arc::default(),
        identify: Arc::new(crate::identify::Identifier::open(std::path::Path::new(
            cfg.node.data_dir.as_str(),
        ))),
        rollout: Arc::default(),
        started: std::time::Instant::now(),
        allowed: ArcSwap::from_pointee(cfg.access.allowed_networks.clone()),
        dnstap_started: ArcSwapOption::from_pointee(crate::settings_kinds::section_json(
            wrendns_api::ManagedKind::TelemetryDnstap,
            &cfg,
        )),
        lists: ArcSwapOption::empty(),
        qlog: qlog_stats,
        config: ArcSwap::from_pointee(cfg.clone()),
        unheld: ArcSwapOption::new(unheld_at_start.map(Arc::new)),
        file_config: ArcSwap::from_pointee(load_files(&files).unwrap_or_else(|| {
            // The origin labels (file / API) are only as good as this; say so loudly.
            warn!(
                "config: files alone failed to load; entry origins will read as file until they do"
            );
            cfg.clone()
        })),
        config_files: files.clone(),
        update: Arc::new(std::sync::Mutex::new(crate::updates::initial(
            cfg.updates.check,
        ))),
        #[cfg(unix)]
        update_limits: crate::update_node::order::Limits::default(),
        rollups: rollups.clone(),
        tail,
        anomalies: anomalies.clone(),
        cache_history: {
            // REQ: OBS-003 (T6.15) — the cache's last hour, off the DNS path.
            let h = Arc::new(crate::cache_history::CacheHistory::new(warm));
            h.spawn(Arc::clone(&cache), http_stopped.clone());
            h
        },
        host: {
            // REQ: CLU-008 (T6.11) — host resources, off the DNS path.
            let h = Arc::new(crate::host::HostMonitor::default());
            h.spawn(std::path::PathBuf::from(cfg.node.data_dir.as_str()));
            h
        },
        auth: std::sync::OnceLock::new(),
        identities_applied: std::sync::Mutex::default(),
        alerts: std::sync::Mutex::default(),
        companion_alerts: Arc::default(),
        masking: crate::masking::Detector::default(),
        cluster,
        ship: Arc::default(),
        git_poke: Arc::default(),
        routers: Arc::default(),
        routers_changed: Arc::default(),
        oidc_changed: Arc::default(),
        telemetry_changed: Arc::default(),
        otlp_changed: Arc::default(),
        sinks: sink_manager,
        oidc_fetch: crate::auth_setup::FetchSlot::default(),
        reload: reload_tx,
        listeners: ListenerHandle::new(listener_tx),
        name_grants: crate::name_grants::desk::Desk::default(),
        name_door: crate::name_grants::cluster::Door::default(),
        discovery_askers: crate::name_grants::beacon::Askers::default(),
        config_writes: tokio::sync::Mutex::new(()),
        probes: Arc::default(),
        network_dns: Arc::default(),
        device_last_seen,
        link_seen,
        shadow,
        traces,
        secrets,
        discovery: Arc::default(),
        cmdb: Arc::default(),
        guarded: crate::guarded::Slot::new(),
        geoip: Arc::new(crate::geoip::GeoIp::new(
            crate::geoip::Options::from_env(),
            crate::geoip::GeoIp::jitter_of(&crate::http::node_name(&cfg)),
        )),
        cloud: Arc::default(),
        platform: Arc::default(),
        companions: Arc::default(),
        assistant_books: std::sync::OnceLock::new(),
        assistant_engine: std::sync::OnceLock::new(),
    });
    // REQ: OBS-902, OPS-014 (T26.11) - licensed GeoIP providers read keys from the secret store.
    sources.geoip.set_secrets(Arc::clone(&sources.secrets));
    // REQ: DSC-001 (T25.2, ADR-907) — the network inventory starts here only if `[discovery]` is
    // on and this node is the designated one (ephemeral pods and witnesses never are).
    // REQ: DSC-902 (T31.2) — the inventory pushes what it reads to the CMDB sink, when one runs.
    sources.discovery.set_cmdb_sink(sources.cmdb.sink());
    sources
        .discovery
        .set_dhcp_leases(Arc::clone(&pipeline.dhcp_leases));
    reconcile_discovery(&sources, &pipeline, &cfg);
    // REQ: DSC-901 (T31.2, ADR-1005 section 1) — the CMDB starts here only if `[cmdb]` is on and this
    // node is the one `[discovery]` designates (even when discovery itself is off).
    reconcile_cmdb(&sources, &pipeline, &cfg);
    // REQ: OPS-008, OPS-905 (T51.3 stage 2, ADR-1132) — the DHCP thread starts here only when
    // `[dhcp] enabled` is true and this node is eligible.
    reconcile_dhcp(&sources, &pipeline, &cfg);
    // REQ: API-906 (T31.20; ADR-1121) — start the `wrendns-companion` thread only while at least
    // one companion is enabled.
    sources
        .companions
        .reconfigure(&cfg, crate::companions::member_ips_of(&sources));
    // REQ: API-902 (T27.14g0, ADR-1113) - announce the API URL to the cluster (the Hello and every
    // heartbeat carry it); `reload` refreshes it when the API address or scheme changes.
    if let Some(c) = sources.cluster.as_deref() {
        c.set_api_url(&crate::api_url::announced(&cfg, &c.identity.meta.advertise));
    }
    // REQ: DSC-901, DSC-906 (T31.2) - with no node named, the designated node is the cluster's
    // primary: when that changes (a failover), the CMDB and the inventory move with it, not only at
    // the next configuration reload.
    if sources.cluster.is_some() && !cfg.cluster.ephemeral {
        let (s, p, mut stop) = (
            Arc::clone(&sources),
            Arc::clone(&pipeline),
            http_stopped.clone(),
        );
        tokio::spawn(async move {
            let designated = |s: &http::Sources| {
                let cfg = s.config.load_full();
                let own = crate::discovery::runtime::own_of(s.cluster.as_deref(), &cfg);
                crate::discovery::gate::designated(&cfg.discovery, own.me())
            };
            let mut last = designated(&s);
            loop {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(10)) => {}
                    _ = stop.wait_for(|v| *v) => return,
                }
                let now = designated(&s);
                if now != last {
                    last = now;
                    let cfg = s.config.load_full();
                    reconcile_discovery(&s, &p, &cfg);
                    reconcile_cmdb(&s, &p, &cfg);
                    reconcile_dhcp(&s, &p, &cfg);
                }
            }
        });
    }
    // REQ: OPS-014, API-014 (ADR-903 §3) — the store and the node key, at start on full members
    // (the key made on the first one, while the table is empty), so a missing or unreadable key
    // shows in the log at once; then every 30 s it retries a locked store, and a locked replica
    // whose rows are all the cluster's heals. Resolver pods hold no secrets and need none.
    // Nothing here waits on it (blocking tasks): DNS doesn't depend on the store.
    if !cfg.cluster.ephemeral {
        crate::secrets::store::spawn_upkeep(
            Arc::clone(&sources),
            cfg.clone(),
            http_stopped.clone(),
        );
        // REQ: CLU-015 (ADR-903 §6) — the secrets replication task: publishes this node's head,
        // pulls from the primary, refills a locked primary, purges after a removal.
        crate::secrets::sync::spawn(Arc::clone(&sources), http_stopped.clone());
        // REQ: CLD-902 (T36.5, ADR-1120 point 5) — replicates `cloud_binding` from the primary to
        // full members outside the configuration manifest (push on connect/change, fetch on lag).
        crate::cloud::sync::spawn(Arc::clone(&sources), http_stopped.clone());
        // REQ: CLU-901 (T42.2, ADR-1123 point 5) - the device links' own path between the nodes.
        crate::device_links::spawn(Arc::clone(&sources), http_stopped.clone());
        // REQ: DSC-906 (T31.2, ADR-1021) — the CMDB's authored data on the standby nodes.
        crate::cmdb::replication::spawn(Arc::clone(&sources), http_stopped.clone());
    }
    crate::cluster::spawn_rotation(&sources, http_stopped.clone());
    http::serve_peers(&sources);
    // REQ: OBS-025 — device identification, on a thread of its own.
    sources.identify.spawn(Arc::clone(&sources));
    // REQ: OPS-010 — the maintenance window ends by itself.
    crate::maintenance::spawn_expiry(Arc::clone(&sources), http_stopped.clone());
    // REQ: OBS-020 (T11.3) — synthetic probes of every listener, off the DNS path.
    crate::probes::spawn(Arc::clone(&sources), http_stopped.clone());
    // REQ: OBS-020 (T47.1, ADR-1161) — opt-in active DNS checks of the network's DNS servers.
    crate::network_dns::spawn(Arc::clone(&sources), http_stopped.clone());
    // REQ: DSC-915 (T36.10e, ADR-1083) - dynamic DNS, off the DNS path; idle without an entry.
    crate::dynamic_dns::spawn(Arc::clone(&sources), http_stopped.clone());
    // REQ: API-917 (ADR-1237) - silent companions, lost addresses and grants that end; off the DNS path.
    tokio::spawn(crate::name_grants::upkeep::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-903 (T36.10d, ADR-1232) - certificates, on a thread of their own; idle without an entry.
    crate::acme::spawn(Arc::clone(&sources), http_stopped.clone());
    // REQ: OBS-902 (T26.4, ADR-959) - the GeoIP database: fetched only after an admin's opt-in,
    // in the background, on nodes that serve the console (a resolver pod never fetches).
    if cfg.node.role != wrendns_config::Role::Resolver {
        tokio::spawn(Arc::clone(&sources.geoip).run(Arc::clone(&sources), http_stopped.clone()));
    }
    // REQ: OPS-012 (ADR-163) — the watchdog: a thread outside the runtime that restarts a node
    // that stops answering, after a dump of why.
    crate::watchdog::spawn(
        &cfg,
        tokio::runtime::Handle::current(),
        http_stopped.clone(),
    );
    #[cfg(feature = "wedge-test")]
    crate::watchdog::wedge_for_test(&tokio::runtime::Handle::current());
    // REQ: OBS-033 — breaker markers and the daily compaction, off the DNS path.
    crate::annotations::spawn(Arc::clone(&sources), annotations, http_stopped.clone());
    // REQ: CLU-003 — the Git config source polls on the primary (ADR-049).
    if let Some(c) = &sources.cluster
        && cfg.cluster.git.is_some()
    {
        tokio::spawn(crate::gitsource::run(
            Arc::clone(c),
            Arc::clone(&sources),
            Arc::clone(&sources.git_poke),
            http_stopped.clone(),
        ));
    }
    // REQ: CLU-007 — ship mode delivers the query log to another node (ADR-055).
    if let Some(c) = &sources.cluster
        && cfg.telemetry.mode == wrendns_config::TelemetryMode::Ship
        && cfg.telemetry.qlog.enabled
    {
        tokio::spawn(crate::ship::run(
            Arc::clone(c),
            std::path::Path::new(cfg.node.data_dir.as_str()).join("qlog"),
            cfg.telemetry.ship.to.as_ref().map(ToString::to_string),
            Arc::clone(&sources.ship),
            sources.qlog.clone(),
            http_stopped.clone(),
        ));
    }
    // REQ: CLU-007 (T9.3) — ship mode also sends per-minute counts (dashboard history).
    if let (Some(c), Some(db)) = (&sources.cluster, &sources.rollups)
        && cfg.telemetry.mode == wrendns_config::TelemetryMode::Ship
    {
        tokio::spawn(crate::ship::run_rollups(
            Arc::clone(c),
            Arc::clone(db),
            cfg.telemetry.ship.to.as_ref().map(ToString::to_string),
            // As often as query-log parts, at most once a minute (minutes complete then).
            std::time::Duration::from_secs(
                u64::from(cfg.telemetry.ship.interval_secs).clamp(5, 60),
            ),
            http_stopped.clone(),
        ));
    }
    // REQ: DNS-906 (T40.5) — follow the root's key changes (RFC 5011).
    tokio::spawn(rollover_task(
        Arc::clone(&sources.pipeline),
        http_stopped.clone(),
    ));
    // REQ: DNS-909 (T40.8) — the local copy of the root zone.
    tokio::spawn(root_copy_task(
        Arc::clone(&sources.pipeline),
        http_stopped.clone(),
    ));
    // REQ: DNS-908 (T40.7)
    tokio::spawn(crate::cookie_secret::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: FLT-010 (T7.10) — schedules: which are on, every 15 s.
    tokio::spawn(schedule_ticker(Arc::clone(&sources), http_stopped.clone()));
    // REQ: OBS-010 (T7.12)
    tokio::spawn(crate::alerts::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — merge member last-seen snapshots on the primary.
    tokio::spawn(crate::device_last_seen::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-903 (T36.7) — the devices that use the names of the DNS site.
    tokio::spawn(crate::cloud::hosted_use::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-931 (T36.7) — whether the other members serve the web UI at home.
    tokio::spawn(crate::cloud::ui_at_home::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-929 (T36.7) — the certificates that the members of this home asked for.
    tokio::spawn(crate::cloud::own_certs::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-929 (T36.7) — the watch over the certificates for this home's cloud names; it asks nobody
    // before an admin entered an API key.
    tokio::spawn(crate::cloud::ct_watch::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: API-016 (T23.11) — event sinks follow the configuration without a restart.
    tokio::spawn(crate::sinks::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: OBS-006 (T7.17)
    tokio::spawn(crate::otlp::run(Arc::clone(&sources), http_stopped.clone()));
    // REQ: OBS-017 (T11.6) — sampled and slow queries as OTLP traces.
    tokio::spawn(crate::traces::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: API-016 (T23.10, ADR-903 §7) — OIDC providers apply without a restart; one pass at
    // start-up reads what changed since the service was built.
    crate::auth_setup::run(Arc::clone(&sources), http_stopped.clone());
    sources.oidc_changed.notify_one();
    // REQ: OBS-902 (T26.4) - a changed `[map.geoip]` is looked at now (a fetch starts, or stops).
    sources.geoip.poke();
    // REQ: T8.2 — device names from the routers' DHCP; API-016 (T23.7) — the live list: a router
    // the API or UI changes is read again without a restart.
    tokio::spawn(crate::routers::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: DNS-023 (T22.1) — device names answered in DNS (`[local] device_domain`), rebuilt
    // off the query path; follows reloads.
    tokio::spawn(crate::device_dns::run(
        Arc::clone(&pipeline),
        cfg.clients.mdns,
        http_stopped.clone(),
    ));
    // REQ: API-919 — the names by which companions find WrenDNS, off the query path.
    tokio::spawn(crate::name_grants::beacon::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLD-927 (ADR-1180 point 8) — the names of the node's DNS site at home, off the query path.
    let names_src = Arc::clone(&sources);
    tokio::spawn(crate::cloud::hosted_names::run(
        Arc::clone(&pipeline),
        move || names_src.config.load_full(),
        http_stopped.clone(),
    ));
    // REQ: DSC-908 (ADR-1104 point 5) - the start-up hold ends without a restart once the gate passes.
    if crate::upgrade_gate::HOLD.active() {
        crate::upgrade_gate::ensure_release_loop(&sources, &http_stopped);
    }
    // REQ: T8.3 — device names from mDNS announcements (read at startup).
    if cfg.clients.mdns {
        tokio::spawn(crate::mdns::run(
            cfg.clients.mdns_port,
            Arc::clone(&pipeline.mdns_names),
            http_stopped.clone(),
        ));
    }
    // REQ: CLU-002 (ADR-125) — the device names the other nodes know, so every node names a
    // client the same way.
    tokio::spawn(crate::devices::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: FLT-017 — Kubernetes workloads: the watcher (on its own thread) or the table from
    // the cluster; never on the DNS path.
    tokio::spawn(crate::kubernetes::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLU-014 — failover drills: expiry, windows, reports, the seen table's file.
    crate::drill::spawn(Arc::clone(&sources), http_stopped.clone());
    // REQ: CLU-011 (T8.1) — warm the cache from the cluster's hot names.
    tokio::spawn(crate::warm::run(Arc::clone(&sources), http_stopped.clone()));
    // REQ: OPS-004 (ADR-046) — a periodic check of the signed release index (off: nothing leaves);
    // the interval is read from the current configuration, so a reload applies it (ADR-1125 point 31).
    let interval_src = Arc::clone(&sources);
    tokio::spawn(crate::updates::run(
        Arc::clone(&sources.update),
        cfg.updates.check,
        cfg.updates.index_url.as_ref().map(ToString::to_string),
        move || {
            Duration::from_secs(u64::from(
                interval_src
                    .config
                    .load()
                    .updates
                    .effective_check_interval_secs(crate::build_info::CHANNEL),
            ))
        },
        http_stopped.clone(),
    ));
    let api_tls = start_http(&cfg, &sources, &http_stopped).await?;
    // REQ: CLD-901, CLD-902 (T36.4, T36.5) — start the outbound WrenDNS Cloud tunnel lazily
    // ONLY when linked (zero tasks/sockets/metrics when unlinked; off the DNS hot path, CLU-004).
    sources
        .cloud
        .start_if_linked(&sources, &cfg, api_tls, http_stopped.clone());
    // REQ: CLD-912, API-906, UPS-009, CLU-004 (T36.18, ADR-1062, ADR-1121 point 17) — attach
    // `state.db` to the platform service to reload verified manifest/timestamp/entitlements and
    // run the hourly HTTPS refresh loop completely off the DNS hot path.
    if let Some(auth) = sources.auth.get() {
        let platform = Arc::clone(&sources.platform);
        let db_state = Arc::clone(auth.state());
        let now = crate::cloud::platform::unix_now();
        if let Err(why) = tokio::task::spawn_blocking(move || platform.attach_store(db_state, now))
            .await
            .unwrap_or_else(|e| Err(e.to_string()))
        {
            warn!("platform: failed to load persisted state: {why}");
        }
        // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — load persisted device last-seen state.
        if sources.cluster.as_ref().is_none_or(|c| c.is_primary()) {
            let src = Arc::clone(&sources);
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(a) = src.auth.get() {
                    src.device_last_seen.load_from_state(a.state());
                }
            })
            .await;
        }
    }
    Arc::clone(&sources.platform).spawn_hourly_refresh(Arc::clone(&sources), http_stopped.clone());
    let neighbors =
        neighbor_refresh.map(|every| spawn_neighbor_refresh(Arc::clone(&pipeline), every));
    // Every listener is bound: ready for traffic (OPS-006), unless in maintenance (OPS-010).
    // An ephemeral resolver pod waits for the cluster's configuration too, so it never serves
    // unfiltered (CLU-009).
    readiness.set_bound();
    // REQ: OPS-901 (ADR-1014) — from here `/readyz` also asks the UDP listener.
    readiness.enable_dns_check();
    // REQ: OPS-903, CLU-902 (T43.4) — the node's update helper: its status in heartbeats and the
    // API, `ready` once this node serves, nothing on a container or Helm install.
    #[cfg(unix)]
    tokio::spawn(crate::update_node::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: CLU-902 (T43.5) — the update rollout: the primary (or a single node) drives it and
    // carries its record; every other member keeps the primary's record. REQ: API-910 (T43.6) —
    // the primary checks an administrator's proof itself (`update_proof::verify`).
    #[cfg(unix)]
    crate::update_rollout::set_verifier(crate::update_proof::verify);
    #[cfg(unix)]
    tokio::spawn(crate::update_rollout::run(
        Arc::clone(&sources),
        http_stopped.clone(),
    ));
    // REQ: NFR-001 (T10.2) — once start-up has settled, the code that ran only for it (config
    // loading, the API router and OpenAPI document) stops counting as resident.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(15)).await;
        trim_code_pages("start-up");
    });
    if let Some(c) = &sources.cluster
        && cfg.cluster.ephemeral
    {
        let (c, readiness) = (Arc::clone(c), Arc::clone(&readiness));
        tokio::spawn(async move {
            while c.sync_status().applied_ms == 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            info!("cluster configuration applied: ready");
            readiness.set_synced();
        });
    }

    // REQ: FLT-004 — lists download in the background once DNS is up (rule 5: DNS never
    // waits for, or depends on, a list).
    // A synced replica gets them compiled from the primary instead (CLU-003).
    // REQ: UPS-009 (T26.8) - the node's own fetches find their servers past its own block lists.
    crate::node_resolver::configure(&cfg, &pipeline);
    let mut lists = if crate::replication::follows_primary(&cfg) {
        None
    } else {
        Lists::start(&cfg, &pipeline)
    };
    sources
        .lists
        .store(lists.as_ref().map(|l| Arc::clone(&l.shared)));
    if let Some(c) = &sources.cluster {
        crate::replication::start(
            c,
            files.clone(),
            &sources,
            sources.reload.clone(),
            &http_stopped,
        );
    }

    let mut current = cfg;
    loop {
        tokio::select! {
            _ = term.recv() => { info!(signal = "SIGTERM", "shutting down"); break; }
            _ = tokio::signal::ctrl_c() => { info!(signal = "SIGINT", "shutting down"); break; }
            // REQ: API-902 (ADR-956 §4a) — an admin's "Restart now": the same drain as a SIGTERM,
            // then exit 75 (main).
            () = crate::guarded::restart::wait_requested() => { info!("restart requested: draining"); break; }
            _ = hup.recv() => { reload(&files, &mut current, &mut listeners, &mut health, &pipeline, &sources, &mut lists, false).await; }
            // ADR-040 — a change made through the API: re-read files + state.db and apply.
            Some(done) = reload_rx.recv() => {
                let ok = reload(&files, &mut current, &mut listeners, &mut health, &pipeline, &sources, &mut lists, true).await;
                let _ = done.send(ok);
            }
            Some(cmd) = listener_rx.recv() => { listeners.window_cmd(cmd).await; }
            _ = usr1.recv() => {
                // REQ: FLT-004 — refresh every list now (like `pihole -g`); the compiler
                // runs if anything changed.
                if let Some(l) = &lists {
                    info!(signal = "SIGUSR1", "refreshing lists");
                    l.shared.fetcher.request_refresh();
                }
            }
        }
    }

    // REQ: OPS-007 — not ready first (load balancers stop sending), stop taking new TCP
    // connections, let in-flight upstream lookups finish (bounded), then stop UDP workers.
    readiness.set_stopping();
    // REQ: OBS-025 — keep the device identities across the restart.
    sources.identify.save();
    // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — flush pending device last-seen timestamps.
    {
        let src = Arc::clone(&sources);
        let _ = tokio::task::spawn_blocking(move || {
            crate::device_last_seen::flush_on_shutdown(&src);
            // REQ: CLD-903 — and the devices of the DNS site, on every node.
            src.cloud.hosted_use.store(&src);
        })
        .await;
    }
    // REQ: DSC-002 (T25.3) — the network inventory and its workers stop, and the inventory is saved.
    let discovery = Arc::clone(&sources.discovery);
    let _ = tokio::task::spawn_blocking(move || discovery.stop()).await;
    // REQ: DSC-906 (T31.2) — the CMDB flushes its last-seen times and stops.
    let cmdb = Arc::clone(&sources.cmdb);
    let _ = tokio::task::spawn_blocking(move || cmdb.stop()).await;
    // REQ: OPS-008 (T51.3 stage 2) — stop the DHCP thread cleanly before draining.
    let _ = tokio::task::spawn_blocking(|| {
        crate::dhcp6::global().stop();
        crate::dhcp::runtime::global().stop();
    })
    .await;
    // REQ: CLD-901 — drain and close the outbound cloud tunnel cleanly (no-op when unlinked).
    sources.cloud.stop().await;
    // REQ: CLU-009 — a resolver pod leaves the cluster now rather than showing as down until
    // it expires (2 s at most; if the primary can't be reached, expiry still cleans up).
    // Before the stop signal: it closes the stream to the primary that the leave goes over.
    if let Some(c) = &sources.cluster
        && current.cluster.ephemeral
        && let Err(e) = c.leave(Duration::from_secs(2)).await
    {
        info!("cluster: leaving: {e}");
    }
    let _ = stop_http.send(true);
    // Keep answering while load balancers notice: a Kubernetes Service takes a moment to drop
    // a terminating pod, and queries sent to it meanwhile would otherwise be lost.
    // A requested restart drains within 5 seconds (ADR-956 §4a), whatever the drain delay says.
    let delay = if crate::guarded::restart::requested() {
        0
    } else {
        current.node.drain_delay_secs.min(60)
    };
    if delay > 0 {
        info!(
            seconds = delay,
            "shutdown: still answering while load balancers move away"
        );
        tokio::time::sleep(Duration::from_secs(u64::from(delay))).await;
    }
    for (_, s) in listeners.streams.drain(..) {
        s.shutdown().await;
    }
    if !pipeline.drain(Duration::from_secs(3)).await {
        warn!("shutdown: some upstream lookups were still in flight after 3 s");
    }
    for (_, l) in listeners.udp.drain(..) {
        l.shutdown();
    }
    health.abort();
    if let Some(n) = neighbors {
        n.abort();
    }
    if let Some(l) = lists {
        l.stop();
    }
    if current.cache.persist {
        save_cache(&current, &cache, &pipeline.current().router);
    }
    Ok(())
}

/// Where the cache is dumped (DNS-009).
fn cache_dump_path(cfg: &Config) -> PathBuf {
    Path::new(cfg.node.data_dir.as_str()).join("cache.bin")
}

/// What the cached answers depend on besides the question: upstreams and routes (a "view"
/// is a position in them). A dump taken under other routing isn't loaded.
fn cache_fingerprint(cfg: &Config) -> u64 {
    let b =
        serde_json::to_vec(&(&cfg.upstream, &cfg.upstream_group, &cfg.route)).unwrap_or_default();
    let h = blake3::hash(&b);
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

/// REQ: DNS-009 — loads the dump, then removes it (a crash later shouldn't reload old data).
/// Returns what happened, for the Cache page (T6.15).
pub(crate) fn load_cache(
    cfg: &Config,
    cache: &Cache,
    pipeline: &Pipeline,
) -> wrendns_api::model::CacheWarmStart {
    let at = wrendns_api::time::format_us(crate::cache_history::now_ms().saturating_mul(1000));
    let path = cache_dump_path(cfg);
    let Ok(data) = std::fs::read(&path) else {
        return wrendns_api::model::CacheWarmStart {
            at,
            loaded: None,
            note: Some(
                "no dump from the last shutdown (first start, or it didn't stop cleanly)".into(),
            ),
        };
    };
    let _ = std::fs::remove_file(&path);
    match cache.load(
        &data,
        std::time::Instant::now(),
        cache_fingerprint(cfg),
        |n| pipeline.name_hash(n),
    ) {
        Ok(n) => {
            info!(
                entries = n,
                "cache: reloaded the dump from the last shutdown"
            );
            wrendns_api::model::CacheWarmStart {
                at,
                loaded: Some(n as u64),
                note: None,
            }
        }
        Err(e) => {
            warn!("cache: not reloading the dump: {e}");
            wrendns_api::model::CacheWarmStart {
                at,
                loaded: None,
                note: Some(e.clone()),
            }
        }
    }
}

/// REQ: DNS-009 — dumps the cache on shutdown (owner-only: it reveals what was looked up).
pub(crate) fn save_cache(cfg: &Config, cache: &Cache, router: &Router) {
    let path = cache_dump_path(cfg);
    let tmp = path.with_extension("tmp");
    let mut buf = Vec::new();
    let result = cache
        .dump(
            std::time::Instant::now(),
            cache_fingerprint(cfg),
            |view| u16::try_from(router.place_of_view(view)?).ok(),
            &mut buf,
        )
        .and_then(|n| {
            std::fs::write(&tmp, &buf)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::rename(&tmp, &path)?;
            Ok(n)
        });
    match result {
        Ok(n) => info!(
            entries = n,
            bytes = buf.len(),
            "cache: dumped for the next start"
        ),
        Err(e) => warn!("cache: couldn't dump: {e}"),
    }
}

/// REQ: DSC-908 (ADR-1096 point 5) - the compatibility gate a reload runs on a primary or a
/// standalone node. A replica applies what its primary published (judged there).
pub(crate) fn reload_gate(
    sources: &http::Sources,
    current: &Config,
    new: &Config,
) -> Result<(), String> {
    let replica = crate::replication::follows_primary(new)
        || sources.cluster.as_deref().is_some_and(|c| !c.is_primary());
    if replica {
        return Ok(());
    }
    // REQ: CLD-904 (T36.10b) - the first DNS provider is judged the same way, and REQ: FLT-906
    // (T40.9) - an RPZ list waits for every member's build to read the format. All are judged
    // every time (no early return), so every refused feature is recorded and a hold that follows
    // a promotion covers all of them.
    let cluster = sources.cluster.as_deref();
    let refused: Vec<String> = [
        crate::upgrade_gate::enforce_locations(cluster, current, new),
        crate::upgrade_gate::enforce_dns_providers(cluster, current, new),
        crate::upgrade_gate::enforce_dns_delegation(cluster, current, new),
        crate::upgrade_gate::enforce_dynamic_dns(cluster, current, new),
        crate::upgrade_gate::enforce_public_names(cluster, current, new),
        crate::upgrade_gate::enforce_public_wan_names(cluster, current, new),
        crate::upgrade_gate::enforce_certificates(cluster, current, new),
        crate::upgrade_gate::enforce_rpz(cluster, current, new),
        crate::upgrade_gate::enforce_local_root(cluster, current, new),
        crate::upgrade_gate::enforce_edns_options(cluster, current, new),
        crate::upgrade_gate::enforce_dhcp_relay(cluster, current, new),
        crate::upgrade_gate::enforce_device_link_settings(cluster, current, new),
        crate::upgrade_gate::enforce_dhcp_boot(cluster, current, new),
        crate::upgrade_gate::enforce_dhcp_vendor(cluster, current, new),
        crate::upgrade_gate::enforce_dhcp_v6(cluster, current, new),
        crate::upgrade_gate::enforce_cloud(cluster, current, new),
        crate::upgrade_gate::enforce_companions(cluster, current, new),
        crate::upgrade_gate::enforce_match_kinds(cluster, current, new),
        crate::upgrade_gate::enforce_network_dns_checks(cluster, current, new),
        crate::upgrade_gate::enforce_snmp_health_tables(cluster, current, new),
        crate::upgrade_gate::enforce_device_quiet(cluster, current, new),
        crate::upgrade_gate::enforce_network_alert_rules(cluster, current, new),
        crate::upgrade_gate::enforce_cmdb_companion(cluster, current, new),
        crate::upgrade_gate::enforce_companion_names_rule(cluster, current, new),
        crate::upgrade_gate::enforce_companion_discovery(cluster, current, new),
    ]
    .into_iter()
    .filter_map(Result::err)
    .collect();
    if refused.is_empty() {
        Ok(())
    } else {
        Err(refused.join("; "))
    }
}

/// REQ: DNS-014, API-901 (T27.14h) - the list the web UI and the API gate on follows the configuration
/// at each reload, as the DNS listeners' does.
pub(crate) fn follow_allowed(sources: &http::Sources, cfg: &Config) {
    sources
        .allowed
        .store(Arc::new(cfg.access.allowed_networks.clone()));
}

/// REQ: OPS-009 — validate the whole new config, then swap; on any error keep serving the
/// running configuration.
// Everything a reload swaps; grouping it would only rename the parameters.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn reload(
    files: &[PathBuf],
    current: &mut Config,
    listeners: &mut Listeners,
    health: &mut JoinHandle<()>,
    pipeline: &Arc<Pipeline>,
    sources: &Arc<http::Sources>,
    lists: &mut Option<Lists>,
    from_api: bool,
) -> bool {
    if from_api {
        info!("applying a configuration change made through the API");
    } else {
        info!(signal = "SIGHUP", "reloading configuration");
    }
    // An API or replicated change leaves the files as they were: their warnings (a replica's
    // file has no upstreams, by design) were logged at start-up or on the last SIGHUP.
    let loaded = if from_api {
        load_files_quiet(files)
    } else {
        load_files(files)
    };
    let Some(file) = loaded else {
        error!("reload failed: configuration invalid; still serving the previous configuration");
        return false;
    };
    let mut new = crate::replication::effective(&file);
    // REQ: DSC-908 (ADR-1104 point 5) - while the start-up hold stands the locations stay out;
    // the build with them is kept for the API's read paths.
    sources.unheld.store(
        crate::upgrade_gate::HOLD
            .active()
            .then(|| Arc::new(new.clone())),
    );
    crate::upgrade_gate::HOLD.apply(&mut new);
    // REQ: DSC-908 (T36.10a, ADR-1096 point 5) - the first location is held while a cluster member's
    // build does not know the table: a reload that adds one is refused, the previous configuration
    // keeps serving, and the refusal names the member. Every cause is judged here (SIGHUP, an API
    // change, a Git commit): a Git commit is judged nowhere else, and a file it left behind is
    // held on the next reload of any kind until the members are upgraded.
    if let Err(why) = reload_gate(sources, current, &new) {
        error!("reload refused: {why}; still serving the previous configuration");
        return false;
    }
    warn_ui_gates(&file, &new);
    // Unchanged upstream config keeps the running router: its health state, pooled
    // connections, and bootstrap cache survive the reload (T2.7).
    let same_upstreams = current.upstream == new.upstream
        && current.upstream_group == new.upstream_group
        && current.route == new.route
        && current.listen == new.listen;
    let reuse = same_upstreams.then(|| Arc::clone(&pipeline.current().router));
    let (router, policy) = match build_dynamic(&new, reuse) {
        Ok(v) => v,
        Err(errs) => {
            for e in &errs {
                error!("{e}");
            }
            error!("reload failed; still serving the previous configuration");
            return false;
        }
    };
    // REQ: OBS-903, DSC-919 — before a query can be answered with it, the readers of events know the
    // devices of the new configuration by their places.
    expect_devices(&new, pipeline, &sources.device_last_seen);
    // REQ: API-902 (T27.14a) — a file that now sets `[[listen]]` has taken the listeners over: a
    // pending change is cancelled. Any other reload leaves the staged sockets alone.
    if file.file_set.iter().any(|k| k == "listen") {
        listeners.cancel_window_for_file().await;
    }
    if let Err(e) = listeners.apply(&new.listen).await {
        error!("reload: {e}; listeners unchanged where binding failed");
    }
    // REQ: DNS-901 — a gate turned on that could not be applied closed the old listener: the
    // change is reported as failed (a guarded entry is rolled back, not recorded as applied).
    let gate_failed = listeners.gate_failed;
    if !same_upstreams {
        health.abort();
        *health = spawn_health_checks(&router);
    }
    // REQ: API-908 (T42.5) - with the devices as a linked computer's read knows them, in one step: an event of
    // the ring numbers its device by this policy.
    sources.link_seen.change(&new, || {
        pipeline.reload(router, policy);
        pipeline.telemetry.ts_us(std::time::Instant::now())
    });
    crate::node_resolver::configure(&new, pipeline);
    pipeline.set_dnssec(&new);
    // REQ: API-016 (T23.7, ADR-922) — the router poll loop reads the new list at once.
    sources.routers_changed.notify_one();
    pipeline.set_upstream_check(&new);
    pipeline.set_edns(&new);
    let stats = listeners.stats();
    sources.udp.store(Arc::new(stats.udp));
    sources.tcp.store(Arc::new(stats.tcp));
    sources.doh.store(Arc::new(stats.doh));
    sources.doq.store(Arc::new(stats.doq));
    if crate::replication::follows_primary(&new) {
        // REQ: CLU-003 — a synced replica serves the primary's compiled lists.
        if let Some(l) = lists.take() {
            info!("following the cluster primary: this node no longer downloads lists");
            l.stop();
            sources.lists.store(None);
        }
    } else if let Some(l) = lists {
        l.reload(&new);
    } else {
        *lists = Lists::start(&new, pipeline);
        sources
            .lists
            .store(lists.as_ref().map(|l| Arc::clone(&l.shared)));
    }
    let restart = restart_only_changes(current, &new);
    if !restart.is_empty() {
        warn!(sections = ?restart, "these changes take effect after a restart");
    }
    // API changes are audited by the API with their author.
    if !from_api {
        audit_reload(sources, files, current, &new);
        audit_discovery(sources, Some(&current.discovery), &new);
        audit_cmdb(sources, Some(&current.cmdb), &new);
    }
    reconcile_discovery(sources, pipeline, &new);
    reconcile_cmdb(sources, pipeline, &new);
    reconcile_dhcp(sources, pipeline, &new);
    sources
        .companions
        .reconfigure(&new, crate::companions::member_ips_of(sources));
    // REQ: DSC-925 (T44.0) - a device name that changed in this reload is recorded with what changed
    // it (the write's hint, else the files). Off the main loop's thread; DNS never waits on it.
    {
        let (src, cfg) = (Arc::clone(sources), new.clone());
        let _ = tokio::task::spawn_blocking(move || {
            crate::client_names::reconcile_in(&src, &cfg);
        })
        .await;
    }
    if let Some(a) = &sources.anomalies {
        a.reconfigure(&new);
    }
    // REQ: DSC-919, ADR-102 (T31.10b) — update device slots and clear state if privacy rises >= 1.
    {
        let (src, cfg) = (Arc::clone(sources), new.clone());
        let _ = tokio::task::spawn_blocking(move || {
            src.device_last_seen
                .reconfigure(&cfg, src.auth.get().map(|a| a.state().as_ref()));
            // REQ: CLD-903, ADR-102 — so does the list of the DNS site's devices.
            src.cloud.hosted_use.take(&src, &cfg);
        })
        .await;
    }
    // REQ: OPS-014 (ADR-903 §2–3) — new key settings are read at the next use; a reference to a
    // secret this node doesn't store is a warning (DNS never depends on the store).
    // The check may load the store (SQLite, a key file): a blocking task, not this worker.
    sources.secrets.configure(&new);
    {
        let (store, cfg) = (Arc::clone(&sources.secrets), new.clone());
        drop(tokio::task::spawn_blocking(move || {
            crate::secrets::credential::warn_missing(&cfg, &store);
        }));
    }
    // REQ: API-902 (T27.14g0) - the announced API URL follows `[api] listen` and `[api] tls`.
    if let Some(c) = sources.cluster.as_deref() {
        c.set_api_url(&crate::api_url::announced(&new, &c.identity.meta.advertise));
    }
    // REQ: AGT-009 — the agent kill switch follows the (cluster-shared) configuration.
    if let Some(a) = sources.auth.get() {
        a.agents()
            .set(new.agents.enabled, new.agents.rate_per_minute);
        a.agents().set_require_approval(new.agents.require_approval);
        // REQ: API-902 (T27.14f) - `[api] trusted_proxies` follows the configuration (the files', or a
        // confirmed guarded entry), without a restart.
        a.set_trusted_proxies(
            new.api
                .trusted_proxies
                .iter()
                .map(|c| (c.addr, c.prefix))
                .collect(),
        );
        // REQ: API-906 (#389) — keep companion enabled/scope state synced across reloads
        // (including file-defined companions and replicated configs on replicas).
        crate::replication::sync_companion_tokens(sources.cluster.as_deref(), a, &new);
        crate::companion_blocks::clear_links(a, &new);
    }
    sources
        .pipeline
        .telemetry
        .set_privacy(new.telemetry.qlog.privacy_level);
    sources.sinks.set_privacy(new.telemetry.qlog.privacy_level);
    // REQ: DSC-926 (T31.15, ADR-1004 §9, ADR-102) — raising privacy to 1+ closes open companion
    // alerts and drops their text; disabling/removing `cmdb` closes them silently too.
    if new.telemetry.qlog.privacy_level > current.telemetry.qlog.privacy_level {
        sources
            .companion_alerts
            .on_privacy_raised(new.telemetry.qlog.privacy_level);
    }
    sources.companion_alerts.on_companion_sync(
        new.companion
            .iter()
            .any(|c| c.id.as_str() == "cmdb" && c.enabled && !c.link),
    );
    // REQ: OBS-902 (T26.7, ADR-1122 section 2) - the log's copy of the answer address follows the
    // setting from the next row.
    if let Some(q) = &sources.qlog {
        q.privacy.store(
            new.telemetry.qlog.privacy_level,
            std::sync::atomic::Ordering::Relaxed,
        );
        q.record_answers.store(
            new.telemetry.qlog.record_answers,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    // REQ: AGT-901 (T59.3; design §§6.3, 10.4) — kill switch and privacy/retention purge.
    crate::assistant::engine::on_reload(
        sources,
        current,
        &new,
        i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX),
    );
    config_marker(sources, current, &new);
    sources.config.store(Arc::new(new.clone()));
    follow_allowed(sources, &new);
    // REQ: CLD-901 (`spec/14` §6.1, §12.2) — refresh cloud tunnel LAN table & own node name.
    sources.cloud.refresh_config(&new);
    sources.file_config.store(Arc::new(file));
    *current = new;
    // REQ: API-016, OBS-025 (T23.13) — `[identify]` changes apply without a restart.
    sources.identify.reconfigure(current);
    // REQ: API-016 (T23.10, ADR-903 §7) — OIDC providers added, changed or removed (the files',
    // the UI's, or a replicated node-managed entry) apply now, without a restart; discovery and
    // keys are read off this task, and a failure keeps the previous settings.
    sources.oidc_changed.notify_one();
    // REQ: API-016 (T23.11, ADR-984) - event sinks and the OTLP export follow the configuration
    // (the files', the UI's, or a replicated node-managed entry) without a restart.
    sources.notify_telemetry_changed();
    // REQ: FLT-017 — a `[[kubernetes.map]]` rule or a group change reaches the workload table
    // before the next query, not on the watcher's next tick.
    sources.pipeline.kube.reconfigured.notify_one();
    info!("configuration reloaded");
    if gate_failed {
        error!(
            "the device key gate could not be applied to a listener, which is now closed (see the health reason listener_not_applied)"
        );
        return false;
    }
    true
}

/// REQ: OBS-033 — the `config.applied` marker for a reload that changed the configuration (a
/// cluster's primary writes it when it publishes the version).
fn config_marker(sources: &http::Sources, old: &Config, new: &Config) {
    let Some(ann) = crate::annotations::get() else {
        return;
    };
    let sections = crate::annotations::changed_sections(old, new);
    let primary = !crate::replication::follows_primary(new)
        && sources.cluster.as_ref().is_some_and(|c| c.is_primary());
    let seq = || match &sources.cluster {
        Some(c) => Some(c.local_state().applied_seq).filter(|s| *s > 0),
        None => sources
            .auth
            .get()
            .and_then(|a| a.state().config_version().ok()),
    };
    ann.reloaded(sections, primary, seq, crate::annotations::now_ms());
}

/// REQ: API-006 — a reload that changed anything is audited with the changed settings'
/// paths (never their values: configs can hold secrets).
/// REQ: DSC-001 (T25.2, ADR-907) — the `[discovery]` section is audited when the files set it: at
/// start (`old` is `None`), and on a reload that changes it, as `discovery.config_changed` with
/// `source = file`. Changes made through the API are audited by the API with their author.
fn audit_discovery(
    sources: &http::Sources,
    old: Option<&wrendns_config::DiscoveryConfig>,
    new: &Config,
) {
    let Some(auth) = sources.auth.get() else {
        return;
    };
    let Some(detail) = discovery_audit_detail(old, new) else {
        return;
    };
    let auth = Arc::clone(auth);
    tokio::task::spawn_blocking(move || {
        auth.record(
            &wrendns_api::auth::Actor::system("config"),
            "discovery.config_changed",
            "discovery",
            &detail,
        );
    });
}

/// REQ: DSC-901 (T31.2, ADR-1005 section 1) — the `[cmdb]` section is audited when the files set it: at
/// start (`old` is `None`), and on a reload that changes it, as `cmdb.config_changed` with
/// `source = file`. Changes made through the API are audited by the API with their author.
fn audit_cmdb(sources: &http::Sources, old: Option<&wrendns_config::CmdbConfig>, new: &Config) {
    let Some(auth) = sources.auth.get() else {
        return;
    };
    let changed = match old {
        Some(o) => *o != new.cmdb,
        None => !new.cmdb.is_default(),
    };
    if !changed {
        return;
    }
    let detail = serde_json::json!({
        "source": "file",
        "cmdb": serde_json::to_value(&new.cmdb).unwrap_or(serde_json::Value::Null),
    });
    let auth = Arc::clone(auth);
    tokio::task::spawn_blocking(move || {
        auth.record(
            &wrendns_api::auth::Actor::system("config"),
            "cmdb.config_changed",
            "cmdb",
            &detail,
        );
    });
}

/// REQ: DSC-901, DSC-906 (T31.2) — the CMDB starts, stops or restarts to match `cfg`, on this node
/// only when it is the one `[discovery]` designates. Called at start-up and on every reload.
fn reconcile_cmdb(sources: &http::Sources, pipeline: &Pipeline, cfg: &Config) {
    let own = crate::discovery::runtime::own_of(sources.cluster.as_deref(), cfg);
    let data_dir = std::path::PathBuf::from(cfg.node.data_dir.as_str());
    let (rt, cfg) = (Arc::clone(&sources.cmdb), cfg.clone());
    let telemetry = Arc::clone(&pipeline.telemetry);
    let workloads = Arc::clone(&pipeline.workloads);
    let cluster = sources.cluster.clone();
    // REQ: DSC-918 (T31.9b) - the observations' `source_instance` starts with the cluster's ID.
    let prefix = cluster.as_ref().map(|c| c.identity.meta.cluster_id.clone());
    let feeds = crate::cmdb::thread::Feeds {
        routers: Some(Arc::clone(&pipeline.router_leases)),
        dhcp: Some(Arc::clone(&pipeline.dhcp_leases)),
        mdns: Some(Arc::clone(&pipeline.mdns_names)),
        networks: Some(Arc::clone(&pipeline.router_networks)),
        clients: Some(Arc::new(move |now| {
            telemetry
                .aggregates()
                .last_hour_counts(u64::try_from(now).unwrap_or(0))
        })),
        workloads: Some(Arc::new(move || {
            workloads
                .snapshot()
                .workloads()
                .iter()
                .map(|w| crate::cmdb::adapters::WorkloadRow {
                    namespace: w.namespace.to_string(),
                    kind: w.kind.to_string(),
                    name: w.name.to_string(),
                    addresses: w
                        .pods
                        .iter()
                        .flat_map(|p| p.ips.iter().map(ToString::to_string))
                        .collect(),
                })
                .collect()
        })),
        nodes: cluster.map(
            |c| -> Arc<dyn Fn() -> Vec<crate::cmdb::adapters::NodeRow> + Send + Sync> {
                Arc::new(move || {
                    let mut rows: Vec<crate::cmdb::adapters::NodeRow> = c
                        .members()
                        .into_iter()
                        .map(|m| crate::cmdb::adapters::NodeRow {
                            id: m.node_id,
                            address: m.advertise.first().cloned().unwrap_or_default(),
                            primary: m.primary,
                            version: m.version,
                        })
                        .collect();
                    let me = c.identity.meta.node_id.clone();
                    if !rows.iter().any(|r| r.id == me) {
                        rows.push(crate::cmdb::adapters::NodeRow {
                            id: me,
                            address: String::new(),
                            primary: c.is_primary(),
                            version: crate::build_info::VERSION.to_owned(),
                        });
                    }
                    rows
                })
            },
        ),
        neighbours: true,
        own_networks: true,
        ifindex_root: None,
        prefix,
    };
    // REQ: DSC-901 — the generation is taken here, in reload order; the blocking task applies it.
    let generation = rt.next_generation();
    // A stopping CMDB flushes and joins its thread: that happens off the runtime's workers.
    drop(tokio::task::spawn_blocking(move || {
        rt.reconcile(generation, &cfg, &data_dir, &own, feeds);
    }));
}

/// REQ: OPS-008, OPS-905, CLU-004 (T51.3 stage 2, ADR-1132) — the DHCP listen-only thread starts,
/// stops or restarts to match `cfg` and node eligibility. Called at start-up, on reload, and when
/// cluster leadership changes.
fn reconcile_dhcp(sources: &http::Sources, pipeline: &Pipeline, cfg: &Config) {
    let own = crate::discovery::runtime::own_of(sources.cluster.as_deref(), cfg);
    let data_dir = std::path::PathBuf::from(cfg.node.data_dir.as_str());
    let cfg_clone = cfg.clone();
    let telemetry = Arc::clone(&pipeline.telemetry);
    let router_networks = Arc::clone(&pipeline.router_networks);
    let routers_board = Arc::clone(&sources.routers);
    let configured_routers = cfg.router.clone();
    let unifi_routers: Vec<String> = cfg
        .router
        .iter()
        .filter(|r| r.kind == wrendns_config::RouterKind::Unifi)
        .map(|r| r.name.as_str().to_owned())
        .collect();
    let feeds = crate::dhcp::thread::Feeds {
        dns_clients: Arc::new(move |now| {
            telemetry
                .aggregates()
                .last_hour_counts(u64::try_from(now).unwrap_or(0))
        }),
        router_networks: Arc::new(move || {
            let nets = router_networks.load_full().as_ref().clone();
            let snap = routers_board.snapshot();
            let net_unreadable = routers_board.networks_unreadable();
            let unifi_unreadable = configured_routers
                .iter()
                .filter(|r| r.kind == wrendns_config::RouterKind::Unifi)
                .any(|r| {
                    net_unreadable.iter().any(|u| u == r.name.as_str())
                        || snap.get(r.name.as_str()).is_none_or(|st| {
                            st.state == "failing" || st.state == "waiting" || st.error.is_some()
                        })
                });
            (nets, unifi_unreadable)
        }),
        cluster: sources.cluster.clone(),
        unifi_routers,
        own_ips: Arc::new(|| {
            wrendns_net::local_addrs()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|a| match a.ip {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect()
        }),
        bind_addr: std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            crate::dhcp::socket::DHCP_SERVER_PORT,
        ),
        lease_sink: Some(Arc::clone(&pipeline.dhcp_leases)),
        lease_notify: Some(Arc::clone(&pipeline.dhcp_leases_changed)),
    };
    let rt = crate::dhcp::runtime::global();
    let generation = rt.next_generation();
    drop(tokio::task::spawn_blocking(move || {
        // REQ: OPS-908 (T52.4) - the DHCPv6 listener follows the same roles and reload order.
        let role: Arc<dyn crate::dhcp6_answer::Role> = match &feeds.cluster {
            Some(c) => Arc::new(crate::dhcp6_answer::Member::new(Arc::clone(c))),
            None => Arc::new(crate::dhcp6_answer::Alone),
        };
        let eligible = feeds
            .cluster
            .as_ref()
            .is_some_and(|c| c.identity.meta.eligible && !c.identity.meta.witness);
        crate::dhcp6::global().reconcile(
            generation,
            &cfg_clone,
            &own,
            eligible,
            role,
            &crate::dhcp6::Wire::lan(),
        );
        rt.reconcile(generation, &cfg_clone, &data_dir, &own, feeds);
    }));
}

/// REQ: DSC-001, DSC-002 (T25.2, T25.3, ADR-907, ADR-928) — the network inventory starts, stops or
/// restarts to match `cfg`, on this node only when it is the designated one (ephemeral pods and
/// witnesses never are). Called at start-up and on every reload.
fn reconcile_discovery(sources: &http::Sources, pipeline: &Pipeline, cfg: &Config) {
    let own = crate::discovery::runtime::own_of(sources.cluster.as_deref(), cfg);
    let data_dir = std::path::PathBuf::from(cfg.node.data_dir.as_str());
    let (rt, cfg) = (Arc::clone(&sources.discovery), cfg.clone());
    let (routers, mdns) = (
        Arc::clone(&pipeline.router_leases),
        Arc::clone(&pipeline.mdns_names),
    );
    // REQ: DSC-009 - the sessions the router poll shares with the inventory thread.
    let shared = sources.routers.share();
    // REQ: DSC-925 (T44.8) - give the inventory read-only access to the node's DNS cache for PTR names.
    rt.set_cache(Arc::clone(&pipeline.cache));
    // REQ: DSC-001 — the generation is taken here, in reload order; the blocking task applies it.
    let generation = rt.next_generation();
    // A stopping inventory saves and joins its thread: that happens off the runtime's workers.
    drop(tokio::task::spawn_blocking(move || {
        rt.reconcile(
            generation,
            &cfg,
            &data_dir,
            &own,
            Some(routers),
            Some(mdns),
            Some(shared),
        );
    }));
}

/// The detail of the `discovery.config_changed` record, or `None` when the section didn't change
/// (`old` is `None` at start: then any section the files set is recorded).
pub(crate) fn discovery_audit_detail(
    old: Option<&wrendns_config::DiscoveryConfig>,
    new: &Config,
) -> Option<serde_json::Value> {
    let changed = match old {
        Some(o) => *o != new.discovery,
        None => !new.discovery.is_default(),
    };
    changed.then(|| {
        serde_json::json!({
            "source": "file",
            "discovery": serde_json::to_value(&new.discovery).unwrap_or(serde_json::Value::Null),
        })
    })
}

fn audit_reload(sources: &http::Sources, files: &[PathBuf], old: &Config, new: &Config) {
    let Some(auth) = sources.auth.get() else {
        return;
    };
    let (Ok(a), Ok(b)) = (serde_json::to_value(old), serde_json::to_value(new)) else {
        return;
    };
    let mut changed = Vec::new();
    changed_paths(&a, &b, String::new(), &mut changed);
    if changed.is_empty() {
        return;
    }
    let files: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    let more = changed.len().saturating_sub(100);
    changed.truncate(100);
    let auth = Arc::clone(auth);
    let target = files.join(", ");
    let detail = serde_json::json!({ "changed": changed, "more": more, "files": files });
    tokio::task::spawn_blocking(move || {
        auth.record(
            &wrendns_api::auth::Actor::system("reload"),
            "config.reload",
            &target,
            &detail,
        );
    });
}

/// Dotted paths whose values differ (arrays compare as a whole).
pub(crate) fn changed_paths(
    old: &serde_json::Value,
    new: &serde_json::Value,
    at: String,
    out: &mut Vec<String>,
) {
    use serde_json::Value::Object;
    match (old, new) {
        (Object(before), Object(after)) => {
            let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let path = if at.is_empty() {
                    key.clone()
                } else {
                    format!("{at}.{key}")
                };
                match (before.get(key), after.get(key)) {
                    (Some(was), Some(now)) => changed_paths(was, now, path, out),
                    _ => out.push(path),
                }
            }
        }
        _ if old != new => out.push(if at.is_empty() { "(root)".into() } else { at }),
        _ => {}
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use wrendns_net::{QueryHandler, RequestMeta, Response, Transport};
    use wrendns_proto::{EdnsOut, NameBuf, build_query, records, rtype};

    use super::*;
    use crate::pipeline::{Handler, Policy};

    // REQ: API-016, API-014 (ADR-1129) - a stored sink hidden by a file's sink is not a setting read at
    // start: its appearing or going is no change that needs a restart.
    #[test]
    fn api_016_a_hidden_stored_sink_is_not_a_change_read_at_start() {
        let a = wrendns_config::TelemetryConfig::default();
        let mut b = a.clone();
        b.managed_sink_hidden.push(
            serde_json::from_value(serde_json::json!({
                "name": "x", "type": "webhook", "url": "https://a.example/in"
            }))
            .unwrap(),
        );
        assert_eq!(telemetry_at_start(&a), telemetry_at_start(&b));
    }

    // REQ: DNS-901 (ADR-1090 point 2) — a reload that leaves the file alone but changes what the
    // wildcard default resolves to must rebind the listener: the bound form carries the effective
    // gate, so it differs between a host with and without a public IPv4 address, and never for a
    // listener the host cannot change (explicit setting, public or private address, plain udp).
    #[test]
    fn dns_901_bound_form_follows_the_host_for_a_wildcard_listener() {
        use wrendns_config::HostFacts;
        let l = |proto: ListenProto, addr: &str, gate: Option<bool>| Listener {
            proto,
            addr: addr.parse().unwrap(),
            path: None,
            certificate: None,
            tls: None,
            proxy_protocol: false,
            max_connections: None,
            max_connections_per_address: None,
            require_client_id: gate,
            ui: false,
        };
        let yes = HostFacts {
            public_ipv4: Some(true),
            global_ipv6: false,
        };
        let no = HostFacts {
            public_ipv4: Some(false),
            global_ipv6: false,
        };
        for addr in ["0.0.0.0:853", "[::]:853", "[::ffff:0.0.0.0]:853"] {
            let w = l(ListenProto::Dot, addr, None);
            assert_ne!(bound_form(&w, yes), bound_form(&w, no), "{addr}");
            assert_eq!(bound_form(&w, yes).require_client_id, Some(true));
            assert_eq!(bound_form(&w, no).require_client_id, Some(false));
        }
        for fixed in [
            l(ListenProto::Dot, "0.0.0.0:853", Some(false)),
            l(ListenProto::Dot, "192.168.1.2:853", None),
            l(ListenProto::Dot, "203.0.113.5:853", None),
            l(ListenProto::Tcp, "0.0.0.0:53", None),
        ] {
            assert_eq!(
                bound_form(&fixed, yes),
                bound_form(&fixed, no),
                "{:?}",
                fixed.addr
            );
        }
    }

    /// The facts in force are one static: the tests that bind or read it take turns.

    // REQ: DNS-901 (ADR-1090 point 2) — the facts in force are what the listeners were bound with:
    // a load (a reload that fails validation, or a read-only check) never replaces them, and a
    // bind that succeeds does.
    #[test]
    fn dns_901_a_load_leaves_the_facts_in_force_alone() {
        use wrendns_config::HostFacts;
        let _one = crate::gate_host::isolate();
        let a = HostFacts {
            public_ipv4: Some(false),
            global_ipv6: false,
        };
        let b = HostFacts {
            public_ipv4: Some(true),
            global_ipv6: false,
        };
        crate::gate_host::set_bound(a);
        // A file that does not exist fails to load, as a typo would.
        let missing = std::path::PathBuf::from("no-such-file-for-dns-901.toml");
        crate::gate_host::with_facts(b, || {
            assert!(load_files_quiet(std::slice::from_ref(&missing)).is_none());
            assert!(load_files(&[missing]).is_none());
        });
        assert_eq!(crate::gate_host::bound_for_test(), Some(a));
        crate::gate_host::set_bound(b);
        assert_eq!(crate::gate_host::bound_for_test(), Some(b));
    }

    /// A DoT listener on a free port with a fresh certificate, and the pieces a gate test needs.
    pub(super) fn gate_fixture() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        impl Fn(Option<bool>) -> Listener,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let c = rcgen::CertificateParams::new(vec!["dot.example".to_owned()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        std::fs::write(&cert, c.pem()).unwrap();
        std::fs::write(&key, pair.serialize_pem()).unwrap();
        let cert2 = cert.clone();
        let listen = move |gate: Option<bool>| Listener {
            proto: ListenProto::Dot,
            addr: "127.0.0.1:0".parse().unwrap(),
            path: None,
            certificate: None,
            tls: Some(wrendns_config::TlsFiles {
                cert: wrendns_config::SafeString::new(cert2.to_string_lossy()).unwrap(),
                key: wrendns_config::SafeString::new(key.to_string_lossy()).unwrap(),
            }),
            proxy_protocol: false,
            max_connections: None,
            max_connections_per_address: None,
            require_client_id: gate,
            ui: false,
        };
        (dir, cert, listen)
    }

    pub(super) fn test_listeners() -> Listeners {
        let pipeline = crate::pipeline::tests_support::pipeline_from(&Config::default());
        Listeners {
            udp: Vec::new(),
            streams: Vec::new(),
            workers: 1,
            handler: Arc::new(Handler(pipeline)),
            rt: tokio::runtime::Handle::current(),
            bound_facts: std::collections::HashMap::new(),
            gate_failed: false,
            staged: None,
            window_cancelled: false,
            after_close: None,
        }
    }

    /// DoT, DoH and plain TCP listeners on free ports of this host, answering from `cfg`; the two
    /// encrypted ones have no certificate files, but the certificate the listeners of `cfg` name, if any.
    /// They run as long as the first value is kept.
    pub(crate) async fn listeners_without_files(
        cfg: &Config,
    ) -> (impl Sized, [Listener; 3], [u16; 3]) {
        let mut all = test_listeners();
        all.handler = Arc::new(Handler(crate::pipeline::tests_support::pipeline_from(cfg)));
        let on = |proto| Listener {
            proto,
            addr: "127.0.0.1:0".parse().unwrap(),
            path: None,
            certificate: cfg.listen.iter().find_map(|l| l.certificate.clone()),
            tls: None,
            proxy_protocol: false,
            max_connections: None,
            max_connections_per_address: None,
            require_client_id: Some(false),
            ui: false,
        };
        let wanted = [ListenProto::Dot, ListenProto::Doh, ListenProto::Tcp].map(on);
        all.apply(&wanted).await.unwrap();
        let port = |proto: ListenProto| {
            let (_, s) = all.streams.iter().find(|(l, _)| l.proto == proto).unwrap();
            match s {
                Stream::Tcp(s, _) => s.local_addr().port(),
                Stream::Doh(s, _) => s.local_addr().port(),
                Stream::Doq(..) | Stream::Doh3(..) => unreachable!("neither is asked for"),
            }
        };
        let ports = wanted.each_ref().map(|l| port(l.proto));
        (all, wanted, ports)
    }

    fn dot_port(l: &Listeners) -> u16 {
        match &l.streams[0].1 {
            Stream::Tcp(s, _) => s.local_addr().port(),
            _ => unreachable!("a DoT listener is a TCP stream"),
        }
    }

    // REQ: CLD-927 (ADR-1180 point 7) — a DoT listener without `tls` starts, refuses every handshake
    // while the node has no certificate for its DNS site, and answers once it comes, on the same
    // socket. A listener with files uses it for the site's names only.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // the lock only keeps two tests off the one static
    async fn cld_927_a_listener_without_files_waits_for_the_certificate_and_then_answers() {
        let _one = crate::gate_host::isolate();
        let hosted = crate::cloud::hosted_cert::shared();
        hosted.clear();
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let names = vec![
            "example-dns.test".to_owned(),
            "*.example-dns.test".to_owned(),
        ];
        let cert = rcgen::CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let file = dir.path().join("hosted.pem");
        std::fs::write(&file, format!("{}{}", cert.pem(), key.serialize_pem())).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        let shake = async |port: u16, name: &str| {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
            client.connect(name, tcp).await.map(|_| ())
        };

        let (_dir, _cert, listen) = gate_fixture();
        let own = listen(Some(false));
        let bare = Listener {
            certificate: None,
            tls: None,
            ..own.clone()
        };
        assert!(crate::cloud::hosted_cert::waits(&bare));
        assert!(!crate::cloud::hosted_cert::waits(&own));
        let both = [bare.clone(), own];
        let said = crate::health::hosted_certificate_waiting_reasons(&both);
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].code, "hosted_certificate_waiting");
        let mut one = test_listeners();
        one.apply(std::slice::from_ref(&bare)).await.unwrap();
        let mut two = test_listeners();
        two.apply(&both[1..]).await.unwrap();
        let (waiting, with_files) = (dot_port(&one), dot_port(&two));
        for name in ["example-dns.test", "phone.example-dns.test"] {
            assert!(shake(waiting, name).await.is_err(), "{name}");
            assert!(shake(with_files, name).await.is_err(), "{name}");
        }

        hosted.load(&file).unwrap();
        for name in ["example-dns.test", "phone.example-dns.test"] {
            shake(waiting, name).await.unwrap();
            shake(with_files, name).await.unwrap();
        }
        assert!(!crate::cloud::hosted_cert::waits(&bare));
        assert!(crate::health::hosted_certificate_waiting_reasons(&both).is_empty());
        hosted.clear();
    }

    // REQ: DNS-901 (ADR-1090 point 3) — a change that turns the gate ON for a listener whose
    // certificate cannot be loaded fails closed: the old ungated socket is closed, never left
    // answering, and the state says so (health reason, API, probes).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // the lock only keeps two tests off the one static
    async fn dns_901_gate_on_with_an_unreadable_certificate_closes_the_ungated_listener() {
        let _one = crate::gate_host::isolate();
        let (_dir, cert, listen) = gate_fixture();
        let mut listeners = test_listeners();
        let first = listen(Some(false));
        listeners.apply(std::slice::from_ref(&first)).await.unwrap();
        assert_eq!(listeners.streams.len(), 1);
        let port = dot_port(&listeners);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        );
        assert!(!crate::gate_host::effective_gate(&first));
        // The files go bad; the gate is turned on: the apply fails and nothing ungated is left.
        std::fs::write(&cert, "not a certificate").unwrap();
        let second = listen(Some(true));
        assert!(
            listeners
                .apply(std::slice::from_ref(&second))
                .await
                .is_err()
        );
        assert!(listeners.gate_failed, "the reload reports a failed change");
        assert!(listeners.streams.is_empty(), "the old socket is closed");
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err(),
            "no answers without the gate"
        );
        // Health and the API tell the truth: closed, not as configured.
        let off = crate::gate_host::mismatched(std::slice::from_ref(&second));
        assert_eq!(off, vec![("dot://127.0.0.1:0".to_owned(), false)]);
        let r = crate::health::listener_not_applied_reasons(&off);
        assert!(r[0].summary.contains("dot://127.0.0.1:0 (closed)"));
        crate::gate_host::clear_listeners_for_test();
    }

    // REQ: DNS-901 — a change that turns the gate OFF and fails keeps the old gated listener, and
    // the state reports the socket as it is (still gated), not the configuration.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn dns_901_gate_off_with_an_unreadable_certificate_keeps_the_gated_listener() {
        let _one = crate::gate_host::isolate();
        let (_dir, cert, listen) = gate_fixture();
        let mut listeners = test_listeners();
        listeners.apply(&[listen(Some(true))]).await.unwrap();
        let port = dot_port(&listeners);
        std::fs::write(&cert, "not a certificate").unwrap();
        let second = listen(Some(false));
        assert!(
            listeners
                .apply(std::slice::from_ref(&second))
                .await
                .is_err()
        );
        assert!(!listeners.gate_failed);
        assert_eq!(listeners.streams.len(), 1);
        assert_eq!(listeners.streams[0].0.require_client_id, Some(true));
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        );
        // The API and the probes read the socket (gated), the configuration says off.
        assert!(crate::gate_host::effective_gate(&second));
        assert_eq!(
            crate::gate_host::mismatched(std::slice::from_ref(&second)),
            vec![("dot://127.0.0.1:0".to_owned(), true)]
        );
        crate::gate_host::clear_listeners_for_test();
    }

    // REQ: DNS-901 — one listener failing does not stop the others from applying, and a stream
    // that is no longer configured is still closed.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn dns_901_a_failed_listener_does_not_stop_the_rest_of_the_apply() {
        let _one = crate::gate_host::isolate();
        let (_dir, cert, listen) = gate_fixture();
        let mut listeners = test_listeners();
        let mut bad = listen(Some(false));
        bad.addr = "127.0.0.1:0".parse().unwrap();
        listeners.apply(std::slice::from_ref(&bad)).await.unwrap();
        std::fs::write(&cert, "not a certificate").unwrap();
        // The listener fails; the plain TCP one after it is still bound.
        let tcp = Listener {
            proto: ListenProto::Tcp,
            certificate: None,
            tls: None,
            ..listen(None)
        };
        let gated = listen(Some(true));
        assert!(listeners.apply(&[gated, tcp]).await.is_err());
        assert_eq!(listeners.streams.len(), 1, "the tcp listener was bound");
        assert_eq!(listeners.streams[0].0.proto, ListenProto::Tcp);
        crate::gate_host::clear_listeners_for_test();
    }

    // REQ: FLT-006, DNS-001 (T24.32, ADR-1000) — a device behind a router has no neighbor entry of
    // its own, so its MAC comes from the router's lease; the kernel's entry wins where both exist;
    // an offline lease and an empty or zero MAC are left out; a device's IPv6 address carries it too.
    #[test]
    fn flt_006_routed_devices_get_their_mac_from_router_leases() {
        use crate::devices::{Lease, Leases};
        use std::net::{IpAddr, Ipv4Addr};
        let kernel = [wrendns_net::Neighbor {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 10, 20)),
            mac: [2, 0, 0, 0, 0, 0x20],
            ifindex: 2,
            state: 0x02,
        }];
        let lease = |last: u8, mac: &str, offline: bool, third: u8| {
            let ip = Ipv4Addr::new(10, 0, third, last);
            (
                ip,
                Lease {
                    mac: mac.into(),
                    ip,
                    hostname: None,
                    expires: 0,
                    router: Some("udm".into()),
                    offline,
                    ipv6: vec![format!("2001:db8:{third}::{last}").parse().unwrap()],
                },
            )
        };
        let leases: Leases = [
            // On the IoT VLAN, behind the router: not in the kernel table.
            lease(41, "aa:bb:cc:dd:ee:41", false, 200),
            // Also in the kernel table, with another MAC: the kernel's wins.
            lease(20, "aa:bb:cc:dd:ee:99", false, 10),
            lease(42, "aa:bb:cc:dd:ee:42", true, 200),
            lease(43, "", false, 200),
            lease(44, "00:00:00:00:00:00", false, 200),
        ]
        .into_iter()
        .collect();
        let n = wrendns_policy::Neighbors::default();
        n.replace(merged_macs(&kernel, &leases));
        let mac41 = Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x41]);
        assert_eq!(n.get("10.0.200.41".parse().unwrap()), mac41);
        assert_eq!(n.get("2001:db8:200::41".parse().unwrap()), mac41);
        assert_eq!(
            n.get("10.0.10.20".parse().unwrap()),
            Some([2, 0, 0, 0, 0, 0x20]),
            "the kernel's entry wins"
        );
        for gone in ["10.0.200.42", "10.0.200.43", "10.0.200.44"] {
            assert_eq!(n.get(gone.parse().unwrap()), None, "{gone}");
        }
    }

    // REQ: OBS-037 — `cluster.local` is internal only with Kubernetes on; `[telemetry]
    // internal_names` adds suffixes; private reverse lookups always are; validation refuses a
    // name that isn't one.
    #[test]
    fn obs_037_internal_names_from_config() {
        let wire = |s: &str| NameBuf::from_presentation(s).unwrap().as_wire().to_vec();
        let parse = |t: &str| toml::from_str::<Config>(t).unwrap();
        let off = internal_names(&Config::default());
        assert!(!off.is_internal(&wire("kubernetes.default.svc.cluster.local")));
        assert!(off.is_internal(&wire("20.1.168.192.in-addr.arpa")));
        let on = internal_names(&parse(
            "[kubernetes]\nenabled = true\n[telemetry]\ninternal_names = [\"*.LAN\", \"home.arpa\"]\n",
        ));
        for name in [
            "kubernetes.default.svc.cluster.local",
            "nas.lan",
            "printer.home.arpa",
        ] {
            assert!(on.is_internal(&wire(name)), "{name}");
        }
        assert!(!on.is_internal(&wire("example.com")));
        let bad = parse("[telemetry]\ninternal_names = [\"not a name\"]\n");
        let errs = wrendns_config::validate_config(&bad).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.to_string().contains("telemetry.internal_names[0]")),
            "{errs:?}"
        );
    }

    /// The rules of a configuration that nothing came before.
    fn rules(
        x: Option<wrendns_telemetry::exclude::LogExclusions>,
    ) -> wrendns_telemetry::exclude::LogRules {
        wrendns_telemetry::exclude::LogRules::default().follow(0, x.unwrap(), Vec::new())
    }

    /// REQ: OBS-903, DSC-919 — a reload swaps the places of two devices while queries of before still
    /// wait in the ring: the one left out of the log is in it neither before nor after, the other is
    /// both times, and each is last seen by its own queries.
    #[test]
    fn obs_903_a_reload_that_moves_devices_confuses_none() {
        use wrendns_telemetry::event::Record;
        use wrendns_telemetry::ring::Sink;
        struct Log(
            Arc<std::sync::Mutex<Vec<u8>>>,
            crate::device_last_seen::DeviceSeenSink,
        );
        impl Sink for Log {
            fn record(&mut self, r: &Record) {
                if let Record::Query(e, _, _) = r {
                    self.0.lock().unwrap().push(e.client_ip[15]);
                }
                self.1.record(r);
            }
        }
        let tablet = "[[client]]\nname = \"Tablet\"\nid = \"dev_00000000000000000000000000000001\"\nmatch = [\"192.168.1.40\"]\n";
        let tv = "[[client]]\nname = \"tv\"\nid = \"dev_00000000000000000000000000000002\"\nmatch = [\"192.168.1.41\"]\n";
        let out = "[exclusions.log]\nclients = [\"tablet\"]\n";
        let parse = |t: &str| toml::from_str::<Config>(t).unwrap();
        let orders = [
            (format!("{tablet}{tv}{out}"), format!("{tv}{tablet}{out}")),
            (format!("{tv}{tablet}{out}"), format!("{tablet}{tv}{out}")),
        ];
        // Who asks before the reload and after it, and what the log then has.
        for (before, after, logged) in [
            (&[40, 41][..], &[40, 41][..], &[41, 41][..]),
            (&[40], &[], &[]),
            (&[], &[40], &[]),
            (&[41], &[], &[41]),
            (&[], &[41], &[41]),
        ] {
            for (old, new) in &orders {
                let (old, new) = (parse(old), parse(new));
                let p = crate::pipeline::tests_support::pipeline_from(&old);
                let last_seen = Arc::new(crate::device_last_seen::DeviceLastSeen::new(&old));
                set_client_metrics(&old, &p, p.current().number);
                let ask = |hosts: &[u8]| {
                    for h in hosts {
                        let ip = format!("192.168.1.{h}");
                        let got = crate::pipeline::tests_support::answer(&p, "localhost", &ip);
                        assert!(got, "answered here");
                    }
                };
                ask(before);
                expect_devices(&new, &p, &last_seen);
                let (router, policy) = build_dynamic(&new, None).unwrap();
                p.reload(router, policy);
                ask(after);
                let seen = Arc::default();
                let store = Arc::clone(&last_seen);
                let sink = crate::device_last_seen::DeviceSeenSink::new(store, Arc::clone(&p));
                let agg = p
                    .telemetry
                    .spawn_aggregator(
                        Duration::from_millis(1),
                        Some(Box::new(Log(Arc::clone(&seen), sink))),
                    )
                    .unwrap();
                drop(agg); // drains what is there
                assert_eq!(*seen.lock().unwrap(), logged, "{before:?} {after:?}");
                for (host, id) in [(40, 1), (41, 2)] {
                    let of = last_seen.merged_last_seen(&format!("dev_{id:032}"));
                    // What is kept out of the log is not seen by its sinks either.
                    assert_eq!(of.is_some(), logged.contains(&host), "{host}: {before:?}");
                }
            }
        }
    }

    // REQ: OBS-903 (T24.35, ADR-1014) — `[exclusions.log]` becomes the aggregator's filter:
    // addresses, networks and device names (the configured client's reference, case-blind);
    // exact and wildcard domains; `own_lookups` adds loopback and the node's addresses; off, or
    // nothing set, is no filter at all; a bad entry is refused by validation.
    #[test]
    fn obs_903_log_exclusions_from_config() {
        use wrendns_telemetry::event::{Answer, Name, Record};
        let parse = |t: &str| toml::from_str::<Config>(t).unwrap();
        let q = |ip: &str, client_ref: u32, name: &str| {
            let mapped = match ip.parse().unwrap() {
                std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                std::net::IpAddr::V6(v6) => v6.octets(),
            };
            let ev = wrendns_telemetry::QueryEvent {
                ts_us: 0,
                client_ip: mapped,
                client_ref,
                numbered: 0,
                group: 0,
                qtype: 1,
                qclass: 1,
                rcode: Some(0),
                status: wrendns_telemetry::Status::Forwarded,
                proto: wrendns_telemetry::Proto::Udp,
                flags: 0,
                rule: None,
                upstream: 0,
                attempts: 0,
                t_total_us: 0,
                t_upstream_us: 0,
                resp_size: 0,
                answers: 0,
            };
            let name = NameBuf::from_presentation(name).map(|n| Name::from_wire(n.as_wire()));
            Record::Query(ev, name.unwrap(), Answer::NONE)
        };
        assert!(log_exclusions_with(&Config::default(), &[]).is_none());
        let cfg = parse(
            "[[client]]
name = \"Tablet\"
match = [\"192.168.1.40\"]
             [[client]]
name = \"Phone\"
match = [\"192.168.1.41\"]
             [exclusions.log]
clients = [\"phone\", \"10.9.0.0/16\", \"192.168.1.99\", \"no-such-device\"]
             domains = [\"localhost\", \"*.lan\"]
own_lookups = true
",
        );
        assert!(wrendns_config::validate_config(&cfg).is_ok());
        let own = ["192.168.1.2".parse().unwrap()];
        let x = rules(log_exclusions_with(&cfg, &own));
        assert!(
            x.excludes(&q("192.168.1.41", 2, "shop.example")),
            "device name"
        );
        assert!(
            !x.excludes(&q("192.168.1.40", 1, "shop.example")),
            "another client"
        );
        assert!(x.excludes(&q("10.9.4.4", 0, "shop.example")), "network");
        assert!(x.excludes(&q("192.168.1.99", 0, "shop.example")), "address");
        assert!(
            x.excludes(&q("192.168.1.50", 0, "localhost")),
            "exact domain"
        );
        assert!(!x.excludes(&q("192.168.1.50", 0, "a.localhost")));
        assert!(
            x.excludes(&q("192.168.1.50", 0, "nas.lan")),
            "wildcard domain"
        );
        assert!(!x.excludes(&q("192.168.1.50", 0, "lan")));
        assert!(
            x.excludes(&q("127.0.0.1", 0, "shop.example")),
            "own: loopback"
        );
        assert!(x.excludes(&q("::1", 0, "shop.example")), "own: loopback v6");
        assert!(
            x.excludes(&q("192.168.1.2", 0, "shop.example")),
            "own: node address"
        );
        assert!(!x.excludes(&q("192.168.1.3", 0, "shop.example")));
        // Own lookups off: loopback is logged like anyone else's.
        let no_own = parse(
            "[exclusions.log]
domains = [\"localhost\"]
",
        );
        let x = rules(log_exclusions_with(&no_own, &own));
        assert!(!x.excludes(&q("127.0.0.1", 0, "shop.example")));
        // The switch turns the lot off without losing it.
        let off = parse(
            "[exclusions]
enabled = false
[exclusions.log]
own_lookups = true
",
        );
        assert!(log_exclusions_with(&off, &own).is_none());
        for bad in ["domains = [\"not a name\"]", "clients = [\"10.0.0.0/99\"]"] {
            let cfg = parse(&format!(
                "[exclusions.log]
{bad}
"
            ));
            assert!(wrendns_config::validate_config(&cfg).is_err(), "{bad}");
        }
    }

    /// The OPT record's UDP payload size in the answer to a `localhost A` query that carries EDNS.
    fn advertised(cfg: &Config) -> u16 {
        let p = build_pipeline(
            cfg,
            Arc::new(Cache::new(wrendns_cache::CachePolicy::default())),
            Arc::new(Router::default()),
            Policy::open(),
        );
        let name = NameBuf::from_presentation("localhost").unwrap();
        let mut q = [0u8; 512];
        let len = build_query(
            &mut q,
            7,
            &name,
            rtype::A,
            1,
            true,
            Some(EdnsOut::new(4096)),
        )
        .unwrap();
        let meta = RequestMeta {
            peer: "127.0.0.1:1000".parse().unwrap(),
            local: None,
            transport: Transport::Udp,
            client_id: None,
            gated: false,
        };
        let mut out = [0u8; 4096];
        let Response::Ready(n) = Handler(p).handle(&q[..len], &meta, &mut out) else {
            panic!("localhost is answered at once");
        };
        records(&out[..n])
            .unwrap()
            .map(Result::unwrap)
            .find(wrendns_proto::Record::is_opt)
            .expect("an OPT record")
            .rclass
    }

    /// REQ: DNS-005 (review 01-12) — `[dns] edns_payload` is the size advertised in answers
    /// (default 1232), and it is bounded to what the UDP workers can send.
    #[test]
    fn dns_005_advertised_payload_size_is_configurable() {
        assert_eq!(advertised(&Config::default()), 1232);
        let mut cfg = Config::default();
        cfg.dns.edns_payload = 2048;
        assert_eq!(advertised(&cfg), 2048);
        for bad in [511, 4097] {
            let errs = wrendns_config::Loader::new()
                .toml_str("t.toml", format!("[dns]\nedns_payload = {bad}\n"))
                .env(Vec::<(String, String)>::new())
                .load()
                .unwrap_err();
            assert!(
                errs.iter().any(|e| e.path == "dns.edns_payload"),
                "{bad}: {errs:?}"
            );
        }
    }

    /// REQ: API-902 (T27.14f) - `[api] trusted_proxies` is not a restart-only setting, and a reload puts
    /// the merged configuration's list in force in the running `Auth` (the files', or a confirmed
    /// guarded entry), so a confirmed change is live without a restart and a list taken away is gone.
    #[tokio::test]
    async fn api_902_reload_swaps_the_trusted_proxies_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let base = format!(
            "[node]
data_dir = {:?}
",
            dir.path()
        );
        let file = dir.path().join("wrendns.toml");
        std::fs::write(&file, &base).unwrap();
        let files = vec![file.clone()];
        let mut current = load_files(&files).unwrap();
        let pipeline = crate::pipeline::tests_support::pipeline_from(&current);
        let mut listeners = test_listeners();
        let mut health = tokio::spawn(async {});
        let mut lists = None;
        let (reload_tx, _rx) = tokio::sync::mpsc::channel(1);
        let src = Arc::new(http::Sources {
            reload: reload_tx,
            ..crate::http::tests::sources_in(dir.path())
        });
        let auth = Arc::new(wrendns_api::auth::Auth::new(
            Arc::new(wrendns_store::state::State::in_memory().unwrap()),
            wrendns_api::auth::Settings::default(),
        ));
        assert!(src.auth.set(Arc::clone(&auth)).is_ok());
        assert!(auth.trusted_proxies().is_empty());
        // The file names a proxy: the reload applies it, and says nothing needs a restart for it.
        let with = format!(
            "{base}[api]
trusted_proxies = [\"10.0.0.0/8\", \"192.0.2.7\"]
"
        );
        std::fs::write(&file, &with).unwrap();
        let next = load_files(&files).unwrap();
        assert_eq!(restart_only_changes(&current, &next), Vec::<&str>::new());
        let ok = reload(
            &files,
            &mut current,
            &mut listeners,
            &mut health,
            &pipeline,
            &src,
            &mut lists,
            false,
        )
        .await;
        assert!(ok);
        assert_eq!(
            *auth.trusted_proxies(),
            vec![
                ("10.0.0.0".parse().unwrap(), 8),
                ("192.0.2.7".parse().unwrap(), 32)
            ]
        );
        // The file drops it: the list in force is empty again.
        std::fs::write(&file, &base).unwrap();
        let ok = reload(
            &files,
            &mut current,
            &mut listeners,
            &mut health,
            &pipeline,
            &src,
            &mut lists,
            false,
        )
        .await;
        assert!(ok);
        assert!(auth.trusted_proxies().is_empty());
    }

    /// REQ: OBS-902 (T26.7) - a live change of `record_answers` applies on a reload, so it is not
    /// reported as waiting for a restart.
    #[test]
    fn obs_902_record_answers_is_not_restart_only() {
        let old = Config::default();
        let mut new = old.clone();
        new.telemetry.qlog.record_answers = false;
        assert_eq!(restart_only_changes(&old, &new), Vec::<&str>::new());
        new.telemetry.qlog.retention_days += 1;
        assert_eq!(restart_only_changes(&old, &new), vec!["[telemetry]"]);
    }

    /// REQ: DSC-908 (ADR-1096 point 5, ADR-1104 point 5) - `reload` itself, not only the check it
    /// runs: a file that adds the first location is refused while a member's build does not know
    /// the table (the running configuration stays); it is applied once every member announces the
    /// feature; and while the start-up hold stands the same reload leaves the entries out.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dsc_908_reload_applies_the_gate_and_the_start_up_hold() {
        use crate::secrets_api_tests::{GATE, pair, pair_features};
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                crate::upgrade_gate::HOLD.clear();
            }
        }
        let _turn = GATE.lock().await;
        let _clear = Clear;
        let dir = tempfile::tempdir().unwrap();
        let base = format!(
            "[node]
data_dir = {:?}
[local]
device_domain = \"home.arpa\"
",
            dir.path()
        );
        let file = dir.path().join("wrendns.toml");
        std::fs::write(&file, &base).unwrap();
        let files = vec![file.clone()];
        let with = format!(
            "{base}[[location]]
slug = \"home\"
networks = [\"192.0.2.0/24\"]
[[client]]
name = \"tv\"
match = [\"192.0.2.9\"]
location = \"home\"
"
        );
        let mut current = load_files(&files).unwrap();
        let pipeline = crate::pipeline::tests_support::pipeline_from(&current);
        let mut listeners = test_listeners();
        let mut health = tokio::spawn(async {});
        let mut lists = None;
        let sources = |c: &Arc<wrendns_cluster::net::Cluster>| {
            let (reload, _rx) = tokio::sync::mpsc::channel(1);
            Arc::new(http::Sources {
                reload,
                cluster: Some(Arc::clone(c)),
                ..crate::http::tests::sources_in(dir.path())
            })
        };

        // An older member: refused, and the running configuration is untouched.
        let old = pair_features("1.1.0", "1.1.0-edge.40", Some(Vec::new())).await;
        std::fs::write(&file, &with).unwrap();
        let src = sources(&old.primary);
        let ok = reload(
            &files,
            &mut current,
            &mut listeners,
            &mut health,
            &pipeline,
            &src,
            &mut lists,
            false,
        )
        .await;
        assert!(!ok && current.location.is_empty(), "refused: {ok}");
        let _ = old.stop.send(true);

        // Every member announces the feature, but the start-up hold stands: applied without them.
        let new = pair("1.1.0", "1.1.0").await;
        let src = sources(&new.primary);
        let mut c = current.clone();
        c.location = load_files(&files).unwrap().location;
        assert!(crate::upgrade_gate::HOLD.at_start(&mut c, true, false));
        let ok = reload(
            &files,
            &mut current,
            &mut listeners,
            &mut health,
            &pipeline,
            &src,
            &mut lists,
            false,
        )
        .await;
        assert!(ok && current.location.is_empty(), "held out: {ok}");
        assert!(
            current.client.iter().all(|c| c.location.is_none()),
            "no pin is served while held: {:?}",
            current.client
        );
        assert!(
            src.unheld
                .load()
                .as_ref()
                .is_some_and(|c| !c.location.is_empty()),
            "the build with the entries is kept for the API"
        );
        // The hold ends: the next reload applies them.
        crate::upgrade_gate::HOLD.clear();
        let ok = reload(
            &files,
            &mut current,
            &mut listeners,
            &mut health,
            &pipeline,
            &src,
            &mut lists,
            false,
        )
        .await;
        assert!(ok && current.location.len() == 1, "applied: {ok}");
        assert!(
            current.client.iter().any(|c| c.location.is_some()),
            "the pin is back once the hold ends"
        );
        assert!(src.unheld.load().is_none());
        let _ = new.stop.send(true);
    }
}
