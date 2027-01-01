//! The `wrendns_api::Backend` implementation: the API's view of this server (REQ: API-001,
//! API-002). Reads only shared state that already exists for `/metrics` and the pipeline;
//! nothing here sits on the query path.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use wrendns_api::model::{
    ClientChange, ClientInfo, ConfigChange, ExplainBlock, ExplainClient, ExplainFilter,
    ExplainLine, ExplainParams, ExplainRoute, ExplainRule, Explanation, FailureKinds, ForwardInfo,
    GroupInfo, Hour, LatencyBy, LatencyRow, ListInfo, LocalName, NameMatch, QueryPage, QueryParams,
    QueryRow, RecordInput, ScanStats, Step, SystemInfo, TimeBucket, TopItem, TopKind, UpstreamInfo,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::time::format_us;
use wrendns_api::{Backend, BoxFuture, ClientWrite, ManagedKind, ManagedWrite};
use wrendns_store::qlog;
use wrendns_store::rollup::{Level, merge};
use wrendns_store::state::ManagedError;
use wrendns_telemetry::agg::{Counts, HourSel, LatencyKey, Percentiles, Resolution};
use wrendns_telemetry::{N_RCODE, Path as AnswerPath, Proto, QTYPES, Status};
use wrendns_upstream::health::Breaker;

use crate::http::Sources;

// REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 1) - the DHCP pools and reservations as managed kinds.
// Declared here by path so that `main.rs` (owned by the runtime's stage) needs no new line.
#[path = "dhcp_settings.rs"]
mod dhcp_settings;

/// REQ: OPS-008 (T51.3 stage 1) - what the API reads of a DHCP lease store. The stage that opens the
/// store (S2-F) implements it; the lease routes (S2-G) read through it. Until then the slot is empty.
#[allow(dead_code)] // read by the lease routes of the next stage
pub(crate) trait DhcpStoreReader: Send + Sync {
    /// The leases of the store, every state.
    fn leases(&self) -> Vec<wrendns_dhcp::types::LeaseRow>;
}

/// REQ: OPS-008 (T51.3 stage 1) - the empty DHCP handle: the status the DHCP thread publishes (an
/// `ArcSwap`, read by the API with no lock) and the slot for the store reader. Both start empty (no
/// pool, no store), and nothing in this stage sets them: the runtime does, in stage 2.
#[allow(dead_code)] // set by the runtime and read by the routes of the next stage
pub(crate) struct DhcpHandle {
    status: arc_swap::ArcSwap<wrendns_dhcp::status::Status>,
    store: std::sync::RwLock<Option<Arc<dyn DhcpStoreReader>>>,
}

#[allow(dead_code)] // used from the next stage
impl DhcpHandle {
    pub(crate) fn new() -> Self {
        Self {
            status: arc_swap::ArcSwap::from_pointee(wrendns_dhcp::status::Status::default()),
            store: std::sync::RwLock::new(None),
        }
    }
    /// The status last published (no pools before the thread runs).
    pub(crate) fn status(&self) -> Arc<wrendns_dhcp::status::Status> {
        self.status.load_full()
    }
    /// Publishes a new status.
    pub(crate) fn set_status(&self, s: wrendns_dhcp::status::Status) {
        self.status.store(Arc::new(s));
    }
    /// The store reader, when the thread has opened one.
    pub(crate) fn store(&self) -> Option<Arc<dyn DhcpStoreReader>> {
        self.store.read().ok().and_then(|g| g.clone())
    }
    /// Sets (or clears) the store reader.
    pub(crate) fn set_store(&self, s: Option<Arc<dyn DhcpStoreReader>>) {
        if let Ok(mut g) = self.store.write() {
            *g = s;
        }
    }
}

/// The process's DHCP handle.
#[allow(dead_code)] // used from the next stage
pub(crate) fn dhcp_handle() -> &'static DhcpHandle {
    static H: std::sync::OnceLock<DhcpHandle> = std::sync::OnceLock::new();
    H.get_or_init(DhcpHandle::new)
}

/// REQ: DNS-904 — how many recursor traces one node runs at once.
static RECURSOR_TRACES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// REQ: DNS-904 — the time one recursor trace may take before it stops with what it has.
const RECURSOR_TRACE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// REQ: DNS-904 — a response code as the trace words it.
fn recursor_rcode(rc: u16) -> String {
    match rc {
        wrendns_proto::rcode::NOERROR => "NOERROR".to_owned(),
        wrendns_proto::rcode::NXDOMAIN => "NXDOMAIN".to_owned(),
        wrendns_proto::rcode::SERVFAIL => "SERVFAIL".to_owned(),
        wrendns_proto::rcode::REFUSED => "REFUSED".to_owned(),
        other => format!("RCODE{other}"),
    }
}

/// REQ: DNS-904 — a query type as the trace words it (`A`, `NS`, `TYPE65`).
fn recursor_qtype(t: u16) -> String {
    use wrendns_proto::rtype;
    match t {
        rtype::A => "A".to_owned(),
        rtype::NS => "NS".to_owned(),
        rtype::CNAME => "CNAME".to_owned(),
        rtype::SOA => "SOA".to_owned(),
        rtype::MX => "MX".to_owned(),
        rtype::TXT => "TXT".to_owned(),
        rtype::AAAA => "AAAA".to_owned(),
        rtype::DS => "DS".to_owned(),
        rtype::DNSKEY => "DNSKEY".to_owned(),
        other => format!("TYPE{other}"),
    }
}

/// REQ: FLT-017, API-010 — the name of the device at `ip` (v4-mapped) when a query-log row from
/// `ts_s` was made: a reused pod address is named by the workload that held it then. Every
/// other address (and a pod address the history doesn't cover) is named as [`device_name`].
pub(crate) fn device_name_at(src: &Sources, ip: [u8; 16], ts_s: u64) -> Option<String> {
    let t = src.pipeline.workloads.load();
    if t.has_any() {
        let v6 = std::net::Ipv6Addr::from(ip);
        let addr = v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4);
        if let Some(name) = t.name_at(addr, ts_s) {
            return Some(name.to_owned());
        }
    }
    drop(t);
    device_name(src, ip)
}

/// REQ: FLT-017 — a workload that has no pods now, from its text form: no group, no pods.
pub(crate) fn past_workload(
    text: &str,
    key: &[u8; 16],
) -> Option<wrendns_api::model::WorkloadInfo> {
    let mut parts = text.splitn(3, '/');
    let (ns, kind, name) = (parts.next()?, parts.next()?, parts.next()?);
    Some(wrendns_api::model::WorkloadInfo {
        name: text.to_owned(),
        namespace: ns.to_owned(),
        kind: kind.to_owned(),
        workload_name: name.to_owned(),
        key: std::net::Ipv6Addr::from(*key).to_string(),
        group: None,
        group_from: "none".to_owned(),
        ..wrendns_api::model::WorkloadInfo::default()
    })
}

/// REQ: FLT-017 — the stretches a workload (its text form or analytics key) held each pod
/// address, v4-mapped; `None` when `client` isn't a workload.
pub(crate) fn workload_spans(src: &Sources, client: &str) -> Option<Vec<([u8; 16], u64, u64)>> {
    let t = src.pipeline.workloads.load();
    let text = crate::kubernetes::workload_ref(client, &t)?;
    Some(
        t.spans_of(&text)
            .into_iter()
            .map(|(ip, f, to)| (mapped(ip), f, to))
            .collect(),
    )
}

/// The current name of the device at `ip` (v4-mapped), by today's client table.
/// REQ: CLU-014 — `node` names this node (`local`, its ID, or its label), else `node_unknown`.
fn local_node(src: &Sources, node: &str) -> Result<(), Problem> {
    if crate::maintenance::is_local(src, node) {
        return Ok(());
    }
    Err(Problem::new(
        wrendns_api::problem::Code::NodeUnknown,
        format!("no node `{node}`: this node isn't in a cluster"),
    )
    .hint("Use `local` for this node."))
}

/// Resolves the best display name for `ip`, returning `(name, from_dhcp)` where `from_dhcp` is
/// true only when the winning name came from an own/peer DHCPv4 lease (not a configured
/// `[[client]]`, router, workload, or mDNS).
///
/// REQ: OPS-008, DNS-023, ADR-902 (T51.5) — own DHCPv4 leases rank with routers (a configured
/// `[[client]]` matched by IP or lease MAC still wins).
pub(crate) fn device_name_raw(src: &Sources, ip: [u8; 16]) -> Option<(String, bool)> {
    // REQ: FLT-017 — a workload's analytics key, or a pod address, is named by the workload.
    if wrendns_telemetry::workload::is_key(&ip) {
        return src
            .pipeline
            .workloads
            .load()
            .key_name(&ip)
            .map(|n| (n.to_owned(), false));
    }
    let v6 = std::net::Ipv6Addr::from(ip);
    let ip = v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4);
    let state = src.pipeline.current();
    let clients = &state.policy.clients;
    let id = clients.identify(
        ip,
        None,
        None,
        &src.pipeline.neighbors,
        &src.pipeline.workloads,
    );
    if id.source == wrendns_policy::IdSource::Workload {
        return src
            .pipeline
            .workloads
            .load()
            .get(ip)
            .map(|h| (h.workload.text.to_string(), false));
    }
    if let Some(c) = clients.client(id) {
        return Some((c.name.to_string(), false));
    }
    let IpAddr::V4(v4) = ip else { return None };
    let dhcp = src.pipeline.dhcp_leases.load();
    // A configured `[[client]]` matched by the lease's MAC wins over the lease hostname.
    if let Some(mac) = dhcp
        .get(&v4)
        .and_then(|l| crate::discovery::sources::parse_mac(&l.mac))
        && let Some(c) = clients.by_exact_mac(mac)
    {
        return Some((c.name.to_string(), false));
    }
    // REQ: T8.2 — routers' DHCP, then own DHCPv4 leases at the same rank, then mDNS, then peers.
    if let Some(h) = src
        .pipeline
        .router_leases
        .load()
        .get(&v4)
        .and_then(|l| l.hostname.clone())
    {
        return Some((h, false));
    }
    if let Some(h) = dhcp.get(&v4).and_then(|l| l.hostname.clone()) {
        return Some((h, true));
    }
    if let Some(h) = src
        .pipeline
        .mdns_names
        .load()
        .get(&v4)
        .and_then(|l| l.hostname.clone())
    {
        return Some((h, false));
    }
    let peers = src.pipeline.peer_names.load();
    if let Some(h) = peers.routers.get(&v4).and_then(|l| l.hostname.clone()) {
        return Some((h, false));
    }
    if let Some(h) = peers.dhcp.get(&v4).and_then(|l| l.hostname.clone()) {
        return Some((h, true));
    }
    peers
        .mdns
        .get(&v4)
        .and_then(|l| l.hostname.clone())
        .map(|h| (h, false))
}

pub(crate) fn device_name(src: &Sources, ip: [u8; 16]) -> Option<String> {
    let (name, from_dhcp) = device_name_raw(src, ip)?;
    if !from_dhcp {
        return Some(name);
    }
    // REQ: OPS-008, ADR-102 (T51.5 AC2, AC3, §9.1) — hash DHCP lease host names at level 1 and
    // omit them at level 2 and above everywhere they are shown.
    match src.config.load().telemetry.qlog.privacy_level {
        0 => Some(name),
        1 => Some(wrendns_api::dhcp_api::hash_hostname(&name)),
        _ => None,
    }
}

/// REQ: DSC-925 (T44.7) — resolves `(hostname, client_name, stale_router_name)` for a live
/// router lease, substituting a newer DHCP hostname or mDNS name from the inventory when a
/// non-randomised router-only name is contradicted.
fn router_lease_names(
    src: &Sources,
    l: &crate::devices::Lease,
    clients: &wrendns_policy::ClientTable,
    routers: &[wrendns_config::RouterConfig],
    inv: Option<&crate::discovery::inventory::Inventory>,
) -> (
    Option<String>,
    Option<String>,
    Option<wrendns_api::model::StaleRouterName>,
) {
    let mut hostname = l.hostname.clone();
    let mut client_name = device_name(src, l.ip.to_ipv6_mapped().octets());
    let mut stale_router_name = None;
    if !l.offline
        && let Some(inv) = inv
        && let Some(mac) = crate::discovery::sources::parse_mac(&l.mac)
        && let Some(entry) = inv.get(&crate::discovery::inventory::Key::Mac(mac))
        && let Some(stale) = entry.stale_router_name()
        && l.hostname
            .as_deref()
            .is_some_and(|h| crate::discovery::inventory::same_name(h, &stale.router.label))
    {
        let from_ha = l.router.as_deref().is_some_and(|name| {
            routers.iter().any(|r| {
                r.kind == wrendns_config::RouterKind::HomeAssistant && r.name.as_str() == name
            })
        });
        let configured = from_ha
            || clients.by_exact_mac(mac).is_some()
            || clients
                .client(clients.identify(
                    IpAddr::V4(l.ip),
                    None,
                    None,
                    &src.pipeline.neighbors,
                    &src.pipeline.workloads,
                ))
                .is_some();
        if !configured {
            let superseded_by = match stale.shown.kind {
                crate::discovery::inventory::NameKind::DhcpHostname => "dhcp",
                _ => "mdns",
            };
            hostname = Some(stale.shown.label.clone());
            if client_name
                .as_deref()
                .is_some_and(|cn| crate::discovery::inventory::same_name(cn, &stale.router.label))
            {
                // Keep raw here so `dhcp_api::shape_leases` shapes uniformly (including
                // federated reads from a level-0 primary to a level-1 replica).
                client_name = Some(stale.shown.label.clone());
            }
            stale_router_name = Some(wrendns_api::model::StaleRouterName {
                name: stale.router.label.clone(),
                router: stale.router.origin.clone().or_else(|| l.router.clone()),
                confirmed_at: (stale.router.confirmed_at() > 0)
                    .then_some(stale.router.confirmed_at()),
                superseded_by: superseded_by.to_owned(),
            });
        }
    }
    (hostname, client_name, stale_router_name)
}

/// The API backend over the server's shared state.
#[derive(Debug)]
pub(crate) struct ApiBackend {
    pub(crate) src: Arc<Sources>,
}

/// A serde enum's wire name (`BlockMode::NullIp` → `null_ip`), so API strings never drift
/// from config and explain output.
fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(str::to_owned))
        .unwrap_or_default()
}

const RCODES: [&str; 16] = [
    "NOERROR",
    "FORMERR",
    "SERVFAIL",
    "NXDOMAIN",
    "NOTIMP",
    "REFUSED",
    "YXDOMAIN",
    "YXRRSET",
    "NXRRSET",
    "NOTAUTH",
    "NOTZONE",
    "DSOTYPENI",
    "RCODE12",
    "RCODE13",
    "RCODE14",
    "RCODE15",
];

pub(crate) fn rcode_name(rc: u8) -> String {
    RCODES
        .get(usize::from(rc))
        .map_or_else(|| format!("RCODE{rc}"), |s| (*s).to_owned())
}

pub(crate) fn rcode_value(name: &str) -> Option<u8> {
    let up = name.trim().to_ascii_uppercase();
    RCODES
        .iter()
        .position(|r| *r == up)
        .and_then(|i| u8::try_from(i).ok())
        .or_else(|| up.strip_prefix("RCODE").and_then(|n| n.parse().ok()))
}

pub(crate) fn qtype_name(t: u16) -> String {
    QTYPES
        .iter()
        .find(|(v, _)| *v == t)
        .map_or_else(|| format!("TYPE{t}"), |(_, n)| (*n).to_owned())
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn ms(us: u64) -> f64 {
    (us as f64 / 10.0).round() / 100.0
}

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn hour(h: Hour) -> HourSel {
    match h {
        Hour::Current => HourSel::Current,
        Hour::Previous => HourSel::Previous,
    }
}

pub(crate) fn latency_row(key: String, p: Percentiles) -> LatencyRow {
    LatencyRow {
        key,
        count: p.count,
        p50_ms: ms(p.p50),
        p90_ms: ms(p.p90),
        p99_ms: ms(p.p99),
        p999_ms: ms(p.p999),
        max_ms: ms(p.max),
    }
}

/// Comma-separated values, trimmed, empty ones dropped.
fn csv(v: Option<&String>) -> Vec<String> {
    v.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

impl ApiBackend {
    /// REQ: CLD-904, CLU-004 (T36.10b step b3) - a DNS provider whose latest call failed: degraded only.
    /// A deleted entry's failure goes with it (the engine drops slots of names no longer configured).
    /// REQ: CLD-904 (T36.10b step b5) - and a delegated provider whose CNAME this node checked and
    /// found missing or wrong: degraded only too.
    fn dns_provider_reasons(&self) -> Vec<wrendns_api::model::HealthReason> {
        let cfg = self.src.config.load();
        let names: Vec<String> = cfg
            .dns_provider
            .iter()
            .map(|p| p.name.to_string())
            .collect();
        let mut out = crate::health::dns_provider_reasons(
            &crate::dns_provider::engine::engine().failures_among(&names),
        );
        out.extend(crate::health::dns_delegation_reasons(
            &crate::dns_provider::delegation::failures_among(&cfg),
        ));
        // REQ: DSC-915, CLU-004 (T36.10e) - a public address record that could not be written.
        out.extend(crate::health::dynamic_dns_reasons(
            &crate::dynamic_dns::worker().failures(&cfg, crate::dynamic_dns::Kind::Wan),
        ));
        // REQ: CLD-903, CLU-004 (T36.10d) - a certificate that is late or about to end.
        out.extend(crate::health::certificate_reasons(
            crate::acme::worker().health(
                &self.src,
                i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX),
            ),
        ));
        // REQ: DSC-917, CLU-004 (T36.10f) - and a published name.
        // REQ: API-917 (ADR-1237) - companions that set their own names and need an administrator.
        out.extend(crate::name_grants::upkeep::health_reasons(
            &self.src,
            wrendns_verdict::unix_now(),
        ));
        out.extend(crate::health::public_name_reasons(
            &crate::dynamic_dns::worker().failures(&cfg, crate::dynamic_dns::Kind::Name),
        ));
        out
    }

    /// The latency keys `by` breaks down into, with their names.
    fn latency_keys(&self, by: LatencyBy) -> Vec<(String, LatencyKey)> {
        match by {
            LatencyBy::Path => AnswerPath::ALL
                .into_iter()
                .flat_map(|p| {
                    Proto::ALL.into_iter().map(move |proto| {
                        (
                            format!("{}/{}", p.label(), proto.label()),
                            LatencyKey::Total(p, proto),
                        )
                    })
                })
                .collect(),
            LatencyBy::Qtype => (0..=QTYPES.len())
                .map(|i| {
                    let key = QTYPES.get(i).map_or("other", |(_, n)| n);
                    (key.to_owned(), LatencyKey::Qtype(i))
                })
                .collect(),
            LatencyBy::Stage => vec![("upstream".to_owned(), LatencyKey::StageUpstream)],
            LatencyBy::Upstream => {
                let router = Arc::clone(&self.src.pipeline.current().router);
                let ups = self.src.pipeline.telemetry.upstreams();
                router
                    .upstreams()
                    .iter()
                    // REQ: OBS-005 (ADR-1208) — one never counted has no row.
                    .map(|u| {
                        let number = ups.number(&u.name).unwrap_or(u16::MAX);
                        (u.name.clone(), LatencyKey::Upstream(number))
                    })
                    .collect()
            }
        }
    }

    /// Count buckets at `step`: seconds from memory; minutes from the rollup database
    /// overlaid with memory (memory is fresher); hours and days from the rollup database,
    /// or summed from memory minutes when it isn't available.
    fn counts(&self, step: Step, from_s: u64, to_s: u64) -> Vec<(u64, Counts)> {
        let mem = |res| {
            self.src
                .pipeline
                .telemetry
                .aggregates()
                .series(res, from_s, to_s)
        };
        let db = self.src.rollups.as_ref();
        let stored = |level| {
            db.map(|d| {
                d.range(level, from_s, to_s).unwrap_or_else(|e| {
                    tracing::warn!("rollups: {e}");
                    Vec::new()
                })
            })
        };
        match step {
            Step::Second => mem(Resolution::Second),
            Step::Minute => {
                let live = mem(Resolution::Minute);
                let Some(old) = stored(Level::Minute) else {
                    return live;
                };
                let mut by: std::collections::BTreeMap<u64, Counts> = old.into_iter().collect();
                by.extend(live);
                by.into_iter().collect()
            }
            Step::Hour | Step::Day => {
                let level = if step == Step::Hour {
                    Level::Hour
                } else {
                    Level::Day
                };
                stored(level).unwrap_or_else(|| {
                    let width = level.width_s();
                    let mut by = std::collections::BTreeMap::<u64, Counts>::new();
                    for (start, c) in mem(Resolution::Minute) {
                        merge(by.entry(start - start % width).or_default(), &c);
                    }
                    by.into_iter().collect()
                })
            }
        }
    }

    /// REQ: OBS-027 — the window's bad-answer clients and names: stored hours from the rollups,
    /// the current hour (and the previous one until it's stored) from memory, summed per key;
    /// and how many hours that covers. No client list at privacy level 2 and above.
    fn bad_lists(
        &self,
        q: &wrendns_api::attribution::PartQuery,
        privacy: u8,
    ) -> (Vec<TopItem>, Vec<TopItem>, u64) {
        use wrendns_telemetry::agg::BadTop;
        let (client_list, name_list) = if q.latency {
            (BadTop::SlowClient, BadTop::SlowName)
        } else {
            (BadTop::ServfailClient, BadTop::ServfailName)
        };
        let db = self.src.rollups.as_ref();
        let (current, previous) = {
            let agg = self.src.pipeline.telemetry.aggregates();
            (agg.current_hour_start(), agg.previous_hour_start())
        };
        let prev_live =
            previous.filter(|h| db.is_none_or(|d| !d.has_hour_tops(*h).unwrap_or(false)));
        let in_window = |h: u64| h >= q.from_s - q.from_s % 3600 && h < q.to_s;
        let stored_to = q.to_s.min(prev_live.unwrap_or(current));
        // Space-Saving's lists are kept per hour: read more than asked, so the summed heaviest
        // are among them.
        let n = (q.limit * 2).max(20);
        let mut out = [
            std::collections::BTreeMap::<String, (u64, u64)>::new(),
            std::collections::BTreeMap::new(),
        ];
        let mut hours = 0;
        for (i, which) in [client_list, name_list].into_iter().enumerate() {
            if i == 0 && privacy >= 2 {
                continue;
            }
            if let Some(d) = db {
                match d.top_range(q.from_s, stored_to, which.kind(), n) {
                    Ok((rows, h)) => {
                        hours = hours.max(h);
                        for r in rows {
                            let e = out[i].entry(r.key).or_default();
                            e.0 += r.count;
                            e.1 += r.error;
                        }
                    }
                    Err(e) => tracing::warn!("rollups: {e}"),
                }
            }
            let agg = self.src.pipeline.telemetry.aggregates();
            let mut live = Vec::new();
            if in_window(current) {
                live.push(wrendns_telemetry::agg::HourSel::Current);
            }
            if prev_live.is_some_and(in_window) {
                live.push(wrendns_telemetry::agg::HourSel::Previous);
            }
            for sel in live {
                for t in agg.bad_top(which, sel, n) {
                    let e = out[i].entry(t.key).or_default();
                    e.0 += t.count;
                    e.1 += t.error;
                }
            }
        }
        hours += u64::from(in_window(current)) + u64::from(prev_live.is_some_and(in_window));
        let [clients, names] = out;
        let items = |m: std::collections::BTreeMap<String, (u64, u64)>, named: bool| {
            let mut v: Vec<TopItem> = m
                .into_iter()
                .map(|(key, (count, error_bound))| TopItem {
                    name: if named {
                        key.parse::<IpAddr>()
                            .ok()
                            .and_then(|ip| self.client_name(ip))
                    } else {
                        None
                    },
                    key,
                    count,
                    error_bound,
                    groups: Vec::new(),
                    by_status: None,
                })
                .collect();
            v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
            v.truncate(q.limit);
            v
        };
        (items(clients, true), items(names, false), hours)
    }

    /// List names of the active snapshot, by list ID.
    fn list_names(&self) -> Vec<String> {
        self.src
            .pipeline
            .filter
            .load()
            .as_ref()
            .and_then(|f| f.matcher.snapshot().cloned())
            .map(|s| s.manifest.lists.iter().map(|l| l.name.clone()).collect())
            .unwrap_or_default()
    }
}

/// REQ: FLT-010 (T7.10) — the group's schedules that are on at `now`.
fn schedules_on(cfg: &wrendns_config::Config, group: &str, now: i64) -> Vec<String> {
    let Some(g) = cfg.group.iter().find(|x| x.name.as_str() == group) else {
        return Vec::new();
    };
    wrendns_config::schedule::compile(cfg)
        .into_iter()
        .filter(|s| g.schedules.iter().any(|n| n.as_str() == s.name) && s.is_on(now))
        .map(|s| s.name)
        .collect()
}

/// REQ: FLT-013 (ADR-067) — a decision's list and kind for query-log rows. A quick rule is
/// named by its note (else its domain) and whom it applies to; one that no longer exists says so.
pub(crate) fn rule_labels(
    rule: Option<wrendns_telemetry::event::Rule>,
    lists: &[String],
    quick: &wrendns_policy::QuickRules,
    schedules: &[(u16, String)],
) -> (Option<String>, Option<String>) {
    use wrendns_telemetry::event::RuleKind;
    let Some(x) = rule else { return (None, None) };
    // REQ: FLT-015 (T7.20) — an answer address refused.
    if x.kind == RuleKind::AnswerIp {
        return (
            Some("answer address (rebinding protection or a blocked range)".to_owned()),
            Some("answer_ip".to_owned()),
        );
    }
    // REQ: FLT-010 (T7.10) — a block-everything schedule.
    if x.kind == RuleKind::Schedule {
        let name = schedules.iter().find(|(r, _)| *r == x.list).map_or_else(
            || "a schedule (since removed)".to_owned(),
            |(_, n)| format!("schedule {n}"),
        );
        return (Some(name), Some("schedule".to_owned()));
    }
    if x.kind == RuleKind::Quick {
        let list = quick.by_ref(x.list).map_or_else(
            || "a quick rule (since removed)".to_owned(),
            |q| {
                let what = q.label();
                if q.targets.is_empty() {
                    format!("quick rule: {what}")
                } else {
                    format!("quick rule: {what} ({})", q.targets.join(", "))
                }
            },
        );
        let kind = if x.allow {
            "quick allow"
        } else {
            "quick block"
        };
        return (Some(list), Some(kind.to_owned()));
    }
    let list = lists
        .get(usize::from(x.list))
        .cloned()
        .unwrap_or_else(|| format!("#{}", x.list));
    let kind = if x.allow { "allow" } else { x.kind.label() };
    (Some(list), Some(kind.to_owned()))
}

/// REQ: OBS-023 (T12.3, ADR-112) — days since an enabled URL list's content last changed, when
/// longer than its limit (the list's `stale_after_days`, else `[filter]`'s; 0 = never). Files
/// and inline rules change when you change them: never stale.
fn stale_days(
    filter: &wrendns_config::FilterConfig,
    l: &wrendns_config::FilterList,
    last_changed: Option<u64>,
) -> Option<u64> {
    let limit = u64::from(l.stale_after_days.unwrap_or(filter.stale_after_days));
    if !l.enabled || l.url.is_none() || limit == 0 {
        return None;
    }
    let days = crate::pipeline::unix_now().saturating_sub(last_changed?) / 86_400;
    (days >= limit).then_some(days)
}

/// REQ: OBS-003 (T24.34, ADR-1013) — the live tail's `client`: several, comma-separated; a router
/// name (`hostname:<label>`) becomes the addresses the router gave it now (at most
/// `MAX_WORKLOAD_ADDRESSES`, in address order). A router name no address carries leaves nothing, so
/// the filter is a sentinel no event matches (as in the log search).
fn resolve_tail_client(client: &str, clients: &wrendns_policy::clients::ClientTable) -> String {
    let mut out: Vec<String> = Vec::new();
    for t in client.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        if wrendns_policy::clients::is_router_key(t) {
            let mut v = clients.router_name_addresses(&t[9..].to_ascii_lowercase());
            v.sort();
            v.truncate(MAX_WORKLOAD_ADDRESSES);
            out.extend(v.iter().map(ToString::to_string));
        } else {
            out.push(t.to_owned());
        }
    }
    if out.is_empty() {
        "::ffff:0.0.0.0".into()
    } else {
        out.join(",")
    }
}

/// REQ: FLT-017 — most pod addresses one workload's query-log search covers.
const MAX_WORKLOAD_ADDRESSES: usize = 64;

/// REQ: OBS-003 (T24.34, ADR-1013) — most clients (tokens) and most addresses one query-log
/// search may name, with `client` listing several.
const MAX_CLIENT_TOKENS: usize = 100;
const MAX_CLIENT_ADDRESSES: usize = 256;

/// REQ: FLT-017, FLT-006, OBS-003, OBS-907 (#352) — resolved addresses for a comma-separated
/// `client` value.
struct ResolvedClients {
    any: Vec<[u8; 16]>,
    direct: Vec<[u8; 16]>,
    workloads: Vec<Box<str>>,
    truncated: bool,
}

fn canonical_ip(raw: [u8; 16]) -> IpAddr {
    let v6 = std::net::Ipv6Addr::from(raw);
    v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
}

/// REQ: FLT-017, FLT-006, OBS-003, OBS-907 (#352) — resolves client tokens (IPs,
/// `hostname:<label>`, or Kubernetes workloads `namespace/kind/name` / analytics keys) against
/// the current router-name and workload tables for `[from_us, to_us]`.
fn resolve_client_tokens(
    clients: &wrendns_policy::clients::ClientTable,
    table: &wrendns_policy::workloads::WorkloadTable,
    tokens: &[&str],
    from_us: u64,
    to_us: u64,
) -> Result<ResolvedClients, Problem> {
    if tokens.len() > MAX_CLIENT_TOKENS {
        return Err(
            Problem::invalid(format!("`client`: at most {MAX_CLIENT_TOKENS} clients"))
                .hint("Pick a group or fewer devices."),
        );
    }
    let until_s = if to_us == 0 {
        u64::MAX
    } else {
        to_us / 1_000_000 + 1
    };
    let mut any: Vec<[u8; 16]> = Vec::new();
    let mut direct: Vec<[u8; 16]> = Vec::new();
    let mut workloads: Vec<Box<str>> = Vec::new();
    let mut truncated = false;
    for t in tokens {
        let mut ips: Vec<[u8; 16]> = Vec::new();
        if wrendns_policy::clients::is_router_key(t) {
            let mut v = clients.router_name_addresses(&t[9..].to_ascii_lowercase());
            v.sort();
            truncated |= v.len() > MAX_WORKLOAD_ADDRESSES;
            v.truncate(MAX_WORKLOAD_ADDRESSES);
            ips.extend(v.into_iter().map(mapped));
            direct.extend(ips.iter().copied());
        } else if let Some(text) = crate::kubernetes::workload_ref(t, table) {
            let mut v = table.addresses_of(&text, from_us / 1_000_000, until_s);
            truncated |= v.len() > MAX_WORKLOAD_ADDRESSES;
            v.truncate(MAX_WORKLOAD_ADDRESSES);
            ips.extend(v.into_iter().map(mapped));
            workloads.push(text.into());
        } else {
            let ip = t.parse::<IpAddr>().map_err(|_| {
                Problem::invalid(format!(
                    "`client`: `{t}` is not an IP address, a router name or a Kubernetes workload"
                ))
                .hint("Give addresses, `hostname:<label>`, or workloads as namespace/kind/name, comma-separated.")
            })?;
            ips.push(mapped(ip));
            direct.push(mapped(ip));
        }
        for ip in ips {
            if !any.contains(&ip) {
                any.push(ip);
            }
        }
    }
    if any.len() > MAX_CLIENT_ADDRESSES {
        truncated = true;
        any.truncate(MAX_CLIENT_ADDRESSES);
    }
    Ok(ResolvedClients {
        any,
        direct,
        workloads,
        truncated,
    })
}

fn qlog_filter(q: &QueryParams, from_us: u64, to_us: u64) -> Result<qlog::Filter, Problem> {
    let name = q
        .name
        .clone()
        .map(|n| match q.name_match.unwrap_or_default() {
            NameMatch::Substring => qlog::NameMatch::Substring(n),
            NameMatch::Exact => qlog::NameMatch::Exact(n),
            NameMatch::Suffix => qlog::NameMatch::Suffix(n),
            NameMatch::Glob => qlog::NameMatch::Glob(n),
            NameMatch::Regex => qlog::NameMatch::Regex(n),
        });
    let client_ip = match &q.client {
        None => None,
        Some(c) => Some(mapped(c.parse::<IpAddr>().map_err(|_| {
            Problem::invalid(format!(
                "`client`: `{c}` is not an IP address or a Kubernetes workload"
            ))
            .hint("Give an address, or a workload as namespace/kind/name (GET /api/v1/kubernetes/workloads).")
        })?)),
    };
    let status = csv(q.status.as_ref())
        .iter()
        .map(|s| {
            Status::ALL
                .into_iter()
                .find(|x| x.label() == s)
                .ok_or_else(|| {
                    let all: Vec<&str> = Status::ALL.iter().map(|x| x.label()).collect();
                    Problem::invalid(format!("`status`: unknown `{s}`"))
                        .hint(format!("One or more of: {}.", all.join(", ")))
                })
        })
        .collect::<Result<_, _>>()?;
    let qtype = csv(q.qtype.as_ref())
        .iter()
        .map(|t| {
            wrendns_proto::rtype::from_name(t)
                .ok_or_else(|| Problem::invalid(format!("`qtype`: unknown type `{t}`")))
        })
        .collect::<Result<_, _>>()?;
    let rcode = csv(q.rcode.as_ref())
        .iter()
        .map(|r| {
            rcode_value(r).ok_or_else(|| {
                Problem::invalid(format!("`rcode`: unknown `{r}`"))
                    .hint("Use names such as NOERROR, NXDOMAIN, SERVFAIL, REFUSED.")
            })
        })
        .collect::<Result<_, _>>()?;
    // REQ: OBS-003 (T26.7, ADR-1122 section 1) - `answer` lists addresses (as `client` does): the
    // answer dictionary and the block bloom find the rows, no scan of the window.
    let answer_any: Vec<[u8; 16]> = wrendns_api::parse_answer_filter(q.answer.as_deref())?
        .into_iter()
        .map(mapped)
        .collect();
    Ok(qlog::Filter {
        from_us,
        to_us,
        name,
        client_ip,
        answer_any,
        status,
        qtype,
        rcode,
        upstream: q.upstream,
        min_total_us: q.min_latency_ms.map(|v| v.saturating_mul(1000)),
        not: qlog::Not {
            name: q.name_not.unwrap_or(false),
            client: q.client_not.unwrap_or(false),
            status: q.status_not.unwrap_or(false),
            qtype: q.qtype_not.unwrap_or(false),
            rcode: q.rcode_not.unwrap_or(false),
        },
        ..qlog::Filter::default()
    })
}

type PreparedQueryFilter = (qlog::Filter, bool, Vec<Box<str>>, Vec<[u8; 16]>);

impl ApiBackend {
    fn own_node_key(&self) -> String {
        self.src
            .cluster
            .as_ref()
            .map_or_else(|| "local".to_owned(), |c| c.identity.meta.node_id.clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_query_row(
        &self,
        r: &qlog::Row,
        lists: &[String],
        groups: &[wrendns_policy::Group],
        quick: &wrendns_policy::QuickRules,
        schedules: &[(u16, String)],
        node: Option<&str>,
        id_prefix: &str,
    ) -> QueryRow {
        let (list, rule) = rule_labels(r.rule, lists, quick, schedules);
        QueryRow {
            // REQ: OBS-003 (#202) — stable identifier within the cluster/node log.
            id: r.pos.map(|c| format!("{id_prefix}:{}", c.encode())),
            time: format_us(r.ts_us),
            ts_unix_micros: r.ts_us,
            client: wrendns_telemetry::agg::client_text(r.client_ip),
            // REQ: API-010 — names are resolved now, from the address, so naming or
            // renaming a device relabels its history without rewriting the log.
            client_name: device_name_at(&self.src, r.client_ip, r.ts_us / 1_000_000),
            node: node.map(str::to_owned),
            group: groups.get(usize::from(r.group)).map(|g| g.name.to_string()),
            name: r.name.clone(),
            qtype: qtype_name(r.qtype),
            status: r.status.label().to_owned(),
            rcode: r.rcode.map(rcode_name),
            proto: r.proto.label().to_owned(),
            list,
            rule,
            total_ms: ms(u64::from(r.t_total_us)),
            upstream_ms: ms(u64::from(r.t_upstream_us)),
            response_bytes: r.resp_size,
            answers: r.answers,
            // REQ: OBS-902 (T26.7) - the one text form of `client`.
            answer: r.answer.map(wrendns_telemetry::agg::client_text),
            location: None,
            location_unavailable: None,
        }
    }

    /// One query-log directory, as an API page. `node` labels its rows (shipped logs).
    fn search_dir(
        &self,
        dir: &Path,
        filter: &qlog::Filter,
        limit: usize,
        cursor: Option<qlog::Cursor>,
        node: Option<&str>,
        id_prefix: &str,
    ) -> Result<QueryPage, Problem> {
        let opts = qlog::Options {
            threads: std::thread::available_parallelism().map_or(1, |n| n.get().min(4)),
            on_thread_start: Some(wrendns_net::background_thread),
        };
        let page = qlog::search_with(dir, filter, limit, cursor, &opts)
            .map_err(|e| Problem::internal(format!("query log: {e}")))?;
        let lists = self.list_names();
        let policy = &self.src.pipeline.current().policy;
        let groups = policy.clients.groups();
        let quick = Arc::clone(&policy.quick);
        let schedules = self.src.pipeline.schedules.load().names.clone();
        let items = page
            .rows
            .iter()
            .map(|r| self.build_query_row(r, &lists, groups, &quick, &schedules, node, id_prefix))
            .collect();
        Ok(QueryPage {
            items,
            next_cursor: page.next.map(|c| c.encode()),
            has_more: None,
            scanned: ScanStats {
                segments: page.stats.segments,
                blocks_read: page.stats.blocks_read,
                blocks_total: page.stats.blocks_total,
                rows_scanned: page.stats.rows_scanned,
            },
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        })
    }

    /// REQ: OBS-003 (#202) — searches one query-log directory oldest first strictly after `after`.
    fn search_dir_forward(
        &self,
        dir: &Path,
        filter: &qlog::Filter,
        limit: usize,
        after: Option<qlog::Cursor>,
        node: Option<&str>,
        id_prefix: &str,
    ) -> Result<QueryPage, Problem> {
        let opts = qlog::Options {
            threads: 1,
            on_thread_start: Some(wrendns_net::background_thread),
        };
        let page = qlog::search_forward_with(dir, filter, limit, after, &opts)
            .map_err(|e| Problem::internal(format!("query log: {e}")))?;
        let lists = self.list_names();
        let policy = &self.src.pipeline.current().policy;
        let groups = policy.clients.groups();
        let quick = Arc::clone(&policy.quick);
        let schedules = self.src.pipeline.schedules.load().names.clone();
        let items = page
            .rows
            .iter()
            .map(|r| self.build_query_row(r, &lists, groups, &quick, &schedules, node, id_prefix))
            .collect();
        Ok(QueryPage {
            items,
            next_cursor: page.high_water.map(|c| c.encode()),
            has_more: Some(page.has_more),
            scanned: ScanStats {
                segments: page.stats.segments,
                blocks_read: page.stats.blocks_read,
                blocks_total: page.stats.blocks_total,
                rows_scanned: page.stats.rows_scanned,
            },
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        })
    }

    /// This node's query log plus the logs shipped to it, newest first, paged with a
    /// federated cursor (one position per source; CLU-007).
    fn search_with_shipped(
        &self,
        filter: &qlog::Filter,
        limit: usize,
        cursor: Option<&str>,
        own: std::path::PathBuf,
        shipped: Vec<(String, std::path::PathBuf)>,
    ) -> Result<QueryPage, Problem> {
        use wrendns_api::federation::{self, Bounds, NodePage};
        let prev: Bounds = match cursor {
            None => Bounds::new(),
            Some(c) => federation::decode_cursor(Some(c)).ok_or_else(bad_cursor)?,
        };
        let own_key = self.own_node_key();
        let mut sources = vec![("self".to_owned(), own, None)];
        for (id, dir) in shipped {
            let label = self.site_of(&id);
            sources.push((format!("shipped:{id}"), dir, Some(label)));
        }
        let mut pages = Vec::new();
        for (key, dir, label) in sources {
            let Some(to) = federation::until(&prev, &key, filter.to_us) else {
                continue;
            };
            let mut f = filter.clone();
            f.to_us = to;
            let id_prefix = format!("{own_key}:{key}");
            let page = self.search_dir(&dir, &f, limit, None, label.as_deref(), &id_prefix)?;
            pages.push(NodePage {
                node: key,
                label: self.own_site(),
                page,
                asked: limit,
            });
        }
        Ok(federation::merge_queries(pages, limit, &prev))
    }

    /// REQ: OBS-003, CLU-007 (#202) — forward search over this node's query log plus shipped logs.
    fn search_with_shipped_forward(
        &self,
        filter: &qlog::Filter,
        limit: usize,
        after: Option<&str>,
        own: std::path::PathBuf,
        shipped: Vec<(String, std::path::PathBuf)>,
    ) -> Result<QueryPage, Problem> {
        use wrendns_api::federation::{self, ForwardBounds, NodePage};
        let prev: ForwardBounds = match after {
            None => ForwardBounds {
                start_us: filter.from_us,
                nodes: std::collections::BTreeMap::new(),
            },
            Some(c) => federation::decode_forward_cursor(c).ok_or_else(bad_cursor)?,
        };
        let own_key = self.own_node_key();
        let mut sources = vec![("self".to_owned(), own, None)];
        for (id, dir) in shipped {
            let label = self.site_of(&id);
            sources.push((format!("shipped:{id}"), dir, Some(label)));
        }
        let mut pages = Vec::new();
        for (key, dir, label) in sources {
            let saved = if key == "self" {
                prev.nodes.get("self").or_else(|| prev.nodes.get(&own_key))
            } else {
                prev.nodes.get(&key)
            };
            let src_after = match saved {
                None => None,
                Some(raw) => Some(qlog::Cursor::decode(raw).ok_or_else(bad_cursor)?),
            };
            let mut f = filter.clone();
            if src_after.is_none() {
                f.from_us = filter.from_us.max(prev.start_us);
            }
            let id_prefix = format!("{own_key}:{key}");
            let page =
                self.search_dir_forward(&dir, &f, limit, src_after, label.as_deref(), &id_prefix)?;
            pages.push(NodePage {
                node: key,
                label: self.own_site(),
                page,
                asked: limit,
            });
        }
        Ok(federation::merge_queries_forward(pages, limit, &prev))
    }

    fn prepare_query_filter(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
    ) -> Result<PreparedQueryFilter, Problem> {
        if self.src.qlog.is_none() {
            return Err(
                Problem::unavailable("the query log is off on this node").hint(
                    "Enable it with [telemetry.qlog] enabled = true (and privacy_level below 3).",
                ),
            );
        }
        // REQ: FLT-017 — `client` may name a Kubernetes workload (its text form or analytics
        // key): the search covers the addresses it held in the window.
        // REQ: FLT-006 (T24.9, ADR-973) — `client` may be `hostname:<label>`: the addresses a router
        // gave that name now (the query log's router-name filter).
        // REQ: OBS-003 (T24.34, ADR-1013) — `client` may list several, comma-separated (the
        // device picker): each is an address, a router name or a workload, resolved here to
        // addresses off the DNS path; `clientNot` keeps every other client.
        let tokens: Vec<&str> = q
            .client
            .as_deref()
            .map(|c| {
                c.split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let single_plain = tokens.len() == 1
            && tokens[0].parse::<IpAddr>().is_ok()
            && crate::kubernetes::workload_ref(tokens[0], &self.src.pipeline.workloads.load())
                .is_none();
        let resolve = !tokens.is_empty() && !single_plain;
        let mut filter = if resolve {
            let mut plain = q.clone();
            plain.client = None;
            qlog_filter(&plain, from_us, to_us)?
        } else {
            let mut one = q.clone();
            if let Some(t) = tokens.first() {
                one.client = Some((*t).to_owned());
            }
            qlog_filter(&one, from_us, to_us)?
        };
        let mut client_truncated = false;
        let mut workloads: Vec<Box<str>> = Vec::new();
        let mut direct: Vec<[u8; 16]> = Vec::new();
        if resolve {
            let snap = self.src.pipeline.current();
            let table = self.src.pipeline.workloads.load();
            let r = resolve_client_tokens(&snap.policy.clients, &table, &tokens, from_us, to_us)?;
            client_truncated = r.truncated;
            workloads = r.workloads;
            direct = r.direct;
            filter.client_any = r.any;
            if filter.client_any.is_empty() {
                filter.client_ip = Some(wrendns_telemetry::workload::key(&format!(
                    "client:{}",
                    tokens.join(",")
                )));
            }
        }
        if let Some(g) = &q.group {
            filter.group = Some(self.group_index(g)?);
        }
        Ok((filter, client_truncated, workloads, direct))
    }

    /// A cluster node's site (else its ID), for labelling shipped rows.
    fn site_of(&self, id: &str) -> String {
        let Some(c) = &self.src.cluster else {
            return id.to_owned();
        };
        c.members()
            .into_iter()
            .find(|m| m.node_id == id)
            .map(|m| m.site)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                c.identity
                    .registry()
                    .into_iter()
                    .find(|n| n.node_id == id)
                    .map(|n| n.site)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| id.to_owned())
    }

    /// This node's own site (else its ID; empty outside a cluster).
    fn own_site(&self) -> String {
        self.src.cluster.as_ref().map_or_else(String::new, |c| {
            let m = &c.identity.meta;
            if m.site.is_empty() {
                m.node_id.clone()
            } else {
                m.site.clone()
            }
        })
    }
}

/// REQ: FLT-017 — an address another workload held at the row's time isn't this one's.
/// Only for a plain match: a negated search already left out every address of the set.
fn filter_query_workloads(
    src: &Sources,
    items: &mut Vec<QueryRow>,
    workloads: &[Box<str>],
    direct: &[[u8; 16]],
    q: &QueryParams,
) {
    if !workloads.is_empty() && !q.client_not.unwrap_or(false) {
        let spans: Vec<_> = workloads
            .iter()
            .filter_map(|w| workload_spans(src, w))
            .flatten()
            .collect();
        items.retain(|r| {
            let Ok(ip) = r.client.parse::<IpAddr>() else {
                return false;
            };
            let (ip, ts) = (mapped(ip), r.ts_unix_micros / 1_000_000);
            direct.contains(&ip)
                || spans
                    .iter()
                    .any(|(a, f, t)| *a == ip && *f <= ts && ts < *t)
        });
    }
}

/// REQ: UPS-013 (T24.31, ADR-997) — this node's own addresses, for the `source` suggestions:
/// up interfaces only, no loopback, no link-local, each with the network it is in.
fn node_addresses() -> Vec<wrendns_api::model::NodeAddress> {
    let mut out: Vec<_> = wrendns_net::local_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.up && !a.ip.is_loopback() && !a.ip.is_multicast())
        .filter(|a| match a.ip {
            std::net::IpAddr::V4(v) => !v.is_link_local(),
            std::net::IpAddr::V6(v) => v.segments()[0] & 0xffc0 != 0xfe80,
        })
        .map(|a| wrendns_api::model::NodeAddress {
            interface: a.iface,
            address: a.ip.to_string(),
            network: wrendns_config::Cidr {
                addr: a.ip,
                prefix: a.prefix,
            }
            .network()
            .to_string(),
        })
        .collect();
    out.sort_by(|a, b| (&a.interface, &a.address).cmp(&(&b.interface, &b.address)));
    out
}

fn bad_cursor() -> Problem {
    Problem::invalid("`cursor`: not a cursor from this API")
        .hint("Pass the nextCursor value from the previous page unchanged.")
}

impl ApiBackend {
    /// REQ: FLT-902 (T24.29) - the profile list's columns: what the group filters by category, the
    /// safe-search engines, and who it applies to.
    fn with_profile_columns(
        &self,
        mut info: GroupInfo,
        cfg: &wrendns_config::Config,
        networks: &[wrendns_api::model::NetworkInfo],
        identities: &std::collections::HashMap<String, wrendns_api::model::DeviceIdentity>,
    ) -> GroupInfo {
        let managed = managed_names(&self.src);
        info.filter_scope = wrendns_config::categories::summary(
            cfg.group
                .iter()
                .find(|g| g.name.as_str() == info.name)
                .and_then(|g| g.content.as_ref()),
        );
        info.sources =
            crate::profiles::group_sources(cfg, networks, identities, &info.name, &|n| {
                Some(
                    if managed.iter().any(|m| m == n) {
                        "api"
                    } else {
                        "file"
                    }
                    .to_owned(),
                )
            });
        info
    }
}

/// REQ: DNS-901 (T36.2) - each listener's known-ID gate and the facts it was bound with (admin fields
/// included: the caller strips them for anyone else). Also what a member answers to the per-node read
/// of T27.14g0.
pub(crate) fn listener_access(
    cfg: &wrendns_config::Config,
) -> Vec<wrendns_api::model::ListenerAccess> {
    cfg.listen
        .iter()
        .map(|l| {
            // REQ: DNS-901 — what the socket does, and the facts it was bound with.
            let host = crate::gate_host::facts_for(l);
            wrendns_api::model::ListenerAccess {
                listener: format!("{}://{}", label(&l.proto), l.addr),
                require_client_id: crate::gate_host::effective_gate(l),
                setting: match l.require_client_id {
                    None => "unset",
                    Some(true) => "true",
                    Some(false) => "false",
                }
                .to_owned(),
                gated_by_default: l.gated_by_default(host),
                public_address: wrendns_config::is_public_address(l.addr.ip()),
                wildcard_bind: wrendns_config::is_wildcard(l.addr.ip()),
                default_on: l.default_gate(host).on(),
                default_reason: l.default_gate(host).describe().to_owned(),
                public_exposure: l.default_gate(host).public_exposure(),
                can_carry_key: l.proto.needs_tls(),
                tls_cert: l.tls.as_ref().map(|t| t.cert.as_str().to_owned()),
                tls_key: l.tls.as_ref().map(|t| t.key.as_str().to_owned()),
                path: l.path.as_ref().map(|p| p.as_str().to_owned()),
                max_connections: l.max_connections,
                max_connections_per_address: l.max_connections_per_address,
                proxy_protocol: Some(l.proxy_protocol),
                certificate: l.certificate.as_ref().map(ToString::to_string),
                ui: l.ui,
                tls_cert_name: l.tls.as_ref().and_then(|t| {
                    t.cert
                        .as_str()
                        .rsplit(['/', '\\'])
                        .next()
                        .map(str::to_owned)
                }),
            }
        })
        .collect()
}

/// REQ: API-902 (T27.14f) - how the web UI and API are served, as `system/info` reports it to admins.
pub(crate) fn api_info(cfg: &wrendns_config::Config) -> wrendns_api::model::ApiInfo {
    wrendns_api::model::ApiInfo {
        listen: cfg.api.listen.to_string(),
        scheme: if cfg.api.tls.is_some() {
            "https"
        } else {
            "http"
        }
        .to_owned(),
        certificate: cfg.api.tls.as_ref().map(|t| match &t.cert {
            Some(c) if !t.self_signed => c
                .as_str()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_owned(),
            _ => "self-signed".to_owned(),
        }),
        trusted_proxies: cfg
            .api
            .trusted_proxies
            .iter()
            .map(ToString::to_string)
            .collect(),
        http_redirect: cfg.api.http_redirect.map(|a| a.to_string()),
        public_url: cfg.api.public_url.as_ref().map(|u| u.as_str().to_owned()),
        companion_origins: cfg
            .api
            .companion_origins
            .iter()
            .map(|o| {
                wrendns_config::normalize_companion_origin(o.as_str())
                    .unwrap_or_else(|_| o.as_str().to_owned())
            })
            .collect(),
    }
}

/// REQ: OBS-902 (T26.7, ADR-1122 section 1) - whether rows written now carry the address the answer
/// pointed at: the log is on (`qlog_on`: the writer runs), `[telemetry.qlog] record_answers` is on and
/// the privacy level is 0.
fn records_answers(qlog_on: bool, cfg: &wrendns_config::Config) -> bool {
    qlog_on && cfg.telemetry.qlog.record_answers && cfg.telemetry.qlog.privacy_level == 0
}

/// The state-store key of an admin's dismissal of the query-log answers notice (node-local).
fn answers_notice_key(admin: &str) -> String {
    format!("notice-dismissed:query_log_answers:{admin}")
}

impl Backend for ApiBackend {
    fn answers_notice_pending(&self, admin: &str) -> bool {
        // REQ: OBS-902 (T26.7, ADR-1122 section 2) - shown while rows keep answers and this admin has
        // not dismissed it.
        let cfg = self.src.config.load();
        records_answers(self.src.qlog.is_some(), &cfg)
            && self.src.auth.get().is_some_and(|a| {
                a.state()
                    .meta_get(&answers_notice_key(admin))
                    .is_ok_and(|v| v.is_none())
            })
    }

    fn dismiss_notice(&self, id: &str, admin: &str) -> Result<(), Problem> {
        if id != "query_log_answers" {
            return Err(Problem::not_found(format!("no notice `{id}`")));
        }
        let auth = self
            .src
            .auth
            .get()
            .ok_or_else(|| Problem::unavailable("the account store is not ready"))?;
        auth.state()
            .meta_set(&answers_notice_key(admin), Some("1"))
            .map_err(|e| Problem::internal(format!("saving the dismissal: {e}")))
    }

    fn system_info(&self) -> SystemInfo {
        let cfg = self.src.config.load();
        let snap = self
            .src
            .pipeline
            .filter
            .load()
            .as_ref()
            .and_then(|f| f.matcher.snapshot().cloned());
        let node = crate::http::node_name(&cfg);
        let started_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros())
            .saturating_sub(self.src.started.elapsed().as_micros());
        SystemInfo {
            version: crate::build_info::VERSION.to_owned(),
            build: crate::build_info::api(),
            update: self
                .src
                .update
                .lock()
                .map_or_else(|e| e.into_inner().clone(), |u| u.clone()),
            node,
            role: label(&cfg.node.role),
            uptime_seconds: self.src.started.elapsed().as_secs(),
            started_at: format_us(u64::try_from(started_us).unwrap_or(0)),
            starts: crate::datadir::runs().starts,
            unclean_starts: crate::datadir::runs().unclean,
            listeners: cfg
                .listen
                .iter()
                .map(|l| format!("{}://{}", label(&l.proto), l.addr))
                .collect(),
            // REQ: DNS-901 (T36.2) — the known-ID gate of each listener.
            listener_access: listener_access(&cfg),
            query_log: self.src.qlog.is_some(),
            // REQ: OBS-902 (T26.7, ADR-1122 section 1) - rows written now carry the answer address.
            record_answers: records_answers(self.src.qlog.is_some(), &cfg),
            answers_notice: false,
            filter_snapshot: snap.as_ref().map(|s| s.manifest.version),
            filter_names: snap.as_ref().map_or(0, |s| {
                let st = &s.manifest.stats;
                st.subtree_names + st.exact_names + st.subdomains_names
            }),
            client_ips_masked: self.src.masked_clients().map(|m| {
                wrendns_api::model::MaskedClients {
                    share_percent: m.share_percent,
                    sources: m.sources,
                    queries: m.queries,
                    window_start: format_us(m.window_start_s.saturating_mul(1_000_000)),
                }
            }),
            cluster: self.src.cluster.as_deref().map(crate::cluster::info),
            // REQ: UPS-013 (T24.31) — the addresses an upstream's `source` can name.
            addresses: node_addresses(),
            // REQ: API-902 (T27.14f) - how the web UI and API are served (stripped for non-admins).
            api: Some(api_info(&cfg)),
            // REQ: OPS-010 — the web UI's banner when this node is in maintenance.
            maintenance: {
                let now = crate::maintenance::now_ms();
                self.src
                    .maintenance
                    .current(now)
                    .map(|w| crate::maintenance::api_window(&w.cluster_window(), now, None))
            },
        }
    }

    // REQ: CLU-008
    fn cluster(&self) -> wrendns_api::model::ClusterView {
        match &self.src.cluster {
            Some(c) => {
                let mut v = crate::cluster::view(c, &self.src.host);
                // REQ: CLU-013 — the rollout and the pin, in brief.
                v.rollout = crate::rollout::surface::summary(&self.src);
                // ADR-049, API-016 (T23.12) — where the configuration comes from, when it's Git.
                v.source = crate::gitsource::view(
                    &self.src.config.load(),
                    c.is_primary(),
                    Some(&self.src.secrets),
                );
                let cfg = self.src.config.load_full();
                // REQ: CLU-006 — settings in this node's file that the primary's replace.
                if crate::replication::follows_primary(&cfg) {
                    let ignored =
                        wrendns_config::shared::ignored_on_replica(&self.src.file_config.load());
                    v.checks.push(wrendns_api::model::ClusterCheck {
                        id: "node_settings".into(),
                        ok: ignored.is_empty(),
                        summary: if ignored.is_empty() {
                            "This node's file holds only node-local settings".into()
                        } else {
                            format!("Ignored in this node's file (the primary's apply): {}", ignored.join(", "))
                        },
                        fix: (!ignored.is_empty()).then(|| {
                            "Remove them from this node's file, or mark records that should stay on this node with node_only = true.".to_owned()
                        }),
                    });
                    v.healthy = v.checks.iter().all(|c| c.ok);
                }
                v.conflicts = crate::replication::conflicts(&cfg)
                    .into_iter()
                    .map(|k| wrendns_api::model::ClusterConflict {
                        epoch: k.epoch,
                        seq: k.seq,
                        published_at: format_us(k.created_ms.saturating_mul(1000)),
                        detected_at: format_us(k.detected_ms.saturating_mul(1000)),
                        new_primary: k.new_primary,
                        changed: k.changed,
                    })
                    .collect();
                v
            }
            None => wrendns_api::model::ClusterView {
                enabled: false,
                cluster_id: None,
                name: None,
                this_node: None,
                newest_config_seq: 0,
                healthy: true,
                checks: Vec::new(),
                nodes: Vec::new(),
                events: Vec::new(),
                authority: None,
                conflicts: Vec::new(),
                failover: None,
                source: None,
                rollout: None,
                // T6.11 — a standalone node still shows its machine.
                host: crate::host::report(self.src.host.latest(), &self.src.host.history(), None),
            },
        }
    }

    // REQ: API-007 (T6.7, ADR-063; T23.9, ADR-903 §8)
    fn backup_create(
        &self,
        include_qlog: bool,
        passphrase: Option<zeroize::Zeroizing<String>>,
    ) -> Result<wrendns_api::BackupOutput, Problem> {
        let cfg = self.src.config.load_full();
        let data = std::path::PathBuf::from(cfg.node.data_dir.as_str());
        if include_qlog && crate::backup::qlog_bytes(&data) > crate::backup::API_QLOG_MAX {
            return Err(Problem::invalid(format!(
                "the query log is over {} MiB, more than the API builds in memory: use `wrendns backup create --include-qlog` on the node",
                crate::backup::API_QLOG_MAX >> 20
            )));
        }
        let export = match passphrase {
            Some(pass) => {
                // REQ: API-007 (ADR-966 §7) — the `secrets_exported` alert is evaluated on the
                // primary from its own audit log, so a backup with secrets is made there: the
                // secrets are replicated, the content is the same.
                if self.src.cluster.as_ref().is_some_and(|c| !c.is_primary()) {
                    return Err(Problem::new(
                        Code::Conflict,
                        "this node is a replica: a backup with a passphrase is made on the primary",
                    )
                    .hint("Make it on the primary node (the secrets are replicated, so it holds the same ones), or make a backup without a passphrase here."));
                }
                // REQ: API-007 — refused before the secrets are read and the databases copied.
                if crate::backup::kdf_busy() {
                    return Err(busy_problem());
                }
                let crate::backup::Exported {
                    rows,
                    unreadable,
                    pem_kept,
                    reserved_kept,
                } = self.src.secrets.export_rows().map_err(|why| {
                        Problem::new(wrendns_api::problem::Code::SecretsLocked, format!("the stored secrets can't be read, so none can be backed up: {why}"))
                            .hint("Fix the node's secrets key (docs/secrets.md), or make the backup without a passphrase.")
                    })?;
                Some(crate::backup::SecretsExport {
                    passphrase: pass,
                    rows,
                    unreadable,
                    pem_kept,
                    reserved_kept,
                })
            }
            None => None,
        };
        let name = crate::backup::default_name(cfg.node.name.as_str());
        let tmp = data.join(format!(
            ".backup-api-{}-{}.ttbk",
            std::process::id(),
            self.now_unix_seconds()
        ));
        let made = crate::backup::create_with(
            &self.src.config_files,
            &cfg,
            include_qlog,
            &tmp,
            export.as_ref(),
        );
        let made = match made {
            Ok(m) => m,
            Err(crate::backup::BackupError::Busy) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(busy_problem());
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(Problem::internal(format!("backup failed: {e}")));
            }
        };
        let bytes = std::fs::read(&tmp).map_err(|e| e.to_string());
        let _ = std::fs::remove_file(&tmp);
        let bytes = bytes.map_err(|e| Problem::internal(format!("backup failed: {e}")))?;
        tracing::info!(
            bytes = bytes.len(),
            secrets_included = made.secrets.included,
            secrets = made.secrets.count,
            "backup downloaded through the API"
        );
        Ok(wrendns_api::BackupOutput {
            name: name.display().to_string(),
            bytes,
            secrets_included: made.secrets.included,
            secrets_count: made.secrets.count,
            warnings: made.warnings,
        })
    }

    // REQ: OPS-011 (ADR-156) — a support package, and its map for one download.
    fn support_package(
        &self,
        req: &wrendns_api::model::SupportPackageRequest,
        dry_run: bool,
    ) -> Result<wrendns_api::SupportPackageOutput, Problem> {
        if req.cluster {
            return Err(
                Problem::invalid("`cluster`: this node isn't part of a cluster")
                    .hint("Leave `cluster` out to make this node's own package."),
            );
        }
        crate::support::build(self, req, dry_run)
    }

    // REQ: OPS-011 (ADR-172) — this node's part of a cluster package, for the node that asked.
    fn support_part(
        &self,
        req: &wrendns_api::model::SupportCollectRequest,
    ) -> Result<Vec<u8>, Problem> {
        crate::support::part(self, req)
    }

    fn support_map(&self, id: &str) -> Option<String> {
        crate::support::take_map(id)
    }

    // REQ: AGT-002 — the promotion checks without promoting.
    fn promote_plan(
        &self,
        req: &wrendns_api::model::PromoteRequest,
    ) -> Result<wrendns_api::model::PromotePlan, Problem> {
        let c = self
            .src
            .cluster
            .as_ref()
            .ok_or_else(|| Problem::unavailable("this node isn't in a cluster"))?;
        let cfg = self.src.config.load_full();
        let gitops_source = crate::replication::gitops_capable(&cfg);
        let (epoch, emergency) = crate::cluster::promote_plan(c, gitops_source, req.emergency)
            .map_err(|e| Problem::new(wrendns_api::problem::Code::Conflict, e))?;
        let impact = if emergency {
            format!(
                "This node would become an emergency primary at epoch {epoch}: every node follows it, and the configuration stays at its last version until a Git-managed node takes over."
            )
        } else {
            format!(
                "This node would become the primary at epoch {epoch}: it publishes the configuration from the last version it applied, every node follows it, and an old primary that comes back steps down."
            )
        };
        // REQ: CLU-005 (ADR-1130, 3f) - in manual mode the plan says which replica the primary named.
        let impact = match crate::cluster::fallback_advice(&c.members(), &c.identity.meta.node_id) {
            Some(advice) => format!("{impact} {advice}"),
            None => impact,
        };
        // REQ: CLU-903, API-901 (T51.6) — promotion preview states DHCP impact when enabled.
        let impact = if cfg.dhcp.enabled {
            format!(
                "{impact} DHCP: promoting this node makes it the active DHCP allocator after the short safety wait (W); if its lease store is not checked, new devices wait up to Wl while existing clients keep renewing."
            )
        } else {
            impact
        };
        Ok(wrendns_api::model::PromotePlan {
            applied: false,
            epoch,
            emergency,
            impact,
        })
    }

    // REQ: CLU-005 (ADR-051)
    fn promote(
        &self,
        req: wrendns_api::model::PromoteRequest,
        by: String,
    ) -> Result<wrendns_api::model::ClusterView, Problem> {
        let c = self
            .src
            .cluster
            .as_ref()
            .ok_or_else(|| Problem::unavailable("this node isn't in a cluster"))?;
        let cfg = self.src.config.load_full();
        let gitops_source = crate::replication::gitops_capable(&cfg);
        crate::cluster::promote(c, gitops_source, req.emergency)
            .map_err(|e| Problem::new(wrendns_api::problem::Code::Conflict, e))?;
        tracing::info!(by = %by, "promoted to cluster primary through the API");
        Ok(self.cluster())
    }

    // REQ: OBS-004, `spec/06` §3 — live windows from memory, longer ranges from rollups.
    // REQ: CLU-007 (T9.3) — shipped minutes, in the requested step (minutes are kept 7 days).
    fn shipped_timeseries(
        &self,
        step: Step,
        from_s: u64,
        to_s: u64,
        live: &[String],
    ) -> Vec<TimeBucket> {
        let width = match step {
            Step::Second => return Vec::new(),
            Step::Minute => 60,
            Step::Hour => 3600,
            Step::Day => 86_400,
        };
        let Some(db) = self.src.rollups.as_ref() else {
            return Vec::new();
        };
        let rows = db.shipped_range(from_s, to_s, live).unwrap_or_else(|e| {
            tracing::warn!("rollups: {e}");
            Vec::new()
        });
        let mut by = std::collections::BTreeMap::<u64, Counts>::new();
        for (start, c) in rows {
            merge(by.entry(start - start % width).or_default(), &c);
        }
        time_buckets(&self.src, by.into_iter().collect())
    }

    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        time_buckets(&self.src, self.counts(step, from_s, to_s))
    }

    // REQ: OBS-030 (ADR-130) — this node's exemplar ring, newest first, with upstream names.
    fn exemplars(
        &self,
        from_us: u64,
        to_us: u64,
        path: Option<&str>,
    ) -> Vec<wrendns_api::latency_heatmap::LatencyExemplar> {
        let paths = wrendns_telemetry::Path::ALL;
        let want = path.and_then(|p| paths.iter().position(|x| x.label() == p));
        if path.is_some() && want.is_none() {
            return Vec::new();
        }
        self.src
            .traces
            .recent(from_us, to_us, want)
            .into_iter()
            .map(|x| {
                let mut trace = String::with_capacity(32);
                for b in x.trace {
                    use std::fmt::Write as _;
                    let _ = write!(trace, "{b:02x}");
                }
                wrendns_api::latency_heatmap::LatencyExemplar {
                    trace_id: trace,
                    time: wrendns_api::time::format_us(x.ts_us),
                    ts_unix_micros: x.ts_us,
                    latency_us: x.value_us,
                    path: paths.get(x.path).map_or("other", |p| p.label()).to_owned(),
                    upstream: x.upstream.map(|n| n.to_string()),
                    node: None,
                }
            })
            .collect()
    }

    // REQ: OBS-029 (ADR-129) — a device's or a name's hours on this node, from the stored top
    // lists and, for the current hour (and the previous one until it's stored), memory's.
    // REQ: OBS-034 — how far back the query log reaches.
    fn qlog_retention_days(&self) -> u32 {
        self.src.config.load().telemetry.qlog.retention_days
    }
    fn qlog_privacy_level(&self) -> u8 {
        self.src.config.load().telemetry.qlog.privacy_level
    }

    fn heatmap_key(
        &self,
        q: &wrendns_api::heatmap::KeyQuery,
    ) -> Result<wrendns_api::heatmap::KeyPart, Problem> {
        use wrendns_telemetry::agg::HourSel;
        let privacy = self.src.config.load().telemetry.qlog.privacy_level;
        let hidden = (q.kind == "name" && privacy >= 1) || (q.kind == "client" && privacy >= 2);
        if hidden {
            return Err(Problem::new(
                wrendns_api::problem::Code::PrivacyLevel,
                format!(
                    "the query log's privacy level ({privacy}) hides {}s",
                    q.kind
                ),
            )
            .hint("The network heatmap works at every level."));
        }
        let (stored_kind, mem_kind) = match (q.kind.as_str(), q.blocked) {
            ("client", _) => ("clients", wrendns_telemetry::agg::TopKind::Clients),
            (_, true) => ("blocked", wrendns_telemetry::agg::TopKind::Blocked),
            _ => ("domains", wrendns_telemetry::agg::TopKind::Domains),
        };
        let n = usize::try_from((q.to_s - q.from_s).div_ceil(3600)).unwrap_or(0);
        let mut part = wrendns_api::heatmap::KeyPart {
            values: vec![0; n],
            covered: vec![true; n],
        };
        let slot = |start: u64| -> Option<usize> {
            (start >= q.from_s)
                .then(|| usize::try_from((start - q.from_s) / 3600).ok())
                .flatten()
                .filter(|i| *i < n)
        };
        let same = |k: &str| -> bool {
            if q.kind == "client" {
                k.parse::<IpAddr>().ok() == q.key.parse::<IpAddr>().ok()
            } else {
                k.trim_end_matches('.').eq_ignore_ascii_case(&q.key)
            }
        };
        let (current, previous) = {
            let agg = self.src.pipeline.telemetry.aggregates();
            (agg.current_hour_start(), agg.previous_hour_start())
        };
        let db = self.src.rollups.as_ref();
        let prev_live =
            previous.filter(|h| db.is_none_or(|d| !d.has_hour_tops(*h).unwrap_or(false)));
        let stored_to = q.to_s.min(prev_live.unwrap_or(current));
        if let Some(d) = db {
            let key = if q.kind == "client" {
                q.key
                    .parse::<IpAddr>()
                    .map_or_else(|_| q.key.clone(), |ip| ip.to_string())
            } else {
                q.key.clone()
            };
            let (found, hours) = d
                .top_key_hours(q.from_s, stored_to, stored_kind, &key)
                .map_err(|e| Problem::internal(e.to_string()))?;
            for h in hours {
                if let Some(i) = slot(h) {
                    part.covered[i] = false;
                }
            }
            for (h, c) in found {
                if let Some(i) = slot(h) {
                    part.values[i] += c;
                    part.covered[i] = true;
                }
            }
        }
        let agg = self.src.pipeline.telemetry.aggregates();
        let live = [
            (HourSel::Current, Some(current)),
            (HourSel::Previous, prev_live),
        ];
        for (sel, start) in live {
            let Some(i) = start.and_then(slot) else {
                continue;
            };
            let top = agg.top_names(mem_kind, sel, wrendns_telemetry::agg::TOP_REPORTED);
            match top.iter().find(|t| same(&t.key)) {
                Some(t) => {
                    part.values[i] += t.count;
                    part.covered[i] = true;
                }
                None => part.covered[i] = top.is_empty(),
            }
        }
        Ok(part)
    }

    // REQ: OBS-027 (ADR-127) — this node's hours and bad-answer lists; with `q.live` set (the
    // whole cluster's read), also the pods that shipped minutes here and aren't answering.
    fn slo_parts(
        &self,
        q: &wrendns_api::attribution::PartQuery,
    ) -> Vec<wrendns_api::attribution::Part> {
        let privacy = self.src.config.load().telemetry.qlog.privacy_level;
        let (clients, names, top_hours) = self.bad_lists(q, privacy);
        let mut parts = vec![wrendns_api::attribution::Part {
            node: None,
            hours: self.timeseries(Step::Hour, q.from_s, q.to_s),
            clients,
            names,
            top_hours,
            partial: false,
            privacy,
        }];
        if !q.live.is_empty()
            && let Some(db) = self.src.rollups.as_ref()
        {
            let shipped = db
                .shipped_hours_by_node(q.from_s, q.to_s, &q.live)
                .unwrap_or_else(|e| {
                    tracing::warn!("rollups: {e}");
                    Vec::new()
                });
            for (node, rows) in shipped {
                parts.push(wrendns_api::attribution::Part {
                    node: Some(node),
                    hours: time_buckets(&self.src, rows),
                    partial: true,
                    privacy,
                    ..wrendns_api::attribution::Part::default()
                });
            }
        }
        parts
    }

    // REQ: FLT-005 (ADR-050)
    fn top_in_group(
        &self,
        kind: TopKind,
        h: Hour,
        limit: usize,
        group: &str,
    ) -> Result<Vec<TopItem>, Problem> {
        self.group_index(group)?; // a group that exists, or a 400
        let k = match kind {
            TopKind::Domains => wrendns_telemetry::agg::TopKind::Domains,
            TopKind::Blocked => wrendns_telemetry::agg::TopKind::Blocked,
            TopKind::Nxdomain => wrendns_telemetry::agg::TopKind::Nxdomain,
            TopKind::Clients => wrendns_telemetry::agg::TopKind::Clients,
            TopKind::Internal => wrendns_telemetry::agg::TopKind::Internal,
        };
        let agg = self.src.pipeline.telemetry.aggregates();
        // REQ: OBS-004 (ADR-1206)
        let gi = agg.groups().number(group).unwrap_or(u16::MAX);
        let tops = if kind == TopKind::Clients {
            agg.top_clients(hour(h), Some(gi), limit)
                .into_iter()
                .map(|(t, s)| (t, Some(s)))
                .collect()
        } else {
            agg.top_names_in_group(k, hour(h), gi, limit)
                .into_iter()
                .map(|t| (t, None))
                .collect::<Vec<_>>()
        };
        drop(agg);
        Ok(self.top_items(kind, tops))
    }

    // REQ: OBS-004 (ADR-160) — a top list over a window: the stored hours (`hour_top`) plus
    // the current hour (and the previous one until it's stored) from memory, summed per key.
    // Hour granularity: every hour the window overlaps counts whole.
    fn top_range(&self, kind: TopKind, from_s: u64, to_s: u64, limit: usize) -> Vec<TopItem> {
        use wrendns_telemetry::agg::{HourSel, TopKind as Mem};
        let (stored_kind, mem_kind) = match kind {
            TopKind::Domains => ("domains", Mem::Domains),
            TopKind::Blocked => ("blocked", Mem::Blocked),
            TopKind::Nxdomain => ("nxdomain", Mem::Nxdomain),
            TopKind::Clients => ("clients", Mem::Clients),
            TopKind::Internal => ("internal", Mem::Internal),
        };
        let db = self.src.rollups.as_ref();
        let (current, previous) = {
            let agg = self.src.pipeline.telemetry.aggregates();
            (agg.current_hour_start(), agg.previous_hour_start())
        };
        let prev_live =
            previous.filter(|h| db.is_none_or(|d| !d.has_hour_tops(*h).unwrap_or(false)));
        let first = from_s - from_s % 3600;
        let in_window = |h: u64| h >= first && h < to_s;
        let stored_to = to_s.min(prev_live.unwrap_or(current));
        // Space-Saving's lists are kept per hour: read more than asked, so the summed
        // heaviest are among them.
        let n = (limit * 2).max(20);
        let mut by = std::collections::HashMap::<String, (u64, u64)>::new();
        // REQ: OBS-004 (ADR-159, ADR-160) — a client's queries by status over the same hours: the
        // stored `clients_*` lists (hours closed since the split was kept) plus the hours in memory.
        // An hour stored before that has no split, and its queries stay in `count` only.
        let mut split = std::collections::HashMap::<String, [u64; 3]>::new();
        if let Some(d) = db {
            match d.top_range(first, stored_to, stored_kind, n) {
                Ok((rows, _)) => {
                    for r in rows {
                        let e = by.entry(r.key).or_default();
                        e.0 += r.count;
                        e.1 += r.error;
                    }
                }
                Err(e) => tracing::warn!("rollups: {e}"),
            }
            if kind == TopKind::Clients {
                for (i, list) in ["clients_blocked", "clients_cached", "clients_forwarded"]
                    .into_iter()
                    .enumerate()
                {
                    // Each stored list holds a hour's busiest 100: ask for every key it kept.
                    match d.top_range(first, stored_to, list, 1000) {
                        Ok((rows, _)) => {
                            for r in rows {
                                split.entry(r.key).or_default()[i] += r.count;
                            }
                        }
                        Err(e) => tracing::warn!("rollups: {e}"),
                    }
                }
            }
        }
        let agg = self.src.pipeline.telemetry.aggregates();
        for (sel, start) in [
            (HourSel::Current, Some(current)),
            (HourSel::Previous, prev_live),
        ] {
            if !start.is_some_and(in_window) {
                continue;
            }
            if kind == TopKind::Clients {
                for (t, s) in agg.top_clients(sel, None, n) {
                    let x = split.entry(t.key.clone()).or_default();
                    x[0] += s.blocked;
                    x[1] += s.cached;
                    x[2] += s.forwarded;
                    let e = by.entry(t.key).or_default();
                    e.0 += t.count;
                    e.1 += t.error;
                }
                continue;
            }
            for t in agg.top_names(mem_kind, sel, n) {
                let e = by.entry(t.key).or_default();
                e.0 += t.count;
                e.1 += t.error;
            }
        }
        drop(agg);
        let mut v: Vec<(String, (u64, u64))> = by.into_iter().collect();
        v.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
        v.truncate(limit);
        v.into_iter()
            .map(|(key, (count, error_bound))| {
                let (name, groups) = self.client_labels(kind, &key);
                let by_status = split
                    .get(&key)
                    .map(|s| wrendns_api::model::ClientStatusCounts {
                        blocked: s[0],
                        cached: s[1],
                        forwarded: s[2],
                    });
                TopItem {
                    key,
                    name,
                    groups,
                    count,
                    error_bound,
                    by_status,
                }
            })
            .collect()
    }

    fn top(&self, kind: TopKind, h: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        let agg = self.src.pipeline.telemetry.aggregates();
        let plain = |v: Vec<wrendns_telemetry::topk::Top<String>>| {
            v.into_iter().map(|t| (t, None)).collect::<Vec<_>>()
        };
        let tops = match (kind, client) {
            (TopKind::Domains, Some(ip)) => plain(agg.top_client_domains(mapped(ip), limit)),
            (TopKind::Clients, _) => agg
                .top_clients(hour(h), None, limit)
                .into_iter()
                .map(|(t, s)| (t, Some(s)))
                .collect(),
            (k, _) => {
                let k = match k {
                    TopKind::Domains => wrendns_telemetry::agg::TopKind::Domains,
                    TopKind::Blocked => wrendns_telemetry::agg::TopKind::Blocked,
                    TopKind::Nxdomain => wrendns_telemetry::agg::TopKind::Nxdomain,
                    TopKind::Clients => wrendns_telemetry::agg::TopKind::Clients,
                    TopKind::Internal => wrendns_telemetry::agg::TopKind::Internal,
                };
                plain(agg.top_names(k, hour(h), limit))
            }
        };
        drop(agg);
        self.top_items(kind, tops)
    }

    // REQ: API-005 (ADR-158) — the clients of the last hour, labelled like `top`. The counts
    // are read under the aggregator's lock; ranking and labels come after it's released.
    fn top_clients_rolling(
        &self,
        limit: usize,
        group: Option<&str>,
    ) -> Result<Vec<TopItem>, Problem> {
        if let Some(g) = group {
            self.group_index(g)?;
        }
        let now = self.now_unix_seconds();
        let counts = self
            .src
            .pipeline
            .telemetry
            .aggregates()
            .last_hour_counts(now);
        let item = |(ip, count): ([u8; 16], u64)| {
            let key = wrendns_telemetry::agg::client_text(ip);
            let (name, groups) = self.client_labels(TopKind::Clients, &key);
            TopItem {
                key,
                name,
                groups,
                count,
                error_bound: 0,
                // The rolling hour keeps one count per client, no split by status.
                by_status: None,
            }
        };
        Ok(match group {
            // Ranked first, so only the kept ones are labelled.
            None => wrendns_telemetry::last_hour::rank(counts, limit)
                .into_iter()
                .map(item)
                .collect(),
            // A client's group needs its labels, so every client is labelled, then ranked.
            Some(g) => {
                let mut v: Vec<TopItem> = counts
                    .into_iter()
                    .map(item)
                    .filter(|t| t.groups.first().is_some_and(|f| f == g))
                    .collect();
                v.sort_unstable_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
                v.truncate(limit);
                v
            }
        })
    }

    fn latency(&self, by: LatencyBy, h: Hour) -> Vec<LatencyRow> {
        let sel = hour(h);
        let agg = self.src.pipeline.telemetry.aggregates();
        self.latency_keys(by)
            .into_iter()
            .filter_map(|(name, key)| agg.latency(key, sel).map(|v| latency_row(name, v)))
            .collect()
    }

    // REQ: CLU-002 (T9.2) — the same keys' histograms, for an exact cluster merge.
    fn latency_hists(&self, by: LatencyBy, h: Hour) -> Vec<wrendns_api::model::LatencyHist> {
        let sel = hour(h);
        let agg = self.src.pipeline.telemetry.aggregates();
        self.latency_keys(by)
            .into_iter()
            .filter_map(|(name, key)| {
                agg.latency_buckets(key, sel)
                    .map(|buckets| wrendns_api::model::LatencyHist { key: name, buckets })
            })
            .collect()
    }

    // REQ: OBS-008 — live tail: filter, rate-cap, and format on a per-subscriber task.
    fn tail(
        &self,
        p: &wrendns_api::model::TailParams,
    ) -> Result<tokio::sync::mpsc::Receiver<wrendns_api::model::TailItem>, Problem> {
        let tail = self.src.tail.as_ref().ok_or_else(|| {
            Problem::unavailable("the live tail is off: the query-log privacy level is 3")
                .hint("Lower [telemetry.qlog] privacy_level to see live queries.")
        })?;
        let policy = &self.src.pipeline.current().policy;
        let groups: Vec<String> = policy
            .clients
            .groups()
            .iter()
            .map(|g| g.name.to_string())
            .collect();
        let src = Arc::clone(&self.src);
        // REQ: OBS-003 (T24.34, ADR-1013) — `client` may list several, and may hold router names
        // (`hostname:<label>`): those become the addresses the router gave them now.
        let mut p = p.clone();
        if let Some(c) = &p.client {
            p.client = Some(resolve_tail_client(c, &policy.clients));
        }
        // REQ: OBS-008 (ADR-1208) — the caller's ID is a place of now; the live rows have numbers.
        // An ID with no upstream matches no row, not those of "other".
        p.upstream = p.upstream.map(|u| {
            let ups = self.src.pipeline.telemetry.upstreams();
            ups.at_now(u).unwrap_or(u16::MAX)
        });
        let filter = crate::tail::Filter::parse(&p, &groups, &self.src.pipeline.workloads)?;
        let (events, slot) = tail.subscribe().ok_or_else(|| {
            Problem::unavailable(format!(
                "too many live tails on this node (at most {})",
                crate::tail::MAX_SUBSCRIBERS
            ))
            .hint("Close another live view, or use GET /queries.")
        })?;
        let lists = self.list_names();
        Ok(crate::tail::spawn_subscriber(
            events,
            slot,
            filter,
            move |t| {
                let e = &t.ev;
                let (list, rule) = rule_labels(
                    e.rule,
                    &lists,
                    &src.pipeline.current().policy.quick,
                    &src.pipeline.schedules.load().names,
                );
                QueryRow {
                    id: None,
                    time: format_us(e.ts_us),
                    ts_unix_micros: e.ts_us,
                    client: wrendns_telemetry::agg::client_text(e.client_ip),
                    client_name: device_name(&src, e.client_ip),
                    // REQ: OBS-008 (ADR-1206) — named when the query was seen, so a stream that
                    // outlives a reload names it right.
                    group: t.group.as_deref().map(str::to_owned),
                    name: wrendns_telemetry::event::dotted(&t.name),
                    qtype: qtype_name(e.qtype),
                    status: e.status.label().to_owned(),
                    rcode: e.rcode.map(rcode_name),
                    proto: e.proto.label().to_owned(),
                    list,
                    rule,
                    total_ms: ms(u64::from(e.t_total_us)),
                    upstream_ms: ms(u64::from(e.t_upstream_us)),
                    response_bytes: e.resp_size,
                    answers: e.answers,
                    // REQ: OBS-902 (T26.12) - a live row carries the answer address at privacy
                    // level 0 with `record_answers` on, as a log row does (a located stream
                    // places it); the tail event holds none otherwise.
                    answer: t
                        .answer
                        .filter(|_| {
                            let c = src.config.load();
                            records_answers(true, &c)
                        })
                        .map(wrendns_telemetry::agg::client_text),
                    location: None,
                    location_unavailable: None,
                    node: None,
                }
            },
        ))
    }

    #[allow(clippy::too_many_lines)] // the client filter's resolution, step by step
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        if q.is_forward() {
            let prev = match q.after.as_deref() {
                None => wrendns_api::federation::ForwardBounds {
                    start_us: from_us,
                    nodes: std::collections::BTreeMap::new(),
                },
                Some(c) => {
                    wrendns_api::federation::decode_forward_cursor(c).ok_or_else(bad_cursor)?
                }
            };
            let data_dir = self.src.config.load().node.data_dir.to_string();
            let shipped = crate::ship::shipped_dirs(&data_dir);
            if !shipped.is_empty() {
                return self.queries_local_forward(q, from_us, to_us, limit, q.after.as_deref());
            }
            let key = self.own_node_key();
            let local_after = prev.nodes.get(&key).map(String::as_str);
            let eff_from = if local_after.is_some() {
                from_us
            } else {
                from_us.max(prev.start_us)
            };
            let mut page = self.queries_local_forward(q, eff_from, to_us, limit, local_after)?;
            let mut bounds = prev;
            if let Some(tip) = page.next_cursor.take() {
                bounds.nodes.insert(key, tip);
            }
            page.next_cursor = Some(wrendns_api::federation::encode_forward_cursor(&bounds));
            return Ok(page);
        }
        let (filter, client_truncated, workloads, direct) =
            self.prepare_query_filter(q, from_us, to_us)?;
        let data_dir = self.src.config.load().node.data_dir.to_string();
        let dir = Path::new(&data_dir).join("qlog");
        // REQ: CLU-007 — query logs other nodes shipped here are searched too (ADR-055).
        let shipped = crate::ship::shipped_dirs(&data_dir);
        let mut page = if shipped.is_empty() {
            let cursor = match &q.cursor {
                None => None,
                Some(c) => Some(qlog::Cursor::decode(c).ok_or_else(bad_cursor)?),
            };
            let key = self.own_node_key();
            self.search_dir(&dir, &filter, limit, cursor, None, &key)?
        } else {
            self.search_with_shipped(&filter, limit, q.cursor.as_deref(), dir, shipped)?
        };
        page.client_truncated = client_truncated;
        filter_query_workloads(&self.src, &mut page.items, &workloads, &direct, q);
        Ok(page)
    }

    // REQ: OBS-003, CLU-002 (#202) — serves a forward (`order=asc`) query-log page on this node
    // strictly after `after`.
    fn queries_local_forward(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
        after: Option<&str>,
    ) -> Result<QueryPage, Problem> {
        let (filter, client_truncated, workloads, direct) =
            self.prepare_query_filter(q, from_us, to_us)?;
        let data_dir = self.src.config.load().node.data_dir.to_string();
        let dir = Path::new(&data_dir).join("qlog");
        let shipped = crate::ship::shipped_dirs(&data_dir);
        let mut page = if shipped.is_empty() {
            let cursor = match after {
                None => None,
                Some(c) => Some(qlog::Cursor::decode(c).ok_or_else(bad_cursor)?),
            };
            let key = self.own_node_key();
            self.search_dir_forward(&dir, &filter, limit, cursor, None, &key)?
        } else {
            self.search_with_shipped_forward(&filter, limit, after, dir, shipped)?
        };
        page.client_truncated = client_truncated;
        filter_query_workloads(&self.src, &mut page.items, &workloads, &direct, q);
        Ok(page)
    }

    // REQ: OBS-907 (#352) — resolves literal IPs, `hostname:<label>` router names, and Kubernetes
    // workloads in `[from_us, to_us]` to canonical `IpAddr`s for `/queries/compare` overlap checks.
    fn resolve_client_addresses(
        &self,
        client: &str,
        from_us: u64,
        to_us: u64,
    ) -> Result<Vec<IpAddr>, Problem> {
        let tokens: Vec<&str> = client
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let snap = self.src.pipeline.current();
        let table = self.src.pipeline.workloads.load();
        let r = resolve_client_tokens(&snap.policy.clients, &table, &tokens, from_us, to_us)?;
        Ok(r.any.into_iter().map(canonical_ip).collect())
    }

    // REQ: DNS-904 (T40.3), FLT-013 — a real lookup through one of this node's `recursive://`
    // upstreams, with the steps taken.
    fn recursor_trace(
        &self,
        p: &wrendns_api::model::RecursorTraceParams,
    ) -> BoxFuture<Result<wrendns_api::model::RecursorTrace, Problem>> {
        let qtype_text = p.qtype.clone().unwrap_or_else(|| "A".to_owned());
        let Some(qtype) = wrendns_proto::rtype::from_name(&qtype_text) else {
            return Box::pin(async move {
                Err(Problem::invalid(format!(
                    "`qtype`: unknown type `{qtype_text}`"
                )))
            });
        };
        let Ok(name) = wrendns_proto::NameBuf::from_presentation(p.name.trim()) else {
            return Box::pin(async {
                Err(Problem::invalid("`name` is not a domain name")
                    .hint("Give a name such as www.example.com."))
            });
        };
        let router = Arc::clone(&self.src.pipeline.current().router);
        let wanted = p.upstream.clone();
        let shown = p.name.trim().to_owned();
        Box::pin(async move {
            let recursive: Vec<_> = router
                .upstreams()
                .iter()
                .filter(|u| u.recursive_settings().is_some())
                .collect();
            let up = match &wanted {
                Some(w) => recursive.iter().find(|u| &u.name == w).copied().ok_or_else(|| {
                    Problem::invalid(format!("`upstream`: `{w}` is not a recursive:// upstream"))
                        .hint("Use the name of an upstream whose url is recursive://.")
                })?,
                None => recursive.first().copied().ok_or_else(|| {
                    Problem::invalid("no upstream resolves by itself (recursive://)")
                        .hint("A trace shows the built-in resolver's walk; add a recursive:// upstream first.")
                })?,
            };
            // REQ: DNS-904 — a trace sends real queries and sits outside the DNS rate limits, so
            // few run at once and each has a fixed time budget.
            let Ok(_permit) = RECURSOR_TRACES.try_acquire() else {
                return Err(Problem::new(
                    Code::RateLimited,
                    "too many traces are running on this node",
                )
                .hint("Wait for a running trace to finish.")
                .retry_after(RECURSOR_TRACE_BUDGET.as_secs()));
            };
            let t0 = std::time::Instant::now();
            let (result, steps) = up
                .trace_lookup(name, qtype, false, RECURSOR_TRACE_BUDGET)
                .await
                .ok_or_else(|| Problem::internal("the upstream is not a resolver"))?;
            let total_micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            let (rcode, answers, error) = match result {
                Ok(r) => (
                    Some(recursor_rcode(r.rcode)),
                    u32::try_from(r.answer.len()).unwrap_or(u32::MAX),
                    None,
                ),
                Err(e) => (None, 0, Some(e.to_string())),
            };
            Ok(wrendns_api::model::RecursorTrace {
                name: shown,
                qtype: recursor_qtype(qtype),
                upstream: up.name.clone(),
                rcode,
                answers,
                error,
                total_micros,
                steps: steps
                    .into_iter()
                    .map(|s| wrendns_api::model::RecursorTraceStep {
                        kind: s.kind.to_owned(),
                        zone: s.zone,
                        server: s.server.map(|i| i.to_string()),
                        qname: s.qname,
                        qtype: recursor_qtype(s.qtype),
                        outcome: s.outcome.to_owned(),
                        detail: s.detail,
                        transport: s.transport.to_owned(),
                        micros: s.micros,
                    })
                    .collect(),
            })
        })
    }

    #[allow(clippy::too_many_lines)] // the explanation's fields, one by one
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        let qtype_text = p.qtype.clone().unwrap_or_else(|| "A".to_owned());
        let qtype = wrendns_proto::rtype::from_name(&qtype_text)
            .ok_or_else(|| Problem::invalid(format!("`qtype`: unknown type `{qtype_text}`")))?;
        let given = p.client.as_deref().unwrap_or("127.0.0.1");
        // REQ: FLT-017 — a Kubernetes workload: as if from one of its pods.
        let pod_ip = self.pod_address(given);
        let client: IpAddr = match pod_ip {
            Some(ip) => ip,
            None => given.parse().map_err(|_| {
                Problem::invalid("`client` is not an IP address")
                    .hint("Give an address, or a Kubernetes workload with a running pod (namespace/kind/name).")
            })?,
        };
        let mac = match p.mac.as_deref().map(wrendns_config::MatchKey::parse) {
            None => None,
            Some(Ok(wrendns_config::MatchKey::Mac(m))) => Some(m),
            Some(_) => {
                return Err(Problem::invalid("`mac` is not a MAC address")
                    .hint("Use the form aa:bb:cc:dd:ee:ff."));
            }
        };
        let req = crate::explain::Request {
            name: &p.name,
            qtype,
            client,
            mac,
            client_id: None,
        };
        let cfg = self.src.config.load();
        let e = self
            .src
            .pipeline
            .explain(&req, crate::lists::source_reader(&cfg))
            .map_err(|e| Problem::invalid(e).hint("Pass a domain name such as ads.example.com."))?;
        Ok(Explanation {
            name: e.name,
            qtype: qtype_name(e.qtype),
            client: ExplainClient {
                ip: e.client.ip.to_string(),
                mac: e.client.mac,
                device: e.client.device,
                identified_by: e.client.identified_by.to_owned(),
                matched_key: e.client.matched_key,
                group: e.client.group,
                group_from: e.client.group_from.to_owned(),
                group_key: e.client.group_key,
                groups: e.client.groups,
                workload: e
                    .client
                    .workload
                    .map(|w| wrendns_api::model::ExplainWorkload {
                        name: w.name,
                        pod: w.pod,
                        group_from: w.group_from.to_owned(),
                    }),
            },
            outcome: label(&e.outcome),
            special: e.special.map(str::to_owned),
            summary: e.summary,
            block: e.block.map(|b| ExplainBlock {
                category: wrendns_config::categories::label_of_list_in(&cfg, &b.list),
                list: b.list,
                mode: label(&b.mode),
                ttl_seconds: b.ttl,
                ede_code: b.ede_code,
            }),
            paused_until_unix_seconds: e.paused_until,
            filter: e.filter.map(|f| ExplainFilter {
                snapshot: f.snapshot,
                rules: f
                    .rules
                    .into_iter()
                    .map(|r| ExplainRule {
                        // REQ: OBS-018 (T11.5)
                        shadow: cfg.list.iter().any(|l| {
                            l.name.as_str() == r.list && l.mode == wrendns_config::ListMode::Shadow
                        }),
                        list: r.list,
                        tier: label(&r.tier),
                        kind: label(&r.kind),
                        scope: r.scope.map(|s| label(&s)),
                        name: r.name,
                        enabled: r.enabled,
                        winner: r.winner,
                        lines: r
                            .lines
                            .into_iter()
                            .map(|l| ExplainLine {
                                line: l.line,
                                text: l.text,
                            })
                            .collect(),
                    })
                    .collect(),
                notes: f.notes,
            }),
            route: e.route.map(|r| ExplainRoute {
                group: r.group,
                routed: r.routed,
            }),
            notes: e.notes,
        })
    }

    #[allow(clippy::too_many_lines)] // one row per list: its configuration, download state and overlap
    fn lists(&self) -> Vec<ListInfo> {
        let cfg = self.src.config.load();
        let shared = self.src.lists.load_full();
        let status = shared
            .as_ref()
            .map(|l| l.fetcher.status())
            .unwrap_or_default();
        let compiled = shared.as_ref().and_then(|l| {
            l.compiled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|c| c.manifest.clone())
        });
        // REQ: OBS-009 — this node's own hits by list name. `GET /api/v1/lists` replaces them with
        // the cluster's (`list_hits`); a caller that reads this directly, like the support
        // package, still gets this node's.
        let decided = self.src.shadow.decided();
        // REQ: FLT-901 (T24.29): the lists the groups' categories make (`cat-<source>`), shown
        // beside the configured ones with the categories that own them. A bare `cat-` entry
        // (only a mode) is the person's shadow setting, not a list of its own.
        let cat_lists: Vec<wrendns_config::FilterList> = wrendns_config::categories::expand(&cfg)
            .list
            .into_iter()
            .filter(|l| wrendns_config::categories::is_category_list(l.name.as_str()))
            .collect();
        let mut out = cfg
            .list
            .iter()
            .filter(|l| !wrendns_config::categories::is_category_list(l.name.as_str()))
            .chain(cat_lists.iter())
            .map(|l| {
                let meta = status.iter().find(|(n, _)| *n == *l.name).map(|(_, m)| m);
                let id = compiled
                    .as_ref()
                    .and_then(|m| m.lists.iter().position(|x| x.name == *l.name));
                let per = compiled
                    .as_ref()
                    .zip(id)
                    .and_then(|(m, i)| m.stats.per_list.get(i));
                let entries = per.map_or(0, |s| s.entries);
                let unique = per.map_or(0, |s| s.unique);
                let regex_skipped = per.map_or(0, |s| s.regex_skipped);
                let rules = per.map_or(0, |s| s.rules);
                let mut overlap: Vec<wrendns_api::model::ListShare> = match (&compiled, id) {
                    (Some(m), Some(i)) => {
                        let i = u16::try_from(i).unwrap_or(u16::MAX);
                        m.stats
                            .overlap
                            .iter()
                            .filter_map(|o| {
                                let other = if o.a == i {
                                    o.b
                                } else if o.b == i {
                                    o.a
                                } else {
                                    return None;
                                };
                                m.lists.get(usize::from(other)).map(|x| {
                                    wrendns_api::model::ListShare {
                                        list: x.name.clone(),
                                        names: o.names,
                                    }
                                })
                            })
                            .collect()
                    }
                    _ => Vec::new(),
                };
                overlap.sort_by(|a, b| b.names.cmp(&a.names).then(a.list.cmp(&b.list)));
                // REQ: API-014 — a password in the list's URL never leaves (nor in an error
                // that quotes the URL).
                let raw = l.url.as_ref().or(l.path.as_ref()).map(ToString::to_string);
                let source = raw.as_deref().map_or_else(
                    || "inline".to_owned(),
                    wrendns_config::credentials::url_shown,
                );
                let error = meta.and_then(|m| m.last_error.clone()).map(|e| match &raw {
                    Some(r) if *r != source => e.replace(r.as_str(), &source),
                    _ => e,
                });
                let state = match meta {
                    Some(m) if m.last_error.is_some() && !m.has_content() => "failed",
                    Some(m) if m.has_content() => "ok",
                    _ => "pending",
                };
                ListInfo {
                    name: l.name.to_string(),
                    kind: label(&l.kind),
                    format: label(&l.format),
                    unsupported: per.map_or(0, |s| s.unsupported),
                    enabled: l.enabled,
                    mode: label(&l.mode),
                    source,
                    state: state.to_owned(),
                    error,
                    bytes: meta.map_or(0, |m| m.bytes),
                    lines: meta.map_or(0, |m| m.lines),
                    entries,
                    unique,
                    regex_skipped,
                    hits: decided.get(&*l.name).copied().unwrap_or(0),
                    overlap,
                    rules,
                    last_checked_unix_seconds: meta.and_then(|m| m.last_attempt),
                    // Inline lists have no download to confirm (REQ: FLT-004, issue #59).
                    last_success_unix_seconds: meta
                        .filter(|m| !m.is_inline())
                        .and_then(|m| m.last_success),
                    last_changed_unix_seconds: meta.and_then(|m| m.last_changed),
                    // REQ: FLT-004 — a refresh asked for, or a download, in progress.
                    refreshing: l.enabled
                        && shared
                            .as_ref()
                            .is_some_and(|s| s.fetcher.is_refreshing(l.name.as_str())),
                    stale_days: stale_days(&cfg.filter, l, meta.and_then(|m| m.last_changed)),
                    owners: wrendns_config::categories::source_of_list(l.name.as_str())
                        .map(|s| {
                            wrendns_config::categories::owners(&cfg, &s.id)
                                .into_iter()
                                .map(|c| wrendns_api::model::ListOwner {
                                    id: c.id.clone(),
                                    name: c.name.clone(),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                }
            })
            .collect::<Vec<_>>();
        // REQ: API-014 — the same word-by-word pass a replica applies (`redact::lists`), so a
        // URL written or normalised differently from the configured one is covered too.
        crate::redact::lists(&mut out);
        out
    }

    // REQ: OBS-009 (T7.14) — this node's blocks and allows by list name, counted on the
    // telemetry thread (`shadow::ShadowSink`): a replica that only receives the snapshot
    // counts too, and the counts survive lists being renumbered.
    fn list_hits(&self) -> std::collections::BTreeMap<String, u64> {
        self.src.shadow.decided()
    }

    fn groups(&self) -> Vec<GroupInfo> {
        self.groups_with(&self.networks())
    }

    // REQ: API-013 (T24.41) - the same list over the networks the caller read (a replica's include
    // the primary's routers').
    fn groups_with(&self, networks: &[wrendns_api::model::NetworkInfo]) -> Vec<GroupInfo> {
        let cfg = self.src.config.load();
        let now_s = i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX);
        let now = crate::pipeline::unix_now();
        let pauses = self.src.pipeline.pause.active(now);
        let global = pauses.iter().find(|(g, _)| g.is_none()).map(|(_, u)| *u);
        let policy = &self.src.pipeline.current().policy;
        // REQ: FLT-902 (T24.29): the profile list's Source column needs the network names and
        // the devices' icons.
        let identities: std::collections::HashMap<String, wrendns_api::model::DeviceIdentity> =
            self.src
                .identify
                .list()
                .into_iter()
                .map(|i| (i.client.clone(), i))
                .collect();
        let agg = self.src.pipeline.telemetry.aggregates();
        let day = GroupDay::of(&agg, now);
        let groups = policy.clients.groups();
        groups
            .iter()
            .enumerate()
            .map(|(i, g)| (i, g, day.told(&agg, &g.name)))
            .map(|(i, g, [queries, blocked, devices])| GroupInfo {
                networks: g.networks.iter().map(ToString::to_string).collect(),
                // The group's place among the configured groups, `default` not counted.
                color: g.color.as_deref().map_or_else(
                    || {
                        palette(
                            groups[..i].iter().filter(|x| &*x.name != "default").count(),
                            &g.name,
                        )
                    },
                    str::to_owned,
                ),
                queries_24h: queries,
                blocked_24h: blocked,
                devices_this_hour: devices,
                name: g.name.to_string(),
                blocked_services: g.services.iter().map(ToString::to_string).collect(),
                schedules: cfg
                    .group
                    .iter()
                    .find(|x| x.name.as_str() == &*g.name)
                    .map(|x| x.schedules.iter().map(ToString::to_string).collect())
                    .unwrap_or_default(),
                schedules_on: schedules_on(&cfg, &g.name, now_s),
                safe_search: g.safe_search.is_some(),
                youtube_restrict: g.safe_search.map(|y| {
                    match y {
                        wrendns_config::YoutubeRestrict::Strict => "strict",
                        wrendns_config::YoutubeRestrict::Moderate => "moderate",
                        wrendns_config::YoutubeRestrict::Off => "off",
                    }
                    .to_owned()
                }),
                priority: g.priority,
                lists: g
                    .lists
                    .as_ref()
                    .map(|l| l.iter().map(ToString::to_string).collect()),
                block_mode: label(&g.block.mode),
                block_ttl_seconds: g.block.ttl,
                paused_until_unix_seconds: pauses
                    .iter()
                    .find(|(n, _)| n.as_deref() == Some(&*g.name))
                    .map(|(_, u)| *u)
                    .max(global),
                rebinding_protection: false,
                block_answer_ips: Vec::new(),
                rewrites: Vec::new(),
                dns64: false,
                dns64_prefix: None,
                filter_aaaa: false,
                upstreams: None,
                content: None,
                safe_search_engines: Vec::new(),
                sources: Vec::new(),
                filter_scope: String::new(),
            })
            .map(|info| with_group_config(info, &cfg))
            .map(|info| self.with_profile_columns(info, &cfg, networks, &identities))
            .collect()
    }

    fn clients(&self) -> Vec<ClientInfo> {
        let managed = managed_names(&self.src);
        let state = self.src.pipeline.current();
        let clients = &state.policy.clients;
        let names = self.src.pipeline.device_names.load();
        // REQ: OBS-025 — what each named device looks like (its first address seen).
        let identities: std::collections::HashMap<String, wrendns_api::model::DeviceIdentity> =
            self.src
                .identify
                .list()
                .into_iter()
                .map(|i| (i.client.clone(), i))
                .collect();
        // REQ: DSC-908, DSC-910 (ADR-1104 point 5) - while the start-up hold stands the running
        // configuration has no pins; the devices are read from the unheld one, so an edit that
        // copies the entry back (the UI form, MCP) keeps the pin it has stored.
        let cfg = unheld_config(&self.src);
        // REQ: DSC-925 (T44.0, T44.9) - when each name last changed and what changed it
        // (from this node's store on a primary/standalone node, else from the applied blob).
        let name_meta = crate::client_names::display(
            self.src.auth.get().map(|a| a.state().as_ref()),
            &cfg,
            takes_writes(&self.src),
        );
        // REQ: DSC-919 (T42.1) - the file's devices whose ID is the node's map entry.
        let id_map: std::collections::BTreeMap<String, String> = self
            .src
            .auth
            .get()
            .map(|a| crate::client_ids::map_of(a.state()).into_iter().collect())
            .unwrap_or_default();
        let from_map = crate::client_ids::from_map(&self.src.file_config.load(), &cfg, &id_map);
        let level = self.src.config.load().telemetry.qlog.privacy_level;
        // REQ: DSC-919, DSC-901 (T31.10a) - the hints, through the one display-only reader.
        let hints = crate::cmdb_hint::display(
            self.src.auth.get().map(|a| a.state().as_ref()),
            &cfg,
            takes_writes(&self.src),
            level,
            crate::pipeline::unix_now(),
        );
        cfg.client
            .iter()
            .map(|c| {
                let mut info = client_info(c, &managed, level);
                info.id_from_node_map = from_map.contains(c.name.as_str());
                // REQ: DSC-919, DSC-901 (T31.10a) - the CMDB hint, shown beside the configured name.
                info.cmdb_hint = hints.get(c.name.as_str()).cloned();
                let meta = name_meta.get(c.name.as_str());
                info.name_changed_at =
                    meta.and_then(|m| m.changed_at.and_then(|t| i64::try_from(t).ok()));
                info.name_origin = Some(
                    meta.map_or(crate::client_names::NameOrigin::Unknown, |m| m.origin)
                        .as_str()
                        .to_owned(),
                );
                // REQ: DSC-919 (T31.10b, ADR-1118 point 2, ADR-102) — last seen on the
                // primary/standalone node, omitted at privacy level 1 and above.
                info.last_seen_at = if level == 0 {
                    self.src
                        .device_last_seen
                        .merged_last_seen(&crate::device_last_seen::device_key(c))
                        .and_then(|t| i64::try_from(t).ok())
                } else {
                    None
                };
                // ADR-050 — a device without its own groups takes its network's.
                let (effective, from) = effective_groups(clients, c);
                info.effective_groups = effective;
                from.clone_into(&mut info.groups_from);
                info.identity = device_addresses(c)
                    .into_iter()
                    .find_map(|a| identities.get(&a).cloned());
                // REQ: DSC-910 (T36.10a) - the location in effect, and whether it is a pin.
                if let Some((slug, name, pinned)) = crate::locations::client_location(c, &names) {
                    info.location = Some(slug);
                    info.location_name = Some(name);
                    info.location_pinned = pinned;
                }
                info
            })
            .collect()
    }

    // REQ: CLD-903 (T36.7, ADR-1186)
    fn serves_ui_at_home(&self) -> bool {
        !crate::cloud::ui_at_home::listeners(&self.src.config.load()).is_empty()
    }

    fn hosted_use(&self) -> wrendns_api::cloud_api::HostedUse {
        self.src.cloud.hosted_use.read(&self.src)
    }

    // REQ: CLD-929 (T36.7, ADR-1183) — the certificate watch, as this node has it.
    fn ct_watch(&self) -> wrendns_api::cloud_api::CloudCtWatch {
        crate::cloud::ct_watch::view(&self.src)
    }
    fn ct_watch_ack(
        &self,
        w: wrendns_api::cloud_api::CtWatchAck,
    ) -> BoxFuture<Result<wrendns_api::cloud_api::CloudCtWatch, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::cloud::ct_watch::acknowledge(&src, &w))
                .await
                .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))
        })
    }

    // REQ: CLD-929 (T36.7, ADR-1183) — as this node knows them.
    fn own_certificates(&self) -> Vec<wrendns_api::cloud_api::CloudCertificate> {
        use crate::cloud::own_certs;
        let dir = self.src.config.load().node.data_dir.clone();
        let (me, label, present) = self
            .src
            .cluster
            .as_ref()
            .map_or_else(Default::default, |c| {
                let me = c.identity.meta.node_id.clone();
                let label = crate::federated::own_label_of(c);
                (me, Some(label), own_certs::present(c))
            });
        own_certs::list(
            std::path::Path::new(dir.as_str()),
            &me,
            label.as_deref(),
            &present,
            crate::pipeline::unix_now(),
        )
    }

    // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — strictly this node's own observations.
    fn device_last_seen(&self) -> Vec<wrendns_api::model::DeviceLastSeenRecord> {
        self.src.device_last_seen.local_snapshot()
    }

    // REQ: DSC-919, API-909 (T42.1) - the device a registry ID names, from the configuration in
    // force (the start-up hold's build while it stands, as the device list reads).
    fn client_name_of_id(&self, id: &str) -> Option<String> {
        device_of_id(&self.src, id)
    }

    // REQ: FLT-006, API-010 (T24.30, ADR-996) — a device's effective policy.
    fn client_policy(
        &self,
        client: &str,
    ) -> Result<wrendns_api::policy_api::ClientPolicy, Problem> {
        let subject = self.policy_subject(client)?;
        Ok(self.policy_of(&subject))
    }

    // REQ: FLT-006 (ADR-996) — this node's observations of the device, for the primary.
    fn policy_observation(
        &self,
        client: &str,
    ) -> Result<Option<wrendns_api::policy_api::PolicyObservation>, Problem> {
        let s = self.policy_subject(client)?;
        if s.stand_in {
            return Ok(None);
        }
        Ok(Some(wrendns_api::policy_api::PolicyObservation {
            ip: s.ip.to_string(),
            mac: s.mac.or_else(|| self.src.pipeline.neighbors.get(s.ip)),
            client_id: s.client_id,
            wanted: s.wanted_device,
        }))
    }

    // REQ: FLT-006 (ADR-996) — another node's observations under this node's configuration.
    fn client_policy_observed(
        &self,
        client: &str,
        observed: &wrendns_api::policy_api::PolicyObservation,
    ) -> Result<wrendns_api::policy_api::ClientPolicy, Problem> {
        let ip = observed
            .ip
            .parse::<IpAddr>()
            .map_err(|_| Problem::not_found("the observed address is not an address"))?;
        let mut subject = self.policy_subject(client)?;
        subject.ip = ip;
        subject.mac = observed.mac;
        subject.client_id.clone_from(&observed.client_id);
        subject.stand_in = false;
        subject.observed = true;
        Ok(self.policy_of(&subject))
    }

    // REQ: OBS-025 (T13.3)
    fn identities(&self) -> Vec<wrendns_api::model::DeviceIdentity> {
        self.src.identify.list()
    }

    // REQ: OBS-031 — this node's view of a device's rhythm.
    fn client_rhythm(
        &self,
        client: &str,
    ) -> Result<wrendns_api::rhythm_api::ClientRhythm, Problem> {
        let addr = if let Some(ip) = self
            .workload(client)
            .and_then(|(_, key)| key.parse::<IpAddr>().ok())
        {
            // REQ: FLT-017 — a workload's rhythm is under its analytics key.
            ip
        } else if let Ok(ip) = client.parse::<IpAddr>() {
            ip
        } else {
            let cfg = self.src.config.load();
            let c = cfg
                .client
                .iter()
                .find(|c| c.name.as_str().eq_ignore_ascii_case(client))
                .ok_or_else(|| {
                    Problem::not_found(format!(
                        "`{client}` is neither an address nor a named device"
                    ))
                    .hint("Give a device's IP address, or the name it has on the Clients page.")
                })?;
            device_addresses(c)
                .iter()
                .find_map(|a| a.parse::<IpAddr>().ok())
                .ok_or_else(|| {
                    Problem::not_found(format!("`{client}` has no single address"))
                        .hint("Give one of the device's IP addresses.")
                })?
        };
        let text = addr.to_string();
        let Some(a) = &self.src.anomalies else {
            return Ok(wrendns_api::rhythm_api::ClientRhythm {
                client: text,
                reason: Some("disabled".into()),
                ..wrendns_api::rhythm_api::ClientRhythm::default()
            });
        };
        let key = match addr {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let domains = a
            .rhythm(key)
            .into_iter()
            .map(|r| wrendns_api::rhythm_api::RhythmDomain {
                domain: r.domain,
                hour: r.hour.iter().map(|&n| u32::from(n)).collect(),
                recent: r.recent.iter().map(|&n| u32::from(n)).collect(),
                typical_gap_s: r.typical_gap_s,
                regular_hours: r.regular_hours,
                known_periodic: r.known_periodic,
                since_unix_seconds: Some(r.since_s),
                mean_per_hour: f64::from(r.mean_per_hour),
                ..wrendns_api::rhythm_api::RhythmDomain::default()
            })
            .collect();
        Ok(wrendns_api::rhythm_api::ClientRhythm {
            client: text,
            available: true,
            domains,
            ..wrendns_api::rhythm_api::ClientRhythm::default()
        })
    }

    // REQ: FLT-017 — a Kubernetes workload by its name or analytics key.
    fn workload(&self, client: &str) -> Option<(String, String)> {
        let t = self.src.pipeline.workloads.load();
        let text = crate::kubernetes::workload_ref(client, &t)?;
        let key = wrendns_telemetry::workload::key(&text);
        Some((text, std::net::Ipv6Addr::from(key).to_string()))
    }

    fn kubernetes_workloads(&self) -> Result<Vec<wrendns_api::model::WorkloadInfo>, Problem> {
        let kube = &self.src.pipeline.kube;
        let t = self.src.pipeline.workloads.snapshot();
        if kube.state().role == crate::kubernetes::Role::Off && t.workloads().is_empty() {
            return Err(wrendns_api::kubernetes_api::disabled());
        }
        let now = crate::kubernetes::now_s();
        let agg = self.src.pipeline.telemetry.aggregates();
        let counts = agg.workload_counts();
        let items = t
            .workloads()
            .iter()
            .map(|w| {
                let (q, blocked, last) = counts.get(&w.key).map_or((0, 0, 0), |c| {
                    let (q, b) = c.day(now);
                    (q, b, c.last_seen_s)
                });
                wrendns_api::model::WorkloadInfo {
                    name: w.text.to_string(),
                    namespace: w.namespace.to_string(),
                    kind: w.kind.to_string(),
                    workload_name: w.name.to_string(),
                    key: std::net::Ipv6Addr::from(w.key).to_string(),
                    group: w.group.as_deref().map(str::to_owned),
                    group_from: w.origin.label().to_owned(),
                    pods: w
                        .pods
                        .iter()
                        .map(|p| wrendns_api::model::WorkloadPod {
                            name: p.name.to_string(),
                            addresses: p.ips.iter().map(ToString::to_string).collect(),
                            terminating: p.deleted_s.is_some(),
                        })
                        .collect(),
                    queries_24h: q,
                    blocked_24h: blocked,
                    last_seen: (last > 0).then(|| format_us(last.saturating_mul(1_000_000))),
                    labels: w
                        .labels
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                }
            })
            .collect::<Vec<_>>();
        let mut items = items;
        // Workloads without pods now that asked in the last day (a CronJob between runs), named
        // from the history.
        for (key, c) in counts {
            let (q, blocked) = c.day(now);
            if q == 0 || t.by_key(key).is_some() {
                continue;
            }
            if let Some(info) = t.key_name(key).and_then(|text| past_workload(text, key)) {
                items.push(wrendns_api::model::WorkloadInfo {
                    queries_24h: q,
                    blocked_24h: blocked,
                    last_seen: Some(format_us(c.last_seen_s.saturating_mul(1_000_000))),
                    ..info
                });
            }
        }
        Ok(items)
    }

    fn workload_counts(&self) -> Vec<wrendns_api::model::WorkloadCount> {
        let now = crate::kubernetes::now_s();
        self.src
            .pipeline
            .telemetry
            .aggregates()
            .workload_counts()
            .iter()
            .map(|(k, c)| {
                let (q, b) = c.day(now);
                wrendns_api::model::WorkloadCount {
                    key: std::net::Ipv6Addr::from(*k).to_string(),
                    queries_24h: q,
                    blocked_24h: b,
                    last_seen_unix_seconds: c.last_seen_s,
                }
            })
            .collect()
    }

    fn kubernetes_status(&self) -> wrendns_api::model::KubernetesStatus {
        use crate::kubernetes::Role;
        let kube = &self.src.pipeline.kube;
        let st = kube.state();
        let now = crate::kubernetes::now_s();
        wrendns_api::model::KubernetesStatus {
            enabled: self.src.config.load().kubernetes.enabled || st.role == Role::Fixture,
            role: match st.role {
                Role::Off => "off",
                Role::Peer => "peer",
                Role::Watching => "watching",
                Role::Fixture => "fixture",
            }
            .to_owned(),
            watching: st.role.watches(),
            last_sync_seconds_ago: kube.age_s(now),
            pods: st.pods as u64,
            workloads: st.workloads as u64,
            namespaces_watched: st.namespaces,
            last_error: st.last_error,
            source: st.source,
            addresses_dropped: kube.dropped.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn identity(&self, client: &str) -> Result<wrendns_api::model::DeviceIdentity, Problem> {
        // REQ: FLT-017 — a workload's identity is under its analytics key.
        if let Some((_, key)) = self.workload(client) {
            return Ok(self.src.identify.get(&key));
        }
        if client.parse::<IpAddr>().is_ok() {
            return Ok(self.src.identify.get(client));
        }
        let cfg = self.src.config.load();
        let c = cfg
            .client
            .iter()
            .find(|c| c.name.as_str().eq_ignore_ascii_case(client))
            .ok_or_else(|| {
                Problem::not_found(format!(
                    "`{client}` is neither an address nor a named device"
                ))
                .hint("Give a device's IP address, or the name it has on the Clients page.")
            })?;
        let snap = self.src.identify.snapshot();
        let addrs = device_addresses(c);
        let addr = addrs
            .iter()
            .find(|a| snap.by_client.contains_key(*a))
            .or(addrs.first())
            .cloned()
            .unwrap_or_else(|| client.to_owned());
        Ok(self.src.identify.get(&addr))
    }

    // REQ: OBS-033 — this node's change markers.
    fn annotations(
        &self,
        f: &wrendns_api::model::AnnotationFilter,
    ) -> Vec<wrendns_api::model::Annotation> {
        crate::annotations::get().map_or_else(Vec::new, |a| a.read(f))
    }

    fn annotate(
        &self,
        a: wrendns_api::model::Annotation,
    ) -> Result<wrendns_api::model::Annotation, Problem> {
        let Some(store) = crate::annotations::get() else {
            return Err(Problem::unavailable(
                "change markers aren't open on this node yet",
            ));
        };
        store.append(a).map_err(|e| {
            Problem::unavailable(format!("the marker couldn't be written: {e}"))
                .hint("The node's data directory may be full or read-only; DNS is unaffected.")
        })
    }

    fn config_version(&self) -> u64 {
        self.src
            .auth
            .get()
            .and_then(|a| a.state().config_version().ok())
            .unwrap_or(0)
    }

    // REQ: OBS-013 — device anomalies with evidence.
    fn anomalies(&self, since_s: u64) -> Vec<wrendns_api::model::AnomalyFinding> {
        let Some(a) = &self.src.anomalies else {
            return Vec::new();
        };
        // REQ: OBS-025 — findings say what the device looks like, when that's known.
        let snap = self.src.identify.snapshot();
        let mut items: Vec<wrendns_api::model::AnomalyFinding> = a
            .findings_with_rhythm()
            .into_iter()
            .filter(|(f, _)| f.window_start_s >= since_s)
            .map(|(f, rhythm)| {
                let client = wrendns_telemetry::agg::client_text(f.client);
                let kind = f.kind.label();
                let detail = match snap
                    .by_client
                    .get(&client)
                    .and_then(crate::identify::looks_like)
                {
                    Some(l) => format!("{} The device {l}.", f.detail),
                    None => f.detail,
                };
                wrendns_api::model::AnomalyFinding {
                    // REQ: OBS-014 — the same ID on every node that finds it.
                    id: wrendns_api::model::anomaly_id(
                        kind,
                        &client,
                        f.domain.as_deref(),
                        f.window_start_s,
                        f.window_s,
                    ),
                    kind: kind.to_owned(),
                    client,
                    client_name: device_name(&self.src, f.client),
                    domain: f.domain,
                    window_start: format_us(f.window_start_s.saturating_mul(1_000_000)),
                    window_seconds: f.window_s,
                    observed: f.observed,
                    baseline: f.baseline,
                    spread: f.spread,
                    threshold: f.threshold,
                    detail,
                    nodes: Vec::new(),
                    acknowledged: None,
                    // REQ: OBS-031 — a beacon's strip at report time.
                    rhythm: rhythm.map(|b| b.iter().map(|&n| u32::from(n)).collect()),
                    informational: f.kind.informational(),
                    muted_by: f.muted_by,
                }
            })
            .collect();
        self.annotate_acks(&mut items);
        items
    }

    // REQ: OBS-014 — this node's acknowledgements (the primary's, on a replica).
    fn annotate_acks(&self, items: &mut [wrendns_api::model::AnomalyFinding]) {
        let Some(auth) = self.src.auth.get() else {
            return;
        };
        let Ok(acks) = auth.state().anomaly_acks() else {
            return;
        };
        let by_id: std::collections::HashMap<&str, &wrendns_store::state::AnomalyAck> =
            acks.iter().map(|a| (a.id.as_str(), a)).collect();
        for f in items {
            f.acknowledged = by_id
                .get(f.id.as_str())
                .map(|a| wrendns_api::model::AnomalyAckInfo {
                    by: a.by.clone(),
                    at: format_us(a.at.saturating_mul(1_000_000)),
                    note: a.note.clone(),
                });
        }
    }

    // REQ: OBS-014 (ADR-103) — recorded here; a primary publishes the set with its next version.
    fn anomaly_ack(
        &self,
        w: wrendns_api::AnomalyAckWrite,
    ) -> BoxFuture<Result<wrendns_api::model::AnomalyAckResult, Problem>> {
        let auth = self.src.auth.get().cloned();
        Box::pin(async move {
            let Some(auth) = auth else {
                return Err(Problem::unavailable(
                    "this node's state database isn't open yet",
                ));
            };
            tokio::task::spawn_blocking(move || {
                let state = auth.state();
                let now = crate::pipeline::unix_now();
                let changed = if w.ack {
                    let acks: Vec<wrendns_store::state::AnomalyAck> = w
                        .ids
                        .iter()
                        .filter_map(|id| {
                            Some(wrendns_store::state::AnomalyAck {
                                id: id.clone(),
                                by: w.by.clone(),
                                at: now,
                                note: w.note.clone(),
                                window_start: wrendns_api::model::anomaly_id_window(id)?,
                            })
                        })
                        .collect();
                    state.ack_anomalies(&acks, now)
                } else {
                    state.unack_anomalies(&w.ids)
                };
                changed
                    .map(|changed| wrendns_api::model::AnomalyAckResult {
                        changed,
                        unknown: Vec::new(),
                    })
                    .map_err(|e| Problem::internal(format!("acknowledgements not saved: {e}")))
            })
            .await
            .map_err(|e| Problem::internal(format!("acknowledge worker failed: {e}")))?
        })
    }

    // REQ: FLT-004 — "update lists now": queued on this node's fetcher (its run loop downloads
    // them in the background; the compiler follows if anything changed).
    fn lists_refresh(
        &self,
        w: wrendns_api::ListsRefreshWrite,
    ) -> BoxFuture<Result<wrendns_api::model::ListsRefreshResult, Problem>> {
        let cfg = self.src.config.load();
        let configured: Vec<(String, bool)> = cfg
            .list
            .iter()
            .map(|l| (l.name.to_string(), l.enabled))
            .collect();
        let shared = self.src.lists.load_full();
        let r = match &shared {
            Some(l) => wrendns_api::lists_api::answer(
                &configured,
                &w,
                Some(crate::http::node_name(&cfg)),
                |n| l.fetcher.is_refreshing(n),
                |names| {
                    tracing::info!(by = %w.by, lists = ?names, "refreshing lists (API)");
                    l.fetcher.request_refresh_of(names);
                },
            ),
            // An emergency primary that took over from a synced replica keeps the lists it was
            // sent; list refresh is paused until the cluster has its usual primary (spec/12 §5).
            None if crate::replication::follows_primary(&cfg)
                && self.src.cluster.as_ref().is_some_and(|c| c.is_primary()) =>
            {
                Err(Problem::unavailable(
                    "this node took over as primary in an emergency: it serves the lists it was last sent and doesn't download them",
                )
                .hint("List refresh is paused while the cluster runs on an emergency primary (it resumes when the usual primary is back); DNS keeps answering with the last lists meanwhile."))
            }
            // A synced cluster replica serves the primary's lists (CLU-003); the federated
            // backend forwards there, so this is a primary it couldn't reach.
            None if crate::replication::follows_primary(&cfg) => Err(Problem::unavailable(
                "this node is a cluster replica: the primary downloads the lists, and it isn't reachable",
            )
            .hint("Retry when the primary is back, or refresh on the primary; this node keeps serving the last lists meanwhile.")),
            // Nothing configured: nothing to download (no fetcher runs without lists).
            None if configured.is_empty() && cfg.node.role != wrendns_config::Role::Resolver => {
                wrendns_api::lists_api::answer(&configured, &w, None, |_| false, |_| {})
            }
            None => Err(wrendns_api::lists_api::not_here()),
        };
        Box::pin(async move { r })
    }

    // REQ: OBS-015 (ADR-104) — this node's own conditions.
    // REQ: OBS-020 (ADR-107)
    fn probes(&self) -> Vec<wrendns_api::model::ProbeResult> {
        self.src.probes.results()
    }

    // REQ: OBS-020 (T47.1, ADR-1161)
    fn network_dns_checks(&self) -> Vec<wrendns_api::model::NetworkDnsCheck> {
        self.src.network_dns.results()
    }

    // REQ: OBS-018 (ADR-109)
    fn shadow_lists(&self) -> Vec<wrendns_api::model::ShadowListStats> {
        self.src
            .shadow
            .lists_view(&self.src.pipeline.current().policy.shadow_lists)
    }
    fn overblocking(&self, limit: usize) -> Vec<wrendns_api::model::OverblockSuspect> {
        self.src.shadow.suspects_view(limit)
    }

    // REQ: DNS-906 (T40.5) - this node's root trust anchors.
    fn trust_anchors(&self) -> Vec<wrendns_api::model::TrustAnchorStatus> {
        vec![crate::anchors::status(&self.src.pipeline.rollover)]
    }

    // REQ: OBS-019 (ADR-108)
    fn upstream_checks(&self) -> Vec<wrendns_api::model::UpstreamChecks> {
        let names: Vec<String> = self
            .src
            .pipeline
            .current()
            .router
            .upstreams()
            .iter()
            .map(|u| u.name.clone())
            .collect();
        vec![
            self.src
                .pipeline
                .quality
                .view(&self.src.config.load().upstream_check, &names),
        ]
    }

    // REQ: OBS-901 (T26.2, ADR-958) — `[map]` as this node runs it.
    fn map_settings(&self) -> Option<wrendns_api::map::MapSettings> {
        let cfg = self.src.config.load();
        Some(wrendns_api::map::MapSettings {
            enabled: cfg.map.enabled,
            event_rate: cfg.map.event_rate,
            thresholds: wrendns_api::map::Thresholds::from_config(&cfg.map, cfg.slo.latency_ms),
        })
    }

    // REQ: OBS-902 (T26.4, ADR-959) - the GeoIP database of this node (resolver pods keep none).
    fn geoip_status(&self) -> Option<wrendns_api::model::GeoipStatus> {
        let cfg = self.src.config.load();
        (cfg.node.role != wrendns_config::Role::Resolver).then(|| {
            self.src
                .geoip
                .model(&cfg.map.geoip, crate::pipeline::unix_now())
        })
    }

    fn geoip_update(&self, edition: &str) -> Result<wrendns_api::model::GeoipStatus, Problem> {
        let cfg = self.src.config.load();
        if cfg.node.role == wrendns_config::Role::Resolver {
            return Err(Problem::not_found("this node keeps no GeoIP database"));
        }
        let id = geoip_edition(edition)?;
        if !cfg.map.geoip.enabled {
            return Err(
                Problem::new(Code::Conflict, "GeoIP is off: turn on [map.geoip] first")
                    .hint("Settings, Query handling, GeoIP database: the toggle (an admin's)."),
            );
        }
        // REQ: OBS-902 (T26.10) - an edition that is switched off is not fetched.
        if !id.on(&cfg.map.geoip) {
            return Err(Problem::new(
                Code::Conflict,
                format!("the {} database is switched off", id.word()),
            )
            .hint("Settings, Query handling, GeoIP database: the switch of that database (an admin's)."));
        }
        if !self.src.geoip.update_for_config(id, &cfg.map.geoip) {
            return Err(Problem::new(
                Code::Conflict,
                "a GeoIP download is already running on this node",
            ));
        }
        Ok(self
            .src
            .geoip
            .model(&cfg.map.geoip, crate::pipeline::unix_now()))
    }

    // REQ: OBS-902, API-901 (T26.9) - "Check": the size the source announces, and the space.
    fn geoip_check(&self, edition: &str) -> Result<wrendns_api::model::GeoipCheck, Problem> {
        let cfg = self.src.config.load();
        if cfg.node.role == wrendns_config::Role::Resolver {
            return Err(Problem::not_found("this node keeps no GeoIP database"));
        }
        let id = geoip_edition(edition)?;
        let c = self
            .src
            .geoip
            .check_for(id, &cfg.map.geoip, crate::pipeline::unix_now());
        Ok(wrendns_api::model::GeoipCheck {
            url: c.url,
            size_bytes: c.size,
            inflated_estimate_bytes: c.inflated_estimate,
            need_bytes: c.need.map(|n| n.total()),
            min_free_bytes: c.need.map(|n| n.min_free),
            free_checked: c.free.is_some(),
            free_bytes: c.free,
            max_size_bytes: c.max_size,
            ok: c.ok,
            code: c.code,
            detail: c.detail,
            dir: c.dir,
            dir_writable: c.dir_writable,
        })
    }

    fn geoip_delete(&self, edition: &str) -> Result<wrendns_api::model::GeoipStatus, Problem> {
        let cfg = self.src.config.load();
        if cfg.node.role == wrendns_config::Role::Resolver {
            return Err(Problem::not_found("this node keeps no GeoIP database"));
        }
        let id = geoip_edition(edition)?;
        self.src.geoip.delete_for(id).map_err(|e| {
            Problem::internal(format!("the GeoIP database couldn't be removed: {e}"))
        })?;
        Ok(self
            .src
            .geoip
            .model(&cfg.map.geoip, crate::pipeline::unix_now()))
    }

    // REQ: OBS-902, NFR-001 (T26.11) - streamed upload directly to disk under `max_size`.
    fn geoip_upload_begin(
        &self,
        edition: &str,
        announced_bytes: Option<u64>,
    ) -> Result<Box<dyn wrendns_api::GeoipUpload>, Problem> {
        let cfg = self.src.config.load();
        if cfg.node.role == wrendns_config::Role::Resolver {
            return Err(Problem::not_found("this node keeps no GeoIP database"));
        }
        let id = geoip_edition(edition)?;
        if !cfg.map.geoip.enabled {
            return Err(
                Problem::new(Code::Conflict, "GeoIP is off: turn on [map.geoip] first")
                    .hint("Settings, Query handling, GeoIP database: the toggle (an admin's)."),
            );
        }
        if !id.on(&cfg.map.geoip) {
            return Err(Problem::new(
                Code::Conflict,
                format!("the {} database is switched off", id.word()),
            )
            .hint("Settings, Query handling, GeoIP database: the switch of that database (an admin's)."));
        }
        self.src.geoip.begin_upload(
            id,
            &cfg.map.geoip,
            std::path::Path::new(cfg.node.data_dir.as_str()),
            announced_bytes,
            crate::pipeline::unix_now(),
        )
    }

    fn geoip_locate(&self, ips: &[IpAddr]) -> wrendns_api::map::GeoAnswer {
        use wrendns_api::map::{GeoAnswer, GeoCity, GeoOwner, GeoState};
        let cfg = self.src.config.load();
        let home = cfg
            .map
            .geoip
            .home_country
            .as_ref()
            .map(|c| c.as_str().to_ascii_uppercase());
        let missing = |home, attribution| GeoAnswer {
            state: GeoState::Missing,
            home,
            attribution,
            ..GeoAnswer::default()
        };
        let attribution =
            Some(crate::geoip::attribution_for(&cfg.map.geoip)).filter(|s| !s.is_empty());
        // REQ: OBS-902 (T26.12) - the world view goes through the node's one set of locate permits
        // and 250 ms budget, as the located rows do.
        match self.src.geoip.place(&cfg.map.geoip, ips) {
            Ok(p) if p.country_known => {
                if p.cut {
                    tracing::warn!(
                        asked = ips.len(),
                        "geoip: the lookup ran out of time; the addresses after it have no place"
                    );
                }
                GeoAnswer {
                    state: GeoState::Ready,
                    home,
                    countries: p
                        .places
                        .iter()
                        .map(|x| {
                            x.as_ref()
                                .and_then(|x| x.country)
                                .map(|c| String::from_utf8_lossy(&c).into_owned())
                        })
                        .collect(),
                    cities: if p.has_city {
                        p.places
                            .iter()
                            .map(|x| {
                                let x = x.as_ref()?;
                                Some(GeoCity {
                                    name: x.city.clone()?,
                                    lat: x.lat?,
                                    lon: x.lon?,
                                })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    },
                    owners: if p.has_owner {
                        p.places
                            .iter()
                            .map(|x| {
                                let x = x.as_ref()?;
                                Some(GeoOwner {
                                    asn: x.asn?,
                                    name: x.owner.clone()?,
                                })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    },
                    partial: p.cut,
                    attribution,
                }
            }
            Ok(_) | Err(crate::geoip::Unavailable::Missing) => missing(home, attribution),
            Err(crate::geoip::Unavailable::Off) => GeoAnswer::default(),
        }
    }

    // REQ: OBS-902, OBS-003 (T26.12, ADR-1122 sections 2 and 6) - where answer addresses are, in this
    // node's databases, now. Nothing is placed at a privacy level above 0 (an address is a stored
    // answer; levels 1 and 2 keep only the map's prefixes, level 3 nothing).
    fn geoip_place(&self, ips: &[IpAddr]) -> wrendns_api::locate::PlaceAnswer {
        use wrendns_api::locate::{PlaceAnswer, PlaceState};
        let cfg = self.src.config.load();
        let state = |state| PlaceAnswer {
            state,
            ..PlaceAnswer::default()
        };
        if !cfg.map.geoip.enabled {
            return state(PlaceState::Off);
        }
        if cfg.telemetry.qlog.privacy_level > 0 {
            return state(PlaceState::Privacy);
        }
        match self.src.geoip.place(&cfg.map.geoip, ips) {
            Err(crate::geoip::Unavailable::Off) => state(PlaceState::Off),
            Err(crate::geoip::Unavailable::Missing) => state(PlaceState::Missing),
            Ok(p) => PlaceAnswer {
                state: PlaceState::Ready,
                budget: p.cut,
                places: p
                    .places
                    .into_iter()
                    .map(|x| x.map(query_location))
                    .collect(),
            },
        }
    }

    // REQ: OBS-901 (T26.2, ADR-958 sections 2 and 6) — this node's window of sampled lookups
    // and what it knows of its own health. Reads the aggregator's window under its lock for a
    // moment; never touches a worker or a peer.
    fn map_part(&self) -> Option<wrendns_api::map::MapPart> {
        let cfg = self.src.config.load();
        if !cfg.map.enabled {
            return None;
        }
        let now = crate::pipeline::unix_now();
        let mut window = self.src.pipeline.telemetry.map_window(now)?;
        let upstreams = self
            .upstreams()
            .into_iter()
            .map(|u| wrendns_api::map::PartUpstream {
                id: u.id,
                ip: endpoint_ip(&u.endpoint),
                host: endpoint_host(&u.endpoint),
                name: u.name,
                breaker: u.breaker,
                groups: u.groups,
                route_problem: u.route_problem,
            })
            .collect();
        let health = self.health();
        let reasons = health
            .reasons
            .iter()
            .take(5)
            .map(|r| (r.code.clone(), r.summary.clone()))
            .collect();
        // Open findings nobody has acknowledged, at privacy level 0 only (ADR-958 section 7).
        let anomalous = if window.privacy == 0 {
            self.anomalies(now.saturating_sub(86_400))
                .into_iter()
                .filter(|f| f.acknowledged.is_none() && f.muted_by.is_none() && !f.informational)
                .map(|f| f.client)
                .collect()
        } else {
            Vec::new()
        };
        // REQ: OBS-902 (ADR-1122 section 2) — the window's answer prefixes, cut from the first
        // A or AAAA address of each answer sent (never the address; none at privacy level 3).
        // (Moved out of the window, so a part carries them once.)
        let answers = std::mem::take(&mut window.answers)
            .into_iter()
            .map(|a| wrendns_api::map::AnswerPrefix {
                addr: a.addr,
                weighted: u64::from(a.c.weighted),
                sampled: u64::from(a.c.sampled),
                slow: u64::from(a.c.slow),
            })
            .collect();
        Some(wrendns_api::map::MapPart {
            node: crate::http::node_name(&cfg),
            window,
            upstreams,
            level: health.level,
            reasons,
            groups: cfg.group.iter().map(|g| g.name.to_string()).collect(),
            anomalous,
            // REQ: OBS-902 (ADR-1122 section 1) - the answer address is recorded now.
            answers_recorded: true,
            answers,
        })
    }

    // REQ: OBS-016 (ADR-105)
    fn slo_settings(&self) -> wrendns_api::slo::Settings {
        crate::health::slo_settings(&self.src.config.load())
    }

    #[allow(clippy::too_many_lines)] // one reason list, each source's reasons in turn
    fn health(&self) -> wrendns_api::model::Health {
        let now = crate::pipeline::unix_now();
        let recent = self.timeseries(Step::Minute, now.saturating_sub(300), now);
        let upstreams = self.upstreams();
        let lists = self.src.lists.load().is_some().then(|| self.lists());
        let disk_used_percent =
            self.src
                .host
                .latest()
                .and_then(|s| match (s.disk_total, s.disk_free) {
                    #[allow(clippy::cast_precision_loss)] // byte counts as a share
                    (Some(t), Some(f)) if t > 0 => {
                        Some(t.saturating_sub(f) as f64 * 100.0 / t as f64)
                    }
                    _ => None,
                });
        let probes = self.src.probes.results();
        let mut reasons = crate::health::local_reasons(&crate::health::Local {
            // REQ: OPS-010 — a node in maintenance still serves.
            serving: self.src.readiness.serving(),
            upstreams: &upstreams,
            recent: &recent,
            lists: lists.as_deref(),
            disk_used_percent,
            probes: &probes,
            cert_warn_days: self.src.config.load().probe.cert_warn_days,
            kubernetes_stale_s: {
                let now = crate::kubernetes::now_s();
                let k = &self.src.pipeline.kube;
                k.stale(now).then(|| k.age_s(now).unwrap_or(0))
            },
            unknown_categories: &wrendns_config::categories::unknown_ids(&self.src.config.load()),
        });
        // REQ: DSC-002 (T25.3) — a discovery worker that is refused or keeps crashing: degraded.
        let inventory = self.src.discovery.status();
        reasons.extend(crate::health::discovery_reasons(
            &inventory.workers,
            &inventory.agents,
        ));
        // REQ: DSC-906 (T31.2) — the CMDB at a cap or failing to write: degraded, DNS unaffected.
        reasons.extend(crate::health::cmdb_reasons(&self.src.cmdb.status()));
        // REQ: DSC-918 (T31.9b) — a running feed no companion pulled for 24 hours: degraded.
        reasons.extend(crate::health::feed_reasons(
            self.src.cmdb.feed().quiet_for(
                i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis()),
                )
                .unwrap_or(i64::MAX),
            ),
        ));
        // REQ: DSC-918 (ADR-1118 note (m)) — a feed whose latest batches left records out for
        // want of room: degraded, DNS unaffected.
        let feed = self.src.cmdb.feed();
        reasons.extend(crate::health::feed_full_reasons_with(
            feed.left_out(),
            feed.snapshot_floor_mib(),
            feed.max_tracked(),
        ));
        // REQ: OPS-014 (ADR-903 §3) — a locked store, or secrets on a data directory that isn't
        // kept: degraded, DNS unaffected.
        reasons.extend(crate::secrets::store::health_reasons(
            &self.src.secrets.status(),
        ));
        // REQ: API-902 (ADR-956 §4, ADR-957) — guarded entries ignored by the environment switch,
        // or a confirmed listener that fell back at this start: degraded, DNS unaffected.
        reasons.extend(crate::guarded::health_reasons());
        // REQ: DSC-908, CLD-920 (ADR-1096 point 5) — a first use the upgrade gate is holding back.
        reasons.extend(crate::health::upgrade_gate_reasons(
            &crate::upgrade_gate::standing(self.src.cluster.as_deref()),
        ));
        // REQ: DSC-908 (ADR-1104 point 5) - locations held out since start-up until the members are checked.
        reasons.extend(crate::health::locations_held_reasons(
            crate::upgrade_gate::HOLD
                .reason(self.src.cluster.as_deref())
                .as_deref(),
        ));
        reasons.extend(self.dns_provider_reasons());
        // REQ: DNS-906 (T40.5) — a root key in its hold-down, or a revoked trust anchor.
        reasons.extend(crate::health::anchor_reasons(
            self.src
                .pipeline
                .rollover
                .reasons(wrendns_upstream::rfc5011::unix_now()),
        ));
        // REQ: DNS-909 (T40.8) — no usable local copy of the root zone, or an old one.
        reasons.extend(crate::health::root_copy_reasons(
            wrendns_upstream::rootzone::shared().reasons(wrendns_upstream::rfc5011::unix_now()),
        ));
        // REQ: API-007 (T35.1) — names a configuration file defines with HTML codes in them.
        reasons.extend(crate::names_repair::health_reasons());
        // REQ: API-910, OPS-903 (T43.6, design 8.2) — a stopped update, a restore that failed or
        // does not match, an unreachable helper, outdated units.
        #[cfg(unix)]
        reasons.extend(crate::update_rollout::signals::health_here(&self.src));
        // REQ: DNS-901 (ADR-1090 point 1) — a listener gated only by the default refuses clients
        // without a key after an upgrade: shown until the file sets the flag (true or false).
        reasons.extend(crate::health::gate_default_reasons(
            &self.src.config.load().listen,
            crate::gate_host::facts(),
        ));
        // REQ: DNS-901 (ADR-1090 point 2) — the host's addresses changed since the listeners were
        // bound: a wildcard listener's default would now resolve differently.
        reasons.extend(crate::health::gate_stale_reasons(
            &self.src.config.load().listen,
            &crate::gate_host::facts_for,
            crate::gate_host::read(),
        ));
        // REQ: DNS-901 (ADR-1090 point 3) — a listener whose socket is not what the configuration
        // asks for after an apply.
        reasons.extend(crate::health::listener_not_applied_reasons(
            &crate::gate_host::mismatched(&self.src.config.load().listen),
        ));
        // REQ: CLD-927 (ADR-1180 point 7) — a listener that has no certificate yet.
        reasons.extend(crate::health::hosted_certificate_waiting_reasons(
            &self.src.config.load().listen,
        ));
        // REQ: CLD-927 (ADR-1180 point 6) — the DNS site's certificate was not renewed in time.
        reasons.extend(self.src.cloud.hosted_health(std::path::Path::new(
            self.src.config.load().node.data_dir.as_str(),
        )));
        // REQ: CLD-931 (ADR-1185 point 9) — the web UI at home would be gone after a failover.
        reasons.extend(crate::cloud::ui_at_home::shared().health(&self.src.config.load()));
        // REQ: CLD-901 (`spec/14` §13) — cloud tunnel health reasons (degraded, DNS unaffected);
        // empty when unlinked.
        reasons.extend(self.src.cloud.health_reasons());
        // REQ: CLD-912 (T36.18, ADR-1062 point 2) — platform key manifest expiry and timestamp
        // freshness staleness (degraded, DNS unaffected; empty on unlinked offline first boot).
        reasons.extend(crate::health::platform_reasons(
            self.src
                .platform
                .health_reasons(self.src.cloud.is_linked(), self.src.cloud.now_unix()),
        ));
        // REQ: CLD-922 (`spec/14` §6.4) — the cloud cannot take this cluster's policy as it is.
        reasons.extend(crate::health::platform_reasons(
            crate::cloud::sync_ops::health_reasons(&self.src),
        ));
        // REQ: API-004, CLD-902 (T36.6 AC 8, ADR-1051 point 6) — unacknowledged CT alert raises
        // severe health and blocks relayed sign-in until acknowledged on the LAN (DNS unaffected).
        if let Some(auth) = self.src.auth.get()
            && let Ok(hs) = auth.hosted_settings()
            && hs.ct_alert_active
        {
            reasons.push(crate::health::cloud_ct_alert_reason(
                hs.ct_alert_reason.as_deref(),
            ));
        }
        // REQ: CLD-929 (T36.7, ADR-1183) — what the certificate watch found, and whether it runs.
        reasons.extend(crate::cloud::ct_watch::health(
            &crate::cloud::ct_watch::view(&self.src),
            crate::pipeline::unix_now(),
        ));
        // REQ: OPS-010 — a standalone node in maintenance leaves its own conditions out (in a
        // cluster, the federated health does it from every node's heartbeats).
        let mut maintenance = Vec::new();
        if self.src.cluster.is_none()
            && let Some(w) = self.src.maintenance.current(crate::maintenance::now_ms())
        {
            reasons.clear();
            maintenance.push(crate::maintenance::api_window(
                &w.cluster_window(),
                crate::maintenance::now_ms(),
                Some(crate::maintenance::label(&self.src)),
            ));
        }
        // REQ: OBS-016 (ADR-105) — in a cluster the objectives cover every node, so the
        // federated health adds them once; a standalone node adds its own.
        if self.src.cluster.is_none() {
            reasons.extend(crate::health::slo_reasons(self, now));
        }
        let mut h = crate::health::summarize(
            reasons,
            Vec::new(),
            format_us(now.saturating_mul(1_000_000)),
        );
        h.maintenance = maintenance;
        h
    }

    // REQ: OPS-010 (ADR-118) — this node's own maintenance (in a cluster, the federated
    // backend sends requests for other nodes to them).
    fn maintenance(
        &self,
        node: &str,
        w: wrendns_api::MaintenanceWrite,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::MaintenanceResult, Problem>> {
        crate::maintenance::local_backend_call(Arc::clone(&self.src), node, w)
    }

    // REQ: CLU-014 (ADR-151) — failover drills on this node (a cluster routes them first).
    fn drill(
        &self,
        node: &str,
        w: wrendns_api::DrillWrite,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::DrillStart, Problem>> {
        let src = Arc::clone(&self.src);
        if let Err(p) = local_node(&src, node) {
            return Box::pin(async move { Err(p) });
        }
        Box::pin(async move { crate::drill::apply(src, w, None).await })
    }

    fn drill_active(
        &self,
        node: &str,
    ) -> wrendns_api::BoxFuture<Result<Option<wrendns_api::model::ActiveDrill>, Problem>> {
        let r = local_node(&self.src, node).map(|()| crate::drill::active(&self.src));
        Box::pin(async move { r })
    }

    fn drills(
        &self,
        limit: usize,
        offset: usize,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::DrillPage, Problem>> {
        let p = crate::drill::page(crate::drill::list(&self.src), limit, offset, Vec::new());
        Box::pin(async move { Ok(p) })
    }

    fn drill_report(
        &self,
        id: &str,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::DrillReport, Problem>> {
        let r = crate::drill::report(&self.src, id).ok_or_else(|| {
            Problem::not_found(format!("no drill `{id}`"))
                .hint("List them with GET /api/v1/drills.")
        });
        Box::pin(async move { r })
    }

    fn affinity(
        &self,
        days: u32,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::AffinityPage, Problem>> {
        let own = vec![(
            crate::maintenance::label(&self.src),
            crate::drill::seen_rows(&self.src, days),
        )];
        let p = crate::drill::affinity_page(days, own, Vec::new());
        Box::pin(async move { Ok(p) })
    }

    // REQ: CLU-013 (T13.2) — rollouts and pins: this node's publisher (the primary), or what
    // the version it applied says.
    fn rollout_status(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::RolloutStatus, Problem>> {
        let r = crate::rollout::surface::status(&self.src);
        Box::pin(async move { r })
    }

    fn cluster_versions(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::ClusterVersions, Problem>> {
        let r = crate::rollout::surface::versions(&self.src);
        Box::pin(async move { r })
    }

    fn rollout_command(
        &self,
        w: wrendns_api::RolloutWrite,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::RolloutAction, Problem>> {
        let src = Arc::clone(&self.src);
        let version = self.config_version();
        Box::pin(async move { crate::rollout::surface::command(&src, version, w).await })
    }

    // REQ: OPS-008 (T7.19, T51.5) — this node's DHCP leases.
    fn dhcp_leases(&self) -> Vec<wrendns_api::model::DhcpLease> {
        let cfg = self.src.config.load_full();
        let level = cfg.telemetry.qlog.privacy_level;
        // REQ: DNS-023 (T22.1), OPS-008 (T51.5 AC2/AC3) — the name each address answers as; when
        // the DNS name came from a DHCP lease, never leak it in clear at privacy level 1+.
        let dns = self.src.pipeline.device_names.load();
        let dns_name = |ip: &std::net::Ipv4Addr| {
            if level >= 1 && dns.from_dhcp_ips.contains(ip) {
                None
            } else {
                dns.by_ip.get(ip).cloned()
            }
        };
        let inv = self.src.discovery.inventory();
        let state = self.src.pipeline.current();
        let clients = &state.policy.clients;
        // REQ: T8.2, DSC-925 (T44.7) — the routers' DHCP clients. When the inventory reports a
        // newer DHCP hostname or mDNS name contradicting a non-randomised router-only name, show
        // the newer name and keep the router's beside it marked stale.
        let mut v: Vec<wrendns_api::model::DhcpLease> = self
            .src
            .pipeline
            .router_leases
            .load()
            .values()
            // REQ: T8.2 (ADR-166, ADR-942) — an offline client is listed, marked `offline`; it
            // names no DNS name here (device_dns), gives no binding (discovery) and isn't a device.
            .map(|l| {
                let (hostname, client_name, stale_router_name) =
                    router_lease_names(&self.src, l, clients, &cfg.router, inv.as_deref());
                wrendns_api::model::DhcpLease {
                    mac: l.mac.clone(),
                    ip: l.ip.to_string(),
                    hostname,
                    client_name,
                    expires_unix_seconds: l.expires,
                    source: "router".to_owned(),
                    router: l.router.clone(),
                    dns_name: if l.offline { None } else { dns_name(&l.ip) },
                    offline: l.offline,
                    // REQ: DNS-023 (T24.8) — the addresses the router reports; an offline client
                    // has none (it isn't on the network now).
                    ipv6: l.ipv6.iter().map(ToString::to_string).collect(),
                    reserved: false,
                    node: None,
                    state: None,
                    stale_router_name,
                }
            })
            .collect();
        // REQ: T8.3, T8.6 — and the names devices announce over mDNS (routers win). An offline
        // client doesn't hold its address now (UniFi reuses it), so it doesn't hide a live device.
        let known: std::collections::HashSet<String> = v
            .iter()
            .filter(|l| !l.offline)
            .map(|l| l.ip.clone())
            .collect();
        for l in self.src.pipeline.mdns_names.load().values() {
            if known.contains(&l.ip.to_string()) {
                continue;
            }
            v.push(wrendns_api::model::DhcpLease {
                mac: String::new(),
                ip: l.ip.to_string(),
                hostname: l.hostname.clone(),
                client_name: device_name(&self.src, l.ip.to_ipv6_mapped().octets()),
                expires_unix_seconds: 0,
                source: "mdns".to_owned(),
                router: None,
                dns_name: dns_name(&l.ip),
                offline: false,
                ipv6: Vec::new(),
                reserved: false,
                node: None,
                state: None,
                stale_router_name: None,
            });
        }
        // REQ: OPS-008, DNS-023 (T51.3, T51.5) — merge own DHCP leases (`source = "dhcp"`),
        // enriching active rows with raw `client_name` and `dns_name` before `shape_leases`
        // applies per-level privacy shaping (level 1 hashes once; level 2+ strips).
        let res_client_by_mac: std::collections::HashMap<String, String> = cfg
            .dhcp
            .reservation
            .iter()
            .filter_map(|r| {
                let id = r.client.as_ref()?.as_str();
                let name = cfg
                    .client
                    .iter()
                    .find(|c| c.id.as_ref().is_some_and(|cid| cid.as_str() == id))
                    .map(|c| c.name.to_string())?;
                Some((r.name(), name))
            })
            .collect();
        let mut own = crate::dhcp::runtime::global().own_lease_rows(&cfg);
        for l in &mut own {
            if level >= 2 {
                continue;
            }
            if let Ok(ip) = l.ip.parse::<std::net::Ipv4Addr>() {
                let is_active = l.state.as_deref() == Some("active");
                l.client_name = res_client_by_mac.get(&l.mac).cloned().or_else(|| {
                    device_name_raw(&self.src, ip.to_ipv6_mapped().octets()).map(|(n, _)| n)
                });
                if is_active {
                    l.dns_name = dns.by_ip.get(&ip).cloned();
                }
            }
        }
        v.extend(own);
        v.sort_by_key(|l| l.ip.parse::<std::net::Ipv4Addr>().map_or(0, u32::from));
        v
    }

    // REQ: API-013 (T22.2) — the routers' networks, then the groups' networks no router
    // reported, each with its group and how many known devices are in it.
    // REQ: OPS-905 (T51.3 stage 3) — routers whose `rest/networkconf` failed or had an unparsable range.
    fn router_networks_unreadable(&self) -> Vec<String> {
        self.src.routers.networks_unreadable()
    }
    // REQ: API-016 (T23.7, T23.8) — the routers in the configuration, with this node's status.
    fn router_entries(&self) -> Vec<wrendns_api::model::RouterEntry> {
        let cfg = self.src.config.load_full();
        let file = self.src.file_config.load_full();
        let status = self.src.routers.snapshot();
        cfg.router
            .iter()
            .map(|r| router_entry(&self.src, r, &file, status.get(r.name.as_str())))
            .collect()
    }
    // REQ: CLD-904, CLD-919 (T36.10b step b3) - a test, a record read or an adopt, run on this node.
    fn dns_provider_op(
        &self,
        op: wrendns_api::DnsProviderOp,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::dns_provider_ops::run(&src, op).await })
    }

    // REQ: DSC-915 (T36.10e) - dynamic DNS runs on the primary (a replica forwards).
    fn dynamic_dns_op(
        &self,
        op: wrendns_api::DynamicDnsOp,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::dynamic_dns::ops::run(&src, op).await })
    }
    fn dynamic_dns(&self) -> wrendns_api::model::DynamicDnsList {
        crate::dynamic_dns::settings::list(&self.src)
    }
    // REQ: CLD-903 (T36.10d) - the certificates, on the primary (a replica forwards).
    fn certificates(&self) -> wrendns_api::model::CertificateList {
        crate::acme::settings::list(&self.src)
    }
    fn certificate_op(
        &self,
        op: wrendns_api::CertificateOp,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::acme::ops::run(&src, &op).await })
    }
    fn public_names(&self) -> wrendns_api::model::PublicNameList {
        crate::dynamic_dns::settings::list_names(&self.src)
    }

    // REQ: CLD-904 (T36.10b) - the DNS providers in effect, and whether the start-up hold keeps them
    // out of what this node serves.
    fn dns_providers(&self) -> wrendns_api::model::DnsProviderList {
        crate::dns_provider_settings::list(&self.src)
    }
    // REQ: OPS-008, DSC-919 (T51.3) - the DHCP pools and reservations in effect.
    fn dhcp_pools(&self) -> wrendns_api::dhcp_config_api::DhcpPoolList {
        dhcp_settings::pools(&self.src)
    }
    fn dhcp_reservations(&self) -> wrendns_api::dhcp_config_api::DhcpReservationList {
        dhcp_settings::reservations(&self.src)
    }
    fn dhcp_status(&self) -> wrendns_api::dhcp_api::DhcpStatusResponse {
        let cfg = self.src.config.load_full();
        let node = crate::http::node_name(&cfg);
        crate::dhcp::runtime::global().status_response(&cfg, &node)
    }
    fn dhcp_observations(&self) -> wrendns_api::dhcp_api::DhcpObservationsResponse {
        let level = self.src.config.load().telemetry.qlog.privacy_level;
        crate::dhcp::runtime::global().observations_response(level)
    }
    fn dhcp_cluster(&self) -> wrendns_api::dhcp_api::DhcpClusterResponse {
        let cfg = self.src.config.load_full();
        crate::dhcp::runtime::global().cluster_response(&cfg, self.src.cluster.as_deref())
    }
    // REQ: OPS-905, ADR-907 (T51.3 stage 3, AC14) — the ONLY caller of
    // `AdminPress::from_admin_route()` and the ONLY sender of `ThreadMsg::CheckNow`.
    fn list_device_backups(
        &self,
        router: &str,
    ) -> wrendns_api::BoxFuture<
        Result<
            wrendns_api::device_backups_api::DeviceBackupListResponse,
            wrendns_api::problem::Problem,
        >,
    > {
        let src = Arc::clone(&self.src);
        let name = router.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::device_backups::list(&src, &name))
                .await
                .map_err(|e| wrendns_api::problem::Problem::internal(e.to_string()))?
        })
    }

    fn diff_device_backups(
        &self,
        router: &str,
        device_key: &str,
        from: u64,
        to: u64,
    ) -> wrendns_api::BoxFuture<
        Result<
            wrendns_api::device_backups_api::DeviceBackupDiffResponse,
            wrendns_api::problem::Problem,
        >,
    > {
        let src = Arc::clone(&self.src);
        let name = router.to_owned();
        let dk = device_key.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                crate::device_backups::diff(&src, &name, &dk, from, to)
            })
            .await
            .map_err(|e| wrendns_api::problem::Problem::internal(e.to_string()))?
        })
    }

    fn snapshot_device_backups(
        &self,
        router: &str,
    ) -> wrendns_api::BoxFuture<
        Result<
            wrendns_api::device_backups_api::DeviceBackupSnapshotResponse,
            wrendns_api::problem::Problem,
        >,
    > {
        let src = Arc::clone(&self.src);
        let name = router.to_owned();
        Box::pin(async move { crate::device_backups::snapshot_router(src, name).await })
    }

    fn delete_device_backups(
        &self,
        router: &str,
    ) -> wrendns_api::BoxFuture<Result<u64, wrendns_api::problem::Problem>> {
        let src = Arc::clone(&self.src);
        let name = router.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                crate::device_backups::delete_for_router(&src, &name)
            })
            .await
            .map_err(|e| wrendns_api::problem::Problem::internal(e.to_string()))?
        })
    }

    fn dhcp_check_now(
        &self,
    ) -> wrendns_api::BoxFuture<
        Result<wrendns_api::dhcp_actions_api::DhcpCheckResponse, wrendns_api::problem::Problem>,
    > {
        let Some(tx) = crate::dhcp::runtime::global().sender() else {
            return Box::pin(std::future::ready(Err(
                wrendns_api::problem::Problem::unavailable(
                    "the DHCP listener is not running on this node",
                ),
            )));
        };
        let press = crate::dhcp::probe::AdminPress::from_admin_route();
        Box::pin(async move {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            tx.send(crate::dhcp::ThreadMsg::CheckNow(press, reply_tx))
                .await
                .map_err(|_| {
                    wrendns_api::problem::Problem::unavailable(
                        "the DHCP listener stopped before handling Check now",
                    )
                })?;
            let reply = reply_rx
                .await
                .map_err(|_| {
                    wrendns_api::problem::Problem::unavailable(
                        "the DHCP listener closed before answering Check now",
                    )
                })?
                .map_err(wrendns_api::problem::Problem::unavailable)?;
            Ok(wrendns_api::dhcp_actions_api::DhcpCheckResponse {
                servers: reply.servers.into_iter().map(|s| s.to_string()).collect(),
                probe_mac: reply.probe_mac,
            })
        })
    }
    // REQ: OPS-908, ADR-1210 (T52.5) — the DHCPv6 "Check now", with the same proof of a press.
    fn dhcp_v6_check_now(
        &self,
    ) -> wrendns_api::BoxFuture<
        Result<wrendns_api::dhcp_actions_api::DhcpV6CheckResponse, wrendns_api::problem::Problem>,
    > {
        use wrendns_api::problem::Problem;
        let press = crate::dhcp::probe::AdminPress::from_admin_route();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::dhcp6::global().check(press))
                .await
                .map_err(|_| Problem::unavailable("the DHCPv6 check stopped"))?
                .map(|servers| wrendns_api::dhcp_actions_api::DhcpV6CheckResponse { servers })
                .map_err(Problem::unavailable)
        })
    }
    // REQ: OPS-008 (T51.3 stage 3) — admin lease release (RESET) by MAC address.
    fn dhcp_release_lease(
        &self,
        mac: [u8; 6],
        mac_text: &str,
    ) -> wrendns_api::BoxFuture<
        Result<wrendns_api::dhcp_actions_api::DhcpReleaseResponse, wrendns_api::problem::Problem>,
    > {
        let mac_text = mac_text.to_owned();
        Box::pin(async move {
            let rt = crate::dhcp::runtime::global();
            if !rt.is_running() {
                return Err(wrendns_api::problem::Problem::unavailable(
                    "the DHCP listener is not running on this node",
                ));
            }
            let key = wrendns_dhcp::types::ClientKey::Mac(mac);
            let snap = rt.leases();
            let addrs: Vec<std::net::Ipv4Addr> = snap
                .rows
                .iter()
                .filter(|r| r.client.as_ref() == Some(&key))
                .map(|r| r.addr)
                .collect();
            if addrs.is_empty() {
                return Err(wrendns_api::problem::Problem::not_found(format!(
                    "no DHCP lease held for `{mac_text}`"
                )));
            }
            for addr in &addrs {
                if !rt.try_send_command(wrendns_dhcp::control::Command::Release { addr: *addr }) {
                    return Err(wrendns_api::problem::Problem::unavailable(
                        "the DHCP listener could not accept the release command",
                    ));
                }
            }
            Ok(wrendns_api::dhcp_actions_api::DhcpReleaseResponse {
                mac: mac_text,
                addresses: addrs.into_iter().map(|a| a.to_string()).collect(),
            })
        })
    }
    fn privacy_level(&self) -> u8 {
        self.src.config.load().telemetry.qlog.privacy_level
    }
    // REQ: API-016 (T23.10) — the providers (settings are the node-managed entries every member
    // holds; the status is this node's).
    fn oidc_provider_entries(&self) -> wrendns_api::model::OidcProviderList {
        crate::oidc_settings::list(&self.src)
    }
    // REQ: API-016 (T23.11) - the sinks and the OTLP export in effect on this node.
    fn sink_entries(&self) -> wrendns_api::model::SinkList {
        crate::sink_settings::list(&self.src)
    }
    fn otlp_entry(&self) -> wrendns_api::model::OtlpEntry {
        crate::sink_settings::otlp_entry(&self.src)
    }
    // REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — this node's per-node sections, or
    // another member's (the primary's rows for it).
    fn node_settings(
        &self,
        node: Option<&str>,
    ) -> Result<wrendns_api::model::NodeSettings, wrendns_api::problem::Problem> {
        let cfg = self.src.config.load();
        let file = self.src.file_config.load();
        let me = crate::node_settings::node_name(&cfg);
        let node = node.map_or_else(|| me.clone(), |n| n.trim().to_owned());
        if node != me && !crate::node_settings::members(&self.src).contains(&node) {
            return Err(wrendns_api::problem::Problem::not_found(format!(
                "no node of this cluster has the ID `{node}`"
            )));
        }
        let e = self
            .src
            .auth
            .get()
            .map(|a| crate::managed::entries(a.state()))
            .unwrap_or_default();
        Ok(crate::node_settings::describe(
            &file,
            &cfg,
            &e,
            &node,
            &me,
            crate::node_settings::started(),
        ))
    }
    // REQ: API-016 (T23.8) — one read of a draft, without saving it (admin; see the route).
    fn check_router(
        &self,
        draft: serde_json::Value,
    ) -> BoxFuture<Result<wrendns_api::model::RouterCheck, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::routers::check_draft(&src, draft).await })
    }
    // REQ: API-016 (T23.8, ADR-120) — the certificate a console presents (admin; see the route).
    fn router_certificate(
        &self,
        url: String,
    ) -> BoxFuture<Result<wrendns_api::model::RouterCertificate, Problem>> {
        Box::pin(async move { crate::router_cert::fetch(&url).await })
    }
    // REQ: UPS-004, API-002 (T24.36) — the catalog is compiled in; the route check reads the kernel's
    // table when asked, never from a query.
    fn upstream_presets(&self) -> wrendns_api::model::UpstreamPresets {
        crate::upstream_presets::presets()
    }
    #[allow(clippy::too_many_lines)] // one table, built in one pass
    // REQ: FLT-901 (T24.29, ADR-994 item 5): what bounds a selection on this node.
    fn category_env(&self) -> wrendns_api::categories_api::CategoryEnv {
        let cfg = self.src.config.load();
        let host = self.src.host.latest();
        // `WRENDNS_MEMORY_LIMIT` (bytes) wins: a test, or a measurement on a stand-in for a
        // smaller node. Else the container's limit, else the machine's RAM.
        let limit = crate::host::memory_limit().or_else(|| {
            host.as_ref()
                .and_then(|h| h.cgroup_mem_limit.or(h.mem_total))
        });
        wrendns_api::categories_api::CategoryEnv {
            entry_budget: cfg.filter.entry_budget,
            ads_tier: match cfg.filter.ads_tier {
                wrendns_config::AdsTier::Light => "light",
                wrendns_config::AdsTier::Pro => "pro",
                wrendns_config::AdsTier::ProPlus => "pro_plus",
                wrendns_config::AdsTier::Ultimate => "ultimate",
            }
            .to_owned(),
            compile_memory_bytes: cfg.filter.compile_memory.bytes(),
            memory_limit_bytes: limit,
            process_rss_bytes: host.and_then(|h| h.process_rss),
            node: None,
        }
    }

    // REQ: FLT-902 (T24.29): the picker's networks and devices.
    fn profile_devices(&self) -> wrendns_api::categories_api::ProfileDevices {
        self.profile_devices_with(&self.networks(), &self.dhcp_leases())
    }

    // REQ: API-010, API-013 (T24.41), OPS-008 (T51.5 AC2/AC3) - the picker over the rows the caller
    // read, shaped for privacy (level 1 hashes DHCP lease names; level 2+ omits own DHCP rows).
    fn profile_devices_with(
        &self,
        networks: &[wrendns_api::model::NetworkInfo],
        leases: &[wrendns_api::model::DhcpLease],
    ) -> wrendns_api::categories_api::ProfileDevices {
        let cfg = self.src.config.load();
        let level = cfg.telemetry.qlog.privacy_level;
        let shaped = wrendns_api::dhcp_api::shape_leases(leases.to_vec(), level, false);
        let managed = managed_names(&self.src);
        let identities: std::collections::HashMap<String, wrendns_api::model::DeviceIdentity> =
            self.src
                .identify
                .list()
                .into_iter()
                .map(|i| (i.client.clone(), i))
                .collect();
        crate::profiles::picker(&cfg, networks, &shaped, &identities, &|n: &str| {
            Some(
                if managed.iter().any(|m| m == n) {
                    "api"
                } else {
                    "file"
                }
                .to_owned(),
            )
        })
    }

    #[allow(clippy::too_many_lines)] // routers, interfaces and groups, merged into one list
    fn networks(&self) -> Vec<wrendns_api::model::NetworkInfo> {
        use std::net::{IpAddr, Ipv4Addr};
        let state = self.src.pipeline.current();
        let clients = &state.policy.clients;
        let routers = self.src.pipeline.router_leases.load();
        let dhcp = self.src.pipeline.dhcp_leases.load();
        let mdns = self.src.pipeline.mdns_names.load();
        let known: Vec<Ipv4Addr> = {
            // REQ: T8.2 (ADR-166), OPS-008 (T51.5) — active router, own DHCP, and mDNS devices.
            let mut a: Vec<Ipv4Addr> = routers
                .iter()
                .filter(|(_, l)| !l.offline)
                .map(|(ip, _)| *ip)
                .chain(dhcp.keys().copied())
                .chain(mdns.keys().copied())
                .collect();
            a.sort_unstable();
            a.dedup();
            a
        };
        let host_count = |prefix: u8| -> u64 {
            match prefix {
                32 => 1,
                31 => 2,
                p if p < 32 => (1u64 << (32 - u32::from(p))) - 2,
                _ => 0,
            }
        };
        let mask = crate::routers::prefix_mask;
        let inside = crate::routers::in_network;
        let group_of = |net: Ipv4Addr, prefix: u8| -> Option<String> {
            // The first host address stands for the network.
            let probe = if prefix >= 31 {
                net
            } else {
                Ipv4Addr::from(u32::from(net) | 1)
            };
            let g = clients.network_group(IpAddr::V4(probe))?;
            clients
                .groups()
                .get(usize::from(g))
                .map(|g| g.name.to_string())
        };
        let mut out: Vec<wrendns_api::model::NetworkInfo> = Vec::new();
        let dhcp_cfg = self.src.config.load_full();
        let dhcp_status = dhcp_handle().status();
        let dhcp_pool_for = |net: Ipv4Addr,
                             prefix: u8,
                             r: Option<&crate::routers::Network>|
         -> Option<wrendns_api::model::NetworkDhcpPool> {
            let pool = dhcp_cfg
                .dhcp
                .pool
                .iter()
                .find(|p| p.net() == Some((net, prefix)))?;
            let live = dhcp_status.pool(pool.name.as_str());
            let state = match live.map(|s| s.state) {
                Some(wrendns_dhcp::status::PoolState::Serving) => "serving",
                Some(wrendns_dhcp::status::PoolState::ListenOnly) => "listen_only",
                Some(wrendns_dhcp::status::PoolState::Off) | None => "off",
            }
            .to_owned();
            let router_dhcp_overlap = match r.and_then(|rn| rn.dhcp_start.zip(rn.dhcp_stop)) {
                Some((rs, re)) => {
                    u32::from(pool.range_start) <= u32::from(re)
                        && u32::from(rs) <= u32::from(pool.range_end)
                }
                None => false,
            };
            Some(wrendns_api::model::NetworkDhcpPool {
                name: pool.name.as_str().to_owned(),
                range_start: pool.range_start.to_string(),
                range_end: pool.range_end.to_string(),
                state,
                active: live.map_or(0, |s| s.usage.active),
                total: live.map_or(0, |s| s.usage.total),
                router_dhcp_overlap,
                relay_agents: pool.relay_agents.iter().map(ToString::to_string).collect(),
            })
        };
        let info = |name: String,
                    net: Ipv4Addr,
                    prefix: u8,
                    source: &str,
                    r: Option<&crate::routers::Network>,
                    own_vlan: Option<u16>| {
            let in_net: Vec<Ipv4Addr> = known
                .iter()
                .copied()
                .filter(|ip| inside(net, prefix, *ip))
                .collect();
            let devices = u64::try_from(in_net.len()).unwrap_or(u64::MAX);
            let pool = r.and_then(|r| Some((r.dhcp_start?, r.dhcp_stop?)));
            let outside_pool = pool.map_or(0, |(a, b)| {
                u64::try_from(in_net.iter().filter(|ip| **ip < a || **ip > b).count())
                    .unwrap_or(u64::MAX)
            });
            let addresses = host_count(prefix);
            #[allow(clippy::cast_precision_loss)]
            let used_percent = if addresses == 0 {
                0.0
            } else {
                (devices as f64 * 1000.0 / addresses as f64).round() / 10.0
            };
            wrendns_api::model::NetworkInfo {
                name,
                subnet: format!("{net}/{prefix}"),
                vlan: r.and_then(|r| r.vlan).or(own_vlan),
                gateway: r.and_then(|r| r.gateway).map(|g| g.to_string()),
                dhcp_start: r.and_then(|r| r.dhcp_start).map(|a| a.to_string()),
                dhcp_end: r.and_then(|r| r.dhcp_stop).map(|a| a.to_string()),
                domain: r.and_then(|r| r.domain.clone()),
                purpose: r.and_then(|r| r.purpose.clone()),
                source: source.to_owned(),
                router: r.map(|r| r.router.clone()),
                group: group_of(net, prefix),
                addresses,
                devices,
                used_percent,
                outside_pool,
                dhcp_pool: dhcp_pool_for(net, prefix, r),
                dns_servers: r
                    .map(|r| r.dns_servers.iter().map(ToString::to_string).collect())
                    .unwrap_or_default(),
            }
        };
        let nets = self.src.pipeline.router_networks.load();
        for n in nets.iter() {
            out.push(info(
                n.name.clone(),
                n.subnet,
                n.prefix,
                "router",
                Some(n),
                None,
            ));
        }
        // REQ: API-013 (T24.32) — the networks this node is directly on (tagged VLAN interfaces,
        // or its own LAN), unless a router already reported the same subnet.
        let own = crate::own_networks::current();
        for n in own.iter().filter(|n| {
            !nets
                .iter()
                .any(|r| r.subnet == n.subnet && r.prefix == n.prefix)
        }) {
            out.push(info(
                n.name.clone(),
                n.subnet,
                n.prefix,
                "interface",
                None,
                n.vlan,
            ));
        }
        for g in clients.groups() {
            for c in &g.networks {
                let IpAddr::V4(a) = c.addr else { continue };
                let net = Ipv4Addr::from(u32::from(a) & mask(c.prefix));
                if nets.iter().any(|n| n.subnet == net && n.prefix == c.prefix)
                    || own.iter().any(|n| n.subnet == net && n.prefix == c.prefix)
                {
                    continue;
                }
                out.push(info(g.name.to_string(), net, c.prefix, "group", None, None));
            }
        }
        // REQ: OPS-008 (T51.8) — surface configured DHCP pools (including relayed pools on
        // remote VLANs) even when no router or local interface reported that subnet.
        for p in &dhcp_cfg.dhcp.pool {
            let Some((net, prefix)) = p.net() else {
                continue;
            };
            let cidr = format!("{net}/{prefix}");
            if out.iter().any(|n| n.subnet == cidr) {
                continue;
            }
            out.push(info(
                p.name.as_str().to_owned(),
                net,
                prefix,
                "dhcp",
                None,
                None,
            ));
        }
        out
    }

    /// REQ: DSC-906 (T31.2) — the CMDB's status on this node.
    fn cmdb_status(&self) -> wrendns_api::cmdb_api::CmdbStatus {
        self.src.cmdb.status()
    }

    /// REQ: DSC-902 (T31.2) — a page of CIs from the CMDB on this node.
    fn cmdb_cis(
        &self,
        q: wrendns_api::cmdb_api::CmdbQuery,
    ) -> BoxFuture<Result<wrendns_api::cmdb_api::CmdbCiPage, Problem>> {
        let rt = Arc::clone(&self.src.cmdb);
        Box::pin(async move {
            let db = rt.db_or_503()?;
            let level = rt.level();
            blocking_cmdb(move || crate::cmdb::view::list(&db, &q, level)).await
        })
    }

    /// REQ: DSC-902 (T31.2) — one CI with its records.
    fn cmdb_ci(
        &self,
        id: String,
    ) -> BoxFuture<Result<wrendns_api::cmdb_api::CmdbCiDetail, Problem>> {
        let rt = Arc::clone(&self.src.cmdb);
        let now = i64::try_from(self.now_unix_seconds()).unwrap_or(i64::MAX);
        Box::pin(async move {
            let db = rt.db_or_503()?;
            let level = rt.level();
            let sources = rt.sources();
            blocking_cmdb(move || crate::cmdb::view::detail(&db, &id, now, level, &sources)).await
        })
    }

    /// REQ: DSC-903 (T31.2) — the open merge proposals.
    fn cmdb_proposals(
        &self,
    ) -> BoxFuture<Result<Vec<wrendns_api::cmdb_api::CmdbProposal>, Problem>> {
        let rt = Arc::clone(&self.src.cmdb);
        Box::pin(async move {
            let db = rt.db_or_503()?;
            let level = rt.level();
            blocking_cmdb(move || crate::cmdb::view::proposals(&db, level)).await
        })
    }

    /// REQ: DSC-903 (T31.2) — a manual change, on the CMDB's thread.
    fn cmdb_manual(
        &self,
        w: wrendns_api::cmdb_api::CmdbWrite,
    ) -> BoxFuture<Result<wrendns_api::cmdb_api::CmdbChange, Problem>> {
        let rt = Arc::clone(&self.src.cmdb);
        Box::pin(async move { rt.manual(w).await })
    }

    /// REQ: DSC-918 (T31.9c, ADR-1118 point 10) — one page of this node's CMDB export (503 unless the
    /// CMDB runs here, 422 at privacy level 2 and above).
    fn cmdb_export(
        &self,
        after: Option<String>,
        limit: usize,
    ) -> BoxFuture<Result<String, Problem>> {
        let rt = Arc::clone(&self.src.cmdb);
        Box::pin(async move { blocking_cmdb(move || rt.export(after.as_deref(), limit)).await })
    }

    /// REQ: DSC-918 (T31.9b) — a page of this node's observation feed (503 unless it produces).
    fn observations(
        &self,
        req: &wrendns_api::observations_api::FeedRequest,
    ) -> Result<wrendns_api::observations_api::ObservationPage, Problem> {
        self.src.cmdb.feed().page(req, self.src.cmdb.level())
    }

    /// REQ: DSC-918 (T31.9b) — a page of this node's snapshot (503 unless it produces).
    fn observations_snapshot(
        &self,
        req: &wrendns_api::observations_api::FeedRequest,
    ) -> Result<wrendns_api::observations_api::ObservationSnapshot, Problem> {
        self.src.cmdb.feed().snapshot(req, self.src.cmdb.level())
    }

    /// REQ: DSC-918, DSC-004 (T38.11) — live health snapshot from this node's health store under
    /// the feed's privacy level and pull rules (422 at level >= 2, 503 unless producing).
    fn observations_live(
        &self,
        req: &wrendns_api::observations_api::FeedRequest,
    ) -> Result<wrendns_api::observations_api::ObservationLive, Problem> {
        let (producer, epoch, level) = self
            .src
            .cmdb
            .feed()
            .check_live(req, self.src.cmdb.level())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Ok(self
            .src
            .discovery
            .health()
            .snapshot_live(producer, epoch, level, now))
    }

    /// REQ: DSC-918 (T31.9b) — the feed's status on this node, with its privacy level.
    fn observations_status(
        &self,
    ) -> Result<wrendns_api::observations_api::ObservationStatus, Problem> {
        Ok(self.src.cmdb.feed_status())
    }

    // REQ: OBS-010 (T9.6) — what the alert task last saw and sent.
    /// REQ: DSC-014 (T25.3) — the network inventory's status on this node.
    fn discovery_status(&self) -> wrendns_api::model::DiscoveryStatus {
        self.src.discovery.status()
    }

    /// REQ: DSC-004, API-901 (T38.11) — the network health store snapshot on this node.
    fn discovery_health(&self) -> wrendns_api::observations_api::DiscoveryHealthResponse {
        self.discovery_health_at(0)
    }

    /// REQ: DSC-004, API-901 (T38.11) — the network health store snapshot at `min_level`.
    fn discovery_health_at(
        &self,
        min_level: u8,
    ) -> wrendns_api::observations_api::DiscoveryHealthResponse {
        let node = crate::http::node_name(&self.src.config.load());
        self.src.discovery.discovery_health(min_level, &node)
    }

    /// REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11) — inventory alert snapshot on this node.
    fn inventory_alerts(&self, now: u64) -> wrendns_api::model::InventoryAlertsSnapshot {
        self.inventory_alerts_at(0, now)
    }

    /// REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11) — inventory alert snapshot at `min_level`.
    fn inventory_alerts_at(
        &self,
        min_level: u8,
        now: u64,
    ) -> wrendns_api::model::InventoryAlertsSnapshot {
        let level = min_level.max(self.privacy_level());
        self.src.discovery.inventory_alerts(level, now)
    }

    // REQ: DSC-004 (T25.6, ADR-1002) - **Test** of one SNMP agent, run by this node's poller.
    fn snmp_test(
        &self,
        w: wrendns_api::SnmpTestWrite,
    ) -> BoxFuture<Result<wrendns_api::model::SnmpTestResult, Problem>> {
        let rt = Arc::clone(&self.src.discovery);
        Box::pin(async move { rt.snmp_test(w).await })
    }

    fn alerts_status(&self) -> wrendns_api::model::AlertsStatus {
        let mut status = self
            .src
            .alerts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // REQ: DSC-926 (T31.15) — reflect live open companion alerts immediately on the primary.
        let primary = self.src.cluster.as_ref().is_none_or(|c| c.is_primary());
        if primary {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let comp = self.src.companion_alerts.firing_alerts(now_ms);
            status.companion_alerts_open = u32::try_from(comp.len()).unwrap_or(u32::MAX);
            status.firing.extend(comp);
            status
                .firing
                .sort_by(|a, b| (&a.rule, &a.subject).cmp(&(&b.rule, &b.subject)));
        } else {
            status.companion_alerts_open = 0;
        }
        status
    }

    // REQ: DSC-926 (T31.15, ADR-1118 note (d)) — preflight primary role (421) and privacy level (409).
    fn companion_alert_preflight(&self) -> Result<(), Problem> {
        if let Some(c) = &self.src.cluster
            && !c.is_primary()
        {
            let who = c
                .primary_urls()
                .into_iter()
                .next()
                .or_else(|| c.reachable_primary());
            let (detail, hint) = match who {
                Some(primary) => (
                    format!(
                        "this node is a replica; companion alerts are accepted only on the primary ({primary})"
                    ),
                    format!("Send companion alerts to the primary at {primary}."),
                ),
                None => (
                    "this node is a replica; companion alerts are accepted only on the primary"
                        .to_owned(),
                    "Send companion alerts to the cluster primary.".to_owned(),
                ),
            };
            return Err(Problem::new(Code::NotPrimary, detail).hint(hint));
        }
        let privacy = self.src.config.load().telemetry.qlog.privacy_level;
        if privacy >= 2 {
            return Err(Problem::new(
                Code::PrivacyLevel,
                format!("companion alerts are refused at privacy level {privacy}"),
            )
            .with_status(409));
        }
        Ok(())
    }

    // REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — validate, enforce limits,
    // audit (`cmdb.alert.raise`/`resolve`/`refused` with subject only at privacy level 0), and
    // queue for the alert task.
    fn submit_companion_alert(
        &self,
        caller: wrendns_api::companion_alerts_api::CompanionAlertCaller,
        req: wrendns_api::model::CompanionAlertRequest,
    ) -> Result<wrendns_api::model::CompanionAlertReply, Problem> {
        let cfg = self.src.config.load();
        let privacy = cfg.telemetry.qlog.privacy_level;
        let companion_origin = cfg
            .companion
            .iter()
            .find(|c| c.id.as_str() == caller.companion_id)
            .map(|c| c.upstream.as_str().to_owned());
        let (rule_name, destinations) = crate::companion_alerts::active_rule_destinations(&cfg);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let action = if req.state == "resolved" {
            "cmdb.alert.resolve"
        } else {
            "cmdb.alert.raise"
        };
        let req_kind = req.kind.clone();
        let req_subject = req.subject.clone();

        match self.src.companion_alerts.submit(
            &req,
            now_ms,
            privacy,
            companion_origin.as_deref(),
            rule_name.as_deref(),
            destinations,
        ) {
            Ok(reply) => {
                if let Some(auth) = self.src.auth.get() {
                    let mut detail = serde_json::json!({
                        "kind": req_kind,
                        "tokenId": caller.token_id,
                        "sent": reply.sent,
                        "reason": reply.reason,
                    });
                    if privacy == 0 {
                        detail["subject"] = serde_json::Value::String(req_subject);
                    }
                    let actor = wrendns_api::auth::Actor {
                        name: "companion:cmdb".to_owned(),
                        kind: "token",
                        remote: caller.source_ip.clone(),
                        reason: None,
                        relay: None,
                    };
                    auth.record(&actor, action, "companion:cmdb", &detail);
                }
                Ok(reply)
            }
            Err(err) => {
                let (problem, reason, kind) = *err;
                if let Some(auth) = self.src.auth.get() {
                    auth.record_companion_alert_refusal(
                        reason,
                        Some(&caller.token_id),
                        caller.source_ip.as_deref(),
                        kind,
                    );
                }
                Err(problem)
            }
        }
    }

    // REQ: DSC-926 (T31.15) — closes all open companion alerts without sending notices.
    fn close_all_companion_alerts(&self) -> u32 {
        self.src.companion_alerts.close_all()
    }

    // REQ: OBS-010 (T9.6) — a test message to one destination, sent from this node.
    fn alert_test(
        &self,
        name: &str,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::AlertTest, Problem>> {
        let cfg = self.src.config.load_full();
        let d = cfg
            .alerts
            .destination
            .iter()
            .find(|d| d.name.as_str() == name)
            .cloned();
        let node = crate::http::node_name(&cfg);
        let name = name.to_owned();
        let store = Arc::clone(&self.src.secrets);
        Box::pin(async move {
            let d =
                d.ok_or_else(|| Problem::not_found(format!("no alert destination `{name}`")))?;
            let r = crate::alerts::send_test(&d, &node, &store).await;
            Ok(wrendns_api::model::AlertTest {
                ok: r.is_ok(),
                error: r.err(),
            })
        })
    }

    // REQ: API-002 (T9.12) — a draft upstream asked the root's NS records, as health checks do.
    fn check_upstream(
        &self,
        body: serde_json::Value,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::CheckResult, Problem>> {
        // REQ: API-014 (ADR-903 §4) — checks never resolve `<redacted>`: the draft is sent as
        // typed, so a credential it uses has to be typed too.
        if wrendns_config::credentials::has_marker("upstream", &body) {
            return Box::pin(async {
                Err(Problem::new(
                    Code::CredentialReentryRequired,
                    "the draft sends `<redacted>` for a credential, and a check never uses stored values",
                )
                .hint("Enter the credential in the draft to check it, or save the upstream unchanged and check it from the Upstreams page."))
            });
        }
        // REQ: API-014 (T23.2) — the check reads the draft's files: the path rules hold.
        let rules = crate::credential_rules::PathRules::of(&self.src.file_config.load());
        if let Err(p) = crate::credential_rules::check_draft_paths("upstream", &body, &rules) {
            return Box::pin(async { Err(p) });
        }
        let cfg = self.src.config.load_full();
        Box::pin(async move { crate::checks::upstream(&cfg, body).await })
    }

    // REQ: API-002 (T9.12) — a draft list downloaded (or its rules taken) and parsed.
    fn check_list(
        &self,
        body: serde_json::Value,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::CheckResult, Problem>> {
        // REQ: API-014 — nor does a list check (a password in its URL).
        if wrendns_config::credentials::has_marker("list", &body) {
            return Box::pin(async {
                Err(Problem::new(
                    Code::CredentialReentryRequired,
                    "the draft sends `<redacted>` for the password in its URL, and a check never uses stored values",
                )
                .hint("Enter the password in the draft's URL to check it."))
            });
        }
        let cfg = self.src.config.load_full();
        Box::pin(async move { crate::checks::list(&cfg, body).await })
    }

    // REQ: OBS-024 (T13.1) — a candidate shared configuration against the one in effect, over
    // the cluster's logs (this node fans out itself: `simulate::simulate`).
    fn simulate(
        &self,
        config: serde_json::Value,
        opts: wrendns_api::SimulateOpts,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::Simulation, Problem>> {
        let src = Arc::clone(&self.src);
        let mut config = config;
        if let Some(o) = config.as_object_mut() {
            for k in wrendns_config::shared::NODE_LOCAL {
                o.remove(*k);
            }
        }
        Box::pin(async move {
            let current = src.config.load_full();
            let candidate = wrendns_config::shared::with_shared(&src.file_config.load(), &config)
                .map_err(|errs| {
                Problem::new(
                    Code::InvalidConfig,
                    errs.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                )
                .hint("Send the shared sections as JSON, as a Git commit's shared TOML becomes.")
            })?;
            crate::simulate::simulate(&src, current, Arc::new(candidate), &opts)
                .await
                .map(Option::unwrap_or_default)
        })
    }

    // REQ: CLU-002 (ADR-125)
    fn client_name(&self, ip: IpAddr) -> Option<String> {
        let v6 = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        device_name(&self.src, v6.octets())
    }

    // REQ: OBS-010 (T9.5) — devices this node's anomaly engine met for the first time.
    fn new_devices(&self, since_s: u64) -> Vec<wrendns_api::model::NewDevice> {
        let Some(a) = &self.src.anomalies else {
            return Vec::new();
        };
        a.new_clients(since_s)
            .into_iter()
            .map(|(ip, first)| wrendns_api::model::NewDevice {
                client: wrendns_telemetry::agg::client_text(ip),
                client_name: device_name(&self.src, ip),
                first_seen_unix_seconds: first,
            })
            .collect()
    }

    // REQ: AGT-012 (T8.4) — vqlog over this node's query log and the logs shipped to it.
    fn vqlog(
        &self,
        q: &wrendns_api::vqlog::Query,
        from_us: u64,
        to_us: u64,
        dry_run: bool,
    ) -> Result<wrendns_api::model::VqlogResult, Problem> {
        // REQ: AGT-012 (T9.12) — past what the query log keeps (or with it off), counts by
        // one breakdown come from the rollups.
        let cfg = self.src.config.load();
        let kept_from_us = self
            .now_unix_seconds()
            .saturating_sub(u64::from(cfg.telemetry.qlog.retention_days) * 86_400)
            .saturating_mul(1_000_000);
        let beyond = from_us < kept_from_us || self.src.qlog.is_none();
        let dim = crate::vqlog::rollup_dim(q);
        if beyond
            && self.src.rollups.is_some()
            && let Some(dim) = dim
        {
            let step = if q.bucket_secs.is_some_and(|b| b.is_multiple_of(86_400)) {
                Step::Day
            } else {
                Step::Hour
            };
            let buckets = if dry_run {
                Vec::new()
            } else {
                self.counts(step, from_us / 1_000_000, to_us.div_ceil(1_000_000))
            };
            let no_names = |_: [u8; 16]| None;
            let ctx = crate::vqlog::Ctx {
                groups: self
                    .src
                    .pipeline
                    .current()
                    .policy
                    .clients
                    .groups()
                    .iter()
                    .map(|g| g.name.to_string())
                    .collect(),
                upstreams: std::collections::HashMap::new(),
                client_name: &no_names,
                // Rollups keep no clients.
                workload_spans: &|_| None,
                qtype_name,
                rcode_name,
                rcode_value,
            };
            return crate::vqlog::run_rollups(q, dim, &buckets, &ctx);
        }
        drop(cfg);
        if self.src.qlog.is_none() {
            return Err(
                Problem::unavailable("the query log is off on this node").hint(
                    "Enable it with [telemetry.qlog] enabled = true (and privacy_level below 3).",
                ),
            );
        }
        let data_dir = self.src.config.load().node.data_dir.to_string();
        let mut dirs = vec![Path::new(&data_dir).join("qlog")];
        dirs.extend(
            crate::ship::shipped_dirs(&data_dir)
                .into_iter()
                .map(|(_, d)| d),
        );
        let groups = self
            .src
            .pipeline
            .current()
            .policy
            .clients
            .groups()
            .iter()
            .map(|g| g.name.to_string())
            .collect();
        let upstreams = self
            .upstreams()
            .into_iter()
            .map(|u| (u.id, u.name))
            .collect();
        let name = |ip: [u8; 16]| device_name(&self.src, ip);
        let ctx = crate::vqlog::Ctx {
            groups,
            upstreams,
            client_name: &name,
            workload_spans: &|c| workload_spans(&self.src, c),
            qtype_name,
            rcode_name,
            rcode_value,
        };
        let opts = qlog::Options {
            threads: std::thread::available_parallelism().map_or(1, |n| n.get().min(4)),
            on_thread_start: Some(wrendns_net::background_thread),
        };
        let mut r = crate::vqlog::run(q, from_us, to_us, &dirs, &ctx, dry_run, &opts)?;
        if beyond {
            r.note = Some(format!(
                "The query log keeps {} days: this covers those. Counts by one of status, qtype, rcode, proto, or group (with buckets of 1h or more) reach further, from the rollups.",
                self.src.config.load().telemetry.qlog.retention_days
            ));
        }
        Ok(r)
    }

    // REQ: OBS-009 (T7.14) — first-seen domains with their DGA scores.
    fn new_domains(
        &self,
        since_s: u64,
        client: Option<&str>,
        limit: usize,
    ) -> Vec<wrendns_api::model::NewDomain> {
        let Some(a) = &self.src.anomalies else {
            return Vec::new();
        };
        let want = client.map(str::trim).filter(|c| !c.is_empty());
        a.new_domains(since_s, usize::MAX)
            .into_iter()
            .map(|d| (wrendns_telemetry::agg::client_text(d.client), d))
            .filter(|(c, _)| want.is_none_or(|w| w == c))
            .take(limit)
            .map(|(c, d)| wrendns_api::model::NewDomain {
                time: format_us(d.ts_s.saturating_mul(1_000_000)),
                client: c,
                client_name: device_name(&self.src, d.client),
                domain: d.domain,
                dga_score: (d.dga_score * 100.0).round() / 100.0,
            })
            .collect()
    }

    // REQ: API-011 — names on my network and domains sent elsewhere (ADR-042).
    fn local_names(&self) -> Vec<LocalName> {
        self.list_local_names()
    }

    // REQ: DSC-913 (T36.10a) — the locations, with this node's device names.
    fn locations(&self) -> wrendns_api::model::LocationList {
        // REQ: DSC-908 (ADR-1104 point 5) - while the start-up hold stands the list is the
        // configured table (not the stripped running one), marked held.
        let held = crate::upgrade_gate::HOLD
            .held_features()
            .contains(&wrendns_cluster::gate::Feature::Locations);
        let cfg = if held {
            unheld_config(&self.src)
        } else {
            self.src.config.load_full()
        };
        let file = self.src.file_config.load();
        let names = self.src.pipeline.device_names.load();
        let mut list = crate::locations::list(&cfg, &file, &names, crate::pipeline::unix_now());
        if held {
            list.held = true;
            list.held_reason = crate::upgrade_gate::HOLD.reason(self.src.cluster.as_deref());
            // REQ: DSC-908 - one location read on its own carries the marker too.
            for l in &mut list.items {
                l.held = true;
                l.held_reason.clone_from(&list.held_reason);
            }
        } else {
            // REQ: DSC-908 (ADR-1104 rule c) - a node that stopped leading with held entries says
            // so where the hold shows: not held now, but the reason stays (`held` stays false). A
            // hold of DNS providers alone says nothing about the locations.
            if !crate::upgrade_gate::HOLD.active() {
                list.held_reason = crate::upgrade_gate::HOLD.reason(self.src.cluster.as_deref());
            }
        }
        list
    }

    // REQ: DNS-018 (T8.6) — the zones as loaded.
    fn zones(&self) -> Vec<wrendns_api::model::ZoneInfo> {
        let cfg = self.src.config.load();
        let api = self.managed_names_of(crate::managed::ZONE);
        let mut v: Vec<wrendns_api::model::ZoneInfo> = self
            .src
            .pipeline
            .current()
            .policy
            .zones
            .iter()
            .map(|z| {
                let name = z
                    .apex
                    .display()
                    .to_string()
                    .trim_end_matches('.')
                    .to_owned();
                let file = cfg
                    .zone
                    .iter()
                    .find(|c| {
                        c.name
                            .as_str()
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(&name)
                    })
                    .and_then(|c| c.file.as_ref().map(ToString::to_string));
                // REQ: DNS-010 (T27.7) — an API zone's records, for the zone editor (a file zone's
                // are read-only, so they stay out of the answer).
                let from_api = api.iter().any(|a| a.eq_ignore_ascii_case(&name));
                let values = if from_api {
                    cfg.zone
                        .iter()
                        .find(|c| c.name.as_str().eq_ignore_ascii_case(&name))
                        .map(|c| {
                            c.record
                                .iter()
                                .map(|r| wrendns_api::model::ZoneRecordInput {
                                    name: r.name.to_string(),
                                    rtype: r.rtype.to_ascii_uppercase(),
                                    value: r.value.to_string(),
                                    ttl: r.ttl,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                wrendns_api::model::ZoneInfo {
                    groups: z.groups.iter().map(ToString::to_string).collect(),
                    records: z.data.len() as u64,
                    file,
                    negative_ttl_seconds: z.negative_ttl,
                    source: if from_api {
                        "api".into()
                    } else {
                        "file".into()
                    },
                    values,
                    name,
                }
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    fn forwards(&self) -> Vec<ForwardInfo> {
        self.list_forwards()
    }

    // REQ: DNS-006 (T6.13) — this node's cache.
    fn cache_stats(&self) -> Vec<wrendns_api::model::CacheNodeStats> {
        let s = self.src.cache.stats();
        // REQ: OBS-021 (T11.2) — whether the cache is the right size.
        let sizing = crate::cache_sizing::advise(&s, self.src.cache.policy().max_bytes as u64);
        let looked = s.hits + s.misses;
        #[allow(clippy::cast_precision_loss)] // a percentage for display
        let hit_percent =
            (looked > 0).then(|| (s.hits as f64 / looked as f64 * 1000.0).round() / 10.0);
        // REQ: DNS-007 — an expired entry answered (refreshed or stale) counts as a miss in the
        // cache's own counters; answered from the cache all the same.
        #[allow(clippy::cast_precision_loss)]
        let answered_percent = (looked > 0).then(|| {
            ((s.hits + s.stale_served).min(looked) as f64 / looked as f64 * 1000.0).round() / 10.0
        });
        vec![wrendns_api::model::CacheNodeStats {
            node: None,
            entries: s.entries as u64,
            bytes: s.bytes as u64,
            hits: s.hits,
            misses: s.misses,
            hit_percent,
            answered_percent,
            stale_served: s.stale_served,
            prefetches: s.prefetches,
            evictions: s.evictions,
            inserts: s.inserts,
            uncacheable: s.uncacheable,
            settings: Some(cache_settings(&self.src.config.load().cache)),
            warm_start: self.src.cache_history.warm_start(),
            history: self.src.cache_history.points(),
            sizing: Some(sizing),
        }]
    }

    // REQ: API-002 (T7.5, ADR-069) — upstreams, upstream groups, lists, and groups in effect,
    // with their sources (hidden files' entries included, so they can be brought back).
    // T9.6/T9.7: alert destinations and rules, and schedules too.
    #[allow(clippy::too_many_lines)] // one branch per kind of entry
    fn config_entries(&self, kind: Option<&str>) -> Vec<wrendns_api::model::ConfigEntry> {
        use crate::managed::{Named, Ovr};
        fn rows<T: Named + Serialize>(
            kind: &str,
            effective: &[T],
            file: &[T],
            stored: &[(String, Ovr<T>)],
            out: &mut Vec<wrendns_api::model::ConfigEntry>,
        ) {
            let in_file = |n: &str| file.iter().any(|f| f.name() == n);
            for e in effective {
                let n = e.name();
                let api = stored.iter().any(|(s, _)| s == n);
                // REQ: API-015 (T23.6, ADR-903 §2) — the credential fields the files set for this
                // entry (`token_file`, an inline secret): the UI shows them read-only.
                let mut set_by_file: Vec<String> = file
                    .iter()
                    .find(|f| f.name() == n)
                    .and_then(|f| serde_json::to_value(f).ok())
                    .map(|v| {
                        let mut keys: Vec<String> =
                            wrendns_config::secret_refs::set_by_file(kind, &v)
                                .into_iter()
                                .flat_map(|s| s.inline.into_iter().chain([s.file]))
                                .filter(|k| {
                                    v.get(*k)
                                        .is_some_and(|x| !x.is_null() && x.as_str() != Some(""))
                                })
                                .map(str::to_owned)
                                .collect();
                        // REQ: FLT-901 (T24.29): a group whose file sets `content` keeps it; the
                        // API can't override it, however the entry's source reads (an override of
                        // the group's other fields leaves the source `override`).
                        if kind == "group" && v.get("content").is_some_and(|c| !c.is_null()) {
                            keys.push("content".to_owned());
                        }
                        keys
                    })
                    .unwrap_or_default();
                set_by_file.dedup();
                out.push(wrendns_api::model::ConfigEntry {
                    kind: kind.to_owned(),
                    name: n.to_owned(),
                    source: match (api, in_file(n)) {
                        (true, true) => "override",
                        (true, false) => "added",
                        _ => "file",
                    }
                    .to_owned(),
                    definition: serde_json::to_value(e).ok(),
                    redacted: Vec::new(),
                    credential_issues: Vec::new(),
                    set_by_file,
                    answering: None,
                });
            }
            for (n, o) in stored {
                if matches!(o, Ovr::Hidden) {
                    out.push(wrendns_api::model::ConfigEntry {
                        kind: kind.to_owned(),
                        name: n.clone(),
                        source: "hidden".to_owned(),
                        definition: None,
                        redacted: Vec::new(),
                        credential_issues: Vec::new(),
                        set_by_file: Vec::new(),
                        answering: None,
                    });
                }
            }
        }
        let cfg = self.src.config.load();
        let file = self.src.file_config.load();
        let e = self
            .src
            .auth
            .get()
            .map(|a| crate::managed::entries(a.state()))
            .unwrap_or_default();
        let want = |k: &str| kind.is_none_or(|w| w == k);
        let mut out = Vec::new();
        if want("upstream") {
            // Upstreams a forwarded domain made are part of that domain, not listed here.
            let up: Vec<_> = cfg
                .upstream
                .iter()
                .filter(|u| !u.name.as_str().starts_with("forward:"))
                .cloned()
                .collect();
            rows("upstream", &up, &file.upstream, &e.upstreams, &mut out);
        }
        if want("upstream_group") {
            let g: Vec<_> = cfg
                .upstream_group
                .iter()
                .filter(|u| !u.name.as_str().starts_with("forward:"))
                .cloned()
                .collect();
            rows(
                "upstream_group",
                &g,
                &file.upstream_group,
                &e.upstream_groups,
                &mut out,
            );
        }
        if want("list") {
            rows("list", &cfg.list, &file.list, &e.lists, &mut out);
        }
        if want("group") {
            rows("group", &cfg.group, &file.group, &e.groups, &mut out);
        }
        // REQ: OBS-010 (T9.6)
        if want("alert_destination") {
            rows(
                "alert_destination",
                &cfg.alerts.destination,
                &file.alerts.destination,
                &e.alert_destinations,
                &mut out,
            );
        }
        // REQ: API-016 (T23.7) — the routers in effect, with the files' and the API's sources.
        if want("router") {
            rows("router", &cfg.router, &file.router, &e.routers, &mut out);
        }
        // REQ: API-016 (T23.11, ADR-984) — the event sinks in effect: the files' (read-only here)
        // and the ones made in the UI. A file sink made in the UI shows its file name. REQ:
        // API-014, CLU-004 (ADR-1118) - one left out at load is listed too, so the editor offers
        // Remove for it (its URL and address redacted).
        if want("sink") {
            for (s, from_file) in cfg
                .telemetry
                .sink
                .iter()
                .map(|s| (s, true))
                .chain(cfg.telemetry.managed_sink.iter().map(|s| (s, false)))
                .chain(
                    cfg.telemetry
                        .managed_sink_left_out
                        .iter()
                        .map(|(s, _)| (s, false)),
                )
            {
                out.push(crate::sink_settings::config_entry(&cfg, s, from_file));
            }
        }
        // REQ: DNS-014 (review 01 q1) — the one rate limit in effect, and whether the API or UI
        // replaced the files'.
        if want("ratelimit") {
            out.push(wrendns_api::model::ConfigEntry {
                kind: "ratelimit".to_owned(),
                name: "default".to_owned(),
                source: if e.ratelimit.is_some() {
                    "override"
                } else {
                    "file"
                }
                .to_owned(),
                definition: serde_json::to_value(&cfg.ratelimit).ok(),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            });
        }
        // REQ: OBS-022 (T12.1) — likewise, the exclusions.
        if want("exclusions") {
            out.push(wrendns_api::model::ConfigEntry {
                kind: "exclusions".to_owned(),
                name: "default".to_owned(),
                source: if e.exclusions.is_some() {
                    "override"
                } else {
                    "file"
                }
                .to_owned(),
                definition: serde_json::to_value(&cfg.exclusions).ok(),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            });
        }
        // REQ: DNS-019 (T24.12), DNS-023 (T24.13, ADR-914) — the shared settings sections: the
        // fields in effect, which of them the files set, and whether the API set the section.
        for (mk, k, stored) in [
            (ManagedKind::Special, "special", e.special.is_some()),
            (ManagedKind::Local, "local", e.local.is_some()),
            (
                ManagedKind::Clients,
                "clients",
                e.clients_settings.is_some(),
            ),
            // REQ: DSC-001 (T25.2) — `[discovery]`.
            (ManagedKind::Discovery, "discovery", e.discovery.is_some()),
            // REQ: DSC-901 (T31.2) — `[cmdb]`.
            (ManagedKind::Cmdb, "cmdb", e.cmdb.is_some()),
            // REQ: DSC-918 (T31.9b) — `[cmdb_feed]`.
            (ManagedKind::CmdbFeed, "cmdb_feed", e.cmdb_feed.is_some()),
            // REQ: API-016, OBS-025 (T23.13) — `[identify]`.
            (ManagedKind::Identify, "identify", e.identify.is_some()),
            // REQ: DNS-011, FLT-004, CLU-014 (T27.11, ADR-1006) — `[dnssec]`, `[filter]`, `[drill]`.
            (ManagedKind::Dnssec, "dnssec", e.dnssec.is_some()),
            (ManagedKind::Filter, "filter", e.filter.is_some()),
            (ManagedKind::Drill, "drill", e.drill.is_some()),
            // REQ: DNS-014 (T27.14h) - `[access]`.
            (ManagedKind::Access, "access", e.access.is_some()),
            // REQ: OBS-016, OBS-020, OBS-019, OBS-013, OBS-003, OBS-005 (T27.5, ADR-1007).
            (ManagedKind::Slo, "slo", e.slo.is_some()),
            (ManagedKind::Probe, "probe", e.probe.is_some()),
            (
                ManagedKind::UpstreamCheck,
                "upstream_check",
                e.upstream_check.is_some(),
            ),
            (ManagedKind::Edns, "edns", e.edns.is_some()),
            // REQ: AGT-904 (T59.2) - `[assistant]` (the key is a secret, never here).
            (ManagedKind::Assistant, "assistant", e.assistant.is_some()),
            (
                ManagedKind::TelemetryAnomaly,
                "anomaly_settings",
                e.telemetry_anomaly.is_some(),
            ),
            (
                ManagedKind::TelemetryQlog,
                "qlog_settings",
                e.telemetry_qlog.is_some(),
            ),
            (
                ManagedKind::TelemetryMetrics,
                "metrics_settings",
                e.telemetry_metrics.is_some(),
            ),
            // REQ: OBS-007, API-905 (T40.13) - `[telemetry.dnstap]`.
            (
                ManagedKind::TelemetryDnstap,
                "dnstap_settings",
                // This node's own reviewed or narrowed value is the API's setting.
                self.dnstap_view_of().is_some_and(|(_, own)| own),
            ),
        ] {
            if want(k) {
                let sec = crate::settings_kinds::section(mk);
                // REQ: DNS-019 (M2) — the files' marks: the merged configuration loses `file_set`
                // (it is not serialized), and `plan_settings` checks against the files too.
                let mut set_by_file: Vec<String> = crate::settings_kinds::keys(mk)
                    .iter()
                    .filter(|x| file.file_set.iter().any(|f| *f == format!("{sec}.{x}")))
                    .map(|x| (*x).to_owned())
                    .collect();
                // REQ: DNS-023 (M4) — `mdns_port` is read-only here, and the files' mark says so.
                if mk == ManagedKind::Clients
                    && file.file_set.iter().any(|f| f == "clients.mdns_port")
                {
                    set_by_file.push("mdns_port".to_owned());
                }
                // REQ: API-016, OBS-025 (T23.13) — `signatures_file` is read-only here.
                if mk == ManagedKind::Identify
                    && file
                        .file_set
                        .iter()
                        .any(|f| f == "identify.signatures_file")
                {
                    set_by_file.push("signatures_file".to_owned());
                }
                // `hosts_files` is the files' (read-only here until T27.17), shown beside the
                // fields; `answering` counts the device names in DNS now.
                let mut definition = crate::settings_kinds::section_json(mk, &cfg);
                // REQ: OBS-007, API-905 (T40.13) - what this node will run after its next start (its
                // files and its own entry, a staged one included): the card shows that, not the
                // section a staged value has not reached yet.
                if mk == ManagedKind::TelemetryDnstap
                    && let Some((v, _)) = self.dnstap_view_of()
                {
                    definition = v.pending;
                }
                let answering = (mk == ManagedKind::Local)
                    // LOW 4: the card says "names answered", so count distinct names, not addresses.
                    .then(|| {
                        let names = self.src.pipeline.device_names.load();
                        names
                            .by_ip
                            .values()
                            .collect::<std::collections::HashSet<_>>()
                            .len() as u64
                    });
                if mk == ManagedKind::Local
                    && let Some(d) = definition.as_object_mut()
                {
                    d.insert(
                        "hosts_files".into(),
                        serde_json::to_value(&cfg.local.hosts_files).unwrap_or_default(),
                    );
                    // REQ: DNS-911 - read-only too: what the domain itself does on this node now.
                    let home = crate::name_grants::beacon::home_status(&self.src);
                    if !home.state.is_empty() {
                        let home = serde_json::to_value(home).unwrap_or_default();
                        d.insert("home_domain_status".into(), home);
                    }
                }
                // REQ: OBS-007, API-905 (T40.13) - `restart_needed` is read-only, as `hosts_files`
                // is: true while the settings in effect differ from the ones the running tap started
                // with (the tap is read once, at start). It is this node's own answer.
                if mk == ManagedKind::TelemetryDnstap
                    && let Some(d) = definition.as_object_mut()
                {
                    let started = self.src.dnstap_started.load();
                    d.insert(
                        "restart_needed".into(),
                        serde_json::Value::Bool(
                            started
                                .as_deref()
                                .is_some_and(|s| *s != serde_json::Value::Object(d.clone())),
                        ),
                    );
                }
                // `mdns_port` likewise: the file's, shown read-only.
                if mk == ManagedKind::Clients
                    && let Some(d) = definition.as_object_mut()
                {
                    d.insert(
                        "mdns_port".into(),
                        serde_json::to_value(cfg.clients.mdns_port).unwrap_or_default(),
                    );
                }
                // REQ: API-016, OBS-025 (T23.13) — `signatures_file` likewise: read-only here.
                if mk == ManagedKind::Identify
                    && let Some(d) = definition.as_object_mut()
                {
                    d.insert(
                        "signatures_file".into(),
                        serde_json::to_value(cfg.identify.signatures_file.as_str())
                            .unwrap_or_default(),
                    );
                }
                out.push(wrendns_api::model::ConfigEntry {
                    kind: k.to_owned(),
                    name: "default".to_owned(),
                    source: if stored { "override" } else { "file" }.to_owned(),
                    definition: Some(definition),
                    redacted: Vec::new(),
                    credential_issues: Vec::new(),
                    set_by_file,
                    answering,
                });
            }
        }
        // REQ: CLU-013 (T13.2) — likewise, the rollout settings.
        if want("rollout") {
            out.push(wrendns_api::model::ConfigEntry {
                kind: "rollout".to_owned(),
                name: "default".to_owned(),
                source: if e.rollout.is_some() {
                    "override"
                } else {
                    "file"
                }
                .to_owned(),
                definition: serde_json::to_value(&cfg.cluster.rollout).ok(),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            });
        }
        // REQ: OBS-024 (T13.1) — likewise, the simulation settings.
        if want("simulate") {
            out.push(wrendns_api::model::ConfigEntry {
                kind: "simulate".to_owned(),
                name: "default".to_owned(),
                source: if e.simulate.is_some() {
                    "override"
                } else {
                    "file"
                }
                .to_owned(),
                definition: serde_json::to_value(&cfg.simulate).ok(),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            });
        }
        // REQ: OBS-901 (T26.2) — likewise, the live map's settings.
        if want("map") {
            out.push(wrendns_api::model::ConfigEntry {
                kind: "map".to_owned(),
                name: "default".to_owned(),
                source: if e.map.is_some() { "override" } else { "file" }.to_owned(),
                definition: serde_json::to_value(&cfg.map).ok(),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            });
        }
        // REQ: FLT-010 (T9.7)
        if want("schedule") {
            rows(
                "schedule",
                &cfg.schedule,
                &file.schedule,
                &e.schedules,
                &mut out,
            );
        }
        // REQ: OBS-038
        if want("anomaly_mute") {
            rows(
                "anomaly_mute",
                &cfg.anomaly_mute,
                &file.anomaly_mute,
                &e.anomaly_mutes,
                &mut out,
            );
        }
        if want("alert_rule") {
            rows(
                "alert_rule",
                &cfg.alerts.rule,
                &file.alerts.rule,
                &e.alert_rules,
                &mut out,
            );
        }
        // REQ: API-014 (T23.2, ADR-903 §4) — stored paths the path rules refuse (not read).
        for i in crate::credential_rules::issues(&file, &e) {
            if let Some(x) = out
                .iter_mut()
                .find(|x| x.kind == i.kind && x.name == i.name)
            {
                x.credential_issues
                    .push(wrendns_api::model::CredentialIssue {
                        field: i.field.to_owned(),
                        reason: i.reason,
                    });
            }
        }
        // REQ: API-014 — credentials never leave in a definition.
        crate::redact::entries(&mut out);
        out
    }

    // REQ: API-014 (ADR-903 §4, AGT-003) — an `Idempotency-Key` record keeps a hash of the
    // request keyed with this node's secrets key. Without the key, a body that sets a credential
    // isn't kept at all (503); one that sets none has nothing to protect, so a plain hash does.
    fn idempotency_request(
        &self,
        kind: Option<ManagedKind>,
        request: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, Problem> {
        if let Ok(k) = self.src.secrets.keys() {
            return Ok(k
                .current
                .idempotency_digest(request.as_bytes())
                .into_bytes());
        }
        let credential = match (kind, body) {
            (Some(k), Some(b)) => {
                wrendns_config::credentials::has_credential(crate::redact::api_kind(k), b)
            }
            _ => false,
        };
        if credential {
            return Err(Problem::new(
                Code::SecretsLocked,
                "this node's secrets key can't be read, so a retry record of a change with a credential can't be kept",
            )
            .hint("Send the change without Idempotency-Key, or fix the key (the server log says what's wrong: WRENDNS_SECRETS_KEY, [node] secrets_key_file, or secrets.key in the data directory)."));
        }
        Ok(blake3::hash(request.as_bytes())
            .to_hex()
            .as_bytes()
            .to_vec())
    }

    // REQ: API-015 (ADR-903 §4) — stored secrets: metadata only.
    /// REQ: AGT-904 (T59.2(b)) — the price table and persistent ledgers.
    fn assistant_status(&self) -> BoxFuture<wrendns_api::assistant_api::AssistantStatus> {
        let src = Arc::clone(&self.src);
        let now = i64::try_from(self.now_unix_seconds()).unwrap_or(i64::MAX);
        Box::pin(crate::assistant::cluster_ledger::local_status(src, now))
    }
    /// REQ: AGT-901, AGT-903, API-913 (T59.3) — the conversation engine on this node.
    fn assistant_backend(&self) -> Option<&dyn wrendns_api::assistant_api::AssistantBackend> {
        Some(self)
    }
    fn secrets_status(&self) -> Result<wrendns_api::secrets_api::SecretsStatus, Problem> {
        Ok(crate::secrets_api::status(&self.src))
    }

    fn secret_refs(&self) -> Vec<(String, wrendns_api::secrets_api::SecretUse)> {
        crate::secrets_api::refs(&self.src)
    }

    // REQ: API-015 — applied here (a standalone node, or the primary: the rules refuse anywhere
    // else).
    fn secret_write(
        &self,
        w: wrendns_api::secrets_api::SecretWrite,
    ) -> BoxFuture<Result<wrendns_api::secrets_api::SecretChange, Problem>> {
        Box::pin(crate::secrets_api::write_external(Arc::clone(&self.src), w))
    }

    fn secret_idempotency(
        &self,
        request: &str,
        value: Option<&wrendns_api::secrets_api::SecretText>,
    ) -> Result<Vec<u8>, Problem> {
        crate::secrets_api::idempotency(&self.src, request, value)
    }

    // REQ: API-015 — `[api] allow_secrets_over_http`, from this node's files.
    fn secrets_over_http_allowed(&self) -> bool {
        self.src.config.load().api.allow_secrets_over_http
    }

    // REQ: CLD-901, CLD-902 (T36.4, T36.5) — WrenDNS Cloud status and guarded admin operations.
    fn cloud_backend(&self) -> Option<&dyn wrendns_api::cloud_api::CloudBackend> {
        Some(self)
    }

    // REQ: API-902 (T27.13, ADR-956) — guarded changes: the node's engine does the work; the routes
    // have checked who is asking.
    fn guarded_status(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => Ok(e.status().await),
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_preview(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
        req: wrendns_api::guarded::GuardedPreviewRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedPreview, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.preview(&caller, &id, req).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_node_api(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        node: String,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedNodeApi, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.node_api(&caller, &node).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_apply(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
        req: wrendns_api::guarded::GuardedApplyRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedApplied, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.apply(&caller, &id, req).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_confirm(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
        token: Option<String>,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedResult, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.confirm(&caller, &id, token).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_confirm_relay(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
        token: String,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedResult, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.relay_confirm(&caller, &id, &token).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_pending(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
        token: Option<String>,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedPendingView, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.pending_view(&caller, &id, token.as_deref()),
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_cancel(
        &self,
        caller: wrendns_api::guarded::GuardedCaller,
        id: String,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::guarded::GuardedResult, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            match src.guarded.get() {
                Some(e) => e.cancel(&caller, &id).await,
                None => Err(guarded_unavailable()),
            }
        })
    }

    fn guarded_pending_proxies(&self) -> Option<Vec<(std::net::IpAddr, u8)>> {
        self.src.guarded.get().and_then(|e| e.pending_proxies())
    }

    // REQ: API-906 (T31.20; ADR-1121) — enabled companion origins for shell CSP `frame-src`.
    fn companion_origins(&self) -> Vec<String> {
        self.src
            .config
            .load()
            .companion
            .iter()
            .filter(|c| c.enabled && !c.link)
            .filter_map(wrendns_config::CompanionConfig::upstream_origin)
            .collect()
    }

    fn companions(&self, is_admin: bool) -> wrendns_api::companions_api::CompanionsList {
        crate::companions::list_for_api(&self.src, is_admin)
    }

    fn companion_origins_status(
        &self,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionOriginsStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::companion_origins_status(&src).await })
    }

    fn companion_discover(
        &self,
        req: wrendns_api::companions_api::CompanionDiscoverRequest,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionDiscovery, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            let cfg = src.config.load_full();
            let file_cfg = src.file_config.load_full();
            let device_names = src.pipeline.device_names.load_full();
            let member_ips = crate::companions::member_ips_of(&src);
            src.companions
                .discover(req, &cfg, &file_cfg, &device_names, member_ips)
                .await
        })
    }

    fn companion_patch(
        &self,
        id: String,
        patch: wrendns_api::companions_api::CompanionPatch,
        list_version: Option<String>,
        by: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionEntry, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            crate::companions::patch_companion(&src, id, patch, list_version, by).await
        })
    }

    fn companion_delete(
        &self,
        id: String,
        keep_record: bool,
        list_version: Option<String>,
        by: String,
    ) -> BoxFuture<Result<(), Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            crate::companions::delete_companion(&src, id, keep_record, list_version, by).await
        })
    }

    fn companion_ticket_precheck(
        &self,
        id: &str,
        role: wrendns_api::auth::Role,
    ) -> Result<(), Problem> {
        crate::companion_keys::ticket_precheck(&self.src, id, role)
    }

    fn companion_sign_ticket(
        &self,
        req: wrendns_api::companions_api::CompanionTicketSignInput,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionTicketAnswer, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::sign_ticket(&src, req) })
    }

    fn companion_self(
        &self,
        id: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionSelf, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::build_self(&src, &id).await })
    }

    fn companion_introspect_precheck(&self, id: &str) -> Result<(), Problem> {
        crate::companion_keys::introspect_precheck(&self.src, id)
    }

    fn companion_edge_facts(
        &self,
        id: String,
        as_companion: bool,
    ) -> BoxFuture<Result<wrendns_api::edge_facts::CompanionEdgeFacts, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::edge_facts::build(&src, &id, as_companion).await })
    }

    fn router_port_forwards(
        &self,
        name: String,
    ) -> BoxFuture<Result<wrendns_api::edge_facts::EdgeRouter, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::edge_facts::router(&src, &name).await })
    }

    fn edge_routers_own(&self, page: bool) -> Vec<wrendns_api::edge_facts::EdgeRouter> {
        crate::edge_facts::own(&self.src, page)
    }

    fn companion_node_facts(
        &self,
        id: String,
        as_companion: bool,
    ) -> BoxFuture<Result<wrendns_api::node_facts::CompanionNodeFacts, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::node_facts::build(&src, &id, as_companion).await })
    }

    fn companion_self_entitlement(
        &self,
        id: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionEntitlementAnswer, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::build_self_entitlement(&src, &id) })
    }

    fn companion_keys(
        &self,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionKeys, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::build_keys(&src).await })
    }

    fn companion_rotate_keys(
        &self,
        _by: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionKeys, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::rotate_keys(&src).await })
    }

    fn companion_issue_token(
        &self,
        id: String,
        _by: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionPairingBundle, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::companion_keys::issue_pairing_bundle(&src, &id).await })
    }

    fn companion_registry_id(&self) -> Option<(String, String)> {
        let id = crate::companion_keys::ensure_registry_id(&self.src).ok()?;
        Some((crate::companion_keys::node_name_of(&self.src), id))
    }

    fn companion_member_removed(&self, node: &str) {
        crate::companion_keys::on_member_removed(&self.src, node);
    }

    fn companion_tokens_kept_here(&self) -> Result<(), Problem> {
        crate::companion_keys::tokens_kept_here(&self.src)
    }

    fn companion_host_allowed(&self, host: &str, https: bool, relayed: bool) -> bool {
        crate::companion_keys::verify_shell_origin(&self.src, host, https, relayed).is_some()
    }

    fn companion_pass_precheck(
        &self,
        id: &str,
        role: wrendns_api::auth::Role,
        relayed: bool,
    ) -> Result<(), Problem> {
        crate::companion_keys::ticket_precheck(&self.src, id, role)?;
        if relayed {
            let cfg = self.src.config.load();
            let allowed = cfg
                .companion
                .iter()
                .find(|c| c.id.as_str() == id && c.enabled)
                .is_some_and(|c| c.allow_relay);
            if !allowed {
                return Err(Problem::new(
                    wrendns_api::problem::Code::CompanionNotRelayed,
                    format!("companion `{id}` is not enabled through WrenDNS Cloud"),
                ));
            }
        }
        Ok(())
    }

    fn companion_create_pass(
        &self,
        input: wrendns_api::companions_api::CompanionPassInput,
    ) -> Result<wrendns_api::companions_api::CompanionPassAnswer, Problem> {
        self.companion_pass_precheck(&input.companion_id, input.role, input.relayed)?;
        let cfg = self.src.config.load();
        let tenant = cfg
            .companion
            .iter()
            .find(|c| c.id.as_str() == input.companion_id && c.enabled)
            .and_then(|entry| crate::companion_keys::tenant_for_companion(&self.src, entry));
        self.src.companions.proxy.passes.create(input, tenant)
    }

    fn companion_delete_pass(&self, id: &str, session_id_hash: &[u8]) {
        self.src
            .companions
            .proxy
            .passes
            .revoke_for_session_companion(id, session_id_hash);
    }

    // REQ: API-912 (T55.2, ADR-1139) — companion block hook backend methods.
    fn companion_list_blocks(
        &self,
        companion_id: &str,
        as_companion: bool,
    ) -> Result<wrendns_api::companions_api::CompanionBlocksList, Problem> {
        crate::companion_blocks::list_blocks(&self.src, companion_id, as_companion)
    }

    fn companion_put_block(
        &self,
        companion_id: String,
        entry: String,
        input: wrendns_api::companions_api::CompanionBlockInput,
        as_companion: bool,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionBlockEntry, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            crate::companion_blocks::put_block(&src, companion_id, entry, input, as_companion).await
        })
    }

    fn companion_delete_block(
        &self,
        companion_id: String,
        entry: String,
        as_companion: bool,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionBlockEntry, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            crate::companion_blocks::delete_block(&src, companion_id, entry, as_companion).await
        })
    }

    fn companion_delete_all_blocks(
        &self,
        companion_id: String,
    ) -> BoxFuture<Result<wrendns_api::companions_api::CompanionBlocksRemoved, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(
            async move { crate::companion_blocks::delete_all_blocks(&src, companion_id).await },
        )
    }

    // REQ: API-917 (ADR-1237) - the names that companions set themselves.
    fn name_grant_notices(&self, now: u64) -> Vec<(String, String)> {
        crate::name_grants::upkeep::notices(&self.src, now)
            .into_iter()
            // A changed key has a condition of its own, which goes out without a rule.
            .filter(|(code, ..)| *code != crate::name_grants::upkeep::KEY_CHANGED)
            .map(|(_, subject, text)| (subject, text))
            .collect()
    }
    fn name_grant_call(
        &self,
        call: wrendns_api::name_grants::model::CompanionCall,
    ) -> BoxFuture<Result<wrendns_api::name_grants::model::CompanionReply, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::name_grants::cluster::call(&src, call).await })
    }
    fn name_grants(
        &self,
    ) -> BoxFuture<Result<wrendns_api::name_grants::model::NameGrantList, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::name_grants::cluster::view(&src).await })
    }
    // REQ: API-919 - what is told to anybody at home.
    fn companion_discovery(&self, source: std::net::IpAddr) -> Result<Arc<str>, Problem> {
        crate::name_grants::beacon::document(&self.src, source)
    }
    fn name_grant_admin(
        &self,
        op: wrendns_api::name_grants::model::AdminOp,
        by: wrendns_api::name_grants::model::AdminCaller,
    ) -> BoxFuture<Result<wrendns_api::name_grants::model::AdminReply, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::name_grants::admin::run(&src, op, by).await })
    }
    fn name_grant_pair(
        &self,
        companion: String,
        public_key: String,
    ) -> BoxFuture<Result<wrendns_api::name_grants::model::NameGrantPaired, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::name_grants::admin::pair(&src, companion, public_key).await })
    }

    fn companion_shell_origins_for_csp(
        &self,
        host: &str,
        https: bool,
        relayed: bool,
        has_forwarding: bool,
    ) -> Vec<String> {
        // §8.10: if forwarding headers arrive when no proxy public_url is listed, or if Host is
        // not a verified shell origin, fall back to today's CSP so the UI keeps working.
        if has_forwarding && self.src.config.load().api.public_url.is_none() {
            return Vec::new();
        }
        let Some(verified) =
            crate::companion_keys::verify_shell_origin(&self.src, host, https, relayed)
        else {
            return Vec::new();
        };
        if verified.contains('[') {
            return Vec::new();
        }
        crate::companion_keys::shell_origins_of(&self.src, https, relayed)
    }

    // REQ: API-004, CLU-010 (T36.3; ADR-1049 points 5, 6) — wait until every member announces
    // `custom_roles` before creating or assigning a custom role.
    fn check_custom_roles_gate(&self) -> Result<(), Problem> {
        crate::upgrade_gate::enforce(
            self.src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::CustomRoles,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then retry. DNS is unaffected.")
        })
    }

    // REQ: OPS-004 (ADR-046) — "Check now" in Settings. REQ: CLU-902 (ADR-1125 point 31) — on a
    // replica the primary reads the index and this node shows what it verified (the primary is the
    // source); an older primary, or none reachable, leaves the check to this node, as before.
    fn check_updates(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::model::UpdateStatus, Problem>> {
        let cfg = self.src.config.load();
        let check = cfg.updates.check;
        let url = cfg.updates.index_url.as_ref().map(ToString::to_string);
        let status = Arc::clone(&self.src.update);
        #[cfg(unix)]
        let src = Arc::clone(&self.src);
        Box::pin(async move {
            #[cfg(unix)]
            if let Some(s) = crate::update_api::check_on_primary(src, check).await {
                return Ok(s);
            }
            Ok(crate::updates::check_now(status, check, url).await)
        })
    }

    // REQ: API-910 (T43.6) — every member's build and update helper, and the rollout.
    #[cfg(unix)]
    fn update_overview(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::updates_api::UpdateOverview, Problem>> {
        Box::pin(crate::update_api::overview(Arc::clone(&self.src)))
    }

    // REQ: API-910, CLU-902 (T43.6, ADR-1125 point 21k) — the primary's plan.
    #[cfg(unix)]
    fn update_plan(
        &self,
        by: String,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::updates_api::UpdatePlan, Problem>> {
        Box::pin(crate::update_api::plan(Arc::clone(&self.src), by))
    }

    // REQ: API-910, CLU-902 (T43.6, ADR-1124 points 11 and 18) — start, Retry, Continue, Cancel.
    #[cfg(unix)]
    fn update_operate(
        &self,
        call: wrendns_api::updates_api::UpdateCall,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::updates_api::UpdateDone, Problem>> {
        Box::pin(crate::update_api::operate(Arc::clone(&self.src), call))
    }

    // REQ: API-910, CLU-902 (T43.6, ADR-1124 point 18) — an OIDC admin's proof flow, on the primary.
    #[cfg(unix)]
    fn update_proof_begin(
        &self,
        begin: wrendns_api::updates_api::UpdateOidcBegin,
    ) -> wrendns_api::BoxFuture<Result<String, Problem>> {
        Box::pin(crate::update_api::proof_begin(Arc::clone(&self.src), begin))
    }

    #[cfg(unix)]
    fn update_proof_callback(
        &self,
        callback: wrendns_api::updates_api::UpdateOidcCallback,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::updates_api::UpdateOidcReturn, Problem>> {
        Box::pin(crate::update_api::proof_callback(
            Arc::clone(&self.src),
            callback,
        ))
    }

    #[cfg(unix)]
    fn update_proof_code(
        &self,
        call: wrendns_api::updates_api::UpdateCodeCall,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::updates_api::UpdateProofDone, Problem>> {
        Box::pin(crate::update_api::proof_code(Arc::clone(&self.src), call))
    }

    // REQ: FLT-012 (T7.9) — the blockable services catalog.
    fn services(&self) -> Vec<wrendns_api::model::ServiceInfo> {
        wrendns_config::services::catalog()
            .iter()
            .map(|s| wrendns_api::model::ServiceInfo {
                id: s.id.clone(),
                name: s.name.clone(),
                category: s.category.clone(),
                domains: s
                    .rules
                    .iter()
                    .map(|r| r.trim_start_matches("||").trim_end_matches('^').to_owned())
                    .collect(),
            })
            .collect()
    }

    // REQ: FLT-009 (T7.1) — this node's pauses.
    fn blocking_state(&self) -> Vec<wrendns_api::model::BlockingNode> {
        let now = crate::pipeline::unix_now();
        let mut pauses: Vec<wrendns_api::model::PauseInfo> = self
            .src
            .pipeline
            .pause
            .active(now)
            .into_iter()
            .map(|(group, until)| wrendns_api::model::PauseInfo {
                group: group.map(|g| g.to_string()),
                until: wrendns_api::time::format_us(until.saturating_mul(1_000_000)),
                seconds_left: until.saturating_sub(now),
            })
            .collect();
        pauses.sort_by(|a, b| a.group.cmp(&b.group));
        vec![wrendns_api::model::BlockingNode {
            node: None,
            pauses,
            error: None,
        }]
    }

    fn blocking_pause(
        &self,
        group: Option<&str>,
        minutes: u32,
        _node: Option<&str>,
    ) -> Result<Vec<wrendns_api::model::BlockingNode>, Problem> {
        let until = crate::pipeline::unix_now() + u64::from(minutes) * 60;
        match group {
            Some(g) => {
                self.known_group(g)?;
                self.src.pipeline.pause.pause_group(g, until);
            }
            None => self.src.pipeline.pause.pause_all(until),
        }
        Ok(self.blocking_state())
    }

    fn blocking_resume(
        &self,
        group: Option<&str>,
        _node: Option<&str>,
    ) -> Result<Vec<wrendns_api::model::BlockingNode>, Problem> {
        let pause = &self.src.pipeline.pause;
        if let Some(g) = group {
            self.known_group(g)?;
            pause.pause_group(g, 0);
        } else {
            // Every pause: everyone's and each group's.
            pause.pause_all(0);
            let groups = pause.active(crate::pipeline::unix_now());
            for g in groups.into_iter().filter_map(|(g, _)| g) {
                pause.pause_group(&g, 0);
            }
        }
        Ok(self.blocking_state())
    }

    // REQ: DNS-006, OBS-003 (T6.15) — this node's top entries and makeup.
    fn cache_entries(
        &self,
        sort: &str,
        limit: usize,
        _node: Option<&str>,
    ) -> Result<Vec<wrendns_api::model::CacheNodeEntries>, Problem> {
        use wrendns_cache::TopBy;
        let by = match sort {
            "bytes" => TopBy::Bytes,
            "expiring" => TopBy::Expiring,
            "hits" => TopBy::Hits,
            other => return Err(Problem::invalid(format!("`sort`: `{other}`"))),
        };
        let (top, m) = self.src.cache.top(by, limit, std::time::Instant::now());
        Ok(vec![wrendns_api::model::CacheNodeEntries {
            node: None,
            makeup: wrendns_api::model::CacheMakeup {
                positive: m.positive,
                nxdomain: m.nxdomain,
                nodata: m.nodata,
                servfail: m.servfail,
                stale: m.stale,
                validated: m.validated,
            },
            entries: top
                .into_iter()
                .map(|t| {
                    let mut name = wrendns_proto::NameBuf::default();
                    let shown = wrendns_proto::read_name_uncompressed(&t.name, 0, &mut name)
                        .map_or_else(|_| "?".to_owned(), |_| name.display().to_string());
                    let e = t.info;
                    wrendns_api::model::CacheTopEntry {
                        name: shown,
                        qtype: qtype_name(e.qtype),
                        rcode: rcode_name(e.rcode),
                        answers: e.answers,
                        authentic: e.authentic,
                        dnssec_ok: e.dnssec_ok,
                        ttl_left_seconds: i64::from(e.ttl) - i64::from(e.age_secs),
                        age_seconds: u64::from(e.age_secs),
                        bytes: e.bytes as u64,
                        hits: e.hits,
                    }
                })
                .collect(),
            error: None,
        }])
    }

    fn cache_lookup(&self, name: &str) -> Result<Vec<wrendns_api::model::CacheEntry>, Problem> {
        let n = wrendns_proto::NameBuf::from_presentation(name.trim())
            .map_err(|e| Problem::invalid(format!("`name`: {e}")))?;
        let now = std::time::Instant::now();
        Ok(self
            .src
            .cache
            .inspect(&n, now)
            .into_iter()
            .map(|e| wrendns_api::model::CacheEntry {
                node: None,
                qtype: qtype_name(e.qtype),
                rcode: rcode_name(e.rcode),
                answers: e.answers,
                authentic: e.authentic,
                dnssec_ok: e.dnssec_ok,
                checking_disabled: e.checking_disabled,
                ttl_left_seconds: i64::from(e.ttl) - i64::from(e.age_secs),
                age_seconds: u64::from(e.age_secs),
                bytes: e.bytes as u64,
                hits: e.hits,
            })
            .collect())
    }

    fn cache_flush(
        &self,
        req: &wrendns_api::model::CacheFlushRequest,
    ) -> Result<Vec<wrendns_api::model::CacheFlushNode>, Problem> {
        use wrendns_cache::{FlushFilter, FlushKind};
        // REQ: DNS-905 (T40.4) — the recursive resolver's memory: zone cuts (and the server
        // addresses learned with them) and round-trip times, in every `recursive://` upstream.
        if let Some(what) = req.recursor.as_deref() {
            let (cuts, rtts) = match what {
                "cuts" => (true, false),
                "rtts" => (false, true),
                "all" => (true, true),
                other => {
                    return Err(Problem::invalid(format!(
                        "`recursor`: `{other}` isn't cuts, rtts, or all"
                    )));
                }
            };
            let router = Arc::clone(&self.src.pipeline.current().router);
            let dropped: usize = router
                .upstreams()
                .iter()
                .filter_map(|u| u.flush_recursor(cuts, rtts))
                .sum();
            return Ok(vec![wrendns_api::model::CacheFlushNode {
                node: None,
                removed: None,
                recursor_removed: Some(dropped as u64),
                error: None,
            }]);
        }
        let name = req
            .name
            .as_deref()
            .map(|n| {
                wrendns_proto::NameBuf::from_presentation(n.trim())
                    .map_err(|e| Problem::invalid(format!("`name`: {e}")))
            })
            .transpose()?;
        let qtype = req
            .qtype
            .as_deref()
            .map(|t| {
                wrendns_proto::rtype::from_name(t.trim()).ok_or_else(|| {
                    Problem::invalid(format!(
                        "`type`: `{t}` isn't a query type (A, AAAA, HTTPS, TYPE65)"
                    ))
                })
            })
            .transpose()?;
        let kind = match req.kind.as_deref() {
            None => FlushKind::Any,
            Some("negative") => FlushKind::Negative,
            Some("bogus") => FlushKind::Bogus,
            Some(k) => {
                return Err(Problem::invalid(format!(
                    "`kind`: `{k}` isn't negative or bogus"
                )));
            }
        };
        // REQ: DNS-905 — the validator's aggressive-NSEC ranges (RFC 8198) answer a name's
        // NXDOMAIN or no-data before any upstream is asked, so every flush that can remove a
        // denial drops them too (all but a flush of failed lookups only).
        if kind != FlushKind::Bogus {
            self.src.pipeline.flush_nsec_ranges();
        }
        let removed = if name.is_none() && qtype.is_none() && kind == FlushKind::Any {
            self.src.cache.flush_all_counted()
        } else {
            self.src.cache.flush_where(&FlushFilter {
                name: name.as_ref().map(|n| (n, req.subtree.unwrap_or(false))),
                qtype,
                kind,
            })
        };
        Ok(vec![wrendns_api::model::CacheFlushNode {
            node: None,
            removed: Some(removed as u64),
            recursor_removed: None,
            error: None,
        }])
    }

    // REQ: FLT-005 (T6.12) — quick rules in effect, with how long each has left.
    fn rules(&self) -> Vec<wrendns_api::model::RuleInfo> {
        let cfg = self.src.config.load();
        let file = self.src.file_config.load();
        let now = unix_now_secs();
        let mut out: Vec<wrendns_api::model::RuleInfo> = cfg
            .rule
            .iter()
            .map(|r| {
                let at = r.expires.as_deref().and_then(wrendns_config::parse_rfc3339);
                wrendns_api::model::RuleInfo {
                    id: r.id.to_string(),
                    action: if r.action == wrendns_config::RuleAction::Allow {
                        "allow"
                    } else {
                        "block"
                    }
                    .to_owned(),
                    domain: r.domain.to_string(),
                    match_kind: r.match_kind.as_str().to_owned(),
                    devices: r.devices.iter().map(ToString::to_string).collect(),
                    groups: r.groups.iter().map(ToString::to_string).collect(),
                    expires: r.expires.as_ref().map(ToString::to_string),
                    expires_in_seconds: at.map(|a| u64::try_from(a - now).unwrap_or(0)),
                    note: r.note.as_ref().map(ToString::to_string),
                    created_by: r.created_by.as_ref().map(ToString::to_string),
                    created: r.created.as_ref().map(ToString::to_string),
                    source: if file.rule.iter().any(|f| f.id == r.id) {
                        "file"
                    } else {
                        "api"
                    }
                    .to_owned(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    // REQ: CLU-003 (ADR-049) — a push webhook checks the Git source at once.
    fn git_hook(&self, signature: Option<String>, body: Vec<u8>) -> Result<(), Problem> {
        let cfg = self.src.config.load();
        if cfg.cluster.git.is_none() {
            return Err(Problem::not_found(
                "this node has no Git configuration source",
            ));
        }
        // REQ: API-014 (ADR-903 §4) — the caller learns only that it was refused; why (a file
        // path, an I/O error) goes to the log for the operator.
        crate::gitsource::webhook_ok(&cfg, signature.as_deref(), &body, Some(&self.src.secrets))
            .map_err(|e| {
            tracing::warn!("Git webhook refused: {e}");
            Problem::new(Code::Unauthorized, "the webhook's signature wasn't accepted").hint(
                "Set the webhook's secret to [cluster.git] webhook_secret_file or webhook_secret_ref; the server log says why it was refused.",
            )
        })?;
        self.src.git_poke.notify_one();
        Ok(())
    }

    fn dnstap_view(&self) -> Option<serde_json::Value> {
        let (v, _) = self.dnstap_view_of()?;
        serde_json::to_value(v.sent()).ok()
    }

    fn write_managed(&self, w: ManagedWrite) -> BoxFuture<Result<ConfigChange, Problem>> {
        // REQ: API-004 (T56.3, ADR-1142) - defence in depth: a sign-in provider change is made by a
        // signed-in session (the HTTP handler checks it; a forwarded write carries the entry node's
        // attestation), whatever path brought it here.
        if w.kind == ManagedKind::OidcProvider && !w.session {
            return Box::pin(async {
                Err(Problem::new(
                    Code::UpgradeRequired,
                    "changing a sign-in provider needs a signed-in session",
                )
                .hint("Sign in to the web UI as an admin."))
            });
        }
        // REQ: API-014, CLU-003 (ADR-048 amended 2026-12-02) - one exception to the Git refusal:
        // removing a stored sink or OTLP export this node left out at load.
        if let Some(p) = self.replica_read_only()
            && !self.git_allows_left_out_delete(&w)
        {
            return Box::pin(async move { Err(p) });
        }
        // REQ: CLU-013 — a pinned cluster publishes nothing new: changes wait for the unpin (a
        // dry run still shows what one would do).
        if !w.dry_run
            && let Some(p) = crate::rollout::surface::pinned_problem(&self.src)
        {
            return Box::pin(async move { Err(p) });
        }
        self.do_write_managed(w)
    }

    // REQ: API-007 (T24.18, ADR-940) — importing a Pi-hole export. Admins only: the API refuses
    // agents before a backend is asked.
    fn pihole_import_preview(
        &self,
        req: wrendns_api::PiholeImportRequest,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        if let Some(p) = self.replica_read_only() {
            return Box::pin(async move { Err(p) });
        }
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::pihole_import::preview(src, req).await })
    }

    fn pihole_import_apply(
        &self,
        id: String,
        by: String,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        if let Some(p) = self.replica_read_only() {
            return Box::pin(async move { Err(p) });
        }
        // REQ: CLU-013 — a pinned cluster publishes nothing new.
        if let Some(p) = crate::rollout::surface::pinned_problem(&self.src) {
            return Box::pin(async move { Err(p) });
        }
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::pihole_import::apply(src, id, by).await })
    }

    fn pihole_import_discard(&self, id: &str, by: &str) -> Result<serde_json::Value, Problem> {
        crate::pihole_import::discard(id, by)
    }

    // REQ: API-002, API-010 — devices named through the API (ADR-040).
    #[allow(clippy::too_many_lines)] // plan, dry run, store, apply: one path
    fn write_client(&self, w: ClientWrite) -> BoxFuture<Result<ClientChange, Problem>> {
        if let Some(p) = self.replica_read_only() {
            return Box::pin(async move { Err(p) });
        }
        // REQ: CLU-013 — as for the other configuration changes.
        if !w.dry_run
            && let Some(p) = crate::rollout::surface::pinned_problem(&self.src)
        {
            return Box::pin(async move { Err(p) });
        }
        let src = Arc::clone(&self.src);
        let dry_run = w.dry_run;
        let work: BoxFuture<Result<ClientChange, Problem>> = Box::pin(async move {
            // REQ: API-002, API-010 (ADR-040) — one change at a time: the plan below is
            // checked against what the store then changes, and the result is applied before
            // the next write looks (two writes planned on the same snapshot could each be
            // valid and together not: the reload would then fall back to the files alone).
            let one_at_a_time = src.config_writes.lock().await;
            // REQ: DSC-919, API-909 (review of T42.1) - a write the path addressed by registry ID
            // goes to the device that holds the ID here, now, under the write lock: the name the
            // entry node resolved may be another device's after a rename meanwhile.
            let mut w = w;
            if let Some(id) = w.id.clone() {
                match device_of_id(&src, &id) {
                    Some(name) => w.name = name,
                    // REQ: DSC-919 (third review of T42.1) - no device holds the ID: an ID is given
                    // by the node, never chosen by a caller, so the write finds nothing (404), with
                    // or without a name in its body. Only a device named exactly like the segment
                    // (stored by an older build) is written by that name.
                    None if w.name == id && device_named(&src, &id) => {}
                    None => {
                        return Err(Problem::not_found(format!(
                            "no device has the registry ID `{id}`"
                        )));
                    }
                }
            }
            let state = src
                .auth
                .get()
                .map(|a| Arc::clone(a.state()))
                .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
            let (plan, current) = {
                let (src, state, w) = (Arc::clone(&src), Arc::clone(&state), w.clone());
                tokio::task::spawn_blocking(move || {
                    let current = state
                        .config_version()
                        .map_err(|e| Problem::internal(e.to_string()))?;
                    enforce_custom_role_client(&src, &w, current)?;
                    plan_client(&src, &state, &w).map(|p| (p, current))
                })
                .await
                .map_err(|e| Problem::internal(format!("request worker failed: {e}")))??
            };
            let change = |applied, version| ClientChange {
                applied,
                config_version: version,
                before: plan.before.clone(),
                after: plan
                    .after
                    .as_ref()
                    .map(|c| client_info(c, &[c.name.to_string()], plan.level)),
                recent_queries: plan.recent_queries,
                impact: plan.impact.clone(),
                warnings: plan.warnings.clone(),
                simulation: None,
            };
            if w.dry_run {
                if let Some(v) = w.expect
                    && v != current
                {
                    return Err(version_conflict(current));
                }
                let mut out = change(false, current);
                // REQ: DSC-919 (review of T42.1) - a new device's ID is minted by the stored write
                // only: a previewed one would never exist.
                if plan.before.is_none()
                    && let Some(a) = out.after.as_mut()
                {
                    a.id = None;
                }
                // REQ: OBS-024 — `simulate`: what the device change would have done. Other
                // writes needn't wait for the replay.
                drop(one_at_a_time);
                if let Some(opts) = &w.simulate {
                    out.simulation = crate::simulate::simulate(
                        &src,
                        Arc::clone(&plan.baseline),
                        Arc::clone(&plan.candidate),
                        opts,
                    )
                    .await?;
                }
                return Ok(out);
            }
            // REQ: DSC-925 (T44.0) - who set the name, read when a reload finds a name it has no
            // record of (a new device or a rename; an edit of another field keeps the record).
            // Left before the store write, so a reload that runs between the write and this
            // request's own (a timer, a file watcher) still finds it; withdrawn when the write
            // fails. The caller's word comes from the entry node, which may be another member:
            // only the five kinds of caller are taken from it.
            let data_dir = src.config.load().node.data_dir.to_string();
            let name_hint = plan.after.as_ref().map(|c| {
                let origin = crate::client_names::NameOrigin::from_caller(
                    w.origin.as_deref().unwrap_or("unknown"),
                );
                crate::client_names::hint(&data_dir, c.name.as_str(), origin);
                (c.name.to_string(), origin)
            });
            let withdraw_hint = || {
                if let Some((n, o)) = &name_hint {
                    crate::client_names::withdraw(&data_dir, n, *o);
                }
            };
            let stored = {
                let (state, w, after) = (Arc::clone(&state), w.clone(), plan.after.clone());
                tokio::task::spawn_blocking(move || {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    match &after {
                        Some(c) => {
                            let body = serde_json::to_string(c).unwrap_or_default();
                            let from = (c.name.as_str() != w.name).then_some(w.name.as_str());
                            state.put_managed(
                                crate::managed::CLIENT,
                                c.name.as_str(),
                                &body,
                                from,
                                w.expect,
                                now,
                                &w.by,
                            )
                        }
                        None => state.delete_managed(crate::managed::CLIENT, &w.name, w.expect),
                    }
                })
                .await
                .map_err(|e| Problem::internal(format!("request worker failed: {e}")))
                .inspect_err(|_| withdraw_hint())?
            };
            let version = stored
                .map_err(|e| match e {
                    ManagedError::VersionConflict { current } => version_conflict(current),
                    ManagedError::NotFound { .. } => Problem::not_found(e.to_string()),
                    ManagedError::State(e) => Problem::internal(e.to_string()),
                })
                .inspect_err(|_| withdraw_hint())?;
            // Apply: the main loop re-reads the files and state.db, validates, and swaps.
            provenance(&w.by, version);
            let (tx, rx) = tokio::sync::oneshot::channel();
            let applied = src.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false);
            if !applied {
                return Err(Problem::internal(
                    "the change was saved but couldn't be applied; the server log says why",
                ));
            }
            Ok(change(true, version))
        });
        detach_write(dry_run, work)
    }

    // REQ: DSC-919 (T31.10a, ADR-1118 point 2) - the CMDB companion's display hint, stored here (a
    // standalone node or the primary) as node-managed state and carried to the members with the
    // next version. Refused where a device write is (a replica, a GitOps authority, a pinned
    // cluster), and 404 for an ID no configured device holds.
    fn device_keys(&self, id: &str) -> Result<wrendns_api::device_keys_api::DeviceKeys, Problem> {
        crate::device_key_ops::keys(&self.src, id)
    }

    // REQ: CLD-923 (T36.8a) - checked again where the key is made. A pinned cluster takes it: keys
    // are no part of a pinned version, and a lost phone must not wait for the pin to end.
    fn device_key_op(
        &self,
        op: wrendns_api::device_keys_api::DeviceKeyOp,
    ) -> BoxFuture<Result<wrendns_api::device_keys_api::DeviceKeyChange, Problem>> {
        if let Err(p) = wrendns_api::device_keys_api::check(&op) {
            return Box::pin(async move { Err(p) });
        }
        if let Some(p) = self.replica_read_only() {
            return Box::pin(async move { Err(p) });
        }
        let (src, dry_run) = (Arc::clone(&self.src), op.dry_run);
        detach_write(
            dry_run,
            Box::pin(async move { crate::device_key_ops::run(&src, op).await }),
        )
    }

    fn device_link_device(
        &self,
        segment: &str,
    ) -> Option<wrendns_api::device_link::api::LinkDevice> {
        crate::device_links::device(&self.src, segment)
    }

    fn device_link_source(
        &self,
        id: &str,
        ip: std::net::IpAddr,
    ) -> wrendns_api::device_link::api::SourceView {
        crate::device_links::source(&self.src, id, ip)
    }

    fn device_link_addresses(&self) -> BoxFuture<wrendns_api::device_link::api::Addresses> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::device_links::addresses(&src).await })
    }

    fn api_key(&self) -> Result<wrendns_api::device_link::keys::ApiKey, Problem> {
        let node = crate::device_links::this_node(&self.src);
        crate::api_pins::status(&self.src.config.load(), node, wrendns_verdict::unix_now())
    }

    fn api_key_change(
        &self,
        op: wrendns_api::device_link::keys::ApiKeyOp,
    ) -> Result<Vec<String>, Problem> {
        crate::api_pins::change(&self.src.config.load(), op, wrendns_verdict::unix_now())
    }

    fn device_link_self(
        &self,
        device: String,
        from: std::net::IpAddr,
    ) -> BoxFuture<wrendns_api::device_link::api::SelfFacts> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::device_links::facts(&src, &device, from).await })
    }

    fn device_link_blocked(
        &self,
        device: String,
        window: (u64, u64),
        hours: bool,
    ) -> BoxFuture<wrendns_api::device_link::blocked::BlockedNames> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::device_blocks::blocked(&src, device, window, hours).await })
    }

    fn device_link_report(
        &self,
        device: String,
        link: String,
    ) -> BoxFuture<Result<Option<wrendns_api::device_link::report::Stored>, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::device_links::report(&src, device, link).await })
    }

    // REQ: CLU-901 (T42.2, ADR-1123 point 16) - no configuration, so neither a GitOps authority nor a pin
    // refuses it.
    fn device_link_write(
        &self,
        w: wrendns_api::device_link::ops::LinkWrite,
    ) -> BoxFuture<Result<Option<wrendns_api::device_link::ops::LinkNow>, Problem>> {
        let src = Arc::clone(&self.src);
        detach_write(
            false,
            Box::pin(async move { crate::device_links::write(&src, w).await }),
        )
    }

    fn write_cmdb_hint(
        &self,
        w: wrendns_api::cmdb_hint_api::CmdbHintWrite,
    ) -> BoxFuture<Result<wrendns_api::cmdb_hint_api::CmdbHintChange, Problem>> {
        // REQ: DSC-919, API-014 (review of T31.10a) - checked again here, where it is stored: a
        // write forwarded by a member passes the entry node's checks or is refused. (The writer
        // may carry the ` via <entry node>` the primary added; the API and the forward check it
        // without that first.)
        if let Err(p) = wrendns_api::cmdb_hint_api::recheck_stored(&w) {
            return Box::pin(async move { Err(p) });
        }
        if let Some(p) = self.replica_read_only() {
            return Box::pin(async move { Err(p) });
        }
        if let Some(p) = crate::rollout::surface::pinned_problem(&self.src) {
            return Box::pin(async move { Err(p) });
        }
        let src = Arc::clone(&self.src);
        let work: BoxFuture<Result<wrendns_api::cmdb_hint_api::CmdbHintChange, Problem>> = Box::pin(
            async move {
                // One write at a time, as for the devices: the registry the hint is judged against
                // is the one in force when it is stored.
                let one_at_a_time = src.config_writes.lock().await;
                let state = src
                    .auth
                    .get()
                    .map(|a| Arc::clone(a.state()))
                    .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
                let cfg = unheld_config(&src);
                let level = src.config.load().telemetry.qlog.privacy_level;
                let id = w.id.clone();
                let written = tokio::task::spawn_blocking(move || {
                    crate::cmdb_hint::write(&state, &cfg, &w, level, crate::pipeline::unix_now())
                })
                .await
                .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
                .map_err(|e| match e {
                    crate::cmdb_hint::WriteError::NotFound => Problem::not_found(format!(
                        "no device has the registry ID `{id}`"
                    ))
                    .hint("GET /api/v1/clients lists the configured devices with their IDs."),
                    crate::cmdb_hint::WriteError::Store(e) => Problem::internal(e.to_string()),
                })?;
                // The members take the hint with the next published version. A hint confirmed
                // again unchanged within a day stored nothing: no reload, no new version.
                let applied = if written.changed {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    src.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false)
                } else {
                    true
                };
                drop(one_at_a_time);
                if !applied {
                    return Err(Problem::internal(
                        "the hint was saved but the configuration couldn't be applied; the server log says why",
                    ));
                }
                Ok(wrendns_api::cmdb_hint_api::CmdbHintChange {
                    id,
                    config_version: written.version,
                    before: written.before,
                    after: written.after,
                })
            },
        );
        detach_write(false, work)
    }

    fn upstreams(&self) -> Vec<UpstreamInfo> {
        let cfg = self.src.config.load();
        let router = Arc::clone(&self.src.pipeline.current().router);
        router
            .upstreams()
            .iter()
            .map(|u| {
                let h = u.health.snapshot();
                UpstreamInfo {
                    id: u.id,
                    name: u.name.clone(),
                    // REQ: API-014 — a URL's password never leaves.
                    endpoint: wrendns_config::credentials::url_shown(&u.endpoint.to_string()),
                    groups: cfg
                        .upstream_group
                        .iter()
                        .filter(|g| g.members.iter().any(|m| **m == *u.name))
                        .map(|g| g.name.to_string())
                        .collect(),
                    breaker: match h.breaker {
                        Breaker::Closed => "closed",
                        Breaker::HalfOpen => "half_open",
                        Breaker::Open => "open",
                    }
                    .to_owned(),
                    requests: h.requests,
                    failures: h.failures,
                    failures_by_kind: failure_kinds(h.failures_by_kind),
                    latency_ewma_ms: h.ewma.map_or(0.0, |d| {
                        ms(u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
                    }),
                    route_problem: u.route_state().reason().map(str::to_owned),
                    // REQ: UPS-013
                    source: u.source().map(|ip| ip.to_string()),
                    source_problem: u.source_problem(),
                    // REQ: DNS-909
                    root_copy: u
                        .recursive_settings()
                        .filter(|s| s.root_copy.is_some())
                        .and_then(|_| wrendns_upstream::rootzone::shared().status())
                        .map(root_copy_status),
                }
            })
            .collect()
    }
}

/// REQ: DNS-909 (T40.8) — the local copy of the root zone as the API shows it.
fn root_copy_status(s: wrendns_upstream::rootzone::Status) -> wrendns_api::model::RootCopyStatus {
    wrendns_api::model::RootCopyStatus {
        state: s.state.to_owned(),
        serial: s.serial,
        confirmed_at_s: s.confirmed,
        expires_at_s: s.expires,
        last_error: s.error,
        bytes: s.bytes as u64,
        answers: s.answers,
    }
}

/// REQ: OBS-902 (T26.5) - the address in an upstream's endpoint (`udp://1.1.1.1:53`,
/// `https://[2606:4700::1111]:443/dns-query`) when it is an IP literal; a host name has none.
fn endpoint_ip(endpoint: &str) -> Option<IpAddr> {
    endpoint_authority_host(endpoint)?.parse().ok()
}

/// REQ: OBS-902 - the host name in an upstream's endpoint when it is a name, not an IP literal.
fn endpoint_host(endpoint: &str) -> Option<String> {
    let host = endpoint_authority_host(endpoint)?;
    if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host.to_owned())
    }
}

fn endpoint_authority_host(endpoint: &str) -> Option<&str> {
    let rest = endpoint.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    Some(match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.0,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    })
}

/// REQ: UPS-006, OBS-011 — the health tracker's per-kind counts (in `Outcome::FAILURES` order)
/// as the API's named fields.
fn failure_kinds(counts: [u64; wrendns_upstream::health::FAILURE_KINDS]) -> FailureKinds {
    use wrendns_upstream::health::Outcome;
    let mut k = FailureKinds::default();
    for (kind, n) in Outcome::FAILURES.iter().zip(counts) {
        match kind {
            Outcome::Timeout => k.timeout = n,
            Outcome::Network => k.network = n,
            Outcome::BadResponse => k.bad_response = n,
            Outcome::Unresolved => k.unresolved = n,
            Outcome::ServFail => k.servfail = n,
            Outcome::Refused => k.refused = n,
            Outcome::OtherRcode => k.other_rcode = n,
            Outcome::Ok => {}
        }
    }
    k
}

/// Names of the devices stored through the API.
fn managed_names(src: &Sources) -> Vec<String> {
    src.auth
        .get()
        .and_then(|a| a.state().managed(crate::managed::CLIENT).ok())
        .map(|m| m.into_iter().map(|e| e.name).collect())
        .unwrap_or_default()
}

/// REQ: DSC-919 (T31.10a), ADR-1005 section 12 - a name as shown at privacy level 1 and above: one
/// hashed label, keyed like the query log's names, so the same name still groups but cannot be read.
/// The label is of `field` and the name together (review of T31.10a): a value written in one field
/// (a hint's name, say) cannot be used to test a guess at another (an owner), since the same text
/// hashes differently in each. A cleaned name holds no NUL, so the two parts cannot run together.
pub(crate) fn hashed_label(field: &str, name: &str) -> String {
    let w = wrendns_telemetry::event::hidden_name(format!("{field}\0{name}").as_bytes());
    let inner = w.get(1..w.len().saturating_sub(1)).unwrap_or(&[]);
    String::from_utf8_lossy(inner).into_owned()
}

/// The field a device's owner is hashed under at privacy level 1 and above ([`hashed_label`]).
pub(crate) const OWNER_FIELD: &str = "owner";

/// A configured device as the API shows it; `level` is the privacy level (`owner` is hashed at 1 and
/// above, DSC-919).
fn client_info(c: &wrendns_config::ClientConfig, managed: &[String], level: u8) -> ClientInfo {
    ClientInfo {
        name_changed_at: None,
        name_origin: None,
        name: c.name.to_string(),
        matches: c.match_keys.iter().map(ToString::to_string).collect(),
        fixed: c.fixed.iter().map(ToString::to_string).collect(),
        groups: c.groups.iter().map(ToString::to_string).collect(),
        source: if managed.iter().any(|m| m == c.name.as_str()) {
            "api".to_owned()
        } else {
            "file".to_owned()
        },
        effective_groups: c.groups.iter().map(ToString::to_string).collect(),
        groups_from: "device".to_owned(),
        kind: c.kind.map(|k| k.as_str().to_owned()),
        location: c.location.as_ref().map(ToString::to_string),
        location_name: None,
        location_pinned: c.location.is_some(),
        identity: None,
        id: c.id.as_ref().map(ToString::to_string),
        id_from_node_map: false,
        // REQ: DSC-919 (T31.10a) - hashed like names at privacy level 1 and above.
        owner: c.owner.as_ref().map(|o| {
            if level == 0 {
                o.to_string()
            } else {
                hashed_label(OWNER_FIELD, o)
            }
        }),
        owner_hidden: level > 0 && c.owner.is_some(),
        cmdb_hint: None,
        last_seen_at: None,
    }
}

/// REQ: OBS-025 — the single addresses a named device is matched by, as the query log shows
/// them (`192.168.1.20`, `10.0.0.5/32`; not networks, MACs, or client IDs).
fn device_addresses(c: &wrendns_config::ClientConfig) -> Vec<String> {
    c.match_keys
        .iter()
        .filter_map(|k| {
            let k = k.as_str().trim();
            let k = k
                .strip_suffix("/32")
                .or_else(|| k.strip_suffix("/128"))
                .unwrap_or(k);
            k.parse::<IpAddr>().ok()
        })
        .map(|ip| {
            let o = match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                IpAddr::V6(v6) => v6.octets(),
            };
            wrendns_telemetry::agg::client_text(o)
        })
        .collect()
}

/// REQ: FLT-902 (T24.29) - [`effective_groups`] for the profile editor's plan.
pub(crate) fn effective_groups_of(
    clients: &wrendns_policy::ClientTable,
    c: &wrendns_config::ClientConfig,
) -> (Vec<String>, &'static str) {
    effective_groups(clients, c)
}

/// The groups that apply to a configured device and where they come from (ADR-050): its
/// own, else the network group of the first address or subnet it's matched by, else the
/// default. A device known only by MAC or client ID gets its group from wherever it's seen.
fn effective_groups(
    clients: &wrendns_policy::ClientTable,
    c: &wrendns_config::ClientConfig,
) -> (Vec<String>, &'static str) {
    if !c.groups.is_empty() {
        return (c.groups.iter().map(ToString::to_string).collect(), "device");
    }
    let names = |g: u16| {
        clients
            .groups()
            .get(usize::from(g))
            .map(|g| vec![g.name.to_string()])
            .unwrap_or_default()
    };
    let mut addressed = false;
    for key in &c.match_keys {
        let ip = key.split('/').next().and_then(|a| a.parse::<IpAddr>().ok());
        if let Some(ip) = ip {
            addressed = true;
            if let Some(g) = clients.network_group(ip) {
                return (names(g), "network");
            }
        }
    }
    if addressed || clients.groups().iter().all(|g| g.networks.is_empty()) {
        let default = clients
            .groups()
            .iter()
            .find(|g| g.name.as_ref() == "default")
            .map(|g| vec![g.name.to_string()])
            .unwrap_or_default();
        return (default, "default");
    }
    (Vec::new(), "network")
}

fn version_conflict(current: u64) -> Problem {
    Problem::new(
        Code::VersionConflict,
        format!("the configuration is now at version {current}"),
    )
    .hint("Re-read the clients (GET /api/v1/clients returns the version as ETag) and retry with If-Match.")
}

/// A validated device change.
struct ClientPlan {
    /// The privacy level the change is shown at (`owner` hashed at 1 and above).
    level: u8,
    before: Option<ClientInfo>,
    /// `None` deletes.
    after: Option<wrendns_config::ClientConfig>,
    recent_queries: u64,
    impact: String,
    warnings: Vec<String>,
    /// REQ: OBS-024 — the configuration with the change, and the one it's compared with
    /// (for `simulate`).
    candidate: Arc<wrendns_config::Config>,
    baseline: Arc<wrendns_config::Config>,
}

/// AGT-002 impact of a device change: recent queries from the addresses it matches (they
/// get the new label), and a sentence.
fn client_impact(
    src: &Sources,
    name: &str,
    before: Option<&ClientInfo>,
    after: Option<&wrendns_config::ClientConfig>,
) -> (u64, String) {
    let keys: Vec<String> = after
        .map(|c| c.match_keys.iter().map(ToString::to_string).collect())
        .or_else(|| before.map(|b| b.matches.clone()))
        .unwrap_or_default();
    let nets: Vec<wrendns_config::Cidr> = keys
        .iter()
        .filter_map(|k| wrendns_config::Cidr::parse(k).ok())
        .collect();
    let agg = src.pipeline.telemetry.aggregates();
    let recent_queries = [HourSel::Current, HourSel::Previous]
        .into_iter()
        .flat_map(|h| agg.top_names(wrendns_telemetry::agg::TopKind::Clients, h, 1000))
        .filter(|t| {
            t.key
                .parse::<IpAddr>()
                .is_ok_and(|ip| nets.iter().any(|n| n.contains(ip)))
        })
        .map(|t| t.count)
        .sum();
    drop(agg);
    let impact = match after {
        None => format!(
            "Deletes `{name}`: its queries ({recent_queries} in the last two hours) show the address again, and it falls back to its network's group or `default`."
        ),
        Some(a) => {
            let groups: Vec<String> = a.groups.iter().map(ToString::to_string).collect();
            let groups = if groups.is_empty() {
                "its network's group (or `default`)".to_owned()
            } else {
                groups.join(", ")
            };
            format!(
                "{} `{}` ({} address(es)); its {recent_queries} queries in the last two hours, and all history, show that name, and it gets {groups}.",
                if before.is_some() { "Changes" } else { "Names" },
                a.name,
                a.match_keys.len()
            )
        }
    };
    (recent_queries, impact)
}

/// The configuration with the start-up hold's entries in it: the running one, except while the
/// hold stands, when it is the build kept before the strip (never rebuilt on the request path).
fn unheld_config(src: &Sources) -> Arc<wrendns_config::Config> {
    if crate::upgrade_gate::HOLD.active()
        && let Some(c) = src.unheld.load_full()
    {
        c
    } else {
        src.config.load_full()
    }
}

/// REQ: DSC-919 (T31.10a) - whether this node takes the writes (a standalone node or the primary):
/// it holds the node-managed rows; a member reads them from the blob it last applied.
fn takes_writes(src: &Sources) -> bool {
    src.cluster.as_ref().is_none_or(|c| c.is_primary())
}

/// REQ: DSC-919 (T42.1) - the name of the device that holds registry ID `id` in the configuration
/// a device write is judged against.
fn device_of_id(src: &Sources, id: &str) -> Option<String> {
    unheld_config(src)
        .client
        .iter()
        .find(|c| c.id.as_ref().is_some_and(|x| x.as_str() == id))
        .map(|c| c.name.to_string())
}

/// REQ: DSC-919 (third review of T42.1) - whether a device named `name` is in the configuration a
/// device write is judged against.
fn device_named(src: &Sources, name: &str) -> bool {
    unheld_config(src)
        .client
        .iter()
        .any(|c| c.name.as_str() == name)
}

/// REQ: API-907 (T42.3) - a new name (a new device or a rename) can't read as another one.
fn new_device_name(name: &str) -> Result<(), Problem> {
    if name
        .chars()
        .any(wrendns_observation::safe_string::is_bidi_control)
    {
        return Err(Problem::invalid(
            "the name holds characters that change the direction of text",
        )
        .field("name")
        .hint("Type the name again without them."));
    }
    Ok(())
}

/// Checks a device write against the running configuration (ADR-040): files win, names are
/// unique, and the resulting configuration must validate.
#[allow(clippy::too_many_lines)] // one write, checked from top to bottom
fn plan_client(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ClientWrite,
) -> Result<ClientPlan, Problem> {
    let managed: Vec<String> = state
        .managed(crate::managed::CLIENT)
        .map_err(|e| Problem::internal(e.to_string()))?
        .into_iter()
        .map(|m| m.name)
        .collect();
    // REQ: DSC-908, DSC-910 (ADR-1104 point 5) - judged against the configuration the start-up hold
    // keeps out of service: the stored pins and the location table are still the owner's, and a
    // write must not lose them (nor refuse a pin to a location the files define).
    let cfg = unheld_config(src);
    let level = src.config.load().telemetry.qlog.privacy_level;
    let is_managed = |n: &str| managed.iter().any(|m| m == n);
    let in_files = |n: &str| cfg.client.iter().any(|c| c.name.as_str() == n) && !is_managed(n);
    if in_files(&w.name) {
        return Err(Problem::new(
            Code::Conflict,
            format!("`{}` is defined in the config files", w.name),
        )
        .hint("Change it in the config file, or name the device differently."));
    }
    let before = cfg
        .client
        .iter()
        .find(|c| c.name.as_str() == w.name)
        .map(|c| client_info(c, &managed, level));
    let after = match &w.input {
        None => {
            if before.is_none() {
                return Err(Problem::not_found(format!(
                    "no device named `{}` was created through the API",
                    w.name
                )));
            }
            None
        }
        Some(input) => {
            let name = input.name.as_deref().unwrap_or(&w.name).trim().to_owned();
            if before.is_none() || name != w.name {
                new_device_name(&name)?;
            }
            if name != w.name && (in_files(&name) || is_managed(&name)) {
                return Err(Problem::new(
                    Code::Conflict,
                    format!("there is already a device named `{name}`"),
                ));
            }
            // REQ: DSC-919 (T42.1) - a new name of a device ID's form would read as an ID in
            // `/api/v1/clients/{id}`.
            if wrendns_config::is_device_id(&name) && (name != w.name || before.is_none()) {
                return Err(Problem::new(
                    Code::InvalidParameter,
                    format!("`{name}` has the form of a device ID"),
                )
                .hint("Name the device differently: names of the form ci_… or dev_… with 32 hexadecimal characters are device IDs."));
            }
            let groups = if input.groups.is_empty() {
                vec!["default".to_owned()]
            } else {
                input.groups.clone()
            };
            // REQ: DSC-919 (T42.1, ADR-1118 point 3) - the device keeps its registry ID through a
            // rename and every edit; a new device gets one now, minted by this node.
            let current = cfg.client.iter().find(|c| c.name.as_str() == w.name);
            let id = current
                .and_then(|c| c.id.as_ref())
                .map_or_else(crate::client_ids::new_id, ToString::to_string);
            let owner = owner_of_write(
                src,
                current.and_then(|c| c.owner.as_deref()),
                input.owner.as_deref(),
            )?;
            // REQ: API-908 (T42.5) - a mark goes with its address: it is dropped with the matcher.
            let fixed = input.fixed.clone().unwrap_or_else(|| {
                current
                    .iter()
                    .flat_map(|c| c.fixed.iter().map(ToString::to_string))
                    .filter(|f| input.matches.iter().any(|m| m.trim() == f))
                    .collect()
            });
            // REQ: OBS-025 — `kind` overrides identification (a class name, or `unknown`).
            let json = serde_json::json!({ "fixed": fixed, "name": name, "match": input.matches, "groups": groups, "kind": input.kind, "location": input.location.as_deref().map(str::trim).filter(|s| !s.is_empty()), "id": id, "owner": owner });
            let c: wrendns_config::ClientConfig = serde_json::from_value(json)
                .map_err(|e| Problem::new(Code::InvalidConfig, format!("device: {e}")))?;
            Some(c)
        }
    };
    let mut candidate = (*cfg).clone();
    let new_name = after.as_ref().map(|c| c.name.to_string());
    candidate
        .client
        .retain(|c| c.name.as_str() != w.name && Some(c.name.as_str()) != new_name.as_deref());
    if let Some(c) = &after {
        candidate.client.push(c.clone());
    }
    // REQ: API-908, CLU-010 (T42.5) - a mark waits for every member's build.
    crate::upgrade_gate::enforce_device_link_settings(src.cluster.as_deref(), &cfg, &candidate)
        .map_err(link_settings_wait)?;
    let warnings = wrendns_config::validate_config(&candidate).map_err(|errs| {
        Problem::new(
            Code::InvalidConfig,
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "),
        )
        .hint("GET /api/v1/groups lists the groups a device can join.")
    })?;
    let (recent_queries, impact) = client_impact(src, &w.name, before.as_ref(), after.as_ref());
    // What the node serves while the hold stands has the locations out: a simulation compares
    // that with the same change made to it.
    crate::upgrade_gate::HOLD.apply(&mut candidate);
    Ok(ClientPlan {
        level,
        before,
        after,
        recent_queries,
        impact,
        warnings,
        candidate: Arc::new(candidate),
        baseline: src.config.load_full(),
    })
}

fn link_settings_wait(why: String) -> Problem {
    Problem::new(Code::UpgradeRequired, why)
        .hint("Upgrade the member named, then set it again. DNS is unaffected.")
}

/// REQ: DSC-919 (T31.10a) - the owner a device write stores: absent (`sent` is `None`) keeps the
/// one the device `had`, so a caller that does not know the field, or a form at privacy level 1 that
/// cannot show it, never takes it away; an empty string removes it. At privacy level 1 and above
/// the hashed label the API shows for the stored owner, sent back as it was read (a script that
/// reads a device and writes it back whole), also keeps it (review of T31.10a). A new owner waits
/// until every member knows the field (CLU-010): a member that does not refuses a device that
/// carries one.
fn owner_of_write(
    src: &Sources,
    had: Option<&str>,
    sent: Option<&str>,
) -> Result<Option<String>, Problem> {
    let level = src.config.load().telemetry.qlog.privacy_level;
    let echoed = |o: &str| level > 0 && had.is_some_and(|h| hashed_label(OWNER_FIELD, h) == o);
    let owner = match sent.map(str::trim) {
        None => had.map(str::to_owned),
        Some("") => None,
        Some(o) if echoed(o) => had.map(str::to_owned),
        Some(o) => Some(o.to_owned()),
    };
    if owner.is_some()
        && owner.as_deref() != had
        && let Err(why) = crate::upgrade_gate::enforce(
            src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::ClientOwners,
        )
    {
        return Err(Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then set the owner again. DNS is unaffected."));
    }
    Ok(owner)
}

// REQ: CLD-901, CLD-902 (T36.4, T36.5) — WrenDNS Cloud status and guarded admin operations backed
// by `CloudRuntime` + `cloud::sync`.
impl wrendns_api::cloud_api::CloudBackend for ApiBackend {
    fn cloud_status(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::api::build_status(src).await })
    }

    fn cloud_dns_site(&self) -> Option<(String, u64)> {
        let cfg = self.src.config.load();
        crate::cloud::hosted_use::site(std::path::Path::new(cfg.node.data_dir.as_str()))
    }

    fn cloud_remote_guarded_allowed(&self) -> bool {
        let cfg = self.src.config.load();
        self.src
            .cloud
            .api
            .relay_policy(std::path::Path::new(cfg.node.data_dir.as_str()))
            .allow_remote_guarded
    }

    fn cloud_remote_admin_allowed(&self) -> bool {
        let cfg = self.src.config.load();
        self.src
            .cloud
            .api
            .relay_policy(std::path::Path::new(cfg.node.data_dir.as_str()))
            .allow_remote_admin
    }

    fn cloud_link_start(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_api::CloudLinkStartRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudLinkStartResponse, Problem>>
    {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::api::start_link(src, caller, req).await })
    }

    fn cloud_link_poll(
        &self,
        attempt_id: String,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudLinkPollResponse, Problem>>
    {
        let res = crate::cloud::api::poll_link(&self.src, &attempt_id);
        Box::pin(std::future::ready(res))
    }

    fn cloud_unlink(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_api::CloudActionRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudUnlinkResponse, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::api::unlink(src, caller, req).await })
    }

    fn cloud_new_key(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_api::CloudActionRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudNewKeyResponse, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::api::make_new_key(src, caller, req).await })
    }

    fn cloud_move_slug(
        &self,
        _caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_api::CloudMoveSlugRequestBody,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudMoveSlugResponse, Problem>>
    {
        let res = crate::cloud::api::move_slug(&self.src, req);
        Box::pin(std::future::ready(res))
    }

    fn cloud_retry(
        &self,
        _caller: wrendns_api::cloud_api::CloudCaller,
        _req: wrendns_api::cloud_api::CloudActionRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudRetryResponse, Problem>> {
        let res = crate::cloud::api::retry_now(&self.src);
        Box::pin(std::future::ready(res))
    }

    fn cloud_update_settings(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_api::CloudSettingsRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_api::CloudSettingsResponse, Problem>>
    {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::api::update_settings(src, caller, req).await })
    }

    fn cloud_sync_status(
        &self,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_sync_api::CloudSyncStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::sync_ops::status(src).await })
    }

    fn cloud_sync_preview(
        &self,
        req: wrendns_api::cloud_sync_api::CloudSyncPreviewRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_sync_api::CloudSyncPreview, Problem>>
    {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::sync_ops::preview(src, req).await })
    }

    fn cloud_sync_update(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_sync_api::CloudSyncRequest,
        recent: bool,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_sync_api::CloudSyncStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::sync_ops::update(src, caller, req, recent).await })
    }

    fn cloud_sync_send(
        &self,
        caller: wrendns_api::cloud_api::CloudCaller,
        req: wrendns_api::cloud_sync_api::CloudSyncSendRequest,
    ) -> wrendns_api::BoxFuture<Result<wrendns_api::cloud_sync_api::CloudSyncStatus, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(async move { crate::cloud::sync_ops::send(src, caller, req).await })
    }
}

/// The `state.db` kind for an API kind.
fn kind_name(k: ManagedKind) -> &'static str {
    match k {
        ManagedKind::Record => crate::managed::RECORD,
        ManagedKind::Forward => crate::managed::FORWARD,
        ManagedKind::Zone => crate::managed::ZONE,
        ManagedKind::Location => crate::managed::LOCATION,
        ManagedKind::DnsProvider => crate::managed::DNS_PROVIDER,
        ManagedKind::DynamicDns => crate::managed::DYNAMIC_DNS,
        ManagedKind::PublicName => crate::managed::PUBLIC_NAME,
        ManagedKind::Certificate => crate::managed::CERTIFICATE,
        ManagedKind::DhcpPool => crate::managed::DHCP_POOL,
        ManagedKind::DhcpReservation => crate::managed::DHCP_RESERVATION,
        ManagedKind::Rule => crate::managed::RULE,
        ManagedKind::Upstream => crate::managed::UPSTREAM,
        ManagedKind::UpstreamGroup => crate::managed::UPSTREAM_GROUP,
        ManagedKind::List => crate::managed::LIST,
        ManagedKind::Group | ManagedKind::GroupSources => crate::managed::GROUP,
        ManagedKind::AlertDestination => crate::managed::ALERT_DESTINATION,
        ManagedKind::AlertRule => crate::managed::ALERT_RULE,
        ManagedKind::Schedule => crate::managed::SCHEDULE,
        ManagedKind::AnomalyMute => crate::managed::ANOMALY_MUTE,
        ManagedKind::RateLimit => crate::managed::RATELIMIT,
        ManagedKind::Exclusions => crate::managed::EXCLUSIONS,
        ManagedKind::Simulate => crate::managed::SIMULATE,
        ManagedKind::Map => crate::managed::MAP,
        ManagedKind::Rollout => crate::managed::ROLLOUT,
        ManagedKind::KubernetesMap => crate::managed::KUBERNETES_MAP,
        ManagedKind::Special => crate::managed::SPECIAL,
        ManagedKind::Local => crate::managed::LOCAL,
        ManagedKind::Clients => crate::managed::CLIENTS,
        ManagedKind::Discovery => crate::managed::DISCOVERY,
        ManagedKind::Cmdb => crate::managed::CMDB,
        ManagedKind::CmdbFeed => crate::managed::CMDB_FEED,
        ManagedKind::Identify => crate::managed::IDENTIFY,
        ManagedKind::Cache => crate::managed::CACHE,
        ManagedKind::Support => crate::managed::SUPPORT,
        ManagedKind::Updates => crate::managed::UPDATES,
        ManagedKind::Dnssec => crate::managed::DNSSEC,
        ManagedKind::Filter => crate::managed::FILTER,
        ManagedKind::Drill => crate::managed::DRILL,
        ManagedKind::Access => crate::managed::ACCESS,
        ManagedKind::Slo => crate::managed::SLO,
        ManagedKind::Probe => crate::managed::PROBE,
        ManagedKind::UpstreamCheck => crate::managed::UPSTREAM_CHECK,
        ManagedKind::Edns => crate::managed::EDNS,
        ManagedKind::Assistant => crate::managed::ASSISTANT,
        ManagedKind::TelemetryAnomaly => crate::managed::ANOMALY_SETTINGS,
        ManagedKind::TelemetryQlog => crate::managed::QLOG_SETTINGS,
        ManagedKind::TelemetryMetrics => crate::managed::METRICS_SETTINGS,
        ManagedKind::TelemetryDnstap => crate::managed::DNSTAP_SETTINGS,
        ManagedKind::Router => crate::managed::ROUTER,
        ManagedKind::OidcProvider => crate::managed::OIDC_PROVIDER,
        ManagedKind::Sink => crate::managed::SINK,
        ManagedKind::Otlp => crate::managed::OTLP,
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// REQ: FLT-005 (T6.12, ADR-067) — every 5 s, deletes quick rules made through the API whose
/// expiry has passed, and audit-logs each as `rule.expire`. Only a standalone node or the
/// primary does this (replicas receive the deletion with the next version, and stop applying
/// an expired rule on their own anyway). Rules from the config files are left alone: they
/// simply stop applying.
pub(crate) fn spawn_rule_sweep(
    src: Arc<Sources>,
    auth: Arc<wrendns_api::auth::Auth>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let backend = ApiBackend {
            src: Arc::clone(&src),
        };
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
            if src.cluster.as_ref().is_some_and(|c| !c.is_primary()) {
                continue;
            }
            let expired = backend
                .rules()
                .into_iter()
                .filter(|r| r.source == "api" && r.expires_in_seconds == Some(0));
            for r in expired {
                let w = ManagedWrite {
                    session: false,
                    kind: ManagedKind::Rule,
                    name: r.id.clone(),
                    body: None,
                    dry_run: false,
                    expect: None,
                    by: "rule expiry".into(),
                    simulate: None,
                    // The node itself: a quick rule holds no credential.
                    role: Some(wrendns_api::auth::Role::Admin),
                    role_name: None,
                    agent: None,
                    origin: None,
                    node_view: None,
                };
                match backend.write_managed(w).await {
                    Ok(c) if c.applied => {
                        if let Some(comp) = r
                            .created_by
                            .as_deref()
                            .and_then(|s| s.strip_prefix("companion:"))
                        {
                            // REQ: API-912 (T55.2, ADR-1139 point 6) — dedicated audit event when
                            // a companion-owned block entry expires.
                            auth.record(
                                &wrendns_api::auth::Actor::system("rule expiry"),
                                "companion.block.expire",
                                &r.id,
                                &serde_json::json!({
                                    "companion": comp,
                                    "ruleId": r.id,
                                    "domain": r.domain,
                                    "reason": r.note,
                                    "expires": r.expires,
                                    "before": c.before,
                                    "configVersion": c.config_version,
                                }),
                            );
                        } else {
                            auth.record(
                                &wrendns_api::auth::Actor::system("rule expiry"),
                                "rule.expire",
                                &r.id,
                                &serde_json::json!({ "before": c.before, "configVersion": c.config_version }),
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(rule = %r.id, "an expired quick rule wasn't removed: {}", e.detail);
                    }
                }
            }
        }
    });
}

/// REQ: FLT-005 (T6.12, ADR-067) — a rule body as stored: validated shape, the expiry as an
/// absolute time (from `expires` or `forMinutes`), and who made it and when. REQ: FLT-005
/// (T20.1, ADR-162) — a rule that replaces one with the same ID (an edit) keeps who made it and
/// when (`before`); the editor is in the audit entry, which holds the rule before and after.
fn rule_of(
    v: &serde_json::Value,
    id: &str,
    by: &str,
    before: Option<&wrendns_config::RuleConfig>,
) -> Result<wrendns_config::RuleConfig, Problem> {
    use wrendns_config::{RuleAction, RuleConfig, SafeString};
    let input: wrendns_api::model::RuleInput =
        serde_json::from_value(v.clone()).map_err(|e| Problem::invalid(format!("body: {e}")))?;
    let safe = |what: &str, s: &str| {
        SafeString::new(s.trim()).map_err(|e| Problem::invalid(format!("`{what}`: {e}")))
    };
    let action = match input.action.trim() {
        "allow" => RuleAction::Allow,
        "block" => RuleAction::Block,
        other => {
            return Err(Problem::invalid(format!(
                "`action`: `{other}` (use `allow` or `block`)"
            )));
        }
    };
    let now = unix_now_secs();
    let expires = match (input.expires.as_deref(), input.for_minutes) {
        (Some(_), Some(_)) => {
            return Err(Problem::invalid("give `expires` or `forMinutes`, not both"));
        }
        (Some(e), None) => {
            let at = wrendns_config::parse_rfc3339(e).ok_or_else(|| {
                Problem::invalid(format!("`expires`: `{e}` isn't an RFC 3339 time"))
                    .hint("For example 2026-10-05T21:30:00Z, or use forMinutes.")
            })?;
            if at <= now {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    "`expires` is in the past",
                ));
            }
            Some(safe("expires", e)?)
        }
        (None, Some(0)) => return Err(Problem::invalid("`forMinutes` must be at least 1")),
        (None, Some(m)) => {
            let at = u64::try_from(now).unwrap_or(0) + u64::from(m) * 60;
            Some(safe("expires", &format_us(at * 1_000_000))?)
        }
        (None, None) => None,
    };
    // REQ: FLT-005 (T58.3, ADR-1148 point 4) - what the domain matches. A regular expression is
    // kept as written (lower-casing would change `\S`) and refused here with the reason.
    // A rule that is changed and names no kind keeps the kind it has (as every optional field does);
    // a new one is `subdomains`. To turn a regex rule into a name rule, say `"match": "subdomains"`.
    let match_kind = match input.match_kind.as_deref().map(str::trim) {
        None | Some("") => before.map_or(wrendns_config::MatchKind::Subdomains, |b| b.match_kind),
        Some(k) => wrendns_config::MatchKind::parse(k).ok_or_else(|| {
            Problem::invalid(format!(
                "`match`: `{k}` (use `exact`, `subdomains` or `regex`)"
            ))
        })?,
    };
    let domain = if match_kind == wrendns_config::MatchKind::Regex {
        let pattern = input.domain.trim();
        wrendns_config::check_pattern(pattern)
            .map_err(|why| Problem::invalid(format!("`domain`: {why}")))?;
        safe("domain", pattern)?
    } else {
        safe("domain", &norm(&input.domain))?
    };
    Ok(RuleConfig {
        id: safe("id", id)?,
        action,
        domain,
        match_kind,
        devices: input
            .devices
            .iter()
            .map(|d| safe("devices", d))
            .collect::<Result<_, _>>()?,
        groups: input
            .groups
            .iter()
            .map(|g| safe("groups", g))
            .collect::<Result<_, _>>()?,
        expires,
        note: input
            .note
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| safe("note", n))
            .transpose()?,
        created_by: match before.and_then(|b| b.created_by.clone()) {
            Some(kept) => Some(kept),
            None => Some(safe("createdBy", by)?),
        },
        created: match before.and_then(|b| b.created.clone()) {
            Some(kept) => Some(kept),
            None => Some(safe(
                "created",
                &format_us(u64::try_from(now).unwrap_or(0) * 1_000_000),
            )?),
        },
    })
}

/// AGT-002 impact of a quick rule: recent queries for its domain (or names under it) and a
/// sentence saying for whom it changes.
fn rule_impact(src: &Sources, rule: &wrendns_config::RuleConfig, setting: bool) -> (u64, String) {
    use wrendns_config::MatchKind;
    let domain = rule.domain.as_str();
    let under = format!(".{domain}");
    // REQ: FLT-005 (T58.3) - what the rule matches: a regular expression is run over the names.
    let regex = (rule.match_kind == MatchKind::Regex)
        .then(|| wrendns_config::NameSet::build([domain]).ok().flatten())
        .flatten();
    let agg = src.pipeline.telemetry.aggregates();
    let recent_queries: u64 = [HourSel::Current, HourSel::Previous]
        .into_iter()
        .flat_map(|h| agg.top_names(wrendns_telemetry::agg::TopKind::Domains, h, 1000))
        .filter(|t| match rule.match_kind {
            MatchKind::Regex => regex
                .as_ref()
                .is_some_and(|set| set.is_match(wrendns_config::lower_name(&t.key).as_bytes())),
            MatchKind::Exact => t.key == domain,
            MatchKind::Subdomains => t.key == domain || t.key.ends_with(&under),
        })
        .map(|t| t.count)
        .sum();
    let (what, plural) = match rule.match_kind {
        MatchKind::Regex => (format!("names matching `{domain}`"), "are"),
        MatchKind::Exact => (format!("`{domain}` (that name only)"), "is"),
        MatchKind::Subdomains => (format!("`{domain}` and its subdomains"), "are"),
    };
    drop(agg);
    let whom = if !rule.devices.is_empty() {
        format!(
            "for {}",
            rule.devices
                .iter()
                .map(wrendns_config::SafeString::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else if !rule.groups.is_empty() {
        format!(
            "for the group(s) {}",
            rule.groups
                .iter()
                .map(wrendns_config::SafeString::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        "for everyone".to_owned()
    };
    let action = if rule.action == wrendns_config::RuleAction::Allow {
        "allowed"
    } else {
        "blocked"
    };
    let until = rule
        .expires
        .as_deref()
        .map_or(String::new(), |e| format!(" until {e}"));
    let impact = if setting {
        format!(
            "{what} {plural} {action} {whom}{until}, before any list; {recent_queries} queries for them in the last two hours (at least)."
        )
    } else {
        format!(
            "{} back to the lists {whom}; {recent_queries} queries for it in the last two hours (at least).",
            match rule.match_kind {
                MatchKind::Regex => format!("names matching `{domain}` go"),
                MatchKind::Exact => format!("`{domain}` (that name only) goes"),
                MatchKind::Subdomains => format!("`{domain}` goes"),
            }
        )
    };
    (recent_queries, impact)
}

/// A local name or domain as stored: lowercase, no trailing dot.
/// REQ: API-016 (T23.7, T23.8, ADR-903 §9) — one router as the API shows it: its settings (the
/// address without its password, secrets by name), whether the files set it, and each credential's
/// source and whether this node can read it.
fn router_entry(
    src: &Sources,
    r: &wrendns_config::RouterConfig,
    file: &wrendns_config::Config,
    status: Option<&wrendns_api::model::RouterStatus>,
) -> wrendns_api::model::RouterEntry {
    use wrendns_api::model::{RouterCredential, RouterStatus};
    let from_file = file.router.iter().find(|f| f.name == r.name);
    let mut definition = serde_json::to_value(r).unwrap_or_default();
    definition["url"] =
        serde_json::Value::String(wrendns_config::credentials::url_shown(r.url.as_str()));
    let set_by_file = from_file
        .and_then(|f| serde_json::to_value(f).ok())
        .map(|v| {
            v.as_object()
                .map(|o| {
                    o.iter()
                        .filter(|(k, v)| {
                            !v.is_null()
                                && (k.ends_with("_file")
                                    || k.ends_with("_ref")
                                    || k.starts_with("tls_ca"))
                        })
                        .map(|(k, _)| k.clone())
                        .collect()
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let fields = [
        ("api_key", r.api_key_file.as_ref(), r.api_key_ref.as_ref()),
        (
            "api_secret",
            r.api_secret_file.as_ref(),
            r.api_secret_ref.as_ref(),
        ),
        (
            "password",
            r.password_file.as_ref(),
            r.password_ref.as_ref(),
        ),
    ];
    let mut credentials = Vec::new();
    for (field, file_path, reference) in fields {
        if file_path.is_none() && reference.is_none() {
            continue;
        }
        // REQ: API-016 (review of T23.7) — a stored secret is judged from its row, never decrypted
        // for this list (it runs on every poll, and the store's lock is shared with the reads); a
        // file is read as before.
        let (readable, issue) = match (file_path, reference) {
            (None, Some(name)) => match src.secrets.readable(name.as_str()) {
                Ok(()) => (Some(true), None),
                Err(why) => (
                    Some(false),
                    Some(crate::secrets::credential::not_configured(
                        name.as_str(),
                        &why.to_string(),
                    )),
                ),
            },
            _ => match crate::secrets::Credential::of(file_path, reference)
                .resolve(Some(&src.secrets))
            {
                Ok(Some(_)) => (Some(true), None),
                Ok(None) => (None, None),
                Err(e) => (Some(false), Some(e)),
            },
        };
        credentials.push(RouterCredential {
            field: field.to_owned(),
            source: if file_path.is_some() {
                "file"
            } else {
                "stored"
            }
            .to_owned(),
            secret: reference.map(|r| r.as_str().to_owned()),
            readable,
            issue,
        });
    }
    let kind = match r.kind {
        wrendns_config::RouterKind::Unifi => "unifi",
        wrendns_config::RouterKind::Opnsense => "opnsense",
        wrendns_config::RouterKind::HomeAssistant => "home_assistant",
    };
    let status = status.cloned().unwrap_or(RouterStatus {
        polled_by: "this node".to_owned(),
        state: "waiting".to_owned(),
        last_poll: None,
        error: None,
        devices: 0,
        networks: 0,
        interval_secs: r.interval_secs,
        read_by: None,
    });
    wrendns_api::model::RouterEntry {
        name: r.name.to_string(),
        kind: kind.to_owned(),
        url: wrendns_config::credentials::url_shown(r.url.as_str()),
        source: if from_file.is_some() { "file" } else { "api" }.to_owned(),
        definition,
        set_by_file,
        credentials,
        status,
    }
}

fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A validated change to a local name or forwarded domain.
pub(crate) struct ManagedPlan {
    pub(crate) name: String,
    pub(crate) before: Option<serde_json::Value>,
    pub(crate) after: Option<serde_json::Value>,
    /// What to store (`None` deletes).
    pub(crate) body: Option<String>,
    pub(crate) recent_queries: u64,
    pub(crate) impact: String,
    pub(crate) warnings: Vec<String>,
    /// REQ: API-002 (T9.22) — entries the change also needs, stored first: removing an
    /// upstream takes it out of the upstream groups that use it. (kind, name, body).
    pub(crate) also: AlsoStored,
    /// REQ: OBS-024 — the merged configuration with the change (for `simulate`).
    pub(crate) candidate: wrendns_config::Config,
    /// REQ: API-014 (T23.2) — an admin changes where a credential goes: the
    /// `credential.redirect` audit detail.
    pub(crate) redirect: Option<serde_json::Value>,
    /// REQ: OBS-007, API-905 (T40.13) - the node a per-node change was judged and stored for (the
    /// dnstap settings): the answer and both audit records name it.
    pub(crate) node: Option<String>,
    /// REQ: API-016, API-014 (ADR-1129) - the plan's own decision: the delete removes only the
    /// stored copy that a sink of the same name in the files hides (no Git advice for it).
    pub(crate) hidden_by_file: bool,
}

/// Parses a records body into stored form.
fn record_values(
    v: &serde_json::Value,
    name: &str,
) -> Result<Vec<crate::managed::RecordValue>, Problem> {
    let input: wrendns_api::model::RecordsInput =
        serde_json::from_value(v.clone()).map_err(|e| Problem::invalid(format!("body: {e}")))?;
    if input.records.is_empty() {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{name}`: give at least one record (or DELETE the name)"),
        ));
    }
    Ok(input
        .records
        .into_iter()
        .map(|r| crate::managed::RecordValue {
            rtype: r.rtype.trim().to_ascii_uppercase(),
            value: r.value.trim().to_owned(),
            ttl: r.ttl,
            node_only: r.node_only,
        })
        .collect())
}

/// A forward as a change shows it, and as it is stored without the domain: the servers, the
/// stub flag (REQ: DNS-022), the groups and query types it is limited to, the trust anchor and
/// the node-only flag (REQ: DNS-010, CLU-006, T27.7).
fn forward_json(name: &str, f: &crate::managed::Forward) -> serde_json::Value {
    serde_json::json!({
        "domain": name,
        "servers": f.servers,
        "stub": f.stub,
        "allow_local_servers": f.allow_local_servers,
        "allow_private_servers": f.allow_private_servers,
        "match_group": f.match_group,
        "match_qtype": f.match_qtype,
        "dnssec_nta": f.dnssec_nta,
        "node_only": f.node_only,
    })
}

/// REQ: DNS-010 (T27.7) — an API zone's body as it is stored: a `[[zone]]` without a file (the
/// zone file is set in the configuration file, T27.17). The apex is the entry's name.
fn zone_of(v: &serde_json::Value, name: &str) -> Result<wrendns_config::ZoneConfig, Problem> {
    use wrendns_config::{LocalRecord, SafeString, ZoneConfig};
    let input: wrendns_api::model::ZoneInput =
        serde_json::from_value(v.clone()).map_err(|e| Problem::invalid(format!("body: {e}")))?;
    let bad = |what: &str, text: &str, why: String| {
        Problem::new(
            Code::InvalidConfig,
            format!("`{name}`: {what} `{text}`: {why}"),
        )
    };
    let apex = SafeString::new(name).map_err(|e| bad("name", name, e))?;
    let mut groups = Vec::new();
    for g in &input.groups {
        groups.push(SafeString::new(g.trim()).map_err(|e| bad("group", g, e))?);
    }
    let mut record = Vec::new();
    for r in &input.records {
        record.push(LocalRecord {
            name: SafeString::new(r.name.trim()).map_err(|e| bad("record name", &r.name, e))?,
            rtype: SafeString::new(r.rtype.trim().to_ascii_uppercase())
                .map_err(|e| bad("record type", &r.rtype, e))?,
            value: SafeString::new(r.value.trim()).map_err(|e| bad("record value", &r.value, e))?,
            ttl: r.ttl,
            node_only: false,
        });
    }
    Ok(ZoneConfig {
        name: apex,
        file: None,
        record,
        groups,
        // REQ: DNS-018 — the same default as a `[[zone]]` without `negative_ttl`.
        negative_ttl: input.negative_ttl_seconds.unwrap_or(300),
    })
}

/// REQ: DSC-908 (T36.10a) - 409 `upgrade_required`, naming the member, while the configuration
/// `after` starts using locations and a cluster member's build does not know them.
fn locations_gate(src: &Sources, after: &wrendns_config::Config) -> Result<(), Problem> {
    let before = src.config.load();
    crate::upgrade_gate::enforce_locations(src.cluster.as_deref(), &before, after).map_err(|why| {
        Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then repeat the write. DNS is unaffected.")
    })
}

/// REQ: DSC-913 (T36.10a) - an API location's body as it is stored: a `[[location]]` with the
/// path's slug. Fields left out take their defaults (`visibility` shared, `flat_names` on).
fn location_of(
    v: &serde_json::Value,
    slug: &str,
) -> Result<wrendns_config::LocationConfig, Problem> {
    use wrendns_config::{LocationConfig, LocationVisibility, SafeString};
    let input: wrendns_api::model::LocationInput =
        serde_json::from_value(v.clone()).map_err(|e| Problem::invalid(format!("body: {e}")))?;
    let bad = |what: &str, text: &str, why: String| {
        Problem::new(
            Code::InvalidConfig,
            format!("location `{slug}`: {what} `{text}`: {why}"),
        )
    };
    let safe =
        |what: &str, text: &str| SafeString::new(text.trim()).map_err(|e| bad(what, text, e));
    let visibility = match input.visibility.as_deref().map(str::trim) {
        None | Some("" | "shared") => LocationVisibility::Shared,
        Some("private") => LocationVisibility::Private,
        Some(other) => {
            return Err(bad(
                "visibility",
                other,
                "use `shared` or `private`".to_owned(),
            ));
        }
    };
    let mut networks = Vec::new();
    for n in &input.networks {
        networks.push(safe("network", n)?);
    }
    let mut nodes = Vec::new();
    for n in &input.nodes {
        nodes.push(safe("node", n)?);
    }
    Ok(LocationConfig {
        slug: safe("slug", slug)?,
        label: input
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe("label", s))
            .transpose()?,
        networks,
        nodes,
        domain: input
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| safe("domain", s))
            .transpose()?,
        visibility,
        flat_names: input.flat_names.unwrap_or(true),
    })
}

/// A zone as a change shows it, and as it is stored (a `[[zone]]` JSON without a file).
fn zone_json(z: &wrendns_config::ZoneConfig) -> serde_json::Value {
    serde_json::to_value(z).unwrap_or(serde_json::Value::Null)
}

/// A forward's member as `list_forwards` reads it: its servers, and for a stub zone its two
/// allowances (local, private).
type StubMember = (Vec<String>, Option<(bool, bool)>);

/// Parses a forward body into stored form.
fn forward_of(
    v: &serde_json::Value,
    name: &str,
    before: Option<&crate::managed::Forward>,
) -> Result<crate::managed::Forward, Problem> {
    let input: wrendns_api::model::ForwardInput =
        serde_json::from_value(v.clone()).map_err(|e| Problem::invalid(format!("body: {e}")))?;
    // REQ: DNS-010 (T27.7) — the groups and query types a route is limited to (trimmed; a
    // query type in upper case).
    let match_group: Vec<String> = input
        .match_group
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let match_qtype: Vec<String> = input
        .match_qtype
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    let servers: Vec<String> = input
        .servers
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if servers.is_empty() {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{name}`: give at least one server"),
        ));
    }
    // REQ: DNS-022 — a stub zone's servers are asked directly, by address.
    if input.stub
        && let Some(bad) = servers
            .iter()
            .find(|s| crate::managed::stub_addr(s).is_none())
    {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{name}`: `{bad}` isn't an IP address"),
        )
        .hint("A stub zone's servers are the zone's own, by IP address (port 53), e.g. [\"10.0.0.53\"]."));
    }
    // REQ: DNS-902 — a stub zone's allowances: what the request says, else what is stored
    // (a re-save that does not mention them keeps them), else off. Not for a plain forward.
    let allow_local_servers = input
        .allow_local_servers
        .unwrap_or_else(|| before.is_some_and(|b| b.stub && input.stub && b.allow_local_servers));
    let allow_private_servers = input
        .allow_private_servers
        .unwrap_or_else(|| before.is_some_and(|b| b.stub && input.stub && b.allow_private_servers));
    // REQ: DNS-902 — an allowance needs a server it is for: a loopback or link-local one for
    // the local allowance, a private one for the private allowance. A request that asks for one
    // with none listed is refused (as for a plain forward); an allowance only kept from the
    // stored entry, after a re-save changed the servers, is dropped, so none stays stored
    // with no control showing it.
    let listed = |f: fn(std::net::IpAddr) -> bool| {
        servers
            .iter()
            .filter_map(|s| crate::managed::stub_addr(s))
            .any(f)
    };
    let (has_local, has_private) = (
        listed(wrendns_upstream::is_local_address),
        listed(wrendns_upstream::is_private_address),
    );
    if input.stub && input.allow_local_servers == Some(true) && !has_local {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!(
                "`{name}`: `allowLocalServers` needs a server at a loopback or link-local address"
            ),
        )
        .hint("Leave it off, or list the server on this machine (127.0.0.1, say)."));
    }
    if input.stub && input.allow_private_servers == Some(true) && !has_private {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{name}`: `allowPrivateServers` needs a server at a private-network address"),
        )
        .hint("Leave it off, or list a server on your private network (10.0.0.53, say)."));
    }
    let allow_local_servers = allow_local_servers && (!input.stub || has_local);
    let allow_private_servers = allow_private_servers && (!input.stub || has_private);
    if !input.stub && (allow_local_servers || allow_private_servers) {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!(
                "`{name}`: `allowLocalServers` and `allowPrivateServers` are for a stub zone only"
            ),
        )
        .hint("Set `stub` to true, or leave both off."));
    }
    Ok(crate::managed::Forward {
        servers,
        stub: input.stub,
        allow_local_servers,
        allow_private_servers,
        match_group,
        match_qtype,
        dnssec_nta: input.dnssec_nta,
        node_only: input.node_only,
    })
}

/// AGT-002 impact of a local-name or forward change: recent queries for the name (or names
/// under the domain), and a sentence.
#[allow(clippy::too_many_lines)] // one sentence per kind of entry
pub(crate) fn managed_impact(
    src: &Sources,
    kind: ManagedKind,
    name: &str,
    setting: bool,
) -> (u64, String) {
    let agg = src.pipeline.telemetry.aggregates();
    let under = format!(".{name}");
    let recent_queries: u64 = [HourSel::Current, HourSel::Previous]
        .into_iter()
        .flat_map(|h| agg.top_names(wrendns_telemetry::agg::TopKind::Domains, h, 1000))
        .filter(|t| match kind {
            ManagedKind::Record => t.key == name,
            ManagedKind::Forward | ManagedKind::Zone | ManagedKind::Rule => {
                t.key == name || t.key.ends_with(&under)
            }
            _ => false,
        })
        .map(|t| t.count)
        .sum();
    drop(agg);
    let impact = match (kind, setting) {
        (ManagedKind::Record, true) => format!(
            "WrenDNS answers `{name}` itself from now on; {recent_queries} queries for it in the last two hours (at least) went elsewhere."
        ),
        (ManagedKind::Record, false) => format!(
            "`{name}` goes back to the upstreams; {recent_queries} queries for it in the last two hours (at least)."
        ),
        (ManagedKind::Forward, true) => format!(
            "Names under `{name}` go to the servers given; {recent_queries} queries for them in the last two hours (at least)."
        ),
        (ManagedKind::Forward, false) => format!(
            "Names under `{name}` go back to the default upstreams; {recent_queries} queries for them in the last two hours (at least)."
        ),
        (ManagedKind::Zone, true) => format!(
            "Names under `{name}` are answered from the zone from the next query, on every node: a name it doesn't have gets no such name. {recent_queries} queries for them in the last two hours (at least)."
        ),
        (ManagedKind::Zone, false) => format!(
            "Names under `{name}` go back to the upstreams (or the zone file, if the files define one); {recent_queries} queries for them in the last two hours (at least)."
        ),
        // REQ: DSC-909, DSC-911 (T36.10a) - names are rebuilt from the router reads within 10 seconds.
        (ManagedKind::Location, true) => {
            "Applies on every node within 10 seconds, with no restart: the devices on its networks answer as <device>.<slug>.<domain> (the old flat name keeps answering while flat names are on), and the node answers no such name locally for any other name under <slug>.<domain>.".into()
        }
        (ManagedKind::Location, false) => {
            "Within 10 seconds on every node its devices go back to the names they had without it; the names under it stop being answered here.".into()
        }
        // The plans of the kinds added by T27.2 and T27.11 (ADR-1006) write their own impact.
        (ManagedKind::Rule | ManagedKind::Cache | ManagedKind::Support | ManagedKind::Updates | ManagedKind::Dnssec | ManagedKind::Filter | ManagedKind::Drill | ManagedKind::DynamicDns | ManagedKind::PublicName | ManagedKind::Certificate, _) => String::new(), // rule_impact says it better
        (ManagedKind::Sink, _) => {
            "Started, changed or stopped on every node within seconds, without a restart: a removed sink sends what it holds and ends, and the batches it kept on disk go.".into()
        }
        (ManagedKind::Otlp, _) => {
            "Applied on every node at its next export, without a restart; the headers are read for every export.".into()
        }
        (ManagedKind::OidcProvider, _) => {
            "Applied on every node within seconds, without a restart: its sign-in button appears or goes (a node without public_url shows it as inactive), and the sessions of a removed provider end.".into()
        }
        // REQ: CLD-904, CLD-919 (T36.10b) - a provider is written to only through the write engine.
        (ManagedKind::DnsProvider, _) => {
            "Stored and shared by the cluster with no restart. No DNS answer changes: a provider is called only to write a record at the DNS host when an admin or a certificate or dynamic-DNS task asks, always through the write engine (dry run, ownership ledger, rate limits), and never on the query path.".into()
        }
        // REQ: OPS-008 (T51.3) - pools and reservations are stored; this build serves no address.
        (ManagedKind::DhcpPool | ManagedKind::DhcpReservation, _) => {
            "Stored and shared by the cluster with no restart. This build serves no DHCP address: nothing on the DNS path changes.".into()
        }
        (ManagedKind::Router, _) => {
            "Polled by this node at its interval (by the primary, for a stored credential); the names it reports reach DNS after the next poll.".into()
        }
        (ManagedKind::Upstream | ManagedKind::UpstreamGroup, _) => {
            "Applies on the next query; answers already cached stay until they expire.".into()
        }
        (ManagedKind::List, true) => {
            "The list is downloaded and compiled in the background; blocking changes when that's done.".into()
        }
        (ManagedKind::List, false) => "Its blocks stop when the lists are compiled again (seconds).".into(),
        (ManagedKind::Group, _) => "Applies to the group's devices on their next query.".into(),
        (ManagedKind::GroupSources, _) => {
            "Applies to the devices on their next query: the group and its devices change in one step.".into()
        }
        (ManagedKind::Schedule, _) => {
            "Applies within 15 seconds to the groups that use it.".into()
        }
        // REQ: OBS-038 — decided when a finding is created, so nothing already recorded changes.
        (ManagedKind::AnomalyMute, true) => {
            "Applies to findings created from now on, on every node: they are still recorded and listed (with Show muted), but not counted in the badge, the alerts or /metrics (wrendns_anomalies_muted_total counts them). Findings already recorded stay as they are.".into()
        }
        (ManagedKind::AnomalyMute, false) => {
            "Findings created from now on count again; ones already muted stay muted.".into()
        }
        (ManagedKind::AlertDestination | ManagedKind::AlertRule, _) => {
            "Applies at the next alert check; firing alerts of a changed rule start over.".into()
        }
        (ManagedKind::RateLimit, true) => {
            "Applies on the next query, with no restart; every client's count starts over.".into()
        }
        (ManagedKind::RateLimit, false) => {
            "The config file's rate limit (or the default) applies again from the next query; every client's count starts over.".into()
        }
        (ManagedKind::Exclusions, true) => {
            "From the next query on, on every node: matching queries are still answered and counted in /metrics, but left out of the query log, live view, dashboard, anomalies, and exports. Queries already logged stay.".into()
        }
        (ManagedKind::Exclusions, false) => {
            "The config file's exclusions (or none) apply again from the next query.".into()
        }
        (ManagedKind::Simulate, true) => {
            "Applies to the next simulation, on every node. DNS answers don't change.".into()
        }
        (ManagedKind::Simulate, false) => {
            "The config file's simulation settings (or the defaults) apply again to the next simulation.".into()
        }
        (ManagedKind::Map, true) => {
            "Applies on every node within a few seconds, with no restart: the map's sampling rate and the thresholds that colour it change. DNS answers don't change.".into()
        }
        (ManagedKind::Map, false) => {
            "The config file's map settings (or the defaults) apply again on every node within a few seconds.".into()
        }
        (ManagedKind::Rollout, true) => {
            "Applies to the next change, on every node; this change itself is published at once, not staged.".into()
        }
        (ManagedKind::Rollout, false) => {
            "The config file's rollout settings (or none: every change reaches every node at once) apply again.".into()
        }
        (
            ManagedKind::Special
            | ManagedKind::Local
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Slo
            | ManagedKind::Probe
            | ManagedKind::Access
            | ManagedKind::UpstreamCheck
            | ManagedKind::Edns
            | ManagedKind::Assistant
            | ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap,
            put,
        ) => crate::settings_kinds::impact(kind, put),
        (ManagedKind::KubernetesMap, true) => {
            "The workloads it matches use the group from their next query, and on the other nodes within a few seconds (a pod or namespace label still wins).".into()
        }
        (ManagedKind::KubernetesMap, false) => {
            "The workloads it matched take the next rule, the default group, or their network's group from their next query, and on the other nodes within a few seconds.".into()
        }
    };
    (recent_queries, impact)
}

/// Checks a local-name, forward, or quick-rule write (ADR-042): files win, and the files plus
/// every API entry with this change must validate, record values included.
#[allow(clippy::too_many_lines)] // one branch per kind of entry
fn plan_managed(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    refuse_unadopted(src, state)?;
    if matches!(
        w.kind,
        ManagedKind::RateLimit
            | ManagedKind::Exclusions
            | ManagedKind::Simulate
            | ManagedKind::Map
            | ManagedKind::Rollout
    ) {
        return plan_singleton(src, state, w);
    }
    // REQ: FLT-902 (T24.29) - who a group applies to: the group and its devices, one change.
    if w.kind == ManagedKind::GroupSources {
        return crate::group_sources::plan(src, state, w);
    }
    // REQ: OBS-007, API-905 (T40.13) - the dnstap settings are one node's own: judged on that node.
    if w.kind == ManagedKind::TelemetryDnstap {
        return crate::dnstap_plan::plan(src, state, w);
    }
    if crate::settings_kinds::is_settings(w.kind) {
        return plan_settings(src, state, w);
    }
    // REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — the per-node sections.
    if crate::settings_kinds::is_node_kind(w.kind) {
        return crate::node_settings::plan(src, state, w);
    }
    // REQ: CLD-904 (T36.10b) - DNS providers: admin-only, shared, files win, secrets by reference.
    if w.kind == ManagedKind::DnsProvider {
        return crate::dns_provider_settings::plan(src, state, w);
    }
    // REQ: DSC-915 (T36.10e) - dynamic DNS: admin-only, shared, files win.
    if w.kind == ManagedKind::DynamicDns {
        return crate::dynamic_dns::settings::plan(src, state, w);
    }
    // REQ: CLD-903 (T36.10d) - a certificate: the same.
    if w.kind == ManagedKind::Certificate {
        return crate::acme::settings::plan(src, state, w);
    }
    // REQ: DSC-917 (T36.10f) - a published name: the same.
    if w.kind == ManagedKind::PublicName {
        return crate::dynamic_dns::settings::plan_name(src, state, w);
    }
    // REQ: OPS-008, DSC-919 (T51.3) - DHCP pools and reservations: admin-only, shared, files win.
    if w.kind == ManagedKind::DhcpPool {
        return dhcp_settings::plan_pool(src, state, w);
    }
    if w.kind == ManagedKind::DhcpReservation {
        return dhcp_settings::plan_reservation(src, state, w);
    }
    // REQ: API-016 (T23.7, ADR-921) — routers have their own plan (admin-only, file-read-only).
    if w.kind == ManagedKind::Router {
        return crate::router_settings::plan(src, state, w);
    }
    // REQ: API-016 (T23.10, ADR-967) — OIDC providers: admin-only, node-managed, files win.
    if w.kind == ManagedKind::OidcProvider {
        return crate::oidc_settings::plan(src, state, w);
    }
    // REQ: API-016 (T23.11, ADR-984) - event sinks and the OTLP export: admin-only, node-managed.
    if matches!(w.kind, ManagedKind::Sink | ManagedKind::Otlp) {
        return crate::sink_settings::plan(src, state, w);
    }
    if matches!(
        w.kind,
        ManagedKind::Upstream
            | ManagedKind::UpstreamGroup
            | ManagedKind::List
            | ManagedKind::Group
            | ManagedKind::AlertDestination
            | ManagedKind::AlertRule
            | ManagedKind::Schedule
            | ManagedKind::AnomalyMute
            | ManagedKind::KubernetesMap
    ) {
        return plan_override(src, state, w);
    }
    let name = norm(&w.name);
    if name.is_empty() {
        return Err(Problem::invalid("the name is empty"));
    }
    let file = plan_files(src);
    // REQ: API-906 (T31.20, §7.3) — a local DNS name owned by a managed `[[companion]]` cannot be
    // edited or deleted through `/api/v1/records/{name}` (`409 managed_by_companion`).
    if w.kind == ManagedKind::Record {
        let running = src.config.load();
        if let Some(comp) = running.companion.iter().find(|c| {
            c.record == wrendns_config::CompanionRecord::Managed
                && !c.address.is_empty()
                && c.upstream_host()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&name))
        }) {
            return Err(Problem::new(
                Code::ManagedByCompanion,
                format!("`{name}` is managed by companion `{}`", comp.label),
            )
            .hint("Edit or remove this companion in Settings → Companions."));
        }
        // REQ: API-917 (ADR-1237) - a name that a companion sets itself is reserved, answered or not. Taking a
        // record away that was there under a changed domain is no claim to the name.
        if w.body.is_some()
            && let Some(g) = wrendns_config::name_grant::holder(&running, &name)
        {
            return Err(Problem::new(
                Code::ManagedByCompanion,
                format!(
                    "`{name}` is a name that the companion `{}` sets itself",
                    g.id
                ),
            )
            .hint("Remove the companion's names in Settings → Companions first."));
        }
    }
    let in_files = match w.kind {
        ManagedKind::Record => file
            .record
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case(&name)),
        ManagedKind::Forward => file
            .route
            .iter()
            .any(|r| r.match_suffix.iter().any(|s| s.eq_ignore_ascii_case(&name))),
        ManagedKind::Zone => file
            .zone
            .iter()
            .any(|z| z.name.as_str().eq_ignore_ascii_case(&name)),
        ManagedKind::Rule => file.rule.iter().any(|r| r.id.eq_ignore_ascii_case(&name)),
        ManagedKind::Location => file.location.iter().any(|l| l.slug.as_str() == name),
        _ => false,
    };
    if in_files {
        return Err(Problem::new(
            Code::Conflict,
            format!("`{name}` is defined in the config files"),
        )
        // REQ: CLU-015 (T24.37) — on a promoted primary the base is the cluster version, whose
        // files are another node's.
        .hint(if Arc::ptr_eq(&file, &src.file_config.load_full()) {
            "Change it in the config file."
        } else {
            "It comes from the cluster's configuration (the config file of the node that was primary): change it there, or on the node whose file defines it."
        }));
    }
    let mut entries = crate::managed::entries(state);
    let (before, after) = match w.kind {
        ManagedKind::Record => {
            let before = entries
                .records
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, r)| r.clone());
            entries.records.retain(|(n, _)| *n != name);
            let after = match &w.body {
                None => None,
                Some(v) => {
                    let recs = record_values(v, &name)?;
                    entries.records.push((name.clone(), recs.clone()));
                    Some(recs)
                }
            };
            (
                before.map(|b| serde_json::json!({ "name": name, "records": b })),
                after.map(|a| serde_json::json!({ "name": name, "records": a })),
            )
        }
        ManagedKind::Forward => {
            let before = entries
                .forwards
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, f)| f.clone());
            entries.forwards.retain(|(n, _)| *n != name);
            let after = match &w.body {
                None => None,
                Some(v) => {
                    let f = forward_of(v, &name, before.as_ref())?;
                    // REQ: API-014 (T23.2) — the servers become upstreams: one that runs a
                    // program is an admin's, as with `PUT /upstreams`.
                    crate::credential_rules::check_forward_servers(
                        &name,
                        &f.servers,
                        w.role,
                        w.agent.as_deref(),
                    )?;
                    entries.forwards.push((name.clone(), f.clone()));
                    Some(f)
                }
            };
            (
                before.map(|b| forward_json(&name, &b)),
                after.map(|a| forward_json(&name, &a)),
            )
        }
        // REQ: DNS-010 (T27.7) — a zone made through the API: the whole zone is replaced.
        ManagedKind::Zone => {
            let before = entries
                .zones
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, z)| z.clone());
            entries.zones.retain(|(n, _)| *n != name);
            let after = match &w.body {
                None => None,
                Some(v) => {
                    let z = zone_of(v, &name)?;
                    entries.zones.push((name.clone(), z.clone()));
                    Some(z)
                }
            };
            (before.map(|b| zone_json(&b)), after.map(|a| zone_json(&a)))
        }
        // REQ: DSC-913 (T36.10a) - a location made through the API: the whole location is replaced.
        ManagedKind::Location => {
            let before = entries
                .locations
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, l)| l.clone());
            entries.locations.retain(|(n, _)| *n != name);
            let after = match &w.body {
                None => None,
                Some(v) => {
                    let l = location_of(v, &name)?;
                    entries.locations.push((name.clone(), l.clone()));
                    Some(l)
                }
            };
            (
                before.map(|b| serde_json::to_value(b).unwrap_or_default()),
                after.map(|a| serde_json::to_value(a).unwrap_or_default()),
            )
        }
        ManagedKind::Rule => {
            let before = entries
                .rules
                .iter()
                .find(|r| r.id.as_str() == name)
                .cloned();
            // REQ: API-912 (T55.2, ADR-1139 point 4) — defence in depth: only full admins (or the
            // node's own expiry sweeper) may touch `c-*` or `companion:*` rules via `/api/v1/rules`.
            let is_full_admin = w.role == Some(wrendns_api::auth::Role::Admin)
                && custom_role_name(w.role_name.as_deref()).is_none()
                && w.agent.is_none();
            crate::companion_blocks::check_managed_rule_write(
                &name,
                before.as_ref().and_then(|b| b.created_by.as_deref()),
                is_full_admin,
            )?;
            entries.rules.retain(|r| r.id.as_str() != name);
            let after = match &w.body {
                None => None,
                Some(v) => {
                    let r = rule_of(v, &name, &w.by, before.as_ref())?;
                    entries.rules.push(r.clone());
                    Some(r)
                }
            };
            (
                before.map(|b| serde_json::to_value(b).unwrap_or_default()),
                after.map(|a| serde_json::to_value(a).unwrap_or_default()),
            )
        }
        _ => return Err(Problem::internal("handled by plan_override")),
    };
    if w.body.is_none() && before.is_none() {
        return Err(served_not_stored(
            src,
            w.kind,
            &name,
            Problem::not_found(format!("`{name}` wasn't created through the API")),
        ));
    }
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    // REQ: DSC-908 (T36.10a, ADR-1096 point 5) - the first location waits for every member's build
    // to know the table (dry runs too, so the answer is the same).
    if w.kind == ManagedKind::Location {
        locations_gate(src, &merged)?;
    }
    // REQ: FLT-005, CLU-010 (T58.3, ADR-1148 point 4) - a rule that matches `exact` or by `regex`
    // waits for every member's build to read the key (409 `upgrade_required`, naming the member;
    // dry runs too). A removal, and a rule that keeps the default, are never held.
    if w.kind == ManagedKind::Rule
        && after.as_ref().is_some_and(|a| a.get("match").is_some())
        && let Err(why) = crate::upgrade_gate::enforce(
            src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::MatchKinds,
        )
    {
        return Err(Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then save the rule again. DNS is unaffected."));
    }
    let warnings = wrendns_config::validate_config(&merged).unwrap_or_default();
    let body = match (w.kind, &after) {
        (_, None) => None,
        (ManagedKind::Record, Some(a)) => Some(a["records"].to_string()),
        // The stored entry is the forward's JSON without the domain (which is its row name).
        (ManagedKind::Forward, Some(a)) => {
            let mut b = a.clone();
            if let Some(o) = b.as_object_mut() {
                o.remove("domain");
            }
            Some(b.to_string())
        }
        (_, Some(a)) => Some(a.to_string()),
    };
    let (recent_queries, impact) = if w.kind == ManagedKind::Rule {
        let rule = after
            .as_ref()
            .or(before.as_ref())
            .and_then(|v| serde_json::from_value::<wrendns_config::RuleConfig>(v.clone()).ok());
        rule.map_or((0, String::new()), |r| rule_impact(src, &r, body.is_some()))
    } else {
        managed_impact(src, w.kind, &name, body.is_some())
    };
    Ok(ManagedPlan {
        name,
        before,
        after,
        body,
        recent_queries,
        impact,
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// What a write to a one-of section does: the section before and after, what to store (`None`
/// deletes), and the merged configuration.
#[derive(Debug)]
struct SingletonChange {
    before: serde_json::Value,
    after: serde_json::Value,
    body: Option<String>,
    merged: wrendns_config::Config,
}

/// The section a one-of kind replaces, as JSON.
fn singleton_section(kind: ManagedKind, cfg: &wrendns_config::Config) -> serde_json::Value {
    match kind {
        ManagedKind::Exclusions => serde_json::to_value(&cfg.exclusions),
        ManagedKind::Simulate => serde_json::to_value(&cfg.simulate),
        ManagedKind::Map => serde_json::to_value(&cfg.map),
        ManagedKind::Rollout => serde_json::to_value(&cfg.cluster.rollout),
        _ => serde_json::to_value(&cfg.ratelimit),
    }
    .unwrap_or_default()
}

/// What a one-of kind is called in messages.
fn singleton_noun(kind: ManagedKind) -> &'static str {
    match kind {
        ManagedKind::Exclusions => "exclusions",
        ManagedKind::Simulate => "simulation settings",
        ManagedKind::Map => "live map settings",
        ManagedKind::Rollout => "rollout settings",
        _ => "rate limit",
    }
}

/// Parses and stores `v` as the kind's section; returns it as stored.
fn singleton_store(
    kind: ManagedKind,
    entries: &mut crate::managed::Entries,
    v: &serde_json::Value,
) -> Result<String, Problem> {
    let bad = |e: serde_json::Error| Problem::new(Code::InvalidConfig, format!("{e}"));
    Ok(if kind == ManagedKind::Exclusions {
        let x: wrendns_config::ExclusionsConfig = serde_json::from_value(v.clone()).map_err(bad)?;
        let text = serde_json::to_string(&x).unwrap_or_default();
        entries.exclusions = Some(x);
        text
    } else if kind == ManagedKind::Simulate {
        let x: wrendns_config::SimulateConfig = serde_json::from_value(v.clone()).map_err(bad)?;
        let text = serde_json::to_string(&x).unwrap_or_default();
        entries.simulate = Some(x);
        text
    } else if kind == ManagedKind::Map {
        let x: wrendns_config::MapConfig = serde_json::from_value(v.clone()).map_err(bad)?;
        let text = serde_json::to_string(&x).unwrap_or_default();
        entries.map = Some(x);
        text
    } else if kind == ManagedKind::Rollout {
        let x: wrendns_config::RolloutConfig = serde_json::from_value(v.clone()).map_err(bad)?;
        let text = serde_json::to_string(&x).unwrap_or_default();
        entries.rollout = Some(x);
        text
    } else {
        let r: wrendns_config::RateLimitConfig = serde_json::from_value(v.clone()).map_err(bad)?;
        let text = serde_json::to_string(&r).unwrap_or_default();
        entries.ratelimit = Some(r);
        text
    })
}

/// REQ: DNS-014 (review 01 q1), OBS-022 (T12.1) — a change to a one-of section (the rate limit,
/// the exclusions): `PUT` (`body` set) stores a whole section (fields left out take the
/// defaults), `DELETE` removes it so the files' applies again. The merged configuration must
/// validate.
fn singleton_change(
    kind: ManagedKind,
    file: &wrendns_config::Config,
    entries: &mut crate::managed::Entries,
    body: Option<&serde_json::Value>,
) -> Result<SingletonChange, Problem> {
    let before_cfg = crate::managed::merge(file, entries).unwrap_or_else(|_| file.clone());
    let before = singleton_section(kind, &before_cfg);
    let stored = if let Some(v) = body {
        Some(singleton_store(kind, entries, v)?)
    } else {
        let had = match kind {
            ManagedKind::Exclusions => entries.exclusions.take().is_some(),
            ManagedKind::Simulate => entries.simulate.take().is_some(),
            ManagedKind::Map => entries.map.take().is_some(),
            ManagedKind::Rollout => entries.rollout.take().is_some(),
            _ => entries.ratelimit.take().is_some(),
        };
        if !had {
            return Err(Problem::not_found(match kind {
                ManagedKind::Exclusions => {
                    "the exclusions weren't changed through the API or UI: the config file's are in effect"
                }
                ManagedKind::Simulate => {
                    "the simulation settings weren't changed through the API or UI: the config file's are in effect"
                }
                ManagedKind::Map => {
                    "the map settings weren't changed through the API or UI: the config file's are in effect"
                }
                ManagedKind::Rollout => {
                    "the rollout settings weren't changed through the API or UI: the config file's are in effect"
                }
                _ => {
                    "the rate limit wasn't changed through the API or UI: the config file's is in effect"
                }
            }));
        }
        None
    };
    let merged = crate::managed::merge(file, entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let after = singleton_section(kind, &merged);
    Ok(SingletonChange {
        before,
        after,
        body: stored,
        merged,
    })
}

/// REQ: DNS-019 (T24.12), DNS-023 (T24.13, ADR-914) — a change to `[special]`, `[local]`, or
/// `[clients]`: one entry, `default`. `PUT` stores the editable fields (the files win field by
/// field: 409 `set_by_file` for one the files set to another value); `DELETE` removes what the
/// API stored. The admin-only fields are checked here (403 naming the field); the merged
/// configuration must validate.
#[allow(clippy::too_many_lines)] // one branch per settings kind
fn plan_settings(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    let noun = crate::settings_kinds::noun(w.kind);
    if w.name.trim() != "default" {
        return Err(Problem::not_found(format!(
            "there is one {noun}, named `default`"
        )));
    }
    let file = plan_files(src);
    let mut entries = crate::managed::entries(state);
    // REQ: DSC-001 (T25.2, ADR-907, CLU-010) — the first write of `[discovery]` waits until no member
    // runs an older version: an older member can't read the section.
    if matches!(
        w.kind,
        ManagedKind::Discovery | ManagedKind::Cmdb | ManagedKind::CmdbFeed
    ) && w.body.is_some()
        && crate::settings_kinds::none_stored(&entries, w.kind)
        && let Some(c) = &src.cluster
    {
        let mut members: Vec<(String, String)> = c
            .members()
            .into_iter()
            .map(|m| (m.node_id, m.version))
            .collect();
        // This node is a member of its own cluster, and its own version is the gate's too.
        let me = c.identity.meta.node_id.clone();
        members.push((me, crate::build_info::VERSION.to_owned()));
        // REQ: DSC-918 (T31.9b) - `[cmdb_feed]` is newer than `[discovery]` and `[cmdb]`.
        let since = if w.kind == ManagedKind::CmdbFeed {
            crate::forward::OBSERVATION_FEED_SINCE
        } else {
            crate::forward::DISCOVERY_SINCE
        };
        if let Some(mut problem) = crate::settings_kinds::members_too_old(&members, since) {
            if w.kind == ManagedKind::Cmdb {
                // REQ: DSC-901 (T31.2) - the same gate, said for `[cmdb]`.
                problem.detail = problem
                    .detail
                    .replace("the network inventory", "the CMDB")
                    .replace("[discovery]", "[cmdb]");
            } else if w.kind == ManagedKind::CmdbFeed {
                // REQ: DSC-918 (T31.9b) - the same gate, said for `[cmdb_feed]`.
                problem.detail = problem
                    .detail
                    .replace("the network inventory", "the observation feed")
                    .replace("[discovery]", "[cmdb_feed]");
            }
            return Err(problem);
        }
    }
    settings_feature_gate(src, w)?;
    let before_cfg = crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let before = crate::settings_kinds::section_json(w.kind, &before_cfg);
    let file_section = crate::settings_kinds::section_json(w.kind, &file);
    let stored = if let Some(v) = &w.body {
        // REQ: API-908 (T42.5) - the two settings of `[clients]` have a page each: a caller that sends one
        // does not take the other away.
        let mut v = v.clone();
        if w.kind == ManagedKind::Clients
            && let Some(o) = v.as_object_mut()
        {
            let other = if o.contains_key("resolvers") {
                "mdns"
            } else {
                "resolvers"
            };
            if !o.contains_key(other)
                && !file
                    .file_set
                    .iter()
                    .any(|f| *f == format!("clients.{other}"))
            {
                o.insert(other.to_owned(), before[other].clone());
            }
        }
        crate::settings_kinds::keep_discovery(w.kind, &file, &before, &mut v);
        let s = crate::settings_kinds::prepare(w.kind, &v, &file_section, &file)?;
        // REQ: DSC-004 (review of T25.6, ADR-903 §4) - an SNMP credential's files are held to the
        // path rules as every credential file is.
        if w.kind == ManagedKind::Discovery {
            crate::credential_rules::PathRules::of(&file)
                .check_snmp_credentials(&before, &s)
                .map_err(Problem::invalid)?;
        }
        crate::settings_kinds::set_stored(&mut entries, w.kind, Some(s.clone()));
        Some(s)
    } else {
        if crate::settings_kinds::none_stored(&entries, w.kind) {
            return Err(Problem::not_found(format!(
                "the {noun} weren't changed through the API or UI: the config file's are in effect"
            )));
        }
        crate::settings_kinds::set_stored(&mut entries, w.kind, None);
        None
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let after = crate::settings_kinds::section_json(w.kind, &merged);
    crate::settings_kinds::check_admin_fields(w.kind, &before, &after, w.role, w.agent.as_deref())?;
    // REQ: API-908, CLU-010 (T42.5) - `resolvers` waits for every member's build.
    crate::upgrade_gate::enforce_device_link_settings(src.cluster.as_deref(), &before_cfg, &merged)
        .map_err(link_settings_wait)?;
    // REQ: API-919, CLU-010 (ADR-1242) - and so do the settings by which companions find WrenDNS.
    crate::upgrade_gate::enforce_companion_discovery(src.cluster.as_deref(), &before_cfg, &merged)
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then save the settings again. DNS is unaffected.")
        })?;
    let mut warnings = wrendns_config::validate_config(&merged).unwrap_or_default();
    if w.kind == ManagedKind::Filter {
        warnings.extend(filter_budget_check(src, &before_cfg, &merged)?);
    }
    // REQ: DNS-014 (T27.14h, ADR-1090 point 1) - a public range added to the allowed networks makes
    // plain DNS answer that range from the internet, with no device key.
    if w.kind == ManagedKind::Access {
        warnings.extend(public_range_warnings(&before_cfg, &merged));
    }
    // REQ: DNS-023 (H1) — the mDNS listener starts once, at start-up: a change to `[clients]`
    // says so here, as the dry run's answer does.
    if w.kind == ManagedKind::Clients && before.get("mdns") != after.get("mdns") {
        warnings.push(
            "`[clients] mdns` takes effect after a restart on every node: the mDNS listener starts once, at start-up.".to_owned(),
        );
    }
    let (recent_queries, impact) = managed_impact(src, w.kind, "default", stored.is_some());
    Ok(ManagedPlan {
        name: "default".to_owned(),
        before: Some(before),
        after: Some(after),
        body: stored.map(|s| s.to_string()),
        recent_queries,
        impact,
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — whether a discovery settings body opts into any
/// milestone B SNMP health table.
fn discovery_body_uses_health_tables(body: &serde_json::Value) -> bool {
    body.get("snmp_agent")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|agents| {
            agents.iter().any(|agent| {
                agent
                    .get("tables")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|tables| {
                        tables.iter().any(|t| {
                            matches!(
                                t.as_str(),
                                Some(
                                    "if_counters"
                                        | "etherlike"
                                        | "host_resources"
                                        | "entity_sensor"
                                )
                            )
                        })
                    })
            })
        })
}

/// REQ: DNS-014 (T27.14h, DSC-908) - the first write of the allowed networks waits until every
/// member's build announces the `access` kind (a feature, not a version number). A DELETE is
/// never held. Dry runs too, so the answer is the same.
/// REQ: OBS-007, API-905 (T40.13) - and likewise the first write of the dnstap settings.
#[allow(clippy::too_many_lines)] // one arm for each gated setting
pub(crate) fn settings_feature_gate(src: &Sources, w: &ManagedWrite) -> Result<(), Problem> {
    let gated_feature = match w.kind {
        ManagedKind::Access => Some(wrendns_cluster::gate::Feature::Access),
        // REQ: OBS-903, CLU-010 (T58.3, ADR-1148 point 4) - `names` (with a match kind) in the log
        // exclusions is a key an older member's section refuses.
        ManagedKind::Exclusions
            if w.body
                .as_ref()
                .and_then(|b| b.pointer("/log/names"))
                .and_then(serde_json::Value::as_array)
                .is_some_and(|a| !a.is_empty()) =>
        {
            Some(wrendns_cluster::gate::Feature::MatchKinds)
        }
        ManagedKind::TelemetryDnstap => Some(wrendns_cluster::gate::Feature::Dnstap),
        // REQ: DNS-908 (T40.7) - an older member does not know the kind or the section.
        ManagedKind::Edns => Some(wrendns_cluster::gate::Feature::EdnsOptions),
        // REQ: OBS-902, CLU-010 (T26.7, ADR-1122 section 2) - `record_answers = false` is the one
        // value stored (on is the default and is left out of the stored entry), and an older member
        // refuses an entry that names the field.
        ManagedKind::TelemetryQlog
            if w.body
                .as_ref()
                .and_then(|b| b.get("record_answers"))
                .is_some_and(|v| v == &serde_json::Value::Bool(false))
                // `prepare` copies a key the files set into the stored entry, so the entry names
                // it however the request was written.
                || (w.body.is_some()
                    && src
                        .file_config
                        .load_full()
                        .file_set
                        .iter()
                        .any(|k| k == "telemetry.qlog.record_answers")) =>
        {
            Some(wrendns_cluster::gate::Feature::QlogAnswers)
        }
        // REQ: UPS-009, CLU-010 (T26.8, ADR-1127) - likewise `own_fetches_bypass_lists = false`
        // in the stored `[filter]` entry (`FilterConfig` refuses unknown fields); on is left out.
        ManagedKind::Filter
            if w.body
                .as_ref()
                .and_then(|b| b.get("own_fetches_bypass_lists"))
                .is_some_and(|v| v == &serde_json::Value::Bool(false))
                || (w.body.is_some()
                    && src
                        .file_config
                        .load_full()
                        .file_set
                        .iter()
                        .any(|k| k == "filter.own_fetches_bypass_lists")) =>
        {
            Some(wrendns_cluster::gate::Feature::OwnFetchBypass)
        }
        // REQ: API-919, DNS-911, CLU-010 (ADR-1242, ADR-1245)
        ManagedKind::Local if w.body.is_some() => {
            crate::upgrade_gate::files_set_local_feature(&src.file_config.load())
        }
        // REQ: OBS-902, CLU-010 (T26.10, T26.11, ADR-1122 section 4) - `[map.geoip] databases` and
        // provider fields are left out of the stored entry while default; any non-default value is
        // refused by an older member's `[map.geoip]`, so check both gates independently.
        ManagedKind::Map if w.body.is_some() => {
            let file_geo = &src.file_config.load().map.geoip;
            if (w.body.as_ref().is_some_and(geoip_databases_stored)
                || !file_geo.databases.is_default())
                && let Err(why) = crate::upgrade_gate::enforce(
                    src.cluster.as_deref(),
                    wrendns_cluster::gate::Feature::GeoipDatabases,
                )
            {
                return Err(Problem::new(Code::UpgradeRequired, why)
                    .hint("Upgrade the member named, then make this change again."));
            }
            if (w.body.as_ref().is_some_and(geoip_providers_stored)
                || file_geo.has_provider_fields())
                && let Err(why) = crate::upgrade_gate::enforce(
                    src.cluster.as_deref(),
                    wrendns_cluster::gate::Feature::GeoipProviders,
                )
            {
                return Err(Problem::new(Code::UpgradeRequired, why)
                    .hint("Upgrade the member named, then make this change again."));
            }
            None
        }
        // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — non-default `[probe.network_dns]` is refused
        // by older members; default is omitted from stored entries.
        ManagedKind::Probe if w.body.is_some() => {
            let body_non_default = w
                .body
                .as_ref()
                .and_then(|b| b.get("network_dns"))
                .is_some_and(|v| {
                    !serde_json::from_value::<wrendns_config::NetworkDnsProbeConfig>(v.clone())
                        .is_ok_and(|nd| nd.is_default())
                });
            let file_non_default = !src.file_config.load().probe.network_dns.is_default();
            (body_non_default || file_non_default)
                .then_some(wrendns_cluster::gate::Feature::NetworkDnsChecks)
        }
        // REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — opt-in SNMP health tables are refused by
        // older members; default tables (`arp`, `ifmib`, `bridge`, `lldp`) stay ungated.
        ManagedKind::Discovery if w.body.is_some() => {
            let body_uses = w
                .body
                .as_ref()
                .is_some_and(discovery_body_uses_health_tables);
            let file_uses = crate::upgrade_gate::uses_snmp_health_tables(&src.file_config.load());
            (body_uses || file_uses).then_some(wrendns_cluster::gate::Feature::SnmpHealthTables)
        }
        _ => None,
    };
    if let Some(feature) = gated_feature
        && w.body.is_some()
        && let Err(why) = crate::upgrade_gate::enforce(src.cluster.as_deref(), feature)
    {
        return Err(Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then make this change again."));
    }
    Ok(())
}

/// REQ: OBS-902 (T26.10) - the edition a GeoIP request names.
/// REQ: OBS-902 (T26.12) - a database's place as the API's `location`.
fn query_location(p: crate::geoip::place::Place) -> wrendns_api::model::QueryLocation {
    let coords = p.lat.zip(p.lon);
    wrendns_api::model::QueryLocation {
        country: p.country.map(|c| String::from_utf8_lossy(&c).into_owned()),
        region: p.region,
        city: p.city,
        lat: coords.map(|c| c.0),
        lon: coords.map(|c| c.1),
        accuracy_km: p.accuracy_km,
        asn: p.asn,
        network_owner: p.owner,
        db: p.db,
    }
}

fn geoip_edition(word: &str) -> Result<crate::geoip::editions::EditionId, Problem> {
    crate::geoip::editions::EditionId::parse(word)
        .ok_or_else(|| Problem::invalid("edition is `country`, `city` or `network_owner`"))
}

/// REQ: OBS-902, CLU-010 (T26.10) - whether a `[map]` body names `geoip.databases` with a value
/// other than the default (a body that sends back the default says nothing a member refuses).
fn geoip_databases_stored(body: &serde_json::Value) -> bool {
    body.get("geoip")
        .and_then(|g| g.get("databases"))
        .and_then(|d| serde_json::from_value::<wrendns_config::GeoipDatabases>(d.clone()).ok())
        .is_some_and(|d| !d.is_default())
}

/// REQ: OBS-902, CLU-010 (T26.11) - whether a `[map]` body names any T26.11 provider field with
/// a non-default value.
fn geoip_providers_stored(body: &serde_json::Value) -> bool {
    body.get("geoip")
        .and_then(|g| serde_json::from_value::<wrendns_config::MapGeoipConfig>(g.clone()).ok())
        .is_some_and(|g| g.has_provider_fields())
}

/// REQ: DNS-014 (T27.14h, ADR-1098 point 4) - one warning for each public range the change adds to
/// `[access] allowed_networks` (a range with any address `is_public_address` calls public).
fn public_range_warnings(
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Vec<String> {
    after
        .access
        .allowed_networks
        .iter()
        .filter(|n| n.includes_public() && !before.access.allowed_networks.contains(n))
        .map(|n| {
            format!(
                "This lets every address in {n} use this resolver, from the internet too. Plain DNS (UDP and TCP) carries no device key, so this makes the resolver open to that range."
            )
        })
        .collect()
}

/// REQ: FLT-901 (T24.29, ADR-994 item 5) — the budget check a change to `[filter] ads_tier` or
/// `entry_budget` gets, as a content change does: the ad block size changes what every group with
/// ad block on selects. Refused (422 `budget_refused`) when the new selection needs more memory
/// than the node may use; a selection already refused can still be reduced. A selection that newly
/// passes `entry_budget` is a warning (the confirmation a content write asks for has no place in a
/// settings write; the warning says what it costs).
fn filter_budget_check(
    src: &Sources,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<Vec<String>, Problem> {
    use wrendns_config::categories as cat;
    let host = src.host.latest();
    let limit = crate::host::memory_limit().or_else(|| {
        host.as_ref()
            .and_then(|h| h.cgroup_mem_limit.or(h.mem_total))
    });
    let of = |c: &wrendns_config::Config| {
        let mut ids = std::collections::BTreeSet::new();
        for g in &c.group {
            if let Some(content) = &g.content {
                for s in cat::selection(content, c.filter.ads_tier).sources {
                    ids.insert(s.id.clone());
                }
            }
        }
        let sources: Vec<&cat::Source> = cat::catalog()
            .sources
            .iter()
            .filter(|s| ids.contains(&s.id))
            .collect();
        cat::budget(
            &sources,
            c.filter.entry_budget,
            limit,
            c.filter.compile_memory.bytes(),
        )
    };
    let (b, a) = (of(before), of(after));
    if a.refused && a.needed_bytes > b.needed_bytes {
        return Err(Problem::new(
            Code::BudgetRefused,
            a.reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "this node is too small for that selection".to_owned()),
        )
        .hint("Pick a smaller ad block size or use a node with more memory."));
    }
    let mut warnings = Vec::new();
    if a.over_budget && !b.over_budget {
        warnings.push(format!(
            "the groups' selections now total {} entries, more than [filter] entry_budget ({})",
            a.entries, a.entry_budget
        ));
    }
    Ok(warnings)
}

/// REQ: DNS-014, OBS-022 — plans a write to a one-of section (see [`singleton_change`]).
fn plan_singleton(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    if w.name.trim() != "default" {
        return Err(Problem::not_found(format!(
            "there is one {}, named `default`",
            singleton_noun(w.kind)
        )));
    }
    // REQ: OBS-902, CLU-010 (T26.10) - `[map.geoip] databases` waits for every member's build.
    settings_feature_gate(src, w)?;
    let file = plan_files(src);
    let mut entries = crate::managed::entries(state);
    // REQ: OBS-902 (T26.4, ADR-959 section 2) - a `[map]` body that leaves out `geoip` keeps the
    // section in effect (it is an admin's, and a thresholds form doesn't carry it).
    let kept = (w.kind == ManagedKind::Map)
        .then_some(w.body.as_ref())
        .flatten()
        .and_then(|b| {
            let now = crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
            map_body_keeping_geoip(b, &now.map.geoip)
        });
    let body = kept.as_ref().or(w.body.as_ref());
    let change = singleton_change(w.kind, &file, &mut entries, body)?;
    // REQ: OBS-902 (T26.4) - the GeoIP settings are admin-only (ADR-914): an operator's change
    // to them is 403 naming the field, and an agent never makes it.
    if w.kind == ManagedKind::Map {
        crate::settings_kinds::check_admin_fields(
            w.kind,
            &change.before,
            &change.after,
            w.role,
            w.agent.as_deref(),
        )?;
    }
    let warnings = wrendns_config::validate_config(&change.merged).unwrap_or_default();
    let (recent_queries, impact) = managed_impact(src, w.kind, "default", change.body.is_some());
    Ok(ManagedPlan {
        name: "default".to_owned(),
        before: Some(change.before),
        after: Some(change.after),
        body: change.body,
        recent_queries,
        impact,
        warnings,
        also: Vec::new(),
        candidate: change.merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// REQ: OBS-902 (T26.4, ADR-959 section 2) - a `[map]` body without `geoip`, with the section in
/// effect put in; `None` when the body names it (or is not an object).
fn map_body_keeping_geoip(
    body: &serde_json::Value,
    current: &wrendns_config::MapGeoipConfig,
) -> Option<serde_json::Value> {
    if !body.is_object() || body.get("geoip").is_some() {
        return None;
    }
    let mut b = body.clone();
    b["geoip"] = serde_json::to_value(current).unwrap_or_default();
    Some(b)
}

/// REQ: CLU-015 (T24.37, ADR-1016) — what a write's entries are merged onto: the config files, or,
/// on a primary promoted from replica, the cluster version it builds on without the entries it
/// adopted as its own rows, so every entry the cluster serves can be edited or deleted here.
pub(crate) fn plan_files(src: &Sources) -> Arc<wrendns_config::Config> {
    let file = src.file_config.load_full();
    match crate::replication::managed_base(&file) {
        Some(base) => Arc::new(base),
        None => file,
    }
}

/// REQ: CLU-015 (T24.40, ADR-1019) — a promoted primary that could not adopt the entries it serves
/// (its store can't be written, or the version can't be read) must not publish a write built on its
/// config files: the candidate would drop every served entry its files don't define. `Ok` when
/// there is nothing to lose.
pub(crate) fn refuse_unadopted(
    src: &Sources,
    state: &wrendns_store::state::State,
) -> Result<(), Problem> {
    let file = src.file_config.load_full();
    if !matches!(
        crate::replication::managed_base_state(&file),
        crate::replication::Base::Unadopted
    ) {
        return Ok(());
    }
    let served = src.config.load();
    let at_risk = crate::managed_adopt::derive(&served, &file)
        .into_iter()
        .filter(|e| !crate::managed_adopt::held(state, &e.kind, &e.name))
        .count();
    if at_risk == 0 {
        return Ok(());
    }
    Err(Problem::new(
        Code::Conflict,
        format!(
            "this node serves {at_risk} entries from the cluster's last published configuration that it does not hold as its own yet, so a change now would drop them from DNS"
        ),
    )
    .hint("The node adopts them when it can write its store; check its logs (`adopted` or `can't be adopted`), fix the store, then retry. Nothing was changed."))
}

/// REQ: CLU-015 (T24.37, ADR-1016) — a write that finds no entry of that name to change, where
/// the node serves one: it came from a cluster version whose primary did not hand its API entries
/// over (an older version), so say that instead of a bare 404.
fn served_not_stored(src: &Sources, kind: ManagedKind, name: &str, p: Problem) -> Problem {
    use crate::managed::Named;
    if p.status != 404 {
        return p;
    }
    // Only a node promoted from replica can hold served-but-not-stored entries of this kind.
    if !crate::replication::promoted_primary(&src.file_config.load()) {
        return p;
    }
    let cfg = src.config.load();
    let served = match kind {
        ManagedKind::Upstream => cfg.upstream.iter().any(|u| u.name() == name),
        ManagedKind::UpstreamGroup => cfg.upstream_group.iter().any(|u| u.name() == name),
        ManagedKind::List => cfg.list.iter().any(|u| u.name() == name),
        ManagedKind::Group => cfg.group.iter().any(|u| u.name() == name),
        ManagedKind::AlertDestination => cfg.alerts.destination.iter().any(|u| u.name() == name),
        ManagedKind::AlertRule => cfg.alerts.rule.iter().any(|u| u.name() == name),
        ManagedKind::Schedule => cfg.schedule.iter().any(|u| u.name() == name),
        ManagedKind::AnomalyMute => cfg.anomaly_mute.iter().any(|u| u.name() == name),
        ManagedKind::KubernetesMap => cfg.kubernetes.map.iter().any(|r| r.key() == name),
        ManagedKind::Record => cfg
            .record
            .iter()
            .any(|r| r.name.as_str().eq_ignore_ascii_case(name)),
        ManagedKind::Forward => cfg
            .route
            .iter()
            .any(|r| r.upstream_group.as_str() == crate::managed::forward_group(name)),
        ManagedKind::Rule => cfg.rule.iter().any(|r| r.id.as_str() == name),
        _ => false,
    };
    if !served {
        return p;
    }
    Problem::new(
        Code::Conflict,
        format!(
            "`{name}` is in the cluster's configuration, but this node doesn't hold it as its own entry: it took over from a primary that didn't hand its API entries over (an older version)"
        ),
    )
    .hint("Upgrade every node, then change it on the current primary; or change it in the config file.")
}

/// ADR-069 — one kind's change: returns (the entry before, the body to store).
fn override_step<T>(
    name: &str,
    body: Option<&serde_json::Value>,
    in_files: bool,
    current: Option<&T>,
    stored: &mut Vec<(String, crate::managed::Ovr<T>)>,
) -> Result<(Option<serde_json::Value>, Option<String>), Problem>
where
    T: crate::managed::Named + Clone + Serialize + serde::de::DeserializeOwned,
{
    let before = current.map(|c| serde_json::to_value(c).unwrap_or_default());
    let had = stored.iter().any(|(n, _)| n == name);
    stored.retain(|(n, _)| n != name);
    let body = match body {
        Some(v) => {
            let mut v = v.clone();
            if let Some(o) = v.as_object_mut() {
                o.insert("name".into(), serde_json::Value::String(name.to_owned()));
            } else {
                return Err(Problem::invalid("the body must be an object"));
            }
            let t: T = serde_json::from_value(v)
                .map_err(|e| Problem::new(Code::InvalidConfig, format!("{e}")))?;
            let s = serde_json::to_string(&t).unwrap_or_default();
            stored.push((name.to_owned(), crate::managed::Ovr::Set(t)));
            Some(s)
        }
        // DELETE: what the API stored goes (the files' entry is back), else hide the files'.
        None if had => None,
        None if in_files => {
            stored.push((name.to_owned(), crate::managed::Ovr::Hidden));
            Some(crate::managed::HIDDEN.to_owned())
        }
        None => return Err(Problem::not_found(format!("no `{name}`"))),
    };
    Ok((before, body))
}

/// REQ: FLT-017 — a `[[kubernetes.map]]` rule by key (`namespace/kind/name`, `*` for any): the
/// body names the group. Like [`override_step`], with the key parsed into the rule.
fn kubernetes_map_step(
    key: &str,
    body: Option<&serde_json::Value>,
    file: &wrendns_config::Config,
    before_cfg: &wrendns_config::Config,
    entries: &mut crate::managed::Entries,
) -> Result<(Option<serde_json::Value>, Option<String>), Problem> {
    let mut parts = key.split('/');
    let (Some(ns), Some(kind), Some(name), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(
            Problem::invalid(format!("`{key}`: a rule's key is namespace/kind/name"))
                .hint("For one workload: media/deploy/jellyfin. For a whole namespace: media/*/*."),
        );
    };
    let any = |s: &str| {
        if s == "*" {
            String::new()
        } else {
            s.to_owned()
        }
    };
    let safe = |s: String| {
        wrendns_config::SafeString::new(s).map_err(|e| Problem::invalid(format!("`{key}`: {e}")))
    };
    let before = before_cfg
        .kubernetes
        .map
        .iter()
        .find(|r| r.key() == key)
        .map(|r| serde_json::to_value(r).unwrap_or_default());
    let stored = &mut entries.kubernetes_map;
    let had = stored.iter().any(|(n, _)| n == key);
    stored.retain(|(n, _)| n != key);
    let body = match body {
        Some(v) => {
            let group = v
                .get("group")
                .and_then(serde_json::Value::as_str)
                .filter(|g| !g.trim().is_empty())
                .ok_or_else(|| {
                    Problem::invalid("`group` is required")
                        .hint("Send {\"group\": \"<a group's name>\"}.")
                })?;
            let rule = wrendns_config::KubernetesMapRule {
                namespace: safe(ns.to_owned())?,
                kind: safe(any(kind))?,
                name: safe(any(name))?,
                group: safe(group.trim().to_owned())?,
            };
            if rule.key() != key {
                return Err(Problem::invalid(format!(
                    "`{key}`: use `*` for any kind or name"
                )));
            }
            let s = serde_json::to_string(&rule).unwrap_or_default();
            stored.push((key.to_owned(), crate::managed::Ovr::Set(rule)));
            Some(s)
        }
        None if had => None,
        None if file.kubernetes.map.iter().any(|r| r.key() == key) => {
            stored.push((key.to_owned(), crate::managed::Ovr::Hidden));
            Some(crate::managed::HIDDEN.to_owned())
        }
        None => {
            return Err(Problem::not_found(format!(
                "no [[kubernetes.map]] rule `{key}`"
            )));
        }
    };
    Ok((before, body))
}

/// REQ: API-002 (T9.22) — the impact sentence, plus the upstream groups a removal changes.
fn with_cascade(impact: String, groups: &[String]) -> String {
    if groups.is_empty() {
        return impact;
    }
    let list = groups
        .iter()
        .map(|g| format!("`{g}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let (s, verb) = if groups.len() == 1 {
        ("", "keeps")
    } else {
        ("s", "keep")
    };
    format!(
        "{impact} It's also taken out of upstream group{s} {list}, which {verb} its other upstreams."
    )
}

/// What a change stores besides its own entry: (kind, name, body).
pub(crate) type AlsoStored = Vec<(&'static str, String, Option<String>)>;

/// REQ: API-002 (T9.22) — removing upstream `name`: each upstream group that lists it, without
/// it (stored before the upstream is hidden, so a stop halfway leaves a valid configuration),
/// and the groups' names. A group it's the only member of has to change first.
fn upstream_cascade(
    name: &str,
    file: &wrendns_config::Config,
    before_cfg: &wrendns_config::Config,
    entries: &mut crate::managed::Entries,
) -> Result<(AlsoStored, Vec<String>), Problem> {
    use crate::managed::Named;
    let mut also = Vec::new();
    let mut groups = Vec::new();
    for g in before_cfg
        .upstream_group
        .iter()
        .filter(|g| g.members.iter().any(|m| m.as_str() == name))
    {
        let members: Vec<_> = g
            .members
            .iter()
            .filter(|m| m.as_str() != name)
            .cloned()
            .collect();
        if members.is_empty() {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!(
                    "`{name}` is the only upstream in upstream group `{}`",
                    g.name.as_str()
                ),
            )
            .hint(format!(
                "Add another upstream to `{}` first (Upstream groups → Edit), or remove the group.",
                g.name.as_str()
            )));
        }
        let mut trimmed = g.clone();
        trimmed.members = members;
        let mut body = serde_json::to_value(&trimmed).unwrap_or_default();
        if let Some(o) = body.as_object_mut() {
            o.remove("name");
        }
        let gname = g.name.to_string();
        let (_, stored) = override_step(
            &gname,
            Some(&body),
            file.upstream_group.iter().any(|x| x.name() == gname),
            Some(g),
            &mut entries.upstream_groups,
        )?;
        also.push(("upstream_group", gname.clone(), stored));
        groups.push(gname);
    }
    Ok((also, groups))
}

/// REQ: UPS-007 (T9.25) — an upstream group a client group or a route still sends questions to
/// can't be removed (sending them to `default` instead could quietly drop, say, a family
/// resolver). Reverting an override of the files' entry keeps the group, so that's fine.
fn upstream_group_in_use(
    name: &str,
    file: &wrendns_config::Config,
    entries: &crate::managed::Entries,
    before_cfg: &wrendns_config::Config,
) -> Result<(), Problem> {
    use crate::managed::Named;
    if entries.upstream_groups.iter().any(|(n, _)| *n == name)
        && file.upstream_group.iter().any(|g| g.name() == name)
    {
        return Ok(());
    }
    let groups: Vec<_> = before_cfg
        .group
        .iter()
        .filter(|g| g.upstreams.as_deref() == Some(name))
        .map(|g| format!("`{}`", g.name.as_str()))
        .collect();
    let routes = before_cfg
        .route
        .iter()
        .filter(|r| r.upstream_group.as_str() == name)
        .count();
    if groups.is_empty() && routes == 0 {
        return Ok(());
    }
    let mut users = Vec::new();
    if !groups.is_empty() {
        users.push(format!(
            "group{} {}",
            if groups.len() == 1 { "" } else { "s" },
            groups.join(", ")
        ));
    }
    if routes > 0 {
        users.push(format!(
            "{routes} route{}",
            if routes == 1 { "" } else { "s" }
        ));
    }
    Err(Problem::new(
        Code::InvalidConfig,
        format!("upstream group `{name}` is in use by {}", users.join(" and ")),
    )
    .hint("Pick other upstream servers for those groups first (Groups → Edit), or remove their `[[route]]` entries."))
}

/// REQ: T8.6 — answer filtering, rewrites, DNS64 (from the group's config); UPS-007 (T9.25) —
/// its upstream group.
fn with_group_config(mut info: GroupInfo, cfg: &wrendns_config::Config) -> GroupInfo {
    if let Some(c) = cfg.group.iter().find(|x| x.name.as_str() == info.name) {
        info.rebinding_protection = c.rebinding_protection;
        info.block_answer_ips = c.block_answer_ips.iter().map(ToString::to_string).collect();
        info.rewrites = c
            .rewrite
            .iter()
            .map(|r| wrendns_api::model::RewriteInfo {
                domain: r.domain.to_string(),
                answer: r.answer.to_string(),
            })
            .collect();
        info.dns64 = c.dns64;
        info.dns64_prefix = c.dns64_prefix.as_ref().map(ToString::to_string);
        info.filter_aaaa = c.filter_aaaa;
        info.upstreams = c.upstreams.as_ref().map(ToString::to_string);
        // REQ: FLT-902 (T24.29)
        info.content = c
            .content
            .as_ref()
            .map(wrendns_api::categories_api::GroupContentInfo::from_config);
        info.safe_search_engines = c
            .safe_search_engines
            .iter()
            .map(ToString::to_string)
            .collect();
    }
    info
}

/// The entry named `name`, as JSON.
fn named_json<T: crate::managed::Named + Serialize>(
    items: &[T],
    name: &str,
) -> Option<serde_json::Value> {
    items
        .iter()
        .find(|i| i.name() == name)
        .map(|x| serde_json::to_value(x).unwrap_or_default())
}

/// REQ: API-014 (ADR-903 §4) — `w`'s body with every `<redacted>` replaced by the value in
/// effect (`current`'s entry `name`), when it sends any back; 422
/// `credential_reentry_required` when its destination changed or there is no value to keep.
fn restore_markers(
    w: &ManagedWrite,
    name: &str,
    current: &wrendns_config::Config,
) -> Result<Option<serde_json::Value>, Problem> {
    let kind = crate::redact::api_kind(w.kind);
    let Some(body) = w
        .body
        .as_ref()
        .filter(|b| wrendns_config::credentials::has_marker(kind, b))
    else {
        return Ok(None);
    };
    let entry = match w.kind {
        ManagedKind::Upstream => named_json(&current.upstream, name),
        ManagedKind::AlertDestination => named_json(&current.alerts.destination, name),
        ManagedKind::List => named_json(&current.list, name),
        _ => None,
    };
    let mut body = body.clone();
    wrendns_config::credentials::restore_markers(kind, &mut body, entry.as_ref()).map_err(|e| {
        Problem::new(Code::CredentialReentryRequired, e.why).hint(format!(
            "Send the value of `{}` itself (a credential is kept only while the entry points where it did).",
            e.field
        ))
    })?;
    Ok(Some(body))
}

/// REQ: API-002 (T7.5, ADR-069) — a change to an upstream, upstream group, list, or group: it
/// may override or hide the files' entry of the same name. `PUT` stores a definition; `DELETE`
/// removes what the API stored (so the files' entry, if any, is back), or else hides the
/// files' entry. The merged configuration must validate.
#[allow(clippy::too_many_lines)] // one branch per kind of entry
pub(crate) fn plan_override(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    use crate::managed::Named;
    let name = w.name.trim().to_owned();
    if name.is_empty() {
        return Err(Problem::invalid("the name is empty"));
    }
    // REQ: FLT-901 (T24.29) - a group body that leaves `content` out keeps the content the group
    // has *in its own entry*: the files' when they set it (the file wins), else what is stored.
    // Never the effective group's, whose `content` can be the legacy ad list adopted into a
    // synthetic one (managed.rs: derived values are never written back).
    let mut filled_w: Option<ManagedWrite> = None;
    if w.kind == ManagedKind::Group
        && let Some(serde_json::Value::Object(o)) = &w.body
        && o.get("content").is_none_or(serde_json::Value::is_null)
    {
        let file = plan_files(src);
        let stored = crate::managed::entries(state)
            .groups
            .into_iter()
            .find_map(|(n, o)| match o {
                crate::managed::Ovr::Set(g) if n == name => Some(g),
                _ => None,
            })
            .and_then(|g| g.content);
        let keep = file
            .group
            .iter()
            .find(|g| g.name.as_str() == name)
            .and_then(|g| g.content.clone())
            .or(stored);
        if let Some(c) = keep
            && let Ok(cv) = serde_json::to_value(&c)
        {
            let mut nb = o.clone();
            nb.insert("content".to_owned(), cv);
            let mut nw = w.clone();
            nw.body = Some(serde_json::Value::Object(nb));
            filled_w = Some(nw);
        }
    }
    let w = filled_w.as_ref().unwrap_or(w);
    // REQ: FLT-901, FLT-902 (ADR-994 item 7, CLU-010) — a group entry with `content` waits until
    // every member can read it.
    if w.kind == ManagedKind::Group
        && let Some(body) = &w.body
        && let Some(p) = crate::group_sources::cluster_content_gate(src, body)
    {
        return Err(p);
    }
    // REQ: FLT-901 (ADR-994 item 8) - an agent never starts a heavy download, however it asks: a
    // list whose URL is a heavy catalog source is a person's to add.
    if w.kind == ManagedKind::List
        && w.agent.is_some()
        && let Some(url) = w
            .body
            .as_ref()
            .and_then(|b| b.get("url"))
            .and_then(serde_json::Value::as_str)
    {
        let cat = wrendns_config::categories::catalog();
        let want = wrendns_config::categories::normalize_url(url);
        if cat
            .sources
            .iter()
            .any(|s| cat.is_heavy(s) && wrendns_config::categories::normalize_url(&s.url) == want)
        {
            return Err(Problem::new(
                Code::AgentNotAllowed,
                "this list is a heavy catalog source: an agent can't add it",
            )
            .hint(
                "A person adds it in the web UI (Groups, Categories), where the cost is confirmed.",
            ));
        }
    }
    let file = plan_files(src);
    let mut entries = crate::managed::entries(state);
    let before_cfg = crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    // REQ: API-014 (ADR-903 §4, the marker rule) — `<redacted>` sent back keeps the value in
    // effect while the destination is unchanged; otherwise the credential is entered again.
    let restored = restore_markers(w, &name, &before_cfg)?;
    // REQ: OPS-014 (ADR-903 §2, decision 4) — a credential the files set wins: carried over when
    // the body leaves it out, refused (409 `set_by_file`) when the body sets, drops or replaces
    // it, or hides the entry that has it.
    let carried = set_by_file(
        w,
        &name,
        &file,
        &entries,
        restored.as_ref().or(w.body.as_ref()),
    )?;
    let body_in = carried.as_ref().or(restored.as_ref()).or(w.body.as_ref());
    // REQ: API-014, CLU-010 (T23.2, ADR-903 §4) — who may point a credential somewhere, and
    // where an API-set path may point.
    let mut redirect = credential_rules(w, &name, &file, &before_cfg, body_in)?;
    // REQ: OPS-014 (ADR-903 §2, §4) — a reference names a stored secret (422 `secret_missing`
    // otherwise), and one pointed at a secret another kind of entry uses is a redirect too.
    if let Some(body) = body_in {
        let r = secret_references(src, w, &name, &before_cfg, body)?;
        redirect = redirect.or(r);
    }
    // REQ: API-002 (T9.22) — removing an upstream also takes it out of its upstream groups.
    // A DELETE that reverts an override of the files' entry (or un-hides it) brings the
    // upstream back: nothing to cascade.
    let reverting = entries.upstreams.iter().any(|(n, _)| *n == name)
        && file.upstream.iter().any(|u| u.name() == name);
    let (also, also_groups) = if w.kind == ManagedKind::Upstream && body_in.is_none() && !reverting
    {
        upstream_cascade(&name, &file, &before_cfg, &mut entries)?
    } else {
        (Vec::new(), Vec::new())
    };
    if w.kind == ManagedKind::UpstreamGroup && body_in.is_none() {
        upstream_group_in_use(&name, &file, &entries, &before_cfg)?;
    }

    let step = (|| -> Result<_, Problem> {
        Ok(match w.kind {
            ManagedKind::Upstream => override_step(
                &name,
                body_in,
                file.upstream.iter().any(|u| u.name() == name),
                before_cfg.upstream.iter().find(|u| u.name() == name),
                &mut entries.upstreams,
            )?,
            ManagedKind::UpstreamGroup => override_step(
                &name,
                body_in,
                file.upstream_group.iter().any(|u| u.name() == name),
                before_cfg.upstream_group.iter().find(|u| u.name() == name),
                &mut entries.upstream_groups,
            )?,
            ManagedKind::List => override_step(
                &name,
                body_in,
                file.list.iter().any(|u| u.name() == name),
                before_cfg.list.iter().find(|u| u.name() == name),
                &mut entries.lists,
            )?,
            ManagedKind::AlertDestination => override_step(
                &name,
                body_in,
                file.alerts.destination.iter().any(|u| u.name() == name),
                before_cfg
                    .alerts
                    .destination
                    .iter()
                    .find(|u| u.name() == name),
                &mut entries.alert_destinations,
            )?,
            ManagedKind::AlertRule => override_step(
                &name,
                body_in,
                file.alerts.rule.iter().any(|u| u.name() == name),
                before_cfg.alerts.rule.iter().find(|u| u.name() == name),
                &mut entries.alert_rules,
            )?,
            ManagedKind::Schedule => override_step(
                &name,
                body_in,
                file.schedule.iter().any(|u| u.name() == name),
                before_cfg.schedule.iter().find(|u| u.name() == name),
                &mut entries.schedules,
            )?,
            ManagedKind::AnomalyMute => override_step(
                &name,
                body_in,
                file.anomaly_mute.iter().any(|u| u.name() == name),
                before_cfg.anomaly_mute.iter().find(|u| u.name() == name),
                &mut entries.anomaly_mutes,
            )?,
            ManagedKind::KubernetesMap => {
                kubernetes_map_step(&name, body_in, &file, &before_cfg, &mut entries)?
            }
            _ => override_step(
                &name,
                body_in,
                file.group.iter().any(|u| u.name() == name),
                before_cfg.group.iter().find(|u| u.name() == name),
                &mut entries.groups,
            )?,
        })
    })();
    let (before, body) = step.map_err(|p| served_not_stored(src, w.kind, &name, p))?;
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    // REQ: FLT-906 (T40.9) - a list in the RPZ format waits until every member's build reads it
    // (409 `upgrade_required`, naming the member; dry runs too, so the answer is the same).
    if w.kind == ManagedKind::List && body_in.is_some() {
        crate::upgrade_gate::enforce_rpz(src.cluster.as_deref(), &before_cfg, &merged).map_err(
            |why| {
                Problem::new(Code::UpgradeRequired, why)
                    .hint("Upgrade the member named, then save the list again. DNS is unaffected.")
            },
        )?;
    }
    // REQ: API-908, CLU-010 (T42.5) - a group's display name waits for every member's build.
    if w.kind == ManagedKind::Group && body_in.is_some() {
        crate::upgrade_gate::enforce_device_link_settings(
            src.cluster.as_deref(),
            &before_cfg,
            &merged,
        )
        .map_err(link_settings_wait)?;
    }
    // REQ: DNS-909, CLU-010 (T40.8) - likewise an upstream that keeps a copy of the root zone.
    if w.kind == ManagedKind::Upstream && body_in.is_some() {
        crate::upgrade_gate::enforce_local_root(src.cluster.as_deref(), &before_cfg, &merged)
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why).hint(
                    "Upgrade the member named, then save the upstream again. DNS is unaffected.",
                )
            })?;
    }
    // REQ: DNS-908, CLU-010 (T40.7) - likewise an upstream that sends cookies.
    if w.kind == ManagedKind::Upstream && body_in.is_some() {
        crate::upgrade_gate::enforce_edns_options(src.cluster.as_deref(), &before_cfg, &merged)
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why).hint(
                    "Upgrade the member named, then save the upstream again. DNS is unaffected.",
                )
            })?;
    }
    // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — dns_down/dns_slow/dns_local alert rules wait
    // until every cluster member announces `network_dns_checks`.
    if w.kind == ManagedKind::AlertRule && body_in.is_some() {
        crate::upgrade_gate::enforce_network_dns_checks(
            src.cluster.as_deref(),
            &before_cfg,
            &merged,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why).hint(
                "Upgrade the member named, then save the alert rule again. DNS is unaffected.",
            )
        })?;
        // REQ: DSC-919, CLU-010 (T31.10b, ADR-1118 point 2) — device_quiet rules wait until
        // every cluster member announces `device_quiet`.
        crate::upgrade_gate::enforce_device_quiet(src.cluster.as_deref(), &before_cfg, &merged)
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why).hint(
                    "Upgrade the member named, then save the alert rule again. DNS is unaffected.",
                )
            })?;
        // REQ: DSC-919, CLU-010 (T46.1, ADR-1131 point 11) — M46 node alert rules wait until
        // every cluster member announces `network_alert_rules`.
        crate::upgrade_gate::enforce_network_alert_rules(
            src.cluster.as_deref(),
            &before_cfg,
            &merged,
        )
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why).hint(
                "Upgrade the member named, then save the alert rule again. DNS is unaffected.",
            )
        })?;
        // REQ: DSC-926, CLU-010 (T31.15, ADR-1118 note (d)) — cmdb_companion rules wait until
        // every cluster member announces `cmdb_companion`.
        crate::upgrade_gate::enforce_cmdb_companion(src.cluster.as_deref(), &before_cfg, &merged)
            // REQ: API-917, CLU-010 (ADR-1237) — and companion_names rules for `companion_names`.
            .and_then(|()| {
                crate::upgrade_gate::enforce_companion_names_rule(
                    src.cluster.as_deref(),
                    &before_cfg,
                    &merged,
                )
            })
            .map_err(|why| {
                Problem::new(Code::UpgradeRequired, why).hint(
                    "Upgrade the member named, then save the alert rule again. DNS is unaffected.",
                )
            })?;
    }
    let after = match w.kind {
        ManagedKind::Upstream => named_json(&merged.upstream, &name),
        ManagedKind::UpstreamGroup => named_json(&merged.upstream_group, &name),
        ManagedKind::List => named_json(&merged.list, &name),
        ManagedKind::AlertDestination => named_json(&merged.alerts.destination, &name),
        ManagedKind::AlertRule => named_json(&merged.alerts.rule, &name),
        ManagedKind::Schedule => named_json(&merged.schedule, &name),
        ManagedKind::AnomalyMute => named_json(&merged.anomaly_mute, &name),
        ManagedKind::KubernetesMap => merged
            .kubernetes
            .map
            .iter()
            .find(|r| r.key() == name)
            .map(|r| serde_json::to_value(r).unwrap_or_default()),
        _ => named_json(&merged.group, &name),
    };
    // REQ: UPS-013 (ADR-997 §4) — the hard refusal for an upstream `source` this node doesn't
    // hold is here, on the write: start, reload and a replica's apply only degrade that
    // upstream, so a saved row never takes DNS down.
    if w.kind == ManagedKind::Upstream
        && body_in.is_some()
        && let Some(spec) = merged
            .upstream
            .iter()
            .find(|u| u.name() == name)
            .and_then(|u| u.source.as_ref())
    {
        let held = wrendns_net::local_addrs()
            .map_err(|e| Problem::internal(format!("couldn't list this node's addresses: {e}")))?;
        wrendns_upstream::resolve_source(spec.as_str(), &held).map_err(|e| {
            Problem::new(Code::InvalidConfig, format!("upstream `{name}`: {e}")).hint(
                "`source` must be an address this node holds, or a network it has an address in; in a cluster, a network is the safer choice.",
            )
        })?;
    }
    let mut warnings: Vec<String> = wrendns_config::validate_config(&merged).unwrap_or_default();
    warnings.extend(mixed_version_warning(
        src,
        w.kind,
        named_json(&before_cfg.alerts.destination, &name).as_ref(),
        body_in,
    ));
    if let Some(r) = &redirect {
        warnings.push(format!(
            "This sends `{name}`'s credential somewhere new (`{}` changes): the change is audited as credential.redirect and raises the credential_redirected alert.",
            r["field"].as_str().unwrap_or("url")
        ));
    }
    let (recent_queries, impact) = managed_impact(src, w.kind, &name, body_in.is_some());
    let impact = with_cascade(impact, &also_groups);
    Ok(ManagedPlan {
        name,
        before,
        after,
        body,
        recent_queries,
        impact,
        warnings,
        also,
        candidate: merged,
        redirect,
        node: None,
        hidden_by_file: false,
    })
}

/// REQ: OPS-014 (ADR-903 §2, decision 4) — for a write to an entry the files also define: each
/// credential field the files set inline or by file is carried over from them when the body
/// leaves it out (`Some(body)` returned), and a body that sets, drops or replaces one, or a
/// `DELETE` that would hide such an entry, is refused (409 `set_by_file`).
fn set_by_file(
    w: &ManagedWrite,
    name: &str,
    file: &wrendns_config::Config,
    entries: &crate::managed::Entries,
    body: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, Problem> {
    let (kind, in_files, overridden) = match w.kind {
        ManagedKind::AlertDestination => (
            "alert_destination",
            named_json(&file.alerts.destination, name),
            entries.alert_destinations.iter().any(|(n, _)| n == name),
        ),
        _ => return Ok(None),
    };
    let Some(in_files) = in_files else {
        return Ok(None);
    };
    let held = wrendns_config::secret_refs::set_by_file(kind, &in_files);
    let refused = |field: &str, how: &str| {
        Problem::new(
            Code::SetByFile,
            format!(
                "`{name}`'s {field} is set by the configuration files ({how}), which win: it can't be set, replaced or removed here"
            ),
        )
        .hint("Change it in the configuration file, or leave it out of the request (it is kept as the files set it).")
    };
    let Some(body) = body else {
        // Removing what the API stored brings the files' entry back; hiding it would drop the
        // files' credential.
        return match held.first() {
            Some(f) if !overridden => Err(refused(f.field, f.file)),
            _ => Ok(None),
        };
    };
    if held.is_empty() {
        return Ok(None);
    }
    let mut out = body.clone();
    wrendns_config::secret_refs::carry_file_credentials(kind, &in_files, &mut out)
        .map_err(|f| refused(f.field, f.file))?;
    Ok(Some(out))
}

/// REQ: OPS-014, CLU-010 (ADR-903 "Mixed versions") — a write that adds a `*_ref` the entry
/// didn't have: members older than 0.8.0 don't know the field and refuse the configuration
/// version that carries it (keeping their last good one until upgraded), so the answer names them.
fn mixed_version_warning(
    src: &Sources,
    kind: ManagedKind,
    before: Option<&serde_json::Value>,
    body: Option<&serde_json::Value>,
) -> Option<String> {
    let k = match kind {
        ManagedKind::AlertDestination => "alert_destination",
        _ => return None,
    };
    let body = body?;
    let set = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    let adds = wrendns_config::secret_refs::fields_of(k)
        .any(|f| set(body.get(f.reference)) && !set(before.and_then(|b| b.get(f.reference))));
    if !adds {
        return None;
    }
    let older: Vec<String> = src
        .cluster
        .as_ref()?
        .members()
        .into_iter()
        .filter(|m| !crate::forward::version_at_least(&m.version, crate::forward::MARKERS_SINCE))
        .map(|m| {
            let who = if m.site.is_empty() { m.node_id } else { m.site };
            let v = if m.version.is_empty() {
                "version unknown".to_owned()
            } else {
                m.version
            };
            format!("{who} ({v})")
        })
        .collect();
    (!older.is_empty()).then(|| {
        format!(
            "Members older than 0.8.0 don't know `*_ref` fields: they refuse the configuration version this makes and keep their last good one until upgraded ({}).",
            older.join(", ")
        )
    })
}

/// REQ: OPS-014 (ADR-903 §2, §4) — the references an entry body makes to stored secrets: each
/// must name one this node stores (422 `secret_missing`), and a reference changed to a secret
/// that an entry of another kind uses is audited as `credential.redirect` (the detail returned).
pub(crate) fn secret_references(
    src: &Sources,
    w: &ManagedWrite,
    name: &str,
    current: &wrendns_config::Config,
    body: &serde_json::Value,
) -> Result<Option<serde_json::Value>, Problem> {
    let kind = match w.kind {
        ManagedKind::AlertDestination => "alert_destination",
        ManagedKind::Router => "router",
        ManagedKind::OidcProvider => "oidc_provider",
        ManagedKind::Sink => "sink",
        _ => return Ok(None),
    };
    let before = match w.kind {
        ManagedKind::Router => named_json(&current.router, name),
        ManagedKind::Sink => current
            .telemetry
            .all_sinks()
            .find(|s| s.name.as_str() == name)
            .and_then(|s| serde_json::to_value(s).ok()),
        ManagedKind::OidcProvider => current
            .auth
            .oidc
            .provider
            .iter()
            .chain(&current.auth.oidc.managed_provider)
            .find(|p| p.id.as_str() == name)
            .and_then(|p| serde_json::to_value(p).ok()),
        _ => named_json(&current.alerts.destination, name),
    };
    let used = wrendns_config::secret_refs::references(current);
    let mut redirect = None;
    for f in wrendns_config::secret_refs::fields_of(kind) {
        let Some(secret) = body
            .get(f.reference)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        if !src.secrets.exists(secret) {
            return Err(Problem::new(
                Code::SecretMissing,
                format!(
                    "`{}`: no stored secret is named `{secret}` on this node",
                    f.reference
                ),
            )
            .hint("Set the secret first (Settings → Integrations & secrets), then name it here."));
        }
        let was = before
            .as_ref()
            .and_then(|b| b.get(f.reference))
            .and_then(serde_json::Value::as_str);
        let others: Vec<&str> = used
            .iter()
            .filter(|r| r.name == secret && r.kind != kind)
            .map(|r| r.kind)
            .collect();
        if was != Some(secret) && !others.is_empty() && redirect.is_none() {
            redirect = Some(serde_json::json!({
                "kind": kind,
                "name": name,
                "field": f.reference,
                "from": was,
                "to": secret,
                "secretUsedBy": others,
            }));
        }
    }
    Ok(redirect)
}

/// REQ: API-014, CLU-010 (T23.2) — [`crate::credential_rules::check_write`] for a write to an
/// upstream, alert destination or list: the entry in effect, the files' entry, and the body to
/// store (markers restored).
fn credential_rules(
    w: &ManagedWrite,
    name: &str,
    file: &wrendns_config::Config,
    current: &wrendns_config::Config,
    body: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, Problem> {
    let (before, in_files) = match w.kind {
        ManagedKind::Upstream => (
            named_json(&current.upstream, name),
            named_json(&file.upstream, name),
        ),
        ManagedKind::AlertDestination => (
            named_json(&current.alerts.destination, name),
            named_json(&file.alerts.destination, name),
        ),
        ManagedKind::List => (
            named_json(&current.list, name),
            named_json(&file.list, name),
        ),
        _ => return Ok(None),
    };
    crate::credential_rules::check_write(
        &crate::credential_rules::WriteCheck {
            kind: crate::redact::api_kind(w.kind),
            name,
            before: before.as_ref(),
            file: in_files.as_ref(),
            after: body,
            role: w.role,
            agent: w.agent.as_deref(),
        },
        &crate::credential_rules::PathRules::of(file),
    )
}

impl ApiBackend {
    /// REQ: FLT-017 — a running pod's address for a Kubernetes workload reference
    /// (`namespace/kind/name`), so a read can ask "as if from one of its pods".
    fn pod_address(&self, given: &str) -> Option<IpAddr> {
        let t = self.src.pipeline.workloads.load();
        crate::kubernetes::workload_ref(given, &t).and_then(|text| {
            t.by_text(&text).and_then(|w| {
                w.pods
                    .iter()
                    .filter(|p| p.deleted_s.is_none())
                    .find_map(|p| p.ips.first().copied())
            })
        })
    }

    /// REQ: FLT-006, API-010 (T24.30) — the policy of `subject` now.
    fn policy_of(
        &self,
        subject: &crate::policy_view::Subject,
    ) -> wrendns_api::policy_api::ClientPolicy {
        let cfg = self.src.config.load();
        let now = crate::pipeline::unix_now();
        self.src
            .pipeline
            .with_explain_state(|st| crate::policy_view::build(st, &cfg, subject, now))
    }

    /// REQ: FLT-006, API-010 (T24.30, ADR-996) — who a policy read is for: a workload (as one of its
    /// pods), an address, or a configured device, which is probed with the keys it is matched by
    /// (its address if it has one or the neighbor table or the routers know one, else a stand-in
    /// with its MAC) so the identification is the one a query from it would get.
    fn policy_subject(&self, given: &str) -> Result<crate::policy_view::Subject, Problem> {
        use wrendns_config::MatchKey;
        let subject = |ip, mac, client_id, wanted, stand_in| crate::policy_view::Subject {
            asked: given.to_owned(),
            ip,
            mac,
            client_id,
            wanted_device: wanted,
            stand_in,
            observed: false,
        };
        if let Some(ip) = self.pod_address(given) {
            return Ok(subject(ip, None, None, None, false));
        }
        if let Ok(ip) = given.parse::<IpAddr>() {
            return Ok(subject(ip, None, None, None, false));
        }
        let cfg = self.src.config.load();
        let c = cfg
            .client
            .iter()
            .find(|c| c.name.as_str().eq_ignore_ascii_case(given))
            .ok_or_else(|| {
                Problem::not_found(format!(
                    "`{given}` is neither an address, a workload nor a named device"
                ))
                .hint("Give a device's name as on the Clients page, or its IP address.")
            })?;
        let keys: Vec<MatchKey> = c
            .match_keys
            .iter()
            .filter_map(|k| MatchKey::parse(k.as_str()).ok())
            .collect();
        let mac = keys.iter().find_map(|k| match k {
            MatchKey::Mac(m) => Some(*m),
            _ => None,
        });
        let client_id = keys.iter().find_map(|k| match k {
            MatchKey::ClientId(i) => Some(i.clone()),
            _ => None,
        });
        let state = self.src.pipeline.current();
        let clients = &state.policy.clients;
        let ip = keys
            .iter()
            .find_map(|k| match k {
                MatchKey::Ip(ip) => Some(*ip),
                _ => None,
            })
            .or_else(|| mac.and_then(|m| self.src.pipeline.neighbors.address_of(m)))
            .or_else(|| {
                keys.iter().find_map(|k| match k {
                    MatchKey::Hostname(h) => clients.router_name_addresses(h).into_iter().min(),
                    _ => None,
                })
            });
        // A network range names no single address: like a MAC-only device, it is a stand-in (its
        // group depends on the member's address). It is probed at a member address (the range's
        // first host), never at the range's own address, and the result compared with the device.
        let wanted = Some(c.name.to_string());
        let member = keys.iter().find_map(|k| match k {
            MatchKey::Cidr(c) => Some(member_of(c)),
            _ => None,
        });
        if ip.is_none()
            && mac.is_none()
            && client_id.is_none()
            && let Some(m) = member
        {
            return Ok(subject(m, None, None, wanted, true));
        }
        Ok(match ip {
            Some(ip) => subject(ip, None, client_id, wanted, false),
            // No address to read it at: the MAC (or client ID) says who it is.
            None => subject(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                mac,
                client_id,
                wanted,
                true,
            ),
        })
    }
}

/// A member address of a network (its first host; the address itself for a host route).
fn member_of(c: &wrendns_config::Cidr) -> IpAddr {
    match c.addr {
        IpAddr::V4(a) if c.prefix < 32 => IpAddr::V4(std::net::Ipv4Addr::from(
            (u32::from(a) & u32::MAX.checked_shl(32 - u32::from(c.prefix)).unwrap_or(0))
                .saturating_add(1),
        )),
        IpAddr::V6(a) if c.prefix < 128 => IpAddr::V6(std::net::Ipv6Addr::from(
            (u128::from(a)
                & u128::MAX
                    .checked_shl(128 - u32::from(c.prefix))
                    .unwrap_or(0))
            .saturating_add(1),
        )),
        a => a,
    }
}

impl ApiBackend {
    /// Top-list entries for the API: client names and groups (`client_labels`), and the
    /// clients' split by status (REQ: OBS-004).
    fn top_items(
        &self,
        kind: TopKind,
        tops: Vec<(
            wrendns_telemetry::topk::Top<String>,
            Option<wrendns_telemetry::agg::ClientStatus>,
        )>,
    ) -> Vec<TopItem> {
        tops.into_iter()
            .map(|(t, s)| {
                let (name, groups) = self.client_labels(kind, &t.key);
                TopItem {
                    key: t.key,
                    name,
                    groups,
                    count: t.count,
                    error_bound: t.error,
                    by_status: s.map(|s| wrendns_api::model::ClientStatusCounts {
                        blocked: s.blocked,
                        cached: s.cached,
                        forwarded: s.forwarded,
                    }),
                }
            })
            .collect()
    }

    /// For a client row of a top list: its device name and the groups that apply to it now.
    fn client_labels(&self, kind: TopKind, key: &str) -> (Option<String>, Vec<String>) {
        let Some(ip) = (kind == TopKind::Clients)
            .then(|| key.parse::<IpAddr>().ok())
            .flatten()
        else {
            return (None, Vec::new());
        };
        let state = self.src.pipeline.current();
        let clients = &state.policy.clients;
        // REQ: FLT-017 — a workload's key: its name, and its group (else the default's).
        if wrendns_telemetry::workload::is_key(&mapped(ip)) {
            let t = self.src.pipeline.workloads.load();
            let name = t.key_name(&mapped(ip)).map(str::to_owned);
            let group = t
                .by_key(&mapped(ip))
                .and_then(|w| w.group.as_deref().map(str::to_owned))
                .unwrap_or_else(|| "default".to_owned());
            return (name, vec![group]);
        }
        let id = clients.identify(
            ip,
            None,
            None,
            &self.src.pipeline.neighbors,
            &self.src.pipeline.workloads,
        );
        (
            // REQ: CLU-002 (T8.2, T8.3) — an unnamed device by the name its router, mDNS, or a
            // peer knows, as the query log names it (`device_name` checks the configured name
            // first).
            clients
                .client(id)
                .map(|c| c.name.to_string())
                .or_else(|| device_name(&self.src, mapped(ip))),
            clients
                .group_names(id)
                .iter()
                .map(ToString::to_string)
                .collect(),
        )
    }

    /// A group's index by name, or a 400 naming the groups that exist.
    fn group_index(&self, name: &str) -> Result<u16, Problem> {
        let policy = &self.src.pipeline.current().policy;
        let groups = policy.clients.groups();
        groups
            .iter()
            .position(|g| &*g.name == name)
            .and_then(|i| u16::try_from(i).ok())
            .ok_or_else(|| {
                Problem::invalid(format!("`group`: no group named `{name}`")).hint(format!(
                    "Groups: {}.",
                    groups
                        .iter()
                        .map(|g| g.name.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })
    }

    /// REQ: CLU-003 — a replica that follows the primary takes configuration only from it;
    /// writes go to the primary (forwarded automatically once T5.7 lands).
    pub(crate) fn replica_read_only(&self) -> Option<Problem> {
        let cfg = self.src.config.load_full();
        // ADR-048 — under a GitOps authority, configuration changes go to Git on every node.
        if let Some(c) = &self.src.cluster
            && c.identity.reload().meta.config_authority == "gitops"
        {
            return Some(gitops_problem());
        }
        let m = crate::replication::applied(&cfg)?;
        let at = self
            .src
            .cluster
            .as_ref()
            .and_then(|c| c.connected_primary())
            .unwrap_or_else(|| format!("node {}", m.primary));
        Some(
            Problem::new(
                wrendns_api::problem::Code::Conflict,
                "this node is a cluster replica: its configuration comes from the primary",
            )
            .hint(format!(
                "make this change on the primary ({at}); it reaches every node within seconds"
            )),
        )
    }

    /// REQ: API-014, CLU-003 (ADR-048 amended by the owner 2026-12-02) - the one write the Git
    /// refusal lets through: a `DELETE` of a stored telemetry sink or OTLP export that this node
    /// itself left out at load because its URL counts as holding a credential, on the primary
    /// whose own configuration comes from Git. It removes a stored credential and changes nothing
    /// Git manages. Decided from the node's own left-out list in its configuration, never from the
    /// request (which supplies only the kind, the name and that it deletes): a sink that runs, a
    /// sink the files define, an entry left out for another reason (over the limit of sinks, no
    /// URL, any other validation reason), any `PUT` (a replacing one too) and every other kind
    /// stay refused, and so does every node that is not that primary (a replica, an emergency
    /// primary). The role is checked before this, as for any sink write (admin). This is the quick
    /// refusal: [`Self::do_write_managed`] decides it again under the write lock from the stored
    /// rows ([`left_out_for_a_credential`]).
    pub(crate) fn git_allows_left_out_delete(&self, w: &ManagedWrite) -> bool {
        if w.body.is_some() || !matches!(w.kind, ManagedKind::Sink | ManagedKind::Otlp) {
            return false;
        }
        let Some(c) = &self.src.cluster else {
            return false;
        };
        if c.identity.reload().meta.config_authority != "gitops"
            || c.role().0 != wrendns_cluster::node::Role::Primary
        {
            return false;
        }
        let file = self.src.file_config.load();
        let cfg = self.src.config.load();
        if crate::replication::applied(&cfg).is_some() || !crate::replication::gitops_capable(&file)
        {
            return false;
        }
        left_out_for_a_credential(&cfg, w.kind, &w.name)
    }

    fn managed_names_of(&self, kind: &str) -> Vec<String> {
        self.src
            .auth
            .get()
            .and_then(|a| a.state().managed(kind).ok())
            .map(|m| m.into_iter().map(|e| e.name).collect())
            .unwrap_or_default()
    }

    pub(crate) fn list_local_names(&self) -> Vec<LocalName> {
        let api = self.managed_names_of(crate::managed::RECORD);
        let cfg = self.src.config.load();
        let mut out: Vec<LocalName> = Vec::new();
        for r in &cfg.record {
            let rec = RecordInput {
                rtype: r.rtype.to_ascii_uppercase(),
                value: r.value.to_string(),
                ttl: r.ttl,
                node_only: r.node_only,
            };
            match out
                .iter_mut()
                .find(|n| n.name.eq_ignore_ascii_case(&r.name))
            {
                Some(n) => n.records.push(rec),
                None => out.push(LocalName {
                    name: r.name.to_ascii_lowercase(),
                    records: vec![rec],
                    source: if api.iter().any(|a| a.eq_ignore_ascii_case(&r.name)) {
                        "api".into()
                    } else {
                        "file".into()
                    },
                    managed_by: None,
                }),
            }
        }
        // REQ: API-906 (T31.20, §7.3) — surface companion-managed A/AAAA records read-only on the
        // Names page (`Managed by companion <label>`).
        for c in &cfg.companion {
            if c.record != wrendns_config::CompanionRecord::Managed || c.address.is_empty() {
                continue;
            }
            let Some(host) = c.upstream_host() else {
                continue;
            };
            if out.iter().any(|n| n.name.eq_ignore_ascii_case(&host)) {
                continue;
            }
            let records = c
                .address
                .iter()
                .map(|ip| RecordInput {
                    rtype: match ip {
                        std::net::IpAddr::V4(_) => "A".into(),
                        std::net::IpAddr::V6(_) => "AAAA".into(),
                    },
                    value: ip.to_string(),
                    ttl: Some(300),
                    node_only: false,
                })
                .collect();
            out.push(LocalName {
                name: host,
                records,
                source: "companion".into(),
                managed_by: Some(c.label.to_string()),
            });
        }
        out
    }

    pub(crate) fn list_forwards(&self) -> Vec<ForwardInfo> {
        let api = self.managed_names_of(crate::managed::FORWARD);
        let cfg = self.src.config.load();
        // A member's servers: its URL, or (REQ: DNS-022) a stub zone's addresses.
        let servers_of = |name: &str| {
            cfg.upstream
                .iter()
                .find(|u| u.name.as_str() == name)
                .map(|u| {
                    if u.recursive.stub_zone.is_some() {
                        let a = &u.recursive.stub_servers;
                        (
                            a.iter().map(ToString::to_string).collect(),
                            Some((
                                u.recursive.allow_local_servers,
                                u.recursive.allow_private_servers,
                            )),
                        )
                    } else {
                        (vec![u.url.to_string()], None)
                    }
                })
        };
        let mut out = Vec::new();
        for r in &cfg.route {
            // Per-group or per-type routes aren't "send this domain" routes, unless the API made
            // them (REQ: DNS-010, T27.7: the forward form sets them).
            let made_here = r
                .match_suffix
                .iter()
                .any(|s| api.iter().any(|a| a.eq_ignore_ascii_case(s)));
            if (!r.match_group.is_empty() || !r.match_qtype.is_empty()) && !made_here {
                continue;
            }
            let members: Vec<StubMember> = cfg
                .upstream_group
                .iter()
                .find(|g| g.name == r.upstream_group)
                .map(|g| g.members.iter().filter_map(|m| servers_of(m)).collect())
                .unwrap_or_default();
            let stub = !members.is_empty() && members.iter().all(|(_, s)| s.is_some());
            // REQ: DNS-902 — the stub zone's allowances (REQ: DNS-022).
            // Shown only when every stub member has it (a hand-written group whose members
            // differ is never shown wider than its narrowest member).
            let allow_local = stub && members.iter().all(|(_, s)| s.is_some_and(|a| a.0));
            let allow_private = stub && members.iter().all(|(_, s)| s.is_some_and(|a| a.1));
            let servers: Vec<String> = members.into_iter().flat_map(|(v, _)| v).collect();
            for d in &r.match_suffix {
                out.push(ForwardInfo {
                    domain: d.to_ascii_lowercase(),
                    servers: servers.clone(),
                    stub,
                    allow_local_servers: allow_local,
                    allow_private_servers: allow_private,
                    source: if api.iter().any(|a| a.eq_ignore_ascii_case(d)) {
                        "api".into()
                    } else {
                        "file".into()
                    },
                    match_group: r.match_group.iter().map(ToString::to_string).collect(),
                    match_qtype: r.match_qtype.iter().map(ToString::to_string).collect(),
                    dnssec_nta: r.dnssec_nta,
                    node_only: r.node_only,
                });
            }
        }
        out
    }

    #[allow(clippy::too_many_lines)] // plan, dry run, store, apply: one path
    pub(crate) fn do_write_managed(
        &self,
        w: ManagedWrite,
    ) -> BoxFuture<Result<ConfigChange, Problem>> {
        let src = Arc::clone(&self.src);
        let dry_run = w.dry_run;
        // REQ: API-014 (ADR-048 amended 2026-12-02) - a left-out sink or export the Git primary
        // removes was never in Git: nothing to keep there.
        let left_out_delete = self.git_allows_left_out_delete(&w);
        let work: BoxFuture<Result<ConfigChange, Problem>> = Box::pin(async move {
            // REQ: API-002, API-010 (ADR-040) — one change at a time: the plan below is
            // checked against what the store then changes, and the result is applied before
            // the next write looks (two writes planned on the same snapshot could each be
            // valid and together not: the reload would then fall back to the files alone).
            let one_at_a_time = src.config_writes.lock().await;
            let state = src
                .auth
                .get()
                .map(|a| Arc::clone(a.state()))
                .ok_or_else(|| Problem::unavailable("the state database isn't open yet"))?;
            let (plan, current) = {
                let (src, state, w) = (Arc::clone(&src), Arc::clone(&state), w.clone());
                tokio::task::spawn_blocking(move || {
                    let current = state
                        .config_version()
                        .map_err(|e| Problem::internal(e.to_string()))?;
                    enforce_custom_role_managed(&src, &state, &w, current)?;
                    // REQ: API-014, CLU-003 (ADR-048 amended 2026-12-02, review of 2026-12-02) -
                    // the exception decided again here, under the write lock, from what the
                    // plan merges (the files and the stored rows), not from the configuration
                    // loaded earlier: a row stored since (a clean one) is refused as Git's.
                    if left_out_delete {
                        let merged = crate::managed::merge(
                            &src.file_config.load_full(),
                            &crate::managed::entries(&state),
                        );
                        if !merged.is_ok_and(|m| left_out_for_a_credential(&m, w.kind, &w.name)) {
                            return Err(gitops_problem());
                        }
                    }
                    plan_managed(&src, &state, &w).map(|p| (p, current))
                })
                .await
                .map_err(|e| Problem::internal(format!("request worker failed: {e}")))??
            };
            // T7.5 — on a Git-managed node, what to add to Git to keep the change.
            // REQ: API-014 — from the redacted body and entry: never a credential's value.
            // REQ: API-014 (ADR-1129) - the delete of a stored sink that a file sink hides changes
            // nothing Git holds either: the file's sink stays.
            let hidden_delete = plan.hidden_by_file;
            let keep_in_git = (src.config.load().cluster.config_source.as_str() == "gitops"
                && !left_out_delete
                && !hidden_delete)
                .then(|| {
                    let body = crate::redact::body(w.kind, w.body.as_ref());
                    let after = crate::redact::body(w.kind, plan.after.as_ref());
                    let text = keep_in_git(w.kind, &plan.name, body.as_ref(), after.as_ref());
                    if text.contains(wrendns_config::credentials::MARKER) {
                        format!("{}{text}", crate::redact::GIT_NOTE)
                    } else {
                        text
                    }
                });
            let change = |applied, version| {
                let mut c = ConfigChange {
                    applied,
                    config_version: version,
                    before: plan.before.clone(),
                    after: plan.after.clone(),
                    recent_queries: plan.recent_queries,
                    impact: plan.impact.clone(),
                    warnings: plan.warnings.clone(),
                    keep_in_git: keep_in_git.clone(),
                    simulation: None,
                    node: plan.node.clone(),
                };
                // REQ: API-014 — the answer, and so both audit records and the stored
                // idempotency response, carry no credential.
                crate::redact::change(w.kind, &mut c);
                c
            };
            if w.dry_run {
                if let Some(v) = w.expect
                    && v != current
                {
                    return Err(version_conflict(current));
                }
                let mut out = change(false, current);
                // REQ: OBS-024 — `simulate`: what the change would have done to the logged
                // queries (after the version check: a stale plan isn't worth replaying).
                // Other writes needn't wait for the replay.
                drop(one_at_a_time);
                if let Some(opts) = &w.simulate {
                    let baseline = Arc::new(
                        crate::managed::merge(&plan_files(&src), &crate::managed::entries(&state))
                            .map_err(|errs| Problem::internal(errs.join("; ")))?,
                    );
                    let candidate = Arc::new(plan.candidate.clone());
                    out.simulation =
                        crate::simulate::simulate(&src, baseline, candidate, opts).await?;
                }
                return Ok(out);
            }
            let stored = {
                let (state, w, name, body, also) = (
                    Arc::clone(&state),
                    w.clone(),
                    plan.name.clone(),
                    plan.body.clone(),
                    plan.also.clone(),
                );
                tokio::task::spawn_blocking(move || {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let kind = kind_name(w.kind);
                    // REQ: API-002 (T9.22) — what the change also needs, first; the version
                    // check applies to the first write.
                    let mut expect = w.expect;
                    // REQ: OBS-007, API-905 (T40.13, review) - the node's entry is replaced or removed
                    // only if nothing was stored since the plan read it.
                    if w.kind == ManagedKind::TelemetryDnstap && expect.is_none() {
                        expect = Some(current);
                    }
                    // REQ: FLT-902 (T24.29): a group and its devices go in one transaction, so
                    // the version moves once and nothing is half-applied.
                    if w.kind == ManagedKind::GroupSources {
                        let mut rows: Vec<(&str, &str, &str)> = also
                            .iter()
                            .filter_map(|(k, n, b)| Some((*k, n.as_str(), b.as_deref()?)))
                            .collect();
                        if let Some(b) = &body {
                            rows.push((kind, name.as_str(), b.as_str()));
                        }
                        return state.put_managed_batch(&rows, expect, now, &w.by);
                    }
                    let mut last = None;
                    for (k, n, b) in &also {
                        let r = match b {
                            Some(b) => state.put_managed(k, n, b, None, expect, now, &w.by),
                            None => state.delete_managed(k, n, expect),
                        };
                        last = Some(r?);
                        expect = None;
                    }
                    // REQ: OBS-007, API-905 (T40.13) - the dnstap settings have no row of their own: the
                    // node's entry (in `also`) is the whole change, and a change that leaves it as it
                    // is writes nothing.
                    if w.kind == ManagedKind::TelemetryDnstap {
                        return match last {
                            Some(v) => Ok(v),
                            None => match state.config_version() {
                                Ok(v) if w.expect.is_some_and(|e| e != v) => {
                                    Err(ManagedError::VersionConflict { current: v })
                                }
                                other => other.map_err(ManagedError::State),
                            },
                        };
                    }
                    match &body {
                        Some(b) => state.put_managed(kind, &name, b, None, expect, now, &w.by),
                        None => state.delete_managed(kind, &name, expect),
                    }
                })
                .await
                .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
            };
            let version = stored.map_err(|e| match e {
                ManagedError::VersionConflict { current } => version_conflict(current),
                ManagedError::NotFound { .. } => Problem::not_found(e.to_string()),
                ManagedError::State(e) => Problem::internal(e.to_string()),
            })?;
            provenance(&w.by, version);
            // REQ: API-014 (ADR-1118, reviews of 2026-12-01 and 2026-12-02) - a stored sink or OTLP
            // export that was removed or replaced may have held a credential: its old bytes leave
            // state.db and its WAL now, not at the next checkpoint. The checkpoint waits at most
            // 100 ms for another connection (`checkpoint_brief`), so a reader elsewhere does not
            // hold this answer or other API calls; one it kept from finishing is owed and run
            // again by the periodic tick ([`retry_owed_checkpoint`]) and at the next such write.
            if matches!(w.kind, ManagedKind::Sink | ManagedKind::Otlp)
                && (plan.before.is_some() || state.checkpoint_owed())
            {
                let state = Arc::clone(&state);
                let done = tokio::task::spawn_blocking(move || state.checkpoint_brief()).await;
                note_checkpoint(done.map_err(|e| e.to_string()));
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            let applied = src.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false);
            if !applied {
                return Err(Problem::internal(
                    "the change was saved but couldn't be applied; the server log says why",
                ));
            }
            // REQ: API-014 (T23.2, ADR-903 §4) — an admin sent a credential somewhere new: its
            // own audit record (the `credential_redirected` alert reads it), made here where the
            // change is applied, so a change forwarded from a replica gets one too. The change's
            // `<kind>.put` record says how its author signed in.
            if let (Some(detail), Some(auth)) = (&plan.redirect, src.auth.get()) {
                auth.record(
                    &wrendns_api::auth::Actor::system(&w.by),
                    crate::credential_rules::REDIRECT_ACTION,
                    &plan.name,
                    detail,
                );
            }
            Ok(change(true, version))
        });
        detach_write(dry_run, work)
    }
}

/// REQ: CLU-003, ADR-048 - the refusal of a configuration write under the Git authority.
pub(crate) fn gitops_problem() -> Problem {
    Problem::new(
        wrendns_api::problem::Code::GitopsManaged,
        "this cluster's configuration comes from Git",
    )
    .hint("change it in the Git repository; every node follows within seconds of the primary applying it")
}

/// REQ: API-014, CLU-003 (ADR-048 amended by the owner 2026-12-02) - in `cfg`, the stored sink
/// `name` (or the stored OTLP export) is left out and its URL counts as holding a credential by
/// the existing rule (`credentials::redact_url` finds one: for a sink in its `url` or `address`,
/// for the export in its `endpoint`); a sink that runs or that the files define is not.
pub(crate) fn left_out_for_a_credential(
    cfg: &wrendns_config::Config,
    kind: ManagedKind,
    name: &str,
) -> bool {
    let holds = |u: Option<&wrendns_config::SafeString>| {
        u.is_some_and(|u| wrendns_config::credentials::redact_url(u.as_str()).is_some())
    };
    let t = &cfg.telemetry;
    match kind {
        ManagedKind::Sink => {
            t.managed_sink_left_out.iter().any(|(s, _)| {
                s.name.as_str() == name && (holds(s.url.as_ref()) || holds(s.address.as_ref()))
            }) && !t.managed_sink.iter().any(|s| s.name.as_str() == name)
                && !t.sink.iter().any(|s| s.name.as_str() == name)
        }
        ManagedKind::Otlp => {
            t.managed_otlp.is_none()
                && t.managed_otlp_left_out
                    .as_ref()
                    .is_some_and(|(o, _)| holds(o.endpoint.as_ref()))
        }
        _ => false,
    }
}

/// REQ: API-014 (ADR-1118, review of 2026-12-02) - what a checkpoint after a sink or OTLP
/// change answered: one that did not finish is said once (it stays owed in the state database and
/// is run again), an error each time.
fn note_checkpoint(done: Result<wrendns_store::state::Result<bool>, String>) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match done {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "sinks: the state database could not be checkpointed yet (another connection was reading it): the old sink or export may stay in state.db and state.db-wal until the database is free; it is tried again every few seconds"
                );
            }
        }
        Ok(Err(e)) => tracing::warn!("sinks: the state WAL could not be checkpointed: {e}"),
        Err(e) => tracing::warn!("sinks: the state WAL checkpoint failed: {e}"),
    }
}

/// REQ: API-014 (ADR-1118, review of 2026-12-02) - runs the checkpoint a sink or OTLP change still
/// owes (another connection kept it from finishing), from the node's periodic tick
/// (`annotations::spawn`). Blocking: call it off the runtime's workers.
pub(crate) fn retry_owed_checkpoint(src: &crate::http::Sources) {
    let Some(auth) = src.auth.get() else {
        return;
    };
    let state = auth.state();
    if state.checkpoint_owed() {
        note_checkpoint(Ok(state.checkpoint_brief()));
    }
}

/// REQ: CLU-013 - runs a configuration write to its end (commit, reload, answer, the write lock
/// released) whether or not the client is still connected: a request future that is dropped
/// mid-write would otherwise release the lock before the reload, or leave a committed change
/// with no reload. A dry run stores nothing and is cancelled with its request.
pub(crate) fn detach_write<T: Send + 'static>(
    dry_run: bool,
    work: BoxFuture<Result<T, Problem>>,
) -> BoxFuture<Result<T, Problem>> {
    if dry_run {
        return work;
    }
    Box::pin(async move {
        tokio::spawn(work)
            .await
            .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))
    })
}

/// REQ: OBS-033 — the change about to be applied came from `by` and is configuration
/// version `version`: for its `config.applied` marker.
pub(crate) fn provenance(by: &str, version: u64) {
    if let Some(a) = crate::annotations::get() {
        a.set_provenance(crate::annotations::Provenance {
            source: wrendns_api::annotations_api::source_of(by).to_owned(),
            actor: Some(by.to_owned()),
            seq: Some(version),
            filter_version: None,
        });
    }
}

/// A stable color for a group without one (ADR-050): the brand's group colors, `flock-1` to
/// `flock-5` (Day) by position among the configured groups, then `flock-other`, which `default`
/// takes too (REQ: API-005, DOC-006; T33.6, ADR-1040; brand/tokens.json). Colors don't shift when
/// a group's stats change. The web UI shows each in its Night value in the dark theme.
fn palette(i: usize, name: &str) -> String {
    const FLOCK: [&str; 5] = ["#226fb3", "#d55c13", "#894d97", "#33903c", "#a63f66"];
    const OTHER: &str = "#5b6b7c";
    if name == "default" {
        OTHER.into()
    } else {
        FLOCK.get(i).copied().unwrap_or(OTHER).into()
    }
}

#[cfg(test)]
mod palette_tests {
    use super::palette;

    /// REQ: API-005 — groups take the brand's flock in order, then flock-other (T33.6, ADR-1040).
    #[test]
    fn api_005_groups_take_the_flock_in_order_then_other() {
        let tokens: serde_json::Value =
            serde_json::from_str(include_str!("../../../brand/tokens.json"))
                .expect("brand/tokens.json");
        let day = |n: &str| {
            tokens["color"]["tokens"]
                .as_array()
                .and_then(|a| a.iter().find(|t| t["name"] == n))
                .and_then(|t| t["value"]["light"].as_str())
                .map(str::to_owned)
        };
        for i in 0..5 {
            assert_eq!(
                Some(palette(i, "g")),
                day(&format!("flock-{}", i + 1)),
                "group {i}"
            );
        }
        assert_eq!(Some(palette(5, "g")), day("flock-other"));
        assert_eq!(Some(palette(0, "default")), day("flock-other"));
    }
}

impl ApiBackend {
    /// REQ: OBS-007, API-905 (T40.13) - this node's own dnstap view, and whether it has an entry.
    fn dnstap_view_of(&self) -> Option<(crate::dnstap_plan::View, bool)> {
        let state = self.src.auth.get().map(|a| Arc::clone(a.state()))?;
        Some(crate::dnstap_plan::own_view(&self.src, &state))
    }

    /// `Ok` when `name` is a configured group (pauses are kept by name, so a typo would pause
    /// nobody without saying so).
    fn known_group(&self, name: &str) -> Result<(), Problem> {
        let policy = &self.src.pipeline.current().policy;
        if policy.clients.groups().iter().any(|g| &*g.name == name) {
            Ok(())
        } else {
            Err(Problem::invalid(format!("`group`: no group `{name}`"))
                .hint("GET /api/v1/groups lists them."))
        }
    }
}

/// REQ: API-002 (T7.5, ADR-069) — the configuration TOML that makes an API change permanent in
/// Git: the section(s) to add (from what the request set), or which block to remove.
/// REQ: DNS-014, OBS-022 — `[ratelimit]` and `[exclusions]` are one table each, not arrays, and
/// there is nothing to remove: a revert just makes the configuration's own apply again.
fn singleton_in_git(
    head: &str,
    section: &str,
    set: bool,
    after: Option<&serde_json::Value>,
) -> String {
    match after {
        Some(a) if set => {
            let mut root = toml::Table::new();
            // REQ: DNS-019, DNS-023 (M1) — TOML has no null: an unset field (`ddr_name`,
            // `device_domain`) is left out, as the file would leave it out.
            if let Ok(toml::Value::Table(t)) = toml::Value::try_from(without_nulls(a)) {
                root.insert(section.to_owned(), toml::Value::Table(t));
            }
            format!("{head}{}", toml::to_string(&root).unwrap_or_default())
        }
        _ => format!(
            "# Nothing to change in Git: the configuration's own [{section}] applies again.\n"
        ),
    }
}

/// `v` with every `null` object member removed (recursively): TOML has no null.
fn without_nulls(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => serde_json::Value::Object(
            m.iter()
                .filter(|(_, x)| !x.is_null())
                .map(|(k, x)| (k.clone(), without_nulls(x)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[allow(clippy::too_many_lines)] // one branch per kind of entry
fn keep_in_git(
    kind: ManagedKind,
    name: &str,
    body: Option<&serde_json::Value>,
    after: Option<&serde_json::Value>,
) -> String {
    let section = match kind {
        ManagedKind::Record => "record",
        ManagedKind::Forward => "route",
        ManagedKind::Zone => "zone",
        ManagedKind::Location => "location",
        ManagedKind::DnsProvider => "dns_provider",
        ManagedKind::DynamicDns => "dynamic_dns",
        ManagedKind::PublicName => "public_name",
        ManagedKind::Certificate => "certificate",
        ManagedKind::DhcpPool => "dhcp.pool",
        ManagedKind::DhcpReservation => "dhcp.reservation",
        ManagedKind::Rule => "rule",
        ManagedKind::Upstream => "upstream",
        ManagedKind::UpstreamGroup => "upstream_group",
        ManagedKind::List => "list",
        ManagedKind::Group | ManagedKind::GroupSources => "group",
        ManagedKind::AlertDestination => "alerts.destination",
        ManagedKind::AlertRule => "alerts.rule",
        ManagedKind::Router => "router",
        ManagedKind::OidcProvider => "auth.oidc.provider",
        ManagedKind::Sink => "telemetry.sink",
        ManagedKind::Otlp => "telemetry.otlp",
        ManagedKind::Schedule => "schedule",
        ManagedKind::AnomalyMute => "anomaly_mute",
        ManagedKind::RateLimit => "ratelimit",
        ManagedKind::Exclusions => "exclusions",
        ManagedKind::Simulate => "simulate",
        ManagedKind::Map => "map",
        ManagedKind::Rollout => "cluster.rollout",
        ManagedKind::KubernetesMap => "kubernetes.map",
        ManagedKind::Special => "special",
        ManagedKind::Local => "local",
        ManagedKind::Clients => "clients",
        ManagedKind::Discovery => "discovery",
        ManagedKind::Cmdb => "cmdb",
        ManagedKind::CmdbFeed => "cmdb_feed",
        ManagedKind::Identify => "identify",
        ManagedKind::Cache => "cache",
        ManagedKind::Support => "support",
        ManagedKind::Updates => "updates",
        ManagedKind::Dnssec => "dnssec",
        ManagedKind::Filter => "filter",
        ManagedKind::Drill => "drill",
        ManagedKind::Access => "access",
        ManagedKind::Slo => "slo",
        ManagedKind::Probe => "probe",
        ManagedKind::UpstreamCheck => "upstream_check",
        ManagedKind::Edns => "edns",
        ManagedKind::Assistant => "assistant",
        ManagedKind::TelemetryAnomaly => "telemetry.anomaly",
        ManagedKind::TelemetryQlog => "telemetry.qlog",
        ManagedKind::TelemetryMetrics => "telemetry.metrics",
        ManagedKind::TelemetryDnstap => "telemetry.dnstap",
    };
    let head = "# Add to the configuration in Git (with the Helm chart: under `config:`).\n";
    // REQ: FLT-017 — a map rule: `[[kubernetes.map]]`, or a label on the namespace or pod.
    if kind == ManagedKind::KubernetesMap {
        let Some(a) = after.filter(|_| body.is_some()) else {
            return format!(
                "# Remove the [[kubernetes.map]] rule `{name}` from the configuration in Git.\n"
            );
        };
        let mut out = String::from(head);
        if let Ok(toml::Value::Table(rule)) = toml::Value::try_from(a) {
            let mut kube = toml::Table::new();
            kube.insert(
                "map".into(),
                toml::Value::Array(vec![toml::Value::Table(rule)]),
            );
            let mut root = toml::Table::new();
            root.insert("kubernetes".into(), toml::Value::Table(kube));
            if let Ok(s) = toml::to_string(&root) {
                out.push_str(&s);
            }
        }
        out.push_str("# Or label the namespace: kubectl label namespace <namespace> wrendns.com/group=<group>\n");
        return out;
    }
    if matches!(
        kind,
        ManagedKind::RateLimit
            | ManagedKind::Exclusions
            | ManagedKind::Simulate
            | ManagedKind::Map
            | ManagedKind::Rollout
            | ManagedKind::Special
            | ManagedKind::Local
            | ManagedKind::Clients
            | ManagedKind::Discovery
            | ManagedKind::Cmdb
            | ManagedKind::CmdbFeed
            | ManagedKind::Identify
            | ManagedKind::Slo
            | ManagedKind::Probe
            | ManagedKind::UpstreamCheck
            | ManagedKind::Edns
            | ManagedKind::Assistant
            | ManagedKind::TelemetryAnomaly
            | ManagedKind::TelemetryQlog
            | ManagedKind::TelemetryMetrics
            | ManagedKind::TelemetryDnstap
            | ManagedKind::Filter
    ) {
        return singleton_in_git(head, section, body.is_some(), after);
    }
    let Some(body) = body else {
        return if after.is_some() {
            format!(
                "# Nothing to change in Git: the configuration's own [[{section}]] `{name}` applies again.\n"
            )
        } else {
            format!("# Remove the [[{section}]] `{name}` from the configuration in Git.\n")
        };
    };
    // Tables to render under `section`: one per record, the request's fields otherwise.
    let tables: Vec<(&str, serde_json::Value)> = match kind {
        ManagedKind::Record => body
            .get("records")
            .and_then(serde_json::Value::as_array)
            .map(|rs| {
                rs.iter()
                    .map(|r| {
                        let mut t = r.clone();
                        if let Some(o) = t.as_object_mut() {
                            o.insert("name".into(), name.into());
                        }
                        ("record", t)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        ManagedKind::Forward => {
            let group = crate::managed::forward_group(name);
            let servers: Vec<String> = body
                .get("servers")
                .and_then(serde_json::Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(|s| s.as_str().map(crate::managed::server_url))
                        .collect()
                })
                .unwrap_or_default();
            let stub = body
                .get("stub")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            // The stored entry's value (`after`, snake_case): it already holds what the request
            // said, or the stored one a re-save keeps. The request body is camelCase and is
            // not read for these.
            let flag = |k: &str| {
                after
                    .and_then(|a| a.get(k))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            };
            let (mut t, members): (Vec<(&str, serde_json::Value)>, Vec<String>) = if stub {
                // REQ: DNS-022 — one recursive upstream that starts at the zone's servers.
                let up = crate::managed::stub_upstream_name(&group);
                let addrs: Vec<String> = servers
                    .iter()
                    .filter_map(|s| crate::managed::stub_addr(s).map(|a| a.to_string()))
                    .collect();
                // REQ: DNS-902 — the stub zone's allowances stay in the exported section.
                let mut rec = serde_json::json!({ "stub_zone": name, "stub_servers": addrs });
                for k in ["allow_local_servers", "allow_private_servers"] {
                    if flag(k) {
                        rec[k] = true.into();
                    }
                }
                (
                    vec![(
                        "upstream",
                        serde_json::json!({ "name": up, "url": "recursive://", "recursive": rec }),
                    )],
                    vec![up],
                )
            } else {
                (
                    servers
                        .iter()
                        .enumerate()
                        .map(|(i, url)| {
                            (
                                "upstream",
                                serde_json::json!({ "name": format!("{group}#{}", i + 1), "url": url }),
                            )
                        })
                        .collect(),
                    (1..=servers.len()).map(|i| format!("{group}#{i}")).collect(),
                )
            };
            t.push((
                "upstream_group",
                serde_json::json!({ "name": group, "members": members, "strategy": "failover" }),
            ));
            t.push(("route", serde_json::json!({ "match_suffix": [name], "upstream_group": group, "dnssec_nta": true })));
            t
        }
        ManagedKind::Rule => after.map(|a| vec![("rule", a.clone())]).unwrap_or_default(),
        _ => {
            let mut t = body.clone();
            if let Some(o) = t.as_object_mut() {
                // `name` first, as people write it.
                let mut ordered = serde_json::Map::new();
                ordered.insert("name".into(), name.into());
                for (k, v) in o.iter().filter(|(k, _)| *k != "name") {
                    ordered.insert(k.clone(), v.clone());
                }
                *o = ordered;
            }
            vec![(section, t)]
        }
    };
    let mut out = String::from(head);
    for (sec, t) in tables {
        let mut root = toml::Table::new();
        let Ok(toml::Value::Table(table)) = toml::Value::try_from(&t) else {
            continue;
        };
        root.insert(
            sec.to_owned(),
            toml::Value::Array(vec![toml::Value::Table(table)]),
        );
        if let Ok(s) = toml::to_string(&root) {
            out.push_str(&s);
        }
    }
    out
}

/// REQ: DNS-006 (T6.15) — `[cache]` as the API shows it.
fn cache_settings(c: &wrendns_config::CacheConfig) -> wrendns_api::model::CacheSettings {
    wrendns_api::model::CacheSettings {
        max_bytes: c.max_bytes.bytes(),
        max_entries: (c.max_entries > 0).then_some(u64::from(c.max_entries)),
        min_ttl_seconds: c.min_ttl,
        max_ttl_seconds: c.max_ttl,
        negative_ttl_max_seconds: c.negative_ttl_max,
        servfail_ttl_seconds: c.servfail_ttl,
        serve_stale: c.serve_stale,
        stale_max_age_seconds: c.stale_max_age,
        stale_answer_wait_ms: Some(c.stale_answer_client_timeout_ms),
        prefetch: c.prefetch,
        prefetch_threshold_percent: c.prefetch_threshold_pct,
        prefetch_min_hits: c.prefetch_min_hits,
        persist: c.persist,
    }
}

/// The queries and blocks of the last 24 hours, by the groups' numbers.
struct GroupDay([Vec<u64>; 2]);

impl GroupDay {
    fn of(agg: &wrendns_telemetry::Aggregates, now: u64) -> Self {
        let mut day = Self(Default::default());
        for (_, c) in agg.series(Resolution::Minute, now.saturating_sub(86_400), now + 60) {
            for (sum, counts) in day.0.iter_mut().zip([&c.groups, &c.group_blocked]) {
                sum.resize(sum.len().max(counts.len()), 0);
                for (x, n) in sum.iter_mut().zip(counts) {
                    *x += u64::from(*n);
                }
            }
        }
        day
    }

    /// REQ: OBS-004 (ADR-1206) — a group's queries, blocks, and devices of this hour. Nothing for one
    /// that shares the column of "other".
    fn told(&self, agg: &wrendns_telemetry::Aggregates, group: &str) -> [u64; 3] {
        let shared = wrendns_telemetry::groups::OTHER;
        let Some(number) = agg.groups().number(group).filter(|n| *n < shared) else {
            return [0; 3];
        };
        let sum = |v: &Vec<u64>| v.get(usize::from(number)).copied().unwrap_or(0);
        let devices = agg.group_devices(HourSel::Current, number);
        let devices = u64::try_from(devices).unwrap_or(0);
        [sum(&self.0[0]), sum(&self.0[1]), devices]
    }
}

/// Count buckets as API time buckets (groups by the names their numbers stand for, ADR-1206).
fn time_buckets(src: &Sources, series: Vec<(u64, Counts)>) -> Vec<TimeBucket> {
    let groups = src.pipeline.telemetry.groups().names();
    let ups = src.pipeline.telemetry.upstreams().names();
    series
        .into_iter()
        .map(|(start, c)| {
            let mut b = TimeBucket {
                start_unix_seconds: start,
                total: c.total,
                upstream_queries: c.upstreams.iter().sum(),
                upstream_failures: c.upstream_failures,
                slow: c.slow,
                ..TimeBucket::default()
            };
            for (i, s) in Status::ALL.iter().enumerate() {
                if c.status[i] > 0 {
                    b.by_status.insert(s.label().to_owned(), c.status[i]);
                }
            }
            for (i, n) in c.qtype.iter().enumerate() {
                if *n > 0 {
                    let key = QTYPES.get(i).map_or("other", |(_, name)| name);
                    b.by_qtype.insert(key.to_owned(), *n);
                }
            }
            for (i, n) in c.rcode.iter().enumerate() {
                if *n > 0 {
                    let key = if i == N_RCODE - 1 {
                        "other".to_owned()
                    } else {
                        rcode_name(u8::try_from(i).unwrap_or(u8::MAX))
                    };
                    b.by_rcode.insert(key, *n);
                }
            }
            // ADR-050 — by group (number → name; numbers past the table are "other").
            for (i, n) in c.groups.iter().enumerate() {
                if *n > 0 {
                    let key = groups.get(i).cloned().unwrap_or_else(|| "other".into());
                    *b.by_group.entry(key).or_default() += n;
                }
            }
            for (i, n) in c.group_blocked.iter().enumerate() {
                if *n > 0 {
                    let key = groups.get(i).cloned().unwrap_or_else(|| "other".into());
                    *b.blocked_by_group.entry(key).or_default() += n;
                }
            }
            // T6.16 — stored buckets carry groups by name.
            for g in &c.named_groups {
                if g.total > 0 {
                    *b.by_group.entry(g.name.to_string()).or_default() += g.total;
                }
                if g.blocked > 0 {
                    *b.blocked_by_group.entry(g.name.to_string()).or_default() += g.blocked;
                }
            }
            if let Some(bad) = c.bad.as_deref() {
                bad_maps(&mut b, bad, &ups);
            }
            if let Some(lat) = c.lat.as_deref() {
                lat_rows(&mut b, lat, &ups);
            }
            if let Some(flow) = c.flow.as_deref() {
                flow_map(&mut b, flow, &groups, &ups);
            }
            b
        })
        .collect()
}

/// REQ: OBS-030 — a bucket's latency rows: by path label, and `upstream:<name>` (live buckets by
/// number through `ups`, stored ones by name).
fn lat_rows(b: &mut TimeBucket, lat: &wrendns_telemetry::agg::Lat, ups: &[String]) {
    for (p, row) in wrendns_telemetry::Path::ALL.iter().zip(&lat.by_path) {
        if row.iter().any(|n| *n > 0) {
            b.latency_hist.insert(p.label().to_owned(), row.to_vec());
        }
    }
    let mut add = |key: String, row: &[u32]| {
        let into = b
            .latency_hist
            .entry(key)
            .or_insert_with(|| vec![0; row.len()]);
        for (x, y) in into.iter_mut().zip(row) {
            *x += y;
        }
    };
    for (i, row) in lat.by_upstream.iter().enumerate() {
        if i > 0 && row.iter().any(|n| *n > 0) {
            let name = ups
                .get(i)
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| "other".into());
            add(format!("upstream:{name}"), row);
        }
    }
    for (k, row) in &lat.named_upstream {
        add(format!("upstream:{k}"), row);
    }
}

/// The name of a bucket's response-code column (the last holds every higher code).
fn rcode_column(i: usize) -> String {
    if i >= N_RCODE - 1 {
        "other".to_owned()
    } else {
        rcode_name(u8::try_from(i).unwrap_or(u8::MAX))
    }
}

/// REQ: OBS-032 — a bucket's flow joints as `gs:<group>/<status>`, `sr:<status>/<rcode>`,
/// `su:<status>/<upstream>`, `ur:<upstream>/<rcode>` (live buckets through this node's group and
/// upstream tables; stored ones carry names and rcode numbers).
fn flow_map(
    b: &mut TimeBucket,
    flow: &wrendns_telemetry::agg::Flow,
    groups: &[String],
    ups: &[String],
) {
    use wrendns_telemetry::agg::{Joint, flow_unkey};
    let status = |i: usize| Status::ALL.get(i).map_or("other", |s| s.label());
    let named = |v: &[String], i: usize| {
        v.get(i)
            .filter(|n| !n.is_empty())
            .cloned()
            .unwrap_or_else(|| "other".into())
    };
    for (k, n) in &flow.live {
        let key = match flow_unkey(*k) {
            (Joint::GroupStatus, g, s) => format!("gs:{}/{}", named(groups, g), status(s)),
            (Joint::StatusRcode, s, r) => format!("sr:{}/{}", status(s), rcode_column(r)),
            (Joint::StatusUpstream, s, u) => format!("su:{}/{}", status(s), named(ups, u)),
            (Joint::UpstreamRcode, u, r) => format!("ur:{}/{}", named(ups, u), rcode_column(r)),
        };
        *b.flow.entry(key).or_default() += n;
    }
    for (k, n) in &flow.named {
        let key = match (k.split_at_checked(3), k.rsplit_once('/')) {
            (Some(("sr:" | "ur:", _)), Some((head, code))) => match code.parse::<usize>() {
                Ok(r) => format!("{head}/{}", rcode_column(r)),
                Err(_) => continue,
            },
            _ => k.to_string(),
        };
        *b.flow.entry(key).or_default() += n;
    }
}

/// REQ: OBS-027 — a bucket's bad answers as the API's maps: statuses by label, upstreams by name
/// (live buckets by number through this node's upstream table, `ups`; stored ones carry names), and
/// slow answers' response codes by name.
fn bad_maps(b: &mut TimeBucket, bad: &wrendns_telemetry::agg::Bad, ups: &[String]) {
    for (i, s) in Status::ALL.iter().enumerate() {
        if bad.servfail_status[i] > 0 {
            b.servfail_by_status
                .insert(s.label().to_owned(), bad.servfail_status[i]);
        }
        if bad.slow_status[i] > 0 {
            b.slow_by_status
                .insert(s.label().to_owned(), bad.slow_status[i]);
        }
    }
    for (i, n) in bad.slow_rcode.iter().enumerate() {
        if *n > 0 {
            let key = if i == N_RCODE - 1 {
                "other".to_owned()
            } else {
                rcode_name(u8::try_from(i).unwrap_or(u8::MAX))
            };
            *b.slow_by_rcode.entry(key).or_default() += n;
        }
    }
    let name = |i: usize| -> String {
        if i == 0 {
            "none".to_owned()
        } else {
            ups.get(i)
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| "other".into())
        }
    };
    for (i, n) in bad.servfail_upstream.iter().enumerate() {
        if *n > 0 {
            *b.servfail_by_upstream.entry(name(i)).or_default() += n;
        }
    }
    for (i, n) in bad.slow_upstream.iter().enumerate() {
        if *n > 0 {
            *b.slow_by_upstream.entry(name(i)).or_default() += n;
        }
    }
    for (k, n) in &bad.named_servfail_upstream {
        *b.servfail_by_upstream.entry(k.to_string()).or_default() += n;
    }
    for (k, n) in &bad.named_slow_upstream {
        *b.slow_by_upstream.entry(k.to_string()).or_default() += n;
    }
}

#[cfg(test)]
mod keep_in_git_tests {
    use super::*;

    /// REQ: API-002 (T7.5) — the TOML that keeps an API change in Git.
    #[test]
    fn api_002_keep_in_git_toml() {
        let up = keep_in_git(
            ManagedKind::Upstream,
            "quad9",
            Some(
                &serde_json::json!({ "url": "tls://9.9.9.9", "tls_server_name": "dns.quad9.net" }),
            ),
            None,
        );
        assert!(up.contains("[[upstream]]\nname = \"quad9\"\n"), "{up}");
        assert!(up.contains("url = \"tls://9.9.9.9\""), "{up}");
        let parsed: toml::Table = toml::from_str(&up).unwrap();
        assert_eq!(
            parsed["upstream"][0]["tls_server_name"].as_str(),
            Some("dns.quad9.net")
        );
        let rec = keep_in_git(
            ManagedKind::Record,
            "nas.home",
            Some(&serde_json::json!({ "records": [{ "type": "A", "value": "192.168.1.10" }] })),
            None,
        );
        let parsed: toml::Table = toml::from_str(&rec).unwrap();
        assert_eq!(parsed["record"][0]["name"].as_str(), Some("nas.home"));
        let fwd = keep_in_git(
            ManagedKind::Forward,
            "corp.example",
            Some(&serde_json::json!({ "servers": ["10.0.0.53"] })),
            None,
        );
        let parsed: toml::Table = toml::from_str(&fwd).unwrap();
        assert_eq!(
            parsed["route"][0]["upstream_group"].as_str(),
            Some("forward:corp.example")
        );
        assert_eq!(
            parsed["upstream"][0]["url"].as_str(),
            Some("udp://10.0.0.53")
        );
        // REQ: DNS-022 — a stub forward is one recursive upstream with the stub fields.
        let stub = keep_in_git(
            ManagedKind::Forward,
            "corp.example",
            Some(&serde_json::json!({ "servers": ["10.0.0.53"], "stub": true })),
            None,
        );
        let parsed: toml::Table = toml::from_str(&stub).unwrap();
        let up = &parsed["upstream"][0];
        assert_eq!(up["url"].as_str(), Some("recursive://"));
        assert_eq!(up["recursive"]["stub_zone"].as_str(), Some("corp.example"));
        assert_eq!(
            parsed["upstream_group"][0]["members"][0].as_str(),
            Some("forward:corp.example#stub")
        );
        // ...and the stored entry and the change it shows keep the flag.
        let f = forward_of(
            &serde_json::json!({ "servers": ["10.0.0.53"], "stub": true }),
            "corp.example",
            None,
        )
        .unwrap();
        assert!(f.stub);
        assert_eq!(forward_json("corp.example", &f)["stub"], true);
        let plain = forward_of(
            &serde_json::json!({ "servers": ["10.0.0.53"] }),
            "corp.example",
            None,
        )
        .unwrap();
        assert_eq!(forward_json("corp.example", &plain)["stub"], false);
        // REQ: DNS-010 (T27.7) — the limits a forward stores default to "all", on, off.
        assert_eq!(plain.match_group.len() + plain.match_qtype.len(), 0);
        assert!(plain.dnssec_nta && !plain.node_only);
        assert!(
            forward_of(
                &serde_json::json!({ "servers": ["tls://10.0.0.53"], "stub": true }),
                "corp.example",
                None
            )
            .is_err()
        );
        let gone = keep_in_git(ManagedKind::List, "ads", None, None);
        assert!(gone.starts_with("# Remove the [[list]] `ads`"), "{gone}");
        let back = keep_in_git(ManagedKind::List, "ads", None, Some(&serde_json::json!({})));
        assert!(back.contains("Nothing to change in Git"), "{back}");
    }

    /// REQ: DNS-902 — an allowance needs a matching server: asking for one with none listed is
    /// refused, and a stored one a re-save leaves unmentioned is dropped when the servers no
    /// longer include one, so no hidden allowance stays stored.
    #[test]
    fn dns_902_forward_allowance_needs_a_matching_server() {
        let set = forward_of(
            &serde_json::json!({ "servers": ["127.0.0.1"], "stub": true,
                "allowLocalServers": true }),
            "corp.example",
            None,
        )
        .unwrap();
        assert!(set.allow_local_servers);
        // The server changes to a public-range one; the request does not mention the flag.
        let moved = forward_of(
            &serde_json::json!({ "servers": ["203.0.113.5"], "stub": true }),
            "corp.example",
            Some(&set),
        )
        .unwrap();
        assert!(
            !moved.allow_local_servers,
            "dropped with no loopback server"
        );
        // Asking for it outright with none listed is refused, for both allowances.
        for (key, server) in [
            ("allowLocalServers", "10.0.0.53"),
            ("allowPrivateServers", "203.0.113.5"),
            ("allowLocalServers", "203.0.113.5"),
        ] {
            let body = serde_json::json!({ "servers": [server], "stub": true, key: true });
            let e = forward_of(&body, "corp.example", None).unwrap_err();
            assert!(format!("{e:?}").contains(key), "{key} {server}: {e:?}");
        }
        // A private one is accepted with a private server, and dropped when it goes.
        let private = forward_of(
            &serde_json::json!({ "servers": ["10.0.0.53"], "stub": true,
                "allowPrivateServers": true }),
            "corp.example",
            None,
        )
        .unwrap();
        assert!(private.allow_private_servers && !private.allow_local_servers);
        let gone = forward_of(
            &serde_json::json!({ "servers": ["203.0.113.5"], "stub": true }),
            "corp.example",
            Some(&private),
        )
        .unwrap();
        assert!(!gone.allow_private_servers);
        // The Git text reads the stored entry's flag (the request's keys are camelCase).
        let git = keep_in_git(
            ManagedKind::Forward,
            "corp.example",
            Some(&serde_json::json!({ "servers": ["127.0.0.1"], "stub": true,
                "allowLocalServers": true })),
            Some(&forward_json("corp.example", &set)),
        );
        assert!(git.contains("allow_local_servers = true"), "{git}");
    }

    /// REQ: DNS-902 — a stub forward's allowances default off, are stored when given, are kept by
    /// a re-save that does not mention them, and are refused on a plain forward.
    #[test]
    fn dns_902_forward_allowances_are_stored_and_kept() {
        let f = forward_of(
            &serde_json::json!({ "servers": ["10.0.0.53"], "stub": true }),
            "corp.example",
            None,
        )
        .unwrap();
        assert!(!f.allow_local_servers && !f.allow_private_servers);
        let body = serde_json::json!({ "servers": ["127.0.0.1"], "stub": true,
            "allowLocalServers": true });
        let set = forward_of(&body, "corp.example", None).unwrap();
        assert!(set.allow_local_servers && !set.allow_private_servers);
        assert_eq!(
            forward_json("corp.example", &set)["allow_local_servers"],
            true
        );
        let resave = forward_of(
            &serde_json::json!({ "servers": ["127.0.0.2"], "stub": true }),
            "corp.example",
            Some(&set),
        )
        .unwrap();
        assert!(resave.allow_local_servers, "a re-save keeps the allowance");
        let off = forward_of(
            &serde_json::json!({ "servers": ["127.0.0.1"], "stub": true,
                "allowLocalServers": false }),
            "corp.example",
            Some(&set),
        )
        .unwrap();
        assert!(!off.allow_local_servers, "an explicit false turns it off");
        let plain_after = forward_of(
            &serde_json::json!({ "servers": ["10.0.0.53"] }),
            "corp.example",
            Some(&set),
        )
        .unwrap();
        assert!(!plain_after.allow_local_servers, "a plain forward has none");
        assert!(
            forward_of(
                &serde_json::json!({ "servers": ["10.0.0.53"], "allowPrivateServers": true }),
                "corp.example",
                None
            )
            .is_err(),
            "allowances on a plain forward are refused"
        );
        let git = keep_in_git(
            ManagedKind::Forward,
            "corp.example",
            Some(&serde_json::json!({ "servers": ["127.0.0.1"], "stub": true })),
            Some(&forward_json("corp.example", &set)),
        );
        let parsed: toml::Table = toml::from_str(&git).unwrap();
        assert_eq!(
            parsed["upstream"][0]["recursive"]["allow_local_servers"].as_bool(),
            Some(true),
            "{git}"
        );
    }
}

#[cfg(test)]
mod upstream_group_tests {
    use super::*;

    fn cfg(toml: &str) -> wrendns_config::Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config
    }

    /// REQ: UPS-007 (T9.25) — an upstream group in use by a client group or a route can't be
    /// removed; one nothing uses can, and so can reverting an override of the files' entry.
    #[test]
    fn ups_007_upstream_group_in_use() {
        let c = cfg(r#"[[upstream]]
name = "a"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "default"
members = ["a"]
[[upstream_group]]
name = "family"
members = ["a"]
[[upstream_group]]
name = "spare"
members = ["a"]
[[route]]
match_suffix = ["home.arpa"]
upstream_group = "family"
[[group]]
name = "kids"
upstreams = "family"
"#);
        let none = crate::managed::Entries::default();
        let err = upstream_group_in_use("family", &c, &none, &c).unwrap_err();
        let text = format!("{err:?}");
        assert!(
            text.contains("in use by group `kids` and 1 route"),
            "{text}"
        );
        assert!(upstream_group_in_use("spare", &c, &none, &c).is_ok());
        let mut overridden = crate::managed::Entries::default();
        let g = c
            .upstream_group
            .iter()
            .find(|g| g.name.as_str() == "family")
            .unwrap();
        overridden
            .upstream_groups
            .push(("family".into(), crate::managed::Ovr::Set(g.clone())));
        assert!(upstream_group_in_use("family", &c, &overridden, &c).is_ok());
    }
}

#[cfg(test)]
mod stale_tests {
    use super::*;

    /// REQ: OBS-023 (T12.3) — an enabled URL list unchanged for its limit (the list's, else
    /// `[filter]`'s) is stale by whole days; 0 turns it off; files, inline rules, disabled
    /// lists, and lists never downloaded aren't.
    #[test]
    fn obs_023_stale_days() {
        let now = crate::pipeline::unix_now();
        let filter = wrendns_config::FilterConfig::default();
        let list = |url: bool, own: Option<u32>| wrendns_config::FilterList {
            name: wrendns_config::SafeString::new("x".to_owned()).unwrap(),
            url: url.then(|| {
                wrendns_config::SafeString::new("https://l.example/x".to_owned()).unwrap()
            }),
            path: None,
            rules: Vec::new(),
            kind: wrendns_config::ListKind::Block,
            format: wrendns_config::ListFormat::Auto,
            match_mode: wrendns_config::ListMatch::Subtree,
            enabled: true,
            mode: wrendns_config::ListMode::Enforce,
            refresh_secs: None,
            max_bytes: None,
            stale_after_days: own,
        };
        let days = |d: u64| Some(now - d * 86_400 - 60);
        assert_eq!(stale_days(&filter, &list(true, None), days(31)), Some(31));
        assert_eq!(stale_days(&filter, &list(true, None), days(29)), None);
        assert_eq!(stale_days(&filter, &list(true, Some(7)), days(8)), Some(8));
        assert_eq!(stale_days(&filter, &list(true, Some(0)), days(400)), None);
        assert_eq!(
            stale_days(&filter, &list(false, None), days(400)),
            None,
            "not a URL list"
        );
        assert_eq!(
            stale_days(&filter, &list(true, None), None),
            None,
            "never downloaded"
        );
        let mut off = list(true, None);
        off.enabled = false;
        assert_eq!(stale_days(&filter, &off, days(400)), None);
    }
}

#[cfg(test)]
mod ratelimit_tests {
    use super::*;

    fn file(extra: &str) -> wrendns_config::Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", extra)
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config
    }

    /// REQ: DNS-014 (review 01 q1) — a write replaces the files' `[ratelimit]` as a whole (fields
    /// left out take the defaults), reports before and after, and a DELETE brings the files'
    /// back; there is nothing to delete until something was stored.
    #[test]
    fn dns_014_rate_limit_override_and_revert() {
        let f = file("[ratelimit]\nqueries = 100\nwindow_secs = 30\n");
        let mut entries = crate::managed::Entries::default();

        let err = singleton_change(ManagedKind::RateLimit, &f, &mut entries, None).unwrap_err();
        assert_eq!(err.status, 404, "nothing stored yet");

        let put = singleton_change(
            ManagedKind::RateLimit,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "queries": 5000, "action": "drop" })),
        )
        .unwrap();
        assert_eq!(put.before["queries"], 100, "the file's value");
        assert_eq!(put.after["queries"], 5000);
        assert_eq!(
            put.after["window_secs"], 60,
            "left out: the default, not the file's 30"
        );
        assert_eq!(put.merged.ratelimit.queries, 5000);
        let stored: wrendns_config::RateLimitConfig =
            serde_json::from_str(&put.body.unwrap()).unwrap();
        assert_eq!(stored.queries, 5000);
        assert!(entries.ratelimit.is_some());

        let back = singleton_change(ManagedKind::RateLimit, &f, &mut entries, None).unwrap();
        assert!(back.body.is_none(), "deleting stores nothing");
        assert_eq!(back.before["queries"], 5000);
        assert_eq!(
            back.after["queries"], 100,
            "the file's section applies again"
        );
        assert!(entries.ratelimit.is_none());
    }

    /// REQ: DNS-014 — a section that wouldn't be valid is refused with the reason, and so is a
    /// field that doesn't exist.
    #[test]
    fn dns_014_rate_limit_is_validated() {
        let f = file("");
        let mut entries = crate::managed::Entries::default();
        let bad = singleton_change(
            ManagedKind::RateLimit,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "ipv4_prefix": 33 })),
        )
        .unwrap_err();
        assert!(bad.detail.contains("ipv4_prefix"), "{}", bad.detail);
        let zero = singleton_change(
            ManagedKind::RateLimit,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "enabled": true, "queries": 0 })),
        )
        .unwrap_err();
        assert!(zero.detail.contains("queries"), "{}", zero.detail);
        let typo = singleton_change(
            ManagedKind::RateLimit,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "querys": 5 })),
        )
        .unwrap_err();
        assert!(typo.detail.contains("querys"), "{}", typo.detail);
    }

    /// REQ: DNS-014 — what to keep in Git is one `[ratelimit]` table.
    #[test]
    fn dns_014_rate_limit_keep_in_git() {
        let after = serde_json::json!({ "enabled": true, "queries": 5000, "window_secs": 60 });
        let toml = keep_in_git(
            ManagedKind::RateLimit,
            "default",
            Some(&serde_json::json!({ "queries": 5000 })),
            Some(&after),
        );
        let parsed: toml::Table = toml::from_str(&toml).unwrap();
        assert_eq!(parsed["ratelimit"]["queries"].as_integer(), Some(5000));
        let gone = keep_in_git(ManagedKind::RateLimit, "default", None, Some(&after));
        assert!(gone.contains("Nothing to change in Git"), "{gone}");
    }

    /// REQ: OBS-022 (T12.1) — the exclusions are set and reverted like the rate limit: the
    /// toggle and both lists, validated (a bad name or client is refused), and kept in Git as
    /// one `[exclusions]` table; the exclusions the aggregator gets follow the toggle.
    #[test]
    fn obs_022_exclusions_override_toggle_and_revert() {
        let f = file("[exclusions]\nnames = [\"ntp.org\"]\n");
        let mut entries = crate::managed::Entries::default();
        assert_eq!(
            singleton_change(ManagedKind::Exclusions, &f, &mut entries, None)
                .unwrap_err()
                .status,
            404
        );
        let put = singleton_change(
            ManagedKind::Exclusions,
            &f,
            &mut entries,
            Some(&serde_json::json!({
                "names": ["connectivitycheck.gstatic.com", "*.ntp.org"],
                "clients": ["192.168.1.10", "10.20.0.0/24"]
            })),
        )
        .unwrap();
        assert_eq!(put.before["names"], serde_json::json!(["ntp.org"]));
        assert_eq!(put.merged.exclusions.clients.len(), 2);
        assert!(crate::server::exclusions(&put.merged).is_some());
        let off = singleton_change(
            ManagedKind::Exclusions,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "enabled": false, "names": ["ntp.org"] })),
        )
        .unwrap();
        assert!(!off.merged.exclusions.enabled);
        assert!(
            crate::server::exclusions(&off.merged).is_none(),
            "off: nothing excluded, lists kept"
        );
        for bad in [
            serde_json::json!({ "names": ["not a name"] }),
            serde_json::json!({ "clients": ["300.1.1.1"] }),
        ] {
            assert!(
                singleton_change(ManagedKind::Exclusions, &f, &mut entries, Some(&bad)).is_err(),
                "{bad}"
            );
        }
        let back = singleton_change(ManagedKind::Exclusions, &f, &mut entries, None).unwrap();
        assert_eq!(back.after["names"], serde_json::json!(["ntp.org"]));
        let after = serde_json::json!({ "enabled": true, "names": ["ntp.org"], "clients": [] });
        let toml = keep_in_git(
            ManagedKind::Exclusions,
            "default",
            Some(&after),
            Some(&after),
        );
        let parsed: toml::Table = toml::from_str(&toml).unwrap();
        assert_eq!(
            parsed["exclusions"]["names"].as_array().map(Vec::len),
            Some(1)
        );
    }

    /// REQ: OBS-901 (T26.2, ADR-958) — `[map]` is set and reverted like the exclusions: a body
    /// replaces the section (fields left out take their defaults), an out-of-range value is
    /// refused with its field named, the toggle drops the sampler, and it is kept in Git as one
    /// `[map]` table. The sampler's slow threshold follows `[slo] latency_ms` until set.
    #[test]
    fn obs_901_map_settings_override_toggle_and_revert() {
        let f = file("[map]\nevent_rate = 300\n[slo]\nlatency_ms = 100\n");
        let mut entries = crate::managed::Entries::default();
        assert_eq!(
            singleton_change(ManagedKind::Map, &f, &mut entries, None)
                .unwrap_err()
                .status,
            404,
            "nothing stored: the file's settings are in effect"
        );
        let put = singleton_change(
            ManagedKind::Map,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "event_rate": 500, "error_pct": 40, "warn_latency_ms": 50 })),
        )
        .unwrap();
        assert_eq!(put.before["event_rate"], 300);
        assert_eq!(put.merged.map.event_rate, 500);
        assert_eq!(put.merged.map.min_sample, 20, "left out: the default");
        let s = crate::server::map_sampler(&put.merged).expect("on");
        assert_eq!((s.event_rate, s.slow_us), (500, 50_000));
        // Without its own threshold the sampler follows the objective.
        let follow = singleton_change(
            ManagedKind::Map,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "event_rate": 500 })),
        )
        .unwrap();
        assert_eq!(
            crate::server::map_sampler(&follow.merged).map(|s| s.slow_us),
            Some(100_000)
        );
        let off = singleton_change(
            ManagedKind::Map,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "enabled": false })),
        )
        .unwrap();
        assert!(
            crate::server::map_sampler(&off.merged).is_none(),
            "off: the aggregator keeps no window"
        );
        for (bad, field) in [
            (serde_json::json!({ "event_rate": 5 }), "map.event_rate"),
            (serde_json::json!({ "min_sample": 0 }), "map.min_sample"),
            (serde_json::json!({ "warn_error_pct": 50 }), "map.error_pct"),
            (
                serde_json::json!({ "warn_slow_pct": 101 }),
                "map.warn_slow_pct",
            ),
            (serde_json::json!({ "speed": 1 }), "speed"),
        ] {
            let e = singleton_change(ManagedKind::Map, &f, &mut entries, Some(&bad)).unwrap_err();
            assert!(e.detail.contains(field), "{bad}: {}", e.detail);
        }
        let back = singleton_change(ManagedKind::Map, &f, &mut entries, None).unwrap();
        assert_eq!(back.after["event_rate"], 300, "the file's again");
        let after = serde_json::json!({ "enabled": true, "event_rate": 300, "min_sample": 20 });
        let toml = keep_in_git(ManagedKind::Map, "default", Some(&after), Some(&after));
        let parsed: toml::Table = toml::from_str(&toml).unwrap();
        assert_eq!(parsed["map"]["event_rate"].as_integer(), Some(300));
    }

    /// REQ: OBS-902 (T26.4, ADR-959 section 2) - `[map.geoip]` is checked at the edge: the source
    /// is HTTPS, a pin is a SHA-256, the home country is two letters; a body that leaves the section
    /// out keeps the one in effect; and the section is kept in Git as a `[map.geoip]` table.
    #[test]
    fn obs_902_geoip_settings_validate_keep_and_render() {
        let f = file(
            "[map]
event_rate = 300
",
        );
        let mut entries = crate::managed::Entries::default();
        for (bad, field) in [
            (
                serde_json::json!({ "geoip": { "source_url": "http://mirror.lan/x.gz" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "https://user:pw@mirror.lan/x.gz" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "ftp://mirror.lan/x.gz" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "https://mirror.lan/x.gz?token=abc" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "https://mirror.lan/x.gz#frag" } }),
                "map.geoip.source_url",
            ),
            // REQ: OBS-902 - the node reads the country CSV, gzipped: other formats and the
            // provider's city and ASN files are refused when saved.
            (
                serde_json::json!({ "geoip": { "source_url": "https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "https://download.db-ip.com/free/dbip-city-lite-2026-11.csv.gz" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "source_url": "https://mirror.lan/geo.csv" } }),
                "map.geoip.source_url",
            ),
            (
                serde_json::json!({ "geoip": { "sha256": "abc" } }),
                "map.geoip.sha256",
            ),
            (
                serde_json::json!({ "geoip": { "home_country": "NLD" } }),
                "map.geoip.home_country",
            ),
            (
                serde_json::json!({ "geoip": { "home_country": "N1" } }),
                "map.geoip.home_country",
            ),
            (serde_json::json!({ "geoip": { "turbo": true } }), "turbo"),
        ] {
            let e = singleton_change(ManagedKind::Map, &f, &mut entries, Some(&bad)).unwrap_err();
            assert!(e.detail.contains(field), "{bad}: {}", e.detail);
        }
        let digest = "ab".repeat(32);
        let on = singleton_change(
            ManagedKind::Map,
            &f,
            &mut entries,
            Some(&serde_json::json!({ "geoip": {
                "enabled": true,
                "source_url": "https://mirror.lan/geo.csv.gz",
                "sha256": digest,
                "home_country": "nl"
            } })),
        )
        .unwrap();
        let g = &on.merged.map.geoip;
        assert!(g.enabled);
        assert_eq!(
            g.source_url
                .as_ref()
                .map(wrendns_config::SafeString::as_str),
            Some("https://mirror.lan/geo.csv.gz")
        );
        assert_eq!(on.after["geoip"]["enabled"], true);
        assert_eq!(on.before["geoip"]["enabled"], false);
        // A body that leaves `geoip` out keeps the section in effect; one that names it does not.
        let body = serde_json::json!({ "event_rate": 400 });
        let kept = map_body_keeping_geoip(&body, g).unwrap();
        assert_eq!(kept["geoip"]["source_url"], "https://mirror.lan/geo.csv.gz");
        assert_eq!(kept["event_rate"], 400);
        assert!(map_body_keeping_geoip(&serde_json::json!({ "geoip": {} }), g).is_none());
        assert!(map_body_keeping_geoip(&serde_json::json!([1]), g).is_none());
        // Kept in Git as the nested table.
        let toml = keep_in_git(
            ManagedKind::Map,
            "default",
            Some(&on.after),
            Some(&on.after),
        );
        let parsed: toml::Table = toml::from_str(&toml).unwrap();
        assert_eq!(
            parsed["map"]["geoip"]["enabled"].as_bool(),
            Some(true),
            "{toml}"
        );
        assert_eq!(parsed["map"]["geoip"]["home_country"].as_str(), Some("nl"));
    }

    /// REQ: OBS-902 (T26.4, ADR-914) - an operator changing thresholds is fine; the same request
    /// that changes `geoip` is 403 naming it; an agent never changes it; a node too old to say who
    /// asked refuses it.
    #[test]
    fn obs_902_geoip_settings_are_admin_only() {
        use wrendns_api::auth::Role;
        let before = serde_json::json!({ "event_rate": 200, "geoip": { "enabled": false } });
        let same_geoip = serde_json::json!({ "event_rate": 500, "geoip": { "enabled": false } });
        let changed = serde_json::json!({ "event_rate": 200, "geoip": { "enabled": true } });
        let check = |after: &serde_json::Value, role, agent: Option<&str>| {
            crate::settings_kinds::check_admin_fields(ManagedKind::Map, &before, after, role, agent)
        };
        for role in [Role::Viewer, Role::Operator, Role::Admin] {
            assert!(
                check(&same_geoip, Some(role), None).is_ok(),
                "{role:?}: thresholds are the ordinary role's"
            );
        }
        assert!(
            check(&same_geoip, Some(Role::Operator), Some("bot")).is_ok(),
            "an agent may write the thresholds"
        );
        let e = check(&changed, Some(Role::Operator), None).unwrap_err();
        assert_eq!(e.status, 403);
        assert!(e.detail.contains("geoip"), "{}", e.detail);
        assert!(check(&changed, Some(Role::Admin), None).is_ok());
        let e = check(&changed, Some(Role::Admin), Some("bot")).unwrap_err();
        assert!(e.detail.contains("agents can't change"), "{}", e.detail);
        let e = check(&changed, None, None).unwrap_err();
        assert_eq!(e.status, 409);
    }
}

#[cfg(test)]
mod top_client_name_tests {
    use super::*;

    fn lease(ip: [u8; 4], name: &str) -> crate::devices::Lease {
        crate::devices::Lease {
            mac: String::new(),
            ip: std::net::Ipv4Addr::from(ip),
            hostname: Some(name.into()),
            expires: 0,
            router: None,
            offline: false,
            ipv6: Vec::new(),
        }
    }

    /// REQ: CLU-002 (T8.2) — Top clients names an unnamed device the way the query log does:
    /// by this node's router leases, then the names the peers know; an address nobody knows
    /// stays unnamed, and other top lists carry no client names.
    #[test]
    fn clu_002_top_clients_name_unnamed_devices() {
        let src = Arc::new(crate::http::tests::sources());
        let nas = lease([192, 168, 1, 20], "nas");
        src.pipeline
            .router_leases
            .store(Arc::new([(nas.ip, nas)].into_iter().collect()));
        let printer = lease([192, 168, 1, 30], "printer");
        let mut peers = crate::devices::Names::default();
        peers.routers.insert(printer.ip, printer);
        src.pipeline.peer_names.store(Arc::new(peers));
        let api = ApiBackend { src };
        let name = |kind, key| api.client_labels(kind, key).0;
        assert_eq!(
            name(TopKind::Clients, "192.168.1.20").as_deref(),
            Some("nas")
        );
        assert_eq!(
            name(TopKind::Clients, "192.168.1.30").as_deref(),
            Some("printer")
        );
        assert_eq!(name(TopKind::Clients, "192.168.1.40"), None);
        assert_eq!(name(TopKind::Domains, "example.com"), None);
    }
}

#[cfg(test)]
mod top_range_tests {
    use super::*;
    use wrendns_store::rollup::{Rollups, TopRow};
    use wrendns_telemetry::event::{Name, Record};

    fn query(ts_s: u64, ip: [u8; 4]) -> Record {
        Record::Query(
            wrendns_telemetry::QueryEvent {
                ts_us: ts_s * 1_000_000,
                client_ip: std::net::Ipv4Addr::from(ip).to_ipv6_mapped().octets(),
                client_ref: 0,
                numbered: 0,
                group: 0,
                qtype: 1,
                qclass: 1,
                rcode: Some(0),
                status: wrendns_telemetry::Status::Forwarded,
                proto: wrendns_telemetry::Proto::Udp,
                flags: 0x8180,
                rule: None,
                upstream: 0,
                attempts: 0,
                t_total_us: 100,
                t_upstream_us: 0,
                resp_size: 64,
                answers: 1,
            },
            Name::from_wire(b"\x07example\x03com\x00"),
            wrendns_telemetry::event::Answer::NONE,
        )
    }

    fn row(key: &str, count: u64) -> TopRow {
        TopRow {
            key: key.into(),
            count,
            error: 0,
        }
    }

    /// REQ: OBS-004 (ADR-160) — a top list over a window sums the stored hours it overlaps and
    /// the current hour from memory, per key; an hour the window only touches counts whole,
    /// and a window that ends before this hour leaves memory out. Active clients (the
    /// summary's) is the same list's length.
    #[test]
    fn obs_004_top_lists_over_a_window_sum_stored_and_live_hours() {
        let mut s = crate::http::tests::sources();
        let db = Arc::new(Rollups::in_memory().unwrap());
        s.rollups = Some(Arc::clone(&db));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cur = now - now % 3600;
        let (h0, h1) = (cur - 7200, cur - 3600);
        db.put_hour_extras(
            h0,
            &[("clients", vec![row("10.0.0.1", 5), row("10.0.0.3", 4)])],
            &[],
        )
        .unwrap();
        db.put_hour_extras(h1, &[("clients", vec![row("10.0.0.3", 2)])], &[])
            .unwrap();
        {
            let mut agg = s.pipeline.telemetry.aggregates();
            for ip in [[10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 1], [10, 0, 0, 2]] {
                agg.record(&query(cur + 1, ip));
            }
        }
        let api = ApiBackend { src: Arc::new(s) };
        let list = |from, to| -> Vec<(String, u64)> {
            api.top_range(TopKind::Clients, from, to, 10)
                .into_iter()
                .map(|t| (t.key, t.count))
                .collect()
        };
        let pairs = |v: &[(&str, u64)]| -> Vec<(String, u64)> {
            v.iter().map(|(k, c)| ((*k).to_owned(), *c)).collect()
        };
        assert_eq!(
            list(h0 + 600, now + 1),
            pairs(&[("10.0.0.1", 8), ("10.0.0.3", 6), ("10.0.0.2", 1)])
        );
        assert_eq!(
            list(h1 + 5, now + 1),
            pairs(&[("10.0.0.1", 3), ("10.0.0.3", 2), ("10.0.0.2", 1)])
        );
        assert_eq!(list(h0, h1), pairs(&[("10.0.0.1", 5), ("10.0.0.3", 4)]));
        assert_eq!(api.top_range(TopKind::Clients, h0, now + 1, 2).len(), 2);
    }
}

#[cfg(test)]
mod rule_edit_tests {
    use super::*;

    fn maker(r: &wrendns_config::RuleConfig) -> Option<&str> {
        r.created_by
            .as_ref()
            .map(wrendns_config::SafeString::as_str)
    }

    /// REQ: FLT-005 (T20.1, ADR-162) — an edit replaces the rule but keeps who made it and when;
    /// a new rule is made by the writer, now.
    #[test]
    fn flt_005_editing_a_rule_keeps_its_maker_and_creation_time() {
        let made = rule_of(
            &serde_json::json!({ "action": "allow", "domain": "Game.Example.com", "devices": ["phone"] }),
            "r-1",
            "alice",
            None,
        )
        .unwrap();
        assert_eq!(maker(&made), Some("alice"));
        assert_eq!(made.domain.as_str(), "game.example.com");
        let first_created = made.created.clone();
        assert!(first_created.is_some());

        let mut earlier = made.clone();
        earlier.created = Some(wrendns_config::SafeString::new("2026-10-05T10:00:00Z").unwrap());
        let edited = rule_of(
            &serde_json::json!({
                "action": "block", "domain": "game.example.com", "groups": ["kids"], "note": "later"
            }),
            "r-1",
            "bob",
            Some(&earlier),
        )
        .unwrap();
        assert_eq!(maker(&edited), Some("alice"), "the editor isn't the maker");
        assert_eq!(
            edited
                .created
                .as_ref()
                .map(wrendns_config::SafeString::as_str),
            Some("2026-10-05T10:00:00Z"),
            "and the rule keeps its creation time"
        );
        assert_eq!(edited.action, wrendns_config::RuleAction::Block);
        assert!(edited.devices.is_empty(), "the body is the whole rule");
        assert_eq!(edited.groups.len(), 1);

        // A stored rule with no maker (older data) takes the writer and now.
        let mut anonymous = made;
        anonymous.created_by = None;
        anonymous.created = None;
        let taken = rule_of(
            &serde_json::json!({ "action": "allow", "domain": "game.example.com" }),
            "r-1",
            "bob",
            Some(&anonymous),
        )
        .unwrap();
        assert_eq!(maker(&taken), Some("bob"));
        assert!(taken.created.is_some());
    }
}

#[cfg(test)]
mod lists_refresh_tests {
    use super::*;

    fn cfg(toml: &str) -> wrendns_config::Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config
    }

    fn lines(api: &ApiBackend, name: &str) -> u64 {
        api.lists()
            .into_iter()
            .find(|l| l.name == name)
            .map_or(0, |l| l.lines)
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..250 {
            if f() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// REQ: FLT-004 — "update lists now" on a node that downloads lists: a dry run changes
    /// nothing; a refresh downloads the list again although it isn't due (a file that changed
    /// is stored again, with `refreshing` while it's queued or downloading and
    /// `lastSuccessUnixSeconds` after); a disabled list is skipped. A resolver-role node says
    /// it doesn't download lists.
    #[tokio::test]
    async fn flt_004_update_lists_now_on_the_node_that_downloads_them() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("mine.txt");
        std::fs::write(&file, "a.example\n").unwrap();
        let data = tmp.path().join("data");
        let conf = cfg(&format!(
            "[node]\ndata_dir = {:?}\n[[list]]\nname = \"mine\"\npath = {:?}\n[[list]]\nname = \"off\"\nrules = [\"b.example\"]\nenabled = false\n",
            data.to_string_lossy(),
            file.to_string_lossy()
        ));
        let mut sources = crate::http::tests::sources_in(&data);
        sources.config = arc_swap::ArcSwap::from_pointee(conf.clone());
        let src = Arc::new(sources);
        let lists = crate::lists::Lists::start(&conf, &src.pipeline).unwrap();
        src.lists.store(Some(Arc::clone(&lists.shared)));
        let api = ApiBackend {
            src: Arc::clone(&src),
        };
        until("the first download", || lines(&api, "mine") == 1).await;
        until("the first round to end", || {
            api.lists().iter().all(|l| !l.refreshing)
        })
        .await;
        std::fs::write(&file, "a.example\nb.example\nc.example\n").unwrap();

        let write = |names: Option<&[&str]>, dry_run: bool| wrendns_api::ListsRefreshWrite {
            names: names.map(|n| n.iter().map(|n| (*n).to_owned()).collect()),
            dry_run,
            by: "alice".into(),
            reason: None,
        };
        let r = api.lists_refresh(write(None, true)).await.unwrap();
        assert!(r.dry_run);
        assert_eq!(r.queued, ["mine"], "enabled lists only");
        assert_eq!(
            r.node.as_deref(),
            Some(crate::http::node_name(&conf).as_str())
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(lines(&api, "mine"), 1, "a dry run downloads nothing");

        let r = api
            .lists_refresh(write(Some(&["mine", "off"]), false))
            .await
            .unwrap();
        assert_eq!(r.queued, ["mine"]);
        assert_eq!(r.skipped[0].name, "off");
        until("the refresh", || lines(&api, "mine") == 3).await;
        until("the refresh to end", || {
            api.lists().iter().all(|l| !l.refreshing)
        })
        .await;
        let mine = api.lists().into_iter().find(|l| l.name == "mine").unwrap();
        assert!(mine.last_success_unix_seconds.is_some());
        assert!(!api.lists().iter().any(|l| l.name == "off" && l.refreshing));

        let e = api
            .lists_refresh(write(Some(&["nope"]), false))
            .await
            .unwrap_err();
        assert_eq!(e.status, 404);
        lists.stop();

        // A resolver pod downloads nothing.
        let mut resolver = conf.clone();
        resolver.node.role = wrendns_config::Role::Resolver;
        src.config.store(Arc::new(resolver));
        src.lists.store(None);
        let e = api.lists_refresh(write(None, false)).await.unwrap_err();
        assert_eq!(e.code, wrendns_api::problem::Code::ListsNotHere);
    }
}

#[cfg(test)]
mod settings_keep_in_git_tests {
    use super::*;

    fn cfg(toml: &str) -> wrendns_config::Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config
    }

    /// REQ: DNS-019 (M1, API-002) — the Git snippet for `[special]` is the section, with the
    /// unset `ddr_name` left out (TOML has no null), and it parses.
    #[test]
    fn dns_019_special_keep_in_git() {
        let c = cfg("[special]\nsingle_label_nxdomain = true\n");
        let after = crate::settings_kinds::section_json(ManagedKind::Special, &c);
        let s = keep_in_git(ManagedKind::Special, "default", Some(&after), Some(&after));
        assert!(s.contains("[special]"), "{s}");
        assert!(s.contains("single_label_nxdomain = true"), "{s}");
        assert!(!s.contains("ddr_name"), "an unset name is left out: {s}");
        toml::from_str::<toml::Table>(&s).unwrap_or_else(|e| panic!("{e}: {s}"));
    }

    /// REQ: DNS-023 (M1, API-002) — the Git snippet for `[local]` keeps the names on, and leaves
    /// out `device_domain` while names are off.
    #[test]
    fn dns_023_local_keep_in_git() {
        let off = crate::settings_kinds::section_json(ManagedKind::Local, &cfg(""));
        let s = keep_in_git(ManagedKind::Local, "default", Some(&off), Some(&off));
        assert!(s.contains("[local]"), "{s}");
        assert!(s.contains("device_ttl"), "{s}");
        assert!(!s.contains("device_domain"), "names off: left out: {s}");
        toml::from_str::<toml::Table>(&s).unwrap_or_else(|e| panic!("{e}: {s}"));
        let on = crate::settings_kinds::section_json(
            ManagedKind::Local,
            &cfg("[local]\ndevice_domain = \"home.arpa\"\n"),
        );
        let s = keep_in_git(ManagedKind::Local, "default", Some(&on), Some(&on));
        assert!(s.contains("device_domain = \"home.arpa\""), "{s}");
        toml::from_str::<toml::Table>(&s).unwrap_or_else(|e| panic!("{e}: {s}"));
    }
}

#[cfg(test)]
mod dhcp_lease_tests {
    use super::*;

    /// REQ: T8.2 (ADR-945) — an offline router client is listed with its mark, but it doesn't
    /// hold its address now, so a live mDNS device at that address is still listed too.
    #[test]
    fn t8_2_offline_lease_does_not_hide_an_mdns_device() {
        let src = Arc::new(crate::http::tests::sources());
        let ip = std::net::Ipv4Addr::new(192, 168, 1, 50);
        let offline = crate::devices::Lease {
            mac: "aa:bb:cc:00:00:50".into(),
            ip,
            hostname: Some("old-tv".into()),
            expires: 0,
            router: None,
            offline: true,
            ipv6: Vec::new(),
        };
        src.pipeline
            .router_leases
            .store(Arc::new([(ip, offline)].into_iter().collect()));
        let mdns = crate::devices::Lease {
            mac: String::new(),
            ip,
            hostname: Some("printer".into()),
            expires: 0,
            router: None,
            offline: false,
            ipv6: Vec::new(),
        };
        src.pipeline
            .mdns_names
            .store(Arc::new([(ip, mdns)].into_iter().collect()));
        let api = ApiBackend { src };
        let rows = api.dhcp_leases();
        let at: Vec<_> = rows.iter().filter(|l| l.ip == "192.168.1.50").collect();
        assert_eq!(at.len(), 2, "{rows:?}");
        assert!(
            at.iter()
                .any(|l| l.source == "router" && l.offline && l.dns_name.is_none())
        );
        assert!(at.iter().any(|l| l.source == "mdns" && !l.offline));
    }

    /// REQ: DSC-925 (T44.7) — `dhcp_leases` shows a newer DHCP hostname and marks a contradicted
    /// non-randomised router name stale, but never displaces a configured `[[client]]` name.
    #[test]
    fn dsc_925_dhcp_leases_marks_stale_router_name() {
        use crate::discovery::inventory::{Inventory, NameKind, Observation, Source};

        let src = Arc::new(crate::http::tests::sources());
        let ip = std::net::Ipv4Addr::new(192, 168, 1, 61);
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x61];
        let mut inv = Inventory::new(0);
        let mut r = Observation::new(Source::Router, 100);
        r.mac = Some(mac);
        r.ip = Some(std::net::IpAddr::V4(ip));
        r.name = Some((NameKind::RouterAlias, "old-nas".into()));
        r.name_origin = Some("udm".into());
        let mut d = Observation::new(Source::Dhcp, 200);
        d.mac = Some(mac);
        d.ip = Some(std::net::IpAddr::V4(ip));
        d.name = Some((NameKind::DhcpHostname, "new-nas".into()));
        inv.apply(&[r], 100);
        inv.apply(&[d], 200);
        src.discovery.set_inventory_for_tests(inv);
        src.pipeline.router_leases.store(Arc::new(
            [(
                ip,
                crate::devices::Lease {
                    mac: "00:11:22:33:44:61".into(),
                    ip,
                    hostname: Some("old-nas".into()),
                    expires: 0,
                    router: Some("udm".into()),
                    offline: false,
                    ipv6: Vec::new(),
                },
            )]
            .into_iter()
            .collect(),
        ));
        let api = ApiBackend {
            src: Arc::clone(&src),
        };
        let rows = api.dhcp_leases();
        let row = rows.iter().find(|l| l.ip == "192.168.1.61").unwrap();
        assert_eq!(row.hostname.as_deref(), Some("new-nas"));
        assert_eq!(row.client_name.as_deref(), Some("new-nas"));
        let stale = row.stale_router_name.as_ref().expect("stale marker");
        assert_eq!(stale.name, "old-nas");
        assert_eq!(stale.router.as_deref(), Some("udm"));
        assert_eq!(stale.confirmed_at, Some(100));
        assert_eq!(stale.superseded_by, "dhcp");

        // A configured client matched by MAC alone prevents displacement.
        let cfg = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[client]]
name = "My NAS"
match = ["00:11:22:33:44:61"]
"#,
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
        api.src.pipeline.reload(
            Arc::new(wrendns_upstream::Router::from_config(&cfg).unwrap()),
            crate::pipeline::Policy::from_config(&cfg, local),
        );
        let rows = api.dhcp_leases();
        let row = rows.iter().find(|l| l.ip == "192.168.1.61").unwrap();
        assert_eq!(row.hostname.as_deref(), Some("old-nas"));
        assert!(row.stale_router_name.is_none());

        // Matched by IP as well, client_name shows the configured name.
        let cfg = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[client]]
name = "My NAS"
match = ["192.168.1.61"]
"#,
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
        api.src.pipeline.reload(
            Arc::new(wrendns_upstream::Router::from_config(&cfg).unwrap()),
            crate::pipeline::Policy::from_config(&cfg, local),
        );
        let rows = api.dhcp_leases();
        let row = rows.iter().find(|l| l.ip == "192.168.1.61").unwrap();
        assert_eq!(row.hostname.as_deref(), Some("old-nas"));
        assert_eq!(row.client_name.as_deref(), Some("My NAS"));
        assert!(row.stale_router_name.is_none());
    }
}

/// REQ: API-007 (ADR-965 §8) — the 429 a backup with a passphrase gets while another derives.
fn busy_problem() -> Problem {
    Problem::new(
        Code::RateLimited,
        "another backup with a passphrase is running on this node",
    )
    .retry_after(2)
    .hint("Try again in a few seconds: one key derivation runs at a time.")
}

/// REQ: API-902 — the engine isn't there (the API's `state.db` didn't open, or it is starting).
fn guarded_unavailable() -> Problem {
    Problem::unavailable("guarded settings aren't available on this node yet")
}

#[cfg(test)]
mod picker_clients_tests {
    use super::*;
    use wrendns_api::Backend;

    fn event(ip: &str, ts_s: u64, i: u64) -> wrendns_telemetry::QueryEvent {
        let ip: std::net::Ipv4Addr = ip.parse().unwrap();
        wrendns_telemetry::QueryEvent {
            ts_us: ts_s * 1_000_000 + i,
            client_ip: ip.to_ipv6_mapped().octets(),
            client_ref: 0,
            numbered: 0,
            group: 0,
            qtype: wrendns_proto::rtype::A,
            qclass: 1,
            rcode: Some(0),
            status: wrendns_telemetry::Status::Forwarded,
            proto: wrendns_telemetry::Proto::Udp,
            flags: 0x8180,
            rule: None,
            upstream: 1,
            attempts: 1,
            t_total_us: 900,
            t_upstream_us: 800,
            resp_size: 64,
            answers: 1,
        }
    }

    fn names(pairs: &[(&str, &str)]) -> std::collections::HashMap<IpAddr, Arc<str>> {
        pairs
            .iter()
            .map(|(ip, n)| (ip.parse().unwrap(), Arc::from(*n)))
            .collect()
    }

    fn big() -> Vec<(String, &'static str)> {
        (0..=MAX_WORKLOAD_ADDRESSES + 5)
            .map(|i| (format!("10.1.0.{i}"), "big"))
            .collect()
    }

    /// REQ: OBS-003 (T24.34, ADR-1013) — the live tail's router names: addresses in order, plain
    /// tokens kept, a name nobody holds is the sentinel no event matches, and the cap holds.
    #[test]
    fn obs_003_tail_client_resolves_router_names() {
        let src = Arc::new(crate::http::tests::sources());
        let snap = src.pipeline.current();
        let clients = &snap.policy.clients;
        clients.set_router_names(names(&[
            ("192.168.1.11", "phone"),
            ("192.168.1.10", "phone"),
            ("192.168.1.12", "tv"),
        ]));
        assert_eq!(
            resolve_tail_client("hostname:phone", clients),
            "192.168.1.10,192.168.1.11"
        );
        assert_eq!(
            resolve_tail_client(" 10.0.0.1 , hostname:PHONE,,hostname:tv ", clients),
            "10.0.0.1,192.168.1.10,192.168.1.11,192.168.1.12"
        );
        assert_eq!(
            resolve_tail_client("hostname:nobody", clients),
            "::ffff:0.0.0.0"
        );
        assert_eq!(resolve_tail_client("10.0.0.1,", clients), "10.0.0.1");
        let many = big();
        let many: Vec<(&str, &str)> = many.iter().map(|(a, n)| (a.as_str(), *n)).collect();
        clients.set_router_names(names(&many));
        let r = resolve_tail_client("hostname:big", clients);
        assert_eq!(r.split(',').count(), MAX_WORKLOAD_ADDRESSES, "{r}");
    }

    /// REQ: OBS-003 (T24.34, ADR-1013) — the log search returns exactly the picked devices'
    /// queries: addresses, router names, a mix, a trailing comma, `clientNot` as the complement,
    /// a name nobody holds, and the cap on clients.
    #[tokio::test(flavor = "multi_thread")]
    async fn obs_003_queries_filter_by_picked_devices() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = wrendns_config::Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        cfg.telemetry.qlog.enabled = true;
        let mut src = crate::http::tests::sources();
        src.config.store(Arc::new(cfg.clone()));
        let (qlog, stats) = crate::server::query_log(&cfg, None);
        src.qlog = stats;
        let src = Arc::new(src);
        let sink = crate::tail::combine(qlog, None, None);
        let aggregator = src
            .pipeline
            .telemetry
            .spawn_aggregator(std::time::Duration::from_millis(25), sink)
            .unwrap();
        let snap = src.pipeline.current();
        snap.policy.clients.set_router_names(names(&[
            ("192.168.1.10", "phone"),
            ("192.168.1.11", "phone"),
            ("192.168.1.12", "tv"),
        ]));
        let t0 = crate::pipeline::unix_now() - 600;
        let name = b"\x07example\x03com\x00";
        let hosts = [
            ("192.168.1.10", 7u64),
            ("192.168.1.11", 5),
            ("192.168.1.12", 3),
            ("192.168.1.13", 2),
        ];
        let mut i = 0;
        for (ip, n) in hosts {
            for _ in 0..n {
                i += 1;
                src.pipeline
                    .telemetry
                    .emit_query(&event(ip, t0 + i, i), name);
            }
        }
        let total: usize = hosts.iter().map(|h| usize::try_from(h.1).unwrap()).sum();
        drop(aggregator); // the final drain finishes the segment
        let api = ApiBackend {
            src: Arc::clone(&src),
        };
        let run = |client: &str, not: bool| {
            api.queries(
                &wrendns_api::model::QueryParams {
                    client: Some(client.into()),
                    client_not: not.then_some(true),
                    ..wrendns_api::model::QueryParams::default()
                },
                t0 * 1_000_000,
                0,
                1_000,
            )
        };
        let ips_of = |p: QueryPage| -> std::collections::BTreeSet<String> {
            p.items.into_iter().map(|r| r.client).collect()
        };
        let set = |v: &[&str]| -> std::collections::BTreeSet<String> {
            v.iter().map(ToString::to_string).collect()
        };
        let all = run("192.168.1.10,192.168.1.11,192.168.1.12,192.168.1.13", false)
            .unwrap()
            .items
            .len();
        assert_eq!(all, total, "every row is in the log");
        // Two addresses: exactly their rows.
        let two = run("192.168.1.10, 192.168.1.12", false).unwrap();
        assert_eq!(two.items.len(), 7 + 3);
        assert_eq!(ips_of(two), set(&["192.168.1.10", "192.168.1.12"]));
        // A router name is every address the router gave it.
        let phone = run("hostname:phone", false).unwrap();
        assert_eq!(phone.items.len(), 7 + 5);
        assert_eq!(ips_of(phone), set(&["192.168.1.10", "192.168.1.11"]));
        // A name and an address, together; the complement is every other client.
        let mix = run("hostname:phone,192.168.1.13", false).unwrap();
        assert_eq!(mix.items.len(), 7 + 5 + 2);
        let rest = run("hostname:phone,192.168.1.13", true).unwrap();
        assert_eq!(ips_of(rest), set(&["192.168.1.12"]));
        // A trailing comma is still one plain address.
        assert_eq!(run("192.168.1.10,", false).unwrap().items.len(), 7);
        assert_eq!(run("192.168.1.10,", true).unwrap().items.len(), 5 + 3 + 2);
        // A name nobody holds: nothing, and with `clientNot` everything.
        assert_eq!(run("hostname:nobody", false).unwrap().items.len(), 0);
        assert_eq!(run("hostname:nobody", true).unwrap().items.len(), all);
        // A name that holds more addresses than the cap is cut, and says so.
        let many = big();
        let many: Vec<(&str, &str)> = many.iter().map(|(a, n)| (a.as_str(), *n)).collect();
        snap.policy.clients.set_router_names(names(&many));
        assert!(run("hostname:big", false).unwrap().client_truncated);
        assert!(!run("hostname:nobody", false).unwrap().client_truncated);
        // Too many clients is refused, and so is a token that is nothing.
        let lots: Vec<String> = (0..=MAX_CLIENT_TOKENS)
            .map(|i| format!("10.2.0.{i}"))
            .collect();
        assert!(run(&lots.join(","), false).is_err());
        assert!(run("192.168.1.10,nope", false).is_err());
    }

    // REQ: OBS-003, CLU-002 (#202) — forward polling via order=asc + after returns stable unique
    // IDs, handles same-microsecond rows with zero drops/duplicates, preserves nextCursor when
    // caught up, and picks up newly written segments on the next poll.
    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::too_many_lines)] // end-to-end multi-poll verification across two segments
    async fn obs_003_queries_forward_cursor_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = wrendns_config::Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        cfg.telemetry.qlog.enabled = true;
        let mut src = crate::http::tests::sources();
        src.config.store(Arc::new(cfg.clone()));
        let (qlog, stats) = crate::server::query_log(&cfg, None);
        src.qlog = stats;
        let src = Arc::new(src);
        let t0 = crate::pipeline::unix_now() - 600;
        let emit_batch = |hub: &Arc<wrendns_telemetry::Hub>,
                          sink: Option<Box<dyn wrendns_telemetry::ring::Sink>>,
                          names: &[&str],
                          ts_s: u64| {
            let agg = hub
                .spawn_aggregator(std::time::Duration::from_millis(25), sink)
                .unwrap();
            for (i, n) in names.iter().enumerate() {
                let mut wire = Vec::new();
                for label in n.split('.') {
                    wire.push(u8::try_from(label.len()).unwrap());
                    wire.extend_from_slice(label.as_bytes());
                }
                wire.push(0);
                hub.emit_query(&event("192.168.1.10", ts_s, i as u64), &wire);
            }
            drop(agg);
        };
        let sink1 = crate::tail::combine(qlog, None, None);
        emit_batch(
            &src.pipeline.telemetry,
            sink1,
            &[
                "a0.example",
                "a1.example",
                "a2.example",
                "a3.example",
                "a4.example",
            ],
            t0,
        );

        let api = ApiBackend {
            src: Arc::clone(&src),
        };
        let mut after: Option<String> = None;
        let mut got_names = Vec::new();
        let mut got_ids = std::collections::BTreeSet::new();
        let mut saw_has_more = false;
        for _ in 0..10 {
            let page = api
                .queries(
                    &wrendns_api::model::QueryParams {
                        order: Some(wrendns_api::model::QueryOrder::Asc),
                        after: after.clone(),
                        ..Default::default()
                    },
                    t0 * 1_000_000,
                    0,
                    2,
                )
                .unwrap();
            for row in &page.items {
                let id = row.id.clone().expect("forward row carries stable id");
                assert!(got_ids.insert(id.clone()), "duplicate id {id}");
                got_names.push(row.name.clone());
            }
            let next = page.next_cursor.expect("forward page returns next_cursor");
            assert!(next.starts_with(wrendns_api::federation::FORWARD_CURSOR_PREFIX));
            after = Some(next);
            if page.has_more == Some(true) {
                saw_has_more = true;
            } else {
                assert_eq!(page.has_more, Some(false));
                break;
            }
        }
        assert!(saw_has_more);
        assert_eq!(
            got_names,
            [
                "a0.example",
                "a1.example",
                "a2.example",
                "a3.example",
                "a4.example"
            ]
        );

        // Caught up: empty page, has_more == Some(false), cursor preserved.
        let empty = api
            .queries(
                &wrendns_api::model::QueryParams {
                    order: Some(wrendns_api::model::QueryOrder::Asc),
                    after: after.clone(),
                    ..Default::default()
                },
                t0 * 1_000_000,
                0,
                2,
            )
            .unwrap();
        assert!(empty.items.is_empty());
        assert_eq!(empty.has_more, Some(false));
        assert_eq!(empty.next_cursor, after);

        // New rows arrive in a new segment: next poll returns only the new rows.
        // Each Hub owns a single ring Drainer, so a fresh Hub writes the new segment part.
        let src2 = crate::http::tests::sources();
        let (qlog2, _stats2) = crate::server::query_log(&cfg, None);
        let sink2 = crate::tail::combine(qlog2, None, None);
        emit_batch(
            &src2.pipeline.telemetry,
            sink2,
            &["b0.example", "b1.example"],
            t0 + 1,
        );
        let next_page = api
            .queries(
                &wrendns_api::model::QueryParams {
                    order: Some(wrendns_api::model::QueryOrder::Asc),
                    after,
                    ..Default::default()
                },
                t0 * 1_000_000,
                0,
                10,
            )
            .unwrap();
        let next_names: Vec<_> = next_page.items.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(next_names, ["b0.example", "b1.example"]);
        assert_eq!(next_page.has_more, Some(false));
        for row in &next_page.items {
            assert!(got_ids.insert(row.id.clone().unwrap()));
        }
    }

    #[test]
    fn obs_907_resolve_client_addresses_router_names_and_workloads() {
        use wrendns_policy::workloads::{GroupOrigin, Interval, Pod, Workload, WorkloadTable};
        let src = Arc::new(crate::http::tests::sources());
        let snap = src.pipeline.current();
        snap.policy.clients.set_router_names(names(&[
            ("192.168.1.10", "laptop"),
            ("192.168.1.11", "laptop"),
            ("192.168.1.12", "phone"),
        ]));
        let text: Arc<str> = Arc::from("media/deploy/app");
        let pod_ip: IpAddr = "10.42.0.5".parse().unwrap();
        let old_ip: IpAddr = "10.42.0.9".parse().unwrap();
        let mut history = std::collections::HashMap::new();
        history.insert(
            old_ip,
            vec![Interval {
                text: Arc::clone(&text),
                key: wrendns_telemetry::workload::key(&text),
                from_s: 100,
                to_s: Some(200),
            }],
        );
        let table = WorkloadTable::new(vec![Workload {
            namespace: "media".into(),
            kind: "deploy".into(),
            name: "app".into(),
            text: Arc::clone(&text),
            key: wrendns_telemetry::workload::key(&text),
            group: None,
            origin: GroupOrigin::None,
            pods: vec![Pod {
                name: "app-0".into(),
                ips: vec![pod_ip],
                deleted_s: None,
            }],
            labels: Vec::new(),
        }])
        .with_history(history);
        src.pipeline.workloads.replace(table);
        let api = ApiBackend { src };
        // Router name resolves to sorted canonical IPv4 addresses.
        assert_eq!(
            api.resolve_client_addresses("hostname:laptop", 500_000_000, 600_000_000)
                .unwrap(),
            vec![
                "192.168.1.10".parse::<IpAddr>().unwrap(),
                "192.168.1.11".parse::<IpAddr>().unwrap()
            ]
        );
        // Literal IPv4-mapped IPv6 is canonicalized to IPv4.
        assert_eq!(
            api.resolve_client_addresses("::ffff:192.168.1.12", 500_000_000, 600_000_000)
                .unwrap(),
            vec!["192.168.1.12".parse::<IpAddr>().unwrap()]
        );
        // Workload includes live pod always, and historical pod only when window overlaps [100, 200).
        let in_win = api
            .resolve_client_addresses("media/deploy/app", 150_000_000, 180_000_000)
            .unwrap();
        assert!(
            in_win.contains(&pod_ip) && in_win.contains(&old_ip),
            "{in_win:?}"
        );
        let after = api
            .resolve_client_addresses("media/deploy/app", 500_000_000, 600_000_000)
            .unwrap();
        assert_eq!(after, vec![pod_ip]);
        // Unknown token is rejected.
        assert!(
            api.resolve_client_addresses("not-an-address", 500_000_000, 600_000_000)
                .is_err()
        );
    }
}

#[cfg(test)]
mod client_policy_tests {
    use super::*;
    use wrendns_api::model::ExplainParams;

    const CONFIG: &str = r#"
[[group]]
name = "default"
[[group]]
name = "kids"
[[group]]
name = "iot"
networks = ["10.7.0.0/16"]

[[client]]
name = "phone"
match = ["aa:bb:cc:dd:ee:02"]
groups = ["kids"]

[[client]]
name = "tv"
match = ["10.7.0.20"]

[[client]]
name = "printer"
match = ["10.8.0.0/24"]
groups = ["iot"]
"#;

    /// REQ: DNS-904 (T40.3) — a trace names what is wrong: an unknown type, a name that is not
    /// a name, an upstream that does not resolve by itself, and a node with no `recursive://`
    /// upstream at all (the walk itself is tested against a fixture tree in `wrendns-recursor`).
    #[test]
    fn dns_904_a_trace_says_what_is_wrong_with_the_request() {
        use wrendns_api::model::RecursorTraceParams;
        let api = api();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let ask = |name: &str, qtype: Option<&str>, upstream: Option<&str>| {
            rt.block_on(api.recursor_trace(&RecursorTraceParams {
                name: name.into(),
                qtype: qtype.map(str::to_owned),
                upstream: upstream.map(str::to_owned),
            }))
        };
        let e = ask("www.example.com", Some("NOPE"), None).unwrap_err();
        assert!(e.detail.contains("unknown type"), "{}", e.detail);
        let e = ask("bad..name", None, None).unwrap_err();
        assert!(e.detail.contains("not a domain name"), "{}", e.detail);
        let e = ask("www.example.com", None, Some("nothing")).unwrap_err();
        assert!(
            e.detail.contains("not a recursive:// upstream"),
            "{}",
            e.detail
        );
        let e = ask("www.example.com", None, None).unwrap_err();
        assert!(
            e.detail.contains("no upstream resolves by itself"),
            "{}",
            e.detail
        );
    }

    /// REQ: DNS-904 — traces are capped per node: with every slot taken, another is refused
    /// with "rate limited" and a retry hint, and runs again once a slot is free.
    #[test]
    fn dns_904_traces_are_capped_per_node() {
        use wrendns_api::model::RecursorTraceParams;
        let api = api();
        let cfg = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[upstream]]
name = \"r\"
url = \"recursive://\"
[[upstream_group]]
name = \"default\"
members = [\"r\"]
",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
        api.src.pipeline.reload(
            Arc::new(wrendns_upstream::Router::from_config(&cfg).unwrap()),
            crate::pipeline::Policy::from_config(&cfg, local),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let p = RecursorTraceParams {
            name: "www.example.com".into(),
            qtype: None,
            upstream: None,
        };
        let held = RECURSOR_TRACES.try_acquire_many(2).unwrap();
        let e = rt.block_on(api.recursor_trace(&p)).unwrap_err();
        assert_eq!(e.code, Code::RateLimited, "{}", e.detail);
        drop(held);
    }

    fn api() -> ApiBackend {
        let src = Arc::new(crate::http::tests::sources());
        let cfg = wrendns_config::Loader::new()
            .toml_str("t.toml", CONFIG)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
        src.pipeline.reload(
            Arc::new(wrendns_upstream::Router::default()),
            crate::pipeline::Policy::from_config(&cfg, local),
        );
        src.config.store(Arc::new(cfg));
        ApiBackend { src }
    }

    fn explain_for(
        api: &ApiBackend,
        ip: &str,
        mac: Option<&str>,
    ) -> wrendns_api::model::Explanation {
        api.explain(&ExplainParams {
            name: "www.example.org".into(),
            client: Some(ip.into()),
            qtype: None,
            mac: mac.map(str::to_owned),
        })
        .unwrap()
    }

    /// REQ: FLT-006, API-010, AGT-001 (T24.30) — a device asked for by name is read the way a query
    /// from it is: a MAC-only device with no address yet is a stand-in (and says so), one the
    /// neighbor table knows is read at its address, a device with a network key and one with an
    /// inherited network group are named by their key, and the answer equals Explain's for the same
    /// device. A name that is nothing is a 404.
    #[test]
    fn flt_006_policy_by_device_name_agrees_with_explain() {
        let api = api();
        // MAC only, never seen: a stand-in, matched by the MAC.
        let p = api.client_policy("phone").unwrap();
        assert_eq!(p.device.as_deref(), Some("phone"));
        assert_eq!(p.identified_by, "neighbor_mac");
        assert_eq!(p.matched_key.as_deref(), Some("aa:bb:cc:dd:ee:02"));
        assert_eq!(
            (p.group.as_str(), p.group_from.as_str()),
            ("kids", "device")
        );
        assert!(p.address.is_none() && p.notes.iter().any(|n| n.contains("no single address")));
        let ex = explain_for(&api, "10.9.9.9", Some("aa:bb:cc:dd:ee:02"));
        assert_eq!(ex.client.identified_by, p.identified_by);
        assert_eq!(ex.client.matched_key, p.matched_key);
        assert_eq!(ex.client.groups, p.groups);
        assert_eq!(ex.client.group_from, p.group_from);
        // The neighbor table now knows where it is: read at that address, matched the same way.
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        api.src
            .pipeline
            .neighbors
            .replace([("10.7.0.55".parse().unwrap(), mac)]);
        let p = api.client_policy("PHONE").unwrap();
        assert_eq!(p.address.as_deref(), Some("10.7.0.55"));
        assert_eq!(p.identified_by, "neighbor_mac");
        assert_eq!(p.group, "kids");
        // A device with an address key and no groups of its own takes its network's group.
        let tv = api.client_policy("tv").unwrap();
        assert_eq!(tv.identified_by, "ip");
        assert_eq!(tv.matched_key.as_deref(), Some("10.7.0.20"));
        assert_eq!(
            (tv.group.as_str(), tv.group_from.as_str()),
            ("iot", "network")
        );
        assert_eq!(tv.group_key.as_deref(), Some("10.7.0.0/16"));
        let ex = explain_for(&api, "10.7.0.20", None);
        assert_eq!(
            (
                ex.client.group.as_str(),
                ex.client.group_from.as_str(),
                ex.client.group_key.clone()
            ),
            (
                tv.group.as_str(),
                tv.group_from.as_str(),
                tv.group_key.clone()
            )
        );
        // A network-keyed device.
        // By name it is a stand-in (no single address; never read at the range's own address) and
        // the note says why; read at a member's address it is matched by the network.
        let pr = api.client_policy("printer").unwrap();
        assert!(pr.address.is_none(), "{pr:?}");
        assert!(
            pr.notes.iter().any(|n| n.contains("no single address")),
            "{:?}",
            pr.notes
        );
        // Probed at a member address it is the printer, in its own group, with no false note.
        assert_eq!(pr.device.as_deref(), Some("printer"));
        assert_eq!(pr.identified_by, "cidr");
        assert_eq!(pr.group, "iot");
        assert!(
            !pr.notes.iter().any(|n| n.contains("not recognized")),
            "{:?}",
            pr.notes
        );
        let member = api.client_policy("10.8.0.9").unwrap();
        assert_eq!(member.identified_by, "cidr");
        assert_eq!(member.matched_key.as_deref(), Some("10.8.0.0/24"));
        // An address that is no device, and a name that is nothing.
        assert_eq!(api.client_policy("203.0.113.9").unwrap().group, "default");
        assert!(api.client_policy("nobody").is_err());
    }
}

#[cfg(test)]
mod filter_budget_tests {
    use super::*;

    fn cfg(budget: u64, content: bool) -> wrendns_config::Config {
        let mut c: wrendns_config::Config = toml::from_str(&format!(
            "[filter]\nentry_budget = {budget}\n[[group]]\nname = \"default\"\n"
        ))
        .unwrap();
        if content {
            c.group[0].content = Some(wrendns_config::GroupContent {
                ads: true,
                ..wrendns_config::GroupContent::default()
            });
        }
        c
    }

    /// REQ: FLT-901 (T24.29) - a change to the `[filter]` settings gets the budget check a content
    /// change gets: a selection that newly passes `entry_budget` is a warning, and a change that
    /// stays inside it, or was over already, says nothing.
    #[test]
    fn flt_901_filter_settings_change_is_budget_checked() {
        let src = Arc::new(crate::http::tests::sources());
        let w = filter_budget_check(&src, &cfg(1, false), &cfg(1, true)).unwrap();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("entry_budget"), "{w:?}");
        assert!(
            filter_budget_check(&src, &cfg(1, true), &cfg(1, true))
                .unwrap()
                .is_empty(),
            "already over: nothing new"
        );
        assert_eq!(
            filter_budget_check(&src, &cfg(1_000_000_000, false), &cfg(1_000_000_000, true))
                .unwrap(),
            Vec::<String>::new()
        );
    }
}

#[cfg(test)]
mod group_content_marker_tests {
    use super::*;
    use wrendns_api::Backend;

    /// REQ: FLT-901 (T24.29) - a group whose config file sets `content` says so in `set_by_file`
    /// (the content write refuses it from this, not from the entry's `source`, which reads
    /// `override` once the group has been saved through the API).
    #[test]
    fn flt_901_group_entry_marks_content_set_by_file() {
        let src = crate::http::tests::sources();
        let conf = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[group]]\nname = \"default\"\ncontent = { ads = true }\n[[group]]\nname = \"kids\"\n",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .map_err(|e| format!("{e:?}"))
            .unwrap()
            .config;
        src.file_config.store(Arc::new(conf.clone()));
        src.config.store(Arc::new(conf));
        let api = ApiBackend { src: Arc::new(src) };
        let entries = api.config_entries(Some("group"));
        let get = |n: &str| entries.iter().find(|e| e.name == n).unwrap();
        assert!(get("default").set_by_file.iter().any(|k| k == "content"));
        assert_eq!(get("kids").set_by_file, Vec::<String>::new());
    }

    /// REQ: FLT-901 (ADR-994 item 8) - an agent can't add a list that is a heavy catalog source (it
    /// would start the download the budget rules exist to confirm); a person can.
    #[test]
    fn flt_901_agent_cannot_add_heavy_catalog_list() {
        let src = crate::http::tests::sources();
        let state = wrendns_store::state::State::in_memory().unwrap();
        let cat = wrendns_config::categories::catalog();
        let heavy = cat.sources.iter().find(|s| cat.is_heavy(s)).unwrap();
        let write = |agent: Option<&str>| ManagedWrite {
            session: false,
            kind: ManagedKind::List,
            name: "mine".into(),
            body: Some(serde_json::json!({"name": "mine", "url": heavy.url})),
            dry_run: true,
            expect: None,
            by: "t".into(),
            simulate: None,
            role: None,
            role_name: None,
            agent: agent.map(str::to_owned),
            origin: None,
            node_view: None,
        };
        let e = plan_override(&src, &state, &write(Some("bot")))
            .err()
            .unwrap();
        assert_eq!(e.code, Code::AgentNotAllowed);
        assert!(plan_override(&src, &state, &write(None)).is_ok());
    }
}

/// REQ: API-004 (T36.3; ADR-1049 point 6) — returns `Some(role_name)` when the caller used a
/// custom role rather than one of the three built-in presets (`viewer`, `operator`, `admin`).
fn custom_role_name(role_name: Option<&str>) -> Option<&str> {
    let raw = role_name?.trim();
    if raw.is_empty() || wrendns_api::auth::Role::parse(&raw.to_ascii_lowercase()).is_some() {
        return None;
    }
    Some(raw)
}

fn override_exists<T: crate::managed::Named>(
    name: &str,
    file_items: &[T],
    ovr_items: &[(String, crate::managed::Ovr<T>)],
) -> bool {
    match ovr_items.iter().find(|(k, _)| k == name) {
        Some((_, crate::managed::Ovr::Set(_))) => true,
        Some((_, crate::managed::Ovr::Hidden)) => false,
        None => file_items
            .iter()
            .any(|item| crate::managed::Named::name(item) == name),
    }
}

/// REQ: API-004 (T36.3; ADR-1049 point 6) — determines whether the target entry of `w` currently
/// exists on the primary under the config-write lock, so `PUT` chooses `Verb::Update` vs
/// `Verb::Create`.
fn managed_entry_exists(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> bool {
    if wrendns_api::auth::roles::is_singleton_managed_kind(w.kind) {
        return true;
    }
    let file = plan_files(src);
    let entries = crate::managed::entries(state);
    let trimmed = w.name.trim();
    match w.kind {
        ManagedKind::Record => {
            let n = norm(&w.name);
            file.record.iter().any(|r| norm(&r.name) == n)
                || entries.records.iter().any(|(k, _)| norm(k) == n)
        }
        ManagedKind::Zone => {
            let n = norm(&w.name);
            file.zone.iter().any(|z| norm(&z.name) == n)
                || entries.zones.iter().any(|(k, _)| norm(k) == n)
        }
        ManagedKind::Forward => {
            let n = norm(&w.name);
            file.route
                .iter()
                .any(|r| r.match_suffix.iter().any(|s| norm(s) == n))
                || entries.forwards.iter().any(|(k, _)| norm(k) == n)
        }
        ManagedKind::Location => {
            let n = norm(&w.name);
            file.location.iter().any(|l| l.slug.as_str() == n)
                || entries.locations.iter().any(|(k, _)| k.as_str() == n)
        }
        ManagedKind::Rule => {
            let n = norm(&w.name);
            file.rule.iter().any(|r| norm(&r.id) == n)
                || entries.rules.iter().any(|r| norm(&r.id) == n)
        }
        ManagedKind::Upstream => override_exists(trimmed, &file.upstream, &entries.upstreams),
        ManagedKind::UpstreamGroup => {
            override_exists(trimmed, &file.upstream_group, &entries.upstream_groups)
        }
        ManagedKind::List => override_exists(trimmed, &file.list, &entries.lists),
        ManagedKind::Group | ManagedKind::GroupSources => {
            override_exists(trimmed, &file.group, &entries.groups)
        }
        ManagedKind::AlertDestination => override_exists(
            trimmed,
            &file.alerts.destination,
            &entries.alert_destinations,
        ),
        ManagedKind::AlertRule => override_exists(trimmed, &file.alerts.rule, &entries.alert_rules),
        ManagedKind::Schedule => override_exists(trimmed, &file.schedule, &entries.schedules),
        ManagedKind::AnomalyMute => {
            override_exists(trimmed, &file.anomaly_mute, &entries.anomaly_mutes)
        }
        ManagedKind::KubernetesMap => {
            match entries.kubernetes_map.iter().find(|(k, _)| k == trimmed) {
                Some((_, crate::managed::Ovr::Set(_))) => true,
                Some((_, crate::managed::Ovr::Hidden)) => false,
                None => file.kubernetes.map.iter().any(|r| r.key() == trimmed),
            }
        }
        _ => false,
    }
}

/// REQ: API-004 (T36.3 AC 2, AC 4; ADR-1049 points 5, 6) — enforces exact `create` vs `update` vs
/// `remove` for custom roles on the primary under `src.config_writes` and `If-Match`. Applies to
/// both `dry_run = true` and `dry_run = false`.
fn enforce_custom_role_managed(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
    current: u64,
) -> Result<(), Problem> {
    let Some(role_name) = custom_role_name(w.role_name.as_deref()) else {
        return Ok(());
    };
    if let Some(v) = w.expect
        && v != current
    {
        return Err(version_conflict(current));
    }
    if wrendns_api::auth::roles::is_admin_only_managed_kind(w.kind)
        || w.kind == ManagedKind::GroupSources
    {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "custom role `{role_name}` cannot modify admin-only kind `{:?}`",
                w.kind
            ),
        ));
    }
    let kind = wrendns_api::auth::roles::object_kind_of(w.kind);
    let verb = if w.body.is_none() {
        wrendns_api::auth::Verb::Remove
    } else if managed_entry_exists(src, state, w) {
        wrendns_api::auth::Verb::Update
    } else {
        wrendns_api::auth::Verb::Create
    };
    let auth = src
        .auth
        .get()
        .ok_or_else(|| Problem::unavailable("the auth store isn't open yet"))?;
    let resolved = auth.resolve_role(role_name)?;
    if !resolved.permissions.contains(kind, verb) {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "custom role `{}` lacks permission `{}:{}`",
                resolved.name,
                kind.as_str(),
                verb.as_str()
            ),
        ));
    }
    Ok(())
}

/// REQ: API-004 (T36.3 AC 2; ADR-1049 point 6) — enforces exact `clients:create` vs
/// `clients:update` vs `clients:remove` for custom roles on the primary under `src.config_writes`
/// and `If-Match`.
fn enforce_custom_role_client(src: &Sources, w: &ClientWrite, current: u64) -> Result<(), Problem> {
    let Some(role_name) = custom_role_name(w.role_name.as_deref()) else {
        return Ok(());
    };
    if let Some(v) = w.expect
        && v != current
    {
        return Err(version_conflict(current));
    }
    let verb = if w.input.is_none() {
        wrendns_api::auth::Verb::Remove
    } else {
        let cfg = unheld_config(src);
        if cfg.client.iter().any(|c| c.name.as_str() == w.name) {
            wrendns_api::auth::Verb::Update
        } else {
            wrendns_api::auth::Verb::Create
        }
    };
    let auth = src
        .auth
        .get()
        .ok_or_else(|| Problem::unavailable("the auth store isn't open yet"))?;
    let resolved = auth.resolve_role(role_name)?;
    if !resolved
        .permissions
        .contains(wrendns_api::auth::ObjectKind::Clients, verb)
    {
        return Err(Problem::new(
            Code::Forbidden,
            format!(
                "custom role `{}` lacks permission `clients:{}`",
                resolved.name,
                verb.as_str()
            ),
        ));
    }
    Ok(())
}

/// REQ: DSC-902 (T31.2) - the CMDB's reads are synchronous SQLite; they run on the blocking pool,
/// never on an async worker.
async fn blocking_cmdb<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Problem::internal(format!("the CMDB read stopped: {e}")))?
}

impl wrendns_api::assistant_api::AssistantBackend for ApiBackend {
    fn list_conversations(
        &self,
        principal: wrendns_api::auth::Principal,
        relayed: bool,
        all: bool,
        limit: usize,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantConversationList, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::list_conversations(
            src, principal, relayed, all, limit,
        ))
    }

    fn create_conversation(
        &self,
        ctx: wrendns_api::assistant_api::AssistantReadContext,
        req: wrendns_api::assistant_api::CreateConversationRequest,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantConversationSummary, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::create_conversation(src, ctx, req))
    }

    fn get_conversation(
        &self,
        principal: wrendns_api::auth::Principal,
        relayed: bool,
        id: String,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantConversationDetail, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::get_conversation(
            src, principal, relayed, id,
        ))
    }

    fn delete_conversation(
        &self,
        principal: wrendns_api::auth::Principal,
        relayed: bool,
        id: String,
    ) -> BoxFuture<Result<(), Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::delete_conversation(
            src, principal, relayed, id,
        ))
    }

    fn get_sent(
        &self,
        principal: wrendns_api::auth::Principal,
        id: String,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantSentView, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::get_sent(src, principal, id))
    }

    fn send_message(
        &self,
        ctx: wrendns_api::assistant_api::AssistantReadContext,
        id: String,
        req: wrendns_api::assistant_api::SendMessageRequest,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantTurnStream, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::send_message(src, ctx, id, req))
    }

    fn send_answer(
        &self,
        ctx: wrendns_api::assistant_api::AssistantReadContext,
        id: String,
        req: wrendns_api::assistant_api::SendAnswerRequest,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantTurnStream, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::send_answer(src, ctx, id, req))
    }

    fn approve_proposal(
        &self,
        ctx: wrendns_api::assistant_api::AssistantWriteContext,
        id: String,
        req: wrendns_api::assistant_api::ApproveProposalRequest,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantProposalDecision, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::approve_proposal(
            src, ctx, id, req,
        ))
    }

    fn reject_proposal(
        &self,
        principal: wrendns_api::auth::Principal,
        relayed: bool,
        id: String,
        req: wrendns_api::assistant_api::RejectProposalRequest,
    ) -> BoxFuture<Result<wrendns_api::assistant_api::AssistantProposalDecision, Problem>> {
        let src = Arc::clone(&self.src);
        Box::pin(crate::assistant::engine::reject_proposal(
            src, principal, relayed, id, req,
        ))
    }
}
