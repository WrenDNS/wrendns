// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — opt-in active DNS checks of the network's DNS
//! servers: each DNS server handed out by routers or WrenDNS's own DHCP pools, each gateway, and
//! any configured `[probe.network_dns] targets` entry receives a timed external UDP `A` query and,
//! for private/loopback/link-local/CGNAT/ULA addresses only, a local-name query each round.
//!
//! Runs off the query path in its own background task with bounded timeouts. Failures feed the
//! `dns_down`, `dns_slow`, and `dns_local` alert rules and never degrade WrenDNS's own health,
//! `/readyz`, or staged rollouts (CLU-004).

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wrendns_api::model::NetworkDnsCheck;
use wrendns_config::Config;
use wrendns_proto::{Section, rcode, records, rtype};

/// Consecutive failures (or slow answers) that trigger `dns_down`, `dns_slow`, or `dns_local`.
pub(crate) const FAILING_AFTER: u32 = 2;
/// Maximum number of deduplicated DNS servers probed per round.
pub(crate) const MAX_SERVERS: usize = 64;
/// Maximum number of network/pool labels kept per server.
const MAX_NETWORK_LABELS: usize = 8;

/// Returns `true` for addresses that may safely receive a local-name query: loopback, RFC 1918,
/// CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), and IPv6 ULA (`fc00::/7`).
/// Public addresses never receive local names.
pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xfe00 == 0xfc00) || (s0 & 0xffc0 == 0xfe80)
        }
    }
}

/// What local-name query to send to private servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalSpec {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) expected: Vec<IpAddr>,
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Determines the local name (and optional expected IPs from static `[[record]]` entries).
/// Never reads per-device DHCP or mDNS hostnames (ADR-102).
pub(crate) fn local_spec(cfg: &Config) -> Option<LocalSpec> {
    let mut a_records: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut aaaa_records: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for r in &cfg.record {
        let owner = normalize_name(r.name.as_str());
        if owner.is_empty() || owner.starts_with('*') {
            continue;
        }
        let Ok(ip) = r.value.trim().parse::<IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            continue;
        }
        match r.rtype.trim().to_ascii_uppercase().as_str() {
            "A" if ip.is_ipv4() => a_records.entry(owner).or_default().push(ip),
            "AAAA" if ip.is_ipv6() => aaaa_records.entry(owner).or_default().push(ip),
            _ => {}
        }
    }

    if let Some(explicit) = cfg
        .probe
        .network_dns
        .local_name
        .as_deref()
        .map(normalize_name)
        .filter(|s| !s.is_empty())
    {
        if let Some(ips) = a_records.remove(&explicit) {
            return Some(LocalSpec {
                name: explicit,
                qtype: rtype::A,
                expected: ips,
            });
        }
        if let Some(ips) = aaaa_records.remove(&explicit) {
            return Some(LocalSpec {
                name: explicit,
                qtype: rtype::AAAA,
                expected: ips,
            });
        }
        return Some(LocalSpec {
            name: explicit,
            qtype: rtype::A,
            expected: Vec::new(),
        });
    }

    let first_a = a_records.keys().next().cloned();
    let first_aaaa = aaaa_records.keys().next().cloned();
    match (first_a, first_aaaa) {
        (Some(a), Some(aaaa)) if a <= aaaa => Some(LocalSpec {
            expected: a_records.remove(&a).unwrap_or_default(),
            name: a,
            qtype: rtype::A,
        }),
        (_, Some(aaaa)) => Some(LocalSpec {
            expected: aaaa_records.remove(&aaaa).unwrap_or_default(),
            name: aaaa,
            qtype: rtype::AAAA,
        }),
        (Some(a), None) => Some(LocalSpec {
            expected: a_records.remove(&a).unwrap_or_default(),
            name: a,
            qtype: rtype::A,
        }),
        (None, None) => None,
    }
}

/// One deduplicated DNS server target to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) addr: SocketAddr,
    pub(crate) role: String,
    pub(crate) networks: Vec<String>,
}

fn usable_v4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Builds deduplicated targets from router networks, WrenDNS DHCP pools, and configured extras,
/// capped at [`MAX_SERVERS`].
pub(crate) fn targets(cfg: &Config, router_nets: &[crate::routers::Network]) -> Vec<Target> {
    #[derive(Default)]
    struct Acc {
        gateway: bool,
        dhcp_dns: bool,
        configured: bool,
        networks: BTreeSet<String>,
    }

    let mut map: BTreeMap<SocketAddr, Acc> = BTreeMap::new();
    for net in router_nets {
        if let Some(gw) = net.gateway.filter(|ip| usable_v4(*ip)) {
            let e = map.entry(SocketAddr::new(IpAddr::V4(gw), 53)).or_default();
            e.gateway = true;
            e.networks.insert(net.name.clone());
        }
        for ip in &net.dns_servers {
            if usable_v4(*ip) {
                let e = map.entry(SocketAddr::new(IpAddr::V4(*ip), 53)).or_default();
                e.dhcp_dns = true;
                e.networks.insert(net.name.clone());
            }
        }
    }
    if cfg.dhcp.enabled {
        for pool in &cfg.dhcp.pool {
            if let Some(gw) = pool.router.filter(|ip| usable_v4(*ip)) {
                let e = map.entry(SocketAddr::new(IpAddr::V4(gw), 53)).or_default();
                e.gateway = true;
                e.networks.insert(pool.name.to_string());
            }
            for ip in &pool.dns {
                if usable_v4(*ip) {
                    let e = map.entry(SocketAddr::new(IpAddr::V4(*ip), 53)).or_default();
                    e.dhcp_dns = true;
                    e.networks.insert(pool.name.to_string());
                }
            }
        }
    }
    for raw in &cfg.probe.network_dns.targets {
        if let Ok(addr) = wrendns_config::network_dns_target(raw.as_str()) {
            map.entry(addr).or_default().configured = true;
        }
    }

    map.into_iter()
        .take(MAX_SERVERS)
        .map(|(addr, acc)| {
            let mut roles = Vec::new();
            if acc.gateway {
                roles.push("gateway");
            }
            if acc.dhcp_dns {
                roles.push("dhcp_dns");
            }
            if acc.configured {
                roles.push("configured");
            }
            Target {
                addr,
                role: roles.join(", "),
                networks: acc.networks.into_iter().take(MAX_NETWORK_LABELS).collect(),
            }
        })
        .collect()
}

/// Sends one UDP query to `addr` using the upstream client (`self_probe: true`).
async fn ask_udp(
    addr: SocketAddr,
    qname: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<(Duration, Vec<u8>), String> {
    use wrendns_upstream::{Endpoint, Question, TlsOptions, Upstream, UpstreamOptions};
    let ep = Endpoint::parse(&format!("udp://{addr}"))?;
    let opts = UpstreamOptions {
        timeout,
        pool_size: 1,
        idle_timeout: Duration::from_secs(1),
        tls_insecure_skip_verify: true,
        self_probe: true,
        ..UpstreamOptions::default()
    };
    let up = Upstream::build(0, "network-dns", ep, &opts, &TlsOptions::default())?;
    let q = Question {
        name: wrendns_proto::NameBuf::from_presentation(qname).map_err(|e| e.to_string())?,
        qtype,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    };
    let start = Instant::now();
    match tokio::time::timeout(
        timeout + Duration::from_millis(500),
        up.exchange(&q, timeout),
    )
    .await
    {
        Ok(Ok(resp)) => Ok((start.elapsed(), resp)),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".to_owned()),
    }
}

fn rcode_text(rc: u16) -> String {
    crate::api_backend::rcode_name(u8::try_from(rc).unwrap_or(u8::MAX))
}

fn check_external_resp(resp: &[u8]) -> Result<(), String> {
    let summary =
        wrendns_proto::summarize(resp).map_err(|_| "malformed DNS response".to_owned())?;
    if summary.rcode != rcode::NOERROR {
        return Err(rcode_text(summary.rcode));
    }
    if summary.answers == 0 {
        return Err("NOERROR (no answers)".to_owned());
    }
    Ok(())
}

fn check_local_resp(resp: &[u8], expected: &[IpAddr]) -> Result<(), String> {
    let summary =
        wrendns_proto::summarize(resp).map_err(|_| "malformed DNS response".to_owned())?;
    if summary.rcode != rcode::NOERROR {
        return Err(rcode_text(summary.rcode));
    }
    if expected.is_empty() {
        return if summary.answers == 0 {
            Err("NOERROR (no answers)".to_owned())
        } else {
            Ok(())
        };
    }
    let mut got: Vec<IpAddr> = Vec::new();
    if let Ok(iter) = records(resp) {
        for r in iter.flatten() {
            if r.section != Section::Answer {
                continue;
            }
            let d = r.rdata(resp);
            match (r.rtype, d.len()) {
                (rtype::A, 4) => got.push(IpAddr::from([d[0], d[1], d[2], d[3]])),
                (rtype::AAAA, 16) => {
                    if let Ok(b) = <[u8; 16]>::try_from(d) {
                        got.push(IpAddr::from(b));
                    }
                }
                _ => {}
            }
        }
    }
    if got.iter().any(|ip| expected.contains(ip)) {
        return Ok(());
    }
    let exp = expected
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if got.is_empty() {
        Err(format!("no A/AAAA answer (expected {exp})"))
    } else {
        let actual = got
            .iter()
            .take(4)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!("got {actual}, expected {exp}"))
    }
}

fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

/// Outcome of one server's queries in a round.
#[derive(Debug, Clone)]
pub(crate) struct RoundOutcome {
    pub(crate) external: Result<Duration, String>,
    /// `Ok(dur)` = passed, `Err(msg)` = failed, `None` = skipped (see `local_skipped`).
    pub(crate) local: Option<Result<Duration, String>>,
    pub(crate) local_skipped: Option<&'static str>,
}

/// Latest network DNS server check results and cumulative external failure counters.
#[derive(Debug, Default)]
pub(crate) struct NetworkDns {
    latest: Mutex<Vec<NetworkDnsCheck>>,
    failures: Mutex<BTreeMap<String, u64>>,
}

impl NetworkDns {
    pub(crate) fn results(&self) -> Vec<NetworkDnsCheck> {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn failures_total(&self, server: &str) -> u64 {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(server)
            .copied()
            .unwrap_or(0)
    }

    fn clear(&self) {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Folds one round's outcomes into the latest state (`outcomes` aligned with `targets`).
    pub(crate) fn record(
        &self,
        targets: &[Target],
        outcomes: Vec<RoundOutcome>,
        slow_ms: u32,
        external_name: &str,
        local_name: Option<&str>,
        now: u64,
    ) {
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = std::mem::take(&mut *latest);
        let slow_limit = f64::from(slow_ms);

        for (t, outcome) in targets.iter().zip(outcomes) {
            let server = t.addr.to_string();
            let before = previous.iter().find(|p| p.server == server);
            let prev_latency_ms = before.filter(|b| b.ok).and_then(|b| b.latency_ms);
            let mut row = NetworkDnsCheck {
                node: None,
                server: server.clone(),
                role: t.role.clone(),
                networks: t.networks.clone(),
                external_name: external_name.to_owned(),
                prev_latency_ms,
                local_name: local_name.map(str::to_owned),
                local_skipped: outcome.local_skipped.map(str::to_owned),
                last_ok_unix_seconds: before.and_then(|b| b.last_ok_unix_seconds),
                checked_unix_seconds: now,
                ..NetworkDnsCheck::default()
            };

            match outcome.external {
                Ok(took) => {
                    let ms = round_ms(took);
                    row.ok = true;
                    row.latency_ms = Some(ms);
                    row.last_ok_unix_seconds = Some(now);
                    row.consecutive_failures = 0;
                    if ms > slow_limit {
                        row.consecutive_slow =
                            before.map_or(0, |b| b.consecutive_slow).saturating_add(1);
                    } else {
                        row.consecutive_slow = 0;
                    }
                }
                Err(err) => {
                    row.ok = false;
                    row.error = Some(err);
                    row.consecutive_failures = before
                        .map_or(0, |b| b.consecutive_failures)
                        .saturating_add(1);
                    row.consecutive_slow = 0;
                    *failures.entry(server).or_default() += 1;
                }
            }

            match outcome.local {
                Some(Ok(took)) => {
                    row.local_ok = Some(true);
                    row.local_latency_ms = Some(round_ms(took));
                    row.local_consecutive_failures = 0;
                }
                Some(Err(err)) => {
                    row.local_ok = Some(false);
                    row.local_error = Some(err);
                    row.local_consecutive_failures = before
                        .map_or(0, |b| b.local_consecutive_failures)
                        .saturating_add(1);
                }
                None => {
                    row.local_ok = None;
                    row.local_consecutive_failures = 0;
                }
            }

            latest.push(row);
        }
    }

    /// Executes one round against every target concurrently within `timeout_ms`.
    pub(crate) async fn round(&self, cfg: &Config, router_nets: &[crate::routers::Network]) {
        let targets = targets(cfg, router_nets);
        let nd = &cfg.probe.network_dns;
        let timeout = Duration::from_millis(u64::from(nd.timeout_ms));
        let ext_name = normalize_name(nd.external_name.as_str());
        let local = local_spec(cfg);

        let mut set = tokio::task::JoinSet::new();
        for (i, t) in targets.iter().enumerate() {
            let addr = t.addr;
            let ext = ext_name.clone();
            let loc = local.clone();
            set.spawn(async move {
                let external = match ask_udp(addr, &ext, rtype::A, timeout).await {
                    Ok((took, resp)) => check_external_resp(&resp).map(|()| took),
                    Err(e) => Err(e),
                };
                let (local_res, local_skipped) = if !is_private_ip(addr.ip()) {
                    (None, Some("public server: local name not sent"))
                } else if let Some(spec) = loc {
                    let r = match ask_udp(addr, &spec.name, spec.qtype, timeout).await {
                        Ok((took, resp)) => check_local_resp(&resp, &spec.expected).map(|()| took),
                        Err(e) => Err(e),
                    };
                    (Some(r), None)
                } else {
                    (None, Some("no local name configured or in [[record]]"))
                };
                (
                    i,
                    RoundOutcome {
                        external,
                        local: local_res,
                        local_skipped,
                    },
                )
            });
        }

        let mut outcomes: Vec<Option<RoundOutcome>> = vec![None; targets.len()];
        while let Some(done) = set.join_next().await {
            if let Ok((i, o)) = done
                && let Some(slot) = outcomes.get_mut(i)
            {
                *slot = Some(o);
            }
        }
        let folded = outcomes
            .into_iter()
            .map(|o| {
                o.unwrap_or(RoundOutcome {
                    external: Err("check task failed".to_owned()),
                    local: None,
                    local_skipped: Some("external task failed"),
                })
            })
            .collect();
        self.record(
            &targets,
            folded,
            nd.slow_ms,
            &ext_name,
            local.as_ref().map(|l| l.name.as_str()),
            crate::pipeline::unix_now(),
        );
    }
}

/// Spawns the opt-in network DNS check loop, following live config reloads until `stop`.
pub(crate) fn spawn(src: Arc<crate::http::Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut served = false;
        loop {
            let cfg = src.config.load_full();
            let enabled = cfg.probe.enabled && cfg.probe.network_dns.enabled;
            let interval =
                Duration::from_secs(u64::from(cfg.probe.network_dns.interval_secs.max(5)));
            if !enabled {
                src.network_dns.clear();
                served = false;
            } else if src.readiness.serving() {
                let router_nets = src.pipeline.router_networks.load_full();
                src.network_dns.round(&cfg, &router_nets).await;
                served = true;
            }
            let wait = if !enabled {
                interval.min(Duration::from_secs(5))
            } else if served {
                interval
            } else {
                Duration::from_secs(1)
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    use wrendns_config::AlertRule;

    fn cfg(toml: &str) -> Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config
    }

    /// Encodes a minimal DNS response echoing question and optionally adding A records.
    fn build_resp(req: &[u8], rcode_val: u8, addrs: &[Ipv4Addr]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let id = req.get(..2).unwrap_or(&[0, 0]);
        out.extend_from_slice(id);
        out.push(0x81);
        out.push(0x80 | (rcode_val & 0x0F));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(u16::try_from(addrs.len()).unwrap()).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        // Copy question section starting at byte 12.
        let mut off = 12;
        while let Some(&len) = req.get(off) {
            off += 1;
            if len == 0 {
                break;
            }
            off += usize::from(len);
        }
        let qend = (off + 4).min(req.len());
        if qend > 12 {
            out.extend_from_slice(&req[12..qend]);
        }
        for ip in addrs {
            out.extend_from_slice(&[0xC0, 0x0C]); // pointer to qname
            out.extend_from_slice(&1u16.to_be_bytes()); // A
            out.extend_from_slice(&1u16.to_be_bytes()); // IN
            out.extend_from_slice(&60u32.to_be_bytes()); // TTL
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        out
    }

    fn qname_from_packet(pkt: &[u8]) -> String {
        let mut off = 12;
        let mut labels = Vec::new();
        while let Some(&len) = pkt.get(off) {
            off += 1;
            if len == 0 {
                break;
            }
            let end = off + usize::from(len);
            if end > pkt.len() {
                break;
            }
            labels.push(String::from_utf8_lossy(&pkt[off..end]).to_ascii_lowercase());
            off = end;
        }
        labels.join(".")
    }

    async fn spawn_fake_dns(mode: Arc<AtomicU8>, local_ip: Ipv4Addr) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let m = mode.load(Ordering::Relaxed);
                if m == 1 {
                    // Drop all queries (simulate down server).
                    continue;
                }
                let q = qname_from_packet(&buf[..n]);
                if m == 2 {
                    // Slow response (> 120 ms for fast test threshold).
                    tokio::time::sleep(Duration::from_millis(160)).await;
                }
                let resp = if q == "example.com" {
                    build_resp(&buf[..n], 0, &[Ipv4Addr::new(93, 184, 216, 34)])
                } else if q == "nas.home.arpa" {
                    if m == 3 {
                        build_resp(&buf[..n], 3, &[]) // NXDOMAIN
                    } else if m == 4 {
                        build_resp(&buf[..n], 0, &[Ipv4Addr::new(10, 99, 99, 99)]) // wrong IP
                    } else {
                        build_resp(&buf[..n], 0, &[local_ip])
                    }
                } else {
                    build_resp(&buf[..n], 3, &[])
                };
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// `cfg` for a round against a server that answers: a busy machine may take its time (#544).
    const ANSWERS_MS: u32 = 5_000;
    /// `cfg` for a round against a server that never answers: it only has to run out.
    const SILENT_MS: u32 = 150;

    fn rule(when: wrendns_config::AlertWhen, threshold: Option<f64>) -> AlertRule {
        AlertRule {
            name: wrendns_config::SafeString::from("r"),
            when,
            for_secs: 0,
            threshold,
            quiet_after_hours: None,
            to: vec![wrendns_config::SafeString::from("d")],
            enabled: true,
        }
    }

    // REQ: OBS-020 (T47.1, ADR-1161) — a fake DNS server that stops answering raises `dns_down`
    // within two rounds and clears once it answers again.
    #[tokio::test]
    async fn obs_020_t47_1_fake_server_stops_answering_raises_dns_down_within_two_rounds() {
        let mode = Arc::new(AtomicU8::new(0));
        let addr = spawn_fake_dns(Arc::clone(&mode), Ipv4Addr::new(192, 168, 1, 50)).await;
        let within = |ms: u32| {
            cfg(&format!(
                "[probe.network_dns]\nenabled = true\ntimeout_ms = {ms}\ntargets = [\"{addr}\"]\n\
                 [[record]]\nname = \"nas.home.arpa\"\ntype = \"A\"\nvalue = \"192.168.1.50\"\n"
            ))
        };
        let (c, silent) = (within(ANSWERS_MS), within(SILENT_MS));
        let checker = NetworkDns::default();
        let down_rule = [rule(wrendns_config::AlertWhen::DnsDown, None)];
        let local_rule = [rule(wrendns_config::AlertWhen::DnsLocal, None)];
        let mut engine = crate::alerts::Engine::default();

        // Round 1: healthy.
        checker.round(&c, &[]).await;
        let obs = crate::alerts::observe_network_dns(
            &checker.results(),
            &down_rule[0],
            &crate::alerts::Paused::default(),
        );
        assert_eq!(obs, [] as [(String, String); 0]);
        assert_eq!(
            engine.step(1, &down_rule, &[obs]),
            [] as [crate::alerts::Notice; 0]
        );

        // Stop answering: round 2 (1 failure) does not fire yet.
        mode.store(1, Ordering::Relaxed);
        checker.round(&silent, &[]).await;
        let obs = crate::alerts::observe_network_dns(
            &checker.results(),
            &down_rule[0],
            &crate::alerts::Paused::default(),
        );
        assert_eq!(obs, [] as [(String, String); 0]);
        // Dead server must not also fire dns_local.
        let lobs = crate::alerts::observe_network_dns(
            &checker.results(),
            &local_rule[0],
            &crate::alerts::Paused::default(),
        );
        assert_eq!(lobs, [] as [(String, String); 0]);

        // Round 3 (2nd consecutive failure): fires dns_down!
        checker.round(&silent, &[]).await;
        let obs = crate::alerts::observe_network_dns(
            &checker.results(),
            &down_rule[0],
            &crate::alerts::Paused::default(),
        );
        assert_eq!(obs.len(), 1);
        let notices = engine.step(3, &down_rule, &[obs]);
        assert_eq!(notices.len(), 1);
        assert!(notices[0].firing);
        assert!(notices[0].subject.ends_with(&addr.to_string()));

        // Recover: clears dns_down.
        mode.store(0, Ordering::Relaxed);
        checker.round(&c, &[]).await;
        let obs = crate::alerts::observe_network_dns(
            &checker.results(),
            &down_rule[0],
            &crate::alerts::Paused::default(),
        );
        assert_eq!(obs, [] as [(String, String); 0]);
        let notices = engine.step(4, &down_rule, &[obs]);
        assert_eq!(notices.len(), 1);
        assert!(!notices[0].firing);
    }

    // REQ: OBS-020 (T47.1, ADR-1161) — two consecutive slow answers raise `dns_slow`; a single slow
    // answer does not; a custom rule threshold overrides `slow_ms`; a failure resets `consecutive_slow`.
    #[tokio::test]
    async fn obs_020_t47_1_slow_server_twice_raises_dns_slow() {
        let mode = Arc::new(AtomicU8::new(2));
        let addr = spawn_fake_dns(Arc::clone(&mode), Ipv4Addr::new(192, 168, 1, 50)).await;
        let within = |ms: u32| {
            cfg(&format!(
                "[probe.network_dns]\nenabled = true\ntimeout_ms = {ms}\nslow_ms = 100\ntargets = [\"{addr}\"]\n"
            ))
        };
        let (c, silent) = (within(ANSWERS_MS), within(SILENT_MS));
        let checker = NetworkDns::default();
        let slow_default = rule(wrendns_config::AlertWhen::DnsSlow, None);
        let slow_high = rule(
            wrendns_config::AlertWhen::DnsSlow,
            Some(f64::from(ANSWERS_MS)),
        );

        checker.round(&c, &[]).await;
        assert_eq!(checker.results()[0].consecutive_slow, 1);
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &slow_default,
                &crate::alerts::Paused::default(),
            ),
            [] as [(String, String); 0]
        );

        checker.round(&c, &[]).await;
        assert_eq!(checker.results()[0].consecutive_slow, 2);
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &slow_default,
                &crate::alerts::Paused::default(),
            )
            .len(),
            1
        );
        // Custom higher threshold does not fire: an answer takes ~160 ms, more on a busy machine.
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &slow_high,
                &crate::alerts::Paused::default(),
            ),
            [] as [(String, String); 0]
        );

        // Failure resets consecutive_slow.
        mode.store(1, Ordering::Relaxed);
        checker.round(&silent, &[]).await;
        assert_eq!(checker.results()[0].consecutive_slow, 0);
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &slow_default,
                &crate::alerts::Paused::default(),
            ),
            [] as [(String, String); 0]
        );
    }

    // REQ: OBS-020 (T47.1, ADR-1161) — when external succeeds but local fails (NXDOMAIN or wrong
    // IP) twice in a row, `dns_local` fires.
    #[tokio::test]
    async fn obs_020_t47_1_local_mismatch_raises_dns_local() {
        let mode = Arc::new(AtomicU8::new(3));
        let addr = spawn_fake_dns(Arc::clone(&mode), Ipv4Addr::new(192, 168, 1, 50)).await;
        let c = cfg(&format!(
            "[probe.network_dns]\nenabled = true\ntimeout_ms = {ANSWERS_MS}\ntargets = [\"{addr}\"]\n\
             [[record]]\nname = \"nas.home.arpa\"\ntype = \"A\"\nvalue = \"192.168.1.50\"\n"
        ));
        let checker = NetworkDns::default();
        let local_rule = rule(wrendns_config::AlertWhen::DnsLocal, None);

        checker.round(&c, &[]).await;
        let r1 = &checker.results()[0];
        assert!(r1.ok);
        assert_eq!(r1.local_ok, Some(false));
        assert_eq!(r1.local_consecutive_failures, 1);
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &local_rule,
                &crate::alerts::Paused::default(),
            ),
            [] as [(String, String); 0]
        );

        mode.store(4, Ordering::Relaxed); // wrong IP
        checker.round(&c, &[]).await;
        let r2 = &checker.results()[0];
        assert!(r2.ok);
        assert_eq!(r2.local_ok, Some(false));
        assert_eq!(r2.local_consecutive_failures, 2);
        assert!(r2.local_error.as_deref().unwrap().contains("10.99.99.99"));
        assert_eq!(
            crate::alerts::observe_network_dns(
                &checker.results(),
                &local_rule,
                &crate::alerts::Paused::default(),
            )
            .len(),
            1
        );
    }

    // REQ: OBS-020 (T47.1, ADR-1161) — public IPs never receive the local name.
    #[test]
    fn obs_020_t47_1_public_server_skips_local_name() {
        assert!(!is_private_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.1".parse().unwrap()));
        assert!(is_private_ip("172.16.0.1".parse().unwrap()));
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("100.64.0.1".parse().unwrap()));
        assert!(is_private_ip("169.254.1.1".parse().unwrap()));
        assert!(is_private_ip("fd00::1".parse().unwrap()));
        assert!(is_private_ip("fe80::1".parse().unwrap()));
        assert!(is_private_ip("::ffff:192.168.1.1".parse().unwrap()));
    }

    // REQ: OBS-020 (T47.1, ADR-1161) — targets deduplicate routers, DHCP pools, and config extras,
    // cap at MAX_SERVERS, and derive local_spec from [[record]] without wildcards/loopbacks.
    #[test]
    fn obs_020_t47_1_targets_from_routers_dhcp_and_config() {
        let c = cfg(r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "lan"
network = "192.168.1.0/24"
range_start = "192.168.1.100"
range_end = "192.168.1.200"
router = "192.168.1.1"
dns = ["192.168.1.10", "192.168.1.11"]
[probe.network_dns]
enabled = true
targets = ["192.168.1.10", "1.1.1.1:5353"]
[[record]]
name = "*.wild.arpa"
type = "A"
value = "192.168.1.2"
[[record]]
name = "loop.arpa"
type = "A"
value = "127.0.0.1"
[[record]]
name = "zeta.home.arpa"
type = "A"
value = "192.168.1.50"
[[record]]
name = "alpha.home.arpa"
type = "A"
value = "192.168.1.20"
"#);
        let nets = vec![crate::routers::Network {
            router: "udm".into(),
            name: "Main".into(),
            vlan: None,
            subnet: Ipv4Addr::new(192, 168, 1, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dhcp_start: None,
            dhcp_stop: None,
            domain: None,
            purpose: None,
            dns_servers: vec![Ipv4Addr::new(192, 168, 1, 10)],
        }];
        let t = targets(&c, &nets);
        let addrs: Vec<String> = t.iter().map(|x| x.addr.to_string()).collect();
        assert_eq!(
            addrs,
            [
                "1.1.1.1:5353",
                "192.168.1.1:53",
                "192.168.1.10:53",
                "192.168.1.11:53"
            ]
        );
        assert_eq!(t[2].role, "dhcp_dns, configured");
        assert_eq!(t[2].networks, ["Main", "lan"]);

        let spec = local_spec(&c).unwrap();
        assert_eq!(spec.name, "alpha.home.arpa");
        assert_eq!(spec.qtype, rtype::A);
        assert_eq!(
            spec.expected,
            vec!["192.168.1.20".parse::<IpAddr>().unwrap()]
        );

        // Cap at MAX_SERVERS.
        let many: Vec<_> = (1..=80u8)
            .map(|i| crate::routers::Network {
                router: "udm".into(),
                name: format!("N{i}"),
                vlan: None,
                subnet: Ipv4Addr::new(10, 0, i, 0),
                prefix: 24,
                gateway: Some(Ipv4Addr::new(10, 0, i, 1)),
                dhcp_start: None,
                dhcp_stop: None,
                domain: None,
                purpose: None,
                dns_servers: Vec::new(),
            })
            .collect();
        assert_eq!(targets(&c, &many).len(), MAX_SERVERS);
    }

    // REQ: OBS-020, CLU-004 (T47.1, ADR-1161) — failing network DNS checks never degrade WrenDNS's
    // own health level (probes.results() stays empty and health::local_reasons never reads them).
    #[test]
    fn obs_020_t47_1_failing_network_dns_does_not_degrade_node_health() {
        let checker = NetworkDns::default();
        let t = vec![Target {
            addr: "192.168.1.1:53".parse().unwrap(),
            role: "gateway".into(),
            networks: vec!["LAN".into()],
        }];
        for now in [10, 70] {
            checker.record(
                &t,
                vec![RoundOutcome {
                    external: Err("timed out".into()),
                    local: Some(Err("timed out".into())),
                    local_skipped: None,
                }],
                500,
                "example.com",
                Some("nas.home.arpa"),
                now,
            );
        }
        assert_eq!(checker.results()[0].consecutive_failures, 2);
        let probes = crate::probes::Probes::default();
        let l = crate::health::Local {
            serving: true,
            upstreams: &[],
            recent: &[],
            lists: None,
            disk_used_percent: None,
            probes: &probes.results(),
            cert_warn_days: 14,
            kubernetes_stale_s: None,
            unknown_categories: &[],
        };
        let h = crate::health::summarize(crate::health::local_reasons(&l), vec![], String::new());
        assert_eq!(h.level, "healthy");
    }
}
