// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-004, CLU-010, DNS-010 (T31.20; ADR-1121) — Companion pages runtime,
//! background `wrendns-companion` thread (nice 10, lazy start/stop), bounded HTTP/1.1+TLS
//! manifest discovery & 30 s health probing, and cluster-wide `[[companion]]` write/replication
//! helpers.
//!
//! Nothing here runs on the DNS query path (`CLU-004`). With zero enabled companions, the
//! `wrendns-companion` thread does not run.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;
use tracing::warn;
use wrendns_api::companions_api::{
    CompanionCertInfo, CompanionDiscoverManifest, CompanionDiscoverRequest, CompanionDiscoverTls,
    CompanionDiscovery, CompanionEntry, CompanionNameHolder, CompanionNodeHealth,
    CompanionPageInfo, CompanionPatch, CompanionsList,
};
use wrendns_api::edge_facts::EdgeFactsSetting;
use wrendns_api::node_facts::NodeFactsSetting;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::companion::{
    ALLOWED_ICONS, CompanionConfig, CompanionEdgeFacts, CompanionNodeFacts, CompanionPage,
    CompanionRecord, CompanionSection, ParsedUpstream, parse_upstream, refused_address_reason,
    valid_companion_id, valid_label, valid_page_id, valid_page_path, valid_product_id,
};
use wrendns_config::{Config, SafeString};
use wrendns_filter::fetch::Resolve as _;
use wrendns_telemetry::prom::PromWriter;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::http::Sources;

/// Cluster RPC kind for forwarding a `[[companion]]` write from a replica to the primary.
pub(crate) const KIND_WRITE: &str = "companions.write";
/// Cluster RPC kind for forwarding guarded `companions` preview/apply from a replica to primary.
pub(crate) const KIND_GUARDED: &str = "companions.guarded";

const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024;
const MAX_HEALTH_BYTES: usize = 1024;

/// Per-companion health snapshot maintained by the `wrendns-companion` thread.
#[derive(Debug, Clone)]
pub(crate) struct ProbeSnapshot {
    pub(crate) state: String,
    pub(crate) reason: Option<String>,
    pub(crate) checked_at: String,
    pub(crate) cert: Option<CompanionCertInfo>,
    pub(crate) skew_seconds: Option<i64>,
}

enum Command {
    Reconfigure {
        companions: Vec<CompanionConfig>,
        member_ips: Vec<IpAddr>,
    },
    Discover {
        req: CompanionDiscoverRequest,
        member_ips: Vec<IpAddr>,
        reply: oneshot::Sender<Result<RawDiscovery, Problem>>,
    },
    /// REQ: API-906 (T31.21, §7.14.3, §8.5) — empty `POST /.well-known/wrendns-companion/v1/revoke`
    /// hint telling the companion to refresh `self` and `keys` (rate-limited 1/min per companion).
    RevokeHint {
        companion: Box<CompanionConfig>,
        member_ips: Vec<IpAddr>,
    },
    /// REQ: API-906 (T31.27, §8.7) — executes a Stage 2 pass-through upstream exchange on the
    /// lowered-priority `wrendns-companion` thread.
    RunProxy(Pin<Box<dyn Future<Output = ()> + Send>>),
    Stop,
}

struct WorkerHandle {
    tx: mpsc::UnboundedSender<Command>,
    join: JoinHandle<()>,
}

impl std::fmt::Debug for WorkerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerHandle").finish_non_exhaustive()
    }
}

/// REQ: API-906, CLU-004 (T31.20, T31.21, T31.27) — lazy `wrendns-companion` background runtime,
/// sealed per-node Ed25519 signing key store, and Stage 2 pass-through proxy state.
#[derive(Debug, Default)]
pub(crate) struct Runtime {
    snapshots: Arc<ArcSwap<BTreeMap<String, ProbeSnapshot>>>,
    worker: Mutex<Option<WorkerHandle>>,
    pub(crate) keys: crate::companion_keys::KeyStore,
    pub(crate) proxy: Arc<crate::companion_proxy::ProxyState>,
    pub(crate) node_facts_known: crate::node_facts::KnownCache,
    pub(crate) edge_facts_known: crate::node_facts::KnownCache,
}

impl Runtime {
    /// Reconciles the `wrendns-companion` thread against `cfg.companion`: starts it on the first
    /// enabled companion and stops it when the last enabled companion is disabled or removed.
    pub(crate) fn reconfigure(&self, cfg: &Config, member_ips: Vec<IpAddr>) {
        let enabled: Vec<CompanionConfig> = cfg
            .companion
            .iter()
            .filter(|c| c.enabled)
            .cloned()
            .collect();
        // End any Stage 2 passes for disabled or removed companions, and for one that is a link now (§8.3).
        for c in &cfg.companion {
            if !c.enabled || c.link {
                self.proxy.passes.revoke_for_companion(c.id.as_str());
            }
        }
        let mut guard = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
        if enabled.is_empty() {
            for c in &cfg.companion {
                self.proxy.passes.revoke_for_companion(c.id.as_str());
            }
            if let Some(handle) = guard.take() {
                let _ = handle.tx.send(Command::Stop);
                // Detach join off any async caller; thread exits cleanly on Command::Stop.
                drop(handle.join);
            }
            self.snapshots.store(Arc::new(BTreeMap::new()));
            return;
        }
        if let Some(handle) = guard.as_ref()
            && handle
                .tx
                .send(Command::Reconfigure {
                    companions: enabled.clone(),
                    member_ips: member_ips.clone(),
                })
                .is_ok()
        {
            return;
        }
        // Spawn a fresh `wrendns-companion` thread.
        let snapshots = Arc::clone(&self.snapshots);
        match spawn_worker(snapshots, enabled, member_ips) {
            Ok(handle) => *guard = Some(handle),
            Err(e) => warn!(error = %e, "companions: failed to start wrendns-companion thread"),
        }
    }

    /// Lock-free read of the latest per-companion probe states.
    pub(crate) fn snapshots(&self) -> Arc<BTreeMap<String, ProbeSnapshot>> {
        self.snapshots.load_full()
    }

    /// REQ: API-906 (T31.27, §8.7) — runs an upstream Stage 2 proxy exchange on the dedicated
    /// nice-10 `wrendns-companion` thread. Returns `false` if the worker thread is not running.
    pub(crate) fn spawn_on_worker(&self, fut: Pin<Box<dyn Future<Output = ()> + Send>>) -> bool {
        let tx = {
            let guard = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|h| h.tx.clone())
        };
        tx.is_some_and(|tx| tx.send(Command::RunProxy(fut)).is_ok())
    }

    /// REQ: API-906 (T31.21, §7.14.3, §8.5) — queues an empty `revoke` refresh hint to every
    /// enabled companion on the `wrendns-companion` thread (never blocking callers or DNS).
    pub(crate) fn send_revoke_hints(&self, cfg: &Config, member_ips: &[IpAddr]) {
        let tx = {
            let guard = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|h| h.tx.clone())
        };
        let Some(tx) = tx else {
            return;
        };
        for c in &cfg.companion {
            if !c.enabled || c.link {
                continue;
            }
            let _ = tx.send(Command::RevokeHint {
                companion: Box::new(c.clone()),
                member_ips: member_ips.to_owned(),
            });
        }
    }

    /// REQ: API-906 (T31.20, §8.8) — renders `wrendns_companion_up{companion}` when companions
    /// are configured.
    pub(crate) fn render_metrics(&self, cfg: &Config, w: &mut PromWriter) {
        if cfg.companion.is_empty() {
            return;
        }
        let snaps = self.snapshots.load();
        w.family(
            "wrendns_companion_up",
            "gauge",
            "1 when the companion's health probe answered ok (for a link: when its address answered), 0 otherwise.",
        );
        for c in &cfg.companion {
            if !c.enabled {
                continue;
            }
            let up = snaps
                .get(c.id.as_str())
                .is_some_and(|s| s.state == "available");
            w.sample(
                "wrendns_companion_up",
                &[("companion", c.id.as_str())],
                u8::from(up),
            );
        }
        self.proxy.render_metrics(w);
    }

    /// Runs `POST /api/v1/companions/discover` on the `wrendns-companion` thread (or a one-shot
    /// lowered-priority background thread when no companion is enabled yet).
    pub(crate) async fn discover(
        &self,
        req: CompanionDiscoverRequest,
        cfg: &Arc<Config>,
        file_cfg: &Config,
        device_names: &crate::device_dns::DeviceNames,
        member_ips: Vec<IpAddr>,
    ) -> Result<CompanionDiscovery, Problem> {
        let parsed = parse_upstream(&req.upstream)
            .map_err(|e| Problem::new(Code::BadUpstream, format!("`upstream`: {e}")))?;
        let typed_addrs = parse_typed_addresses(&req.address, &member_ips)?;

        let existing_tx = {
            let guard = self.worker.lock().unwrap_or_else(PoisonError::into_inner);
            guard.as_ref().map(|h| h.tx.clone())
        };

        let raw = if let Some(tx) = existing_tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(Command::Discover {
                    req: req.clone(),
                    member_ips: member_ips.clone(),
                    reply: reply_tx,
                })
                .is_ok()
            {
                reply_rx.await.map_err(|_| {
                    Problem::new(Code::CompanionUnreachable, "companion worker stopped")
                })??
            } else {
                discover_one_shot(req.clone(), member_ips).await?
            }
        } else {
            discover_one_shot(req.clone(), member_ips).await?
        };

        let proposed_name = Some(parsed.host.clone());
        let hosts = HostsIndex::read_blocking(cfg).await;
        let zones = ZoneIndex::read_blocking(cfg).await;
        // A device name is information only: it loses to the companion and never refuses.
        let name_holder = check_name_holder(
            &parsed.host,
            &typed_addrs,
            cfg,
            file_cfg,
            None,
            &hosts,
            &zones,
        )
        .or_else(|| device_holder(&parsed.host, device_names));

        Ok(CompanionDiscovery {
            status: raw.status,
            location: raw.location,
            manifest: raw.manifest,
            manifest_errors: raw.manifest_errors,
            tls: raw.tls,
            resolved: raw.resolved,
            proposed_name,
            name_holder,
            link_hint: raw.link_hint.map(str::to_owned),
        })
    }
}

async fn discover_one_shot(
    req: CompanionDiscoverRequest,
    member_ips: Vec<IpAddr>,
) -> Result<RawDiscovery, Problem> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("wrendns-companion".into())
        .spawn(move || {
            wrendns_net::background_thread();
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(rt) => rt.block_on(perform_discovery(req, &member_ips)),
                Err(e) => Err(Problem::internal(format!(
                    "companion runtime could not start: {e}"
                ))),
            };
            let _ = tx.send(res);
        })
        .map_err(|e| Problem::internal(format!("companion thread could not start: {e}")))?;
    rx.await
        .map_err(|_| Problem::new(Code::CompanionUnreachable, "companion discovery aborted"))?
}

fn spawn_worker(
    snapshots: Arc<ArcSwap<BTreeMap<String, ProbeSnapshot>>>,
    initial: Vec<CompanionConfig>,
    initial_ips: Vec<IpAddr>,
) -> std::io::Result<WorkerHandle> {
    let (tx, rx) = mpsc::unbounded_channel();
    let join = std::thread::Builder::new()
        .name("wrendns-companion".into())
        .spawn(move || {
            wrendns_net::background_thread();
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    warn!(error = %e, "companions: could not build runtime");
                    return;
                }
            };
            rt.block_on(worker_loop(snapshots, initial, initial_ips, rx));
        })?;
    Ok(WorkerHandle { tx, join })
}

async fn worker_loop(
    snapshots: Arc<ArcSwap<BTreeMap<String, ProbeSnapshot>>>,
    mut companions: Vec<CompanionConfig>,
    mut member_ips: Vec<IpAddr>,
    mut rx: mpsc::UnboundedReceiver<Command>,
) {
    let mut tick = tokio::time::interval(PROBE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_revoke: BTreeMap<String, std::time::Instant> = BTreeMap::new();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                probe_all(&snapshots, &companions, &member_ips).await;
            }
            cmd = rx.recv() => match cmd {
                Some(Command::Reconfigure { companions: next, member_ips: ips }) => {
                    companions = next;
                    member_ips = ips;
                    probe_all(&snapshots, &companions, &member_ips).await;
                }
                Some(Command::Discover { req, member_ips: ips, reply }) => {
                    let res = perform_discovery(req, &ips).await;
                    let _ = reply.send(res);
                }
                Some(Command::RevokeHint { companion, member_ips: ips }) => {
                    let id = companion.id.to_string();
                    let now = std::time::Instant::now();
                    let ok = last_revoke
                        .get(&id)
                        .is_none_or(|prev| now.duration_since(*prev) >= Duration::from_secs(60));
                    if ok {
                        last_revoke.insert(id, now);
                        send_one_revoke_hint(&companion, &ips).await;
                    }
                }
                Some(Command::RunProxy(fut)) => {
                    tokio::spawn(fut);
                }
                Some(Command::Stop) | None => break,
            }
        }
    }
}

/// REQ: API-906 (T31.21, §7.14.3, §8.5) — sends an empty-body `POST
/// /.well-known/wrendns-companion/v1/revoke` hint over the companion's registered transport.
async fn send_one_revoke_hint(c: &CompanionConfig, member_ips: &[IpAddr]) {
    let Ok(parsed) = parse_upstream(c.upstream.as_str()) else {
        return;
    };
    let Ok(ips) = resolve_target_ips(&parsed, &c.address, member_ips).await else {
        return;
    };
    let Some(&ip) = ips.first() else {
        return;
    };
    let host_hdr = host_header_for(&parsed);
    let req = format!(
        "POST /.well-known/wrendns-companion/v1/revoke HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Length: 0\r\nConnection: close\r\nUser-Agent: WrenDNS-Companion/1\r\n\r\n"
    );
    if parsed.https {
        let Ok(verifier) = PinnedVerifier::new(&c.tls_pin) else {
            return;
        };
        let provider = Arc::clone(&verifier.provider);
        let Ok(builder) =
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
        else {
            return;
        };
        let mut tls_cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let Ok(sn) = ServerName::try_from(parsed.host.clone()) else {
            return;
        };
        let _ = tokio::time::timeout(HTTP_TIMEOUT, async {
            if let Ok(tcp) = TcpStream::connect((ip, parsed.port)).await
                && let Ok(mut tls_stream) =
                    TlsConnector::from(Arc::new(tls_cfg)).connect(sn, tcp).await
            {
                let _ = tls_stream.write_all(req.as_bytes()).await;
                let _ = tls_stream.flush().await;
                let mut sink = [0u8; 256];
                let _ = tls_stream.read(&mut sink).await;
            }
        })
        .await;
    } else {
        let _ = tokio::time::timeout(HTTP_TIMEOUT, async {
            if let Ok(mut tcp) = TcpStream::connect((ip, parsed.port)).await {
                let _ = tcp.write_all(req.as_bytes()).await;
                let _ = tcp.flush().await;
                let mut sink = [0u8; 256];
                let _ = tcp.read(&mut sink).await;
            }
        })
        .await;
    }
}

async fn probe_all(
    snapshots: &Arc<ArcSwap<BTreeMap<String, ProbeSnapshot>>>,
    companions: &[CompanionConfig],
    member_ips: &[IpAddr],
) {
    let mut next = BTreeMap::new();
    for c in companions {
        if !c.enabled {
            continue;
        }
        let snap = probe_one(c, member_ips).await;
        next.insert(c.id.to_string(), snap);
    }
    snapshots.store(Arc::new(next));
}

struct RawDiscovery {
    status: u16,
    location: Option<String>,
    manifest: Option<CompanionDiscoverManifest>,
    manifest_errors: Vec<String>,
    tls: Option<CompanionDiscoverTls>,
    resolved: Vec<String>,
    link_hint: Option<&'static str>,
}

/// Collects every IP address bound or advertised by this node and its cluster peers so companion
/// upstreams/addresses can never target a WrenDNS node (§7.2, §8.2). Expands unspecified
/// listeners (`0.0.0.0` to IPv4 host addresses, `::` to IPv4 and IPv6 host addresses, #341).
pub(crate) fn member_ips_of(src: &Sources) -> Vec<IpAddr> {
    let cfg = src.config.load();
    let needs_host = cfg.api.listen.ip().is_unspecified()
        || cfg.listen.iter().any(|l| l.addr.ip().is_unspecified());
    let host_addrs: Vec<IpAddr> = if needs_host {
        wrendns_net::local_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|a| a.ip)
            .collect()
    } else {
        Vec::new()
    };
    member_ips_with_host(&cfg, src.cluster.as_deref(), &host_addrs)
}

pub(crate) fn member_ips_with_host(
    cfg: &Config,
    cluster: Option<&wrendns_cluster::net::Cluster>,
    host_addrs: &[IpAddr],
) -> Vec<IpAddr> {
    let mut ips = BTreeSet::new();
    let mut any_v4 = false;
    let mut any_v6 = false;
    let mut add_listener = |ip: IpAddr| {
        if ip.is_unspecified() {
            if ip.is_ipv4() {
                any_v4 = true;
            } else {
                any_v6 = true;
            }
        } else {
            ips.insert(ip);
        }
    };
    add_listener(cfg.api.listen.ip());
    for l in &cfg.listen {
        add_listener(l.addr.ip());
    }
    if any_v4 || any_v6 {
        for &ip in host_addrs {
            if !ip.is_unspecified() && (any_v6 || ip.is_ipv4()) {
                ips.insert(ip);
            }
        }
    }
    if let Some(c) = cluster {
        for a in &c.identity.meta.advertise {
            if let Some(ip) = parse_advertise_ip(a) {
                ips.insert(ip);
            }
        }
        for m in c.members() {
            for a in &m.advertise {
                if let Some(ip) = parse_advertise_ip(a) {
                    ips.insert(ip);
                }
            }
        }
        for n in c.identity.registry() {
            for a in &n.advertise {
                if let Some(ip) = parse_advertise_ip(a) {
                    ips.insert(ip);
                }
            }
        }
    }
    ips.into_iter().collect()
}

fn parse_advertise_ip(s: &str) -> Option<IpAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return (!sa.ip().is_unspecified()).then_some(sa.ip());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return (!ip.is_unspecified()).then_some(ip);
    }
    None
}

pub(crate) fn check_target_ip(ip: IpAddr, member_ips: &[IpAddr]) -> Result<(), Problem> {
    // `::ffff:192.0.2.1` is the same host as `192.0.2.1`.
    let ip = ip.to_canonical();
    if let Some(why) = refused_address_reason(ip) {
        return Err(Problem::new(Code::AddressRefused, format!("{ip}: {why}")));
    }
    if member_ips.iter().any(|m| m.to_canonical() == ip) {
        return Err(Problem::new(
            Code::AddressRefused,
            format!(
                "{ip}: belongs to a WrenDNS cluster member (a companion must not share a node's host)"
            ),
        ));
    }
    Ok(())
}

fn parse_typed_addresses(raw: &[String], member_ips: &[IpAddr]) -> Result<Vec<IpAddr>, Problem> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let ip: IpAddr = s.trim().parse().map_err(|_| {
            Problem::new(Code::AddressRefused, format!("`{s}` is not an IP address"))
        })?;
        check_target_ip(ip, member_ips)?;
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

pub(crate) async fn resolve_target_ips(
    parsed: &ParsedUpstream,
    typed: &[IpAddr],
    member_ips: &[IpAddr],
) -> Result<Vec<IpAddr>, Problem> {
    if !typed.is_empty() {
        for &ip in typed {
            check_target_ip(ip, member_ips)?;
        }
        return Ok(typed.to_vec());
    }
    let addrs = tokio::time::timeout(
        HTTP_TIMEOUT,
        crate::node_resolver::NodeResolver.resolve(parsed.host.as_str()),
    )
    .await
    .map_err(|_| {
        Problem::new(
            Code::CompanionUnreachable,
            format!("DNS lookup for `{}` timed out", parsed.host),
        )
    })?
    .map_err(|e| {
        Problem::new(
            Code::CompanionUnreachable,
            format!("cannot resolve `{}`: {e}", parsed.host),
        )
    })?;
    let mut ips = Vec::new();
    for ip in addrs {
        check_target_ip(ip, member_ips)?;
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(Problem::new(
            Code::CompanionUnreachable,
            format!("`{}` resolved to no addresses", parsed.host),
        ));
    }
    Ok(ips)
}

#[derive(Debug)]
struct CaptureVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    chain: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut slot = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        *slot = Some(chain);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
pub(crate) struct PinnedVerifier {
    pub(crate) provider: Arc<rustls::crypto::CryptoProvider>,
    webpki: Option<Arc<dyn ServerCertVerifier>>,
    ca_spkis: Vec<String>,
    leaf_spkis: Vec<String>,
    chain: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
}

impl PinnedVerifier {
    pub(crate) fn new(pins: &[SafeString]) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut use_webpki = false;
        let mut ca_spkis = Vec::new();
        let mut leaf_spkis = Vec::new();
        for p in pins {
            if p.as_str() == "webpki" {
                use_webpki = true;
            } else if let Some(hex) = p.as_str().strip_prefix("ca_spki:") {
                ca_spkis.push(hex.to_ascii_lowercase());
            } else if let Some(hex) = p.as_str().strip_prefix("leaf_spki:") {
                leaf_spkis.push(hex.to_ascii_lowercase());
            }
        }
        let webpki = if use_webpki {
            Some(build_webpki_verifier(Arc::clone(&provider))?)
        } else {
            None
        };
        Ok(Self {
            provider,
            webpki,
            ca_spkis,
            leaf_spkis,
            chain: Arc::new(Mutex::new(None)),
        })
    }
}

fn build_webpki_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map(|v| v as Arc<dyn ServerCertVerifier>)
        .map_err(|e| e.to_string())
}

fn spki_sha256_hex(der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let d = ring::digest::digest(&ring::digest::SHA256, cert.tbs_certificate.subject_pki.raw);
    Some(hex_lower(d.as_ref()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn cert_matches_dns_name(cert: &X509Certificate<'_>, host: &str) -> bool {
    let target = host.to_ascii_lowercase();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                let d_low = d.to_ascii_lowercase();
                if d_low == target {
                    return true;
                }
                if let Some(suffix) = d_low.strip_prefix("*.")
                    && let Some((_, rest)) = target.split_once('.')
                    && rest == suffix
                {
                    return true;
                }
            }
        }
    }
    false
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        *self.chain.lock().unwrap_or_else(PoisonError::into_inner) = Some(chain);

        if let Some(w) = &self.webpki
            && w.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .is_ok()
        {
            return Ok(ServerCertVerified::assertion());
        }

        if !self.ca_spkis.is_empty() || !self.leaf_spkis.is_empty() {
            let (_, leaf) = X509Certificate::from_der(end_entity.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
            if now_secs < leaf.validity().not_before.timestamp() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidYet,
                ));
            }
            if now_secs > leaf.validity().not_after.timestamp() {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired,
                ));
            }
            if let ServerName::DnsName(dns) = server_name
                && !cert_matches_dns_name(&leaf, dns.as_ref())
            {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
            if !self.leaf_spkis.is_empty() {
                let leaf_spki_hash = hex_lower(
                    ring::digest::digest(
                        &ring::digest::SHA256,
                        leaf.tbs_certificate.subject_pki.raw,
                    )
                    .as_ref(),
                );
                if self.leaf_spkis.iter().any(|pin| pin == &leaf_spki_hash) {
                    return Ok(ServerCertVerified::assertion());
                }
            }
            for ca_der in intermediates.iter().chain(std::iter::once(end_entity)) {
                let Ok((_, ca)) = X509Certificate::from_der(ca_der.as_ref()) else {
                    continue;
                };
                let spki_hash = hex_lower(
                    ring::digest::digest(&ring::digest::SHA256, ca.tbs_certificate.subject_pki.raw)
                        .as_ref(),
                );
                if self.ca_spkis.iter().any(|pin| pin == &spki_hash)
                    && leaf
                        .verify_signature(Some(&ca.tbs_certificate.subject_pki))
                        .is_ok()
                {
                    return Ok(ServerCertVerified::assertion());
                }
            }
        }

        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) struct HttpAnswer {
    pub(crate) status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

/// REQ: API-906 (issue #555, ADR-1236) — `HEAD /`, for a link: it changes nothing at the app, asks for no
/// page, sends no sign-in, and is over with the response headers. A body that a server sends anyway
/// isn't read.
pub(crate) async fn http1_head<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
) -> Result<HttpAnswer, String> {
    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {host_header}\r\nAccept: */*\r\nConnection: close\r\nUser-Agent: WrenDNS-Companion/1\r\n\r\n"
    );
    let failed = |e: std::io::Error| e.to_string();
    stream.write_all(req.as_bytes()).await.map_err(failed)?;
    stream.flush().await.map_err(failed)?;
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    // `from` is where the next answer starts: interim ones (1xx) come before the final one.
    let mut from = 0;
    loop {
        if let Some(end) = find_header_end(&raw[from..]) {
            let status = head_status(&raw[from..])?;
            if !(100..200).contains(&status) || status == 101 {
                return Ok(HttpAnswer {
                    status,
                    location: None,
                    body: Vec::new(),
                });
            }
            from += end + 4;
            continue;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("response headers exceeded 32 KiB".to_owned());
        }
        let n = stream.read(&mut chunk).await.map_err(failed)?;
        if n == 0 {
            return Err("connection closed before response headers".to_owned());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
}

/// The status of the answer that `head` starts with.
fn head_status(head: &[u8]) -> Result<u16, String> {
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut words = std::str::from_utf8(line)
        .map_err(|_| "the status line is not UTF-8".to_owned())?
        .split_whitespace();
    words
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .and_then(|_| words.next())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "malformed HTTP status line".to_owned())
}

#[allow(clippy::too_many_lines)]
async fn http1_get<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    max_body: usize,
) -> Result<HttpAnswer, String> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\nUser-Agent: WrenDNS-Companion/1\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush failed: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read failed: {e}"))?;
        if n == 0 {
            return Err("connection closed before response headers".to_owned());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("response headers exceeded 32 KiB".to_owned());
        }
    }

    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "response headers are not UTF-8".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("empty HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("malformed HTTP status line")?;

    let mut location = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "location" => location = Some(val.to_owned()),
                "content-length" => {
                    content_length = val.parse().ok();
                }
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                _ => {}
            }
        }
    }

    let mut rest = raw[header_end + 4..].to_vec();
    if let Some(len) = content_length
        && len > max_body
    {
        return Err(format!(
            "response body ({len} B) exceeded limit ({max_body} B)"
        ));
    }

    // Read remaining bytes up to limit + framing slack.
    let read_cap = if chunked {
        max_body + 2048
    } else {
        max_body + 1
    };
    while rest.len() < read_cap {
        if let Some(len) = content_length
            && rest.len() >= len
        {
            rest.truncate(len);
            break;
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("body read failed: {e}"))?;
        if n == 0 {
            break;
        }
        rest.extend_from_slice(&chunk[..n]);
    }

    let body = if chunked {
        decode_chunked(&rest, max_body)?
    } else {
        if rest.len() > max_body {
            return Err(format!("response body exceeded limit ({max_body} B)"));
        }
        rest
    };

    Ok(HttpAnswer {
        status,
        location,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(raw: &[u8], max_body: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(rel) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked body".to_owned());
        };
        let line = std::str::from_utf8(&raw[pos..pos + rel])
            .map_err(|_| "invalid chunk size".to_owned())?;
        let hex_size = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_size, 16).map_err(|_| "bad chunk size".to_owned())?;
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_body {
            return Err(format!("chunked body exceeded limit ({max_body} B)"));
        }
        if pos + size + 2 > raw.len() {
            return Err("truncated chunk payload".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub(crate) fn format_rfc3339_unix(secs: i64) -> String {
    let secs = secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// REQ: API-906 (T31.20 AC 8; §7.14.12) — the certificate warning follows a third of the
/// certificate's lifetime (`total` seconds) or, when the admin set `cert_warn_days`, that many
/// days. An expired certificate always warns.
fn cert_warns(remaining: i64, total: i64, cert_warn_days: Option<u8>) -> bool {
    match cert_warn_days {
        Some(d) => remaining <= 0 || remaining / 86_400 <= i64::from(d),
        None => remaining <= 0 || remaining.saturating_mul(3) < total,
    }
}

fn cert_info_from_chain(
    chain: &[Vec<u8>],
    cert_warn_days: Option<u8>,
) -> Option<CompanionCertInfo> {
    let leaf_der = chain.first()?;
    let (_, cert) = X509Certificate::from_der(leaf_der).ok()?;
    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let now = unix_now_i64();
    let remaining = not_after_ts - now;
    let total = (not_after_ts - not_before_ts).max(1);
    let days_left = remaining / 86_400;
    let warn = cert_warns(remaining, total, cert_warn_days);
    Some(CompanionCertInfo {
        issuer: cert.issuer().to_string(),
        not_before: format_rfc3339_unix(not_before_ts),
        not_after: format_rfc3339_unix(not_after_ts),
        days_left,
        warn,
    })
}

fn discover_tls_from_chain(
    chain: &[Vec<u8>],
    host: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Option<CompanionDiscoverTls> {
    let leaf_der = chain.first()?;
    let (_, cert) = X509Certificate::from_der(leaf_der).ok()?;
    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let now = unix_now_i64();
    let days_left = (not_after_ts - now) / 86_400;

    let mut names: Vec<String> = cert
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok().map(str::to_owned))
        .collect();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                names.push((*d).to_owned());
            }
        }
    }
    names.sort();
    names.dedup();

    let leaf_spki_sha256 = spki_sha256_hex(leaf_der)?;
    let ca_spki_sha256 = chain.get(1).and_then(|ca| spki_sha256_hex(ca));

    let verified_by_name = build_webpki_verifier(provider).is_ok_and(|v| {
        let Ok(sn) = ServerName::try_from(host.to_owned()) else {
            return false;
        };
        let end = CertificateDer::from(leaf_der.as_slice());
        let inters: Vec<CertificateDer<'_>> = chain[1..]
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        v.verify_server_cert(&end, &inters, &sn, &[], UnixTime::now())
            .is_ok()
    });

    Some(CompanionDiscoverTls {
        verified_by_name,
        names,
        issuer: cert.issuer().to_string(),
        not_before: format_rfc3339_unix(not_before_ts),
        not_after: format_rfc3339_unix(not_after_ts),
        days_left,
        leaf_spki_sha256,
        ca_spki_sha256,
    })
}

pub(crate) fn host_header_for(parsed: &ParsedUpstream) -> String {
    let default_port = if parsed.https { 443 } else { 80 };
    if parsed.port == default_port {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    }
}

/// One `GET` of a discovery, over a connection whose certificate is read and not yet judged.
async fn discovery_get(
    parsed: &ParsedUpstream,
    ip: IpAddr,
    path: &str,
) -> Result<(HttpAnswer, Option<CompanionDiscoverTls>), Problem> {
    let host_hdr = host_header_for(parsed);
    if parsed.https {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cell = Arc::new(Mutex::new(None));
        let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| Problem::internal(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CaptureVerifier {
                provider: Arc::clone(&provider),
                chain: Arc::clone(&cell),
            }))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let sn = ServerName::try_from(parsed.host.clone())
            .map_err(|_| Problem::new(Code::BadUpstream, "invalid TLS server name"))?;
        let ans = tokio::time::timeout(HTTP_TIMEOUT, async {
            let tcp = TcpStream::connect((ip, parsed.port))
                .await
                .map_err(|e| format!("connect to {ip}:{} failed: {e}", parsed.port))?;
            let mut tls_stream = TlsConnector::from(Arc::new(cfg))
                .connect(sn, tcp)
                .await
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            http1_get(&mut tls_stream, &host_hdr, path, MAX_MANIFEST_BYTES).await
        })
        .await
        .map_err(|_| {
            Problem::new(
                Code::CompanionUnreachable,
                format!("timed out reaching {}:{}", parsed.host, parsed.port),
            )
        })?
        .map_err(|e| Problem::new(Code::CompanionUnreachable, e))?;
        let chain = cell
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_default();
        let tls = discover_tls_from_chain(&chain, &parsed.host, provider);
        Ok((ans, tls))
    } else {
        let ans = tokio::time::timeout(HTTP_TIMEOUT, async {
            let mut tcp = TcpStream::connect((ip, parsed.port))
                .await
                .map_err(|e| format!("connect to {ip}:{} failed: {e}", parsed.port))?;
            http1_get(&mut tcp, &host_hdr, path, MAX_MANIFEST_BYTES).await
        })
        .await
        .map_err(|_| {
            Problem::new(
                Code::CompanionUnreachable,
                format!("timed out reaching {}:{}", parsed.host, parsed.port),
            )
        })?
        .map_err(|e| Problem::new(Code::CompanionUnreachable, e))?;
        Ok((ans, None))
    }
}

async fn perform_discovery(
    req: CompanionDiscoverRequest,
    member_ips: &[IpAddr],
) -> Result<RawDiscovery, Problem> {
    let parsed = parse_upstream(&req.upstream)
        .map_err(|e| Problem::new(Code::BadUpstream, format!("`upstream`: {e}")))?;
    let typed = parse_typed_addresses(&req.address, member_ips)?;
    let target_ips = resolve_target_ips(&parsed, &typed, member_ips).await?;
    let ip = target_ips[0];
    let path = "/.well-known/wrendns-companion/v1/manifest";
    let (answer, tls) = discovery_get(&parsed, ip, path).await?;

    let resolved: Vec<String> = target_ips.iter().map(ToString::to_string).collect();
    if (300..400).contains(&answer.status) {
        return Ok(RawDiscovery {
            status: answer.status,
            location: answer.location,
            manifest: None,
            manifest_errors: Vec::new(),
            tls,
            resolved,
            link_hint: Some("no_manifest"),
        });
    }

    if answer.status != 200 {
        return Ok(RawDiscovery {
            status: answer.status,
            location: answer.location,
            manifest: None,
            manifest_errors: vec![format!(
                "manifest endpoint answered HTTP {} (expected 200)",
                answer.status
            )],
            tls,
            resolved,
            link_hint: Some("no_manifest"),
        });
    }

    if !is_companion_manifest(&answer.body) {
        return Ok(RawDiscovery {
            status: answer.status,
            location: None,
            manifest: None,
            manifest_errors: vec![
                "the address answers, but not with a WrenDNS companion manifest".to_owned(),
            ],
            tls,
            resolved,
            link_hint: Some("no_manifest"),
        });
    }
    let (manifest, manifest_errors) = parse_manifest(&answer.body)?;
    let link_hint = if wants_link(&answer.body) {
        Some("manifest")
    } else if parsed.https && lacks_sign_in(&parsed, ip).await {
        Some("no_sign_in")
    } else {
        None
    };
    Ok(RawDiscovery {
        status: answer.status,
        location: None,
        manifest: Some(manifest),
        manifest_errors,
        tls,
        resolved,
        link_hint,
    })
}

/// REQ: API-906 (issue #555, ADR-1236) — whether the body claims to be a companion manifest at all. A
/// single-page app answers any path with its start page: that is an app without a manifest, which can
/// be added as a link. A manifest with mistakes is still refused by [`parse_manifest`].
pub(crate) fn is_companion_manifest(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            let schema = v.get("schema")?.as_str()?;
            Some(schema.starts_with("wrendns.companion.manifest/"))
        })
        .unwrap_or(false)
}

/// REQ: API-906 (issue #555, ADR-1236) — `open_hint: "link"` in the manifest. It is only an offer on the
/// form, and a link gets less than a full companion in every way, so it can't weaken anything. There
/// is no hint for the other direction.
pub(crate) fn wants_link(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .is_ok_and(|v| v.get("open_hint").and_then(serde_json::Value::as_str) == Some("link"))
}

/// REQ: API-906 (issue #555, ADR-1236) — whether the app has a manifest and not the contract's sign-in
/// part. Asked is `frame-origins`, the smallest of those endpoints: it needs no pairing and answers in
/// JSON. Only a clear answer counts; an app that doesn't answer now is offered as a full companion.
async fn lacks_sign_in(parsed: &ParsedUpstream, ip: IpAddr) -> bool {
    let path = "/.well-known/wrendns-companion/v1/frame-origins";
    discovery_get(parsed, ip, path)
        .await
        .is_ok_and(|(answer, _)| no_sign_in(answer.status, &answer.body))
}

/// Whether this answer to `frame-origins` shows that the app doesn't have the endpoint.
pub(crate) fn no_sign_in(status: u16, body: &[u8]) -> bool {
    let serves = || {
        serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| {
            v.get("frame_origins")
                .is_some_and(serde_json::Value::is_array)
        })
    };
    match status {
        200 => !serves(),
        404 | 405 | 501 => true,
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn parse_manifest(body: &[u8]) -> Result<(CompanionDiscoverManifest, Vec<String>), Problem> {
    let raw: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| Problem::new(Code::BadManifest, "manifest is not valid JSON"))?;
    let Some(obj) = raw.as_object() else {
        return Err(Problem::new(
            Code::BadManifest,
            "manifest must be a JSON object",
        ));
    };
    let schema = obj
        .get("schema")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if schema != "wrendns.companion.manifest/1" {
        return Err(Problem::new(
            Code::BadManifest,
            format!("unsupported manifest schema `{schema}`"),
        ));
    }
    let contract = obj
        .get("contract")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    if contract != 1 {
        return Err(Problem::new(
            Code::BadManifest,
            format!("unsupported contract version `{contract}` (expected 1)"),
        ));
    }

    let mut errors = Vec::new();
    let id = obj
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| valid_companion_id(s))
        .ok_or_else(|| Problem::new(Code::BadManifest, "manifest `id` is missing or invalid"))?
        .to_owned();
    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= 64)
        .ok_or_else(|| Problem::new(Code::BadManifest, "manifest `name` is missing or invalid"))?
        .to_owned();
    let version = obj
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|s| (1..=32).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        .ok_or_else(|| {
            Problem::new(
                Code::BadManifest,
                "manifest `version` is missing or invalid",
            )
        })?
        .to_owned();
    let publisher = obj
        .get("publisher")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= 64)
        .ok_or_else(|| {
            Problem::new(
                Code::BadManifest,
                "manifest `publisher` is missing or invalid",
            )
        })?
        .to_owned();

    let mut pages = Vec::new();
    if let Some(arr) = obj.get("pages").and_then(serde_json::Value::as_array) {
        let mut seen_pids = BTreeSet::new();
        for (i, p) in arr.iter().take(16).enumerate() {
            let pid = p
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let plabel = p
                .get("label")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let ppath = p
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if !valid_page_id(pid) || !seen_pids.insert(pid.to_owned()) {
                errors.push(format!("pages[{i}]: invalid or duplicate id `{pid}`"));
                continue;
            }
            if !valid_label(plabel) {
                errors.push(format!("pages[{i}]: invalid label"));
                continue;
            }
            if !valid_page_path(ppath) {
                errors.push(format!("pages[{i}]: invalid path"));
                continue;
            }
            pages.push(CompanionPageInfo {
                id: pid.to_owned(),
                label: plabel.to_owned(),
                path: ppath.to_owned(),
            });
        }
        if arr.len() > 16 {
            errors.push("pages: trimmed to at most 16 entries".to_owned());
        }
    }
    if pages.is_empty() {
        return Err(Problem::new(
            Code::BadManifest,
            "manifest must list at least one valid page",
        ));
    }

    let section_hint = obj
        .get("section_hint")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| match s {
            "Monitor" | "Devices" | "Filtering & DNS" | "System" | "Companions" => {
                Some(s.to_owned())
            }
            _ => {
                errors.push(format!("section_hint `{s}` dropped (unknown section)"));
                None
            }
        });

    let icon_hint = obj
        .get("icon_hint")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| {
            if ALLOWED_ICONS.contains(&s) {
                Some(s.to_owned())
            } else {
                errors.push(format!("icon_hint `{s}` dropped (unknown icon)"));
                None
            }
        });

    let roles = obj
        .get("roles")
        .and_then(serde_json::Value::as_object)
        .map(|m| {
            let mut out = BTreeMap::new();
            for k in ["viewer", "operator", "admin"] {
                if let Some(v) = m.get(k).and_then(serde_json::Value::as_str)
                    && !v.trim().is_empty()
                    && v.len() <= 32
                {
                    out.insert(k.to_owned(), v.to_owned());
                }
            }
            out
        })
        .filter(|m| !m.is_empty());

    let product = obj
        .get("product")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| {
            if valid_product_id(s) {
                Some(s.to_owned())
            } else {
                errors.push(format!("product `{s}` dropped (invalid product ID)"));
                None
            }
        });

    Ok((
        CompanionDiscoverManifest {
            schema: schema.to_owned(),
            contract,
            id,
            name,
            version,
            publisher,
            pages,
            section_hint,
            icon_hint,
            roles,
            product,
        },
        errors,
    ))
}

#[derive(Deserialize)]
struct HealthBody {
    status: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    time: Option<String>,
}

fn valid_health_reason(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The one question of a state check: a companion's `health`, or for a link `HEAD /` at its own
/// address. The error is the reason that the menu shows.
async fn ask_state<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
    link: bool,
) -> Result<HttpAnswer, &'static str> {
    if link {
        return http1_head(stream, host_header)
            .await
            .map_err(|_| "bad_answer");
    }
    let path = "/.well-known/wrendns-companion/v1/health";
    http1_get(stream, host_header, path, MAX_HEALTH_BYTES)
        .await
        .map_err(|_| "bad_health_answer")
}

/// REQ: API-906 (issue #555, ADR-1236) — whether a link's address answers. Any final answer below 500
/// counts: a page, a redirect (never followed), a sign-in demand or a 404 all come from a running app.
/// So does 501, which a small server gives to a `HEAD` that it doesn't know. The other 5xx answers
/// say that the app, or what stands behind its proxy, isn't working.
pub(crate) const fn link_answers(status: u16) -> bool {
    matches!(status, 200..=499 | 501)
}

#[allow(clippy::too_many_lines)]
async fn probe_one(c: &CompanionConfig, member_ips: &[IpAddr]) -> ProbeSnapshot {
    let checked_at = format_rfc3339_unix(unix_now_i64());
    let fail = |reason: &str, cert: Option<CompanionCertInfo>| ProbeSnapshot {
        state: "unavailable".to_owned(),
        reason: Some(reason.to_owned()),
        checked_at: checked_at.clone(),
        cert,
        skew_seconds: None,
    };

    let Ok(parsed) = parse_upstream(c.upstream.as_str()) else {
        return fail("bad_upstream", None);
    };
    let ips = match resolve_target_ips(&parsed, &c.address, member_ips).await {
        Ok(ips) => ips,
        Err(p) if p.code == Code::AddressRefused => return fail("address_refused", None),
        Err(_) => return fail("unreachable", None),
    };
    let ip = ips[0];
    let host_hdr = host_header_for(&parsed);

    let (answer, cert) = if parsed.https {
        let Ok(verifier) = PinnedVerifier::new(&c.tls_pin) else {
            return fail("tls_error", None);
        };
        let chain_cell = Arc::clone(&verifier.chain);
        let provider = Arc::clone(&verifier.provider);
        let Ok(builder) =
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
        else {
            return fail("tls_error", None);
        };
        let mut tls_cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let Ok(sn) = ServerName::try_from(parsed.host.clone()) else {
            return fail("tls_error", None);
        };
        let res = tokio::time::timeout(HTTP_TIMEOUT, async {
            let tcp = TcpStream::connect((ip, parsed.port))
                .await
                .map_err(|_| "unreachable")?;
            let mut tls_stream = TlsConnector::from(Arc::new(tls_cfg))
                .connect(sn, tcp)
                .await
                .map_err(|_| "tls_error")?;
            ask_state(&mut tls_stream, &host_hdr, c.link).await
        })
        .await;
        let chain = chain_cell
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_default();
        let cert = cert_info_from_chain(&chain, c.cert_warn_days);
        match res {
            Err(_) => return fail("timeout", cert),
            Ok(Err(why)) => return fail(why, cert),
            Ok(Ok(ans)) => (ans, cert),
        }
    } else {
        let res = tokio::time::timeout(HTTP_TIMEOUT, async {
            let mut tcp = TcpStream::connect((ip, parsed.port))
                .await
                .map_err(|_| "unreachable")?;
            ask_state(&mut tcp, &host_hdr, c.link).await
        })
        .await;
        match res {
            Err(_) => return fail("timeout", None),
            Ok(Err(why)) => return fail(why, None),
            Ok(Ok(ans)) => (ans, None),
        }
    };

    if c.link {
        if !link_answers(answer.status) {
            return fail("http_error", cert);
        }
        return ProbeSnapshot {
            state: "available".to_owned(),
            reason: None,
            checked_at,
            cert,
            skew_seconds: None,
        };
    }
    let Some(h) = classify_health(answer.status, &answer.body, unix_now_i64()) else {
        return fail("bad_health_answer", cert);
    };
    ProbeSnapshot {
        state: h.state.to_owned(),
        reason: h.reason,
        checked_at,
        cert,
        skew_seconds: h.skew_seconds,
    }
}

/// What the node reads out of one health answer.
#[derive(Debug, PartialEq, Eq)]
struct HealthReading {
    state: &'static str,
    reason: Option<String>,
    skew_seconds: Option<i64>,
}

/// REQ: API-906 (T31.20 AC 8; §8.8, §7.14.12) — only a `200` with a body that matches the schema
/// counts; `degraded` and `down` must come with `200`. Anything else (another status, a redirect,
/// an HTML page from a single-page app's fallback, an unknown `status`) is `None` and the caller
/// shows the companion unavailable with `bad_health_answer`. A `reason` outside
/// `^[a-z0-9_]{1,64}$` is shown as `unknown`; `time` gives the clock skew.
fn classify_health(status: u16, body: &[u8], now: i64) -> Option<HealthReading> {
    if status != 200 {
        return None;
    }
    let body = serde_json::from_slice::<HealthBody>(body).ok()?;
    let state = match body.status.as_str() {
        "ok" => "available",
        "degraded" => "degraded",
        "down" => "unavailable",
        _ => return None,
    };
    let reason = body.reason.map(|r| {
        if valid_health_reason(&r) {
            r
        } else {
            "unknown".to_owned()
        }
    });
    let skew_seconds = body
        .time
        .as_deref()
        .and_then(wrendns_config::parse_rfc3339)
        .map(|ts| ts - now);
    Some(HealthReading {
        state,
        reason,
        skew_seconds,
    })
}

/// REQ: API-906 (T31.20, §7.3, §7.14.12 P3) — checks whether `host` is already held by a
/// companion, configured record, hosts-file name, zone (inline or zone file), or node name, and
/// whether an ordinary API `RECORD` matches `typed_addrs` and can be adopted atomically.
/// Precedence mirrors DNS resolution (`policy.local` before `policy.zones`).
pub(crate) fn check_name_holder(
    host: &str,
    typed_addrs: &[IpAddr],
    cfg: &Config,
    file_cfg: &Config,
    ignore_companion_id: Option<&str>,
    hosts: &HostsIndex,
    zones: &ZoneIndex,
) -> Option<CompanionNameHolder> {
    let target = host.trim_end_matches('.').to_ascii_lowercase();

    for c in &cfg.companion {
        if ignore_companion_id.is_some_and(|id| id == c.id.as_str()) {
            continue;
        }
        if c.record == CompanionRecord::Managed
            && c.upstream_host()
                .is_some_and(|h| h.eq_ignore_ascii_case(&target))
        {
            return Some(CompanionNameHolder {
                kind: "companion".to_owned(),
                detail: format!("managed by companion `{}`", c.label),
                adoptable: false,
            });
        }
    }

    let file_recs: Vec<&wrendns_config::LocalRecord> = file_cfg
        .record
        .iter()
        .filter(|r| {
            r.name
                .as_str()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&target)
        })
        .collect();
    if !file_recs.is_empty() {
        return Some(CompanionNameHolder {
            kind: "record".to_owned(),
            detail: "defined as a local record in the configuration files".to_owned(),
            adoptable: false,
        });
    }

    let api_recs: Vec<&wrendns_config::LocalRecord> = cfg
        .record
        .iter()
        .filter(|r| {
            r.name
                .as_str()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&target)
        })
        .collect();
    if !api_recs.is_empty() {
        let mut adoptable = is_adoptable_record_set(&api_recs, typed_addrs);
        let co_holder = if adoptable {
            hosts
                .holder(&target)
                .map(|f| format!("the hosts file `{f}`"))
                .or_else(|| zones.holder(&target))
        } else {
            None
        };
        if co_holder.is_some() {
            adoptable = false;
        }
        let detail = if adoptable {
            "existing local A/AAAA record with matching address (can be adopted)".to_owned()
        } else if let Some(other) = co_holder {
            format!("existing local A/AAAA record matches, but {other} also holds this name")
        } else {
            "existing local DNS record holds this name".to_owned()
        };
        return Some(CompanionNameHolder {
            kind: "record".to_owned(),
            detail,
            adoptable,
        });
    }

    // A device name that composes the same label is not a clash: it loses to the companion.
    if let Some(file) = hosts.holder(&target) {
        return Some(CompanionNameHolder {
            kind: "hosts".to_owned(),
            detail: format!("the hosts file `{file}` holds this name"),
            adoptable: false,
        });
    }

    if let Some(detail) = zones.holder(&target) {
        return Some(CompanionNameHolder {
            kind: "zone".to_owned(),
            detail,
            adoptable: false,
        });
    }

    if let Some(pub_url) = &cfg.api.public_url
        && let Ok(u) = parse_upstream(pub_url.as_str())
        && u.host.eq_ignore_ascii_case(&target)
    {
        return Some(CompanionNameHolder {
            kind: "node".to_owned(),
            detail: "matches this node's public web UI host".to_owned(),
            adoptable: false,
        });
    }

    None
}

/// REQ: API-917 (ADR-1237) - why `[[companion]]` entry `id` can't have a managed record for `host`: a companion
/// sets that name itself. Its own entry then has `record = "own"`, so that only one of the two sets it.
pub(crate) fn granted_name(cfg: &Config, id: &str, host: &str) -> Option<String> {
    let g = wrendns_config::name_grant::holder(cfg, host)
        .or_else(|| cfg.name_grant.iter().find(|g| g.id == id))?;
    Some(if g.id == id {
        "this companion sets its DNS names itself: use `record = \"own\"`".to_owned()
    } else {
        format!("the companion `{}` sets this name itself", g.id)
    })
}

/// The device that is answered under `host` today, shown by discovery as information.
fn device_holder(
    host: &str,
    device_names: &crate::device_dns::DeviceNames,
) -> Option<CompanionNameHolder> {
    let target = host.trim_end_matches('.');
    device_names
        .by_ip
        .iter()
        .find(|(_, n)| n.eq_ignore_ascii_case(target))
        .map(|(ip, _)| CompanionNameHolder {
            kind: "device".to_owned(),
            detail: format!("currently answered for device {ip}; the companion's record wins"),
            adoptable: false,
        })
}

/// The names the `[local] hosts_files` hold, read once per write (never on the DNS path). The
/// lines are read by the rule the node answers from (`wrendns_policy::local::hosts_line`), so a
/// name is "held" exactly when the node would answer it. Best effort and per node: a member whose
/// files differ from this node's is not seen.
#[derive(Debug, Default, Clone)]
pub(crate) struct HostsIndex(Vec<(String, Vec<(String, IpAddr)>)>);

impl HostsIndex {
    pub(crate) fn read(cfg: &Config) -> Self {
        use wrendns_policy::local::{HostsLine, hosts_line};
        let mut files = Vec::new();
        for file in &cfg.local.hosts_files {
            let Ok(text) = std::fs::read_to_string(file.as_str()) else {
                continue;
            };
            let mut names = Vec::new();
            for line in text.lines() {
                if let HostsLine::Entry { ip, hosts, .. } = hosts_line(line) {
                    for h in hosts {
                        names.push((h.trim_end_matches('.').to_ascii_lowercase(), ip));
                    }
                }
            }
            files.push((file.as_str().to_owned(), names));
        }
        Self(files)
    }

    /// The same read, off the async runtime's threads.
    pub(crate) async fn read_blocking(cfg: &Arc<Config>) -> Self {
        let cfg = Arc::clone(cfg);
        tokio::task::spawn_blocking(move || Self::read(&cfg))
            .await
            .unwrap_or_default()
    }

    fn holder(&self, target: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(_, names)| names.iter().any(|(n, _)| n == target))
            .map(|(f, _)| f.as_str())
    }

    fn addresses(&self, target: &str) -> Vec<IpAddr> {
        self.0
            .iter()
            .flat_map(|(_, names)| names.iter())
            .filter(|(n, _)| n == target)
            .map(|(_, ip)| *ip)
            .collect()
    }
}

#[derive(Debug, Clone)]
struct ZoneEntry {
    apex: String,
    grouped: bool,
    file: Option<String>,
    records: Vec<(String, Option<IpAddr>)>,
}

/// Normalized authoritative `[[zone]]` records (both `z.file` parsed with [`crate::import::parse_zone`]
/// and inline `z.record`), ordered most-specific apex first and group-scoped before global to match
/// `policy.zones` resolution (#341).
#[derive(Debug, Default, Clone)]
pub(crate) struct ZoneIndex(Vec<ZoneEntry>);

fn normalize_zone_owner(name: &str, apex: &str) -> String {
    let trimmed = name.trim();
    if trimmed == "@" {
        return apex.to_owned();
    }
    if let Some(abs) = trimmed.strip_suffix('.') {
        return abs.to_ascii_lowercase();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == apex || lower.ends_with(&format!(".{apex}")) {
        lower
    } else {
        format!("{lower}.{apex}")
    }
}

impl ZoneIndex {
    pub(crate) fn read(cfg: &Config) -> Self {
        let mut zones: Vec<ZoneEntry> = cfg
            .zone
            .iter()
            .map(|z| {
                let apex = z.name.as_str().trim_end_matches('.').to_ascii_lowercase();
                let mut records = Vec::new();
                if let Some(path) = z.file.as_deref()
                    && let Ok(text) = std::fs::read_to_string(path)
                {
                    let parsed = crate::import::parse_zone(&text, Some(&apex));
                    for r in parsed.records {
                        records.push((
                            r.name.trim_end_matches('.').to_ascii_lowercase(),
                            r.value.parse::<IpAddr>().ok(),
                        ));
                    }
                }
                for r in &z.record {
                    records.push((
                        normalize_zone_owner(r.name.as_str(), &apex),
                        r.value.as_str().parse::<IpAddr>().ok(),
                    ));
                }
                ZoneEntry {
                    apex,
                    grouped: !z.groups.is_empty(),
                    file: z.file.as_ref().map(|f| f.as_str().to_owned()),
                    records,
                }
            })
            .collect();
        zones.sort_by(|a, b| {
            let a_labels = a.apex.split('.').count();
            let b_labels = b.apex.split('.').count();
            b_labels
                .cmp(&a_labels)
                .then_with(|| b.apex.len().cmp(&a.apex.len()))
                .then_with(|| b.grouped.cmp(&a.grouped))
        });
        Self(zones)
    }

    /// The same read, off the async runtime's threads.
    pub(crate) async fn read_blocking(cfg: &Arc<Config>) -> Self {
        let cfg = Arc::clone(cfg);
        tokio::task::spawn_blocking(move || Self::read(&cfg))
            .await
            .unwrap_or_default()
    }

    pub(crate) fn holder(&self, target: &str) -> Option<String> {
        self.0
            .iter()
            .find(|z| z.apex == target || z.records.iter().any(|(n, _)| n == target))
            .map(|z| match &z.file {
                Some(file) if z.apex != target => {
                    format!(
                        "authoritative zone `{}` (including `{file}`) holds this name",
                        z.apex
                    )
                }
                _ => format!("authoritative zone `{}` holds this name", z.apex),
            })
    }

    fn addresses(&self, target: &str) -> Vec<IpAddr> {
        for z in &self.0 {
            let ips: Vec<IpAddr> = z
                .records
                .iter()
                .filter(|(n, _)| n == target)
                .filter_map(|(_, ip)| *ip)
                .collect();
            if !ips.is_empty() {
                return ips;
            }
        }
        Vec::new()
    }
}

/// Whether `c` is new or has a different upstream, address or record than the entry of the same
/// id in `before`. Only such an entry is checked against the clash rule and the member rule, so
/// one stale line never blocks a write that does not touch the name.
pub(crate) fn is_moved(before: &Config, c: &CompanionConfig) -> bool {
    before
        .companion
        .iter()
        .find(|b| b.id == c.id)
        .is_none_or(|b| b.upstream != c.upstream || b.address != c.address || b.record != c.record)
}

/// How long the lookups of one registry write may take together.
const NAME_LOOKUP_BUDGET: Duration = Duration::from_secs(5);

/// Every address this node itself would answer for `host`: `policy.local` (`cfg.record`,
/// managed names of other companions, hosts-file lines) wins before `policy.zones` (#341).
pub(crate) fn local_addresses(
    host: &str,
    cfg: &Config,
    ignore_id: &str,
    hosts: &HostsIndex,
    zones: &ZoneIndex,
) -> Vec<IpAddr> {
    let target = host.trim_end_matches('.').to_ascii_lowercase();
    let same = |n: &str| n.trim_end_matches('.').eq_ignore_ascii_case(&target);
    let mut out = Vec::new();
    for r in cfg.record.iter().filter(|r| same(r.name.as_str())) {
        if let Ok(ip) = r.value.as_str().parse::<IpAddr>() {
            out.push(ip);
        }
    }
    for c in &cfg.companion {
        if c.id.as_str() != ignore_id
            && c.record == CompanionRecord::Managed
            && c.upstream_host().is_some_and(|h| same(&h))
        {
            out.extend(c.address.iter().copied());
        }
    }
    out.extend(hosts.addresses(&target));
    if out.is_empty() {
        out.extend(zones.addresses(&target));
    }
    out
}

/// REQ: API-906 (T31.20 AC 3, section 7.2) — "same host is refused, by address": for every new or
/// moved entry, whether or not an address is typed, the name is refused when this node's own data
/// (records, hosts files, zones, managed names) or a lookup through the node's resolver gives a
/// member's address or an address of a refused class. The resolver keeps an answer that is one of
/// this node's own listener addresses, which the fetch resolver would strip. The lookups run together
/// under one time budget before the write lock is taken; a name that does not resolve, or a budget
/// that runs out, is accepted. The check is point-in-time: the connect checks the address again at
/// every probe, and a name that moves afterwards is refused there.
async fn check_names_not_members(
    companions: &[CompanionConfig],
    before: &Config,
    member_ips: &[IpAddr],
    hosts: &HostsIndex,
    zones: &ZoneIndex,
) -> Result<(), Problem> {
    let mut lookups = tokio::task::JoinSet::new();
    for c in companions.iter().filter(|c| is_moved(before, c)) {
        let Some(host) = c.upstream_host() else {
            continue;
        };
        for ip in local_addresses(&host, before, c.id.as_str(), hosts, zones) {
            check_target_ip(ip, member_ips).map_err(|p| {
                Problem::new(
                    p.code,
                    format!("`{host}` is answered by this node and {}", p.detail),
                )
            })?;
        }
        let ips = member_ips.to_vec();
        lookups.spawn(async move {
            let found = crate::node_resolver::resolve_unstripped(&host).await;
            found
                .ok()
                .into_iter()
                .flatten()
                .try_for_each(|ip| check_target_ip(ip, &ips))
                .map_err(|p| {
                    Problem::new(
                        p.code,
                        format!("`{host}` resolves to an address that {}", p.detail),
                    )
                })
        });
    }
    let drained = tokio::time::timeout(NAME_LOOKUP_BUDGET, async {
        while let Some(done) = lookups.join_next().await {
            if let Ok(Err(p)) = done {
                return Err(p);
            }
        }
        Ok(())
    })
    .await;
    lookups.abort_all();
    drained.unwrap_or(Ok(()))
}

pub(crate) fn is_adoptable_record_set(
    recs: &[&wrendns_config::LocalRecord],
    typed_addrs: &[IpAddr],
) -> bool {
    if recs.is_empty() || typed_addrs.is_empty() {
        return false;
    }
    let mut rec_ips = BTreeSet::new();
    for r in recs {
        let rt = r.rtype.as_str();
        if !rt.eq_ignore_ascii_case("A") && !rt.eq_ignore_ascii_case("AAAA") {
            return false;
        }
        let Ok(ip) = r.value.as_str().parse::<IpAddr>() else {
            return false;
        };
        rec_ips.insert(ip);
    }
    let want: BTreeSet<IpAddr> = typed_addrs.iter().copied().collect();
    rec_ips == want
}

/// Builds the `CompanionsList` view for `GET /api/v1/companions`.
pub(crate) fn list_for_api(src: &Sources, is_admin: bool) -> CompanionsList {
    let cfg = src.config.load();
    let snaps = src.companions.snapshots();
    let node = crate::http::node_name(&cfg);
    let now = crate::companion_keys::now_secs();
    let token_states = src
        .auth
        .get()
        .map(|a| a.companion_token_states())
        .unwrap_or_default();
    let companions = cfg
        .companion
        .iter()
        .map(|c| {
            let mut entry = entry_from_config(c, snaps.get(c.id.as_str()), &node, is_admin);
            // REQ: API-920 - during a start-up hold the key is out of the configuration in force.
            if entry.node_facts.is_some()
                && let Some(judged) = crate::node_facts::entry(src, c.id.as_str())
            {
                entry.node_facts = Some(node_facts_setting(judged.node_facts));
                entry.node_facts_allowed = Some(crate::node_facts::allowed(src, &judged));
            }
            // REQ: API-921 - during a start-up hold the key is out of the configuration in force.
            if entry.edge_facts.is_some()
                && let Some(judged) = crate::edge_facts::entry(src, c.id.as_str())
            {
                entry.edge_facts = Some(edge_facts_setting(judged.edge_facts));
                entry.edge_facts_allowed = Some(crate::edge_facts::allowed(src, &judged));
            }
            if c.enabled
                && let Some(product) = &c.product
            {
                let (status, _) =
                    crate::companion_keys::evaluate_product_entitlement(src, product.as_str(), now);
                if !status.permits_access() {
                    "licence_ended".clone_into(&mut entry.state);
                    entry.reason = status.error_code().map(str::to_owned);
                }
            }
            if !c.link {
                apply_pairing_state(
                    &mut entry,
                    c.enabled,
                    token_states.get(c.id.as_str()).copied(),
                    is_admin,
                );
            }
            // REQ: API-912 (T55.2) — active block count is admin-only.
            entry.active_blocks = is_admin.then(|| {
                crate::companion_blocks::active_count_for(
                    &cfg,
                    c.id.as_str(),
                    i64::try_from(now).unwrap_or(i64::MAX),
                )
            });
            entry
        })
        .collect();
    let home_domain = cfg
        .local
        .device_domain
        .as_ref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    CompanionsList {
        companions,
        home_domain,
        // REQ: API-906 (ADR-1253)
        version: is_admin.then(|| crate::guarded::companions::list_version(&cfg.companion)),
    }
}

/// REQ: API-906 (#397) — surfaces admin-only `paired` status and marks an enabled companion whose
/// issued bundle has not yet authenticated once as `degraded` / `pairing_needed`.
fn apply_pairing_state(
    entry: &mut CompanionEntry,
    enabled: bool,
    tok_state: Option<wrendns_api::auth::CompanionTokenState>,
    is_admin: bool,
) {
    use wrendns_api::auth::CompanionTokenState;
    if is_admin {
        entry.paired = Some(matches!(tok_state, Some(CompanionTokenState::Paired)));
    }
    if enabled
        && entry.state != "licence_ended"
        && matches!(tok_state, Some(CompanionTokenState::AwaitingPair))
        && (entry.state == "available"
            || entry.state == "degraded"
            || entry.reason.as_deref() == Some("pending"))
    {
        "degraded".clone_into(&mut entry.state);
        entry.reason = Some("pairing_needed".to_owned());
        if let Some(nodes) = entry.nodes.as_mut() {
            for n in nodes {
                "degraded".clone_into(&mut n.state);
                n.reason = Some("pairing_needed".to_owned());
            }
        }
    }
}

pub(crate) fn entry_from_config(
    c: &CompanionConfig,
    snap: Option<&ProbeSnapshot>,
    node: &str,
    is_admin: bool,
) -> CompanionEntry {
    let origin = c
        .upstream_origin()
        .unwrap_or_else(|| c.upstream.to_string());
    let (state, reason, checked_at, cert, skew_seconds) = match snap {
        Some(s) => (
            s.state.clone(),
            s.reason.clone(),
            Some(s.checked_at.clone()),
            s.cert.clone(),
            s.skew_seconds,
        ),
        None if !c.enabled => (
            "unavailable".to_owned(),
            Some("disabled".to_owned()),
            None,
            None,
            None,
        ),
        None => (
            "unavailable".to_owned(),
            Some("pending".to_owned()),
            None,
            None,
            None,
        ),
    };
    let managed_name = (c.record == CompanionRecord::Managed)
        .then(|| c.upstream_host())
        .flatten();
    let nodes = is_admin.then(|| {
        vec![CompanionNodeHealth {
            node: node.to_owned(),
            state: state.clone(),
            reason: reason.clone(),
            checked_at: checked_at.clone(),
            skew_seconds,
        }]
    });
    CompanionEntry {
        id: c.id.to_string(),
        label: c.label.to_string(),
        icon: c.icon.to_string(),
        section: c.section.as_str().to_owned(),
        link: c.link,
        pages: c
            .pages
            .iter()
            .map(|p| CompanionPageInfo {
                id: p.id.to_string(),
                label: p.label.to_string(),
                path: p.path.to_string(),
            })
            .collect(),
        origin,
        open: "tab".to_owned(), // recomputed per-request by wrendns-api::companions_api
        state,
        reason,
        checked_at,
        upstream: is_admin.then(|| c.upstream.to_string()),
        address: is_admin.then(|| c.address.iter().map(ToString::to_string).collect()),
        record: is_admin.then(|| match c.record {
            CompanionRecord::Managed => "managed".to_owned(),
            CompanionRecord::Own => "own".to_owned(),
        }),
        managed_name: is_admin.then_some(managed_name).flatten(),
        tls_pin: is_admin.then(|| c.tls_pin.iter().map(ToString::to_string).collect()),
        min_role: is_admin.then(|| c.min_role.as_str().to_owned()),
        claims: is_admin.then(|| c.claims.iter().map(ToString::to_string).collect()),
        scopes: is_admin.then(|| c.scopes.iter().map(ToString::to_string).collect()),
        allow_relay: is_admin.then_some(c.allow_relay),
        blocked_paths: is_admin.then(|| c.blocked_paths.iter().map(ToString::to_string).collect()),
        request_headers: is_admin
            .then(|| c.request_headers.iter().map(ToString::to_string).collect()),
        cert_warn_days: is_admin.then(|| c.cert_warn_days.map(u16::from)).flatten(),
        header_timeout_s: is_admin.then(|| u16::try_from(c.header_timeout_s).unwrap_or(30)),
        enabled: is_admin.then_some(c.enabled),
        paired: None,
        // REQ: API-920 - not for a link, which has no token.
        node_facts: (is_admin && !c.link).then(|| node_facts_setting(c.node_facts)),
        node_facts_allowed: (is_admin && !c.link).then(|| c.node_facts_allowed()),
        // REQ: API-921
        edge_facts: (is_admin && !c.link).then(|| edge_facts_setting(c.edge_facts)),
        edge_facts_allowed: (is_admin && !c.link).then(|| c.edge_facts_allowed()),
        product: is_admin
            .then(|| c.product.as_ref().map(ToString::to_string))
            .flatten(),
        cert: if is_admin { cert } else { None },
        skew_seconds: if is_admin { skew_seconds } else { None },
        nodes,
        active_blocks: None,
    }
}

/// A change to one entry, applied by the primary to the list it holds at that moment.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EditOp {
    Patch {
        id: String,
        patch: Box<CompanionPatch>,
    },
    Remove {
        id: String,
        keep_record: bool,
    },
}

/// What one registry write does on the primary.
enum Write {
    /// Replaces the list (the guarded row).
    Replace {
        companions: Vec<CompanionConfig>,
        adopt_records: Vec<String>,
        keep_records: Vec<(String, Vec<IpAddr>)>,
    },
    /// Edits one entry of the list in force.
    Edit(EditOp),
}

/// Wire request for forwarding a cluster-wide companion registry update from a replica to the
/// primary (`KIND_WRITE`).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ClusterWriteRequest {
    /// The sender's list. A primary of an older build replaces its registry with it; a current
    /// primary applies `op` instead when there is one.
    pub(crate) companions: Vec<CompanionConfig>,
    /// An edit to apply to the primary's own list, under its lock (never the whole list).
    #[serde(default)]
    pub(crate) op: Option<EditOp>,
    #[serde(default)]
    pub(crate) adopt_records: Vec<String>,
    #[serde(default)]
    pub(crate) keep_records: Vec<(String, Vec<IpAddr>)>,
    /// REQ: API-906 (ADR-1253) - the state of the list that the write was made from; the primary
    /// refuses the write when it holds another one. A primary of an older build doesn't read it.
    #[serde(default)]
    pub(crate) list_version: Option<String>,
    pub(crate) by: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ClusterWriteReply {
    ok: bool,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    detail: Option<String>,
}

/// Writes the complete cluster-wide `[[companion]]` set (via primary if on a replica), atomically
/// updating `managed::COMPANION` rows, removing any P3-adopted `managed::RECORD` rows, and
/// optionally preserving removed managed records as ordinary `managed::RECORD` rows (`keep_record`).
pub(crate) async fn write_cluster_companions(
    src: &Arc<Sources>,
    companions: Vec<CompanionConfig>,
    adopt_records: Vec<String>,
    keep_records: Vec<(String, Vec<IpAddr>)>,
    list_version: Option<String>,
    by: String,
) -> Result<(), Problem> {
    if let Some(c) = src.cluster.as_deref()
        && !c.is_primary()
    {
        return forward_write(
            c,
            ClusterWriteRequest {
                companions,
                op: None,
                adopt_records,
                keep_records,
                list_version,
                by,
            },
        )
        .await;
    }
    let write = Write::Replace {
        companions,
        adopt_records,
        keep_records,
    };
    apply_local_write(src, write, list_version, by).await
}

/// Applies one edit on the primary, to the list it holds, under its lock.
async fn edit_cluster_companions(
    src: &Arc<Sources>,
    op: EditOp,
    list_version: Option<String>,
    by: String,
) -> Result<(), Problem> {
    if let Some(c) = src.cluster.as_deref()
        && !c.is_primary()
    {
        // The list is what a primary of an older build would replace its own with.
        // and the names to keep, which an older primary reads from `keep_records`.
        let (list, keep_records) =
            apply_edit(&src.config.load(), &src.file_config.load(), op.clone())?;
        return forward_write(
            c,
            ClusterWriteRequest {
                companions: list,
                op: Some(op),
                adopt_records: Vec::new(),
                keep_records,
                list_version,
                by,
            },
        )
        .await;
    }
    apply_local_write(src, Write::Edit(op), list_version, by).await
}

async fn forward_write(
    c: &wrendns_cluster::net::Cluster,
    req: ClusterWriteRequest,
) -> Result<(), Problem> {
    let Some(primary) = c.reachable_primary() else {
        return Err(Problem::new(
            Code::PrimaryUnreachable,
            "this node cannot reach the primary to save companions",
        ));
    };
    let body = serde_json::to_vec(&req).map_err(|e| Problem::internal(e.to_string()))?;
    let reply_bytes = c
        .call(&primary, KIND_WRITE, body, Duration::from_secs(15))
        .await
        .map_err(|e| {
            Problem::new(
                Code::PrimaryUnreachable,
                format!("the primary did not accept the companion update: {e}"),
            )
        })?;
    let reply: ClusterWriteReply = serde_json::from_slice(&reply_bytes)
        .map_err(|e| Problem::internal(format!("bad companion write reply: {e}")))?;
    if reply.ok {
        return Ok(());
    }
    Err(Problem::new(
        code_from_wire(reply.code.as_deref()),
        reply
            .detail
            .unwrap_or_else(|| "the primary refused the companion update".to_owned()),
    ))
}

/// The refusals of a registry write that keep their meaning across the forward (the primary sends
/// the code's name); anything else is an invalid configuration.
fn code_from_wire(code: Option<&str>) -> Code {
    match code {
        Some("CompanionNotFound") => Code::CompanionNotFound,
        Some("CompanionListChanged") => Code::CompanionListChanged,
        Some("WeakeningNeedsGuarded") => Code::WeakeningNeedsGuarded,
        Some("SetByFile") => Code::SetByFile,
        Some("NameTaken") => Code::NameTaken,
        Some("AddressRefused") => Code::AddressRefused,
        Some("UpgradeRequired") => Code::UpgradeRequired,
        Some("CompanionNeedsCloudLink") => Code::CompanionNeedsCloudLink,
        _ => Code::InvalidConfig,
    }
}

/// Primary RPC handler for `KIND_WRITE`.
pub(crate) async fn handle_cluster_write(
    src: Arc<Sources>,
    cluster: Arc<wrendns_cluster::net::Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !cluster.is_primary() {
        return Err("only the primary writes companions".to_owned());
    }
    if cluster
        .identity
        .registry()
        .iter()
        .find(|n| n.node_id == peer)
        .is_none_or(|n| n.ephemeral)
    {
        return Err("an unknown or ephemeral member cannot write companions".to_owned());
    }
    run_cluster_write(&src, &body).await
}

/// What the primary does with a forwarded write once the sender is accepted: an `op` is applied
/// to the primary's own list (every check of a local write holds, a widening patch included),
/// otherwise the sender's list replaces it.
async fn run_cluster_write(src: &Arc<Sources>, body: &[u8]) -> Result<Vec<u8>, String> {
    let req: ClusterWriteRequest =
        serde_json::from_slice(body).map_err(|e| format!("bad companion write body: {e}"))?;
    let write = match req.op {
        Some(op) => Write::Edit(op),
        None => Write::Replace {
            companions: req.companions,
            adopt_records: req.adopt_records,
            keep_records: req.keep_records,
        },
    };
    let reply = match apply_local_write(src, write, req.list_version, req.by).await {
        Ok(()) => ClusterWriteReply {
            ok: true,
            code: None,
            detail: None,
        },
        Err(p) => ClusterWriteReply {
            ok: false,
            code: Some(format!("{:?}", p.code)),
            detail: Some(p.detail),
        },
    };
    serde_json::to_vec(&reply).map_err(|e| e.to_string())
}

/// The primary's side of a forward without the cluster handshake, for the tests.
#[cfg(test)]
pub(crate) async fn run_cluster_write_for_test(
    src: &Arc<Sources>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    run_cluster_write(src, body).await
}

/// Serializable relay metadata for forwarding a [`wrendns_api::guarded::GuardedCaller`] to the
/// primary (`KIND_GUARDED`).
#[derive(Debug, Serialize, Deserialize)]
struct WireRelay {
    reported_ip: IpAddr,
    correlation_id: Option<[u8; 16]>,
    from_tunnel_address: bool,
}

/// Serializable caller context for forwarding guarded `companions` preview/apply to the primary.
#[derive(Debug, Serialize, Deserialize)]
struct WireCaller {
    actor_name: String,
    actor_kind: String,
    actor_remote: Option<String>,
    actor_reason: Option<String>,
    relay: Option<WireRelay>,
    username: String,
    session: Option<String>,
    signed_in_at: Option<u64>,
    remote: Option<IpAddr>,
    peer: Option<IpAddr>,
    tls: bool,
}

impl From<&wrendns_api::guarded::GuardedCaller> for WireCaller {
    fn from(c: &wrendns_api::guarded::GuardedCaller) -> Self {
        Self {
            actor_name: c.actor.name.clone(),
            actor_kind: c.actor.kind.to_owned(),
            actor_remote: c.actor.remote.clone(),
            actor_reason: c.actor.reason.clone(),
            relay: c.actor.relay.as_ref().map(|r| WireRelay {
                reported_ip: r.reported_ip,
                correlation_id: r.correlation_id,
                from_tunnel_address: r.from_tunnel_address,
            }),
            username: c.username.clone(),
            session: c.session.clone(),
            signed_in_at: c.signed_in_at,
            remote: c.remote,
            peer: c.peer,
            tls: c.tls,
        }
    }
}

impl From<WireCaller> for wrendns_api::guarded::GuardedCaller {
    fn from(w: WireCaller) -> Self {
        let kind: &'static str = match w.actor_kind.as_str() {
            "session" => "session",
            "token" => "token",
            "basic" => "basic",
            _ => "system",
        };
        Self {
            actor: wrendns_api::auth::Actor {
                name: w.actor_name,
                kind,
                remote: w.actor_remote,
                reason: w.actor_reason,
                relay: w.relay.map(|r| wrendns_api::auth::RelayContext {
                    reported_ip: r.reported_ip,
                    correlation_id: r.correlation_id,
                    from_tunnel_address: r.from_tunnel_address,
                }),
            },
            username: w.username,
            session: w.session,
            signed_in_at: w.signed_in_at,
            arrived_on: None,
            remote: w.remote,
            remote_under_pending: None,
            peer: w.peer,
            tls: w.tls,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClusterGuardedRequest {
    Preview {
        caller: WireCaller,
        req: wrendns_api::guarded::GuardedPreviewRequest,
    },
    Apply {
        caller: WireCaller,
        req: wrendns_api::guarded::GuardedApplyRequest,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
enum ClusterGuardedReply {
    Preview {
        preview: wrendns_api::guarded::GuardedPreview,
    },
    Applied {
        applied: wrendns_api::guarded::GuardedApplied,
        #[serde(default)]
        companions: Option<Vec<CompanionConfig>>,
    },
    Refused {
        code: Code,
        detail: String,
        #[serde(default)]
        hint: Option<String>,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        field: Option<String>,
        #[serde(default)]
        retry_after: Option<u64>,
    },
}

impl ClusterGuardedReply {
    fn refused(p: Problem) -> Self {
        let (reason, field) = p.extra.map_or((None, None), |e| (e.reason, e.field));
        Self::Refused {
            code: p.code,
            detail: p.detail,
            hint: p.hint,
            reason,
            field,
            retry_after: p.retry_after,
        }
    }

    fn into_problem(
        code: Code,
        detail: String,
        hint: Option<String>,
        reason: Option<String>,
        field: Option<String>,
        retry_after: Option<u64>,
    ) -> Problem {
        let mut p = Problem::new(code, detail);
        if let Some(h) = hint {
            p = p.hint(h);
        }
        if let Some(r) = reason {
            p = p.reason(r);
        }
        if let Some(f) = field {
            p = p.field(f);
        }
        p.retry_after = retry_after;
        p
    }
}

/// REQ: API-906, API-902, CLU-002 (#399) — forwards a guarded `companions` preview from a replica
/// to the primary so validation, preview state, and the confirmation phrase target the primary.
pub(crate) async fn forward_guarded_preview(
    src: &Arc<Sources>,
    caller: &wrendns_api::guarded::GuardedCaller,
    mut req: wrendns_api::guarded::GuardedPreviewRequest,
) -> Result<wrendns_api::guarded::GuardedPreview, Problem> {
    req.node = None;
    let reply = call_guarded_primary(
        src,
        ClusterGuardedRequest::Preview {
            caller: WireCaller::from(caller),
            req,
        },
    )
    .await?;
    match reply {
        ClusterGuardedReply::Preview { preview } => Ok(preview),
        ClusterGuardedReply::Refused {
            code,
            detail,
            hint,
            reason,
            field,
            retry_after,
        } => Err(ClusterGuardedReply::into_problem(
            code,
            detail,
            hint,
            reason,
            field,
            retry_after,
        )),
        ClusterGuardedReply::Applied { .. } => {
            Err(Problem::internal("unexpected reply to companion preview"))
        }
    }
}

/// REQ: API-906, API-902, CLU-002 (#399) — forwards a guarded `companions` apply from a replica
/// to the primary and waits briefly until the replica's effective config reflects the new list.
pub(crate) async fn forward_guarded_apply(
    src: &Arc<Sources>,
    caller: &wrendns_api::guarded::GuardedCaller,
    mut req: wrendns_api::guarded::GuardedApplyRequest,
) -> Result<wrendns_api::guarded::GuardedApplied, Problem> {
    req.node = None;
    let reply = call_guarded_primary(
        src,
        ClusterGuardedRequest::Apply {
            caller: WireCaller::from(caller),
            req,
        },
    )
    .await?;
    match reply {
        ClusterGuardedReply::Applied {
            applied,
            companions,
        } => {
            if let Some(expected) = companions {
                wait_companions_synced(src, &expected, Duration::from_secs(5)).await;
            }
            Ok(applied)
        }
        ClusterGuardedReply::Refused {
            code,
            detail,
            hint,
            reason,
            field,
            retry_after,
        } => Err(ClusterGuardedReply::into_problem(
            code,
            detail,
            hint,
            reason,
            field,
            retry_after,
        )),
        ClusterGuardedReply::Preview { .. } => {
            Err(Problem::internal("unexpected reply to companion apply"))
        }
    }
}

async fn call_guarded_primary(
    src: &Arc<Sources>,
    req: ClusterGuardedRequest,
) -> Result<ClusterGuardedReply, Problem> {
    let Some(c) = src.cluster.as_deref() else {
        return Err(Problem::new(
            Code::NotPrimary,
            "this node is not the primary and has no cluster link",
        ));
    };
    let Some(primary) = c.reachable_primary() else {
        return Err(Problem::new(
            Code::PrimaryUnreachable,
            "this node cannot reach the primary to save companions",
        ));
    };
    let body = serde_json::to_vec(&req).map_err(|e| Problem::internal(e.to_string()))?;
    let reply_bytes = c
        .call(&primary, KIND_GUARDED, body, Duration::from_secs(20))
        .await
        .map_err(|e| {
            if e.starts_with("unknown call `") {
                Problem::new(
                    Code::UpgradeRequired,
                    "the primary node does not support forwarded guarded companion edits yet",
                )
                .hint("Upgrade the primary node, or open the UI on the primary to edit companions.")
            } else {
                Problem::new(
                    Code::PrimaryUnreachable,
                    format!("the primary did not accept the guarded companion request: {e}"),
                )
            }
        })?;
    serde_json::from_slice(&reply_bytes)
        .map_err(|e| Problem::internal(format!("bad guarded companion reply: {e}")))
}

async fn wait_companions_synced(
    src: &Arc<Sources>,
    expected: &[CompanionConfig],
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if src.config.load().companion.as_slice() == expected {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Primary RPC handler for `KIND_GUARDED`.
pub(crate) async fn handle_cluster_guarded(
    src: Arc<Sources>,
    cluster: Arc<wrendns_cluster::net::Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !cluster.is_primary() {
        return Err("only the primary handles guarded companion edits".to_owned());
    }
    if cluster
        .identity
        .registry()
        .iter()
        .find(|n| n.node_id == peer)
        .is_none_or(|n| n.ephemeral)
    {
        return Err("an unknown or ephemeral member cannot edit companions".to_owned());
    }
    run_cluster_guarded(&src, &body).await
}

async fn run_cluster_guarded(src: &Arc<Sources>, body: &[u8]) -> Result<Vec<u8>, String> {
    let req: ClusterGuardedRequest =
        serde_json::from_slice(body).map_err(|e| format!("bad guarded companion body: {e}"))?;
    let Some(engine) = src.guarded.get() else {
        let reply = ClusterGuardedReply::refused(Problem::unavailable(
            "the guarded settings engine is not ready yet",
        ));
        return serde_json::to_vec(&reply).map_err(|e| e.to_string());
    };
    let reply = match req {
        ClusterGuardedRequest::Preview { caller, req } => {
            let caller = wrendns_api::guarded::GuardedCaller::from(caller);
            match engine.preview_local(&caller, wrendns_config::guarded::COMPANIONS, &req) {
                Ok(preview) => ClusterGuardedReply::Preview { preview },
                Err(p) => ClusterGuardedReply::refused(p),
            }
        }
        ClusterGuardedRequest::Apply { caller, req } => {
            let caller = wrendns_api::guarded::GuardedCaller::from(caller);
            match engine
                .apply_local(&caller, wrendns_config::guarded::COMPANIONS, req)
                .await
            {
                Ok(applied) => ClusterGuardedReply::Applied {
                    applied,
                    companions: Some(src.config.load().companion.clone()),
                },
                Err(p) => ClusterGuardedReply::refused(p),
            }
        }
    };
    serde_json::to_vec(&reply).map_err(|e| e.to_string())
}

/// The primary's side of `KIND_GUARDED` without the cluster handshake, for the tests.
#[cfg(test)]
pub(crate) async fn run_cluster_guarded_for_test(
    src: &Arc<Sources>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    run_cluster_guarded(src, body).await
}

#[cfg(test)]
pub(crate) fn code_from_wire_for_test(code: Option<&str>) -> Code {
    code_from_wire(code)
}

#[allow(clippy::too_many_lines)]
async fn apply_local_write(
    src: &Arc<Sources>,
    write: Write,
    list_version: Option<String>,
    by: String,
) -> Result<(), Problem> {
    // The name checks need the network, so they run before the write lock is taken (a lookup never
    // holds up other writers) and against the configuration read now. An edit never moves a name.
    let cfg_now = src.config.load_full();
    let hosts = HostsIndex::read_blocking(&cfg_now).await;
    let zones = ZoneIndex::read_blocking(&cfg_now).await;
    if let Write::Replace { companions, .. } = &write {
        check_names_not_members(companions, &cfg_now, &member_ips_of(src), &hosts, &zones).await?;
    }
    let _guard = src.config_writes.lock().await;
    if let Some(p) = crate::rollout::surface::pinned_problem(src) {
        return Err(p);
    }
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database is not open yet"))?;

    let file_cfg = src.file_config.load_full();
    let before_cfg = src.config.load_full();
    let member_ips = member_ips_of(src);
    // REQ: API-906 (ADR-1253) - under the write lock, so nothing changes between this and the write.
    crate::guarded::companions::check_list_version(&before_cfg.companion, list_version.as_deref())?;

    // REQ: API-920, CLU-010 (ADR-1248) - a start-up hold has the key `node_facts` out of the list
    // in force. What is stored stays: a write keeps it, and one that names it waits.
    let facts_held = crate::upgrade_gate::HOLD
        .held_features()
        .contains(&Feature::CompanionNodeFacts);
    if facts_held
        && let Write::Edit(EditOp::Patch { patch, .. }) = &write
        && patch.node_facts.is_some()
    {
        return Err(held_facts_problem(src));
    }
    // REQ: API-921, CLU-010 (ADR-1254) - a start-up hold has the key `edge_facts` out of the list
    // in force. What is stored stays: a write keeps it, and one that names it waits.
    let edge_held = crate::upgrade_gate::HOLD
        .held_features()
        .contains(&Feature::CompanionEdgeFacts);
    if edge_held
        && let Write::Edit(EditOp::Patch { patch, .. }) = &write
        && patch.edge_facts.is_some()
    {
        return Err(held_edge_problem(src));
    }

    // A whole list says a value for every entry (a missing key is `automatic`); an edit is built
    // from the list in force, which has the key out during a hold.
    let replaces = matches!(write, Write::Replace { .. });

    // An edit is applied to the list in force now, under the lock, so it can never undo a
    // narrowing (a removal, a disable, a scope cut) that was written meanwhile.
    let (companions, adopt_records, keep_records) = match write {
        Write::Replace {
            companions,
            adopt_records,
            keep_records,
        } => (companions, adopt_records, keep_records),
        Write::Edit(op) => {
            let (list, keep) = apply_edit(&before_cfg, &file_cfg, op)?;
            (list, Vec::new(), keep)
        }
    };

    let now = crate::companion_keys::now_secs();
    // Validate candidate configuration before mutating state.db.
    for c in &companions {
        for &ip in &c.address {
            check_target_ip(ip, &member_ips)?;
        }
        if c.enabled
            && let Some(product) = &c.product
        {
            crate::companion_keys::check_product_entitlement(
                src,
                c.id.as_str(),
                product.as_str(),
                now,
            )?;
        }
    }

    let mut entries = crate::managed::entries(&state);
    let stored_facts: BTreeMap<String, CompanionNodeFacts> = if facts_held {
        entries
            .companions
            .iter()
            .map(|(id, c)| (id.clone(), c.node_facts))
            .collect()
    } else {
        BTreeMap::new()
    };
    let stored_edge: BTreeMap<String, CompanionEdgeFacts> = if edge_held {
        entries
            .companions
            .iter()
            .map(|(id, c)| (id.clone(), c.edge_facts))
            .collect()
    } else {
        BTreeMap::new()
    };

    // Filter out companions defined in files (files win).
    let mut api_companions: Vec<(String, CompanionConfig)> = companions
        .into_iter()
        .filter(|c| !file_cfg.companion.iter().any(|f| f.id == c.id))
        .map(|c| (c.id.to_string(), c))
        .collect();

    // REQ: API-920, CLU-010 (ADR-1248) - during the hold the stored value stays. A whole list with
    // another one is refused, as a `PATCH` is, `automatic` included; an edit gets the stored one
    // back. A link has none. What is validated below is what is stored.
    if facts_held {
        for (id, c) in api_companions.iter_mut().filter(|(_, c)| !c.link) {
            let stored = stored_facts.get(id).copied().unwrap_or_default();
            if replaces && c.node_facts != stored {
                return Err(held_facts_problem(src));
            }
            c.node_facts = stored;
        }
    }
    if edge_held {
        for (id, c) in api_companions.iter_mut().filter(|(_, c)| !c.link) {
            let stored = stored_edge.get(id).copied().unwrap_or_default();
            if replaces && c.edge_facts != stored {
                return Err(held_edge_problem(src));
            }
            c.edge_facts = stored;
        }
    }

    // P3: remove any adopted ordinary API records if they match the companion's addresses.
    let mut records_to_delete: Vec<String> = Vec::new();
    for name in &adopt_records {
        let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if file_cfg.record.iter().any(|r| {
            r.name
                .as_str()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&lower)
        }) {
            return Err(Problem::new(
                Code::NameTaken,
                format!("`{lower}` is defined in a configuration file and cannot be adopted"),
            ));
        }
        let matching_comp = api_companions.iter().find(|(_, c)| {
            c.record == CompanionRecord::Managed
                && c.upstream_host()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&lower))
        });
        let Some((_, comp)) = matching_comp else {
            continue;
        };
        let existing_recs: Vec<&wrendns_config::LocalRecord> = before_cfg
            .record
            .iter()
            .filter(|r| {
                r.name
                    .as_str()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&lower)
            })
            .collect();
        if !is_adoptable_record_set(&existing_recs, &comp.address) {
            return Err(Problem::new(
                Code::NameTaken,
                format!("`{lower}` does not match the companion's addresses and cannot be adopted"),
            ));
        }
        entries
            .records
            .retain(|(n, _)| !n.trim_end_matches('.').eq_ignore_ascii_case(&lower));
        records_to_delete.push(lower);
    }

    // P3: keep_record=true on delete turns the managed record into an ordinary API record.
    let mut records_to_put: Vec<(String, Vec<crate::managed::RecordValue>)> = Vec::new();
    for (host, addrs) in keep_records {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if addrs.is_empty()
            || file_cfg.record.iter().any(|r| {
                r.name
                    .as_str()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(&lower)
            })
        {
            continue;
        }
        let recs: Vec<crate::managed::RecordValue> = addrs
            .iter()
            .map(|ip| crate::managed::RecordValue {
                rtype: match ip {
                    IpAddr::V4(_) => "A".to_owned(),
                    IpAddr::V6(_) => "AAAA".to_owned(),
                },
                value: ip.to_string(),
                ttl: Some(300),
                node_only: false,
            })
            .collect();
        entries
            .records
            .retain(|(n, _)| !n.trim_end_matches('.').eq_ignore_ascii_case(&lower));
        entries.records.push((lower.clone(), recs.clone()));
        records_to_put.push((lower, recs));
    }

    crate::api_backend::refuse_unadopted(src, &state)?;
    let plan_cfg = crate::api_backend::plan_files(src);
    let previous_ids: BTreeSet<String> =
        entries.companions.iter().map(|(k, _)| k.clone()).collect();
    let next_ids: BTreeSet<String> = api_companions.iter().map(|(k, _)| k.clone()).collect();
    let to_delete_companions: Vec<String> = previous_ids.difference(&next_ids).cloned().collect();
    entries.companions = api_companions.clone();
    // REQ: API-906 (ADR-1236 point 10) — an ID that this write adds: no stored entry, nor one of the
    // files or the configuration in force, has it. A token that is still stored is from an earlier
    // entry of that ID, and its holder must not get the rights of the new one.
    let added: Vec<String> = next_ids
        .difference(&previous_ids)
        .filter(|id| !before_cfg.companion.iter().any(|c| c.id.as_str() == *id))
        .cloned()
        .collect();
    // REQ: API-906 (issue #555, ADR-1236) — an entry that becomes a link, or stops being one, starts over:
    // its token ends as with a removal, and a pairing from before never comes back to life.
    let changed_kind: Vec<String> = api_companions
        .iter()
        .filter(|(id, c)| {
            before_cfg
                .companion
                .iter()
                .any(|b| b.id.as_str() == id && b.link != c.link)
        })
        .map(|(id, _)| id.clone())
        .collect();
    let ended: Vec<String> = to_delete_companions
        .iter()
        .chain(&changed_kind)
        .cloned()
        .collect();

    // REQ: API-912 (T55.2, ADR-1139 point 4) — removing a companion (or making it a link) removes every
    // block entry it owns in the same transaction, with rollback on reload failure and one audit record per
    // companion that held entries. Strip them before merge_on so merged reflects the deletion.
    let mut removed_block_counts: Vec<(String, u32)> = Vec::new();
    let mut rules_to_delete: Vec<String> = Vec::new();
    let mut prev_rules: Vec<(String, String, String)> = Vec::new();
    if !ended.is_empty() {
        let rule_rows = state.managed(crate::managed::RULE).ok().unwrap_or_default();
        for comp_id in &ended {
            let mut count = 0u32;
            let owner = format!("companion:{comp_id}");
            for r in &entries.rules {
                if crate::companion_blocks::owned_by_companion(r, comp_id) {
                    let rid = r.id.to_string();
                    if let Some(row) = rule_rows.iter().find(|row| row.name == rid) {
                        prev_rules.push((rid.clone(), owner.clone(), row.body.clone()));
                    }
                    rules_to_delete.push(rid);
                    count = count.saturating_add(1);
                }
            }
            if count > 0 {
                removed_block_counts.push((comp_id.clone(), count));
            }
        }
        entries.rules.retain(|r| {
            !ended
                .iter()
                .any(|comp_id| crate::companion_blocks::owned_by_companion(r, comp_id))
        });
    }

    let merged = crate::managed::merge_on(&plan_cfg, &file_cfg, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;

    // Check managed name collisions against zones, records, and node hosts.
    for (id, c) in &api_companions {
        if c.record == CompanionRecord::Managed
            && is_moved(&before_cfg, c)
            && let Some(host) = c.upstream_host()
            && let Some(why) = granted_name(&before_cfg, id, &host)
        {
            return Err(Problem::new(Code::NameTaken, format!("`{host}`: {why}")));
        }
        if c.record == CompanionRecord::Managed
            && is_moved(&before_cfg, c)
            && let Some(host) = c.upstream_host()
            && let Some(holder) = check_name_holder(
                &host,
                &c.address,
                &merged,
                &file_cfg,
                Some(c.id.as_str()),
                &hosts,
                &zones,
            )
        {
            return Err(Problem::new(
                Code::NameTaken,
                format!("`{host}`: {}", holder.detail),
            ));
        }
    }

    enforce_write_gate(
        src.cluster.as_deref(),
        &before_cfg,
        &merged,
        facts_held,
        edge_held,
    )
    .map_err(|why| {
        Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade every member named, then repeat the write. DNS is unaffected.")
    })?;

    let now = u64::try_from(unix_now_i64()).unwrap_or(0);

    // Snapshot rows we are about to overwrite/delete so a failed reload rolls state.db back cleanly.
    let touched_records: BTreeSet<String> = records_to_delete
        .iter()
        .chain(records_to_put.iter().map(|(n, _)| n))
        .cloned()
        .collect();
    let prev_records: Vec<(String, Option<String>)> = touched_records
        .iter()
        .map(|n| {
            let body = state
                .managed(crate::managed::RECORD)
                .ok()
                .and_then(|rows| rows.into_iter().find(|r| r.name == *n).map(|r| r.body));
            (n.clone(), body)
        })
        .collect();
    let prev_companions: Vec<(String, Option<String>)> = to_delete_companions
        .iter()
        .chain(api_companions.iter().map(|(id, _)| id))
        .map(|id| {
            let body = state
                .managed(crate::managed::COMPANION)
                .ok()
                .and_then(|rows| rows.into_iter().find(|r| r.name == *id).map(|r| r.body));
            (id.clone(), body)
        })
        .collect();

    // Before the new entry is in force. If the write fails, only a token without an entry is gone.
    if let Some(auth) = src.auth.get() {
        for id in &added {
            auth.tombstone_companion_token(id, now)?;
        }
    }

    let state_write = Arc::clone(&state);
    let by_write = by.clone();
    let del_write = to_delete_companions.clone();
    let del_rules_write = rules_to_delete.clone();
    let put_write = api_companions.clone();
    tokio::task::spawn_blocking(move || -> Result<(), Problem> {
        for rec_name in &records_to_delete {
            let _ = state_write.delete_managed(crate::managed::RECORD, rec_name, None);
        }
        for (rec_name, recs) in &records_to_put {
            let json = serde_json::to_string(recs).map_err(|e| Problem::internal(e.to_string()))?;
            state_write
                .put_managed(
                    crate::managed::RECORD,
                    rec_name,
                    &json,
                    None,
                    None,
                    now,
                    &by_write,
                )
                .map_err(|e| Problem::internal(e.to_string()))?;
        }
        for rid in &del_rules_write {
            let _ = state_write.delete_managed(crate::managed::RULE, rid, None);
        }
        for id in &del_write {
            let _ = state_write.delete_managed(crate::managed::COMPANION, id, None);
        }
        for (id, comp) in &put_write {
            let json = serde_json::to_string(comp).map_err(|e| Problem::internal(e.to_string()))?;
            state_write
                .put_managed(
                    crate::managed::COMPANION,
                    id,
                    &json,
                    None,
                    None,
                    now,
                    &by_write,
                )
                .map_err(|e| Problem::internal(e.to_string()))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| Problem::internal(format!("companion write worker failed: {e}")))??;

    // Trigger live reload so policy, device_dns, and companion probe thread update immediately.
    let (tx, rx) = oneshot::channel();
    let reloaded = if src.reload.send(tx).await.is_ok() {
        rx.await.unwrap_or(false)
    } else {
        false
    };
    if !reloaded {
        let state_rb = Arc::clone(&state);
        let by_rb = by.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for (rec_name, body) in prev_records {
                match body {
                    Some(json) => {
                        let _ = state_rb.put_managed(
                            crate::managed::RECORD,
                            &rec_name,
                            &json,
                            None,
                            None,
                            now,
                            &by_rb,
                        );
                    }
                    None => {
                        let _ = state_rb.delete_managed(crate::managed::RECORD, &rec_name, None);
                    }
                }
            }
            for (rid, owner, json) in prev_rules {
                let _ = state_rb.put_managed(
                    crate::managed::RULE,
                    &rid,
                    &json,
                    None,
                    None,
                    now,
                    &owner,
                );
            }
            for (id, body) in prev_companions {
                match body {
                    Some(json) => {
                        let _ = state_rb.put_managed(
                            crate::managed::COMPANION,
                            &id,
                            &json,
                            None,
                            None,
                            now,
                            &by_rb,
                        );
                    }
                    None => {
                        let _ = state_rb.delete_managed(crate::managed::COMPANION, &id, None);
                    }
                }
            }
        })
        .await;
        return Err(Problem::internal(
            "configuration reload failed; companion change rolled back",
        ));
    }

    // REQ: API-906 (T31.21) — ensure cluster `registry_id` exists on first companion registration,
    // keep companion token scopes in sync, tombstone removed companions (30d `companion_removed`),
    // and send empty `revoke` hints when `Self` changes.
    if !api_companions.is_empty() {
        let _ = crate::companion_keys::ensure_registry_id(src);
    }
    if let Some(auth) = src.auth.get() {
        for (id, count) in &removed_block_counts {
            let (who, via) = if changed_kind.contains(id) {
                ("companion made a link", "companion.link")
            } else {
                ("companion removed", "companion.removed")
            };
            auth.record(
                &wrendns_api::auth::Actor::system(who),
                "companion.block.remove",
                &format!("companion:{id}"),
                &serde_json::json!({
                    "companion": id,
                    "via": via,
                    "removed": count,
                }),
            );
        }
        for id in &ended {
            let _ = auth.tombstone_companion_token(id, now);
        }
        let _ = auth.sync_companion_tokens(crate::companion_keys::token_policies(&merged));
    }
    note_removed(&state, &before_cfg.companion, &merged.companion, now);

    let member_ips = member_ips_of(src);
    let after_cfg = src.config.load_full();
    src.companions.send_revoke_hints(&after_cfg, &member_ips);
    Ok(())
}

/// The cluster's gate for a write of the list. REQ: API-920 - during a start-up hold the values of
/// `node_facts` and `edge_facts` are the ones stored before it (checked by the caller), so the gate is
/// not for them.
/// Not async: the copy of the configuration is not kept in the write's future.
fn enforce_write_gate(
    cluster: Option<&wrendns_cluster::net::Cluster>,
    before: &Config,
    merged: &Config,
    facts_held: bool,
    edge_held: bool,
) -> Result<(), String> {
    if !facts_held && !edge_held {
        return crate::upgrade_gate::enforce_companions(cluster, before, merged);
    }
    let mut gated = merged.clone();
    if facts_held {
        crate::upgrade_gate::strip(&mut gated, Feature::CompanionNodeFacts);
    }
    if edge_held {
        crate::upgrade_gate::strip(&mut gated, Feature::CompanionEdgeFacts);
    }
    crate::upgrade_gate::enforce_companions(cluster, before, &gated)
}

/// REQ: API-920, CLU-010 - a change of `node_facts` while a start-up hold has the key out.
fn held_facts_problem(src: &Sources) -> Problem {
    Problem::new(
        Code::UpgradeRequired,
        crate::upgrade_gate::HOLD
            .reason(src.cluster.as_deref())
            .unwrap_or_else(|| "an upgrade of the cluster is not complete".to_owned()),
    )
    .hint("Upgrade every member named, then repeat the write. DNS is unaffected.")
}

/// REQ: API-921, CLU-010 - a change of `edge_facts` while a start-up hold has the key out.
fn held_edge_problem(src: &Sources) -> Problem {
    Problem::new(
        Code::UpgradeRequired,
        crate::upgrade_gate::HOLD
            .reason(src.cluster.as_deref())
            .unwrap_or_else(|| "an upgrade of the cluster is not complete".to_owned()),
    )
    .hint("Upgrade every member named, then repeat the write. DNS is unaffected.")
}

/// REQ: API-920, CLU-010 (ADR-1248) - why a change of `node_facts` is refused when this node has no
/// connection to any of the members that block it: it can't know their version, so "upgrade it" would
/// mislead. `None` when a member that it sees is too old; the gate's own words name that one.
pub(crate) fn unseen_members_reason(
    refusal: &wrendns_cluster::gate::Refusal,
    primary: bool,
) -> Option<String> {
    if refusal.blockers.iter().any(|b| !b.version.is_empty()) {
        return None;
    }
    let names: Vec<&str> = refusal.blockers.iter().map(|b| b.node.as_str()).collect();
    let (noun, them) = if names.len() == 1 {
        ("node", "that member")
    } else {
        ("nodes", "those members")
    };
    let next = if primary {
        format!("bring {them} back online, or remove {them} from the cluster if gone for good")
    } else {
        "make the change on the primary, or on a node that sees all members".to_owned()
    };
    Some(format!(
        "this node has no connection to {noun} {}, so it can't know whether {them} can hold {}; {next}",
        names.join(", "),
        refusal.feature.what()
    ))
}

/// Applies a non-weakening `PATCH /api/v1/companions/{id}` to the cluster configuration.
pub(crate) async fn patch_companion(
    src: &Arc<Sources>,
    id: String,
    patch: CompanionPatch,
    list_version: Option<String>,
    by: String,
) -> Result<CompanionEntry, Problem> {
    // REQ: API-906 (ADR-1253)
    crate::guarded::companions::check_list_version(
        &src.config.load().companion,
        list_version.as_deref(),
    )?;
    // Refused before anything is sent; the primary checks again against the list it holds. The
    // entry answered is this one (what the patch makes of it), so a follower whose copy of the
    // configuration has not caught up does not answer with the old values.
    let (list, _) = apply_edit(
        &src.config.load(),
        &src.file_config.load(),
        EditOp::Patch {
            id: id.clone(),
            patch: Box::new(patch.clone()),
        },
    )?;
    let updated = list
        .into_iter()
        .find(|c| c.id.as_str() == id)
        .ok_or_else(|| Problem::new(Code::CompanionNotFound, format!("no companion `{id}`")))?;
    let names_node_facts = patch.node_facts.is_some();
    let names_edge_facts = patch.edge_facts.is_some();
    // REQ: API-920, CLU-010 - judged here too: an older primary would drop the field from the patch.
    let mut after = (*src.config.load_full()).clone();
    if let Some(c) = after.companion.iter_mut().find(|c| c.id == updated.id) {
        c.node_facts = updated.node_facts;
        c.edge_facts = updated.edge_facts;
    }
    crate::upgrade_gate::enforce_companions(src.cluster.as_deref(), &src.config.load(), &after)
        .map_err(|why| {
            let unseen = src.cluster.as_deref().and_then(|c| {
                let feature = if names_edge_facts && !names_node_facts {
                    Feature::CompanionEdgeFacts
                } else {
                    Feature::CompanionNodeFacts
                };
                let refused = crate::upgrade_gate::judge(Some(c), feature).err()?;
                unseen_members_reason(&refused, c.is_primary())
            });
            match unseen {
                Some(reason) => {
                    Problem::new(Code::UpgradeRequired, reason).hint("DNS is unaffected.")
                }
                None => Problem::new(Code::UpgradeRequired, why)
                    .hint("Upgrade every member named, then repeat the write. DNS is unaffected."),
            }
        })?;
    edit_cluster_companions(
        src,
        EditOp::Patch {
            id: id.clone(),
            patch: Box::new(patch),
        },
        list_version,
        by,
    )
    .await?;
    let snaps = src.companions.snapshots();
    let node = crate::http::node_name(&src.config.load());
    let mut entry = entry_from_config(&updated, snaps.get(updated.id.as_str()), &node, true);
    let tok_state = src
        .auth
        .get()
        .and_then(|a| a.companion_token_states().get(updated.id.as_str()).copied());
    // REQ: API-920 - the right as this node judges it. A start-up hold has the key out of the
    // list that the patch was applied to, so a value that it didn't name comes from there.
    if entry.node_facts.is_some() {
        let mut judged = updated.clone();
        if !names_node_facts && let Some(held) = crate::node_facts::entry(src, updated.id.as_str())
        {
            judged.node_facts = held.node_facts;
        }
        entry.node_facts = Some(node_facts_setting(judged.node_facts));
        entry.node_facts_allowed = Some(crate::node_facts::allowed(src, &judged));
    }
    // REQ: API-921 - the right as this node judges it. A start-up hold has the key out of the
    // list that the patch was applied to, so a value that it didn't name comes from there.
    if entry.edge_facts.is_some() {
        let mut judged = updated.clone();
        if !names_edge_facts && let Some(held) = crate::edge_facts::entry(src, updated.id.as_str())
        {
            judged.edge_facts = held.edge_facts;
        }
        entry.edge_facts = Some(edge_facts_setting(judged.edge_facts));
        entry.edge_facts_allowed = Some(crate::edge_facts::allowed(src, &judged));
    }
    if !updated.link {
        apply_pairing_state(&mut entry, updated.enabled, tok_state, true);
    }
    if updated.id.as_str() == "cmdb" {
        src.companion_alerts
            .on_companion_sync(updated.enabled && !updated.link);
    }
    Ok(entry)
}

/// The node-local note of the companions that were removed: `[[id, unix seconds], ...]`.
const REMOVED_KEY: &str = "companions.removed";
/// How long a removal is remembered, as long as the token of a removed companion is.
const REMOVED_KEEP_SECS: u64 = 30 * 24 * 60 * 60;
const REMOVED_MAX: usize = 64;

/// REQ: API-906 (ADR-1253) - the companions that were removed through this node as the primary and are
/// not registered again, the oldest first.
pub(crate) fn removed_lately(state: &wrendns_store::state::State, now: u64) -> Vec<(String, u64)> {
    let stored = state.meta_get(REMOVED_KEY).ok().flatten();
    let mut list: Vec<(String, u64)> = stored
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    list.retain(|(_, at)| at.saturating_add(REMOVED_KEEP_SECS) > now);
    list
}

/// Keeps what a write removed, and forgets what it registers again. A note that can't be written
/// fails nothing: the write has happened.
fn note_removed(
    state: &wrendns_store::state::State,
    before: &[CompanionConfig],
    after: &[CompanionConfig],
    now: u64,
) {
    let has = |list: &[CompanionConfig], id: &str| list.iter().any(|c| c.id.as_str() == id);
    let held = removed_lately(state, now);
    let mut list = held.clone();
    list.retain(|(id, _)| !has(after, id));
    for c in before.iter().filter(|c| !has(after, c.id.as_str())) {
        list.retain(|(id, _)| id != c.id.as_str());
        list.push((c.id.to_string(), now));
    }
    list.drain(..list.len().saturating_sub(REMOVED_MAX));
    if list == held {
        return;
    }
    if let Ok(body) = serde_json::to_string(&list)
        && let Err(e) = state.meta_set(REMOVED_KEY, Some(&body))
    {
        warn!("the removed companions can't be noted: {e}");
    }
}

/// Applies `DELETE /api/v1/companions/{id}?keepRecord=<bool>` to the cluster configuration (P3).
pub(crate) async fn delete_companion(
    src: &Arc<Sources>,
    id: String,
    keep_record: bool,
    list_version: Option<String>,
    by: String,
) -> Result<(), Problem> {
    // REQ: API-906 (ADR-1253) - said before "no companion", which an old list leads to as well; a
    // replica judges the list that it gave.
    crate::guarded::companions::check_list_version(
        &src.config.load().companion,
        list_version.as_deref(),
    )?;
    let is_cmdb = id == "cmdb";
    let op = EditOp::Remove { id, keep_record };
    edit_cluster_companions(src, op, list_version, by).await?;
    if is_cmdb {
        src.companion_alerts.on_companion_sync(false);
    }
    Ok(())
}

/// The list after `op`, taken from the list in force (`cfg`), and the names to keep as ordinary
/// records. Refuses an entry the files define, one that is not there, and a weakening field.
/// An edited list and the names to keep as ordinary records.
type Edited = (Vec<CompanionConfig>, Vec<(String, Vec<IpAddr>)>);

fn apply_edit(cfg: &Config, file_cfg: &Config, op: EditOp) -> Result<Edited, Problem> {
    let (id, patch, keep_record) = match op {
        EditOp::Patch { id, patch } => (id, Some(*patch), false),
        EditOp::Remove { id, keep_record } => (id, None, keep_record),
    };
    if let Some(field) = patch.as_ref().and_then(CompanionPatch::weakening_field) {
        return Err(Problem::new(
            Code::WeakeningNeedsGuarded,
            format!("changing `{field}` widens companion trust or access"),
        )
        .hint("Preview and confirm this change through /api/v1/guarded/companions."));
    }
    if file_cfg.companion.iter().any(|c| c.id.as_str() == id) {
        return Err(Problem::new(
            Code::SetByFile,
            format!("companion `{id}` is defined in the configuration files"),
        ));
    }
    let mut list = cfg.companion.clone();
    let Some(pos) = list.iter().position(|c| c.id.as_str() == id) else {
        return Err(Problem::new(
            Code::CompanionNotFound,
            format!("no companion `{id}`"),
        ));
    };
    let mut keep_records = Vec::new();
    if let Some(patch) = patch {
        patch_entry(&mut list[pos], patch)?;
    } else {
        let removed = list.remove(pos);
        if keep_record
            && removed.record == CompanionRecord::Managed
            && !removed.address.is_empty()
            && let Some(host) = removed.upstream_host()
        {
            keep_records.push((host, removed.address));
        }
    }
    Ok((list, keep_records))
}

fn patch_entry(entry: &mut CompanionConfig, patch: CompanionPatch) -> Result<(), Problem> {
    if let Some(label) = patch.label {
        entry.label =
            SafeString::new(label.trim()).map_err(|e| Problem::invalid(format!("`label`: {e}")))?;
    }
    if let Some(section) = patch.section {
        entry.section = match section.as_str() {
            "Monitor" => CompanionSection::Monitor,
            "Devices" => CompanionSection::Devices,
            "Filtering & DNS" => CompanionSection::FilteringDns,
            "System" => CompanionSection::System,
            "Companions" => CompanionSection::Companions,
            other => {
                return Err(Problem::invalid(format!(
                    "`section`: unknown section `{other}`"
                )));
            }
        };
    }
    if let Some(icon) = patch.icon {
        entry.icon =
            SafeString::new(icon.trim()).map_err(|e| Problem::invalid(format!("`icon`: {e}")))?;
    }
    if let Some(pages) = patch.pages {
        let mut next_pages = Vec::with_capacity(pages.len());
        for p in pages {
            next_pages.push(CompanionPage {
                id: SafeString::new(p.id.trim())
                    .map_err(|e| Problem::invalid(format!("`pages.id`: {e}")))?,
                label: SafeString::new(p.label.trim())
                    .map_err(|e| Problem::invalid(format!("`pages.label`: {e}")))?,
                path: SafeString::new(p.path.trim())
                    .map_err(|e| Problem::invalid(format!("`pages.path`: {e}")))?,
            });
        }
        entry.pages = next_pages;
    }
    if let Some(days_opt) = patch.cert_warn_days {
        entry.cert_warn_days = match days_opt {
            None => None,
            Some(d) => Some(
                u8::try_from(d).map_err(|_| Problem::invalid("`certWarnDays` must be 1 to 60"))?,
            ),
        };
    }
    if let Some(timeout_s) = patch.header_timeout_s {
        entry.header_timeout_s = u32::from(timeout_s);
    }
    if let Some(false) = patch.enabled {
        entry.enabled = false;
    }
    if let Some(setting) = patch.node_facts {
        // REQ: API-920 (ADR-1248) - off is always taken here; a new right is the guarded row's.
        let had = entry.node_facts_allowed();
        entry.node_facts = match setting {
            NodeFactsSetting::Automatic => CompanionNodeFacts::Automatic,
            NodeFactsSetting::On => CompanionNodeFacts::On,
            NodeFactsSetting::Off => CompanionNodeFacts::Off,
        };
        if entry.node_facts_allowed() && !had {
            return Err(Problem::new(
                Code::WeakeningNeedsGuarded,
                "changing `nodeFacts` gives the companion a new right",
            )
            .hint("Preview and confirm this change through /api/v1/guarded/companions."));
        }
    }
    if let Some(setting) = patch.edge_facts {
        // REQ: API-921 (ADR-1254) - off is always taken here; a new right is the guarded row's.
        let had = entry.edge_facts_allowed();
        entry.edge_facts = match setting {
            EdgeFactsSetting::Automatic => CompanionEdgeFacts::Automatic,
            EdgeFactsSetting::On => CompanionEdgeFacts::On,
            EdgeFactsSetting::Off => CompanionEdgeFacts::Off,
        };
        if entry.edge_facts_allowed() && !had {
            return Err(Problem::new(
                Code::WeakeningNeedsGuarded,
                "changing `edgeFacts` gives the companion a new right",
            )
            .hint("Preview and confirm this change through /api/v1/guarded/companions."));
        }
    }
    Ok(())
}

fn node_facts_setting(s: CompanionNodeFacts) -> NodeFactsSetting {
    match s {
        CompanionNodeFacts::Automatic => NodeFactsSetting::Automatic,
        CompanionNodeFacts::On => NodeFactsSetting::On,
        CompanionNodeFacts::Off => NodeFactsSetting::Off,
    }
}

fn edge_facts_setting(s: CompanionEdgeFacts) -> EdgeFactsSetting {
    match s {
        CompanionEdgeFacts::Automatic => EdgeFactsSetting::Automatic,
        CompanionEdgeFacts::On => EdgeFactsSetting::On,
        CompanionEdgeFacts::Off => EdgeFactsSetting::Off,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: API-906 (T31.20) — manifest validator checks schema, contract, pages, and drops bad hints.
    #[test]
    fn api_906_parse_manifest_valid_and_bad_hints() {
        let body = br#"{
            "schema": "wrendns.companion.manifest/1",
            "contract": 1,
            "id": "wrenhub",
            "name": "WrenHub",
            "version": "1.0.0",
            "publisher": "MySummitKeep",
            "pages": [
                {"id": "home", "label": "Overview", "path": "/"}
            ],
            "section_hint": "UnknownSection",
            "icon_hint": "not-an-icon",
            "product": "wrenhub"
        }"#;
        let (m, errs) = parse_manifest(body).expect("valid manifest");
        assert_eq!(m.id, "wrenhub");
        assert_eq!(m.product.as_deref(), Some("wrenhub"));
        assert_eq!(m.section_hint, None);
        assert_eq!(m.icon_hint, None);
        assert_eq!(errs.len(), 2, "{errs:?}");

        let bad_schema = br#"{"schema":"other/1","contract":1}"#;
        assert_eq!(
            parse_manifest(bad_schema).unwrap_err().code,
            Code::BadManifest
        );
    }

    // REQ: API-906, CLU-004 (T31.20 AC 1) — the `wrendns-companion` thread runs only while a
    // companion is enabled: not with no companion, not with only disabled ones, and it stops
    // again when the last one is disabled or removed.
    #[test]
    fn api_906_nothing_without_companions_thread() {
        let entry = |enabled: bool| -> CompanionConfig {
            serde_json::from_value(serde_json::json!({
                "id": "xdr", "upstream": "https://xdr.home.example.net",
                "address": ["192.0.2.30"], "label": "XDR", "enabled": enabled,
            }))
            .unwrap()
        };
        let running = |rt: &Runtime| rt.spawn_on_worker(Box::pin(async {}));
        let rt = Runtime::default();
        let mut cfg = Config::default();
        assert!(!running(&rt), "no thread before any configuration");
        rt.reconfigure(&cfg, Vec::new());
        assert!(!running(&rt), "no companion, no thread");
        cfg.companion.push(entry(false));
        rt.reconfigure(&cfg, Vec::new());
        assert!(!running(&rt), "a disabled companion starts no thread");
        cfg.companion[0] = entry(true);
        rt.reconfigure(&cfg, Vec::new());
        assert!(running(&rt), "an enabled companion starts it");
        cfg.companion[0] = entry(false);
        rt.reconfigure(&cfg, Vec::new());
        assert!(!running(&rt), "the last one disabled stops it");
        cfg.companion[0] = entry(true);
        rt.reconfigure(&cfg, Vec::new());
        assert!(running(&rt));
        cfg.companion.clear();
        rt.reconfigure(&cfg, Vec::new());
        assert!(!running(&rt), "removed, stopped");
    }

    // REQ: API-906 (T31.20 AC 8) — a health answer counts only as `200` with the schema.
    #[test]
    fn api_906_health_answer_only_200_with_the_schema_counts() {
        let ok = br#"{"status":"ok","time":"2026-12-01T10:00:00Z","version":"1.2.3"}"#;
        let now = wrendns_config::parse_rfc3339("2026-12-01T09:59:30Z").unwrap();
        let h = classify_health(200, ok, now).expect("ok");
        assert_eq!((h.state, h.skew_seconds), ("available", Some(30)));

        // Another status, a redirect, an HTML fallback page and unknown words are unavailable.
        for (status, body) in [
            (404, ok.as_slice()),
            (302, ok.as_slice()),
            (503, br#"{"status":"down"}"#.as_slice()),
            (200, b"<!doctype html><title>app</title>".as_slice()),
            (200, br#"{"status":"fine"}"#.as_slice()),
            (200, br#"{"reason":"x"}"#.as_slice()),
            (200, b"".as_slice()),
        ] {
            assert_eq!(
                classify_health(status, body, now),
                None,
                "{status} {body:?}"
            );
        }
        // `degraded` and `down` come with 200 and show as such.
        assert_eq!(
            classify_health(200, br#"{"status":"degraded","reason":"db_slow"}"#, now)
                .map(|h| (h.state, h.reason)),
            Some(("degraded", Some("db_slow".to_owned())))
        );
        assert_eq!(
            classify_health(200, br#"{"status":"down"}"#, now).map(|h| h.state),
            Some("unavailable")
        );
        // A reason outside `^[a-z0-9_]{1,64}$` is shown as unknown, never as sent.
        for bad in ["Bad Reason", "<script>", "", "x-y"] {
            let body = format!(
                r#"{{"status":"degraded","reason":{}}}"#,
                serde_json::json!(bad)
            );
            assert_eq!(
                classify_health(200, body.as_bytes(), now).and_then(|h| h.reason),
                Some("unknown".to_owned()),
                "{bad}"
            );
        }
    }

    // REQ: API-906 (T31.20 AC 8) — the certificate warning follows a third of the lifetime, or
    // `cert_warn_days` when the admin set it.
    #[test]
    fn api_906_certificate_warning_follows_a_third_of_the_lifetime() {
        let day = 86_400;
        // A 90-day certificate renewed at 30 days left never warns; below a third it does.
        assert!(!cert_warns(30 * day, 90 * day, None));
        assert!(cert_warns(29 * day, 90 * day, None));
        // A 6-day certificate warns only when its renewal is late (under 2 days left).
        assert!(!cert_warns(3 * day, 6 * day, None));
        assert!(cert_warns(day, 6 * day, None));
        // `cert_warn_days` replaces the rule.
        assert!(cert_warns(10 * day, 90 * day, Some(14)));
        assert!(!cert_warns(20 * day, 90 * day, Some(14)));
        // Expired always warns.
        assert!(cert_warns(-1, 90 * day, Some(1)));
        assert!(cert_warns(0, 90 * day, None));
    }

    // REQ: API-906 (T31.20) — health reason allowlist rejects control/uppercase/symbols.
    #[test]
    fn api_906_health_reason_regex() {
        assert!(valid_health_reason("db_reconnecting"));
        assert!(valid_health_reason("ok_1"));
        assert!(!valid_health_reason(""));
        assert!(!valid_health_reason("UpperCase"));
        assert!(!valid_health_reason("has space"));
        assert!(!valid_health_reason(&"a".repeat(65)));
    }

    // REQ: API-906 (T31.20, §7.14.12 P3) — adoptable record check requires exact A/AAAA IP match.
    #[test]
    fn api_906_p3_adoptable_record_set() {
        let rec_a = wrendns_config::LocalRecord {
            name: SafeString::new("xdr.home.example.net").unwrap(),
            rtype: SafeString::new("A").unwrap(),
            value: SafeString::new("192.0.2.20").unwrap(),
            ttl: Some(300),
            node_only: false,
        };
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        let other: IpAddr = "192.0.2.21".parse().unwrap();
        assert!(is_adoptable_record_set(&[&rec_a], &[ip]));
        assert!(!is_adoptable_record_set(&[&rec_a], &[other]));

        let rec_txt = wrendns_config::LocalRecord {
            name: SafeString::new("xdr.home.example.net").unwrap(),
            rtype: SafeString::new("TXT").unwrap(),
            value: SafeString::new("hello").unwrap(),
            ttl: None,
            node_only: false,
        };
        assert!(!is_adoptable_record_set(&[&rec_a, &rec_txt], &[ip]));
    }
}
