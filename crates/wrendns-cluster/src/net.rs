//! The cluster channel (REQ: CLU-001; `spec/12` §3): mTLS over HTTP/2 on the cluster port.
//!
//! - `POST /cluster/v1/join`: no client certificate needed; the joining node verified *us*
//!   by the CA fingerprint in its token and proves the token secret; it gets a certificate.
//! - `POST /cluster/v1/stream`: client certificate required (signed by the cluster CA). One
//!   persistent bidirectional stream per peer pair: length-prefixed protobuf frames, a Hello
//!   each way, then heartbeats every [`HEARTBEAT`]. Replicas dial out (so only the primary's
//!   port must be reachable, across sites and NAT) and reconnect with jittered backoff.
//!
//! Peers verify each other's certificate against the cluster CA and the shared name
//! [`CLUSTER_NAME`], so trust doesn't depend on the address a peer was dialed at. This module
//! never touches DNS answering (CLU-004): a dead cluster link only marks peers down.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, channel::Channel};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, watch};
use tracing::{debug, info, warn};

use crate::links::{Currency, LinksHead};
use crate::node::{Identity, JoinRequest, JoinResponse, Role, TrustStep, TrustVersion};
use crate::pki::{CLUSTER_NAME, CLUSTER_NAME_NEXT};
use crate::sync::{BlobRef, BlobStore, ClusterManifest, Signed};
use crate::token::Token;
use crate::wire::{
    self, Body, DhcpFrame, Frame, Heartbeat, Hello, KeyShare, ManifestMsg, PROTOCOL, RpcRequest,
    RpcResponse,
};

/// REQ: CLU-903 (T51.6; ADR-1132) — per-peer outbound queue cap for the dedicated DHCP lane.
/// Kept separate from the 64-slot RPC outbox so DHCP lease floods never starve `elect.ask`.
pub const DHCP_LANE_CAP: usize = 64;

/// REQ: CLU-903 (T51.6) — largest payload accepted on [`Cluster::send_dhcp`], leaving headroom
/// below [`wire::MAX_FRAME`].
pub const MAX_DHCP_FRAME_PAYLOAD: usize = 512 * 1024;

/// REQ: CLU-903 (T51.6; ADR-1132) — an inbound event on the cluster DHCP lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundDhcp {
    /// A peer finished its `Hello` on a new stream (triggers rule 6 head comparison on every
    /// connection).
    PeerConnected { peer: String },
    /// A DHCP replication or serving-record frame received from `peer` after fencing
    /// ([`Cluster::observe_peer_epoch`]) has already run on `frame.epoch`.
    Frame { peer: String, frame: DhcpFrame },
}

/// REQ: CLU-903, CLU-005 (T51.6 AC5) — measured round-trip times of `elect.ask` vote/renewal RPCs
/// sent by this node, so flood benchmarks and monitoring can confirm DHCP replication never
/// starves election traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElectAskRtt {
    pub count: u64,
    pub errors: u64,
    pub last_ms: Option<u64>,
    pub max_ms: u64,
    pub sum_ms: u64,
}

/// Heartbeat interval; a peer silent for three intervals is down.
pub const HEARTBEAT: Duration = Duration::from_secs(5);
/// REQ: CLU-004, CLU-005 (#39) — close a stream if no frame (including heartbeats) arrives for
/// four heartbeat intervals (20 s), faster than HTTP/2 keepalive so silently dead streams unwind.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// REQ: CLU-005 (ADR-051) — the primary sends its key share again this often, unchanged. A peer
/// refuses a share from a node it doesn't yet know as primary: right after a promotion, the stream
/// was opened before the election, so the Hello's flag is stale. The refusal isn't acknowledged, so
/// the share is repeated.
pub(crate) const KEY_SHARE_RESEND: Duration = Duration::from_secs(30);

/// Whether a key share last sent at `last` is due again at `now` (never sent: due).
pub(crate) fn key_share_due(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(t) >= KEY_SHARE_RESEND)
}

/// REQ: CLU-005 (ADR-947) — whether the primary sends its key share frame (`bytes`, encoded) on
/// this stream now: when the frame changed since the last send (a CA rotation adds the next key),
/// or when the last send is due again ([`key_share_due`]). `shared` is the last frame sent.
pub(crate) fn key_share_send(
    shared: Option<&[u8]>,
    last: Option<std::time::Instant>,
    bytes: &[u8],
    now: std::time::Instant,
) -> bool {
    shared != Some(bytes) || key_share_due(last, now)
}
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// REQ: CLU-001 (ADR-051, GitHub issue #4) — how soon a replica whose stream is to another
/// replica first looks for the primary again, and the longest it waits between looks (each
/// wait is jittered and doubles). Tests look sooner.
#[cfg(not(test))]
const REPROBE_MIN: Duration = Duration::from_secs(2);
#[cfg(not(test))]
const REPROBE_MAX: Duration = Duration::from_secs(30);
#[cfg(test)]
const REPROBE_MIN: Duration = Duration::from_millis(100);
#[cfg(test)]
const REPROBE_MAX: Duration = Duration::from_millis(400);
/// REQ: CLU-005 (T24.38, ADR-1018) — a main link to the primary that was up at least this long
/// is redialed before any replica.
const PRIMARY_REDIAL_MIN_UP: Duration = Duration::from_secs(3);
/// REQ: CLU-005 (T24.38, ADR-1018) — how many link drops are remembered per peer.
const LINK_DROPS_KEPT: usize = 16;
/// Link-drop records older than this are forgotten (a peer that comes and goes is current).
const LINK_DROPS_MAX_AGE: Duration = Duration::from_hours(1);
/// A look at the primary that takes longer than this counts as no answer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// REQ: CLU-005 (ADR-154) — the decision behind [`Cluster::defers_to_git_node`], on plain
/// facts: `others` is `(is Git-managed, is up, is an eligible voter)` for every other member.
fn defers_to_git(
    authority: &str,
    own_source: &str,
    others: impl IntoIterator<Item = (bool, bool, bool)>,
) -> bool {
    authority == "gitops"
        && own_source != "gitops"
        && others
            .into_iter()
            .any(|(git, up, eligible)| git && up && eligible)
}

/// REQ: CLU-005 (ADR-154) — how long a node leaves the election to a Git-managed node while no
/// primary is up; after that it stands anyway, as it did before ADR-154 (an emergency primary
/// is better than none).
const DEFER_MAX_MS: u64 = 60_000;

/// REQ: CLU-005 (ADR-154) — bounds the deference in time. `wants`: it would defer; `primary_up`:
/// a primary (this node included) is up, so no election is wanted anyway; `since`: when it began
/// deferring with no primary up (0: it didn't), kept between calls. Defers while a primary is
/// up (that is the handover window), and with none up for at most [`DEFER_MAX_MS`].
fn bounded_deference(wants: bool, primary_up: bool, since: &AtomicU64, now: u64) -> bool {
    if !wants || primary_up {
        since.store(0, Ordering::Release);
        return wants;
    }
    let first = match since.load(Ordering::Acquire) {
        0 => {
            since.store(now, Ordering::Release);
            now
        }
        t => t,
    };
    now.saturating_sub(first) < DEFER_MAX_MS
}

/// REQ: API-902 - the longest announced API URL a receiver keeps.
const MAX_API_URL: usize = 256;

/// REQ: API-902 - a peer's announced API URL is kept only when it is plain http(s), printable ASCII
/// without spaces, control characters, quotes, angle brackets, backticks or backslashes, with no
/// user name or password in it, and at most 256 bytes; anything else becomes empty.
pub(crate) fn sane_api_url(url: String) -> String {
    let lower = url.to_ascii_lowercase();
    let scheme_ok = lower.starts_with("http://") || lower.starts_with("https://");
    let rest = url.split_once("://").map_or("", |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if scheme_ok
        && !rest.is_empty()
        && !authority.contains('@')
        && url.len() <= MAX_API_URL
        && url.bytes().all(|b| b.is_ascii_graphic())
        && !url.contains(['"', '\'', '<', '>', '`', '\\'])
    {
        url
    } else {
        String::new()
    }
}

#[cfg(test)]
mod api_902_url_tests {
    use super::sane_api_url;

    #[test]
    fn api_902_announced_api_url_must_be_a_plain_http_url() {
        for ok in ["https://192.0.2.10:9443", "http://node.example.test:8080/"] {
            assert_eq!(sane_api_url(ok.into()), ok);
        }
        let long = format!("https://{}", "a".repeat(260));
        for bad in [
            "javascript:alert(1)",
            "ftp://192.0.2.10",
            "https://",
            "https://a b",
            "https://a\nb",
            "https://caf\u{e9}.test",
            "//192.0.2.10",
            "https://user:pw@192.0.2.10:9443",
            "https://user@192.0.2.10",
            "https://192.0.2.10/\"onmouseover=x",
            "https://192.0.2.10/<b>",
            "https://192.0.2.10/`x`",
            "https://192.0.2.10\\x",
            long.as_str(),
        ] {
            assert_eq!(sane_api_url(bad.into()), "", "{bad}");
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The wall clock in Unix ms (maintenance windows and handover timing are on it).
pub(crate) fn wall_ms() -> u64 {
    now_ms()
}

fn certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("certificate: {e}"))
}

fn key(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| format!("key: {e}"))
}

fn roots(ca_pem: &str) -> Result<RootCertStore, String> {
    let mut r = RootCertStore::empty();
    for c in certs(ca_pem)? {
        r.add(c).map_err(|e| format!("CA: {e}"))?;
    }
    Ok(r)
}

/// The listener's TLS: our chain (node + CA, so joiners can pin the CA), client certificates
/// from the cluster CA verified when presented (the join route takes none).
pub fn server_config(id: &Identity) -> Result<Arc<ServerConfig>, String> {
    let p = provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(&id.ca_pem)?), Arc::clone(&p))
            .allow_unauthenticated()
            .build()
            .map_err(|e| e.to_string())?;
    let mut chain = certs(&id.cert_pem)?;
    chain.extend(certs(&id.ca_pem)?);
    let mut cfg = ServerConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key(&id.key_pem)?)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Our TLS as a member dialing a peer: present our certificate, trust the cluster CA.
pub fn client_config(id: &Identity) -> Result<Arc<ClientConfig>, String> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(&id.ca_pem)?)
        .with_client_auth_cert(certs(&id.cert_pem)?, key(&id.key_pem)?)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Where the bootstrap secret comes from.
#[derive(Debug)]
enum BootstrapSecret {
    Value(String),
    File(PathBuf),
}

/// What `POST /cluster/v1/ca` returns: the CA, and proof the server knows the bootstrap secret.
#[derive(Debug, Serialize, Deserialize)]
struct BootstrapCa {
    cluster_id: String,
    cluster_name: String,
    ca_pem: String,
    /// HMAC-SHA256(secret, nonce + ":" + CA fingerprint), hex.
    proof: String,
}

fn bootstrap_proof(secret: &str, nonce: &str, ca_fp_hex: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = ring::hmac::sign(&key, format!("{nonce}:{ca_fp_hex}").as_bytes());
    crate::pki::hex(tag.as_ref())
}

/// Accepts any server certificate: used only to fetch the CA, which is then checked by the
/// bootstrap proof before anything trusts it.
#[derive(Debug)]
struct AnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Builds a join token from a bootstrap secret (CLU-009): fetches the CA from `url` and
/// trusts it only if the server proves it knows `secret` (HMAC over a fresh nonce and the CA's
/// fingerprint). The token never expires; it's never stored.
pub async fn bootstrap_token(url: &str, secret: &str) -> Result<crate::token::Token, String> {
    let p = provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(p)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tls_connect(url, Arc::new(cfg)).await?;
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let nonce = crate::pki::hex(&rand::random::<[u8; 16]>());
    let r = send
        .send_request(
            Request::post(format!("https://{CLUSTER_NAME}/cluster/v1/ca"))
                .body(Full::new(Bytes::from(nonce.clone())))
                .map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status();
    let bytes = Limited::new(r.into_body(), 64 * 1024)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    if !status.is_success() {
        return Err(format!("{url}: {}", String::from_utf8_lossy(&bytes)));
    }
    let b: BootstrapCa =
        serde_json::from_slice(&bytes).map_err(|e| format!("{url}: bad answer: {e}"))?;
    let fp = crate::pki::hex(&crate::pki::fingerprint(&b.ca_pem).map_err(|e| e.to_string())?);
    let want = bootstrap_proof(secret, &nonce, &fp);
    if !crate::node::same(want.as_bytes(), b.proof.as_bytes()) {
        return Err(format!(
            "{url} didn't prove it knows the bootstrap secret; not trusting its CA"
        ));
    }
    Ok(crate::token::Token {
        v: 1,
        cluster_id: b.cluster_id,
        cluster_name: b.cluster_name,
        ca_fp: fp,
        urls: vec![url.to_owned()],
        secret: secret.to_owned(),
        exp: u64::MAX,
    })
}

/// Verifies a server by the CA fingerprint in a join token: the CA must be in the chain the
/// server sends, hash to the pinned value, and have signed the server's certificate.
#[derive(Debug)]
struct PinnedCa {
    fp: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|c| ring::digest::digest(&ring::digest::SHA256, c).as_ref() == self.fp)
            .ok_or_else(|| {
                rustls::Error::General("the server's CA doesn't match the join token".into())
            })?;
        let mut r = RootCertStore::empty();
        r.add(ca.clone().into_owned())
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(r),
            Arc::clone(&self.provider),
        )
        .build()
        .map_err(|e| rustls::Error::General(e.to_string()))?
        .verify_server_cert(end_entity, &[], server_name, ocsp, now)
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

/// The node ID in a certificate (`<id>.node.<legacy zone>`).
pub fn peer_node_id(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
    let san = c.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|n| match n {
        x509_parser::extensions::GeneralName::DNSName(d) => crate::pki::NODE_NAME_SUFFIXES
            .iter()
            .find_map(|s| d.strip_suffix(s))
            .map(str::to_owned),
        _ => None,
    })
}

/// This node's own (main) stream: the URL it dialed and the node ID the server's certificate
/// names, if it named one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MainLink {
    url: String,
    node: Option<String>,
}

/// What this node knows about a peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // a record of independent flags
pub struct Member {
    pub node_id: String,
    pub site: String,
    pub version: String,
    /// REQ: DSC-908 - the gated features its build announced (empty from an older build).
    pub features: Vec<String>,
    /// REQ: API-902 (T27.14g0, ADR-1113) - the URL its web UI and API answer on, as it announced it in
    /// its Hello and keeps current in its heartbeats; empty from an older build or a node that cannot
    /// name one.
    pub api_url: String,
    pub advertise: Vec<String>,
    pub eligible: bool,
    pub primary: bool,
    pub last_seen_ms: u64,
    pub epoch: u64,
    pub applied_seq: u64,
    pub qps: u64,
    /// REQ: CLU-008 — the queries it answered over the last minute (exact; `qps` rounds down).
    pub queries_last_minute: u64,
    /// `inbound` (it dialed us) or `outbound`.
    pub via: &'static str,
    /// Whether a stream to it is open right now.
    pub connected: bool,
    /// When the current (or last) stream came up (Unix ms).
    pub connected_ms: u64,
    /// Round-trip time measured from heartbeat echoes.
    pub rtt_ms: Option<u32>,
    pub ready: bool,
    pub servfail_permille: u32,
    pub p90_us: u64,
    pub uptime_s: u64,
    /// Since when its applied configuration has been older than the newest known (Unix ms).
    pub behind_since_ms: Option<u64>,
    /// REQ: OBS-010 (T24.5, fork #2) — how long it had gone without reaching its primary when it
    /// last reported (seconds; `None` when it reached it).
    pub primary_silent_s: Option<u64>,
    /// `gitops` or `file` (ADR-048).
    pub config_source: String,
    /// REQ: CLU-005 (ADR-1130, 3c) - the election fallback this node names, as its last heartbeat
    /// said (only a primary sends one; `None` from an older node).
    pub fallback: Option<String>,
    /// REQ: CLU-005 (ADR-1130, 3c) - its data epoch, from its heartbeats (`None` from an older node:
    /// the rank then uses `epoch`).
    pub applied_epoch: Option<u64>,
    /// The cluster protocol it speaks (CLU-010).
    pub protocol: u32,
    /// The Git commit of the configuration it serves (ADR-049).
    pub source_commit: String,
    /// The CAs it trusts ([`crate::pki::trust_fp`]) and the CA that issued its certificate
    /// (hex fingerprint), from its heartbeats: CA rotation readiness (T5.4c).
    pub trust_fp: String,
    pub issuer_fp: String,
    /// The machine it runs on, from its heartbeats (T6.11); absent from older nodes.
    pub host: Option<crate::wire::HostStats>,
    /// Its clock minus ours, estimated from heartbeat timestamps and the round-trip time.
    pub clock_offset_ms: Option<i64>,
    /// REQ: CLU-008 (T6.14) — Kubernetes node and pod (empty elsewhere), process start, how
    /// often we've seen it restart, and its cache, from its heartbeats.
    pub kube_node: String,
    pub pod: String,
    pub started_ms: u64,
    pub restarts: u32,
    pub cache_entries: Option<u64>,
    pub cache_hit_permille: Option<u32>,
    /// REQ: OPS-010 — its maintenance window, from its heartbeats (kept while it's silent, so a
    /// node stopped during its window stays in maintenance until the window ends).
    pub maintenance: Option<MaintenanceWindow>,
    /// REQ: CLU-013 — it can be a canary (older nodes: never), why it couldn't apply the
    /// newest version, and whether its listener probes fail, from its heartbeats.
    pub rollouts: bool,
    pub sync_error: String,
    pub probe_failing: bool,
    /// REQ: CLU-013 — while it runs a canary version, the stable `seq` that one would replace.
    pub canary_of: u64,
    /// REQ: CLU-014 — it understands drills (older nodes: no), and the drill it runs.
    pub drills: bool,
    pub drill: Option<DrillMark>,
    /// REQ: CLU-015 — its stored secrets, from its heartbeats (empty from older nodes).
    pub secrets: SecretsMark,
    /// REQ: OPS-903, CLU-902 (T43.4) — its update helper, job, last order and (the primary's)
    /// rollout record, from its heartbeats (empty from older nodes).
    pub update: UpdateMark,
    /// REQ: CLU-902 (T43.4, ADR-1125 point 19d) — it said in its last heartbeat that it is an
    /// emergency primary (ADR-048); false from older nodes until one says so.
    pub emergency: bool,
    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the `(epoch, seq)` head of its stored
    /// `cloud_binding` copy, from its heartbeats (`None` when unlinked or from older nodes).
    pub cloud_binding_head: Option<CloudBindingHead>,
    /// REQ: CLU-901 (T42.2, ADR-1123 point 5) - the version of its device-link rows, from its
    /// heartbeats (`None` from an older node, and from one that can't read its rows).
    pub links_head: Option<LinksHead>,
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the `(epoch, seq)` head of a node's `cloud_binding`
/// copy as carried in heartbeats. Ordered lexicographically by `(epoch, seq)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct CloudBindingHead {
    pub epoch: u64,
    pub seq: u64,
}

/// REQ: OPS-903, CLU-902 (T43.4, design 6.2) — what a node reports about updates in its
/// heartbeats: its helper, the helper's job, the last order it took or refused, and, on the primary,
/// the rollout record. Each is absent from an older node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateMark {
    pub helper: Option<crate::wire::UpdateHelperMsg>,
    pub job: Option<crate::wire::UpdateJobMsg>,
    pub order: Option<crate::wire::UpdateOrderMsg>,
    pub rollout: Option<crate::wire::UpdateRolloutMsg>,
    /// REQ: CLU-902, OPS-004 (ADR-1125 point 31) - the newest release index it verified, for
    /// display (every node shows the primary's). Absent from an older node.
    pub latest: Option<crate::wire::UpdateLatestMsg>,
}

/// REQ: CLU-902 (ADR-1125 point 31) — a peer's release summary is shown to administrators, so each
/// text is cut to a sane length (a real one is a version, a hash, a channel, a date, an address).
fn bounded_latest(mut l: crate::wire::UpdateLatestMsg) -> crate::wire::UpdateLatestMsg {
    fn cut(s: &mut String, max: usize) {
        if s.len() > max {
            let mut end = max;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
    }
    cut(&mut l.version, 64);
    cut(&mut l.commit, 64);
    cut(&mut l.channel, 32);
    cut(&mut l.date, 64);
    cut(&mut l.notes_url, 512);
    // Shown as a link and carried unsigned: only an https address is kept.
    if !l.notes_url.starts_with("https://")
        || l.notes_url.chars().any(|c| c.is_control() || c == ' ')
    {
        l.notes_url.clear();
    }
    l
}

/// REQ: CLU-902 (ADR-1124 point 16) — a rollout record a node keeps: at most 64 steps and 8 KiB.
/// A larger one is dropped (the primary never sends one).
fn bounded_rollout(
    r: Option<crate::wire::UpdateRolloutMsg>,
) -> Option<crate::wire::UpdateRolloutMsg> {
    use prost::Message as _;
    r.filter(|r| {
        r.steps.len() <= crate::wire::UPDATE_ROLLOUT_MAX_STEPS
            && r.encoded_len() <= crate::wire::UPDATE_ROLLOUT_MAX_BYTES
    })
}

/// REQ: CLU-014 (ADR-151) — a drill as heartbeats carry it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrillMark {
    pub id: String,
    /// Start and end (Unix ms, the drilled node's clock).
    pub since_ms: u64,
    pub until_ms: u64,
}

/// REQ: CLU-013 — the stable version a node is at: its applied version, or, while it runs a
/// canary version, the stable one that would replace (configuration lag counts only stable
/// versions, so nodes waiting out a bake aren't behind).
fn stable_seq(applied_seq: u64, canary_of: u64) -> u64 {
    if canary_of > 0 {
        canary_of
    } else {
        applied_seq
    }
}

/// REQ: OPS-010 (ADR-118) — a node's maintenance window, as heartbeats carry it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaintenanceWindow {
    /// When it ends and when it started (Unix ms, the node's clock).
    pub until_ms: u64,
    pub since_ms: u64,
    pub reason: String,
    /// `alice`, `alice via pi`, or an agent.
    pub by: String,
    /// REQ: CLU-902 (T43.5, ADR-1125 point 21m) - the update rollout that owns the window (its
    /// step's window); empty for an operator's or a drill's.
    pub update: String,
}

impl MaintenanceWindow {
    /// Whether the window is still open at `now_ms`.
    pub fn active(&self, now_ms: u64) -> bool {
        now_ms < self.until_ms
    }
}

/// REQ: CLU-015 (ADR-903 §6) — a secrets head as heartbeats carry it: the newest stamp and the
/// digest of the sorted `(name, kind, stamp, deleted)` list. It holds no value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretsHead {
    pub epoch: u64,
    pub seq: u64,
    pub digest: Vec<u8>,
}

/// REQ: CLU-015 — what a node reports about its stored secrets, from its heartbeats.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretsMark {
    /// The head of the node's store (the primary's is the cluster's).
    pub head: Option<SecretsHead>,
    /// The head after it applied the primary's rows (a replica's copy of the head).
    pub applied: Option<SecretsHead>,
    /// Live secrets it can't read, and secrets the primary holds but couldn't decrypt.
    pub unreadable: u32,
    pub held: u32,
    /// Configuration paths it refuses to read as credentials (at most 32).
    pub credential_issues: Vec<String>,
    /// Names its node-local fields reference (at most 128).
    pub secret_refs: Vec<String>,
}

/// A digest of another length is no version this build can compare: none.
fn links_of_wire(h: Option<crate::wire::LinksHeadMsg>) -> Option<LinksHead> {
    h.and_then(|h| {
        Some(LinksHead {
            epoch: h.epoch,
            seq: h.seq,
            digest: h.digest.try_into().ok()?,
        })
    })
}

fn head_of_wire(h: Option<crate::wire::SecretsHeadMsg>) -> Option<SecretsHead> {
    h.map(|h| SecretsHead {
        epoch: h.epoch,
        seq: h.seq,
        digest: h.digest,
    })
}

fn head_to_wire(h: Option<&SecretsHead>) -> Option<crate::wire::SecretsHeadMsg> {
    h.map(|h| crate::wire::SecretsHeadMsg {
        epoch: h.epoch,
        seq: h.seq,
        digest: h.digest.clone(),
    })
}

impl Member {
    /// REQ: CLU-013 — the stable version it's at (see [`stable_seq`]).
    pub fn stable_seq(&self) -> u64 {
        stable_seq(self.applied_seq, self.canary_of)
    }

    /// REQ: OPS-010 — its maintenance window, while it's open.
    pub fn in_maintenance(&self, now_ms: u64) -> Option<&MaintenanceWindow> {
        self.maintenance.as_ref().filter(|w| w.active(now_ms))
    }

    /// Up when heard from within three heartbeats.
    pub fn up(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_seen_ms)
            <= 3 * u64::try_from(HEARTBEAT.as_millis()).unwrap_or(15_000)
    }
}

/// REQ: OBS-010 (T24.5, fork #2) — the silence a replica reports about its primary: `None` while
/// one of the primary's last heartbeats is within the `up` window (`Member::up`, three
/// heartbeats), otherwise the whole seconds since the latest one (`started_ms` when none has been
/// heard). Pure, so the timing can be tested without a network.
pub(crate) fn primary_silence_secs(
    now_ms: u64,
    started_ms: u64,
    primary_last_seen: impl Iterator<Item = u64>,
) -> Option<u64> {
    let window = 3 * u64::try_from(HEARTBEAT.as_millis()).unwrap_or(15_000);
    let last = primary_last_seen.max().unwrap_or(started_ms);
    let silent_ms = now_ms.saturating_sub(last);
    (silent_ms > window).then_some(silent_ms / 1000)
}

/// Values this node reports in its Hello and heartbeats.
#[derive(Debug, Clone, Default)]
pub struct LocalState {
    /// The Git commit of the configuration this node serves (ADR-049).
    pub source_commit: String,
    pub epoch: u64,
    pub applied_seq: u64,
    pub qps: u64,
    /// REQ: CLU-008 — queries answered over the last minute (exact; `qps` rounds down).
    pub queries_last_minute: u64,
    pub ready: bool,
    pub servfail_permille: u32,
    pub p90_us: u64,
    pub uptime_s: u64,
    /// The machine this node runs on (T6.11), refreshed by the binary's collector.
    pub host: Option<crate::wire::HostStats>,
    /// T6.14 — Kubernetes node and pod names, process start (Unix ms), and the cache.
    pub kube_node: String,
    pub pod: String,
    pub started_ms: u64,
    pub cache_entries: Option<u64>,
    pub cache_hit_permille: Option<u32>,
    /// REQ: OPS-010 — this node's maintenance window (heartbeats carry it).
    pub maintenance: Option<MaintenanceWindow>,
    /// REQ: CLU-013 — one of this node's listener probes is failing.
    pub probe_failing: bool,
    /// REQ: CLU-013 — while this node runs a canary version, the stable `seq` it would replace.
    pub canary_of: u64,
    /// REQ: CLU-014 — the drill this node runs (heartbeats carry it).
    pub drill: Option<DrillMark>,
    /// REQ: CLU-015 — this node's stored secrets (heartbeats carry them).
    pub secrets: SecretsMark,
    /// REQ: OPS-903, CLU-902 (T43.4) — this node's update helper, job and last order, and on the
    /// primary the rollout record (heartbeats carry them).
    pub update: UpdateMark,
    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the `(epoch, seq)` head of this node's stored
    /// `cloud_binding` copy (heartbeats carry it).
    pub cloud_binding_head: Option<CloudBindingHead>,
    /// REQ: CLU-901 (T42.2) - the version of the device-link rows this node has applied.
    pub links_head: Option<LinksHead>,
}

/// REQ: CLU-013 (T13.2, ADR-116) — the canary head: a version sent only to these peers (node
/// IDs) while it bakes; everyone else gets the stable head.
#[derive(Debug, Clone)]
pub struct Canary {
    pub signed: Arc<Signed>,
    pub peers: Arc<std::collections::BTreeSet<String>>,
}

/// REQ: OPS-010 — a handover that hasn't produced a new primary after this long is given up:
/// the primary renews again (four lease windows: a replica that could win would have).
pub const HANDOVER_GIVE_UP_MS: u64 = 60_000;

/// Host samples kept per peer: one hour at the collector's 15 s interval (T6.11).
pub const HOST_HISTORY: usize = 240;

/// REQ: CLU-009 (ADR-1141; upstream 07a779ce8) — nodes whose host samples are kept (about 40 KB
/// each when full). Past it, the node heard from least recently loses its samples first.
pub const HOST_HISTORY_NODES: usize = 256;

/// Something that happened in the cluster, for the Cluster page's timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub ts_ms: u64,
    /// `joined`, `connected`, `disconnected`, `restarted`, `published`, `applied`, `sync_failed`,
    /// `rejected`.
    pub kind: &'static str,
    /// The node it's about.
    pub node: String,
    pub detail: String,
}

/// The RPC an ephemeral member sends when it shuts down (CLU-009).
pub const LEAVE: &str = "cluster.leave";

/// Events kept in memory.
const MAX_EVENTS: usize = 200;

/// REQ: CLU-015 (ADR-903 §4) — why [`Cluster::primary_epoch`] gave no epoch: this node is a replica,
/// an emergency primary (it coordinates but changes nothing), or a primary whose lease lapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotPrimary {
    Replica,
    Emergency,
    NoLease,
}

/// Answers peers' RPCs (CLU-002): `(peer node ID, kind, body)` → body, or an error. The peer
/// ID comes from the stream's mTLS certificate, so a handler can trust it.
pub type RpcHandler = Arc<
    dyn Fn(
            String,
            String,
            Vec<u8>,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send>>
        + Send
        + Sync,
>;

/// The installed [`RpcHandler`] (a closure has no `Debug`).
struct HandlerSlot(RpcHandler);

impl std::fmt::Debug for HandlerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RpcHandler")
    }
}

/// RPCs awaiting an answer, by request ID.
/// Calls waiting for an answer: by request ID, the peer asked and where its answer goes.
type PendingCalls = HashMap<
    u64,
    (
        String,
        tokio::sync::oneshot::Sender<Result<RpcResponse, String>>,
    ),
>;

/// Largest RPC answer (the frame limit, less framing).
const MAX_RPC: usize = crate::wire::MAX_FRAME - 1024;

/// REQ: CLU-002, CLU-004 (ADR-1141; upstream 07a779ce8, 4c0073f70) — the most requests of one
/// stream being answered at once, and the most this node answers at once over all streams, for
/// every kind but the election's and a pod leaving (a read, a forwarded write, a shipped segment,
/// a drill: one lane).
///
/// Sized from what a healthy peer sends at once: a federated read of a range of time is one call
/// for each window of it on each peer, all at once on the peer's one stream, at most 256 windows a
/// read, and a dashboard refresh makes two such reads. So one stream may have 512 requests in
/// flight, and 2,048 over all streams is four such streams. A peer that asks for more is told the
/// node is busy for the rest ([`RPC_BUSY`]).
pub(crate) const RPC_STREAM_READS: usize = 512;
pub(crate) const RPC_NODE_READS: usize = 2048;
/// The lane of the election's and the certificate upkeep's requests, which a full read lane never
/// holds up: votes and lease renewals (`elect.ask`), a handover, a certificate renewal. A node
/// asks each voter once a round and renews every few seconds, so a stream has a handful at once:
/// 16 is well over that, and 128 over all streams is two for each of fifty nodes.
pub(crate) const RPC_STREAM_CONTROL: usize = 16;
pub(crate) const RPC_NODE_CONTROL: usize = 128;
/// The lane of a resolver pod leaving (`cluster.leave`), apart from the election's: a scale-in
/// sends one from each pod it removes at about the same moment, and each takes the registry's lock
/// and writes it. A leave told busy costs only time: the registry drops the pod after
/// `cluster.ephemeral_ttl_secs` without a stream, as it does when the primary can't be reached.
pub(crate) const RPC_STREAM_LEAVE: usize = 8;
pub(crate) const RPC_NODE_LEAVE: usize = 64;
/// REQ: CLU-002, CLU-004 (ADR-1141) — the lane of the state-changing orders ([`ORDER_KINDS`]): a
/// forwarded write, a guarded change, an update step, a maintenance order, a node's removal, a
/// certificate renewal. A person or the rollout engine sends one at a time, each waiting for its
/// answer, so a stream has a few at once: 32 is well over that, and 128 over all streams is four
/// such streams. They have a lane of their own so a full read lane (a dashboard's time series)
/// never answers an order "busy", and an order flood never fills the election's lane.
pub(crate) const RPC_STREAM_ORDERS: usize = 32;
pub(crate) const RPC_NODE_ORDERS: usize = 128;
/// REQ: CLU-004 (ADR-1141) — how many times [`Cluster::call`] sends an order again when the
/// answer is "busy" (the request was not handled), and the wait before the first of them (it
/// doubles), all inside the call's own timeout.
const ORDER_BUSY_RETRIES: u32 = 3;
const ORDER_BUSY_BACKOFF: Duration = Duration::from_millis(100);
/// REQ: CLU-004 (ADR-1141) — how long a handler may run before its places are given back and the
/// peer is answered with an error: a handler that hangs holds no place forever. Callers wait
/// seconds, so this is far past any healthy answer; the kinds in [`handler_limit`] that may run
/// long (an update step installs a build, a guarded change probes listeners) get the longer one.
const HANDLER_LIMIT: Duration = Duration::from_secs(120);
const HANDLER_LIMIT_LONG: Duration = Duration::from_mins(15);

/// REQ: CLU-003 (ADR-045 amended 2026-12-19) — how long an entry node waits for the primary's answer
/// to a forwarded identity change, and how long the primary's handler may run. The handler's limit is
/// the shorter one, so a slow primary still answers before its caller gives up.
pub const IDENTITY_DEADLINE: Duration = Duration::from_secs(25);
const HANDLER_LIMIT_IDENTITY: Duration = Duration::from_secs(20);

/// The longest `kind`'s handler may run (see [`HANDLER_LIMIT`]).
fn handler_limit(kind: &str) -> Duration {
    if kind.starts_with("update.")
        || kind.starts_with("guarded")
        || kind == "rollout.call"
        || kind == "sim.run"
        || kind == "api.read"
    {
        HANDLER_LIMIT_LONG
    } else if kind == wire::IDENTITY_KIND {
        HANDLER_LIMIT_IDENTITY
    } else {
        HANDLER_LIMIT
    }
}

/// REQ: CLU-002, CLU-004 (ADR-1141) — the kinds of the orders lane: every request that changes
/// state on the node that answers it, listed by name (a read, shipped telemetry and the election
/// are not here). A test in the binary crate checks each kind constant it has for these against
/// this list.
pub const ORDER_KINDS: &[&str] = &[
    "api.write",
    "api.identity",
    "guarded.forward",
    "guarded.entry",
    "companions.write",
    "companions.guarded",
    "companions.blocks",
    "names.call",
    "secrets.adopt",
    "secret.put",
    "secret.delete",
    "maint.set",
    "maint.clear",
    "cluster.remove",
    "rollout.call",
    "drill",
    "update.step",
    "update.commit",
    "update.restore",
    "update.extend",
    "update.rollout",
    "cert.renew",
    "cloud.binding.push",
    "cloud.binding.slug_moved",
    "cloud.cert.relay",
    "cloud.needs_new_key",
    "assistant.ledger",
];

/// Whether `kind` is one of the [`ORDER_KINDS`].
pub fn is_order_kind(kind: &str) -> bool {
    ORDER_KINDS.contains(&kind)
}
/// Frames the control channel of a stream holds: the answers to the election's requests and the
/// requests this node makes for it.
const RPC_CONTROL_OUTBOX: usize = 32;
/// How long an answer waits for room on a stream that isn't being read before it is dropped (the
/// peer's own call gave up long before: its deadline is a few seconds).
const RPC_ANSWER_WAIT: Duration = Duration::from_secs(30);
/// REQ: CLU-004 (ADR-1141) — what a peer is told when its request finds the lane full. It is an
/// ordinary answer error, so a node that predates it reads it as any failed call, and a node that
/// has it can tell it with [`is_rpc_busy`]: the request was not handled and may be sent again.
pub const RPC_BUSY: &str = "this node is busy answering other requests; try again shortly";

/// REQ: CLU-004 (ADR-1141) — whether an RPC error is the "busy" answer: the request was not
/// handled and may be sent again shortly.
pub fn is_rpc_busy(error: &str) -> bool {
    error == RPC_BUSY
}

/// REQ: CLU-002, CLU-003 — why a call got no usable answer, and so what is known of the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The request never went onto a stream: the peer has not seen it.
    NotSent(String),
    /// The peer answered with this error ([`is_rpc_busy`]: it did not handle the request).
    Refused(String),
    /// The request was on its way and no answer came (a timeout, a stream that closed): the peer
    /// may or may not have handled it.
    NoAnswer(String),
}

impl CallError {
    /// The error as text, for the callers that treat every failure alike.
    pub fn into_text(self) -> String {
        match self {
            Self::NotSent(e) | Self::Refused(e) | Self::NoAnswer(e) => e,
        }
    }
}

/// REQ: CLU-002, CLU-005 (ADR-1141) — whether `kind` is the election's (a vote or lease request, a
/// handover): its own lane at admission and its own channel on a stream. A certificate renewal is
/// an order, not the election's: a burst of them takes places of the orders lane, never a vote's.
fn is_control_kind(kind: &str) -> bool {
    kind == crate::failover::KIND || kind == crate::failover::HANDOVER_KIND
}

/// REQ: CLU-002, CLU-004 (ADR-1141) — the lanes a request is admitted in, each with places of its
/// own on a stream and on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcLane {
    /// Everything but the two below: reads, forwarded writes, shipped segments, drills.
    Reads,
    /// Votes, lease renewals and handovers.
    Control,
    /// A pod leaving.
    Leave,
    /// State-changing orders ([`ORDER_KINDS`]).
    Orders,
}

impl RpcLane {
    /// Every lane, in the order of [`Cluster::rpc_busy`].
    pub const ALL: [Self; 4] = [Self::Reads, Self::Control, Self::Leave, Self::Orders];

    /// The lane's name in the metric `wrendns_cluster_rpc_busy_total{lane}` and the log.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Reads => "reads",
            Self::Control => "control",
            Self::Leave => "leave",
            Self::Orders => "orders",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Reads => 0,
            Self::Control => 1,
            Self::Leave => 2,
            Self::Orders => 3,
        }
    }

    /// The lane a request of `kind` is admitted in.
    pub fn of(kind: &str) -> Self {
        if kind == LEAVE {
            Self::Leave
        } else if is_control_kind(kind) {
            Self::Control
        } else if is_order_kind(kind) {
            Self::Orders
        } else {
            Self::Reads
        }
    }
}

/// REQ: CLU-004, OBS-005 (ADR-1141) — the requests answered "busy", by lane, and each lane's log
/// line: written for the first, then at most once a minute, with the number since the last one.
/// Atomics only, taken on the refusing path.
#[derive(Debug, Default)]
struct RpcBusy {
    total: [AtomicU64; 4],
    unlogged: [AtomicU64; 4],
    /// When each lane's line was last due (Unix ms; 0: never).
    last_line: [AtomicU64; 4],
}

impl RpcBusy {
    /// Counts one request refused in `lane` at `now_ms`; `Some(n)` when the lane's line is due:
    /// `n` requests were refused in it since the last line, this one included.
    fn record(&self, lane: RpcLane, now_ms: u64) -> Option<u64> {
        let i = lane.index();
        self.total[i].fetch_add(1, Ordering::Relaxed);
        self.unlogged[i].fetch_add(1, Ordering::Relaxed);
        let last = self.last_line[i].load(Ordering::Relaxed);
        let due = last == 0 || now_ms.saturating_sub(last) >= 60_000;
        (due && self.last_line[i]
            .compare_exchange(last, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok())
        .then(|| self.unlogged[i].swap(0, Ordering::Relaxed))
    }

    fn counts(&self) -> [(&'static str, u64); 4] {
        RpcLane::ALL.map(|l| (l.label(), self.total[l.index()].load(Ordering::Relaxed)))
    }
}

/// REQ: CLU-002, CLU-004 (ADR-1141) — room for requests being answered, by lane: taken without
/// waiting when a request arrives, given back when its answer has been handled.
#[derive(Debug)]
struct RpcLanes {
    reads: Arc<Semaphore>,
    control: Arc<Semaphore>,
    leave: Arc<Semaphore>,
    orders: Arc<Semaphore>,
}

impl RpcLanes {
    fn new(reads: usize, control: usize, leave: usize, orders: usize) -> Self {
        Self {
            reads: Arc::new(Semaphore::new(reads)),
            control: Arc::new(Semaphore::new(control)),
            leave: Arc::new(Semaphore::new(leave)),
            orders: Arc::new(Semaphore::new(orders)),
        }
    }

    fn lane(&self, lane: RpcLane) -> &Arc<Semaphore> {
        match lane {
            RpcLane::Reads => &self.reads,
            RpcLane::Control => &self.control,
            RpcLane::Leave => &self.leave,
            RpcLane::Orders => &self.orders,
        }
    }
}

impl Default for RpcLanes {
    /// One stream's room.
    fn default() -> Self {
        Self::new(
            RPC_STREAM_READS,
            RPC_STREAM_CONTROL,
            RPC_STREAM_LEAVE,
            RPC_STREAM_ORDERS,
        )
    }
}

/// Heartbeats kept per stream for round-trip times (a peer echoes one of the last few).
const ECHO_KEPT: usize = 16;

/// What a stream needs for round-trip times. Peers echo heartbeats by their wall-clock `ts_ms`,
/// but the round trip is measured on the monotonic clock only: the last heartbeat received
/// (echoed back on this stream, with how long it was held), and the heartbeats sent, as
/// (`ts_ms`, when sent). Mixing the wall clock with the monotonic hold time gave a round trip of
/// 0 ms when the wall clock stepped during the exchange (REQ: CLU-008).
#[derive(Default)]
struct EchoState {
    received: Option<(u64, tokio::time::Instant)>,
    sent: VecDeque<(u64, tokio::time::Instant)>,
    /// REQ: CLU-002, CLU-004 (ADR-1141) — the requests this stream's peer has being answered.
    rpc: Arc<RpcLanes>,
}

/// The echo state of one stream, shared by its reader and writer.
type EchoSlot = Arc<Mutex<EchoState>>;

/// Records a heartbeat sent at `ts_ms` (sent at `at`), keeping the last [`ECHO_KEPT`].
fn remember_sent(
    sent: &mut VecDeque<(u64, tokio::time::Instant)>,
    ts_ms: u64,
    at: tokio::time::Instant,
) {
    sent.push_back((ts_ms, at));
    while sent.len() > ECHO_KEPT {
        sent.pop_front();
    }
}

/// When the heartbeat a peer echoed (by its wall-clock `ts_ms`) was sent. Two sent in the same
/// millisecond share a `ts_ms`; the newer one is taken, so that round trip reads a little short.
/// An echo older than the kept window has no send instant and gives no sample (REQ: CLU-008).
fn echoed_sent_at(
    sent: &VecDeque<(u64, tokio::time::Instant)>,
    echo_ms: u64,
) -> Option<tokio::time::Instant> {
    sent.iter()
        .rev()
        .find(|(ts, _)| *ts == echo_ms)
        .map(|(_, at)| *at)
}

/// The round trip in ms: the monotonic time from `sent_at` to `now`, less how long the peer held
/// the heartbeat. Never negative; no wall clock is involved (REQ: CLU-008).
fn echo_round_trip_ms(
    sent_at: tokio::time::Instant,
    now: tokio::time::Instant,
    echo_delay_ms: u32,
) -> u64 {
    let elapsed = u64::try_from(now.duration_since(sent_at).as_millis()).unwrap_or(u64::MAX);
    elapsed.saturating_sub(u64::from(echo_delay_ms))
}

/// Where the primary reads a blob it serves.
#[derive(Debug, Clone)]
pub enum BlobSource {
    Bytes(Bytes),
    File(PathBuf),
}

/// Joins accepted per minute (T10.7): a rollout of a few dozen pods fits; a loop doesn't.
const MAX_JOINS_PER_MINUTE: usize = 30;

/// Largest blob a replica accepts (FST shards of a few million names are ~5 MB).
const MAX_BLOB: usize = 256 << 20;
/// Blobs fetched at once.
const FETCH_PARALLEL: usize = 8;

/// A node's cluster runtime: identity, peers, and its own reported state.
#[derive(Debug)]
pub struct Cluster {
    pub identity: Identity,
    pub version: String,
    /// REQ: DSC-908 - the gated features this build announces in its Hello.
    features: Mutex<Vec<String>>,
    /// REQ: API-902 (T27.14g0) - the URL this node's web UI and API answer on, announced in the Hello
    /// and in each heartbeat (empty: none).
    api_url: Mutex<String>,
    members: Mutex<BTreeMap<String, Member>>,
    local: Mutex<LocalState>,
    /// The manifest this node publishes (primary), sent on every stream: the stable head.
    published: watch::Sender<Option<Arc<Signed>>>,
    /// REQ: CLU-013 — the canary head, sent instead of the stable one to its peers.
    canary: watch::Sender<Option<Canary>>,
    /// Blobs this node serves, by hash.
    served: Mutex<HashMap<String, BlobSource>>,
    /// REQ: CLU-003 (T10.7, ADR-143) — served blobs that hold the users and tokens: not
    /// served to ephemeral members (resolver pods serve no API, so they never need them).
    withheld: Mutex<std::collections::HashSet<String>>,
    /// This node is an ephemeral member (`[cluster] ephemeral`, CLU-009).
    ephemeral: std::sync::atomic::AtomicBool,
    /// When recent joins were accepted (ms), for [`MAX_JOINS_PER_MINUTE`].
    joins: Mutex<std::collections::VecDeque<u64>>,
    /// The newest manifest received from a peer (verified by whoever applies it).
    incoming: watch::Sender<Option<Arc<Signed>>>,
    /// REQ: CLU-001, CLU-005 (ADR-1143) - the `(epoch, seq)` of the configuration this node runs
    /// (set by [`follow`]): the floor for the CAs of a manifest when the node has no trust mark.
    applied_floor: Mutex<(u64, u64)>,
    /// REQ: CLU-001, CLU-005 (ADR-1143) - the latest manifest a peer sent before this node knew it
    /// as the primary (a promotion with no epoch change, a Hello not yet heard), with its sender:
    /// let in on the sender's next frame once the member list says it is the primary.
    dropped_manifest: Mutex<Option<(String, Arc<Signed>)>>,
    /// This node's own stream to the primary (or to the node it fell back to), while it's up.
    /// Blobs are fetched over it only while it's to the primary ([`Cluster::fetch_urls`]).
    connected: Mutex<Option<MainLink>>,
    /// How long the last main link stayed up, in ms (0 when it never got linked): `dial` reads
    /// it after the stream ends.
    main_up_ms: std::sync::atomic::AtomicU64,
    /// Replication state, for the API and the Cluster page.
    sync: Mutex<SyncStatus>,
    /// Bumped when the applied version changes, so the next heartbeat goes out at once.
    local_changed: watch::Sender<u64>,
    events: Mutex<VecDeque<Event>>,
    /// Since when this node's own applied version has been behind the newest known.
    behind_since: Mutex<Option<u64>>,
    /// REQ: CLU-001 (#367) — when `record_primary_urls` last logged a write failure.
    primary_urls_warned: Mutex<Option<std::time::Instant>>,
    /// This node's role and the epoch it holds it in (ADR-051); persisted on change.
    role: watch::Sender<(Role, u64)>,
    /// ADR-051 — held while the role changes and while a manifest is published, so a primary
    /// that's being fenced never publishes in the new epoch (see [`Cluster::publish_as`]).
    fence: Mutex<()>,
    /// `gitops` or `file`: how this node's own configuration is managed (ADR-048).
    config_source: Mutex<String>,
    /// Extra frames to send on the streams to each peer (RPC), by peer node ID. REQ: CLU-001,
    /// CLU-005 (T24.38, ADR-1018) — a peer can have several streams at once (the one this node
    /// dials as its main link, the one the voter mesh keeps, the one the peer dialed): each is
    /// listed, newest last, and leaves the list only when it ends.
    outbox: Mutex<HashMap<String, Vec<tokio::sync::mpsc::Sender<Frame>>>>,
    /// REQ: CLU-903 (T51.6; ADR-1132) — dedicated per-peer bounded DHCP replication lane
    /// (`DHCP_LANE_CAP`), separate from `outbox` so lease floods never starve `elect.ask`.
    dhcp_outbox: Mutex<HashMap<String, Vec<tokio::sync::mpsc::Sender<DhcpFrame>>>>,
    /// REQ: CLU-002, CLU-005 (ADR-1141; upstream 4c0073f70) — a second channel to each stream's
    /// writer, for the election's requests and answers, which the writer looks at before the
    /// first channel (a read's answers). Listed and unlisted with `outbox`, stream for stream.
    control_outbox: Mutex<HashMap<String, Vec<tokio::sync::mpsc::Sender<Frame>>>>,
    /// REQ: CLU-002, CLU-004 (ADR-1141) — the requests this node is answering for all streams.
    rpc_node: RpcLanes,
    /// REQ: CLU-004, OBS-005 (ADR-1141) — the requests answered "busy", by lane
    /// (`wrendns_cluster_rpc_busy_total`).
    rpc_busy: RpcBusy,
    /// A test's shorter handler bound, in ms (0: [`handler_limit`]).
    handler_limit_ms: AtomicU64,
    /// REQ: CLU-903 (T51.6) — bounded inbox delivering fenced [`InboundDhcp`] events to the DHCP
    /// thread without blocking stream readers.
    dhcp_inbox: Mutex<Option<tokio::sync::mpsc::Sender<InboundDhcp>>>,
    dhcp_outbox_dropped: AtomicU64,
    dhcp_inbox_dropped: AtomicU64,
    /// REQ: CLU-903 (T51.6; rule 6) — when enabled on an eligible non-witness node, [`mesh`]
    /// keeps a stream to every other eligible non-witness member in every failover mode.
    dhcp_mesh: AtomicBool,
    mesh_wake: Notify,
    /// REQ: CLU-001, CLU-005 (T24.38, ADR-1018) — how many streams are open to each peer (counted
    /// from its Hello to the end of the stream): a peer is `connected` while there is one.
    live_streams: Mutex<HashMap<String, u32>>,
    /// REQ: CLU-005 (T24.38, ADR-1018) — when each peer lost its last stream (newest last, at
    /// most [`LINK_DROPS_KEPT`]) and which process it was: a voter whose link comes and goes
    /// shows on the Cluster page; a drop the peer comes back from as another process (a restart,
    /// an upgrade, a graceful shutdown) is forgotten at its Hello.
    link_drops: Mutex<LinkLog>,
    /// REQ: CLU-005 (T24.38, ADR-1018) — this process's [`Hello::instance`].
    instance: String,
    /// Test hook: ends this node's main link (one drop), once per `notify_one`.
    #[cfg(test)]
    sever_main: Notify,
    #[cfg(test)]
    severed: std::sync::atomic::AtomicUsize,
    /// Test hook: main-link dials made to a node that is not the primary (a detour).
    #[cfg(test)]
    detours: std::sync::atomic::AtomicUsize,
    /// RPCs awaiting an answer, by request ID.
    pending: Mutex<PendingCalls>,
    next_rpc: std::sync::atomic::AtomicU64,
    rpc_handler: std::sync::OnceLock<HandlerSlot>,
    /// The running election, in automatic failover (ADR-056).
    pub(crate) election: Mutex<Option<crate::election::Elector>>,
    /// REQ: CLU-903, CLU-005 (T51.7, rule 3(b)) — lease snapshot written under `election` lock
    /// after every turn and cleared whenever the phase is not `Leader`.
    lease_snapshot: Mutex<crate::election::LeaseSnapshot>,
    /// Whether this node may publish: a primary holding a valid lease (always, in manual mode).
    lease_ok: std::sync::atomic::AtomicBool,
    /// REQ: CLU-005 (T24.26) — when this primary's lease lapsed, until a majority renews it.
    lease_lapsed_at: Mutex<Option<std::time::Instant>>,
    /// REQ: CLU-903, CLU-005 (T51.6 AC5) — count of unexpected primary election lease lapses.
    lease_lapses: AtomicU64,
    /// REQ: CLU-903, CLU-005 (T51.6 AC5) — `elect.ask` round-trip timings.
    elect_ask_rtt: Mutex<ElectAskRtt>,
    failover_view: Mutex<crate::failover::FailoverView>,
    /// REQ: CLU-009 (T24.33) — the last vote reply each voter gave this node (the Cluster page's
    /// view of a witness).
    voter_replies: Mutex<std::collections::BTreeMap<String, crate::failover::VoterReply>>,
    /// Bumped when this node's certificate is renewed: TLS settings are rebuilt (T5.4c).
    cert_gen: AtomicU64,
    /// The shared join secret this node accepts (CLU-009).
    bootstrap: std::sync::OnceLock<BootstrapSecret>,
    /// When this process started (Unix ms), for expiring ephemeral members.
    started_ms: u64,
    /// Each peer's recent host samples, oldest first (T6.11), and when (Unix ms, this node's
    /// clock) the newest arrived. REQ: CLU-009 (ADR-1141) — a node's entry goes when the node does
    /// ([`Cluster::forget_host`]), and there are at most [`HOST_HISTORY_NODES`] of them.
    host_history: Mutex<HashMap<String, (u64, VecDeque<crate::wire::HostStats>)>>,
    /// REQ: OPS-010 — when this primary started handing over (Unix ms; 0: it isn't).
    handover_since_ms: AtomicU64,
    /// REQ: CLU-005 (ADR-154) — since when this node has left the election to a Git-managed node
    /// with no primary up (Unix ms; 0: it isn't). See [`bounded_deference`].
    defer_since_ms: AtomicU64,
    /// REQ: OBS-010 (T24.5, fork #2) — the newest heartbeat this node has heard from a primary
    /// (Unix ms; 0: none yet). Kept after the primary leaves the member list, so a silence counts
    /// from when the primary was last heard, not from process start. See `primary_silent_secs`.
    primary_heard_ms: AtomicU64,
    /// REQ: CLU-001 (ADR-960) — members this node has no stream to, as its peers last reported them.
    relayed: Mutex<HashMap<String, RelayedMember>>,
    /// REQ: CLU-901 (T42.2) - whether this node's device-link rows are the primary's latest.
    links: Mutex<crate::links::Clock>,
}

/// REQ: CLU-001 (ADR-960) — a member another node hears from and this one doesn't (a replica in
/// manual failover has a stream only to its primary): when a peer last heard it, on this node's
/// wall clock (Unix ms), and what that peer said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayedMember {
    pub node_id: String,
    pub heard_ms: u64,
    pub ready: bool,
    pub applied_seq: u64,
}

impl RelayedMember {
    /// Up when it was heard from within three heartbeats, like [`Member::up`].
    pub fn up(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.heard_ms)
            <= 3 * u64::try_from(HEARTBEAT.as_millis()).unwrap_or(15_000)
    }
}

/// The most members a heartbeat relays (a cluster is a handful of nodes; this bounds the frame).
const MAX_RELAYED: usize = 64;

/// REQ: CLU-001 (ADR-960) — the members to name in a heartbeat: those heard within the `up` window,
/// with how long ago. Pure, so the rule is tested without a network.
pub(crate) fn peer_health(members: &[Member], now_ms: u64) -> Vec<crate::wire::PeerHealth> {
    members
        .iter()
        .filter(|m| m.up(now_ms))
        .take(MAX_RELAYED)
        .map(|m| crate::wire::PeerHealth {
            node_id: m.node_id.clone(),
            age_ms: now_ms.saturating_sub(m.last_seen_ms),
            ready: m.ready,
            applied_seq: m.applied_seq,
        })
        .collect()
}

/// REQ: CLU-005 (T24.38, ADR-1018) — how the dial loop ends a main link on purpose (it found a
/// better node to be attached to). The flag is set before the wake-up, so the stream's guard
/// sees a deliberate end however the stream's futures are dropped.
#[derive(Debug, Default)]
pub(crate) struct Switch {
    notify: Notify,
    fired: std::sync::atomic::AtomicBool,
}

impl Switch {
    pub(crate) fn fire(&self) {
        self.fired.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub(crate) fn is_fired(&self) -> bool {
        self.fired.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// REQ: CLU-005 (T24.38, ADR-1018) — one end of a peer's last stream.
#[derive(Debug, Clone)]
pub(crate) struct LinkDrop {
    pub(crate) at: std::time::Instant,
    /// The peer's [`Hello::instance`] on the link that ended ("" from an older peer).
    pub(crate) instance: String,
    /// The peer came back as the same process: the link itself dropped.
    pub(crate) settled: bool,
}

/// REQ: CLU-005 (T24.38, ADR-1018) — the link drops this node saw, and the process each linked
/// peer is now. Rules (the conservative side of each case):
/// - a drop the peer comes back from with the same instance counts (the link failed while both
///   processes stayed up);
/// - with another instance it is forgotten (the peer restarted, was upgraded or shut down);
/// - an older peer sends no instance: "" again counts (as before the field); "" to an id, or an
///   id to "", is an upgrade or a downgrade, so a restart;
/// - a drop the peer hasn't come back from yet counts until it does;
/// - this node's own restart starts the log empty (its peers see it come back as another
///   process and forget the drop).
#[derive(Debug, Default)]
pub(crate) struct LinkLog {
    /// Each linked peer's instance, from its Hello (moved into the drop when the link ends).
    pub(crate) instance: HashMap<String, String>,
    pub(crate) drops: HashMap<String, VecDeque<LinkDrop>>,
    /// Peers one of whose streams was lost while another stayed up, since the last drop counted.
    pub(crate) lost: std::collections::HashSet<String>,
}

impl LinkLog {
    /// `peer` lost its last stream at `at`.
    pub(crate) fn dropped(&mut self, peer: &str, at: std::time::Instant) {
        let instance = self.instance.remove(peer).unwrap_or_default();
        self.lost.remove(peer);
        let q = self.drops.entry(peer.to_owned()).or_default();
        q.push_back(LinkDrop {
            at,
            instance,
            settled: false,
        });
        while q.len() > LINK_DROPS_KEPT {
            q.pop_front();
        }
        // Peers (resolver pods come and go) whose newest drop is old are forgotten.
        self.drops.retain(|_, q| {
            q.back()
                .is_some_and(|d| at.saturating_duration_since(d.at) <= LINK_DROPS_MAX_AGE)
        });
    }

    /// `peer` said Hello as process `instance`: its unsettled drops are settled (the same
    /// process) or forgotten (another one).
    pub(crate) fn hello(&mut self, peer: &str, instance: &str) {
        // Another process: a loss seen on an old stream was that process going away.
        if self.instance.get(peer).is_some_and(|i| i != instance) {
            self.lost.remove(peer);
        }
        self.instance.insert(peer.to_owned(), instance.to_owned());
        if let Some(q) = self.drops.get_mut(peer) {
            q.retain_mut(|d| {
                if d.settled {
                    return true;
                }
                d.settled = true;
                d.instance == instance
            });
            if q.is_empty() {
                self.drops.remove(peer);
            }
        }
    }

    pub(crate) fn forget(&mut self, peer: &str) {
        self.lost.remove(peer);
        self.instance.remove(peer);
        self.drops.remove(peer);
    }

    /// For each peer with drops within `window` of `now`: how many, and how long ago the last.
    pub(crate) fn counts(
        &self,
        now: std::time::Instant,
        window: Duration,
    ) -> BTreeMap<String, (u32, Duration)> {
        self.drops
            .iter()
            .filter_map(|(id, q)| {
                let recent: Vec<_> = q
                    .iter()
                    .filter(|d| now.saturating_duration_since(d.at) <= window)
                    .collect();
                let last = recent.last()?;
                Some((
                    id.clone(),
                    (
                        u32::try_from(recent.len()).unwrap_or(u32::MAX),
                        now.saturating_duration_since(last.at),
                    ),
                ))
            })
            .collect()
    }
}

/// What this node has applied from the primary (replica) or published (primary).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStatus {
    pub epoch: u64,
    pub seq: u64,
    /// When the manifest was created on the primary (Unix ms).
    pub created_ms: u64,
    /// When this node applied (or published) it (Unix ms).
    pub applied_ms: u64,
    /// Blobs fetched for it (0 on the primary).
    pub fetched: usize,
    /// Fetch + apply time.
    pub duration_ms: u64,
    /// The last failure, cleared by the next success.
    pub error: Option<String>,
}

impl Cluster {
    pub fn new(identity: Identity, version: &str) -> Arc<Self> {
        let identity_role = identity.meta.role.unwrap_or(Role::Replica);
        let identity_epoch = identity.meta.epoch;
        let wait_for_lease = crate::failover::active(&identity) && identity.is_primary();
        Arc::new(Self {
            local: Mutex::new(LocalState {
                epoch: identity.meta.epoch,
                ..LocalState::default()
            }),
            identity,
            version: version.to_owned(),
            features: Mutex::new(crate::gate::own_features()),
            api_url: Mutex::new(String::new()),
            members: Mutex::new(BTreeMap::new()),
            published: watch::Sender::new(None),
            canary: watch::Sender::new(None),
            served: Mutex::new(HashMap::new()),
            incoming: watch::Sender::new(None),
            applied_floor: Mutex::new((0, 0)),
            dropped_manifest: Mutex::new(None),
            connected: Mutex::new(None),
            main_up_ms: std::sync::atomic::AtomicU64::new(0),
            sync: Mutex::new(SyncStatus::default()),
            local_changed: watch::Sender::new(0),
            events: Mutex::new(VecDeque::new()),
            host_history: Mutex::new(HashMap::new()),
            behind_since: Mutex::new(None),
            primary_urls_warned: Mutex::new(None),
            role: watch::Sender::new((identity_role, identity_epoch)),
            fence: Mutex::new(()),
            config_source: Mutex::new("file".into()),
            outbox: Mutex::new(HashMap::new()),
            dhcp_outbox: Mutex::new(HashMap::new()),
            control_outbox: Mutex::new(HashMap::new()),
            rpc_node: RpcLanes::new(
                RPC_NODE_READS,
                RPC_NODE_CONTROL,
                RPC_NODE_LEAVE,
                RPC_NODE_ORDERS,
            ),
            rpc_busy: RpcBusy::default(),
            handler_limit_ms: AtomicU64::new(0),
            dhcp_inbox: Mutex::new(None),
            dhcp_outbox_dropped: AtomicU64::new(0),
            dhcp_inbox_dropped: AtomicU64::new(0),
            dhcp_mesh: AtomicBool::new(false),
            mesh_wake: Notify::new(),
            live_streams: Mutex::new(HashMap::new()),
            link_drops: Mutex::new(LinkLog::default()),
            instance: format!("{:016x}", rand::random::<u64>()),
            #[cfg(test)]
            sever_main: Notify::new(),
            #[cfg(test)]
            severed: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            detours: std::sync::atomic::AtomicUsize::new(0),
            withheld: Mutex::new(std::collections::HashSet::new()),
            ephemeral: std::sync::atomic::AtomicBool::new(false),
            joins: Mutex::new(std::collections::VecDeque::new()),
            pending: Mutex::new(HashMap::new()),
            // T10.7 — not guessable from one process to the next.
            next_rpc: std::sync::atomic::AtomicU64::new(rand::random::<u64>() >> 1),
            rpc_handler: std::sync::OnceLock::new(),
            election: Mutex::new(None),
            lease_snapshot: Mutex::new(crate::election::LeaseSnapshot::CLEARED),
            // ADR-056 — a primary in automatic failover waits for its first renewal.
            lease_ok: std::sync::atomic::AtomicBool::new(!wait_for_lease),
            lease_lapsed_at: Mutex::new(None),
            lease_lapses: AtomicU64::new(0),
            elect_ask_rtt: Mutex::new(ElectAskRtt::default()),
            failover_view: Mutex::new(crate::failover::FailoverView::default()),
            voter_replies: Mutex::new(std::collections::BTreeMap::new()),
            cert_gen: AtomicU64::new(0),
            bootstrap: std::sync::OnceLock::new(),
            started_ms: now_ms(),
            handover_since_ms: AtomicU64::new(0),
            defer_since_ms: AtomicU64::new(0),
            primary_heard_ms: AtomicU64::new(0),
            relayed: Mutex::new(HashMap::new()),
            links: Mutex::default(),
        })
    }

    /// REQ: OPS-010 (ADR-118) — starts (`Some`) or ends (`None`) this node's maintenance: the
    /// next heartbeat (sent at once) carries it, elections leave the node out as a candidate,
    /// and with `handover` a primary stops renewing its lease so another node is elected.
    pub fn set_maintenance(&self, w: Option<MaintenanceWindow>, handover: bool) {
        let me = self.identity.meta.node_id.clone();
        let detail = w.as_ref().map(|w| {
            format!(
                "for {} min ({}), by {}",
                w.until_ms.saturating_sub(w.since_ms).div_ceil(60_000),
                w.reason,
                w.by
            )
        });
        let starting = handover && w.is_some();
        self.handover_since_ms
            .store(if starting { now_ms() } else { 0 }, Ordering::Release);
        {
            let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            l.maintenance = w;
        }
        self.local_changed.send_modify(|n| *n += 1);
        match detail {
            Some(d) => self.event("maintenance", &me, d),
            None => self.event("maintenance_ended", &me, "back in service"),
        }
        if starting {
            self.event(
                "handover",
                &me,
                "maintenance: this primary stops renewing its lease so another node is elected",
            );
        }
    }

    /// REQ: OPS-010 — whether this node is in maintenance now.
    pub fn in_maintenance(&self) -> bool {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .maintenance
            .as_ref()
            .is_some_and(|w| w.active(now_ms()))
    }

    /// REQ: OPS-010 — whether this primary is handing over (it stops renewing its lease).
    pub fn stepping_down(&self) -> bool {
        self.handover_since_ms.load(Ordering::Acquire) != 0
    }

    /// REQ: OPS-010 — a handover running past [`HANDOVER_GIVE_UP_MS`] without a new primary
    /// is given up (the node renews again); returns whether it was.
    pub(crate) fn give_up_handover(&self, now: u64) -> bool {
        let since = self.handover_since_ms.load(Ordering::Acquire);
        if since == 0 || now.saturating_sub(since) < HANDOVER_GIVE_UP_MS {
            return false;
        }
        self.handover_since_ms.store(0, Ordering::Release);
        warn!("cluster: no other node took over within 60 s; this primary keeps the role");
        self.event(
            "handover_failed",
            &self.identity.meta.node_id.clone(),
            "no other node was elected within 60 s; this node stays the primary (promote another node first)",
        );
        true
    }

    /// REQ: CLU-005 (ADR-154, GitHub issue #3) — a Git-managed node asked this emergency primary
    /// to hand over: it stops renewing its lease, so the election (in which nodes that aren't
    /// Git-managed hold back) picks the node that can publish. Not a maintenance window: the
    /// node stays in service. Returns whether a handover started (false when one is running).
    pub fn start_handover(&self, by: &str) -> bool {
        if self
            .handover_since_ms
            .compare_exchange(0, now_ms(), Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.event(
            "handover",
            &self.identity.meta.node_id.clone(),
            format!("{by} (Git-managed) asked this emergency primary to hand over: it stops renewing its lease so that node is elected"),
        );
        true
    }

    /// REQ: CLU-005 (ADR-154) — ends a handover that wasn't a maintenance window's: this node
    /// stepped down, so a later election must not find it still refusing to renew.
    pub(crate) fn end_handover(&self) {
        if !self.in_maintenance() {
            self.handover_since_ms.store(0, Ordering::Release);
        }
    }

    /// REQ: CLU-005 (ADR-154) — whether this node leaves the election to a Git-managed one:
    /// the cluster's configuration comes from Git, this node isn't Git-managed, and an eligible
    /// node that is Git-managed is up. Only a Git-managed primary can publish, so an election it
    /// can win shouldn't be won by an emergency primary. With no such node up, nothing changes:
    /// an emergency primary is still elected.
    ///
    /// Bounded in time ([`bounded_deference`]): a node that has left the election to a
    /// Git-managed node for [`DEFER_MAX_MS`] with no primary up stands anyway, since that node
    /// may be up but unable to win. `lease_held`: a lease this node granted to a primary still
    /// runs, which is what "a primary is up" means here. A member's `primary` flag isn't used: it
    /// comes from its Hello and stays as it was when the stream opened, true or false, after
    /// the node is elected or fenced.
    pub fn defers_to_git_node(&self, id: &Identity, lease_held: bool) -> bool {
        let now = now_ms();
        let registry = id.registry();
        let members = self.members();
        let wants = defers_to_git(
            &id.meta.config_authority,
            &self.config_source(),
            members
                .iter()
                .filter(|m| m.node_id != id.meta.node_id)
                .map(|m| {
                    (
                        m.config_source == "gitops",
                        m.up(now),
                        registry
                            .iter()
                            .any(|n| n.node_id == m.node_id && n.eligible && !n.witness),
                    )
                }),
        );
        let primary_up = self.is_primary() || lease_held;
        bounded_deference(wants, primary_up, &self.defer_since_ms, now)
    }

    /// The key-share frame for `peer`, when this node is the primary, holds the key, and the
    /// registry marks `peer` eligible.
    fn key_share_for(&self, peer: &str) -> Option<Frame> {
        if !self.is_primary() {
            return None;
        }
        let eligible = self
            .identity
            .registry()
            .iter()
            .any(|n| n.node_id == peer && n.eligible);
        if !eligible {
            return None;
        }
        // REQ: CLU-001 (ADR-1143) - the key and the bundle's state are read together.
        let (id, key) = self.identity.reload_with_key();
        let key = key.ok()?;
        Some(Frame {
            body: Some(Body::KeyShare(KeyShare {
                ca_key_pem: key,
                // During a CA rotation, the new CA's key too (T5.4c).
                next_ca_key_pem: id.next_ca_key_pem().unwrap_or_default(),
            })),
        })
    }

    /// Adds or updates `node_id` in the primary's registry from what its Hello said.
    fn record_member(&self, node_id: &str) {
        let Some(m) = self.members().into_iter().find(|m| m.node_id == node_id) else {
            return;
        };
        let mut nodes = self.identity.registry();
        let known = nodes.iter().find(|n| n.node_id == node_id);
        let rec = crate::node::NodeRecord {
            node_id: m.node_id.clone(),
            site: m.site.clone(),
            // ADR-051, ADR-058 — eligibility was decided at join: a Hello can't raise it, so
            // the key share never follows a peer's claim. REQ: CLU-005 (T10.7, ADR-143) — nor
            // can a member the registry doesn't know (a resolver pod that left, or expired,
            // and reconnected with its certificate) claim it back: it comes back as a plain
            // ephemeral member, which expires again when it stops being heard from.
            eligible: known.is_some_and(|n| n.eligible),
            advertise: m.advertise.clone(),
            joined: known.map_or_else(|| now_ms() / 1000, |n| n.joined),
            // Set at join (ADR-056, CLU-009); Hello doesn't carry them.
            witness: known.is_some_and(|n| n.witness),
            ephemeral: known.is_none_or(|n| n.ephemeral),
            // REQ: API-902, CLU-001 (T27.19; ADR-1163) — assertion keys are registered at
            // init/join only; Hello never sets, overwrites, or clears them.
            assertion_key: known.map(|n| n.assertion_key.clone()).unwrap_or_default(),
        };
        if nodes.contains(&rec) {
            return;
        }
        nodes.retain(|n| n.node_id != node_id);
        nodes.push(rec);
        if let Err(e) = self.identity.save_registry(&nodes) {
            warn!("cluster: can't record {node_id} in the registry: {e}");
        }
    }

    /// Changes whenever this node's certificate is renewed.
    pub fn cert_generation(&self) -> u64 {
        self.cert_gen.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn bump_cert_generation(&self) {
        self.cert_gen
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Whether this node may publish configuration now (ADR-056): in automatic failover, only a
    /// primary whose lease holds.
    pub fn may_publish(&self) -> bool {
        self.lease_ok.load(std::sync::atomic::Ordering::Acquire)
    }

    /// REQ: CLU-005 (ADR-960) — a running primary that adopts automatic failover waits for its
    /// first lease: publishing pauses without the "lease lapsed" warning and event, which are for a
    /// lease that was held and lost.
    pub fn begin_lease(&self) {
        self.lease_ok
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn set_lease_ok(&self, ok: bool) {
        let was = self.lease_ok.swap(ok, std::sync::atomic::Ordering::AcqRel);
        if ok && !was {
            self.note_lease_renewed();
        }
        if was && !ok && self.is_primary() && self.stepping_down() {
            // REQ: OPS-010, CLU-005 (ADR-154) — expected: the lease ran out on purpose, for
            // maintenance or because a Git-managed node asked this emergency primary to hand over.
            let why = if self.in_maintenance() {
                "maintenance"
            } else {
                "a Git-managed node's request"
            };
            info!(
                "cluster: handing over for {why}: publishing stopped; another node is elected within seconds"
            );
            self.event(
                "lease_released",
                &self.identity.meta.node_id.clone(),
                format!("handing over for {why}"),
            );
        } else if was && !ok && self.is_primary() {
            self.lease_lapses.fetch_add(1, Ordering::Relaxed);
            *self
                .lease_lapsed_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(std::time::Instant::now());
            warn!(
                "cluster: this primary's lease lapsed; publishing paused until a majority renews it"
            );
            self.event(
                "lease_lost",
                &self.identity.meta.node_id.clone(),
                "publishing paused",
            );
        }
    }

    /// REQ: CLU-005 (T24.26) — said once when a lapsed lease is renewed again, with how long
    /// publishing was paused.
    fn note_lease_renewed(&self) {
        let lapsed = self
            .lease_lapsed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if lapsed.is_some() && !self.is_primary() {
            // A deposed primary is not "resuming".
            info!("cluster: the lease lapse ended: this node is no longer the primary");
            return;
        }
        if let Some(at) = lapsed {
            let paused_ms = u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX);
            info!(
                paused_ms,
                "cluster: this primary's lease is renewed again; publishing resumes"
            );
            self.event(
                "lease_renewed",
                &self.identity.meta.node_id.clone(),
                format!("publishing resumed after {paused_ms} ms"),
            );
        }
    }

    /// REQ: CLU-005 (T24.26): a node switched to manual mode no longer has a lease to lapse:
    /// publishing resumes because the rule changed, not because a majority renewed.
    pub(crate) fn end_lease_lapse_for_manual_mode(&self) {
        let lapsed = self
            .lease_lapsed_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if lapsed.is_some() {
            info!("cluster: automatic failover is off; publishing resumes without a lease");
        }
    }

    /// The election as the Cluster page shows it.
    pub fn failover_view(&self) -> crate::failover::FailoverView {
        self.failover_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: CLU-903, CLU-005 (T51.7, `docs/design/dhcp.md` §4.5 rule 3(b)) — reads the elector's
    /// latest lease snapshot directly without acquiring the election lock. The DHCP thread
    /// compares `lease_until_ms` with `crate::clock::now_ms()` just before each send.
    pub fn lease_snapshot(&self) -> crate::election::LeaseSnapshot {
        *self
            .lease_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_lease_snapshot(&self, snap: crate::election::LeaseSnapshot) {
        *self
            .lease_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = snap;
    }

    /// REQ: CLU-005 (ADR-1130, 3c) - the fallback this node names as the primary, for its heartbeat:
    /// only its own choice, never a naming it heard from another primary.
    fn own_fallback(&self) -> Option<String> {
        if !self.is_primary() {
            return None;
        }
        let v = self.failover_view();
        if v.own_choice { v.fallback } else { None }
    }

    pub(crate) fn set_failover_view(&self, v: crate::failover::FailoverView) {
        *self
            .failover_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = v;
    }

    /// REQ: CLU-009 (T24.33) — records a voter's reply to this node's vote request.
    pub(crate) fn note_voter_reply(&self, voter: &str, granted: bool, epoch: u64) {
        let now = wall_ms();
        let mut map = self
            .voter_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(voter.to_owned()).or_default();
        if granted {
            entry.last_grant_ms = Some(now);
        }
        entry.at_ms = now;
        entry.granted = granted;
        entry.epoch = epoch;
    }

    /// REQ: CLU-009 (T24.33) — the last reply each voter gave this node.
    pub fn voter_replies(&self) -> std::collections::BTreeMap<String, crate::failover::VoterReply> {
        self.voter_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: CLU-903, CLU-005 (T51.6 AC5) — how many unexpected primary election lease lapses
    /// occurred in this process.
    pub fn lease_lapses(&self) -> u64 {
        self.lease_lapses.load(Ordering::Relaxed)
    }

    /// REQ: CLU-903, CLU-005 (T51.6 AC5) — records one completed or failed `elect.ask` call.
    pub(crate) fn record_elect_ask_rtt(&self, took_ms: u64, ok: bool) {
        let mut r = self
            .elect_ask_rtt
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if ok {
            r.count = r.count.saturating_add(1);
            r.last_ms = Some(took_ms);
            r.max_ms = r.max_ms.max(took_ms);
            r.sum_ms = r.sum_ms.saturating_add(took_ms);
        } else {
            r.errors = r.errors.saturating_add(1);
        }
    }

    /// REQ: CLU-903, CLU-005 (T51.6 AC5) — snapshot of `elect.ask` round-trip measurements.
    pub fn elect_ask_rtt(&self) -> ElectAskRtt {
        self.elect_ask_rtt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: CLU-903 (T51.6) — attaches (or detaches with `None`) the bounded queue that receives
    /// fenced [`InboundDhcp`] events for the DHCP thread.
    pub fn set_dhcp_inbox(&self, tx: Option<tokio::sync::mpsc::Sender<InboundDhcp>>) {
        *self
            .dhcp_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = tx;
    }

    /// REQ: CLU-903 (T51.6; rule 6) — enables or disables full-mesh dialing between eligible
    /// non-witness nodes in [`mesh`], including in manual failover mode.
    pub fn set_dhcp_mesh(&self, on: bool) {
        let was = self.dhcp_mesh.swap(on, Ordering::AcqRel);
        if on && !was {
            self.mesh_wake.notify_one();
        }
    }

    /// REQ: CLU-903 (T51.6; rule 6) — whether DHCP serving-node meshing is enabled.
    pub fn dhcp_mesh_enabled(&self) -> bool {
        self.dhcp_mesh.load(Ordering::Acquire)
    }

    /// REQ: CLU-903 (T51.6; ADR-1132) — queues a DHCP replication frame on `peer`'s dedicated
    /// bounded lane ([`DHCP_LANE_CAP`]). Never blocks; drops and counts overflow or oversized
    /// frames so lease bursts never stall or starve `elect.ask` RPCs.
    pub fn send_dhcp(&self, peer: &str, frame: DhcpFrame) -> bool {
        if frame.payload.len() > MAX_DHCP_FRAME_PAYLOAD {
            self.dhcp_outbox_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let Some(tx) = self.dhcp_sender(peer) else {
            return false;
        };
        match tx.try_send(frame) {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.dhcp_outbox_dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// REQ: CLU-903 (T51.6) — count of outbound DHCP frames dropped due to per-peer lane cap or
    /// oversize payload.
    pub fn dhcp_outbox_dropped(&self) -> u64 {
        self.dhcp_outbox_dropped.load(Ordering::Relaxed)
    }

    /// REQ: CLU-903 (T51.6) — count of inbound DHCP events dropped because the DHCP inbox was full.
    pub fn dhcp_inbox_dropped(&self) -> u64 {
        self.dhcp_inbox_dropped.load(Ordering::Relaxed)
    }

    fn deliver_dhcp(&self, ev: InboundDhcp) {
        let tx = self
            .dhcp_inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(tx) = tx else {
            return;
        };
        if let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) = tx.try_send(ev) {
            self.dhcp_inbox_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn dhcp_sender(&self, peer: &str) -> Option<tokio::sync::mpsc::Sender<DhcpFrame>> {
        self.dhcp_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(peer)
            .and_then(|v| v.iter().rev().find(|tx| !tx.is_closed()).cloned())
    }

    /// Records a vote this node granted, in the event log.
    pub(crate) fn note_vote(&self, candidate: &str, epoch: u64) {
        let last = self.events().last().map(|e| (e.kind, e.detail.clone()));
        let detail = format!("voted for {candidate} in epoch {epoch}");
        if last != Some(("voted", detail.clone())) {
            self.event("voted", &self.identity.meta.node_id.clone(), detail);
        }
    }

    /// The shared bootstrap secret this node accepts for joins (CLU-009), once.
    pub fn set_bootstrap_secret(&self, secret: String) {
        let _ = self.bootstrap.set(BootstrapSecret::Value(secret));
    }

    /// Like [`Self::set_bootstrap_secret`], read from `path` at every use, so a rotated
    /// Kubernetes Secret takes effect without a restart.
    pub fn set_bootstrap_file(&self, path: PathBuf) {
        let _ = self.bootstrap.set(BootstrapSecret::File(path));
    }

    /// The bootstrap secret, now.
    fn bootstrap_secret(&self) -> Option<String> {
        let s = match self.bootstrap.get()? {
            BootstrapSecret::Value(v) => v.clone(),
            BootstrapSecret::File(p) => std::fs::read_to_string(p).ok()?,
        };
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_owned())
    }

    /// Drops ephemeral members not heard from for `ttl` from the registry (primary only, CLU-009).
    /// Returns the IDs dropped.
    pub fn gc_ephemeral(&self, ttl: Duration) -> Vec<String> {
        if !self.is_primary() {
            return Vec::new();
        }
        let now = now_ms();
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let members = self.members();
        let mut nodes = self.identity.registry();
        let mut gone = Vec::new();
        nodes.retain(|n| {
            if !n.ephemeral {
                return true;
            }
            // Last heard: from its stream, else when it joined, else when this node started.
            let heard = members.iter().find(|m| m.node_id == n.node_id).map_or_else(
                || (n.joined * 1000).max(self.started_ms),
                |m| m.last_seen_ms,
            );
            let keep = members
                .iter()
                .any(|m| m.node_id == n.node_id && m.connected)
                || now.saturating_sub(heard) < ttl_ms;
            if !keep {
                gone.push(n.node_id.clone());
            }
            keep
        });
        if !gone.is_empty() {
            let _ = self.identity.save_registry(&nodes);
            let mut m = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            for id in &gone {
                m.remove(id);
                self.forget_host(id);
                self.event("expired", id, "ephemeral member not heard from");
            }
        }
        gone
    }

    /// REQ: CLU-009 — an ephemeral member (a resolver pod) that's shutting down leaves at once
    /// instead of showing as down until it expires (primary only). Members that aren't
    /// ephemeral stay: a Pi or a controller restarting is still part of the cluster.
    pub fn remove_ephemeral(&self, id: &str) -> Result<(), String> {
        if !self.is_primary() {
            return Err("only the primary keeps the member list".into());
        }
        let mut nodes = self.identity.registry();
        match nodes.iter().find(|n| n.node_id == id) {
            Some(n) if !n.ephemeral => {
                return Err("only ephemeral members (resolver pods) leave this way".into());
            }
            Some(_) => {
                nodes.retain(|n| n.node_id != id);
                self.identity.save_registry(&nodes)?;
            }
            None => {}
        }
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.forget_host(id);
        // Nothing can be asked of a member that left (the reply to its own leave goes out on a
        // sender the caller already holds). Without this its stream lingered in the outbox and
        // every federated read listed it as a node that didn't answer, by bare node ID.
        self.outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.control_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.event("left", id, "shut down (scaled in, replaced, or deleted)");
        Ok(())
    }

    /// REQ: CLU-001 (ADR-155, GitHub issue #5) — whether `node` was removed from the cluster:
    /// its certificate may still be valid, but no stream from it is accepted.
    pub fn is_removed(&self, node: &str) -> bool {
        self.identity.removed().iter().any(|n| n == node)
    }

    /// REQ: CLU-001 (ADR-155) — adopts the removed nodes a manifest carries (an empty list, from
    /// a primary that predates removal, leaves the one this node has): their streams end at the
    /// next frame, and they stop being listed here.
    pub fn adopt_removed(&self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        if let Err(e) = self.identity.save_removed(ids) {
            warn!("cluster: can't store the removed nodes: {e}");
            return;
        }
        {
            let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            for id in ids {
                members.remove(id);
                self.forget_host(id);
            }
        }
        self.control_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| !ids.contains(k));
        let mut outbox = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
        let mut drops = self
            .link_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for id in ids {
            outbox.remove(id);
            drops.forget(id);
        }
    }

    /// REQ: CLU-001 (ADR-155, GitHub issue #5) — removes `node` from the cluster (primary only):
    /// out of the member registry (so it no longer votes, and the Cluster page stops listing it),
    /// and onto the removed list that travels with every manifest, so no node accepts a stream
    /// from it again, even while its certificate is still valid. A node that is up is removed
    /// only with `force` (its stream is closed at its next frame). With `dry_run` nothing
    /// changes and the answer says what would.
    pub fn remove_member(
        &self,
        node: &str,
        force: bool,
        dry_run: bool,
        by: &str,
    ) -> Result<crate::removal::Removal, crate::removal::RemoveError> {
        use crate::removal::{Removal, RemoveError};
        if !self.is_primary() {
            return Err(RemoveError::NotPrimary);
        }
        if node == self.identity.meta.node_id {
            return Err(RemoveError::IsSelf);
        }
        let mut nodes = self.identity.registry();
        let Some(rec) = nodes.iter().find(|n| n.node_id == node).cloned() else {
            return Err(RemoveError::Unknown);
        };
        let now = now_ms();
        let up = self
            .members()
            .iter()
            .any(|m| m.node_id == node && (m.connected || m.up(now)));
        if up && !force {
            return Err(RemoveError::Up);
        }
        let voters_after = nodes
            .iter()
            .filter(|n| n.node_id != node && n.voter())
            .count();
        let auto_was_on = crate::failover::active(&self.identity.reload());
        let auto_after = auto_was_on && voters_after >= 3;
        let answer = Removal {
            node_id: rec.node_id.clone(),
            site: rec.site.clone(),
            up,
            eligible: rec.eligible,
            witness: rec.witness,
            ephemeral: rec.ephemeral,
            held_cluster_key: rec.eligible,
            voters_after,
            automatic_failover_after: auto_after,
            removed: !dry_run,
            notes: crate::removal::notes(
                rec.eligible,
                up,
                (auto_was_on && !auto_after).then_some(voters_after),
            ),
        };
        if dry_run {
            return Ok(answer);
        }
        // The removed list first: a crash between the two writes leaves a refused node that is
        // still listed, and removing it again finishes the job.
        self.identity
            .add_removed(node)
            .map_err(RemoveError::Store)?;
        nodes.retain(|n| n.node_id != node);
        self.identity
            .save_registry(&nodes)
            .map_err(RemoveError::Store)?;
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node);
        self.forget_host(node);
        self.outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node);
        self.control_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node);
        self.dhcp_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node);
        self.link_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .forget(node);
        self.event(
            "removed",
            node,
            format!(
                "removed from the cluster by {by}{}",
                if up { " while it was up" } else { "" }
            ),
        );
        info!(node, by, up, "cluster: member removed");
        Ok(answer)
    }

    /// REQ: CLU-009 — on shutdown, an ephemeral member asks the primary to drop it now (see
    /// [`Self::remove_ephemeral`], which refuses members that aren't ephemeral). Bounded by
    /// `timeout`.
    pub async fn leave(&self, timeout: Duration) -> Result<(), String> {
        // The stream may be reconnecting right now: wait for it (within `timeout`).
        let deadline = tokio::time::Instant::now() + timeout;
        let primary = loop {
            if let Some(p) = self.reachable_primary() {
                break p;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err("the primary isn't reachable; this member will expire instead".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let left = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(500));
        self.call(&primary, LEAVE, Vec::new(), left)
            .await
            .map(|_| ())
    }

    /// REQ: CLU-001, CLU-009 (T10.7) — whether another join may be accepted now: at most
    /// [`MAX_JOINS_PER_MINUTE`]. Every join is a new member with its own share of the shipped
    /// query log's retention, and the bootstrap secret is in every resolver pod.
    fn admit_join(&self, now_ms: u64) -> bool {
        let mut joins = self.joins.lock().unwrap_or_else(PoisonError::into_inner);
        while joins
            .front()
            .is_some_and(|t| now_ms.saturating_sub(*t) >= 60_000)
        {
            joins.pop_front();
        }
        if joins.len() >= MAX_JOINS_PER_MINUTE {
            return false;
        }
        joins.push_back(now_ms);
        true
    }

    /// REQ: CLU-009 — marks this node an ephemeral member (a resolver pod), from its config.
    pub fn set_ephemeral(&self, on: bool) {
        self.ephemeral
            .store(on, std::sync::atomic::Ordering::Release);
    }

    /// Whether this node is an ephemeral member: by its config, or by the registry.
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral.load(std::sync::atomic::Ordering::Acquire)
            || self
                .identity
                .registry()
                .iter()
                .any(|n| n.node_id == self.identity.meta.node_id && n.ephemeral)
    }

    /// Sets what answers peers' federated reads (once).
    pub fn set_rpc_handler(&self, h: RpcHandler) {
        let _ = self.rpc_handler.set(HandlerSlot(h));
    }

    /// Peers with an open stream (their node IDs). A stream whose write side has ended is
    /// dropped here: the read side ends first, and it purges before the writer notices, so a
    /// peer that left would otherwise stay listed (and show up as a node that didn't answer).
    pub fn reachable_peers(&self) -> Vec<String> {
        let mut outbox = self.outbox.lock().unwrap_or_else(PoisonError::into_inner);
        Self::purge_closed(&mut outbox);
        outbox.keys().cloned().collect()
    }

    /// REQ: CLU-005 (T24.38, ADR-1018) — remembers that `peer` lost its last stream.
    fn note_link_drop(&self, peer: &str) {
        self.link_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dropped(peer, std::time::Instant::now());
    }

    /// REQ: CLU-005 (T24.38, ADR-1018) — for each peer that lost its link within `window` while
    /// both processes stayed up: how many times, and how long ago the last time was. A drop the
    /// peer came back from as another process is not counted; one it hasn't come back from yet is.
    pub fn link_drops(&self, window: Duration) -> BTreeMap<String, (u32, Duration)> {
        self.link_drops
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .counts(std::time::Instant::now(), window)
    }

    /// Drops the senders of streams that ended, and the peers left with none.
    fn purge_closed(outbox: &mut HashMap<String, Vec<tokio::sync::mpsc::Sender<Frame>>>) {
        outbox.retain(|_, v| {
            v.retain(|tx| !tx.is_closed());
            !v.is_empty()
        });
    }

    /// The newest open stream to `peer` that RPCs can go out on.
    fn rpc_sender(&self, peer: &str) -> Option<tokio::sync::mpsc::Sender<Frame>> {
        self.outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(peer)
            .and_then(|v| v.iter().rev().find(|tx| !tx.is_closed()).cloned())
    }

    /// REQ: CLU-005 (ADR-1141) — for the vote tests: this node hears a Hello from `node_id`, the
    /// primary of `epoch` (what a live stream from it tells a voter).
    #[cfg(test)]
    pub(crate) fn hear_primary(self: &Arc<Self>, node_id: &str, epoch: u64) {
        let mut peer = None;
        let hello = Hello {
            protocol: PROTOCOL,
            cluster_id: self.identity.meta.cluster_id.clone(),
            node_id: node_id.to_owned(),
            primary: true,
            eligible: true,
            epoch,
            ..Hello::default()
        };
        let frame = Frame {
            body: Some(Body::Hello(hello)),
        };
        let _ = self.on_frame(&mut peer, frame, "inbound", &EchoSlot::default());
    }

    /// REQ: CLU-005 (ADR-1141) — [`Self::rpc_sender`], or for the election's kinds (`control`) the
    /// newest stream's control channel, which its writer takes ahead of a read's answers.
    fn rpc_lane_sender(
        &self,
        peer: &str,
        control: bool,
    ) -> Option<tokio::sync::mpsc::Sender<Frame>> {
        if control {
            let found = self
                .control_outbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(peer)
                .and_then(|v| v.iter().rev().find(|tx| !tx.is_closed()).cloned());
            if found.is_some() {
                return found;
            }
        }
        self.rpc_sender(peer)
    }

    /// Calls `kind` on `peer` over its stream; fails fast when no stream is open, and after
    /// `timeout` when the peer doesn't answer (CLU-002: a dead node never hangs a read).
    ///
    /// REQ: CLU-004 (ADR-1141) — an order ([`ORDER_KINDS`]) the peer answers "busy" was not
    /// handled, so it is sent again, at most [`ORDER_BUSY_RETRIES`] times with a doubling wait,
    /// inside `timeout`; what the caller then gets is the busy error ([`is_rpc_busy`]), which every
    /// order caller treats as any other failed call (an API write answers 503, the rollout engine
    /// sends its step again at the next tick). A read answered "busy" is not retried: its node is
    /// listed as one that did not answer.
    pub async fn call(
        &self,
        peer: &str,
        kind: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        if !is_order_kind(kind) {
            return self
                .call_once(peer, kind, body, timeout)
                .await
                .map(|mut r| std::mem::take(&mut r.body))
                .map_err(CallError::into_text);
        }
        self.call_order(peer, kind, &body, timeout)
            .await
            .map(|mut r| std::mem::take(&mut r.body))
            .map_err(CallError::into_text)
    }

    /// REQ: CLU-003 (ADR-045 amended 2026-12-19) — [`Self::call`] for a request that carries
    /// secrets ([`wire::IDENTITY_KIND`]): the body stays the caller's to wipe, every copy sent
    /// (retries too) and the answer are wiped when dropped, and the error tells a request that
    /// never reached a handler from one whose outcome isn't known.
    pub async fn call_secret(
        &self,
        peer: &str,
        body: &zeroize::Zeroizing<Vec<u8>>,
        timeout: Duration,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CallError> {
        self.call_order(peer, wire::IDENTITY_KIND, body, timeout)
            .await
            .map(|mut r| zeroize::Zeroizing::new(std::mem::take(&mut r.body)))
    }

    /// An order, sent again while the peer answers "busy" (see [`Self::call`]).
    async fn call_order(
        &self,
        peer: &str,
        kind: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<RpcResponse, CallError> {
        let end = tokio::time::Instant::now() + timeout;
        let mut wait = ORDER_BUSY_BACKOFF;
        let mut tries = 0;
        loop {
            let left = end.saturating_duration_since(tokio::time::Instant::now());
            let r = self.call_once(peer, kind, body.to_vec(), left).await;
            match r {
                Err(CallError::Refused(e))
                    if is_rpc_busy(&e)
                        && tries < ORDER_BUSY_RETRIES
                        && end.saturating_duration_since(tokio::time::Instant::now()) > wait =>
                {
                    tries += 1;
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
                r => return r,
            }
        }
    }

    /// REQ: CLU-004 (ADR-1141) — for the handler-bound test: handlers are cut off after `ms`.
    #[cfg(test)]
    pub(crate) fn set_handler_limit_ms(&self, ms: u64) {
        self.handler_limit_ms.store(ms, Ordering::Relaxed);
    }

    /// One send of [`Self::call`].
    async fn call_once(
        &self,
        peer: &str,
        kind: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<RpcResponse, CallError> {
        let id = self
            .next_rpc
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Made first: a request that can't be sent is wiped like one that was.
        let frame = Frame {
            body: Some(Body::RpcRequest(RpcRequest {
                id,
                kind: kind.to_owned(),
                body,
            })),
        };
        // REQ: CLU-005 (ADR-1141) — a vote or a lease renewal goes out on the stream's control
        // channel: it doesn't wait behind the frames of a read's answers.
        let tx = self
            .rpc_lane_sender(peer, is_control_kind(kind))
            .ok_or_else(|| CallError::NotSent(format!("no stream to {peer}")))?;
        let (done, answer) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (peer.to_owned(), done));
        // REQ: CLU-003 — once the frame is on the stream's queue the peer may handle it.
        let mut queued = false;
        let result = async {
            tx.send(frame)
                .await
                .map_err(|_| CallError::NotSent(format!("the stream to {peer} closed")))?;
            queued = true;
            answer
                .await
                .map_err(|_| CallError::NoAnswer(format!("the stream to {peer} closed")))?
                .map_err(CallError::Refused)
        };
        let r = tokio::time::timeout(timeout, result).await;
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
        r.unwrap_or_else(|_| {
            let e = format!("{peer} didn't answer within {timeout:?}");
            Err(if queued {
                CallError::NoAnswer(e)
            } else {
                CallError::NotSent(e)
            })
        })
    }

    /// Calls `kind` on every reachable peer at once: `(peer, answer)` per peer.
    pub async fn call_all(
        &self,
        kind: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Vec<(String, Result<Vec<u8>, String>)> {
        let peers = self.reachable_peers();
        let calls = peers
            .iter()
            .map(|p| self.call(p, kind, body.to_vec(), timeout));
        let answers = futures_join_all(calls).await;
        peers.into_iter().zip(answers).collect()
    }

    /// REQ: CLU-004, OBS-005 (ADR-1141) — the requests this node answered "busy" since it
    /// started, by lane (`(label, count)`, every lane), for `wrendns_cluster_rpc_busy_total`.
    pub fn rpc_busy(&self) -> [(&'static str, u64); 4] {
        self.rpc_busy.counts()
    }

    /// REQ: CLU-004, OBS-005 (ADR-1141) — counts a request answered "busy" in `lane` and logs it:
    /// the first one, then at most one line a minute for each lane, with how many since the last.
    fn rpc_refused(&self, lane: RpcLane) {
        if let Some(n) = self.rpc_busy.record(lane, now_ms()) {
            warn!(
                lane = lane.label(),
                refused = n,
                "cluster: answered {n} request(s) in the {} lane \"busy\" since the last such line, because its places on a stream or on this node were all taken (counted in wrendns_cluster_rpc_busy_total; logged at most once a minute)",
                lane.label()
            );
        }
    }

    /// Answers an RPC from a peer on its stream.
    ///
    /// REQ: CLU-002, CLU-004 (ADR-1141; upstream 07a779ce8) — the room for requests being
    /// answered (this stream's and this node's, in the lane of the request's kind) is taken here,
    /// without waiting: a request that finds none is answered "busy" at once, and no task is
    /// started for it. The stream's room is given back once the answer is on the stream (or has
    /// waited [`RPC_ANSWER_WAIT`] for room there), the node's as soon as the handler is done, so a
    /// stream whose peer doesn't read holds only its own room.
    fn on_rpc(self: &Arc<Self>, peer: &str, mut req: RpcRequest, stream: &RpcLanes) {
        let lane = RpcLane::of(&req.kind);
        let Some(tx) = self.rpc_lane_sender(peer, lane == RpcLane::Control) else {
            return;
        };
        let (Ok(stream_room), Ok(node_room)) = (
            Arc::clone(stream.lane(lane)).try_acquire_owned(),
            Arc::clone(self.rpc_node.lane(lane)).try_acquire_owned(),
        ) else {
            self.rpc_refused(lane);
            // Without waiting: on a stream with no room even for this, the peer isn't answered
            // (its call times out).
            let _ = tx.try_send(Frame {
                body: Some(Body::RpcResponse(RpcResponse {
                    id: req.id,
                    error: RPC_BUSY.to_owned(),
                    body: Vec::new(),
                    secret: false,
                })),
            });
            return;
        };
        let handler = self.rpc_handler.get().map(|h| Arc::clone(&h.0));
        let peer = peer.to_owned();
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let limit = match me.handler_limit_ms.load(Ordering::Relaxed) {
                0 => handler_limit(&req.kind),
                ms => Duration::from_millis(ms),
            };
            let kind = req.kind.clone();
            let result = if req.kind == LEAVE {
                // The peer's ID comes from its certificate: a member can only remove itself.
                me.remove_ephemeral(&peer).map(|()| Vec::new())
            } else {
                match handler {
                    // REQ: CLU-004 (ADR-1141) — a handler that hangs gives its places back.
                    Some(h) => tokio::time::timeout(limit, h(peer, std::mem::take(&mut req.kind), std::mem::take(&mut req.body)))
                        .await
                        .unwrap_or_else(|_| {
                            warn!(kind, "cluster: a request's handler ran past {limit:?}; its places are given back");
                            Err(format!("the handler of {kind} took longer than {limit:?}"))
                        }),
                    None => Err("this node doesn't answer federated reads".into()),
                }
            };
            drop(node_room);
            let (body, error) = match result {
                Ok(b) if b.len() <= MAX_RPC => (b, String::new()),
                Ok(b) => (Vec::new(), format!("answer too large ({} bytes)", b.len())),
                Err(e) => (Vec::new(), e),
            };
            let _ = tokio::time::timeout(
                RPC_ANSWER_WAIT,
                tx.send(Frame {
                    body: Some(Body::RpcResponse(RpcResponse {
                        id: req.id,
                        error,
                        body,
                        // REQ: CLU-003 — an identity change's answer (a new token, recovery codes).
                        secret: kind == wire::IDENTITY_KIND,
                    })),
                }),
            )
            .await;
            drop(stream_room);
        });
    }

    /// REQ: CLU-005 (#39) — the highest epoch among peers claiming to be primary at or above our
    /// own epoch, so stale lower-epoch primaries are never preferred or mistaken for the current one.
    fn best_primary_epoch(&self, members: &[Member]) -> Option<u64> {
        let min_epoch = self.role().1;
        let enforce = self.identity.has_registry() || self.identity.meta.joined_via.is_some();
        members
            .iter()
            .filter(|m| {
                m.primary && m.epoch >= min_epoch && (!enforce || self.may_be_primary(&m.node_id))
            })
            .map(|m| m.epoch)
            .max()
    }

    /// The primary's node ID while a stream to it is open (highest epoch at or above ours).
    pub fn reachable_primary(&self) -> Option<String> {
        let min_epoch = self.role().1;
        let reachable = self.reachable_peers();
        self.members()
            .into_iter()
            .filter(|m| m.primary && m.epoch >= min_epoch && reachable.contains(&m.node_id))
            .max_by_key(|m| m.epoch)
            .map(|m| m.node_id)
    }

    /// This node's role and epoch.
    pub fn role(&self) -> (Role, u64) {
        *self.role.borrow()
    }

    /// Role changes (promotion, fencing).
    pub fn role_watch(&self) -> watch::Receiver<(Role, u64)> {
        self.role.subscribe()
    }

    pub fn is_primary(&self) -> bool {
        matches!(self.role().0, Role::Primary | Role::Emergency)
    }

    /// Where to reach the primary or other eligible nodes, best first (ADR-051): the advertise
    /// URLs of the peer that's primary in the highest epoch, then the URLs from joining, then
    /// every eligible node in the registry. This node's own URLs are left out.
    pub fn candidate_urls(&self) -> Vec<String> {
        let own = &self.identity.meta.advertise;
        let mut out: Vec<String> = Vec::new();
        let mut push = |u: &String| {
            if !own.contains(u) && !out.contains(u) {
                out.push(u.clone());
            }
        };
        let mut members = self.members();
        members.sort_by_key(|m| std::cmp::Reverse((m.primary, m.epoch)));
        for m in members.iter().filter(|m| m.primary) {
            m.advertise.iter().for_each(&mut push);
        }
        if !self.is_primary() {
            self.identity.meta.primary_urls.iter().for_each(&mut push);
        }
        for n in self.identity.registry() {
            if n.eligible && n.node_id != self.identity.meta.node_id {
                n.advertise.iter().for_each(&mut push);
            }
        }
        out
    }

    /// REQ: CLU-001 (ADR-051, GitHub issue #4) — where the primary is believed to be: the
    /// advertise URLs of the nodes that said they're primary (highest epoch first), then the URLs
    /// from joining. This node's own URLs are left out, and so are the URLs of nodes known not to
    /// be primary (or stale lower-epoch primaries): a joining URL can belong to an old primary that
    /// is a replica now, and a node that moved to it would have to move again.
    pub fn primary_urls(&self) -> Vec<String> {
        let own = &self.identity.meta.advertise;
        let min_epoch = self.role().1;
        let mut members = self.members();
        let max_primary_epoch = self.best_primary_epoch(&members);
        let not_current: Vec<String> = members
            .iter()
            .filter(|m| {
                !m.primary
                    || m.epoch < min_epoch
                    || max_primary_epoch.is_some_and(|max_ep| m.epoch < max_ep)
            })
            .flat_map(|m| m.advertise.iter().cloned())
            .collect();
        let mut out: Vec<String> = Vec::new();
        let mut push = |u: &String| {
            if !own.contains(u) && !not_current.contains(u) && !out.contains(u) {
                out.push(u.clone());
            }
        };
        if let Some(max_ep) = max_primary_epoch {
            members.sort_by_key(|m| std::cmp::Reverse((m.primary, m.epoch)));
            for m in members.iter().filter(|m| m.primary && m.epoch == max_ep) {
                m.advertise.iter().for_each(&mut push);
            }
        }
        if !self.is_primary() {
            self.identity.meta.primary_urls.iter().for_each(&mut push);
        }
        out
    }

    /// REQ: CLU-001 (#356, #367) — writes where the primary is believed to be into `cluster.json`
    /// (empty on the primary), so the offline `cluster status` shows what this node uses. Called
    /// from the periodic sweep; a failed write is logged at most once per
    /// `PRIMARY_URLS_WARN_INTERVAL` until a write succeeds, and tried again at the next sweep.
    pub fn record_primary_urls(&self) {
        let urls = if self.is_primary() {
            Vec::new()
        } else {
            self.primary_urls()
        };
        let res = self.identity.save_primary_urls(&urls);
        let mut last = self
            .primary_urls_warned
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let should = should_warn_primary_urls(&mut last, std::time::Instant::now(), res.is_ok());
        if let Err(e) = res
            && should
        {
            warn!("cluster: can't record the primary in cluster.json: {e}");
        }
    }

    /// Whether a stream to the node that's primary (at or above our epoch) is open right now.
    pub fn connected_to_primary(&self) -> bool {
        let min_epoch = self.role().1;
        self.members()
            .iter()
            .any(|m| m.primary && m.connected && m.epoch >= min_epoch)
    }

    /// REQ: CLU-001 (GitHub issue #43) — the URLs to fetch blobs from, in order. Only the
    /// primary serves them, so this node's own stream is first only while it's to the primary
    /// (it's the URL known to work from here); a stream to another replica is never used. Then
    /// every URL the primary is believed to be at ([`Self::primary_urls`]): its first advertised
    /// URL can be one only some nodes reach (an in-cluster Service name, unknown to a node
    /// outside Kubernetes), so each is tried in turn.
    fn fetch_urls(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if self.main_link_to_primary() {
            out.extend(self.connected_primary());
        }
        for u in self.primary_urls() {
            if !out.contains(&u) {
                out.push(u);
            }
        }
        out
    }

    /// A TLS connection to fetch blobs over: the first of [`Self::fetch_urls`] that answers
    /// with a certificate of a node not known to be a replica.
    async fn connect_for_fetch(
        &self,
        cfg: &Arc<ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
        let urls = self.fetch_urls();
        if urls.is_empty() {
            return Err("not connected to the primary".into());
        }
        let mut errors = Vec::new();
        for url in &urls {
            let tls = match tls_connect(url, Arc::clone(cfg)).await {
                Ok(t) => t,
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            let id = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(peer_node_id);
            let replica = id.as_ref().is_some_and(|id| {
                self.members()
                    .iter()
                    .any(|m| &m.node_id == id && !m.primary)
            });
            if replica {
                errors.push(format!("{url}: not the primary"));
                continue;
            }
            return Ok(tls);
        }
        Err(errors.join("; "))
    }

    fn set_role_locked(
        &self,
        _fence: &std::sync::MutexGuard<'_, ()>,
        role: Role,
        epoch: u64,
    ) -> Result<(), String> {
        let mut id = self.identity.reload();
        id.save_role(role, epoch)?;
        if matches!(role, Role::Primary | Role::Emergency)
            && let Err(e) = id.ensure_primary_assertion_key()
        {
            warn!("cluster: guarded assertion key unavailable after promotion: {e}");
        }
        if !matches!(role, Role::Primary | Role::Emergency) {
            self.set_lease_snapshot(crate::election::LeaseSnapshot::CLEARED);
        }
        self.role.send_replace((role, epoch));
        self.set_local(|l| l.epoch = l.epoch.max(epoch));
        // REQ: CLU-005 (#39) — always send a heartbeat immediately on role change even when
        // `(epoch, applied_seq)` didn't move, so peers learn `primary` flipped without waiting 5 s.
        self.local_changed.send_modify(|n| *n += 1);
        Ok(())
    }

    /// Changes the role (persisted in `cluster.json`) and tells every stream and task.
    pub fn set_role(&self, role: Role, epoch: u64) -> Result<(), String> {
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        self.set_role_locked(&fence, role, epoch)
    }

    /// REQ: CLU-005 (#39) — atomically persists a won election if no higher epoch has fenced this
    /// node since `Out::Elected { epoch }` was emitted. Returns `Ok(true)` if applied, `Ok(false)`
    /// if a newer epoch already superseded `epoch`.
    pub(crate) fn apply_elected_role(&self, role: Role, epoch: u64) -> Result<bool, String> {
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        if self.role().1 > epoch {
            return Ok(false);
        }
        {
            let guard = self.election.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(el) = guard.as_ref()
                && el.leading() != Some(epoch)
            {
                return Ok(false);
            }
        }
        self.set_role_locked(&fence, role, epoch)?;
        if let Some(el) = self
            .election
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            el.role_stored();
        }
        Ok(true)
    }

    /// How this node's own configuration is managed (`gitops` or `file`), for Hello.
    pub fn set_config_source(&self, s: &str) {
        s.clone_into(
            &mut self
                .config_source
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    pub fn config_source(&self) -> String {
        self.config_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: CLU-001, CLU-005 (ADR-1158, #335) — whether `node` may act as the cluster's primary
    /// (deliver manifests or key shares): an eligible non-witness non-ephemeral member in the
    /// registry, or (before the first manifest writes `members.json`) the TLS-authenticated node
    /// this one joined through (`joined_via`).
    pub fn may_be_primary(&self, node: &str) -> bool {
        let id = self.identity.reload();
        let registry = id.registry();
        let has_registry = id.has_registry();
        if has_registry {
            registry
                .iter()
                .any(|r| r.node_id == node && r.eligible && !r.witness && !r.ephemeral)
        } else {
            id.meta.joined_via.as_deref() == Some(node)
        }
    }

    /// Whether `node` may announce an epoch (ADR-051): a voter, that is an eligible node or a
    /// witness, in the registry, or (before the first manifest writes `members.json`) the
    /// TLS-authenticated node this one joined through (`joined_via`, ADR-1158). REQ: CLU-005
    /// (T10.7, ADR-143) — a member the registry doesn't know may not (it used to be taken at its
    /// word, for clusters from before registries): otherwise a resolver pod that left could fence
    /// the primary with one frame.
    pub fn may_announce_epoch(&self, node: &str) -> bool {
        let id = self.identity.reload();
        let registry = id.registry();
        let has_registry = id.has_registry();
        if has_registry {
            registry.iter().any(|r| r.node_id == node && r.voter())
        } else {
            id.meta.joined_via.as_deref() == Some(node)
        }
    }

    /// REQ: CLU-001, CLU-005 (ADR-1158, #335) — highest epoch known from elected or voter-attested
    /// sources only (`role().1`, persisted `ballot().epoch`, and active `Elector::max_epoch`),
    /// never self-asserted epochs from non-voter Hello/heartbeat records.
    pub fn elected_epoch(&self) -> u64 {
        let mut known = self.role().1.max(self.identity.ballot().epoch);
        if let Some(el) = self
            .election
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            known = known.max(el.max_epoch);
        }
        known
    }

    /// REQ: CLU-001, CLU-005 (ADR-1158, #335) — whether `id` is the believed primary according to
    /// the registry (or `joined_via` before the first manifest) and currently announced primary
    /// state at or above `self.role().1` with no higher-epoch eligible primary.
    fn is_believed_primary_locked(
        &self,
        id: &str,
        members: &std::collections::BTreeMap<String, Member>,
    ) -> bool {
        if !self.may_be_primary(id) {
            return false;
        }
        let min_epoch = self.role().1;
        let Some(p) = members.get(id) else {
            return false;
        };
        if !p.primary || p.epoch < min_epoch {
            return false;
        }
        let best = members
            .values()
            .filter(|m| m.primary && m.epoch >= min_epoch && self.may_be_primary(&m.node_id))
            .map(|m| m.epoch)
            .max();
        best.is_none_or(|max_ep| p.epoch >= max_ep)
    }

    /// Fencing (ADR-051): a primary that hears of a higher epoch steps down at once.
    ///
    /// REQ: CLU-903 (T51.6; ADR-1132) — public fencing entry so DHCP lease-replication messages
    /// (and other epoch-bearing protocols) demote a stale primary before processing or
    /// acknowledging the message. Ignores non-voters (`may_announce_epoch`). Returns `true` when
    /// `epoch` raised this node's epoch.
    pub fn observe_peer_epoch(&self, peer: &str, epoch: u64) -> bool {
        if epoch <= self.role().1 {
            return false;
        }
        if !self.may_announce_epoch(peer) {
            // Hellos and heartbeats aren't signed: a member that can't vote (a resolver pod)
            // could otherwise fence the primary and freeze the cluster with one frame.
            debug!(
                epoch,
                from = peer,
                "ignoring a newer epoch from a member that can't vote"
            );
            return false;
        }
        let fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        let (role, mine) = self.role();
        if epoch <= mine {
            return false;
        }
        // REQ: CLU-005 (#39) — never fence or clear the lease when our own elector is already
        // campaigning for or leading `epoch` (e.g. a voter echoes `epoch` in a heartbeat before
        // `elected()` finishes persisting `Role::Primary`).
        let demote = {
            let mut guard = self.election.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(el) = guard.as_mut() {
                if matches!(
                    el.phase,
                    crate::election::Phase::Leader { epoch: e, .. }
                        | crate::election::Phase::Candidate { epoch: e, .. }
                        if epoch <= e
                ) {
                    false
                } else {
                    let _ = el.observe(epoch, crate::clock::now_ms());
                    self.set_lease_snapshot(crate::election::LeaseSnapshot::CLEARED);
                    true
                }
            } else {
                self.set_lease_snapshot(crate::election::LeaseSnapshot::CLEARED);
                true
            }
        };
        if !demote {
            return false;
        }
        if matches!(role, Role::Primary | Role::Emergency) {
            warn!(
                epoch,
                mine,
                from = peer,
                "a newer primary exists: stepping down"
            );
            self.event(
                "fenced",
                &self.identity.meta.node_id,
                format!("epoch {epoch} from {peer} is newer than ours ({mine}); now a replica"),
            );
        }
        if let Err(e) = self.set_role_locked(&fence, Role::Replica, epoch) {
            warn!("cluster: can't record the newer epoch: {e}");
        }
        true
    }

    fn observe_epoch(&self, epoch: u64, from: &str) {
        let _ = self.observe_peer_epoch(from, epoch);
    }

    /// Records an event (newest last; the oldest are dropped past [`MAX_EVENTS`]).
    pub fn event(&self, kind: &'static str, node: &str, detail: impl Into<String>) {
        let mut ev = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if ev.len() == MAX_EVENTS {
            ev.pop_front();
        }
        ev.push_back(Event {
            ts_ms: now_ms(),
            kind,
            node: node.to_owned(),
            detail: detail.into(),
        });
    }

    /// Recent events, oldest first.
    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// The newest configuration version any node reports (this one included).
    ///
    /// REQ: CLU-013 — counting stable versions only: a canary version baking isn't "newest" for
    /// the nodes that wait for it.
    pub fn newest_seq(&self) -> u64 {
        let own = self.own_stable_seq();
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(Member::stable_seq)
            .fold(own, u64::max)
    }

    /// REQ: CLU-013 — the stable version this node is at.
    pub fn own_stable_seq(&self) -> u64 {
        let l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        stable_seq(l.applied_seq, l.canary_of)
    }

    /// Since when this node's applied version has been behind the newest known (Unix ms).
    pub fn behind_since(&self) -> Option<u64> {
        let newest = self.newest_seq();
        let own = self.own_stable_seq();
        let mut b = self
            .behind_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if own >= newest {
            *b = None;
        } else if b.is_none() {
            *b = Some(now_ms());
        }
        *b
    }

    /// This node's own reported state.
    pub fn local_state(&self) -> LocalState {
        self.local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: OBS-010 (T24.5, fork #2) — how long this node has gone without a heartbeat from its
    /// primary, in seconds, read from the heartbeats it already exchanges (never from the DNS
    /// path). `None` when a primary was heard within the `up` window or this node is the
    /// primary. Before any primary has been heard, the time counts from this process's start; once one
    /// has been heard, it counts from the newest heartbeat from any primary, even after that primary has
    /// left the member list (a removed or replaced primary is not "silent since boot").
    pub fn primary_silent_secs(&self, now_ms: u64) -> Option<u64> {
        if self.is_primary() {
            return None;
        }
        let members = self.members();
        if let Some(seen) = members
            .iter()
            .filter(|m| m.primary)
            .map(|m| m.last_seen_ms)
            .max()
        {
            self.primary_heard_ms.fetch_max(seen, Ordering::AcqRel);
        }
        let heard = self.primary_heard_ms.load(Ordering::Acquire);
        primary_silence_secs(
            now_ms,
            self.started_ms,
            (heard > 0).then_some(heard).into_iter(),
        )
    }

    /// REQ: CLU-001, CLU-005 (ADR-1143) - records the `(epoch, seq)` of the configuration this node
    /// runs: the floor for the CAs of a manifest when the node has no trust mark.
    fn set_applied_floor(&self, v: (u64, u64)) {
        *self
            .applied_floor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = v;
    }

    /// Replication state.
    pub fn sync_status(&self) -> SyncStatus {
        self.sync
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Records replication state (the primary records what it published).
    pub fn set_sync_status(&self, f: impl FnOnce(&mut SyncStatus)) {
        f(&mut self.sync.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Publishes a manifest and the blobs it names (primary): every connected peer gets it at
    /// once, and peers that connect later get it first thing. It's the stable head: a canary
    /// head ends.
    pub fn publish(&self, signed: Signed, blobs: HashMap<String, BlobSource>) {
        *self.withheld.lock().unwrap_or_else(PoisonError::into_inner) =
            identities_of(&signed).into_iter().collect();
        *self.served.lock().unwrap_or_else(PoisonError::into_inner) = blobs;
        self.canary.send_replace(None);
        self.published.send_replace(Some(Arc::new(signed)));
    }

    /// REQ: CLU-013 (ADR-116) — publishes `signed` to `peers` only, as the canary head (if
    /// this node is still the primary of `epoch`); every other peer keeps the stable head. The
    /// blobs are served beside the stable head's. Returns whether it was published.
    pub fn publish_canary_as(
        &self,
        epoch: u64,
        signed: Signed,
        peers: std::collections::BTreeSet<String>,
        blobs: HashMap<String, BlobSource>,
    ) -> bool {
        let _fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        let (role, current) = self.role();
        if !matches!(role, Role::Primary | Role::Emergency) || current != epoch {
            return false;
        }
        self.withheld
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(identities_of(&signed));
        self.served
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(blobs);
        self.canary.send_replace(Some(Canary {
            signed: Arc::new(signed),
            peers: Arc::new(peers),
        }));
        true
    }

    /// REQ: CLU-013, API-917 (ADR-1237 point 7) — while a version bakes: a new stable head and a new canary
    /// head at once, for something that must not wait for the bake. Each peer goes on with the version
    /// it has, and the canaries stay the same. Returns whether it was published: not without a
    /// canary head, and not when this node isn't the primary of `epoch` any more.
    pub fn publish_beside_canary_as(
        &self,
        epoch: u64,
        stable: Signed,
        canary: Signed,
        blobs: HashMap<String, BlobSource>,
    ) -> bool {
        let _fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        let (role, current) = self.role();
        let Some(peers) = self.canary.borrow().as_ref().map(|c| Arc::clone(&c.peers)) else {
            return false;
        };
        if !matches!(role, Role::Primary) || current != epoch {
            return false;
        }
        self.withheld
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(
                identities_of(&stable)
                    .into_iter()
                    .chain(identities_of(&canary)),
            );
        self.served
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(blobs);
        // The canary head first: a canary never sees the stable one in between.
        self.canary.send_replace(Some(Canary {
            signed: Arc::new(canary),
            peers,
        }));
        self.published.send_replace(Some(Arc::new(stable)));
        true
    }

    /// REQ: CLU-013 — the canary head, if a version is baking.
    pub fn canary(&self) -> Option<Canary> {
        self.canary.borrow().clone()
    }

    /// REQ: CLU-013 — the head `peer` is sent: the canary one when it's among the canary's
    /// peers, else the stable one. Every path that sends a manifest goes through here.
    pub fn head_for(&self, peer: Option<&str>) -> Option<Arc<Signed>> {
        if let (Some(p), Some(c)) = (peer, self.canary.borrow().as_ref())
            && c.peers.contains(p)
        {
            return Some(Arc::clone(&c.signed));
        }
        self.published.borrow().clone()
    }

    /// REQ: CLU-005 (ADR-051) — publishes `signed` only if this node is still the primary (or
    /// emergency primary) in `epoch`, checked under the same lock as role changes: a step-down
    /// either happens first (nothing is published) or after (a version of the old epoch, which
    /// the new primary's newer epoch outranks). Returns whether it was published.
    pub fn publish_as(
        &self,
        epoch: u64,
        signed: Signed,
        blobs: HashMap<String, BlobSource>,
    ) -> bool {
        let _fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        let (role, current) = self.role();
        if !matches!(role, Role::Primary | Role::Emergency) || current != epoch {
            return false;
        }
        self.publish(signed, blobs);
        true
    }

    /// REQ: CLU-015, CLU-005 (ADR-903 §2, §4) — this node's epoch, if it is the primary (not an
    /// emergency one) and its lease holds, read under the lock role changes take (so role and
    /// epoch are one consistent pair); the reason otherwise. Nothing else runs under the lock:
    /// the caller stamps a stored secret in this epoch afterwards (disk I/O stays outside the
    /// role-change lock). A step-down in between leaves a row of the old epoch, which the new
    /// primary's newer epoch outranks (§2's orphans), as with [`Cluster::publish_as`].
    pub fn primary_epoch(&self) -> Result<u64, NotPrimary> {
        let _fence = self.fence.lock().unwrap_or_else(PoisonError::into_inner);
        let (role, epoch) = self.role();
        match role {
            Role::Replica => Err(NotPrimary::Replica),
            Role::Emergency => Err(NotPrimary::Emergency),
            Role::Primary if !self.may_publish() => Err(NotPrimary::NoLease),
            Role::Primary => Ok(epoch),
        }
    }

    /// The manifest this node publishes, if any.
    pub fn published(&self) -> Option<Arc<Signed>> {
        self.published.borrow().clone()
    }

    /// Manifests received from peers (latest wins).
    pub fn incoming(&self) -> watch::Receiver<Option<Arc<Signed>>> {
        self.incoming.subscribe()
    }

    /// The primary URL this node's stream is connected to.
    pub fn connected_primary(&self) -> Option<String> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|l| l.url.clone())
    }

    /// REQ: CLU-001 (GitHub issue #43) — whether this node's own stream, the one blobs are
    /// fetched over, is to the primary. A stream the primary opened to this node doesn't count:
    /// the primary dials eligible nodes too, so a replica that fell back to another replica would
    /// otherwise look attached and never move back, and every fetch would go to the replica. If
    /// the stream's server didn't name itself, any open stream to the primary counts (as before).
    pub fn main_link_to_primary(&self) -> bool {
        let node = self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|l| l.node.clone());
        match node {
            None => false,
            Some(Some(id)) => {
                let members = self.members();
                let Some(max_ep) = self.best_primary_epoch(&members) else {
                    return false;
                };
                members
                    .iter()
                    .any(|m| m.primary && m.epoch == max_ep && m.node_id == id)
            }
            Some(None) => self.connected_to_primary(),
        }
    }

    /// Fetches the blobs in `refs` that `store` lacks from the primary; returns how many were
    /// fetched. Each is checked against its hash before it's stored.
    pub async fn fetch(&self, refs: &[BlobRef], store: &BlobStore) -> Result<usize, String> {
        let mut missing: Vec<BlobRef> = refs.iter().filter(|b| !store.has(b)).cloned().collect();
        missing.sort_by(|a, b| a.hash.cmp(&b.hash));
        missing.dedup_by(|a, b| a.hash == b.hash);
        if missing.is_empty() {
            return Ok(0);
        }
        // The current certificate and trusted CAs: they change with renewals and CA rotations.
        let tls = self
            .connect_for_fetch(&client_config(&self.identity.reload())?)
            .await?;
        let (send, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(|e| e.to_string())?;
        let conn = tokio::spawn(conn);
        let n = missing.len();
        let mut set = tokio::task::JoinSet::new();
        let mut queue = missing.into_iter();
        let mut result = Ok(n);
        loop {
            while set.len() < FETCH_PARALLEL {
                let Some(b) = queue.next() else { break };
                let (mut send, store) = (send.clone(), store.clone());
                set.spawn(async move {
                    let r = send
                        .send_request(
                            Request::get(format!(
                                "https://{CLUSTER_NAME}/cluster/v1/blob/{}",
                                b.hash
                            ))
                            .body(Full::new(Bytes::new()))
                            .map_err(|e| e.to_string())?,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    if !r.status().is_success() {
                        return Err(format!("blob {}: {}", b.name, r.status()));
                    }
                    let bytes = Limited::new(r.into_body(), MAX_BLOB)
                        .collect()
                        .await
                        .map_err(|e| format!("blob {}: {e}", b.name))?
                        .to_bytes();
                    tokio::task::spawn_blocking(move || store.put(&b, &bytes))
                        .await
                        .map_err(|e| e.to_string())?
                });
            }
            match set.join_next().await {
                None => break,
                Some(Ok(Ok(()))) => {}
                Some(Ok(Err(e))) => result = Err(e),
                Some(Err(e)) => result = Err(e.to_string()),
            }
        }
        conn.abort();
        result
    }

    /// Whether `node` is a witness in the registry (REQ: CLU-009): a voter that serves no DNS,
    /// holds no configuration and has no drill, flush or pause handlers, so the fan-out readers
    /// leave it out rather than list it as a node that "didn't answer".
    pub fn is_witness(&self, node: &str) -> bool {
        self.identity
            .registry()
            .iter()
            .any(|n| n.witness && n.node_id == node)
    }

    /// REQ: API-902 (T27.14g0, ADR-1113) - sets the URL this node announces for its web UI and API
    /// (empty: none). The next heartbeat carries it to every peer, so a confirmed move of the API
    /// address is seen within seconds; a change is logged nowhere because nothing depends on it.
    pub fn set_api_url(&self, url: &str) {
        let mut held = self.api_url.lock().unwrap_or_else(PoisonError::into_inner);
        held.clear();
        held.push_str(url);
    }

    /// The URL this node announces for its web UI and API (empty: none).
    pub fn api_url(&self) -> String {
        // REQ: API-902 - a build without the feature announces none.
        let knows = crate::gate::knows(
            &self.features.lock().unwrap_or_else(PoisonError::into_inner),
            crate::gate::Feature::MemberApiAddress,
        );
        if !knows {
            return String::new();
        }
        self.api_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// REQ: DSC-908 - replaces the gated features this node announces (a test stands in a build
    /// that predates a feature; the default is every feature this build knows).
    pub fn set_features(&self, features: Vec<String>) {
        *self.features.lock().unwrap_or_else(PoisonError::into_inner) = features;
    }

    /// Peers, by node ID.
    pub fn members(&self) -> Vec<Member> {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// REQ: CLU-001 (ADR-960) — members this node has no stream to, as its peers report them,
    /// those heard from within the `up` window. A member this node is connected to is never here:
    /// its own heartbeats are the better evidence.
    pub fn relayed_members(&self) -> Vec<RelayedMember> {
        let now = now_ms();
        let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let relayed = self.relayed.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<RelayedMember> = relayed
            .values()
            .filter(|r| r.up(now) && !members.get(&r.node_id).is_some_and(|m| m.up(now)))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    /// REQ: CLU-001 (ADR-960) — notes what `from` reports of the members it hears, keeping for
    /// each the newest report. This node's own entry and `from` itself are left out.
    pub(crate) fn note_relayed(&self, from: &str, peers: &[crate::wire::PeerHealth], now_ms: u64) {
        let me = self.identity.meta.node_id.clone();
        let mut relayed = self.relayed.lock().unwrap_or_else(PoisonError::into_inner);
        for p in peers.iter().take(MAX_RELAYED) {
            if p.node_id == me || p.node_id == from {
                continue;
            }
            let heard_ms = now_ms.saturating_sub(p.age_ms);
            if relayed
                .get(&p.node_id)
                .is_some_and(|r| r.heard_ms >= heard_ms)
            {
                continue;
            }
            relayed.insert(
                p.node_id.clone(),
                RelayedMember {
                    node_id: p.node_id.clone(),
                    heard_ms,
                    ready: p.ready,
                    applied_seq: p.applied_seq,
                },
            );
        }
    }

    /// A peer's recent host samples, oldest first (T6.11).
    pub fn host_history(&self, node_id: &str) -> Vec<crate::wire::HostStats> {
        self.host_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(node_id)
            .map(|(_, h)| h.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// REQ: CLU-009 (ADR-1141) — drops a node's host samples: it left, was removed or was
    /// forgotten.
    fn forget_host(&self, node_id: &str) {
        self.host_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(node_id);
    }

    /// Updates what this node reports (qps from telemetry, applied version from replication).
    pub fn set_local(&self, f: impl FnOnce(&mut LocalState)) {
        let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let before = (l.epoch, l.applied_seq);
        f(&mut l);
        if (l.epoch, l.applied_seq) != before {
            self.local_changed.send_modify(|n| *n += 1);
        }
    }

    /// REQ: CLU-015 — sets this node's secrets mark and sends a heartbeat at once, so a changed
    /// head reaches the members without waiting for the next period.
    pub fn set_secrets(&self, mark: SecretsMark) {
        let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if l.secrets != mark {
            l.secrets = mark;
            drop(l);
            self.local_changed.send_modify(|n| *n += 1);
        }
    }

    /// REQ: OPS-903, CLU-902 (T43.4) — sets what this node reports about updates and sends a
    /// heartbeat at once when it changed, so a job's state reaches the primary without waiting.
    pub fn set_update(&self, f: impl FnOnce(&mut UpdateMark)) {
        let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        let before = l.update.clone();
        f(&mut l.update);
        if l.update != before {
            drop(l);
            self.local_changed.send_modify(|n| *n += 1);
        }
    }

    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — sets this node's `cloud_binding` head and sends a
    /// heartbeat at once when it changed, so members detect a missed push without waiting.
    pub fn set_cloud_binding_head(&self, head: Option<CloudBindingHead>) {
        let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
        if l.cloud_binding_head != head {
            l.cloud_binding_head = head;
            drop(l);
            self.local_changed.send_modify(|n| *n += 1);
        }
    }

    /// REQ: CLU-901 (T42.2, ADR-1123 point 5) - sets the version of the device-link rows this node has
    /// applied and, when it changed, sends a heartbeat at once.
    pub fn set_links_head(&self, head: Option<LinksHead>) {
        let changed = {
            let mut l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut l.links_head, head) != head
        };
        if changed {
            self.links
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .applied(head);
            self.local_changed.send_modify(|n| *n += 1);
        }
    }

    /// REQ: CLU-901 (AC 3) - `peer`'s heartbeat in `epoch`: it counts only when `peer` is the primary
    /// this node believes in and no higher epoch was seen, so a deposed primary keeps no member
    /// current.
    fn note_links_heard(&self, peer: &str, epoch: u64) {
        if self.is_primary() || epoch < self.elected_epoch() {
            return;
        }
        let head = {
            let members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(m) = members.get(peer).filter(|m| m.primary) else {
                return;
            };
            if !self.is_believed_primary_locked(peer, &members) {
                return;
            }
            m.links_head
        };
        let own = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .links_head;
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .heard(crate::clock::now_ms(), head, own);
    }

    /// REQ: CLU-901 (ADR-1123 point 5, ADR-1220) - what this node may say about a link token now. The
    /// primary is current while it may write; one whose lease lapsed is a member that is cut off.
    pub fn links_currency(&self) -> Currency {
        let now = crate::clock::now_ms();
        let mut c = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_primary() && self.may_publish() {
            c.leads(now);
            return Currency::Current;
        }
        c.at(now)
    }

    /// Appends a peer's host sample to its history, once per sample (heartbeats repeat it).
    fn record_host(&self, node_id: &str, h: &crate::wire::HostStats) {
        let mut all = self
            .host_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if all
            .get(node_id)
            .is_some_and(|(_, q)| q.back().is_some_and(|last| last.ts_ms == h.ts_ms))
        {
            return;
        }
        // REQ: CLU-009 (ADR-1141) — room for a node not kept yet: the one heard from longest ago
        // gives up its samples.
        if all.len() >= HOST_HISTORY_NODES
            && !all.contains_key(node_id)
            && let Some(stalest) = all
                .iter()
                .min_by_key(|(_, (heard, _))| *heard)
                .map(|(k, _)| k.clone())
        {
            all.remove(&stalest);
        }
        let (heard, q) = all.entry(node_id.to_owned()).or_default();
        *heard = now_ms();
        if q.len() == HOST_HISTORY {
            q.pop_front();
        }
        q.push_back(h.clone());
    }

    fn hello(&self) -> Frame {
        let m = &self.identity.meta;
        let l = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // Read before the literal below: its features guard lives to the end of the statement.
        let api_url = self.api_url();
        Frame {
            body: Some(Body::Hello(Hello {
                source_commit: l.source_commit.clone(),
                protocol: PROTOCOL,
                cluster_id: m.cluster_id.clone(),
                node_id: m.node_id.clone(),
                version: self.version.clone(),
                site: m.site.clone(),
                eligible: m.eligible,
                advertise: m.advertise.clone(),
                epoch: l.epoch.max(self.role().1),
                applied_seq: l.applied_seq,
                primary: self.is_primary(),
                config_source: self.config_source(),
                instance: self.instance.clone(),
                features: self
                    .features
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                api_url,
            })),
        }
    }

    #[allow(clippy::too_many_lines)] // one struct literal carrying every heartbeat tag
    fn heartbeat(&self, echo: &EchoSlot) -> Frame {
        let l = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (echo_ms, echo_delay_ms) = {
            let e = echo.lock().unwrap_or_else(PoisonError::into_inner);
            e.received.map_or((0, 0), |(ts, at)| {
                (
                    ts,
                    u32::try_from(at.elapsed().as_millis()).unwrap_or(u32::MAX),
                )
            })
        };
        // T5.4c — what this node trusts, and who issued its certificate.
        let id = self.identity.reload();
        let trust_fp = crate::pki::trust_fp(&id.ca_pem);
        let issuer_fp = crate::pki::issuer_fp(&id.cert_pem, &id.ca_pem).unwrap_or_default();
        let ts_ms = now_ms();
        remember_sent(
            &mut echo.lock().unwrap_or_else(PoisonError::into_inner).sent,
            ts_ms,
            tokio::time::Instant::now(),
        );
        Frame {
            body: Some(Body::Heartbeat(Heartbeat {
                source_commit: l.source_commit.clone(),
                trust_fp,
                issuer_fp,
                ts_ms,
                epoch: l.epoch.max(self.role().1),
                primary: Some(self.is_primary()),
                applied_seq: l.applied_seq,
                qps: l.qps,
                queries_last_minute: Some(l.queries_last_minute),
                echo_ms,
                echo_delay_ms,
                ready: l.ready,
                servfail_permille: l.servfail_permille,
                p90_us: l.p90_us,
                uptime_s: l.uptime_s,
                host: l.host.clone().map(Box::new),
                kube_node: l.kube_node.clone(),
                pod: l.pod.clone(),
                started_ms: l.started_ms,
                cache_entries: l.cache_entries,
                cache_hit_permille: l.cache_hit_permille,
                maintenance_until_ms: l.maintenance.as_ref().map_or(0, |w| w.until_ms),
                maintenance_since_ms: l.maintenance.as_ref().map_or(0, |w| w.since_ms),
                maintenance_reason: l
                    .maintenance
                    .as_ref()
                    .map(|w| w.reason.clone())
                    .unwrap_or_default(),
                maintenance_by: l
                    .maintenance
                    .as_ref()
                    .map(|w| w.by.clone())
                    .unwrap_or_default(),
                rollouts: true,
                sync_error: self
                    .sync
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .error
                    .clone()
                    .unwrap_or_default(),
                probe_failing: l.probe_failing,
                canary_of: l.canary_of,
                drills: true,
                drill_id: l.drill.as_ref().map(|d| d.id.clone()).unwrap_or_default(),
                drill_since_ms: l.drill.as_ref().map_or(0, |d| d.since_ms),
                drill_until_ms: l.drill.as_ref().map_or(0, |d| d.until_ms),
                primary_silent_s: self.primary_silent_secs(now_ms()),
                peers: peer_health(&self.members(), now_ms()),
                secrets_head: head_to_wire(l.secrets.head.as_ref()),
                secrets_applied: head_to_wire(l.secrets.applied.as_ref()),
                secrets_unreadable: l.secrets.unreadable,
                secrets_held: l.secrets.held,
                credential_issues: l.secrets.credential_issues.clone(),
                secret_refs: l.secrets.secret_refs.clone(),
                api_url: Some(self.api_url()),
                update_helper: l.update.helper.clone(),
                update_job: l.update.job.clone(),
                update_order: l.update.order.clone(),
                update_rollout: l.update.rollout.clone(),
                update_latest: l.update.latest.clone(),
                emergency: Some(matches!(self.role().0, Role::Emergency)),
                maintenance_update: l
                    .maintenance
                    .as_ref()
                    .map(|w| w.update.clone())
                    .filter(|u| !u.is_empty()),
                // REQ: CLU-005 (ADR-1130, 3c) - the primary names its fallback; the data epoch is
                // what the primary ranks replicas by.
                fallback: self.own_fallback(),
                applied_epoch: Some(l.epoch),
                // REQ: CLD-902 (T36.5, ADR-1120 point 5) — this node's `cloud_binding` head.
                cloud_binding_head: l.cloud_binding_head.map(|h| {
                    crate::wire::CloudBindingHeadMsg {
                        epoch: h.epoch,
                        seq: h.seq,
                    }
                }),
                // REQ: CLU-901 (T42.2) - this node's device-link rows.
                links_head: l.links_head.map(|h| crate::wire::LinksHeadMsg {
                    epoch: h.epoch,
                    seq: h.seq,
                    digest: h.digest.to_vec(),
                }),
            })),
        }
    }

    #[allow(clippy::too_many_lines)] // one match over the frame types
    /// Applies a frame from `peer` (whose ID the TLS certificate proved, when known).
    fn on_frame(
        self: &Arc<Self>,
        peer: &mut Option<String>,
        f: Frame,
        via: &'static str,
        echo: &EchoSlot,
    ) -> Result<(), String> {
        // REQ: CLU-001 (ADR-155, GitHub issue #5) — a removed node's certificate is still valid
        // until it expires: its streams end here, at the first frame after the removal.
        if peer.as_deref().is_some_and(|p| self.is_removed(p)) {
            return Err("this node was removed from the cluster".into());
        }
        let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        // REQ: CLU-001, CLU-005 (ADR-1143) - a manifest held for want of knowing its sender as the
        // primary is looked at again on the sender's next frame (its heartbeat carries the
        // `primary` flag).
        if let Some(id) = peer.as_deref() {
            let mut held = self
                .dropped_manifest
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if held.as_ref().is_some_and(|(from, _)| from == id)
                && self.is_believed_primary_locked(id, &members)
                && let Some((_, signed)) = held.take()
            {
                self.incoming.send_replace(Some(signed));
            }
        }
        match f.body {
            Some(Body::Hello(h)) => {
                // REQ: CLU-010 — N and N-1 interoperate.
                if !crate::wire::protocol_compatible(h.protocol) {
                    return Err(format!(
                        "peer speaks protocol {}, we speak {PROTOCOL}: more than one version apart (upgrade it)",
                        h.protocol
                    ));
                }
                if h.cluster_id != self.identity.meta.cluster_id {
                    return Err("peer is in another cluster".into());
                }
                if self.is_removed(&h.node_id) {
                    return Err("this node was removed from the cluster".into());
                }
                if let Some(p) = peer.as_ref()
                    && *p != h.node_id
                {
                    return Err("peer's Hello doesn't match its certificate".into());
                }
                *peer = Some(h.node_id.clone());
                let detail = format!("{} at site {}, version {}", via, h.site, h.version);
                let prev = members.get(&h.node_id).cloned();
                members.insert(
                    h.node_id.clone(),
                    Member {
                        node_id: h.node_id.clone(),
                        site: h.site,
                        version: h.version,
                        features: h.features,
                        api_url: sane_api_url(h.api_url),
                        advertise: h.advertise,
                        eligible: h.eligible,
                        primary: h.primary,
                        last_seen_ms: now_ms(),
                        epoch: h.epoch,
                        applied_seq: h.applied_seq,
                        qps: prev.as_ref().map_or(0, |p| p.qps),
                        queries_last_minute: prev.as_ref().map_or(0, |p| p.queries_last_minute),
                        via,
                        connected: true,
                        connected_ms: now_ms(),
                        rtt_ms: prev.as_ref().and_then(|p| p.rtt_ms),
                        ready: prev.as_ref().is_some_and(|p| p.ready),
                        servfail_permille: prev.as_ref().map_or(0, |p| p.servfail_permille),
                        p90_us: prev.as_ref().map_or(0, |p| p.p90_us),
                        uptime_s: prev.as_ref().map_or(0, |p| p.uptime_s),
                        behind_since_ms: prev.as_ref().and_then(|p| p.behind_since_ms),
                        primary_silent_s: None,
                        config_source: h.config_source,
                        fallback: prev.as_ref().and_then(|p| p.fallback.clone()),
                        applied_epoch: prev.as_ref().and_then(|p| p.applied_epoch),
                        protocol: h.protocol,
                        source_commit: h.source_commit,
                        trust_fp: prev
                            .as_ref()
                            .map(|p| p.trust_fp.clone())
                            .unwrap_or_default(),
                        issuer_fp: prev
                            .as_ref()
                            .map(|p| p.issuer_fp.clone())
                            .unwrap_or_default(),
                        host: prev.as_ref().and_then(|p| p.host.clone()),
                        clock_offset_ms: prev.as_ref().and_then(|p| p.clock_offset_ms),
                        kube_node: prev
                            .as_ref()
                            .map(|p| p.kube_node.clone())
                            .unwrap_or_default(),
                        pod: prev.as_ref().map(|p| p.pod.clone()).unwrap_or_default(),
                        started_ms: prev.as_ref().map_or(0, |p| p.started_ms),
                        restarts: prev.as_ref().map_or(0, |p| p.restarts),
                        cache_entries: prev.as_ref().and_then(|p| p.cache_entries),
                        cache_hit_permille: prev.as_ref().and_then(|p| p.cache_hit_permille),
                        maintenance: prev.as_ref().and_then(|p| p.maintenance.clone()),
                        rollouts: prev.as_ref().is_some_and(|p| p.rollouts),
                        sync_error: prev
                            .as_ref()
                            .map(|p| p.sync_error.clone())
                            .unwrap_or_default(),
                        probe_failing: prev.as_ref().is_some_and(|p| p.probe_failing),
                        canary_of: prev.as_ref().map_or(0, |p| p.canary_of),
                        drills: prev.as_ref().is_some_and(|p| p.drills),
                        drill: prev.as_ref().and_then(|p| p.drill.clone()),
                        secrets: prev.as_ref().map(|p| p.secrets.clone()).unwrap_or_default(),
                        update: prev.as_ref().map(|p| p.update.clone()).unwrap_or_default(),
                        // Kept across a new stream until a heartbeat says otherwise.
                        emergency: prev.as_ref().is_some_and(|p| p.emergency),
                        cloud_binding_head: prev.as_ref().and_then(|p| p.cloud_binding_head),
                        links_head: prev.as_ref().and_then(|p| p.links_head),
                    },
                );
                drop(members);
                // REQ: CLU-005 (T24.38, ADR-1018) — a drop it comes back from as another process
                // was a restart, not a link that comes and goes.
                self.link_drops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .hello(&h.node_id, &h.instance);
                self.event("connected", &h.node_id, detail);
                self.observe_epoch(h.epoch, &h.node_id);
                // ADR-051 — the primary keeps the registry current: nodes that joined before it
                // existed, or whose URLs changed, are recorded from their (authenticated) Hello.
                if self.is_primary() {
                    self.record_member(&h.node_id);
                }
                self.deliver_dhcp(InboundDhcp::PeerConnected { peer: h.node_id });
                return Ok(());
            }
            Some(Body::Heartbeat(mut hb)) => {
                let id = peer.as_ref().ok_or("heartbeat before Hello")?;
                echo.lock().unwrap_or_else(PoisonError::into_inner).received =
                    Some((hb.ts_ms, tokio::time::Instant::now()));
                let now = now_ms();
                let own = {
                    let l = self.local.lock().unwrap_or_else(PoisonError::into_inner);
                    stable_seq(l.applied_seq, l.canary_of)
                };
                let newest = members
                    .values()
                    .map(Member::stable_seq)
                    .fold(own, u64::max)
                    .max(stable_seq(hb.applied_seq, hb.canary_of));
                let mut restarted = false;
                let mut maintenance_changed = None;
                if let Some(m) = members.get_mut(id) {
                    // REQ: CLU-005 (T24.38) — a heartbeat proves a live stream.
                    m.connected = true;
                    // REQ: OPS-010 — its maintenance window (an older node sends none).
                    let window = (hb.maintenance_until_ms > 0).then(|| MaintenanceWindow {
                        until_ms: hb.maintenance_until_ms,
                        since_ms: hb.maintenance_since_ms,
                        reason: std::mem::take(&mut hb.maintenance_reason),
                        by: std::mem::take(&mut hb.maintenance_by),
                        update: hb.maintenance_update.take().unwrap_or_default(),
                    });
                    if window.as_ref().map(|w| w.until_ms)
                        != m.maintenance.as_ref().map(|w| w.until_ms)
                        && (window.is_some() || m.in_maintenance(now).is_some())
                    {
                        maintenance_changed = Some(window.as_ref().map_or_else(
                            || "back in service".to_owned(),
                            |w| {
                                format!(
                                    "for {} min ({}), by {}",
                                    w.until_ms.saturating_sub(w.since_ms).div_ceil(60_000),
                                    w.reason,
                                    w.by
                                )
                            },
                        ));
                    }
                    m.maintenance = window;
                    // REQ: CLU-014 — whether it drills, and the drill it runs (older: none).
                    m.drills = hb.drills;
                    m.drill = (!hb.drill_id.is_empty()).then(|| DrillMark {
                        id: std::mem::take(&mut hb.drill_id),
                        since_ms: hb.drill_since_ms,
                        until_ms: hb.drill_until_ms,
                    });
                    // REQ: CLU-015 — its secrets (an older node sends none: an empty mark).
                    m.secrets = SecretsMark {
                        head: head_of_wire(hb.secrets_head.take()),
                        applied: head_of_wire(hb.secrets_applied.take()),
                        unreadable: hb.secrets_unreadable,
                        held: hb.secrets_held,
                        credential_issues: std::mem::take(&mut hb.credential_issues),
                        secret_refs: std::mem::take(&mut hb.secret_refs),
                    };
                    m.rollouts = hb.rollouts;
                    m.sync_error = std::mem::take(&mut hb.sync_error);
                    m.probe_failing = hb.probe_failing;
                    m.canary_of = hb.canary_of;
                    // REQ: OBS-010 (T24.5) — the peer's own view of its primary (absent: it reaches it).
                    m.primary_silent_s = hb.primary_silent_s;
                    // REQ: API-902 (T27.14g0) - its API URL as it is now (absent from an older node).
                    if let Some(url) = hb.api_url.take() {
                        m.api_url = sane_api_url(url);
                    }
                    // REQ: OPS-903, CLU-902 (T43.4) - its update helper, job, last order and rollout
                    // record (an older node sends none: an empty mark).
                    m.update = UpdateMark {
                        helper: hb.update_helper.take(),
                        job: hb.update_job.take(),
                        order: hb.update_order.take(),
                        rollout: bounded_rollout(hb.update_rollout.take()),
                        latest: hb.update_latest.take().map(bounded_latest),
                    };
                    m.last_seen_ms = now;
                    if !hb.trust_fp.is_empty() {
                        m.trust_fp.clone_from(&hb.trust_fp);
                        m.issuer_fp.clone_from(&hb.issuer_fp);
                    }
                    m.epoch = hb.epoch;
                    // REQ: CLU-005 — a promotion after the stream opened: the Hello's flag is stale.
                    if let Some(primary) = hb.primary {
                        m.primary = primary;
                    }
                    // REQ: CLU-902 (T43.4, ADR-1125 point 19d) — an emergency primary now (absent
                    // from an older node: the flag held stays).
                    if let Some(emergency) = hb.emergency {
                        m.emergency = emergency;
                    }
                    m.applied_seq = hb.applied_seq;
                    m.applied_epoch = hb.applied_epoch;
                    m.fallback = hb.fallback.take();
                    m.cloud_binding_head = hb.cloud_binding_head.map(|h| CloudBindingHead {
                        epoch: h.epoch,
                        seq: h.seq,
                    });
                    m.links_head = links_of_wire(hb.links_head.take());
                    m.qps = hb.qps;
                    m.queries_last_minute = hb
                        .queries_last_minute
                        .unwrap_or_else(|| hb.qps.saturating_mul(60));
                    m.ready = hb.ready;
                    m.servfail_permille = hb.servfail_permille;
                    m.p90_us = hb.p90_us;
                    m.uptime_s = hb.uptime_s;
                    m.source_commit = hb.source_commit;
                    // T6.14 — a new start time on a node we already knew: it restarted.
                    if m.started_ms != 0 && hb.started_ms != 0 && hb.started_ms != m.started_ms {
                        m.restarts = m.restarts.saturating_add(1);
                        restarted = true;
                    }
                    if hb.started_ms != 0 {
                        m.started_ms = hb.started_ms;
                    }
                    m.kube_node = hb.kube_node;
                    m.pod = hb.pod;
                    m.cache_entries = hb.cache_entries;
                    m.cache_hit_permille = hb.cache_hit_permille;
                    // REQ: CLU-008 — the round trip: from when we sent the echoed heartbeat to
                    // now, less how long the peer held it. Both ends are on the monotonic clock.
                    let sent_at = if hb.echo_ms > 0 {
                        let e = echo.lock().unwrap_or_else(PoisonError::into_inner);
                        echoed_sent_at(&e.sent, hb.echo_ms)
                    } else {
                        None
                    };
                    if let Some(sent_at) = sent_at {
                        let rtt = echo_round_trip_ms(
                            sent_at,
                            tokio::time::Instant::now(),
                            hb.echo_delay_ms,
                        );
                        m.rtt_ms = Some(u32::try_from(rtt).unwrap_or(u32::MAX));
                        // T6.11 — its clock was at ts_ms about half a round trip ago.
                        let theirs = i128::from(hb.ts_ms) + i128::from(rtt / 2);
                        m.clock_offset_ms = i64::try_from(theirs - i128::from(now)).ok();
                    }
                    if let Some(h) = hb.host {
                        self.record_host(id, &h);
                        m.host = Some(*h);
                    }
                    if m.stable_seq() >= newest {
                        m.behind_since_ms = None;
                    } else if m.behind_since_ms.is_none() {
                        m.behind_since_ms = Some(now);
                    }
                }
                let id = id.clone();
                drop(members);
                if restarted {
                    self.event("restarted", &id, "its process started again");
                }
                if let Some(detail) = maintenance_changed {
                    let kind = if detail == "back in service" {
                        "maintenance_ended"
                    } else {
                        "maintenance"
                    };
                    self.event(kind, &id, detail);
                }
                self.note_relayed(&id, &hb.peers, now);
                self.observe_epoch(hb.epoch, &id);
                self.note_links_heard(&id, hb.epoch);
                return Ok(());
            }
            Some(Body::RpcRequest(r)) => {
                let id = peer.as_ref().ok_or("request before Hello")?.clone();
                drop(members);
                let lanes = Arc::clone(&echo.lock().unwrap_or_else(PoisonError::into_inner).rpc);
                self.on_rpc(&id, r, &lanes);
                return Ok(());
            }
            Some(Body::RpcResponse(mut r)) => {
                drop(members);
                // REQ: CLU-002 (T10.7) — an answer counts only on the stream of the peer that
                // was asked: another member can't answer (or fail) a call made to someone else,
                // such as a vote request or a federated read.
                let done = {
                    let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                    let ours = pending
                        .get(&r.id)
                        .is_some_and(|(to, _)| peer.as_deref() == Some(to.as_str()));
                    if ours { pending.remove(&r.id) } else { None }
                };
                if let Some((_, done)) = done {
                    // The whole answer goes along: one nobody waits for any more is wiped by its drop.
                    let _ = done.send(if r.error.is_empty() {
                        Ok(r)
                    } else {
                        Err(std::mem::take(&mut r.error))
                    });
                }
                return Ok(());
            }
            Some(Body::KeyShare(k)) => {
                let id = peer.as_ref().ok_or("key before Hello")?;
                let from_primary = self.is_believed_primary_locked(id, &members);
                drop(members);
                if !from_primary {
                    // Refused, but the stream stays up: an old primary that comes back sends
                    // its key before it learns the newer epoch. Ending the read side here left
                    // its writer on a stream nobody read, and its RPC answers were lost
                    // (found by the T13.4 failover e2e).
                    warn!(from = %id, "cluster: ignoring a cluster key from a node that isn't the primary");
                    return Ok(());
                }
                if !k.next_ca_key_pem.is_empty()
                    && let Err(e) = self.identity.store_ca_key(&k.next_ca_key_pem)
                {
                    warn!("cluster: the next CA key was refused: {e}");
                }
                match self.identity.store_ca_key(&k.ca_key_pem) {
                    Ok(true) => {
                        info!(from = %id, "received the cluster signing key (this node can now be promoted)");
                        self.event(
                            "key_received",
                            &self.identity.meta.node_id,
                            format!("from {id}"),
                        );
                    }
                    Ok(false) => {}
                    Err(e) => return Err(format!("cluster key refused: {e}")),
                }
                return Ok(());
            }
            Some(Body::Manifest(m)) => {
                let id = peer.as_ref().ok_or("manifest before Hello")?;
                // REQ: CLU-001, CLU-005 (ADR-1143, ADR-1158) - a manifest is taken only from an
                // eligible primary-capable node this one believes is the primary (as a key share
                // is): a replay from any non-voter, resolver pod, or former primary goes no
                // further, and ineligible senders never overwrite `dropped_manifest`.
                if !self.may_be_primary(id) {
                    let from = id.clone();
                    drop(members);
                    warn!(%from, "cluster: ignoring a manifest from a member that cannot be primary");
                    return Ok(());
                }
                let from_primary = self.is_believed_primary_locked(id, &members);
                if !from_primary {
                    let from = id.clone();
                    drop(members);
                    debug!(%from, "cluster: holding a manifest from a node that isn't the primary (yet)");
                    *self
                        .dropped_manifest
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some((
                        from,
                        Arc::new(Signed {
                            json: m.json,
                            sig: m.sig,
                        }),
                    ));
                    return Ok(());
                }
                drop(members);
                self.incoming.send_replace(Some(Arc::new(Signed {
                    json: m.json,
                    sig: m.sig,
                })));
            }
            Some(Body::Dhcp(d)) => {
                let id = peer.as_ref().ok_or("dhcp frame before Hello")?.clone();
                drop(members);
                // REQ: CLU-903 (T51.6; ADR-1132) — fence before delivering so a stale primary
                // steps down before the DHCP thread can process or acknowledge the frame.
                let _ = self.observe_peer_epoch(&id, d.epoch);
                self.deliver_dhcp(InboundDhcp::Frame { peer: id, frame: d });
                return Ok(());
            }
            // `Leaving` is taken by the stream reader before a frame gets here.
            None | Some(Body::Leaving(_)) => {}
        }
        Ok(())
    }
}

/// Reads frames from `body` into `cluster` until it ends.
async fn read_frames(
    cluster: &Arc<Cluster>,
    body: Incoming,
    mut peer: Option<String>,
    via: &'static str,
    echo: &EchoSlot,
    switch: Option<Arc<Switch>>,
) -> Result<(), String> {
    // REQ: CLU-001, CLU-005 (T24.38, ADR-1018) — the guard ends this stream's part in the peer's
    // connected state wherever the stream stops, even when the caller drops this future (a
    // replica moving back to the primary leaves its stream to another replica that way).
    let mut count = StreamCount::new(cluster);
    count.switch = switch;
    let result = read_loop(cluster, body, &mut peer, via, echo, &mut count).await;
    count.why = result
        .as_ref()
        .err()
        .map_or("stream closed".to_owned(), Clone::clone);
    result
}

/// One open stream's share of its peer's `connected` state. A peer can have several streams
/// at once (the main link, the voter mesh's, the one the peer dialed): it stays connected until
/// the last one ends, and an event says so then.
struct StreamCount {
    cluster: Arc<Cluster>,
    counted: Option<String>,
    why: String,
    /// REQ: CLU-005 (T24.38, ADR-1018) — this node ends the stream on purpose (a switch).
    switch: Option<Arc<Switch>>,
    /// The peer said `Leaving`: it ends the stream on purpose.
    peer_left: bool,
}

impl StreamCount {
    fn new(cluster: &Arc<Cluster>) -> Self {
        // Counted from the first frame the cluster accepts (a Hello), not from the
        // certificate: a peer refused at Hello is not a link that dropped.
        Self {
            cluster: Arc::clone(cluster),
            counted: None,
            why: "stream closed".to_owned(),
            switch: None,
            peer_left: false,
        }
    }

    /// Counts this stream for `peer`, once.
    fn count(&mut self, peer: &str) {
        if self.counted.is_some() {
            return;
        }
        *self
            .cluster
            .live_streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(peer.to_owned())
            .or_default() += 1;
        self.counted = Some(peer.to_owned());
    }
}

impl Drop for StreamCount {
    fn drop(&mut self) {
        let cluster = &self.cluster;
        // Streams that ended can't carry RPCs any more.
        Cluster::purge_closed(
            &mut cluster
                .outbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let Some(id) = self.counted.take() else {
            return;
        };
        // The members lock is taken first and the count is changed under it, so a new stream's
        // Hello (which sets `connected` under the same lock) can't be overwritten by this one's
        // end (heartbeats also set it, as a second guard).
        let mut members = cluster
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let last = {
            let mut live = cluster
                .live_streams
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let n = live.entry(id.clone()).or_default();
            *n = n.saturating_sub(1);
            let last = *n == 0;
            if last {
                live.remove(&id);
            }
            last
        };
        // REQ: CLU-005 (T24.38, ADR-1018) — a link either side ended on purpose (a main link
        // moved to another node, or back to the primary) is not a link that drops.
        let deliberate = self.peer_left || self.switch.as_ref().is_some_and(|s| s.is_fired());
        if !last {
            // A loss of one stream is remembered: it counts when the peer's last stream ends,
            // whatever the reason of that end.
            if !deliberate {
                cluster
                    .link_drops
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .lost
                    .insert(id);
            }
            return;
        }
        if !deliberate
            || cluster
                .link_drops
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lost
                .contains(&id)
        {
            cluster.note_link_drop(&id);
        }
        // Marked disconnected after the drop is recorded, so whoever sees the peer gone sees
        // the record too.
        if let Some(m) = members.get_mut(&id) {
            m.connected = false;
        }
        drop(members);
        cluster.event("disconnected", &id, std::mem::take(&mut self.why));
        // REQ: CLU-004, CLU-005 (#39) — wake `mesh` immediately instead of waiting up to 3 s.
        cluster.mesh_wake.notify_one();
    }
}

async fn read_loop(
    cluster: &Arc<Cluster>,
    mut body: Incoming,
    peer: &mut Option<String>,
    via: &'static str,
    echo: &EchoSlot,
    count: &mut StreamCount,
) -> Result<(), String> {
    let mut buf = Vec::new();
    loop {
        // REQ: CLU-004, CLU-005 (#39) — unwind silently dead streams after STREAM_IDLE_TIMEOUT.
        let next = tokio::time::timeout(STREAM_IDLE_TIMEOUT, body.frame())
            .await
            .map_err(|_| {
                format!(
                    "cluster stream idle for {} s (no heartbeat)",
                    STREAM_IDLE_TIMEOUT.as_secs()
                )
            })?;
        let Some(frame) = next else {
            break;
        };
        let frame = frame.map_err(|e| e.to_string())?;
        if let Ok(data) = frame.into_data() {
            buf.extend_from_slice(&data);
            if handle_frames(cluster, &mut buf, peer, via, echo, count)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Applies the frames complete in `buf`. True when the stream is over: its peer (which said
/// Hello, so it is counted) sent `Leaving`, ending the stream on purpose; nothing after that
/// frame is read, so the flag can't outlive the stream's use. Before a Hello it is ignored.
/// REQ: CLU-005 (T24.38, ADR-1018).
fn handle_frames(
    cluster: &Arc<Cluster>,
    buf: &mut Vec<u8>,
    peer: &mut Option<String>,
    via: &'static str,
    echo: &EchoSlot,
    count: &mut StreamCount,
) -> Result<bool, String> {
    for f in wire::decode_all(buf)? {
        if matches!(f.body, Some(Body::Leaving(_))) {
            if count.counted.is_some() {
                count.peer_left = true;
                return Ok(true);
            }
            continue;
        }
        cluster.on_frame(peer, f, via, echo)?;
        if let Some(p) = peer.as_deref() {
            count.count(p);
        }
    }
    Ok(false)
}

/// A stream's entry in the outboxes, removed when the stream ends (or its task is dropped).
struct Listed {
    cluster: Arc<Cluster>,
    peer: String,
    tx: tokio::sync::mpsc::Sender<Frame>,
    control_tx: tokio::sync::mpsc::Sender<Frame>,
    dhcp_tx: tokio::sync::mpsc::Sender<DhcpFrame>,
}

impl Drop for Listed {
    fn drop(&mut self) {
        let mut emptied = false;
        let mut outbox = self
            .cluster
            .outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = outbox.get_mut(&self.peer) {
            v.retain(|t| !t.same_channel(&self.tx));
            if v.is_empty() {
                outbox.remove(&self.peer);
                emptied = true;
            }
        }
        drop(outbox);
        let mut control_outbox = self
            .cluster
            .control_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = control_outbox.get_mut(&self.peer) {
            v.retain(|t| !t.same_channel(&self.control_tx));
            if v.is_empty() {
                control_outbox.remove(&self.peer);
            }
        }
        drop(control_outbox);
        let mut dhcp_outbox = self
            .cluster
            .dhcp_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = dhcp_outbox.get_mut(&self.peer) {
            v.retain(|t| !t.same_channel(&self.dhcp_tx));
            if v.is_empty() {
                dhcp_outbox.remove(&self.peer);
            }
        }
        drop(dhcp_outbox);
        if emptied {
            // REQ: CLU-004, CLU-005 (#39) — wake `mesh` immediately so the peer is redialed without delay.
            self.cluster.mesh_wake.notify_one();
        }
    }
}

/// Creates the per-stream RPC and DHCP outbound channels and registers them for `peer` until the
/// returned [`Listed`] guard drops.
fn register_stream_lanes(
    cluster: &Arc<Cluster>,
    peer: Option<&str>,
) -> (
    Option<Listed>,
    tokio::sync::mpsc::Receiver<Frame>,
    tokio::sync::mpsc::Receiver<Frame>,
    tokio::sync::mpsc::Receiver<DhcpFrame>,
) {
    // RPC frames for this peer go out on this stream (CLU-002).
    let (out_tx, outbox) = tokio::sync::mpsc::channel::<Frame>(64);
    // REQ: CLU-002, CLU-005 (ADR-1141; upstream 4c0073f70) — a second channel for the election's
    // frames, which the writer looks at before the first: a vote is not queued behind the
    // answers of a read. It holds few frames (the stream's 16 upkeep requests at once and this
    // node's own asks).
    let (control_tx, control_rx) = tokio::sync::mpsc::channel::<Frame>(RPC_CONTROL_OUTBOX);
    // REQ: CLU-903 (T51.6; ADR-1132) — DHCP replication frames use their own bounded lane so
    // bursts never fill the RPC outbox or delay `elect.ask`.
    let (dhcp_tx, dhcp_rx) = tokio::sync::mpsc::channel::<DhcpFrame>(DHCP_LANE_CAP);
    // REQ: CLU-001, CLU-005 (T24.38, ADR-1018) — listed next to the peer's other streams, and
    // taken off again when this one ends: it never replaces another stream's entry.
    let listed = peer.map(|p| {
        cluster
            .outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(p.to_owned())
            .or_default()
            .push(out_tx.clone());
        cluster
            .control_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(p.to_owned())
            .or_default()
            .push(control_tx.clone());
        cluster
            .dhcp_outbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(p.to_owned())
            .or_default()
            .push(dhcp_tx.clone());
        Listed {
            cluster: Arc::clone(cluster),
            peer: p.to_owned(),
            tx: out_tx,
            control_tx,
            dhcp_tx,
        }
    });
    (listed, outbox, control_rx, dhcp_rx)
}

/// Sends our Hello, then heartbeats, until the receiver goes away.
async fn write_frames(
    cluster: Arc<Cluster>,
    mut tx: http_body_util::channel::Sender<Bytes>,
    echo: EchoSlot,
    peer: Option<String>,
    bye: Arc<Notify>,
) {
    if tx
        .send_data(Bytes::from(wire::encode(&cluster.hello())))
        .await
        .is_err()
    {
        return;
    }
    let mut manifests = cluster.published.subscribe();
    // REQ: CLU-013 — the canary head reaches only its peers (`head_for`).
    let mut canaries = cluster.canary.subscribe();
    let mut changed = cluster.local_changed.subscribe();
    let (_listed, mut outbox, mut control, mut dhcp_rx) =
        register_stream_lanes(&cluster, peer.as_deref());
    let mut tick = tokio::time::interval(HEARTBEAT);
    tick.tick().await;
    // A heartbeat right away, so the peer can echo it and both sides know the round-trip
    // time within one exchange.
    if tx
        .send_data(Bytes::from(wire::encode(&cluster.heartbeat(&echo))))
        .await
        .is_err()
    {
        return;
    }
    // ADR-051 — the primary shares the signing key with eligible peers (by certified ID),
    // as soon as the registry lists them (checked again on every heartbeat), and again whenever
    // the share changes (a CA rotation adds the next key, T5.4c).
    let mut key_shared: Option<Vec<u8>> = None;
    let mut key_sent_at: Option<std::time::Instant> = None;
    // The current manifest first (a peer that just connected), then whatever happens next:
    // the head for this peer, sent again only when it changes.
    manifests.borrow_and_update();
    canaries.borrow_and_update();
    let mut pending = cluster.head_for(peer.as_deref());
    let mut sent: Option<Arc<Signed>> = None;
    loop {
        if let Some(frame) = peer.as_deref().and_then(|p| cluster.key_share_for(p)) {
            let bytes = wire::encode(&frame);
            let now = std::time::Instant::now();
            if key_share_send(key_shared.as_deref(), key_sent_at, &bytes, now) {
                if tx.send_data(Bytes::from(bytes.clone())).await.is_err() {
                    return;
                }
                key_shared = Some(bytes);
                key_sent_at = Some(now);
            }
        }
        let frame = if let Some(m) = pending.take() {
            if sent.as_ref().is_some_and(|s| Arc::ptr_eq(s, &m)) {
                continue;
            }
            let f = manifest_frame(&m);
            sent = Some(m);
            f
        } else {
            tokio::select! {
                biased;
                // REQ: CLU-005 (T24.38, ADR-1018) — the stream ends on purpose: say so, last.
                () = bye.notified() => {
                    let _ = tx.send_data(Bytes::from(wire::encode(&leaving_frame()))).await;
                    return;
                }
                _ = tick.tick() => cluster.heartbeat(&echo),
                r = changed.changed() => {
                    if r.is_err() { return; }
                    cluster.heartbeat(&echo)
                }
                r = manifests.changed() => {
                    if r.is_err() { return; }
                    manifests.borrow_and_update();
                    pending = cluster.head_for(peer.as_deref());
                    continue;
                }
                r = canaries.changed() => {
                    if r.is_err() { return; }
                    canaries.borrow_and_update();
                    pending = cluster.head_for(peer.as_deref());
                    continue;
                }
                // REQ: CLU-903 (T51.6; ADR-1132) — control RPCs (including `elect.ask`) always
                // preempt the dedicated DHCP lane below.
                // REQ: CLU-005 (ADR-1141) — the election's channel before the first, so a vote's
                // frame is the next one written after the one being written.
                Some(f) = control.recv() => f,
                Some(f) = outbox.recv() => f,
                Some(d) = dhcp_rx.recv() => Frame {
                    body: Some(Body::Dhcp(d)),
                },
            }
        };
        if tx
            .send_data(Bytes::from(wire::encode(&frame)))
            .await
            .is_err()
        {
            return;
        }
    }
}

fn leaving_frame() -> Frame {
    Frame {
        body: Some(Body::Leaving(crate::wire::Leaving {})),
    }
}

fn manifest_frame(m: &Signed) -> Frame {
    Frame {
        body: Some(Body::Manifest(ManifestMsg {
            json: m.json.clone(),
            sig: m.sig.clone(),
        })),
    }
}

type HttpBody = http_body_util::Either<Full<Bytes>, Channel<Bytes>>;

fn reply(status: StatusCode, text: String) -> Response<HttpBody> {
    let mut r = Response::new(http_body_util::Either::Left(Full::new(Bytes::from(text))));
    *r.status_mut() = status;
    r
}

/// `POST /cluster/v1/ca` (CLU-009): the CA, with proof this node knows the bootstrap secret.
async fn serve_ca(cluster: &Cluster, req: Request<Incoming>) -> Response<HttpBody> {
    let (Some(secret), true) = (cluster.bootstrap_secret(), cluster.identity.holds_ca()) else {
        return reply(StatusCode::NOT_FOUND, "no bootstrap secret here".into());
    };
    let Ok(body) = Limited::new(req.into_body(), 1024).collect().await else {
        return reply(StatusCode::PAYLOAD_TOO_LARGE, "request too large".into());
    };
    let nonce = String::from_utf8_lossy(&body.to_bytes()).into_owned();
    let ca_pem = cluster.identity.reload().ca_pem;
    let Ok(fp) = crate::pki::fingerprint(&ca_pem) else {
        return reply(StatusCode::INTERNAL_SERVER_ERROR, "CA unreadable".into());
    };
    let r = BootstrapCa {
        cluster_id: cluster.identity.meta.cluster_id.clone(),
        cluster_name: cluster.identity.meta.cluster_name.clone(),
        proof: bootstrap_proof(&secret, &nonce, &crate::pki::hex(&fp)),
        ca_pem,
    };
    reply(
        StatusCode::OK,
        serde_json::to_string(&r).unwrap_or_default(),
    )
}

/// REQ: CLU-001, CLU-009 (ADR-1143; upstream 3cdda4a9d) — accepts a join through the identity as
/// it is on disk now, as a renewal does (`renew::answer`): after a CA rotation's switch the new CA
/// signs (its key is `ca.key`, it comes first in `ca.crt`) and the answer carries the bundle as it
/// is now, not as it was when the listener started. The key-file lock is held while the identity
/// is read and used, so a switch half done is never seen. Synchronous: the guard never crosses an
/// `await`.
fn accept_join_now(cluster: &Cluster, jr: &JoinRequest) -> Result<JoinResponse, String> {
    let lock = crate::node::key_files_lock(&cluster.identity.dir);
    let _held = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cluster
        .identity
        .reload()
        .accept_join(jr, cluster.bootstrap_secret().as_deref())
}

#[allow(clippy::too_many_lines)] // one route match for the cluster port
async fn handle(
    cluster: Arc<Cluster>,
    peer: Option<String>,
    req: Request<Incoming>,
) -> Response<HttpBody> {
    match (req.method(), req.uri().path()) {
        (&Method::POST, "/cluster/v1/join") => {
            if !cluster.identity.holds_ca() {
                return reply(
                    StatusCode::FORBIDDEN,
                    "this node can't issue certificates; join through the primary".into(),
                );
            }
            let body = match Limited::new(req.into_body(), 64 * 1024).collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => return reply(StatusCode::PAYLOAD_TOO_LARGE, "request too large".into()),
            };
            let Ok(jr) = serde_json::from_slice::<JoinRequest>(&body) else {
                return reply(StatusCode::BAD_REQUEST, "bad join request".into());
            };
            if !cluster.admit_join(now_ms()) {
                warn!("join refused: more than {MAX_JOINS_PER_MINUTE} joins in a minute");
                return reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many nodes are joining; try again in a minute".into(),
                );
            }
            let joined = accept_join_now(&cluster, &jr);
            match joined {
                Ok(resp) => {
                    info!(node = %resp.node_id, site = %jr.site, "a node joined the cluster");
                    cluster.event(
                        "joined",
                        &resp.node_id,
                        format!("site {}, version {}", jr.site, jr.version),
                    );
                    reply(
                        StatusCode::OK,
                        serde_json::to_string(&resp).unwrap_or_default(),
                    )
                }
                Err(e) => {
                    warn!("join refused: {e}");
                    reply(StatusCode::FORBIDDEN, e)
                }
            }
        }
        // REQ: CLU-009 — a node joining with the bootstrap secret asks for the CA first, and
        // trusts it only if this node proves it knows the secret too.
        (&Method::POST, "/cluster/v1/ca") => serve_ca(&cluster, req).await,
        (&Method::POST, "/cluster/v1/stream") => {
            let Some(id) = peer else {
                return reply(
                    StatusCode::UNAUTHORIZED,
                    "a cluster certificate is required".into(),
                );
            };
            // REQ: CLU-001 (ADR-155) — a removed node's certificate is still valid, but it is
            // told why it's refused.
            if cluster.is_removed(&id) {
                return reply(
                    StatusCode::FORBIDDEN,
                    "this node was removed from the cluster".into(),
                );
            }
            let (tx, body) = Channel::<Bytes>::new(16);
            let c = Arc::clone(&cluster);
            let echo = EchoSlot::default();
            let mut writer = tokio::spawn(write_frames(
                Arc::clone(&cluster),
                tx,
                Arc::clone(&echo),
                Some(id.clone()),
                Arc::new(Notify::new()),
            ));
            let mut reader = tokio::spawn(async move {
                if let Err(e) = read_frames(
                    &c,
                    req.into_body(),
                    Some(id.clone()),
                    "inbound",
                    &echo,
                    None,
                )
                .await
                {
                    debug!(peer = %id, "cluster stream ended: {e}");
                }
            });
            // REQ: CLU-004, CLU-005 (#39, ADR-1018) — tear down reader and writer symmetrically so
            // neither an orphaned writer stays in `outbox` nor an orphaned reader in `live_streams`.
            tokio::spawn(async move {
                let _guard = EndTasks(vec![reader.abort_handle(), writer.abort_handle()]);
                tokio::select! {
                    _ = &mut reader => {}
                    _ = &mut writer => {}
                }
            });
            Response::new(http_body_util::Either::Right(body))
        }
        (&Method::GET, path) if path.starts_with("/cluster/v1/blob/") => {
            serve_blob(
                &cluster,
                peer.as_deref(),
                &path["/cluster/v1/blob/".len()..],
            )
            .await
        }
        _ => reply(StatusCode::NOT_FOUND, "not found".into()),
    }
}

/// Serves blob `hash` to `peer` (a cluster certificate's node ID).
async fn serve_blob(cluster: &Cluster, peer: Option<&str>, hash: &str) -> Response<HttpBody> {
    let Some(who) = peer else {
        return reply(
            StatusCode::UNAUTHORIZED,
            "a cluster certificate is required".into(),
        );
    };
    // REQ: CLU-001 (ADR-155) — a removed node gets nothing, though its certificate is valid.
    if cluster.is_removed(who) {
        return reply(
            StatusCode::FORBIDDEN,
            "this node was removed from the cluster".into(),
        );
    }
    // REQ: CLU-003 (T10.7, ADR-143) — users and tokens go only to members the registry
    // lists as permanent: not to resolver pods, nor to a peer it doesn't know.
    let withheld = cluster
        .withheld
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(hash);
    if withheld
        && !cluster
            .identity
            .registry()
            .iter()
            .any(|n| Some(n.node_id.as_str()) == peer && !n.ephemeral)
    {
        return reply(
            StatusCode::FORBIDDEN,
            "users and tokens aren't sent to ephemeral members".into(),
        );
    }
    let source = cluster
        .served
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(hash)
        .cloned();
    let bytes = match source {
        None => return reply(StatusCode::NOT_FOUND, "no such blob".into()),
        Some(BlobSource::Bytes(b)) => b,
        Some(BlobSource::File(p)) => match tokio::fs::read(&p).await {
            Ok(b) => Bytes::from(b),
            Err(e) => return reply(StatusCode::GONE, format!("blob unavailable: {e}")),
        },
    };
    Response::new(http_body_util::Either::Left(Full::new(bytes)))
}

/// The identities blob a manifest names (its hash), read from the primary's own signed bytes.
fn identities_of(signed: &Signed) -> Option<String> {
    serde_json::from_slice::<ClusterManifest>(&signed.json)
        .ok()?
        .identities
        .map(|b| b.hash)
}

/// Serves the cluster port until `stop` changes.
pub async fn serve(
    cluster: Arc<Cluster>,
    addr: SocketAddr,
    stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_on(cluster, listener, stop).await
}

/// [`serve`] on a listener the caller already bound. Binding ahead of time keeps the port
/// reserved: a caller that picks a free port and binds it later can lose it to another socket.
pub async fn serve_on(
    cluster: Arc<Cluster>,
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let mut tls = tokio_rustls::TlsAcceptor::from(
        server_config(&cluster.identity).map_err(std::io::Error::other)?,
    );
    let mut generation = cluster.cert_generation();
    info!(%addr, "cluster port listening");
    loop {
        let (sock, remote) = tokio::select! {
            _ = stop.changed() => return Ok(()),
            r = listener.accept() => if let Ok(x) = r { x } else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            },
        };
        // A renewed certificate is served from the next handshake on (T5.4c).
        if cluster.cert_generation() != generation {
            generation = cluster.cert_generation();
            match server_config(&cluster.identity.reload()) {
                Ok(c) => tls = tokio_rustls::TlsAcceptor::from(c),
                Err(e) => warn!("cluster: renewed certificate unusable, keeping the old one: {e}"),
            }
        }
        let (tls, cluster) = (tls.clone(), Arc::clone(&cluster));
        tokio::spawn(async move {
            let Ok(Ok(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, tls.accept(sock)).await
            else {
                debug!(%remote, "cluster TLS handshake failed");
                return;
            };
            let peer = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(peer_node_id);
            let svc = hyper::service::service_fn(move |req| {
                let (cluster, peer) = (Arc::clone(&cluster), peer.clone());
                async move { Ok::<_, Infallible>(handle(cluster, peer, req).await) }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .keep_alive_interval(Some(HEARTBEAT * 2))
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

/// `host:port` of a cluster URL.
fn authority(url: &str) -> Result<String, String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let a = rest.split('/').next().unwrap_or("");
    if a.is_empty() {
        return Err(format!("bad cluster URL `{url}`"));
    }
    Ok(if a.contains(':') && !a.ends_with(']') {
        a.to_owned()
    } else {
        format!("{a}:8443")
    })
}

/// True when a TLS handshake failed because the peer's certificate isn't valid for the name asked for.
fn is_name_mismatch(e: &std::io::Error) -> bool {
    use rustls::CertificateError;
    matches!(
        e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ))
    )
}

async fn tls_connect(
    url: &str,
    cfg: Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let a = authority(url)?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&a))
        .await
        .map_err(|_| format!("{a}: timed out"))?
        .map_err(|e| format!("{a}: {e}"))?;
    // REQ: CLU-001 (ADR-1028) — a peer's certificate carries the cluster name in one of its two
    // spellings; try the one issued today, then the one a later release will issue.
    let mut first_error = None;
    let mut tcp = Some(tcp);
    for n in [CLUSTER_NAME, CLUSTER_NAME_NEXT] {
        let stream = match tcp.take() {
            Some(t) => t,
            None => tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&a))
                .await
                .map_err(|_| format!("{a}: timed out"))?
                .map_err(|e| format!("{a}: {e}"))?,
        };
        let name = ServerName::try_from(n).map_err(|e| e.to_string())?;
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio_rustls::TlsConnector::from(Arc::clone(&cfg)).connect(name, stream),
        )
        .await
        .map_err(|_| format!("{a}: TLS timed out"))?
        {
            Ok(s) => return Ok(s),
            Err(e) => {
                first_error.get_or_insert_with(|| format!("{a}: {e}"));
                // Only a certificate that isn't valid for the name is worth a second try with the
                // other spelling; a CA mismatch or a dead peer fails the same way again.
                if !is_name_mismatch(&e) {
                    break;
                }
            }
        }
    }
    Err(first_error.unwrap_or_else(|| format!("{a}: TLS failed")))
}

/// Joins the cluster in `token`: tries each URL, pins the CA, proves the secret.
pub async fn join(token: &Token, req: &JoinRequest) -> Result<JoinResponse, String> {
    let mut fp = [0u8; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(token.ca_fp.get(i * 2..i * 2 + 2).unwrap_or("zz"), 16)
            .map_err(|_| "the token's CA fingerprint is damaged".to_owned())?;
    }
    let p = provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCa { fp, provider: p }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = Arc::new(cfg);
    let mut last = String::from("the token lists no URLs");
    for url in &token.urls {
        match join_one(url, Arc::clone(&cfg), req).await {
            // The URL that worked is the first to dial afterwards (CLU-009: a node outside
            // Kubernetes joined through an address that reaches the controller).
            Ok(mut r) => {
                r.primary_urls.retain(|u| u != url);
                r.primary_urls.insert(0, url.clone());
                return Ok(r);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn join_one(
    url: &str,
    cfg: Arc<ClientConfig>,
    req: &JoinRequest,
) -> Result<JoinResponse, String> {
    let tls = tls_connect(url, cfg).await?;
    // REQ: CLU-005 (ADR-1141; upstream 58b346a32) — the node ID in the certificate that answered:
    // `PinnedCa` has checked that certificate against the CA the token pins.
    let server_id = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(peer_node_id);
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let r = send
        .send_request(
            Request::post(format!("https://{CLUSTER_NAME}/cluster/v1/join"))
                .body(Full::new(Bytes::from(body)))
                .map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = r.status();
    let bytes = Limited::new(r.into_body(), 256 * 1024)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    if !status.is_success() {
        return Err(format!("{url}: {}", String::from_utf8_lossy(&bytes)));
    }
    let resp: JoinResponse =
        serde_json::from_slice(&bytes).map_err(|e| format!("{url}: bad join response: {e}"))?;
    Ok(with_issuer(resp, server_id))
}

/// REQ: CLU-005 (ADR-1141) — `resp` with its `issuer` set to `server_id`, the node ID in the
/// certificate that answered (empty when that names no node): what the certificate says, never
/// what the answer itself carries.
fn with_issuer(mut resp: JoinResponse, server_id: Option<String>) -> JoinResponse {
    resp.issuer = server_id.unwrap_or_default();
    resp
}

/// REQ: CLU-005, CLU-903 (ADR-056, T51.6 rule 6) — whether this node should dial `n` in [`mesh`]:
/// of each pair, the lower node ID dials. Under automatic failover, every voter pair connects;
/// when `dhcp_mesh` is on and this node is an eligible non-witness node, every eligible non-witness
/// pair connects in manual mode too so DHCP serving nodes can always compare heads and replicate.
pub(crate) fn should_mesh_peer(
    id: &Identity,
    n: &crate::node::NodeRecord,
    auto: bool,
    dhcp_mesh: bool,
) -> bool {
    if n.node_id <= id.meta.node_id {
        return false;
    }
    let for_auto = auto && n.voter();
    let for_dhcp = dhcp_mesh
        && id.meta.eligible
        && !id.meta.witness
        && n.eligible
        && !n.witness
        && !n.ephemeral;
    for_auto || for_dhcp
}

/// REQ: CLU-004, CLU-005 (#39) — removes `node_id` from `mesh`'s in-flight `dialing` set when the
/// dial task exits, aborts, or panics, so a peer can never get stuck skipped by `mesh`.
struct DialGuard {
    dialing: Arc<Mutex<std::collections::HashSet<String>>>,
    node_id: String,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        self.dialing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.node_id);
    }
}

/// Keeps a stream to every other voter in automatic failover (ADR-056) and, when DHCP meshing is
/// enabled (REQ: CLU-903, T51.6 rule 6), to every other eligible non-witness member in every
/// failover mode. Of each pair, the node with the lower ID dials; the other side gets an inbound
/// stream.
pub async fn mesh(cluster: Arc<Cluster>, mut stop: watch::Receiver<bool>) {
    let dialing: Arc<Mutex<std::collections::HashSet<String>>> = Arc::default();
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            () = cluster.mesh_wake.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
        let id = cluster.identity.reload();
        let Ok(cfg) = client_config(&id) else {
            continue;
        };
        let auto = crate::failover::active(&id);
        let dhcp_mesh = cluster.dhcp_mesh_enabled() && id.meta.eligible && !id.meta.witness;
        if !auto && !dhcp_mesh {
            continue;
        }
        let reachable = cluster.reachable_peers();
        for n in id.registry() {
            if !should_mesh_peer(&id, &n, auto, dhcp_mesh) || reachable.contains(&n.node_id) {
                continue;
            }
            if !dialing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(n.node_id.clone())
            {
                continue;
            }
            let (c, cfg, dialing, stop) = (
                Arc::clone(&cluster),
                Arc::clone(&cfg),
                Arc::clone(&dialing),
                stop.clone(),
            );
            tokio::spawn(async move {
                let _dial_guard = DialGuard {
                    dialing,
                    node_id: n.node_id,
                };
                let mut stop = stop;
                for url in &n.advertise {
                    tokio::select! {
                        _ = stop.changed() => break,
                        r = stream_once(Arc::clone(&c), url, Arc::clone(&cfg), false, Arc::new(Switch::default())) => {
                            if let Err(e) = r {
                                debug!(%url, "mesh stream: {e}");
                            }
                        }
                    }
                }
            });
        }
    }
}

/// Keeps a stream to the first reachable URL open, reconnecting with jittered backoff until
/// `stop` changes.
pub async fn dial(cluster: Arc<Cluster>, mut stop: watch::Receiver<bool>) {
    let mut cfg = match client_config(&cluster.identity.reload()) {
        Ok(c) => c,
        Err(e) => {
            warn!("cluster: can't build TLS settings: {e}");
            return;
        }
    };
    let mut generation = cluster.cert_generation();
    let mut backoff = Duration::from_secs(1);
    loop {
        // A renewed certificate is used from the next connection on (T5.4c).
        if cluster.cert_generation() != generation {
            generation = cluster.cert_generation();
            match client_config(&cluster.identity.reload()) {
                Ok(c) => cfg = c,
                Err(e) => warn!("cluster: renewed certificate unusable, keeping the old one: {e}"),
            }
        }
        // The candidates change: a promotion names a new primary, the registry grows.
        let mut moved = false;
        let mut retry_primary = false;
        for url in cluster.candidate_urls() {
            let started = tokio::time::Instant::now();
            #[cfg(test)]
            if !cluster.primary_urls().contains(&url) {
                cluster
                    .detours
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            // REQ: CLU-001 (GitHub issue #4) — a stream to a node that isn't the primary (the
            // primary's URLs failed, a replica answered) is not the end of the search: while
            // it's open, look for the primary now and then, and move back when it answers.
            let switch = Arc::new(Switch::default());
            let stream = stream_once(
                Arc::clone(&cluster),
                &url,
                Arc::clone(&cfg),
                true,
                Arc::clone(&switch),
            );
            tokio::pin!(stream);
            let back = primary_is_back(&cluster, &cfg, &url);
            tokio::pin!(back);
            let mut asked = false;
            let r = loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    r = &mut stream => break r,
                    () = &mut back, if !asked => {
                        asked = true;
                        switch.fire();
                    }
                }
            };
            match r {
                Ok(()) => debug!(%url, "cluster stream closed"),
                Err(e) => debug!(%url, "cluster stream: {e}"),
            }
            if asked {
                info!(%url, "cluster: the primary answers again; leaving this node to move back to it");
                moved = true;
                break;
            }
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_secs(1); // it was up for a while
            }
            // REQ: CLU-001, CLU-005 (T24.38) — a main link to the primary that was up for a
            // while and then ended is one drop, not a reason to detour through a replica (which
            // `primary_is_back` would then have to undo): the primary's URLs are tried first
            // again after a short wait. A primary that is really gone fails the first dial
            // quickly, and the loop falls through to the replicas as before.
            if Duration::from_millis(cluster.main_up_ms.load(std::sync::atomic::Ordering::SeqCst))
                > PRIMARY_REDIAL_MIN_UP
                && cluster.primary_urls().contains(&url)
            {
                retry_primary = true;
                break;
            }
        }
        if retry_primary {
            backoff = Duration::from_secs(1);
            let wait = Duration::from_millis(200 + u64::from(rand::random::<u16>() % 800));
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(wait) => {}
            }
            continue;
        }
        if moved {
            // Not a failure: try the candidates again at once, the primary's URLs first.
            backoff = Duration::from_secs(1);
            continue;
        }
        // Full jitter: wait a random share of the backoff.
        let wait = backoff
            .mul_f64(f64::from(rand::random::<u16>()) / f64::from(u16::MAX))
            .max(Duration::from_millis(200));
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(wait) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// REQ: CLU-001 (GitHub issue #4) — resolves when the primary answers while this node's stream is
/// to another node (a replica it fell back to when the primary's URLs didn't answer). It never
/// resolves while the stream is to the primary, or on the primary itself. It looks on a jittered
/// interval that doubles up to [`REPROBE_MAX`], at the primary's URLs only (not the stream's
/// own): a completed TLS connection, which the cluster's certificate authority must have
/// vouched for, is enough to try the primary again.
async fn primary_is_back(cluster: &Cluster, cfg: &Arc<ClientConfig>, current: &str) {
    let mut wait = REPROBE_MIN;
    loop {
        let jitter = 0.5 + f64::from(rand::random::<u16>()) / f64::from(u16::MAX) / 2.0;
        tokio::time::sleep(wait.mul_f64(jitter)).await;
        wait = (wait * 2).min(REPROBE_MAX);
        // REQ: CLU-001 (GitHub issue #43) — only this node's own stream says it's attached.
        if cluster.is_primary() || cluster.main_link_to_primary() {
            continue;
        }
        for url in cluster.primary_urls() {
            if url == current {
                continue;
            }
            let probe = tokio::time::timeout(PROBE_TIMEOUT, tls_connect(&url, Arc::clone(cfg)));
            if matches!(probe.await, Ok(Ok(_))) {
                return;
            }
        }
    }
}

/// One stream to `url`, until it closes. `switch` ends it from outside (the caller found a
/// better node to be attached to); the clean-up below still runs.
#[allow(clippy::too_many_lines)] // one stream lifecycle: connect, open, read/write, switch cleanup
async fn stream_once(
    cluster: Arc<Cluster>,
    url: &str,
    cfg: Arc<ClientConfig>,
    main: bool,
    switch: Arc<Switch>,
) -> Result<(), String> {
    if main {
        cluster
            .main_up_ms
            .store(0, std::sync::atomic::Ordering::SeqCst);
    }
    let tls = tls_connect(url, cfg).await?;
    let server_id = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(peer_node_id);
    let (mut send, conn) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(HEARTBEAT * 2))
            .handshake(TokioIo::new(tls)),
    )
    .await
    .map_err(|_| format!("{url}: HTTP/2 handshake timed out"))?
    .map_err(|e| e.to_string())?;
    let conn_handle = tokio::spawn(conn);
    // REQ: CLU-004, CLU-005 (#39) — abort the HTTP/2 connection, writer, and reader if any step
    // fails, times out, or is cancelled (unless transferred to `finish_switched`).
    let mut guard = EndTasks(vec![conn_handle.abort_handle()]);
    let (tx, body) = Channel::<Bytes>::new(16);
    let echo = EchoSlot::default();
    let bye = Arc::new(Notify::new());
    let mut writer = tokio::spawn(write_frames(
        Arc::clone(&cluster),
        tx,
        Arc::clone(&echo),
        server_id.clone(),
        Arc::clone(&bye),
    ));
    guard.0.push(writer.abort_handle());
    let req = Request::post(format!("https://{CLUSTER_NAME}/cluster/v1/stream"))
        .body(body)
        .map_err(|e| e.to_string())?;
    let r = tokio::time::timeout(CONNECT_TIMEOUT, send.send_request(req))
        .await
        .map_err(|_| format!("{url}: stream open timed out"))?
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("{url}: {}", r.status()));
    }
    // The main link is the one replication follows (and fetches over while it's to the
    // primary). REQ: CLU-001 (GitHub issue #43) — logged, so where it went can be seen.
    if main {
        info!(
            %url,
            node = server_id.as_deref().unwrap_or("unknown"),
            "cluster: linked to a peer"
        );
        *cluster
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(MainLink {
            url: url.to_owned(),
            node: server_id.clone(),
        });
    }
    let linked_at = std::time::Instant::now();
    let node_for_log = server_id.clone();
    let mut switched = false;
    // REQ: CLU-005 (T24.38, ADR-1018) — the reader runs as its own task, so a switch can leave
    // it (and the response body) alive while `Leaving` is delivered; the guard ends it with
    // this future otherwise.
    let mut reader = {
        let (c, echo, sw) = (Arc::clone(&cluster), Arc::clone(&echo), Arc::clone(&switch));
        let body = r.into_body();
        tokio::spawn(
            async move { read_frames(&c, body, server_id, "outbound", &echo, Some(sw)).await },
        )
    };
    guard.0.push(reader.abort_handle());
    let result = tokio::select! {
        done = &mut reader => done.unwrap_or_else(|e| Err(e.to_string())),
        done = &mut writer => match done {
            Ok(()) => Err("stream writer ended".to_owned()),
            Err(e) => Err(e.to_string()),
        },
        () = switch.notify.notified() => { switched = true; Ok(()) },
        () = test_sever(&cluster, main) => Err("test: the link was cut".to_owned()),
    };
    // REQ: CLU-005 (T24.38, ADR-1018) — the end of a main link is said at info level with how
    // long it lasted and why, so a link that comes and goes can be read from the log.
    if main {
        cluster.main_up_ms.store(
            u64::try_from(linked_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::SeqCst,
        );
        info!(
            %url,
            node = node_for_log.as_deref().unwrap_or("unknown"),
            up_s = linked_at.elapsed().as_secs(),
            switched,
            reason = result.as_ref().err().map_or("stream closed", String::as_str),
            "cluster: the main link ended"
        );
    }
    // REQ: CLU-005 (T24.38, ADR-1018) — a switch tells the peer it is on purpose: the writer
    // sends `Leaving`, the peer ends the stream, and the reader sees that. A detached task
    // waits for it (at most a second) so the dial loop is not held up, then ends both.
    if switched {
        guard.0.clear();
        bye.notify_one();
        tokio::spawn(finish_switched(writer, reader, conn_handle));
    }
    // REQ: CLU-005 (T24.38) — only the main link owns the main-link record: a voter-mesh
    // stream to the same URL ending must not clear it.
    if main {
        cluster
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_if(|l| l.url == url);
    }
    result
}

/// Waits (at most a second) for a switched stream's writer to send `Leaving` and for the peer to
/// end the stream, then ends both tasks and the HTTP/2 connection.
async fn finish_switched(
    mut writer: tokio::task::JoinHandle<()>,
    mut reader: tokio::task::JoinHandle<Result<(), String>>,
    conn: tokio::task::JoinHandle<hyper::Result<()>>,
) {
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = (&mut writer).await;
        let _ = (&mut reader).await;
    })
    .await;
    writer.abort();
    reader.abort();
    conn.abort();
}

/// Ends the tasks of a stream when its owner is dropped (a finished task ignores it).
struct EndTasks(Vec<tokio::task::AbortHandle>);

impl Drop for EndTasks {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

/// REQ: CLU-001 (#367) — minimum interval between repeated `record_primary_urls` failure warnings.
const PRIMARY_URLS_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// REQ: CLU-001 (#367) — returns whether to log a `record_primary_urls` failure now, resetting on
/// success so the next failure logs immediately.
fn should_warn_primary_urls(
    last: &mut Option<std::time::Instant>,
    now: std::time::Instant,
    ok: bool,
) -> bool {
    if ok {
        *last = None;
        return false;
    }
    match *last {
        Some(prev) if now.saturating_duration_since(prev) < PRIMARY_URLS_WARN_INTERVAL => false,
        _ => {
            *last = Some(now);
            true
        }
    }
}

/// Test hook: resolves when the test cuts this node's main link.
#[cfg(test)]
async fn test_sever(cluster: &Cluster, main: bool) {
    if main {
        cluster.sever_main.notified().await;
        cluster
            .severed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(test))]
async fn test_sever(_cluster: &Cluster, _main: bool) {
    std::future::pending::<()>().await;
}

/// Runs futures concurrently and returns their outputs in order (no `futures` dependency).
async fn futures_join_all<F: std::future::Future>(
    fs: impl IntoIterator<Item = F>,
) -> Vec<F::Output> {
    let mut pinned: Vec<std::pin::Pin<Box<F>>> = fs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = pinned.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (i, f) in pinned.iter_mut().enumerate() {
            if out[i].is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => out[i] = Some(v),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// How long a failed fetch or apply waits before trying the same manifest again.
const SYNC_RETRY: Duration = Duration::from_secs(2);

/// REQ: CLU-001, CLU-005 (ADR-1143) - how far above the highest epoch this node knows of (its own
/// role's, and the believed primary's announced one) a manifest's epoch may be and still move
/// trust. A real primary's epoch is one every connected peer has already heard in its Hello and
/// heartbeats, so a real manifest is at most one election ahead; a forged one that jumps far
/// ahead would pin the trust mark ([`Identity::trust_mark`]) above every real manifest.
const EPOCH_JUMP_MARGIN: u64 = 4;

/// Which CA signed a manifest that may move trust (ADR-1158).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignerKind {
    /// The CA currently signing in this node's bundle (`mine[0]`).
    Current,
    /// A newly promoted CA already trusted in `mine[1..]` and not listed in `ca.retired`.
    Switch,
}

/// REQ: CLU-001, CLU-005 (ADR-1143, ADR-1158) - whether `signed` was signed by a CA that may move
/// this node's trust now: the CA that signs in this node's own bundle (the first), or, while a
/// switch reaches it, the CA its manifest's bundle puts first when this node already trusts that
/// CA in `mine[1..]` and it is not in `ca.retired`. A retiring or retired CA's key never moves
/// trust after the switch (forging with it needs a key the rotation's last steps delete).
fn signed_by_signing_ca(
    cluster: &Cluster,
    signed: &Signed,
    m: &ClusterManifest,
) -> Option<SignerKind> {
    let mine = cluster.identity.reload().ca_pem;
    let mine = crate::pki::certs_of(&mine);
    let by = |ca: &str| crate::sync::verify_bytes(&signed.json, &signed.sig, ca);
    if mine.first().is_some_and(|c| by(c)) {
        return Some(SignerKind::Current);
    }
    if m.ca_bundle.is_empty() {
        return None;
    }
    // An unreadable list refuses (it is not an empty one): nothing moves trust until it reads.
    let Ok(retired) = cluster.identity.retired_cas() else {
        warn!("cluster: ca.retired can't be read; not taking CAs from a manifest");
        return None;
    };
    let theirs = crate::pki::certs_of(&m.ca_bundle);
    let first = theirs.first()?;
    let fp = crate::pki::fingerprint(first).ok()?;
    // Not a CA that signed here and was replaced: its key would only demote the CA that
    // signs now.
    if retired.contains(&crate::pki::hex(&fp)) {
        return None;
    }
    let promoted = mine
        .iter()
        .skip(1)
        .any(|c| crate::pki::fingerprint(c).ok() == Some(fp));
    (promoted && by(first)).then_some(SignerKind::Switch)
}

/// REQ: CLU-001, CLU-005 (ADR-1143) - checks a manifest's signature against the CAs this node
/// trusts now (`ca.crt` on disk, which a CA rotation changes while the node runs), not the ones
/// it started with. Every reader of the primary's manifests uses it: the replica's [`follow`],
/// [`follow_trust`], and the witness (`wrendns::cluster::witness_keep`).
pub fn verify_now(cluster: &Cluster, signed: &Signed) -> Result<ClusterManifest, String> {
    signed.verify(&cluster.identity.reload().ca_pem)
}

/// REQ: CLU-001 (T5.4c) — adopts the CAs a verified manifest says to trust (step by step,
/// never dropping every CA this node trusts) and rebuilds TLS for new connections.
///
/// REQ: CLU-001, CLU-005 (ADR-1143, ADR-1158; upstream 402a41be4) — in order only, and only from
/// a manifest that may move trust: matches `cluster_id`, nothing from an older epoch than this
/// node knows, nor older than the manifest it last took its CAs from (or, with no mark, than the
/// configuration it runs), nor one whose epoch jumps more than [`EPOCH_JUMP_MARGIN`] past
/// [`Cluster::elected_epoch`], nor one not signed by the CA that signs now
/// ([`signed_by_signing_ca`]) — including manifests with an empty `ca_bundle`. A verified CA
/// switch returns [`TrustStep::Switched`], clearing same-epoch `seq` pinning. Returns `None` for
/// any refused or failed manifest.
pub(crate) fn adopt_manifest_trust_step(
    cluster: &Cluster,
    signed: &Signed,
    m: &ClusterManifest,
) -> Option<TrustStep> {
    if m.cluster_id != cluster.identity.meta.cluster_id {
        warn!("cluster: ignoring a manifest from another cluster");
        return None;
    }
    let known = cluster.elected_epoch();
    if m.epoch < cluster.role().1 {
        // One line, at debug: a replay can repeat it as often as it likes.
        debug!(
            epoch = m.epoch,
            seq = m.seq,
            "cluster: not taking the CAs of an older manifest"
        );
        return None;
    }
    if m.epoch > known.saturating_add(EPOCH_JUMP_MARGIN) {
        warn!(
            epoch = m.epoch,
            known,
            "cluster: not taking the CAs of a manifest whose epoch is far ahead of any known"
        );
        return None;
    }
    let Some(ca_kind) = signed_by_signing_ca(cluster, signed, m) else {
        warn!(
            epoch = m.epoch,
            seq = m.seq,
            "cluster: not taking the CAs of a manifest the signing CA didn't sign"
        );
        return None;
    };
    let at = TrustVersion {
        cluster_id: m.cluster_id.clone(),
        epoch: m.epoch,
        seq: m.seq,
    };
    let floor = *cluster
        .applied_floor
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let step = cluster.identity.adopt_trust_with_switch(
        &m.ca_bundle,
        &at,
        (floor != (0, 0)).then_some(floor),
        ca_kind == SignerKind::Switch,
    );
    match step {
        Ok(TrustStep::Older) => {
            // One line, at debug: a replay can repeat it as often as it likes.
            debug!(
                epoch = m.epoch,
                seq = m.seq,
                "cluster: not taking the CAs of an older manifest"
            );
            None
        }
        Ok(step @ (TrustStep::Changed | TrustStep::Switched)) => {
            cluster.bump_cert_generation();
            let n = crate::pki::certs_of(&m.ca_bundle).len();
            info!(cas = n, "cluster: trusted CAs updated from the primary");
            cluster.event(
                "trust_updated",
                &cluster.identity.meta.node_id,
                format!("{n} CA(s) trusted"),
            );
            Some(step)
        }
        Ok(TrustStep::Unchanged) => Some(TrustStep::Unchanged),
        Err(e) => {
            warn!("cluster: the primary's CA bundle was refused: {e}");
            None
        }
    }
}

/// REQ: CLU-001, CLU-005 (ADR-1143, ADR-1158) — returns whether `m` passed trust, epoch,
/// signing-CA, and ordering checks (see [`adopt_manifest_trust_step`]).
pub fn adopt_manifest_trust(cluster: &Cluster, signed: &Signed, m: &ClusterManifest) -> bool {
    adopt_manifest_trust_step(cluster, signed, m).is_some()
}

/// For nodes that don't apply configuration (witnesses): follows the primary's manifests only
/// for the CAs to trust, so a CA rotation reaches them too (T5.4c).
pub async fn follow_trust(cluster: Arc<Cluster>, mut stop: watch::Receiver<bool>) {
    let mut incoming = cluster.incoming();
    incoming.mark_changed();
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = incoming.changed() => if r.is_err() { return },
        }
        let Some(signed) = incoming.borrow_and_update().clone() else {
            continue;
        };
        match verify_now(&cluster, &signed) {
            Ok(m) if m.cluster_id == cluster.identity.meta.cluster_id => {
                adopt_manifest_trust(&cluster, &signed, &m);
            }
            Ok(_) => {}
            Err(e) => warn!("ignoring a cluster manifest: {e}"),
        }
    }
}

/// Replica side of CLU-003: follows the manifests the primary sends, starting after
/// `(epoch, seq)` (what's already applied). For each newer manifest whose signature verifies,
/// fetches the missing blobs into `store` and calls `apply`; on success the new version is
/// reported in heartbeats. A newer manifest arriving mid-sync supersedes the one in progress.
#[allow(clippy::too_many_lines)] // one loop: verify, trust, fetch, apply, report
pub async fn follow<F, Fut>(
    cluster: Arc<Cluster>,
    store: BlobStore,
    applied: (u64, u64),
    mut apply: F,
    mut stop: watch::Receiver<bool>,
) where
    F: FnMut(ClusterManifest) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (mut epoch, mut seq) = applied;
    cluster.set_applied_floor(applied);
    cluster.set_local(|l| l.applied_seq = seq);
    let mut incoming = cluster.incoming();
    // A manifest that arrived before this follower started counts too: without this, a
    // replica whose stream came up first waited for the primary's next change (CLU-003).
    incoming.mark_changed();
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = incoming.changed() => if r.is_err() { return },
        }
        loop {
            let Some(signed) = incoming.borrow_and_update().clone() else {
                break;
            };
            // T5.4c — the trusted CAs change during a rotation: read them fresh.
            let m = match verify_now(&cluster, &signed) {
                Ok(m) if m.cluster_id == cluster.identity.meta.cluster_id => m,
                Ok(_) => {
                    warn!("ignoring a manifest from another cluster");
                    break;
                }
                Err(e) => {
                    warn!("ignoring a cluster manifest: {e}");
                    cluster.event("rejected", &cluster.identity.meta.node_id, e.clone());
                    cluster.set_sync_status(|s| s.error = Some(e));
                    break;
                }
            };
            // REQ: CLU-001 (ADR-1143) - the operator asked to forget the version held (a forged
            // manifest raised it): start again from nothing, so the primary's next one applies.
            if cluster.identity.take_reset() {
                (epoch, seq) = (0, 0);
                cluster.set_applied_floor((0, 0));
                warn!("cluster: the configuration version held was reset by the operator");
            }
            // REQ: CLU-001 (ADR-1143, ADR-1158) — the CAs first, in order; one out of order isn't
            // applied, and a verified CA switch unpins any `(epoch, seq)` pinned by the retiring
            // CA within the same epoch.
            let Some(trust_step) = adopt_manifest_trust_step(&cluster, &signed, &m) else {
                break;
            };
            if trust_step == TrustStep::Switched {
                (epoch, seq) = (0, 0);
                cluster.set_applied_floor((0, 0));
            }
            if !m.newer_than(epoch, seq) || m.epoch < cluster.role().1 {
                break;
            }
            let t = tokio::time::Instant::now();
            // REQ: CLU-003 (T10.7) — a resolver pod isn't sent the users and tokens.
            let refs: Vec<BlobRef> = m
                .blobs_for(cluster.is_ephemeral())
                .into_iter()
                .cloned()
                .collect();
            let result = match cluster.fetch(&refs, &store).await {
                Ok(n) => apply(m.clone()).await.map(|()| n),
                Err(e) => Err(format!("fetching from the primary: {e}")),
            };
            match result {
                Ok(fetched) => {
                    (epoch, seq) = (m.epoch, m.seq);
                    cluster.set_applied_floor((epoch, seq));
                    // REQ: CLU-013 — a canary version says which stable one it would replace.
                    let canary_of = m.rollout.as_ref().map_or(0, |r| r.of.1);
                    cluster.set_local(|l| {
                        l.applied_seq = seq;
                        l.epoch = l.epoch.max(epoch);
                        l.canary_of = canary_of;
                    });
                    let duration_ms = u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
                    cluster.set_sync_status(|s| {
                        *s = SyncStatus {
                            epoch,
                            seq,
                            created_ms: m.created_ms,
                            applied_ms: now_ms(),
                            fetched,
                            duration_ms,
                            error: None,
                        };
                    });
                    info!(
                        seq,
                        epoch,
                        fetched,
                        ms = duration_ms,
                        "applied cluster configuration"
                    );
                    cluster.event(
                        "applied",
                        &cluster.identity.meta.node_id,
                        format!("version {seq}: {fetched} blob(s) fetched, {duration_ms} ms"),
                    );
                    store.retain(&m.blobs());
                }
                Err(e) => {
                    warn!(
                        seq = m.seq,
                        "cluster configuration not applied (will retry): {e}"
                    );
                    cluster.event(
                        "sync_failed",
                        &cluster.identity.meta.node_id,
                        format!("version {}: {e}", m.seq),
                    );
                    cluster.set_sync_status(|s| s.error = Some(e));
                    tokio::select! {
                        _ = stop.changed() => return,
                        () = tokio::time::sleep(SYNC_RETRY) => {}
                    }
                    // Retry the newest manifest (this one, unless a newer one arrived).
                    incoming.mark_changed();
                }
            }
            if !incoming.has_changed().unwrap_or(false) {
                break;
            }
        }
    }
}

#[cfg(test)]
mod latest_tests {
    use super::bounded_latest;
    use crate::wire::UpdateLatestMsg;

    /// REQ: CLU-902 (ADR-1125 point 31) - a peer's release-notes address is kept only as an https
    /// address; the other texts are cut to a sane length.
    #[test]
    fn clu_902_a_peers_notes_address_must_be_https() {
        let with = |u: &str| UpdateLatestMsg {
            notes_url: u.into(),
            version: "v".repeat(500),
            ..UpdateLatestMsg::default()
        };
        assert_eq!(
            bounded_latest(with("https://example.com/n")).notes_url,
            "https://example.com/n"
        );
        for bad in [
            "javascript:alert(1)",
            "http://example.com",
            "//x",
            "https://a b",
            "",
        ] {
            assert_eq!(bounded_latest(with(bad)).notes_url, "", "{bad}");
        }
        assert_eq!(bounded_latest(with("")).version.len(), 64);
    }

    #[test]
    fn clu_001_primary_urls_warning_is_rate_limited() {
        use super::{PRIMARY_URLS_WARN_INTERVAL, should_warn_primary_urls};
        let mut last = None;
        let t0 = std::time::Instant::now();
        // First failure logs immediately.
        assert!(should_warn_primary_urls(&mut last, t0, false));
        // Repeated failure within 5 minutes is suppressed.
        assert!(!should_warn_primary_urls(
            &mut last,
            t0 + std::time::Duration::from_secs(299),
            false
        ));
        // At or past 5 minutes it logs again.
        let t1 = t0 + PRIMARY_URLS_WARN_INTERVAL;
        assert!(should_warn_primary_urls(&mut last, t1, false));
        // A successful write resets the window so the next failure logs immediately.
        assert!(!should_warn_primary_urls(
            &mut last,
            t1 + std::time::Duration::from_secs(10),
            true
        ));
        assert!(should_warn_primary_urls(
            &mut last,
            t1 + std::time::Duration::from_secs(20),
            false
        ));
    }
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "net_trust_tests.rs"]
mod trust_tests;
