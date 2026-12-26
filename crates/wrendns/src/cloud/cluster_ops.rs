// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; `spec/14` §4, §4.1, §4.4, §4.5, §8.2, §9) — cluster-channel RPCs and
//! member lifecycle coordination for WrenDNS Cloud:
//!
//! * **`cloud.key.query`**: primary queries every full member's Ed25519 cloud SPKI (creating the
//!   key if absent) during device-code linking with a 5 s total deadline (`spec/14` §4.4).
//! * **`cloud.cert.relay`**: full member sends its PKCS#10 Ed25519 CSR to the primary over cluster
//!   mTLS; the primary checks mTLS peer identity, registry membership, CSR signature, and its own
//!   `lease_status == ok`, signs a 10-minute `Countersign` (`purpose: first` or `renew`), relays
//!   `MemberCertRequest` / `CloudCertRenew` up its tunnel, verifies the returned chain against
//!   `member_spki`, and passes chain + pins back to the member (which re-verifies against its own
//!   key before storing).
//! * **`cloud.needs_new_key`** & `Close{key_replaced}`: non-primary members rotate their cloud key
//!   and request `first` through the primary; primary/sole members keep `cloud_node_removed` with
//!   "Link again".
//! * **Registry removal hook (`MemberRemoved`)**: removing a full member on the primary immediately
//!   records the removal in `cloud_binding` and queues `MemberRemoved` on the primary's tunnel.
//! * **Unlink propagation**: storing a `cloud_binding` with `UnlinkReason::Unlink` persists a
//!   `PendingDisconnect` and queues `Disconnect{unlink}` on the member's tunnel without deleting
//!   the key until the broker confirms denial.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use wrendns_api::auth::Actor;
use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::wire::{CLOUD_CERT_RELAY, CLOUD_KEY_QUERY, CLOUD_NEEDS_NEW_KEY};
use wrendns_tunnel::proto::{CloudCert, CountersignPurpose};
use wrendns_tunnel::tls::PinSet;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer as _;

use super::binding::{BindingFile, Removal, UnlinkMarker, UnlinkReason};
use super::hosted_cert::HostedFiles;
use super::identity::{Clock, Identity, IdentityError, NodeKind, check_chain};
use super::link::{LinkMember, shown};
use super::requests::PendingDisconnect;
use super::runtime::{decode_hex_8, validate_node_name};
use super::sync::{self, CommitMeta};
use crate::http::Sources;

/// Total deadline for collecting full members' cloud SPKIs during linking (`spec/14` §4.4).
const KEY_QUERY_DEADLINE: Duration = Duration::from_secs(5);
/// Per-RPC deadline for a member certificate relay (`first` or expired `renew`).
const CERT_RELAY_RPC_DEADLINE: Duration = Duration::from_secs(30);
/// Time the primary waits for the broker's `CloudCert` answer before timing out the cluster RPC.
const BROKER_CERT_ANSWER_TIMEOUT: Duration = Duration::from_secs(25);
/// Per-RPC deadline for pushing a `needs_new_key` notice to a member.
const NEEDS_NEW_KEY_DEADLINE: Duration = Duration::from_secs(5);
/// Maximum cluster RPC body accepted by cloud identity handlers.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Maximum DER PKCS#10 CSR size accepted from a member.
const MAX_CSR_BYTES: usize = 16 * 1024;
/// RFC 8410 Ed25519 OID (`1.3.101.112`).
const ED25519_OID: &str = "1.3.101.112";
/// Prefix of an RFC 8410 Ed25519 DER `SubjectPublicKeyInfo` (followed by the 32-byte raw key).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Retry intervals defined by `spec/14` §4.5 for member certificate requests.
pub(crate) const RETRY_NOT_NOW_SECS: u64 = 60;
pub(crate) const RETRY_STORE_UNAVAILABLE_SECS: u64 = 60;
pub(crate) const RETRY_ISSUANCE_HELD_SECS: u64 = 600;
pub(crate) const RETRY_CSR_REFUSED_SECS: u64 = 600;
pub(crate) const RETRY_CERT_REFUSED_SECS: u64 = 600;
pub(crate) const RETRY_COUNTERSIGN_REFUSED_SECS: u64 = 3600;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn identity_of(src: &Sources, cluster: &Cluster) -> Result<Identity, String> {
    let cfg = src.config.load();
    let kind = NodeKind {
        witness: cluster.identity.meta.witness,
        ephemeral: cluster.is_ephemeral(),
    };
    Identity::open(Path::new(cfg.node.data_dir.as_str()), kind).map_err(|e| e.to_string())
}

// ---- Ed25519 PKCS#10 CSR verification (§4 "The member's proof of possession") ---------------

/// REQ: CLD-902 (`spec/14` §4) — verifies a member's DER PKCS#10 CSR strictly:
/// exact DER with no trailing bytes, Ed25519 signature algorithm with no parameters, Ed25519
/// `SubjectPublicKeyInfo` (RFC 8410, 44 bytes), and valid signature under that key.
/// Returns the verified 44-byte DER `member_spki`.
pub(crate) fn verify_ed25519_csr(csr_der: &[u8]) -> Result<Vec<u8>, &'static str> {
    if csr_der.is_empty() || csr_der.len() > MAX_CSR_BYTES {
        return Err("CSR size out of bounds");
    }
    let (rest, csr) =
        X509CertificationRequest::from_der(csr_der).map_err(|_| "malformed PKCS#10 CSR")?;
    if !rest.is_empty() {
        return Err("trailing bytes in PKCS#10 CSR");
    }
    if csr.signature_algorithm.algorithm.to_id_string() != ED25519_OID
        || csr.signature_algorithm.parameters.is_some()
    {
        return Err("CSR signature algorithm is not Ed25519");
    }
    let spki = csr.certification_request_info.subject_pki.raw;
    if spki.len() != 44 || !spki.starts_with(&ED25519_SPKI_PREFIX) {
        return Err("CSR public key is not Ed25519");
    }
    csr.verify_signature()
        .map_err(|_| "CSR signature verification failed")?;
    Ok(spki.to_vec())
}

// ---- `cloud.key.query` (§4, §4.4) -----------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyQueryAns {
    spki_b64: String,
}

/// REQ: CLD-902 (`spec/14` §4.4) — member handler for `cloud.key.query`. Refuses witnesses,
/// ephemeral pods, and non-primary callers; generates the node's Ed25519 cloud key if absent and
/// returns its DER `SubjectPublicKeyInfo`.
pub(crate) async fn answer_key_query(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.key.query body too large".to_owned());
    }
    tokio::task::spawn_blocking(move || {
        if sync::current_primary_epoch(&cluster, &peer).is_none() {
            return Err("only the current primary may query a member's cloud key".to_owned());
        }
        let id = identity_of(&src, &cluster)?;
        if !id.has_key() {
            id.generate_key().map_err(|e| e.to_string())?;
        }
        let spki = id.spki().map_err(|e| e.to_string())?;
        let ans = KeyQueryAns {
            spki_b64: b64().encode(&spki),
        };
        serde_json::to_vec(&ans).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("cloud key query worker failed: {e}"))?
}

/// REQ: CLD-902 (`spec/14` §4.4) — primary fan-out asking every other full member for its cloud
/// key concurrently with a 5-second total deadline. Members that answer with a valid Ed25519 SPKI
/// have `spki` populated; unreachable, slow, or older members keep `spki: None`.
pub(crate) async fn query_member_keys(cluster: &Arc<Cluster>, members: &mut [LinkMember]) {
    if members.is_empty() {
        return;
    }
    let reachable: std::collections::HashSet<String> =
        cluster.reachable_peers().into_iter().collect();
    let known: std::collections::HashMap<String, Vec<String>> = cluster
        .members()
        .into_iter()
        .map(|m| (m.node_id, m.features))
        .collect();

    let mut set = tokio::task::JoinSet::new();
    for (idx, member) in members.iter().enumerate() {
        if !reachable.contains(&member.id) {
            continue;
        }
        if known
            .get(&member.id)
            .is_some_and(|f| !gate::knows(f, Feature::Cloud))
        {
            continue;
        }
        let c = Arc::clone(cluster);
        let peer_id = member.id.clone();
        set.spawn(async move {
            let reply = c
                .call(&peer_id, CLOUD_KEY_QUERY, Vec::new(), KEY_QUERY_DEADLINE)
                .await;
            (idx, peer_id, reply)
        });
    }

    let deadline = tokio::time::Instant::now() + KEY_QUERY_DEADLINE;
    while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, set.join_next()).await {
        let Ok((idx, peer_id, reply)) = joined else {
            continue;
        };
        match reply {
            Ok(raw) => match serde_json::from_slice::<KeyQueryAns>(&raw)
                .ok()
                .and_then(|a| b64().decode(&a.spki_b64).ok())
            {
                Some(spki) if spki.len() == 44 && spki.starts_with(&ED25519_SPKI_PREFIX) => {
                    members[idx].spki = Some(spki);
                }
                _ => {
                    warn!(peer = %peer_id, "cloud: ignored malformed SPKI from cloud.key.query");
                }
            },
            Err(why) => {
                debug!(peer = %peer_id, "cloud: cloud.key.query failed (member listed without key): {why}");
            }
        }
    }
    set.abort_all();
}

// ---- `cloud.cert.relay` (§4, §4.1, §4.5) ----------------------------------------------------

/// Whether a member certificate request is for its first certificate (`MemberCertRequest`) or
/// for an expired certificate renewal through the primary (`CloudCertRenew` with countersign).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CertRelayPurpose {
    First,
    Renew,
}

impl CertRelayPurpose {
    fn to_proto(self) -> CountersignPurpose {
        match self {
            Self::First => CountersignPurpose::First,
            Self::Renew => CountersignPurpose::Renew,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CertRelayReq {
    pub(crate) purpose: CertRelayPurpose,
    pub(crate) node_id: String,
    pub(crate) csr_b64: String,
    #[serde(default)]
    pub(crate) node_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum CertRelayAns {
    Issued {
        chain_b64: Vec<String>,
        pins_json: String,
    },
    NotNow {
        reason: String,
    },
    Refused {
        refusal: String,
    },
    Rejected {
        reason: String,
    },
}

/// REQ: CLD-902 (`spec/14` §4, §4.5) — primary handler for `cloud.cert.relay`.
///
/// Verifies:
/// 1. mTLS peer `node_id` equals requested `req.node_id` (no spoofing);
/// 2. this node is the primary (or emergency primary) and `peer` is a full member in the registry;
/// 3. PKCS#10 CSR is Ed25519 and verifies under its own `member_spki`;
/// 4. this primary's cloud tunnel is up with `lease_status == "ok"` (else returns `NotNow`);
/// 5. signs a 10-minute `Countersign` and relays `MemberCertRequest` / `CloudCertRenew` up its
///    tunnel;
/// 6. verifies the returned chain against `member_spki` and primary's `PinSet` before returning it.
#[allow(clippy::too_many_lines)] // sequential security checks before signing and relaying
pub(crate) async fn answer_cert_relay(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.cert.relay body too large".to_owned());
    }
    let req: CertRelayReq =
        serde_json::from_slice(&body).map_err(|_| "bad cloud.cert.relay request".to_owned())?;

    // 1. Authenticated cluster mTLS identity must match the requested node ID.
    if peer != req.node_id {
        return encode_ans(&CertRelayAns::Rejected {
            reason: "authenticated cluster peer does not match requested node_id".to_owned(),
        });
    }
    let Some(node_id_bytes) = decode_hex_8(&req.node_id) else {
        return encode_ans(&CertRelayAns::Rejected {
            reason: "malformed node_id".to_owned(),
        });
    };

    // 2. Only the primary (holding a lease or emergency) countersigns, and only for full members.
    if sync::write_epoch(&cluster, true).is_err() {
        return encode_ans(&CertRelayAns::NotNow {
            reason: "this node is not the cluster primary".to_owned(),
        });
    }
    let c_check = Arc::clone(&cluster);
    let peer_check = peer.clone();
    let allowed = tokio::task::spawn_blocking(move || sync::is_full_member(&c_check, &peer_check))
        .await
        .map_err(|e| format!("cloud registry worker failed: {e}"))?;
    if !allowed {
        return encode_ans(&CertRelayAns::Rejected {
            reason:
                "only an active full member of the cluster registry may request a cloud certificate"
                    .to_owned(),
        });
    }

    // 3. Verify PKCS#10 Ed25519 CSR and extract `member_spki`.
    let Ok(csr_der) = b64().decode(&req.csr_b64) else {
        return encode_ans(&CertRelayAns::Rejected {
            reason: "CSR is not valid base64".to_owned(),
        });
    };
    let member_spki = match verify_ed25519_csr(&csr_der) {
        Ok(spki) => spki,
        Err(why) => {
            return encode_ans(&CertRelayAns::Rejected {
                reason: format!("invalid CSR: {why}"),
            });
        }
    };

    // 4. Primary's own tunnel must hold a confirmed lease (`lease_status == "ok"`).
    // When a newly linked primary just pushed `cloud_binding`, its own tunnel may still be
    // starting (`start_if_linked` runs right after `persist_link_success_online`) or completing
    // its first hello/heartbeat exchange. For initial member onboarding (`First`), wait briefly
    // (up to 3 s) before answering NotNow so replicas come online immediately instead of backing
    // off for 60 s. Renewals (`Renew`) return NotNow immediately so expired members fall back to
    // SelfBootstrap without delay.
    if req.purpose == CertRelayPurpose::First && !src.cloud.is_lease_ok() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !src.cloud.is_lease_ok() && tokio::time::Instant::now() < deadline {
            if sync::write_epoch(&cluster, true).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    if !src.cloud.is_lease_ok() {
        return encode_ans(&CertRelayAns::NotNow {
            reason: "primary cloud lease is not confirmed yet; retry after 60 s".to_owned(),
        });
    }

    // 5. Sign 10-minute countersignature and send request up primary's tunnel.
    let now = src.cloud.now_unix();
    let countersign = match src.cloud.sign_member_countersign(
        node_id_bytes,
        member_spki.clone(),
        req.purpose.to_proto(),
        now,
    ) {
        Ok(cs) => cs,
        Err(why) => return encode_ans(&CertRelayAns::NotNow { reason: why }),
    };

    let node_name = validate_node_name(&req.node_name).unwrap_or_default();
    let rx = match src.cloud.send_member_cert_relay(
        req.purpose,
        csr_der,
        countersign,
        node_name,
        node_id_bytes,
    ) {
        Ok(rx) => rx,
        Err(why) => return encode_ans(&CertRelayAns::NotNow { reason: why }),
    };

    let cert: CloudCert = match tokio::time::timeout(BROKER_CERT_ANSWER_TIMEOUT, rx).await {
        Ok(Ok(cert)) => cert,
        Ok(Err(_)) | Err(_) => {
            return encode_ans(&CertRelayAns::NotNow {
                reason: "timed out waiting for WrenDNS Cloud certificate answer".to_owned(),
            });
        }
    };

    // 6. Propagate broker refusal or verify returned chain against `member_spki` and primary pins.
    if !cert.refusal.is_empty() {
        src.cloud
            .api
            .update_member_state(&req.node_id, &cert.refusal);
        return encode_ans(&CertRelayAns::Refused {
            refusal: cert.refusal,
        });
    }

    let src_bg = Arc::clone(&src);
    let cluster_bg = Arc::clone(&cluster);
    let chain = cert.certificate_chain;
    let check_now = src.cloud.now_unix();
    let verified = tokio::task::spawn_blocking(move || -> Result<(Vec<String>, String), String> {
        let id = identity_of(&src_bg, &cluster_bg)?;
        let pins = id
            .load_pins()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "primary holds no tunnel CA pins".to_owned())?;
        if let Err(refusal) = check_chain(&chain, &member_spki, &pins, check_now) {
            src_bg.cloud.bump_cert_refused(refusal);
            return Err(format!(
                "broker returned certificate failing profile checks: {refusal}"
            ));
        }
        let pins_raw = pins.to_json().map_err(|e| e.to_string())?;
        let pins_json =
            String::from_utf8(pins_raw).map_err(|e| format!("non-UTF8 tunnel pins: {e}"))?;
        let chain_b64 = chain.iter().map(|c| b64().encode(c)).collect();
        Ok((chain_b64, pins_json))
    })
    .await
    .map_err(|e| format!("cloud verify worker failed: {e}"))?;

    match verified {
        Ok((chain_b64, pins_json)) => {
            src.cloud.api.update_member_state(&req.node_id, "issued");
            info!(
                member = %req.node_id,
                purpose = ?req.purpose,
                "cloud: relayed verified certificate chain to full member"
            );
            encode_ans(&CertRelayAns::Issued {
                chain_b64,
                pins_json,
            })
        }
        Err(why) => encode_ans(&CertRelayAns::Rejected { reason: why }),
    }
}

fn encode_ans(ans: &CertRelayAns) -> Result<Vec<u8>, String> {
    serde_json::to_vec(ans).map_err(|e| e.to_string())
}

// ---- Member certificate request retry state machine (`spec/14` §4.5) ------------------------

/// REQ: CLD-902 (`spec/14` §4.5) — deterministic retry rules for a member's `first` or relayed
/// `renew` certificate request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct CertRetryState {
    pub(crate) next_try_unix: u64,
    pub(crate) csr_refused_count: u8,
    pub(crate) wait_for_retry_now: bool,
    pub(crate) key_in_use: bool,
    pub(crate) last_refusal: Option<String>,
    pub(crate) last_error: Option<String>,
}

impl CertRetryState {
    /// True when the member is allowed to attempt a certificate relay at `now_unix`.
    #[must_use]
    pub(crate) fn can_try(&self, now_unix: u64) -> bool {
        !self.key_in_use && !self.wait_for_retry_now && now_unix >= self.next_try_unix
    }

    /// Primary answered "not now" (`lease_status != ok`): retry after 60 s (`spec/14` §4.5).
    pub(crate) fn record_not_now(&mut self, now_unix: u64, reason: &str) {
        self.next_try_unix = now_unix.saturating_add(RETRY_NOT_NOW_SECS);
        self.last_refusal = Some("not_now".to_owned());
        self.last_error = Some(reason.to_owned());
    }

    /// Broker answered `CloudCert.refusal` — applies exact `spec/14` §4.5 retry intervals.
    pub(crate) fn record_refusal(&mut self, refusal: &str, now_unix: u64) {
        self.last_refusal = Some(refusal.to_owned());
        match refusal {
            "issuance_held" => {
                self.next_try_unix = now_unix.saturating_add(RETRY_ISSUANCE_HELD_SECS);
                self.last_error = Some(
                    "certificate issuance is held past the daily cap; re-sending every 10 minutes or approve in the portal".to_owned(),
                );
            }
            "store_unavailable" => {
                self.next_try_unix = now_unix.saturating_add(RETRY_STORE_UNAVAILABLE_SECS);
                self.last_error = Some(
                    "WrenDNS Cloud could not record the certificate request (store_unavailable); retrying after 60 s".to_owned(),
                );
            }
            "countersign_refused" => {
                self.next_try_unix = now_unix.saturating_add(RETRY_COUNTERSIGN_REFUSED_SECS);
                self.last_error = Some(
                    "WrenDNS Cloud refused the countersignature (countersign_refused); retrying at most once an hour or use Retry now".to_owned(),
                );
            }
            "csr_refused" => {
                self.csr_refused_count = self.csr_refused_count.saturating_add(1);
                if self.csr_refused_count == 1 {
                    self.next_try_unix = now_unix.saturating_add(RETRY_CSR_REFUSED_SECS);
                    self.last_error = Some(
                        "WrenDNS Cloud refused the CSR (csr_refused); will rebuild the CSR once after 10 minutes".to_owned(),
                    );
                } else {
                    self.wait_for_retry_now = true;
                    self.last_error = Some(
                        "WrenDNS Cloud refused the rebuilt CSR a second time (csr_refused); use Retry now after resolving".to_owned(),
                    );
                }
            }
            "key_in_use" => {
                // REQ: CLD-902 (`spec/14` §4.5, §8.2) — NEVER auto-retry with the same key.
                self.key_in_use = true;
                self.wait_for_retry_now = true;
                self.last_error = Some(
                    "this node's cloud key is already in use elsewhere (key_in_use); use Make a new cloud key".to_owned(),
                );
            }
            other => {
                self.next_try_unix = now_unix.saturating_add(RETRY_CERT_REFUSED_SECS);
                self.last_error = Some(format!(
                    "WrenDNS Cloud refused the certificate request: unknown ({})",
                    shown(other)
                ));
            }
        }
    }

    /// Received certificate failed the node's own profile checks (§4.4, §4.5): retry >= 10 min.
    pub(crate) fn record_cert_refused(&mut self, reason: &str, now_unix: u64) {
        self.next_try_unix = now_unix.saturating_add(RETRY_CERT_REFUSED_SECS);
        self.last_refusal = Some("cert_refused".to_owned());
        self.last_error = Some(format!("refused received certificate ({reason})"));
    }

    /// Clears retry state on successful certificate issuance.
    pub(crate) fn record_success(&mut self) {
        *self = Self::default();
    }

    /// Admin clicked "Retry now": clears timed backoff and `csr_refused` pause, never `key_in_use`.
    /// Returns `true` if any pending retry gate was cleared.
    pub(crate) fn on_retry_now(&mut self) -> bool {
        if self.key_in_use {
            return false;
        }
        let had_gate =
            self.next_try_unix > 0 || self.wait_for_retry_now || self.last_refusal.is_some();
        self.next_try_unix = 0;
        self.wait_for_retry_now = false;
        self.csr_refused_count = 0;
        had_gate
    }

    /// Member replaced its cloud key: resets all retry state including `key_in_use`.
    pub(crate) fn on_new_key(&mut self) {
        *self = Self::default();
    }
}

/// Outcome of a member's [`request_cert_via_primary`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CertAcquireOutcome {
    Issued,
    NotNow(String),
    Refused(String),
    CertRefused(String),
    Unavailable(String),
}

/// REQ: CLD-902 (`spec/14` §4, §4.1, §4.5) — member-side flow requesting a `first` or expired
/// `renew` certificate through the primary over cluster mTLS, re-verifying the returned chain
/// against this member's own cloud key before storing pins and certificate.
#[allow(clippy::too_many_lines)] // full CSR -> RPC -> re-verify -> store -> start/reload lifecycle
pub(crate) async fn request_cert_via_primary(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    purpose: CertRelayPurpose,
    clock: &dyn Clock,
) -> CertAcquireOutcome {
    let now = clock.now_unix();
    let Some(primary) = sync::primary_of_highest(cluster) else {
        let msg = "no reachable primary to countersign cloud certificate".to_owned();
        src.cloud
            .with_member_retry(|st| st.record_not_now(now, &msg));
        return CertAcquireOutcome::Unavailable(msg);
    };

    let node_id = cluster.identity.meta.node_id.clone();
    let node_name =
        validate_node_name(&crate::http::node_name(&src.config.load())).unwrap_or_default();

    // Build a fresh PKCS#10 CSR from this member's cloud key (creating the key for `first` if absent).
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let node_id_bg = node_id.clone();
    let csr_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let id = identity_of(&src_bg, &cluster_bg)?;
        if !id.has_key() {
            if purpose == CertRelayPurpose::First {
                id.generate_key().map_err(|e| e.to_string())?;
            } else {
                return Err("member has no cloud key to renew".to_owned());
            }
        }
        id.csr(&node_id_bg).map_err(|e| e.to_string())
    })
    .await;
    let csr_der = match csr_res {
        Ok(Ok(csr)) => csr,
        Ok(Err(e)) => return CertAcquireOutcome::Unavailable(e),
        Err(e) => return CertAcquireOutcome::Unavailable(format!("CSR worker failed: {e}")),
    };

    let req = CertRelayReq {
        purpose,
        node_id,
        csr_b64: b64().encode(&csr_der),
        node_name,
    };
    let Ok(body) = serde_json::to_vec(&req) else {
        return CertAcquireOutcome::Unavailable("failed to encode cloud.cert.relay".to_owned());
    };
    let raw = match cluster
        .call(
            &primary.node_id,
            CLOUD_CERT_RELAY,
            body,
            CERT_RELAY_RPC_DEADLINE,
        )
        .await
    {
        Ok(r) => r,
        Err(why) => {
            src.cloud
                .with_member_retry(|st| st.record_not_now(now, &why));
            return CertAcquireOutcome::Unavailable(why);
        }
    };
    let Ok(ans) = serde_json::from_slice::<CertRelayAns>(&raw) else {
        let msg = "primary returned malformed cloud.cert.relay answer".to_owned();
        src.cloud
            .with_member_retry(|st| st.record_not_now(now, &msg));
        return CertAcquireOutcome::Unavailable(msg);
    };

    match ans {
        CertRelayAns::NotNow { reason } => {
            src.cloud
                .with_member_retry(|st| st.record_not_now(now, &reason));
            CertAcquireOutcome::NotNow(reason)
        }
        CertRelayAns::Refused { refusal } => {
            src.cloud
                .with_member_retry(|st| st.record_refusal(&refusal, now));
            CertAcquireOutcome::Refused(refusal)
        }
        CertRelayAns::Rejected { reason } => {
            src.cloud
                .with_member_retry(|st| st.record_cert_refused(&reason, now));
            CertAcquireOutcome::CertRefused(reason)
        }
        CertRelayAns::Issued {
            chain_b64,
            pins_json,
        } => {
            // Re-verify the chain against THIS member's own cloud key before storing anything.
            let pins = match PinSet::from_json(pins_json.as_bytes()) {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("invalid tunnel CA pins from primary: {e}");
                    src.cloud
                        .with_member_retry(|st| st.record_cert_refused(&msg, now));
                    return CertAcquireOutcome::CertRefused(msg);
                }
            };
            let mut chain = Vec::with_capacity(chain_b64.len());
            for item in &chain_b64 {
                if let Ok(der) = b64().decode(item) {
                    chain.push(der);
                } else {
                    let msg = "invalid base64 certificate in primary reply".to_owned();
                    src.cloud
                        .with_member_retry(|st| st.record_cert_refused(&msg, now));
                    return CertAcquireOutcome::CertRefused(msg);
                }
            }
            let src_bg = Arc::clone(src);
            let cluster_bg = Arc::clone(cluster);
            let verify_now = clock.now_unix();
            let stored = tokio::task::spawn_blocking(move || -> Result<(), IdentityError> {
                let id = identity_of(&src_bg, &cluster_bg)
                    .map_err(|_| IdentityError::Invalid("failed to open member identity"))?;
                let fixed = FixedClock(verify_now);
                // Check certificate against own key BEFORE touching disk pins or cert.
                id.check_certificate(&chain, &pins, &fixed)?;
                id.save_pins(&pins)?;
                id.store_certificate(&chain, &pins, &fixed)?;
                Ok(())
            })
            .await;
            match stored {
                Ok(Ok(())) => {
                    src.cloud.with_member_retry(CertRetryState::record_success);
                    // Start or hot-swap the member's tunnel immediately.
                    let cfg = src.config.load_full();
                    if src.cloud.is_linked() {
                        let _ = src.cloud.reload_cert_from_disk(&cfg).await;
                    } else {
                        src.cloud
                            .start_if_linked(src, &cfg, None, src.cloud.shutdown_watch());
                    }
                    info!(
                        purpose = ?purpose,
                        "cloud: stored verified member certificate from primary"
                    );
                    CertAcquireOutcome::Issued
                }
                Ok(Err(IdentityError::Certificate(refusal))) => {
                    src.cloud.bump_cert_refused(refusal);
                    let msg = refusal.to_string();
                    src.cloud
                        .with_member_retry(|st| st.record_cert_refused(&msg, now));
                    CertAcquireOutcome::CertRefused(msg)
                }
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    src.cloud
                        .with_member_retry(|st| st.record_cert_refused(&msg, now));
                    CertAcquireOutcome::CertRefused(msg)
                }
                Err(e) => {
                    let msg = format!("member certificate store worker failed: {e}");
                    src.cloud
                        .with_member_retry(|st| st.record_cert_refused(&msg, now));
                    CertAcquireOutcome::CertRefused(msg)
                }
            }
        }
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

// ---- `cloud.needs_new_key` & `Close{key_replaced}` (§4.4, §8.2) -----------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NeedsNewKeyReq {
    node_id: String,
    epoch: u64,
    seq: u64,
}

/// REQ: CLD-902 (`spec/14` §4.4) — primary notifies each full member listed in `needs_new_key`
/// immediately after linking (best-effort; members also observe `needs_new_key` in `binding.json`).
pub(crate) async fn notify_needs_new_key(
    cluster: &Arc<Cluster>,
    node_ids: &[String],
    epoch: u64,
    seq: u64,
) {
    if node_ids.is_empty() {
        return;
    }
    let reachable: std::collections::HashSet<String> =
        cluster.reachable_peers().into_iter().collect();
    for id in node_ids {
        if id == &cluster.identity.meta.node_id || !reachable.contains(id) {
            continue;
        }
        let Ok(body) = serde_json::to_vec(&NeedsNewKeyReq {
            node_id: id.clone(),
            epoch,
            seq,
        }) else {
            continue;
        };
        if let Err(why) = cluster
            .call(id, CLOUD_NEEDS_NEW_KEY, body, NEEDS_NEW_KEY_DEADLINE)
            .await
        {
            debug!(peer = %id, "cloud: needs_new_key notice failed (member will act from binding.json): {why}");
        }
    }
}

/// REQ: CLD-902 (`spec/14` §4.4) — member handler for `cloud.needs_new_key`. Accepts only from
/// the current primary, rotates this non-primary member's cloud key, and requests `first` through
/// the primary.
pub(crate) async fn answer_needs_new_key(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.needs_new_key body too large".to_owned());
    }
    let req: NeedsNewKeyReq =
        serde_json::from_slice(&body).map_err(|_| "bad cloud.needs_new_key request".to_owned())?;
    if req.node_id != cluster.identity.meta.node_id {
        return Err("cloud.needs_new_key target does not match this node".to_owned());
    }
    let c_check = Arc::clone(&cluster);
    let peer_check = peer.clone();
    let from_primary =
        tokio::task::spawn_blocking(move || sync::current_primary_epoch(&c_check, &peer_check))
            .await
            .map_err(|e| format!("cloud needs_new_key worker failed: {e}"))?
            .is_some();
    if !from_primary {
        return Err("only the current primary may deliver needs_new_key".to_owned());
    }
    if cluster.identity.meta.witness || cluster.is_ephemeral() {
        return Err("witness and ephemeral nodes do not hold cloud keys".to_owned());
    }
    if cluster.is_primary() {
        return Err("primary does not rotate its own key via needs_new_key".to_owned());
    }
    rotate_member_key_and_request_first(&src, &cluster, Some((req.epoch, req.seq))).await?;
    Ok(Vec::new())
}

/// Replaces a non-primary member's cloud key and requests `first` through the primary (`spec/14`
/// §4.4 `needs_new_key`, §8.2 `Close{key_replaced}`).
pub(crate) async fn rotate_member_key_and_request_first(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    binding_stamp: Option<(u64, u64)>,
) -> Result<(), String> {
    if let Some(stamp) = binding_stamp
        && !src.cloud.mark_needs_new_key_handled(stamp)
    {
        return Ok(());
    }
    let rot_guard = src.cloud.begin_key_rotation();
    src.cloud.stop().await;
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let id = identity_of(&src_bg, &cluster_bg)?;
        let _ = id.replace_key().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| format!("cloud key rotation worker failed: {e}"))??;
    drop(rot_guard);
    src.cloud.with_member_retry(CertRetryState::on_new_key);
    let clock = src.cloud.clock();
    let _ = request_cert_via_primary(src, cluster, CertRelayPurpose::First, clock.as_ref()).await;
    Ok(())
}

// ---- Binding-applied reactions (unlink, slug_moved, needs_new_key, member enrolment) --------

/// REQ: CLD-902 (`spec/14` §4.4, §9) — called on a full member whenever a newer `BindingFile` is
/// stored via `cloud.binding.push` or `cloud.binding.fetch`.
pub(crate) async fn handle_binding_applied(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    binding: &BindingFile,
) {
    // 1. Unlink marker propagation (§9 "Unlinking from the node").
    match binding.state.unlink {
        Some(UnlinkMarker {
            reason: UnlinkReason::Unlink,
        }) => {
            let src_bg = Arc::clone(src);
            let cluster_bg = Arc::clone(cluster);
            let now = src.cloud.now_unix();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(id) = identity_of(&src_bg, &cluster_bg) {
                    let mut reqs = id.load_requests().ok().flatten().unwrap_or_default();
                    if reqs.disconnect.is_none() {
                        reqs.disconnect = Some(PendingDisconnect {
                            reason: "unlink".to_owned(),
                            since_unix: now,
                        });
                        let _ = id.save_requests(&reqs);
                    }
                }
            })
            .await;
            if src.cloud.is_linked() {
                let _ = src.cloud.request_disconnect("unlink");
            } else {
                // If this member has a cert and isn't running its tunnel yet, start so it can send
                // Disconnect and receive broker confirmation before deleting its key.
                let cfg = src.config.load_full();
                src.cloud
                    .start_if_linked(src, &cfg, None, src.cloud.shutdown_watch());
            }
            return;
        }
        Some(UnlinkMarker {
            reason: UnlinkReason::SlugMoved,
        }) => {
            // Broker already denied every key of the cluster on move_applied: never send
            // Disconnect (§4.5, §9); stop any active tunnel.
            let hosted = src.cloud.hosted();
            src.cloud.stop().await;
            // REQ: CLD-926, CLD-930 — the names are the other cluster's now, and the certificates go.
            let dir = src.config.load().node.data_dir.as_str().to_owned();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(both) = hosted {
                    for h in &both {
                        h.files().keep_for(None);
                    }
                    return;
                }
                let dir = Path::new(&dir);
                for f in HostedFiles::both(dir) {
                    f.settle(dir, crate::pipeline::unix_now());
                }
            })
            .await;
            return;
        }
        None => {}
    }

    if cluster.is_primary() {
        return;
    }

    let me = cluster.identity.meta.node_id.as_str();
    // 2. If named in `needs_new_key`, rotate key and request `first` through primary.
    if binding.state.needs_new_key.iter().any(|id| id == me) {
        if let Err(why) =
            rotate_member_key_and_request_first(src, cluster, Some((binding.epoch, binding.seq)))
                .await
        {
            warn!("cloud: member needs_new_key rotation failed: {why}");
        }
        return;
    }

    // 3. Otherwise, if this member has no certificate yet, request `first` through primary.
    drive_member_background(src, cluster).await;
}

/// REQ: CLD-902 (`spec/14` §4.5, §9) — replica background pass run by `sync::run_once`:
/// * delivers any pending `slug_moved` marker saved in `requests.json` to the primary;
/// * if the binding has `unlink: Unlink`, ensures `Disconnect{unlink}` is queued;
/// * if the member is linked (`unlink: None`) and has no stored certificate yet, drives `first`
///   certificate acquisition through the primary obeying [`CertRetryState`].
pub(crate) async fn drive_member_background(src: &Arc<Sources>, cluster: &Arc<Cluster>) {
    if cluster.is_primary() || src.cloud.is_rotating_key() {
        return;
    }
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let state = tokio::task::spawn_blocking(move || {
        let id = identity_of(&src_bg, &cluster_bg).ok()?;
        let binding = id.load_binding().ok().flatten();
        let has_cert = id.load_chain().ok().flatten().is_some();
        let reqs = id.load_requests().ok().flatten();
        Some((binding, has_cert, reqs))
    })
    .await
    .ok()
    .flatten();

    let Some((binding, has_cert, reqs)) = state else {
        return;
    };

    // Deliver any persisted `slug_moved` marker once the primary is reachable again (§4.5).
    if let (Some(b), Some(r)) = (&binding, &reqs)
        && r.slug_moved.is_some()
        && !matches!(
            b.state.unlink,
            Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved
            })
        )
        && sync::report_slug_moved(
            src,
            cluster,
            &b.state.binding.tenant_id,
            &b.state.binding.slug,
        )
        .await
        .is_ok()
    {
        let src_bg = Arc::clone(src);
        let cluster_bg = Arc::clone(cluster);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(id) = identity_of(&src_bg, &cluster_bg)
                && let Ok(Some(mut r)) = id.load_requests()
            {
                r.slug_moved = None;
                let _ = id.save_requests(&r);
            }
        })
        .await;
    }

    let Some(binding) = binding else {
        return;
    };
    if binding.state.unlink.is_some() {
        return;
    }
    if has_cert {
        if !src.cloud.is_linked() {
            let cfg = src.config.load_full();
            src.cloud
                .start_if_linked(src, &cfg, None, src.cloud.shutdown_watch());
        }
        return;
    }

    let now = src.cloud.now_unix();
    let should_try = src.cloud.with_member_retry(|st| st.can_try(now));
    if should_try {
        let clock = src.cloud.clock();
        let _ =
            request_cert_via_primary(src, cluster, CertRelayPurpose::First, clock.as_ref()).await;
    }
}

// ---- Registry member removal hook (§4.5, §9) ------------------------------------------------

/// REQ: CLD-902 (`spec/14` §4.5, §9; T36.5 AC 3/4) — called on the primary immediately after a
/// full member is removed from the cluster registry. Records the removal in `cloud_binding` and
/// sends `MemberRemoved` up the primary's tunnel at once so the broker closes the removed member's
/// tunnel within 5 s.
pub(crate) async fn on_registry_member_removed(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    removed_node_id: &str,
) {
    let Some(node_id_bytes) = decode_hex_8(removed_node_id) else {
        return;
    };
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let is_linked = tokio::task::spawn_blocking(move || {
        identity_of(&src_bg, &cluster_bg)
            .ok()
            .and_then(|id| id.load_binding().ok().flatten())
            .is_some_and(|b| b.state.unlink.is_none())
    })
    .await
    .unwrap_or(false);
    if !is_linked {
        return;
    }

    let target = removed_node_id.to_owned();
    let meta = CommitMeta {
        actor: Actor::system("cloud"),
        action: "cloud.member_removed",
        detail: serde_json::json!({ "nodeId": target }),
        allow_emergency: true,
    };
    if let Err(why) = sync::commit_binding(src, cluster, meta, move |cur| {
        let Some(cur) = cur else {
            return Ok(None);
        };
        let mut next = cur.clone();
        if let Some(existing) = next.removals.iter_mut().find(|r| r.node_id == target) {
            existing.latest_answer = None;
        } else {
            next.removals.push(Removal {
                node_id: target,
                latest_answer: None,
            });
        }
        Ok(Some(next))
    })
    .await
    {
        warn!(
            node_id = %removed_node_id,
            "cloud: failed to record member removal in cloud_binding: {why}"
        );
    }

    if let Err(why) = src.cloud.send_member_removed(node_id_bytes) {
        warn!(
            node_id = %removed_node_id,
            "cloud: could not send MemberRemoved immediately (will retry on next tunnel): {why}"
        );
    } else {
        info!(
            node_id = %removed_node_id,
            "cloud: queued MemberRemoved immediately after cluster registry removal"
        );
    }
}
