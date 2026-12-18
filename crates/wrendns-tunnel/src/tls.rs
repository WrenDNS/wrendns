// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.1, §2.1.1) — the tunnel's TLS: 1.3 only, ALPN `wrendns-tunnel/1`
//! alone, the suite order by CPU capability, no resumption, and the tunnel CA pinned by its
//! public key (Ed25519 or ECDSA P-256) with a backup key and a signed rollover.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use prost::Message;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as tls_provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedCipherSuite};
use serde::{Deserialize, Serialize};
use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ED25519};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::proto::{CaRollover, CaRolloverSigned};

/// The one ALPN value the tunnel offers and accepts (§2.2).
pub const ALPN: &[u8] = b"wrendns-tunnel/1";
/// The domain of the rollover signature (§2.1.1).
pub const ROLLOVER_DOMAIN: &[u8] = b"wrendns-tunnel-ca-rollover-v1";
/// An announcement's `not_before` is at least this long after `issued` (§2.1.1).
pub const ROLLOVER_NOTICE_SECS: u64 = 30 * 24 * 3600;

/// The type of a tunnel CA key (§2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    P256,
}

/// A parsed tunnel CA public key: the DER SPKI and the raw key the signature check needs.
#[derive(Clone, PartialEq, Eq)]
pub struct CaKey {
    spki: Vec<u8>,
    kind: KeyType,
    raw: Vec<u8>,
}

impl std::fmt::Debug for CaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CaKey({:?} {})", self.kind, &hex(&self.pin_hash())[..16])
    }
}

impl CaKey {
    /// Parses a DER SubjectPublicKeyInfo: Ed25519 or ECDSA P-256 only; anything else (RSA, other
    /// curves, trailing bytes) is refused.
    pub fn from_spki(der: &[u8]) -> Result<Self, &'static str> {
        let (rest, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|_| "not a SPKI")?;
        if !rest.is_empty() {
            return Err("trailing bytes after the SPKI");
        }
        let alg = &spki.algorithm;
        let data = spki.subject_public_key.data.as_ref();
        if alg.algorithm == OID_SIG_ED25519 {
            if alg.parameters.is_some() || data.len() != 32 {
                return Err("malformed Ed25519 key");
            }
            return Ok(Self {
                spki: der.to_vec(),
                kind: KeyType::Ed25519,
                raw: data.to_vec(),
            });
        }
        if alg.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY {
            let curve = alg
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .ok_or("EC key without a curve")?;
            if curve == OID_EC_P256 && data.len() == 65 && data[0] == 0x04 {
                return Ok(Self {
                    spki: der.to_vec(),
                    kind: KeyType::P256,
                    raw: data.to_vec(),
                });
            }
            return Err("EC key that is not P-256");
        }
        Err("key type is neither Ed25519 nor ECDSA P-256")
    }

    /// The DER SPKI.
    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The key's type.
    #[must_use]
    pub fn kind(&self) -> KeyType {
        self.kind
    }

    /// SHA-256 of the SPKI DER (the `pin-sha256` form of RFC 7469 §2.4).
    #[must_use]
    pub fn pin_hash(&self) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, &self.spki);
        let mut o = [0u8; 32];
        o.copy_from_slice(d.as_ref());
        o
    }

    /// Verifies `sig` over `msg` in the key's own algorithm: Ed25519 (64 bytes) or ECDSA P-256 with
    /// SHA-256 in the fixed-length `r || s` form (64 bytes, never DER). C12: `ring`'s
    /// `ECDSA_P256_SHA256_FIXED`.
    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != 64 {
            return false;
        }
        let alg: &dyn ring::signature::VerificationAlgorithm = match self.kind {
            KeyType::Ed25519 => &ring::signature::ED25519,
            KeyType::P256 => &ring::signature::ECDSA_P256_SHA256_FIXED,
        };
        ring::signature::UnparsedPublicKey::new(alg, &self.raw)
            .verify(msg, sig)
            .is_ok()
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// A rollover announcement waiting for its `not_before`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub key: CaKey,
    pub not_before: u64,
    /// The backup key that takes the backup slot when this key becomes current.
    pub backup_after: Option<CaKey>,
}

/// Why an announcement was ignored (counted, §14.5); the pins stay as they were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RolloverIgnored {
    #[error("signature is not 64 bytes")]
    SigLength,
    #[error("signature does not verify under the current pin")]
    BadSignature,
    #[error("signed bytes do not decode")]
    Undecodable,
    #[error("a key that is neither Ed25519 nor ECDSA P-256")]
    KeyType,
    #[error("seq is not above the last accepted")]
    Seq,
    #[error("not_before is under 30 days after issued")]
    Notice,
    #[error(
        "the announced key is the current one, but a backup pin exists (no promotion happened)"
    )]
    BackupPresent,
}

/// What an announcement that was not ignored did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rollover {
    /// The announcement was new: the pins changed (a pending key, or the backup of a recovery).
    Applied,
    /// Its `seq` equals the last accepted `seq`: the broker repeats the announcement in every
    /// `BrokerHello` until the next one supersedes it, and there is no acknowledgement. Nothing
    /// changes and nothing is counted or logged as a fault (§2.1.1, ADR-1117 p58).
    Repeat,
}

/// Which pin a broker chain matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Current,
    Backup,
    Pending(usize),
}

/// The tunnel CA pins and their rollover state (§2.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinSet {
    pub current: CaKey,
    pub backup: Option<CaKey>,
    pub pending: Vec<Pending>,
    /// The highest announcement `seq` accepted.
    pub last_seq: u64,
}

#[derive(Serialize, Deserialize)]
struct PinFile {
    current_spki: String,
    #[serde(default)]
    backup_spki: String,
    #[serde(default)]
    pending: Vec<PendingFile>,
    #[serde(default)]
    seq: u64,
}

#[derive(Serialize, Deserialize)]
struct PendingFile {
    spki: String,
    not_before: u64,
    #[serde(default)]
    backup_spki: String,
}

impl PinSet {
    /// A set from the two keys delivered at linking.
    #[must_use]
    pub fn new(current: CaKey, backup: Option<CaKey>) -> Self {
        Self {
            current,
            backup,
            pending: vec![],
            last_seq: 0,
        }
    }

    /// Reads `<data_dir>/cloud/tunnel-ca.json`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read(path).map_err(|e| e.to_string())?;
        Self::from_json(&raw)
    }

    /// Parses the JSON form written by [`PinSet::to_json`].
    pub fn from_json(raw: &[u8]) -> Result<Self, String> {
        let f: PinFile = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
        let key = |s: &str| -> Result<CaKey, String> {
            CaKey::from_spki(&unhex(s).ok_or("bad hex")?).map_err(str::to_owned)
        };
        let opt = |s: &str| -> Result<Option<CaKey>, String> {
            if s.is_empty() {
                Ok(None)
            } else {
                key(s).map(Some)
            }
        };
        let mut pending = Vec::new();
        for p in &f.pending {
            pending.push(Pending {
                key: key(&p.spki)?,
                not_before: p.not_before,
                backup_after: opt(&p.backup_spki)?,
            });
        }
        Ok(Self {
            current: key(&f.current_spki)?,
            backup: opt(&f.backup_spki)?,
            pending,
            last_seq: f.seq,
        })
    }

    /// The file's JSON form, as [`PinSet::save`] writes it.
    pub fn to_json(&self) -> std::io::Result<Vec<u8>> {
        let f = PinFile {
            current_spki: hex(self.current.spki()),
            backup_spki: self
                .backup
                .as_ref()
                .map(|k| hex(k.spki()))
                .unwrap_or_default(),
            pending: self
                .pending
                .iter()
                .map(|p| PendingFile {
                    spki: hex(p.key.spki()),
                    not_before: p.not_before,
                    backup_spki: p
                        .backup_after
                        .as_ref()
                        .map(|k| hex(k.spki()))
                        .unwrap_or_default(),
                })
                .collect(),
            seq: self.last_seq,
        };
        serde_json::to_vec_pretty(&f).map_err(std::io::Error::other)
    }

    /// Writes the file atomically (a new, uniquely named temporary file, owner-only on Unix from
    /// the first byte, then rename and a directory sync).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let json = self.to_json()?;
        let tmp = path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.mode(0o600);
        }
        let written = o.open(&tmp).and_then(|mut file| {
            file.write_all(&json)?;
            file.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && let Ok(d) = std::fs::File::open(parent)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// The keys a broker chain may be anchored at right now: the current key, the backup, and the
    /// pending keys whose `not_before` has passed (§2.1.1).
    #[must_use]
    pub fn accepted(&self, now_unix: u64) -> Vec<(Slot, CaKey)> {
        let mut v = vec![(Slot::Current, self.current.clone())];
        if let Some(b) = &self.backup {
            v.push((Slot::Backup, b.clone()));
        }
        for (i, p) in self.pending.iter().enumerate() {
            if now_unix >= p.not_before {
                v.push((Slot::Pending(i), p.key.clone()));
            }
        }
        v
    }

    /// Verifies and stores a rollover announcement (§2.1.1). The signature is checked by the key
    /// type of the **current pin**, before `signed` is parsed; any failure leaves the pins as they
    /// are and is the caller's to count.
    pub fn apply_rollover(&mut self, r: &CaRollover) -> Result<Rollover, RolloverIgnored> {
        if r.sig.len() != 64 {
            return Err(RolloverIgnored::SigLength);
        }
        let mut msg = Vec::with_capacity(ROLLOVER_DOMAIN.len() + 1 + r.signed.len());
        msg.extend_from_slice(ROLLOVER_DOMAIN);
        msg.push(0);
        msg.extend_from_slice(&r.signed);
        if !self.current.verify(&msg, &r.sig) {
            return Err(RolloverIgnored::BadSignature);
        }
        let s = CaRolloverSigned::decode(r.signed.as_slice())
            .map_err(|_| RolloverIgnored::Undecodable)?;
        let new = CaKey::from_spki(&s.new_spki).map_err(|_| RolloverIgnored::KeyType)?;
        let backup = CaKey::from_spki(&s.new_backup_spki).map_err(|_| RolloverIgnored::KeyType)?;
        if s.seq == 0 || s.seq < self.last_seq {
            return Err(RolloverIgnored::Seq);
        }
        if s.seq == self.last_seq {
            // A repeat of the announcement already accepted (§2.1.1, ADR-1117 p58): a no-op, not a
            // fault, whatever it carries.
            return Ok(Rollover::Repeat);
        }
        if new == self.current {
            // The recovery announcement after a promotion: nothing is pending, `not_before` is not
            // checked (it governs only when a new current key may be accepted), and the announced
            // backup is the backup pin at once. Only while the node has no backup pin, which is the
            // state right after a promotion under the backup key (§2.1.1, ADR-1117 p58): with a
            // backup present, a stolen current key could otherwise replace the offline backup pin
            // without the 30 days' notice.
            if self.backup.is_some() {
                return Err(RolloverIgnored::BackupPresent);
            }
            self.backup = Some(backup);
            self.last_seq = s.seq;
            return Ok(Rollover::Applied);
        }
        if s.not_before < s.issued.saturating_add(ROLLOVER_NOTICE_SECS) {
            return Err(RolloverIgnored::Notice);
        }
        if !self.pending.iter().any(|p| p.key == new) {
            self.pending.push(Pending {
                key: new,
                not_before: s.not_before,
                backup_after: Some(backup),
            });
        }
        self.last_seq = s.seq;
        Ok(Rollover::Applied)
    }

    /// Called after the first successful connection under `slot` (§2.1.1). A connection under the
    /// backup key promotes it: it becomes the current pin, the old key and every pending key are
    /// dropped, and there is no backup until an announcement gives one. A connection under a
    /// pending key makes it current, drops the old one and takes the announced backup.
    pub fn connected_under(&mut self, slot: Slot) {
        match slot {
            Slot::Current => {}
            Slot::Backup => {
                if let Some(b) = self.backup.take() {
                    self.current = b;
                    self.pending.clear();
                }
            }
            Slot::Pending(i) => {
                if i < self.pending.len() {
                    let p = self.pending.remove(i);
                    self.current = p.key;
                    self.backup = p.backup_after.or(self.backup.take());
                    // Keys announced before this one are older than it; drop them.
                    self.pending.retain(|q| q.not_before > p.not_before);
                }
            }
        }
    }
}

/// What the verifier learned about the last handshake (read after it).
#[derive(Debug, Default)]
pub struct VerifyOutcome {
    matched: Mutex<Option<Slot>>,
    untrusted: AtomicBool,
}

impl VerifyOutcome {
    /// The pin the broker's chain matched, if the handshake got that far.
    #[must_use]
    pub fn matched(&self) -> Option<Slot> {
        self.matched.lock().ok().and_then(|g| *g)
    }

    /// Whether the broker's chain failed the pin check (`cloud_tunnel_untrusted`).
    #[must_use]
    pub fn untrusted(&self) -> bool {
        self.untrusted.load(Ordering::Relaxed)
    }
}

/// Verifies the broker by the pinned tunnel CA key, as the cluster's `PinnedCa` does by
/// fingerprint: the CA certificate must be in the chain the broker sends and its public key must
/// be one of the accepted pins; WebPKI path validation of the leaf for `tunnel.<suffix>` follows,
/// dates included.
#[derive(Debug)]
pub struct TunnelVerifier {
    accepted: Vec<(Slot, CaKey)>,
    provider: Arc<CryptoProvider>,
    outcome: Arc<VerifyOutcome>,
}

impl TunnelVerifier {
    /// A verifier for one dial.
    #[must_use]
    pub fn new(
        accepted: Vec<(Slot, CaKey)>,
        provider: Arc<CryptoProvider>,
    ) -> (Arc<Self>, Arc<VerifyOutcome>) {
        let outcome = Arc::new(VerifyOutcome::default());
        (
            Arc::new(Self {
                accepted,
                provider,
                outcome: Arc::clone(&outcome),
            }),
            outcome,
        )
    }

    fn pin_of(&self, cert: &CertificateDer<'_>) -> Option<Slot> {
        let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
        let spki = c.tbs_certificate.subject_pki.raw;
        self.accepted
            .iter()
            .find(|(_, k)| k.spki() == spki)
            .map(|(s, _)| *s)
    }
}

impl ServerCertVerifier for TunnelVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fail = |why: &str| {
            self.outcome.untrusted.store(true, Ordering::Relaxed);
            Err(rustls::Error::General(why.into()))
        };
        let mut last: Option<rustls::Error> = None;
        let mut any = false;
        for ca in intermediates {
            let Some(slot) = self.pin_of(ca) else {
                continue;
            };
            any = true;
            let mut roots = RootCertStore::empty();
            if roots.add(ca.clone().into_owned()).is_err() {
                continue;
            }
            let v = WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&self.provider),
            )
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
            match v.verify_server_cert(end_entity, &[], server_name, ocsp, now) {
                Ok(ok) => {
                    if let Ok(mut g) = self.outcome.matched.lock() {
                        *g = Some(slot);
                    }
                    return Ok(ok);
                }
                Err(e) => last = Some(e),
            }
        }
        if any {
            self.outcome.untrusted.store(true, Ordering::Relaxed);
            return Err(
                last.unwrap_or_else(|| rustls::Error::General("tunnel chain refused".into()))
            );
        }
        fail("the broker's chain is under no pinned tunnel CA key")
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 is not used on the tunnel".into(),
        ))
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
        // Ed25519 and ECDSA P-256 for the broker's chain (§2.1.1).
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ]
    }
}

/// Whether this CPU has AES instructions (§2.1). Where the question has no answer (other
/// architectures) the provider's default order is kept.
#[must_use]
pub fn cpu_has_aes() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        true
    }
}

/// The crypto provider with its TLS 1.3 suites in the order of §2.1: ChaCha20-Poly1305 first when
/// the CPU has no AES instructions, otherwise the provider's default order.
#[must_use]
pub fn provider(has_aes: bool) -> Arc<CryptoProvider> {
    use tls_provider::cipher_suite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    };
    let mut p = tls_provider::default_provider();
    p.cipher_suites = if has_aes {
        vec![
            TLS13_AES_256_GCM_SHA384,
            TLS13_AES_128_GCM_SHA256,
            TLS13_CHACHA20_POLY1305_SHA256,
        ]
    } else {
        vec![
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_256_GCM_SHA384,
            TLS13_AES_128_GCM_SHA256,
        ]
    };
    Arc::new(p)
}

/// The name of a suite for `cloud_status`.
#[must_use]
pub fn suite_name(s: SupportedCipherSuite) -> String {
    format!("{:?}", s.suite())
}

/// The node's client config for the tunnel (§2.1): TLS 1.3 only, ALPN `wrendns-tunnel/1` alone,
/// no resumption (so no pre-shared key is offered), no early data, the node's cloud certificate
/// for client authentication, and the broker verified by [`TunnelVerifier`].
pub fn client_config(
    verifier: Arc<TunnelVerifier>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    has_aes: bool,
) -> Result<ClientConfig, rustls::Error> {
    let mut c = ClientConfig::builder_with_provider(provider(has_aes))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    c.resumption = Resumption::disabled();
    c.enable_early_data = false;
    c.enable_sni = true;
    Ok(c)
}

/// The node's cloud certificate file, `<data_dir>/cloud/cloud-cert.json` (ADR-1120 point 3): the
/// format number and the chain as base64 of DER, the leaf first. The wrendns binary writes it and
/// this reader loads it, so the two meet in one test there.
#[derive(serde::Deserialize)]
struct CertFile {
    format: u32,
    chain: Vec<String>,
}

/// The one format number of the certificate file.
pub const CERT_FILE_FORMAT: u32 = 1;

/// Reads the node's cloud certificate chain from `cloud-cert.json` and its key from `cloud-key.der`
/// (a PKCS#8 document), the files the node's identity module writes (spec/14 §4.4, ADR-1120
/// point 3). REQ: CLD-902.
pub fn load_identity(
    cert_json: &Path,
    key_der: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    use base64::Engine as _;
    let raw = std::fs::read(cert_json).map_err(|e| e.to_string())?;
    let f: CertFile = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if f.format != CERT_FILE_FORMAT {
        return Err("unknown certificate file format".into());
    }
    if f.chain.is_empty() || f.chain.len() > 4 {
        return Err("the chain has no certificate or too many".into());
    }
    let chain = f
        .chain
        .iter()
        .map(|c| {
            base64::engine::general_purpose::STANDARD
                .decode(c)
                .map(CertificateDer::from)
                .map_err(|_| "a certificate is not base64".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let key = std::fs::read(key_der).map_err(|e| e.to_string())?;
    Ok((
        chain,
        PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key)),
    ))
}
