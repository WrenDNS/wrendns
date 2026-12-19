// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (T31.24, the companion's own HTTPS origin; owner decision 2026-12-18;
//! design `docs/design/companion-plugins.md` section 7.14, contract v1) - the certificate the
//! companion serves: the operator's PEM files (`--tls-cert`, `--tls-key`), re-read when either
//! file's content changes (checked every 30 s by a SHA-256 of each file's bytes, so a renewal that
//! lands within the same mtime tick with the same length is still seen, as the node's #333 fix
//! does). New handshakes take the new pair; established connections keep theirs. A new pair that
//! does not load (a broken file, a key that does not match) keeps the previous one and is logged
//! once per distinct content.
//!
//! Every rustls configuration of the companion takes its crypto provider from [`provider`], so a
//! switch of the provider (ring today) is a one-line change.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use ring::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::http::ct_eq;
use crate::signin::tls::tlv;

/// How often the files are checked for a change.
pub const RELOAD_EVERY: Duration = Duration::from_secs(30);
/// Under this many days to the certificate's end, the status and the health say so.
pub const WARN_DAYS: i64 = 14;
/// The ALPN protocols the listener offers, in order of preference.
pub const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The crypto provider of every TLS configuration in the companion (server, node client, member
/// client, health probe). The one place to change it.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// What a reload check compares: the SHA-256 of each file's bytes (`None`: unreadable).
type Stamp = [Option<[u8; 32]>; 2];

fn sha(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

fn stamp_of(cert: &Path, key: &Path) -> Stamp {
    let one = |p: &Path| std::fs::read(p).ok().map(|b| sha(&Zeroizing::new(b)));
    [one(cert), one(key)]
}

struct Loaded {
    key: Arc<CertifiedKey>,
    stamp: Stamp,
    /// The leaf's `notAfter`, Unix seconds.
    not_after: Option<i64>,
}

/// The served certificate and key, reloadable.
pub struct CertStore {
    cert: PathBuf,
    key: PathBuf,
    provider: Arc<CryptoProvider>,
    current: RwLock<Arc<Loaded>>,
    /// The content of the last pair that failed to load: it is not tried (or logged) again.
    bad: Mutex<Option<Stamp>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("cert", &self.cert)
            .field("not_after", &self.not_after())
            .finish_non_exhaustive()
    }
}

/// How the certificate stands, for the status and the health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertView {
    /// RFC 3339, UTC.
    pub not_after: String,
    pub days_left: i64,
    /// Under [`WARN_DAYS`] days left.
    pub expiring_soon: bool,
    pub expired: bool,
}

impl CertStore {
    /// Loads `cert` (a PEM chain, leaf first) and `key` (PEM PKCS#8, PKCS#1 or SEC1).
    pub fn load(cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Result<Arc<Self>, String> {
        let (cert, key) = (cert.into(), key.into());
        let provider = provider();
        let loaded = read(&cert, &key, &provider)?;
        Ok(Arc::new(Self {
            cert,
            key,
            provider,
            current: RwLock::new(Arc::new(loaded)),
            bad: Mutex::new(None),
        }))
    }

    fn get(&self) -> Arc<Loaded> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Re-reads the pair if either file's content changed. `Ok(true)`: a new pair is served.
    /// `Err`: the new content does not load and the previous pair stays; the same content is not
    /// tried again (so it is reported once).
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let now = stamp_of(&self.cert, &self.key);
        if now == self.get().stamp {
            return Ok(false);
        }
        let mut bad = self.bad.lock().unwrap_or_else(PoisonError::into_inner);
        if bad.as_ref() == Some(&now) {
            return Ok(false);
        }
        match read(&self.cert, &self.key, &self.provider) {
            Ok(loaded) => {
                *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(loaded);
                *bad = None;
                Ok(true)
            }
            Err(e) => {
                *bad = Some(now);
                Err(e)
            }
        }
    }

    /// The certificate file (for logs).
    pub fn cert_path(&self) -> &Path {
        &self.cert
    }

    /// The served leaf certificate (DER).
    pub fn leaf(&self) -> Option<CertificateDer<'static>> {
        self.get().key.cert.first().cloned()
    }

    /// The served leaf's `notAfter`, Unix seconds.
    pub fn not_after(&self) -> Option<i64> {
        self.get().not_after
    }

    /// The certificate's end and how near it is, at `now` (Unix seconds).
    pub fn view(&self, now: i64) -> Option<CertView> {
        self.not_after().map(|na| view_of(na, now))
    }

    /// The listener's configuration: TLS 1.2 and 1.3 (the provider's safe defaults), no client
    /// certificate, ALPN `h2` and `http/1.1`, the certificate from this store at each handshake.
    pub fn server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>, String> {
        let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(cfg))
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.get().key))
    }
}

/// The view of a certificate ending at `not_after`, at `now`.
pub fn view_of(not_after: i64, now: i64) -> CertView {
    let left = not_after - now;
    let days_left = left.div_euclid(86_400);
    CertView {
        not_after: crate::signin::routes::rfc3339(not_after),
        days_left,
        expiring_soon: left < WARN_DAYS * 86_400,
        expired: left <= 0,
    }
}

/// The certificates of a PEM text (leaf first).
pub fn pem_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let chain = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if chain.is_empty() {
        return Err("no certificate in it".into());
    }
    Ok(chain)
}

fn read(cert: &Path, key: &Path, provider: &CryptoProvider) -> Result<Loaded, String> {
    let at = |p: &Path, e: &dyn std::fmt::Display| format!("{}: {e}", p.display());
    // One read of each file: the stamp and the parsed pair come from the same bytes, so a
    // change while reading is seen by the next check.
    let cb = std::fs::read(cert).map_err(|e| at(cert, &e))?;
    let kb = Zeroizing::new(std::fs::read(key).map_err(|e| at(key, &e))?);
    let stamp = [Some(sha(&cb)), Some(sha(&kb))];
    let chain = pem_chain(&cb).map_err(|e| at(cert, &e))?;
    let not_after = chain.first().and_then(|c| not_after_of(c));
    let key_der = PrivateKeyDer::from_pem_slice(&kb).map_err(|e| at(key, &e))?;
    let certified = CertifiedKey::from_der(chain, key_der, provider).map_err(|e| {
        at(
            key,
            &format!("does not match the certificate or is not supported: {e}"),
        )
    })?;
    Ok(Loaded {
        key: Arc::new(certified),
        stamp,
        not_after,
    })
}

/// Checks the files every `every`; logs a reload, a refused new pair (once per content), and a
/// certificate under [`WARN_DAYS`] days from its end (at most once a day).
pub fn watch(store: Arc<CertStore>, every: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        let mut warned_day = None;
        loop {
            match store.reload_if_changed() {
                Ok(true) => tracing::info!(
                    cert = %store.cert_path().display(),
                    not_after = store.not_after().map(crate::signin::routes::rfc3339),
                    "the TLS certificate was reloaded"
                ),
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    "the new TLS certificate or key does not load, the previous pair is still served: {e}"
                ),
            }
            let now = crate::signin::now_secs();
            if let Some(v) = store.view(now)
                && v.expiring_soon
                && warned_day != Some(now / 86_400)
            {
                warned_day = Some(now / 86_400);
                tracing::warn!(
                    not_after = %v.not_after,
                    days_left = v.days_left,
                    "the TLS certificate ends soon: renew it (the companion reloads it within 30 s)"
                );
            }
            tick.tick().await;
        }
    })
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// An X.509 `Time` (`UTCTime` `YYMMDDHHMMSSZ` or `GeneralizedTime` `YYYYMMDDHHMMSSZ`) as Unix
/// seconds.
#[allow(clippy::many_single_char_names)] // year, month, day, hour, minute, second
fn x509_time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i64>().ok());
    let (year, rest) = match (tag, s.len()) {
        (0x17, 12) => {
            let yy = n(0..2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        (0x18, 14) => (n(0..4)?, 4),
        _ => return None,
    };
    let (mo, d) = (n(rest..rest + 2)?, n(rest + 2..rest + 4)?);
    let (h, mi, se) = (
        n(rest + 4..rest + 6)?,
        n(rest + 6..rest + 8)?,
        n(rest + 8..rest + 10)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// The `notAfter` of a certificate (DER), Unix seconds, by walking `Certificate` ->
/// `tbsCertificate` -> `validity`.
pub fn not_after_of(cert: &[u8]) -> Option<i64> {
    let (0x30, _, cert, _) = tlv(cert)? else {
        return None;
    };
    let (0x30, _, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.3;
    }
    // serialNumber, signature, issuer.
    for want in [0x02u8, 0x30, 0x30] {
        let (tag, _, _, r) = tlv(rest)?;
        if tag != want {
            return None;
        }
        rest = r;
    }
    let (0x30, _, validity, _) = tlv(rest)? else {
        return None;
    };
    let (_, _, _, after) = tlv(validity)?;
    let (tag, _, v, _) = tlv(after)?;
    x509_time(tag, v)
}

/// A verifier that accepts exactly one leaf certificate (by its DER bytes), whatever the name,
/// with the handshake's signatures checked by the provider: the health probe's pin to the
/// certificate the companion serves. Nothing else is accepted; verification is never turned off.
#[derive(Debug)]
struct LeafPin {
    leaf: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LeafPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if ct_eq(end_entity.as_ref(), &self.leaf) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the served certificate is not the one in the configured certificate file".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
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
        verify_tls13_signature(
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

/// A client configuration that trusts only `leaf` (DER), offering `http/1.1`.
pub fn pinned_client(leaf: &[u8]) -> Result<Arc<ClientConfig>, String> {
    let provider = provider();
    let verifier = LeafPin {
        leaf: leaf.to_vec(),
        provider: provider.clone(),
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
