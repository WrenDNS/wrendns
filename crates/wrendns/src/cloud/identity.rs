// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; spec/14 §4 "Keys", §2.1.1; ADR-1048 points 1 and 2; ADR-1119 points 2
//! and 5) — the node's cloud identity files under `<data_dir>/cloud/`.
//!
//! * The Ed25519 key exists only when [`Identity::generate_key`] is called (linking asks for it); a
//!   node that is not linked makes none. A witness and an ephemeral resolver member never hold
//!   one ([`Identity::open`] refuses them).
//! * Every file is written atomically, as ADR-1120 point 3 says: "a temporary file in the same
//!   directory, created with mode 0600 from its first byte, written and flushed to disk
//!   (`sync_all`), renamed over the old file, and then, on Unix, the directory itself flushed (an
//!   `fsync` of the directory)", in a directory of mode 0700. On other platforms the mode is not
//!   set: the data directory's own access rules apply.
//! * Nothing here is replicated, backed up or put in a support package: those work from allow-lists
//!   that do not name `cloud/` (tests in `identity_tests.rs` keep it so). Only `binding.json` is a
//!   copy of something replicated (the primary's cloud state, [`super::binding`]).
//! * The key never goes into an error, a log line or a `Debug` output; only its fingerprint does.
//!
//! The file names and formats are those of ADR-1120 point 3 and are kept in [`layout`].

use std::fmt;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use wrendns_tunnel::tls::PinSet;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use super::binding::{BindingFile, BindingStore};
use super::requests::Requests;

/// The file names and formats of the identity directory (ADR-1120 point 3).
pub(crate) mod layout {
    /// The directory under the data directory.
    pub(crate) const DIR: &str = "cloud";
    /// The key: "the Ed25519 cloud key as PKCS#8 DER, as `ring`'s `Ed25519KeyPair::generate_pkcs8`
    /// makes it; the only secret of the directory".
    pub(crate) const KEY: &str = "cloud-key.der";
    /// The certificate chain: `{"format": 1, "chain": ["<base64 DER leaf>", "<base64 DER tunnel CA
    /// certificate>"]}`, "the same base64 as the link answer, so one decoder serves both".
    pub(crate) const CERT: &str = "cloud-cert.json";
    /// The tunnel CA pins, "exactly as ADR-1119 point 2 has it" (the tunnel crate's `PinSet`).
    pub(crate) const PINS: &str = "tunnel-ca.json";
    /// The node's own pending request state.
    pub(crate) const REQUESTS: &str = "requests.json";
    /// This node's copy of the cluster's cloud state.
    pub(crate) const BINDING: &str = "binding.json";
    /// Every file the module owns, for [`super::Identity::delete`].
    pub(crate) const ALL: [&str; 5] = [KEY, CERT, PINS, REQUESTS, BINDING];
    /// A chain has 2 to 4 entries, the leaf first (spec/14 §4.4 check 4).
    pub(crate) const MIN_CHAIN: usize = 2;
    pub(crate) const MAX_CHAIN: usize = 4;
    /// "each a DER certificate of at most 16 KiB".
    pub(crate) const MAX_CERT_BYTES: usize = 16 * 1024;
    /// The format number of `cloud-cert.json`.
    pub(crate) const CERT_FORMAT: u32 = 1;
}

/// The prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410): the 32-byte key follows.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// How far into the future a certificate's `notBefore` may be (clock drift), seconds.
pub(crate) const NOT_BEFORE_SKEW_SECS: u64 = 300;
/// Renewal grace window after `notAfter` (`spec/14` §4, §4.1, §8.2; ADR-1048 p1: 180 days).
pub(crate) const RENEWAL_GRACE_SECS: u64 = 180 * 86_400;

/// Serialises key creation and replacement inside the process, so "only if there is none" cannot
/// be raced (two callers both seeing no key, the second silently replacing the first's).
static KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn key_lock() -> std::sync::MutexGuard<'static, ()> {
    KEY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

static BINDING_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serialises "read the stored copy, compare, write" for the binding file.
fn binding_lock() -> std::sync::MutexGuard<'static, ()> {
    BINDING_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The time source, injected so renewal and date checks are tested without waiting.
pub(crate) trait Clock: Send + Sync {
    /// Unix seconds.
    fn now_unix(&self) -> u64;
}

/// The system clock.
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// What kind of member this node is; only a full member holds a cloud identity (ADR-1048).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeKind {
    pub witness: bool,
    pub ephemeral: bool,
}

/// Why an identity operation failed. No variant carries key material.
#[derive(Debug)]
pub(crate) enum IdentityError {
    /// A witness or an ephemeral resolver member.
    NotAFullMember(&'static str),
    /// `generate_key` with a key already there.
    KeyExists,
    /// There is no key yet.
    NoKey,
    /// The key file is not an Ed25519 PKCS#8 document.
    BadKey,
    /// A received certificate or chain was refused, with the reason.
    Certificate(CertRefusal),
    /// A stored or received value was refused, with the reason.
    Invalid(&'static str),
    Io(std::io::Error),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAFullMember(why) => write!(f, "no cloud identity on {why}"),
            Self::KeyExists => f.write_str("the node already has a cloud key"),
            Self::NoKey => f.write_str("the node has no cloud key"),
            Self::BadKey => f.write_str("the cloud key file is not an Ed25519 key"),
            Self::Certificate(why) => write!(f, "certificate refused: {why}"),
            Self::Invalid(why) => write!(f, "refused: {why}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Why a received certificate chain is not stored, with the code string the spec names for it
/// (spec/14 §4.4 and §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertRefusal {
    /// The chain is not 2 to 4 DER certificates of at most 16 KiB (`link_malformed`).
    Malformed(&'static str),
    /// "the leaf's `SubjectPublicKeyInfo` is the node's own cloud key" (`cert_refused`,
    /// `wrong_key`).
    WrongKey,
    /// The dates (`cert_refused`, `dates`).
    Dates,
    /// "the leaf's signature verifies under the key of a certificate of the chain whose
    /// `SubjectPublicKeyInfo` matches" a pin (`cert_refused`, `untrusted`).
    Untrusted,
}

/// The error code of every refusal of a certificate that arrives in a `CloudCert` (spec/14 §11).
pub(crate) const CLOUD_CERT_CODE: &str = "cert_refused";

impl CertRefusal {
    /// The error code of spec/14 §11: `link_malformed` or `cert_refused`.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Malformed(_) => "link_malformed",
            Self::WrongKey | Self::Dates | Self::Untrusted => "cert_refused",
        }
    }

    /// The reason when the chain arrived in a `CloudCert` rather than in the link answer: "a chain
    /// of the wrong shape is refused as `link_malformed` in the link answer and as `cert_refused`
    /// with the reason `malformed` when it arrives in a `CloudCert`" (spec/14 §4.4 "The certificate
    /// profile"; ADR-1120 point 13 (d)). Every refusal of a `CloudCert` has the code
    /// [`CLOUD_CERT_CODE`]; the reason is `malformed`, `wrong_key`, `dates` or `untrusted`.
    pub(crate) fn cloud_cert_reason(self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::WrongKey => "wrong_key",
            Self::Dates => "dates",
            Self::Untrusted => "untrusted",
        }
    }

    /// The `cert_refused` reason (`wrong_key`, `dates`, `untrusted`); none for a malformed chain.
    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            Self::Malformed(_) => None,
            Self::WrongKey => Some("wrong_key"),
            Self::Dates => Some("dates"),
            Self::Untrusted => Some("untrusted"),
        }
    }
}

impl fmt::Display for CertRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "link_malformed ({why})"),
            Self::WrongKey => f.write_str("cert_refused (wrong_key)"),
            Self::Dates => f.write_str("cert_refused (dates)"),
            Self::Untrusted => f.write_str("cert_refused (untrusted)"),
        }
    }
}

/// The SHA-256 fingerprint of a key's `SubjectPublicKeyInfo` DER: what an admin compares between the
/// node's Cloud panel and the portal's confirmation page (spec/14 §4). Shown as 64 lowercase hex
/// characters (the `pin_hash` form of the tunnel crate).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The fingerprint of a DER `SubjectPublicKeyInfo`.
    pub(crate) fn of_spki(spki: &[u8]) -> Self {
        let d = ring::digest::digest(&ring::digest::SHA256, spki);
        let mut o = [0u8; 32];
        o.copy_from_slice(d.as_ref());
        Self(o)
    }

    /// 64 lowercase hex characters.
    pub(crate) fn to_hex(self) -> String {
        use fmt::Write as _;
        self.0.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

impl Fingerprint {
    /// The display form: "eight groups of eight characters separated by a single space, in order"
    /// (spec/14 §4.4 "How a fingerprint is shown"; ADR-1120 point 11).
    pub(crate) fn display_groups(self) -> String {
        let hex = self.to_hex();
        let mut out = String::with_capacity(71);
        for (i, chunk) in hex.as_bytes().chunks(8).enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        }
        out
    }

    /// Reads a fingerprint back from its 64-character form or its display form: "copying or
    /// comparing uses the 64 characters without the spaces, and an input with spaces is compared
    /// after removing them" (spec/14 §4.4). Only lowercase hexadecimal is a fingerprint.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let hex: String = text.chars().filter(|c| *c != ' ').collect();
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut o = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let s = std::str::from_utf8(pair).ok()?;
            o[i] = u8::from_str_radix(s, 16).ok()?;
        }
        Some(Self(o))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_hex())
    }
}

/// A certificate's dates, Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Validity {
    pub not_before: u64,
    pub not_after: u64,
}

impl Validity {
    fn of(c: &X509Certificate<'_>) -> Self {
        let to_u64 = |t: i64| u64::try_from(t).unwrap_or(0);
        Self {
            not_before: to_u64(c.validity().not_before.timestamp()),
            not_after: to_u64(c.validity().not_after.timestamp()),
        }
    }

    /// The check of the dates (spec/14 §4.4 check 4): "`notBefore` is before `notAfter`,
    /// `notAfter` is after the node's clock, and `notBefore` is at most **300 s** after the node's
    /// clock, a margin for clock drift between the node and the cloud CA".
    fn check(&self, now: u64) -> Result<(), CertRefusal> {
        if self.not_before < self.not_after
            && now < self.not_after
            && self.not_before <= now.saturating_add(NOT_BEFORE_SKEW_SECS)
        {
            Ok(())
        } else {
            Err(CertRefusal::Dates)
        }
    }

    /// Renewal is due at two thirds of the certificate's life (ADR-1048 point 1).
    pub(crate) fn renewal_due_at(&self) -> u64 {
        let life = u128::from(self.not_after.saturating_sub(self.not_before));
        self.not_before + u64::try_from(life * 2 / 3).unwrap_or(0)
    }

    /// End of the 180-day renewal grace window after `notAfter` (`spec/14` §4, §4.1, §8.2).
    #[must_use]
    pub(crate) fn grace_expires_at(&self) -> u64 {
        self.not_after.saturating_add(RENEWAL_GRACE_SECS)
    }

    /// Classifies `now` against this certificate's 2/3-life renewal mark, `notAfter`, and
    /// 180-day grace boundary (`spec/14` §4, §4.1, §8.2).
    #[must_use]
    pub(crate) fn renewal_phase(&self, now: u64) -> RenewalPhase {
        let due_at = self.renewal_due_at();
        if now < due_at {
            RenewalPhase::NotYet { due_at }
        } else if now < self.not_after {
            RenewalPhase::Due {
                not_after: self.not_after,
            }
        } else {
            let grace_until = self.grace_expires_at();
            if now <= grace_until {
                RenewalPhase::ExpiredInGrace { grace_until }
            } else {
                RenewalPhase::PastGrace {
                    expired_at: self.not_after,
                }
            }
        }
    }
}

/// Detailed renewal lifecycle phase of a stored cloud certificate (`spec/14` §4, §4.1, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenewalPhase {
    /// Before 2/3 of certificate life (`due_at` is Unix seconds).
    NotYet { due_at: u64 },
    /// At or past 2/3 of life and strictly before `notAfter` (renew proactively on full tunnel).
    Due { not_after: u64 },
    /// At or past `notAfter`, within the 180-day grace window (primary-countersigned or
    /// self-bootstrap renew-only dial allowed).
    ExpiredInGrace { grace_until: u64 },
    /// Past `notAfter + 180 days`: renewal grace exhausted; node must link again.
    PastGrace { expired_at: u64 },
}

/// Where a stored certificate stands against the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Renewal {
    /// No certificate is stored.
    NoCertificate,
    /// Not yet; the time it falls due (Unix seconds).
    NotYet(u64),
    /// Due now (and still valid).
    Due,
    /// Past `notAfter`: renewal after a long offline period (spec/14 §4.1).
    Expired,
}

/// The identity directory of one full member.
pub(crate) struct Identity {
    dir: PathBuf,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.dir.display())
    }
}

/// The checks of the chain's shape and of the certificate profile, in the spec's order
/// (spec/14 §4.4 check 4 and "The certificate profile"): "`certificate_chain` has 2 to 4 entries,
/// each a DER certificate of at most 16 KiB, the leaf first (`link_malformed`). Then **the three
/// checks of the certificate profile, and nothing else**: the leaf's `SubjectPublicKeyInfo` is the
/// node's own cloud key (`cert_refused`, `wrong_key`); the dates [...] (`cert_refused`, `dates`);
/// and the leaf's signature verifies under the key of a certificate of the chain whose
/// `SubjectPublicKeyInfo` matches `current_spki` or `backup_spki` of this answer (`cert_refused`,
/// `untrusted`)." The pins are those of the same binding; a pending key whose `not_before` has
/// passed also counts, as it does at the tunnel. The tunnel CA may be Ed25519 or ECDSA P-256
/// (spec/14 §2.1.1).
pub(crate) fn check_chain(
    chain: &[Vec<u8>],
    own_spki: &[u8],
    pins: &PinSet,
    now: u64,
) -> Result<Validity, CertRefusal> {
    if !(layout::MIN_CHAIN..=layout::MAX_CHAIN).contains(&chain.len()) {
        return Err(CertRefusal::Malformed("the chain has 2 to 4 certificates"));
    }
    let mut certs = Vec::with_capacity(chain.len());
    for der in chain {
        if der.len() > layout::MAX_CERT_BYTES {
            return Err(CertRefusal::Malformed("a certificate is over 16 KiB"));
        }
        match X509Certificate::from_der(der) {
            Ok(([], c)) => certs.push(c),
            _ => return Err(CertRefusal::Malformed("not a DER certificate")),
        }
    }
    let leaf = &certs[0];
    if leaf.tbs_certificate.subject_pki.raw != own_spki {
        return Err(CertRefusal::WrongKey);
    }
    let v = Validity::of(leaf);
    v.check(now)?;
    let accepted = pins.accepted(now);
    let anchored = certs[1..].iter().any(|ca| {
        accepted
            .iter()
            .any(|(_, k)| k.spki() == ca.tbs_certificate.subject_pki.raw)
            && leaf
                .verify_signature(Some(&ca.tbs_certificate.subject_pki))
                .is_ok()
    });
    if !anchored {
        return Err(CertRefusal::Untrusted);
    }
    Ok(v)
}

/// The certificate file's JSON.
#[derive(Serialize, Deserialize)]
struct CertFile {
    format: u32,
    chain: Vec<String>,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl Identity {
    /// Opens the identity of a node under `data_dir`; nothing is created. A witness and an
    /// ephemeral resolver member are refused (ADR-1048): they never make a key or dial.
    pub(crate) fn open(data_dir: &Path, kind: NodeKind) -> Result<Self, IdentityError> {
        if kind.witness {
            return Err(IdentityError::NotAFullMember("a witness"));
        }
        if kind.ephemeral {
            return Err(IdentityError::NotAFullMember(
                "an ephemeral resolver member",
            ));
        }
        Ok(Self {
            dir: data_dir.join(layout::DIR),
        })
    }

    /// The directory (it may not exist).
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    // ---- the key -------------------------------------------------------------------------

    /// Whether a key file exists.
    pub(crate) fn has_key(&self) -> bool {
        self.path(layout::KEY).is_file()
    }

    /// Makes the node's key, only when asked, and refuses to overwrite one.
    pub(crate) fn generate_key(&self) -> Result<Fingerprint, IdentityError> {
        let _g = key_lock();
        if self.has_key() {
            return Err(IdentityError::KeyExists);
        }
        self.write_new_key()
    }

    /// "Make a new cloud key" (ADR-1117 p33): a new key replaces the old one and the certificate
    /// that belonged to the old one is removed with it. The binding, the pins and the request
    /// state stay.
    pub(crate) fn replace_key(&self) -> Result<Fingerprint, IdentityError> {
        let _g = key_lock();
        // The old certificate goes first: a crash between the steps leaves no certificate beside a
        // key it does not belong to.
        remove(&self.path(layout::CERT))?;
        self.write_new_key()
    }

    fn write_new_key(&self) -> Result<Fingerprint, IdentityError> {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| IdentityError::BadKey)?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        let spki = spki_of(&pkcs8)?;
        self.make_dir()?;
        write_atomic(&self.path(layout::KEY), &pkcs8)?;
        let fp = Fingerprint::of_spki(&spki);
        tracing::info!(fingerprint = %fp, "cloud: made a new node key");
        Ok(fp)
    }

    fn key_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        match std::fs::read(self.path(layout::KEY)) {
            Ok(b) => Ok(Zeroizing::new(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(IdentityError::NoKey),
            Err(e) => Err(e.into()),
        }
    }

    /// The DER `SubjectPublicKeyInfo` of the node's key.
    pub(crate) fn spki(&self) -> Result<Vec<u8>, IdentityError> {
        spki_of(&self.key_pkcs8()?)
    }

    /// The SHA-256 fingerprint of the node's key, for the Cloud panel and the status read.
    pub(crate) fn fingerprint(&self) -> Result<Fingerprint, IdentityError> {
        Ok(Fingerprint::of_spki(&self.spki()?))
    }

    /// Loads the node's Ed25519 key pair for signing tunnel leases and countersignatures
    /// (`spec/14` §4, §5). The raw PKCS#8 bytes stay inside this module and are zeroized on drop.
    pub(crate) fn load_keypair(&self) -> Result<Ed25519KeyPair, IdentityError> {
        let pkcs8 = self.key_pkcs8()?;
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).map_err(|_| IdentityError::BadKey)
    }

    /// Loads the node's client certificate chain and private key for the outbound mTLS tunnel
    /// (`spec/14` §2.1). Returns `Ok(None)` if no matching certificate is stored yet.
    pub(crate) fn load_tls_identity(
        &self,
    ) -> Result<
        Option<(
            Vec<rustls::pki_types::CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
        IdentityError,
    > {
        let Some(chain) = self.load_chain()? else {
            return Ok(None);
        };
        let pkcs8 = self.key_pkcs8()?;
        let certs = chain
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.to_vec()),
        );
        Ok(Some((certs, key)))
    }

    /// The PKCS#10 request, signed by the cloud key, that proves possession when linking
    /// (spec/14 §4.4: "the node puts its node ID in the subject's common name and adds no
    /// extension"; the portal uses only the public key). `common_name` is the node ID.
    pub(crate) fn csr(&self, common_name: &str) -> Result<Vec<u8>, IdentityError> {
        let pkcs8 = self.key_pkcs8()?;
        spki_of(&pkcs8)?;
        let kp = rcgen::KeyPair::try_from(pkcs8.as_slice()).map_err(|_| IdentityError::BadKey)?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|_| IdentityError::Invalid("certificate request parameters"))?;
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, common_name);
        params.distinguished_name = dn;
        let req = params
            .serialize_request(&kp)
            .map_err(|_| IdentityError::Invalid("the request could not be built"))?;
        Ok(req.der().as_ref().to_vec())
    }

    // ---- certificate ---------------------------------------------------------------------

    /// Checks a received chain (DER certificates, the leaf first) without storing it: [`check_chain`]
    /// against this node's key.
    pub(crate) fn check_certificate(
        &self,
        chain: &[Vec<u8>],
        pins: &PinSet,
        clock: &dyn Clock,
    ) -> Result<Validity, IdentityError> {
        let own = self.spki()?;
        check_chain(chain, &own, pins, clock.now_unix()).map_err(IdentityError::Certificate)
    }

    /// Checks the chain ([`Identity::check_certificate`]) and, only if it passes, stores it
    /// atomically as `cloud-cert.json`.
    pub(crate) fn store_certificate(
        &self,
        chain: &[Vec<u8>],
        pins: &PinSet,
        clock: &dyn Clock,
    ) -> Result<Validity, IdentityError> {
        let v = self.check_certificate(chain, pins, clock)?;
        self.make_dir()?;
        let file = CertFile {
            format: layout::CERT_FORMAT,
            chain: chain.iter().map(|c| b64().encode(c)).collect(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|_| IdentityError::Invalid("the certificate file does not serialize"))?;
        write_atomic(&self.path(layout::CERT), &json)?;
        tracing::info!(
            not_after = v.not_after,
            "cloud: stored a new node certificate"
        );
        Ok(v)
    }

    /// The stored chain (the leaf first), if any. A chain whose leaf is not for the stored key
    /// (left by an interrupted key replacement) counts as no certificate. A file that does not
    /// parse is an error and is left in place.
    pub(crate) fn load_chain(&self) -> Result<Option<Vec<Vec<u8>>>, IdentityError> {
        let raw = match std::fs::read(self.path(layout::CERT)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let unreadable = || IdentityError::Invalid("the certificate file is unreadable");
        let file: CertFile = serde_json::from_slice(&raw).map_err(|_| unreadable())?;
        if file.format != layout::CERT_FORMAT
            || !(layout::MIN_CHAIN..=layout::MAX_CHAIN).contains(&file.chain.len())
        {
            return Err(unreadable());
        }
        let chain = file
            .chain
            .iter()
            .map(|c| b64().decode(c).map_err(|_| unreadable()))
            .collect::<Result<Vec<_>, _>>()?;
        let spki = match self.spki() {
            Ok(k) => k,
            Err(IdentityError::NoKey) => return Ok(None),
            Err(e) => return Err(e),
        };
        let (_, leaf) = X509Certificate::from_der(&chain[0]).map_err(|_| unreadable())?;
        if leaf.tbs_certificate.subject_pki.raw != spki.as_slice() {
            return Ok(None);
        }
        Ok(Some(chain))
    }

    /// The stored certificate's dates, if one is stored.
    pub(crate) fn validity(&self) -> Result<Option<Validity>, IdentityError> {
        let Some(chain) = self.load_chain()? else {
            return Ok(None);
        };
        let (_, leaf) = X509Certificate::from_der(&chain[0])
            .map_err(|_| IdentityError::Invalid("the certificate file is unreadable"))?;
        Ok(Some(Validity::of(&leaf)))
    }

    /// Detailed renewal phase of the stored certificate against `clock`, including the 180-day
    /// grace boundary (`spec/14` §4, §4.1, §8.2).
    pub(crate) fn renewal_phase(
        &self,
        clock: &dyn Clock,
    ) -> Result<Option<RenewalPhase>, IdentityError> {
        let Some(v) = self.validity()? else {
            return Ok(None);
        };
        Ok(Some(v.renewal_phase(clock.now_unix())))
    }

    /// Whether renewal is due at the clock's time: two thirds of the certificate's life.
    pub(crate) fn renewal(&self, clock: &dyn Clock) -> Result<Renewal, IdentityError> {
        let Some(v) = self.validity()? else {
            return Ok(Renewal::NoCertificate);
        };
        let now = clock.now_unix();
        Ok(if now >= v.not_after {
            Renewal::Expired
        } else if now >= v.renewal_due_at() {
            Renewal::Due
        } else {
            Renewal::NotYet(v.renewal_due_at())
        })
    }

    // ---- pins and binding ----------------------------------------------------------------

    /// The path of `tunnel-ca.json` (passed to the tunnel client so rollovers persist atomically).
    pub(crate) fn pins_path(&self) -> PathBuf {
        self.path(layout::PINS)
    }

    /// Whether `binding.json` exists on disk (cheap check without parsing or creating anything).
    pub(crate) fn has_binding(&self) -> bool {
        self.path(layout::BINDING).is_file()
    }

    /// Stores the pins (the tunnel crate's JSON, written by this module's atomic writer).
    pub(crate) fn save_pins(&self, pins: &PinSet) -> Result<(), IdentityError> {
        self.make_dir()?;
        write_atomic(&self.path(layout::PINS), &pins.to_json()?)?;
        Ok(())
    }

    /// The stored pins, if any.
    pub(crate) fn load_pins(&self) -> Result<Option<PinSet>, IdentityError> {
        let p = self.path(layout::PINS);
        if !p.exists() {
            return Ok(None);
        }
        PinSet::load(&p)
            .map(Some)
            .map_err(|_| IdentityError::Invalid("the pin file is unreadable"))
    }

    /// Stores a copy of the cluster's cloud state, handed in by the caller (the primary's commit, or
    /// what the primary sent); this module never makes one. "A member keeps the highest (epoch,
    /// `seq`) it has received from its current primary" (ADR-1120 point 5): a copy whose epoch is
    /// older, or whose `seq` within the same epoch is not higher, never replaces the stored one
    /// ([`BindingStore::Stale`]).
    pub(crate) fn save_binding(&self, new: &BindingFile) -> Result<BindingStore, IdentityError> {
        new.validate().map_err(IdentityError::Invalid)?;
        let _g = binding_lock();
        if let Some(cur) = self.load_binding()?
            && !new.is_newer_than(&cur)
        {
            return Ok(BindingStore::Stale);
        }
        self.make_dir()?;
        let json = serde_json::to_vec_pretty(new)
            .map_err(|_| IdentityError::Invalid("the binding does not serialize"))?;
        write_atomic(&self.path(layout::BINDING), &json)?;
        Ok(BindingStore::Stored)
    }

    /// The stored copy of the cloud state, if any. A file that does not parse is an error and is
    /// left in place for the admin.
    pub(crate) fn load_binding(&self) -> Result<Option<BindingFile>, IdentityError> {
        match std::fs::read(self.path(layout::BINDING)) {
            Ok(raw) => {
                let b: BindingFile = serde_json::from_slice(&raw)
                    .map_err(|_| IdentityError::Invalid("the binding file is unreadable"))?;
                b.validate().map_err(IdentityError::Invalid)?;
                Ok(Some(b))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Stores the node's own pending request state atomically.
    pub(crate) fn save_requests(&self, r: &Requests) -> Result<(), IdentityError> {
        r.validate().map_err(IdentityError::Invalid)?;
        self.make_dir()?;
        let json = serde_json::to_vec_pretty(r)
            .map_err(|_| IdentityError::Invalid("the request state does not serialize"))?;
        write_atomic(&self.path(layout::REQUESTS), &json)?;
        Ok(())
    }

    /// The stored request state, if any. A file that does not parse is an error and is left in
    /// place.
    pub(crate) fn load_requests(&self) -> Result<Option<Requests>, IdentityError> {
        match std::fs::read(self.path(layout::REQUESTS)) {
            Ok(raw) => {
                let r: Requests = serde_json::from_slice(&raw)
                    .map_err(|_| IdentityError::Invalid("the request state file is unreadable"))?;
                r.validate().map_err(IdentityError::Invalid)?;
                Ok(Some(r))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    // ---- removal -------------------------------------------------------------------------

    /// Deletes the identity: the key, the certificate, the pins and the binding. The caller does
    /// this only after a confirmed `Disconnect` or denial (ADR-1117 p50), never on its own.
    pub(crate) fn delete(&self) -> Result<(), IdentityError> {
        for name in layout::ALL {
            remove(&self.path(name))?;
        }
        // Left-over temporary files of an interrupted write, then the directory if it is empty.
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().contains(".tmp") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
        tracing::info!("cloud: deleted the node's cloud identity");
        Ok(())
    }

    fn make_dir(&self) -> std::io::Result<()> {
        create_dir(&self.dir)
    }
}

/// The `SubjectPublicKeyInfo` of a PKCS#8 Ed25519 key; any other document is refused.
fn spki_of(pkcs8: &[u8]) -> Result<Vec<u8>, IdentityError> {
    let kp =
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(|_| IdentityError::BadKey)?;
    Ok(ed25519_spki(kp.public_key().as_ref()))
}

/// The DER `SubjectPublicKeyInfo` of a raw Ed25519 public key (RFC 8410).
pub(crate) fn ed25519_spki(public: &[u8]) -> Vec<u8> {
    [ED25519_SPKI_PREFIX.as_slice(), public].concat()
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Makes the identity directory, for its owner alone.
pub(crate) fn create_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes `data` to `path` atomically, owner-only on Unix from the first byte (the way the
/// cluster identity is written, `wrendns-cluster` `node.rs`).
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let result = opts.open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()
    });
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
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
