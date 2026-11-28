// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; spec/14 §4 "Keys", §2.1.1; ADR-1048 points 1 and 2; ADR-1119 points 2
//! and 5) — the node's cloud identity files under `<data_dir>/cloud/`.
//!
//! * The Ed25519 key exists only when [`Identity::generate_key`] is called (linking asks for it); a
//!   node that is not linked makes none. A witness and an ephemeral resolver member never hold
//!   one ([`Identity::open`] refuses them).
//! * Every file is written atomically (temporary file in the same directory, then rename), and on
//!   Unix with mode 0600 from the first byte in a 0700 directory. On other platforms the mode is not
//!   set: the data directory's own access rules apply.
//! * Nothing here is replicated, backed up or put in a support package: those work from allow-lists
//!   that do not name `cloud/` (tests in `identity_tests.rs` keep it so).
//! * The key never goes into an error, a log line or a `Debug` output; only its fingerprint does.
//!
//! The file names and formats are kept in [`layout`], the one place the final spec text (B0)
//! changes: DER for the key (PKCS#8) and the certificate chain (the DER certificates one after the
//! other, the node's own first), JSON for the binding and, through the tunnel crate, for the pins.

use std::fmt;
use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use wrendns_tunnel::tls::PinSet;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

/// The file names and formats of the identity directory.
pub(crate) mod layout {
    /// The directory under the data directory.
    pub(crate) const DIR: &str = "cloud";
    /// The key: a PKCS#8 DER document.
    pub(crate) const KEY: &str = "node.key.der";
    /// The certificate chain: DER certificates one after the other, the node's own first.
    pub(crate) const CHAIN: &str = "node.chain.der";
    /// The tunnel CA pins (the tunnel crate's own JSON format, `PinSet`).
    pub(crate) const PINS: &str = "tunnel-ca.json";
    /// The binding: tenant, cluster, slug, issuer, time of linking (JSON).
    pub(crate) const BINDING: &str = "binding.json";
    /// Every file the module owns, for [`super::Identity::delete`].
    pub(crate) const ALL: [&str; 4] = [KEY, CHAIN, PINS, BINDING];
    /// The longest chain the node stores.
    pub(crate) const MAX_CHAIN: usize = 4;
}

/// The prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410): the 32-byte key follows.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// How far into the future a certificate's `notBefore` may be (clock drift), seconds.
pub(crate) const NOT_BEFORE_SKEW_SECS: u64 = 300;

/// Serialises key creation and replacement inside the process, so "only if there is none" cannot
/// be raced (two callers both seeing no key, the second silently replacing the first's).
static KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn key_lock() -> std::sync::MutexGuard<'static, ()> {
    KEY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The time source, injected so renewal and date checks are tested without waiting.
pub(crate) trait Clock {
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
    Certificate(&'static str),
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

/// The binding a linking delivers (spec/14 §4 "Binding"). IDs are lowercase hex: a tenant ID of 16
/// bytes, a cluster ID of 8 (spec/14 §0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    pub tenant_id: String,
    pub cluster_id: String,
    pub slug: String,
    /// The DNS suffix of the tenant's names (a host name).
    pub suffix: String,
    /// The tunnel host the node dials (a host name).
    pub tunnel_host: String,
    pub issuer_url: String,
    /// A non-default portal base address, stored with the link (https only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_base: Option<String>,
    /// Unix seconds, on the node's own clock.
    pub linked_unix: u64,
}

impl Binding {
    /// Refuses what the node refuses at linking: malformed IDs, a slug outside 6 to 32 bytes or the
    /// slug alphabet (lowercase letters, digits, hyphen), an issuer URL that is not https.
    pub(crate) fn validate(&self) -> Result<(), IdentityError> {
        let id = |s: &str, len: usize| {
            s.len() == len
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && s.bytes().any(|b| b != b'0')
        };
        if !id(&self.tenant_id, 32) {
            return Err(IdentityError::Invalid("malformed tenant ID"));
        }
        if !id(&self.cluster_id, 16) {
            return Err(IdentityError::Invalid("malformed cluster ID"));
        }
        let slug_ok = (6..=32).contains(&self.slug.len())
            && self
                .slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !self.slug.starts_with('-')
            && !self.slug.ends_with('-');
        if !slug_ok {
            return Err(IdentityError::Invalid("slug outside the slug rules"));
        }
        let https = |u: &str| {
            u.strip_prefix("https://").is_some_and(|r| {
                !r.is_empty() && !r.starts_with('/') && !r.contains(char::is_whitespace)
            })
        };
        if !https(&self.issuer_url) {
            return Err(IdentityError::Invalid("issuer URL is not https"));
        }
        if let Some(p) = &self.portal_base
            && !https(p)
        {
            return Err(IdentityError::Invalid("portal base address is not https"));
        }
        if !host_name(&self.suffix) {
            return Err(IdentityError::Invalid("malformed suffix"));
        }
        if !host_name(&self.tunnel_host) {
            return Err(IdentityError::Invalid("malformed tunnel host"));
        }
        Ok(())
    }
}

/// A plain DNS host name: dot-separated labels of letters, digits and hyphens, at most 253 bytes.
fn host_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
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

    /// Valid at `now`, a `notBefore` up to [`NOT_BEFORE_SKEW_SECS`] ahead tolerated.
    fn live(&self, now: u64) -> bool {
        self.not_before <= now.saturating_add(NOT_BEFORE_SKEW_SECS) && now < self.not_after
    }

    /// Renewal is due at two thirds of the certificate's life (ADR-1048 point 1).
    pub(crate) fn renewal_due_at(&self) -> u64 {
        let life = u128::from(self.not_after.saturating_sub(self.not_before));
        self.not_before + u64::try_from(life * 2 / 3).unwrap_or(0)
    }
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

fn parse_chain(der: &[u8]) -> Result<Vec<X509Certificate<'_>>, IdentityError> {
    let mut rest = der;
    let mut v = Vec::new();
    while !rest.is_empty() {
        let (r, c) = X509Certificate::from_der(rest)
            .map_err(|_| IdentityError::Certificate("not a DER certificate"))?;
        v.push(c);
        rest = r;
        if v.len() > layout::MAX_CHAIN {
            return Err(IdentityError::Certificate("the chain is too long"));
        }
    }
    if v.is_empty() {
        return Err(IdentityError::Certificate("no certificate"));
    }
    Ok(v)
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
    /// that belonged to the old one is removed with it. The binding and the pins stay.
    pub(crate) fn replace_key(&self) -> Result<Fingerprint, IdentityError> {
        let _g = key_lock();
        // The old certificate goes first: a crash between the steps leaves no certificate beside a
        // key it does not belong to.
        remove(&self.path(layout::CHAIN))?;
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

    /// The PKCS#10 request, signed by the cloud key, that proves possession when linking (the
    /// assumed shape of plan B5). `common_name` is carried as the subject.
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

    /// Checks a received chain (DER certificates, the node's own first) without storing it: the
    /// leaf's public key is this node's key, its dates hold at `clock`, and the leaf verifies under
    /// a chain certificate that is itself valid and whose public key is one of the accepted `pins`.
    pub(crate) fn check_certificate(
        &self,
        chain_der: &[u8],
        pins: &PinSet,
        clock: &dyn Clock,
    ) -> Result<Validity, IdentityError> {
        let now = clock.now_unix();
        let certs = parse_chain(chain_der)?;
        let leaf = &certs[0];
        if leaf.tbs_certificate.subject_pki.raw != self.spki()?.as_slice() {
            return Err(IdentityError::Certificate(
                "the certificate is for another key",
            ));
        }
        let v = Validity::of(leaf);
        if v.not_after <= v.not_before {
            return Err(IdentityError::Certificate(
                "the certificate's dates are empty",
            ));
        }
        if now >= v.not_after {
            return Err(IdentityError::Certificate("the certificate has expired"));
        }
        if !v.live(now) {
            return Err(IdentityError::Certificate(
                "the certificate is not valid yet",
            ));
        }
        let accepted = pins.accepted(now);
        let anchored = certs[1..].iter().any(|ca| {
            accepted
                .iter()
                .any(|(_, k)| k.spki() == ca.tbs_certificate.subject_pki.raw)
                && Validity::of(ca).live(now)
                && leaf
                    .verify_signature(Some(&ca.tbs_certificate.subject_pki))
                    .is_ok()
        });
        if !anchored {
            return Err(IdentityError::Certificate(
                "the certificate is not under a pinned tunnel CA key",
            ));
        }
        Ok(v)
    }

    /// Checks the chain ([`Identity::check_certificate`]) and, only if it passes, stores it
    /// atomically.
    pub(crate) fn store_certificate(
        &self,
        chain_der: &[u8],
        pins: &PinSet,
        clock: &dyn Clock,
    ) -> Result<Validity, IdentityError> {
        let v = self.check_certificate(chain_der, pins, clock)?;
        self.make_dir()?;
        write_atomic(&self.path(layout::CHAIN), chain_der)?;
        tracing::info!(
            not_after = v.not_after,
            "cloud: stored a new node certificate"
        );
        Ok(v)
    }

    /// The stored chain, if any.
    /// A chain whose leaf is not for the stored key (left by an interrupted key replacement) counts
    /// as no certificate.
    pub(crate) fn load_chain(&self) -> Result<Option<Vec<u8>>, IdentityError> {
        let der = match std::fs::read(self.path(layout::CHAIN)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let spki = match self.spki() {
            Ok(k) => k,
            Err(IdentityError::NoKey) => return Ok(None),
            Err(e) => return Err(e),
        };
        let certs = parse_chain(&der)?;
        if certs[0].tbs_certificate.subject_pki.raw != spki.as_slice() {
            return Ok(None);
        }
        Ok(Some(der))
    }

    /// The stored certificate's dates, if one is stored.
    pub(crate) fn validity(&self) -> Result<Option<Validity>, IdentityError> {
        let Some(der) = self.load_chain()? else {
            return Ok(None);
        };
        let certs = parse_chain(&der)?;
        Ok(Some(Validity::of(&certs[0])))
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

    /// Validates and stores the binding.
    pub(crate) fn save_binding(&self, b: &Binding) -> Result<(), IdentityError> {
        b.validate()?;
        self.make_dir()?;
        let json = serde_json::to_vec_pretty(b)
            .map_err(|_| IdentityError::Invalid("the binding does not serialize"))?;
        write_atomic(&self.path(layout::BINDING), &json)?;
        Ok(())
    }

    /// The stored binding, if any.
    pub(crate) fn load_binding(&self) -> Result<Option<Binding>, IdentityError> {
        match std::fs::read(self.path(layout::BINDING)) {
            Ok(raw) => {
                let b: Binding = serde_json::from_slice(&raw)
                    .map_err(|_| IdentityError::Invalid("the binding file is unreadable"))?;
                b.validate()?;
                Ok(Some(b))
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
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

/// The `SubjectPublicKeyInfo` of a PKCS#8 Ed25519 key; any other document is refused.
fn spki_of(pkcs8: &[u8]) -> Result<Vec<u8>, IdentityError> {
    let kp =
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8).map_err(|_| IdentityError::BadKey)?;
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(kp.public_key().as_ref());
    Ok(spki)
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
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
