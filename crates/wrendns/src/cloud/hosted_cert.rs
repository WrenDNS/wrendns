// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (T36.7a; ADR-1180; spec/14 §4.7) — the certificate of the node's DNS site
//! (`<slug>-dns.<suffix>` and every name one label below it): the node's own key and request, what
//! is checked before a chain is used, and the file that every encrypted listener reads it from.
//!
//! * The key is made here and never leaves the node. A new one is on disk **before** it is asked
//!   with, so a restart in the middle of an order goes on with the same key: another one would cost
//!   one of the few certificates of the week.
//! * Chain and key are one PEM file, so one rename replaces both, and a crash leaves the old pair or
//!   the new one. Both files have mode 0600, as the cloud key ([`super::identity`]).
//! * Both belong to one site ([`HostedFiles::settle`]). When its slug moves to another cluster, or a new
//!   link names another one, they are deleted and the certificate is out of use at once. After an unlink
//!   the certificate is served until it ends (ADR-1051 point 4), and nothing renews it. A key is never
//!   asked with for another site.
//! * REQ: CLD-930 (ADR-1185; spec/14 §4.8) — the certificate of the web UI's names is a second one of the
//!   same form ([`Kind::Ui`]), with files, a key and a place of its own.
//! * What is in use stays until something better has passed every check. Its dates are never a reason
//!   to stop using it: a node whose clock is wrong after a power cut would lose it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use rcgen::{CertificateParams, DistinguishedName, KeyPair, PublicKeyData as _};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tracing::{info, warn};
use wrendns_config::Listener;
use wrendns_net::HostedCert;
use wrendns_tunnel::hosted::{MAX_CERT_BYTES, MAX_CHAIN};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer as _, X509Certificate};
use zeroize::Zeroizing;

use super::binding::UnlinkReason;
use super::identity::{Identity, NodeKind, write_atomic};

/// The chain in use, the certificate first, and then its key.
const IN_USE: &str = "hosted-tls.pem";
/// The key that a certificate is asked for with, while there is none for it.
const NEXT_KEY: &str = "hosted-tls-next-key.pem";
/// The same for the web UI's names.
const UI_IN_USE: &str = "hosted-ui-tls.pem";
const UI_NEXT_KEY: &str = "hosted-ui-tls-next-key.pem";

/// Which of the node's two certificates. A key is made for one of them and never used for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The DNS site's (spec/14 §4.7). Its site is `<slug>-dns.<suffix>`.
    Dns,
    /// The web UI's (§4.8). Its site is the node's own name, `<label>.<slug>.<suffix>`.
    Ui,
}

impl Kind {
    /// What a person calls it.
    pub(crate) fn what(self) -> &'static str {
        match self {
            Self::Dns => "the certificate of this node's DNS site",
            Self::Ui => "the certificate of the web UI's names",
        }
    }

    /// The two names of a certificate for `site`, as they are asked for.
    fn names(self, site: &str) -> [String; 2] {
        match self {
            Self::Dns => [site.to_owned(), format!("*.{site}")],
            Self::Ui => [self.main(site).to_owned(), site.to_owned()],
        }
    }

    /// The name that all nodes of the cluster share.
    pub(crate) fn main(self, site: &str) -> &str {
        match self {
            Self::Dns => site,
            Self::Ui => site.split_once('.').map_or(site, |(_, main)| main),
        }
    }
}

/// The certificate for the web UI's names, wherever this process serves the UI.
pub(crate) fn shared_ui() -> Arc<HostedCert> {
    static SHARED: LazyLock<Arc<HostedCert>> = LazyLock::new(Arc::default);
    Arc::clone(&SHARED)
}

/// The certificate that this process's listeners share.
pub(crate) fn shared() -> Arc<HostedCert> {
    static SHARED: LazyLock<Arc<HostedCert>> = LazyLock::new(Arc::default);
    Arc::clone(&SHARED)
}

/// Whether `l` has no certificate at all yet, and so refuses every handshake.
pub(crate) fn waits(l: &Listener) -> bool {
    l.proto.needs_tls()
        && l.tls.is_none()
        && !shared().is_loaded()
        && !(l.certificate.as_ref()).is_some_and(|c| crate::acme::store::serving(c).is_loaded())
}

/// Puts the stored certificate in use, if there is one, before the listeners start. It is used
/// whatever its dates say. An unreadable one is a warning: DNS starts without it.
pub(crate) fn load_at_start(data_dir: &Path) {
    for files in HostedFiles::both(data_dir) {
        files.settle(data_dir, crate::pipeline::unix_now());
        if let Err(e) = files.load() {
            warn!("{} can't be used: {e}", files.kind.what());
        }
    }
}

/// Why a chain is not used (spec/14 §4.7 "What the node checks before use").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainFault {
    Malformed,
    WrongKey,
    Names,
    Dates,
    Untrusted,
    Store,
}

impl std::fmt::Display for ChainFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "it is not a chain of certificates",
            Self::WrongKey => "it is for a key that this node did not ask with",
            Self::Names => "it does not name exactly the two names that it was asked for",
            Self::Dates => "it is not valid at this node's time",
            Self::Untrusted => {
                "it does not lead to a public certificate authority that this node trusts"
            }
            Self::Store => "it could not be stored",
        })
    }
}

/// Which key a certificate was asked for with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// That of the certificate in use.
    InUse,
    /// The one that waits for its first certificate.
    Next,
}

/// What became of a chain that passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Installed {
    /// It is in use from now on.
    New,
    /// It is the one that is in use already.
    Same,
}

/// When the certificate in use began and ends, Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Validity {
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
}

/// The two files, and where the certificate goes that they hold.
pub(crate) struct HostedFiles {
    kind: Kind,
    in_use: PathBuf,
    next_key: PathBuf,
    shared: Arc<HostedCert>,
    roots: Arc<RootCertStore>,
    /// Held while the certificate is replaced or deleted, so that one that is being installed when the slug
    /// moves is not put back after it was deleted. `true`: the site was given up, and nothing is installed.
    given_up: Mutex<bool>,
}

/// `<slug>-dns.<suffix>`.
pub(crate) fn site_of(slug: &str, suffix: &str) -> String {
    format!("{slug}-dns.{suffix}").to_ascii_lowercase()
}

/// `<label>.<slug>.<suffix>` for the node with these IDs.
pub(crate) fn ui_site_of(slug: &str, suffix: &str, cluster: [u8; 8], node: [u8; 8]) -> String {
    let label = wrendns_tunnel::hosted::node_label(&cluster, &node);
    format!("{label}.{slug}.{suffix}").to_ascii_lowercase()
}

/// REQ: CLD-930 — [`ui_site_of`] for the node whose data directory this is; `None`: it has no IDs.
pub(crate) fn own_ui_site(data_dir: &Path, slug: &str, suffix: &str) -> Option<String> {
    let me = wrendns_cluster::node::Identity::load(data_dir)
        .ok()
        .flatten()?;
    let id = super::runtime::decode_hex_8;
    let (cluster, node) = (id(&me.meta.cluster_id)?, id(&me.meta.node_id)?);
    Some(ui_site_of(slug, suffix, cluster, node))
}

/// The PKCS#10 request for `site` with `key`, DER, in the one form of spec/14 §4.7 and §4.8: no
/// subject, the two names, and nothing else.
pub(crate) fn request(kind: Kind, key: &KeyPair, site: &str) -> Result<Vec<u8>, rcgen::Error> {
    let mut p = CertificateParams::new(kind.names(site))?;
    p.distinguished_name = DistinguishedName::new();
    Ok(p.serialize_request(key)?.der().to_vec())
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl HostedFiles {
    /// The files below `data_dir`, for the certificate `shared`; a chain must lead to one of the web's
    /// public roots.
    pub(crate) fn new(data_dir: &Path, shared: Arc<HostedCert>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(data_dir, shared, roots)
    }

    pub(crate) fn with_roots(
        data_dir: &Path,
        shared: Arc<HostedCert>,
        roots: RootCertStore,
    ) -> Self {
        let dir = data_dir.join(super::identity::layout::DIR);
        Self {
            kind: Kind::Dns,
            in_use: dir.join(IN_USE),
            next_key: dir.join(NEXT_KEY),
            shared,
            roots: Arc::new(roots),
            given_up: Mutex::default(),
        }
    }

    /// The same for the web UI's names, in files of their own beside the others.
    #[must_use]
    pub(crate) fn for_ui(mut self) -> Self {
        self.kind = Kind::Ui;
        self.in_use.set_file_name(UI_IN_USE);
        self.next_key.set_file_name(UI_NEXT_KEY);
        self
    }

    /// The files of both certificates below `data_dir`, for this process's listeners.
    pub(crate) fn both(data_dir: &Path) -> [Self; 2] {
        [
            Self::new(data_dir, shared()),
            Self::new(data_dir, shared_ui()).for_ui(),
        ]
    }

    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    /// Puts the certificate of the file in use, with its dates.
    fn publish(&self) -> io::Result<()> {
        let dates = self.validity().map(|v| (v.not_before, v.not_after));
        self.shared.load_dated(&self.in_use, dates)
    }

    /// Puts the stored certificate in use. `false`: there is none. A key that is still waiting though
    /// its certificate is in use (a crash between the two steps of [`Self::install`]) goes.
    pub(crate) fn load(&self) -> io::Result<bool> {
        if !self.in_use.exists() {
            return Ok(false);
        }
        self.publish()?;
        let spki = |k: Option<KeyPair>| k.map(|k| k.subject_public_key_info());
        let used = spki(self.key_in_use());
        if used.is_some() && used == spki(read_key(&self.next_key)) {
            let _ = std::fs::remove_file(&self.next_key);
        }
        Ok(true)
    }

    /// Deletes what is not for the site that the link stored below `data_dir` names, and all of it when
    /// that slug moved to another cluster. With no link only the certificate stays, until it ends. A link
    /// that can't be read changes nothing.
    pub(crate) fn settle(&self, data_dir: &Path, now: u64) {
        if !self.in_use.exists() && !self.next_key.exists() {
            return;
        }
        let kind = NodeKind {
            witness: false,
            ephemeral: false,
        };
        let link = match Identity::open(data_dir, kind).and_then(|id| id.load_binding()) {
            Ok(link) => link.map(|l| l.state),
            Err(e) => {
                warn!("{} is kept: {e}", self.kind.what());
                return;
            }
        };
        match link {
            Some(l) if l.unlink.as_ref().map(|u| u.reason) == Some(UnlinkReason::SlugMoved) => {
                self.keep_for(None);
            }
            Some(l) => {
                let (slug, suffix) = (&l.binding.slug, &l.binding.suffix);
                let site = match self.kind {
                    Kind::Dns => Some(site_of(slug, suffix)),
                    Kind::Ui => own_ui_site(data_dir, slug, suffix),
                };
                if site.is_some() {
                    self.keep_for(site.as_deref());
                } else {
                    warn!("{} is kept: this node's ID can't be read", self.kind.what());
                }
            }
            None if self
                .validity()
                .is_some_and(|v| v.not_after > now.cast_signed()) =>
            {
                self.drop_waiting();
            }
            None => self.keep_for(None),
        }
    }

    /// Keeps the certificate and the waiting key only if they are for `site`.
    pub(crate) fn keep_for(&self, site: Option<&str>) {
        let mut given_up = self.given_up.lock().unwrap_or_else(PoisonError::into_inner);
        *given_up = site.is_none();
        if self.in_use.exists() && site.is_none_or(|s| self.validity_for(s).is_none()) {
            self.shared.clear();
            match std::fs::remove_file(&self.in_use) {
                Ok(()) => info!("deleted {}: the name is not its any more", self.kind.what()),
                Err(e) => warn!(
                    "{} is out of use and can't be deleted: {e}",
                    self.kind.what()
                ),
            }
        }
        if self.next_key.exists() && site.is_none_or(|s| self.waiting_key(s).is_none()) {
            self.drop_waiting();
        }
    }

    fn drop_waiting(&self) {
        if let Err(e) = self.drop_next_key() {
            warn!(
                "a waiting key for {} can't be deleted: {e}",
                self.kind.what()
            );
        }
    }

    /// The key that waits for its first certificate, if it is for `site`: the file says so in the line
    /// before the key.
    fn waiting_key(&self, site: &str) -> Option<KeyPair> {
        let text = Zeroizing::new(std::fs::read_to_string(&self.next_key).ok()?);
        (text.lines().next() == Some(first_line(site).as_str()))
            .then(|| read_key(&self.next_key))
            .flatten()
    }

    /// The key to ask for the next certificate for `site` with: the one that is waiting, else a new one,
    /// which is on disk before this returns. A file that holds no key for `site` is replaced.
    pub(crate) fn next_key(&self, site: &str) -> io::Result<KeyPair> {
        if let Some(k) = self.waiting_key(site) {
            return Ok(k);
        }
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(other)?;
        if let Some(dir) = self.next_key.parent() {
            super::identity::create_dir(dir)?;
        }
        let pem = Zeroizing::new(key.serialize_pem());
        let pem = Zeroizing::new(format!("{}\n{}", first_line(site), pem.as_str()));
        write_atomic(&self.next_key, pem.as_bytes())?;
        Ok(key)
    }

    /// Gives the waiting key up, after the cloud refused it.
    pub(crate) fn drop_next_key(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.next_key) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// The key of the certificate in use.
    pub(crate) fn key_in_use(&self) -> Option<KeyPair> {
        read_key(&self.in_use)
    }

    /// The certificate in use, DER.
    fn leaf_in_use(&self) -> Option<CertificateDer<'static>> {
        CertificateDer::from_pem_file(&self.in_use).ok()
    }

    /// The public key and the certificate in use, DER.
    pub(crate) fn pair_in_use(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let key = self.key_in_use()?.subject_public_key_info();
        Some((key, self.leaf_in_use()?.to_vec()))
    }

    /// REQ: CLD-929 — writes `key` down in the home's record, with the certificate that came for it.
    pub(crate) fn record(&self, site: &str, key: &KeyPair, leaf: Option<&[u8]>, now: u64) {
        let file = self.in_use.with_file_name(super::own_certs::FILE);
        super::own_certs::note(
            &file,
            self.kind.main(site),
            &key.subject_public_key_info(),
            leaf,
            now,
        );
    }

    /// Where the certificate goes.
    pub(crate) fn shared(&self) -> Arc<HostedCert> {
        Arc::clone(&self.shared)
    }

    /// The dates of the certificate in use.
    pub(crate) fn validity(&self) -> Option<Validity> {
        let der = self.leaf_in_use()?;
        let (_, cert) = X509Certificate::from_der(&der).ok()?;
        Some(dates_of(&cert))
    }

    /// The site that the certificate in use names.
    pub(crate) fn site_in_use(&self) -> Option<String> {
        let der = self.leaf_in_use()?;
        let (_, cert) = X509Certificate::from_der(&der).ok()?;
        let names = cert.subject_alternative_name().ok()??;
        let plain = names.value.general_names.iter().filter_map(|n| match n {
            GeneralName::DNSName(n) if !n.starts_with("*.") => Some(n.to_ascii_lowercase()),
            _ => None,
        });
        // The node's own name is below the one that all share.
        plain.max_by_key(String::len)
    }

    /// The dates of the certificate in use, when it is one for `site`.
    pub(crate) fn validity_for(&self, site: &str) -> Option<Validity> {
        let der = self.leaf_in_use()?;
        let (_, cert) = X509Certificate::from_der(&der).ok()?;
        names_exactly(&cert, self.kind.names(site)).then(|| dates_of(&cert))
    }

    /// Checks `chain` (DER, the certificate first) for `site` at `now` (Unix seconds) and the key that
    /// it was asked for with, and only when everything holds stores it with that key and puts it in
    /// use. On any fault nothing changes.
    pub(crate) fn install(
        &self,
        chain: &[Vec<u8>],
        site: &str,
        now: u64,
        asked: Asked,
    ) -> Result<Installed, ChainFault> {
        // The tunnel refuses a longer frame already; nothing is parsed here that breaks its bounds.
        if chain.len() > MAX_CHAIN || chain.iter().any(|c| c.len() > MAX_CERT_BYTES) {
            return Err(ChainFault::Malformed);
        }
        let given_up = self.given_up.lock().unwrap_or_else(PoisonError::into_inner);
        if *given_up {
            return Err(ChainFault::Names);
        }
        let leaf = chain.first().ok_or(ChainFault::Malformed)?;
        if (self.leaf_in_use()).is_some_and(|l| l.as_ref() == leaf.as_slice()) {
            return Ok(Installed::Same);
        }
        let key = match asked {
            Asked::InUse => self.key_in_use(),
            Asked::Next => self.waiting_key(site),
        };
        let key = key.ok_or(ChainFault::WrongKey)?;
        check_chain(
            chain,
            &key.subject_public_key_info(),
            (self.kind.names(site), site),
            now,
            &self.roots,
        )?;
        let mut pem = Zeroizing::new(String::new());
        for der in chain {
            pem.push_str(&pem_block("CERTIFICATE", der));
        }
        pem.push_str(&Zeroizing::new(key.serialize_pem()));
        let stored = write_atomic(&self.in_use, pem.as_bytes()).and_then(|()| self.publish());
        self.record(site, &key, Some(leaf.as_slice()), now);
        stored.map_err(|e| {
            warn!("{} can't be stored anew: {e}", self.kind.what());
            ChainFault::Store
        })?;
        // From here on the key is in the other file too; if this fails, `load` takes it away.
        if asked == Asked::Next {
            let _ = self.drop_next_key();
        }
        Ok(Installed::New)
    }
}

/// The line before the waiting key: PEM allows text there (RFC 7468 section 2).
fn first_line(site: &str) -> String {
    format!("Site: {site}")
}

/// The private key of the PEM file `path`, when there is a good one.
fn read_key(path: &Path) -> Option<KeyPair> {
    let pem = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    // `KeyPair` reads the file's first block, and in the file in use that is a certificate.
    let start = pem.find("-----BEGIN PRIVATE KEY-----")?;
    KeyPair::from_pem(&pem[start..]).ok()
}

pub(crate) fn pem_block(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (line, left) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = left;
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// The dates of the certificate `der`.
pub(crate) fn dates(der: &[u8]) -> Option<Validity> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(dates_of(&cert))
}

fn dates_of(cert: &X509Certificate<'_>) -> Validity {
    Validity {
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
    }
}

/// Whether `cert` names `want` and nothing else.
fn names_exactly(cert: &X509Certificate<'_>, mut want: [String; 2]) -> bool {
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let mut names = Vec::new();
    for n in &san.value.general_names {
        let GeneralName::DNSName(n) = n else {
            return false;
        };
        names.push(n.to_ascii_lowercase());
    }
    names.sort_unstable();
    want.sort_unstable();
    names == want
}

fn check_chain(
    chain: &[Vec<u8>],
    spki: &[u8],
    (names, site): ([String; 2], &str),
    now: u64,
    roots: &Arc<RootCertStore>,
) -> Result<(), ChainFault> {
    let [leaf, issuers @ ..] = chain else {
        return Err(ChainFault::Malformed);
    };
    let Ok(([], cert)) = X509Certificate::from_der(leaf) else {
        return Err(ChainFault::Malformed);
    };
    if cert.public_key().raw != spki {
        return Err(ChainFault::WrongKey);
    }
    if !names_exactly(&cert, names) {
        return Err(ChainFault::Names);
    }
    // The path to a root, the dates of every certificate on it, and its use for a server.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), provider)
        .build()
        .map_err(|_| ChainFault::Untrusted)?;
    let der = |c: &Vec<u8>| CertificateDer::from(c.clone());
    let issuers: Vec<_> = issuers.iter().map(der).collect();
    let name = ServerName::try_from(site.to_owned()).map_err(|_| ChainFault::Names)?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(now));
    verifier
        .verify_server_cert(&der(leaf), &issuers, &name, &[], at)
        .map(|_| ())
        .map_err(|e| {
            use rustls::CertificateError as C;
            match e {
                rustls::Error::InvalidCertificate(
                    C::Expired
                    | C::ExpiredContext { .. }
                    | C::NotValidYet
                    | C::NotValidYetContext { .. },
                ) => ChainFault::Dates,
                rustls::Error::InvalidCertificate(C::BadEncoding) => ChainFault::Malformed,
                _ => ChainFault::Untrusted,
            }
        })
}

#[cfg(test)]
#[path = "hosted_cert_tests.rs"]
pub(super) mod tests;
