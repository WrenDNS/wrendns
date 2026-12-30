//! TLS certificates for DoT and DoH (REQ: DNS-002, DNS-003; `spec/03` §1).
//!
//! The certificate and key come from PEM files and are re-read when either file changes
//! (cert-manager renews by swapping the Secret's files), so new handshakes use the new
//! certificate without a restart; established connections keep theirs. A failed reload keeps
//! the previous certificate.
//!
//! Client IDs from SNI (FLT-006): when the certificate has a wildcard name `*.dns.example.com`
//! and a client connects with SNI `kids-tablet.dns.example.com`, the client ID is
//! `kids-tablet`. No extra configuration: the certificate says which names are ours.
//!
//! REQ: CLD-926, CLD-927 (ADR-1180) — [`HostedCert`] is a second certificate, for the names of the
//! node's DNS site: a store picks it by the client's SNI, and a listener without files uses it alone.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::SystemTime;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::handler::{ClientId, RequestMeta, Transport};

/// File identity used to notice changes: (modified time, length) of each file.
/// What a reload check compares: per file its modification time, its length and a digest of its
/// bytes. The digest is what catches a renewal that lands within the same timestamp tick (coarse
/// mtimes on some filesystems) with the same length, as an ECDSA key file has: the other two
/// fields are then unchanged (#333).
type Stamp = [(Option<SystemTime>, u64, u64); 2];

#[derive(Debug)]
struct Loaded {
    key: Arc<CertifiedKey>,
    stamp: Stamp,
    /// Lowercased base names of the certificate's wildcard names (`dns.example.com`).
    wildcard_bases: Vec<String>,
}

/// The certificate for the names under which the node's own listeners are reached through WrenDNS
/// Cloud (REQ: CLD-926, CLD-927; ADR-1180), shared by every [`CertStore`] that is given it. Empty
/// until the node has one; a listener that has nothing else then starts to answer, with no restart.
#[derive(Debug, Default)]
pub struct HostedCert {
    current: RwLock<Option<Arc<Hosted>>>,
    /// Who opened a connection under one of its names since the last [`Self::take_users`], and when
    /// last, in Unix seconds. Written once for each connection, never for each query.
    users: Mutex<HashMap<HostedUser, u64>>,
}

/// Devices kept until they are taken; more are not noted.
const MAX_USERS: usize = 1024;

/// What a connection under a name of the [`HostedCert`] says of the device that opened it (REQ:
/// CLD-903): the facts that identify the device of a query on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostedUser {
    /// The peer's address; for a relayed connection only what the relay reported.
    pub peer: IpAddr,
    pub client_id: Option<ClientId>,
    pub transport: Transport,
    pub gated: bool,
    pub relayed: bool,
}

#[derive(Debug)]
struct Hosted {
    loaded: Loaded,
    /// The certificate's names, lowercased; a wildcard is in `loaded.wildcard_bases` instead.
    names: Vec<String>,
    /// When it begins and ends, Unix seconds, if whoever loaded it said so.
    dates: Option<(i64, i64)>,
}

impl Hosted {
    /// Whether the certificate is for `sni`: one of its names, or one label below a wildcard's.
    fn covers(&self, sni: &str) -> bool {
        let sni = sni.strip_suffix('.').unwrap_or(sni);
        self.names.iter().any(|n| n.eq_ignore_ascii_case(sni))
            || sni.split_once('.').is_some_and(|(label, rest)| {
                !label.is_empty()
                    && (self.loaded.wildcard_bases.iter()).any(|b| b.eq_ignore_ascii_case(rest))
            })
    }
}

impl HostedCert {
    /// Puts the certificate and key of the PEM file `path` in use: the chain, leaf first, and the
    /// key in the same file, so that one rename replaces both. New handshakes use it; connections
    /// that are open keep theirs. On an error the one in use stays. Its dates are not judged here.
    pub fn load(&self, path: &Path) -> io::Result<()> {
        self.load_dated(path, None)
    }

    /// REQ: CLD-930 — as [`Self::load`], with the dates that [`Self::valid_for`] goes by.
    pub fn load_dated(&self, path: &Path, dates: Option<(i64, i64)>) -> io::Result<()> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        self.put(path, read(path, path, &provider)?, dates)
    }

    /// REQ: CLD-903 — [`Self::load`] from memory, for a pair that is in no file.
    pub fn load_pem(&self, pem: &[u8]) -> io::Result<()> {
        let at = Path::new("the stored certificate");
        let chain = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid(at, e))?;
        let key = PrivateKeyDer::from_pem_slice(pem).map_err(|e| invalid(at, e))?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        self.put(
            at,
            pair(at, at, chain, key, Stamp::default(), &provider)?,
            None,
        )
    }

    fn put(&self, path: &Path, loaded: Loaded, dates: Option<(i64, i64)>) -> io::Result<()> {
        let leaf = loaded.key.end_entity_cert().map_err(|e| invalid(path, e))?;
        let names = webpki::EndEntityCert::try_from(leaf)
            .map_err(|e| invalid(path, e))?
            .valid_dns_names()
            .filter(|n| !n.starts_with("*."))
            .map(str::to_ascii_lowercase)
            .collect();
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(Hosted {
            loaded,
            names,
            dates,
        }));
        Ok(())
    }

    /// Takes the certificate out of use.
    pub fn clear(&self) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// REQ: CLD-931 — whether there is a certificate, and it is for `sni`.
    pub fn is_for(&self, sni: &str) -> bool {
        self.get().is_some_and(|h| h.covers(sni))
    }

    /// REQ: CLD-931 — its plain names, lowercased; empty while there is none.
    pub fn names(&self) -> Vec<String> {
        self.get().map_or_else(Vec::new, |h| h.names.clone())
    }

    /// REQ: CLD-930 (ADR-1185 point 6) — whether a client that asked for `sni` got this certificate and
    /// may believe it at `now` (Unix seconds); `None`: it got another one.
    pub fn valid_for(&self, sni: Option<&str>, now: i64) -> Option<bool> {
        let hosted = self.get()?;
        sni.is_some_and(|s| hosted.covers(s)).then(|| {
            hosted
                .dates
                .is_some_and(|(from, to)| (from..=to).contains(&now))
        })
    }

    /// REQ: CLD-903 — the devices noted since the last call, each with its last time.
    pub fn take_users(&self) -> HashMap<HostedUser, u64> {
        std::mem::take(&mut *self.users.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn note(&self, user: HostedUser) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        if users.len() < MAX_USERS || users.contains_key(&user) {
            users.insert(user, now);
        }
    }

    /// Whether there is one.
    pub fn is_loaded(&self) -> bool {
        self.get().is_some()
    }

    fn get(&self) -> Option<Arc<Hosted>> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A listener's certificate and key from files, reloadable; and beside or in place of them the
/// node's [`HostedCert`].
#[derive(Debug)]
pub struct CertStore {
    own: Option<Arc<Own>>,
    /// REQ: CLD-903 - a certificate the cluster gets for itself, in place of files.
    issued: Option<Arc<HostedCert>>,
    hosted: Option<Arc<HostedCert>>,
    /// REQ: CLD-931 — names that get no handshake here.
    never: Option<Arc<HostedCert>>,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug)]
struct Own {
    cert: PathBuf,
    key: PathBuf,
    current: RwLock<Arc<Loaded>>,
}

impl Own {
    fn get(&self) -> Arc<Loaded> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }
}

fn invalid(path: &Path, e: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {e}", path.display()),
    )
}

fn stamp(cert: &Path, key: &Path) -> Stamp {
    use std::hash::{Hash, Hasher};
    let one = |p: &Path| {
        let Ok(meta) = std::fs::metadata(p) else {
            return (None, 0, 0);
        };
        let digest = std::fs::read(p).map_or(0, |bytes| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            bytes.hash(&mut h);
            h.finish()
        });
        (meta.modified().ok(), meta.len(), digest)
    };
    [one(cert), one(key)]
}

impl CertStore {
    /// Loads `cert` (a PEM chain, leaf first) and `key` (PEM PKCS#8, PKCS#1, or SEC1).
    pub fn load(cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> io::Result<Arc<Self>> {
        Self::build(cert.into(), key.into(), None)
    }

    /// REQ: CLD-927 — as [`CertStore::load`], and for the names of `hosted` its certificate instead.
    pub fn load_beside(
        cert: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
        hosted: Arc<HostedCert>,
    ) -> io::Result<Arc<Self>> {
        Self::build(cert.into(), key.into(), Some(hosted))
    }

    /// REQ: CLD-927 — a store with no files: the certificate is `hosted`'s, whatever name a client
    /// asks for. While it is empty every handshake is refused.
    pub fn hosted_only(hosted: Arc<HostedCert>) -> Arc<Self> {
        Arc::new(Self {
            own: None,
            issued: None,
            hosted: Some(hosted),
            never: None,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        })
    }

    /// REQ: CLD-903 (ADR-1232) — a store whose own certificate is `issued`, which the node replaces while
    /// the listener runs, and for the names of `hosted` its certificate instead. While neither has one
    /// every handshake is refused.
    pub fn issued(issued: Arc<HostedCert>, hosted: Arc<HostedCert>) -> Arc<Self> {
        Arc::new(Self {
            own: None,
            issued: Some(issued),
            hosted: Some(hosted),
            never: None,
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        })
    }

    /// REQ: CLD-927 — this store's own certificate, whose files are still re-read for both, and for the
    /// names of `hosted` its certificate instead.
    #[must_use]
    pub fn beside(&self, hosted: Arc<HostedCert>) -> Arc<Self> {
        Arc::new(Self {
            own: self.own.clone(),
            issued: self.issued.clone(),
            hosted: Some(hosted),
            never: None,
            provider: Arc::clone(&self.provider),
        })
    }

    /// REQ: CLD-931 (ADR-1185 point 7) — the same store that refuses the handshake for the names of `other`:
    /// the web UI has no HTTP/3, and a browser that tries it falls back.
    #[must_use]
    pub fn never_for(&self, other: Arc<HostedCert>) -> Arc<Self> {
        Arc::new(Self {
            own: self.own.clone(),
            issued: self.issued.clone(),
            hosted: self.hosted.clone(),
            never: Some(other),
            provider: Arc::clone(&self.provider),
        })
    }

    fn build(
        cert: PathBuf,
        key: PathBuf,
        hosted: Option<Arc<HostedCert>>,
    ) -> io::Result<Arc<Self>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let current = RwLock::new(Arc::new(read(&cert, &key, &provider)?));
        Ok(Arc::new(Self {
            own: Some(Arc::new(Own { cert, key, current })),
            issued: None,
            hosted,
            never: None,
            provider,
        }))
    }

    /// Re-reads the files if either changed. `Ok(true)` when a new certificate is in use;
    /// on error the previous one stays.
    pub fn reload_if_changed(&self) -> io::Result<bool> {
        let Some(own) = &self.own else {
            return Ok(false);
        };
        let now = stamp(&own.cert, &own.key);
        if now == own.get().stamp {
            return Ok(false);
        }
        let loaded = read(&own.cert, &own.key, &self.provider)?;
        *own.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(loaded);
        Ok(true)
    }

    /// The certificate file (for logs); empty for a store with no files.
    pub fn cert_path(&self) -> &Path {
        self.own.as_ref().map_or(Path::new(""), |o| &o.cert)
    }

    /// A server config that resolves to this store's current certificate, offering `alpn`.
    pub fn server_config(self: &Arc<Self>, alpn: &[&[u8]]) -> io::Result<Arc<ServerConfig>> {
        let mut cfg = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| invalid(self.cert_path(), e))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(cfg))
    }

    /// The client ID carried in `sni`: the single label in front of one of the
    /// certificate's wildcard names, the hosted one's included.
    pub fn client_id(&self, sni: &str) -> Option<ClientId> {
        let sni = sni.trim_end_matches('.').to_ascii_lowercase();
        let (label, rest) = sni.split_once('.')?;
        let below = |l: &Loaded| l.wildcard_bases.iter().any(|b| b == rest);
        let hosted = self.hosted.as_ref().and_then(|h| h.get());
        let issued = self.issued.as_ref().and_then(|h| h.get());
        (self.own.as_ref().is_some_and(|o| below(&o.get()))
            || issued.is_some_and(|h| below(&h.loaded))
            || hosted.is_some_and(|h| below(&h.loaded)))
        .then(|| ClientId::new(label))
        .flatten()
    }

    /// REQ: CLD-903 — whether `sni` is a name of the node's hosted certificate.
    pub(crate) fn hosted_name(&self, sni: Option<&str>) -> bool {
        let hosted = self.hosted.as_ref().and_then(|h| h.get());
        hosted.is_some_and(|h| sni.is_some_and(|s| h.covers(s)))
    }

    /// REQ: CLD-903 — notes the device of a connection that was opened under such a name. The caller
    /// has asked whether the key is known where one is needed: the notes of a minute are few, and
    /// made-up keys from the internet would crowd the real devices out.
    pub(crate) fn note_hosted(&self, meta: &RequestMeta, relayed: bool) {
        if let Some(h) = &self.hosted {
            h.note(HostedUser {
                peer: meta.peer.ip().to_canonical(),
                client_id: meta.client_id,
                transport: meta.transport,
                gated: meta.gated,
                relayed,
            });
        }
    }

    /// The key and chain for a client that asks for `sni`.
    fn pick(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        let hosted = self.hosted.as_ref().and_then(|h| h.get());
        let own = (self.own.as_ref().map(|o| Arc::clone(&o.get().key))).or_else(|| {
            let issued = self.issued.as_ref()?.get()?;
            Some(Arc::clone(&issued.loaded.key))
        });
        match (own, hosted) {
            (Some(own), Some(h)) if !sni.is_some_and(|s| h.covers(s)) => Some(own),
            (_, Some(h)) => Some(Arc::clone(&h.loaded.key)),
            (own, None) => own,
        }
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name();
        if let (Some(never), Some(name)) = (&self.never, sni)
            && never.is_for(name)
        {
            return None;
        }
        self.pick(sni)
    }
}

fn read(cert: &Path, key: &Path, provider: &CryptoProvider) -> io::Result<Loaded> {
    // Stamp first: a change while reading is picked up by the next check.
    let stamp = stamp(cert, key);
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| invalid(cert, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| invalid(cert, e))?;
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|e| invalid(key, e))?;
    pair(cert, key, chain, key_der, stamp, provider)
}

/// The chain and the key it is for, ready to serve; `cert` and `key` name them in an error.
fn pair(
    cert: &Path,
    key: &Path,
    chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    stamp: Stamp,
    provider: &CryptoProvider,
) -> io::Result<Loaded> {
    let leaf = chain
        .first()
        .ok_or_else(|| invalid(cert, "no certificate"))?;
    let wildcard_bases = webpki::EndEntityCert::try_from(leaf)
        .map_err(|e| invalid(cert, e))?
        .valid_dns_names()
        .filter_map(|n| n.strip_prefix("*.").map(str::to_ascii_lowercase))
        .collect();
    let certified = CertifiedKey::from_der(chain, key_der, provider).map_err(|e| {
        invalid(
            key,
            format!("doesn't match the certificate or isn't supported: {e}"),
        )
    })?;
    Ok(Loaded {
        key: Arc::new(certified),
        stamp,
        wildcard_bases,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name)
    }

    #[test]
    fn dns_002_loads_and_reloads_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("tls.crt"), dir.path().join("tls.key"));
        std::fs::copy(fixture("a.crt"), &cert).unwrap();
        std::fs::copy(fixture("a.key"), &key).unwrap();
        let store = CertStore::load(&cert, &key).unwrap();
        let leaf = |s: &CertStore| {
            s.pick(None)
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .as_ref()
                .to_vec()
        };
        let first = leaf(&store);
        assert!(!store.reload_if_changed().unwrap(), "unchanged");

        // A renewal: both files replaced within the same timestamp tick (#333). b.* are the same
        // length as a.*, so only the content tells them apart; the mtimes are set back to the old ones.
        let (old_cert, old_key) = (
            std::fs::metadata(&cert).unwrap().modified().unwrap(),
            std::fs::metadata(&key).unwrap().modified().unwrap(),
        );
        std::fs::copy(fixture("b.crt"), &cert).unwrap();
        std::fs::copy(fixture("b.key"), &key).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&cert)
            .unwrap()
            .set_modified(old_cert)
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&key)
            .unwrap()
            .set_modified(old_key)
            .unwrap();
        assert!(store.reload_if_changed().unwrap());
        assert_ne!(leaf(&store), first);

        // A broken file keeps the last good certificate.
        std::fs::write(&key, "not a key, and a different length").unwrap();
        assert!(store.reload_if_changed().is_err());
        assert_ne!(leaf(&store), first);
        // A key that doesn't match the certificate is refused at load.
        assert!(CertStore::load(fixture("a.crt"), fixture("b.key")).is_err());
    }

    #[test]
    fn flt_006_client_id_from_sni() {
        // a.crt: dns.test and *.dns.test.
        let store = CertStore::load(fixture("a.crt"), fixture("a.key")).unwrap();
        assert_eq!(
            store.client_id("kids-tablet.dns.test").unwrap().as_str(),
            "kids-tablet"
        );
        assert_eq!(
            store.client_id("Kids-Tablet.DNS.test.").unwrap().as_str(),
            "kids-tablet"
        );
        assert!(store.client_id("dns.test").is_none());
        assert!(store.client_id("a.b.dns.test").is_none());
        assert!(store.client_id("x.other.test").is_none());
    }

    /// A PEM file with the chain and then the key, as the node writes the hosted one.
    fn one_file(dir: &Path, which: &str) -> PathBuf {
        let read = |x: &str| std::fs::read_to_string(fixture(&format!("{which}.{x}"))).unwrap();
        let path = dir.join(format!("{which}.pem"));
        std::fs::write(&path, format!("{}{}", read("crt"), read("key"))).unwrap();
        path
    }

    fn leaf_of(name: &str) -> Vec<u8> {
        CertificateDer::from_pem_file(fixture(name))
            .unwrap()
            .to_vec()
    }

    // REQ: CLD-927 — the hosted certificate is for its own names only, beside a listener's own one.
    /// REQ: CLD-903, CLD-931 - a listener with a certificate of the cluster keeps it when some names are
    /// refused there (DoH3 beside the web UI), and when it is given the hosted certificate.
    #[test]
    fn cld_903_a_listener_keeps_the_clusters_certificate_when_names_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (issued, hosted) = (Arc::new(HostedCert::default()), Arc::default());
        issued.load(&one_file(dir.path(), "b")).unwrap();
        let store = CertStore::issued(Arc::clone(&issued), Arc::clone(&hosted));
        for s in [
            store.never_for(Arc::new(HostedCert::default())),
            store.beside(Arc::clone(&hosted)),
        ] {
            let got = s.pick(Some("phone.dns.test")).unwrap();
            assert_eq!(got.end_entity_cert().unwrap().to_vec(), leaf_of("b.crt"));
        }
    }

    #[test]
    fn cld_927_the_hosted_certificate_is_picked_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let hosted = Arc::new(HostedCert::default());
        // Both are for `dns.test` and `*.dns.test`: the listener's own is b, the hosted one a.
        let store = CertStore::load_beside(fixture("b.crt"), fixture("b.key"), Arc::clone(&hosted))
            .unwrap();
        let got = |sni: Option<&str>| store.pick(sni).unwrap().end_entity_cert().unwrap().to_vec();
        assert_eq!(got(Some("dns.test")), leaf_of("b.crt"), "none yet");
        hosted.load(&one_file(dir.path(), "a")).unwrap();
        for sni in [
            "dns.test",
            "DNS.test",
            "dns.test.",
            "phone.dns.test",
            "Phone.Dns.Test",
        ] {
            assert_eq!(got(Some(sni)), leaf_of("a.crt"), "{sni}");
        }
        for sni in [
            "a.b.dns.test",
            ".dns.test",
            "xdns.test",
            "test",
            "router.lan",
        ] {
            assert_eq!(got(Some(sni)), leaf_of("b.crt"), "{sni}");
        }
        assert_eq!(got(None), leaf_of("b.crt"));
        // The label below the wildcard is the client's ID here too.
        assert_eq!(store.client_id("phone.dns.test").unwrap().as_str(), "phone");
        // The same beside a store that is there already.
        let own = CertStore::load(fixture("b.crt"), fixture("b.key")).unwrap();
        let both = own.beside(Arc::clone(&hosted));
        let leaf = |s: &CertStore, sni| {
            s.pick(Some(sni))
                .unwrap()
                .end_entity_cert()
                .unwrap()
                .to_vec()
        };
        assert_eq!(leaf(&both, "dns.test"), leaf_of("a.crt"));
        assert_eq!(leaf(&both, "router.lan"), leaf_of("b.crt"));
        assert_eq!(leaf(&own, "dns.test"), leaf_of("b.crt"));
        hosted.clear();
        assert_eq!(got(Some("dns.test")), leaf_of("b.crt"));
    }

    // REQ: CLD-927 — a listener without files has no certificate until the hosted one comes.
    // REQ: CLD-930 — who got the certificate, and whether its dates hold; without dates nobody may believe
    // it.
    #[test]
    fn cld_930_the_hosted_certificate_says_whether_it_is_valid() {
        // a.crt: dns.test and *.dns.test.
        let dir = tempfile::tempdir().unwrap();
        let both = dir.path().join("both.pem");
        let read = |n| std::fs::read_to_string(fixture(n)).unwrap();
        std::fs::write(&both, read("a.crt") + &read("a.key")).unwrap();
        let hosted = HostedCert::default();
        assert_eq!(hosted.valid_for(Some("dns.test"), 5), None);
        hosted.load_dated(&both, Some((5, 9))).unwrap();
        for (now, valid) in [(4, false), (5, true), (9, true), (10, false)] {
            assert_eq!(hosted.valid_for(Some("DNS.test."), now), Some(valid));
        }
        assert_eq!(hosted.valid_for(Some("other.test"), 5), None);
        assert_eq!(hosted.valid_for(None, 5), None);
        hosted.load(&both).unwrap();
        assert_eq!(hosted.valid_for(Some("dns.test"), 5), Some(false));
        hosted.clear();
        assert_eq!(hosted.valid_for(Some("dns.test"), 5), None);
    }

    #[test]
    fn cld_927_a_store_without_files_waits_for_the_hosted_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let hosted = Arc::new(HostedCert::default());
        let store = CertStore::hosted_only(Arc::clone(&hosted));
        assert!(store.client_id("phone.dns.test").is_none());
        assert!(store.server_config(&[b"dot"]).is_ok());
        assert!(store.pick(Some("dns.test")).is_none() && !hosted.is_loaded());
        hosted.load(&one_file(dir.path(), "a")).unwrap();
        for sni in [Some("dns.test"), Some("198.51.100.7"), None] {
            assert!(store.pick(sni).is_some(), "{sni:?}");
        }
        // The label below its wildcard is the client's ID.
        assert_eq!(store.client_id("Phone.dns.test").unwrap().as_str(), "phone");
        assert!(!store.reload_if_changed().unwrap());
        // A file that is no good leaves the one in use.
        let bad = dir.path().join("bad.pem");
        std::fs::write(&bad, std::fs::read(fixture("a.crt")).unwrap()).unwrap();
        assert!(hosted.load(&bad).is_err());
        assert!(hosted.load(&dir.path().join("none.pem")).is_err());
        assert!(hosted.is_loaded());
    }
}
