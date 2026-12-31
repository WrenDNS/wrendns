// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920 (T36.10d; ADR-1082 point 3, ADR-1097 point 1, ADR-1232) - where the certificates live:
//! the reserved stored secrets (the account key, and each certificate's key and chain), which reach
//! every full member with the other secrets, and on a node whose listener uses one, a file of its
//! own that the listener serves from.
//!
//! A chain is judged before it is stored ([`judge`]): it is for exactly the key and the names that were
//! asked for, it is valid now, and (but for the staging service) it leads to a public root. Each
//! member looks again before it serves a pair ([`install`]), at what the pair itself shows: the key
//! fits, the names can be the entry's, and it is valid now. It does not look for the path to a root
//! again. What fails a check replaces nothing. The file of the last run is served from the start
//! whatever its dates say ([`load_at_start`]): the clock may not be right yet. The key leaves the
//! store only into that file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rcgen::{KeyPair, PublicKeyData as _};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use wrendns_api::auth::Role;
use wrendns_api::secrets_api::{SecretOp, SecretText, SecretWrite};
use wrendns_net::HostedCert;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
use zeroize::Zeroizing;

use crate::http::Sources;

/// The secret of the account key.
pub(super) const ACCOUNT: &str = "acme.account";
/// The most certificates in a chain.
const MAX_CHAIN: usize = 6;
/// A new certificate needs two more secrets; this many are left for credentials.
const MAX_STORED: usize = 100;

fn key_name(name: &str) -> String {
    format!("cert.{name}.key")
}
fn chain_name(name: &str) -> String {
    format!("cert.{name}.chain")
}

/// A certificate ready to serve.
#[derive(Default)]
struct Ready {
    cert: Arc<HostedCert>,
    /// The digest of the pair in it, and of the last stored pair that was refused, with why.
    of: Option<[u8; 32]>,
    refused: Option<([u8; 32], String)>,
}

/// The certificates that this process can serve, by entry.
static READY: LazyLock<Mutex<HashMap<String, Ready>>> = LazyLock::new(Mutex::default);

fn ready() -> MutexGuard<'static, HashMap<String, Ready>> {
    READY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The certificate that the listeners naming the entry `name` share; empty until there is one.
pub(crate) fn serving(name: &str) -> Arc<HostedCert> {
    Arc::clone(&ready().entry(name.to_owned()).or_default().cert)
}

fn digest(pair: &[u8]) -> Option<[u8; 32]> {
    let d = ring::digest::digest(&ring::digest::SHA256, pair);
    d.as_ref().try_into().ok()
}

/// What a chain says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) leaf: Vec<u8>,
    pub(crate) names: Vec<String>,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    /// It leads to a public root: browsers and phones trust it. False for the staging service's.
    pub(crate) trusted: bool,
}

/// The public roots, as the node's HTTPS client has them.
pub(super) fn public_roots() -> Arc<RootCertStore> {
    static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    });
    Arc::clone(&ROOTS)
}

fn ders(chain: &str) -> Option<Vec<CertificateDer<'static>>> {
    let all: Vec<_> = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<_, _>>()
        .ok()?;
    (!all.is_empty() && all.len() <= MAX_CHAIN).then_some(all)
}

/// The names of a certificate, lowercase and sorted; none when it has any other kind of name.
fn names_of(cert: &X509Certificate<'_>) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for n in &cert.subject_alternative_name().ok()??.value.general_names {
        let GeneralName::DNSName(n) = n else {
            return None;
        };
        names.push(n.to_ascii_lowercase());
    }
    names.sort();
    names.dedup();
    Some(names)
}

/// Reads a chain (PEM, the certificate first). `now` is when its path to a root is judged.
pub(super) fn facts(chain: &str, roots: &Arc<RootCertStore>, now: i64) -> Option<Facts> {
    let all = ders(chain)?;
    let (rest, cert) = X509Certificate::from_der(&all[0]).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let names = names_of(&cert)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::clone(roots), provider)
        .build()
        .ok()?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(now).ok()?));
    // A wildcard is judged by a name below it.
    let one = names.first()?.replacen("*.", "a.", 1);
    let trusted = ServerName::try_from(one).is_ok_and(|n| {
        verifier
            .verify_server_cert(&all[0], &all[1..], &n, &[], at)
            .is_ok()
    });
    Some(Facts {
        names,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        trusted,
        leaf: all[0].to_vec(),
    })
}

/// The certificate itself (DER) of a chain. It is read alone: a signed certificate is noted also
/// when the rest of the chain is broken or too long and [`judge`] refuses it.
pub(super) fn leaf_of(chain: &str) -> Option<Vec<u8>> {
    let first = CertificateDer::pem_slice_iter(chain.as_bytes()).next()?;
    first.ok().map(|d| d.to_vec())
}

/// REQ: API-918 - from when and until when the certificate `leaf` (DER) is valid.
pub(super) fn dates_of(leaf: &[u8]) -> Option<(i64, i64)> {
    let (_, cert) = X509Certificate::from_der(leaf).ok()?;
    let v = cert.validity();
    Some((v.not_before.timestamp(), v.not_after.timestamp()))
}

/// Judges a chain that the authority gave for `names` and the public key `spki`
/// (`SubjectPublicKeyInfo`, DER): a key of this node's, or a companion's (API-918).
pub(super) fn judge(
    chain: &str,
    spki: &[u8],
    names: &[String],
    now: i64,
    staging: bool,
    roots: &Arc<RootCertStore>,
) -> Result<Facts, String> {
    let f = facts(chain, roots, now).ok_or("the answer is not a certificate chain")?;
    if !fits(&f.leaf, spki) {
        return Err("the certificate is for another key".into());
    }
    if f.names != names {
        return Err("the certificate is not for exactly the names that were ordered".into());
    }
    if now < f.not_before || now >= f.not_after {
        return Err("the certificate is not valid now: check this node's clock".into());
    }
    if !staging && !f.trusted {
        return Err("the certificate does not lead to a public root".into());
    }
    Ok(f)
}

/// Whether the certificate `leaf` is for the public key `spki`.
fn fits(leaf: &[u8], spki: &[u8]) -> bool {
    X509Certificate::from_der(leaf).is_ok_and(|(_, c)| c.public_key().raw == spki)
}

/// Why the certificate `leaf` can't be served for the entry `name`, if it can't.
fn unfit(name: &str, leaf: &[u8], now: i64) -> Option<&'static str> {
    let Ok((_, cert)) = X509Certificate::from_der(leaf) else {
        return Some("it can't be read");
    };
    if !names_of(&cert).is_some_and(|n| wrendns_config::certificate::names_fit(name, &n)) {
        return Some("its names are not the entry's");
    }
    let v = cert.validity();
    if now < v.not_before.timestamp() {
        return Some("it is not valid yet: check this node's clock");
    }
    (now >= v.not_after.timestamp()).then_some("it has ended")
}

fn pem_of(src: &Sources, name: &str) -> Option<Zeroizing<String>> {
    let v = src.secrets.get_pem(name).ok()?;
    Some(Zeroizing::new(v.expose().to_owned()))
}

/// The stored chain of the entry `name`.
pub(super) fn stored_chain(src: &Sources, name: &str) -> Option<Zeroizing<String>> {
    pem_of(src, &chain_name(name))
}

/// The account key (PKCS#8, DER), when one is stored. An error when it is stored and can't be read: a
/// new account would then hide the fault.
pub(super) fn account_key(src: &Sources) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    if !src.secrets.exists(ACCOUNT) {
        return Ok(None);
    }
    let pem = src
        .secrets
        .get_pem(ACCOUNT)
        .map_err(|_| "the stored account key can't be read on this node".to_owned())?;
    rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(pem.expose().as_bytes())
        .map(|d| Some(Zeroizing::new(d.secret_pkcs8_der().to_vec())))
        .map_err(|_| "the stored account key is not a key".to_owned())
}

pub(super) async fn put(
    src: &Arc<Sources>,
    name: String,
    mut pem: Zeroizing<String>,
) -> Result<(), String> {
    let op = SecretOp::Put {
        kind: "pem".to_owned(),
        value: SecretText::new(std::mem::take(&mut *pem)),
    };
    write(src, name, op).await
}

async fn write(src: &Arc<Sources>, name: String, op: SecretOp) -> Result<(), String> {
    let w = SecretWrite {
        name,
        op,
        dry_run: false,
        expect: None,
        by: "system: certificates".to_owned(),
        role: Some(Role::Admin),
        agent: None,
    };
    crate::secrets_api::write_here(Arc::clone(src), w)
        .await
        .map(|_| ())
        .map_err(|p| p.detail)
}

/// The names of the entries that have a stored certificate.
pub(super) fn stored(src: &Sources) -> Vec<String> {
    (src.secrets.status().secrets.iter())
        .filter(|s| !s.deleted)
        .filter_map(|s| s.name.strip_prefix("cert.")?.strip_suffix(".chain"))
        .map(str::to_owned)
        .collect()
}

/// Deletes the stored pairs that no entry names and that have ended: nothing else can, since the
/// names are the issuer's own. One that still runs stays, because a listener may serve it.
pub(super) async fn forget_ended(src: &Arc<Sources>, cfg: &wrendns_config::Config, now: i64) {
    for name in stored(src) {
        if cfg.certificate.iter().any(|e| e.name.as_str() == name) {
            continue;
        }
        let ended = stored_chain(src, &name)
            .and_then(|c| facts(&c, &public_roots(), now))
            .is_some_and(|f| f.not_after <= now);
        if !ended {
            continue;
        }
        for secret in [key_name(&name), chain_name(&name)] {
            if let Err(e) = write(src, secret, SecretOp::Delete { force: false }).await {
                tracing::warn!("the ended certificate `{name}` can't be deleted: {e}");
                break;
            }
        }
    }
}

/// Stores a new account key.
pub(super) async fn keep_account(src: &Arc<Sources>, der: &[u8]) -> Result<(), String> {
    put(
        src,
        ACCOUNT.to_owned(),
        Zeroizing::new(crate::cloud::hosted_cert::pem_block("PRIVATE KEY", der)),
    )
    .await
}

/// Whether the store has room for the entry `name`'s certificate.
pub(super) fn room(src: &Sources, name: &str) -> Result<(), String> {
    let live = src
        .secrets
        .status()
        .secrets
        .iter()
        .filter(|s| !s.deleted)
        .count();
    if live + 3 > MAX_STORED && !src.secrets.exists(&chain_name(name)) {
        return Err(format!(
            "{live} secrets are stored, and a certificate would leave too little room for credentials: delete what is not used"
        ));
    }
    Ok(())
}

/// Stores a judged chain and its key: the key first, so that a member that has only one of them sees
/// a pair that does not fit and keeps what it has.
pub(super) async fn keep(
    src: &Arc<Sources>,
    name: &str,
    chain: &str,
    key: &KeyPair,
) -> Result<(), String> {
    put(src, key_name(name), Zeroizing::new(key.serialize_pem())).await?;
    put(
        src,
        chain_name(name),
        Zeroizing::new(chain.trim().to_owned() + "\n"),
    )
    .await
}

/// The file the listeners of this node serve the entry `name` from.
pub(super) fn file(data_dir: &Path, name: &str) -> PathBuf {
    data_dir.join("acme").join(format!("{name}.pem"))
}

/// What the file that the listeners serve the entry `name` from says of itself.
pub(super) fn file_facts(data_dir: &Path, name: &str, now: i64) -> Option<Facts> {
    let pem = Zeroizing::new(std::fs::read_to_string(file(data_dir, name)).ok()?);
    facts(&pem, &public_roots(), now)
}

/// The entries this node's listeners name.
pub(super) fn used(cfg: &wrendns_config::Config) -> Vec<String> {
    let mut out: Vec<String> = cfg
        .listen
        .iter()
        .filter_map(|l| l.certificate.as_ref().map(ToString::to_string))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Puts the files of the last run in use before the listeners start, whatever their dates say. One that
/// can't be read is a warning: DNS starts without it.
pub(crate) fn load_at_start(cfg: &wrendns_config::Config) {
    let dir = Path::new(cfg.node.data_dir.as_str());
    for name in used(cfg) {
        let path = file(dir, &name);
        if path.exists()
            && let Err(e) = serving(&name).load(&path)
        {
            tracing::warn!("the certificate `{name}` can't be used: {e}");
        }
    }
}

/// The stored certificates that a listener of this node names and that [`install`] did not take
/// over, with why.
pub(super) fn refused(src: &Sources, cfg: &wrendns_config::Config) -> Vec<(String, String)> {
    let used = used(cfg);
    let stored = stored(src);
    let g = ready();
    (used.into_iter())
        .filter(|n| stored.contains(n))
        .filter_map(|n| {
            let why = g.get(&n)?.refused.as_ref()?.1.clone();
            Some((n, why))
        })
        .collect()
}

/// Takes over what is stored: every stored pair that fits is made ready to serve, so that a listener
/// which starts to name one has it at once, and one that a listener of this node names goes into its
/// file too, for the next start. Removes the files (keys) that no listener needs any more. Blocking.
///
/// The names are not compared with the ones that the entry has now: after an admin changed them the
/// certificate for the old ones is served until the new one comes.
pub(super) fn install(src: &Sources, now: i64) {
    let cfg = src.config.load();
    let dir = PathBuf::from(cfg.node.data_dir.as_str());
    let used = used(&cfg);
    for name in stored(src) {
        let (Some(chain), Some(key)) = (stored_chain(src, &name), pem_of(src, &key_name(&name)))
        else {
            continue;
        };
        // The store keeps no newline at the end.
        let whole = Zeroizing::new(format!("{}\n{}\n", chain.trim_end(), key.trim_end()));
        let of = digest(whole.as_bytes());
        let live = serving(&name);
        if ready().get(&name).is_none_or(|r| r.of != of) {
            // Half a renewal has arrived: the other half follows.
            let Some(leaf) = leaf_of(&chain).filter(|l| {
                KeyPair::from_pem(&key).is_ok_and(|k| fits(l, &k.subject_public_key_info()))
            }) else {
                continue;
            };
            let bad = unfit(&name, &leaf, now)
                .map(str::to_owned)
                .or_else(|| live.load_pem(whole.as_bytes()).err().map(|e| e.to_string()));
            let mut g = ready();
            let r = g.entry(name.clone()).or_default();
            if let Some(why) = bad {
                // Looked at again each time, because the clock may be set; said once.
                if r.refused.as_ref().map(|(d, _)| *d) != of {
                    tracing::warn!("the stored certificate `{name}` is not taken over: {why}");
                }
                r.refused = of.map(|d| (d, why));
                continue;
            }
            (r.of, r.refused) = (of, None);
            tracing::info!(certificate = %name, "a new certificate is ready to serve");
        } else if let Some(r) = ready().get_mut(&name) {
            // The stored pair is the one in use again.
            r.refused = None;
        }
        let path = file(&dir, &name);
        if used.contains(&name)
            && !std::fs::read(&path).is_ok_and(|b| Zeroizing::new(b).as_slice() == whole.as_bytes())
            && let Err(e) = crate::api_pins::replace(&path, whole.as_bytes())
        {
            tracing::warn!(
                "the certificate `{name}` is in use, but can't be kept for the next start: {e}"
            );
        }
    }
    let Ok(left) = std::fs::read_dir(dir.join("acme")) else {
        return;
    };
    for e in left.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if let Some(n) = n.strip_suffix(".pem")
            && !used.iter().any(|u| u == n)
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Stores an account key, as the secrets of the cluster bring it to a new primary.
#[cfg(test)]
pub(crate) async fn put_for_test(src: &Arc<Sources>, pem: Zeroizing<String>) {
    put(src, ACCOUNT.to_owned(), pem).await.unwrap();
}

/// Takes the account key away: a node that was restored has none.
#[cfg(test)]
pub(crate) async fn drop_account_for_test(src: &Arc<Sources>) {
    write(src, ACCOUNT.to_owned(), SecretOp::Delete { force: true })
        .await
        .unwrap();
}
