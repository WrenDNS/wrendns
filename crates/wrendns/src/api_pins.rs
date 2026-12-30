// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5, ADR-1123 point 14, ADR-1224) - the keys of this node's API certificate, as linked
//! computers know them.
//!
//! A linked computer accepts the keys it was told of. So a key that this node makes is kept when the
//! certificate is made again, and a new one is announced: its pin is with the others for 30 days before
//! the node serves it. An administrator who brings a certificate of their own announces its key here
//! first; a key that comes without is a warning, because every linked computer loses this node.
//!
//! What is announced is in `pins.json` beside the key files, on this node only.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::{fs, io};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use serde::{Deserialize, Serialize};
use wrendns_api::device_link::keys::{
    ApiKey, ApiKeyAnnounced, ApiKeyNext, ApiKeyOp, ApiKeyUnannounced,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;

use crate::api_tls::{self_signed_paths, write_private};

/// How long linked computers can read a pin before its key is served.
pub(crate) const ANNOUNCE_SECS: u64 = 30 * 86_400;
/// The most that one look adds to the time in which a pin was readable: nobody looked in a longer gap.
const LOOK_MAX: u64 = 5 * 60;
/// How often that time is written down; a restart loses at most this much of it.
const SAVE_EVERY: u64 = 3_600;
/// Keys of an administrator's own that may be announced at once.
const MAX_ANNOUNCED: usize = 2;

/// One change of the files at a time.
static FILES: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Pins {
    /// The key this node made to be served next.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<Next>,
    /// Keys an administrator will bring, or has brought.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    announced: Vec<Announced>,
    /// The key served when this node last looked, and whether linked computers were told its pin.
    #[serde(skip_serializing_if = "Option::is_none")]
    served: Option<Served>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unannounced: Option<Unannounced>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Next {
    pin: String,
    made: u64,
    /// Linked computers can read it now.
    #[serde(default)]
    readable: bool,
    /// For how many seconds they could, as last written down.
    #[serde(default)]
    read_secs: u64,
}

/// For how long the next pin was readable, between two times of writing it down. It is counted with a
/// clock that nobody sets and that runs only with this process: a machine without a battery clock starts
/// in the past and then jumps, and while it is off nobody reads a pin here.
#[derive(Debug, Default)]
pub(crate) struct Count {
    pin: String,
    secs: u64,
    last: Option<u64>,
}

impl Count {
    /// Counts up to `up` for `n`, which is readable or not, and says when that is to be written down.
    fn look(&mut self, n: &mut Next, readable: bool, up: u64) {
        if self.pin != n.pin {
            *self = Self {
                pin: n.pin.clone(),
                secs: n.read_secs,
                last: None,
            };
        }
        if readable {
            let gap = self.last.map_or(0, |l| up.saturating_sub(l));
            self.secs += gap.min(LOOK_MAX);
            self.last = Some(up);
        } else {
            // Not there, or no more: the 30 days are of being there.
            (self.secs, self.last) = (0, None);
        }
        if n.readable != readable || self.secs >= n.read_secs + SAVE_EVERY || !readable {
            (n.readable, n.read_secs) = (readable, self.secs);
        }
    }
}

/// Seconds since this process first asked, by the clock that is never set.
pub(crate) fn uptime() -> u64 {
    static START: std::sync::LazyLock<std::time::Instant> =
        std::sync::LazyLock::new(std::time::Instant::now);
    START.elapsed().as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Announced {
    pin: String,
    at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Served {
    pin: String,
    told: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Unannounced {
    pin: String,
    at: u64,
}

fn dir(cfg: &Config) -> PathBuf {
    Path::new(cfg.node.data_dir.as_str()).join("api-tls")
}

fn next_key(cfg: &Config) -> PathBuf {
    dir(cfg).join("next-key.pem")
}

fn read(cfg: &Config) -> io::Result<Pins> {
    match fs::read(dir(cfg).join("pins.json")) {
        Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Pins::default()),
        Err(e) => Err(e),
    }
}

/// Replaces the file whole, so that a crash leaves the old one or the new one.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    write_private(&tmp, bytes)?;
    fs::File::open(&tmp)?.sync_all()?;
    fs::rename(&tmp, path)
}

fn store(cfg: &Config, p: &Pins) -> io::Result<()> {
    replace(&dir(cfg).join("pins.json"), &serde_json::to_vec(p)?)
}

/// The pin of a public key: `sha256/` and the base64 of the SHA-256 of its `SubjectPublicKeyInfo`.
fn pin_of(spki: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, spki);
    format!("sha256/{}", STANDARD.encode(d.as_ref()))
}

fn pin_of_pair(k: &rcgen::KeyPair) -> String {
    use rcgen::PublicKeyData as _;
    pin_of(&k.subject_public_key_info())
}

/// The pin of the first certificate in `pem`.
fn pin_of_cert(pem: &[u8]) -> Option<String> {
    let der = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    let (_, c) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    Some(pin_of(c.public_key().raw))
}

fn own_certificate(cfg: &Config) -> Option<PathBuf> {
    let t = cfg.api.tls.as_ref()?;
    Some(PathBuf::from(t.cert.as_ref()?.as_str()))
}

/// The pin of the certificate this node serves its API with.
pub(crate) fn served_pin(cfg: &Config) -> Option<String> {
    cfg.api.tls.as_ref()?;
    let path = own_certificate(cfg)
        .unwrap_or_else(|| self_signed_paths(Path::new(cfg.node.data_dir.as_str())).0);
    pin_of_cert(&fs::read(path).ok()?)
}

/// What a linked computer is told of this node's keys: the one served and those announced. None for an
/// administrator's own certificate whose key was not announced: a computer checks that one by its chain.
pub(crate) fn told(cfg: &Config) -> Vec<String> {
    let Some(now) = served_pin(cfg) else {
        return Vec::new();
    };
    let p = read(cfg).unwrap_or_default();
    if own_certificate(cfg).is_some() && !p.announced.iter().any(|a| a.pin == now) {
        return Vec::new();
    }
    let mut out = vec![now];
    let more = p.next.iter().map(|n| &n.pin);
    for pin in more.chain(p.announced.iter().map(|a| &a.pin)) {
        if !out.contains(pin) {
            out.push(pin.clone());
        }
    }
    out
}

/// Looks after the keys at `now`, `up` seconds into this process: when `published` (what linked computers
/// read of this node; `None`: there is no link) has held the next pin for 30 days by `count`, the node
/// serves that key. `true`: it does now, and the certificate is to be loaded again.
pub(crate) fn pass(
    cfg: &Config,
    published: Option<&[String]>,
    now: u64,
    count: &mut Count,
    up: u64,
) -> io::Result<bool> {
    let _one = FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(served) = served_pin(cfg) else {
        return Ok(false);
    };
    let old = read(cfg)?;
    let mut p = old.clone();
    let mut changed = false;
    // A crash after the key was put in place and before this was written down.
    if p.next.as_ref().is_some_and(|n| n.pin == served) {
        p.next = None;
        let _ = fs::remove_file(next_key(cfg));
    }
    if let Some(n) = &mut p.next {
        let readable = published.is_none_or(|all| all.contains(&n.pin));
        count.look(n, readable, up);
        if count.secs >= ANNOUNCE_SECS && own_certificate(cfg).is_none() {
            serve_next(cfg, &n.pin)?;
            p.served = Some(Served {
                pin: n.pin.clone(),
                told: true,
            });
            p.next = None;
            changed = true;
        }
    }
    if !changed {
        if let Some(was) = p.served.as_ref().filter(|w| w.pin != served) {
            let known = old.next.as_ref().is_some_and(|n| n.pin == served)
                || p.announced.iter().any(|a| a.pin == served);
            if was.told && !known {
                tracing::warn!(
                    "the API is served with a key that was not announced: computers linked with this node's earlier key can't reach it. Put the earlier certificate back, or make new links"
                );
                p.unannounced = Some(Unannounced {
                    pin: served.clone(),
                    at: now,
                });
            }
        }
        if p.unannounced.as_ref().is_some_and(|u| u.pin != served) {
            p.unannounced = None;
        }
        let told = told(cfg).contains(&served);
        p.served = Some(Served { pin: served, told });
    }
    if p != old {
        store(cfg, &p)?;
    }
    Ok(changed)
}

/// Puts the announced key in place, and a certificate for it. A crash between the two leaves the new key
/// with the old certificate, which [`crate::api_tls::setup`] makes again from the key.
fn serve_next(cfg: &Config, pin: &str) -> io::Result<()> {
    let from = next_key(cfg);
    let pem = fs::read_to_string(&from)?;
    let pair = rcgen::KeyPair::from_pem(&pem).map_err(io::Error::other)?;
    if pin_of_pair(&pair) != pin {
        return Err(io::Error::other(
            "next-key.pem is not the key that was announced; the key in use stays",
        ));
    }
    let (cert, key) = self_signed_paths(Path::new(cfg.node.data_dir.as_str()));
    let made = crate::api_tls::certificate_for(&pair, cfg.api.listen)?;
    replace(&key, pem.as_bytes())?;
    replace(&cert, made.as_bytes())?;
    fs::remove_file(from)
}

fn failed(e: &io::Error) -> Problem {
    Problem::internal(format!("the API's key files: {e}"))
}

/// The keys as the page shows them.
pub(crate) fn status(cfg: &Config, node: String, now: u64) -> Result<ApiKey, Problem> {
    let p = read(cfg).map_err(|e| failed(&e))?;
    let at = |t: u64| wrendns_api::time::format_us(t.saturating_mul(1_000_000));
    let source = match &cfg.api.tls {
        None => "none",
        Some(_) if own_certificate(cfg).is_some() => "own",
        Some(_) => "node",
    };
    Ok(ApiKey {
        node,
        source: source.to_owned(),
        pin: served_pin(cfg),
        told: !told(cfg).is_empty(),
        next: p.next.map(|n| ApiKeyNext {
            pin: n.pin,
            made_at: at(n.made),
            // By what is left: an estimate, for the days on which this node is off do not count.
            served_from: n
                .readable
                .then(|| at(now + ANNOUNCE_SECS.saturating_sub(n.read_secs))),
        }),
        announced: p
            .announced
            .into_iter()
            .map(|a| ApiKeyAnnounced {
                pin: a.pin,
                announced_at: at(a.at),
                ready_at: at(a.at + ANNOUNCE_SECS),
            })
            .collect(),
        unannounced: p.unannounced.map(|u| ApiKeyUnannounced {
            pin: u.pin,
            since: at(u.at),
        }),
    })
}

/// Makes the key to be served next and announces it.
pub(crate) fn make_next(cfg: &Config, now: u64) -> Result<String, Problem> {
    let _one = FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if cfg.api.tls.is_none() || own_certificate(cfg).is_some() {
        return Err(Problem::new(
            Code::Conflict,
            "this node does not serve its API with a key that it made",
        )
        .hint("Announce the key of your own certificate instead, before you install it."));
    }
    let mut p = read(cfg).map_err(|e| failed(&e))?;
    if p.next.is_some() {
        return Err(Problem::new(
            Code::Conflict,
            "a next key is announced already",
        ));
    }
    let mut make = || -> io::Result<String> {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(io::Error::other)?;
        let pin = pin_of_pair(&pair);
        replace(&next_key(cfg), pair.serialize_pem().as_bytes())?;
        p.next = Some(Next {
            pin: pin.clone(),
            made: now,
            readable: false,
            read_secs: 0,
        });
        store(cfg, &p)?;
        Ok(pin)
    };
    make().map_err(|e| failed(&e))
}

/// Takes the announcement back; the key in use stays.
pub(crate) fn drop_next(cfg: &Config) -> Result<String, Problem> {
    let _one = FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut p = read(cfg).map_err(|e| failed(&e))?;
    let n = p
        .next
        .take()
        .ok_or_else(|| Problem::not_found("no next key is announced"))?;
    store(cfg, &p).map_err(|e| failed(&e))?;
    let _ = fs::remove_file(next_key(cfg));
    Ok(n.pin)
}

/// The pin that an administrator gives: as a pin, or as the certificate it is of.
fn pin_from(text: &str) -> Option<String> {
    let t = text.trim();
    if t.contains("-----BEGIN CERTIFICATE-----") {
        return pin_of_cert(t.as_bytes());
    }
    let raw = STANDARD.decode(t.strip_prefix("sha256/")?).ok()?;
    (raw.len() == 32).then(|| t.to_owned())
}

/// Sets the announced keys of the administrator's own to `keys`; one that is there keeps its date.
pub(crate) fn announce(cfg: &Config, keys: &[String], now: u64) -> Result<Vec<String>, Problem> {
    let _one = FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if keys.len() > MAX_ANNOUNCED {
        return Err(Problem::invalid("at most 2 keys can be announced").field("keys"));
    }
    let mut p = read(cfg).map_err(|e| failed(&e))?;
    let mut out: Vec<Announced> = Vec::new();
    for k in keys {
        let pin = pin_from(k).ok_or_else(|| {
            Problem::invalid(
                "a key is `sha256/` and the base64 of its SHA-256, or its certificate as PEM",
            )
            .field("keys")
        })?;
        if out.iter().any(|a| a.pin == pin) {
            continue;
        }
        let at = p
            .announced
            .iter()
            .find(|a| a.pin == pin)
            .map_or(now, |a| a.at);
        out.push(Announced { pin, at });
    }
    p.announced = out;
    // A key that is announced after it was installed keeps its warning: the computers of before were not told.
    store(cfg, &p).map_err(|e| failed(&e))?;
    Ok(p.announced.into_iter().map(|a| a.pin).collect())
}

/// One change of the keys, and the pins it was about.
pub(crate) fn change(cfg: &Config, op: ApiKeyOp, now: u64) -> Result<Vec<String>, Problem> {
    match op {
        ApiKeyOp::MakeNext => make_next(cfg, now).map(|p| vec![p]),
        ApiKeyOp::DropNext => drop_next(cfg).map(|p| vec![p]),
        ApiKeyOp::Announce(keys) => announce(cfg, &keys, now),
        ApiKeyOp::Dismiss => dismiss(cfg).map(|p| vec![p]),
    }
}

/// An administrator has seen the warning.
pub(crate) fn dismiss(cfg: &Config) -> Result<String, Problem> {
    let _one = FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut p = read(cfg).map_err(|e| failed(&e))?;
    let u = p
        .unannounced
        .take()
        .ok_or_else(|| Problem::not_found("there is no such warning"))?;
    store(cfg, &p).map_err(|e| failed(&e))?;
    Ok(u.pin)
}

#[cfg(test)]
#[path = "api_pins_tests.rs"]
mod tests;
