// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920, CLU-004 (T36.10d; ADR-1082, ADR-1085, ADR-1232) - certificates for the cluster's
//! own names, from Let's Encrypt.
//!
//! - **One issuer.** [`issuer`]: the primary, while its lease holds, or a standalone node. The account
//!   key and the certificates are stored secrets, so a new primary goes on with them.
//! - **What.** The names an admin confirmed, as the entry has them. A location that got another domain
//!   leads to no order: health and the card ask an admin ([`asks`]).
//! - **When.** A certificate is ordered when there is none, when the names changed, when the entry left
//!   the staging service, and when the authority says that it is time (ARI), or with a third of its
//!   life left.
//! - **How often.** One order at a time. After a failure the wait doubles, from a day to a week (an
//!   hour to a day at the staging service); an admin's "renew now" skips the wait, not the
//!   authority's weekly limit. What was ordered is remembered across a restart, and the count of the
//!   orders on a new primary too ([`orders`]).
//! - **Serving.** Each member takes the stored pair over for the listeners that name it
//!   ([`store::install`]); open connections and queries go on.
//! - **Companions** that an admin allowed a certificate get theirs after the cluster's own entries
//!   ([`companions`]).
//! - **After a restore** nothing is ordered until an admin says so ([`restored`]).
//!
//! It runs on a thread of its own, `wrendns-acme`, which exists only while an entry or a listener needs
//! it. A failure is a health reason only: the certificate in use stays in use.

mod companions;
pub(crate) mod csr;
#[cfg(test)]
pub(crate) mod fake_ca;
pub(crate) mod ops;
mod order;
pub(crate) mod orders;
pub(crate) mod restored;
pub(crate) mod settings;
pub(crate) mod store;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rcgen::PublicKeyData as _;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use wrendns_cluster::gate::Feature;
use wrendns_config::{CertificateConfig, Config};

use crate::dns_provider::engine::Who;
use crate::http::Sources;
use store::Facts;

/// How often the thread looks (memory only, unless something is due).
const TICK: Duration = Duration::from_secs(10);
const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
/// How often the authority is asked when a certificate is to be renewed.
const ASK_WINDOW: i64 = 6 * HOUR;
/// A renewal this late is a health warning, and this little life left is severe (ADR-1180 point 6).
const LATE: i64 = DAY;
const SHORT: i64 = 7 * DAY;
#[cfg(not(any(test, feature = "e2e")))]
const PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
#[cfg(not(any(test, feature = "e2e")))]
const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// An authority: where it is, and the roots its certificates have to lead to.
struct Ca {
    directory: String,
    /// It signs test certificates.
    staging: bool,
    roots: Arc<RootCertStore>,
}

/// The authority of an entry.
#[cfg(not(any(test, feature = "e2e")))]
fn ca(e: &CertificateConfig) -> Ca {
    Ca {
        directory: if e.staging { STAGING } else { PRODUCTION }.to_owned(),
        staging: e.staging,
        roots: store::public_roots(),
    }
}

/// A test build has an authority of its own on the loopback address.
#[cfg(test)]
fn ca(e: &CertificateConfig) -> Ca {
    fake_ca::for_entry(e)
}

/// The browser tests' build has none: like a test build, it can't reach Let's Encrypt.
#[cfg(all(feature = "e2e", not(test)))]
fn ca(_: &CertificateConfig) -> Ca {
    nowhere()
}

/// An authority that never answers.
#[cfg(any(test, feature = "e2e"))]
fn nowhere() -> Ca {
    Ca {
        directory: "https://127.0.0.1:1/dir".to_owned(),
        staging: false,
        roots: store::public_roots(),
    }
}

/// What is remembered of an entry on the issuer, across restarts. The orders themselves are counted for
/// the whole cluster ([`orders`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Track {
    /// The entry as it was: a change starts the waits again.
    settings: String,
    failures: u32,
    next_try: i64,
    error: Option<String>,
    /// The certificate [`Self::renew_at`] is about (its end), when it is to be renewed, and when the
    /// authority was last asked.
    of: i64,
    renew_at: i64,
    asked: i64,
}

impl Track {
    fn failed(&mut self, why: String, now: i64, staging: bool) {
        let (first, most) = if staging { (HOUR, DAY) } else { (DAY, 7 * DAY) };
        let wait = first.saturating_mul(1 << self.failures.min(8)).min(most);
        self.failures = self.failures.saturating_add(1);
        self.next_try = now + wait;
        self.error = Some(why);
    }
}

/// The cluster's own certificates: the entry is looked at after the order, before anything is stored.
struct OwnNames;

impl order::Guard for OwnNames {
    fn check(&self, _: order::Step) -> Result<(), String> {
        Ok(())
    }

    // The cluster's own certificates are not noted apart from the stored chain.
    fn sent(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn signed(&self, _: &str) {}
}

/// The certificate worker of the process.
#[derive(Debug, Default)]
pub(crate) struct Worker {
    tracks: Mutex<HashMap<String, Track>>,
    /// Entries an admin asked to renew now.
    asked: Mutex<HashSet<String>>,
    /// The entry whose order runs.
    running: Mutex<Option<String>>,
    wake: tokio::sync::Notify,
}

pub(crate) fn worker() -> &'static Worker {
    static W: OnceLock<Worker> = OnceLock::new();
    W.get_or_init(Worker::default)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> i64 {
    i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX)
}

/// REQ: CLD-903 (ADR-1082 point 1) - whether this node orders the certificates, or why not: the primary with
/// its lease, or a standalone node. Never an emergency primary: the real one may be alive.
pub(crate) fn issuer(src: &Sources) -> Result<(), String> {
    if let Some(c) = src.cluster.as_deref() {
        if c.role().0 != wrendns_cluster::node::Role::Primary {
            return Err("only the cluster's primary orders certificates".to_owned());
        }
        if !c.may_publish() {
            return Err(
                "the primary has lost touch with the cluster, so it orders nothing until it is back"
                    .to_owned(),
            );
        }
        for f in [
            Feature::PemSecrets,
            Feature::DnsProviderLedger,
            Feature::Certificates,
        ] {
            crate::upgrade_gate::judge(Some(c), f).map_err(|r| r.to_string())?;
        }
        // REQ: CLU-015 (ADR-1232 point 6) - the count of the orders comes with the rows of the former
        // primary: an order counted before that would take the place of its count.
        if !crate::replication::rows_taken_over(&src.config.load()) {
            return Err(
                "this node has not taken over the former primary's entries yet, the count of the orders among them"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// The time that goes on from a given moment, as the system's clock does.
#[derive(Debug, Clone, Copy)]
struct Clock(i64);

impl Clock {
    fn at(now: i64) -> Self {
        Self(now - unix_now())
    }

    fn now(self) -> i64 {
        unix_now() + self.0
    }
}

/// Why a certificate is to be ordered now, if it is.
fn due(
    e: &CertificateConfig,
    names: &[String],
    have: Option<&Facts>,
    t: &Track,
    now: i64,
) -> Option<&'static str> {
    let Some(f) = have else {
        return Some("there is none yet");
    };
    if keeps_trusted(e, have).is_some() {
        return None;
    }
    if f.names != names {
        return Some("the names changed");
    }
    if !e.staging && !f.trusted {
        return Some("the one in use is a test certificate");
    }
    (now >= t.renew_at).then_some("it is time to renew it")
}

/// REQ: CLD-903 (ADR-1232 point 2) - what an admin is asked before the entry is ordered, or ordered for the
/// names its location has now.
fn asks(e: &CertificateConfig, cfg: &Config) -> Option<String> {
    let now = e.unconfirmed(cfg)?.join(" and ");
    let have = e.order_names().join(" and ");
    Some(if have.is_empty() {
        format!("nothing is ordered until its names are confirmed: {now}")
    } else {
        format!(
            "its location's names are {now} now, and it stays for {have} until the new ones are confirmed"
        )
    })
}

/// Why a try at the staging service orders nothing: a trusted certificate that is still valid may be in
/// use on any member, and a test certificate would take it away, at its renewal too.
fn keeps_trusted(e: &CertificateConfig, have: Option<&Facts>) -> Option<String> {
    (e.staging && have.is_some_and(|f| f.trusted)).then(|| {
        "the certificate in use is a trusted one, and a test certificate never replaces it: turn Test certificates off, or it is not renewed".to_owned()
    })
}

/// When a certificate is to be renewed without a word from the authority: a third of its life left.
fn two_thirds(f: &Facts) -> i64 {
    f.not_before + (f.not_after - f.not_before) / 3 * 2
}

/// A moment in the authority's window, the same for one certificate at every look, and never so late
/// that a failure could not be mended.
fn moment(f: &Facts, (from, to): (i64, i64)) -> i64 {
    let d = ring::digest::digest(&ring::digest::SHA256, &f.leaf);
    let part = i64::from(d.as_ref()[0]);
    let at = from + (to - from).max(0) / 256 * part;
    at.min(f.not_before + (f.not_after - f.not_before) / 6 * 5)
}

impl Worker {
    /// Lets the worker look now.
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    fn track(&self, src: &Sources, e: &CertificateConfig) -> Track {
        let settings = serde_json::to_string(e).unwrap_or_default();
        let mut g = lock(&self.tracks);
        let t = g.entry(e.name.to_string()).or_insert_with(|| {
            src.auth
                .get()
                .and_then(|a| a.state().meta_get(&meta(e.name.as_str())).ok()?)
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        });
        if t.settings != settings {
            *t = Track {
                settings,
                ..Track::default()
            };
        }
        t.clone()
    }

    fn keep(&self, src: &Sources, name: &str, t: Track) {
        if let (Some(a), Ok(s)) = (src.auth.get(), serde_json::to_string(&t))
            && let Err(e) = a.state().meta_set(&meta(name), Some(&s))
        {
            tracing::warn!("what was ordered for the certificate `{name}` can't be kept: {e}");
        }
        lock(&self.tracks).insert(name.to_owned(), t);
    }

    /// One look at every entry: orders what is due, one after the other.
    pub(crate) async fn tick(&self, src: &Arc<Sources>, now: i64) {
        let cfg = src.config.load_full();
        if restored::asks(src).is_some() {
            return;
        }
        lock(&self.tracks).retain(|n, _| cfg.certificate.iter().any(|e| e.name.as_str() == n));
        // REQ: API-918 - `_companions` names nothing itself: the grants are its orders.
        for e in cfg
            .certificate
            .iter()
            .filter(|e| e.enabled && !e.is_companions())
        {
            if issuer(src).is_err() {
                // Another node may order from here on: what this one knew is out of date.
                lock(&self.tracks).clear();
                lock(&self.asked).clear();
                return;
            }
            self.look(src, &cfg, e, now).await;
        }
        if issuer(src).is_ok() {
            store::forget_ended(src, &src.config.load_full(), now).await;
            // REQ: API-918 (design `companion-certificates`, section 3) - one companion, and then the
            // cluster's own entries are looked at again.
            if companions::turn(src, now).await {
                self.wake();
            }
        }
    }

    async fn look(&self, src: &Arc<Sources>, cfg: &Config, e: &CertificateConfig, now: i64) {
        let name = e.name.as_str();
        let ca = ca(e);
        let names = e.order_names();
        if names.is_empty() {
            // Nobody confirmed them yet: health and the card say so.
            return;
        }
        let mut t = self.track(src, e);
        let have = store::stored_chain(src, name).and_then(|c| store::facts(&c, &ca.roots, now));
        if let Some(f) = &have
            && t.of != f.not_after
        {
            (t.of, t.renew_at, t.asked) = (f.not_after, two_thirds(f), 0);
            lock(&self.tracks).insert(name.to_owned(), t.clone());
        }
        let asked = lock(&self.asked).remove(name);
        if keeps_trusted(e, have.as_ref()).is_some() {
            return;
        }
        let why = due(e, &names, have.as_ref(), &t, now);
        if !asked && why.is_none() {
            if let Some(f) = &have
                && now - t.asked >= ASK_WINDOW
            {
                t.asked = now;
                if let Some(w) = window(src, &ca, f).await {
                    t.renew_at = moment(f, w);
                }
                self.keep(src, name, t);
            }
            return;
        }
        if !asked && now < t.next_try {
            return;
        }
        if let Err(why) = orders::may(src, e, now) {
            if asked || t.error.is_none() {
                t.error = Some(why);
                self.keep(src, name, t);
            }
            return;
        }
        *lock(&self.running) = Some(name.to_owned());
        let clock = Clock::at(now);
        let r = self
            .obtain(src, cfg, e, &ca, &names, have.as_ref(), &t, clock)
            .await;
        // An order takes minutes.
        let now = clock.now();
        *lock(&self.running) = None;
        let actor = wrendns_api::auth::Actor::system("certificates");
        let (outcome, error) = match &r {
            Ok(f) => {
                t.failures = 0;
                t.next_try = 0;
                t.error = None;
                (t.of, t.renew_at, t.asked) = (f.not_after, two_thirds(f), 0);
                tracing::info!(certificate = %name, staging = e.staging, "a new certificate is stored");
                ("issued", None)
            }
            Err(why) => {
                t.failed(why.clone(), now, e.staging);
                tracing::warn!(certificate = %name, "no new certificate: {why}. The one in use stays in use");
                ("failed", Some(why))
            }
        };
        if let Some(a) = src.auth.get() {
            a.record(
                &actor,
                "certificate.order",
                name,
                &serde_json::json!({ "outcome": outcome, "names": names, "staging": e.staging, "why": if asked { "an admin asked" } else { why.unwrap_or_default() }, "error": error }),
            );
        }
        self.keep(src, name, t);
        store_install(src, now).await;
    }

    #[allow(clippy::too_many_arguments)] // one order's facts, each used once
    async fn obtain(
        &self,
        src: &Arc<Sources>,
        cfg: &Config,
        e: &CertificateConfig,
        ca: &Ca,
        names: &[String],
        have: Option<&Facts>,
        t: &Track,
        clock: Clock,
    ) -> Result<Facts, String> {
        let name = e.name.as_str();
        store::room(src, name)?;
        let account = account(src, ca).await?;
        orders::count(src, e, clock.now())?;
        let place = |d: &str| e.challenge(cfg, d);
        let order = order::Order {
            src,
            account: &account,
            names,
            // Only a certificate of this authority can be named, and not after a failure: one that this
            // account can't replace would be refused each time.
            replaces: have
                .filter(|f| t.failures == 0 && f.trusted != e.staging && f.names == names)
                .map(|f| order::Old {
                    leaf: &f.leaf,
                    by: None,
                }),
            finish: order::Finish::NewKey,
            guard: &OwnNames,
            who: Who::System {
                cause: format!("the certificate {name}"),
            },
            place: &place,
        };
        let mut again = || orders::count(src, e, clock.now());
        let order::Got::Own { chain, key } = order.run(&mut again).await? else {
            return Err("the order gave no certificate".into());
        };
        let f = store::judge(
            &chain,
            &key.subject_public_key_info(),
            names,
            clock.now(),
            e.staging,
            &ca.roots,
        )?;
        // An order takes minutes: only what is still wanted, and only on the node that still orders.
        let live = src.config.load();
        if issuer(src).is_err() || !live.certificate.contains(e) {
            return Err("the settings or the primary changed while it was ordered".into());
        }
        let there =
            store::stored_chain(src, name).and_then(|c| store::facts(&c, &ca.roots, clock.now()));
        if !f.trusted
            && let Some(why) = keeps_trusted(e, there.as_ref())
        {
            return Err(why);
        }
        store::keep(src, name, &chain, &key).await?;
        Ok(f)
    }

    /// REQ: CLD-903, CLU-004 - what health says of the certificates.
    pub(crate) fn health(
        &self,
        src: &Sources,
        now: i64,
    ) -> Vec<(&'static str, &'static str, String)> {
        let cfg = src.config.load();
        let orders = issuer(src).is_ok();
        let mut out = Vec::new();
        if orders
            && cfg.certificate.iter().any(|e| e.enabled)
            && let Some(what) = restored::asks(src)
        {
            out.push((
                crate::health::DEGRADED,
                "certificate_unconfirmed",
                format!("the certificates wait for an admin: {what}"),
            ));
        }
        for e in cfg
            .certificate
            .iter()
            .filter(|e| e.enabled && !e.is_companions())
        {
            let name = e.name.as_str();
            let ca = ca(e);
            let t = lock(&self.tracks).get(name).cloned().unwrap_or_default();
            let why = t
                .error
                .as_deref()
                .map(|w| format!(": {w}"))
                .unwrap_or_default();
            let have =
                store::stored_chain(src, name).and_then(|c| store::facts(&c, &ca.roots, now));
            let why = match keeps_trusted(e, have.as_ref()) {
                Some(keeps) => format!(": {keeps}"),
                None => why,
            };
            let left = have.as_ref().map(|f| f.not_after - now);
            if orders && let Some(what) = asks(e, &cfg) {
                out.push((
                    crate::health::DEGRADED,
                    "certificate_unconfirmed",
                    format!("the certificate `{name}` waits for an admin: {what}"),
                ));
            }
            match left {
                Some(l) if l < SHORT => out.push((
                    crate::health::SEVERE,
                    "certificate_expiring",
                    if l <= 0 {
                        format!("the certificate `{name}` has ended{why}")
                    } else {
                        format!("the certificate `{name}` ends in {} days{why}", l / DAY)
                    },
                )),
                Some(_) if orders && t.of > 0 && now > t.renew_at + LATE => out.push((
                    crate::health::DEGRADED,
                    "certificate_overdue",
                    format!("the certificate `{name}` should have been renewed by now{why}"),
                )),
                None if orders && t.error.is_some() => out.push((
                    crate::health::DEGRADED,
                    "certificate_overdue",
                    format!("there is no certificate `{name}` yet{why}"),
                )),
                _ => {}
            }
        }
        // A file can outlive its stored pair, as after a restore in place: it ends all the same.
        let dir = std::path::Path::new(cfg.node.data_dir.as_str());
        for name in store::used(&cfg) {
            if store::stored_chain(src, &name).is_some() {
                continue;
            }
            let Some(l) = store::file_facts(dir, &name, now).map(|f| f.not_after - now) else {
                continue;
            };
            if l < SHORT {
                let ends = if l <= 0 {
                    "has ended".to_owned()
                } else {
                    format!("ends in {} days", l / DAY)
                };
                out.push((
                    crate::health::SEVERE,
                    "certificate_expiring",
                    format!(
                        "the certificate file `{name}` that a listener of this node serves {ends}, and no stored certificate replaces it"
                    ),
                ));
            }
        }
        // REQ: CLD-920 - a member that does not take a stored pair over says why.
        for (name, why) in store::refused(src, &cfg) {
            out.push((
                crate::health::DEGRADED,
                "certificate_refused",
                format!("this node does not take over the new certificate `{name}`: {why}"),
            ));
        }
        out
    }
}

/// REQ: API-920 (ADR-1248) - the certificate work of this node as a companion is told of it, without a
/// name: whether an order runs, and the earliest set time of a renewal. Only on the node that orders.
pub(crate) fn planned(src: &Sources, now: i64) -> (bool, Option<i64>) {
    if issuer(src).is_err() || restored::asks(src).is_some() {
        return (false, None);
    }
    let w = worker();
    let cfg = src.config.load();
    let running = lock(&w.running).is_some() || src.name_grants.certificates.running();
    let mut next: Option<i64> = None;
    let mut at = |of: i64, renew_at: i64, next_try: i64| {
        if of > 0 {
            // A renewal that failed waits for its next try; one that is due runs now.
            let t = renew_at.max(next_try).max(now);
            next = Some(next.map_or(t, |n| n.min(t)));
        }
    };
    for e in cfg
        .certificate
        .iter()
        .filter(|e| e.enabled && !e.is_companions())
    {
        let have = store::stored_chain(src, e.name.as_str())
            .and_then(|c| store::facts(&c, &ca(e).roots, now));
        if have.is_some() && keeps_trusted(e, have.as_ref()).is_none() {
            let t = w.track(src, e);
            at(t.of, t.renew_at, t.next_try);
        }
    }
    if wrendns_config::certificate::companions(&cfg).is_some_and(|e| e.enabled)
        && let Some(a) = src.auth.get()
    {
        let rows = crate::name_grants::store::rows(a.state()).unwrap_or_default();
        for c in rows
            .iter()
            .filter(|(_, r)| !r.on_hold)
            .filter_map(|(_, r)| r.certificate.as_ref().filter(|c| c.allowed))
        {
            let n = crate::name_grants::issued::note(a.state(), &c.name);
            at(n.of, n.renew_at, n.next_try);
        }
    }
    (running, next)
}

fn meta(name: &str) -> String {
    format!("acme:{name}")
}

async fn store_install(src: &Arc<Sources>, now: i64) {
    let s = Arc::clone(src);
    let _ = tokio::task::spawn_blocking(move || store::install(&s, now)).await;
}

/// The account at `ca`, with the stored key; the first time a key is made and stored.
async fn account(src: &Arc<Sources>, ca: &Ca) -> Result<instant_acme::Account, String> {
    let key = if let Some(k) = store::account_key(src)? {
        k
    } else {
        let k = zeroize::Zeroizing::new(order::account_key()?);
        store::keep_account(src, &k).await?;
        k
    };
    let account = order::account(&ca.directory, &key).await?;
    // REQ: API-918 (design `companion-certificates`, section 4) - at every use, so that the address for a CAA
    // record is the one of the key that is stored now.
    if !ca.staging
        && let Some(a) = src.auth.get()
    {
        crate::name_grants::issued::note_account(a.state(), account.id());
    }
    Ok(account)
}

/// REQ: API-918 - whether an account key is stored: a node that was rebuilt gets another account.
pub(crate) fn has_account(src: &Sources) -> bool {
    src.secrets.exists(store::ACCOUNT)
}

/// The authority's window for `f`. None is no fault: the certificate's own dates then decide.
async fn window(src: &Arc<Sources>, ca: &Ca, f: &Facts) -> Option<(i64, i64)> {
    let account = account(src, ca).await.ok()?;
    order::renewal_window(&account, &f.leaf).await
}

/// Whether this node has anything to do: an entry, a listener that names one, or a stored certificate
/// that is to be deleted when it has ended.
fn any(src: &Sources) -> bool {
    let cfg = src.config.load();
    !cfg.certificate.is_empty()
        || cfg.listen.iter().any(|l| l.certificate.is_some())
        || !store::stored(src).is_empty()
        || companions::any(src)
}

/// The worker's thread: a current-thread runtime of its own, at background priority.
fn start(
    src: Arc<Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()?;
    std::thread::Builder::new()
        .name("wrendns-acme".into())
        .spawn(move || {
            wrendns_net::background_thread();
            let w = worker();
            rt.block_on(async {
                while any(&src) {
                    store_install(&src, unix_now()).await;
                    tokio::select! {
                        () = w.tick(&src, unix_now()) => {}
                        _ = stop.wait_for(|s| *s) => break,
                    }
                    tokio::select! {
                        () = tokio::time::sleep(TICK) => {}
                        () = w.wake.notified() => {}
                        _ = stop.wait_for(|s| *s) => break,
                    }
                }
            });
            lock(&w.tracks).clear();
        })
}

/// Starts the worker's thread whenever it is needed and not running, until `stop`.
pub(crate) fn spawn(src: Arc<Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut running: Option<std::thread::JoinHandle<()>> = None;
        loop {
            restored::settle(&src);
            if running
                .as_ref()
                .is_none_or(std::thread::JoinHandle::is_finished)
                && any(&src)
            {
                match start(Arc::clone(&src), stop.clone()) {
                    Ok(h) => running = Some(h),
                    Err(e) => {
                        tracing::warn!(error = %e, "certificates could not start; DNS is unaffected");
                    }
                }
            }
            tokio::select! {
                () = tokio::time::sleep(TICK) => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    });
}
