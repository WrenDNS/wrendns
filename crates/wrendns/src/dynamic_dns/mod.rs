// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915, CLU-004 (T36.10e; ADR-1083, ADR-1230) - dynamic DNS: a location's public name follows the
//! WAN address its router reports.
//!
//! - **Source.** The address comes from the router ([`wan`]). No outside service is asked.
//! - **Refusals.** An address that is not public is never written (`wrendns_config::publishable`);
//!   it is checked when the address is chosen and again under the write lock.
//! - **One writer.** [`writer`]: the primary, which holds the ownership ledger, while its lease
//!   holds. In doubt, no node writes.
//! - **Changes.** A new address stands for the debounce before it is written; a record is written at
//!   most once in its minimum interval; a failure backs off.
//! - **Writes** go through the DNS-provider engine only (ownership, dry run, limits, audit). Nothing
//!   is ever deleted by the background task: only an admin's withdraw deletes ([`ops`]).
//!
//! It runs on a background thread of its own, `wrendns-ddns`, off the runtime that answers queries
//! (ADR-912's rule for router reads). The thread exists only while an entry does. A failure is a
//! health reason only.
//!
//! REQ: DSC-917 (T36.10f; ADR-1097, ADR-1231) - the local names an admin chose to publish are the second
//! kind of entry: the same worker, checks, limits and engine, with the address of a configured
//! device or record ([`source`]) in place of the WAN address. What was published is answered at home
//! too ([`local`]).

pub(crate) mod local;
#[cfg(test)]
mod name_tests;
pub(crate) mod ops;
pub(crate) mod settings;
pub(crate) mod source;
#[cfg(test)]
mod tests;
pub(crate) mod wan;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use wrendns_config::{Config, DynamicDnsConfig, PublicNameConfig, RouterKind};

use crate::dns_provider::engine::{EngineError, Outcome, Who, engine};
use crate::dns_provider::{RecordSet, RecordType};
use crate::http::Sources;
use wan::{WanRead, Wanted};

/// How soon a router whose WAN read failed is asked again.
const READ_RETRY: Duration = Duration::from_secs(30);
/// How often the thread looks (memory only, unless a read or a record is due).
const TICK: Duration = Duration::from_secs(10);
/// How long a record that is not this node's to change is left before it is looked at again.
const NOT_OWNED_RETRY: Duration = Duration::from_mins(10);
/// The first and the longest wait after a failure; each one in a row doubles it.
const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_mins(15);

/// The two kinds of entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// A location's WAN address (`[[dynamic_dns]]`, by the location's slug).
    Wan,
    /// REQ: DSC-917 - a published local name (`[[public_name]]`, by the public name).
    Name,
}

/// One entry: a public name and what its records follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Entry {
    Wan(DynamicDnsConfig),
    Name(PublicNameConfig),
}

/// The fields both kinds have.
struct Common<'a> {
    id: &'a str,
    name: &'a str,
    provider: &'a str,
    enabled: bool,
    ipv4: bool,
    ipv6: bool,
    ttl: u32,
    debounce_secs: u32,
    min_interval_secs: u32,
}

impl Entry {
    /// Every entry of the configuration.
    fn all(cfg: &Config) -> impl Iterator<Item = Self> + '_ {
        let wan = cfg.dynamic_dns.iter().cloned().map(Self::Wan);
        wan.chain(cfg.public_name.iter().cloned().map(Self::Name))
    }

    const fn kind(&self) -> Kind {
        match self {
            Self::Wan(_) => Kind::Wan,
            Self::Name(_) => Kind::Name,
        }
    }

    fn common(&self) -> Common<'_> {
        match self {
            Self::Wan(d) => Common {
                id: d.location.as_str(),
                name: d.name.as_str(),
                provider: d.provider.as_str(),
                enabled: d.enabled,
                ipv4: d.ipv4,
                ipv6: d.ipv6,
                ttl: d.ttl,
                debounce_secs: d.debounce_secs,
                min_interval_secs: d.min_interval_secs,
            },
            Self::Name(d) => Common {
                id: d.name.as_str(),
                name: d.name.as_str(),
                provider: d.provider.as_str(),
                enabled: d.enabled,
                ipv4: d.ipv4,
                ipv6: d.ipv6,
                ttl: d.ttl,
                debounce_secs: d.debounce_secs,
                min_interval_secs: d.min_interval_secs,
            },
        }
    }

    fn key(&self, rtype: RecordType) -> Key {
        (self.kind(), self.common().id.to_owned(), rtype)
    }

    /// The router and WAN interface it names, when what it follows is a WAN address: a location's
    /// dynamic DNS, or a published name for one (REQ: DSC-917, ADR-1231 point 12).
    fn wan(&self) -> Option<(Option<&str>, Option<&str>)> {
        let (router, wan) = match self {
            Self::Wan(d) => (&d.router, &d.wan),
            Self::Name(d) if d.location.is_some() => (&d.router, &d.wan),
            Self::Name(_) => return None,
        };
        Some((router.as_deref(), wan.as_deref()))
    }

    /// What it is called in the audit log and in messages.
    fn what(&self) -> String {
        match self {
            Self::Wan(d) => format!("dynamic DNS for {}", d.location),
            Self::Name(d) => format!("the published name {}", d.name),
        }
    }

    /// The families it publishes.
    fn families(&self) -> impl Iterator<Item = RecordType> + use<> {
        let c = self.common();
        [(c.ipv4, RecordType::A), (c.ipv6, RecordType::Aaaa)]
            .into_iter()
            .filter_map(|(on, t)| on.then_some(t))
    }
}

/// Where one record stands.
#[derive(Debug, Clone)]
struct Track {
    /// The entry and its provider when this was decided: a change of either starts again.
    settings: String,
    state: &'static str,
    reason: Option<String>,
    /// What the router reports now, publishable or not.
    current: Option<IpAddr>,
    /// A new address and since when it stands.
    pending: Option<(IpAddr, Instant)>,
    /// The address that needs no further write, and the state it gave (`published`, `dry_run`).
    settled: Option<(IpAddr, &'static str)>,
    published: Option<(IpAddr, u64)>,
    last_write: Option<Instant>,
    retry_at: Option<Instant>,
    failures: u32,
}

impl Track {
    fn new(settings: String) -> Self {
        Self {
            settings,
            state: "waiting",
            reason: None,
            current: None,
            pending: None,
            settled: None,
            published: None,
            last_write: None,
            retry_at: None,
            failures: 0,
        }
    }

    fn set(&mut self, state: &'static str, reason: Option<String>) {
        self.state = state;
        self.reason = reason;
    }

    /// Takes the router's latest word in, and says which address is due to be written now.
    fn observe(&mut self, d: &Common<'_>, wanted: Wanted, now: Instant) -> Option<IpAddr> {
        let ip = match wanted {
            Wanted::Address(ip) => ip,
            Wanted::Refused { address, why } => {
                self.current = address;
                self.pending = None;
                self.set("refused", Some(self.with_stale(why)));
                return None;
            }
            Wanted::None(why) => {
                self.current = None;
                self.pending = None;
                self.set("no_read", Some(self.with_stale(why)));
                return None;
            }
            // REQ: DSC-917 (ADR-1231 point 3) - stop, keep the old record, and ask for an admin.
            Wanted::Confirm(why) => {
                self.current = None;
                self.pending = None;
                self.set("confirm", Some(self.with_stale(why)));
                return None;
            }
        };
        self.current = Some(ip);
        if let Some((settled, state)) = self.settled
            && settled == ip
        {
            self.pending = None;
            if self.state != state {
                self.set(state, None);
            }
            return None;
        }
        let since = match self.pending {
            Some((p, since)) if p == ip => since,
            _ => {
                self.pending = Some((ip, now));
                self.retry_at = None;
                self.failures = 0;
                self.set("waiting", None);
                now
            }
        };
        if now.saturating_duration_since(since) < Duration::from_secs(d.debounce_secs.into()) {
            self.set(
                "waiting",
                Some(format!(
                    "a new address must stand for {} seconds before it is published",
                    d.debounce_secs
                )),
            );
            return None;
        }
        // A failure's own words stay until the next try.
        if self.retry_at.is_some_and(|t| t > now) {
            return None;
        }
        let gap = Duration::from_secs(d.min_interval_secs.into());
        if self
            .last_write
            .is_some_and(|t| now.saturating_duration_since(t) < gap)
        {
            self.set(
                "waiting",
                Some(format!(
                    "the record is written at most once in {} seconds",
                    d.min_interval_secs
                )),
            );
            return None;
        }
        Some(ip)
    }

    /// Adds that the old record is still public, when this node knows of one.
    fn with_stale(&self, why: String) -> String {
        if self.published.is_some() {
            format!(
                "{why}. The address published before is still at the DNS host: turn the entry off and remove the record if it must go"
            )
        } else {
            why
        }
    }

    /// What was decided no longer holds, and nothing was sent: an ordinary event, so it is no failure
    /// and uses up no write. The next look starts from what is true then.
    fn overtaken(&mut self) {
        self.pending = None;
        self.set(
            "waiting",
            Some("the address or the settings changed just before the write".to_owned()),
        );
    }

    /// Takes the outcome of a write in.
    fn wrote(&mut self, ip: IpAddr, r: &Result<Done, EngineError>, now: Instant, unix: u64) {
        match r {
            Ok(done) => {
                self.failures = 0;
                self.retry_at = None;
                self.pending = None;
                if *done == Done::Written {
                    self.last_write = Some(now);
                }
                let (state, reason) = match done {
                    Done::Written | Done::Unchanged => {
                        self.published = Some((ip, unix));
                        ("published", None)
                    }
                    Done::DryRun => (
                        "dry_run",
                        Some("the provider is in dry run: the change is in the audit log and nothing was sent. Test the provider to end it".to_owned()),
                    ),
                };
                self.settled = Some((ip, state));
                self.set(state, reason);
            }
            Err(e) => {
                let wait = match e {
                    EngineError::Limited { retry_after, .. }
                    | EngineError::Backoff(retry_after) => {
                        self.set("waiting", Some(e.to_string()));
                        *retry_after
                    }
                    EngineError::NotOwned(why) => {
                        self.set("not_owned", Some(why.clone()));
                        NOT_OWNED_RETRY
                    }
                    EngineError::Refused(_)
                    | EngineError::NotInLedger(_)
                    | EngineError::Provider(_)
                    | EngineError::Store(_) => {
                        self.last_write = Some(now);
                        let wait = FIRST_RETRY
                            .saturating_mul(1 << self.failures.min(5))
                            .min(MAX_RETRY);
                        self.failures = self.failures.saturating_add(1);
                        self.set("failed", Some(e.to_string()));
                        wait
                    }
                };
                self.retry_at = Some(now + wait);
            }
        }
    }
}

/// What a write did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Done {
    Written,
    /// The record already held the address, and it is this node's.
    Unchanged,
    DryRun,
}

/// Why the task wrote nothing.
#[derive(Debug)]
enum NotWritten {
    /// The entry, the writer or the router's word changed between the decision and the write.
    Overtaken,
    Failed(EngineError),
}

type Key = (Kind, String, RecordType);

/// The dynamic DNS worker: where each record stands, and the lock that keeps the task and an admin's
/// action from writing at once.
#[derive(Debug, Default)]
pub(crate) struct Worker {
    tracks: Mutex<HashMap<Key, Track>>,
    writing: tokio::sync::Mutex<()>,
    /// Each needed router's latest WAN read, and when it was made.
    reads: Mutex<HashMap<String, (WanRead, Instant)>>,
}

/// The process's worker.
pub(crate) fn worker() -> &'static Worker {
    static W: OnceLock<Worker> = OnceLock::new();
    W.get_or_init(Worker::default)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// REQ: DSC-915 (owner decision 2026-12-25; ADR-1230 point 3 amends ADR-1083 point 4) - whether this
/// node writes the public records, or why not: the primary with its lease, or a standalone node. The
/// job moves with the primary, which inherits the ownership ledger; what the ledger does not vouch
/// for is refused, never taken over. An emergency primary never writes: the real one may be alive.
pub(crate) fn writer(src: &Sources, kind: Kind) -> Result<(), String> {
    if let Some(c) = src.cluster.as_deref() {
        if c.role().0 != wrendns_cluster::node::Role::Primary {
            return Err("only the cluster's primary publishes addresses".to_owned());
        }
        if !c.may_publish() {
            return Err(
                "the primary has lost touch with the cluster, so it publishes nothing until it is back"
                    .to_owned(),
            );
        }
        for f in [
            wrendns_cluster::gate::Feature::DnsProviderLedger,
            match kind {
                Kind::Wan => wrendns_cluster::gate::Feature::DynamicDns,
                Kind::Name => wrendns_cluster::gate::Feature::PublicNames,
            },
        ] {
            crate::upgrade_gate::judge(Some(c), f).map_err(|r| r.to_string())?;
        }
    }
    Ok(())
}

/// The router an entry reads: the one it names, or the only one that can report a WAN address.
fn router_of<'a>(
    cfg: &'a Config,
    name: Option<&str>,
) -> Result<&'a wrendns_config::RouterConfig, String> {
    let mut able = cfg
        .router
        .iter()
        .filter(|r| matches!(r.kind, RouterKind::Unifi | RouterKind::Opnsense));
    if let Some(name) = name {
        return able.find(|r| r.name.as_str() == name).ok_or_else(|| {
            format!(
                "no UniFi or OPNsense router is named `{name}`, so there is no address to publish"
            )
        });
    }
    match (able.next(), able.next()) {
        (Some(r), None) => Ok(r),
        (None, _) => Err(
            "no router integration reports a WAN address (UniFi and OPNsense do), so there is no address to publish"
                .to_owned(),
        ),
        (Some(_), Some(_)) => {
            Err("more than one router could report the address: choose one".to_owned())
        }
    }
}

/// REQ: DSC-915 - the routers whose WAN address this node needs: none unless an entry is on and this
/// node is the writer, so nobody pays for a read that no one uses.
pub(crate) fn routers_needed(src: &Sources, cfg: &Config) -> HashSet<String> {
    let on: Vec<Entry> = Entry::all(cfg)
        .filter(|d| d.common().enabled && d.wan().is_some())
        .collect();
    on.iter()
        .filter(|d| writer(src, d.kind()).is_ok())
        .filter_map(|d| router_of(cfg, d.wan()?.0).ok())
        .map(|r| r.name.to_string())
        .collect()
}

/// The address an entry's record should have now.
fn wanted_now(
    w: &Worker,
    src: &Sources,
    cfg: &Config,
    d: &Entry,
    rtype: RecordType,
    keep: Option<IpAddr>,
) -> Wanted {
    let Some((router, link)) = d.wan() else {
        let Entry::Name(d) = d else {
            return Wanted::None("the entry names no address".to_owned());
        };
        return source::address(src, cfg, d, rtype == RecordType::Aaaa);
    };
    let router = match router_of(cfg, router) {
        Ok(r) => r,
        Err(why) => return Wanted::None(why),
    };
    let read = lock(&w.reads)
        .get(router.name.as_str())
        .map(|(r, _)| r.clone());
    match read {
        Some(read) => wan::wanted(&read, link, rtype == RecordType::Aaaa, keep),
        None => Wanted::None("the router has not been read yet".to_owned()),
    }
}

/// What decides a record: a change of any of it starts the record's track again.
fn settings_of(cfg: &Config, d: &Entry) -> String {
    let provider = d.common().provider;
    let p = cfg
        .dns_provider
        .iter()
        .find(|p| p.name.as_str() == provider);
    match d {
        Entry::Wan(d) => serde_json::to_string(&(d, p)),
        Entry::Name(d) => serde_json::to_string(&(d, p)),
    }
    .unwrap_or_default()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Worker {
    fn tracks(&self) -> MutexGuard<'_, HashMap<Key, Track>> {
        lock(&self.tracks)
    }

    /// Reads the WAN address of each router an entry needs, at the router's own interval, and forgets
    /// the routers none needs. A failed read takes the address away and is tried again sooner.
    async fn read_routers(
        &self,
        src: &Arc<Sources>,
        resolver: &Arc<dyn wrendns_filter::fetch::Resolve>,
        now: Instant,
    ) {
        let cfg = src.config.load_full();
        let needed = routers_needed(src, &cfg);
        lock(&self.reads).retain(|n, _| needed.contains(n));
        for r in cfg
            .router
            .iter()
            .filter(|r| needed.contains(r.name.as_str()))
        {
            let every = Duration::from_secs(r.interval_secs.max(30).into());
            let due = lock(&self.reads)
                .get(r.name.as_str())
                .is_none_or(|(l, at)| {
                    let wait = if l.is_ok() {
                        every
                    } else {
                        every.min(READ_RETRY)
                    };
                    now.saturating_duration_since(*at) >= wait
                });
            if !due {
                continue;
            }
            let session = src
                .routers
                .share()
                .load()
                .unifi
                .iter()
                .find(|u| u.name == r.name.as_str() && u.config == *r)
                .map(|u| u.session.clone());
            let read = wan::read(r, session.as_ref(), &src.secrets, resolver).await;
            lock(&self.reads).insert(r.name.to_string(), (read, now));
        }
    }

    /// One look at every entry: takes the routers' reads in, and writes what is due.
    pub(crate) async fn tick(&self, src: &Arc<Sources>, now: Instant) {
        let cfg = src.config.load_full();
        let mut on: Vec<Entry> = Entry::all(&cfg).filter(|d| d.common().enabled).collect();
        // Another node may write from here on: what this one knew is out of date.
        on.retain(|d| writer(src, d.kind()).is_ok());
        self.tracks().retain(|k, _| {
            on.iter()
                .any(|d| d.families().any(|rtype| d.key(rtype) == *k))
        });
        for d in &on {
            for rtype in d.families() {
                let Some(ip) = self.look(src, &cfg, d, rtype, now) else {
                    continue;
                };
                let r = self.write(src, d, rtype, ip).await;
                if let Some(t) = self.tracks().get_mut(&d.key(rtype)) {
                    match r {
                        Ok(done) => t.wrote(ip, &Ok(done), now, unix_now()),
                        Err(NotWritten::Failed(e)) => t.wrote(ip, &Err(e), now, unix_now()),
                        Err(NotWritten::Overtaken) => t.overtaken(),
                    }
                }
            }
        }
    }

    /// Takes the router's latest read in for one record; the address that is due, if any.
    fn look(
        &self,
        src: &Sources,
        cfg: &Config,
        d: &Entry,
        rtype: RecordType,
        now: Instant,
    ) -> Option<IpAddr> {
        let settings = settings_of(cfg, d);
        let mut g = self.tracks();
        let t = g
            .entry(d.key(rtype))
            .or_insert_with(|| Track::new(settings.clone()));
        if t.settings != settings {
            // The limit between writes outlives a change of settings.
            *t = Track {
                last_write: t.last_write,
                ..Track::new(settings)
            };
        }
        let wanted = wanted_now(self, src, cfg, d, rtype, t.settled.map(|(ip, _)| ip));
        t.observe(&d.common(), wanted, now)
    }

    /// Writes one record through the provider engine. Everything that lets it write is checked again
    /// here, under the lock: the entry, the writer, the router's word and the address itself.
    async fn write(
        &self,
        src: &Arc<Sources>,
        d: &Entry,
        rtype: RecordType,
        ip: IpAddr,
    ) -> Result<Done, NotWritten> {
        let _one = self.writing.lock().await;
        let cfg = src.config.load_full();
        if !d.common().enabled || !Entry::all(&cfg).any(|x| x == *d) {
            return Err(NotWritten::Overtaken);
        }
        if writer(src, d.kind()).is_err() {
            return Err(NotWritten::Overtaken);
        }
        if wanted_now(self, src, &cfg, d, rtype, Some(ip)) != Wanted::Address(ip) {
            return Err(NotWritten::Overtaken);
        }
        let who = Who::System { cause: d.what() };
        let o = send(src, d, rtype, ip, &who, false)
            .await
            .map_err(NotWritten::Failed)?;
        Ok(match o {
            Outcome::Unchanged => Done::Unchanged,
            Outcome::DryRun(_) => Done::DryRun,
            Outcome::Written { .. } => Done::Written,
        })
    }

    /// REQ: CLU-004 - the entries of a kind whose record could not be written (or needs an admin), for
    /// health. A provider that fails has its own reason.
    pub(crate) fn failures(&self, cfg: &Config, kind: Kind) -> Vec<(String, String)> {
        let on: HashSet<Key> = Entry::all(cfg)
            .filter(|d| d.kind() == kind && d.common().enabled)
            .flat_map(|d| d.families().map(move |t| d.key(t)).collect::<Vec<_>>())
            .collect();
        let mut out: Vec<(String, String)> = self
            .tracks()
            .iter()
            .filter(|(k, t)| {
                matches!(t.state, "failed" | "not_owned" | "confirm") && on.contains(k)
            })
            .map(|((_, id, _), t)| (id.clone(), t.reason.clone().unwrap_or_default()))
            .collect();
        out.sort();
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }
}

/// The one call that puts an address in a public zone: the address is checked here whatever the
/// caller checked. `preview` computes the change and sends nothing.
async fn send(
    src: &Arc<Sources>,
    d: &Entry,
    rtype: RecordType,
    ip: IpAddr,
    who: &Who,
    preview: bool,
) -> Result<Outcome, EngineError> {
    if let Some(why) = wrendns_config::publishable::unpublishable(ip) {
        return Err(EngineError::Refused(format!(
            "the address is {why}, so it is not published"
        )));
    }
    let d = d.common();
    let refused = |p: wrendns_api::problem::Problem| EngineError::Refused(p.detail);
    let mut provider = crate::dns_provider_ops::find(src, d.provider).map_err(refused)?;
    provider.dry_run |= preview;
    let h = crate::dns_provider_ops::handle(src, &provider).map_err(refused)?;
    let auth = src
        .auth
        .get()
        .cloned()
        .ok_or_else(|| EngineError::Store("the audit log isn't ready yet".to_owned()))?;
    let want = RecordSet {
        name: d.name.to_string(),
        rtype,
        ttl: d.ttl,
        values: vec![ip.to_string()],
    };
    let o = engine().ensure(&auth, &provider, &h, who, &want).await?;
    // The right address in a record someone else made: it is left alone, and the admin is told now
    // rather than at the next change.
    if o == Outcome::Unchanged
        && crate::dns_provider::engine::Engine::owned(
            &auth,
            provider.name.as_str(),
            rtype,
            &want.name,
        )
        .await?
        .is_none()
    {
        return Err(EngineError::NotOwned(format!(
            "`{}` {} already holds this address but was not made by this node: an admin adopts it so that it can follow the next change",
            want.name,
            rtype.as_str()
        )));
    }
    Ok(o)
}

/// Whether the configuration has any entry.
pub(crate) fn any(cfg: &Config) -> bool {
    !cfg.dynamic_dns.is_empty() || !cfg.public_name.is_empty()
}

/// The worker's thread: a current-thread runtime of its own, at background priority. It ends when no
/// entry is left or `stop` says so.
fn start(
    w: &'static Worker,
    src: Arc<Sources>,
    resolver: Arc<dyn wrendns_filter::fetch::Resolve>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    tick: Duration,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .enable_io()
        .build()?;
    std::thread::Builder::new()
        .name("wrendns-ddns".into())
        .spawn(move || {
            wrendns_net::background_thread();
            rt.block_on(async {
                while any(&src.config.load()) {
                    let now = Instant::now();
                    w.read_routers(&src, &resolver, now).await;
                    w.tick(&src, now).await;
                    tokio::select! {
                        () = tokio::time::sleep(tick) => {}
                        _ = stop.wait_for(|s| *s) => break,
                    }
                }
            });
            w.tracks().clear();
            lock(&w.reads).clear();
        })
}

/// Starts the worker's thread whenever an entry exists and it is not running, until `stop`.
pub(crate) fn spawn(src: Arc<Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut running: Option<std::thread::JoinHandle<()>> = None;
        let mut answers = local::Answers::default();
        loop {
            answers.refresh(&src).await;
            if running
                .as_ref()
                .is_none_or(std::thread::JoinHandle::is_finished)
                && any(&src.config.load())
            {
                let resolver = crate::node_resolver::shared();
                match start(worker(), Arc::clone(&src), resolver, stop.clone(), TICK) {
                    Ok(h) => running = Some(h),
                    Err(e) => {
                        tracing::warn!(error = %e, "dynamic DNS could not start; DNS is unaffected");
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
