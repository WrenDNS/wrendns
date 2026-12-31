// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLD-903, CLU-010 (design `companion-certificates`, sections 1, 2 and 5) - the right of a companion to
//! a certificate that browsers trust: the object in its grant's row, the rule for a new key, the check
//! that every step of an order asks, and where a certificate stands, for the companion and for an
//! administrator.
//!
//! The companion's calls and the administrator's actions are in [`super::certificate_ops`], what is kept by
//! host name in [`super::issued`], and the orders in `crate::acme::companions`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize};
use wrendns_api::name_grants::model::{
    NameGrantCertificate, NameGrantCertificateInfo, NameGrantCertificateKey,
    NameGrantCertificateOffer, NameGrantCertificateState,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::certificate as entry;
use wrendns_config::name_grant;
use wrendns_config::{CertificateConfig, Config};
use wrendns_store::state::State;

use super::desk::rfc3339;
use super::issued::{self, ByName, Note};
use super::rules::Tables;
use super::store::Row;
use crate::acme::csr::{self, Csr};
use crate::http::Sources;

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
/// A renewed chain that the companion doesn't fetch for this long is told.
const NOT_FETCHED: i64 = 3 * DAY;
/// A renewal or a revocation this late is a warning, and this little life left is severe.
const LATE: i64 = DAY;
const SHORT: i64 = 7 * DAY;
/// When a companion asks again: while something is under way, and while it waits for something else.
const SOON: u32 = 30;
const LATER: u32 = 3600;
/// [`Certificate::ended`] after a revocation.
pub(crate) const REVOKED: &str = "revoked";

fn unix(t: i64) -> u64 {
    u64::try_from(t).unwrap_or_default()
}

fn when(t: i64) -> String {
    rfc3339(unix(t))
}

/// Where a companion calls from, and where it is reached when that is another address (ADR-1243).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Place {
    pub(crate) from: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to: Option<IpAddr>,
}

impl Place {
    /// The place of a call of the grant `r` from `source`. What the call states was judged before.
    pub(super) fn of(r: &Row, source: IpAddr) -> Self {
        match &r.pair {
            Some(p) => Self {
                from: source,
                to: Some(p.to),
            },
            None => Self {
                from: source,
                to: None,
            },
        }
    }
}

/// REQ: API-918 (section 5) - a place that an administrator confirmed, with the MACs that the router or the DHCP
/// server gave for its addresses then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Confirmed {
    #[serde(flatten)]
    pub(crate) place: Place,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to_mac: Option<String>,
}

impl Confirmed {
    fn new(place: Place, tables: &Tables) -> Self {
        Self {
            place,
            mac: tables.mac_of(place.from),
            to_mac: place.to.and_then(|to| tables.mac_of(to)),
        }
    }

    /// Whether its addresses are still given to the same devices, as far as both are known.
    fn holds(&self, tables: &Tables) -> bool {
        let same = |ip: Option<IpAddr>, mac: Option<&String>| match (ip, mac) {
            (Some(ip), Some(mac)) => !tables.others(ip, mac),
            _ => true,
        };
        same(Some(self.place.from), self.mac.as_ref()) && same(self.place.to, self.to_mac.as_ref())
    }
}

/// A certificate request of the companion's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Request {
    /// The request as it was sent: DER, base64url.
    pub(crate) der: String,
    /// `spki_sha256:<base64url>`.
    pub(crate) key: String,
    /// Where it came from.
    pub(crate) place: Place,
    pub(crate) at: i64,
}

impl Request {
    /// The request again as [`csr::check`] takes it for `name`.
    pub(crate) fn csr(&self, name: &str) -> Option<Csr> {
        let der = URL_SAFE_NO_PAD.decode(&self.der).ok()?;
        csr::check(&der, name).ok().filter(|c| c.key() == self.key)
    }
}

/// The certificate that the companion fetches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Chain {
    pub(crate) pem: String,
    pub(crate) key: String,
    /// `sha256:<base64url>` of the certificate.
    pub(crate) leaf: String,
    /// When it was stored.
    pub(crate) at: i64,
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
}

/// REQ: API-918 (section 1) - the object `certificate` in a grant's row. Every word in it is a text, and an
/// object that doesn't read is none: that means no right, never more.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Certificate {
    /// The port where the companion serves HTTPS, as it said last.
    pub(crate) asked: u16,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) allowed: bool,
    /// The full name that an administrator allowed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) confirmed: Vec<Confirmed>,
    /// The request in use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) csr: Option<Request>,
    /// The request before it, until there is a certificate for the one in use: it takes its place again
    /// when that one has to wait after all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) before: Option<Request>,
    /// A request that waits for an administrator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) waiting: Option<Request>,
    /// The key that an administrator refused last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) refused: Option<String>,
    /// Where that one came from, until the place is confirmed: a companion there makes no other key by
    /// itself. One at another place isn't meant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) refused_from: Option<Place>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) chain: Option<Chain>,
    /// When the companion fetched [`Self::chain`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fetched: Option<i64>,
    /// When it fetched it from a confirmed place: an earlier key's certificate is revoked a day after that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fetched_confirmed: Option<i64>,
    /// [`REVOKED`], until the next request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ended: Option<String>,
}

/// Reads the object; one that a later build wrote in another form is none, and the row still reads.
pub(crate) fn lenient<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Certificate>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

impl Certificate {
    /// The companion can use one, and has no right to it.
    pub(crate) fn asked(port: u16) -> Self {
        Self {
            asked: port,
            ..Self::default()
        }
    }

    /// What stays when the right is taken away: the wish, and that a certificate was revoked.
    pub(crate) fn taken(&self) -> Self {
        Self {
            ended: self.ended.clone(),
            ..Self::asked(self.asked)
        }
    }

    pub(crate) fn is_revoked(&self) -> bool {
        self.ended.as_deref() == Some(REVOKED)
    }

    /// Drops the request and the chain.
    pub(crate) fn drop_all(&mut self) {
        self.csr = None;
        self.before = None;
        self.waiting = None;
        self.refused_from = None;
        self.chain = None;
        self.fetched = None;
        self.fetched_confirmed = None;
    }

    /// REQ: API-918 (sections 5 and 9) - `place` is confirmed from now on, with the MACs of now: the one
    /// function that adds a confirmed place, whoever confirms it.
    pub(crate) fn confirm(&mut self, place: Place, tables: &Tables) {
        self.confirmed.retain(|c| c.place != place);
        self.confirmed.push(Confirmed::new(place, tables));
        self.refused_from.take_if(|p| *p == place);
    }

    /// The places that the grant `r` has now are the confirmed ones.
    pub(crate) fn confirm_places_of(&mut self, r: &Row, tables: &Tables) {
        self.confirmed.clear();
        for p in places(r) {
            self.confirm(p, tables);
        }
    }

    pub(crate) fn is_confirmed(&self, place: Place, tables: &Tables) -> bool {
        (self.confirmed.iter()).any(|c| c.place == place && c.holds(tables))
    }

    /// The request in use goes on, for a certificate that isn't there yet; the one before is kept while
    /// its certificate is in use.
    pub(crate) fn accept(&mut self, new: Request) {
        let chain = self.chain.as_ref().map(|c| c.key.clone());
        if let Some(old) = self.csr.take()
            && chain.as_deref() == Some(old.key.as_str())
        {
            self.before = Some(old);
        }
        if chain.as_deref() == Some(new.key.as_str()) {
            self.before = None;
        }
        self.csr = Some(new);
        self.ended = None;
    }

    /// The request in use has to wait for an administrator, and the one before is in use again.
    pub(crate) fn demote(&mut self) {
        self.waiting = self.csr.take().or_else(|| self.waiting.take());
        self.csr = self.before.take();
    }

    /// The chain when it is for the request in use and hasn't ended.
    pub(crate) fn ready(&self, now: i64) -> Option<&Chain> {
        let key = &self.csr.as_ref()?.key;
        (self.chain.as_ref()).filter(|c| c.key == *key && now < c.not_after)
    }
}

/// REQ: API-918 (sections 1 and 9) - gives the grant `r` the right to a certificate for `name`. It starts
/// anew: nothing of an earlier right stays but that a certificate was revoked. The approval by code and an
/// administrator's change use it, and so will a deployment.
pub(crate) fn give(r: &mut Row, name: &str, port: u16, confirmed: &[Place], tables: &Tables) {
    let ended = r.certificate.take().and_then(|c| c.ended);
    let mut c = Certificate {
        allowed: true,
        name: name.to_owned(),
        ended,
        ..Certificate::asked(port)
    };
    for p in confirmed {
        c.confirm(*p, tables);
    }
    r.certificate = Some(c);
}

/// The places that the grant has now.
pub(crate) fn places(r: &Row) -> Vec<Place> {
    match &r.pair {
        Some(p) => vec![Place {
            from: p.from,
            to: Some(p.to),
        }],
        None => (r.set.iter().flat_map(|s| s.addresses.iter()))
            .map(|ip| Place {
                from: *ip,
                to: None,
            })
            .collect(),
    }
}

/// The host name of a grant in the home's domain of now.
pub(crate) fn name_now(cfg: &Config, id: &str, r: &Row) -> Option<String> {
    let zone = name_grant::zone(cfg)?;
    let host = name_grant::names(id, &r.label, &zone).into_iter().next()?;
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// The entry `_companions` when it is on.
pub(crate) fn consent(cfg: &Config) -> Option<&CertificateConfig> {
    entry::companions(cfg).filter(|e| e.enabled)
}

/// Whether the entry's DNS provider can prove `name`.
fn covered(cfg: &Config, e: &CertificateConfig, name: &str) -> bool {
    entry::providers_for(cfg, name)
        .iter()
        .any(|p| p.name == e.provider)
}

/// REQ: API-918 (section 5) - why a request whose key has no certificate yet waits for an administrator.
pub(crate) fn unsettled(
    r: &Row,
    c: &Certificate,
    place: Place,
    tables: &Tables,
) -> Option<&'static str> {
    if !c.confirmed.iter().any(|k| k.place == place) {
        return Some("it came from an address that nobody confirmed");
    }
    if !c.is_confirmed(place, tables) {
        return Some("another device has its confirmed address now");
    }
    (!r.findings.is_empty()).then_some("something was found that nobody has looked at yet")
}

// ---- the check that every step of an order asks

/// What an order began with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Start {
    pub(crate) id: String,
    /// The grant's public key.
    pub(crate) by: String,
    pub(crate) name: String,
    /// The request's key.
    pub(crate) key: String,
    /// No certificate had been issued for that key.
    pub(crate) fresh: bool,
}

/// Why an order doesn't go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Halt {
    /// What is ordered isn't wanted any more, or not by this node.
    Stop(String),
    /// The request waits for an administrator from here.
    Ask(&'static str),
}

impl Halt {
    pub(crate) fn text(&self) -> String {
        match self {
            Self::Stop(why) => why.clone(),
            Self::Ask(why) => format!("the new key waits for an administrator: {why}"),
        }
    }
}

/// REQ: API-918 (section 3) - whether the certificate that `s` began with is still wanted, as this node knows it
/// now. The grant's row comes back with it.
pub(crate) fn check(src: &Sources, s: &Start) -> Result<Row, Halt> {
    let stop = |why: &str| Err(Halt::Stop(why.to_owned()));
    crate::acme::issuer(src).map_err(Halt::Stop)?;
    crate::upgrade_gate::judge(src.cluster.as_deref(), Feature::CompanionCertificates)
        .map_err(|r| Halt::Stop(r.to_string()))?;
    let cfg = src.config.load();
    if !consent(&cfg).is_some_and(|e| covered(&cfg, e, &s.name)) {
        return stop("certificates for companions were turned off, or the DNS provider changed");
    }
    let Some(auth) = src.auth.get() else {
        return stop("the node is starting");
    };
    let state = auth.state();
    let row = super::stored_row(state, &s.id).map_err(|p| Halt::Stop(p.detail))?;
    let Some(row) = row.filter(|r| r.key == s.by) else {
        return stop("the companion was removed, or has another key");
    };
    let Some(c) = row.certificate.as_ref().filter(|c| c.allowed) else {
        return stop("the companion may not have a certificate any more");
    };
    if row.on_hold || row.answered().is_none() {
        return stop("the companion's names aren't answered now");
    }
    if c.name != s.name || name_now(&cfg, &s.id, &row).as_ref() != Some(&s.name) {
        return stop("the companion's name changed");
    }
    let Some(r) = c.csr.as_ref().filter(|r| r.key == s.key) else {
        return stop("the companion's request changed");
    };
    let kept = issued::of(state, &s.name).map_err(Halt::Stop)?;
    if r.csr(&s.name).is_none() || kept.revoked(&s.key) {
        return stop("the companion's request can't be used any more");
    }
    if s.fresh
        && let Some(why) = unsettled(&row, c, r.place, &Tables::of(src))
    {
        return Err(Halt::Ask(why));
    }
    Ok(row)
}

// ---- what the primary holds in memory

/// What runs, and which names an administrator asked for (*Order now*).
#[derive(Debug, Default)]
pub(crate) struct Memory {
    running: Mutex<Option<String>>,
    asked: Mutex<HashSet<String>>,
    idle: Mutex<Option<Idle>>,
    /// When the account's address is asked for again.
    account_next: Mutex<i64>,
}

/// A look of the worker that found nothing to do, and what it looked at.
#[derive(Debug)]
struct Idle {
    at: i64,
    version: u64,
    cfg: Weak<Config>,
}

/// How long nothing is looked at again when nothing changed. Every wait of the worker is longer or doesn't
/// have to be exact.
const IDLE: i64 = 60;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name whose order runs, until this is dropped.
pub(crate) struct Running<'a>(&'a Memory);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *lock(&self.0.running) = None;
    }
}

impl Memory {
    pub(crate) fn run(&self, name: &str) -> Running<'_> {
        *lock(&self.running) = Some(name.to_owned());
        Running(self)
    }

    /// REQ: API-920 - whether any order for a companion runs.
    pub(crate) fn running(&self) -> bool {
        lock(&self.running).is_some()
    }

    pub(crate) fn runs(&self, name: &str) -> bool {
        lock(&self.running).as_deref() == Some(name)
    }

    pub(crate) fn ask(&self, name: &str) {
        lock(&self.asked).insert(name.to_owned());
    }

    pub(crate) fn is_asked(&self, name: &str) -> bool {
        lock(&self.asked).contains(name)
    }

    pub(crate) fn take_asked(&self, name: &str) -> bool {
        lock(&self.asked).remove(name)
    }

    pub(crate) fn forget_asked(&self) {
        lock(&self.asked).clear();
    }

    /// Whether a look less than a minute ago found nothing to do, and neither the stored entries
    /// (`version`) nor the configuration changed since.
    pub(crate) fn is_idle(&self, version: u64, cfg: &Arc<Config>, now: i64) -> bool {
        lock(&self.asked).is_empty()
            && lock(&self.idle).as_ref().is_some_and(|i| {
                i.version == version
                    && (i.at..i.at + IDLE).contains(&now)
                    && std::ptr::eq(i.cfg.as_ptr(), Arc::as_ptr(cfg))
            })
    }

    pub(crate) fn set_idle(&self, version: u64, cfg: &Arc<Config>, now: i64) {
        *lock(&self.idle) = Some(Idle {
            at: now,
            version,
            cfg: Arc::downgrade(cfg),
        });
    }

    /// Whether the account's address may be asked for now; the next time is an hour later.
    pub(crate) fn may_ask_account(&self, now: i64) -> bool {
        let mut next = lock(&self.account_next);
        let may = !(*next - HOUR..*next).contains(&now);
        if may {
            *next = now + HOUR;
        }
        may
    }
}

// ---- where a certificate stands

/// Where the certificate of a grant stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) state: &'static str,
    /// With `waiting`: the design's word, and what an administrator reads.
    pub(crate) reason: Option<&'static str>,
    pub(crate) detail: Option<String>,
    pub(crate) next_try: Option<i64>,
}

impl Status {
    fn of(state: &'static str) -> Self {
        Self {
            state,
            reason: None,
            detail: None,
            next_try: None,
        }
    }

    pub(crate) fn waits(reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            reason: Some(reason),
            detail: Some(detail.into()),
            ..Self::of("waiting")
        }
    }
}

/// What this node knows of the certificates: on the primary its own rows and notes, on another node the rows
/// that it applied.
pub(crate) struct View<'a> {
    src: &'a Sources,
    names: HashMap<String, ByName>,
    /// The orders for all companions, on the primary.
    orders: Result<Vec<i64>, String>,
    state: Option<&'a State>,
}

impl<'a> View<'a> {
    pub(crate) fn of(src: &'a Sources) -> Self {
        let state = (src.auth.get())
            .filter(|_| super::decides_here(src).is_ok())
            .map(|a| -> &State { a.state() });
        let names = match state {
            Some(s) => issued::all(s),
            None => issued::of_entries(&crate::node_managed::applied_entries(&src.config.load())),
        };
        Self::with(src, state, names.into_iter().collect())
    }

    /// The same from rows that were read already.
    pub(crate) fn with(
        src: &'a Sources,
        state: Option<&'a State>,
        names: HashMap<String, ByName>,
    ) -> Self {
        let orders = state.map_or(Ok(Vec::new()), crate::acme::orders::of_companions);
        Self {
            src,
            names,
            orders,
            state,
        }
    }

    /// Whether one more order for `name` is allowed now, by both limits.
    pub(crate) fn may_order(&self, name: &str, now: i64) -> Result<(), String> {
        if let Some(k) = self.name(name) {
            k.may(now, issued::For::Certificate)?;
        }
        crate::acme::orders::room_for_companions(self.orders.as_ref().map_err(Clone::clone)?, now)
    }

    /// Whether anything is kept of a companion's certificate.
    pub(crate) fn any(&self) -> bool {
        !self.names.is_empty()
    }

    fn name(&self, name: &str) -> Option<&ByName> {
        self.names.get(name)
    }

    fn note(&self, name: &str) -> Note {
        self.state
            .map_or_else(Note::default, |s| issued::note(s, name))
    }

    /// Where the certificate of the grant stands, when it has the right. `from`: the place of the companion
    /// that asks; without one it is for an administrator.
    pub(crate) fn status(
        &self,
        id: &str,
        r: &Row,
        from: Option<Place>,
        now: i64,
    ) -> Option<Status> {
        let c = r.certificate.as_ref().filter(|c| c.allowed)?;
        if c.csr.is_none() {
            // Whoever holds the approval key can send a key that waits, and have it refused. It must neither
            // hide from the companion at its own address that its certificate was revoked, nor keep it
            // from sending its own key.
            let theirs = |p: Option<Place>| p.is_some() && (from.is_none() || p == from);
            let waits = theirs(c.waiting.as_ref().map(|w| w.place));
            let refused = theirs(c.refused_from);
            if c.is_revoked() && !waits && !(refused && from.is_some()) {
                return Some(Status::of(REVOKED));
            }
            if c.waiting.is_none() && !refused {
                return Some(Status::of("request_needed"));
            }
        }
        if c.ready(now).is_some() {
            return Some(Status::of("ready"));
        }
        if self.src.name_grants.certificates.runs(&c.name) {
            return Some(Status::of("ordering"));
        }
        let note = self.note(&c.name);
        Some(self.halted(id, r, c).unwrap_or_else(|| {
            if let Err(why) = self.may_order(&c.name, now) {
                return Status::waits("limit", why);
            }
            let asked = self.src.name_grants.certificates.is_asked(&c.name);
            let reason = match (&note.dns, note.failures) {
                _ if asked || note.next_try <= now => None,
                (Some(_), _) => Some("dns"),
                (None, 0) => None,
                (None, _) => Some("failed"),
            };
            match reason {
                Some(reason) => Status {
                    next_try: Some(note.next_try),
                    ..Status::waits(reason, note.error.clone().unwrap_or_default())
                },
                None => Status::waits("queued", "It will be ordered soon."),
            }
        }))
    }

    /// Why nothing is ordered until an administrator does something, in the design's order.
    pub(crate) fn halted(&self, id: &str, r: &Row, c: &Certificate) -> Option<Status> {
        let cfg = self.src.config.load();
        let Some(e) = consent(&cfg) else {
            return Some(Status::waits(
                "not_set_up",
                "Certificates for companions are not set up, or they are off: see the entry *Companions* on the Locations page, under Certificates.",
            ));
        };
        if let Err(why) =
            crate::upgrade_gate::judge(self.src.cluster.as_deref(), Feature::CompanionCertificates)
        {
            return Some(Status::waits("not_set_up", why.to_string()));
        }
        if !covered(&cfg, e, &c.name) {
            return Some(Status::waits(
                "outside_zone",
                format!(
                    "The DNS provider `{}` of the entry *Companions* doesn't cover {}.",
                    e.provider, c.name
                ),
            ));
        }
        if self.state.is_some()
            && let Some(what) = crate::acme::restored::asks(self.src)
        {
            return Some(Status::waits("restored", what));
        }
        let name = name_now(&cfg, id, r);
        if name.as_ref() != Some(&c.name) {
            return Some(Status::waits(
                "name_changed",
                name.map_or_else(
                    || "The home has no domain for its devices now.".to_owned(),
                    |n| format!("The companion's name is {n} now. Nothing is ordered until you allow it."),
                ),
            ));
        }
        if c.csr.is_none() {
            return Some(Status::waits(
                "admin",
                if c.waiting.is_some() {
                    "A new key for the certificate waits for you."
                } else {
                    "You refused the companion's key. It sends another one when its own administrator asks for it."
                },
            ));
        }
        r.answered().is_none().then(|| {
            Status::waits(
                "admin",
                "The companion's names aren't answered now, so nothing is ordered.",
            )
        })
    }
}

/// What a companion reads about a `reason`. Never a provider's words, a credential or a command.
fn told_detail(reason: &str) -> &'static str {
    match reason {
        "not_set_up" => {
            "WrenDNS isn't set up to order certificates for companions. An administrator does that."
        }
        "outside_zone" => "WrenDNS has no DNS provider that can prove this name.",
        "restored" => {
            "WrenDNS was restored from a backup, and orders nothing until an administrator says so."
        }
        "name_changed" => {
            "The home's domain changed. An administrator has to allow the certificate for the new name."
        }
        "admin" => "This waits for an administrator of WrenDNS.",
        "limit" => "WrenDNS orders no more certificates for now.",
        "dns" => "WrenDNS can't write the DNS record that proves this name yet.",
        "failed" => "The last order gave no certificate. WrenDNS tries again.",
        _ => "The certificate will be ordered soon.",
    }
}

/// REQ: API-918 (section 2) - the answer to the three signed calls to the companion at `from`, for a grant that
/// has the right. It reads the state database, so not on the caller's thread.
pub(crate) async fn tell(
    src: &Arc<Sources>,
    id: &str,
    r: &Row,
    from: Place,
) -> Result<NameGrantCertificate, Problem> {
    let (src, id, r) = (Arc::clone(src), id.to_owned(), r.clone());
    let now = i64::try_from(wrendns_verdict::unix_now()).unwrap_or(i64::MAX);
    tokio::task::spawn_blocking(move || told(&src, &id, &r, from, now))
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))
}

fn told(src: &Sources, id: &str, r: &Row, from: Place, now: i64) -> NameGrantCertificate {
    let Some(c) = r.certificate.as_ref() else {
        return NameGrantCertificate::default();
    };
    let s = (View::of(src).status(id, r, Some(from), now))
        .unwrap_or_else(|| Status::of("request_needed"));
    let chain = c.chain.as_ref();
    NameGrantCertificate {
        ask_again: match (s.state, s.reason) {
            ("ordering", _) | ("waiting", Some("queued")) => Some(SOON),
            ("waiting", _) => Some(LATER),
            _ => None,
        },
        detail: s.reason.map(|r| told_detail(r).to_owned()),
        next_try: (s.next_try)
            .filter(|_| s.reason == Some("failed"))
            .map(when),
        reason: s.reason.map(str::to_owned),
        state: s.state.to_owned(),
        name: c.name.clone(),
        request_key: c.csr.as_ref().map(|q| q.key.clone()),
        waiting_key: c.waiting.as_ref().map(|q| q.key.clone()),
        chain: chain.map(|c| c.pem.clone()),
        chain_key: chain.map(|c| c.key.clone()),
        leaf: chain.map(|c| c.leaf.clone()),
        not_before: chain.map(|c| when(c.not_before)),
        not_after: chain.map(|c| when(c.not_after)),
    }
}

/// REQ: API-918 (section 2) - what the records answer says, when the right is there.
pub(crate) async fn brief(
    src: &Arc<Sources>,
    id: &str,
    r: &Row,
    from: Place,
) -> Result<Option<Box<NameGrantCertificateState>>, Problem> {
    if !r.certificate.as_ref().is_some_and(|c| c.allowed) {
        return Ok(None);
    }
    let t = tell(src, id, r, from).await?;
    Ok(Some(Box::new(NameGrantCertificateState {
        state: t.state,
        name: t.name,
        request_key: t.request_key,
        waiting_key: t.waiting_key,
        leaf: t.leaf,
    })))
}

// ---- for an administrator

/// REQ: API-918 (section 1) - what the box needs, for the host name `name`.
pub(crate) fn offer(src: &Sources, name: Option<String>, port: u16) -> NameGrantCertificateOffer {
    let cfg = src.config.load();
    let providers: Vec<String> = name.as_deref().map_or_else(Vec::new, |n| {
        (entry::providers_for(&cfg, n).iter())
            .map(|p| p.name.to_string())
            .collect()
    });
    let zone = name_grant::zone(&cfg).unwrap_or_default();
    let blocked = if !entry::public_domain(&zone) {
        Some((
            "domain_not_public",
            format!(
                "Certificates that browsers trust need a domain that you own. Your home's domain is `{zone}`."
            ),
        ))
    } else if let Err(why) =
        crate::upgrade_gate::judge(src.cluster.as_deref(), Feature::CompanionCertificates)
    {
        Some(("upgrade_required", why.to_string()))
    } else if providers.is_empty() {
        Some((
            "no_provider",
            format!("Add a DNS provider for `{zone}` first."),
        ))
    } else {
        None
    };
    NameGrantCertificateOffer {
        name,
        port,
        set_up: consent(&cfg).is_some(),
        providers,
        blocked: blocked.as_ref().map(|b| b.0.to_owned()),
        blocked_detail: blocked.map(|b| b.1),
    }
}

/// The name of an offer that can be taken, or why it can't.
pub(crate) fn takeable(o: &NameGrantCertificateOffer) -> Result<String, Problem> {
    let why = o.blocked_detail.clone().unwrap_or_default();
    match (o.blocked.as_deref(), &o.name) {
        (None, Some(name)) => Ok(name.clone()),
        (Some("upgrade_required"), _) => Err(Problem::new(Code::UpgradeRequired, why)
            .reason("upgrade_required")
            .hint("Upgrade the member named, then try again. DNS is unaffected.")),
        (Some(reason), _) => Err(Problem::new(Code::Conflict, why).reason(reason)),
        (None, None) => Err(Problem::new(
            Code::Conflict,
            "the home has no domain for its devices, so there is no name to order for",
        )),
    }
}

/// REQ: API-918 (section 10) - the grant's certificate as its page shows it; `None` when the companion never said
/// that it can use one.
pub(crate) fn info(v: &View<'_>, id: &str, r: &Row, now: i64) -> Option<NameGrantCertificateInfo> {
    let c = r.certificate.as_ref()?;
    let current = name_now(&v.src.config.load(), id, r);
    let name = if c.allowed {
        Some(c.name.clone())
    } else {
        current.clone()
    };
    let kept = name.as_deref().and_then(|n| v.name(n));
    let being_revoked = kept.is_some_and(|k| k.valid(now).any(issued::Issued::pending));
    let revocable = kept.is_some_and(|k| k.valid(now).any(|c| c.revoke.is_none()));
    let Some(s) = v.status(id, r, None, now) else {
        return Some(NameGrantCertificateInfo {
            state: "off".to_owned(),
            port: c.asked,
            revocable,
            being_revoked,
            offer: Some(offer(v.src, current, c.asked)),
            ..NameGrantCertificateInfo::default()
        });
    };
    let note = v.note(&c.name);
    let chain = c.chain.as_ref();
    Some(NameGrantCertificateInfo {
        allowed: true,
        state: s.state.to_owned(),
        port: c.asked,
        name,
        new_name: current.filter(|n| *n != c.name),
        reason: s.reason.map(str::to_owned),
        // A renewal that failed is told too, though the certificate is good.
        detail: s.detail.or_else(|| {
            note.error
                .clone()
                .or_else(|| note.revoke_error.clone().filter(|_| being_revoked))
        }),
        not_before: chain.map(|c| when(c.not_before)),
        not_after: chain.map(|c| when(c.not_after)),
        next_try: (s.next_try)
            .or_else(|| Some(note.next_try).filter(|t| *t > now))
            .map(when),
        fetched: c.fetched.map(when),
        not_fetched: not_fetched(c, now),
        waiting_key: c.waiting.as_ref().map(|q| NameGrantCertificateKey {
            key: q.key.clone(),
            address: q.place.from.to_string(),
            at: when(q.at),
        }),
        revocable,
        being_revoked,
        offer: None,
    })
}

fn not_fetched(c: &Certificate, now: i64) -> bool {
    c.fetched.is_none()
        && (c.chain.as_ref()).is_some_and(|k| now >= k.at + NOT_FETCHED && now < k.not_after)
}

/// REQ: API-918 (section 10) - what the certificates card shows of the companions.
pub(crate) fn listed(
    src: &Sources,
    now: i64,
) -> Result<wrendns_api::model::CompanionCertificates, String> {
    use wrendns_api::model::{CompanionCertificateName, CompanionCertificates};
    let state = src.auth.get().ok_or("the node is starting")?.state();
    let v = View::of(src);
    let cfg = src.config.load();
    let rows = super::store::rows(state)?;
    let grant_of = |name: &str| {
        rows.iter().find(|(id, r)| match &r.certificate {
            Some(c) if c.allowed => c.name == name,
            _ => name_now(&cfg, id, r).as_deref() == Some(name),
        })
    };
    let mut names: Vec<&str> = (v.names.iter())
        .filter(|(_, k)| k.issued.iter().any(|c| c.not_after > now))
        .map(|(n, _)| n.as_str())
        .collect();
    names.extend((rows.iter()).filter_map(|(_, r)| {
        let c = r.certificate.as_ref().filter(|c| c.allowed)?;
        (c.csr.is_some() || c.waiting.is_some()).then_some(c.name.as_str())
    }));
    names.sort_unstable();
    names.dedup();
    let shown = names.into_iter().map(|name| {
        let kept = v.name(name);
        let grant = grant_of(name);
        let last = |all: bool| {
            (kept.iter().flat_map(|k| &k.issued))
                .filter(|c| c.not_after > now && (all || c.revoke.is_none()))
                .map(|c| c.not_after)
                .max()
        };
        let note = v.note(name);
        let status = grant.and_then(|(id, r)| v.status(id, r, None, now));
        let waits = status.filter(|s| matches!(s.state, "waiting" | "ordering"));
        let (state, reason, detail) = if last(false).is_some() {
            ("valid", None, note.error)
        } else if kept.is_some_and(|k| k.valid(now).any(issued::Issued::pending)) {
            ("being_revoked", None, note.revoke_error)
        } else if let Some(s) = waits {
            let state = match s.reason {
                Some("dns" | "failed") => "failed",
                _ => s.state,
            };
            (state, s.reason, s.detail)
        } else {
            (REVOKED, None, None)
        };
        CompanionCertificateName {
            name: name.to_owned(),
            grant: grant.map(|(id, _)| id.clone()),
            not_after: last(false).or_else(|| last(true)),
            state: state.to_owned(),
            reason: reason.map(str::to_owned),
            detail,
        }
    });
    let orders = crate::acme::orders::for_companions(state, now)?.len();
    Ok(CompanionCertificates {
        account: issued::account(state).filter(|_| crate::acme::has_account(src)),
        orders: u32::try_from(orders).unwrap_or(u32::MAX),
        max_orders: u32::try_from(crate::acme::orders::COMPANIONS_WEEKLY).unwrap_or(u32::MAX),
        names: shown.collect(),
    })
}

/// REQ: API-918, CLU-004 (section 10) - what health and the alerts say of the companions' certificates: the reason,
/// a subject and a sentence each.
pub(crate) fn notices(
    src: &Sources,
    held: &[(String, Row)],
    now: i64,
) -> Vec<(&'static str, String, String)> {
    let v = View::of(src);
    let cfg = src.config.load();
    let mut out = Vec::new();
    for (id, r) in held {
        let Some(c) = r.certificate.as_ref().filter(|c| c.allowed) else {
            continue;
        };
        let (who, name) = (&r.name, &c.name);
        let note = v.note(name);
        let why = (note.error.as_deref()).map_or_else(String::new, |w| format!(": {w}"));
        if note.dns.as_deref() == Some("companion") && note.next_try > now {
            out.push((
                "companion_certificate_dns",
                format!("{id}:certificate_dns"),
                format!("the certificate for {name} can't be ordered{why}"),
            ));
        }
        if let Some(q) = &c.waiting {
            out.push((
                "companion_certificate_waiting",
                format!("{id}:certificate_key:{}", q.at),
                format!(
                    "a new key for the certificate of {who} waits for you, from {}",
                    q.place.from
                ),
            ));
        }
        if let Some(n) = name_now(&cfg, id, r).filter(|n| n != name) {
            out.push((
                "companion_certificate_waiting",
                format!("{id}:certificate_name:{n}"),
                format!(
                    "{who} is {n} now, and its certificate stays for {name} until you allow the new name"
                ),
            ));
        }
        // Nothing is ordered for a silent companion, and that is no fault.
        let Some(chain) = c.chain.as_ref().filter(|_| r.answered().is_some()) else {
            continue;
        };
        let left = chain.not_after - now;
        if left < SHORT {
            out.push((
                "companion_certificate_expiring",
                format!("{id}:certificate_expiring"),
                if left <= 0 {
                    format!("the certificate of {who} for {name} has ended{why}")
                } else {
                    format!(
                        "the certificate of {who} for {name} ends in {} days{why}",
                        left / DAY
                    )
                },
            ));
        } else if note.of == chain.not_after && now > note.renew_at + LATE {
            out.push((
                "companion_certificate_overdue",
                format!("{id}:certificate_overdue"),
                format!("the certificate of {who} for {name} should have been renewed by now{why}"),
            ));
        }
        if not_fetched(c, now) {
            out.push((
                "companion_certificate_not_fetched",
                format!("{id}:certificate_fetch:{}", chain.at),
                format!(
                    "{who} hasn't fetched its new certificate for {name} since {}",
                    when(chain.at)
                ),
            ));
        }
    }
    // By name: also when the companion was removed since.
    for (name, k) in &v.names {
        let late = (k.valid(now))
            .filter_map(|c| c.revoke.as_ref())
            .any(|m| m.done.is_none() && now > m.at + LATE);
        if late {
            let why = v.note(name).revoke_error;
            let why = why.map_or_else(String::new, |w| format!(": {w}"));
            out.push((
                "companion_certificate_overdue",
                format!("{name}:certificate_revoke"),
                format!("a certificate for {name} should have been revoked by now{why}"),
            ));
        }
    }
    out
}

#[cfg(test)]
#[path = "certificate_tests.rs"]
mod tests;
