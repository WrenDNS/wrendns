// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLD-903, CLU-004 (design `companion-certificates`, sections 3 to 6) - the certificate worker's second
//! source of work: the companions that an administrator allowed a certificate.
//!
//! - **One turn at each look**, after the cluster's own entries ([`turn`]): what was signed in an order that
//!   failed is read, what is to be revoked is revoked, and then one companion gets its order. Renewals come
//!   first, the earliest end first, then new requests, the oldest first. One that has to wait isn't in the
//!   queue.
//! - **One order**: the check of the grant (`name_grants::certificate::check`), a trial write at the DNS
//!   provider, the count, the order with the companion's own request, and under the grants' lock the check
//!   once more. Then the chain is stored, or the certificate is marked to be revoked.
//! - **What was signed is noted first.** An order's address is kept before its request goes out, so a
//!   certificate that was signed although no answer came is found later, also by a new primary.
//! - Nothing here makes, sees or stores a private key.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use wrendns_api::auth::{Actor, Auth};
use wrendns_config::certificate::Challenge;
use wrendns_config::{CertificateConfig, Config};

use super::order::{self, Finish, Got, Guard, Late, Old, Order, Step, Unrevoked, Why};
use super::store::{self, Facts};
use super::{ASK_WINDOW, Ca, Clock, DAY, HOUR, lock};
use crate::dns_provider::engine::{Trial, TrialHealth, TrialKind, Who, engine};
use crate::http::Sources;
use crate::name_grants::certificate::{self, Chain, Halt, Start};
use crate::name_grants::issued::{self, ByName, For, Issued, Note, Sent};
use crate::name_grants::store::{self as grants, Row};

/// How often an order whose answer was lost is asked about, at first and after an hour.
const LATE_SOON: i64 = 300;
/// How long an order that was stopped by a change waits, so that no change makes a storm of tries.
const MOMENT: i64 = 60;

/// The entry `_companions`, or one like it when it was removed: a certificate is still revoked then.
fn entry(cfg: &Config) -> Option<CertificateConfig> {
    wrendns_config::certificate::companions(cfg)
        .cloned()
        .or_else(|| {
            serde_json::from_value(json!({
                "name": wrendns_config::certificate::COMPANIONS,
                "provider": "none",
                "agree_terms": true,
                "staging": false,
            }))
            .ok()
        })
}

fn audit(auth: &Auth, what: &str, id: &str, detail: &Value) {
    auth.record(&Actor::system("certificates"), what, id, detail);
}

/// Whether anything is left to do here without an entry: a certificate that is to be revoked, or an order
/// whose certificate isn't known.
pub(super) fn any(src: &Sources) -> bool {
    src.auth.get().is_some_and(|a| {
        (issued::all(a.state()).iter())
            .any(|(_, k)| !k.sent.is_empty() || k.issued.iter().any(Issued::pending))
    })
}

/// The rows by host name, as they were read once in a look.
type Kept = Vec<(String, ByName)>;

/// One look at the companions. `true` when an order was made or tried, so that the cluster's own entries
/// are looked at again before the next one.
pub(super) async fn turn(src: &Arc<Sources>, now: i64) -> bool {
    let Some(auth) = src.auth.get().cloned() else {
        return false;
    };
    let cfg = src.config.load_full();
    let Some(e) = entry(&cfg) else { return false };
    let memory = &src.name_grants.certificates;
    // Read before the rows: what changes from here on is looked at next time.
    let version = auth.state().config_version().ok();
    if version.is_some_and(|v| memory.is_idle(v, &cfg, now)) {
        return false;
    }
    let ca = super::ca(&e);
    let rows = || {
        grants::rows(auth.state()).map_err(|e| {
            tracing::warn!("the companions' certificates can't be looked after now: {e}");
        })
    };
    let t = Turn {
        src,
        auth: &auth,
        cfg: &cfg,
        e: &e,
        ca: &ca,
        clock: Clock::at(now),
    };
    let Ok(mut held) = rows() else { return false };
    let mut kept = issued::all(auth.state());
    if t.tidy(&held, &kept, now) {
        kept = issued::all(auth.state());
    }
    let dropped = t.drop_revoked(&held, &kept).await;
    // What is found late is in both kinds of rows.
    if t.late(&kept, now).await || dropped {
        let Ok(again) = rows() else { return false };
        held = again;
        kept = issued::all(auth.state());
    }
    if t.revoke_due(&kept, now).await {
        return true;
    }
    t.leftovers(&held, now).await;
    if certificate::consent(&cfg).is_some() {
        // The address for a CAA record, on a node that has the key and never used it since it can tell.
        if super::has_account(src)
            && issued::account(auth.state()).is_none()
            && memory.may_ask_account(now)
            && let Err(why) = super::account(src, &ca).await
        {
            tracing::warn!("the account's address can't be read now: {why}");
        }
        t.windows(&held, now).await;
        if let Some(next) = t.queue(&held, kept, now).into_iter().next() {
            t.order(next).await;
            return true;
        }
    }
    if let Some(v) = version {
        memory.set_idle(v, &cfg, now);
    }
    false
}

/// Whether this node still is the one that orders, though it may have lost touch for a moment.
fn leads(src: &Sources) -> bool {
    (src.cluster.as_deref())
        .is_none_or(|c| matches!(c.role().0, wrendns_cluster::node::Role::Primary))
}

/// A companion whose certificate is to be ordered now.
struct Due {
    id: String,
    row: Row,
    name: String,
    /// Renewals first, then by time.
    rank: (bool, i64),
    why: &'static str,
}

/// What one look works with.
struct Turn<'a> {
    src: &'a Arc<Sources>,
    auth: &'a Arc<Auth>,
    cfg: &'a Config,
    e: &'a CertificateConfig,
    ca: &'a Ca,
    clock: Clock,
}

/// What a trial write came to when nothing may be ordered.
struct NotYet {
    wait: i64,
    text: String,
    /// See [`Note::dns`]; `None`: the order is only queued.
    dns: Option<&'static str>,
    unanswered: bool,
}

/// The chain's facts, for the time of its renewal.
fn facts_of(name: &str, c: &Chain) -> Option<Facts> {
    Some(Facts {
        leaf: store::leaf_of(&c.pem)?,
        names: vec![name.to_owned()],
        not_before: c.not_before,
        not_after: c.not_after,
        trusted: true,
    })
}

impl Turn<'_> {
    fn note(&self, name: &str) -> Note {
        issued::note(self.auth.state(), name)
    }

    /// Keeps what the primary remembers. A node that isn't it any more forgets: its notes were cleared when
    /// it was replaced, and one that comes after that would be an old one when it is the primary again.
    fn keep(&self, name: &str, n: &Note) {
        issued::keep_note(self.auth.state(), name, n);
        if !leads(self.src) {
            issued::keep_note(self.auth.state(), name, &Note::default());
        }
    }

    fn who(cause: String) -> Who {
        Who::System { cause }
    }

    fn place(&self, name: &str) -> Option<Challenge> {
        let zone = wrendns_config::certificate::providers_for(self.cfg, name);
        zone.iter().find(|p| p.name == self.e.provider)?;
        self.e.challenge(self.cfg, name)
    }

    /// What needs no authority: rows that say nothing any more go, and so do the notes of names that nobody
    /// has; an earlier key's certificates are marked a day after the companion fetched the chain for the new
    /// key. `true` when a row by host name changed.
    fn tidy(&self, rows: &[(String, Row)], kept: &Kept, now: i64) -> bool {
        let state = self.auth.state();
        let of = |name: &str| kept.iter().find(|(n, _)| n == name).map(|(_, k)| k);
        let mut changed = false;
        for (id, r) in rows {
            let Some(c) = r.certificate.as_ref().filter(|c| c.allowed) else {
                continue;
            };
            let Some(chain) = &c.chain else { continue };
            // A primary of an older build publishes no rows by host name: a certificate in use is known by
            // its chain all the same, so that it can be revoked.
            if now < chain.not_after
                && !of(&c.name).is_some_and(|k| k.issued.iter().any(|i| i.leaf == chain.leaf))
            {
                changed |= self.known_again(id, &c.name, chain, now);
            }
            let Some(fetched) = c.fetched_confirmed else {
                continue;
            };
            let used = c.csr.as_ref().is_some_and(|q| q.key == chain.key);
            if !used || now < fetched + DAY {
                continue;
            }
            let old =
                |i: &Issued| i.kept && i.grant == *id && i.key != chain.key && i.revoke.is_none();
            if of(&c.name).is_some_and(|k| k.valid(now).any(old)) {
                changed = true;
                if let Err(e) = issued::edit(state, &c.name, now, |k| {
                    k.mark(issued::SUPERSEDED, now, old)
                }) {
                    tracing::warn!("{e}");
                }
            }
        }
        for (name, _) in kept.iter().filter(|(_, k)| k.outdated(now)) {
            changed = true;
            if let Err(e) = issued::edit(state, name, now, |_| ()) {
                tracing::warn!("{e}");
            }
        }
        let known = |n: &str| {
            kept.iter().any(|(k, _)| k == n)
                || (rows.iter()).any(|(_, r)| r.certificate.as_ref().is_some_and(|c| c.name == n))
        };
        for name in issued::noted(state).iter().filter(|n| !known(n)) {
            if !self.note(name).left {
                self.keep(name, &Note::default());
            }
        }
        changed
    }

    /// Notes the certificate of a stored chain that no row knows.
    fn known_again(&self, id: &str, name: &str, chain: &Chain, now: i64) -> bool {
        let Some(der) = store::leaf_of(&chain.pem) else {
            return false;
        };
        let done = issued::edit(self.auth.state(), name, now, |k| {
            k.issued.push(Issued {
                leaf: chain.leaf.clone(),
                der: issued::text_of(&der),
                key: chain.key.clone(),
                account: String::new(),
                grant: id.to_owned(),
                not_before: chain.not_before,
                not_after: chain.not_after,
                kept: true,
                order: String::new(),
                unsure: true,
                revoke: None,
            });
        });
        if let Err(e) = &done {
            tracing::warn!("{e}");
        }
        done.is_ok()
    }

    /// The certificates that were signed although their order failed, was cut off, or ran on another primary.
    /// `true` when an order was looked at.
    async fn late(&self, kept: &Kept, now: i64) -> bool {
        let mut any = false;
        for (name, k) in kept {
            let mut note = self.note(name);
            if k.sent.is_empty() || now < note.late_next {
                continue;
            }
            any = true;
            let account = match super::account(self.src, self.ca).await {
                Ok(a) => a,
                Err(why) => {
                    tracing::warn!("an order for {name} can't be looked at: {why}");
                    note.late_next = now + HOUR;
                    self.keep(name, &note);
                    continue;
                }
            };
            let (mut waits, mut good) = (false, false);
            for s in &k.sent {
                // Only the account that made an order can read it.
                let late = if s.account == account.id() {
                    order::late_chain(&account, &s.order).await
                } else {
                    Ok(Late::Nothing)
                };
                match late {
                    Ok(Late::Signed(chain)) => {
                        let why = "it was signed in an order that failed";
                        good |= self.settle(name, s, &chain, why).await.is_ok();
                    }
                    Ok(Late::Nothing) => self.forget_sent(name, &s.order, now),
                    Ok(Late::Pending) | Err(_) => waits = true,
                }
            }
            note = self.note(name);
            if good {
                (note.failures, note.next_try, note.error) = (0, 0, None);
            }
            note.late_next = if waits {
                now + if k.orders.iter().any(|t| now - t < HOUR) {
                    LATE_SOON
                } else {
                    HOUR
                }
            } else {
                0
            };
            self.keep(name, &note);
        }
        any
    }

    /// A request whose key was revoked is of no use, also when the change of the grant was cut off. `true`
    /// when there was one.
    async fn drop_revoked(&self, rows: &[(String, Row)], kept: &Kept) -> bool {
        let mut any = false;
        for (id, r) in rows {
            let Some(c) = r.certificate.as_ref().filter(|c| c.allowed) else {
                continue;
            };
            let Some(key) = c.csr.as_ref().map(|q| q.key.clone()) else {
                continue;
            };
            if !kept.iter().any(|(n, k)| *n == c.name && k.revoked(&key)) {
                continue;
            }
            any = true;
            let done = crate::name_grants::change_certificate(self.src, id, |r| {
                if let Some(c) = &mut r.certificate
                    && c.csr.as_ref().is_some_and(|q| q.key == key)
                {
                    c.drop_all();
                    c.ended = Some(certificate::REVOKED.to_owned());
                }
            })
            .await;
            if let Err(p) = done {
                tracing::warn!(%id, "a revoked key's request stays: {}", p.detail);
            }
        }
        any
    }

    /// A trial value or a proof that stayed at the DNS provider when its order was given up for good.
    async fn leftovers(&self, rows: &[(String, Row)], now: i64) {
        for name in issued::noted(self.auth.state()) {
            let mut n = self.note(&name);
            let wanted = (rows.iter()).any(|(_, r)| {
                (r.certificate.as_ref())
                    .is_some_and(|c| c.allowed && c.name == name && c.csr.is_some())
            });
            if !n.left || wanted || now < n.left_next {
                continue;
            }
            n.left_next = now + HOUR;
            self.keep(&name, &n);
            let who = Self::who(format!("the certificate of a companion for {name}"));
            match self.place(&name) {
                Some(place) => self.take_away(&name, &place, &who).await,
                // Nothing here can reach the record any more.
                None => self.may_be_left(&name, false),
            }
        }
    }

    fn forget_sent(&self, name: &str, order: &str, now: i64) {
        let done = issued::edit(self.auth.state(), name, now, |k| {
            k.give_up(now, |s| s.order == order);
        });
        if let Err(e) = done {
            tracing::warn!("{e}");
        }
    }

    /// REQ: API-918 (section 6) - revokes what is marked: at once, and then every hour until the authority has
    /// accepted it. `true` when the name had to be proved in an order for it.
    async fn revoke_due(&self, kept: &Kept, now: i64) -> bool {
        for (name, k) in kept {
            let due: Vec<Issued> = (k.valid(now).filter(|c| c.pending())).cloned().collect();
            let mut note = self.note(name);
            if due.is_empty() || now < note.revoke_next {
                continue;
            }
            let mut proved = false;
            let mut ordered = false;
            let mut wait = HOUR;
            let mut failed = None;
            match super::account(self.src, self.ca).await {
                Err(why) => failed = Some(why),
                Ok(account) => {
                    for c in &due {
                        let r = match self.revoke(&account, name, c, proved).await {
                            Err(Unrevoked::NotAllowed(_)) if !proved && !ordered => {
                                ordered = true;
                                match self.prove(&account, name).await {
                                    Ok(()) => {
                                        proved = true;
                                        self.revoke(&account, name, c, true).await
                                    }
                                    Err(why) => {
                                        // An order for the proof is counted: not every hour.
                                        wait = DAY;
                                        Err(Unrevoked::Failed(why))
                                    }
                                }
                            }
                            r => r,
                        };
                        if let Err(Unrevoked::NotAllowed(why) | Unrevoked::Failed(why)) = r {
                            failed.get_or_insert(why);
                        }
                    }
                }
            }
            if super::issuer(self.src).is_err() {
                // No failure: the primary asks, this node or another one.
                return ordered;
            }
            note = self.note(name);
            note.revoke_next = if failed.is_some() { now + wait } else { 0 };
            note.revoke_error = failed;
            self.keep(name, &note);
            if ordered {
                return true;
            }
        }
        false
    }

    async fn revoke(
        &self,
        account: &instant_acme::Account,
        name: &str,
        c: &Issued,
        proved: bool,
    ) -> Result<(), Unrevoked> {
        let cause = (c.revoke.as_ref()).map_or(issued::CESSATION, |m| m.why.as_str());
        let der = c
            .der()
            .ok_or_else(|| Unrevoked::Failed("the certificate isn't kept any more".to_owned()))?;
        let why = match cause {
            // An account that only proved the name can't say more of another one's certificate.
            _ if proved && c.account != account.id() => Why::Cessation,
            issued::COMPROMISED => Why::KeyCompromise,
            issued::SUPERSEDED => Why::Superseded,
            _ => Why::Cessation,
        };
        order::revoke(self.src, account, &der, why).await?;
        let now = self.clock.now();
        let done = issued::edit(self.auth.state(), name, now, |k| {
            for i in k.issued.iter_mut().filter(|i| i.leaf == c.leaf) {
                i.der.clear();
                if let Some(m) = &mut i.revoke {
                    m.done = Some(now);
                }
            }
        });
        if let Err(e) = done {
            tracing::warn!("{e}");
        }
        let grant = if c.grant.is_empty() { name } else { &c.grant };
        audit(
            self.auth,
            "name_grant.certificate_revoked",
            grant,
            &json!({ "name": name, "cause": cause, "leaf": c.leaf, "state": "done" }),
        );
        Ok(())
    }

    /// Proves `name` to the authority for the present account, in an order that is counted and never
    /// finished: a node that was rebuilt has another account than the one that ordered.
    async fn prove(&self, account: &instant_acme::Account, name: &str) -> Result<(), String> {
        const HOLDER: &str = "only the holder of the certificate's key can revoke it now";
        let place = (self.place(name))
            .ok_or_else(|| format!("no DNS provider can prove {name} any more: {HOLDER}"))?;
        issued::may(self.auth.state(), name, self.clock.now(), For::Proof)?;
        let who = Self::who(format!("the revocation of a certificate for {name}"));
        let _running = self.src.name_grants.certificates.run(name);
        self.trial(name, &place, &who, 0)
            .await
            .map_err(|t| format!("{}; {HOLDER}", t.text.trim_end_matches('.')))?;
        let r = self
            .run(
                account,
                name,
                Finish::ProofOnly,
                None,
                &Proof(self.src),
                who.clone(),
            )
            .await;
        self.take_away(name, &place, &who).await;
        r.map(|_| ()).map_err(|e| format!("{e}; {HOLDER}"))
    }

    /// Asks the authority when each certificate is to be renewed, every 6 hours.
    async fn windows(&self, rows: &[(String, Row)], now: i64) {
        for (_, r) in rows.iter().filter(|(_, r)| !r.on_hold) {
            let Some(c) = r.certificate.as_ref().filter(|c| c.allowed) else {
                continue;
            };
            let Some(chain) = c.ready(now).filter(|_| r.answered().is_some()) else {
                continue;
            };
            let Some(f) = facts_of(&c.name, chain) else {
                continue;
            };
            let mut n = self.note(&c.name);
            if n.of != f.not_after {
                (n.of, n.renew_at, n.asked) = (f.not_after, super::two_thirds(&f), 0);
                self.keep(&c.name, &n);
            }
            if now < n.renew_at && now - n.asked >= ASK_WINDOW {
                n.asked = now;
                if let Some(w) = super::window(self.src, self.ca, &f).await {
                    n.renew_at = super::moment(&f, w);
                }
                self.keep(&c.name, &n);
            }
        }
    }

    /// The companions whose certificate can be ordered now, in their order.
    fn queue(&self, rows: &[(String, Row)], kept: Kept, now: i64) -> Vec<Due> {
        let memory = &self.src.name_grants.certificates;
        let settings = serde_json::to_string(self.e).unwrap_or_default();
        let kept: HashMap<String, ByName> = kept.into_iter().collect();
        let view = certificate::View::with(self.src, Some(self.auth.state()), kept);
        let mut out = Vec::new();
        for (id, r) in rows.iter().filter(|(_, r)| !r.on_hold) {
            let Some(c) = r.certificate.as_ref().filter(|c| c.allowed) else {
                continue;
            };
            let Some(request) = &c.csr else { continue };
            let mut n = self.note(&c.name);
            if n.settings != settings {
                // As for the cluster's entries: another DNS provider is a reason to try at once.
                n = Note {
                    settings: settings.clone(),
                    failures: 0,
                    next_try: 0,
                    error: None,
                    dns: None,
                    unanswered: 0,
                    ..n
                };
                self.keep(&c.name, &n);
            }
            let asked = memory.is_asked(&c.name);
            let (rank, why) = match c.ready(now) {
                Some(k) if asked => ((false, k.not_after), "an admin asked"),
                Some(k) if n.of == k.not_after && now >= n.renew_at => {
                    ((false, k.not_after), "it is time to renew it")
                }
                Some(_) => continue,
                None if asked => ((true, request.at), "an admin asked"),
                None => ((true, request.at), "there is none for this request yet"),
            };
            if view.halted(id, r, c).is_some() || (!asked && now < n.next_try) {
                continue;
            }
            if view.may_order(&c.name, now).is_err() {
                // The word of an administrator doesn't outlive a limit.
                memory.take_asked(&c.name);
                continue;
            }
            out.push(Due {
                id: id.clone(),
                row: r.clone(),
                name: c.name.clone(),
                rank,
                why,
            });
        }
        out.sort_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// One order, and what comes of it.
    async fn order(&self, d: Due) {
        let _ = self.src.name_grants.certificates.take_asked(&d.name);
        let r = match self.obtain(&d).await {
            // This node may not order any more, or lost touch for a moment: that is no failure either.
            Err(Fail::Failed(_) | Fail::NotYet(_)) if super::issuer(self.src).is_err() => {
                Err(Fail::stop("this node doesn't order any more"))
            }
            r => r,
        };
        let now = self.clock.now();
        let mut n = self.note(&d.name);
        match r {
            Ok(()) => {
                (n.failures, n.next_try, n.unanswered) = (0, 0, 0);
                (n.error, n.dns) = (None, None);
            }
            Err(Fail::Halted(Halt::Ask(why))) => {
                self.demote(&d, why).await;
                return;
            }
            // Something changed, which is no failure: the next look decides anew.
            Err(Fail::Halted(Halt::Stop(why))) => {
                tracing::info!(name = %d.name, "a companion's certificate is not ordered: {why}");
                n.next_try = now + MOMENT;
                self.keep(&d.name, &n);
                return;
            }
            Err(Fail::NotYet(t)) => {
                n.next_try = now + t.wait;
                if t.dns.is_none() {
                    self.keep(&d.name, &n);
                    return;
                }
                n.unanswered = if t.unanswered { n.unanswered + 1 } else { 0 };
                n.dns = t.dns.map(str::to_owned);
                n.error = Some(t.text);
            }
            Err(Fail::Failed(why)) => {
                let wait = DAY.saturating_mul(1 << n.failures.min(8)).min(7 * DAY);
                n.failures = n.failures.saturating_add(1);
                n.next_try = now + wait;
                (n.error, n.dns, n.unanswered) = (Some(why), None, 0);
            }
        }
        if let Some(why) = &n.error {
            tracing::warn!(name = %d.name, "no certificate for a companion: {why}");
            audit(
                self.auth,
                "name_grant.certificate_failed",
                &d.id,
                &json!({ "name": d.name, "why": d.why, "error": why, "ordered": n.dns.is_none() }),
            );
        }
        self.keep(&d.name, &n);
    }

    /// The request waits for an administrator from here.
    async fn demote(&self, d: &Due, why: &str) {
        let key = |r: &Row| {
            let c = r.certificate.as_ref()?;
            Some(c.csr.as_ref()?.key.clone())
        };
        let key_then = key(&d.row);
        let done = crate::name_grants::change_certificate(self.src, &d.id, |r| {
            let same = r.key == d.row.key && key(r) == key_then;
            if let Some(c) = r.certificate.as_mut().filter(|_| same) {
                c.demote();
            }
        })
        .await;
        if let Err(p) = done {
            tracing::warn!(id = %d.id, "a new key can't be put aside: {}", p.detail);
            let mut n = self.note(&d.name);
            n.next_try = self.clock.now() + HOUR;
            self.keep(&d.name, &n);
            return;
        }
        audit(
            self.auth,
            "name_grant.certificate_request",
            &d.id,
            &json!({ "key": key_then, "waits": why }),
        );
    }

    /// Steps 1 to 7 of the design's section 3.
    async fn obtain(&self, d: &Due) -> Result<(), Fail> {
        let state = self.auth.state();
        let c = d.row.certificate.clone().unwrap_or_default();
        let request = c.csr.clone().ok_or_else(|| Fail::stop("no request"))?;
        let kept = issued::of(state, &d.name).map_err(Fail::Failed)?;
        let start = Start {
            id: d.id.clone(),
            by: d.row.key.clone(),
            name: d.name.clone(),
            key: request.key.clone(),
            fresh: !kept.has_for(&d.id, &request.key)
                && c.chain.as_ref().is_none_or(|k| k.key != request.key),
        };
        certificate::check(self.src, &start).map_err(Fail::Halted)?;
        let csr = (request.csr(&d.name)).ok_or_else(|| Fail::stop("the request doesn't read"))?;
        let place = (self.place(&d.name))
            .ok_or_else(|| Fail::stop("no DNS provider covers the name any more"))?;
        let _running = self.src.name_grants.certificates.run(&d.name);
        let who = Self::who(format!("the certificate of the companion `{}`", d.id));
        let unanswered = self.note(&d.name).unanswered;
        self.trial(&d.name, &place, &who, unanswered)
            .await
            .map_err(Fail::NotYet)?;

        let guard = Watch {
            src: self.src,
            auth: self.auth,
            start: &start,
            account: Mutex::default(),
            clock: self.clock,
            halt: Mutex::default(),
            sent: Mutex::default(),
            signed: AtomicBool::new(false),
        };
        let r = self.ordered(d, &c, &start, &csr, &guard, &who).await;
        self.take_away(&d.name, &place, &who).await;
        if let Some(h) = lock(&guard.halt).take() {
            return Err(Fail::Halted(h));
        }
        let sent = lock(&guard.sent).clone();
        match (r, sent) {
            (Ok(chain), Some(s)) => self.settle(&d.name, &s, &chain, d.why).await,
            // The request went out: it may have been signed all the same.
            (Err(why), Some(s)) if !guard.signed.load(Ordering::SeqCst) => {
                match self.read_late(&d.name, &s).await {
                    Some(chain) => self.settle(&d.name, &s, &chain, d.why).await,
                    None => Err(Fail::Failed(why)),
                }
            }
            (Err(why), _) => Err(Fail::Failed(why)),
            (Ok(_), None) => Err(Fail::Failed("the order can't be told apart".to_owned())),
        }
    }

    /// The order itself, with the companion's request.
    async fn ordered(
        &self,
        d: &Due,
        c: &certificate::Certificate,
        start: &Start,
        csr: &super::csr::Csr,
        guard: &Watch<'_>,
        who: &Who,
    ) -> Result<String, String> {
        let state = self.auth.state();
        let account = super::account(self.src, self.ca).await?;
        account.id().clone_into(&mut lock(&guard.account));
        // The authority doesn't count an order that names the certificate it replaces, and refuses it from
        // another account than the one that ordered that. Not after a failure, as for the cluster's own.
        let old = (c.chain.as_ref())
            .filter(|k| k.key == start.key && self.note(&d.name).failures == 0)
            .and_then(|k| {
                let kept = issued::of(state, &d.name).ok()?;
                let i = kept.issued.into_iter().find(|i| i.leaf == k.leaf)?;
                Some((i.der()?, i.account))
            });
        let old = old.as_ref().map(|(leaf, by)| Old { leaf, by: Some(by) });
        let got = self
            .run(
                &account,
                &d.name,
                Finish::Theirs(csr),
                old,
                guard,
                who.clone(),
            )
            .await?;
        match got {
            Got::Theirs { chain } => Ok(chain),
            _ => Err("the order gave no certificate".to_owned()),
        }
    }

    /// Counts an order for `name` and makes it.
    async fn run(
        &self,
        account: &instant_acme::Account,
        name: &str,
        finish: Finish<'_>,
        replaces: Option<Old<'_>>,
        guard: &dyn Guard,
        who: Who,
    ) -> Result<Got, String> {
        let what = match finish {
            Finish::ProofOnly => For::Proof,
            _ => For::Certificate,
        };
        let count = || issued::count(self.auth.state(), name, self.clock.now(), what);
        count()?;
        let names = [name.to_owned()];
        let place = |d: &str| self.e.challenge(self.cfg, d);
        let mut again = count;
        Order {
            src: self.src,
            account,
            names: &names,
            replaces,
            finish,
            guard,
            who,
            place: &place,
        }
        .run(&mut again)
        .await
    }

    /// REQ: API-918 (section 4) - the trial write: with a refusal nothing reaches the authority, and nothing is
    /// counted.
    async fn trial(
        &self,
        name: &str,
        place: &Challenge,
        who: &Who,
        unanswered: u32,
    ) -> Result<(), NotYet> {
        let given = (crate::dns_provider_ops::find(self.src, &place.provider))
            .and_then(|cfg| Ok((crate::dns_provider_ops::handle(self.src, &cfg)?, cfg)));
        let (h, cfg) = given.map_err(|p| NotYet {
            wait: HOUR,
            text: p.detail,
            dns: Some("companion"),
            unanswered: false,
        })?;
        // Before the write: also when this node stops in the middle, the value is taken away later.
        let was_left = self.note(name).left;
        self.may_be_left(name, true);
        let t: Trial = engine()
            .probe(self.auth, &cfg, &h, who, &place.record)
            .await;
        let Some(wait) = t.next_try(unanswered) else {
            return Ok(());
        };
        match t.kind {
            TrialKind::Unanswered | TrialKind::Other => {}
            // Somebody else's values are there, and none of ours.
            TrialKind::NotOwned => self.may_be_left(name, false),
            // This trial wrote nothing: what an earlier one left is there as before.
            _ => self.may_be_left(name, was_left),
        }
        Err(NotYet {
            wait: i64::try_from(wait.as_secs()).unwrap_or(DAY).max(1),
            dns: t.health().map(|h| match h {
                TrialHealth::Companion => "companion",
                TrialHealth::Provider => "provider",
            }),
            unanswered: t.kind == TrialKind::Unanswered,
            text: t.text,
        })
    }

    fn may_be_left(&self, name: &str, left: bool) {
        let mut n = self.note(name);
        if n.left != left {
            n.left = left;
            self.keep(name, &n);
        }
    }

    /// Takes away the trial's value when no proof took its place. A record that is gone costs no write.
    async fn take_away(&self, name: &str, place: &Challenge, who: &Who) {
        if order::take_away(self.src, who, place).await {
            self.may_be_left(name, false);
        }
    }

    /// The chain of an order whose request went out and whose answer didn't come.
    async fn read_late(&self, name: &str, s: &Sent) -> Option<String> {
        let account = super::account(self.src, self.ca).await.ok()?;
        match order::late_chain(&account, &s.order).await {
            Ok(Late::Signed(chain)) => Some(chain),
            Ok(Late::Nothing) => {
                self.forget_sent(name, &s.order, self.clock.now());
                None
            }
            Ok(Late::Pending) | Err(_) => None,
        }
    }

    /// Steps 5 to 7: the certificate is noted, the chain is judged, and under the grants' lock the check is
    /// made once more. Then the chain is stored, or the certificate is marked to be revoked.
    async fn settle(&self, name: &str, s: &Sent, chain: &str, why: &str) -> Result<(), Fail> {
        let state = self.auth.state();
        let now = self.clock.now();
        // The order stays noted when its certificate can't be, so that it is read again.
        note_signed(state, name, s, chain, now).map_err(Fail::Failed)?;
        let leaf = store::leaf_of(chain).map(|l| issued::leaf_name(&l));
        let start = Start {
            id: s.grant.clone(),
            by: s.by.clone(),
            name: name.to_owned(),
            key: s.key.clone(),
            fresh: s.fresh,
        };
        let turn = self.src.name_grants.turn.lock().await;
        if super::issuer(self.src).is_err() {
            // The next primary reads the order: it has its address.
            return Err(Fail::stop("this node doesn't order any more"));
        }
        let r = match certificate::check(self.src, &start) {
            Err(h) => Err(Fail::Halted(h)),
            Ok(row) => match self.judged(name, &row, chain, now) {
                Err(why) => Err(Fail::Failed(why)),
                Ok(new) => {
                    let done = crate::name_grants::store_chain(self.src, &s.grant, row, new).await;
                    if let Err(p) = done {
                        // The order stays noted, so it is read again.
                        return Err(Fail::Failed(p.detail));
                    }
                    Ok(())
                }
            },
        };
        drop(turn);
        let kept = r.is_ok();
        let edited = issued::edit(state, name, now, |k| {
            k.sent.retain(|o| o.order != s.order);
            for i in (k.issued.iter_mut()).filter(|i| Some(&i.leaf) == leaf.as_ref()) {
                i.kept |= kept;
            }
            if !kept {
                // A key that *Revoke* named meanwhile is a stolen one.
                let cause = if k.revoked(&s.key) {
                    issued::COMPROMISED
                } else {
                    issued::CESSATION
                };
                k.mark(cause, now, |i| Some(&i.leaf) == leaf.as_ref() && !i.kept);
            }
        });
        if let Err(e) = edited {
            tracing::warn!("{e}");
        }
        if kept {
            tracing::info!(%name, "a companion's new certificate is stored");
            audit(
                self.auth,
                "name_grant.certificate_issued",
                &s.grant,
                &json!({ "name": name, "key": s.key, "leaf": leaf, "why": why }),
            );
        } else {
            // It is revoked at the next look, at once.
            let mut n = self.note(name);
            n.revoke_next = 0;
            self.keep(name, &n);
        }
        r
    }

    /// The chain as the row keeps it, when it is what the companion needs.
    fn judged(&self, name: &str, row: &Row, chain: &str, now: i64) -> Result<Chain, String> {
        let c = row.certificate.as_ref().ok_or("the right is gone")?;
        let request = c.csr.as_ref().ok_or("the request is gone")?;
        let csr = request.csr(name).ok_or("the request doesn't read")?;
        let names = [name.to_owned()];
        let f = store::judge(chain, csr.spki(), &names, now, false, &self.ca.roots)?;
        let leaf = issued::leaf_name(&f.leaf);
        if (c.chain.as_ref())
            .is_some_and(|k| k.key == request.key && k.leaf != leaf && k.not_after > f.not_after)
        {
            return Err("a newer certificate is there already".to_owned());
        }
        Ok(Chain {
            pem: format!("{}\n", chain.trim()),
            key: request.key.clone(),
            leaf,
            at: now,
            not_before: f.not_before,
            not_after: f.not_after,
        })
    }
}

/// Why no certificate came of a turn.
enum Fail {
    Halted(Halt),
    NotYet(NotYet),
    Failed(String),
}

impl Fail {
    fn stop(why: &str) -> Self {
        Self::Halted(Halt::Stop(why.to_owned()))
    }
}

/// Notes a signed certificate, once.
fn note_signed(
    state: &wrendns_store::state::State,
    name: &str,
    s: &Sent,
    chain: &str,
    now: i64,
) -> Result<(), String> {
    let Some(der) = store::leaf_of(chain) else {
        tracing::warn!("the authority signed something for {name} that is no certificate");
        return Ok(());
    };
    let leaf = issued::leaf_name(&der);
    // One whose dates don't read is kept for as long as any lives.
    let (not_before, not_after) = store::dates_of(&der).unwrap_or((now, now + 100 * DAY));
    issued::edit(state, name, now, |k| {
        if !k.issued.iter().any(|i| i.leaf == leaf) {
            k.issued.push(Issued {
                leaf,
                der: issued::text_of(&der),
                key: s.key.clone(),
                account: s.account.clone(),
                grant: s.grant.clone(),
                not_before,
                not_after,
                kept: false,
                order: s.order.clone(),
                unsure: false,
                revoke: None,
            });
        }
    })
    .map_err(|e| format!("a signed certificate can't be noted: {e}"))
}

/// The caller's say in a companion's order: the check of the grant at each step, and the notes.
struct Watch<'a> {
    src: &'a Arc<Sources>,
    auth: &'a Arc<Auth>,
    start: &'a Start,
    account: Mutex<String>,
    clock: Clock,
    halt: Mutex<Option<Halt>>,
    sent: Mutex<Option<Sent>>,
    signed: AtomicBool,
}

impl Guard for Watch<'_> {
    fn check(&self, _: Step) -> Result<(), String> {
        certificate::check(self.src, self.start)
            .map(|_| ())
            .map_err(|h| {
                let why = h.text();
                *lock(&self.halt) = Some(h);
                why
            })
    }

    fn sent(&self, order: &str) -> Result<(), String> {
        let s = Sent {
            order: order.to_owned(),
            account: lock(&self.account).clone(),
            grant: self.start.id.clone(),
            by: self.start.by.clone(),
            key: self.start.key.clone(),
            fresh: self.start.fresh,
            at: self.clock.now(),
        };
        issued::edit(self.auth.state(), &self.start.name, s.at, |k| {
            k.sent.push(s.clone());
        })
        .map_err(|e| format!("the order can't be noted, so its request is not sent: {e}"))?;
        *lock(&self.sent) = Some(s);
        Ok(())
    }

    fn signed(&self, chain: &str) {
        self.signed.store(true, Ordering::SeqCst);
        if let Some(s) = lock(&self.sent).as_ref() {
            let (state, name) = (self.auth.state(), &self.start.name);
            // `Turn::settle` does it again, and keeps the order when it fails there too.
            if let Err(e) = note_signed(state, name, s, chain, self.clock.now()) {
                tracing::error!(%name, "{e}");
            }
        }
    }
}

/// An order that only proves the name: nothing is signed in it.
struct Proof<'a>(&'a Arc<Sources>);

impl Guard for Proof<'_> {
    fn check(&self, _: Step) -> Result<(), String> {
        super::issuer(self.0)
    }

    fn sent(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn signed(&self, _: &str) {}
}
