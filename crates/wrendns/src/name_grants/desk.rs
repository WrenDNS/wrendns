// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237 points 2, 3 and 8) - what the primary holds in memory only: the time in which
//! companions may ask, the open requests, the limits, and what it heard of each companion.
//!
//! Everything here takes the time as an argument and touches nothing else, so the rules are tested without
//! a clock. A primary that restarts, or a new one, starts with a closed window and no requests.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ring::rand::{SecureRandom as _, SystemRandom};
use wrendns_api::name_grants::model::{NameGrantAsk, NameGrantMember, NameGrantWindow};
use wrendns_api::name_grants::proof;
use wrendns_api::problem::{Code, Problem};
use wrendns_api::time::format_us;

use super::store::Heard;

/// How long the window is open, a request lives, an administrator is locked, and wrong codes count.
pub(crate) const WINDOW: u64 = 600;
/// Requests of one address in [`WINDOW`].
const ASKS: usize = 5;
/// Requests open in the cluster.
pub(crate) const MAX_OPEN: usize = 8;
/// Wrong codes that lock an administrator, and those that close the window.
const WRONG_ONE: usize = 5;
const WRONG_ALL: u32 = 20;
/// Addresses whose requests are counted.
const MAX_COUNTED: usize = 4096;
/// A copy that is silent for longer than two rounds of 10 minutes is gone.
pub(crate) const GONE: u64 = 20 * 60;
/// Two copies that take turns within this time run at the same time.
const TURNS: u64 = 30 * 60;
const MAX_COPIES: usize = 4;
/// Changes of a grant in a minute and in an hour.
const PER_MINUTE: usize = 6;
const PER_HOUR: usize = 60;
/// REQ: API-917 (ADR-1237 point 17) - the different addresses that a companion may ask about in an hour. Enough
/// for 32 clients with an IPv4 and an IPv6 address each, asked as often as it likes. A copy of the list
/// of a /24 takes 4 hours, and that of a /16 more than a month.
pub(crate) const LOOKS_PER_HOUR: usize = 64;

pub(crate) fn rfc3339(unix: u64) -> String {
    format_us(unix.saturating_mul(1_000_000))
}

/// What a request is counted by: an IPv4 address or an IPv6 /64.
pub(crate) fn counted_by(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let [a, b, c, d, ..] = a.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn random<const N: usize>() -> Result<[u8; N], Problem> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Problem::internal("the system gave no random bytes"))?;
    Ok(b)
}

fn too_many(detail: &str, wait: u64) -> Problem {
    Problem::new(Code::RateLimited, detail).retry_after(wait.max(1))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Waiting,
    Approved,
    Refused,
}

/// One open request.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    pub(crate) id: String,
    pub(crate) ask: NameGrantAsk,
    pub(crate) source: IpAddr,
    /// The node that took it, by name.
    pub(crate) node: String,
    pub(crate) issuer: String,
    spki: [u8; 32],
    commit: [u8; 32],
    nonce_n: [u8; 32],
    /// Once the companion's nonce is known. Never shown, in no log.
    code: Option<String>,
    pub(crate) expires: u64,
    pub(crate) counter: u64,
    pub(crate) outcome: Outcome,
}

#[derive(Debug, Clone)]
struct Open {
    until: u64,
    only: Option<IpAddr>,
    by: String,
    wrong: u32,
}

/// Two running copies with one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conflict {
    pub(crate) first: IpAddr,
    pub(crate) other: IpAddr,
    pub(crate) since: u64,
}

/// A start of the companion, as seen in its calls.
#[derive(Debug, Clone)]
struct Copy {
    instance: String,
    address: IpAddr,
    first: u64,
    last: u64,
}

/// REQ: API-917 (section 5) - the starts of one companion. A new one while the old one is silent is a
/// restart. When a start that was replaced comes back within 30 minutes, both run.
#[derive(Debug, Clone, Default)]
pub(crate) struct Copies {
    /// The last one is the current one.
    seen: Vec<Copy>,
    /// Since when, and the start that was there first.
    conflict: Option<(u64, String)>,
}

impl Copies {
    fn at(&mut self, instance: &str) -> Option<&mut Copy> {
        self.seen.iter_mut().find(|c| c.instance == instance)
    }

    pub(crate) fn current(&self) -> Option<&str> {
        self.seen.last().map(|c| c.instance.as_str())
    }

    /// The other of a conflict: the last heard that isn't the first.
    fn other(&self, first: &str) -> Option<&Copy> {
        self.seen
            .iter()
            .filter(|c| c.instance != first)
            .max_by_key(|c| c.last)
    }

    pub(crate) fn conflict(&self) -> Option<Conflict> {
        let (since, first) = self.conflict.as_ref()?;
        Some(Conflict {
            first: self
                .seen
                .iter()
                .find(|c| c.instance == *first)
                .map(|c| c.address)?,
            other: self.other(first).map(|c| c.address)?,
            since: *since,
        })
    }

    /// Ends a conflict when one of the two is gone.
    fn settle(&mut self, now: u64) {
        let Some((_, first)) = self.conflict.clone() else {
            return;
        };
        let quiet =
            |c: Option<&Copy>, for_: u64| c.is_none_or(|c| now.saturating_sub(c.last) > for_);
        let first_gone = quiet(self.seen.iter().find(|c| c.instance == first), GONE);
        let other_gone = quiet(self.other(&first), TURNS);
        if first_gone || other_gone {
            self.conflict = None;
            // Only the one that stayed counts from here.
            self.seen.retain(|c| (c.instance == first) != first_gone);
        }
    }

    /// Whether the start `instance`, calling from `address`, may set the names. `true` with `Err`: the
    /// conflict is a new one.
    pub(crate) fn hear(
        &mut self,
        instance: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<bool, (Conflict, bool)> {
        self.settle(now);
        let known = self.at(instance).map(|c| {
            let before = c.last;
            (c.address, c.last) = (address, now);
            before
        });
        if let Some((since, first)) = self.conflict.clone() {
            if known.is_none() {
                self.push(instance, address, now);
            }
            if first == instance {
                return Ok(false);
            }
            let first_address = self.at(&first).map_or(address, |c| c.address);
            return Err((
                Conflict {
                    first: first_address,
                    other: address,
                    since,
                },
                false,
            ));
        }
        match known {
            Some(_) if self.current() == Some(instance) => Ok(false),
            Some(before) => {
                // An earlier start is back: it never went away.
                let both = now.saturating_sub(before) <= TURNS;
                let i = self.seen.iter().position(|c| c.instance == instance);
                if both {
                    let first = self
                        .seen
                        .iter()
                        .min_by_key(|c| c.first)
                        .map_or_else(|| instance.to_owned(), |c| c.instance.clone());
                    self.conflict = Some((now, first.clone()));
                    if first != instance {
                        let first_address = self.at(&first).map_or(address, |c| c.address);
                        return Err((
                            Conflict {
                                first: first_address,
                                other: address,
                                since: now,
                            },
                            true,
                        ));
                    }
                }
                if let Some(i) = i {
                    let c = self.seen.remove(i);
                    self.seen.push(c);
                }
                Ok(both)
            }
            None => {
                self.push(instance, address, now);
                Ok(false)
            }
        }
    }

    fn push(&mut self, instance: &str, address: IpAddr, now: u64) {
        self.seen
            .retain(|c| now.saturating_sub(c.last) <= TURNS.max(GONE));
        self.seen.push(Copy {
            instance: instance.to_owned(),
            address,
            first: now,
            last: now,
        });
        if self.seen.len() > MAX_COPIES {
            let first = self.conflict.as_ref().map(|c| c.1.clone());
            // The oldest that isn't the one whose records are kept.
            if let Some(i) = self
                .seen
                .iter()
                .position(|c| first.as_ref() != Some(&c.instance))
            {
                self.seen.remove(i);
            }
        }
    }
}

/// What the primary knows of a companion between its calls.
#[derive(Debug, Clone, Default)]
pub(crate) struct Live {
    pub(crate) heard: Heard,
    pub(crate) copies: Copies,
    changes: Vec<u64>,
    /// The last call that changed nothing, over IPv4 and over IPv6.
    same: [Option<u64>; 2],
    /// The MAC that the router or the DHCP server gave for the address when the companion called last.
    pub(crate) lease_mac: Option<String>,
    /// The addresses that it asked about in the last hour, known or not, and when last.
    looks: HashMap<IpAddr, u64>,
}

impl Live {
    /// Takes the place of one change.
    pub(crate) fn may_change(&mut self, now: u64) -> Result<(), Problem> {
        self.changes.retain(|t| now.saturating_sub(*t) < 3600);
        let minute = self
            .changes
            .iter()
            .filter(|t| now.saturating_sub(**t) < 60)
            .count();
        let wait = |n: usize, span: u64| {
            let i = self.changes.len().saturating_sub(n);
            let first = self.changes.get(i).copied().unwrap_or(now);
            (first + span).saturating_sub(now)
        };
        if minute >= PER_MINUTE {
            return Err(too_many("at most 6 changes a minute", wait(PER_MINUTE, 60)));
        }
        if self.changes.len() >= PER_HOUR {
            return Err(too_many("at most 60 changes an hour", wait(PER_HOUR, 3600)));
        }
        self.changes.push(now);
        Ok(())
    }

    /// REQ: API-917 (ADR-1237 point 17) - takes the places of the addresses that weren't asked about in the last
    /// hour. When there are too few, none is taken and nothing may be told.
    pub(crate) fn may_look(&mut self, at: &[IpAddr], now: u64) -> Result<(), Problem> {
        self.looks.retain(|_, t| now.saturating_sub(*t) < 3600);
        let new = at.iter().filter(|a| !self.looks.contains_key(a)).count();
        let over = (self.looks.len() + new).saturating_sub(LOOKS_PER_HOUR);
        if over > 0 {
            // Those that are asked about again now don't make room.
            let mut old: Vec<u64> = self
                .looks
                .iter()
                .filter(|(a, _)| !at.contains(a))
                .map(|(_, t)| *t)
                .collect();
            old.sort_unstable();
            let last = old.get(over - 1).copied().unwrap_or(now);
            return Err(too_many(
                "at most 64 different addresses an hour",
                (last + 3600).saturating_sub(now),
            ));
        }
        self.looks.extend(at.iter().map(|a| (*a, now)));
        Ok(())
    }

    /// REQ: API-917 (section 3) - the same set again: once a minute over each family.
    pub(crate) fn may_repeat(&mut self, v4: bool, now: u64) -> Result<(), Problem> {
        let last = &mut self.same[usize::from(v4)];
        if let Some(t) = *last
            && now.saturating_sub(t) < 60
        {
            return Err(too_many(
                "the same set is enough once a minute",
                60 - now.saturating_sub(t),
            ));
        }
        *last = Some(now);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct State {
    open: Option<Open>,
    requests: Vec<Request>,
    asked: HashMap<IpAddr, Vec<u64>>,
    /// Wrong codes by account.
    wrong: HashMap<String, Vec<u64>>,
    locked: HashMap<String, u64>,
    live: HashMap<String, Live>,
}

impl State {
    fn tidy(&mut self, now: u64) {
        self.requests.retain(|r| now < r.expires);
        if self.open.as_ref().is_some_and(|o| now >= o.until) {
            self.open = None;
        }
        self.locked.retain(|_, until| now < *until);
        self.wrong.retain(|_, at| {
            at.retain(|t| now.saturating_sub(*t) < WINDOW);
            !at.is_empty()
        });
        self.asked.retain(|_, at| {
            at.retain(|t| now.saturating_sub(*t) < WINDOW);
            !at.is_empty()
        });
    }

    fn waiting(&self) -> impl Iterator<Item = &Request> {
        self.requests
            .iter()
            .filter(|r| r.outcome == Outcome::Waiting)
    }

    fn window(&self, now: u64) -> NameGrantWindow {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let ready = self.waiting().filter(|r| r.code.is_some()).count();
        let o = self.open.as_ref();
        NameGrantWindow {
            open: o.is_some(),
            until: o.map(|o| rfc3339(o.until)),
            seconds_left: o.map_or(0, |o| {
                u32::try_from(o.until.saturating_sub(now)).unwrap_or(u32::MAX)
            }),
            only: o.and_then(|o| o.only).map(|a| a.to_string()),
            opened_by: o.map(|o| o.by.clone()),
            requests: count(self.waiting().count()),
            ready: count(ready),
            max_requests: count(MAX_OPEN),
            full: ready >= MAX_OPEN,
            wrong_codes: o.map_or(0, |o| o.wrong),
        }
    }
}

/// How the node that took a request is known.
#[derive(Debug, Clone)]
pub(crate) struct Taken {
    pub(crate) node: String,
    pub(crate) spki: [u8; 32],
    pub(crate) issuer: String,
}

/// What a typed code gave.
#[derive(Debug)]
pub(crate) struct Wrong {
    pub(crate) problem: Box<Problem>,
    /// The code was wrong (and not the account locked or the text no code).
    pub(crate) counted: bool,
    /// It closed the window.
    pub(crate) closed: bool,
}

pub(crate) type Members = Vec<(String, NameGrantMember)>;

/// The primary's memory of name grants.
#[derive(Debug, Default)]
pub(crate) struct Desk {
    state: Mutex<State>,
    /// The members by node ID, for the companions' lists, and when they were asked.
    members: Mutex<(u64, Members)>,
    /// One change of the grants at a time, from the check to the store.
    pub(crate) turn: tokio::sync::Mutex<()>,
    /// REQ: API-918 - the certificate order that runs, and those that an administrator asked for.
    pub(crate) certificates: super::certificate::Memory,
}

/// The answer outside the window. It is the same for a device that isn't the one the window is for.
pub(crate) fn closed() -> Problem {
    Problem::not_found("no companion is being approved now")
        .hint("Open *Approve a companion* in WrenDNS, under Settings, Companions.")
        .retry_after(5)
}

impl Desk {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn at(&self, now: u64) -> MutexGuard<'_, State> {
        let mut s = self.lock();
        s.tidy(now);
        s
    }

    pub(crate) fn window(&self, now: u64) -> NameGrantWindow {
        self.at(now).window(now)
    }

    /// Opens the window for 10 minutes from now; the requests of others than `only` end, and what others
    /// in its /64 used up of its tries counts no more: from here only it may ask.
    pub(crate) fn open(&self, only: Option<IpAddr>, by: &str, now: u64) -> NameGrantWindow {
        let mut s = self.at(now);
        let wrong = s.open.as_ref().map_or(0, |o| o.wrong);
        if let Some(ip) = only {
            s.requests
                .retain(|r| r.source == ip || r.outcome != Outcome::Waiting);
            s.asked.remove(&counted_by(ip));
        }
        s.open = Some(Open {
            until: now + WINDOW,
            only,
            by: by.to_owned(),
            wrong,
        });
        s.window(now)
    }

    pub(crate) fn close(&self, now: u64) -> NameGrantWindow {
        let mut s = self.at(now);
        s.open = None;
        s.requests.retain(|r| r.outcome != Outcome::Waiting);
        s.window(now)
    }

    pub(crate) fn clear(&self, now: u64) -> NameGrantWindow {
        let mut s = self.at(now);
        s.requests.retain(|r| r.outcome != Outcome::Waiting);
        s.window(now)
    }

    /// Whether `source` may ask now, before anything else of its request is looked at.
    pub(crate) fn takes(&self, source: IpAddr, now: u64) -> Result<(), Problem> {
        match &self.at(now).open {
            Some(o) if o.only.is_none_or(|a| a == source) => Ok(()),
            _ => Err(closed()),
        }
    }

    /// Takes a request that has passed the rules, and returns its ID, the node's nonce and its end.
    pub(crate) fn ask(
        &self,
        ask: NameGrantAsk,
        source: IpAddr,
        taken: Taken,
        now: u64,
    ) -> Result<(String, [u8; 32], u64), Problem> {
        let commit = proof::octets::<32>(&ask.commit)
            .ok_or_else(|| Problem::invalid("`commit` is 32 octets in base64url"))?;
        let nonce_n = random::<32>()?;
        let id = proof::text(&random::<16>()?);
        let mut s = self.at(now);
        if s.open
            .as_ref()
            .is_none_or(|o| o.only.is_some_and(|a| a != source))
        {
            return Err(closed());
        }
        let who = counted_by(source);
        let at = s.asked.get(&who).cloned().unwrap_or_default();
        if at.len() >= ASKS {
            let first = at.first().copied().unwrap_or(now);
            return Err(too_many(
                "5 requests in 10 minutes from this address are enough",
                (first + WINDOW).saturating_sub(now),
            ));
        }
        if at.is_empty() && s.asked.len() >= MAX_COUNTED {
            return Err(too_many("too many devices ask at once", 60));
        }
        // One open request for an address: a new one is the same companion, started again. Another address of
        // the /64 may be another device: it doesn't end a request whose code is shown already.
        if s.waiting()
            .any(|r| r.source != source && counted_by(r.source) == who && r.code.is_some())
        {
            return Err(
                too_many("another device of this network waits for its approval", 30)
                    .hint("An administrator can take only this device."),
            );
        }
        s.requests
            .retain(|r| counted_by(r.source) != who || r.outcome != Outcome::Waiting);
        if s.waiting().count() >= MAX_OPEN {
            // The oldest that has shown no nonce goes: nobody can type its code.
            let Some(old) = s
                .waiting()
                .filter(|r| r.code.is_none())
                .min_by_key(|r| r.expires)
                .map(|r| r.id.clone())
            else {
                return Err(too_many(
                    "too many companions wait for an approval; an administrator can clear them",
                    30,
                ));
            };
            s.requests.retain(|r| r.id != old);
        }
        s.asked.entry(who).or_default().push(now);
        let expires = now + WINDOW;
        s.requests.push(Request {
            id: id.clone(),
            ask,
            source,
            node: taken.node,
            issuer: taken.issuer,
            spki: taken.spki,
            commit,
            nonce_n,
            code: None,
            expires,
            counter: 0,
            outcome: Outcome::Waiting,
        });
        Ok((id, nonce_n, expires))
    }

    /// The companion's nonce. A wrong one ends the request: it had one try.
    pub(crate) fn reveal(
        &self,
        id: &str,
        nonce_c: &str,
        source: IpAddr,
        now: u64,
    ) -> Result<u64, Problem> {
        let mut s = self.at(now);
        if s.open.is_none() {
            return Err(closed());
        }
        let Some(i) = s
            .requests
            .iter()
            .position(|r| r.id == id && r.source == source && r.outcome == Outcome::Waiting)
        else {
            return Err(Problem::not_found("no such request of this address"));
        };
        let nonce = proof::octets::<32>(nonce_c);
        let r = &mut s.requests[i];
        let good = nonce.filter(|n| proof::commit(n) == r.commit);
        let key = proof::octets::<32>(&r.ask.public_key);
        let (Some(nonce_c), Some(public_key)) = (good, key) else {
            s.requests.remove(i);
            return Err(Problem::invalid(
                "the nonce isn't the one of `commit`; the request has ended",
            ));
        };
        r.code = Some(proof::code(&proof::CodeParts {
            issuer: &r.issuer,
            node_spki: &r.spki,
            public_key: &public_key,
            id: &r.ask.id,
            label: &r.ask.label,
            address: super::separate::reached(r),
            nonce_c: &nonce_c,
            nonce_n: &r.nonce_n,
        }));
        Ok(r.expires)
    }

    /// The request `id`, for the companion that asks for its result.
    pub(crate) fn request(&self, id: &str, now: u64) -> Option<Request> {
        self.at(now).requests.iter().find(|r| r.id == id).cloned()
    }

    /// Takes the counter of a verified call about the request `id`.
    pub(crate) fn request_counter(&self, id: &str, counter: u64, now: u64) {
        if let Some(r) = self.at(now).requests.iter_mut().find(|r| r.id == id) {
            r.counter = r.counter.max(counter);
        }
    }

    pub(crate) fn settle(&self, id: &str, outcome: Outcome, now: u64) -> bool {
        let mut s = self.at(now);
        let found = s
            .requests
            .iter_mut()
            .find(|r| r.id == id && r.outcome == Outcome::Waiting);
        let Some(r) = found else { return false };
        r.outcome = outcome;
        true
    }

    /// REQ: API-917 (section 2) - the open request whose code the administrator `who` typed. Five wrong codes
    /// lock the account's approvals for 10 minutes, and 20 close the window.
    pub(crate) fn by_code(&self, typed: &str, who: &str, now: u64) -> Result<Request, Wrong> {
        let mut s = self.at(now);
        let refuse = |problem| Wrong {
            problem: Box::new(problem),
            counted: false,
            closed: false,
        };
        if let Some(until) = s.locked.get(who) {
            return Err(refuse(too_many(
                "five wrong codes: wait before you try again",
                until.saturating_sub(now),
            )));
        }
        let Some(code) = proof::typed_code(typed) else {
            return Err(refuse(
                Problem::invalid("a code has 8 letters and digits, like K7QD-9MXA").field("code"),
            ));
        };
        // Every open code is compared whole, so the time says nothing about any.
        let mut found = None;
        for r in s.waiting() {
            let same = r
                .code
                .as_deref()
                .is_some_and(|c| c.bytes().zip(code.bytes()).fold(0, |d, (a, b)| d | (a ^ b)) == 0);
            if same {
                found = Some(r.clone());
            }
        }
        if let Some(r) = found {
            return Ok(r);
        }
        let wrong = s.wrong.entry(who.to_owned()).or_default();
        wrong.push(now);
        if wrong.len() >= WRONG_ONE {
            s.wrong.remove(who);
            s.locked.insert(who.to_owned(), now + WINDOW);
        }
        let mut closed = false;
        if let Some(o) = &mut s.open {
            o.wrong += 1;
            closed = o.wrong >= WRONG_ALL;
        }
        if closed {
            s.open = None;
            s.requests.retain(|r| r.outcome != Outcome::Waiting);
        }
        Err(Wrong {
            problem: Box::new(Problem::not_found("no companion that waits shows this code").hint(
                "Read the code again in the companion's own log. It ends after 10 minutes, and a restart of the companion makes a new one.",
            )),
            counted: true,
            closed,
        })
    }

    /// Reads or changes what is known of the companion `id`; `first` is used when nothing is.
    pub(crate) fn live<T>(
        &self,
        id: &str,
        first: impl FnOnce() -> Heard,
        f: impl FnOnce(&mut Live) -> T,
    ) -> T {
        let mut s = self.lock();
        let l = s.live.entry(id.to_owned()).or_insert_with(|| Live {
            heard: first(),
            ..Live::default()
        });
        f(l)
    }

    /// The start that set the names last, if this node has heard the companion.
    pub(crate) fn current_copy(&self, id: &str) -> Option<String> {
        let s = self.lock();
        s.live.get(id)?.copies.current().map(str::to_owned)
    }

    /// What is known of every companion now.
    pub(crate) fn all_live(&self) -> HashMap<String, Live> {
        self.lock().live.clone()
    }

    pub(crate) fn forget(&self, id: &str) {
        self.lock().live.remove(id);
    }

    /// Drops everything: this node doesn't take the writes (any more).
    pub(crate) fn reset(&self) -> bool {
        let mut s = self.lock();
        let any = s.open.is_some() || !s.requests.is_empty() || !s.live.is_empty();
        *s = State::default();
        self.certificates.forget_asked();
        any
    }

    /// The members as a companion is told of them.
    pub(crate) fn told_members(&self) -> Vec<NameGrantMember> {
        self.members().1.into_iter().map(|(_, m)| m).collect()
    }

    pub(crate) fn members(&self) -> (u64, Members) {
        self.members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_members(&self, now: u64, list: Members) {
        *self.members.lock().unwrap_or_else(PoisonError::into_inner) = (now, list);
    }
}

#[cfg(test)]
#[path = "desk_tests.rs"]
mod tests;
