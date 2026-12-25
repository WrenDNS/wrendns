// SPDX-License-Identifier: AGPL-3.0-or-later
//! The order of the verdict, and the check of an answer's CNAME targets and addresses.

use std::cell::RefCell;
use std::net::IpAddr;

use wrendns_filter::matcher::{Attribution, ClientCtx, Decision, Scratch};
use wrendns_filter::rewrite::ListRewrite;
use wrendns_policy::{
    ClientTable, Group, Identity, Neighbors, Pause, QuickMatch, QuickRules, RewriteTarget,
    Workloads,
};
use wrendns_proto::{NameBuf, Query, Section, read_name, records, rtype};

use crate::answer::answer_ip;
use crate::{FilterState, SafeSearch, ScheduleNow, Who, client_name, unix_now, workload_table};

thread_local! {
    /// Per-thread regex caches for the matcher (allocated on first use and after swaps).
    static FILTER_SCRATCH: RefCell<Scratch> = RefCell::new(Scratch::default());
}

/// The policy in force for one query: borrowed, so a caller holds its own snapshots.
#[derive(Debug, Clone, Copy)]
pub struct Rules<'a> {
    /// The table `ident` came from. The filter keeps the one its masks were built for.
    pub clients: &'a ClientTable,
    pub quick: &'a QuickRules,
    /// `None` until the first snapshot is compiled.
    pub filter: Option<&'a FilterState>,
    pub pause: &'a Pause,
    pub neighbors: &'a Neighbors,
    pub workloads: &'a Workloads,
    /// REQ: FLT-011 — the engines that safe search answers for: the node's own table, or a view's.
    pub safe_search: &'a SafeSearch,
}

/// What decided (REQ: FLT-013: every block or allow is attributed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// A quick rule (it says itself whether it allows).
    Quick(QuickMatch),
    /// A block-everything schedule, by its query-log reference.
    Schedule(u16),
    /// A list's `$dnsrewrite` or policy-zone answer, by list ID.
    ListRewrite(u16),
    Allowed(Attribution),
    Blocked(Attribution),
    /// A CNAME target that this list blocks.
    Cname(u16),
    /// An address in the answer that the group refuses.
    AnswerIp,
}

/// A block: whose block mode answers, and the text for the extended error.
#[derive(Debug, Clone, Copy)]
pub struct Block<'a> {
    pub group: &'a Group,
    pub reason: &'a str,
}

/// Which rewrites to an address a query may be answered with. A rewrite to a name is given in every
/// case: its target is resolved like any name. One that is not given is passed over, and the
/// name goes on to the next step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answers {
    /// Every one: a device at home, or one that proved itself with a key inside TLS.
    All,
    /// REQ: CLD-922 (spec/14 §6.4) — those to a public address, of a group and of a list: a resolver away
    /// from home, for a key inside TLS. A private address means nothing there.
    PublicOnly,
    /// REQ: DNS-901 (ADR-1090 point 3) — the query carries a key that was sent in clear, at home and
    /// away: no group's rewrite to any address, because it is an owner-set answer like a local
    /// record, and of the lists' only those to a public one.
    SentInClear,
}

impl Answers {
    /// Whether a group's rewrite to `ip` is given.
    fn gives(self, ip: IpAddr) -> bool {
        match self {
            Self::All => true,
            Self::PublicOnly => wrendns_config::is_public_address(ip),
            Self::SentInClear => false,
        }
    }
}

/// What to do with the query.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // the name stays on the stack: no allocation per query
pub enum Action<'a> {
    Block(Block<'a>),
    /// Answer as a list's rewrite says (a CNAME's target is resolved like any name).
    ListRewrite(ListRewrite),
    /// No data: the group gets no IPv6 addresses (FLT-016).
    NoData,
    /// The group's rewrite to an address.
    Address(IpAddr),
    /// Answer `CNAME target` and resolve the target instead: a group rewrite, safe search, or a
    /// reverse name inside the NAT64 prefix.
    Alias(NameBuf),
    /// Nothing decides: resolve the name.
    Resolve,
}

/// The verdict: what to do, and what decided it. An allow keeps its cause with
/// [`Action::Resolve`] or with a rewrite that follows it.
#[derive(Debug)]
pub struct Verdict<'a> {
    pub action: Action<'a>,
    pub cause: Option<Cause>,
}

/// REQ: FLT-006, CLD-901 — who sent a query (`spec/03` §3 step 2), in `clients`. A relayed stream is
/// identified by its client ID alone: never by its address, a MAC or a network.
#[inline]
pub fn identify(
    clients: &ClientTable,
    who: &Who,
    neighbors: &Neighbors,
    workloads: &Workloads,
) -> Identity {
    let client_id = who.client_id.as_ref().map(wrendns_net::ClientId::as_str);
    if who.relayed {
        return clients.identify_relayed(client_id);
    }
    clients.identify(who.peer, client_id, who.mac, neighbors, workloads)
}

impl<'a> Rules<'a> {
    #[inline]
    fn identify(&self, clients: &ClientTable, who: &Who) -> Identity {
        identify(clients, who, self.neighbors, self.workloads)
    }

    /// Runs the client's filter on `name` (wire format). `None` when blocking is paused for the
    /// client's group (FLT-009).
    fn lists(
        &self,
        f: &FilterState,
        who: &Who,
        name: &[u8],
        qtype: u16,
    ) -> Option<(Identity, Decision)> {
        let ident = self.identify(&f.clients, who);
        let group = f.clients.primary_group(ident);
        if self.pause.is_paused(&group.name, unix_now) {
            return None;
        }
        let wl = workload_table(ident, self.workloads);
        let client = ClientCtx {
            ip: who.peer,
            name: client_name(
                &f.clients,
                ident,
                wl.as_deref().map(std::sync::Arc::as_ref),
                who.peer,
            ),
            client_id: who.client_id.as_ref().map(wrendns_net::ClientId::as_str),
            relayed: who.relayed,
        };
        let decision = FILTER_SCRATCH.with(|s| {
            f.matcher
                .decide(name, qtype, &client, f.mask(ident), &mut s.borrow_mut())
        });
        Some((ident, decision))
    }

    /// REQ: FLT-005 (T6.12, ADR-067) — the quick rule deciding `name` (wire format) for this
    /// client, if any. A paused group (FLT-009) gets no blocks from quick rules either.
    fn quick(&self, name: &[u8], ident: Identity, who: &Who) -> Option<QuickMatch> {
        if self.quick.is_empty() {
            return None;
        }
        let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
        let m =
            self.quick
                .decide_at(name, ident, who.addr(), self.clients.group_ids(ident), now)?;
        if !m.allow
            && self
                .pause
                .is_paused(&self.clients.primary_group(ident).name, unix_now)
        {
            return None;
        }
        Some(m)
    }

    /// REQ: FLT-010 (T7.10) — the block-everything schedule that is on for the client's group
    /// (and blocking isn't paused). One index when nothing is on.
    #[inline]
    fn schedule(&self, now: &'a ScheduleNow, ident: Identity) -> Option<(Block<'a>, u16)> {
        if now.block_all.is_empty() {
            return None;
        }
        let g = *self.clients.group_ids(ident).first()?;
        let (reason, r) = now.block_all.get(usize::from(g))?.as_ref()?;
        let group = self.clients.primary_group(ident);
        if self.pause.is_paused(&group.name, unix_now) {
            return None;
        }
        Some((Block { group, reason }, *r))
    }
}

/// The verdict for `q` from the device `ident` (`who` identified in `rules.clients`), in order:
///
/// 1. a quick rule: a block ends here, an allow skips steps 2 to 4;
/// 2. a schedule that blocks everything for the group;
/// 3. a list's rewrite (before blocking);
/// 4. the lists: a block ends here;
/// 5. no IPv6 addresses for the group;
/// 6. a reverse name inside the group's NAT64 prefix;
/// 7. the group's rewrites;
/// 8. safe search.
///
/// `answers` says which rewrites to an address may be given ([`Answers`]).
///
/// Allocation-free unless a list rewrite answers or the name is a reverse name for a group with
/// DNS64.
// REQ: NFR-001 — forced into the caller: the node compiles its query stage twice (socket and
// relayed), and out of line the UDP path pays a call and copies of the question per query.
#[inline(always)]
#[allow(clippy::inline_always)]
pub fn decide<'a>(
    rules: &Rules<'a>,
    schedules: &'a ScheduleNow,
    q: &Query<'_>,
    ident: Identity,
    who: &Who,
    answers: Answers,
) -> Verdict<'a> {
    let mut cause = None;
    // REQ: FLT-005 (T6.12, ADR-067) — quick rules decide before any list.
    match rules.quick(q.qname.as_wire(), ident, who) {
        Some(m) if m.allow => cause = Some(Cause::Quick(m)),
        Some(m) => {
            return Verdict {
                action: Action::Block(Block {
                    group: rules.clients.primary_group(ident),
                    reason: "quick rule",
                }),
                cause: Some(Cause::Quick(m)),
            };
        }
        // REQ: FLT-003 — the filter decision (`spec/03` §3 step 6), before the cache.
        None => {
            // REQ: FLT-010 (T7.10) — a schedule blocking everything for the group (bedtime).
            if let Some((block, reference)) = rules.schedule(schedules, ident) {
                return Verdict {
                    action: Action::Block(block),
                    cause: Some(Cause::Schedule(reference)),
                };
            }
            if let Some(f) = rules.filter {
                // REQ: FLT-014 (T9.20) — list rewrites (`$dnsrewrite`) win over blocking.
                // REQ: DNS-901 (ADR-1090 point 3) — a key sent in clear does not get one that
                // points at a private address: that answer is an inside fact (the name goes on to
                // the filter and the upstream like any other).
                if let Some((rewrite, list)) = f
                    .list_rewrite(
                        q,
                        |clients| rules.identify(clients, who),
                        who.addr(),
                        who.client_id.as_ref().map(wrendns_net::ClientId::as_str),
                        rules.pause,
                        rules.workloads,
                    )
                    .filter(|(rw, _)| answers == Answers::All || !rewrite_is_private(rw))
                {
                    return Verdict {
                        action: Action::ListRewrite(rewrite),
                        cause: Some(Cause::ListRewrite(list)),
                    };
                }
                match rules.lists(f, who, q.qname.as_wire(), q.qtype) {
                    Some((by, Decision::Block(a))) => {
                        return Verdict {
                            action: Action::Block(Block {
                                group: f.clients.primary_group(by),
                                reason: f
                                    .reasons
                                    .get(usize::from(a.list))
                                    .map_or("blocked", String::as_str),
                            }),
                            cause: Some(Cause::Blocked(a)),
                        };
                    }
                    Some((_, Decision::Allow(a))) => cause = Some(Cause::Allowed(a)),
                    Some((_, Decision::None)) | None => {}
                }
            }
        }
    }
    let group = rules.clients.primary_group(ident);
    // REQ: FLT-016 (T12.5) — the group's devices get no IPv6 addresses (after local data
    // and blocking, before rewrites and upstreams).
    if q.qtype == rtype::AAAA && group.filter_aaaa {
        return Verdict {
            action: Action::NoData,
            cause,
        };
    }
    // REQ: DNS-016 (T9.10) — RFC 6147 §5.3.1: a reverse name inside the NAT64 prefix is
    // the IPv4 address's (a CNAME to its in-addr.arpa name, resolved like any other).
    if q.qtype == rtype::PTR
        && let Some(prefix) = group.dns64
        && let Some(target) = dns64_reverse_target(&q.qname, prefix)
    {
        return Verdict {
            action: Action::Alias(target),
            cause,
        };
    }
    // REQ: FLT-014 (T7.20) — the group's rewrites (blocks above still win).
    match group.rewrite_for(&q.qname) {
        Some(RewriteTarget::Addr(ip)) if !answers.gives(ip) => {}
        Some(RewriteTarget::Addr(ip)) => {
            return Verdict {
                action: Action::Address(ip),
                cause,
            };
        }
        Some(RewriteTarget::Name(target)) => {
            return Verdict {
                action: Action::Alias(target),
                cause,
            };
        }
        None => {}
    }
    // REQ: FLT-011 (T7.11) — safe search: the engine's safe name instead.
    if let Some(target) = safe_search_target(q, group, rules.safe_search) {
        return Verdict {
            action: Action::Alias(target),
            cause,
        };
    }
    Verdict {
        action: Action::Resolve,
        cause,
    }
}

/// REQ: FLT-007 — CNAME deep inspection of the answer `msg` to `q`: the block, if any CNAME target
/// in it is blocked for this client, or (FLT-015) any address in it is one the group refuses.
/// Runs on cache hits too, since cached answers are policy-neutral. Allocation-free.
pub fn inspect<'a>(
    rules: &Rules<'a>,
    q: &Query<'_>,
    who: &Who,
    msg: &[u8],
) -> Option<(Block<'a>, Cause)> {
    let answers_on = rules.clients.any_answers();
    if rules.filter.is_none() && rules.quick.is_empty() && !answers_on {
        return None;
    }
    // REQ: FLT-015 (T7.20) — the client's answer filter, if its group has one.
    let answer_filter = answers_on
        .then(|| {
            rules
                .clients
                .primary_group(rules.identify(rules.clients, who))
        })
        .filter(|g| g.answers.is_some());
    let mut target = NameBuf::default();
    for r in records(msg).ok()?.flatten() {
        if r.section != Section::Answer {
            continue;
        }
        if let Some(group) = answer_filter
            && let Some(af) = &group.answers
            && let Some(ip) = answer_ip(r.rtype, r.rdata(msg))
            && !rules.pause.is_paused(&group.name, unix_now)
        {
            let mut owner = NameBuf::default();
            let _ = read_name(msg, r.name_off, &mut owner);
            let allowed = af.allow.iter().any(|a| q.qname.is_subdomain_of(a));
            if let Some(reason) = af.refuses(&owner, ip).filter(|_| !allowed) {
                return Some((Block { group, reason }, Cause::AnswerIp));
            }
        }
        if r.rtype != rtype::CNAME || read_name(msg, r.rdata_off, &mut target).is_err() {
            continue;
        }
        // REQ: FLT-005 (ADR-067) — quick rules decide CNAME targets too, before the lists.
        if !rules.quick.is_empty() {
            let ident = rules.identify(rules.clients, who);
            if let Some(m) = rules.quick(target.as_wire(), ident, who) {
                if m.allow {
                    continue;
                }
                return Some((
                    Block {
                        group: rules.clients.primary_group(ident),
                        reason: "quick rule",
                    },
                    Cause::Quick(m),
                ));
            }
        }
        let Some(f) = rules.filter else { continue };
        // Paused (`None`): nothing to inspect.
        if let (ident, Decision::Block(a)) = rules.lists(f, who, target.as_wire(), q.qtype)? {
            let reason = f
                .cname_reasons
                .get(usize::from(a.list))
                .map_or("blocked", String::as_str);
            return Some((
                Block {
                    group: f.clients.primary_group(ident),
                    reason,
                },
                Cause::Cname(a.list),
            ));
        }
    }
    None
}

/// REQ: FLT-011 (T7.11) — the safe-search name for this query, when the group has safe
/// search and the name is an engine's. Never allocates: the name is rebuilt in presentation
/// form on the stack (the engine tables only hold letters, digits, and hyphens, so a label
/// with anything else can't match), which is what the groups that use this feature (the
/// kids' devices, typically) pay per query (review 02-06). Shared with `explain` (FLT-013) and the
/// simulator, whichever `table` is in force.
pub fn safe_search_target(q: &Query<'_>, group: &Group, table: &SafeSearch) -> Option<NameBuf> {
    let youtube = group.safe_search?;
    // A wire name is at most 255 bytes, its presentation form at most 253.
    let mut buf = [0u8; 255];
    let mut n = 0;
    for (i, label) in q.qname.labels().enumerate() {
        if i > 0 {
            *buf.get_mut(n)? = b'.';
            n += 1;
        }
        for &b in label {
            if !(b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            *buf.get_mut(n)? = b.to_ascii_lowercase();
            n += 1;
        }
    }
    let name = std::str::from_utf8(buf.get(..n)?).ok()?;
    table
        .target(name, youtube, &group.safe_search_engines)
        .copied()
}

/// REQ: DNS-901 (ADR-1090 point 3) — a list rewrite to an address that is not public. A rewrite
/// to a public address or to a name is not an inside fact and stays.
fn rewrite_is_private(rw: &wrendns_filter::rewrite::ListRewrite) -> bool {
    match rw {
        wrendns_filter::rewrite::ListRewrite::Addrs(ips) => {
            ips.iter().any(|ip| !wrendns_config::is_public_address(*ip))
        }
        wrendns_filter::rewrite::ListRewrite::Rcode(_)
        | wrendns_filter::rewrite::ListRewrite::Cname(_) => false,
    }
}

/// REQ: DNS-016 (T9.10) — RFC 6147 §5.3.1: for a reverse name inside the NAT64 /96
/// (`….b.9.f.f.4.6.0.0.ip6.arpa`), the embedded IPv4 address's `in-addr.arpa` name.
pub fn dns64_reverse_target(qname: &NameBuf, prefix: std::net::Ipv6Addr) -> Option<NameBuf> {
    let mut name = qname.display().to_string();
    name.make_ascii_lowercase();
    let body = name.trim_end_matches('.').strip_suffix(".ip6.arpa")?;
    let mut nibbles = [0u8; 32];
    let mut n = 0;
    for label in body.split('.') {
        let &[c] = label.as_bytes() else { return None };
        let v = char::from(c).to_digit(16)?;
        *nibbles.get_mut(31usize.checked_sub(n)?)? = u8::try_from(v).ok()?;
        n += 1;
    }
    if n != 32 {
        return None;
    }
    let mut addr = [0u8; 16];
    for (i, b) in addr.iter_mut().enumerate() {
        *b = (nibbles[2 * i] << 4) | nibbles[2 * i + 1];
    }
    if addr[..12] != prefix.octets()[..12] {
        return None;
    }
    NameBuf::from_presentation(&format!(
        "{}.{}.{}.{}.in-addr.arpa",
        addr[15], addr[14], addr[13], addr[12]
    ))
    .ok()
}
