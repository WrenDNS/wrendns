//! REQ: FLT-005, FLT-013 (T6.12, ADR-067) — quick rules: allow or block a domain (and its
//! subdomains) for some devices, some groups, or everyone, optionally until a time. They form
//! their own layer, checked before the lists: among the rules that match the query name and
//! apply to the client, a device rule beats a group rule beats an everyone rule; within one
//! scope the longer domain wins, then allow beats block.
//!
//! REQ: FLT-005 (T58.3, ADR-1148 point 4) — a rule's `match` kind: `subdomains` (the default),
//! `exact` (the name only, so only the probe at the name's own start counts) or `regex` (a
//! regular expression matched against the whole dotted name). The regexes of each scope kind
//! (everyone, groups, devices) are one automaton built when the configuration loads; a query
//! walks only the automata its client can reach, one table step a byte, allocation-free. Within
//! one scope a name rule beats a regex rule (it is the more specific), then allow beats block.
//!
//! Lookups lowercase the query name into a stack buffer and probe each suffix in a hash map
//! keyed by the suffix's xxh3 (at most one probe per label; a hit is confirmed byte for byte,
//! so a hash collision can't misattribute). Nothing is allocated. With no rules it's one branch.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::net::IpAddr;

use xxhash_rust::xxh3::xxh3_64;

use wrendns_config::{Cidr, Config, MatchKind, NameSet, RuleAction, dotted};

use crate::clients::{ClientTable, Identity, RouterNames, is_router_key};
use std::sync::Arc;

/// Who a rule applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleScope {
    /// Named devices (client indices) and addresses.
    Devices {
        clients: Vec<u16>,
        nets: Vec<Cidr>,
        /// REQ: FLT-006 (T24.9, ADR-973) — router names (`hostname:<label>` devices).
        hosts: Vec<Box<str>>,
    },
    /// Group indices.
    Groups(Vec<u16>),
    Everyone,
}

impl RuleScope {
    /// Device > group > everyone.
    fn rank(&self) -> u8 {
        match self {
            Self::Devices { .. } => 3,
            Self::Groups(_) => 2,
            Self::Everyone => 1,
        }
    }
}

/// One rule, ready for lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickRule {
    pub id: Box<str>,
    pub allow: bool,
    /// Lowercase, without the final dot. For a regex rule, the pattern as written.
    pub domain: Box<str>,
    /// REQ: FLT-005 (T58.3) — what `domain` matches.
    pub kind: MatchKind,
    pub scope: RuleScope,
    /// Unix seconds; the rule stops applying at this time.
    pub expires: Option<i64>,
    pub note: Option<Box<str>>,
    /// The scope as written (device names, addresses, group names), for explanations.
    pub targets: Vec<Box<str>>,
    labels: u8,
    /// The domain in lowercase wire format (what a probe's hit is confirmed against).
    wire: Box<[u8]>,
}

impl QuickRule {
    /// How explanations and the query log name the rule: its note, else its domain; an exact rule
    /// says so, and a regex rule names the regular expression (so Explain shows what matched).
    pub fn label(&self) -> String {
        let base = self.note.as_deref().unwrap_or(&self.domain);
        match self.kind {
            MatchKind::Subdomains => base.to_owned(),
            MatchKind::Exact => format!("{base} (exact)"),
            MatchKind::Regex => match &self.note {
                Some(n) => format!("{n} (regex {})", self.domain),
                None => format!("regex {}", self.domain),
            },
        }
    }
}

/// Keys are already xxh3 hashes: pass them through (`SipHash` per suffix cost ~120 ns/query
/// with 1,000 rules).
#[derive(Debug, Default, Clone, Copy)]
struct PassThrough(u64);

impl Hasher for PassThrough {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        // Only `write_u64` is used; fold anything else in, for correctness.
        for b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*b);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

/// What decided, for attribution: the rule's index in [`QuickRules::rules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickMatch {
    pub allow: bool,
    pub rule: u32,
}

/// REQ: CLD-922, FLT-005 — a rule, or a part of one, that is not applied as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedOver {
    /// The rule's ID.
    pub rule: String,
    pub why: PassedWhy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassedWhy {
    /// Its domain is no name: the rule is not applied.
    Name,
    /// Its regular expression is not applied (with it, those of the same scope).
    Regex,
    /// It names a device that is not configured: it does not apply to that one.
    Device(String),
    /// It names a group that is not configured: it does not apply to that one.
    Group(String),
    /// Its end can't be read: the rule applies without an end.
    Expires,
}

impl std::fmt::Display for PassedWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name => "its domain is not a name",
            Self::Regex => "its regular expression can't be applied",
            Self::Device(_) => "it names a device that is not configured",
            Self::Group(_) => "it names a group that is not configured",
            Self::Expires => "its end can't be read, so it has none",
        })
    }
}

/// The rules of one configuration, indexed by domain (lowercase wire format).
#[derive(Debug, Default, Clone)]
pub struct QuickRules {
    rules: Vec<QuickRule>,
    /// xxh3 of the lowercase wire-format domain → rule indices.
    by_domain: HashMap<u64, Vec<u32>, BuildHasherDefault<PassThrough>>,
    /// REQ: FLT-006 (T24.9, ADR-973) — the router names, when a rule names a device that way
    /// (else `None`: a query reads nothing extra).
    router_names: Option<Arc<RouterNames>>,
    /// REQ: FLT-005 (T58.3) — the regex rules, one automaton per scope (everyone, groups,
    /// devices), built once per configuration.
    regex: Vec<RegexSet>,
    /// What was not applied as written ([`Self::passed_over`]).
    passed_over: Vec<PassedOver>,
}

/// The regex rules of one scope kind as one automaton, and who they can apply to.
#[derive(Debug, Clone)]
struct RegexSet {
    set: Arc<NameSet>,
    /// The position in the set → the rule's index in `rules`.
    rules: Vec<u32>,
    /// The groups, devices and networks of all its rules together; a client outside it never
    /// reaches the automaton. `None` for the rules that apply to everyone.
    reach: Option<RuleScope>,
}

/// The regex rules of each scope kind as automata, each with the clients it can reach.
/// Validation built the same sets under the same limits; one that still fails leaves its rules
/// unapplied rather than the node unstarted.
fn regex_sets(
    rules: &[QuickRule],
    at: &[Vec<(u32, String)>; 3],
    passed: &mut Vec<PassedOver>,
) -> Vec<RegexSet> {
    let mut out = Vec::new();
    for (class, at) in at.iter().enumerate() {
        let set = match NameSet::build(at.iter().map(|(_, p)| p.as_str())) {
            Ok(Some(set)) => set,
            Ok(None) => continue,
            Err(_) => {
                passed.extend(at.iter().filter_map(|(i, _)| {
                    Some(PassedOver {
                        rule: rules.get(*i as usize)?.id.to_string(),
                        why: PassedWhy::Regex,
                    })
                }));
                continue;
            }
        };
        let idx: Vec<u32> = at.iter().map(|(i, _)| *i).collect();
        let scopes = idx
            .iter()
            .filter_map(|i| rules.get(*i as usize))
            .map(|r| &r.scope);
        let reach = match class {
            0 => None,
            1 => Some(RuleScope::Groups(
                scopes
                    .filter_map(|s| match s {
                        RuleScope::Groups(g) => Some(g.iter().copied()),
                        _ => None,
                    })
                    .flatten()
                    .collect(),
            )),
            _ => {
                let (mut clients, mut nets, mut hosts) = (Vec::new(), Vec::new(), Vec::new());
                for s in scopes {
                    if let RuleScope::Devices {
                        clients: c,
                        nets: n,
                        hosts: h,
                    } = s
                    {
                        clients.extend(c.iter().copied());
                        nets.extend(n.iter().copied());
                        hosts.extend(h.iter().cloned());
                    }
                }
                Some(RuleScope::Devices {
                    clients,
                    nets,
                    hosts,
                })
            }
        };
        out.push(RegexSet {
            set,
            rules: idx,
            reach,
        });
    }
    out
}

/// `example.com` → `\x07example\x03com\x00` (the wire form a query name has).
fn wire(domain: &str) -> Option<Box<[u8]>> {
    let mut out = Vec::with_capacity(domain.len() + 2);
    for label in domain.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| *l > 0 && *l < 64)?;
        out.push(len);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    (out.len() <= 255).then(|| out.into_boxed_slice())
}

impl QuickRules {
    /// Builds the table from a validated configuration and the client table built from it.
    /// Unknown device names and groups are skipped (validation reports them).
    pub fn from_config(cfg: &Config, clients: &ClientTable) -> Self {
        let mut t = Self::default();
        if cfg
            .rule
            .iter()
            .any(|r| r.devices.iter().any(|d| is_router_key(d)))
        {
            t.router_names = Some(clients.router_names_handle());
        }
        let mut regex_at: [Vec<(u32, String)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for r in &cfg.rule {
            let mut passed = |why| {
                t.passed_over.push(PassedOver {
                    rule: r.id.to_string(),
                    why,
                });
            };
            let is_regex = r.match_kind == MatchKind::Regex;
            // A regex is kept as written: lower-casing would turn `\S` into `\s`.
            let domain = if is_regex {
                r.domain.to_string()
            } else {
                r.domain.trim_end_matches('.').to_ascii_lowercase()
            };
            let key = if is_regex {
                Box::default()
            } else if let Some(key) = wire(&domain) {
                key
            } else {
                passed(PassedWhy::Name);
                continue;
            };
            let scope = if !r.devices.is_empty() {
                let mut ids = Vec::new();
                let mut nets = Vec::new();
                let mut hosts = Vec::new();
                for d in &r.devices {
                    if let Some(i) = clients
                        .clients()
                        .iter()
                        .position(|c| c.name.eq_ignore_ascii_case(d))
                    {
                        ids.extend(u16::try_from(i));
                    } else if let Ok(net) = Cidr::parse(d) {
                        nets.push(net);
                    } else if is_router_key(d) {
                        // REQ: FLT-006 (T24.9, ADR-973) — `hostname:<label>`, the label lowercased.
                        hosts.push(d[9..].to_ascii_lowercase().into_boxed_str());
                    } else {
                        passed(PassedWhy::Device(d.to_string()));
                    }
                }
                RuleScope::Devices {
                    clients: ids,
                    nets,
                    hosts,
                }
            } else if !r.groups.is_empty() {
                let ids = r
                    .groups
                    .iter()
                    .filter_map(|g| {
                        clients
                            .groups()
                            .iter()
                            .position(|x| x.name.as_ref() == g.as_str())
                            .or_else(|| {
                                passed(PassedWhy::Group(g.to_string()));
                                None
                            })
                    })
                    .filter_map(|i| u16::try_from(i).ok())
                    .collect();
                RuleScope::Groups(ids)
            } else {
                RuleScope::Everyone
            };
            let expires = r.expires.as_deref().and_then(wrendns_config::parse_rfc3339);
            if r.expires.is_some() && expires.is_none() {
                passed(PassedWhy::Expires);
            }
            let idx = u32::try_from(t.rules.len()).unwrap_or(u32::MAX);
            t.rules.push(QuickRule {
                id: r.id.as_str().into(),
                allow: r.action == RuleAction::Allow,
                labels: if is_regex {
                    0
                } else {
                    u8::try_from(domain.split('.').count()).unwrap_or(u8::MAX)
                },
                kind: r.match_kind,
                domain: domain.as_str().into(),
                scope,
                expires,
                note: r.note.as_deref().map(Into::into),
                targets: r
                    .devices
                    .iter()
                    .chain(&r.groups)
                    .map(|s| s.as_str().into())
                    .collect(),
                wire: key.clone(),
            });
            if is_regex {
                regex_at[r.scope_class()].push((idx, domain));
            } else {
                t.by_domain.entry(xxh3_64(&key)).or_default().push(idx);
            }
        }
        t.regex = regex_sets(&t.rules, &regex_at, &mut t.passed_over);
        t
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rule a query-log reference names ([`quick_ref`]), if it still exists.
    pub fn by_ref(&self, r: u16) -> Option<&QuickRule> {
        self.rules.iter().find(|q| quick_ref(&q.id) == r)
    }

    /// REQ: CLD-922, FLT-005 — the rules that are not applied as they are written, with the reason.
    /// Validation refuses them all, so on the node this is empty; a caller that builds a policy from
    /// elsewhere must refuse it, because an unapplied rule shows nowhere.
    pub fn passed_over(&self) -> &[PassedOver] {
        &self.passed_over
    }

    pub fn rules(&self) -> &[QuickRule] {
        &self.rules
    }

    /// REQ: FLT-005, FLT-006 (T24.30) — whether rule `i` is scoped to this client (its device, one
    /// of its groups, or everyone), by the same test `decide` applies. Expiry isn't checked here.
    /// Off the query path.
    pub fn applies_to(&self, i: usize, who: Identity, peer: IpAddr, groups: &[u16]) -> bool {
        let Some(r) = self.rules.get(i) else {
            return false;
        };
        let host = self.router_names.as_ref().and_then(|n| n.get(peer));
        applies(&r.scope, who, Some(peer), groups, host.as_deref())
    }

    /// The deciding rule for `qname` (wire format) asked by a client, at `now` (Unix
    /// seconds), or `None` to let the lists decide. Allocation-free.
    pub fn decide(
        &self,
        qname: &[u8],
        who: Identity,
        peer: IpAddr,
        groups: &[u16],
        now: i64,
    ) -> Option<QuickMatch> {
        self.decide_at(qname, who, Some(&peer), groups, now)
    }

    /// REQ: CLD-901 (T36.4) — [`Self::decide`] for a client that has no address of its own (a
    /// relayed stream: the address is the cloud's claim): a rule scoped to a network or a router
    /// name never applies; a device, a group and everyone still do.
    pub fn decide_at(
        &self,
        qname: &[u8],
        who: Identity,
        peer: Option<&IpAddr>,
        groups: &[u16],
        now: i64,
    ) -> Option<QuickMatch> {
        let peer = peer.copied();
        if self.rules.is_empty() || qname.len() > 255 {
            return None;
        }
        let mut buf = [0u8; 255];
        let name = &mut buf[..qname.len()];
        name.copy_from_slice(qname);
        name.make_ascii_lowercase();
        // REQ: FLT-006 (T24.9, ADR-973) — the device's router name, read only when a rule uses one.
        let host = peer.and_then(|p| self.router_names.as_ref().and_then(|n| n.get(p)));
        let mut best: Option<((u8, u8, u8, bool), u32)> = None;
        let mut at = 0usize;
        while at < name.len() {
            let suffix = &name[at..];
            if let Some(ids) = self.by_domain.get(&xxh3_64(suffix)) {
                for &i in ids {
                    let Some(r) = self.rules.get(i as usize) else {
                        continue;
                    };
                    if *r.wire != *suffix
                        || (r.kind == MatchKind::Exact && at != 0)
                        || r.expires.is_some_and(|e| now >= e)
                        || !applies(&r.scope, who, peer, groups, host.as_deref())
                    {
                        continue;
                    }
                    // The longer domain wins; at the same length the exact rule is the more
                    // specific; then allow beats block.
                    let rank = (
                        r.scope.rank(),
                        r.labels,
                        u8::from(r.kind == MatchKind::Exact) + 1,
                        r.allow,
                    );
                    if best.is_none_or(|(b, _)| rank > b) {
                        best = Some((rank, i));
                    }
                }
            }
            let len = usize::from(name[at]);
            if len == 0 {
                break;
            }
            at += len + 1;
        }
        // REQ: FLT-005 (T58.3) — the regex rules: a set is walked only when its scope can reach this
        // client, and a walk is one table step a byte, however the patterns are written. No
        // allocation.
        if !self.regex.is_empty() {
            let mut text_buf = [0u8; 255];
            let mut text_len: Option<Option<usize>> = None;
            for rs in &self.regex {
                if rs
                    .reach
                    .as_ref()
                    .is_some_and(|s| !applies(s, who, peer, groups, host.as_deref()))
                {
                    continue;
                }
                // The dotted name is written once, and only if some set can be asked.
                let Some(len) =
                    *text_len.get_or_insert_with(|| dotted(name, &mut text_buf).map(<[u8]>::len))
                else {
                    break;
                };
                let t = &text_buf[..len];
                rs.set.for_each_match(t, |k| {
                    let Some(&i) = rs.rules.get(k) else { return };
                    let Some(r) = self.rules.get(i as usize) else {
                        return;
                    };
                    if r.expires.is_some_and(|e| now >= e)
                        || !applies(&r.scope, who, peer, groups, host.as_deref())
                    {
                        return;
                    }
                    let rank = (r.scope.rank(), 0, 0, r.allow);
                    if best.is_none_or(|(b, _)| rank > b) {
                        best = Some((rank, i));
                    }
                });
            }
        }
        best.map(|((_, _, _, allow), rule)| QuickMatch { allow, rule })
    }

    /// Rules whose expiry has passed at `now`, by ID (for the sweep that deletes them).
    pub fn expired(&self, now: i64) -> Vec<Box<str>> {
        self.rules
            .iter()
            .filter(|r| r.expires.is_some_and(|e| now >= e))
            .map(|r| r.id.clone())
            .collect()
    }
}

/// A rule's 16-bit reference in query events: FNV-1a of its ID, folded. Stable while the rule
/// exists, whatever happens to the others (positions aren't).
pub fn quick_ref(id: &str) -> u16 {
    let mut h: u32 = 0x811c_9dc5;
    for b in id.bytes() {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    u16::try_from((h >> 16) ^ (h & 0xffff)).unwrap_or(0)
}

fn applies(
    scope: &RuleScope,
    who: Identity,
    peer: Option<IpAddr>,
    groups: &[u16],
    host: Option<&str>,
) -> bool {
    match scope {
        RuleScope::Everyone => true,
        RuleScope::Groups(ids) => ids.iter().any(|g| groups.contains(g)),
        RuleScope::Devices {
            clients,
            nets,
            hosts,
        } => {
            who.client.is_some_and(|c| clients.contains(&c))
                || peer.is_some_and(|p| nets.iter().any(|n| n.contains(p)))
                || host.is_some_and(|h| hosts.iter().any(|x| &**x == h))
        }
    }
}

#[cfg(test)]
mod tests;
