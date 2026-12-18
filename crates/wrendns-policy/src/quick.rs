//! REQ: FLT-005, FLT-013 (T6.12, ADR-067) — quick rules: allow or block a domain (and its
//! subdomains) for some devices, some groups, or everyone, optionally until a time. They form
//! their own layer, checked before the lists: among the rules that match the query name and
//! apply to the client, a device rule beats a group rule beats an everyone rule; within one
//! scope the longer domain wins, then allow beats block.
//!
//! REQ: FLT-005 (T58.3, ADR-1148 point 4) — a rule's `match` kind: `subdomains` (the default),
//! `exact` (the name only, so only the probe at the name's own start counts) or `regex` (a
//! regular expression matched against the whole lower-case dotted name). All the regexes of a
//! configuration are one [`NameSet`] built when it loads; a query asks the set once
//! (allocation-free) and only a query that matches some pattern goes on to read which. Within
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

/// The rules of one configuration, indexed by domain (lowercase wire format).
#[derive(Debug, Default, Clone)]
pub struct QuickRules {
    rules: Vec<QuickRule>,
    /// xxh3 of the lowercase wire-format domain → rule indices.
    by_domain: HashMap<u64, Vec<u32>, BuildHasherDefault<PassThrough>>,
    /// REQ: FLT-006 (T24.9, ADR-973) — the router names, when a rule names a device that way
    /// (else `None`: a query reads nothing extra).
    router_names: Option<Arc<RouterNames>>,
    /// REQ: FLT-005 (T58.3) — the regex rules' patterns, compiled once per configuration; the
    /// position in the set → the rule's index in `rules`.
    regex: Option<NameSet>,
    regex_rules: Vec<u32>,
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
        let mut regex_at: Vec<(u32, String)> = Vec::new();
        for r in &cfg.rule {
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
                    })
                    .filter_map(|i| u16::try_from(i).ok())
                    .collect();
                RuleScope::Groups(ids)
            } else {
                RuleScope::Everyone
            };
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
                expires: r.expires.as_deref().and_then(wrendns_config::parse_rfc3339),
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
                regex_at.push((idx, domain));
            } else {
                t.by_domain.entry(xxh3_64(&key)).or_default().push(idx);
            }
        }
        // Validation compiled the same patterns under the same limits; a set that still fails
        // leaves the regex rules unapplied rather than the node unstarted.
        if let Ok(set) = NameSet::build(regex_at.iter().map(|(_, p)| p.as_str())) {
            t.regex = set;
            t.regex_rules = regex_at.iter().map(|(i, _)| *i).collect();
        }
        t
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rule a query-log reference names ([`quick_ref`]), if it still exists.
    pub fn by_ref(&self, r: u16) -> Option<&QuickRule> {
        self.rules.iter().find(|q| quick_ref(&q.id) == r)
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
        // REQ: FLT-005 (T58.3) — the regex rules: one allocation-free scan of the set; only a name
        // some pattern matches reads which ones (and may allocate).
        if let Some(set) = &self.regex {
            let mut text_buf = [0u8; 255];
            if let Some(text) = dotted(name, &mut text_buf)
                && set.is_match(text)
            {
                for k in set.matching(text) {
                    let Some(&i) = self.regex_rules.get(k) else {
                        continue;
                    };
                    let Some(r) = self.rules.get(i as usize) else {
                        continue;
                    };
                    if r.expires.is_some_and(|e| now >= e)
                        || !applies(&r.scope, who, peer, groups, host.as_deref())
                    {
                        continue;
                    }
                    let rank = (r.scope.rank(), 0, 0, r.allow);
                    if best.is_none_or(|(b, _)| rank > b) {
                        best = Some((rank, i));
                    }
                }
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
