// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-911 (T22.6; ADR-1245) - the home's domain itself answers, and the zones that this node owns
//! name real hosts, not `localhost.`:
//!
//! - `<device_domain>`: the shared address, or the nodes' (as `companion.<device_domain>`);
//! - its SOA and name servers, when no public zone can be at that name;
//! - the SOA and name servers of a `[[zone]]` (a reverse zone too) and of a location's subtree, where
//!   they were made up.
//!
//! What it holds is worked out off the query path with how companions find WrenDNS
//! (`name_grants::beacon`), which gives it to clients at home only. What the owner set comes first: a
//! record at the name (the query path asks for it before), and a route or a rewrite for the domain. A
//! `[[location]]` whose subtree has the domain is not such a setting: it keeps the zone (its SOA and name
//! servers, and every type that has no address here), and only the addresses come from here. Its subtree
//! is answered before anything is forwarded or rewritten, so with such a location a route or a rewrite
//! for the domain is never used, and holds nothing back.

use std::net::IpAddr;

use wrendns_config::Config;
use wrendns_proto::{EdnsOut, NameBuf, Query, ResponseBuilder, rcode, rtype};

const TTL: u32 = 60;
/// The MNAME of a made-up SOA, on the wire.
const LOCALHOST: &[u8] = b"\x09localhost\0";
/// The most octets of SOA RDATA: two names and five numbers.
pub(crate) const SOA_MAX: usize = 2 * 255 + 20;

/// What this node answers for the home's domain, and the names of the nodes in it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Apex {
    domain: NameBuf,
    /// Of the home's domain itself; none: its addresses are left as they were.
    addresses: Vec<IpAddr>,
    /// A zone of the owner's has the domain, and says itself that there is no other address.
    zoned: bool,
    /// A location's subtree is at the domain or above it, and answers for what has no address here.
    located: bool,
    /// What of the owner's stands at the domain, so that it gets nothing from here.
    owners: Option<&'static str>,
    /// Names in the domain that lead to the nodes, the primary's first.
    servers: Vec<NameBuf>,
    /// The domain's own SOA, when its SOA and name servers are answered here.
    soa: Option<Box<[u8]>>,
}

/// Whether no public zone can be at `domain`, so that its SOA and name servers can be this node's: a
/// single label, or a name under a suffix that the public DNS doesn't delegate.
pub(crate) fn never_public(domain: &str) -> bool {
    !domain.contains('.')
        || domain == "home.arpa"
        || [".home.arpa", ".internal", ".lan", ".home", ".corp"]
            .iter()
            .any(|s| domain.ends_with(s))
}

/// Whether `name` is `suffix` or below it. The root covers nothing here.
fn covers(suffix: &str, name: &NameBuf) -> bool {
    NameBuf::from_presentation(suffix.trim_end_matches('.'))
        .is_ok_and(|s| s != NameBuf::default() && name.is_subdomain_of(&s))
}

/// Whether the owner sends the domain elsewhere: a `[[route]]` to another resolver (unless a `[[zone]]`
/// for all clients has it: `zoned`) or a group's rewrite; which of the two, in the words of the card.
fn elsewhere(cfg: &Config, domain: &NameBuf, zoned: bool) -> Option<&'static str> {
    let routed = !zoned
        && cfg
            .route
            .iter()
            .any(|r| r.match_suffix.iter().any(|s| covers(s, domain)));
    let rewritten = cfg.group.iter().flat_map(|g| &g.rewrite).any(|r| {
        let name = r.domain.trim_end_matches('.');
        match name.strip_prefix("*.") {
            Some(parent) => {
                covers(parent, domain) && NameBuf::from_presentation(parent).ok() != Some(*domain)
            }
            None => NameBuf::from_presentation(name).ok() == Some(*domain),
        }
    });
    if routed {
        Some("own_route")
    } else {
        rewritten.then_some("own_rewrite")
    }
}

impl Apex {
    /// `domain` is the home's, `addresses` what was worked out for it, `servers` the nodes' names.
    /// `taken`: what of the owner's has the name, in the words of the card, so that it gets no address
    /// and no SOA from here.
    pub(crate) fn new(
        cfg: &Config,
        domain: &str,
        addresses: Vec<IpAddr>,
        servers: Vec<NameBuf>,
        taken: Option<&'static str>,
    ) -> Self {
        let Ok(name) = NameBuf::from_presentation(domain) else {
            return Self::default();
        };
        let zones = || cfg.zone.iter().filter(|z| covers(&z.name, &name));
        let has_zone = zones().next().is_some();
        // A zone for some groups leaves the other clients to a route.
        let for_all = zones().any(|z| z.groups.is_empty());
        let located = cfg.location.iter().any(|l| {
            l.parent_domain(cfg)
                .is_some_and(|p| covers(&format!("{}.{p}", l.slug), &name))
        });
        // REQ: DNS-911 - a location's subtree is answered here, before a route or a rewrite is looked at:
        // neither can be reached for the domain.
        let owners = taken.or_else(|| elsewhere(cfg, &name, for_all).filter(|_| !located));
        let left = owners.is_some();
        let soa = (!left && !has_zone && !located && never_public(domain))
            .then(|| made_up_soa(servers.first()?, domain))
            .flatten();
        Self {
            domain: name,
            addresses: if left { Vec::new() } else { addresses },
            zoned: for_all,
            located,
            owners,
            servers,
            soa,
        }
    }

    pub(crate) fn domain(&self) -> &NameBuf {
        &self.domain
    }

    pub(crate) fn owners(&self) -> Option<&'static str> {
        self.owners
    }

    /// REQ: DNS-911 - whether a location's subtree is at the domain or above it.
    pub(crate) fn located(&self) -> bool {
        self.located
    }

    /// REQ: DNS-911 - whether the upstreams are asked for the domain: a client at home may be getting
    /// addresses for it from them now, which ones from here would take away. Also one that no public
    /// zone can have, where a gateway may name a server at home. Not one that the owner has: something
    /// of theirs at the name, or a zone for all clients, which is never asked upstream.
    pub(crate) fn may_be_asked(&self) -> bool {
        self.owners.is_none() && !self.zoned
    }

    /// REQ: DNS-911 - nothing from here: the domain is answered as if the node didn't know of it, its
    /// SOA and name servers too.
    pub(crate) fn withhold(&mut self) {
        self.addresses.clear();
        self.soa = None;
    }

    pub(crate) fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// Whether `name` is the home's domain and it has an address here, so it exists.
    pub(crate) fn holds(&self, name: &NameBuf) -> bool {
        !self.addresses.is_empty() && *name == self.domain
    }

    /// The names of the nodes; empty: SOA and name servers stay as they were.
    pub(crate) fn servers(&self) -> &[NameBuf] {
        &self.servers
    }

    /// `soa` with the primary's name where it says `localhost.`. No allocation.
    pub(crate) fn name_primary<'a>(&self, soa: &'a [u8], buf: &'a mut [u8; SOA_MAX]) -> &'a [u8] {
        let (Some(primary), Some(rest)) = (self.servers.first(), soa.strip_prefix(LOCALHOST))
        else {
            return soa;
        };
        let name = primary.as_wire();
        let Some(out) = buf.get_mut(..name.len() + rest.len()) else {
            return soa;
        };
        let (head, tail) = out.split_at_mut(name.len());
        head.copy_from_slice(name);
        tail.copy_from_slice(rest);
        out
    }

    /// The answer for the home's domain itself, or `None` to go on as if there were nothing. No
    /// allocation.
    pub(crate) fn answer(
        &self,
        q: &Query<'_>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        let soa = self.soa.as_deref();
        if matches!(q.qtype, rtype::SOA | rtype::NS) {
            return zone_records(q, soa?, &self.servers, TTL, out, edns);
        }
        // The types that say where to connect: a public one would lead away from the home. Where no
        // public zone can have the name (`soa`), it exists here, so every other type is no data and
        // not the upstream's "no such name". DS is the parent's to answer.
        let connect = matches!(q.qtype, rtype::A | rtype::AAAA | rtype::SVCB | rtype::HTTPS);
        if q.qtype == rtype::DS || (soa.is_none() && (self.addresses.is_empty() || !connect)) {
            return None;
        }
        let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
        b.authoritative(true);
        let mut any = false;
        for ip in &self.addresses {
            match ip {
                IpAddr::V4(v4) if q.qtype == rtype::A => {
                    b.answer_a(TTL, *v4).ok()?;
                }
                IpAddr::V6(v6) if q.qtype == rtype::AAAA => {
                    b.answer_aaaa(TTL, *v6).ok()?;
                }
                _ => continue,
            }
            any = true;
        }
        if !any {
            // A zone's records, or a location's subtree, say that there is no other address.
            if self.zoned || (self.located && soa.is_none()) {
                return None;
            }
            if let Some(soa) = soa {
                b.authority_rdata(&self.domain, rtype::SOA, TTL, soa).ok()?;
            }
        }
        b.finish(edns).ok()
    }
}

/// SOA RDATA with `primary` as MNAME, for the home's domain. The serial never changes: nothing
/// transfers the zone.
fn made_up_soa(primary: &NameBuf, domain: &str) -> Option<Box<[u8]>> {
    let hostmaster = NameBuf::from_presentation(&format!("hostmaster.{domain}")).ok()?;
    let mut out = primary.as_wire().to_vec();
    out.extend_from_slice(hostmaster.as_wire());
    for n in [1, 3600, 600, 86_400, TTL] {
        out.extend_from_slice(&u32::to_be_bytes(n));
    }
    Some(out.into())
}

/// The SOA or the name servers of the zone at the question's name (`q` asks for one of the two).
pub(crate) fn zone_records(
    q: &Query<'_>,
    soa: &[u8],
    ns: &[NameBuf],
    ttl: u32,
    out: &mut [u8],
    edns: Option<EdnsOut<'_>>,
) -> Option<usize> {
    let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
    b.authoritative(true);
    if q.qtype == rtype::SOA {
        b.answer_rdata(None, rtype::SOA, ttl, soa).ok()?;
    } else {
        for name in ns {
            b.answer_rdata(None, rtype::NS, ttl, name.as_wire()).ok()?;
        }
    }
    b.finish(edns).ok()
}

#[cfg(test)]
#[path = "zone_apex_tests.rs"]
mod tests;
