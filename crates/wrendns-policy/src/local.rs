//! Local DNS records, answered authoritatively before the cache (REQ: DNS-010, `spec/03` §3.5).
//!
//! Records come from `[[record]]` entries and hosts files. Lookup is allocation-free: an exact
//! map keyed by the lowercase wire name, then wildcard entries (`*.parent`) found by walking up
//! the name's labels. Names that aren't local fall through to the rest of the pipeline.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wrendns_config::Config;
use wrendns_proto::{EdnsOut, NameBuf, Query, ResponseBuilder, rcode, rtype};

/// Max CNAME hops followed inside local data.
const MAX_CHASE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rr {
    rtype: u16,
    ttl: u32,
    rdata: Box<[u8]>,
    /// Target for CNAME records, for chasing within local data. Boxed: a [`NameBuf`] has room for the
    /// longest name (256 bytes), and nearly every record is an A, AAAA or PTR without a target.
    target: Option<Box<NameBuf>>,
}

impl Rr {
    /// The address of an A or AAAA record.
    fn address(&self) -> Option<IpAddr> {
        match self.rtype {
            rtype::A => <[u8; 4]>::try_from(&*self.rdata).ok().map(IpAddr::from),
            rtype::AAAA => <[u8; 16]>::try_from(&*self.rdata).ok().map(IpAddr::from),
            _ => None,
        }
    }
}

/// REQ: NFR-001 - adds a record. Nearly every name has one, and a `Vec` makes room for four at the
/// first `push`; with a full DHCP pool of named devices that was most of the table.
fn push_rr(list: &mut Vec<Rr>, rr: Rr) {
    if list.is_empty() {
        list.reserve_exact(1);
    }
    list.push(rr);
}

/// All local records.
#[derive(Debug, Default, Clone)]
pub struct LocalData {
    exact: HashMap<Box<[u8]>, Vec<Rr>>,
    /// Keyed by the parent name of `*.parent`.
    wildcard: HashMap<Box<[u8]>, Vec<Rr>>,
    /// REQ: API-919 - names that a wildcard covers and that are asked for elsewhere first: the ones by which
    /// companions find WrenDNS. The wildcard answers them when nothing else does
    /// ([`Self::answer_after`]). Empty without such a wildcard.
    after: Vec<Box<[u8]>>,
    count: usize,
}

/// Problems loading local data: hard errors and skipped lines.
#[derive(Debug, Default)]
pub struct LoadReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

fn parse_name(s: &str) -> Result<NameBuf, String> {
    NameBuf::from_presentation(s.trim()).map_err(|e| format!("invalid name `{s}`: {e}"))
}

/// Encodes a record value into wire RDATA.
/// (type, RDATA, CNAME target)
type Encoded = (u16, Vec<u8>, Option<NameBuf>);

fn encode(rt: &str, value: &str) -> Result<Encoded, String> {
    let v = value.trim();
    let mut parts = v.split_whitespace();
    let mut next_u16 = |what: &str| -> Result<u16, String> {
        parts
            .next()
            .ok_or_else(|| format!("missing {what}"))?
            .parse::<u16>()
            .map_err(|_| format!("invalid {what}"))
    };
    Ok(match rt.to_ascii_uppercase().as_str() {
        "A" => {
            let ip: Ipv4Addr = v
                .parse()
                .map_err(|_| format!("`{v}` is not an IPv4 address"))?;
            (rtype::A, ip.octets().to_vec(), None)
        }
        "AAAA" => {
            let ip: Ipv6Addr = v
                .parse()
                .map_err(|_| format!("`{v}` is not an IPv6 address"))?;
            (rtype::AAAA, ip.octets().to_vec(), None)
        }
        "CNAME" => {
            let n = parse_name(v)?;
            (rtype::CNAME, n.as_wire().to_vec(), Some(n))
        }
        "PTR" => (rtype::PTR, parse_name(v)?.as_wire().to_vec(), None),
        "TXT" => {
            if v.is_empty() {
                return Err("TXT value must not be empty".into());
            }
            let mut rd = Vec::with_capacity(v.len() + v.len() / 255 + 1);
            for chunk in v.as_bytes().chunks(255) {
                rd.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX)); // chunks are <= 255
                rd.extend_from_slice(chunk);
            }
            (rtype::TXT, rd, None)
        }
        "MX" => {
            let pref = next_u16("preference")?;
            let exch = parse_name(parts.next().ok_or("missing exchange")?)?;
            let mut rd = pref.to_be_bytes().to_vec();
            rd.extend_from_slice(exch.as_wire());
            (rtype::MX, rd, None)
        }
        "SRV" => {
            let (prio, weight, port) = (
                next_u16("priority")?,
                next_u16("weight")?,
                next_u16("port")?,
            );
            let target = parse_name(parts.next().ok_or("missing target")?)?;
            let mut rd = Vec::new();
            for x in [prio, weight, port] {
                rd.extend_from_slice(&x.to_be_bytes());
            }
            rd.extend_from_slice(target.as_wire());
            (rtype::SRV, rd, None)
        }
        other => {
            return Err(format!(
                "unsupported record type `{other}` (A, AAAA, CNAME, PTR, TXT, MX, SRV)"
            ));
        }
    })
}

/// `192.168.1.10` → `10.1.168.192.in-addr.arpa`; IPv6 → nibble form under `ip6.arpa`.
pub fn reverse_name(ip: IpAddr) -> NameBuf {
    let text = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(72);
            for b in v6.octets().iter().rev() {
                let _ = write!(s, "{:x}.{:x}.", b & 0xF, b >> 4);
            }
            s.push_str("ip6.arpa");
            s
        }
    };
    NameBuf::from_presentation(&text).unwrap_or_default()
}

pub use wrendns_config::device_label;

/// One line of a hosts file, read by the rule the node answers from.
#[derive(Debug, PartialEq, Eq)]
pub enum HostsLine<'a> {
    /// Blank, comment-only, or an unspecified or loopback address (never answered).
    Skip,
    /// The first word is not an IP address.
    NotIp,
    /// An address and the names it carries.
    Entry {
        ip: IpAddr,
        ip_text: &'a str,
        hosts: Vec<&'a str>,
    },
}

/// REQ: DNS-010, API-906 — the one rule for a hosts-file line, shared by [`LocalData::add_hosts`]
/// and the companion clash check, so they never disagree on which names the node answers.
#[must_use]
pub fn hosts_line(line: &str) -> HostsLine<'_> {
    let line = line.split('#').next().unwrap_or("").trim();
    let mut tok = line.split_whitespace();
    let Some(ip_text) = tok.next() else {
        return HostsLine::Skip;
    };
    let Ok(ip) = ip_text.parse::<IpAddr>() else {
        return HostsLine::NotIp;
    };
    if ip.is_unspecified() || ip.is_loopback() {
        return HostsLine::Skip;
    }
    HostsLine::Entry {
        ip,
        ip_text,
        hosts: tok.collect(),
    }
}

impl LocalData {
    /// Builds from `[[record]]` entries and `[local] hosts_files`.
    pub fn from_config(cfg: &Config) -> (Self, LoadReport) {
        let mut data = Self::default();
        let mut report = LoadReport::default();
        let ttl_default = cfg.local.default_ttl;
        for (i, r) in cfg.record.iter().enumerate() {
            let path = format!("record[{i}]");
            if let Err(e) = data.add(&r.name, &r.rtype, &r.value, r.ttl.unwrap_or(ttl_default)) {
                report.errors.push(format!("{path}: {e}"));
            }
        }
        for file in &cfg.local.hosts_files {
            match std::fs::read_to_string(file.as_str()) {
                Ok(text) => data.add_hosts(&text, file.as_str(), ttl_default, &mut report),
                Err(e) => report
                    .errors
                    .push(format!("local.hosts_files: {file}: {e}")),
            }
        }
        // REQ: API-906, DNS-010 (T31.20; ADR-1121 point 4) — managed local records for registered
        // companions (kept even while disabled; removed when the companion is removed).
        for (i, c) in cfg.companion.iter().enumerate() {
            if c.record != wrendns_config::CompanionRecord::Managed {
                continue;
            }
            let Some(host) = c.upstream_host() else {
                continue;
            };
            for &ip in &c.address {
                let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
                if let Err(e) = data.add(&host, rt, &ip.to_string(), ttl_default) {
                    report.errors.push(format!("companion[{i}]: {e}"));
                }
            }
        }
        if cfg.local.auto_ptr {
            data.generate_ptrs(ttl_default);
        } else {
            // Managed companion records always get PTRs ("with a PTR as for device names", §7.3).
            for c in &cfg.companion {
                if c.record != wrendns_config::CompanionRecord::Managed {
                    continue;
                }
                let Some(host) = c.upstream_host() else {
                    continue;
                };
                let Ok(target) = parse_name(&host) else {
                    continue;
                };
                for &ip in &c.address {
                    let rev = reverse_name(ip);
                    let list = data.exact.entry(rev.as_wire().into()).or_default();
                    if list.iter().all(|r| r.rtype != rtype::PTR) {
                        push_rr(
                            list,
                            Rr {
                                rtype: rtype::PTR,
                                ttl: ttl_default,
                                rdata: target.as_wire().into(),
                                target: None,
                            },
                        );
                        data.count += 1;
                    }
                }
            }
        }
        // REQ: API-917 - last, so that a configured record keeps its name and its address's PTR, and a
        // grant's PTR has the grant's own TTL.
        for (ip, host, ttl) in data.add_grants(cfg, &mut report) {
            data.add_ptr_if_free(ip, &host, ttl);
        }
        data.after = wrendns_config::name_grant::discovery_names(cfg)
            .iter()
            .filter_map(|n| parse_name(n).ok())
            .filter(|n| !data.exact.contains_key(n.as_wire()) && data.wild(n.as_wire()).is_some())
            .map(|n| n.as_wire().into())
            .collect();
        (data, report)
    }

    /// REQ: API-917, DNS-010 (ADR-1237) - the records of the name grants, and the addresses that want a PTR.
    /// A name that already has a record here is left to it: the grant's are then not answered at all
    /// (the domain changed under the grant, or a file of this node has the name). The primary finds
    /// that too and stops the grant on every node.
    fn add_grants(&mut self, cfg: &Config, report: &mut LoadReport) -> Vec<(IpAddr, NameBuf, u32)> {
        let mut ptrs = Vec::new();
        let Some(zone) = wrendns_config::name_grant::zone(cfg) else {
            return ptrs;
        };
        for g in &cfg.name_grant {
            let Some(set) = &g.records else { continue };
            let names = g.names(&zone);
            let taken = names
                .iter()
                .any(|n| parse_name(n).map_or(true, |n| self.exact.contains_key(n.as_wire())));
            let Some(host) = names.first().filter(|_| !taken) else {
                report.warnings.push(format!(
                    "the names of the companion `{}` have other records here; the companion's are not answered",
                    g.id
                ));
                continue;
            };
            for ip in &set.addresses {
                let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
                if self.add(host, rt, &ip.to_string(), set.ttl).is_ok()
                    && let Ok(n) = parse_name(host)
                {
                    ptrs.push((*ip, n, set.ttl));
                }
            }
            // `names` has the services only for an ID that can be a service name.
            for (name, service) in names.iter().skip(1).zip([&set.tcp, &set.udp]) {
                for port in &service.ports {
                    let _ = self.add(name, "SRV", &format!("0 0 {port} {host}"), set.ttl);
                }
                self.add_txt_strings(name, &service.txt, set.ttl);
                if g.findable && !service.ports.is_empty() {
                    self.add_instance(name, &g.id, host, &service.ports, &service.txt, set.ttl);
                }
            }
        }
        ptrs
    }

    /// REQ: API-919 (RFC 6763 sections 4 to 6) - the instance `label` of the service type `service`, for apps
    /// that browse: a PTR to it, and its own SRV and TXT records. The TXT record has to be there, so
    /// without strings it has one empty string.
    pub fn add_instance(
        &mut self,
        service: &str,
        label: &str,
        host: &str,
        ports: &[u16],
        txt: &[String],
        ttl: u32,
    ) {
        let instance = format!("{label}.{service}");
        let _ = self.add(service, "PTR", &instance, ttl);
        for port in ports {
            let _ = self.add(&instance, "SRV", &format!("0 0 {port} {host}"), ttl);
        }
        if txt.is_empty() {
            self.add_txt_strings(&instance, &[String::new()], ttl);
        } else {
            self.add_txt_strings(&instance, txt, ttl);
        }
    }

    /// One TXT record with `strings`, each as a string of its own (RFC 6763 section 6).
    pub fn add_txt_strings(&mut self, name: &str, strings: &[String], ttl: u32) {
        let Ok(owner) = parse_name(name) else { return };
        if strings.is_empty() {
            return;
        }
        let mut rdata = Vec::with_capacity(strings.iter().map(|s| s.len() + 1).sum());
        for s in strings {
            let Ok(len) = u8::try_from(s.len()) else {
                return;
            };
            rdata.push(len);
            rdata.extend_from_slice(s.as_bytes());
        }
        let list = self.exact.entry(owner.as_wire().into()).or_default();
        push_rr(
            list,
            Rr {
                rtype: rtype::TXT,
                ttl,
                rdata: rdata.into(),
                target: None,
            },
        );
        self.count += 1;
    }

    /// A PTR from `ip` to `host`, unless the address has one.
    fn add_ptr_if_free(&mut self, ip: IpAddr, host: &NameBuf, ttl: u32) {
        let rev = reverse_name(ip);
        let list = self.exact.entry(rev.as_wire().into()).or_default();
        if list.iter().all(|r| r.rtype != rtype::PTR) {
            push_rr(
                list,
                Rr {
                    rtype: rtype::PTR,
                    ttl,
                    rdata: host.as_wire().into(),
                    target: None,
                },
            );
            self.count += 1;
        }
    }

    /// Adds one record. Enforces CNAME exclusivity (RFC 1034 §3.6.2).
    pub fn add(&mut self, name: &str, rt: &str, value: &str, ttl: u32) -> Result<(), String> {
        let (wild, owner) = match name.trim().strip_prefix("*.") {
            Some(rest) => (true, parse_name(rest)?),
            None if name.trim() == "*" => return Err("`*` alone is not a valid name".into()),
            None => (false, parse_name(name)?),
        };
        let (rtype, rdata, target) = encode(rt, value)?;
        let map = if wild {
            &mut self.wildcard
        } else {
            &mut self.exact
        };
        let list = map.entry(owner.as_wire().into()).or_default();
        let has_cname = list.iter().any(|r| r.rtype == rtype::CNAME);
        if (rtype == rtype::CNAME && !list.is_empty()) || (rtype != rtype::CNAME && has_cname) {
            return Err(format!(
                "`{name}`: a CNAME cannot coexist with other records for the same name"
            ));
        }
        let rr = Rr {
            rtype,
            ttl,
            rdata: rdata.into(),
            target: target.map(Box::new),
        };
        if !list.contains(&rr) {
            push_rr(list, rr);
            self.count += 1;
        }
        Ok(())
    }

    /// Imports `IP name [alias...]` lines. Skips blocklist-style entries (0.0.0.0, ::) and
    /// loopback, which aren't hosts on your network.
    pub fn add_hosts(&mut self, text: &str, origin: &str, ttl: u32, report: &mut LoadReport) {
        for (n, line) in text.lines().enumerate() {
            match hosts_line(line) {
                HostsLine::Skip => {}
                HostsLine::NotIp => report
                    .warnings
                    .push(format!("{origin}:{}: not an IP address, skipped", n + 1)),
                HostsLine::Entry { ip, ip_text, hosts } => {
                    let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
                    for host in hosts {
                        if let Err(e) = self.add(host, rt, ip_text, ttl) {
                            report.warnings.push(format!("{origin}:{}: {e}", n + 1));
                        }
                    }
                }
            }
        }
    }

    /// Adds a PTR for every exact A/AAAA record whose reverse name has no PTR yet.
    fn generate_ptrs(&mut self, ttl: u32) {
        let mut ptrs: Vec<(NameBuf, NameBuf)> = Vec::new();
        for (owner, rrs) in &self.exact {
            let mut name = NameBuf::default();
            if wrendns_proto::read_name_uncompressed(owner, 0, &mut name).is_err() {
                continue;
            }
            for rr in rrs {
                if let Some(ip) = rr.address() {
                    ptrs.push((reverse_name(ip), name));
                }
            }
        }
        // Deterministic: the alphabetically first name wins for each address.
        ptrs.sort_by(|a, b| a.1.as_wire().cmp(b.1.as_wire()));
        for (rev, target) in ptrs {
            let list = self.exact.entry(rev.as_wire().into()).or_default();
            if list.iter().all(|r| r.rtype != rtype::PTR) {
                push_rr(
                    list,
                    Rr {
                        rtype: rtype::PTR,
                        ttl,
                        rdata: target.as_wire().into(),
                        target: None,
                    },
                );
                self.count += 1;
            }
        }
    }

    /// REQ: DNS-023 (T22.1, T24.8) — an A or AAAA record for each device address (the name is a
    /// full DNS name, made with [`device_label`]) and a PTR (`in-addr.arpa` or `ip6.arpa`) for
    /// each address. The caller settles collisions: at most one name per address and one device
    /// per name; a name may list several addresses. A name that doesn't parse is skipped.
    pub fn from_device_names<'a>(
        names: impl IntoIterator<Item = (&'a str, IpAddr)>,
        ttl: u32,
    ) -> Self {
        let mut d = Self::default();
        for (name, ip) in names {
            let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
            let _ = d.add(name, rt, &ip.to_string(), ttl);
        }
        d.generate_ptrs(ttl);
        d
    }

    /// REQ: DSC-916 (T36.10a, ADR-1096) - A and AAAA records only, with no PTR: the old flat names
    /// that keep answering for devices in a location while people move over (the PTR stays the
    /// location name). A name that doesn't parse is skipped.
    pub fn from_aliases<'a>(names: impl IntoIterator<Item = (&'a str, IpAddr)>, ttl: u32) -> Self {
        let mut d = Self::default();
        for (name, ip) in names {
            let rt = if ip.is_ipv4() { "A" } else { "AAAA" };
            let _ = d.add(name, rt, &ip.to_string(), ttl);
        }
        d
    }

    /// REQ: DSC-917 (T36.10f) - whether `name` itself has a record, and one of type `qtype`. Allocation-free.
    #[must_use]
    pub fn holds(&self, name: &NameBuf, qtype: u16) -> (bool, bool) {
        self.lookup(name).map_or((false, false), |rrs| {
            (true, rrs.iter().any(|r| r.rtype == qtype))
        })
    }

    /// REQ: API-919 - the addresses of `name`, through CNAMEs inside the local data. Off the query path.
    #[must_use]
    pub fn addresses(&self, name: &NameBuf) -> Vec<IpAddr> {
        let mut at = *name;
        for _ in 0..=MAX_CHASE {
            let Some(rrs) = self.lookup(&at) else { break };
            if let Some(next) = rrs.iter().find_map(|r| r.target.as_deref()) {
                at = *next;
                continue;
            }
            return rrs.iter().filter_map(Rr::address).collect();
        }
        Vec::new()
    }

    /// REQ: DNS-911 - the name that the reverse record of `ip` gives. Off the query path.
    #[must_use]
    pub fn name_of(&self, ip: IpAddr) -> Option<NameBuf> {
        let rrs = self.lookup(&reverse_name(ip))?;
        let ptr = rrs.iter().find(|r| r.rtype == rtype::PTR)?;
        let mut name = NameBuf::default();
        wrendns_proto::read_name_uncompressed(&ptr.rdata, 0, &mut name).ok()?;
        Some(name)
    }

    /// REQ: API-919 - whether a wildcard covers a name that something else answers first.
    #[must_use]
    pub fn has_after(&self) -> bool {
        !self.after.is_empty()
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// REQ: DNS-911 - whether `name` has a record of its own, not only one of a wildcard.
    #[must_use]
    pub fn has_exact(&self, name: &NameBuf) -> bool {
        self.exact.contains_key(name.as_wire())
    }

    /// Records for `name`: exact match first, then the closest wildcard. Allocation-free.
    fn lookup(&self, name: &NameBuf) -> Option<&[Rr]> {
        if self.exact.is_empty() && self.wildcard.is_empty() {
            return None;
        }
        let wire = name.as_wire();
        if let Some(v) = self.exact.get(wire) {
            return Some(v);
        }
        if self.wildcard.is_empty() || self.comes_after(name) {
            return None;
        }
        self.wild(wire)
    }

    /// REQ: API-919 - whether only a wildcard has `name`, and something else is asked for it first.
    /// Allocation-free; without such a wildcard it is one branch.
    #[inline]
    #[must_use]
    pub fn comes_after(&self, name: &NameBuf) -> bool {
        !self.after.is_empty() && self.after.iter().any(|n| **n == *name.as_wire())
    }

    /// The closest wildcard's records.
    fn wild(&self, wire: &[u8]) -> Option<&[Rr]> {
        // Walk parents: a.b.c → b.c → c → root.
        let mut pos = 0;
        while pos < wire.len() && wire[pos] != 0 {
            pos += 1 + usize::from(wire[pos]);
            if let Some(v) = self.wildcard.get(&wire[pos..]) {
                return Some(v);
            }
        }
        None
    }

    /// REQ: DNS-018 — some name below `name` has records (an empty non-terminal exists).
    pub fn has_below(&self, name: &NameBuf) -> bool {
        let suffix = name.as_wire();
        self.exact.keys().chain(self.wildcard.keys()).any(|k| {
            k.len() > suffix.len() && k.ends_with(suffix) && {
                // `suffix` must start on a label boundary of `k`.
                let start = k.len() - suffix.len();
                let mut pos = 0;
                while pos < start {
                    pos += 1 + usize::from(k[pos]);
                }
                pos == start
            }
        })
    }

    /// Answers `q` from local data, or returns `None` if the name isn't local.
    /// AA=1; CNAMEs are followed within local data; NODATA when the name exists without the
    /// requested type.
    pub fn answer(
        &self,
        q: &Query<'_>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        self.answer_with(self.lookup(&q.qname)?, q, out, edns)
    }

    /// REQ: API-919 - the wildcard's answer for a name that [`Self::comes_after`].
    pub fn answer_after(
        &self,
        q: &Query<'_>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        self.answer_with(self.wild(q.qname.as_wire())?, q, out, edns)
    }

    #[inline]
    fn answer_with(
        &self,
        rrs: &[Rr],
        q: &Query<'_>,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
        b.authoritative(true);
        let mut wrote = false;
        let mut current: &[Rr] = rrs;
        let mut owner: Option<NameBuf> = None;
        for _ in 0..=MAX_CHASE {
            let cname = current.iter().find(|r| r.rtype == rtype::CNAME);
            match cname {
                Some(c) if q.qtype != rtype::CNAME => {
                    b.answer_rdata(owner.as_ref(), rtype::CNAME, c.ttl, &c.rdata)
                        .ok()?;
                    wrote = true;
                    let target = *c.target.as_deref()?;
                    match self.lookup(&target) {
                        Some(next) => {
                            owner = Some(target);
                            current = next;
                        }
                        None => break, // target is elsewhere: the client resolves it
                    }
                }
                _ => {
                    for r in current.iter().filter(|r| r.rtype == q.qtype) {
                        b.answer_rdata(owner.as_ref(), r.rtype, r.ttl, &r.rdata)
                            .ok()?;
                        wrote = true;
                    }
                    break;
                }
            }
        }
        if !wrote {
            // NODATA: the name exists locally but has no record of this type.
            let ttl = rrs.iter().map(|r| r.ttl).min().unwrap_or(300);
            b.authority_soa(ttl).ok()?;
        }
        b.finish(edns).ok()
    }
}

#[cfg(test)]
#[allow(clippy::type_complexity, clippy::assert_is_empty)]
mod tests {
    use std::net::Ipv4Addr;

    use wrendns_proto::{Section, build_query, records, summarize};

    use super::*;

    fn data() -> LocalData {
        let mut d = LocalData::default();
        d.add("nas.home.arpa", "A", "192.168.1.10", 300).unwrap();
        d.add("nas.home.arpa", "AAAA", "fd00::10", 300).unwrap();
        d.add("files.home.arpa", "CNAME", "nas.home.arpa", 60)
            .unwrap();
        d.add("ext.home.arpa", "CNAME", "example.com", 60).unwrap();
        d.add("*.dev.home.arpa", "A", "192.168.1.20", 30).unwrap();
        d.add("home.arpa", "MX", "10 mail.home.arpa", 300).unwrap();
        d.add("_sip._udp.home.arpa", "SRV", "0 5 5060 pbx.home.arpa", 300)
            .unwrap();
        d.add("home.arpa", "TXT", "v=spf1 -all", 300).unwrap();
        d.generate_ptrs(300);
        d
    }

    fn ask(d: &LocalData, name: &str, qtype: u16) -> Option<(u16, Vec<(u16, Vec<u8>)>, bool)> {
        let mut qb = [0u8; 512];
        let n = NameBuf::from_presentation(name).unwrap();
        let len = build_query(&mut qb, 1, &n, qtype, 1, true, None).unwrap();
        let q = wrendns_proto::parse_query(&qb[..len]).unwrap();
        let mut out = [0u8; 1500];
        let rlen = d.answer(&q, &mut out, None)?;
        let resp = &out[..rlen];
        let s = summarize(resp).unwrap();
        let ans = records(resp)
            .unwrap()
            .map(Result::unwrap)
            .filter(|r| r.section == Section::Answer)
            .map(|r| (r.rtype, r.rdata(resp).to_vec()))
            .collect();
        Some((s.rcode, ans, s.header.flags.aa()))
    }

    /// REQ: NFR-001, OPS-008 - a record without a CNAME target stays small, and a name with one
    /// record holds room for one: a full DHCP pool has 32,768 of them.
    #[test]
    fn nfr_001_a_device_name_costs_little_memory() {
        assert!(size_of::<Rr>() <= 40, "{} bytes", size_of::<Rr>());
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let data = LocalData::from_device_names([("printer.home.arpa", ip)], 60);
        assert_eq!(data.exact.len(), 2, "the A and the PTR");
        assert!(data.exact.values().all(|v| v.capacity() == 1));
    }

    /// REQ: API-906, DNS-010 (T31.20 AC 4; ADR-1121 point 4) — the managed companion record is built
    /// from the replicated `[[companion]]` entry alone, so every member answers it: an A (and AAAA)
    /// record with a PTR, kept while the companion is disabled, gone with the entry, and none for
    /// an `own` name.
    #[test]
    fn api_906_managed_record_is_answered_with_ptr_and_follows_the_entry() {
        let mut cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[companion]]
id = "xdr"
upstream = "https://xdr.home.example.net"
address = ["192.0.2.30"]
label = "XDR"

[[companion]]
id = "hub"
upstream = "https://hub.home.example.net"
address = ["2001:db8::30"]
label = "Hub"
enabled = false

[[companion]]
id = "own"
upstream = "https://own.home.example.net"
address = ["192.0.2.31"]
record = "own"
label = "Own"
"#,
            )
            .load()
            .unwrap()
            .config;
        cfg.local.auto_ptr = false;
        let (d, report) = LocalData::from_config(&cfg);
        assert!(report.errors.is_empty(), "{:?}", report.errors);

        let a = ask(&d, "xdr.home.example.net", rtype::A).expect("A answered");
        assert_eq!(a.1, vec![(rtype::A, vec![192, 0, 2, 30])]);
        assert!(a.2, "authoritative");
        // The PTR is generated even with `[local] auto_ptr` off.
        let ptr = ask(&d, "30.2.0.192.in-addr.arpa", rtype::PTR).expect("PTR answered");
        assert_eq!(ptr.1.len(), 1);
        // Disabling keeps the record (the companion's own console still needs its name).
        let aaaa = ask(&d, "hub.home.example.net", rtype::AAAA).expect("kept while disabled");
        assert_eq!(aaaa.1.len(), 1);
        // The admin's own name is not the node's to create.
        assert!(ask(&d, "own.home.example.net", rtype::A).is_none());

        // An address change moves the record; removing the entry removes it.
        cfg.companion[0].address = vec!["192.0.2.32".parse().unwrap()];
        let (moved, _) = LocalData::from_config(&cfg);
        let a = ask(&moved, "xdr.home.example.net", rtype::A).unwrap();
        assert_eq!(a.1, vec![(rtype::A, vec![192, 0, 2, 32])]);
        cfg.companion.remove(0);
        let (gone, _) = LocalData::from_config(&cfg);
        assert!(ask(&gone, "xdr.home.example.net", rtype::A).is_none());
    }

    fn granted(records: Option<wrendns_config::name_grant::RecordSet>) -> Config {
        let mut cfg = Config::default();
        cfg.local.device_domain =
            Some(wrendns_config::SafeString::new("home.example.net").unwrap());
        cfg.name_grant = vec![wrendns_config::name_grant::NameGrant {
            findable: false,
            name: "Films".into(),
            calls_from: None,
            id: "films-app".into(),
            label: "films".into(),
            records,
            mac: None,
        }];
        cfg
    }

    /// REQ: API-917, DNS-010 (ADR-1237) - a grant answers its host with a PTR, and its services with the
    /// host as the target; the TXT strings stay apart. Without records it answers nothing.
    #[test]
    fn api_917_a_grant_answers_its_names() {
        use wrendns_config::name_grant::{RecordSet, Service};
        let set = RecordSet {
            addresses: vec![
                "192.0.2.80".parse().unwrap(),
                "2001:db8::80".parse().unwrap(),
            ],
            tcp: Service {
                ports: vec![443],
                txt: vec!["path=/".into(), "v=1".into()],
            },
            udp: Service::default(),
            ttl: 60,
        };
        for auto_ptr in [true, false] {
            let mut cfg = granted(Some(set.clone()));
            cfg.local.auto_ptr = auto_ptr;
            let (d, report) = LocalData::from_config(&cfg);
            assert!(report.errors.is_empty() && report.warnings.is_empty());
            let a = ask(&d, "films.home.example.net", rtype::A).unwrap();
            assert_eq!(a.1, vec![(rtype::A, vec![192, 0, 2, 80])]);
            assert_eq!(
                ask(&d, "films.home.example.net", rtype::AAAA)
                    .unwrap()
                    .1
                    .len(),
                1
            );
            let ptr = ask(&d, "80.2.0.192.in-addr.arpa", rtype::PTR).unwrap();
            let host = NameBuf::from_presentation("films.home.example.net").unwrap();
            assert_eq!(ptr.1, vec![(rtype::PTR, host.as_wire().to_vec())]);
            let srv = ask(&d, "_films-app._tcp.home.example.net", rtype::SRV).unwrap();
            let mut rdata = vec![0, 0, 0, 0, 1, 187];
            rdata.extend_from_slice(host.as_wire());
            assert_eq!(srv.1, vec![(rtype::SRV, rdata)]);
            let txt = ask(&d, "_films-app._tcp.home.example.net", rtype::TXT).unwrap();
            assert_eq!(txt.1, vec![(rtype::TXT, b"\x06path=/\x03v=1".to_vec())]);
            assert!(ask(&d, "_films-app._udp.home.example.net", rtype::SRV).is_none());
        }
        let (none, _) = LocalData::from_config(&granted(None));
        assert!(none.is_empty());
    }

    /// REQ: API-917 - a name that the configuration has too is the configuration's, and then the grant
    /// answers none of its names.
    #[test]
    fn api_917_a_configured_record_wins_over_a_grant() {
        use wrendns_config::name_grant::RecordSet;
        let mut cfg = granted(Some(RecordSet {
            addresses: vec!["192.0.2.80".parse().unwrap()],
            ttl: 60,
            ..RecordSet::default()
        }));
        let own = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[record]]\nname = \"films.home.example.net\"\ntype = \"A\"\nvalue = \"192.0.2.7\"\n",
            )
            .load()
            .unwrap()
            .config;
        cfg.record = own.record;
        let (d, report) = LocalData::from_config(&cfg);
        assert_eq!(report.warnings.len(), 1);
        let a = ask(&d, "films.home.example.net", rtype::A).unwrap();
        assert_eq!(a.1, vec![(rtype::A, vec![192, 0, 2, 7])]);
        assert!(ask(&d, "80.2.0.192.in-addr.arpa", rtype::PTR).is_none());
    }

    /// REQ: API-906, DNS-010 — the one hosts-file rule: what the node answers is what the companion
    /// clash check sees, and unspecified, loopback and non-address lines hold no name.
    #[test]
    fn api_906_hosts_line_rule_is_shared() {
        assert_eq!(hosts_line("  # only a comment"), HostsLine::Skip);
        assert_eq!(hosts_line("0.0.0.0 ads.example.test"), HostsLine::Skip);
        assert_eq!(hosts_line(":: ads.example.test"), HostsLine::Skip);
        assert_eq!(hosts_line("127.0.0.1 localhost"), HostsLine::Skip);
        assert_eq!(hosts_line("not-an-ip a.example.test"), HostsLine::NotIp);
        assert_eq!(
            hosts_line("192.0.2.7 a.example.test b.example.test # note"),
            HostsLine::Entry {
                ip: "192.0.2.7".parse().unwrap(),
                ip_text: "192.0.2.7",
                hosts: vec!["a.example.test", "b.example.test"],
            }
        );
        let mut d = LocalData::default();
        let mut report = LoadReport::default();
        d.add_hosts(
            "192.0.2.7 a.example.test\n0.0.0.0 gone.example.test\nbad b.example.test\n",
            "h",
            60,
            &mut report,
        );
        assert!(ask(&d, "a.example.test", rtype::A).is_some());
        assert!(ask(&d, "gone.example.test", rtype::A).is_none());
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
    }

    /// REQ: DNS-023 (T22.1) — device names become one label each.
    #[test]
    fn dns_023_device_label() {
        let l = |s: &str| device_label(s);
        assert_eq!(l("Kitchen Tablet").as_deref(), Some("kitchen-tablet"));
        assert_eq!(l("Alex's iPhone").as_deref(), Some("alexs-iphone"));
        assert_eq!(l("Alex\u{2019}s iPad").as_deref(), Some("alexs-ipad"));
        assert_eq!(
            l("  --Porch_Light (Shelly)--").as_deref(),
            Some("porch-light-shelly")
        );
        assert_eq!(
            l("shelly1-ABC123.local").as_deref(),
            Some("shelly1-abc123-local")
        );
        assert_eq!(l("Café 2").as_deref(), Some("caf-2"));
        assert_eq!(l("***"), None);
        assert_eq!(l(""), None);
        let long = "a".repeat(70) + " b";
        assert_eq!(l(&long).map(|s| s.len()), Some(63));
        let edge = "a".repeat(62) + " b";
        assert_eq!(
            l(&edge).as_deref(),
            Some("a".repeat(62).as_str()),
            "no trailing hyphen"
        );
    }

    /// REQ: DNS-023 (T22.1) — device names answer A, a PTR for the address, NODATA for other
    /// types, and nothing for names that aren't devices.
    #[test]
    fn dns_023_device_names_answer() {
        let d = LocalData::from_device_names(
            [
                (
                    "kitchen-tablet.home.arpa",
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
                ),
                (
                    "porch-light.home.arpa",
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)),
                ),
            ],
            60,
        );
        assert_eq!(d.len(), 4);
        let (rc, ans, aa) = ask(&d, "Kitchen-Tablet.home.arpa", rtype::A).unwrap();
        assert_eq!((rc, aa), (rcode::NOERROR, true));
        assert_eq!(ans, vec![(rtype::A, vec![192, 0, 2, 21])]);
        let (_, ans, _) = ask(&d, "22.2.0.192.in-addr.arpa", rtype::PTR).unwrap();
        assert_eq!(
            ans[0].1,
            NameBuf::from_presentation("porch-light.home.arpa")
                .unwrap()
                .as_wire()
        );
        let (rc, ans, _) = ask(&d, "porch-light.home.arpa", rtype::AAAA).unwrap();
        assert_eq!(rc, rcode::NOERROR);
        assert!(ans.is_empty(), "NODATA for AAAA");
        assert!(ask(&d, "nas.home.arpa", rtype::A).is_none());
        assert!(LocalData::from_device_names([], 60).is_empty());
    }

    /// REQ: DNS-023 (T24.8) — a device's IPv6 address answers AAAA, its `ip6.arpa` PTR names the
    /// device, and the device's A record is unaffected (NODATA for the other family).
    #[test]
    fn dns_023_device_names_ipv6() {
        let v6: Ipv6Addr = "fd00:1234::21".parse().unwrap();
        let d = LocalData::from_device_names(
            [
                (
                    "kitchen-tablet.home.arpa",
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
                ),
                ("kitchen-tablet.home.arpa", IpAddr::V6(v6)),
            ],
            60,
        );
        // A, AAAA, and one PTR for each address.
        assert_eq!(d.len(), 4);
        let (rc, ans, aa) = ask(&d, "kitchen-tablet.home.arpa", rtype::AAAA).unwrap();
        assert_eq!((rc, aa), (rcode::NOERROR, true));
        assert_eq!(ans, vec![(rtype::AAAA, v6.octets().to_vec())]);
        let (_, ans, _) = ask(&d, "kitchen-tablet.home.arpa", rtype::A).unwrap();
        assert_eq!(ans, vec![(rtype::A, vec![192, 0, 2, 21])]);
        let nibbles: Vec<String> = v6
            .octets()
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .rev()
            .map(|n| format!("{n:x}"))
            .collect();
        let rev = format!("{}.ip6.arpa", nibbles.join("."));
        let (_, ans, _) = ask(&d, &rev, rtype::PTR).unwrap();
        assert_eq!(
            ans[0].1,
            NameBuf::from_presentation("kitchen-tablet.home.arpa")
                .unwrap()
                .as_wire()
        );
    }

    #[test]
    fn dns_010_exact_records_answered_authoritatively() {
        let d = data();
        let (rc, ans, aa) = ask(&d, "NAS.home.arpa", rtype::A).unwrap();
        assert_eq!((rc, aa), (rcode::NOERROR, true));
        assert_eq!(
            ans,
            vec![(rtype::A, Ipv4Addr::new(192, 168, 1, 10).octets().to_vec())]
        );
        let (_, ans, _) = ask(&d, "nas.home.arpa", rtype::AAAA).unwrap();
        assert_eq!(ans[0].0, rtype::AAAA);
        assert!(
            ask(&d, "unknown.home.arpa", rtype::A).is_none(),
            "non-local names fall through"
        );
    }

    #[test]
    fn dns_010_nodata_for_missing_type() {
        let (rc, ans, _) = ask(&data(), "nas.home.arpa", rtype::TXT).unwrap();
        assert_eq!(rc, rcode::NOERROR);
        assert!(ans.is_empty());
    }

    #[test]
    fn dns_010_cname_chased_locally_or_left_to_client() {
        let d = data();
        let (_, ans, _) = ask(&d, "files.home.arpa", rtype::A).unwrap();
        assert_eq!(
            ans.iter().map(|a| a.0).collect::<Vec<_>>(),
            vec![rtype::CNAME, rtype::A]
        );
        let (_, ans, _) = ask(&d, "ext.home.arpa", rtype::A).unwrap();
        assert_eq!(
            ans.iter().map(|a| a.0).collect::<Vec<_>>(),
            vec![rtype::CNAME]
        );
    }

    #[test]
    fn dns_010_wildcards_match_names_below() {
        let d = data();
        assert!(ask(&d, "app.dev.home.arpa", rtype::A).is_some());
        assert!(ask(&d, "a.b.dev.home.arpa", rtype::A).is_some());
        assert!(
            ask(&d, "dev.home.arpa", rtype::A).is_none(),
            "wildcard doesn't match its parent"
        );
    }

    #[test]
    fn dns_010_auto_ptr_mx_srv_txt() {
        let d = data();
        let (_, ans, _) = ask(&d, "10.1.168.192.in-addr.arpa", rtype::PTR).unwrap();
        assert_eq!(
            ans[0].1,
            NameBuf::from_presentation("nas.home.arpa")
                .unwrap()
                .as_wire()
        );
        let v6 = reverse_name("fd00::10".parse().unwrap());
        assert!(v6.display().to_string().ends_with(".0.0.d.f.ip6.arpa"));
        let (_, ans, _) = ask(&d, "home.arpa", rtype::MX).unwrap();
        assert_eq!(&ans[0].1[..2], &10u16.to_be_bytes());
        let (_, ans, _) = ask(&d, "_sip._udp.home.arpa", rtype::SRV).unwrap();
        assert_eq!(&ans[0].1[4..6], &5060u16.to_be_bytes());
        let (_, ans, _) = ask(&d, "home.arpa", rtype::TXT).unwrap();
        assert_eq!(&ans[0].1[1..], b"v=spf1 -all");
    }

    #[test]
    fn dns_010_validation() {
        let mut d = LocalData::default();
        assert!(d.add("x.lan", "A", "not-an-ip", 60).is_err());
        assert!(d.add("x.lan", "BOGUS", "1", 60).is_err());
        assert!(d.add("*", "A", "10.0.0.1", 60).is_err());
        d.add("c.lan", "CNAME", "x.lan", 60).unwrap();
        assert!(
            d.add("c.lan", "A", "10.0.0.1", 60).is_err(),
            "CNAME exclusivity"
        );
        assert!(d.add("x.lan", "SRV", "1 2 notaport t.lan", 60).is_err());
    }

    #[test]
    fn dns_010_hosts_file_import() {
        let mut d = LocalData::default();
        let mut report = LoadReport::default();
        d.add_hosts(
            "# comment\n127.0.0.1 localhost\n0.0.0.0 ads.example\n192.168.1.5 printer printer.lan # trailing\nbogus line\n",
            "hosts",
            120,
            &mut report,
        );
        assert!(ask(&d, "printer", rtype::A).is_some());
        assert!(ask(&d, "printer.lan", rtype::A).is_some());
        assert!(ask(&d, "localhost", rtype::A).is_none(), "loopback skipped");
        assert!(
            ask(&d, "ads.example", rtype::A).is_none(),
            "blocklist-style 0.0.0.0 skipped"
        );
        assert_eq!(report.warnings.len(), 1);
    }
}
