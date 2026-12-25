// SPDX-License-Identifier: AGPL-3.0-or-later
//! `wrendns import unbound FILE...` (REQ: API-903, API-007; T40.10, ADR-1203): turns an
//! `unbound.conf` into WrenDNS configuration, with a report of every option that has no
//! equivalent.
//!
//! Written from Unbound's public manual (`unbound.conf(5)`) alone. The conversion is a pure
//! function of the texts it is given: an `include:` is followed only to another file of the same
//! import, and a path the configuration names (a trust anchor, a certificate) is never opened.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use crate::import::toml_str;
use crate::pihole::{Imported, one_line, slug, toml_array, unique};

/// What a conversion says it read.
pub(crate) const VERSION: &str = "unbound.conf";
/// The most `include:` levels that are followed.
const MAX_DEPTH: usize = 8;
/// The most options one import reads.
const MAX_OPTIONS: usize = 200_000;
/// The largest file that is read.
pub(crate) const MAX_FILE: u64 = 16 << 20;

/// The clauses of `unbound.conf`.
const CLAUSES: &[&str] = &[
    "server",
    "remote-control",
    "stub-zone",
    "forward-zone",
    "auth-zone",
    "view",
    "python",
    "dynlib",
    "dnscrypt",
    "cachedb",
    "redis",
    "ipset",
    "dnstap",
    "rpz",
];

/// Options that need nothing here, and why. Each is counted in the report, not listed.
const NOT_NEEDED: &[&str] = &[
    // Process and threads: WrenDNS sizes itself.
    "num-threads",
    "so-reuseport",
    "msg-cache-slabs",
    "rrset-cache-slabs",
    "infra-cache-slabs",
    "key-cache-slabs",
    "ratelimit-slabs",
    "ip-ratelimit-slabs",
    "outgoing-range",
    "num-queries-per-thread",
    "so-rcvbuf",
    "so-sndbuf",
    "do-daemonize",
    "username",
    "directory",
    "chroot",
    "pidfile",
    "use-syslog",
    "logfile",
    "verbosity",
    "statistics-interval",
    "statistics-cumulative",
    "extended-statistics",
    "log-time-ascii",
    // On here, always.
    "harden-glue",
    "harden-dnssec-stripped",
    "harden-below-nxdomain",
    "harden-referral-path",
    "hide-identity",
    "hide-version",
    "do-ip4",
    "do-udp",
    "do-tcp",
    "root-hints",
    "minimal-responses",
    "rrset-roundrobin",
    "prefetch-key",
    "module-config",
    "unwanted-reply-threshold",
    // The node and the cluster make their own (ADR-1204).
    "cookie-secret",
    "cookie-secret-file",
];

/// One `option: value value` of a clause, where it was read.
#[derive(Debug, Clone)]
struct Opt {
    key: String,
    values: Vec<String>,
    at: String,
}

#[derive(Debug, Default)]
struct Clause {
    name: String,
    opts: Vec<Opt>,
}

impl Clause {
    fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Opt> {
        self.opts.iter().filter(move |o| o.key == key)
    }

    /// The first value of the last `key` (the last one wins in Unbound).
    fn last(&self, key: &str) -> Option<&str> {
        let o = self.opts.iter().rfind(|o| o.key == key)?;
        o.values.first().map(String::as_str)
    }

    fn yes(&self, key: &str) -> bool {
        self.last(key) == Some("yes")
    }
}

/// How many values an option takes.
fn arity(key: &str) -> usize {
    match key {
        "access-control"
        | "access-control-view"
        | "access-control-tag"
        | "interface-action"
        | "interface-view"
        | "interface-tag"
        | "local-zone"
        | "local-zone-tag"
        | "response-ip"
        | "response-ip-data"
        | "response-ip-tag"
        | "outbound-msg-retry"
        | "ratelimit-for-domain"
        | "ratelimit-below-domain"
        | "send-client-subnet-zone"
        | "edns-client-string" => 2,
        "access-control-tag-action" | "access-control-tag-data" | "local-zone-override" => 3,
        _ => 1,
    }
}

/// The words of a file with their line numbers: `#` starts a comment, quotes keep blanks.
fn words(text: &str) -> Vec<(usize, String, bool)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        // A control character would end up in the written TOML.
        let line = line.replace(|c: char| c.is_control(), " ");
        let mut chars = line.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else if c == '#' {
                break;
            } else if c == '"' || c == '\'' {
                chars.next();
                let w: String = chars.by_ref().take_while(|x| *x != c).collect();
                out.push((n + 1, w, true));
            } else {
                let mut w = String::new();
                while let Some(&x) = chars.peek() {
                    // `key:value` without a blank is read as `key: value`; a colon inside an
                    // address or a value stays.
                    if x.is_whitespace() || x == '#' && w.ends_with(':') {
                        break;
                    }
                    w.push(x);
                    chars.next();
                    if x == ':' && w[..w.len() - 1].bytes().all(is_key_byte) && w.contains('-') {
                        break;
                    }
                }
                out.push((n + 1, w, false));
            }
        }
    }
    out
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// The option or clause a word names.
fn key_of(word: &str) -> Option<&str> {
    let k = word.strip_suffix(':')?;
    (k.starts_with(|c: char| c.is_ascii_lowercase()) && k.bytes().all(is_key_byte)).then_some(k)
}

struct Reader<'a> {
    files: &'a BTreeMap<String, String>,
    clauses: Vec<Clause>,
    notes: Vec<String>,
    used: BTreeSet<&'a str>,
    options: usize,
}

impl<'a> Reader<'a> {
    fn read(&mut self, name: &'a str, depth: usize) -> Result<(), String> {
        let Some(text) = self.files.get(name) else {
            return Ok(());
        };
        self.used.insert(name);
        let words = words(text);
        let mut i = 0;
        while let Some((line, word, quoted)) = words.get(i) {
            i += 1;
            let at = format!("{}:{line}", one_line(name));
            let Some(key) = key_of(word).filter(|_| !quoted) else {
                self.notes.push(format!(
                    "{at}: `{}` is not an option; left out",
                    short(word)
                ));
                continue;
            };
            if CLAUSES.contains(&key) {
                self.clauses.push(Clause {
                    name: key.to_owned(),
                    opts: Vec::new(),
                });
                continue;
            }
            // Values run to the next key, at most as many as the option takes.
            let mut values = Vec::new();
            while values.len() < arity(key) {
                match words.get(i) {
                    Some((l, w, q)) if *q || (l == line || key_of(w).is_none()) => {
                        values.push(w.clone());
                        i += 1;
                    }
                    _ => break,
                }
            }
            if matches!(key, "include" | "include-toplevel") {
                self.include(values.first().map_or("", String::as_str), &at, depth)?;
                continue;
            }
            self.options += 1;
            if self.options > MAX_OPTIONS {
                return Err("the configuration has too many options".into());
            }
            if self.clauses.is_empty() {
                self.notes
                    .push(format!("{at}: `{key}` is outside any clause; left out"));
                continue;
            }
            if let Some(c) = self.clauses.last_mut() {
                c.opts.push(Opt {
                    key: key.to_owned(),
                    values,
                    at,
                });
            }
        }
        Ok(())
    }

    /// REQ: API-903 — AC (2), (3): an include is read only when it names files of this import.
    fn include(&mut self, pattern: &str, at: &str, depth: usize) -> Result<(), String> {
        let base = pattern.rsplit('/').next().unwrap_or_default();
        let files = self.files;
        let hits: Vec<&'a str> = files
            .keys()
            .map(String::as_str)
            .filter(|n| glob(base, n) && !self.used.contains(n))
            .collect();
        if hits.is_empty() || depth >= MAX_DEPTH {
            self.notes.push(format!(
                "{at}: include `{}` was not read; add that file to the import",
                short(pattern)
            ));
            return Ok(());
        }
        for n in hits {
            self.read(n, depth + 1)?;
        }
        Ok(())
    }
}

/// `*` and `?` in a file name.
fn glob(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i, j));
            i += 1;
        } else if i < p.len() && (p[i] == b'?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if let Some((s, at)) = star {
            i = s + 1;
            j = at + 1;
            star = Some((s, at + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == b'*')
}

/// A value for the report: one line, not long.
fn short(s: &str) -> String {
    let s = one_line(s);
    if s.chars().count() > 80 {
        s.chars().take(77).chain("...".chars()).collect()
    } else {
        s
    }
}

/// A domain name without its final dot, lowercase (`.` stays the empty name).
fn domain(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether `s` is a name that can stand in a rule and a route as it is.
fn plain(s: &str) -> bool {
    s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.split('.').any(|l| l.is_empty() || l.len() > 63)
}

/// `IP[@port][#name]`, as `forward-addr` and `stub-addr` take it.
fn address(s: &str) -> Option<(IpAddr, Option<u16>, Option<&str>)> {
    let (rest, name) = match s.split_once('#') {
        Some((r, n)) => (r, Some(n).filter(|n| !n.is_empty())),
        None => (s, None),
    };
    let (ip, port) = match rest.split_once('@') {
        Some((i, p)) => (i, Some(p.parse().ok()?)),
        None => (rest, None),
    };
    Some((ip.parse().ok()?, port, name))
}

fn host_port(ip: IpAddr, port: u16) -> String {
    std::net::SocketAddr::new(ip, port).to_string()
}

struct Out {
    top: String,
    upstreams: String,
    groups: String,
    routes: String,
    records: String,
    rules: Vec<String>,
    zones: BTreeMap<String, Vec<String>>,
    notes: Vec<String>,
    names: HashSet<String>,
    nta: Vec<String>,
    /// No forwarder answers for the root: our own resolver is the default upstream.
    resolves: bool,
    /// How many options were understood.
    mapped: usize,
    handled: HashSet<&'static str>,
}

/// Reads exactly the files given on the command line, by their base names; the first is the main
/// one.
///
/// # Errors
/// One can't be read, is too large, or two have the same name.
pub(crate) fn read_files(
    paths: &[std::path::PathBuf],
) -> Result<(BTreeMap<String, String>, String), String> {
    use std::io::Read as _;
    let mut out = BTreeMap::new();
    let mut main = None;
    for p in paths {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| format!("{}: not a file", p.display()))?;
        let mut data = Vec::new();
        std::fs::File::open(p)
            .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut data))
            .map_err(|e| format!("{}: {e}", p.display()))?;
        if data.len() as u64 > MAX_FILE {
            return Err(format!("{}: larger than 16 MiB", p.display()));
        }
        main.get_or_insert_with(|| name.clone());
        let text = String::from_utf8_lossy(&data).into_owned();
        if out.insert(name, text).is_some() {
            return Err(format!("{}: another file has the same name", p.display()));
        }
    }
    Ok((out, main.ok_or("no file given")?))
}

/// Converts `files` (name to text); `main` is the one to begin with.
///
/// # Errors
/// `main` is not an `unbound.conf`.
pub(crate) fn convert(
    files: &BTreeMap<String, String>,
    main: &str,
    source: &str,
) -> Result<Imported, String> {
    let (name, _) = files
        .get_key_value(main)
        .ok_or("the import has no main file")?;
    let mut r = Reader {
        files,
        clauses: Vec::new(),
        notes: Vec::new(),
        used: BTreeSet::new(),
        options: 0,
    };
    r.read(name, 0)?;
    if r.clauses.is_empty() {
        return Err("no `server:`, `forward-zone:` or other clause of an unbound.conf".into());
    }
    for n in files.keys().filter(|n| !r.used.contains(n.as_str())) {
        r.notes.push(format!(
            "{}: not included by {}; left out",
            one_line(n),
            one_line(main)
        ));
    }
    // Several `server:` clauses are one.
    let mut server = Clause::default();
    let mut others = Vec::new();
    for c in r.clauses {
        if c.name == "server" {
            server.opts.extend(c.opts);
        } else {
            others.push(c);
        }
    }
    let mut o = Out {
        top: String::new(),
        upstreams: String::new(),
        groups: String::new(),
        routes: String::new(),
        records: String::new(),
        rules: Vec::new(),
        zones: BTreeMap::new(),
        notes: r.notes,
        names: HashSet::new(),
        nta: Vec::new(),
        resolves: false,
        mapped: 0,
        handled: HashSet::new(),
    };
    o.upstreams(&server, &others);
    o.local(&server);
    o.edns(&server);
    o.dnssec(&server);
    o.cache(&server);
    o.access(&server);
    o.rebinding(&server);
    o.rest(&server, &others);
    Ok(o.finish(source))
}

impl Out {
    /// Marks an option as dealt with, however often it appears.
    fn take(&mut self, server: &Clause, key: &'static str) {
        self.handled.insert(key);
        self.mapped += server.all(key).count();
    }

    fn note(&mut self, o: &Opt, why: &str) {
        // REQ: API-903 — the notes are in the preview and in the written file: no secret in them.
        let value = if o.key.contains("secret") || o.key.contains("password") {
            "(not shown)".to_owned()
        } else {
            short(&o.values.join(" "))
        };
        self.notes
            .push(format!("{}: {} {value}: {why}", o.at, o.key));
    }

    /// The options of our own resolver, from the `server:` clause.
    fn recursive(server: &Clause) -> String {
        let mut s = String::new();
        for (key, field, default) in [
            ("qname-minimisation", "qname_minimization", true),
            ("use-caps-for-id", "case_randomization", false),
        ] {
            if let Some(v) = server.last(key)
                && (v == "yes") != default
            {
                let _ = writeln!(s, "{field} = {}", v == "yes");
            }
        }
        // `do-ip6` is on in Unbound unless it is turned off; ours needs an IPv6 route.
        if server.yes("do-ip6") {
            s.push_str("ipv6 = true\n");
        }
        if server.last("do-not-query-localhost") == Some("no") {
            s.push_str("allow_local_servers = true\n");
        }
        s
    }

    fn upstreams(&mut self, server: &Clause, others: &[Clause]) {
        for k in [
            "qname-minimisation",
            "use-caps-for-id",
            "do-ip6",
            "do-not-query-localhost",
        ] {
            self.take(server, k);
        }
        let options = Self::recursive(server);
        let tls_everywhere = server.yes("tls-upstream") || server.yes("ssl-upstream");
        self.take(server, "tls-upstream");
        self.take(server, "ssl-upstream");
        let mut default = false;
        for c in others.iter().filter(|c| c.name == "forward-zone") {
            default |= self.forward(c, tls_everywhere) == Some(true);
        }
        for c in others.iter().filter(|c| c.name == "stub-zone") {
            self.stub(c, &options);
        }
        self.resolves = !default;
        if !default {
            // No forwarder for the root: Unbound resolves from the root servers itself.
            self.upstreams
                .push_str("\n[[upstream]]\nname = \"unbound-recursive\"\nurl = \"recursive://\"\n");
            let options = options
                + if root_copy(others) {
                    "local_root = true\n"
                } else {
                    ""
                };
            if !options.is_empty() {
                let _ = write!(self.upstreams, "[upstream.recursive]\n{options}");
            }
            self.groups.push_str(
                "\n[[upstream_group]]\nname = \"default\"\nmembers = [\"unbound-recursive\"]\n",
            );
        }
    }

    /// A forward zone; `Some(true)` when it is the root's (the default upstreams).
    fn forward(&mut self, c: &Clause, tls_everywhere: bool) -> Option<bool> {
        let Some(name) = c
            .last("name")
            .map(domain)
            .filter(|n| n.is_empty() || plain(n))
        else {
            self.notes
                .push("a forward-zone without a usable name was left out".into());
            return None;
        };
        let shown = if name.is_empty() { "." } else { &name };
        let tls = tls_everywhere || c.yes("forward-tls-upstream") || c.yes("forward-ssl-upstream");
        let tcp = c.yes("forward-tcp-upstream");
        let base = if name.is_empty() {
            "unbound".to_owned()
        } else {
            format!("unbound-forward-{}", slug(&name, 40))
        };
        let base = unique(&base, &mut self.names);
        let mut members = Vec::new();
        for o in &c.opts {
            match o.key.as_str() {
                "forward-addr" => {
                    self.mapped += 1;
                    let Some((ip, port, sni)) = o.values.first().and_then(|v| address(v)) else {
                        self.note(o, "not an address; left out");
                        continue;
                    };
                    let (scheme, usual) = match (tls, tcp) {
                        (true, _) => ("tls", 853),
                        (false, true) => ("tcp", 53),
                        _ => ("udp", 53),
                    };
                    let up = format!("{base}-{}", members.len() + 1);
                    let url = format!("{scheme}://{}", host_port(ip, port.unwrap_or(usual)));
                    let _ = write!(
                        self.upstreams,
                        "\n[[upstream]]\nname = {}\nurl = {}\n",
                        toml_str(&up),
                        toml_str(&url)
                    );
                    match (tls, sni) {
                        (true, Some(n)) => {
                            let _ = writeln!(self.upstreams, "tls_server_name = {}", toml_str(n));
                        }
                        // Unbound then takes any certificate; WrenDNS checks it for the address.
                        (true, None) => self.note(
                            o,
                            "no name after `#`, so the certificate is checked for the address; add `tls_server_name` if the upstream fails",
                        ),
                        _ => {}
                    }
                    members.push(up);
                }
                "name" | "forward-tls-upstream" | "forward-ssl-upstream"
                | "forward-tcp-upstream" => self.mapped += 1,
                "forward-host" => self.note(o, "give the server's IP address instead"),
                "forward-first" if o.values.first().is_some_and(|v| v == "no") => self.mapped += 1,
                "forward-first" => self.note(
                    o,
                    "not imported: add a `recursive://` upstream to the group with `strategy = \"failover\"` for the same effect",
                ),
                _ => self.note(o, "no equivalent"),
            }
        }
        if members.is_empty() {
            self.notes
                .push(format!("forward-zone {shown}: no usable server; left out"));
            return None;
        }
        let group = if name.is_empty() { "default" } else { &base };
        let _ = write!(
            self.groups,
            "\n[[upstream_group]]\nname = {}\nmembers = {}\nstrategy = \"fastest\"\n",
            toml_str(group),
            toml_array(&members)
        );
        if !name.is_empty() {
            self.route(&name, group);
        }
        Some(name.is_empty())
    }

    fn route(&mut self, name: &str, group: &str) {
        let _ = write!(
            self.routes,
            "\n[[route]]\nmatch_suffix = [{}]\nupstream_group = {}\n",
            toml_str(name),
            toml_str(group)
        );
    }

    fn stub(&mut self, c: &Clause, options: &str) {
        let Some(name) = c.last("name").map(domain).filter(|n| plain(n)) else {
            self.notes.push(
                "a stub-zone without a usable name, or for the root, was left out (WrenDNS has the root servers built in)"
                    .into(),
            );
            return;
        };
        let mut servers = Vec::new();
        let mut local = false;
        for o in &c.opts {
            match o.key.as_str() {
                "stub-addr" => match o.values.first().and_then(|v| address(v)) {
                    Some((ip, None | Some(53), _)) => {
                        self.mapped += 1;
                        local |= wrendns_upstream::is_local_address(ip);
                        servers.push(ip.to_string());
                    }
                    Some(_) => self.note(o, "a stub server is asked on port 53 only; left out"),
                    None => self.note(o, "not an address; left out"),
                },
                "name" => self.mapped += 1,
                "stub-host" => self.note(o, "give the server's IP address instead"),
                "stub-prime" | "stub-first" if o.values.first().is_some_and(|v| v == "no") => {
                    self.mapped += 1;
                }
                _ => self.note(o, "no equivalent"),
            }
        }
        if servers.is_empty() {
            self.notes
                .push(format!("stub-zone {name}: no usable server; left out"));
            return;
        }
        let up = unique(
            &format!("unbound-stub-{}", slug(&name, 40)),
            &mut self.names,
        );
        let mut options = options.replace("allow_local_servers = true\n", "");
        if local {
            options.push_str("allow_local_servers = true\n");
            self.notes.push(format!(
                "stub-zone {name}: a server is on this machine, so the import lets this upstream ask it"
            ));
        }
        let _ = write!(
            self.upstreams,
            "\n[[upstream]]\nname = {}\nurl = \"recursive://\"\n[upstream.recursive]\nstub_zone = {}\nstub_servers = {}\n{options}",
            toml_str(&up),
            toml_str(&name),
            toml_array(&servers)
        );
        let _ = write!(
            self.groups,
            "\n[[upstream_group]]\nname = {}\nmembers = [{}]\n",
            toml_str(&up),
            toml_str(&up)
        );
        self.route(&name, &up);
    }

    /// `local-zone`, `local-data` and `local-data-ptr`.
    fn local(&mut self, server: &Clause) {
        for k in ["local-zone", "local-data", "local-data-ptr"] {
            self.take(server, k);
        }
        let mut kinds: BTreeMap<String, (&Opt, &str)> = BTreeMap::new();
        for o in server.all("local-zone") {
            let [name, kind] = &o.values[..] else {
                self.note(o, "needs a name and a type; left out");
                continue;
            };
            let zone = domain(name);
            if !zone.is_empty() && !plain(&zone) {
                self.note(o, "not a usable name; left out");
                continue;
            }
            kinds.insert(zone, (o, kind));
        }
        // The zone a name is in: the deepest one at or above it.
        let zone_of = |name: &str| {
            let mut at = name;
            loop {
                if let Some((z, (_, kind))) = kinds.get_key_value(at) {
                    return Some((z.clone(), *kind));
                }
                at = at.split_once('.')?.1;
            }
        };
        let mut redirected = HashSet::new();
        let mut records = Vec::new();
        for o in server.all("local-data") {
            let im = crate::import::parse_zone(&o.values.join(" "), None);
            if im.records.is_empty() {
                self.note(
                    o,
                    "a record type WrenDNS does not serve, or not a record; left out",
                );
            }
            records.extend(im.records.into_iter().map(|r| (o, r)));
        }
        for o in server.all("local-data-ptr") {
            // `IP [TTL] name`
            let text = o.values.join(" ");
            let mut w = text.split_whitespace();
            let ip = w.next().and_then(|i| i.parse::<IpAddr>().ok());
            let (Some(ip), Some(name)) = (ip, w.last()) else {
                self.note(o, "needs an address and a name; left out");
                continue;
            };
            let rec = crate::import::Record {
                name: reverse(ip),
                rtype: "PTR".into(),
                value: domain(name),
                ttl: text.split_whitespace().nth(1).and_then(|t| t.parse().ok()),
            };
            records.push((o, rec));
        }
        for (o, r) in records {
            match zone_of(&r.name) {
                // Every name under the zone gets the zone's own address.
                Some((zone, "redirect")) if zone == r.name => {
                    if matches!(r.rtype.as_str(), "A" | "AAAA" | "CNAME") {
                        self.rules.push(format!(
                            "||{zone}^$dnsrewrite=NOERROR;{};{}",
                            r.rtype, r.value
                        ));
                        redirected.insert(zone);
                    } else {
                        self.note(
                            o,
                            "a redirect zone carries addresses and aliases only; left out",
                        );
                    }
                }
                // A static zone answers NXDOMAIN for the names it does not hold.
                Some((zone, "static")) if !zone.is_empty() => {
                    let line = record_toml("[[zone.record]]", &r);
                    self.zones.entry(zone).or_default().push(line);
                }
                Some((
                    _,
                    "always_nxdomain" | "always_refuse" | "always_nodata" | "always_null",
                )) => {
                    self.note(o, "its local-zone answers before this record; left out");
                }
                _ => self.records.push_str(&record_toml("[[record]]", &r)),
            }
        }
        self.zone_rules(&kinds, &redirected);
    }

    /// What each `local-zone` answers itself.
    fn zone_rules(&mut self, kinds: &BTreeMap<String, (&Opt, &str)>, redirected: &HashSet<String>) {
        for (zone, (o, kind)) in kinds {
            if zone.is_empty() {
                self.note(o, "a local-zone for the root is not imported");
                continue;
            }
            let rule = |answer: &str| format!("||{zone}^$dnsrewrite={answer}");
            match *kind {
                "static" => {
                    self.zones.entry(zone.clone()).or_default();
                }
                "always_nxdomain" => self.rules.push(rule("NXDOMAIN;;")),
                "refuse" | "always_refuse" => self.rules.push(rule("REFUSED")),
                // WrenDNS never leaves a client without an answer: the closest is a refusal.
                "deny" | "always_deny" => {
                    self.rules.push(rule("REFUSED"));
                    self.note(o, "answered REFUSED instead of silence");
                }
                "always_null" => self.rules.push(format!("||{zone}^")),
                "always_nodata" => self.rules.push(rule("NOERROR;;")),
                "redirect" if redirected.contains(zone) => {}
                "redirect" => self.note(o, "a redirect zone without an address; left out"),
                // Only their local-data matters, which is imported as records.
                "transparent" | "typetransparent" | "nodefault" | "always_transparent" => {}
                _ => self.note(o, "no equivalent for this type"),
            }
        }
    }

    /// REQ: DNS-908 — cookies, padding and keepalive in answers. Unbound has a switch for the
    /// padding of answers and one for that of queries; here one does both.
    fn edns(&mut self, server: &Clause) {
        let mut s = String::new();
        for (key, field) in [
            ("answer-cookie", "cookies"),
            ("edns-tcp-keepalive", "keepalive"),
        ] {
            self.take(server, key);
            if server.yes(key) {
                let _ = writeln!(s, "{field} = true");
            }
        }
        let pads = ["pad-responses", "pad-queries"];
        for key in pads {
            self.take(server, key);
        }
        if pads.iter().any(|k| server.yes(k)) {
            s.push_str("padding = true\n");
            for key in pads.into_iter().filter(|k| server.last(k) == Some("no")) {
                if let Some(o) = server.all(key).last() {
                    self.note(
                        o,
                        "one switch pads answers and queries here, and the other is on",
                    );
                }
            }
        }
        self.section("edns", &s);
    }

    fn dnssec(&mut self, server: &Clause) {
        for k in [
            "domain-insecure",
            "val-permissive-mode",
            "aggressive-nsec",
            "trust-anchor-file",
            "auto-trust-anchor-file",
        ] {
            self.take(server, k);
        }
        self.nta = server
            .all("domain-insecure")
            .filter_map(|o| o.values.first().map(|v| domain(v)))
            .filter(|n| plain(n))
            .collect();
        let auto = server
            .last("auto-trust-anchor-file")
            .is_some_and(|v| !v.is_empty());
        let file = server.last("trust-anchor-file").filter(|v| !v.is_empty());
        let any = auto || file.is_some() || server.all("trust-anchor").next().is_some();
        let validates = server
            .last("module-config")
            .is_none_or(|m| m.contains("validator"));
        let mut s = String::new();
        if any && validates {
            let mode = if server.yes("val-permissive-mode") {
                "permissive"
            } else {
                "validate"
            };
            let _ = writeln!(s, "mode = \"{mode}\"");
        }
        if auto {
            self.notes.push(
                "auto-trust-anchor-file: not needed, WrenDNS has the root keys built in and follows their changes (RFC 5011)"
                    .into(),
            );
        } else if let Some(f) = file {
            let _ = writeln!(s, "trust_anchors_file = {}", toml_str(f));
            self.notes.push(format!(
                "trust-anchor-file: WrenDNS will read `{}` on this machine; remove the line to use the built-in root keys, which follow the root's changes",
                short(f)
            ));
        }
        if !self.nta.is_empty() {
            let _ = writeln!(s, "negative_trust_anchors = {}", toml_array(&self.nta));
        }
        if server.last("aggressive-nsec") == Some("no") {
            s.push_str("aggressive_nsec = false\n");
        }
        self.section("dnssec", &s);
    }

    fn cache(&mut self, server: &Clause) {
        for k in [
            "cache-min-ttl",
            "cache-max-ttl",
            "cache-max-negative-ttl",
            "prefetch",
            "serve-expired",
            "serve-expired-ttl",
            "serve-expired-reply-ttl",
            "serve-expired-client-timeout",
            "msg-cache-size",
            "rrset-cache-size",
        ] {
            self.take(server, k);
        }
        let mut s = String::new();
        for (key, field) in [
            ("cache-min-ttl", "min_ttl"),
            ("cache-max-ttl", "max_ttl"),
            ("cache-max-negative-ttl", "negative_ttl_max"),
            ("serve-expired-reply-ttl", "stale_answer_ttl"),
            (
                "serve-expired-client-timeout",
                "stale_answer_client_timeout_ms",
            ),
        ] {
            if let Some(o) = server.all(key).last() {
                match o.values.first().and_then(|v| v.parse::<u32>().ok()) {
                    Some(n) => {
                        let _ = writeln!(s, "{field} = {n}");
                    }
                    None => self.note(o, "not a number; left out"),
                }
            }
        }
        // Zero in Unbound means no limit; ours is a time.
        match server
            .last("serve-expired-ttl")
            .and_then(|v| v.parse::<u32>().ok())
        {
            Some(0) => self
                .notes
                .push("serve-expired-ttl 0 (no limit): WrenDNS keeps its own limit".into()),
            Some(n) => {
                let _ = writeln!(s, "stale_max_age = {n}");
            }
            None => {}
        }
        // Both are off in Unbound unless they are turned on, and on here.
        for (key, field) in [("prefetch", "prefetch"), ("serve-expired", "serve_stale")] {
            match server.last(key) {
                Some(v) => {
                    let _ = writeln!(s, "{field} = {}", v == "yes");
                }
                None => self.notes.push(format!(
                    "{key} is not set (off in Unbound); it stays on here"
                )),
            }
        }
        let size = |k: &str| server.last(k).and_then(bytes);
        if let (Some(a), b) | (None, b @ Some(a)) =
            (size("msg-cache-size"), size("rrset-cache-size"))
        {
            let total =
                a.saturating_add(b.filter(|_| size("msg-cache-size").is_some()).unwrap_or(0));
            let _ = writeln!(s, "max_bytes = \"{}MiB\"", (total >> 20).max(1));
        }
        self.section("cache", &s);
    }

    fn access(&mut self, server: &Clause) {
        self.take(server, "access-control");
        let mut allows = Vec::new();
        let mut refused = Vec::new();
        for o in server.all("access-control") {
            let [net, action] = &o.values[..] else {
                self.note(o, "needs a network and an action; left out");
                continue;
            };
            let Some(net) = network(net).as_deref().and_then(Net::parse) else {
                self.note(o, "not a network; left out");
                continue;
            };
            match action.as_str() {
                "allow" | "allow_snoop" | "allow_setrd" | "allow_cookie" => allows.push((o, net)),
                "deny" | "refuse" | "deny_non_local" | "refuse_non_local" => refused.push(net),
                // Not understood, so nobody in that network is let in.
                _ => {
                    self.note(o, "no equivalent for this action; read as a refusal");
                    refused.push(net);
                }
            }
        }
        // REQ: API-903 — In Unbound the most specific network decides. `allowed_networks` can
        // only allow, so a refused network inside an allowed one is cut out of it.
        let everyone = allows.iter().any(|(_, n)| n.len == 0);
        let mut allowed: Vec<String> = Vec::new();
        for (o, net) in allows {
            let Some(parts) = net.without(&refused) else {
                self.note(
                    o,
                    "too many refused networks inside it; left out, so these clients are refused",
                );
                continue;
            };
            for p in parts {
                let p = p.to_string();
                if !allowed.contains(&p) {
                    allowed.push(p);
                }
            }
        }
        if server.all("access-control").next().is_none() {
            self.notes.push(
                "access-control is not set (Unbound then answers this machine only); `[access]` keeps its default, every private network"
                    .into(),
            );
            return;
        }
        // Unbound always answers its own machine, unless it is told not to.
        for l in ["127.0.0.0/8", "::1/128"] {
            if !allowed.iter().any(|a| a == l)
                && !Net::parse(l).is_none_or(|l| refused.iter().any(|r| l.contains(*r)))
            {
                allowed.push(l.to_owned());
            }
        }
        if allowed.is_empty() {
            self.notes.push(
                "access-control allows nobody; `[access]` is left out, set it yourself".into(),
            );
            return;
        }
        if everyone {
            self.notes.push(
                "access-control allows every address: on a node the Internet can reach, that is an open resolver"
                    .into(),
            );
        }
        let s = format!("allowed_networks = {}\n", toml_array(&allowed));
        self.section("access", &s);
    }

    /// `private-address` and `private-domain`: DNS rebinding protection.
    fn rebinding(&mut self, server: &Clause) {
        self.take(server, "private-address");
        self.take(server, "private-domain");
        if server.all("private-address").next().is_none() {
            return;
        }
        let allow: Vec<String> = server
            .all("private-domain")
            .filter_map(|o| o.values.first().map(|v| domain(v)))
            .filter(|n| plain(n))
            .collect();
        self.groups
            .push_str("\n[[group]]\nname = \"default\"\nrebinding_protection = true\n");
        if !allow.is_empty() {
            let _ = writeln!(self.groups, "rebinding_allow = {}", toml_array(&allow));
        }
        for o in server.all("private-address") {
            let listed = o.values.first().and_then(|v| network(v));
            let covered = listed
                .as_deref()
                .and_then(|n| n.split('/').next()?.parse::<IpAddr>().ok())
                .is_some_and(|ip| {
                    wrendns_upstream::is_private_address(ip)
                        || wrendns_upstream::is_local_address(ip)
                });
            if !covered {
                self.note(
                    o,
                    "rebinding protection covers private and local addresses only; use `block_answer_ips` in the group for this one",
                );
            }
        }
    }

    /// What is left: counted when nothing is needed, listed when there is no equivalent.
    fn rest(&mut self, server: &Clause, others: &[Clause]) {
        let mut silent = 0;
        for o in &server.opts {
            if self.handled.contains(o.key.as_str()) {
                continue;
            }
            if NOT_NEEDED.contains(&o.key.as_str()) {
                silent += 1;
                continue;
            }
            let why = match o.key.as_str() {
                "interface" | "port" | "ip-address" => {
                    "listeners are the node's own settings: see `[[listen]]`"
                }
                "trust-anchor" | "trusted-keys-file" => {
                    "put the root's keys in a file and set `[dnssec] trust_anchors_file`"
                }
                "ip-ratelimit" | "ratelimit" => "see `[ratelimit]`: queries per client and window",
                "tls-service-key" | "tls-service-pem" | "ssl-service-key" | "ssl-service-pem" => {
                    "see the encrypted listeners (DoT, DoH, DoQ)"
                }
                "log-queries" | "log-replies" => "see the query log",
                "outgoing-interface" => "set `source` on the upstream",
                "edns-buffer-size" => "see `[dns] edns_payload`",
                "edns-tcp-keepalive-timeout" => "an idle connection stays open for 10 seconds here",
                "pad-responses-block-size" | "pad-queries-block-size" => {
                    "the block sizes are those of RFC 8467 here, 468 and 128 bytes"
                }
                _ => "no equivalent",
            };
            self.note(o, why);
        }
        if silent > 0 {
            self.notes.push(format!(
                "{silent} options need nothing here (threads, logging, hardening that is always on)"
            ));
        }
        for c in others {
            if matches!(c.name.as_str(), "forward-zone" | "stub-zone") {
                continue;
            }
            // REQ: DNS-909 — the local copy of the root zone, for our own resolver only.
            if is_root_copy(c) {
                self.notes.push(if self.resolves {
                    "auth-zone .: a verified copy of the root zone (`local_root`), fetched from the root servers that offer it, not from the sources named here; without a good copy the root servers are asked, and clients are not served the zone".into()
                } else {
                    "auth-zone .: not imported; every query goes to the forwarders, which ask the root themselves".into()
                });
                continue;
            }
            let why = match c.name.as_str() {
                "auth-zone" => "see `[[zone]]` with a zone file",
                "rpz" => "add the zone as a list with `format = \"rpz\"`",
                "view" => "see groups",
                "remote-control" => "WrenDNS has its web UI and API",
                "dnstap" => "see `[telemetry.dnstap]`",
                _ => "no equivalent",
            };
            let name = c.last("name").map(short).unwrap_or_default();
            self.notes
                .push(format!("clause {} {name}: not imported; {why}", c.name));
        }
    }

    fn section(&mut self, name: &str, body: &str) {
        if !body.is_empty() {
            let _ = write!(self.top, "\n[{name}]\n{body}");
        }
    }

    fn finish(self, source: &str) -> Imported {
        let mut t = format!(
            "# Imported from {} (Unbound) by `wrendns import unbound`.\n",
            one_line(source)
        );
        for n in &self.notes {
            let _ = writeln!(t, "# - {}", one_line(n));
        }
        t.push_str(&self.top);
        t.push_str(&self.upstreams);
        t.push_str(&self.groups);
        t.push_str(&self.routes);
        t.push_str(&self.records);
        for (zone, records) in &self.zones {
            let _ = write!(t, "\n[[zone]]\nname = {}\n", toml_str(zone));
            for r in records {
                t.push_str(r);
            }
        }
        if !self.rules.is_empty() {
            let _ = write!(
                t,
                "\n[[list]]\nname = \"unbound-local-zones\"\nrules = {}\n",
                toml_array(&self.rules)
            );
        }
        Imported {
            counts: format!(
                "{} options imported, {} to look at",
                self.mapped,
                self.notes.len()
            ),
            toml: t,
            version: VERSION,
            notes: self.notes,
            samples: Vec::new(),
        }
    }
}

/// Whether `c` is an `auth-zone` for the root that Unbound's own lookups use (`for-upstream`, on
/// unless it is turned off).
fn is_root_copy(c: &Clause) -> bool {
    c.name == "auth-zone"
        && c.last("name").is_some_and(|n| domain(n).is_empty())
        && c.last("for-upstream") != Some("no")
}

fn root_copy(others: &[Clause]) -> bool {
    others.iter().any(is_root_copy)
}

fn record_toml(table: &str, r: &crate::import::Record) -> String {
    let mut s = format!(
        "\n{table}\nname = {}\ntype = {}\nvalue = {}\n",
        toml_str(&r.name),
        toml_str(&r.rtype),
        toml_str(&r.value)
    );
    if let Some(ttl) = r.ttl {
        let _ = writeln!(s, "ttl = {ttl}");
    }
    s
}

/// The reverse name of an address.
fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let [a, b, c, d] = a.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(a) => {
            let mut s = String::new();
            for b in a.octets().iter().rev() {
                let _ = write!(s, "{:x}.{:x}.", b & 15, b >> 4);
            }
            s + "ip6.arpa"
        }
    }
}

/// `net[/len]` as a network, when it is one.
fn network(s: &str) -> Option<String> {
    let s = if s.contains('/') {
        s.to_owned()
    } else {
        let ip: IpAddr = s.parse().ok()?;
        format!("{s}/{}", if ip.is_ipv4() { 32 } else { 128 })
    };
    wrendns_config::Cidr::parse(&s).ok().map(|_| s)
}

/// The most networks one allowed network is cut into.
const MAX_PARTS: usize = 1_000;

/// An IP network that can be cut into smaller ones.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Net {
    v6: bool,
    /// The first address, in the low 32 bits for IPv4.
    base: u128,
    len: u32,
}

impl Net {
    fn parse(s: &str) -> Option<Self> {
        let (ip, len) = s.split_once('/')?;
        let (v6, base) = match ip.parse().ok()? {
            IpAddr::V4(a) => (false, u128::from(u32::from(a))),
            IpAddr::V6(a) => (true, u128::from(a)),
        };
        let mut net = Self {
            v6,
            base,
            len: len.parse().ok()?,
        };
        net.base &= !net.host_mask()?;
        Some(net)
    }

    fn host_mask(self) -> Option<u128> {
        let host = if self.v6 { 128u32 } else { 32 }.checked_sub(self.len)?;
        Some(u128::MAX.checked_shr(128 - host).unwrap_or(0))
    }

    fn contains(self, other: Self) -> bool {
        self.v6 == other.v6
            && self.len <= other.len
            && self
                .host_mask()
                .is_some_and(|m| other.base & !m == self.base)
    }

    /// This network without those of `cut` that lie in it, or `None` when that takes too many
    /// networks to say.
    fn without(self, cut: &[Self]) -> Option<Vec<Self>> {
        let mut parts = vec![self];
        for c in cut.iter().filter(|c| self.contains(**c)) {
            let mut next = Vec::with_capacity(parts.len());
            for p in parts {
                if c.contains(p) {
                    continue;
                }
                let mut p = p;
                // Halve the part that holds `c`, keep the other half, until `c` is left.
                while p.contains(*c) && p != *c {
                    p.len += 1;
                    let bit = p.host_mask()? + 1;
                    let (low, high) = (
                        p,
                        Self {
                            base: p.base | bit,
                            ..p
                        },
                    );
                    let (keep, inner) = if high.contains(*c) {
                        (low, high)
                    } else {
                        (high, low)
                    };
                    next.push(keep);
                    p = inner;
                }
                if p != *c {
                    next.push(p);
                }
            }
            if next.len() > MAX_PARTS {
                return None;
            }
            parts = next;
        }
        Some(parts)
    }
}

impl std::fmt::Display for Net {
    #[allow(clippy::cast_possible_truncation)] // an IPv4 base has 32 bits
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ip = if self.v6 {
            IpAddr::from(self.base.to_be_bytes())
        } else {
            IpAddr::from((self.base as u32).to_be_bytes())
        };
        write!(f, "{ip}/{}", self.len)
    }
}

/// A size as Unbound writes it: `4194304`, `50m`, `1g`.
fn bytes(s: &str) -> Option<u64> {
    let s = s.to_ascii_lowercase();
    let (n, shift) = match s.strip_suffix(['k', 'm', 'g']) {
        Some(n) => (
            n,
            match s.as_bytes().last()? {
                b'k' => 10,
                b'm' => 20,
                _ => 30,
            },
        ),
        None => (s.as_str(), 0),
    };
    n.parse::<u64>().ok()?.checked_mul(1 << shift)
}

#[cfg(test)]
mod tests;
