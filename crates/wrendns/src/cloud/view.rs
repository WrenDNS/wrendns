// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4; ADR-1176, ADR-1191) — the cloud view: what the primary tells
//! the cloud about the filtering policy in force. This module only makes it. It reads no file, sends
//! nothing and signs nothing.
//!
//! **What may leave is listed, not what may not.** Each configuration type that the view is made from
//! is taken apart field by field, without `..`: a new field does not compile until somebody has decided
//! here whether it leaves the house.
//!
//! **An omission only takes away.** What the view may not carry is left out and counted, with the
//! groups that it touches and never with the name or address itself. A rule or a schedule that has
//! nothing left is left out whole, because an empty list of devices would mean everyone.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use serde_json::{Value, json};
use wrendns_config::device_key::KeySecret;
use wrendns_config::{
    BlockMode, Cidr, ClientConfig, Config, FilterConfig, FilterList, GroupConfig, RuleConfig,
    SafeString, ScheduleAction, ScheduleConfig, SpecialConfig, categories, safesearch, services,
};
use wrendns_tunnel::cloud::{
    CloudViewSigned, Omitted, Owner, SafeSearchEngine, VIEW_FORMAT, VIEW_REVISION, ViewDevice,
    ViewEntry, ViewKey, ViewList, canonical_json,
};

/// The codes of `omitted` (§6.4 "What is left out, and how it is said").
pub(crate) mod code {
    pub(crate) const ADDRESS_MATCH: &str = "address_match";
    pub(crate) const PRIVATE_ADDRESS: &str = "private_address";
    pub(crate) const INTERNAL_NAME: &str = "internal_name";
    pub(crate) const LIST_NOT_SHARED: &str = "list_not_shared";
    pub(crate) const LIST_UNAVAILABLE: &str = "list_unavailable";
    /// REQ: CLD-924 (ADR-1192 point 9) — it may not be passed on, whoever ticks it.
    pub(crate) const LIST_LICENCE: &str = "list_licence";
    pub(crate) const CLIENT_NAME_RULE: &str = "client_name_rule";
}

/// The source text of a list as this node holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) sha256: [u8; 32],
    pub(crate) size: u64,
    /// It has rules for a device's name, which the cloud cannot match.
    pub(crate) client_rules: bool,
}

/// What the view is made from, besides the configuration.
pub(crate) struct Inputs<'a> {
    pub(crate) owner: &'a Owner,
    /// (`generation`, `epoch`, `seq`).
    pub(crate) order: (u64, u64, u64),
    pub(crate) now: u64,
    pub(crate) node_version: &'a str,
    /// The node's own zone, as an IANA name.
    pub(crate) timezone: &'a str,
    pub(crate) privacy_level: u8,
    /// By list name, as the compiler names them (`svc-` and `cat-` lists too).
    pub(crate) sources: &'a HashMap<String, Source>,
    /// The entries that came through the API, as (`kind`, `name`); every other one is a file's.
    pub(crate) from_api: &'a HashSet<(&'static str, String)>,
}

/// What was left out, by (`kind`, `code`): how many, and the groups it touches.
#[derive(Default)]
struct Left(BTreeMap<(&'static str, &'static str), (u32, BTreeSet<String>)>);

impl Left {
    fn add<S: ToString>(
        &mut self,
        kind: &'static str,
        code: &'static str,
        groups: impl IntoIterator<Item = S>,
    ) {
        let e = self.0.entry((kind, code)).or_default();
        e.0 = e.0.saturating_add(1);
        e.1.extend(groups.into_iter().map(|g| g.to_string()));
    }
}

/// Which names are the owner's own: they mean nothing away from home, and stay there.
pub(crate) struct Internal(Vec<String>);

/// Local-only domains (RFC 6762, RFC 6761, RFC 8375, RFC 7686 and ICANN's `internal`), and those that
/// home routers use.
const LOCAL: &[&str] = &[
    "local",
    "localhost",
    "localdomain",
    "internal",
    "intranet",
    "private",
    "corp",
    "home",
    "lan",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "test",
    "invalid",
    "onion",
    "alt",
];

fn plain(name: &str) -> String {
    name.trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase()
}

fn under(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|rest| rest.ends_with('.'))
}

impl Internal {
    pub(crate) fn of(cfg: &Config) -> Self {
        let mut v: Vec<String> = cfg.local.device_domain.iter().map(|d| plain(d)).collect();
        v.extend(cfg.record.iter().map(|r| plain(&r.name)));
        v.extend(cfg.zone.iter().map(|z| plain(&z.name)));
        v.extend(
            cfg.location
                .iter()
                .flat_map(|l| [l.domain.as_deref().map(plain), l.parent_domain(cfg)])
                .flatten(),
        );
        v.extend(
            cfg.route
                .iter()
                .flat_map(|r| &r.match_suffix)
                .map(|s| plain(s)),
        );
        // A route for the root names no domain.
        v.retain(|d| !d.is_empty());
        Self(v)
    }

    fn name(&self, name: &str) -> bool {
        let n = plain(name);
        !n.contains('.')
            || LOCAL.iter().any(|z| under(&n, z))
            || self.0.iter().any(|z| under(&n, z))
    }

    /// A regular expression cannot be judged as a name. It stays home when its text, without the
    /// escapes, holds one of the owner's domains or a local-only one.
    fn regex(&self, pattern: &str) -> bool {
        let text = pattern.replace('\\', "").to_ascii_lowercase();
        self.0.iter().any(|z| text.contains(z.as_str()))
            || LOCAL.iter().any(|z| {
                text.match_indices(&format!(".{z}")).any(|(i, m)| {
                    !text[i + m.len()..].starts_with(|c: char| {
                        c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')
                    })
                })
            })
    }
}

/// REQ: CLD-922 (ADR-1191 point 10) — what an admin's tick is bound to, in hexadecimal. A list that is
/// fetched is its address or its file, whatever the text there is. A typed list is its rules,
/// because nothing else tells it from another one of the same name.
pub(crate) fn source_digest(l: &FilterList) -> String {
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    let mut part = |kind: &str, text: &str| {
        h.update(kind.as_bytes());
        h.update(&(text.len() as u64).to_be_bytes());
        h.update(text.as_bytes());
    };
    if let Some(u) = &l.url {
        part("url", u);
    }
    if let Some(p) = &l.path {
        part("path", p);
    }
    for r in &l.rules {
        part("rule", r);
    }
    super::runtime::hex_bytes(h.finish().as_ref())
}

/// Whether an admin's tick is for `l` as it is now.
pub(crate) fn ticked(cfg: &Config, l: &FilterList) -> bool {
    let of_name = cfg.cloud.sync.lists.iter().find(|t| t.name == l.name);
    of_name.is_some_and(|t| *t.source == *source_digest(l))
}

/// Whether a list's text may leave without an admin's tick: from a public `https` address that holds
/// no secret and is not one of the home's own names, or made from this build's presets.
pub(crate) fn shared_by_itself(l: &FilterList, internal: &Internal) -> bool {
    let name = l.name.as_str();
    if services::of_list(name).is_some() || categories::source_of_list(name).is_some() {
        return true;
    }
    let Some(url) = l.url.as_deref().filter(|_| l.path.is_none()) else {
        return false;
    };
    let Some(rest) = url
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .and_then(|_| url.get(8..))
    else {
        return false;
    };
    if rest.contains(['?', '#']) {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or_default();
    // User information, or an IPv6 address.
    if authority.contains(['@', '[']) {
        return false;
    }
    let host = plain(authority.split(':').next().unwrap_or_default());
    // `name` is also true for a single label.
    host.parse::<IpAddr>().is_err() && !internal.name(&host)
}

struct Builder<'a> {
    cfg: &'a Config,
    inp: &'a Inputs<'a>,
    internal: Internal,
    left: Left,
    /// The enabled lists that the compiler sees, by name.
    known: BTreeMap<String, FilterList>,
    /// The lists that some entry uses and that go into the view.
    used: BTreeSet<String>,
    /// The lists that some entry uses and that stay home, with the code. Names, so for this node's own
    /// page only.
    kept: BTreeMap<String, &'static str>,
    /// Why the last list that was left out was.
    list_code: Option<&'static str>,
    entries: Vec<ViewEntry>,
}

/// A view, and what the admin's page says about it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Built {
    pub(crate) view: CloudViewSigned,
    /// The lists that the policy uses and that stay home, by name, with the code.
    pub(crate) kept: BTreeMap<String, &'static str>,
}

/// REQ: CLD-924 — whether the view of `cfg` names `list`, when the node holds the text `sha256` of it.
/// It reads no file.
pub(crate) fn names(cfg: &Config, list: &str, sha256: [u8; 32]) -> bool {
    let source = Source {
        sha256,
        size: 0,
        client_rules: false,
    };
    let owner = Owner {
        tenant_id: Vec::new(),
        cluster_id: Vec::new(),
    };
    let inputs = Inputs {
        owner: &owner,
        order: (0, 0, 0),
        now: 0,
        node_version: "",
        timezone: "",
        privacy_level: 0,
        sources: &HashMap::from([(list.to_owned(), source)]),
        from_api: &HashSet::new(),
    };
    let view = build(cfg, &inputs).view;
    view.lists.iter().any(|l| l.name == list)
}

/// The view of `cfg`, ready to be signed, with everything that it leaves out counted.
pub(crate) fn build(cfg: &Config, inp: &Inputs<'_>) -> Built {
    let known = categories::expand_lists(cfg)
        .list
        .into_iter()
        .filter(|l| l.enabled)
        .map(|l| (l.name.to_string(), l))
        .collect();
    let mut b = Builder {
        cfg,
        inp,
        internal: Internal::of(cfg),
        left: Left::default(),
        known,
        used: BTreeSet::new(),
        kept: BTreeMap::new(),
        list_code: None,
        entries: Vec::new(),
    };
    b.filter(&cfg.filter);
    b.special(&cfg.special);
    // First, so that the groups name only the schedules that are left.
    let schedules: BTreeSet<String> = cfg.schedule.iter().filter_map(|s| b.schedule(s)).collect();
    // At home the group exists also when nobody made one.
    let default = || serde_json::from_value(json!({"name": "default"})).ok();
    let made = cfg.group.iter().any(|g| g.name.as_str() == "default");
    let extra: Option<GroupConfig> = if made { None } else { default() };
    let groups: Vec<&GroupConfig> = cfg.group.iter().chain(&extra).collect();
    for g in &groups {
        b.group(g, &schedules);
    }
    let devices = b.devices();
    let keyed: HashSet<String> = devices.iter().map(|d| d.device_id.clone()).collect();
    for r in &cfg.rule {
        b.rule(r, &keyed);
    }
    b.finish(devices, &groups)
}

impl Builder<'_> {
    fn entry(&mut self, kind: &'static str, name: &str, body: &Value) {
        let body = canonical_json(body);
        let sum = ring::digest::digest(&ring::digest::SHA256, &body);
        let api = self.inp.from_api.contains(&(kind, name.to_owned()));
        self.entries.push(ViewEntry {
            kind: kind.to_owned(),
            name: name.to_owned(),
            origin: if api { 1 } else { 2 },
            body_sha256: sum.as_ref().to_vec(),
            body,
        });
    }

    /// Whether `list` goes into the view for a user of `kind` in `groups`; counts it when it is left
    /// out. A list that is switched off, or that is no list, does nothing at home either.
    fn list(&mut self, list: &str, groups: &[&str]) -> bool {
        let Some(l) = self.known.get(list) else {
            return false;
        };
        let why = if categories::stays_home(l).is_some() {
            code::LIST_LICENCE
        } else if !shared_by_itself(l, &self.internal) && !ticked(self.cfg, l) {
            code::LIST_NOT_SHARED
        } else if let Some(s) = self.inp.sources.get(list) {
            if s.client_rules {
                self.left.add("list", code::CLIENT_NAME_RULE, groups);
            }
            self.used.insert(list.to_owned());
            return true;
        } else {
            code::LIST_UNAVAILABLE
        };
        self.left.add("list", why, groups);
        self.list_code = Some(why);
        self.kept.insert(list.to_owned(), why);
        false
    }

    fn filter(&mut self, f: &FilterConfig) {
        let FilterConfig {
            max_regexes,
            // How this node fetches and compiles, and what its machine can hold.
            refresh_secs: _,
            fetch_concurrency: _,
            fetch_timeout_secs: _,
            fetch_retries: _,
            max_list_bytes: _,
            max_invalid_percent: _,
            max_shrink_percent: _,
            allow_link_local_urls: _,
            compile_threads: _,
            compile_memory: _,
            fsync: _,
            stale_after_days: _,
            entry_budget: _,
            own_fetches_bypass_lists: _,
            // In `category_lists`, resolved.
            ads_tier: _,
        } = f;
        self.entry("filter", "filter", &json!({"max_regexes": max_regexes}));
    }

    fn special(&mut self, s: &SpecialConfig) {
        let SpecialConfig {
            block_firefox_canary,
            localhost,
            private_ptr_nxdomain,
            refuse_chaos,
            block_icloud_private_relay,
            single_label_nxdomain,
            // The name of this node's resolver.
            ddr_name: _,
        } = s;
        self.entry(
            "special",
            "special",
            &json!({
                "block_firefox_canary": block_firefox_canary,
                "localhost": localhost,
                "private_ptr_nxdomain": private_ptr_nxdomain,
                "refuse_chaos": refuse_chaos,
                "block_icloud_private_relay": block_icloud_private_relay,
                "single_label_nxdomain": single_label_nxdomain,
            }),
        );
    }

    /// The schedule's name, when it is in the view.
    fn schedule(&mut self, s: &ScheduleConfig) -> Option<String> {
        let ScheduleConfig {
            name,
            action,
            lists,
            services: blocked,
            tz,
            window,
        } = s;
        let users: Vec<&str> = self
            .cfg
            .group
            .iter()
            .filter(|g| g.schedules.iter().any(|x| x == name))
            .map(|g| g.name.as_str())
            .collect();
        self.list_code = None;
        let lists: Vec<&str> = lists
            .iter()
            .map(SafeString::as_str)
            .filter(|l| self.list(l, &users))
            .collect();
        let blocked: Vec<&str> = blocked
            .iter()
            .map(SafeString::as_str)
            .filter(|x| self.list(&services::list_name(x), &users))
            .collect();
        let nothing = match action {
            ScheduleAction::EnableLists => lists.is_empty(),
            ScheduleAction::BlockServices => blocked.is_empty(),
            ScheduleAction::BlockAll => false,
        };
        if nothing {
            // Without a code only lists that are switched off were in it: it does nothing at home.
            if let Some(why) = self.list_code {
                self.left.add("schedule", why, &users);
            }
            return None;
        }
        self.entry(
            "schedule",
            name,
            &json!({
                "action": action,
                "lists": lists,
                "services": blocked,
                "tz": tz.as_deref().unwrap_or(self.inp.timezone),
                "window": window,
            }),
        );
        Some(name.to_string())
    }

    #[allow(clippy::too_many_lines)] // one table of fields
    fn group(&mut self, g: &GroupConfig, schedules: &BTreeSet<String>) {
        let GroupConfig {
            name,
            lists,
            priority,
            block_mode,
            block_ips,
            block_ttl,
            ede,
            ede_text,
            blocked_services,
            schedules: wanted,
            safe_search,
            youtube_restrict,
            rebinding_protection,
            block_answer_ips,
            rewrite,
            filter_aaaa,
            safe_search_engines,
            // In `category_lists`, resolved.
            content: _,
            // Who is in the group at home.
            networks: _,
            router_names: _,
            device_classes: _,
            // The cloud blocks a private answer for every group (§6.4 "Public answers only").
            rebinding_allow: _,
            // How home resolves, and how the page looks.
            dns64: _,
            dns64_prefix: _,
            dns64_exclude: _,
            upstreams: _,
            color: _,
            // What a linked computer at home shows.
            display_name: _,
        } = g;
        let me = [name.as_str()];
        // `null` is every list and stays so, also when some of them are left out.
        let lists: Option<Vec<&str>> = if let Some(l) = lists {
            Some(
                l.iter()
                    .map(SafeString::as_str)
                    .filter(|l| self.list(l, &me))
                    .collect(),
            )
        } else {
            let timed: HashSet<&str> = self
                .cfg
                .schedule
                .iter()
                .flat_map(|s| s.lists.iter().map(SafeString::as_str))
                .collect();
            let every: Vec<String> = self
                .known
                .keys()
                .filter(|l| {
                    services::of_list(l).is_none()
                        && !categories::is_category_list(l)
                        && !timed.contains(l.as_str())
                })
                .cloned()
                .collect();
            for l in every {
                self.list(&l, &me);
            }
            None
        };
        let blocked: Vec<&str> = blocked_services
            .iter()
            .map(SafeString::as_str)
            .filter(|s| self.list(&services::list_name(s), &me))
            .collect();
        let of_categories: Vec<Value> = categories::group_selection(g, self.cfg.filter.ads_tier)
            .sources
            .into_iter()
            .filter_map(|s| {
                let list = categories::list_for(self.cfg, s);
                self.list(&list, &me)
                    .then(|| json!({"list": list, "category": categories::label_of_source(s)}))
            })
            .collect();
        let ips: Vec<&IpAddr> = block_ips
            .iter()
            .filter(|ip| self.address(wrendns_config::is_public_address(**ip), &me))
            .collect();
        let mode = if *block_mode == BlockMode::CustomIp && ips.is_empty() {
            &BlockMode::NullIp
        } else {
            block_mode
        };
        // Without the host bits, which can be an address of the home's own.
        let answers: Vec<Cidr> = block_answer_ips
            .iter()
            .filter(|n| self.address(n.includes_public(), &me))
            .map(Cidr::network)
            .collect();
        let rewrites: Vec<_> = rewrite
            .iter()
            .filter(|r| {
                let ip = r.answer.parse::<IpAddr>().ok();
                let why = if self.internal.name(&r.domain)
                    || (ip.is_none() && self.internal.name(&r.answer))
                {
                    code::INTERNAL_NAME
                } else if ip.is_some_and(|ip| !wrendns_config::is_public_address(ip)) {
                    code::PRIVATE_ADDRESS
                } else {
                    return true;
                };
                self.left.add("rewrite", why, me);
                false
            })
            .collect();
        let wanted: Vec<&str> = wanted
            .iter()
            .map(SafeString::as_str)
            .filter(|s| schedules.contains(*s))
            .collect();
        self.entry(
            "group",
            name,
            &json!({
                "priority": priority,
                "lists": lists,
                "block_mode": mode,
                "block_ips": ips,
                "block_ttl": block_ttl,
                "ede": ede,
                "ede_text": ede_text,
                "blocked_services": blocked,
                "schedules": wanted,
                "safe_search": safe_search,
                "safe_search_engines": safe_search_engines,
                "youtube_restrict": youtube_restrict,
                "rebinding_protection": rebinding_protection,
                "block_answer_ips": answers,
                "rewrite": rewrites,
                "filter_aaaa": filter_aaaa,
                "category_lists": of_categories,
            }),
        );
    }

    /// `ok`, with an address that may not leave counted.
    fn address(&mut self, ok: bool, groups: &[&str]) -> bool {
        if !ok {
            self.left.add("group", code::PRIVATE_ADDRESS, groups);
        }
        ok
    }

    fn rule(&mut self, r: &RuleConfig, keyed: &HashSet<String>) {
        let RuleConfig {
            id,
            action,
            domain,
            match_kind,
            devices,
            groups,
            expires,
            // Who wrote it, when and why.
            note: _,
            created_by: _,
            created: _,
        } = r;
        let regex = *match_kind == wrendns_config::MatchKind::Regex;
        let inside = if regex {
            self.internal.regex(domain)
        } else {
            self.internal.name(domain)
        };
        if inside {
            self.left.add("rule", code::INTERNAL_NAME, groups);
            return;
        }
        let mut ids: Vec<&str> = Vec::new();
        let mut address = false;
        for d in devices {
            let client = self
                .cfg
                .client
                .iter()
                .find(|c| c.name.as_str().eq_ignore_ascii_case(d));
            match client.and_then(|c| c.id.as_deref()) {
                // A device without a key never asks the cloud, which could not find it either.
                Some(id) if keyed.contains(id) => ids.push(id),
                Some(_) => {}
                None => address = true,
            }
        }
        if address {
            self.left.add("rule", code::ADDRESS_MATCH, groups);
        }
        // Never an empty list in the place of one that had devices: it would mean everyone.
        if !devices.is_empty() && ids.is_empty() {
            return;
        }
        self.entry(
            "rule",
            id,
            &json!({
                "action": action,
                "domain": domain,
                "match": match_kind,
                "devices": ids,
                "groups": groups,
                "expires": expires,
            }),
        );
    }

    /// The devices that have a key in force.
    fn devices(&self) -> Vec<ViewDevice> {
        let mut out: Vec<ViewDevice> = Vec::new();
        for c in &self.cfg.client {
            let ClientConfig {
                id,
                groups,
                // How home knows it, whose it is and what it is.
                name: _,
                match_keys: _,
                kind: _,
                location: _,
                owner: _,
                fixed: _,
            } = c;
            let Some(id) = id.as_deref() else { continue };
            let mut keys: Vec<ViewKey> = self
                .cfg
                .device_key
                .iter()
                .filter(|k| *k.device == *id && (k.until == 0 || k.until > self.inp.now))
                .map(|k| ViewKey {
                    key_id: k.key_id.to_vec(),
                    dot_label: match &k.secret {
                        KeySecret::Label(l) => l.to_string(),
                        KeySecret::DohSha256(_) => String::new(),
                    },
                    doh_sha256: match &k.secret {
                        KeySecret::Label(_) => Vec::new(),
                        KeySecret::DohSha256(h) => h.to_vec(),
                    },
                })
                .collect();
            if keys.is_empty() {
                continue;
            }
            keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
            out.push(ViewDevice {
                device_id: id.to_owned(),
                groups: groups.iter().map(ToString::to_string).collect(),
                keys,
            });
        }
        out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        out
    }

    /// The engines that some group uses, from this build's table.
    fn engines(groups: &[&GroupConfig]) -> Vec<SafeSearchEngine> {
        let mut out: Vec<SafeSearchEngine> = safesearch::engines()
            .iter()
            .filter(|e| {
                groups.iter().any(|g| {
                    let named = g.safe_search_engines.iter().any(|x| x.as_str() == e.id);
                    let every = g.safe_search && g.safe_search_engines.is_empty();
                    named || every || (e.id == "youtube" && !g.youtube_restrict.is_default())
                })
            })
            .map(|e| SafeSearchEngine {
                id: e.id.clone(),
                name: e.name.clone(),
                target: e.target.clone(),
                moderate: e.moderate.clone().unwrap_or_default(),
                domains: e.domains.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn finish(mut self, devices: Vec<ViewDevice>, groups: &[&GroupConfig]) -> Built {
        self.entries.sort_by(|a, b| {
            (a.kind.as_bytes(), a.name.as_bytes()).cmp(&(b.kind.as_bytes(), b.name.as_bytes()))
        });
        let mut lists = Vec::new();
        for name in &self.used {
            let (Some(l), Some(s)) = (self.known.get(name), self.inp.sources.get(name)) else {
                continue;
            };
            let FilterList {
                kind,
                match_mode,
                format,
                mode,
                name: _,
                enabled: _,
                // Where it comes from, which can hold a token, and its text, which goes by its hash.
                url: _,
                path: _,
                rules: _,
                refresh_secs: _,
                max_bytes: _,
                stale_after_days: _,
            } = l;
            lists.push(ViewList {
                name: name.clone(),
                kind: spelled(kind),
                match_mode: spelled(match_mode),
                format: spelled(format),
                mode: spelled(mode),
                source_sha256: s.sha256.to_vec(),
                size: s.size,
            });
        }
        let (generation, epoch, seq) = self.inp.order;
        let view = CloudViewSigned {
            format: VIEW_FORMAT,
            tenant_id: self.inp.owner.tenant_id.clone(),
            cluster_id: self.inp.owner.cluster_id.clone(),
            generation,
            epoch,
            seq,
            created: self.inp.now,
            node_version: self.inp.node_version.to_owned(),
            timezone: self.inp.timezone.to_owned(),
            privacy_level: u32::from(self.inp.privacy_level) + 1,
            presets_sha256: Vec::new(),
            entries: self.entries,
            lists,
            devices,
            omitted: self
                .left
                .0
                .into_iter()
                .map(|((kind, code), (count, groups))| Omitted {
                    kind: kind.to_owned(),
                    code: code.to_owned(),
                    count,
                    groups: groups.into_iter().take(64).collect(),
                })
                .collect(),
            events_key: None,
            safe_search: Self::engines(groups),
            revision: VIEW_REVISION,
        };
        Built {
            view,
            kept: self.kept,
        }
    }
}

/// A value as the configuration spells it.
fn spelled<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}
