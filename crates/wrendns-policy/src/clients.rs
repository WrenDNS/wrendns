//! Client identification and group membership (`spec/03` §3 step 2, `spec/05` §1).
//!
//! REQ: FLT-005, FLT-006. Precedence: client ID (DoH path / DoT SNI) → EDNS MAC (only from
//! trusted forwarders) → MAC from the neighbor table → Kubernetes workload (FLT-017) → exact
//! IP → most specific CIDR → router name (T24.24) → the `default` group. All lookups are hash maps or a short prefix
//! list built once per config, so identifying a client allocates nothing.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;
use wrendns_config::device_key::KeySecret;
use wrendns_config::{BlockMode, Cidr, Config, EdeKind, GroupConfig, MatchKey};

/// A client group (FLT-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: Box<str>,
    /// List names; `None` = every enabled list.
    pub lists: Option<Vec<Box<str>>>,
    pub priority: i32,
    pub block: BlockPolicy,
    /// Networks whose devices belong to it (ADR-050).
    pub networks: Vec<Cidr>,
    /// `#rrggbb`, when configured.
    pub color: Option<Box<str>>,
    /// REQ: FLT-012 (T7.9) — blocked services (IDs), compiled as `svc-<id>` lists.
    pub services: Vec<Box<str>>,
    /// REQ: FLT-011 (T7.11) — safe search, and YouTube's restriction with it.
    pub safe_search: Option<wrendns_config::YoutubeRestrict>,
    /// REQ: FLT-902 (T24.29) — the engines safe search covers (empty: every engine), with
    /// `youtube` added when the group sets its own YouTube level.
    pub safe_search_engines: Vec<Box<str>>,
    /// REQ: FLT-901 (T24.29) — the lists this group wants because of its categories and ad
    /// block: `cat-<source>` names, or the name of a list that provides the source already.
    pub cat_lists: Vec<Box<str>>,
    /// REQ: FLT-901 - the category names a list in `cat_lists` stands for, so a block reason names the
    /// category: for the provider lists (not a `cat-` name, which the catalog names), or for every
    /// list that a caller gave with its category ([`ClientTable::with_category_lists`]).
    pub cat_labels: Vec<(Box<str>, Box<str>)>,
    /// REQ: FLT-902 — what the group filters by category, in words ("Off", "Basic",
    /// "Enhanced (3 of 20), Ad block"), for the device policy panel.
    pub content_summary: Box<str>,
    /// REQ: FLT-015 (T7.20) — which answer addresses are refused.
    pub answers: Option<AnswerFilter>,
    /// REQ: FLT-014 (T7.20) — rewrites.
    pub rewrites: Vec<Rewrite>,
    /// REQ: DNS-016 (T7.21) — the NAT64 /96 prefix when DNS64 is on.
    pub dns64: Option<Ipv6Addr>,
    /// REQ: DNS-016 (T9.10) — the DNS64 exclusion set (RFC 6147 §5.1.4).
    pub dns64_exclude: Vec<Cidr>,
    /// REQ: FLT-016 (T12.5) — AAAA questions get an empty answer (no IPv6 addresses).
    pub filter_aaaa: bool,
}

/// REQ: FLT-015 (T7.20) — answer addresses a group refuses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnswerFilter {
    /// Private, loopback, link-local, shared, and unspecified ranges (rebinding protection).
    pub private: bool,
    pub deny: Vec<Cidr>,
    /// Names (and everything under them) allowed to answer private addresses.
    pub allow: Vec<wrendns_proto::NameBuf>,
}

/// Ranges no public name should answer with (DNS rebinding).
fn is_private(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80
        }
    }
}

impl AnswerFilter {
    /// Why `ip` is refused for `name`, if it is.
    pub fn refuses(&self, name: &wrendns_proto::NameBuf, ip: IpAddr) -> Option<&'static str> {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return Some("answer address blocked");
        }
        if self.private && is_private(ip) && !self.allow.iter().any(|a| name.is_subdomain_of(a)) {
            return Some("private address for a public name (rebinding protection)");
        }
        None
    }
}

/// REQ: FLT-015 — conditionally forwarded domains are local: they may answer private
/// addresses.
fn allow_routed(cfg: &Config, groups: &mut [Group]) {
    let routed: Vec<wrendns_proto::NameBuf> = cfg
        .route
        .iter()
        .flat_map(|r| r.match_suffix.iter())
        .filter_map(|d| wrendns_proto::NameBuf::from_presentation(d).ok())
        .collect();
    for g in groups {
        if let Some(a) = &mut g.answers {
            a.allow.extend(routed.iter().copied());
        }
    }
}

/// REQ: FLT-014 (T7.20) — one rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    pub name: wrendns_proto::NameBuf,
    /// `*.name`: every name under it (not the name itself).
    pub wildcard: bool,
    pub target: RewriteTarget,
}

/// What a rewrite answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // few, read-only, and Copy: no indirection per lookup
pub enum RewriteTarget {
    Addr(IpAddr),
    Name(wrendns_proto::NameBuf),
}

impl Group {
    /// The rewrite for `name`: an exact one first, else the most specific wildcard.
    pub fn rewrite_for(&self, name: &wrendns_proto::NameBuf) -> Option<RewriteTarget> {
        if self.rewrites.is_empty() {
            return None;
        }
        self.rewrites
            .iter()
            .find(|r| !r.wildcard && r.name == *name)
            .or_else(|| {
                self.rewrites
                    .iter()
                    .filter(|r| r.wildcard && *name != r.name && name.is_subdomain_of(&r.name))
                    .max_by_key(|r| r.name.wire_len())
            })
            .map(|r| r.target)
    }
}

/// How a group's blocked queries are answered (FLT-008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPolicy {
    pub mode: BlockMode,
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
    pub ttl: u32,
    /// RFC 8914 code: 15 (Blocked) or 17 (Filtered).
    pub ede_code: u16,
    /// Name the list in the EDE text.
    pub ede_text: bool,
}

impl Default for BlockPolicy {
    fn default() -> Self {
        Self {
            mode: BlockMode::NullIp,
            v4: Vec::new(),
            v6: Vec::new(),
            ttl: 60,
            ede_code: wrendns_proto::ede::BLOCKED,
            ede_text: true,
        }
    }
}

impl BlockPolicy {
    fn from_config(g: &GroupConfig) -> Self {
        Self {
            mode: g.block_mode,
            v4: g
                .block_ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v) => Some(*v),
                    IpAddr::V6(_) => None,
                })
                .collect(),
            v6: g
                .block_ips
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V6(v) => Some(*v),
                    IpAddr::V4(_) => None,
                })
                .collect(),
            ttl: g.block_ttl,
            ede_code: match g.ede {
                EdeKind::Blocked => wrendns_proto::ede::BLOCKED,
                EdeKind::Filtered => wrendns_proto::ede::FILTERED,
            },
            ede_text: g.ede_text,
        }
    }
}

/// Pause state (FLT-009): blocking off globally or for a group until a deadline (unix
/// seconds). Kept by name, so pauses survive config reloads. Reading it costs one atomic load
/// when nothing is paused.
#[derive(Debug, Default)]
pub struct Pause {
    global_until: AtomicU64,
    any_group: AtomicBool,
    groups: ArcSwap<HashMap<Box<str>, u64>>,
}

impl Pause {
    /// Pauses blocking for everyone until `until` (unix seconds); 0 resumes.
    pub fn pause_all(&self, until: u64) {
        self.global_until.store(until, Ordering::Release);
    }

    /// Pauses one group until `until`; 0 resumes it.
    pub fn pause_group(&self, group: &str, until: u64) {
        let mut map = (**self.groups.load()).clone();
        if until == 0 {
            map.remove(group);
        } else {
            map.insert(group.into(), until);
        }
        self.any_group.store(!map.is_empty(), Ordering::Release);
        self.groups.store(Arc::new(map));
    }

    /// Is blocking paused for a client whose settings come from `group` at `now`?
    pub fn is_paused(&self, group: &str, now: impl Fn() -> u64) -> bool {
        let global = self.global_until.load(Ordering::Acquire);
        let any = self.any_group.load(Ordering::Acquire);
        if global == 0 && !any {
            return false;
        }
        let now = now();
        global > now || (any && self.groups.load().get(group).is_some_and(|&u| u > now))
    }

    /// Active pauses: (`None` = global, group) → deadline. For metrics and the API.
    pub fn active(&self, now: u64) -> Vec<(Option<Box<str>>, u64)> {
        let mut v = Vec::new();
        let g = self.global_until.load(Ordering::Acquire);
        if g > now {
            v.push((None, g));
        }
        for (name, &until) in self.groups.load().iter() {
            if until > now {
                v.push((Some(name.clone()), until));
            }
        }
        v
    }
}

/// A configured device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub name: Box<str>,
    /// Group indices, highest priority first (the first one's settings apply).
    pub groups: Vec<u16>,
    /// The same groups by name (routing `match_group`, `$client`).
    pub group_names: Vec<Box<str>>,
    /// No groups of its own: it takes its network's group (ADR-050).
    pub inherit: bool,
    /// REQ: DSC-910 (T36.10a) - the `[[location]]` slug the device is pinned to, if any.
    pub location: Option<Box<str>>,
}

/// REQ: FLT-006, API-010 (T24.30, ADR-996) — where a device's group came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupFrom {
    /// The `[[client]]`'s own `groups`.
    Device,
    /// A group's `networks` (ADR-050).
    Network,
    /// A group's `router_names` (ADR-973).
    RouterName,
    /// A Kubernetes workload's group (labels, map, or default; FLT-017).
    Workload,
    /// No client and no network claims it: the `default` group.
    Default,
}

impl GroupFrom {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Network => "network",
            Self::RouterName => "router_name",
            Self::Workload => "kubernetes",
            Self::Default => "default",
        }
    }
}

/// REQ: FLT-006, API-010 (T24.30, ADR-996) — the key an [`Identity`] matched on, and where its
/// group came from, derived from the same state `identify` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedKey {
    /// The key as a `[[client]] match` is written (`id:kids`, `aa:bb:..`, `192.168.1.20`,
    /// `10.0.5.0/24`, `hostname:tv`); `None` for a workload (the caller names it) and the default.
    pub key: Option<String>,
    pub group_from: GroupFrom,
    /// What gave the group when it isn't the device's own: the network (`10.20.2.0/24`) or the
    /// router name (`hostname:tv`).
    pub group_key: Option<String>,
}

/// How a client was recognized (shown in the query log and explain).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdSource {
    ClientId,
    EdnsMac,
    NeighborMac,
    /// REQ: FLT-017 — a Kubernetes pod address, named by its workload.
    Workload,
    /// REQ: FLT-006 (T24.9, ADR-973) — the name a router gave the device at its address.
    Hostname,
    Ip,
    Cidr,
    /// Unknown device: the `default` group.
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// Index into [`ClientTable::clients`], or `None` for an unknown device.
    pub client: Option<u16>,
    pub source: IdSource,
    /// The group a device without groups of its own takes: its network's (ADR-050), or for
    /// a Kubernetes workload the group its labels or map rules give (FLT-017).
    pub net: Option<u16>,
}

/// The kernel neighbor table (IP → MAC), refreshed in the background and read lock-free.
#[derive(Debug, Default)]
pub struct Neighbors {
    map: ArcSwap<HashMap<IpAddr, [u8; 6]>>,
}

impl Neighbors {
    pub fn replace(&self, entries: impl IntoIterator<Item = (IpAddr, [u8; 6])>) {
        let map: HashMap<IpAddr, [u8; 6]> = entries
            .into_iter()
            .map(|(ip, mac)| (ip.to_canonical(), mac))
            .collect();
        self.map.store(Arc::new(map));
    }

    pub fn get(&self, ip: IpAddr) -> Option<[u8; 6]> {
        self.map.load().get(&ip).copied()
    }

    pub fn len(&self) -> usize {
        self.map.load().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// REQ: FLT-006 (T24.30) — an address the neighbor table knows this MAC at (the lowest, so
    /// the answer is stable). Off the query path: it scans the table.
    pub fn address_of(&self, mac: [u8; 6]) -> Option<IpAddr> {
        self.map
            .load()
            .iter()
            .filter(|(_, m)| **m == mac)
            .map(|(ip, _)| *ip)
            .min()
    }
}

/// REQ: FLT-006 (T24.9, ADR-973) — the name a router gave each address (its label form), rebuilt
/// off the query path every few seconds by the device-name task and read with one lock-free
/// load. Empty until that task runs, so a name match waits at most one rebuild after a start or
/// a reload.
#[derive(Debug, Default)]
pub struct RouterNames {
    map: ArcSwap<HashMap<IpAddr, Arc<str>>>,
}

impl RouterNames {
    pub fn replace(&self, names: HashMap<IpAddr, Arc<str>>) {
        self.map.store(Arc::new(names));
    }

    /// The router name an address was given (canonical form).
    pub fn get(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.map.load().get(&ip.to_canonical()).cloned()
    }

    /// The addresses a router gave this label at present.
    pub fn addresses(&self, label: &str) -> Vec<IpAddr> {
        self.map
            .load()
            .iter()
            .filter(|(_, n)| &***n == label)
            .map(|(ip, _)| *ip)
            .collect()
    }
}

/// REQ: FLT-006 (T24.9, ADR-973) — whether a rule device or match key is a router name
/// (`hostname:<label>`), case-insensitively.
pub fn is_router_key(s: &str) -> bool {
    s.as_bytes()
        .get(..9)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"hostname:"))
}

/// A device key's ID, and the Unix second it ends at (0: no end).
#[derive(Debug, Clone, Copy)]
struct KeyRef {
    key_id: [u8; 16],
    until: u64,
}

impl KeyRef {
    /// The clock is read only for a key that was rotated and is in its grace.
    fn valid(self, now: impl FnOnce() -> u64) -> Option<[u8; 16]> {
        (self.until == 0 || now() < self.until).then_some(self.key_id)
    }
}

/// Every configured group and client, indexed for identification.
#[derive(Debug, Clone)]
pub struct ClientTable {
    groups: Vec<Group>,
    clients: Vec<Client>,
    by_id: HashMap<Box<str>, u16>,
    /// REQ: CLD-923 (T36.8a, ADR-1177) — the DoT labels and the SHA-256 of the DoH keys of the
    /// configured devices. Apart from each other: a label is sent in clear, so it must not open
    /// the DoH path. A device's key IDs are in `by_id` as `key:<hex>`, which no client can send.
    by_label: HashMap<Box<str>, KeyRef>,
    by_doh: HashMap<[u8; 32], KeyRef>,
    by_mac: HashMap<[u8; 6], u16>,
    by_ip: HashMap<IpAddr, u16>,
    /// Most specific first.
    cidrs: Vec<(Cidr, u16)>,
    /// Group networks → group index, most specific first (ADR-050).
    group_nets: Vec<(Cidr, u16)>,
    /// REQ: FLT-017 — group index by name, for a workload's group.
    group_index: HashMap<Box<str>, u16>,
    /// One-group slices for network membership, by group index.
    single: Vec<[u16; 1]>,
    single_names: Vec<[Box<str>; 1]>,
    trust_mac: Vec<Cidr>,
    /// Index of the `default` group, and its name for unknown clients.
    default_group: [u16; 1],
    default_names: Vec<Box<str>>,
    /// REQ: FLT-006 (T24.9, ADR-973) — router name → client (`hostname:` keys).
    by_host: HashMap<Box<str>, u16>,
    /// REQ: API-010 (T24.9, ADR-973) — router name → group (a group's `router_names`).
    host_groups: HashMap<Box<str>, u16>,
    /// The router name each address was given, shared with the quick rules (see [`RouterNames`]).
    router_names: Arc<RouterNames>,
    /// Some client, group or rule uses a router name, so the names are worth reading.
    any_router_names: bool,
    /// REQ: FLT-015 — some group filters answer addresses (else the check is skipped).
    any_answers: bool,
    /// REQ: DNS-016 — some group has DNS64.
    any_dns64: bool,
}

impl Default for ClientTable {
    fn default() -> Self {
        Self::from_config(&Config::default())
    }
}

/// REQ: FLT-902 — the engines a group's safe search covers: its list, plus YouTube when the
/// group sets its own YouTube level (`moderate`, `off`) so that level applies whatever the list
/// says (empty: every engine).
fn effective_engines(g: &wrendns_config::GroupConfig) -> Vec<Box<str>> {
    let mut v: Vec<Box<str>> = g
        .safe_search_engines
        .iter()
        .map(|e| e.as_str().into())
        .collect();
    if !v.is_empty() && !g.youtube_restrict.is_default() && !v.iter().any(|e| &**e == "youtube") {
        v.push("youtube".into());
    }
    v
}

impl Group {
    fn from_config(g: &wrendns_config::GroupConfig) -> Self {
        Self {
            name: g.name.as_str().into(),
            lists: g
                .lists
                .as_ref()
                .map(|l| l.iter().map(|n| n.as_str().into()).collect()),
            priority: g.priority,
            block: BlockPolicy::from_config(g),
            networks: g.networks.clone(),
            color: g.color.as_ref().map(|c| c.as_str().into()),
            services: g
                .blocked_services
                .iter()
                .map(|s| s.as_str().into())
                .collect(),
            safe_search: (g.safe_search || !g.safe_search_engines.is_empty())
                .then_some(g.youtube_restrict),
            safe_search_engines: effective_engines(g),
            cat_lists: Vec::new(),
            cat_labels: Vec::new(),
            content_summary: wrendns_config::categories::summary(g.content.as_ref()).into(),
            answers: (g.rebinding_protection || !g.block_answer_ips.is_empty()).then(|| {
                AnswerFilter {
                    private: g.rebinding_protection,
                    deny: g.block_answer_ips.clone(),
                    allow: g
                        .rebinding_allow
                        .iter()
                        .filter_map(|d| wrendns_proto::NameBuf::from_presentation(d).ok())
                        .collect(),
                }
            }),
            dns64: g.dns64.then(|| match g.dns64_prefix {
                Some(Cidr {
                    addr: IpAddr::V6(p),
                    ..
                }) => p,
                _ => Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
            }),
            dns64_exclude: g.dns64_exclude.clone(),
            filter_aaaa: g.filter_aaaa,
            rewrites: g
                .rewrite
                .iter()
                .filter_map(|w| {
                    let wildcard = w.domain.starts_with("*.");
                    let name = wrendns_proto::NameBuf::from_presentation(
                        w.domain.trim_start_matches("*."),
                    )
                    .ok()?;
                    let target = match w.answer.parse::<IpAddr>() {
                        Ok(ip) => RewriteTarget::Addr(ip),
                        Err(_) => RewriteTarget::Name(
                            wrendns_proto::NameBuf::from_presentation(&w.answer).ok()?,
                        ),
                    };
                    Some(Rewrite {
                        name,
                        wildcard,
                        target,
                    })
                })
                .collect(),
        }
    }
}

/// REQ: CLD-922 (spec/14 §6.4) — a list that a group uses because of its categories, already resolved:
/// a cloud view's `category_lists` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryList {
    pub list: Box<str>,
    /// The category names it stands for; `None` for a list that is no category's (ad block).
    pub category: Option<Box<str>>,
}

/// A group's category lists: the lists' names, and what some of them stand for.
type CatLists = (Vec<Box<str>>, Vec<(Box<str>, Box<str>)>);

/// REQ: FLT-901 — the category lists of `c` by this build's own catalog (a provider list's name where
/// a file already defines the source's URL).
fn catalog_lists(cfg: &Config, c: &GroupConfig) -> CatLists {
    (
        wrendns_config::categories::group_lists(cfg, c)
            .into_iter()
            .map(String::into_boxed_str)
            .collect(),
        wrendns_config::categories::provider_labels(cfg, c)
            .into_iter()
            .map(|(n, l)| (n.into_boxed_str(), l.into_boxed_str()))
            .collect(),
    )
}

impl ClientTable {
    /// Builds the table. The config is assumed validated (`wrendns config check` rules);
    /// unparseable keys and unknown groups are skipped.
    pub fn from_config(cfg: &Config) -> Self {
        Self::build(cfg, |c| catalog_lists(cfg, c))
    }

    /// REQ: FLT-901, CLD-922 (spec/14 §6.4) — [`Self::from_config`] with each group's category lists given
    /// by the caller (by group name; a group without an entry has none). This build's catalog is
    /// not asked, so a caller with an older or a newer one decides as the giver of the lists does.
    pub fn with_category_lists<S: std::hash::BuildHasher>(
        cfg: &Config,
        given: &HashMap<Box<str>, Vec<CategoryList>, S>,
    ) -> Self {
        Self::build(cfg, |c| {
            let lists = given.get(c.name.as_str()).map_or(&[][..], Vec::as_slice);
            (
                lists.iter().map(|l| l.list.clone()).collect(),
                lists
                    .iter()
                    .filter_map(|l| Some((l.list.clone(), l.category.clone()?)))
                    .collect(),
            )
        })
    }

    #[allow(clippy::too_many_lines)] // one pass over the config into the table's indexes
    fn build(cfg: &Config, category_lists: impl Fn(&GroupConfig) -> CatLists) -> Self {
        let mut groups: Vec<Group> = cfg.group.iter().map(Group::from_config).collect();
        // REQ: FLT-901 — each group's category lists.
        for (g, c) in groups.iter_mut().zip(&cfg.group) {
            (g.cat_lists, g.cat_labels) = category_lists(c);
        }
        let default_idx = if let Some(i) = groups.iter().position(|g| &*g.name == "default") {
            i
        } else {
            groups.push(Group {
                name: "default".into(),
                lists: None,
                priority: i32::MIN,
                block: BlockPolicy::default(),
                networks: Vec::new(),
                color: None,
                services: Vec::new(),
                safe_search: None,
                safe_search_engines: Vec::new(),
                cat_lists: Vec::new(),
                cat_labels: Vec::new(),
                content_summary: "Off".into(),
                answers: None,
                rewrites: Vec::new(),
                dns64: None,
                dns64_exclude: Vec::new(),
                filter_aaaa: false,
            });
            groups.len() - 1
        };
        allow_routed(cfg, &mut groups);
        let index: HashMap<&str, u16> = groups
            .iter()
            .enumerate()
            .filter_map(|(i, g)| Some((&*g.name, u16::try_from(i).ok()?)))
            .collect();
        let any_answers = groups.iter().any(|g| g.answers.is_some());
        let any_dns64 = groups.iter().any(|g| g.dns64.is_some());
        let mut t = Self {
            by_id: HashMap::new(),
            by_label: HashMap::new(),
            by_doh: HashMap::new(),
            by_mac: HashMap::new(),
            by_ip: HashMap::new(),
            cidrs: Vec::new(),
            group_nets: Vec::new(),
            group_index: index
                .iter()
                .map(|(name, &i)| (Box::<str>::from(*name), i))
                .collect(),
            single: Vec::new(),
            single_names: Vec::new(),
            trust_mac: cfg.clients.trust_edns_mac_from.clone(),
            default_group: [u16::try_from(default_idx).unwrap_or(0)],
            default_names: vec!["default".into()],
            clients: Vec::new(),
            groups: Vec::new(),
            by_host: HashMap::new(),
            host_groups: HashMap::new(),
            router_names: Arc::default(),
            any_router_names: false,
            any_answers,
            any_dns64,
        };
        for c in &cfg.client {
            let Ok(ci) = u16::try_from(t.clients.len()) else {
                break;
            };
            let mut gs: Vec<u16> = c
                .groups
                .iter()
                .filter_map(|g| index.get(g.as_str()).copied())
                .collect();
            let inherit = gs.is_empty();
            if inherit {
                gs.push(t.default_group[0]);
            }
            gs.sort_by_key(|&g| std::cmp::Reverse(groups[usize::from(g)].priority));
            gs.dedup();
            t.clients.push(Client {
                name: c.name.as_str().into(),
                group_names: gs
                    .iter()
                    .map(|&g| groups[usize::from(g)].name.clone())
                    .collect(),
                groups: gs,
                inherit,
                location: c.location.as_ref().map(|l| l.as_str().into()),
            });
            for key in &c.match_keys {
                match MatchKey::parse(key) {
                    Ok(MatchKey::ClientId(id)) => {
                        t.by_id.entry(id.into()).or_insert(ci);
                    }
                    Ok(MatchKey::Mac(m)) => {
                        t.by_mac.entry(m).or_insert(ci);
                    }
                    Ok(MatchKey::Ip(ip)) => {
                        t.by_ip.entry(ip.to_canonical()).or_insert(ci);
                    }
                    Ok(MatchKey::Cidr(n)) => t.cidrs.push((n, ci)),
                    Ok(MatchKey::Hostname(h)) => {
                        t.by_host.entry(h.into()).or_insert(ci);
                    }
                    Err(_) => {}
                }
            }
        }
        t.index_device_keys(cfg);
        t.cidrs.sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix));
        for (i, g) in groups.iter().enumerate() {
            let Ok(gi) = u16::try_from(i) else { break };
            t.group_nets.extend(g.networks.iter().map(|n| (*n, gi)));
            t.single.push([gi]);
            t.single_names.push([g.name.clone()]);
        }
        t.group_nets
            .sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix));
        t.index_router_names(cfg);
        t.groups = groups;
        t
    }

    /// True if some client is identified by MAC, so the neighbor table is worth reading.
    pub fn uses_macs(&self) -> bool {
        !self.by_mac.is_empty()
    }

    /// REQ: FLT-015 — whether any group filters answer addresses.
    pub fn any_answers(&self) -> bool {
        self.any_answers
    }

    /// REQ: DNS-016 — whether any group has DNS64.
    pub fn any_dns64(&self) -> bool {
        self.any_dns64
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn clients(&self) -> &[Client] {
        &self.clients
    }

    pub fn client(&self, id: Identity) -> Option<&Client> {
        self.clients.get(usize::from(id.client?))
    }

    /// REQ: DNS-023 (T22.1) — the configured device matched by exactly this address (not a
    /// CIDR, which names a set of devices). Off the query path.
    pub fn by_exact_ip(&self, ip: IpAddr) -> Option<&Client> {
        self.clients.get(usize::from(*self.by_ip.get(&ip)?))
    }

    /// REQ: DNS-023 (T22.1) — the configured device matched by this MAC address.
    pub fn by_exact_mac(&self, mac: [u8; 6]) -> Option<&Client> {
        self.clients.get(usize::from(*self.by_mac.get(&mac)?))
    }

    /// REQ: DNS-023 (T22.1) — every configured device matched by an exact address, with it.
    pub fn exact_ips(&self) -> impl Iterator<Item = (IpAddr, &Client)> {
        self.by_ip
            .iter()
            .filter_map(|(ip, i)| Some((*ip, self.clients.get(usize::from(*i))?)))
    }

    /// REQ: FLT-017 — a group's index by name.
    pub fn group_id(&self, name: &str) -> Option<u16> {
        self.group_index.get(name).copied()
    }

    /// REQ: API-010 (T24.9, ADR-973) — the groups' router names (one group each), and whether any
    /// client, group or rule uses a router name at all.
    fn index_router_names(&mut self, cfg: &Config) {
        for g in &cfg.group {
            if let Some(&gi) = self.group_index.get(g.name.as_str()) {
                for n in &g.router_names {
                    // REQ: API-010 (ADR-973) — lowercased, as the names the routers give are.
                    self.host_groups
                        .entry(n.as_str().to_ascii_lowercase().into())
                        .or_insert(gi);
                }
            }
        }
        self.any_router_names = !self.by_host.is_empty()
            || !self.host_groups.is_empty()
            || cfg
                .rule
                .iter()
                .any(|r| r.devices.iter().any(|d| is_router_key(d.as_str())));
    }

    /// REQ: FLT-006 (T24.9, ADR-973) — the handle the quick rules read router names through.
    pub(crate) fn router_names_handle(&self) -> Arc<RouterNames> {
        Arc::clone(&self.router_names)
    }

    /// REQ: FLT-006 (T24.9, ADR-973) — the device-name task sets the router names it read from
    /// the routers' leases (address → label). Off the query path.
    pub fn set_router_names(&self, names: HashMap<IpAddr, Arc<str>>) {
        self.router_names.replace(names);
    }

    /// REQ: FLT-006 (T24.9, ADR-973) — the router name an address was given, when a client,
    /// group or rule uses router names (else `None` at once).
    pub fn router_name(&self, ip: IpAddr) -> Option<Arc<str>> {
        if !self.any_router_names {
            return None;
        }
        self.router_names.get(ip)
    }

    /// REQ: FLT-006 (T24.9, ADR-973) — the addresses a router gave this name now (the query
    /// log's `hostname:` filter).
    pub fn router_name_addresses(&self, label: &str) -> Vec<IpAddr> {
        self.router_names.addresses(label)
    }

    /// REQ: CLD-923 (T36.8a) — the device keys of the devices in this table. A key whose device is
    /// gone identifies nobody.
    fn index_device_keys(&mut self, cfg: &Config) {
        if cfg.device_key.is_empty() {
            return;
        }
        let owners: HashMap<&str, u16> = cfg
            .client
            .iter()
            .zip(0u16..)
            .filter_map(|(c, i)| Some((c.id.as_ref()?.as_str(), i)))
            .collect();
        for k in &cfg.device_key {
            let Some(&ci) = owners.get(&*k.device) else {
                continue;
            };
            let r = KeyRef {
                key_id: k.key_id,
                until: k.until,
            };
            match &k.secret {
                KeySecret::Label(l) => {
                    self.by_label.insert(l.clone(), r);
                }
                KeySecret::DohSha256(h) => {
                    self.by_doh.insert(*h, r);
                }
            }
            let id = format!("key:{:032x}", u128::from_be_bytes(k.key_id));
            self.by_id.insert(id.into(), ci);
        }
    }

    /// REQ: CLD-923, NFR-001 — whether any device key is in force.
    #[inline]
    pub fn has_device_keys(&self) -> bool {
        !(self.by_label.is_empty() && self.by_doh.is_empty())
    }

    /// REQ: CLD-923 (ADR-1177) — the key ID of a DoT label in force.
    pub fn key_of_label(&self, label: &str, now: impl FnOnce() -> u64) -> Option<[u8; 16]> {
        self.by_label.get(label)?.valid(now)
    }

    /// REQ: CLD-923 (ADR-1177) — whether any DoH key is in force, so whether a path is worth hashing.
    pub fn has_doh_keys(&self) -> bool {
        !self.by_doh.is_empty()
    }

    /// REQ: CLD-923 (ADR-1177) — the key ID of a DoH key in force, by the key's SHA-256.
    pub fn key_of_doh(&self, sha256: &[u8; 32], now: impl FnOnce() -> u64) -> Option<[u8; 16]> {
        self.by_doh.get(sha256)?.valid(now)
    }

    /// REQ: DNS-901 (T36.2) — whether a device is configured with the match key `id:<id>`
    /// (`id` lowercase). Two hash lookups, no allocation; a revoked key is simply gone.
    pub fn has_client_id(&self, id: &str) -> bool {
        self.by_id.contains_key(id)
    }

    /// Identifies the sender of a query.
    pub fn identify(
        &self,
        peer: IpAddr,
        client_id: Option<&str>,
        edns_mac: Option<[u8; 6]>,
        neighbors: &Neighbors,
        workloads: &crate::workloads::Workloads,
    ) -> Identity {
        let peer = peer.to_canonical();
        // A short scan (a home has a handful of networks), no allocation: query path.
        let net = self
            .group_nets
            .iter()
            .find(|(n, _)| n.contains(peer))
            .map(|(_, g)| *g);
        let found = |client, source| Identity {
            client: Some(client),
            source,
            net,
        };
        if let Some(id) = client_id
            && let Some(&c) = self.by_id.get(id)
        {
            return found(c, IdSource::ClientId);
        }
        if !self.by_mac.is_empty() {
            // An EDNS MAC is only as trustworthy as whoever added it.
            if let Some(mac) = edns_mac
                && self.trust_mac.iter().any(|n| n.contains(peer))
                && let Some(&c) = self.by_mac.get(&mac)
            {
                return found(c, IdSource::EdnsMac);
            }
            if let Some(mac) = neighbors.get(peer)
                && let Some(&c) = self.by_mac.get(&mac)
            {
                return found(c, IdSource::NeighborMac);
            }
        }
        // REQ: FLT-017 (ADR-150) — a pod address is its workload, before IP and CIDR: a
        // `[[client]]` keyed by a pod address is stale after the first rollout. One relaxed
        // load when there are no workloads; else one `ArcSwap` load and one hash lookup.
        if workloads.is_active()
            && let Some(hit) = workloads.load().get(peer)
        {
            let group = hit.workload.group.as_deref().and_then(|g| self.group_id(g));
            return Identity {
                client: None,
                source: IdSource::Workload,
                net: group.or(net),
            };
        }
        if let Some(&c) = self.by_ip.get(&peer) {
            return found(c, IdSource::Ip);
        }
        if let Some((_, c)) = self.cidrs.iter().find(|(n, _)| n.contains(peer)) {
            return found(*c, IdSource::Cidr);
        }
        // REQ: FLT-006 (T24.24, ADR-973 owner decision, ADR-976) — the router's name for the address,
        // after the most specific CIDR (a client's or a group's network), before `default`: a device
        // can't take a looser client's identity by naming itself after it. A client that names it,
        // else the group that lists it (which takes the device like a network does). One lock-free
        // load and two lookups, and only when a client or group uses a name and no network has
        // already taken the device.
        if net.is_none()
            && (!self.by_host.is_empty() || !self.host_groups.is_empty())
            && let Some(label) = self.router_name(peer)
        {
            if let Some(&c) = self.by_host.get(&*label) {
                return found(c, IdSource::Hostname);
            }
            if let Some(&g) = self.host_groups.get(&*label) {
                return Identity {
                    client: None,
                    source: IdSource::Hostname,
                    net: Some(g),
                };
            }
        }
        Identity {
            client: None,
            source: IdSource::Default,
            net,
        }
    }

    /// REQ: CLD-901 (T36.4, spec/14 §12.2) — identifies the sender of a query that came over a relayed
    /// stream: by the client ID it carries and by nothing else. The address is the cloud's claim,
    /// so no IP, CIDR, MAC, workload, router name or network group applies; a stream with no known
    /// client ID is `default`. Allocation-free, like [`Self::identify`].
    pub fn identify_relayed(&self, client_id: Option<&str>) -> Identity {
        if let Some(id) = client_id
            && let Some(&c) = self.by_id.get(id)
        {
            return Identity {
                client: Some(c),
                source: IdSource::ClientId,
                net: None,
            };
        }
        Identity {
            client: None,
            source: IdSource::Default,
            net: None,
        }
    }

    /// REQ: FLT-006, API-010 (T24.30, ADR-996) — the key `ident` (from [`Self::identify`] with the
    /// same inputs) matched on, and where its group came from. Off the query path: it allocates.
    /// The inputs must be the ones given to `identify`, so the answer can't name another key.
    pub fn match_key(
        &self,
        ident: Identity,
        peer: IpAddr,
        client_id: Option<&str>,
        edns_mac: Option<[u8; 6]>,
        neighbors: &Neighbors,
    ) -> MatchedKey {
        let peer = peer.to_canonical();
        let mac_text = |m: [u8; 6]| {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        };
        let key = match ident.source {
            IdSource::ClientId => client_id.map(|c| format!("id:{c}")),
            IdSource::EdnsMac => edns_mac.map(mac_text),
            IdSource::NeighborMac => neighbors.get(peer).map(mac_text),
            IdSource::Workload | IdSource::Default => None,
            IdSource::Hostname => self.router_name(peer).map(|l| format!("hostname:{l}")),
            IdSource::Ip => Some(peer.to_string()),
            IdSource::Cidr => self
                .cidrs
                .iter()
                .find(|(n, _)| n.contains(peer))
                .map(|(n, _)| n.to_string()),
        };
        let own = self.client(ident).is_some_and(|c| !c.inherit);
        let net_key = || {
            self.group_nets
                .iter()
                .find(|(n, _)| n.contains(peer))
                .map(|(n, _)| n.to_string())
        };
        let (group_from, group_key) = if own {
            (GroupFrom::Device, None)
        } else if ident.source == IdSource::Workload {
            (GroupFrom::Workload, None)
        } else if ident.source == IdSource::Hostname && ident.client.is_none() {
            (GroupFrom::RouterName, key.clone())
        } else if ident.net.is_some() {
            (GroupFrom::Network, net_key())
        } else {
            (GroupFrom::Default, None)
        };
        MatchedKey {
            key,
            group_from,
            group_key,
        }
    }

    /// The group a network gives a device, if any (ADR-050).
    pub fn network_group(&self, ip: IpAddr) -> Option<u16> {
        let ip = ip.to_canonical();
        self.group_nets
            .iter()
            .find(|(n, _)| n.contains(ip))
            .map(|(_, g)| *g)
    }

    /// Group indices for an identity, highest priority first.
    pub fn group_ids(&self, id: Identity) -> &[u16] {
        match self.client(id) {
            Some(c) if !c.inherit => &c.groups,
            _ => id
                .net
                .and_then(|g| self.single.get(usize::from(g)))
                .map_or(&self.default_group, |s| s.as_slice()),
        }
    }

    /// Group names for an identity, highest priority first (for routing `match_group`).
    pub fn group_names(&self, id: Identity) -> &[Box<str>] {
        match self.client(id) {
            Some(c) if !c.inherit => &c.group_names,
            _ => id
                .net
                .and_then(|g| self.single_names.get(usize::from(g)))
                .map_or(&self.default_names, |s| s.as_slice()),
        }
    }

    /// The group whose settings apply (highest priority).
    /// The `default` group's index: where devices no group claims belong.
    pub fn default_group_id(&self) -> u16 {
        self.default_group[0]
    }

    pub fn primary_group(&self, id: Identity) -> &Group {
        let g = self
            .group_ids(id)
            .first()
            .copied()
            .unwrap_or(self.default_group[0]);
        &self.groups[usize::from(g)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workloads::Workloads;

    // REQ: FLT-005 (ADR-050) — VLANs as groups.
    #[test]
    fn flt_005_network_groups() {
        let cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[group]]
name = "iot"
networks = ["10.20.2.0/24"]

[[group]]
name = "lab"
networks = ["10.50.5.0/24"]

[[group]]
name = "kids"
priority = 10

[[group]]
name = "printers"
networks = ["10.20.2.128/25"]

[[client]]
name = "Living room TV"
match = ["10.20.2.40"]

[[client]]
name = "Kids tablet"
match = ["10.20.2.41"]
groups = ["kids"]
"#,
            )
            .load()
            .unwrap()
            .config;
        let t = ClientTable::from_config(&cfg);
        let n = Neighbors::default();
        let names = |ip: &str| -> Vec<String> {
            let id = t.identify(ip.parse().unwrap(), None, None, &n, Workloads::none());
            t.group_names(id).iter().map(ToString::to_string).collect()
        };
        // An unknown device on the IoT VLAN is in `iot`.
        assert_eq!(names("10.20.2.99"), ["iot"]);
        // Naming a device keeps its network group.
        assert_eq!(names("10.20.2.40"), ["iot"]);
        let tv = t.identify(
            "10.20.2.40".parse().unwrap(),
            None,
            None,
            &n,
            Workloads::none(),
        );
        assert_eq!(t.client(tv).unwrap().name.as_ref(), "Living room TV");
        // Explicit groups win over the network.
        assert_eq!(names("10.20.2.41"), ["kids"]);
        // The most specific network wins.
        assert_eq!(names("10.20.2.200"), ["printers"]);
        assert_eq!(names("10.50.5.10"), ["lab"]);
        // Outside every network: `default`.
        assert_eq!(names("10.1.1.1"), ["default"]);
        assert_eq!(
            t.network_group("10.50.5.10".parse().unwrap())
                .map(|g| &*t.groups()[usize::from(g)].name),
            Some("lab")
        );
        assert_eq!(
            t.primary_group(t.identify(
                "10.50.5.10".parse().unwrap(),
                None,
                None,
                &n,
                Workloads::none()
            ))
            .name
            .as_ref(),
            "lab"
        );
    }

    fn table() -> ClientTable {
        let cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[list]]
name = "ads"
rules = ["||ads.example.com^"]

[[group]]
name = "kids"
lists = ["ads"]
priority = 10

[[group]]
name = "iot"
priority = 5

[[client]]
name = "tablet"
match = ["id:kids-tablet", "aa:bb:cc:dd:ee:01"]
groups = ["kids", "iot"]

[[client]]
name = "tv"
match = ["192.168.1.30", "fd00::30"]
groups = ["iot"]

[[client]]
name = "office"
match = ["10.0.0.0/8", "10.5.0.0/16"]

[[client]]
name = "printer"
match = ["10.5.5.5"]

[[client]]
name = "phone"
match = ["hostname:phone"]

[clients]
trust_edns_mac_from = ["192.168.1.1/32"]
"#,
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        ClientTable::from_config(&cfg)
    }

    fn who(
        t: &ClientTable,
        ip: &str,
        id: Option<&str>,
        mac: Option<[u8; 6]>,
        n: &Neighbors,
    ) -> (String, IdSource) {
        let i = t.identify(ip.parse().unwrap(), id, mac, n, Workloads::none());
        (
            t.client(i).map_or("-".into(), |c| c.name.to_string()),
            i.source,
        )
    }

    #[test]
    fn flt_006_identification_chain() {
        let t = table();
        let n = Neighbors::default();
        let tablet_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        assert_eq!(
            who(&t, "192.168.1.99", Some("kids-tablet"), None, &n),
            ("tablet".into(), IdSource::ClientId)
        );
        // EDNS MAC: only from the trusted forwarder.
        assert_eq!(
            who(&t, "192.168.1.1", None, Some(tablet_mac), &n),
            ("tablet".into(), IdSource::EdnsMac)
        );
        assert_eq!(
            who(&t, "192.168.1.77", None, Some(tablet_mac), &n),
            ("-".into(), IdSource::Default)
        );
        // Neighbor table, including IPv4-mapped IPv6 peers on dual-stack sockets.
        n.replace([("192.168.1.77".parse().unwrap(), tablet_mac)]);
        assert_eq!(
            who(&t, "192.168.1.77", None, None, &n),
            ("tablet".into(), IdSource::NeighborMac)
        );
        assert_eq!(
            who(&t, "::ffff:192.168.1.77", None, None, &n),
            ("tablet".into(), IdSource::NeighborMac)
        );
        assert_eq!(
            who(&t, "192.168.1.30", None, None, &n),
            ("tv".into(), IdSource::Ip)
        );
        assert_eq!(
            who(&t, "fd00::30", None, None, &n),
            ("tv".into(), IdSource::Ip)
        );
        // Exact IP beats CIDR; the most specific CIDR wins.
        assert_eq!(
            who(&t, "10.5.5.5", None, None, &n),
            ("printer".into(), IdSource::Ip)
        );
        assert_eq!(
            who(&t, "10.5.9.9", None, None, &n),
            ("office".into(), IdSource::Cidr)
        );
        assert_eq!(
            who(&t, "172.16.0.1", None, None, &n),
            ("-".into(), IdSource::Default)
        );
        assert!(t.uses_macs());
        // REQ: FLT-006 (T24.24, ADR-973 owner decision) — a router name ranks below the most
        // specific CIDR and above `default`: in the office network the CIDR identifies the
        // device even though a client has its router name; outside every CIDR the name does.
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        t.set_router_names(
            [
                (ip("10.5.9.9"), Arc::from("phone")),
                (ip("172.16.0.1"), Arc::from("phone")),
            ]
            .into_iter()
            .collect(),
        );
        assert_eq!(
            who(&t, "10.5.9.9", None, None, &n),
            ("office".into(), IdSource::Cidr)
        );
        assert_eq!(
            who(&t, "172.16.0.1", None, None, &n),
            ("phone".into(), IdSource::Hostname)
        );
        assert_eq!(
            who(&t, "172.16.0.2", None, None, &n),
            ("-".into(), IdSource::Default)
        );
    }

    // REQ: FLT-006 (T24.24, ADR-973) — a group's network takes a device before a router name
    // does; a device in no network is the name's.
    // REQ: CLD-901 (T36.4, spec/14 §12.2) — a relayed stream is identified by its client ID and
    // nothing else: the address it reports (an IP, a CIDR, a network, a MAC in the neighbor table)
    // never matches, whatever the table holds for it.
    #[test]
    fn cld_901_relayed_identity_is_the_client_id_alone() {
        let t = table();
        let n = Neighbors::default();
        let id = |i: Identity| {
            (
                t.client(i).map_or("-".into(), |c| c.name.to_string()),
                i.source,
            )
        };
        // The key still identifies, with no network group attached.
        let by_id = t.identify_relayed(Some("kids-tablet"));
        assert_eq!(id(by_id), ("tablet".into(), IdSource::ClientId));
        assert_eq!(by_id.net, None);
        // No key or an unknown key: the default identity, though the same address on a socket is
        // the TV (an IP rule) or the printer.
        assert_eq!(
            id(t.identify_relayed(None)),
            ("-".into(), IdSource::Default)
        );
        assert_eq!(
            id(t.identify_relayed(Some("nobody"))),
            ("-".into(), IdSource::Default)
        );
        assert_eq!(
            who(&t, "192.168.1.30", None, None, &n),
            ("tv".into(), IdSource::Ip),
            "the same address, on a socket, is the TV"
        );
        assert_eq!(
            who(&t, "10.5.5.5", None, None, &n),
            ("printer".into(), IdSource::Ip)
        );
    }

    #[test]
    fn flt_006_group_network_beats_router_name() {
        let cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[group]]
name = "guest"
networks = ["10.9.0.0/16"]

[[group]]
name = "kids"
router_names = ["kids-ipad"]
"#,
            )
            .load()
            .unwrap()
            .config;
        let t = ClientTable::from_config(&cfg);
        let n = Neighbors::default();
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        t.set_router_names(
            [
                (ip("10.9.1.1"), Arc::from("kids-ipad")),
                (ip("10.8.1.1"), Arc::from("kids-ipad")),
            ]
            .into_iter()
            .collect(),
        );
        let names = |s: &str| -> Vec<String> {
            let id = t.identify(ip(s), None, None, &n, Workloads::none());
            t.group_names(id).iter().map(ToString::to_string).collect()
        };
        assert_eq!(names("10.9.1.1"), ["guest"]);
        assert_eq!(names("10.8.1.1"), ["kids"]);
    }

    // REQ: FLT-006 (T24.9, ADR-973) — a router's name for an address: a client that names it, or
    // the group that lists it (which takes the device like a network does). The exact address
    // still wins, and the names follow the addresses they are given now.
    #[test]
    fn flt_006_router_names_match_clients_and_groups() {
        let cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                r#"
[[group]]
name = "kids"
router_names = ["kids-ipad"]

[[group]]
name = "iot"
router_names = ["printer"]

[[client]]
name = "Kitchen tablet"
match = ["hostname:kitchen-tablet"]
groups = ["kids"]

[[client]]
name = "Pinned TV"
match = ["10.20.2.40"]
"#,
            )
            .load()
            .unwrap()
            .config;
        let t = ClientTable::from_config(&cfg);
        let n = Neighbors::default();
        let id_of = |ip: &str| t.identify(ip.parse().unwrap(), None, None, &n, Workloads::none());
        let groups_of = |ip: &str| -> Vec<String> {
            let id = id_of(ip);
            t.group_names(id).iter().map(ToString::to_string).collect()
        };
        // Until the device task gives the names, an address with no other match is the default.
        assert_eq!(id_of("10.20.2.50").source, IdSource::Default);
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        t.set_router_names(
            [
                (ip("10.20.2.50"), Arc::from("kitchen-tablet")),
                (ip("10.20.2.40"), Arc::from("kitchen-tablet")),
                (ip("10.20.2.60"), Arc::from("kids-ipad")),
                (ip("10.20.2.70"), Arc::from("printer")),
            ]
            .into_iter()
            .collect(),
        );
        let k = id_of("10.20.2.50");
        assert_eq!(k.source, IdSource::Hostname);
        assert_eq!(t.client(k).map(|c| &*c.name), Some("Kitchen tablet"));
        assert_eq!(groups_of("10.20.2.50"), ["kids"]);
        // The exact address wins over the name the router gave the same device.
        let tv = id_of("10.20.2.40");
        assert_eq!(tv.source, IdSource::Ip);
        assert_eq!(t.client(tv).map(|c| &*c.name), Some("Pinned TV"));
        // A group's router name takes a device no client names.
        let ipad = id_of("10.20.2.60");
        assert_eq!((ipad.source, ipad.client), (IdSource::Hostname, None));
        assert_eq!(groups_of("10.20.2.60"), ["kids"]);
        assert_eq!(groups_of("10.20.2.70"), ["iot"]);
        let mut named = t.router_name_addresses("kitchen-tablet");
        named.sort();
        assert_eq!(named, [ip("10.20.2.40"), ip("10.20.2.50")]);
        // Cleared: the names stop matching at once.
        t.set_router_names(HashMap::new());
        assert_eq!(id_of("10.20.2.50").source, IdSource::Default);
    }

    #[test]
    fn flt_009_pause_global_and_per_group() {
        let p = Pause::default();
        let now = || 1000;
        assert!(!p.is_paused("kids", now));
        p.pause_group("kids", 1600);
        assert!(p.is_paused("kids", now));
        assert!(!p.is_paused("default", now));
        assert!(!p.is_paused("kids", || 1600), "expires");
        p.pause_all(2000);
        assert!(p.is_paused("default", now));
        assert_eq!(p.active(1000).len(), 2);
        p.pause_all(0);
        p.pause_group("kids", 0);
        assert!(!p.is_paused("kids", now));
        assert_eq!(p.active(0), vec![]);
    }

    #[test]
    fn flt_005_groups_by_priority() {
        let t = table();
        let n = Neighbors::default();
        let tablet = t.identify(
            "1.2.3.4".parse().unwrap(),
            Some("kids-tablet"),
            None,
            &n,
            Workloads::none(),
        );
        let names: Vec<&str> = t.group_names(tablet).iter().map(|g| &**g).collect();
        assert_eq!(names, ["kids", "iot"]);
        assert_eq!(&*t.primary_group(tablet).name, "kids");
        let unknown = t.identify(
            "172.16.0.1".parse().unwrap(),
            None,
            None,
            &n,
            Workloads::none(),
        );
        assert_eq!(t.group_names(unknown).len(), 1);
        assert_eq!(&*t.primary_group(unknown).name, "default");
        assert_eq!(
            t.primary_group(unknown).lists,
            None,
            "implicit default: every list"
        );
        let office = t.identify(
            "10.1.1.1".parse().unwrap(),
            None,
            None,
            &n,
            Workloads::none(),
        );
        assert_eq!(&*t.primary_group(office).name, "default");
    }
}
