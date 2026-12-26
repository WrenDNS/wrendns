// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922, FLT-003 (spec/14 §6.4, §14.10; ADR-1173, ADR-1193) — `spec/vectors/tunnel/verdict.json`: policies
//! as cloud views, queries, and the verdict of each. The node's own builder makes the view from a
//! configuration; a policy made from nothing but that view, as the cloud resolver makes it, must
//! give the verdicts that are written by hand below; and home, with the configuration itself, must
//! give the same ones, except where a line says that it differs. Regenerate the file with
//!
//! ```text
//! cargo test -p wrendns --bin wrendns -- --ignored write_verdict_vectors
//! ```

#![allow(clippy::expect_used, clippy::unwrap_used)] // test code

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use wrendns_config::device_key::{DeviceKey, KeySecret};
use wrendns_config::safesearch::Engine;
use wrendns_config::{Config, GroupConfig, RuleConfig, SafeString, ScheduleConfig, categories};
use wrendns_filter::compile::{CompileOptions, ListData, ListInput, compile};
use wrendns_filter::matcher::{Attribution, Lookup, Matcher, RuleRef};
use wrendns_filter::parse::ListOptions;
use wrendns_filter::rewrite::ListRewrite;
use wrendns_filter::snapshot::Snapshot;
use wrendns_net::ClientId;
use wrendns_policy::{CategoryList, ClientTable, Neighbors, Pause, QuickRules, Workloads};
use wrendns_proto::{
    NameBuf, Query, ResponseBuilder, build_query, parse_query, rcode, records, rtype,
};
use wrendns_tunnel::cloud::{
    CloudViewSigned, Owner, SafeSearchEngine, ViewKey, canonical_json, check_view, view_bytes,
};
use wrendns_tunnel::view_policy::judge;
use wrendns_verdict::{
    Action, Answers, Block, Cause, FilterState, Rules, SafeSearch, ScheduleNow, Who, answer,
    decide, identify, inspect,
};

use super::view::{Inputs, Source, build};

const FILE: &str = "verdict.json";

/// 2027-01-15, a Friday, 09:00 in Berlin.
const DAY: i64 = 1_800_000_000;
const HOUR: i64 = 3600;
/// 2027-07-15, 19:00 UTC: 21:00 in Berlin, in summer.
const SUMMER_EVENING: i64 = DAY + 181 * 24 * HOUR + 11 * HOUR;

/// The home's configuration. What may not leave it (a private address, an internal name, a rule by
/// address) is in it on purpose.
const HOME: &str = r##"
[local]
device_domain = "hearth.example"

[[client]]
name = "kids phone"
id = "dev_00000000000000000000000000000001"
match = ["192.168.7.21"]
groups = ["kids"]
[[client]]
name = "plain laptop"
id = "dev_00000000000000000000000000000002"
match = ["192.168.7.22"]
[[client]]
name = "open tablet"
id = "dev_00000000000000000000000000000003"
match = ["192.168.7.23"]
groups = ["open"]
[[client]]
name = "strict tv"
id = "dev_00000000000000000000000000000004"
match = ["192.168.7.24"]
groups = ["strict"]
[[client]]
name = "shared tablet"
id = "dev_00000000000000000000000000000005"
match = ["192.168.7.25"]
groups = ["strict", "kids"]
[[client]]
name = "quiet watch"
id = "dev_00000000000000000000000000000006"
match = ["192.168.7.26"]
groups = ["quiet"]

[[list]]
name = "ads"
url = "https://lists.example.org/ads.txt"
[[list]]
name = "exact"
url = "https://lists.example.org/exact.txt"
match = "exact"
[[list]]
name = "friends"
url = "https://lists.example.org/friends.txt"
kind = "allow"
[[list]]
name = "homework"
url = "https://lists.example.org/homework.txt"
[[list]]
name = "trial"
url = "https://lists.example.org/trial.txt"
mode = "shadow"
[[list]]
name = "zone"
url = "https://lists.example.org/zone.txt"
format = "rpz"

[[group]]
name = "default"

[[group]]
name = "kids"
priority = 10
lists = ["ads"]
block_mode = "nxdomain"
block_ttl = 120
blocked_services = ["tiktok"]
schedules = ["bedtime", "homework time"]
safe_search = true
safe_search_engines = ["google"]
youtube_restrict = "moderate"
rebinding_protection = true
block_answer_ips = ["198.51.100.0/24"]
rewrite = [
  { domain = "play.example", answer = "203.0.113.9" },
  { domain = "calm.example", answer = "calm.example.net" },
  { domain = "nas.example", answer = "192.168.7.3" },
  { domain = "wiki.example", answer = "wiki.hearth.example" },
]

[[group]]
name = "open"
lists = []
block_mode = "custom_ip"
block_ips = ["203.0.113.80", "2001:db8::80", "192.168.7.2"]

[[group]]
name = "strict"
priority = 5
lists = ["ads", "exact"]
block_mode = "refused"
ede = "filtered"
ede_text = false

[[group]]
name = "quiet"
lists = ["ads"]
block_mode = "nodata"
filter_aaaa = true
content = { level = "enhanced", categories = ["gambling"] }

[[rule]]
id = "cdn"
action = "block"
domain = '^cdn[0-9]+\.example$'
match = "regex"
[[rule]]
id = "games"
action = "block"
domain = "games.example"
groups = ["kids"]
[[rule]]
id = "later"
action = "block"
domain = "later.example"
expires = "2999-01-01T00:00:00Z"
[[rule]]
id = "old"
action = "block"
domain = "old.example"
expires = "2020-01-01T00:00:00Z"
[[rule]]
id = "only"
action = "block"
domain = "only.example"
match = "exact"
[[rule]]
id = "printer"
action = "block"
domain = "printer.example"
devices = ["192.168.7.22"]
[[rule]]
id = "school"
action = "allow"
domain = "school.ads.example"
[[rule]]
id = "solo"
action = "block"
domain = "solo.example"
devices = ["open tablet"]

[[schedule]]
name = "bedtime"
action = "block_all"
window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
[[schedule]]
name = "homework time"
action = "enable_lists"
lists = ["homework"]
window = [{ days = ["mon", "tue", "wed", "thu", "fri"], start = "15:00", end = "18:00" }]
"##;

/// The list texts. A category's list has the last one, whatever the catalog calls it.
fn text(list: &str) -> &'static str {
    match list {
        "ads" => {
            "||ads.example^\n\
             @@||good.ads.example^\n\
             /^tracker[0-9]+\\.example$/\n\
             ||v6only.example^$dnstype=AAAA\n\
             ||track.example^\n\
             |pinned.example^$dnsrewrite=203.0.113.8\n\
             |moved.example^$dnsrewrite=NOERROR;CNAME;safe.example.net\n\
             |inside.example^$dnsrewrite=192.168.7.4\n\
             ||inside.example^\n"
        }
        "exact" => "one.example\n",
        "friends" => "friend.track.example\n",
        "homework" => "||videos.example^\n",
        "trial" => "||trial.example^\n",
        "zone" => {
            "$TTL 60\n\
             @ IN SOA localhost. root.localhost. 1 3600 600 86400 60\n\
             @ IN NS localhost.\n\
             nx.example CNAME .\n"
        }
        "svc-tiktok" => "||tiktok.example^\n",
        l if l.starts_with("cat-") => "||bets.example^\n",
        other => panic!("no text for the list {other}"),
    }
}

/// The devices by a short name: the number in the device ID, and in its keys.
const DEVICES: [(&str, u8); 6] = [
    ("kids", 1),
    ("plain", 2),
    ("open", 3),
    ("strict", 4),
    ("shared", 5),
    ("quiet", 6),
];

fn number(device: &str) -> u8 {
    DEVICES.iter().find(|(d, _)| *d == device).expect(device).1
}

fn device_id(n: u8) -> String {
    format!("dev_{n:032x}")
}

/// The secret value of a device's key: 26 characters, for `DoH` and `DoT`.
fn credential(n: u8, how: How) -> String {
    let first = if how.doh() { "h" } else { "t" };
    let last = char::from(b'a' + n);
    format!("{first}{}{last}", "abcdefghijkmnpqrstuvwxyz")
}

fn key_id(n: u8, how: How) -> [u8; 16] {
    [if how.doh() { 0x10 } else { 0x20 } + n; 16]
}

fn sha256(b: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

/// Where a query is answered, and over what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    CloudDoh,
    CloudDot,
    HomeDoh,
    HomeDot,
}
use How::{CloudDoh, CloudDot, HomeDoh, HomeDot};

impl How {
    fn doh(self) -> bool {
        matches!(self, CloudDoh | HomeDoh)
    }

    fn cloud(self) -> bool {
        matches!(self, CloudDoh | CloudDot)
    }

    /// The same query, asked at home.
    fn at_home(self) -> Self {
        if self.doh() { HomeDoh } else { HomeDot }
    }

    /// spec/14 §6.4 "Public answers only".
    fn answers(self) -> Answers {
        match self {
            CloudDoh => Answers::PublicOnly,
            HomeDoh => Answers::All,
            CloudDot | HomeDot => Answers::SentInClear,
        }
    }
}

// ---- a policy, and its verdict -------------------------------------------------------------------------

struct Policy {
    clients: Arc<ClientTable>,
    quick: QuickRules,
    schedules: ScheduleNow,
    filter: FilterState,
    safe_search: SafeSearch,
}

/// One list for the compiler.
struct Text {
    name: String,
    options: ListOptions,
    shadow: bool,
    text: &'static str,
}

impl Policy {
    fn new(
        cfg: &Config,
        clients: ClientTable,
        lists: &[Text],
        safe_search: SafeSearch,
        at: i64,
    ) -> Self {
        let clients = Arc::new(clients);
        let (compiled, not_compiled) = wrendns_config::schedule::compile_all(cfg);
        assert!(not_compiled.is_empty(), "a schedule that does not compile");
        let schedules = ScheduleNow::compute(cfg, &compiled, clients.groups(), at);
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("snap");
        let inputs = lists
            .iter()
            .map(|l| ListInput {
                name: l.name.clone(),
                options: l.options,
                data: ListData::Bytes(l.text.as_bytes().to_vec()),
                source_hash: wrendns_filter::fetch::content_hash(l.text.as_bytes()),
                size: l.text.len() as u64,
            })
            .collect();
        compile(inputs, &out, &CompileOptions::default()).unwrap();
        let snapshot = Arc::new(Snapshot::open(&out).unwrap());
        let matcher = Arc::new(Matcher::with_lookup(Some(snapshot), Lookup::Indexed).unwrap());
        let shadow: Vec<Box<str>> = lists
            .iter()
            .filter(|l| l.shadow)
            .map(|l| l.name.as_str().into())
            .collect();
        let filter = FilterState::new(matcher, Arc::clone(&clients), &schedules, &shadow);
        assert_eq!(filter.missing(&schedules), []);
        let quick = QuickRules::from_config(cfg, &clients);
        Self {
            clients,
            quick,
            schedules,
            filter,
            safe_search,
        }
    }

    /// The home's own policy, from its configuration.
    fn of_home(cfg: &Config, at: i64) -> Self {
        // The view names the zone of a schedule that has none: the node's own, here Berlin.
        let mut cfg = cfg.clone();
        for s in &mut cfg.schedule {
            s.tz.get_or_insert(SafeString::new(ZONE).unwrap());
        }
        let lists: Vec<Text> = categories::expand_lists(&cfg)
            .list
            .iter()
            .map(|l| Text {
                name: l.name.to_string(),
                options: ListOptions {
                    kind: l.kind,
                    match_mode: l.match_mode,
                    format: l.format,
                },
                shadow: l.mode == wrendns_config::ListMode::Shadow,
                text: text(&l.name),
            })
            .collect();
        let clients = ClientTable::from_config(&cfg);
        Self::new(&cfg, clients, &lists, SafeSearch::builtin().clone(), at)
    }

    /// The policy of a view, from the view alone: what the cloud resolver does. `cloud`: every group
    /// refuses an answer with an address that is not public (spec/14 §6.4 "Public answers only").
    fn of_view(v: &CloudViewSigned, cloud: bool, at: i64) -> Self {
        check_view(v).unwrap();
        assert_eq!(judge(v), "accept");
        let mut cfg = Config::default();
        cfg.group.clear();
        let mut category_lists: HashMap<Box<str>, Vec<CategoryList>> = HashMap::new();
        for e in &v.entries {
            let mut b: Map<String, Value> = serde_json::from_slice(&e.body).unwrap();
            match e.kind.as_str() {
                "group" => {
                    let lists = b.remove("category_lists").unwrap();
                    let lists = lists.as_array().unwrap().iter().map(|c| CategoryList {
                        list: c["list"].as_str().unwrap().into(),
                        category: c["category"].as_str().map(Into::into),
                    });
                    category_lists.insert(e.name.as_str().into(), lists.collect());
                    b.insert("name".into(), json!(e.name));
                    let mut g: GroupConfig = serde_json::from_value(Value::Object(b)).unwrap();
                    g.rebinding_protection |= cloud;
                    cfg.group.push(g);
                }
                "rule" => {
                    b.insert("id".into(), json!(e.name));
                    let r: RuleConfig = serde_json::from_value(Value::Object(b)).unwrap();
                    cfg.rule.push(r);
                }
                "schedule" => {
                    b.insert("name".into(), json!(e.name));
                    let s: ScheduleConfig = serde_json::from_value(Value::Object(b)).unwrap();
                    cfg.schedule.push(s);
                }
                _ => {}
            }
        }
        // A rule names a device by its ID, so the ID is the name here.
        for d in &v.devices {
            cfg.client.push(
                serde_json::from_value(json!({
                    "name": d.device_id, "id": d.device_id, "groups": d.groups, "match": [],
                }))
                .unwrap(),
            );
            cfg.device_key
                .extend(d.keys.iter().map(|k| key_of(k, &d.device_id)));
        }
        let word = |s: &str| json!(s);
        let lists: Vec<Text> = v
            .lists
            .iter()
            .map(|l| {
                let text = text(&l.name);
                assert_eq!(sha256(text.as_bytes())[..], l.source_sha256[..]);
                Text {
                    name: l.name.clone(),
                    options: ListOptions {
                        kind: serde_json::from_value(word(&l.kind)).unwrap(),
                        match_mode: serde_json::from_value(word(&l.match_mode)).unwrap(),
                        format: serde_json::from_value(word(&l.format)).unwrap(),
                    },
                    shadow: l.mode == "shadow",
                    text,
                }
            })
            .collect();
        let engine = |e: &SafeSearchEngine| Engine {
            id: e.id.clone(),
            name: e.name.clone(),
            target: e.target.clone(),
            moderate: (!e.moderate.is_empty()).then(|| e.moderate.clone()),
            domains: e.domains.clone(),
        };
        let engines = SafeSearch::new(v.safe_search.iter().map(engine).collect()).unwrap();
        let clients = ClientTable::with_category_lists(&cfg, &category_lists);
        let p = Self::new(&cfg, clients, &lists, engines, at);
        assert_eq!(p.quick.passed_over(), []);
        p
    }

    fn rules<'a>(&'a self, pause: &'a Pause, neighbors: &'a Neighbors) -> Rules<'a> {
        Rules {
            clients: &self.clients,
            quick: &self.quick,
            filter: Some(&self.filter),
            pause,
            neighbors,
            workloads: Workloads::none(),
            safe_search: &self.safe_search,
        }
    }

    /// The verdict of one query as the file gives it. `upstream` is asked about only where nothing
    /// decided before it.
    fn verdict(&self, q: &Ask) -> Value {
        // The key as the client sends it, recognised as the gate does.
        let n = number(q.device);
        let secret = credential(n, q.how);
        let id = if q.how.doh() {
            self.clients.key_of_doh(&sha256(secret.as_bytes()), || 0)
        } else {
            self.clients.key_of_label(&secret, || 0)
        };
        let id = id.expect("the device's key is in the policy");
        assert_eq!(id, key_id(n, q.how));
        let who = Who {
            peer: IpAddr::from([203, 0, 113, 200]),
            relayed: true,
            mac: None,
            client_id: Some(ClientId::of_key(&id)),
        };
        let (pause, neighbors) = (Pause::default(), Neighbors::default());
        let rules = self.rules(&pause, &neighbors);
        let msg = query(q.name, q.qtype);
        let query = parse_query(&msg).unwrap();
        let ident = identify(&self.clients, &who, &neighbors, Workloads::none());
        let v = decide(
            &rules,
            &self.schedules,
            &query,
            ident,
            &who,
            q.how.answers(),
        );
        let mut out = match &v.action {
            Action::Block(b) => blocked(&query, *b),
            Action::ListRewrite(ListRewrite::Rcode(rc)) => {
                json!({"action": "list_rewrite", "rcode": rc})
            }
            Action::ListRewrite(ListRewrite::Cname(t)) => {
                json!({"action": "list_rewrite", "target": t.trim_end_matches('.')})
            }
            Action::ListRewrite(ListRewrite::Addrs(ips)) => {
                json!({"action": "list_rewrite", "addresses": ips})
            }
            Action::NoData => json!({"action": "no_data"}),
            Action::Address(ip) => json!({"action": "address", "addresses": [ip]}),
            Action::Alias(t) => {
                json!({"action": "alias", "target": t.display().to_string().trim_end_matches('.')})
            }
            Action::Resolve => json!({"action": "resolve"}),
        };
        let mut cause = v.cause;
        if !q.upstream.is_empty() {
            assert!(matches!(v.action, Action::Resolve), "{}", q.id);
            let answer = upstream(&query, q.upstream);
            if let Some((b, by)) = inspect(&rules, &query, &who, &answer) {
                out = blocked(&query, b);
                cause = Some(by);
            }
        }
        if let Some(c) = cause {
            let (kind, reference) = self.word(c);
            out["rule_kind"] = json!(kind);
            out["rule_ref"] = json!(reference);
        }
        out
    }

    /// What decided, in the query log's words.
    fn word(&self, c: Cause) -> (&'static str, String) {
        let list = |n: u16| self.filter.list_names[usize::from(n)].clone();
        let by = |a: Attribution| {
            let kind = match a.rule {
                RuleRef::Domain { .. } => "domain",
                RuleRef::ModRule { .. } | RuleRef::Rpz { .. } => "modifier",
                RuleRef::Regex { .. } => "regex",
            };
            (kind, list(a.list))
        };
        match c {
            Cause::Quick(m) => ("quick", self.quick.rules()[m.rule as usize].id.to_string()),
            Cause::Schedule(r) => {
                let name = self.schedules.names.iter().find(|(n, _)| *n == r);
                ("schedule", name.expect("a schedule").1.clone())
            }
            Cause::ListRewrite(n) => ("modifier", list(n)),
            Cause::Allowed(a) | Cause::Blocked(a) => by(a),
            Cause::Cname(n) => ("cname", list(n)),
            Cause::AnswerIp => ("answer_ip", String::new()),
        }
    }
}

fn key_of(k: &ViewKey, device: &str) -> DeviceKey {
    DeviceKey {
        key_id: k.key_id.as_slice().try_into().unwrap(),
        device: device.into(),
        secret: if k.dot_label.is_empty() {
            KeySecret::DohSha256(k.doh_sha256.as_slice().try_into().unwrap())
        } else {
            KeySecret::Label(k.dot_label.as_str().into())
        },
        created: 1,
        until: 0,
    }
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let n = NameBuf::from_presentation(name).unwrap();
    let mut buf = [0u8; 512];
    let len = build_query(&mut buf, 7, &n, qtype, 1, true, None).unwrap();
    buf[..len].to_vec()
}

/// A block with the answer that the device gets.
fn blocked(q: &Query<'_>, b: Block<'_>) -> Value {
    let mut out = [0u8; 1232];
    let n = answer::block(q, &mut out, b, 1232).unwrap();
    let msg = &out[..n];
    let ips: Vec<IpAddr> = records(msg)
        .unwrap()
        .flatten()
        .filter(|r| r.section == wrendns_proto::Section::Answer)
        .filter_map(|r| answer::answer_ip(r.rtype, r.rdata(msg)))
        .collect();
    let p = &b.group.block;
    json!({
        "action": "block", "group": &*b.group.name, "rcode": msg[3] & 15, "addresses": ips,
        "ttl": p.ttl, "ede": p.ede_code, "ede_text": if p.ede_text { b.reason } else { "" },
    })
}

/// An upstream's answer to `q`: a name for a CNAME, else an address, each owned by the one before.
fn upstream(q: &Query<'_>, chain: &[&str]) -> Vec<u8> {
    let mut out = [0u8; 1232];
    let mut b = ResponseBuilder::new(q, &mut out, rcode::NOERROR).unwrap();
    let mut owner: Option<NameBuf> = None;
    for r in chain {
        match r.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                b.answer_rdata(owner.as_ref(), rtype::A, 60, &ip.octets())
                    .unwrap();
            }
            Ok(IpAddr::V6(ip)) => {
                b.answer_rdata(owner.as_ref(), rtype::AAAA, 60, &ip.octets())
                    .unwrap();
            }
            Err(_) => {
                let to = NameBuf::from_presentation(r).unwrap();
                b.answer_rdata(owner.as_ref(), rtype::CNAME, 60, to.as_wire())
                    .unwrap();
                owner = Some(to);
            }
        }
    }
    let n = b.finish(None).unwrap();
    out[..n].to_vec()
}

// ---- the views --------------------------------------------------------------------------------------

const ZONE: &str = "Europe/Berlin";

fn home() -> Config {
    let mut cfg: Config = toml::from_str(HOME).unwrap();
    for (_, n) in DEVICES {
        for how in [HomeDoh, HomeDot] {
            let value = credential(n, how);
            cfg.device_key.push(DeviceKey {
                key_id: key_id(n, how),
                device: device_id(n).into(),
                secret: if how.doh() {
                    KeySecret::DohSha256(sha256(value.as_bytes()))
                } else {
                    KeySecret::Label(value.into())
                },
                created: 1,
                until: 0,
            });
        }
    }
    cfg
}

/// The view that the node makes of `cfg`.
fn view(cfg: &Config) -> CloudViewSigned {
    let sources: HashMap<String, Source> = categories::expand_lists(cfg)
        .list
        .iter()
        .map(|l| {
            let text = text(&l.name);
            let source = Source {
                sha256: sha256(text.as_bytes()),
                size: text.len() as u64,
                client_rules: false,
            };
            (l.name.to_string(), source)
        })
        .collect();
    let owner = Owner {
        tenant_id: (0x10..0x20).collect(),
        cluster_id: vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
    };
    let now = u64::try_from(DAY).unwrap();
    build(
        cfg,
        &Inputs {
            owner: &owner,
            order: (now, 3, 41),
            now,
            node_version: "1.2.0",
            timezone: ZONE,
            privacy_level: 0,
            sources: &sources,
            from_api: &HashSet::new(),
        },
    )
    .view
}

/// The same view with a rewrite to a private address in the group `kids`, which the node never sends: the
/// receiver's own rule must hold without the sender's.
fn view_with_a_private_rewrite() -> CloudViewSigned {
    let mut v = view(&home());
    v.seq += 1;
    let e = v
        .entries
        .iter_mut()
        .find(|e| e.kind == "group" && e.name == "kids")
        .unwrap();
    let mut b: Value = serde_json::from_slice(&e.body).unwrap();
    b["rewrite"]
        .as_array_mut()
        .unwrap()
        .push(json!({"domain": "nas.example", "answer": "192.168.7.3"}));
    e.body = canonical_json(&b);
    e.body_sha256 = sha256(&e.body).to_vec();
    v
}

fn policies() -> [(&'static str, &'static str, CloudViewSigned); 2] {
    [
        (
            "home",
            "The view that a node makes of a home with four groups beside default. What may not leave the home is counted in omitted.",
            view(&home()),
        ),
        (
            "private_rewrite",
            "The same with a rewrite of nas.example to 192.168.7.3 in the group kids. No node sends that; the receiver does not rely on it.",
            view_with_a_private_rewrite(),
        ),
    ]
}

// ---- the queries, with the verdicts written by hand ----------------------------------------------------

struct Ask {
    id: &'static str,
    desc: &'static str,
    policy: &'static str,
    device: &'static str,
    how: How,
    name: &'static str,
    qtype: u16,
    at: i64,
    /// What an upstream answers, where the verdict goes on to one: names of a CNAME chain, then
    /// addresses. Empty: the vector ends with the query.
    upstream: &'static [&'static str],
    want: String,
    /// What home gives for the same query where that is not `want`, and why the two differ.
    at_home: Option<(String, &'static str)>,
}

/// A query for A at 09:00 over a `DoH` key to the cloud.
fn ask(
    id: &'static str,
    desc: &'static str,
    device: &'static str,
    name: &'static str,
    want: impl Into<String>,
) -> Ask {
    Ask {
        id,
        desc,
        policy: "home",
        device,
        how: CloudDoh,
        name,
        qtype: rtype::A,
        at: DAY,
        upstream: &[],
        want: want.into(),
        at_home: None,
    }
}

impl Ask {
    fn how(self, how: How) -> Self {
        Self { how, ..self }
    }

    fn aaaa(self) -> Self {
        Self {
            qtype: rtype::AAAA,
            ..self
        }
    }

    fn at(self, at: i64) -> Self {
        Self { at, ..self }
    }

    fn upstream(self, upstream: &'static [&'static str]) -> Self {
        Self { upstream, ..self }
    }

    fn policy(self, policy: &'static str) -> Self {
        Self { policy, ..self }
    }

    fn home_says(self, want: impl Into<String>, why: &'static str) -> Self {
        Self {
            at_home: Some((want.into(), why)),
            ..self
        }
    }
}

// A block in the words of each group: its answer, its TTL, the extended error and what decided.
fn kids(why: &str, by: &str) -> String {
    format!("block kids rcode 3 [] ttl 120 ede 15 '{why}' by {by}")
}
fn plain(ip: &str, why: &str, by: &str) -> String {
    format!("block default rcode 0 [{ip}] ttl 60 ede 15 '{why}' by {by}")
}
fn open(ip: &str, why: &str, by: &str) -> String {
    format!("block open rcode 0 [{ip}] ttl 60 ede 15 '{why}' by {by}")
}
fn strict(by: &str) -> String {
    format!("block strict rcode 5 [] ttl 60 ede 17 '' by {by}")
}
fn quiet(why: &str, by: &str) -> String {
    format!("block quiet rcode 0 [] ttl 60 ede 15 '{why}' by {by}")
}

/// A verdict on one line, as `want` spells it.
fn line(v: &Value) -> String {
    let ips = |v: &Value| {
        let a = v["addresses"].as_array().unwrap();
        a.iter()
            .map(|i| i.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let mut out = text("action");
    if out == "block" {
        out = format!(
            "block {} rcode {} [{}] ttl {} ede {} '{}'",
            text("group"),
            v["rcode"],
            ips(v),
            v["ttl"],
            v["ede"],
            text("ede_text")
        );
    } else if v.get("target").is_some() {
        out = format!("{out} {}", text("target"));
    } else if v.get("addresses").is_some() {
        out = format!("{out} {}", ips(v));
    } else if let Some(rc) = v.get("rcode") {
        out = format!("{out} rcode {rc}");
    }
    if v.get("rule_kind").is_some() {
        let r = text("rule_ref");
        let colon = if r.is_empty() { "" } else { ":" };
        out = format!("{out} by {}{colon}{r}", text("rule_kind"));
    }
    out
}

const PRIVATE_ANSWER: &str = "private address for a public name (rebinding protection)";
const FORCED: &str = "The cloud refuses such an answer for every group; at home the group's rebinding_protection is off.";

#[allow(clippy::too_many_lines)] // one table
fn asks() -> Vec<Ask> {
    let ads = |g: fn(&str, &str) -> String| g("blocked by list ads", "domain:ads");
    vec![
        // The lists, and what each block mode answers.
        ask("nothing", "No rule has an opinion.", "kids", "www.example.com", "resolve"),
        ask("list_nxdomain", "A list blocks a name and what is under it; the group answers NXDOMAIN.", "kids", "x.ads.example", ads(kids)),
        ask("list_null_ip", "lists null is every ordinary list; null_ip answers 0.0.0.0.", "plain", "ads.example", plain("0.0.0.0", "blocked by list ads", "domain:ads")),
        ask("list_null_ip_aaaa", "null_ip for AAAA is ::.", "plain", "ads.example", plain("::", "blocked by list ads", "domain:ads")).aaaa(),
        ask("list_refused", "refused, with EDE 17 and no text.", "strict", "ads.example", strict("domain:ads")),
        ask("list_nodata", "nodata.", "quiet", "ads.example", ads(quiet)),
        ask("no_lists", "An empty lists is no list, not every list.", "open", "ads.example", "resolve"),
        ask("name_in_capitals", "Names compare without regard to case.", "kids", "WWW.Ads.EXAMPLE", ads(kids)),
        ask("list_exception", "An exception inside the list.", "kids", "good.ads.example", "resolve by domain:ads"),
        ask("list_of_kind_allow", "A list of the kind allow, for a group that uses every list.", "plain", "friend.track.example", "resolve by domain:friends"),
        ask("list_of_kind_allow_not_used", "The same name in a group that does not use that list.", "kids", "friend.track.example", ads(kids)),
        ask("list_regex", "A regular expression in a list.", "kids", "tracker12.example", kids("blocked by list ads", "regex:ads")),
        ask("list_dnstype_a", "A list rule for AAAA only does not block A.", "kids", "v6only.example", "resolve"),
        ask("list_dnstype_aaaa", "The same rule for AAAA.", "kids", "v6only.example", kids("blocked by list ads", "modifier:ads")).aaaa(),
        ask("list_match_exact", "match exact: the name itself.", "strict", "one.example", strict("domain:exact")),
        ask("list_match_exact_under", "match exact: not what is under it.", "strict", "www.one.example", "resolve"),
        ask("list_rpz", "format rpz: CNAME . is NXDOMAIN for the name.", "plain", "nx.example", "list_rewrite rcode 3 by modifier:zone"),
        ask("list_shadow", "mode shadow never decides.", "plain", "trial.example", "resolve"),
        // Services and categories.
        ask("service", "A blocked service, by its list svc-tiktok.", "kids", "www.tiktok.example", kids("blocked service TikTok", "domain:svc-tiktok")),
        ask("service_other_group", "A service's list is for the groups that name the service, also where lists is null.", "plain", "www.tiktok.example", "resolve"),
        ask("category", "A category's list; the reason names the category that the view gives.", "quiet", "bets.example", quiet("blocked by category Gambling (list @category)", "domain:@category")),
        ask("category_other_group", "A category's list is for the groups that name it in category_lists.", "plain", "bets.example", "resolve"),
        // Quick rules.
        ask("rule_of_a_group", "A rule for the group kids decides before the lists.", "kids", "www.games.example", kids("quick rule", "quick:games")),
        ask("rule_of_another_group", "The same name in another group.", "plain", "www.games.example", "resolve"),
        ask("rule_of_a_device", "A rule for one device, which the view names by its ID. The group's custom_ip answers; its private address is not in the view.", "open", "solo.example", open("203.0.113.80", "quick rule", "quick:solo"))
            .home_says(open("203.0.113.80 192.168.7.2", "quick rule", "quick:solo"), "The view holds no private block address."),
        ask("rule_of_a_device_aaaa", "custom_ip for AAAA.", "open", "solo.example", open("2001:db8::80", "quick rule", "quick:solo")).aaaa(),
        ask("rule_of_another_device", "The same name from another device.", "kids", "solo.example", "resolve"),
        ask("rule_allows", "An allow rule wins over the list.", "kids", "school.ads.example", "resolve by quick:school"),
        ask("rule_exact", "match exact: the name itself.", "plain", "only.example", plain("0.0.0.0", "quick rule", "quick:only")),
        ask("rule_exact_under", "match exact: not what is under it.", "plain", "www.only.example", "resolve"),
        ask("rule_regex", "match regex.", "plain", "cdn7.example", plain("0.0.0.0", "quick rule", "quick:cdn")),
        ask("rule_expired", "A rule whose end is past.", "plain", "old.example", "resolve"),
        ask("rule_not_expired", "A rule whose end is to come.", "plain", "later.example", plain("0.0.0.0", "quick rule", "quick:later")),
        ask("rule_by_address", "A rule for an address of the home is not in the view (omitted: address_match).", "plain", "printer.example", "resolve"),
        // Schedules, in the zone that the entry names.
        ask("bedtime", "22:00 UTC is 23:00 in Berlin: everything is blocked.", "kids", "www.example.com", kids("blocked by schedule bedtime", "schedule:bedtime")).at(DAY + 14 * HOUR),
        ask("bedtime_starts", "21:00:00 in Berlin.", "kids", "www.example.com", kids("blocked by schedule bedtime", "schedule:bedtime")).at(DAY + 12 * HOUR),
        ask("bedtime_not_yet", "20:59:59 in Berlin.", "kids", "www.example.com", "resolve").at(DAY + 12 * HOUR - 1),
        ask("bedtime_last_second", "06:59:59 in Berlin: the window goes over midnight.", "kids", "www.example.com", kids("blocked by schedule bedtime", "schedule:bedtime")).at(DAY - 2 * HOUR - 1),
        ask("bedtime_ends", "07:00:00 in Berlin.", "kids", "www.example.com", "resolve").at(DAY - 2 * HOUR),
        ask("bedtime_in_summer", "19:00 UTC in July is 21:00 in Berlin.", "kids", "www.example.com", kids("blocked by schedule bedtime", "schedule:bedtime")).at(SUMMER_EVENING),
        ask("bedtime_other_group", "The schedule is the group's that names it.", "plain", "www.example.com", "resolve").at(DAY + 14 * HOUR),
        ask("bedtime_and_an_allow_rule", "An allow rule skips the schedule.", "kids", "school.ads.example", "resolve by quick:school").at(DAY + 14 * HOUR),
        ask("scheduled_list_on", "A list that a schedule turns on, on a Friday at 16:00 in Berlin.", "kids", "videos.example", kids("blocked by list homework", "domain:homework")).at(DAY + 7 * HOUR),
        ask("scheduled_list_off", "The same list outside its window.", "kids", "videos.example", "resolve"),
        ask("scheduled_list_on_a_saturday", "The window names the days.", "kids", "videos.example", "resolve").at(DAY + 31 * HOUR),
        ask("scheduled_list_not_every_list", "lists null does not take in a list that a schedule turns on.", "plain", "videos.example", "resolve").at(DAY + 7 * HOUR),
        // A device in two groups.
        ask("two_groups_priority", "A device in strict and kids: the group with the higher priority answers.", "shared", "ads.example", ads(kids)),
        ask("two_groups_lists", "The lists of both groups apply.", "shared", "one.example", kids("blocked by list exact", "domain:exact")),
        // Safe search, YouTube and IPv6.
        ask("safe_search", "The engine's safe name, from the view's table.", "kids", "www.google.com", "alias forcesafesearch.google.com"),
        ask("safe_search_country", "www.google.* covers the country names.", "kids", "www.google.de", "alias forcesafesearch.google.com"),
        ask("safe_search_other_group", "A group without safe search.", "plain", "www.google.com", "resolve"),
        ask("youtube_moderate", "youtube_restrict moderate, for the engine whose id is youtube.", "kids", "www.youtube.com", "alias restrictmoderate.youtube.com"),
        ask("filter_aaaa", "filter_aaaa: no data for AAAA.", "quiet", "www.example.com", "no_data").aaaa(),
        ask("filter_aaaa_a", "filter_aaaa changes nothing for A.", "quiet", "www.example.com", "resolve"),
        // Rewrites, by what the credential may be answered with.
        ask("rewrite_address_doh", "A group's rewrite to a public address is given to a DoH key.", "kids", "play.example", "address 203.0.113.9"),
        ask("rewrite_address_dot", "It is not given to a DoT label, which is sent in clear.", "kids", "play.example", "resolve").how(CloudDot),
        ask("rewrite_name_dot", "A group's rewrite to a name is given to both.", "kids", "calm.example", "alias calm.example.net").how(CloudDot),
        ask("rewrite_name_doh", "The same for a DoH key.", "kids", "calm.example", "alias calm.example.net"),
        ask("rewrite_private_left_out", "A rewrite to a private address is not in the node's view (omitted: private_address).", "kids", "nas.example", "resolve")
            .home_says("address 192.168.7.3", "Home gives its own address to a device that proved itself with a DoH key."),
        ask("rewrite_private_in_the_view", "Where a view has one all the same, the receiver passes over it.", "kids", "nas.example", "resolve").policy("private_rewrite")
            .home_says("address 192.168.7.3", "Home gives its own address to a device that proved itself with a DoH key."),
        ask("rewrite_private_in_the_view_dot", "The same for a DoT label.", "kids", "nas.example", "resolve").how(CloudDot).policy("private_rewrite"),
        ask("rewrite_internal_name", "A rewrite to a name that exists only at home is not in the view (omitted: internal_name).", "kids", "wiki.example", "resolve")
            .home_says("alias wiki.hearth.example", "The name exists only at home."),
        ask("list_rewrite_public_doh", "A list's rewrite to a public address.", "kids", "pinned.example", "list_rewrite 203.0.113.8 by modifier:ads"),
        ask("list_rewrite_public_dot", "A list's rewrite to a public address is given to a DoT label too.", "kids", "pinned.example", "list_rewrite 203.0.113.8 by modifier:ads").how(CloudDot),
        ask("list_rewrite_name", "A list's rewrite to a name.", "kids", "moved.example", "list_rewrite safe.example.net by modifier:ads"),
        ask("list_rewrite_private", "A list's rewrite to a private address is passed over, and the list's own block decides.", "kids", "inside.example", ads(kids))
            .home_says("list_rewrite 192.168.7.4 by modifier:ads", "Home gives it to a device that proved itself with a DoH key."),
        ask("list_rewrite_private_dot", "The same for a DoT label.", "kids", "inside.example", ads(kids)).how(CloudDot),
        // The upstream's answer.
        ask("upstream_public", "A public answer.", "kids", "www.example.com", "resolve").upstream(&["203.0.113.50"]),
        ask("upstream_private_protection_on", "A private address for a public name, in a group with rebinding_protection.", "kids", "www.example.com", kids(PRIVATE_ANSWER, "answer_ip")).upstream(&["192.168.7.9"]),
        ask("upstream_private_protection_off", "The same in a group without it: the cloud refuses it for every group.", "plain", "www.example.com", plain("0.0.0.0", PRIVATE_ANSWER, "answer_ip")).upstream(&["192.168.7.9"])
            .home_says("resolve", FORCED),
        ask("upstream_private_dot", "The same for a DoT label.", "open", "www.example.com", open("203.0.113.80", PRIVATE_ANSWER, "answer_ip")).how(CloudDot).upstream(&["192.168.7.9"])
            .home_says("resolve", FORCED),
        ask("upstream_private_aaaa", "A unique local IPv6 address.", "plain", "www.example.com", plain("::", PRIVATE_ANSWER, "answer_ip")).aaaa().upstream(&["fd00::9"])
            .home_says("resolve", FORCED),
        ask("upstream_one_private", "One private address among public ones is enough.", "plain", "www.example.com", plain("0.0.0.0", PRIVATE_ANSWER, "answer_ip")).upstream(&["203.0.113.50", "10.0.0.9"])
            .home_says("resolve", FORCED),
        ask("upstream_blocked_range", "An address in the group's block_answer_ips.", "kids", "www.example.com", kids("answer address blocked", "answer_ip")).upstream(&["198.51.100.7"]),
        ask("upstream_cname_blocked", "A CNAME target that a list blocks.", "kids", "shop.example", kids("CNAME target blocked by list ads", "cname:ads")).upstream(&["x.track.example", "203.0.113.50"]),
        ask("upstream_cname_rule", "A CNAME target that a rule blocks.", "kids", "shop.example", kids("quick rule", "quick:games")).upstream(&["games.example", "203.0.113.50"]),
        ask("upstream_cname_allowed", "A CNAME target that a list allows.", "kids", "shop.example", "resolve").upstream(&["good.ads.example", "203.0.113.50"]),
    ]
}

// ---- the file -------------------------------------------------------------------------------------------

fn hx(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/tunnel")
        .join(FILE)
}

/// The policy's view as JSON: what the bytes in `view_hex` hold, with the texts of the lists.
fn view_json(id: &str, desc: &str, v: &CloudViewSigned) -> Value {
    let entries: Vec<Value> = v
        .entries
        .iter()
        .map(|e| {
            let body: Value = serde_json::from_slice(&e.body).unwrap();
            json!({"kind": e.kind, "name": e.name, "origin": e.origin, "body": body})
        })
        .collect();
    let lists: Vec<Value> = v
        .lists
        .iter()
        .map(|l| {
            json!({
                "name": l.name, "kind": l.kind, "match_mode": l.match_mode, "format": l.format,
                "mode": l.mode, "source_sha256": hx(&l.source_sha256), "size": l.size,
                "text": text(&l.name),
            })
        })
        .collect();
    let devices: Vec<Value> = v
        .devices
        .iter()
        .map(|d| {
            let keys: Vec<Value> = d
                .keys
                .iter()
                .map(|k| {
                    json!({
                        "key_id": hx(&k.key_id), "dot_label": k.dot_label,
                        "doh_sha256": hx(&k.doh_sha256),
                    })
                })
                .collect();
            json!({"device_id": d.device_id, "groups": d.groups, "keys": keys})
        })
        .collect();
    let omitted: Vec<Value> = v
        .omitted
        .iter()
        .map(|o| json!({"kind": o.kind, "code": o.code, "count": o.count, "groups": o.groups}))
        .collect();
    let engines: Vec<Value> = v
        .safe_search
        .iter()
        .map(|e| {
            json!({
                "id": e.id, "name": e.name, "target": e.target, "moderate": e.moderate,
                "domains": e.domains,
            })
        })
        .collect();
    json!({
        "id": id, "description": desc, "view_hex": hx(&view_bytes(v)), "revision": v.revision,
        "timezone": v.timezone, "entries": entries, "lists": lists, "devices": devices,
        "omitted": omitted, "safe_search": engines,
    })
}

/// The name of the list that the category stands for, which the catalog chooses.
fn category_list(v: &CloudViewSigned) -> &str {
    let l = v.lists.iter().find(|l| l.name.starts_with("cat-"));
    &l.expect("a category's list").name
}

/// Every vector: its verdict from the view alone is the one that is written by hand, and home's own
/// is the same one, or the one that the line states.
fn file() -> Value {
    let policies = policies();
    let home = home();
    let mut ids = HashSet::new();
    let mut vectors = Vec::new();
    let mut wrong = Vec::new();
    for q in asks() {
        assert!(ids.insert(q.id), "{} twice", q.id);
        let v = &policies
            .iter()
            .find(|(id, _, _)| *id == q.policy)
            .unwrap()
            .2;
        let spell = |s: &str| s.replace("@category", category_list(v));
        let got = Policy::of_view(v, q.how.cloud(), q.at).verdict(&q);
        if line(&got) != spell(&q.want) {
            wrong.push(format!(
                "{}\n  got  {}\n  want {}",
                q.id,
                line(&got),
                q.want
            ));
        }
        let there = Ask {
            how: q.how.at_home(),
            want: String::new(),
            at_home: None,
            ..q
        };
        let at_home = Policy::of_home(&home, q.at).verdict(&there);
        let want = q.at_home.as_ref().map_or(&q.want, |(w, _)| w);
        if line(&at_home) != spell(want) {
            wrong.push(format!(
                "{} at home\n  got  {}\n  want {want}",
                q.id,
                line(&at_home)
            ));
        }
        assert!(
            q.at_home.as_ref().is_none_or(|(w, _)| *w != q.want),
            "{}: no difference",
            q.id
        );
        let n = number(q.device);
        let mut one = json!({
            "id": format!("verdict/{}", q.id),
            "spec": "6.4",
            "adr": "ADR-1173",
            "description": q.desc,
            "policy": q.policy,
            "at": q.at,
            "device_id": device_id(n),
            "transport": if q.how.doh() { "doh" } else { "dot" },
            "credential": credential(n, q.how),
            "key_id": hx(&key_id(n, q.how)),
            "answers": if q.how.doh() { "public_only" } else { "sent_in_clear" },
            "name": q.name,
            "qtype": q.qtype,
            "expect": got,
        });
        if !q.upstream.is_empty() {
            one["upstream"] = json!(q.upstream);
        }
        if let Some((_, why)) = &q.at_home {
            one["at_home"] = json!({"why": why, "expect": at_home});
        }
        vectors.push(one);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let policies: Vec<Value> = policies
        .iter()
        .map(|(id, desc, v)| view_json(id, desc, v))
        .collect();
    json!({
        "format": 1,
        "spdx_license_identifier": "Apache-2.0",
        "note": "Test data for WrenDNS Cloud's resolver (spec/14-cloud-protocol.md, the binding form). Licensed under Apache-2.0 (see LICENSE in this directory); the code that generates and checks it is AGPL-3.0-or-later. Every credential is a fixed test-only value.",
        "frame": "(policy)",
        "description": "Policies as cloud views, queries, and the verdict of the cloud resolver for each (spec/14 6.4, 14.10).",
        "policies": policies,
        "vectors": vectors,
    })
}

fn render(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

// spec/14 §14.10: the same view gives the same answers on both sides.
#[test]
fn cld_922_the_verdict_vectors_are_what_a_view_alone_gives() {
    let committed = std::fs::read_to_string(path())
        .unwrap()
        .replace("\r\n", "\n");
    assert!(
        committed == render(&file()),
        "{FILE} is stale: regenerate it (cargo test -p wrendns --bin wrendns -- --ignored write_verdict_vectors)"
    );
}

/// Writes the file. Run with `--ignored write_verdict_vectors`.
#[test]
#[ignore = "writes spec/vectors/tunnel/verdict.json; run it by name to regenerate the file"]
fn write_verdict_vectors() {
    std::fs::write(path(), render(&file())).unwrap();
}
