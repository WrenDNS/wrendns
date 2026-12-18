use super::*;
use crate::clients::Neighbors;

fn cfg(toml: &str) -> Config {
    wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

/// `game.example.com` → wire format.
fn q(name: &str) -> Vec<u8> {
    wire(name).unwrap().into_vec()
}

const BASE: &str = r#"
[[group]]
name = "kids"
[[client]]
name = "Mom phone"
match = ["192.168.1.20"]
[[client]]
name = "Kid tablet"
match = ["192.168.1.30"]
groups = ["kids"]
"#;

struct Setup {
    table: ClientTable,
    rules: QuickRules,
    neighbors: Neighbors,
}

fn setup(rules: &str) -> Setup {
    let c = cfg(&format!("{BASE}{rules}"));
    let table = ClientTable::from_config(&c);
    let rules = QuickRules::from_config(&c, &table);
    Setup {
        table,
        rules,
        neighbors: Neighbors::default(),
    }
}

impl Setup {
    /// The decision for `name` asked from `ip` at `now`: Some(allow) or None (lists decide).
    fn ask(&self, ip: &str, name: &str, now: i64) -> Option<bool> {
        let peer: IpAddr = ip.parse().unwrap();
        let who = self
            .table
            .identify(peer, None, None, &self.neighbors, crate::Workloads::none());
        let groups = self.table.group_ids(who);
        self.rules
            .decide(&q(name), who, peer, groups, now)
            .map(|m| m.allow)
    }
}

const MOM: &str = "192.168.1.20";
const KID: &str = "192.168.1.30";
const GUEST: &str = "192.168.1.99";

#[test]
fn flt_005_device_rules_apply_to_that_device_only_with_subdomains_and_any_case() {
    let s = setup(
        r#"
[[rule]]
id = "mom-game"
action = "allow"
domain = "game.example.com"
devices = ["Mom phone"]
"#,
    );
    assert_eq!(s.ask(MOM, "game.example.com", 0), Some(true));
    assert_eq!(
        s.ask(MOM, "API.Game.Example.COM", 0),
        Some(true),
        "subdomains, any case"
    );
    assert_eq!(
        s.ask(KID, "game.example.com", 0),
        None,
        "other devices: the lists decide"
    );
    assert_eq!(s.ask(MOM, "example.com", 0), None, "a parent isn't covered");
    assert_eq!(s.ask(MOM, "notgame.example.com", 0), None);
}

#[test]
fn flt_005_device_beats_group_beats_everyone() {
    let s = setup(
        r#"
[[rule]]
id = "everyone-block"
action = "block"
domain = "videos.example"
[[rule]]
id = "kids-allow"
action = "allow"
domain = "videos.example"
groups = ["kids"]
[[rule]]
id = "tablet-block"
action = "block"
domain = "videos.example"
devices = ["Kid tablet"]
"#,
    );
    assert_eq!(s.ask(GUEST, "videos.example", 0), Some(false), "everyone");
    assert_eq!(
        s.ask(KID, "videos.example", 0),
        Some(false),
        "the device rule beats its group's allow"
    );
    // Without the device rule, the group's allow beats the everyone block.
    let s = setup(
        r#"
[[rule]]
id = "everyone-block"
action = "block"
domain = "videos.example"
[[rule]]
id = "kids-allow"
action = "allow"
domain = "videos.example"
groups = ["kids"]
"#,
    );
    assert_eq!(s.ask(KID, "videos.example", 0), Some(true));
}

#[test]
fn flt_005_within_a_scope_the_longer_domain_wins_then_allow() {
    let s = setup(
        r#"
[[rule]]
id = "block-all"
action = "block"
domain = "example.org"
devices = ["Mom phone"]
[[rule]]
id = "allow-docs"
action = "allow"
domain = "docs.example.org"
devices = ["Mom phone"]
[[rule]]
id = "both-block"
action = "block"
domain = "same.example.net"
devices = ["Mom phone"]
[[rule]]
id = "both-allow"
action = "allow"
domain = "same.example.net"
devices = ["Mom phone"]
"#,
    );
    assert_eq!(s.ask(MOM, "www.example.org", 0), Some(false));
    assert_eq!(
        s.ask(MOM, "docs.example.org", 0),
        Some(true),
        "more specific"
    );
    assert_eq!(
        s.ask(MOM, "same.example.net", 0),
        Some(true),
        "a tie: allow"
    );
}

#[test]
fn flt_005_expired_rules_stop_applying() {
    let s = setup(
        r#"
[[rule]]
id = "two-hours"
action = "allow"
domain = "game.example.com"
devices = ["Mom phone"]
expires = "2026-10-05T21:30:00Z"
"#,
    );
    let expiry = 1_791_235_800;
    assert_eq!(s.ask(MOM, "game.example.com", expiry - 1), Some(true));
    assert_eq!(s.ask(MOM, "game.example.com", expiry), None);
    assert_eq!(s.rules.expired(expiry - 1), Vec::<Box<str>>::new());
    assert_eq!(s.rules.expired(expiry), vec![Box::<str>::from("two-hours")]);
}

#[test]
fn flt_005_devices_by_address_and_no_rules_cost_nothing() {
    let s = setup(
        r#"
[[rule]]
id = "lan-block"
action = "block"
domain = "ads.example.net"
devices = ["192.168.1.0/28"]
"#,
    );
    assert_eq!(s.ask("192.168.1.5", "ads.example.net", 0), Some(false));
    assert_eq!(s.ask(MOM, "ads.example.net", 0), None, ".20 is outside /28");
    let none = setup("");
    assert!(none.rules.is_empty());
    assert_eq!(none.ask(MOM, "anything.example", 0), None);
}

/// REQ: FLT-005 (ADR-067) — the hot-path cost of quick rules: nanoseconds per decision with
/// 1,000 rules that don't match (every suffix probed) against none. Run on demand:
/// `cargo test --release -p wrendns-policy quick_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a timing measurement, not a check"]
#[allow(clippy::cast_precision_loss)] // nanoseconds, for display
fn flt_005_quick_cost() {
    use std::fmt::Write as _;
    let mut rules = String::new();
    for i in 0..1000 {
        let scope = match i % 3 {
            0 => format!("devices = [\"192.0.2.{}\"]", i % 250 + 1),
            1 => "groups = [\"kids\"]".to_owned(),
            _ => String::new(),
        };
        let _ = writeln!(
            rules,
            "[[rule]]\nid = \"r{i}\"\naction = \"block\"\ndomain = \"r{i}.bench.invalid\"\n{scope}"
        );
    }
    let names: Vec<Vec<u8>> = [
        "www.example.com",
        "a.b.cdn.example.net",
        "api.service.region.cloud.example.org",
        "x.com",
    ]
    .iter()
    .map(|n| q(n))
    .collect();
    for (label, s) in [("none", setup("")), ("1000", setup(&rules))] {
        let peer: IpAddr = KID.parse().unwrap();
        let who = s
            .table
            .identify(peer, None, None, &s.neighbors, crate::Workloads::none());
        let groups = s.table.group_ids(who).to_vec();
        let n = 2_000_000u32;
        let t = std::time::Instant::now();
        let mut hits = 0u32;
        for i in 0..n {
            let name = &names[(i as usize) % names.len()];
            if s.rules
                .decide(std::hint::black_box(name), who, peer, &groups, 0)
                .is_some()
            {
                hits += 1;
            }
        }
        let ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        println!("quick rules {label:>4}: {ns:6.1} ns per decision ({hits} hits)");
    }
}

/// REQ: FLT-005 (T58.3, AC 6) — the hot-path cost of 200 regex rules: nanoseconds per decision
/// for names that match none of them, against no rules at all and against 200 name rules. Run on
/// demand: `cargo test --release -p wrendns-policy regex_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a timing measurement, not a check"]
#[allow(clippy::cast_precision_loss)] // nanoseconds, for display
fn flt_005_regex_cost() {
    use std::fmt::Write as _;
    let mut regex_rules = String::new();
    let mut name_rules = String::new();
    for i in 0..200 {
        let scope = match i % 3 {
            0 => format!("devices = [\"192.0.2.{}\"]", i % 250 + 1),
            1 => "groups = [\"kids\"]".to_owned(),
            _ => String::new(),
        };
        let _ = writeln!(
            regex_rules,
            "[[rule]]\nid = \"r{i}\"\naction = \"block\"\ndomain = '^([a-z0-9-]+\\.)*(events|telemetry|metrics){i}\\.vendor{}\\.example$'\nmatch = \"regex\"\n{scope}",
            i % 20
        );
        let _ = writeln!(
            name_rules,
            "[[rule]]\nid = \"r{i}\"\naction = \"block\"\ndomain = \"r{i}.bench.invalid\"\n{scope}"
        );
    }
    let names: Vec<Vec<u8>> = [
        "www.example.com",
        "a.b.cdn.example.net",
        "api.service.region.cloud.example.org",
        "x.com",
        "mobile.events7.vendor7.example",
    ]
    .iter()
    .map(|n| q(n))
    .collect();
    for (label, s) in [
        ("none", setup("")),
        ("200 names", setup(&name_rules)),
        ("200 regex", setup(&regex_rules)),
    ] {
        let peer: IpAddr = KID.parse().unwrap();
        let who = s
            .table
            .identify(peer, None, None, &s.neighbors, crate::Workloads::none());
        let groups = s.table.group_ids(who).to_vec();
        let n = 2_000_000u32;
        // The first four names match no rule (every query that is not blocked); the last matches.
        for (what, set) in [("miss", &names[..4]), ("hit", &names[4..])] {
            let t = std::time::Instant::now();
            let mut hits = 0u32;
            for i in 0..n {
                let name = &set[(i as usize) % set.len()];
                if s.rules
                    .decide(std::hint::black_box(name), who, peer, &groups, 0)
                    .is_some()
                {
                    hits += 1;
                }
            }
            let ns = t.elapsed().as_nanos() as f64 / f64::from(n);
            println!("quick rules {label:>9} {what:>4}: {ns:7.1} ns per decision ({hits} hits)");
        }
    }
}

/// REQ: FLT-005 (T58.3) — the worst case the limits allow: 253-byte random names against regex
/// rules built to make an engine work hardest (a class, then a repetition after `.*`, at the most
/// the state limit lets through), every rule for one device. Time a query takes from a client the
/// rules do not reach, and from one they do. Run on demand:
/// `cargo test --release -p wrendns-policy regex_worst_case -- --ignored --nocapture`.
#[test]
#[ignore = "a timing measurement, not a check"]
#[allow(clippy::cast_precision_loss)] // nanoseconds, for display
fn flt_005_regex_worst_case() {
    use std::fmt::Write as _;
    // Largest repetition after `.*` that the state limit lets through (it is refused above).
    let widest = (1..40)
        .rev()
        .find(|n| wrendns_config::check_pattern(&format!(r".*[a-m].{{{n}}}x")).is_ok())
        .expect("some width is allowed");
    println!("widest `.*[a-m].{{n}}x` allowed: n = {widest}");
    let pattern = |i: usize| format!(".*[a-m].{{{widest}}}x{}", "y".repeat(i % 5));
    // The most such rules one set takes (more are refused, as the write would).
    let count = [200usize, 100, 50, 25, 12, 6, 3, 1]
        .into_iter()
        .find(|n| {
            let p: Vec<String> = (0..*n).map(pattern).collect();
            wrendns_config::NameSet::build(p.iter().map(String::as_str)).is_ok()
        })
        .expect("one rule fits");
    println!("most worst-case rules one set takes: {count}");
    let mut rules = String::new();
    for i in 0..count {
        let _ = writeln!(
            rules,
            "[[rule]]\nid = \"h{i}\"\naction = \"block\"\ndomain = '{}'\nmatch = \"regex\"\ndevices = [\"192.0.2.{}\"]",
            pattern(i),
            i % 250 + 1
        );
    }
    // Four labels of 61 random letters: 247 bytes dotted.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut label = || {
        (0..61)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (b'a' + (x % 23) as u8) as char
            })
            .collect::<String>()
    };
    let names: Vec<Vec<u8>> = (0..64)
        .map(|_| q(&format!("{}.{}.{}.{}", label(), label(), label(), label())))
        .collect();
    let s = setup(&rules);
    for (what, ip) in [
        ("a client no rule reaches", GUEST),
        ("a client whose device the rules name", "192.0.2.1"),
    ] {
        let peer: IpAddr = ip.parse().unwrap();
        let who = s
            .table
            .identify(peer, None, None, &s.neighbors, crate::Workloads::none());
        let groups = s.table.group_ids(who).to_vec();
        let n = 200_000u32;
        let t = std::time::Instant::now();
        for i in 0..n {
            let name = &names[(i as usize) % names.len()];
            std::hint::black_box(
                s.rules
                    .decide(std::hint::black_box(name), who, peer, &groups, 0),
            );
        }
        let ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        println!(
            "{count} worst-case regex rules, 247-byte names, {what}: {ns:8.1} ns per decision"
        );
    }
}

// REQ: FLT-006 (T24.9, ADR-973) — a quick rule for a router name applies to the address that name
// is given now, to no other, and stops once the name is gone.
#[test]
fn flt_006_quick_rule_by_router_name() {
    let s = setup(
        r#"
[[rule]]
id = "no-games"
action = "block"
domain = "games.example"
devices = ["hostname:kitchen-tablet"]
"#,
    );
    assert_eq!(s.ask("192.168.1.50", "games.example", 0), None);
    s.table.set_router_names(
        [(
            IpAddr::from([192, 168, 1, 50]),
            std::sync::Arc::<str>::from("kitchen-tablet"),
        )]
        .into_iter()
        .collect(),
    );
    assert_eq!(s.ask("192.168.1.50", "games.example", 0), Some(false));
    assert_eq!(s.ask("192.168.1.99", "games.example", 0), None);
    s.table.set_router_names(std::collections::HashMap::new());
    assert_eq!(s.ask("192.168.1.50", "games.example", 0), None);
}

// REQ: CLD-901 (T36.4, spec/14 §12.2) — a client with no address of its own (a relayed stream) is
// matched by device, group and everyone, never by a rule's network.
#[test]
fn cld_901_relayed_clients_match_no_network_rule() {
    let s = setup(
        r#"
[[rule]]
id = "lan-block"
action = "block"
domain = "net.example"
devices = ["192.168.1.0/24"]
[[rule]]
id = "everyone-block"
action = "block"
domain = "all.example"
"#,
    );
    let ask = |peer: Option<IpAddr>, name: &str| {
        let who = s.table.identify_relayed(None);
        s.rules
            .decide_at(&q(name), who, peer.as_ref(), &[], 0)
            .map(|m| m.allow)
    };
    let lan: IpAddr = KID.parse().unwrap();
    assert_eq!(ask(Some(lan), "net.example"), Some(false), "on the LAN");
    assert_eq!(ask(None, "net.example"), None, "relayed: no network match");
    assert_eq!(
        ask(None, "all.example"),
        Some(false),
        "everyone still applies"
    );
}

// REQ: FLT-005 (T58.3, ADR-1148 point 4) — the match kinds.
const MS_REGEX: &str = r"^([a-z0-9-]+\.)*events\.data\.microsoft\.com$";

#[test]
fn flt_005_regex_blocks_subdomains_of_the_pattern_and_not_a_longer_name() {
    let s = setup(&format!(
        r#"
[[rule]]
id = "ms-telemetry"
action = "block"
domain = '{MS_REGEX}'
match = "regex"
"#
    ));
    assert_eq!(
        s.ask(MOM, "mobile.events.data.microsoft.com", 0),
        Some(false)
    );
    assert_eq!(s.ask(MOM, "events.data.microsoft.com", 0), Some(false));
    assert_eq!(s.ask(MOM, "A.B.Events.Data.Microsoft.COM", 0), Some(false));
    assert_eq!(s.ask(MOM, "events.data.microsoft.com.example", 0), None);
    assert_eq!(s.ask(MOM, "example.com", 0), None);
}

#[test]
fn flt_005_regex_rule_without_a_kind_is_a_name_and_its_subdomains() {
    let s = setup(
        r#"
[[rule]]
id = "plain"
action = "block"
domain = "example.com"
"#,
    );
    assert_eq!(s.rules.rules()[0].kind, MatchKind::Subdomains);
    assert_eq!(s.ask(MOM, "example.com", 0), Some(false));
    assert_eq!(s.ask(MOM, "www.example.com", 0), Some(false));
}

#[test]
fn flt_005_exact_matches_the_name_only_and_beats_subdomains_at_its_length() {
    let s = setup(
        r#"
[[rule]]
id = "exact"
action = "allow"
domain = "example.com"
match = "exact"
[[rule]]
id = "tree"
action = "block"
domain = "example.com"
"#,
    );
    assert_eq!(
        s.ask(MOM, "example.com", 0),
        Some(true),
        "exact beats the tree"
    );
    assert_eq!(
        s.ask(MOM, "www.example.com", 0),
        Some(false),
        "the tree rule"
    );
    let only = setup(
        r#"
[[rule]]
id = "exact"
action = "block"
domain = "example.com"
match = "exact"
"#,
    );
    assert_eq!(only.ask(MOM, "www.example.com", 0), None);
}

#[test]
fn flt_005_regex_follows_scope_expiry_and_loses_to_a_name_rule() {
    let s = setup(
        r#"
[[rule]]
id = "re-everyone"
action = "block"
domain = '.*\.tracker\.test'
match = "regex"
[[rule]]
id = "re-mom"
action = "allow"
domain = '.*\.tracker\.test'
match = "regex"
devices = ["Mom phone"]
[[rule]]
id = "re-timed"
action = "block"
domain = 'timed\.test'
match = "regex"
expires = "2026-01-01T00:00:00Z"
[[rule]]
id = "name"
action = "allow"
domain = "ok.tracker.test"
"#,
    );
    assert_eq!(s.ask(KID, "a.tracker.test", 0), Some(false));
    assert_eq!(
        s.ask(MOM, "a.tracker.test", 0),
        Some(true),
        "device beats everyone"
    );
    assert_eq!(
        s.ask(KID, "ok.tracker.test", 0),
        Some(true),
        "a name rule beats a regex"
    );
    assert_eq!(s.ask(KID, "timed.test", 0), Some(false));
    assert_eq!(s.ask(KID, "timed.test", 4_000_000_000), None, "expired");
    let m = s.rules.rules();
    assert_eq!(m[0].label(), r"regex .*\.tracker\.test");
}

#[test]
fn flt_005_regex_pattern_is_not_lowercased() {
    let s = setup(
        r#"
[[rule]]
id = "digits"
action = "block"
domain = '\D+\.test'
match = "regex"
"#,
    );
    assert_eq!(s.ask(MOM, "abc.test", 0), Some(false));
    assert_eq!(s.ask(MOM, "123.test", 0), None, "`\\D` stays `\\D`");
}

#[test]
fn flt_005_regex_misses_do_not_allocate() {
    let s = setup(
        r#"
[[rule]]
id = "re"
action = "block"
domain = '.*\.tracker\.test'
match = "regex"
"#,
    );
    let peer: IpAddr = KID.parse().unwrap();
    let who = s
        .table
        .identify(peer, None, None, &s.neighbors, crate::Workloads::none());
    let groups = s.table.group_ids(who);
    let name = q("www.example.com");
    // Warm the engine's per-thread cache first: its first use builds it.
    let _ = s.rules.decide(&name, who, peer, groups, 0);
    let info = allocation_counter::measure(|| {
        assert!(s.rules.decide(&name, who, peer, groups, 0).is_none());
    });
    assert_eq!(info.count_total, 0, "{info:?}");
}
