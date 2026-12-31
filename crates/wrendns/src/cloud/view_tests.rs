// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b AC 2 to 5; spec/14 §6.4) — what the cloud view holds, and what it never does.
//! Every view made here is also judged as a receiver judges it.

#![allow(clippy::expect_used, clippy::unwrap_used)] // test assertions

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};
use wrendns_config::device_key::{DeviceKey, KeySecret};
use wrendns_config::{Config, SafeString, categories};
use wrendns_tunnel::cloud::{CloudViewSigned, Owner, check_view, view_bytes};
use wrendns_tunnel::view_policy::judge;

use super::view::{Inputs, Internal, Source, build, shared_by_itself, source_digest, ticked};

const NOW: u64 = 1_800_000_000;
const PHONE: &str = "dev_00000000000000000000000000000001";
const TABLET: &str = "dev_00000000000000000000000000000002";

fn config(toml: &str) -> Config {
    toml::from_str(toml).unwrap()
}

fn key(id: u8, device: &str) -> DeviceKey {
    DeviceKey {
        key_id: [id; 16],
        device: device.into(),
        secret: KeySecret::DohSha256([id; 32]),
        created: 1,
        until: 0,
    }
}

/// A source for every list that the compiler sees.
fn sources(cfg: &Config) -> HashMap<String, Source> {
    categories::expand_lists(cfg)
        .list
        .iter()
        .map(|l| {
            let s = Source {
                sha256: [7; 32],
                size: 10,
                client_rules: false,
            };
            (l.name.to_string(), s)
        })
        .collect()
}

struct Case {
    cfg: Config,
    sources: HashMap<String, Source>,
    from_api: HashSet<(&'static str, String)>,
}

impl Case {
    fn new(toml: &str) -> Self {
        let cfg = config(toml);
        Self {
            sources: sources(&cfg),
            cfg,
            from_api: HashSet::new(),
        }
    }

    /// An admin allows the list as it is now.
    fn tick(&mut self, name: &str) {
        let l = self.cfg.list.iter().find(|l| l.name.as_str() == name);
        let t = wrendns_config::CloudSyncTick {
            name: SafeString::new(name).unwrap(),
            source: SafeString::new(source_digest(l.unwrap())).unwrap(),
        };
        self.cfg.cloud.sync.lists.push(t);
    }

    fn view(&self) -> CloudViewSigned {
        let owner = Owner {
            tenant_id: vec![1; 16],
            cluster_id: vec![2; 8],
        };
        let v = build(
            &self.cfg,
            &Inputs {
                owner: &owner,
                order: (NOW, 3, 41),
                now: NOW,
                node_version: "1.1.0",
                timezone: "Europe/Berlin",
                privacy_level: 1,
                sources: &self.sources,
                from_api: &self.from_api,
            },
        )
        .view;
        check_view(&v).unwrap();
        assert_eq!(judge(&v), "accept");
        v
    }
}

fn body(v: &CloudViewSigned, kind: &str, name: &str) -> Value {
    let e = v.entries.iter().find(|e| e.kind == kind && e.name == name);
    serde_json::from_slice(&e.unwrap_or_else(|| panic!("no {kind} {name}")).body).unwrap()
}

fn has(v: &CloudViewSigned, kind: &str, name: &str) -> bool {
    v.entries.iter().any(|e| e.kind == kind && e.name == name)
}

fn omitted(v: &CloudViewSigned) -> Vec<(&str, &str, u32, Vec<&str>)> {
    v.omitted
        .iter()
        .map(|o| {
            let g = o.groups.iter().map(String::as_str).collect();
            (o.kind.as_str(), o.code.as_str(), o.count, g)
        })
        .collect()
}

fn lists(v: &CloudViewSigned) -> Vec<&str> {
    v.lists.iter().map(|l| l.name.as_str()).collect()
}

// AC 2, and "Three entries are in every view": also for a configuration that says nothing.
#[test]
fn cld_922_every_view_has_its_three_entries_and_each_entry_its_origin() {
    let v = Case::new("").view();
    let names: Vec<_> = v.entries.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(names, ["filter", "group", "special"]);
    assert_eq!(body(&v, "group", "default")["lists"], Value::Null);
    assert_eq!(omitted(&v), []);

    let mut c = Case::new(
        "[[rule]]\nid = \"a\"\naction = \"block\"\ndomain = \"ads.example\"\n\
         [[rule]]\nid = \"b\"\naction = \"allow\"\ndomain = \"ok.example\"\n",
    );
    c.from_api.insert(("rule", "b".into()));
    let v = c.view();
    let origins: Vec<_> = v.entries.iter().filter(|e| e.kind == "rule").collect();
    assert_eq!((origins[0].origin, origins[1].origin), (2, 1));
}

// AC 3: every section that could tell something about the home, and none of it in the bytes.
#[test]
#[allow(clippy::too_many_lines)] // one configuration with everything in it
fn cld_922_a_view_holds_nothing_of_the_home() {
    let mut c = Case::new(&format!(
        r##"
        [local]
        device_domain = "hearth.example"
        [[record]]
        name = "nas.vault.example"
        type = "A"
        value = "192.168.7.9"
        [[zone]]
        name = "zone.example"
        [[upstream]]
        name = "secretup"
        url = "udp://192.168.7.1"
        [[client]]
        name = "Annas phone"
        id = "{PHONE}"
        match = ["192.168.7.20", "02:00:00:aa:bb:cc"]
        groups = ["kids"]
        owner = "Anna"
        fixed = ["192.168.7.20"]
        [[list]]
        name = "ads"
        url = "https://lists.example.org/ads.txt"
        [[list]]
        name = "typed"
        rules = ["||private-name.example^"]
        [[list]]
        name = "token"
        url = "https://lists.example.org/x.txt?key=sesame"
        [[group]]
        name = "kids"
        networks = ["192.168.7.0/24"]
        router_names = ["annas-router-name"]
        color = "#112233"
        display_name = "Smiths little ones"
        block_mode = "custom_ip"
        block_ips = ["192.168.7.2"]
        block_answer_ips = ["192.168.7.0/24"]
        rebinding_allow = ["allowed.example"]
        rewrite = [
          {{ domain = "play.example", answer = "192.168.7.3" }},
          {{ domain = "printer", answer = "198.51.100.1" }},
          {{ domain = "wiki.example", answer = "wiki.hearth.example" }},
          {{ domain = "calm.example", answer = "198.51.100.2" }},
        ]
        [[rule]]
        id = "r1"
        action = "block"
        domain = "games.example"
        devices = ["192.168.7.30"]
        note = "Annas homework"
        created_by = "some-author"
        [[rule]]
        id = "r2"
        action = "block"
        domain = "door.zone.example"
        [[rule]]
        id = "r3"
        action = "block"
        match = "regex"
        domain = "^cam[0-9]+\\.hearth\\.example$"
        "##
    ));
    c.cfg.device_key = vec![key(1, PHONE)];
    let v = c.view();
    let bytes = view_bytes(&v);
    for secret in [
        "192.168.",
        "02:00:00",
        "Anna",
        "some-author",
        "hearth",
        "vault",
        "zone.example",
        "secretup",
        "annas-router",
        "#112233",
        "Smiths",
        "allowed.example",
        "play.example",
        "printer",
        "wiki",
        "games",
        "typed",
        "sesame",
        "https",
        "private-name",
        "cam[",
    ] {
        let there = bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
        assert!(!there, "{secret} left the house");
    }
    let g = body(&v, "group", "kids");
    assert_eq!(g["block_mode"], "null_ip", "no public address is left");
    assert_eq!(g["block_ips"], json!([]));
    assert_eq!(
        g["rewrite"],
        json!([{"domain": "calm.example", "answer": "198.51.100.2"}])
    );
    assert_eq!(lists(&v), ["ads"]);
    let both = vec!["default", "kids"];
    assert_eq!(
        omitted(&v),
        [
            ("group", "private_address", 2, vec!["kids"]),
            ("list", "list_not_shared", 4, both),
            ("rewrite", "internal_name", 2, vec!["kids"]),
            ("rewrite", "private_address", 1, vec!["kids"]),
            ("rule", "address_match", 1, vec![]),
            ("rule", "internal_name", 2, vec![]),
        ]
    );
    assert_eq!(v.devices.len(), 1);
    assert_eq!(v.devices[0].groups, ["kids"]);
}

// AC 4: a rule that loses all its devices is not in the view; it would be everyone's.
#[test]
fn cld_922_a_rule_without_its_devices_never_becomes_everyones() {
    let rule = |id: &str, devices: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\naction = \"block\"\ndomain = \"x.example\"\ndevices = {devices}\n"
        )
    };
    let mut c = Case::new(&format!(
        "[[client]]\nname = \"phone\"\nid = \"{PHONE}\"\nmatch = [\"192.0.2.1\"]\n\
         [[client]]\nname = \"tablet\"\nid = \"{TABLET}\"\nmatch = [\"192.0.2.2\"]\n{}{}{}{}",
        rule("both", "[\"PHONE\", \"192.0.2.9\"]"),
        rule("address", "[\"192.0.2.0/24\"]"),
        rule("keyless", "[\"tablet\"]"),
        rule("mixed", "[\"phone\", \"tablet\"]"),
    ));
    c.cfg.device_key = vec![key(1, PHONE)];
    let v = c.view();
    assert_eq!(body(&v, "rule", "both")["devices"], json!([PHONE]));
    assert_eq!(body(&v, "rule", "mixed")["devices"], json!([PHONE]));
    assert!(!has(&v, "rule", "address") && !has(&v, "rule", "keyless"));
    assert_eq!(omitted(&v), [("rule", "address_match", 2, vec![])]);

    // A key that has ended is none.
    c.cfg.device_key[0].until = NOW;
    let v = c.view();
    assert!(v.devices.is_empty() && !has(&v, "rule", "both"));
}

// "What an entry names is in the view": a list that stays home goes from every user of it.
#[test]
fn cld_922_a_list_that_stays_home_is_named_nowhere() {
    let mut c = Case::new(
        r#"
        [[list]]
        name = "ads"
        url = "https://lists.example.org/ads.txt"
        [[list]]
        name = "typed"
        rules = ["||a.example^"]
        [[list]]
        name = "off"
        url = "https://lists.example.org/off.txt"
        enabled = false
        [[schedule]]
        name = "typed only"
        action = "enable_lists"
        lists = ["typed"]
        window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
        [[schedule]]
        name = "both"
        action = "enable_lists"
        lists = ["typed", "ads"]
        tz = "America/New_York"
        window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
        [[schedule]]
        name = "games"
        action = "block_services"
        services = ["tiktok"]
        window = [{ days = ["daily"], start = "21:00", end = "07:00" }]
        [[group]]
        name = "kids"
        lists = ["typed", "off"]
        blocked_services = ["tiktok"]
        schedules = ["typed only", "both", "games"]
        content = { level = "basic", ads = true }
        "#,
    );
    let v = c.view();
    let g = body(&v, "group", "kids");
    assert_eq!(g["lists"], json!([]), "an emptied list is not every list");
    assert_eq!(g["schedules"], json!(["both", "games"]));
    assert_eq!(g["blocked_services"], json!(["tiktok"]));
    assert!(!has(&v, "schedule", "typed only"));
    assert_eq!(body(&v, "schedule", "both")["lists"], json!(["ads"]));
    assert_eq!(body(&v, "schedule", "both")["tz"], "America/New_York");
    assert_eq!(body(&v, "schedule", "games")["tz"], "Europe/Berlin");
    let cats = g["category_lists"].as_array().unwrap();
    assert_ne!(cats.len(), 0);
    for c in cats {
        // What a block reason says at home, also for ad block.
        let home = categories::label_of_list(c["list"].as_str().unwrap());
        assert_eq!(c["category"], json!(home));
    }
    assert!(lists(&v).contains(&"svc-tiktok") && !lists(&v).contains(&"off"));
    assert_eq!(
        omitted(&v),
        [
            ("list", "list_not_shared", 3, vec!["kids"]),
            ("schedule", "list_not_shared", 1, vec!["kids"]),
        ]
    );

    // Ticked, it goes; without its text, a list stays and says so.
    c.tick("typed");
    c.sources.get_mut("typed").unwrap().client_rules = true;
    c.sources.remove("svc-tiktok");
    let v = c.view();
    assert!(lists(&v).contains(&"typed") && has(&v, "schedule", "typed only"));
    assert_eq!(body(&v, "group", "kids")["blocked_services"], json!([]));
    assert!(!has(&v, "schedule", "games"));
    let codes: BTreeSet<_> = omitted(&v).iter().map(|o| (o.0, o.1)).collect();
    let want = [
        ("list", "client_name_rule"),
        ("list", "list_unavailable"),
        ("schedule", "list_unavailable"),
    ];
    assert_eq!(codes, BTreeSet::from(want));
}

// "Lists": which one goes without a tick.
#[test]
fn cld_922_only_a_public_https_list_goes_without_a_tick() {
    for (from, ok) in [
        ("url = \"https://lists.example.org/a.txt\"", true),
        ("url = \"HTTPS://Lists.Example.org:8443/a.txt\"", true),
        ("url = \"http://lists.example.org/a.txt\"", false),
        ("url = \"https://lists.example.org/a.txt?k=1\"", false),
        ("url = \"https://lists.example.org/a.txt#k\"", false),
        ("url = \"https://me:pw@lists.example.org/a.txt\"", false),
        ("url = \"https://my.token@lists.example.org/a.txt\"", false),
        ("url = \"https://192.0.2.1/a.txt\"", false),
        ("url = \"https://[2001:db8::1]/a.txt\"", false),
        ("url = \"https://nas/a.txt\"", false),
        ("url = \"https://nas.lan/a.txt\"", false),
        ("path = \"/etc/wrendns/a.txt\"", false),
        ("rules = [\"a.example\"]", false),
    ] {
        let c = config(&format!("[[list]]\nname = \"a\"\n{from}\n"));
        assert_eq!(
            shared_by_itself(&c.list[0], &Internal::of(&c)),
            ok,
            "{from}"
        );
    }
}

// Safe search: the engines that a group uses, and no other.
#[test]
fn cld_922_the_view_carries_the_safe_search_that_is_used() {
    let ids = |toml: &str| -> Vec<String> {
        let v = Case::new(toml).view();
        v.safe_search.into_iter().map(|e| e.id).collect()
    };
    assert_eq!(ids("").len(), 0);
    let one = "[[group]]\nname = \"a\"\nsafe_search = true\nsafe_search_engines = [\"google\"]\n";
    assert_eq!(ids(one), ["google"]);
    let level = format!("{one}youtube_restrict = \"moderate\"\n");
    assert_eq!(ids(&level), ["google", "youtube"]);
    let every = ids("[[group]]\nname = \"a\"\nsafe_search = true\n");
    assert_eq!(every.len(), wrendns_config::safesearch::engines().len());
}

// AC 5: the same configuration gives the same bytes, whatever the order that it was written in.
#[test]
fn cld_922_two_members_make_the_same_bytes() {
    let mut c = Case::new(&format!(
        "[[client]]\nname = \"phone\"\nid = \"{PHONE}\"\nmatch = [\"192.0.2.1\"]\n\
         [[client]]\nname = \"tablet\"\nid = \"{TABLET}\"\nmatch = [\"192.0.2.2\"]\n\
         [[group]]\nname = \"kids\"\nsafe_search = true\n[[group]]\nname = \"default\"\n\
         [[rule]]\nid = \"b\"\naction = \"block\"\ndomain = \"b.example\"\n\
         [[rule]]\nid = \"a\"\naction = \"block\"\ndomain = \"a.example\"\n"
    ));
    c.cfg.device_key = vec![key(2, TABLET), key(3, PHONE), key(1, PHONE)];
    let first = c.view();
    c.cfg.client.reverse();
    c.cfg.group.reverse();
    c.cfg.rule.reverse();
    c.cfg.device_key.reverse();
    let second = c.view();
    assert_eq!(view_bytes(&first), view_bytes(&second));
}

// "Lists": an address under a name of the home's own is no public one, whichever section names it.
#[test]
fn cld_922_a_list_from_the_homes_own_name_needs_a_tick() {
    let list = "[[list]]\nname = \"a\"\nurl = \"https://lists.home.example.net/mine.txt\"\n";
    let alone = |own: &str| {
        let c = config(&format!("{own}{list}"));
        let i = c.list.iter().position(|l| l.name.as_str() == "a").unwrap();
        shared_by_itself(&c.list[i], &Internal::of(&c))
    };
    assert!(alone(""));
    for own in [
        "[local]\ndevice_domain = \"home.example.net\"\n",
        "[[record]]\nname = \"lists.home.example.net\"\ntype = \"A\"\nvalue = \"192.0.2.1\"\n",
        "[[zone]]\nname = \"home.example.net\"\n",
        "[[route]]\nmatch_suffix = [\"home.example.net\"]\nupstream_group = \"g\"\n",
        "[[location]]\nslug = \"home\"\nnetworks = [\"192.0.2.0/24\"]\ndomain = \"home.example.net\"\n",
    ] {
        assert!(!alone(own), "{own}");
    }
    // Another name of the same parent is no name of the home.
    assert!(alone("[[zone]]\nname = \"other.example.net\"\n"));
}

// ADR-1191 point 10: a tick is for the source that the admin saw, and never follows the name.
#[test]
fn cld_922_a_tick_ends_with_another_source() {
    let url = "url = \"https://lists.example.org/a.txt?key=1\"";
    let mut c = Case::new(&format!("[[list]]\nname = \"mine\"\n{url}\n"));
    assert_eq!(lists(&c.view()).len(), 0);
    c.tick("mine");
    assert_eq!(lists(&c.view()), ["mine"]);
    // The text there may change: the same source.
    c.sources.get_mut("mine").unwrap().sha256 = [8; 32];
    assert_eq!(lists(&c.view()), ["mine"]);
    let was = c.cfg.list[0].clone();
    for other in [
        "url = \"https://lists.example.org/a.txt?key=2\"",
        "path = \"/etc/wrendns/private.txt\"",
        "rules = [\"||a.example^\"]",
    ] {
        let l = config(&format!("[[list]]\nname = \"mine\"\n{other}\n")).list;
        c.cfg.list = l;
        assert!(!ticked(&c.cfg, &c.cfg.list[0]), "{other}");
        assert_eq!(lists(&c.view()).len(), 0, "{other}");
    }
    // Typed lists of one name differ by their rules only, however these are cut.
    let typed = |rules: &str| {
        source_digest(&config(&format!("[[list]]\nname = \"m\"\nrules = {rules}\n")).list[0])
    };
    assert_ne!(typed("[\"ab\", \"c\"]"), typed("[\"a\", \"bc\"]"));
    c.cfg.list = vec![was];
    assert_eq!(
        lists(&c.view()),
        ["mine"],
        "the same source is the same list"
    );
}

/// A list of the admin's own at `url`, with a tick: does it stay home for its licence?
fn barred(url: &str) -> bool {
    // A literal string, as a spelling can hold a backslash.
    let mut c = Case::new(&format!("[[list]]\nname = \"mine\"\nurl = '{url}'\n"));
    c.tick("mine");
    assert!(ticked(&c.cfg, &c.cfg.list[0]));
    wrendns_config::categories::stays_home(&c.cfg.list[0]).is_some()
}

// CLD-924, ADR-1192 point 9 (owner decision): a list that may not be passed on stays home, by its name in the
// catalog, by its address, by the address of what it is made from, and also with a tick.
#[test]
fn cld_924_a_list_that_may_not_be_passed_on_stays_home_with_a_tick_too() {
    let of = |id: &str| {
        let c = wrendns_config::categories::catalog();
        c.sources.iter().find(|s| s.id == id).unwrap()
    };
    let porn = of("bonappetit-porn");
    assert!(barred(&porn.url));
    assert!(barred(&format!(
        "{}main/other.txt",
        porn.url_prefix.as_ref().unwrap()
    )));
    assert!(barred(
        &of("packettale-push-notifications")
            .url
            .to_uppercase()
            .replacen("HTTPS", "https", 1)
    ));
    let repo = of("packettale-stalkerware").upstream_repo.as_ref().unwrap();
    assert!(barred(&format!(
        "https://raw.githubusercontent.com/{repo}/master/x"
    )));
    assert!(!barred("https://lists.example.org/a.txt"));
    // The same address in another spelling.
    let (host, path) = porn.url["https://".len()..].split_once('/').unwrap();
    for spelled in [
        format!("https://{host}:443/{path}"),
        format!("https://{host}./{path}"),
        format!("https://{host}.:443/{path}"),
        format!("https://someone@{host}/{path}"),
        format!("HTTPS://{}/{path}", host.to_uppercase()),
        format!("http://{host}:80/{path}"),
        format!("{}?v=2", porn.url),
        format!("{}#top", porn.url),
    ] {
        assert!(barred(&spelled), "{spelled}");
    }
    assert!(
        !barred(&format!("https://{host}:8443/{path}")),
        "another server"
    );
    // A source that is one file, with no prefix that would cover its spellings.
    let one = of("packettale-stalkerware");
    assert_eq!(one.url, "https://blocklist.packettale.com/stalkerware.txt");
    let host = "blocklist.packettale.com";
    for spelled in [
        format!("https://{host}/%73talkerware.txt"),
        format!("https://{host}/%53talkerware%2Etxt"),
        format!("https://{host}/stalkerware%2etx%74"),
        format!("https://{host}/./stalkerware.txt"),
        format!("https://{host}/a/../stalkerware.txt"),
        format!("https://{host}/a/b/%2e%2E/.%2e/stalkerware.txt"),
        format!("https://{host}/../../stalkerware.txt"),
        format!("https://{host}//stalkerware.txt"),
        format!("https://{host}/stalkerware.txt/"),
        format!("https://{host}/a%2F..%2Fstalkerware.txt"),
        format!("https://{host}/a\\..\\stalkerware.txt"),
        format!("https://{host}/stalkerware.txt/.."),
        format!("https://{host}:/stalkerware.txt"),
        format!("https://{host}:0443/stalkerware.txt"),
        format!("https://{host}:+443/stalkerware.txt"),
        format!("https://{host}:https/stalkerware.txt"),
        format!("https://{host}../stalkerware.txt"),
    ] {
        assert!(barred(&spelled), "{spelled}");
    }
    for other in [
        format!("https://{host}/stalkerware.txt.old"),
        format!("https://{host}/a/stalkerware.txt"),
        format!("https://{host}/%2573talkerware.txt"),
        format!("https://{host}"),
    ] {
        assert!(!barred(&other), "{other}");
    }
    // A prefix of the catalog names a whole folder, or the form above would not cover it.
    let sources = &wrendns_config::categories::catalog().sources;
    assert!((sources.iter().filter_map(|s| s.url_prefix.as_ref())).all(|p| p.ends_with('/')));

    let mut c = Case::new(&format!(
        "[[list]]\nname = \"mine\"\nurl = \"{}\"\n[[list]]\nname = \"ads\"\nurl = \"https://lists.example.org/ads.txt\"\n",
        porn.url
    ));
    c.tick("mine");
    let v = c.view();
    assert_eq!(lists(&v), ["ads"]);
    assert_eq!(omitted(&v), [("list", "list_licence", 1, vec!["default"])]);
}

// CLD-924, ADR-1192 point 9: the repository that a barred source is made from, under each name of its host.
#[test]
fn cld_924_a_barred_repository_is_known_under_the_other_names_of_its_files() {
    // The repository of a source, also where the site with the code hands its files on.
    for of_repo in [
        "https://github.com/AssoEchap/stalkerware-indicators/raw/master/x",
        "https://GitHub.com/Bon-Appetit/porn-domains/blob/main/meta.json?raw=true",
        "https://raw.githubusercontent.com/x/../Bon-Appetit/porn-domains/main/a.txt",
    ] {
        assert!(barred(of_repo), "{of_repo}");
    }
    for outside in [
        "https://raw.githubusercontent.com/Bon-Appetit/porn-domains-other/main/a.txt",
        "https://github.com/AssoEchap/other/raw/master/x",
    ] {
        assert!(!barred(outside), "{outside}");
    }
    // The other hosts of that site, and the CDN that is made for its repositories.
    for via in [
        "https://raw.github.com/Bon-Appetit/porn-domains/main/block.txt",
        "https://www.github.com/Bon-Appetit/porn-domains/raw/main/block.txt",
        "https://github.com/Bon-Appetit/porn-domains.git/raw/main/block.txt",
        "https://codeload.github.com/Bon-Appetit/porn-domains/tar.gz/main",
        "https://media.githubusercontent.com/media/Bon-Appetit/porn-domains/main/block.txt",
        "https://cdn.jsdelivr.net/gh/Bon-Appetit/porn-domains@main/block.txt",
        "https://cdn.jsdelivr.net/gh/Bon-Appetit/porn-domains/block.txt",
        "https://cdn.jsdelivr.net/gh/Bon-Appetit/porn-domains%40main/block.txt",
        "https://fastly.jsdelivr.net/gh/Bon-Appetit/porn-domains@main/block.txt",
        "https://gcore.jsdelivr.net/gh/Bon-Appetit/porn-domains@1.0/block.txt",
        "https://testingcf.jsdelivr.net/gh/AssoEchap/stalkerware-indicators@master/x",
    ] {
        assert!(barred(via), "{via}");
    }
    for outside in [
        "https://cdn.jsdelivr.net/gh/Bon-Appetit/porn-domains-other@main/a.txt",
        "https://cdn.jsdelivr.net/gh/AssoEchap/other@master/x",
        "https://raw.github.com/Bon-Appetit/porn-domains.github/main/a.txt",
    ] {
        assert!(!barred(outside), "{outside}");
    }
}

// CLD-924, ADR-1192 point 9: a `..`, however it is written, takes no address out of a barred source.
#[test]
fn cld_924_a_dot_dot_takes_no_address_out_of_a_barred_source() {
    let repo = "Bon-Appetit/porn-domains";
    for start in [
        format!("https://raw.githubusercontent.com/{repo}"),
        format!("https://raw.github.com/{repo}"),
        format!("https://cdn.jsdelivr.net/gh/{repo}@main"),
        format!("https://fastly.jsdelivr.net/gh/{repo}"),
    ] {
        for rest in [
            "../../main/block.txt",
            "%2e%2e/%2e%2e/main/block.txt",
            "%2E%2E/.%2e/%2e./main/block.txt",
            "%2e%2e%2f%2e%2e%2fmain/block.txt",
            "..%2F..%2F..%2Fmain/block.txt",
            "..%5C..%5Cmain/block.txt",
            "main/..%2F%2e%2e/..%2fblock.txt",
        ] {
            let url = format!("{start}/{rest}");
            assert!(barred(&url), "{url}");
        }
    }
    // Some of them resolved before the request is made, others only after it.
    for url in [
        "https://raw.githubusercontent.com/x/../Bon-Appetit/porn-domains/..%2F..%2Fmain/block.txt",
        "https://raw.github.com/x/%2e%2e/Bon-Appetit/porn-domains/%2e%2e%2f%2e%2e%2fmain/block.txt",
        "https://cdn.jsdelivr.net/gh/x/.%2E/Bon-Appetit/porn-domains@main/..%2F..%2Fblock.txt",
        "https://cdn.jsdelivr.net/x/%2e%2e/gh/AssoEchap/stalkerware-indicators/..%2F..%2F..%2Fa",
    ] {
        assert!(barred(url), "{url}");
    }
    // Both kinds in one address, in every order.
    let pd = "Bon-Appetit/porn-domains";
    for url in [
        format!("https://raw.githubusercontent.com/x/../{pd}/main/%2e%2e/%2e%2e/block.txt"),
        format!("https://raw.githubusercontent.com/x/../{pd}/main/%2e%2e/%2e%2e/%2e%2e/block.txt"),
        format!("https://raw.githubusercontent.com/x/../{pd}/main/.%2e/.%2e/block.txt"),
        "https://raw.githubusercontent.com/Bon-Appetit/x/../porn-domains/main/%2e%2e/%2e%2e/block.txt".into(),
        format!("https://raw.githubusercontent.com/x%2fy/../{pd}/main/%2e%2e/%2e%2e/block.txt"),
        format!("https://raw.github.com/x/../{pd}/main/%2e%2e/%2e%2e/block.txt"),
        "https://raw.githubusercontent.com/x/../AssoEchap/stalkerware-indicators/master/%2e%2e/%2e%2e/generated/hosts".into(),
        format!("https://cdn.jsdelivr.net/x/../gh/{pd}@main/%2e%2e/%2e%2e/%2e%2e/block.txt"),
    ] {
        assert!(barred(&url), "{url}");
    }
    // A public list of another repository goes, also with a `..` in its address.
    for url in [
        "https://raw.githubusercontent.com/x/../hagezi/dns-blocklists/main/%2e%2e/adblock/pro.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
        "https://raw.github.com/hagezi/dns-blocklists/main/adblock/pro.txt",
        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate.txt",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/x/%2e%2e/adblock/pro.txt",
        "https://lists.example.org/a/..%2F..%2Fads.txt",
    ] {
        assert!(!barred(url), "{url}");
    }
}
