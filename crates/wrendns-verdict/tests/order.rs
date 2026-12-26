// SPDX-License-Identifier: AGPL-3.0-or-later
//! The order of the verdict, step by step: one name that every step has an opinion on, with the
//! steps taken away from the top, so each test fails when two steps change places.

#![allow(clippy::unwrap_used)] // helpers of tests, outside `#[test]` functions

use std::net::IpAddr;
use std::sync::Arc;

use wrendns_config::safesearch::Engine;
use wrendns_config::{Config, YoutubeRestrict};
use wrendns_filter::compile::{CompileOptions, ListData, ListInput, compile};
use wrendns_filter::matcher::{Lookup, Matcher};
use wrendns_filter::rewrite::ListRewrite;
use wrendns_policy::{
    CategoryList, ClientTable, Neighbors, PassedOver, PassedWhy, Pause, QuickRules, Workloads,
};
use wrendns_proto::{NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype};
use wrendns_verdict::{
    Action, Answers, Block, Cause, FilterState, MissingList, Rules, SafeSearch, SafeSearchError,
    ScheduleNow, Verdict, Who, answer, decide, identify, inspect, safe_search_target, unix_now,
};

/// The name every step below has an opinion on (safe search included).
const NAME: &str = "www.google.com";

const QUICK_BLOCK: &str = "[[rule]]\nid = \"q\"\naction = \"block\"\ndomain = \"www.google.com\"\n";
const QUICK_ALLOW: &str = "[[rule]]\nid = \"q\"\naction = \"allow\"\ndomain = \"www.google.com\"\n";
const LIST_REWRITE: &str = "|www.google.com^$dnsrewrite=203.0.113.8\n";
const LIST_BLOCK: &str = "||google.com^\n";

struct Policy {
    clients: Arc<ClientTable>,
    quick: QuickRules,
    schedules: ScheduleNow,
    filter: Option<FilterState>,
    pause: Pause,
    neighbors: Neighbors,
    safe_search: SafeSearch,
}

/// A policy with `group` lines in the `default` group, other TOML, and one list `ads`.
fn policy(group: &str, rest: &str, list: &str) -> Policy {
    let lists: &[(&str, &str)] = if list.is_empty() {
        &[]
    } else {
        &[("ads", list)]
    };
    policy_of(&config(group, rest), ClientTable::from_config, lists)
}

fn config(group: &str, rest: &str) -> Config {
    let toml = format!(
        "[[upstream]]\nname = \"u\"\nurl = \"udp://192.0.2.53\"\n\
         [[group]]\nname = \"default\"\n{group}\n{rest}"
    );
    wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .load()
        .unwrap()
        .config
}

/// The policy of `cfg` with the table that `table` makes of it, and a snapshot of `lists`.
fn policy_of(
    cfg: &Config,
    table: impl FnOnce(&Config) -> ClientTable,
    lists: &[(&str, &str)],
) -> Policy {
    let clients = Arc::new(table(cfg));
    let compiled = wrendns_config::schedule::compile(cfg);
    let schedules = ScheduleNow::compute(cfg, &compiled, clients.groups(), 1_800_000_000);
    let filter = (!lists.is_empty()).then(|| {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("snap");
        let inputs = lists
            .iter()
            .map(|(name, text)| ListInput {
                name: (*name).into(),
                options: wrendns_filter::parse::ListOptions::default(),
                data: ListData::Bytes(text.as_bytes().to_vec()),
                source_hash: wrendns_filter::fetch::content_hash(text.as_bytes()),
                size: text.len() as u64,
            })
            .collect();
        compile(inputs, &out, &CompileOptions::default()).unwrap();
        let snap = Arc::new(wrendns_filter::snapshot::Snapshot::open(&out).unwrap());
        let matcher = Arc::new(Matcher::with_lookup(Some(snap), Lookup::Indexed).unwrap());
        FilterState::new(matcher, Arc::clone(&clients), &schedules, &[])
    });
    Policy {
        quick: QuickRules::from_config(cfg, &clients),
        clients,
        schedules,
        filter,
        pause: Pause::default(),
        neighbors: Neighbors::default(),
        safe_search: SafeSearch::builtin().clone(),
    }
}

fn lan() -> Who {
    Who {
        peer: IpAddr::from([192, 0, 2, 10]),
        relayed: false,
        mac: None,
        client_id: None,
    }
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let n = NameBuf::from_presentation(name).unwrap();
    let mut buf = [0u8; 512];
    let len = build_query(&mut buf, 7, &n, qtype, 1, true, None).unwrap();
    buf[..len].to_vec()
}

impl Policy {
    fn rules(&self) -> Rules<'_> {
        Rules {
            clients: &self.clients,
            quick: &self.quick,
            filter: self.filter.as_ref(),
            pause: &self.pause,
            neighbors: &self.neighbors,
            workloads: Workloads::none(),
            safe_search: &self.safe_search,
        }
    }

    fn verdict(&self, name: &str, qtype: u16, who: &Who, answers: Answers) -> Verdict<'_> {
        let msg = query(name, qtype);
        let q = parse_query(&msg).unwrap();
        let ident = identify(&self.clients, who, &self.neighbors, Workloads::none());
        decide(&self.rules(), &self.schedules, &q, ident, who, answers)
    }

    fn a(&self) -> Verdict<'_> {
        self.verdict(NAME, rtype::A, &lan(), Answers::All)
    }

    fn inspect(&self, msg: &[u8]) -> Option<(Block<'_>, Cause)> {
        let req = query("shop.example", rtype::A);
        inspect(&self.rules(), &parse_query(&req).unwrap(), &lan(), msg)
    }
}

/// Group settings for steps 5, 7 and 8, and the schedule of step 2.
const REWRITE: &str = "rewrite = [{ domain = \"www.google.com\", answer = \"203.0.113.9\" }]";
const BEDTIME: &str = "schedules = [\"bed\"]";
const BED: &str = "[[schedule]]\nname = \"bed\"\naction = \"block_all\"\n\
                   window = [{ days = [\"daily\"], start = \"00:00\", end = \"24:00\" }]\n";

fn is_resolve(v: &Verdict<'_>) -> bool {
    matches!(v.action, Action::Resolve)
}

fn is_alias(v: &Verdict<'_>, to: &str) -> bool {
    matches!(&v.action, Action::Alias(t) if *t == NameBuf::from_presentation(to).unwrap())
}

#[test]
fn flt_005_a_quick_block_decides_before_a_schedule() {
    let p = policy(
        &format!("{BEDTIME}\nsafe_search = true\n{REWRITE}"),
        &format!("{BED}{QUICK_BLOCK}"),
        &format!("{LIST_REWRITE}{LIST_BLOCK}"),
    );
    let v = p.a();
    assert!(matches!(v.action, Action::Block(b) if b.reason == "quick rule"));
    assert!(matches!(v.cause, Some(Cause::Quick(m)) if !m.allow));
}

#[test]
fn flt_010_a_schedule_decides_before_a_list_rewrite() {
    let p = policy(
        &format!("{BEDTIME}\nsafe_search = true\n{REWRITE}"),
        BED,
        &format!("{LIST_REWRITE}{LIST_BLOCK}"),
    );
    let v = p.a();
    assert!(matches!(v.action, Action::Block(b) if b.reason == "blocked by schedule bed"));
    assert!(matches!(v.cause, Some(Cause::Schedule(_))));
}

#[test]
fn flt_014_a_list_rewrite_decides_before_the_lists() {
    let p = policy(
        &format!("safe_search = true\n{REWRITE}"),
        "",
        &format!("{LIST_REWRITE}{LIST_BLOCK}"),
    );
    let v = p.a();
    let want = ListRewrite::Addrs(vec![IpAddr::from([203, 0, 113, 8])]);
    assert!(matches!(v.action, Action::ListRewrite(r) if r == want));
    assert_eq!(v.cause, Some(Cause::ListRewrite(0)));
}

#[test]
fn flt_003_the_lists_decide_before_the_groups_rewrites() {
    let p = policy(
        &format!("filter_aaaa = true\nsafe_search = true\n{REWRITE}"),
        "",
        LIST_BLOCK,
    );
    for qtype in [rtype::A, rtype::AAAA] {
        let v = p.verdict(NAME, qtype, &lan(), Answers::All);
        assert!(matches!(v.action, Action::Block(b) if b.reason == "blocked by list ads"));
        assert!(matches!(v.cause, Some(Cause::Blocked(a)) if a.list == 0));
    }
}

#[test]
fn flt_016_no_ipv6_decides_before_the_groups_rewrites() {
    let p = policy(
        &format!("filter_aaaa = true\nsafe_search = true\n{REWRITE}"),
        "",
        "",
    );
    let v = p.verdict(NAME, rtype::AAAA, &lan(), Answers::All);
    assert!(matches!(v.action, Action::NoData));
    assert!(matches!(p.a().action, Action::Address(_)), "AAAA only");
}

#[test]
fn flt_014_a_group_rewrite_decides_before_safe_search() {
    let p = policy(&format!("safe_search = true\n{REWRITE}"), "", "");
    let v = p.a();
    assert!(matches!(v.action, Action::Address(ip) if ip == IpAddr::from([203, 0, 113, 9])));
    assert_eq!(v.cause, None);
}

#[test]
fn flt_011_safe_search_is_the_last_step() {
    let p = policy("safe_search = true", "", "");
    assert!(is_alias(&p.a(), "forcesafesearch.google.com"));
    let v = p.verdict("www.example.com", rtype::A, &lan(), Answers::All);
    assert!(matches!(v.action, Action::Resolve) && v.cause.is_none());
}

/// An allow skips the schedule, the list rewrite and the lists, and nothing after them; its cause
/// stays with the answer.
#[test]
fn flt_005_a_quick_allow_skips_blocking_but_not_the_groups_rewrites() {
    let p = policy(
        &format!("{BEDTIME}\nsafe_search = true\n{REWRITE}"),
        &format!("{BED}{QUICK_ALLOW}"),
        &format!("{LIST_REWRITE}{LIST_BLOCK}"),
    );
    let v = p.a();
    assert!(matches!(v.action, Action::Address(_)));
    assert!(matches!(v.cause, Some(Cause::Quick(m)) if m.allow));
}

#[test]
fn flt_013_a_list_allow_keeps_its_cause() {
    let p = policy("", "", "||google.com^\n@@||www.google.com^\n");
    let v = p.a();
    assert!(matches!(v.action, Action::Resolve));
    assert!(matches!(v.cause, Some(Cause::Allowed(_))));
}

#[test]
fn flt_009_a_pause_stops_blocks_but_not_rewrites() {
    let p = policy(
        &format!("{BEDTIME}\n{REWRITE}"),
        &format!("{BED}{QUICK_BLOCK}"),
        &format!("{LIST_REWRITE}{LIST_BLOCK}"),
    );
    p.pause.pause_all(unix_now() + 600);
    let v = p.a();
    assert!(matches!(v.action, Action::Address(_)));
    assert_eq!(v.cause, None);
}

/// REQ: DNS-901 (ADR-1090 point 3), CLD-922 (spec/14 §6.4) - which rewrites each of the three answer modes
/// gives: a group's and a list's, to a public address, to a private one, and to a name. One that is
/// not given falls through: a list's to the lists (which block the name here), a group's to safe
/// search.
#[test]
fn dns_901_cld_922_the_three_answer_modes() {
    use Answers::{All, PublicOnly, SentInClear};
    let group = |answer: &str| {
        policy(
            &format!(
                "safe_search = true\nrewrite = [{{ domain = \"www.google.com\", answer = \"{answer}\" }}]"
            ),
            "",
            "",
        )
    };
    let list = |answer: &str| {
        policy(
            "",
            "",
            &format!("|www.google.com^$dnsrewrite={answer}\n||google.com^\n"),
        )
    };
    for (answer, given) in [
        ("203.0.113.9", [true, true, false]),
        ("2001:db8::9", [true, true, false]),
        ("10.0.0.9", [true, false, false]),
        ("fd00::9", [true, false, false]),
    ] {
        let p = group(answer);
        for (mode, given) in [All, PublicOnly, SentInClear].into_iter().zip(given) {
            let v = p.verdict(NAME, rtype::A, &lan(), mode);
            if given {
                assert!(matches!(v.action, Action::Address(ip) if ip.to_string() == answer));
            } else {
                assert!(
                    is_alias(&v, "forcesafesearch.google.com"),
                    "{answer} {mode:?}"
                );
            }
        }
    }
    for (answer, given) in [
        ("203.0.113.8", [true, true, true]),
        ("10.0.0.9", [true, false, false]),
        ("safe.example.net", [true, true, true]),
    ] {
        let p = list(answer);
        for (mode, given) in [All, PublicOnly, SentInClear].into_iter().zip(given) {
            let v = p.verdict(NAME, rtype::A, &lan(), mode);
            if given {
                assert!(
                    matches!(v.action, Action::ListRewrite(_)),
                    "{answer} {mode:?}"
                );
            } else {
                assert!(matches!(v.action, Action::Block(_)), "{answer} {mode:?}");
            }
        }
    }
    let p = group("safe.example.net");
    for mode in [All, PublicOnly, SentInClear] {
        assert!(is_alias(
            &p.verdict(NAME, rtype::A, &lan(), mode),
            "safe.example.net"
        ));
    }
}

fn category(list: &str, category: Option<&str>) -> CategoryList {
    CategoryList {
        list: list.into(),
        category: category.map(Into::into),
    }
}

/// REQ: FLT-901, CLD-922 (spec/14 §6.4) - a group with category lists given by the caller blocks by them
/// and names the category, though this build's catalog has neither the list nor the category; a
/// group without them is not touched, also when it uses every list.
#[test]
fn flt_901_category_lists_from_the_caller() {
    let cfg = config(
        "",
        "[[group]]\nname = \"kids\"\nnetworks = [\"192.0.2.0/24\"]\n",
    );
    assert!(wrendns_config::categories::label_of_list("cat-from-later").is_none());
    let lists = [
        ("ads", "||ads.example^\n"),
        ("cat-from-later", "||bets.example^\n"),
    ];
    let given = |lists| std::collections::HashMap::from([("kids".into(), lists)]);
    let kids = given(vec![category("cat-from-later", Some("Betting"))]);
    let p = policy_of(&cfg, |c| ClientTable::with_category_lists(c, &kids), &lists);
    let v = p.verdict("www.bets.example", rtype::A, &lan(), Answers::All);
    let Action::Block(b) = v.action else {
        panic!("not blocked: {v:?}")
    };
    assert_eq!(
        b.reason,
        "blocked by category Betting (list cat-from-later)"
    );
    let elsewhere = Who {
        peer: IpAddr::from([198, 51, 100, 1]),
        ..lan()
    };
    let other = |name| p.verdict(name, rtype::A, &elsewhere, Answers::All);
    assert!(is_resolve(&other("www.bets.example")));
    assert!(matches!(other("ads.example").action, Action::Block(_)));
    // A list that is no category's, under its own name.
    let plain = given(vec![category("cat-from-later", None)]);
    let p = policy_of(
        &cfg,
        |c| ClientTable::with_category_lists(c, &plain),
        &lists,
    );
    let v = p.verdict("www.bets.example", rtype::A, &lan(), Answers::All);
    assert!(matches!(v.action, Action::Block(b) if b.reason == "blocked by list cat-from-later"));
    // Without a word from the caller, this build's catalog knows no group that uses it.
    let p = policy_of(&cfg, ClientTable::from_config, &lists);
    let v = p.verdict("www.bets.example", rtype::A, &lan(), Answers::All);
    assert!(is_resolve(&v));
}

/// REQ: CLD-922, FLT-005 - the lists that the policy uses and the snapshot does not hold are named to the
/// caller, with the group: a category's, a named one, a blocked service's and a schedule's.
#[test]
fn cld_922_a_list_that_is_not_held_is_named() {
    let mut cfg = config(
        "schedules = [\"night\"]",
        "[[schedule]]\nname = \"night\"\naction = \"block_services\"\nservices = [\"tiktok\"]\n\
         window = [{ days = [\"daily\"], start = \"00:00\", end = \"24:00\" }]\n\
         [[list]]\nname = \"ads\"\nrules = [\"||ads.example^\"]\n",
    );
    let name = |n: &str| wrendns_config::SafeString::new(n).unwrap();
    cfg.group[0].lists = Some(vec![name("ads"), name("gone")]);
    cfg.group[0].blocked_services = vec![name("from-later")];
    let given = std::collections::HashMap::from([(
        "default".into(),
        vec![
            category("cat-gone", Some("Betting")),
            category("cat-held", None),
        ],
    )]);
    let p = policy_of(
        &cfg,
        |c| ClientTable::with_category_lists(c, &given),
        &[
            ("ads", "||ads.example^\n"),
            ("cat-held", "||bets.example^\n"),
        ],
    );
    let missing = p.filter.as_ref().unwrap().missing(&p.schedules);
    let of = |group: Option<&str>, list: &str| MissingList {
        group: group.map(Into::into),
        list: list.into(),
    };
    assert_eq!(
        missing,
        [
            of(Some("default"), "gone"),
            of(Some("default"), "cat-gone"),
            of(Some("default"), "svc-from-later"),
            of(None, "svc-tiktok"),
        ]
    );
    let whole = policy("", "", LIST_BLOCK);
    let missing = whole.filter.as_ref().unwrap().missing(&whole.schedules);
    assert_eq!(missing, []);
}

/// REQ: CLD-922, FLT-005 - each quick rule that is not applied as it is written is named with the reason;
/// a good policy names none.
#[test]
fn cld_922_a_rule_that_is_not_applied_is_named() {
    let safe = |s: &str| wrendns_config::SafeString::new(s).unwrap();
    let rule = |id: &str, more: &str| {
        format!("[[rule]]\nid = \"{id}\"\naction = \"block\"\ndomain = \"shop.example\"\n{more}")
    };
    let good = [
        rule("all", ""),
        rule("group", "groups = [\"default\"]\n"),
        rule("net", "devices = [\"192.0.2.0/24\"]\n"),
        rule("end", "expires = \"2030-01-01T00:00:00Z\"\n"),
        rule("regex", "match = \"regex\"\n"),
    ]
    .concat();
    let mut cfg = config("", &good);
    let passed = |cfg: &Config| {
        QuickRules::from_config(cfg, &ClientTable::from_config(cfg))
            .passed_over()
            .to_vec()
    };
    assert_eq!(passed(&cfg), []);
    cfg.rule[0].domain = safe("a..b");
    cfg.rule[1].groups.push(safe("gone"));
    cfg.rule[2].devices.push(safe("dev_gone"));
    cfg.rule[3].expires = Some(safe("soon"));
    cfg.rule[4].domain = safe("(");
    let of = |rule: &str, why| PassedOver {
        rule: rule.into(),
        why,
    };
    assert_eq!(
        passed(&cfg),
        [
            of("all", PassedWhy::Name),
            of("group", PassedWhy::Group("gone".into())),
            of("net", PassedWhy::Device("dev_gone".into())),
            of("end", PassedWhy::Expires),
            of("regex", PassedWhy::Regex),
        ]
    );
}

/// REQ: FLT-012, CLD-922 - a blocked service that this build's catalog does not have blocks for the groups
/// that name it and for no other: it is never taken for an ordinary list, which would apply to
/// every group that uses all lists.
#[test]
fn flt_012_an_unknown_service_blocks_only_where_it_is_named() {
    let mut cfg = config(
        "",
        "[[group]]\nname = \"kids\"\nnetworks = [\"192.0.2.0/24\"]\n",
    );
    assert!(wrendns_config::services::find("from-later").is_none());
    cfg.group[1].blocked_services = vec![wrendns_config::SafeString::new("from-later").unwrap()];
    let p = policy_of(
        &cfg,
        ClientTable::from_config,
        &[("svc-from-later", "||app.example^\n")],
    );
    let v = p.verdict("app.example", rtype::A, &lan(), Answers::All);
    assert!(matches!(v.action, Action::Block(b) if b.reason == "blocked service from-later"));
    let elsewhere = Who {
        peer: IpAddr::from([198, 51, 100, 1]),
        ..lan()
    };
    let v = p.verdict("app.example", rtype::A, &elsewhere, Answers::All);
    assert!(is_resolve(&v));
}

/// A relayed query is matched by its key alone, never by the address the relay reports.
#[test]
fn cld_901_a_relayed_address_matches_no_rule() {
    let p = policy(
        "",
        "[[rule]]\nid = \"ip\"\naction = \"block\"\ndomain = \"www.google.com\"\ndevices = [\"192.0.2.10\"]\n",
        "",
    );
    assert!(matches!(p.a().action, Action::Block(_)));
    let relayed = Who {
        relayed: true,
        ..lan()
    };
    let v = p.verdict(NAME, rtype::A, &relayed, Answers::All);
    assert!(matches!(v.action, Action::Resolve));

    // Nor does it name a device, and so its group.
    let p = policy(
        "",
        &format!(
            "[[group]]\nname = \"kids\"\n{REWRITE}\n\
             [[client]]\nname = \"tablet\"\nmatch = [\"192.0.2.10\"]\ngroups = [\"kids\"]\n"
        ),
        "",
    );
    assert!(matches!(p.a().action, Action::Address(_)));
    let v = p.verdict(NAME, rtype::A, &relayed, Answers::All);
    assert!(matches!(v.action, Action::Resolve));
}

/// `shop.example CNAME track.example`, and `track.example A 10.0.0.7`.
fn chain() -> Vec<u8> {
    let req = query("shop.example", rtype::A);
    let q = parse_query(&req).unwrap();
    let target = NameBuf::from_presentation("track.example").unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    b.answer_rdata(None, rtype::CNAME, 60, target.as_wire())
        .unwrap();
    b.answer_rdata(Some(&target), rtype::A, 60, &[10, 0, 0, 7])
        .unwrap();
    let len = b.finish(None).unwrap();
    out[..len].to_vec()
}

#[test]
fn flt_007_inspect_judges_cname_targets_quick_rules_first() {
    let list = "||track.example^\n";
    let p = policy("", "", list);
    let (block, cause) = p.inspect(&chain()).unwrap();
    assert_eq!(block.reason, "CNAME target blocked by list ads");
    assert_eq!(cause, Cause::Cname(0));

    let rule = |action| {
        format!("[[rule]]\nid = \"q\"\naction = \"{action}\"\ndomain = \"track.example\"\n")
    };
    assert!(policy("", &rule("allow"), list).inspect(&chain()).is_none());
    let p = policy("", &rule("block"), list);
    assert!(matches!(p.inspect(&chain()), Some((_, Cause::Quick(_)))));

    let p = policy("", "", list);
    p.pause.pause_all(unix_now() + 600);
    assert!(p.inspect(&chain()).is_none(), "paused");
}

#[test]
fn flt_015_inspect_refuses_private_addresses_for_public_names() {
    let p = policy("rebinding_protection = true", "", "");
    assert!(matches!(p.inspect(&chain()), Some((_, Cause::AnswerIp))));
    assert!(policy("", "", "").inspect(&chain()).is_none());
}

#[test]
fn flt_014_an_alias_answers_with_the_cname_and_the_targets_records() {
    let orig = query("www.google.com", rtype::A);
    let target = NameBuf::from_presentation("shop.example").unwrap();
    let mut out = [0u8; 512];
    let len = answer::alias(&orig, &target, &chain(), &mut out, 1232).unwrap();
    let s = wrendns_proto::summarize(&out[..len]).unwrap();
    // The CNAME to the target, and the one A record of its answer (not its own CNAME).
    assert_eq!((s.rcode, s.answers), (rcode::NOERROR, 2));
}

/// REQ: NFR-002 — no allocation for a query that is resolved or blocked by any step.
#[test]
fn nfr_002_the_verdict_does_not_allocate() {
    let resolved = policy("safe_search = true", QUICK_BLOCK, "||blocked.example^\n");
    let msgs = [
        query("www.example.com", rtype::A),
        query("blocked.example", rtype::A),
        query(NAME, rtype::A),
        query("www.bing.com", rtype::A),
    ];
    let who = lan();
    let run = || {
        for m in &msgs {
            let q = parse_query(m).unwrap();
            let ident = identify(
                &resolved.clients,
                &who,
                &resolved.neighbors,
                Workloads::none(),
            );
            let rules = resolved.rules();
            let v = decide(&rules, &resolved.schedules, &q, ident, &who, Answers::All);
            let mut out = [0u8; 512];
            if let Action::Block(b) = v.action {
                assert!(answer::block(&q, &mut out, b, 1232).is_some());
            }
        }
    };
    run(); // the per-thread scratch
    let used = allocation_counter::measure(run);
    assert_eq!(used.count_total, 0);
}

fn engine(id: &str, target: &str, domains: &[&str]) -> Engine {
    Engine {
        id: id.into(),
        name: id.into(),
        target: target.into(),
        moderate: None,
        domains: domains.iter().map(|d| (*d).to_owned()).collect(),
    }
}

// REQ: FLT-011, CLD-922 (spec/14 §6.4) - safe search answers from the caller's table: another target there
// wins over the built-in one, an engine that is missing there is not rewritten, and a name that
// only the caller's table covers is.
#[test]
fn flt_011_safe_search_answers_from_the_callers_table() {
    let mut p = policy("safe_search = true", "", "");
    assert!(is_alias(&p.a(), "forcesafesearch.google.com"));
    let bing = |p: &Policy| is_resolve(&p.verdict("www.bing.com", rtype::A, &lan(), Answers::All));
    assert!(!bing(&p));
    p.safe_search = SafeSearch::new(vec![
        engine("google", "safe.example.net", &["google.*", "www.google.*"]),
        engine("other", "calm.example.net", &["search.example"]),
    ])
    .unwrap();
    assert!(is_alias(&p.a(), "safe.example.net"));
    assert!(bing(&p), "no engine in this table");
    let v = p.verdict("Search.Example", rtype::A, &lan(), Answers::All);
    assert!(is_alias(&v, "calm.example.net"));
    // The group's own list of engines still decides which of them count.
    let mut p = policy(
        "safe_search = true\nsafe_search_engines = [\"bing\"]",
        "",
        "",
    );
    p.safe_search = SafeSearch::new(vec![
        engine("google", "safe.example.net", &["www.*", "www.google.*"]),
        engine("bing", "calm.example.net", &["www.google.com"]),
    ])
    .unwrap();
    assert!(
        is_alias(&p.a(), "calm.example.net"),
        "an engine that the group leaves out does not hide one that it uses"
    );
}

// REQ: FLT-011, FLT-902 - the node's answers are those of the built-in table for every engine and
// domain, at each YouTube level.
#[test]
fn flt_011_the_nodes_table_is_the_built_in_one() {
    let engines = wrendns_config::safesearch::engines();
    assert!(engines.len() >= 6);
    for (level, youtube) in [
        ("strict", YoutubeRestrict::Strict),
        ("moderate", YoutubeRestrict::Moderate),
        ("off", YoutubeRestrict::Off),
    ] {
        let p = policy(
            &format!("safe_search = true\nyoutube_restrict = \"{level}\""),
            "",
            "",
        );
        for e in engines {
            for d in &e.domains {
                for tld in ["com", "de", "co.uk"] {
                    let name = d.replace('*', tld);
                    let v = p.verdict(&name, rtype::A, &lan(), Answers::All);
                    let want = match youtube {
                        _ if e.id != "youtube" => Some(&e.target),
                        YoutubeRestrict::Strict => Some(&e.target),
                        YoutubeRestrict::Moderate => e.moderate.as_ref(),
                        YoutubeRestrict::Off => None,
                    };
                    match want {
                        Some(t) => assert!(is_alias(&v, t), "{name} {level}"),
                        None => assert!(is_resolve(&v), "{name} {level}"),
                    }
                }
            }
        }
    }
}

// REQ: FLT-011, CLD-922 - a table that could leave a name without its safe answer is refused when it is
// built, so no query ever falls through to the real name because of it.
#[test]
fn flt_011_a_table_that_cannot_answer_is_refused() {
    let new = |e: Engine| SafeSearch::new(vec![e]).map(|_| ());
    let ok = engine("x", "safe.example.net", &["search.example", "find.*"]);
    assert_eq!(new(ok.clone()), Ok(()));
    let long = format!("{}.example", "a".repeat(64));
    let whole = ["abcdefgh"; 30].join(".");
    for t in [
        "",
        ".",
        "a..b",
        "safe.example.net.",
        "a b",
        "a\\.b",
        "SAFE.example",
        &long,
        &whole,
    ] {
        let mut e = ok.clone();
        e.target = t.into();
        assert_eq!(new(e), Err(SafeSearchError::Target("x".into())), "{t:?}");
        let mut e = ok.clone();
        e.moderate = Some(t.into());
        assert_eq!(new(e), Err(SafeSearchError::Target("x".into())), "{t:?}");
    }
    // The real name as the safe one, also through another engine or a country domain.
    for t in ["search.example", "find.de"] {
        let mut e = ok.clone();
        e.target = t.into();
        assert_eq!(new(e), Err(SafeSearchError::Covered("x".into())), "{t}");
    }
    for d in [
        "",
        "*",
        ".*",
        "Search.example",
        "search.example.",
        "a*",
        "*.example",
        "a_b.example",
    ] {
        let mut e = ok.clone();
        e.domains.push(d.into());
        assert_eq!(new(e), Err(SafeSearchError::Domain("x".into())), "{d:?}");
    }
    let mut none = ok;
    none.domains.clear();
    let why = new(none).unwrap_err();
    assert_eq!(
        why.to_string(),
        "safe search engine `x`: a domain can match no name"
    );
}

// REQ: NFR-001, FLT-011 - no allocation for a query with safe search, a country domain included.
#[test]
fn nfr_001_safe_search_does_not_allocate() {
    let p = policy("safe_search = true", "", "");
    for name in [
        "www.google.com",
        "www.google.co.uk",
        "www.youtube.com",
        "shop.example",
    ] {
        let msg = query(name, rtype::A);
        let q = parse_query(&msg).unwrap();
        let group = p.clients.groups().first().unwrap();
        let n = allocation_counter::measure(|| {
            std::hint::black_box(safe_search_target(&q, group, &p.safe_search));
        });
        assert_eq!(n.count_total, 0, "{name}");
    }
}

/// A measurement tool, not a gate: what the verdict costs with safe search on. Counted as in the
/// binary's `measure_handle_cost`: `scripts/callgrind-per-query.sh BIN measure_safe_search_cost 2000
/// 6000 3`, with `COUNT_NAME` as the name (the default is a country domain that is rewritten).
#[test]
#[ignore = "a measurement, run by hand"]
fn measure_safe_search_cost() {
    let p = policy("safe_search = true", "", "");
    let name = std::env::var("COUNT_NAME").unwrap_or_else(|_| "www.google.co.uk".into());
    let msg = query(&name, rtype::A);
    let q = parse_query(&msg).unwrap();
    let who = lan();
    let ident = identify(&p.clients, &who, &p.neighbors, Workloads::none());
    let rules = p.rules();
    let n: u64 = std::env::var("COUNT_N").map_or(1, |n| n.parse().unwrap());
    for _ in 0..n {
        std::hint::black_box(decide(&rules, &p.schedules, &q, ident, &who, Answers::All));
    }
}
