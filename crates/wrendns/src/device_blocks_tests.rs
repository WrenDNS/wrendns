// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6) - why a row was blocked, in a form that keeps its meaning.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;

/// Logs blocked queries in `dir` as the node of `src` does: (second, the client's place, its last octet, the
/// marks of the attempts, name).
pub(crate) fn log(src: &Sources, dir: &Path, rows: &[(u64, u32, u8, u8, &str)]) {
    let mut b = wrendns_store::qlog::Builder::spawn(wrendns_store::qlog::Settings {
        dir: dir.to_owned(),
        node: 0,
        privacy: 0,
        flush_interval: Duration::from_secs(3600),
        fsync: false,
        retention_days: 0,
        retention_bytes: 0,
        rotate_after: None,
        record_answers: false,
        ship: false,
    })
    .unwrap();
    b.set_marker(marker(
        Arc::clone(&src.link_seen),
        Arc::clone(&src.pipeline),
    ));
    for (at, client_ref, host, attempts, name) in rows {
        let ip = std::net::Ipv4Addr::new(192, 0, 2, *host);
        let e = QueryEvent {
            ts_us: at * 1_000_000,
            client_ip: ip.to_ipv6_mapped().octets(),
            client_ref: *client_ref,
            numbered: 0,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status: wrendns_telemetry::Status::Blocked,
            proto: wrendns_telemetry::Proto::Udp,
            flags: 0,
            rule: Some(Rule {
                list: 0,
                kind: RuleKind::Quick,
                allow: false,
            }),
            upstream: 0,
            attempts: *attempts,
            t_total_us: 5,
            t_upstream_us: 0,
            resp_size: 40,
            answers: 0,
        };
        let n = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        b.push(&e, n.as_wire());
    }
}

fn config(toml: &str) -> Config {
    let l = wrendns_config::Loader::new().toml_str("t.toml", toml);
    l.env(Vec::<(String, String)>::new()).load().unwrap().config
}

// REQ: API-908 (AC 10) - every catalog source has a number of its own, so a reason can name no other category.
#[test]
fn api_908_source_numbers_are_unique() {
    let mut all: Vec<u32> = categories::catalog()
        .sources
        .iter()
        .map(|s| source_number(&s.id))
        .collect();
    let n = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), n);
}

// REQ: API-908 (AC 10) - the category of a block: the threat feed is `malware` and its title names all three, a bundle of
// services has none, a list with a catalog source's address counts as that source's, and every title is
// the catalog's name.
#[test]
fn api_908_category_id_and_title() {
    let none = HashMap::new();
    let of = |given: &HashMap<String, u32>, name: &str| told(reason_of_list(given, name));
    let feed = categories::catalog()
        .sources
        .iter()
        .find(|s| categories::categories_of_source(&s.id).len() == 3)
        .unwrap();
    let (by, c) = of(&none, &categories::list_name(&feed.id));
    let c = c.unwrap();
    assert_eq!((by, c.id.as_str()), (BlockedBy::Category, "malware"));
    assert_eq!(c.title, "Malware, Phishing or Scam");
    assert_eq!(of(&none, "svc-tiktok"), (BlockedBy::Service, None));
    assert_eq!(of(&none, "my-list"), (BlockedBy::List, None));

    let source = categories::source_of_list("cat-hagezi-nsfw").unwrap();
    let cfg = config(&format!(
        "[[list]]\nname = \"my-nsfw\"\nurl = \"{}\"\n[[list]]\nname = \"other\"\nurl = \"https://lists.example/x.txt\"\n",
        source.url
    ));
    let given = reasons_of(&cfg);
    let adult = Category {
        id: "adult".into(),
        title: "Adult content".into(),
    };
    assert_eq!(of(&given, "my-nsfw"), (BlockedBy::Category, Some(adult)));
    assert_eq!(of(&given, "other"), (BlockedBy::List, None));

    for s in &categories::catalog().sources {
        let cats = categories::categories_of_source(&s.id);
        let (by, c) = of(&none, &categories::list_name(&s.id));
        let Some(first) = cats.first() else {
            assert_eq!((by, c), (BlockedBy::List, None), "{}", s.id);
            continue;
        };
        let c = c.unwrap();
        assert_eq!(c.id, first.id);
        for x in &cats {
            assert!(c.title.contains(&x.name), "{}", s.id);
        }
        assert!(
            c.id.len() <= 64 && c.title.chars().count() <= 64,
            "{}",
            c.title
        );
    }
}

// REQ: API-908 (AC 10) - an event numbers its list by the lists of its time. After a change, a place that meant another list
// says no category until no such event can come.
#[test]
fn api_908_a_moved_list_says_no_category() {
    let rule = |list: u16, kind| Rule {
        list,
        kind,
        allow: false,
    };
    let (a, b) = (reason_of_list(&HashMap::new(), "cat-hagezi-nsfw"), SERVICE);
    let mut r = Reasons {
        now: vec![a, b, a],
        ..Reasons::default()
    };
    let at = |r: &Reasons, i| r.of(rule(i, RuleKind::Domain));
    assert_eq!([at(&r, 0), at(&r, 1), at(&r, 2)], [a, b, a]);
    r.before = Some((Instant::now(), vec![b, a, a]));
    assert_eq!([at(&r, 0), at(&r, 1), at(&r, 2)], [LIST, LIST, a]);
    r.before = Some((Instant::now().checked_sub(SETTLED).unwrap(), vec![b, a, a]));
    assert_eq!(at(&r, 0), a, "settled");
    assert_eq!(at(&r, 9), LIST, "no such list");
    assert_eq!(told(r.of(rule(0, RuleKind::Quick))).0, BlockedBy::Rule);
    assert_eq!(
        told(r.of(rule(0, RuleKind::Schedule))).0,
        BlockedBy::Schedule
    );
    assert_eq!(told(r.of(rule(0, RuleKind::AnswerIp))).0, BlockedBy::Rule);
}
