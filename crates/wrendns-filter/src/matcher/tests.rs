use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use wrendns_config::{ListKind, ListMatch};
use wrendns_proto::{NameBuf, rtype};

use super::*;
use crate::compile::{CompileOptions, ListData, ListInput, compile};
use crate::parse::ListOptions;

fn input(name: &str, kind: ListKind, text: &str) -> ListInput {
    ListInput {
        name: name.into(),
        options: ListOptions {
            kind,
            match_mode: ListMatch::Subtree,
            ..ListOptions::default()
        },
        data: ListData::Bytes(text.as_bytes().to_vec()),
        source_hash: crate::fetch::content_hash(text.as_bytes()),
        size: text.len() as u64,
    }
}

/// Compiles `lists` (IDs in order) with `threads` and returns a matcher.
fn matcher_with(lists: Vec<ListInput>, threads: usize) -> Matcher {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("snap");
    compile(
        lists,
        &out,
        &CompileOptions {
            threads,
            ..CompileOptions::default()
        },
    )
    .unwrap();
    let snap = Arc::new(Snapshot::open(&out).unwrap());
    let lookup = if std::env::var_os("WRENDNS_TEST_WALK").is_some() {
        Lookup::Walk
    } else {
        Lookup::Indexed
    };
    Matcher::with_lookup(Some(snap), lookup).unwrap()
}

fn wire(name: &str) -> Vec<u8> {
    NameBuf::from_presentation(name).unwrap().as_wire().to_vec()
}

const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

fn decide_full(m: &Matcher, name: &str, qtype: u16, names: &[&str], mask: &ListMask) -> String {
    let client = ClientCtx {
        ip: CLIENT_IP,
        name: names.first().copied(),
        client_id: None,
        relayed: false,
    };
    let mut scratch = Scratch::default();
    match m.decide(&wire(name), qtype, &client, mask, &mut scratch) {
        Decision::None => "none".into(),
        Decision::Allow(a) => format!("allow {}", describe(m, &a)),
        Decision::Block(a) => format!("block {}", describe(m, &a)),
    }
}

fn describe(m: &Matcher, a: &Attribution) -> String {
    let list = m
        .snapshot()
        .and_then(|s| s.list_name(a.list))
        .map_or_else(|| format!("#{}", a.list), str::to_owned);
    let rule = match a.rule {
        RuleRef::Domain { scope, labels } => format!("{scope:?}/{labels}"),
        RuleRef::ModRule { .. } => "mod".into(),
        RuleRef::Regex { .. } => "regex".into(),
        RuleRef::Rpz { .. } => "rpz".into(),
    };
    format!("{list} {rule}")
}

fn decide(m: &Matcher, name: &str) -> String {
    decide_full(m, name, rtype::A, &[], &ListMask::all(8))
}

#[test]
fn flt_003_precedence_table() {
    let m = matcher_with(
        vec![
            input(
                "block",
                ListKind::Block,
                "||ads.example.com^\n||both.example.com^\n||imp.example.com^$important\n\
                 ||tracker.example.net^\n|exact.example.org^\n*.wild.example.org\n||ok.example.com^\n",
            ),
            input(
                "allow",
                ListKind::Allow,
                "both.example.com\nimp.example.com\nimpallow.example.com\n",
            ),
            input(
                "more",
                ListKind::Block,
                "@@||impallow.example.com^$important\n||impallow.example.com^$important\n\
                 ||tracker.example.net^\nsub.ads.example.com\n",
            ),
        ],
        1,
    );
    let cases = [
        // (name, expected decision with attribution)
        ("ads.example.com", "block block Subtree/3"),
        ("x.y.ads.example.com", "block block Subtree/3"),
        ("example.com", "none"),
        ("notads.example.com", "none"),
        // Tier 3 (allow) beats tier 4 (block).
        ("both.example.com", "allow allow Subtree/3"),
        // Tier 2 (important block) beats tier 3 (allow).
        ("imp.example.com", "block block Subtree/3"),
        // Tier 1 (important allow) beats tier 2.
        ("impallow.example.com", "allow more Subtree/3"),
        // Same tier, two lists: lowest list ID gets the attribution.
        ("tracker.example.net", "block block Subtree/3"),
        // Same tier: the most specific suffix wins attribution.
        ("a.sub.ads.example.com", "block more Subtree/4"),
        // Exact scope: only the name itself.
        ("exact.example.org", "block block Exact/3"),
        ("a.exact.example.org", "none"),
        // Subdomains scope: below the name, not the apex.
        ("wild.example.org", "none"),
        ("a.wild.example.org", "block block Subdomains/3"),
        // Root and odd names never match.
        (".", "none"),
    ];
    let mut failures = Vec::new();
    for (name, want) in cases {
        let got = decide(&m, name);
        if got != want {
            failures.push(format!("{name}: want `{want}`, got `{got}`"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn flt_005_mask_selects_lists() {
    let m = matcher_with(
        vec![
            input("a", ListKind::Block, "||ads.example.com^\n"),
            input("b", ListKind::Allow, "ads.example.com\n"),
        ],
        1,
    );
    let mut only_a = ListMask::default();
    only_a.set(0);
    let mut only_b = ListMask::default();
    only_b.set(1);
    assert_eq!(
        decide_full(&m, "ads.example.com", rtype::A, &[], &only_a),
        "block a Subtree/3"
    );
    assert_eq!(
        decide_full(&m, "ads.example.com", rtype::A, &[], &only_b),
        "allow b Subtree/3"
    );
    assert_eq!(
        decide_full(&m, "ads.example.com", rtype::A, &[], &ListMask::default()),
        "none"
    );
    assert_eq!(
        decide_full(&m, "ads.example.com", rtype::A, &[], &ListMask::all(2)),
        "allow b Subtree/3"
    );
}

#[test]
fn flt_001_modifier_rules() {
    let m = matcher_with(
        vec![input(
            "m",
            ListKind::Block,
            "||v6.example.com^$dnstype=AAAA\n||nohttps.example.com^$dnstype=~HTTPS\n\
             ||kids.example.org^$client=192.168.1.0/24|~192.168.1.99\n\
             ||tv.example.org^$client='Living Room TV'\n\
             ||k8s.example.org^$client=media/deploy/jellyfin\n\
             ||example.edu^$denyallow=mail.example.edu\n\
             ||rewrite.example.com^$dnsrewrite=NOERROR;A;192.0.2.1\n",
        )],
        1,
    );
    let all = ListMask::all(1);
    let d = |name: &str, qtype: u16, names: &[&str]| decide_full(&m, name, qtype, names, &all);
    assert_eq!(d("v6.example.com", rtype::AAAA, &[]), "block m mod");
    assert_eq!(d("v6.example.com", rtype::A, &[]), "none");
    assert_eq!(d("x.nohttps.example.com", rtype::A, &[]), "block m mod");
    assert_eq!(d("nohttps.example.com", rtype::HTTPS, &[]), "none");
    assert_eq!(
        d("kids.example.org", rtype::A, &[]),
        "block m mod",
        "client in CIDR"
    );
    assert_eq!(
        d("tv.example.org", rtype::A, &["living room tv"]),
        "block m mod"
    );
    assert_eq!(d("tv.example.org", rtype::A, &["laptop"]), "none");
    // REQ: FLT-017 — a Kubernetes workload by its name (slashes and all).
    assert_eq!(
        d("k8s.example.org", rtype::A, &["media/deploy/jellyfin"]),
        "block m mod"
    );
    assert_eq!(
        d("k8s.example.org", rtype::A, &["media/deploy/sonarr"]),
        "none"
    );
    assert_eq!(d("www.example.edu", rtype::A, &[]), "block m mod");
    assert_eq!(d("mail.example.edu", rtype::A, &[]), "none", "denyallow");
    assert_eq!(
        d("x.mail.example.edu", rtype::A, &[]),
        "none",
        "denyallow subtree"
    );
    assert_eq!(
        d("rewrite.example.com", rtype::A, &[]),
        "none",
        "rewrites aren't blocks"
    );

    // Negated client: the excluded address isn't blocked.
    let client = ClientCtx {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
        name: None,
        client_id: None,
        relayed: false,
    };
    let mut scratch = Scratch::default();
    assert_eq!(
        m.decide(
            &wire("kids.example.org"),
            rtype::A,
            &client,
            &all,
            &mut scratch
        ),
        Decision::None
    );
}

#[test]
fn flt_003_regex_rules() {
    let m = matcher_with(
        vec![
            input(
                "rx",
                ListKind::Block,
                "/^ad[0-9]+\\./\n^track-[a-z]+\\.;querytype=AAAA\n^(.*\\.)?keep\\.example\\.com$;invert\n\
                 ||ad1.example.com^\n",
            ),
            input("allow", ListKind::Allow, "/^ad7\\./\n"),
        ],
        1,
    );
    let all = ListMask::all(2);
    let d = |name: &str, qtype: u16| decide_full(&m, name, qtype, &[], &all);
    // A domain rule outranks a regex in the same tier.
    assert_eq!(d("ad1.example.com", rtype::A), "block rx Subtree/3");
    assert_eq!(d("ad2.example.com", rtype::A), "block rx regex");
    assert_eq!(d("ad7.example.com", rtype::A), "allow allow regex");
    assert_eq!(d("track-x.example.net", rtype::AAAA), "block rx regex");
    assert_eq!(
        d("track-x.example.net", rtype::A),
        "block rx regex",
        "invert rule applies"
    );
    // The ;invert rule blocks everything except keep.example.com (and its subdomains).
    assert_eq!(d("keep.example.com", rtype::A), "none");
    assert_eq!(d("www.keep.example.com", rtype::A), "none");
    // Regex prefilter: a client without regex lists never runs the regexes.
    assert_eq!(
        decide_full(&m, "ad2.example.com", rtype::A, &[], &ListMask::default()),
        "none"
    );
}

#[test]
fn flt_003_sharded_snapshots_decide_identically() {
    let mut text = String::new();
    for i in 0..3000 {
        let _ = writeln!(text, "||n{i}.zone{}.example{}.com^", i % 7, i % 13);
    }
    text.push_str(
        "||com^$important\n@@||safe.zone1.example1.com^$important\n|exact.zone2.example2.com^\n",
    );
    let one = matcher_with(vec![input("l", ListKind::Block, &text)], 1);
    let three = matcher_with(vec![input("l", ListKind::Block, &text)], 3);
    assert_eq!(three.snapshot().unwrap().manifest.fst_shards, 3);
    for q in [
        "a.n5.zone5.example5.com",
        "n0.zone0.example0.com",
        "safe.zone1.example1.com",
        "x.safe.zone1.example1.com",
        "exact.zone2.example2.com",
        "x.exact.zone2.example2.com",
        "unlisted.example.com",
        "com",
        "example.net",
    ] {
        assert_eq!(decide(&one, q), decide(&three, q), "{q}");
    }
}

#[test]
fn flt_003_no_snapshot_means_no_decision() {
    let m = Matcher::new(None).unwrap();
    assert_eq!(decide(&m, "ads.example.com"), "none");
}

#[test]
fn flt_003_walk_and_index_agree() {
    let mut text = String::new();
    for i in 0..4000 {
        let _ = writeln!(text, "||n{i}.zone{}.example{}.com^", i % 7, i % 13);
    }
    text.push_str("||com^$important\n@@||safe.zone1.example1.com^$important\n|exact.zone2.example2.com^\n*.wild.example.org\n");
    let tmp = tempfile::tempdir().unwrap();
    for threads in [1, 3] {
        let out = tmp.path().join(format!("snap{threads}"));
        compile(
            vec![input("l", ListKind::Block, &text)],
            &out,
            &CompileOptions {
                threads,
                ..CompileOptions::default()
            },
        )
        .unwrap();
        let snap = Arc::new(Snapshot::open(&out).unwrap());
        let walk = Matcher::with_lookup(Some(snap.clone()), Lookup::Walk).unwrap();
        let idx = Matcher::with_lookup(Some(snap), Lookup::Indexed).unwrap();
        assert_eq!(walk.lookup(), Lookup::Walk);
        assert!(idx.index_bytes() > 0);
        for i in 0..4000 {
            for q in [
                format!("n{i}.zone{}.example{}.com", i % 7, i % 13),
                format!("x.n{i}.zone{}.example{}.com", i % 7, i % 13),
                format!("n{i}.other.net"),
                "safe.zone1.example1.com".to_owned(),
                "exact.zone2.example2.com".to_owned(),
                "a.exact.zone2.example2.com".to_owned(),
                "wild.example.org".to_owned(),
                "a.wild.example.org".to_owned(),
            ] {
                assert_eq!(
                    decide(&walk, &q),
                    decide(&idx, &q),
                    "{q} (threads {threads})"
                );
            }
        }
    }
}

/// FLT-013: `matches` finds every rule in every list, marks the client's lists, and its first
/// enabled match is exactly what `decide` picks.
#[test]
fn flt_013_matches_lists_every_rule_in_precedence_order() {
    let m = matcher_with(
        vec![
            input("a", ListKind::Block, "||example.com^\n||ads.example.com^\n"),
            input("b", ListKind::Allow, "ads.example.com\n"),
            input(
                "c",
                ListKind::Block,
                "/^ads\\./\n||ads.example.com^$important\n",
            ),
            input("d", ListKind::Block, "||ads.example.com^$dnstype=AAAA\n"),
        ],
        1,
    );
    let client = ClientCtx {
        ip: CLIENT_IP,
        name: None,
        client_id: None,
        relayed: false,
    };
    let shown = |mask: &ListMask, qtype: u16| -> Vec<String> {
        m.matches(&wire("ads.example.com"), qtype, &client, mask)
            .iter()
            .map(|x| {
                let on = if x.enabled { "" } else { " (off)" };
                format!(
                    "{:?} {}{on}",
                    x.attribution.tier,
                    describe(&m, &x.attribution)
                )
            })
            .collect()
    };
    let mut a_b = ListMask::default();
    a_b.set(0);
    a_b.set(1);
    assert_eq!(
        shown(&a_b, rtype::A),
        [
            "ImportantBlock c Subtree/3 (off)",
            "Allow b Subtree/3",
            "Block a Subtree/3",
            "Block a Subtree/2",
            "Block c regex (off)",
        ]
    );
    // The `$dnstype=AAAA` rule only shows up for AAAA.
    assert!(shown(&a_b, rtype::AAAA).contains(&"Block d mod (off)".to_owned()));
    // The first enabled match is the decision, for every mask.
    for bits in 0u16..16 {
        let mut mask = ListMask::default();
        for list in 0..4 {
            if bits & (1 << list) != 0 {
                mask.set(list);
            }
        }
        for qtype in [rtype::A, rtype::AAAA] {
            let first = m
                .matches(&wire("ads.example.com"), qtype, &client, &mask)
                .into_iter()
                .find(|x| x.enabled)
                .map(|x| x.attribution);
            let mut scratch = Scratch::default();
            let decided = match m.decide(
                &wire("ads.example.com"),
                qtype,
                &client,
                &mask,
                &mut scratch,
            ) {
                Decision::None => None,
                Decision::Allow(a) | Decision::Block(a) => Some(a),
            };
            assert_eq!(first, decided, "mask {bits:04b} qtype {qtype}");
        }
    }
}

/// Compiles `lists` and returns a matcher with the given lookup.
fn matcher_lookup(lists: Vec<ListInput>, lookup: Lookup) -> Matcher {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("snap");
    compile(lists, &out, &CompileOptions::default()).unwrap();
    let snap = Arc::new(Snapshot::open(&out).unwrap());
    Matcher::with_lookup(Some(snap), lookup).unwrap()
}

/// A decision as list name, tier, and kind of rule (indices into a snapshot's rule tables
/// differ between compiles; what decided doesn't).
fn verdict(m: &[(&Matcher, u16)], d: Decision) -> String {
    let (kind, a) = match d {
        Decision::None => return "none".into(),
        Decision::Allow(a) => ("allow", a),
        Decision::Block(a) => ("block", a),
    };
    // `a.list` is in the combined ID space: find which matcher it came from.
    let mut name = format!("#{}", a.list);
    for (mm, offset) in m {
        let n = mm.snapshot().map_or(0, |s| s.manifest.lists.len());
        if let Some(local) = a.list.checked_sub(*offset)
            && usize::from(local) < n
        {
            name = mm
                .snapshot()
                .and_then(|s| s.list_name(local))
                .unwrap_or("?")
                .to_owned();
        }
    }
    let rule = match a.rule {
        RuleRef::Domain { scope, labels } => format!("{scope:?}/{labels}"),
        RuleRef::ModRule { .. } => "mod".into(),
        RuleRef::Regex { .. } => "regex".into(),
        RuleRef::Rpz { .. } => "rpz".into(),
    };
    format!("{kind} {name} {:?} {rule}", a.tier)
}

// REQ: OBS-024 (T13.1, ADR-115) — merging the serving snapshot (lists A) with a side snapshot
// holding only list B decides exactly as one compile of A then B, for 10,000 names × 3 clients
// with different lists, A and AAAA, in both lookup modes (no `$badfilter`).
#[test]
#[allow(clippy::too_many_lines)] // the lists, the corpus, and the comparison, in one place
fn obs_024_merged_decisions_equal_a_full_compile() {
    let a1 = "||ads.example^\n|exact.example^\n||track.example^$important\n/^ad[0-9]+\\./\n\
              ||m.example^$client=192.168.1.21\n||six.example^$dnstype=AAAA\n||shared.example^\n";
    let a2 = "@@||ok.ads.example^\n@@||vip.example^$important\n||both.example^\n";
    let a3 = "||deep.a.b.example^\n||shared.example^\n@@||m.example^\n";
    let b = "||new.example^\n||ok.ads.example^$important\n@@||shared.example^\n||both.example^\n\
             /^tr[a-z]+\\./\n||exact.example^\n||b.m.example^$client=192.168.1.22\n";
    let lists = |with_b: bool, only_b: bool| {
        let mut v = Vec::new();
        if !only_b {
            v.push(input("a1", ListKind::Block, a1));
            v.push(input("a2", ListKind::Allow, a2));
            v.push(input("a3", ListKind::Block, a3));
        }
        if with_b {
            v.push(input("b", ListKind::Block, b));
        }
        v
    };
    let bases = [
        "ads.example",
        "exact.example",
        "track.example",
        "m.example",
        "six.example",
        "shared.example",
        "ok.ads.example",
        "vip.example",
        "both.example",
        "a.b.example",
        "deep.a.b.example",
        "new.example",
        "b.m.example",
        "other.test",
    ];
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let mut names = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let base = bases[usize::try_from(rnd(bases.len() as u64)).unwrap()];
        let mut name = base.to_owned();
        for _ in 0..rnd(4) {
            let label = match rnd(5) {
                0 => format!("ad{}", rnd(30)),
                1 => format!("tr{}", ["x", "ack", "y"][usize::try_from(rnd(3)).unwrap()]),
                2 => "www".to_owned(),
                _ => format!("h{}", rnd(1000)),
            };
            name = format!("{label}.{name}");
        }
        names.push(name);
    }
    // Clients: everything; a1 and b; a2, a3, and b (IDs in the full compile: a1 0, a2 1,
    // a3 2, b 3).
    let client_lists: [&[u16]; 3] = [&[0, 1, 2, 3], &[0, 3], &[1, 2, 3]];
    let ips = [20u8, 21, 22];
    for lookup in [Lookup::Walk, Lookup::Indexed] {
        let full = matcher_lookup(lists(true, false), lookup);
        let serving = matcher_lookup(lists(false, false), lookup);
        let side = matcher_lookup(lists(true, true), lookup);
        let mut scratch = Scratch::default();
        let mut compared = 0;
        for (ci, ids) in client_lists.iter().enumerate() {
            let client = ClientCtx {
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, ips[ci])),
                name: None,
                client_id: None,
                relayed: false,
            };
            let mut full_mask = ListMask::default();
            let mut serving_mask = ListMask::default();
            let mut side_mask = ListMask::default();
            for &id in *ids {
                full_mask.set(id);
                if id < 3 {
                    serving_mask.set(id);
                } else {
                    side_mask.set(0);
                }
            }
            for (i, name) in names.iter().enumerate() {
                let qtype = if i % 3 == 0 { rtype::AAAA } else { rtype::A };
                let w = wire(name);
                let want = full.decide(&w, qtype, &client, &full_mask, &mut scratch);
                let mut got =
                    serving.decide_ranked(&w, qtype, &client, &serving_mask, &mut scratch);
                let mut extra = side.decide_ranked(&w, qtype, &client, &side_mask, &mut scratch);
                extra.remap(|id| Some(id + 3));
                got.merge(&extra);
                let parts = [(&serving, 0u16), (&side, 3u16)];
                assert_eq!(
                    verdict(&parts, got.decision()),
                    verdict(&[(&full, 0)], want),
                    "{lookup:?}, client {ci}, {name} type {qtype}"
                );
                compared += 1;
            }
        }
        assert_eq!(compared, 30_000);
    }
}

/// Wire format from raw labels (a label may contain `.`, as `a\.b` does in presentation form).
fn raw_wire(labels: &[&str]) -> Vec<u8> {
    let mut w = Vec::new();
    for l in labels {
        w.push(u8::try_from(l.len()).unwrap());
        w.extend_from_slice(l.as_bytes());
    }
    w.push(0);
    w
}

/// REQ: FLT-002 (T10.7) — a label containing `.` (`a\.b.ads.example.com`) used to make the
/// name unmatchable, so it slipped past every list. It's now matched as a subdomain of the
/// labels to its right: subtree and subdomain rules apply, an exact rule for that name doesn't.
#[test]
fn flt_002_a_dotted_label_does_not_bypass_the_lists() {
    let m = matcher_with(
        vec![input(
            "block",
            ListKind::Block,
            "||ads.example.com^\n|exact.example.org^\n*.wild.example.org\n",
        )],
        1,
    );
    let client = ClientCtx {
        ip: CLIENT_IP,
        name: None,
        client_id: None,
        relayed: false,
    };
    let ask = |labels: &[&str]| {
        let mut scratch = Scratch::default();
        match m.decide(
            &raw_wire(labels),
            rtype::A,
            &client,
            &ListMask::all(8),
            &mut scratch,
        ) {
            Decision::None => "none".to_owned(),
            Decision::Allow(a) => format!("allow {}", describe(&m, &a)),
            Decision::Block(a) => format!("block {}", describe(&m, &a)),
        }
    };
    assert_eq!(
        ask(&["a.b", "ads", "example", "com"]),
        "block block Subtree/3"
    );
    assert_eq!(
        ask(&["x", "a.b", "ads", "example", "com"]),
        "block block Subtree/3"
    );
    assert_eq!(
        ask(&["a.b", "wild", "example", "org"]),
        "block block Subdomains/3"
    );
    assert_eq!(
        ask(&["a.b", "exact", "example", "org"]),
        "none",
        "exact: only the name itself"
    );
    assert_eq!(
        ask(&["a.b", "example", "com"]),
        "none",
        "nothing blocks example.com"
    );
    assert_eq!(
        ask(&["x", "com.evil"]),
        "none",
        "a dotted top label matches nothing"
    );
    // The plain names still decide as before.
    assert_eq!(decide(&m, "ads.example.com"), "block block Subtree/3");
    assert_eq!(decide(&m, "exact.example.org"), "block block Exact/3");
}

/// REQ: FLT-906 (T40.9, AC4) - the plain actions of a zone are stored as 8-byte records, not as
/// modifier rules, and the most specific trigger decides (an exact name over `*.parent`, a
/// deeper wildcard over a shallower one); a passthru is the exception only where it is the
/// most specific.
#[test]
fn flt_906_plain_zone_records_are_compact_and_the_most_specific_decides() {
    use crate::rewrite::ListRewrite;
    let zone = "\
*.example.com CNAME .
x.example.com CNAME rpz-passthru.
*.corp.example CNAME rpz-passthru.
bad.corp.example CNAME .
drop.example CNAME rpz-drop.
nodata.example CNAME *.
walled.example A 192.0.2.7
";
    let mut list = input("zone", ListKind::Block, zone);
    list.options.format = wrendns_config::ListFormat::Rpz;
    let m = matcher_with(vec![list], 1);
    let snap = m.snapshot().unwrap();
    // Six plain records are 8 bytes each in rpz.bin; the address record is a modifier rule.
    assert_eq!(snap.rpz.len(), 6 * crate::snapshot::RPZ_RECORD);
    assert_eq!(snap.modrules.len(), 1);
    let client = ClientCtx {
        ip: CLIENT_IP,
        name: None,
        client_id: None,
        relayed: false,
    };
    let mask = ListMask::all(1);
    let answer = |name: &str| {
        m.rewrites(&wire(name), rtype::A, &client, &mask)
            .map(|r| r.0)
    };
    assert_eq!(answer("y.example.com"), Some(ListRewrite::Rcode(3)));
    assert_eq!(
        answer("x.example.com"),
        None,
        "the exact passthru beats the wildcard"
    );
    assert_eq!(answer("bad.corp.example"), Some(ListRewrite::Rcode(3)));
    assert_eq!(answer("fine.corp.example"), None);
    assert_eq!(answer("drop.example"), Some(ListRewrite::Rcode(5)));
    assert_eq!(answer("nodata.example"), Some(ListRewrite::Rcode(0)));
    assert!(matches!(
        answer("walled.example"),
        Some(ListRewrite::Addrs(_))
    ));
    // Explain's matches name the record that applied, with its line.
    let hits = m.rewrite_matches(&wire("y.example.com"), rtype::A, &client, &mask);
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].attribution.rule,
        RuleRef::Rpz {
            scope: Scope::Subdomains,
            line: 1
        }
    );
}

// REQ: CLD-901 (T36.4, spec/14 §12.2) — a `$client` rule naming an address or a network never
// matches a query over a relayed stream, whatever address the relay reported; a name or a client ID
// still can.
#[test]
fn cld_901_relayed_queries_match_no_client_address_rule() {
    let m = matcher_with(
        vec![input(
            "m",
            ListKind::Block,
            "||ip.example.org^$client=192.168.1.20\n\
             ||net.example.org^$client=192.168.1.0/24\n\
             ||id.example.org^$client=abcdefghijklmnopqrstuvwxy2\n",
        )],
        1,
    );
    let all = ListMask::all(1);
    let ask = |name: &str, relayed: bool| {
        let client = ClientCtx {
            ip: CLIENT_IP,
            name: None,
            client_id: Some("abcdefghijklmnopqrstuvwxy2"),
            relayed,
        };
        let mut scratch = Scratch::default();
        matches!(
            m.decide(&wire(name), rtype::A, &client, &all, &mut scratch),
            Decision::Block(_)
        )
    };
    assert!(ask("ip.example.org", false) && ask("net.example.org", false));
    assert!(!ask("ip.example.org", true), "an IP rule");
    assert!(!ask("net.example.org", true), "a network rule");
    assert!(ask("id.example.org", true), "a client ID still matches");
}
