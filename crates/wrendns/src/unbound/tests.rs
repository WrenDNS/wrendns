// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-903 (T40.10) — the `unbound.conf` conversion.
#![allow(clippy::unwrap_used)]

use super::*;
use wrendns_config::{Config, DnssecMode, Loader};

/// A configuration with every option the importer maps.
const SAMPLE: &str = r#"
# A home resolver.
server:
    verbosity: 1
    num-threads: 2
    interface: 192.0.2.53
    access-control: 192.0.2.0/24 allow
    access-control: 2001:db8::/32 allow_snoop
    access-control: 192.0.2.66/32 refuse
    do-ip6: yes
    qname-minimisation: no
    use-caps-for-id: yes      # 0x20
    prefetch: no
    serve-expired: yes
    serve-expired-ttl: 7200
    serve-expired-reply-ttl: 20
    cache-min-ttl: 60
    cache-max-ttl: 7200
    cache-max-negative-ttl: 300
    msg-cache-size: 32m
    rrset-cache-size: 64m
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    domain-insecure: "corp.example"
    private-address: 10.0.0.0/8
    private-address: fd00::/8
    private-domain: "home.example."
    local-zone: "home.example." static
    local-data: "nas.home.example. 300 IN A 192.0.2.10"
    local-data: 'nas.home.example. IN AAAA 2001:db8::10'
    local-data-ptr: "192.0.2.10 nas.home.example"
    local-data: "printer.example.net A 192.0.2.11"
    local-zone: "ads.example" always_nxdomain
    local-zone: "tracker.example" always_refuse
    local-zone: "walled.example" redirect
    local-data: "walled.example A 192.0.2.80"
    include: "/etc/unbound/unbound.conf.d/*.conf"
    made-up-option: 3
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 192.0.2.1@853#dns.example.net
    forward-addr: 2001:db8::1@853#dns.example.net
stub-zone:
    name: "corp.example"
    stub-addr: 10.1.1.1
remote-control:
    control-enable: yes
"#;

const EXTRA: &str = "forward-zone:\n name: lab.example\n forward-addr: 192.0.2.9@5353\n";

fn files(list: &[(&str, &str)]) -> BTreeMap<String, String> {
    list.iter()
        .map(|(n, t)| ((*n).to_owned(), (*t).to_owned()))
        .collect()
}

fn import(list: &[(&str, &str)]) -> Imported {
    convert(&files(list), list[0].0, list[0].0).unwrap()
}

fn load(im: &Imported) -> Config {
    Loader::new()
        .toml_str("import", im.toml.clone())
        .load()
        .unwrap_or_else(|e| panic!("{e:?}\n{}", im.toml))
        .config
}

fn server(body: &str) -> (Config, Imported) {
    let im = import(&[("unbound.conf", &format!("server:\n{body}\n"))]);
    (load(&im), im)
}

/// REQ: API-903 — AC (1): every mapped option imports to a configuration that loads, with the
/// values of the sample.
#[test]
fn api_903_every_mapped_option_imports() {
    let im = import(&[("unbound.conf", SAMPLE), ("extra.conf", EXTRA)]);
    let c = load(&im);
    let up = |n: &str| c.upstream.iter().find(|u| u.name.as_str() == n).unwrap();
    let members = |n: &str| {
        let g = c
            .upstream_group
            .iter()
            .find(|g| g.name.as_str() == n)
            .unwrap();
        g.members
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(members("default"), ["unbound-1", "unbound-2"]);
    assert_eq!(up("unbound-1").url.as_str(), "tls://192.0.2.1:853");
    assert_eq!(up("unbound-2").url.as_str(), "tls://[2001:db8::1]:853");
    assert_eq!(
        up("unbound-1").tls_server_name.as_deref(),
        Some("dns.example.net")
    );
    assert_eq!(
        up("unbound-forward-lab-example-1").url.as_str(),
        "udp://192.0.2.9:5353"
    );
    let stub = &up("unbound-stub-corp-example").recursive;
    assert_eq!(stub.stub_zone.as_deref(), Some("corp.example"));
    assert_eq!(stub.stub_servers, ["10.1.1.1".parse::<IpAddr>().unwrap()]);
    assert!(!stub.qname_minimization && stub.case_randomization && stub.ipv6);
    let routes: Vec<_> = c
        .route
        .iter()
        .map(|r| (r.match_suffix[0].as_str(), r.upstream_group.as_str()))
        .collect();
    assert!(routes.contains(&("lab.example", "unbound-forward-lab-example")));
    assert!(routes.contains(&("corp.example", "unbound-stub-corp-example")));

    assert_eq!(c.dnssec.mode, DnssecMode::Validate);
    assert_eq!(c.dnssec.negative_trust_anchors[0].as_str(), "corp.example");
    assert!(
        c.dnssec.trust_anchors_file.is_none(),
        "the built-in keys follow the root"
    );
    let k = &c.cache;
    assert_eq!((k.min_ttl, k.max_ttl, k.negative_ttl_max), (60, 7200, 300));
    assert_eq!((k.stale_max_age, k.stale_answer_ttl), (7200, 20));
    assert!(k.serve_stale && !k.prefetch);
    assert_eq!(k.max_bytes.bytes(), 96 << 20);
    let nets: Vec<_> = c
        .access
        .allowed_networks
        .iter()
        .map(ToString::to_string)
        .collect();
    // 192.0.2.0/24 without the refused 192.0.2.66.
    assert_eq!(
        nets,
        [
            "192.0.2.128/25",
            "192.0.2.0/26",
            "192.0.2.96/27",
            "192.0.2.80/28",
            "192.0.2.72/29",
            "192.0.2.68/30",
            "192.0.2.64/31",
            "192.0.2.67/32",
            "2001:db8::/32",
            "127.0.0.0/8",
            "::1/128"
        ]
    );
    let g = c
        .group
        .iter()
        .find(|g| g.name.as_str() == "default")
        .unwrap();
    assert!(g.rebinding_protection);
    assert_eq!(g.rebinding_allow[0].as_str(), "home.example");
    let zone = &c.zone[0];
    assert_eq!((zone.name.as_str(), zone.record.len()), ("home.example", 2));
    assert_eq!(zone.record[0].ttl, Some(300));
    let recs: Vec<_> = c
        .record
        .iter()
        .map(|r| (r.name.as_str(), r.rtype.as_str(), r.value.as_str()))
        .collect();
    assert!(recs.contains(&("printer.example.net", "A", "192.0.2.11")));
    assert!(recs.contains(&("10.2.0.192.in-addr.arpa", "PTR", "nas.home.example")));
    let rules: Vec<_> = c.list[0].rules.iter().map(ToString::to_string).collect();
    assert_eq!(
        rules,
        [
            "||walled.example^$dnsrewrite=NOERROR;A;192.0.2.80",
            "||ads.example^$dnsrewrite=NXDOMAIN;;",
            "||tracker.example^$dnsrewrite=REFUSED",
        ]
    );
}

/// A pipeline that runs `c`, its lists compiled.
fn serving(c: &Config) -> std::sync::Arc<crate::pipeline::Pipeline> {
    use wrendns_filter::compile::{CompileOptions, ListData, ListInput, compile};
    use wrendns_filter::matcher::{Lookup, Matcher};
    let p = crate::pipeline::tests_support::pipeline_from(c);
    // As the server builds it, `[[zone]]` included.
    let (router, policy) = crate::server::build_dynamic(c, None).unwrap();
    p.reload(router, policy);
    let inputs = c
        .list
        .iter()
        .map(|l| {
            let text = l
                .rules
                .iter()
                .map(|r| format!("{r}\n"))
                .collect::<Vec<_>>()
                .concat();
            ListInput {
                name: l.name.to_string(),
                options: wrendns_filter::parse::ListOptions::default(),
                source_hash: wrendns_filter::fetch::content_hash(text.as_bytes()),
                size: text.len() as u64,
                data: ListData::Bytes(text.into_bytes()),
            }
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("snap");
    compile(inputs, &out, &CompileOptions::default()).unwrap();
    let snap = std::sync::Arc::new(wrendns_filter::snapshot::Snapshot::open(&out).unwrap());
    let m = Matcher::with_lookup(Some(snap), Lookup::Indexed).unwrap();
    p.set_filter(Some(std::sync::Arc::new(m)));
    p
}

/// REQ: API-903 — AC (1): the imported configuration answers as Unbound would: the static zone's
/// names and NXDOMAIN for its others, the redirect for every name below it, the refused and the
/// absent zones, the plain record.
#[test]
fn api_903_the_import_answers_like_unbound() {
    use wrendns_proto::{rcode, rtype};
    let c = load(&import(&[("unbound.conf", SAMPLE), ("extra.conf", EXTRA)]));
    let p = serving(&c);
    let ask = |name: &str, _| {
        let m = crate::pipeline::tests_support::answer_bytes(&p, name, "192.0.2.5")
            .unwrap_or_else(|| panic!("{name} went upstream"));
        let a = wrendns_proto::records(&m)
            .unwrap()
            .flatten()
            .find(|r| r.rtype == rtype::A)
            .map(|r| <[u8; 4]>::try_from(r.rdata(&m)).unwrap());
        (wrendns_proto::summarize(&m).unwrap().rcode, a)
    };
    let code = |name: &str| ask(name, rtype::A).0;
    assert_eq!(
        ask("nas.home.example", rtype::A),
        (rcode::NOERROR, Some([192, 0, 2, 10]))
    );
    assert_eq!(code("other.home.example"), rcode::NXDOMAIN);
    assert_eq!(
        ask("printer.example.net", rtype::A),
        (rcode::NOERROR, Some([192, 0, 2, 11]))
    );
    for n in ["walled.example", "a.b.walled.example"] {
        assert_eq!(
            ask(n, rtype::A),
            (rcode::NOERROR, Some([192, 0, 2, 80])),
            "{n}"
        );
    }
    assert_eq!(code("x.ads.example"), rcode::NXDOMAIN);
    assert_eq!(code("tracker.example"), rcode::REFUSED);
}

/// REQ: API-903 — AC (2): an include that is not part of the import, an unknown option, a clause
/// without an equivalent and plain rubbish are reported with their place, and never fatal.
#[test]
fn api_903_what_cannot_be_mapped_is_reported() {
    let im = import(&[("unbound.conf", SAMPLE)]);
    load(&im);
    let has = |s: &str| {
        assert!(
            im.notes.iter().any(|n| n.contains(s)),
            "{s}: {:#?}",
            im.notes
        );
    };
    has("include `/etc/unbound/unbound.conf.d/*.conf` was not read");
    has("unbound.conf:37: made-up-option 3: no equivalent");
    has("clause remote-control");
    has("interface 192.0.2.53: listeners are the node's own settings");
    has("2 options need nothing here");
    let odd = import(&[(
        "u.conf",
        "server:\n = junk\n local-zone: onlyname\n local-data: \"x TYPE99 y\"\n access-control: nonsense allow\nforward-zone:\n forward-addr: 192.0.2.1\nstub-zone:\n name: s.example\n stub-addr: 10.0.0.1@5300\n",
    )]);
    load(&odd);
    assert!(odd.notes.len() >= 7, "{:#?}", odd.notes);
    assert!(convert(&files(&[("a", "hello world")]), "a", "a").is_err());
}

/// REQ: API-903 — AC (3): an include is followed only to files of the import, whatever path it
/// names, and a file that includes itself ends.
#[test]
fn api_903_only_the_given_files_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret.conf");
    std::fs::write(&secret, "server:\n cache-max-ttl: 4242\n").unwrap();
    let text = format!(
        "server:\n include: \"{0}\"\n trust-anchor-file: \"{0}\"\n include: self.conf\n",
        secret.display()
    );
    let im = import(&[("self.conf", &text)]);
    assert!(!im.toml.contains("4242"));
    assert!(im.notes.iter().any(|n| n.contains("was not read")));
    let two = import(&[
        ("self.conf", &text),
        ("secret.conf", "server:\n cache-max-ttl: 99\n"),
    ]);
    assert_eq!(load(&two).cache.max_ttl, 99);
    let stray = import(&[("a.conf", "server:\n"), ("b.conf", "server:\n")]);
    assert!(
        stray
            .notes
            .iter()
            .any(|n| n.contains("b.conf: not included"))
    );
}

/// REQ: API-903 — without a forwarder for the root, Unbound resolves by itself; so does the
/// import. What Unbound leaves off unless asked is said.
#[test]
fn api_903_no_forwarder_means_recursion() {
    let (c, im) = server("do-not-query-localhost: no");
    assert_eq!(c.upstream[0].url.as_str(), "recursive://");
    assert!(c.upstream[0].recursive.allow_local_servers);
    assert!(c.upstream[0].recursive.qname_minimization);
    assert_eq!(c.dnssec.mode, DnssecMode::Off);
    assert!(
        im.notes
            .iter()
            .any(|n| n.starts_with("prefetch is not set"))
    );
    let (c, _) =
        server("trust-anchor-file: /etc/root.key\nval-permissive-mode: yes\naggressive-nsec: no");
    assert_eq!(c.dnssec.mode, DnssecMode::Permissive);
    assert_eq!(
        c.dnssec.trust_anchors_file.as_deref(),
        Some("/etc/root.key")
    );
    assert!(!c.dnssec.aggressive_nsec);
}

/// REQ: API-903 — a client Unbound refuses is not let in by the import.
#[test]
fn api_903_a_refused_network_inside_an_allowed_one_stays_refused() {
    let nets = |body: &str| {
        let (c, im) = server(body);
        (c.access.allowed_networks, im)
    };
    let allows = |nets: &[wrendns_config::Cidr], ip: &str| {
        let ip = ip.parse().unwrap();
        nets.iter().any(|n| n.contains(ip))
    };
    // The order does not matter, and an allowed network inside a refused one is allowed again.
    let (n, _) = nets(
        "access-control: 192.0.2.128/25 refuse\naccess-control: 192.0.2.0/24 allow\naccess-control: 192.0.2.192/26 allow\naccess-control: 2001:db8::/32 allow\naccess-control: 2001:db8:5::/48 deny",
    );
    for ip in [
        "192.0.2.1",
        "192.0.2.127",
        "192.0.2.200",
        "2001:db8::1",
        "2001:db8:6::1",
        "127.0.0.1",
    ] {
        assert!(allows(&n, ip), "{ip}");
    }
    for ip in ["192.0.2.128", "192.0.2.191", "2001:db8:5::1", "10.0.0.1"] {
        assert!(!allows(&n, ip), "{ip}");
    }
    // An action that is not known lets nobody in; refusals alone leave this machine.
    let (n, im) = nets("access-control: 192.0.2.0/24 allow\naccess-control: 192.0.2.9 maybe");
    assert!(allows(&n, "192.0.2.8") && !allows(&n, "192.0.2.9"));
    assert!(im.notes.iter().any(|x| x.contains("read as a refusal")));
    let (n, _) = nets("access-control: 10.0.0.0/8 refuse");
    assert!(allows(&n, "127.0.0.1") && !allows(&n, "10.0.0.1") && !allows(&n, "192.168.1.1"));
    // Without any, the difference to Unbound is said.
    let (_, im) = nets("prefetch: yes");
    assert!(
        im.notes
            .iter()
            .any(|x| x.starts_with("access-control is not set"))
    );
    // More holes than can be written down: the whole network stays out.
    let mut many = String::from("access-control: 10.0.0.0/8 allow\n");
    for i in 0..1_000 {
        let _ = writeln!(many, "access-control: 10.{}.{}.1 refuse", i / 250, i % 250);
    }
    let (n, im) = nets(&many);
    assert!(!allows(&n, "10.200.0.1"));
    assert!(
        im.notes
            .iter()
            .any(|x| x.contains("too many refused networks"))
    );
}

/// REQ: API-903, DNS-908 — cookies, padding and keepalive in answers.
#[test]
fn api_903_cookies_padding_and_keepalive_are_mapped() {
    let edns = |body: &str| {
        let (c, im) = server(body);
        ((c.edns.cookies, c.edns.padding, c.edns.keepalive), im)
    };
    let (e, im) = edns("answer-cookie: yes\npad-responses: yes\nedns-tcp-keepalive: yes");
    assert_eq!(e, (true, true, true));
    assert!(!im.notes.iter().any(|n| n.contains("no equivalent")));
    assert_eq!(edns("pad-queries: yes").0, (false, true, false));
    let (e, _) = edns("answer-cookie: no\npad-responses: no\npad-queries: no");
    assert_eq!(e, (false, false, false));
    // One switch here: the answer that says yes wins, and the report says so.
    let (e, im) = edns("pad-responses: yes\npad-queries: no\npad-queries-block-size: 256");
    assert_eq!(e, (false, true, false));
    let has = |s: &str| im.notes.iter().any(|n| n.contains(s));
    assert!(has("pad-queries no: one switch") && has("those of RFC 8467"));
}

/// REQ: API-903, DNS-909 — an `auth-zone` for the root is the local copy of the root zone.
#[test]
fn api_903_a_root_auth_zone_is_the_local_root() {
    let zone = |rest: &str| {
        let im = import(&[(
            "u.conf",
            &format!(
                "server:\n do-ip6: yes\nauth-zone:\n name: \".\"\n url: \"https://www.example/root.zone\"\n fallback-enabled: yes\n{rest}"
            ),
        )]);
        (load(&im), im)
    };
    let (c, im) = zone("stub-zone:\n name: s.example\n stub-addr: 192.0.2.1\n");
    let up = |n: &str| c.upstream.iter().find(|u| u.name.as_str() == n).unwrap();
    let own = &up("unbound-recursive").recursive;
    assert!(own.local_root && own.ipv6);
    assert!(!up("unbound-stub-s-example").recursive.local_root);
    assert!(
        im.notes
            .iter()
            .any(|n| n.contains("a verified copy of the root zone"))
    );
    // Not used for lookups, or every query is forwarded: nothing to copy for.
    let (c, _) = zone(" for-upstream: no\n");
    assert!(!c.upstream[0].recursive.local_root);
    let (c, im) = zone("forward-zone:\n name: \".\"\n forward-addr: 192.0.2.1\n");
    assert!(!c.upstream.iter().any(|u| u.recursive.local_root));
    assert!(
        im.notes
            .iter()
            .any(|n| n.contains("every query goes to the forwarders"))
    );
    // A forwarder that is left out does not count as one.
    let (c, _) = zone("forward-zone:\n name: \".\"\n forward-host: dns.example\n");
    assert!(c.upstream[0].recursive.local_root);
    // Another zone is still named as what it is.
    let im = import(&[("u.conf", "server:\nauth-zone:\n name: a.example\n")]);
    assert!(
        im.notes
            .iter()
            .any(|n| n.contains("a.example: not imported; see `[[zone]]`"))
    );
}

/// REQ: API-903 — a secret in the file is in no note and not in the written configuration.
#[test]
fn api_903_a_secret_is_not_repeated() {
    let secret = "00112233445566778899aabbccddeeff";
    let (_, im) = server(&format!(
        "answer-cookie: yes\ncookie-secret: \"{secret}\"\nother-secret: {secret}\nsome-password: {secret}"
    ));
    assert!(!im.toml.contains(secret), "{}", im.toml);
    assert!(
        !im.notes.iter().any(|n| n.contains(secret)),
        "{:?}",
        im.notes
    );
    assert!(
        im.notes
            .iter()
            .any(|n| n.contains("other-secret (not shown)"))
    );
}

/// REQ: API-903 — values can't break out of the TOML or of a rule.
#[test]
fn api_903_hostile_values_stay_values() {
    let (c, im) = server(
        "local-zone: \"x^$dnsrewrite=1.2.3.4||y\" always_nxdomain\nlocal-data: 'a.example TXT \"q\\\"]\\n[access]\"'\ndomain-insecure: \"a\"]\\u0007b\"\ntrust-anchor-file: \"x\\\" \u{1} y\"",
    );
    assert_eq!(c.list, [] as [wrendns_config::FilterList; 0]);
    assert!(im.notes.iter().any(|n| n.contains("not a usable name")));
    assert_eq!(c.access, wrendns_config::AccessConfig::default());
}

#[test]
fn api_903_small_parsers() {
    assert_eq!(bytes("50m"), Some(50 << 20));
    assert_eq!(bytes("4194304"), Some(4 << 20));
    assert_eq!(bytes("x"), None);
    assert!(glob("*.conf", "a.conf") && !glob("*.conf", "a.con") && glob("a?c*", "abcd"));
    assert_eq!(
        address("192.0.2.1@853#n"),
        Some(("192.0.2.1".parse().unwrap(), Some(853), Some("n")))
    );
    assert_eq!(reverse("2001:db8::1".parse().unwrap()).len(), 72);
}
