//! DNS-006/007/008 behavior of the response cache.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wrendns_cache::{
    Cache, CacheKey, CachePolicy, Client, Flight, FlushFilter, FlushKind, Lookup, Singleflight,
    Uncacheable,
};
use wrendns_proto::{
    EdnsOut, NameBuf, Query, ResponseBuilder, build_query, ede, parse_query, rcode, records, rtype,
    summarize, ttl_at,
};

const SEED: u64 = 0x00C0_FFEE;

fn query_bytes(name: &str, qtype: u16, edns: Option<EdnsOut<'_>>, id: u16) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let n = NameBuf::from_presentation(name).unwrap();
    let len = build_query(&mut buf, id, &n, qtype, 1, true, edns).unwrap();
    buf[..len].to_vec()
}

/// An upstream answer with A records at the given TTLs, carrying an upstream OPT + EDE.
fn upstream_a(q: &Query<'_>, ttls: &[u32]) -> Vec<u8> {
    let mut out = [0u8; 1500];
    let mut b = ResponseBuilder::new(q, &mut out, rcode::NOERROR).unwrap();
    for (i, t) in ttls.iter().enumerate() {
        b.answer_a(*t, Ipv4Addr::new(192, 0, 2, i as u8)).unwrap();
    }
    let opt = EdnsOut {
        udp_payload: 4096,
        dnssec_ok: false,
        ede: Some((ede::OTHER, "from upstream")),
    };
    let len = b.finish(Some(opt)).unwrap();
    let mut v = out[..len].to_vec();
    v[0] = 0x55; // upstream ID differs from the client's
    v
}

fn upstream_negative(q: &Query<'_>, rc: u16, soa_ttl: Option<u32>) -> Vec<u8> {
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(q, &mut out, rc).unwrap();
    if let Some(t) = soa_ttl {
        b.authority_soa(t).unwrap();
    }
    let len = b.finish(None).unwrap();
    out[..len].to_vec()
}

fn key(q: &Query<'_>) -> CacheKey {
    CacheKey::new(q, q.qname.hash64(SEED), 0)
}

fn answer_ttls(resp: &[u8]) -> Vec<u32> {
    records(resp)
        .unwrap()
        .map(Result::unwrap)
        .filter(|r| !r.is_opt())
        .map(|r| ttl_at(resp, r.ttl_off).unwrap())
        .collect()
}

#[test]
fn dns_006_hit_rewrites_id_case_and_counts_down_ttls() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let msg = query_bytes("cdn.example.com", rtype::A, Some(EdnsOut::new(1232)), 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[300, 60]), t0)
        .unwrap();

    // A different client asks with 0x20 mixed case and a different ID.
    let mut msg2 = query_bytes(
        "cdn.example.com",
        rtype::A,
        Some(EdnsOut::new(1232)),
        0xBEEF,
    );
    msg2[13] = b'C';
    let q2 = parse_query(&msg2).unwrap();
    let mut out = [0u8; 1500];
    let client = Client::from_query(&q2, Some(EdnsOut::new(1232)));
    let Lookup::Hit { len, prefetch, .. } = cache.get(
        &key(&q2),
        &q2.qname,
        &client,
        t0 + Duration::from_secs(20),
        &mut out,
    ) else {
        panic!("expected hit");
    };
    assert!(!prefetch);
    let resp = &out[..len];
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xBEEF);
    assert_eq!(resp[13], b'C', "client's question case echoed");
    assert_eq!(answer_ttls(resp), vec![280, 40]);
    let s = summarize(resp).unwrap();
    assert_eq!(s.answers, 2);
    // Upstream OPT (4096, EDE "from upstream") replaced by ours (1232, no EDE).
    let opt = records(resp)
        .unwrap()
        .map(Result::unwrap)
        .find(wrendns_proto::Record::is_opt)
        .unwrap();
    assert_eq!(opt.rclass, 1232);
    assert_eq!(opt.rdlen, 0);

    // Non-EDNS client: no OPT at all.
    let msg3 = query_bytes("cdn.example.com", rtype::A, Some(EdnsOut::new(1232)), 3);
    let q3 = parse_query(&msg3).unwrap();
    let client = Client::from_query(&q3, None);
    let Lookup::Hit { len, .. } = cache.get(&key(&q3), &q3.qname, &client, t0, &mut out) else {
        panic!()
    };
    assert!(summarize(&out[..len]).unwrap().opt_off.is_none());
}

#[test]
fn dns_006_key_separates_do_bit_and_view() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let msg = query_bytes("example.com", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
        .unwrap();

    let mut d = EdnsOut::new(1232);
    d.dnssec_ok = true;
    let msg_do = query_bytes("example.com", rtype::A, Some(d), 2);
    let q_do = parse_query(&msg_do).unwrap();
    let mut out = [0u8; 1500];
    let c = Client::from_query(&q_do, None);
    assert_eq!(
        cache.get(&key(&q_do), &q_do.qname, &c, t0, &mut out),
        Lookup::Miss
    );

    let view1 = CacheKey::new(&q, q.qname.hash64(SEED), 1);
    let c = Client::from_query(&q, None);
    assert_eq!(cache.get(&view1, &q.qname, &c, t0, &mut out), Lookup::Miss);
}

#[test]
fn dns_006_hash_collision_is_a_miss_not_a_wrong_answer() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let a = query_bytes("a.example", rtype::A, None, 1);
    let qa = parse_query(&a).unwrap();
    let b = query_bytes("b.example", rtype::A, None, 1);
    let qb = parse_query(&b).unwrap();
    // Force identical keys for different names.
    let ka = CacheKey::new(&qa, 42, 0);
    let kb = CacheKey::new(&qb, 42, 0);
    assert_eq!(ka, kb);
    cache
        .insert(&ka, &qa, &upstream_a(&qa, &[300]), t0)
        .unwrap();
    let mut out = [0u8; 1500];
    let c = Client::from_query(&qb, None);
    assert_eq!(cache.get(&kb, &qb.qname, &c, t0, &mut out), Lookup::Miss);
}

#[test]
fn dns_006_ttl_clamps() {
    let policy = CachePolicy {
        min_ttl: 60,
        max_ttl: 600,
        ..CachePolicy::default()
    };
    let cache = Cache::new(policy);
    let t0 = Instant::now();
    let msg = query_bytes("example.com", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[5, 999_999]), t0)
        .unwrap();
    let mut out = [0u8; 1500];
    let c = Client::from_query(&q, None);
    let Lookup::Hit { len, .. } = cache.get(&key(&q), &q.qname, &c, t0, &mut out) else {
        panic!()
    };
    assert_eq!(answer_ttls(&out[..len]), vec![60, 600]);
    // Entry lifetime follows the clamped minimum (60 s).
    assert!(matches!(
        cache.get(
            &key(&q),
            &q.qname,
            &c,
            t0 + Duration::from_secs(59),
            &mut out
        ),
        Lookup::Hit { .. }
    ));
    assert_eq!(
        cache.get(
            &key(&q),
            &q.qname,
            &c,
            t0 + Duration::from_secs(61),
            &mut out
        ),
        Lookup::Expired
    );
}

#[test]
fn dns_006_negative_and_servfail_caching() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let msg = query_bytes("nope.example", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();

    // RFC 2308: negative answers without SOA are not cached.
    assert_eq!(
        cache.insert(
            &key(&q),
            &q,
            &upstream_negative(&q, rcode::NXDOMAIN, None),
            t0
        ),
        Err(Uncacheable::NegativeWithoutSoa)
    );
    // With SOA: cached for min(SOA ttl, minimum, negative_ttl_max).
    cache
        .insert(
            &key(&q),
            &q,
            &upstream_negative(&q, rcode::NXDOMAIN, Some(120)),
            t0,
        )
        .unwrap();
    let mut out = [0u8; 512];
    let c = Client::from_query(&q, None);
    let Lookup::Hit { len, .. } = cache.get(
        &key(&q),
        &q.qname,
        &c,
        t0 + Duration::from_secs(100),
        &mut out,
    ) else {
        panic!()
    };
    assert_eq!(summarize(&out[..len]).unwrap().rcode, rcode::NXDOMAIN);
    assert_eq!(
        cache.get(
            &key(&q),
            &q.qname,
            &c,
            t0 + Duration::from_secs(121),
            &mut out
        ),
        Lookup::Expired
    );

    // RFC 9520: SERVFAIL cached briefly (5 s default).
    let sf = query_bytes("broken.example", rtype::A, None, 1);
    let qs = parse_query(&sf).unwrap();
    cache
        .insert(
            &key(&qs),
            &qs,
            &upstream_negative(&qs, rcode::SERVFAIL, None),
            t0,
        )
        .unwrap();
    let c = Client::from_query(&qs, None);
    assert!(matches!(
        cache.get(
            &key(&qs),
            &qs.qname,
            &c,
            t0 + Duration::from_secs(4),
            &mut out
        ),
        Lookup::Hit { .. }
    ));
    assert_eq!(
        cache.get(
            &key(&qs),
            &qs.qname,
            &c,
            t0 + Duration::from_secs(6),
            &mut out
        ),
        // DNS-007: an expired SERVFAIL is a miss, never served stale.
        Lookup::Miss
    );

    // REFUSED and truncated answers are never cached.
    assert_eq!(
        cache.insert(
            &key(&q),
            &q,
            &upstream_negative(&q, rcode::REFUSED, Some(60)),
            t0
        ),
        Err(Uncacheable::Rcode(rcode::REFUSED))
    );
    let mut tc = upstream_a(&q, &[60]);
    tc[2] |= 0x02;
    assert_eq!(
        cache.insert(&key(&q), &q, &tc, t0),
        Err(Uncacheable::Truncated)
    );
}

#[test]
fn dns_006_rejects_mismatched_question() {
    let cache = Cache::new(CachePolicy::default());
    let a = query_bytes("asked.example", rtype::A, None, 1);
    let qa = parse_query(&a).unwrap();
    let b = query_bytes("other.example", rtype::A, None, 1);
    let qb = parse_query(&b).unwrap();
    let resp_for_b = upstream_a(&qb, &[300]);
    assert_eq!(
        cache.insert(&key(&qa), &qa, &resp_for_b, Instant::now()),
        Err(Uncacheable::QuestionMismatch)
    );
}

// REQ: DNS-007 — an expired SERVFAIL is a miss, not a stale answer: an hourly lookup that
// failed once must not get the old failure back for the whole stale window.
#[test]
fn dns_007_an_expired_servfail_is_never_served_stale() {
    let policy = CachePolicy {
        stale_max_age: 3600,
        ..CachePolicy::default()
    };
    let cache = Cache::new(policy);
    let t0 = Instant::now();
    let msg = query_bytes("10.2.0.192.in-addr.arpa", rtype::PTR, None, 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(
            &key(&q),
            &q,
            &upstream_negative(&q, rcode::SERVFAIL, None),
            t0,
        )
        .unwrap();
    let mut out = [0u8; 1500];
    let c = Client::from_query(&q, None);
    // Fresh for 5 s (RFC 9520).
    assert!(matches!(
        cache.get(
            &key(&q),
            &q.qname,
            &c,
            t0 + Duration::from_secs(2),
            &mut out
        ),
        Lookup::Hit { .. }
    ));
    // Then a miss, and nothing to serve stale.
    let later = t0 + Duration::from_secs(60);
    assert_eq!(
        cache.get(&key(&q), &q.qname, &c, later, &mut out),
        Lookup::Miss
    );
    assert!(
        cache
            .get_stale(&key(&q), &q.qname, &c, later, &mut out)
            .is_none()
    );
    // A good answer for the same name is still served stale.
    let msg = query_bytes("ok.example", rtype::A, None, 2);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[5]), t0)
        .unwrap();
    assert_eq!(
        cache.get(&key(&q), &q.qname, &c, later, &mut out),
        Lookup::Expired
    );
}

#[test]
fn dns_007_serve_stale_window() {
    let policy = CachePolicy {
        stale_max_age: 100,
        ..CachePolicy::default()
    };
    let cache = Cache::new(policy);
    let t0 = Instant::now();
    let msg = query_bytes("stale.example", rtype::A, Some(EdnsOut::new(1232)), 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[60]), t0)
        .unwrap();
    let mut out = [0u8; 1500];
    let edns = EdnsOut {
        udp_payload: 1232,
        dnssec_ok: false,
        ede: Some((ede::STALE_ANSWER, "")),
    };
    let c = Client::from_query(&q, Some(edns));
    let t = t0 + Duration::from_secs(90);
    assert_eq!(
        cache.get(&key(&q), &q.qname, &c, t, &mut out),
        Lookup::Expired
    );
    let len = cache
        .get_stale(&key(&q), &q.qname, &c, t, &mut out)
        .unwrap();
    assert_eq!(
        answer_ttls(&out[..len]),
        vec![30],
        "RFC 8767: stale TTL 30 s"
    );
    assert!(
        out[..len]
            .windows(2)
            .any(|w| w == ede::STALE_ANSWER.to_be_bytes())
    );
    // Beyond the stale window: gone.
    let late = t0 + Duration::from_secs(161);
    assert!(
        cache
            .get_stale(&key(&q), &q.qname, &c, late, &mut out)
            .is_none()
    );
    assert_eq!(
        cache.get(&key(&q), &q.qname, &c, late, &mut out),
        Lookup::Miss
    );
}

#[test]
fn dns_008_prefetch_signal_fires_once_when_hot_and_near_expiry() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let msg = query_bytes("hot.example", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[100]), t0)
        .unwrap();
    let c = Client::from_query(&q, None);
    let get = |secs| {
        cache.get(
            &key(&q),
            &q.qname,
            &c,
            t0 + Duration::from_secs(secs),
            &mut [0u8; 1500],
        )
    };
    // Hot but far from expiry: no prefetch.
    for _ in 0..3 {
        assert!(matches!(
            get(10),
            Lookup::Hit {
                prefetch: false,
                ..
            }
        ));
    }
    assert!(
        matches!(get(95), Lookup::Hit { prefetch: true, .. }),
        "hot + <10% TTL left"
    );
    assert!(
        matches!(
            get(96),
            Lookup::Hit {
                prefetch: false,
                ..
            }
        ),
        "only once"
    );
}

#[test]
fn dns_008_cold_entries_are_not_prefetched() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let msg = query_bytes("cold.example", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();
    cache
        .insert(&key(&q), &q, &upstream_a(&q, &[100]), t0)
        .unwrap();
    let c = Client::from_query(&q, None);
    let r = cache.get(
        &key(&q),
        &q.qname,
        &c,
        t0 + Duration::from_secs(95),
        &mut [0u8; 1500],
    );
    assert!(matches!(
        r,
        Lookup::Hit {
            prefetch: false,
            ..
        }
    ));
}

#[test]
fn dns_006_flush_by_name_and_subtree() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    for n in [
        "a.example.com",
        "b.example.com",
        "example.com",
        "example.net",
    ] {
        let m = query_bytes(n, rtype::A, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
            .unwrap();
    }
    let ex = NameBuf::from_presentation("example.com").unwrap();
    assert_eq!(cache.flush_name(&ex, false), 1);
    assert_eq!(cache.flush_name(&ex, true), 2);
    assert_eq!(cache.stats().entries, 1);
    cache.flush_all();
    assert_eq!(cache.stats().entries, 0);
}

/// REQ: DNS-006 (T6.13) — inspecting a name lists each cached variant with its TTL and age,
/// without counting as a hit; the counted flush reports how many entries went.
#[test]
fn dns_006_inspect_and_counted_flush() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    for (n, t) in [
        ("www.example.com", rtype::A),
        ("www.example.com", rtype::AAAA),
        ("other.example", rtype::A),
    ] {
        let m = query_bytes(n, t, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
            .unwrap();
    }
    let name = NameBuf::from_presentation("WWW.Example.com").unwrap();
    let later = t0 + std::time::Duration::from_secs(40);
    let seen = cache.inspect(&name, later);
    assert_eq!(seen.len(), 2, "A and AAAA, not the other name");
    assert_eq!(seen[0].qtype, rtype::A);
    assert_eq!(seen[1].qtype, rtype::AAAA);
    assert!(
        seen.iter()
            .all(|e| e.ttl == 300 && e.age_secs == 40 && e.rcode == 0)
    );
    assert_eq!(cache.stats().hits, 0, "inspection isn't a hit");
    let none = cache.inspect(
        &NameBuf::from_presentation("nothing.example").unwrap(),
        later,
    );
    assert_eq!(none.len(), 0);
    assert_eq!(cache.flush_all_counted(), 3);
    assert_eq!(cache.stats().entries, 0);
}

/// REQ: DNS-006, OBS-003 (T6.15) — the top entries by hits, size, and nearest expiry, bounded
/// by the limit, and the makeup by kind (positive, NXDOMAIN, NODATA, stale) in one pass.
#[test]
fn dns_006_top_entries_and_makeup() {
    use wrendns_cache::{Makeup, TopBy};
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let mut out = [0u8; 512];
    // a: TTL 300, 5 hits; b: TTL 60, 2 hits; c: TTL 600, no hits.
    for (n, ttl, hits) in [
        ("a.example", 300, 5),
        ("b.example", 60, 2),
        ("c.example", 600, 0),
    ] {
        let m = query_bytes(n, rtype::A, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[ttl]), t0)
            .unwrap();
        let c = Client::from_query(&q, None);
        for _ in 0..hits {
            assert!(matches!(
                cache.get(&key(&q), &q.qname, &c, t0, &mut out),
                Lookup::Hit { .. }
            ));
        }
    }
    let m = query_bytes("gone.example", rtype::A, None, 1);
    let q = parse_query(&m).unwrap();
    cache
        .insert(
            &key(&q),
            &q,
            &upstream_negative(&q, rcode::NXDOMAIN, Some(30)),
            t0,
        )
        .unwrap();
    let hits_before = cache.stats().hits;
    let names = |v: &[wrendns_cache::TopEntry]| -> Vec<String> {
        v.iter()
            .map(|e| {
                let mut n = NameBuf::default();
                wrendns_proto::read_name_uncompressed(&e.name, 0, &mut n).unwrap();
                n.display().to_string()
            })
            .collect()
    };
    let later = t0 + std::time::Duration::from_secs(45);
    let (top, makeup) = cache.top(TopBy::Hits, 2, later);
    assert_eq!(names(&top), ["a.example", "b.example"]);
    assert_eq!(top[0].info.hits, 5);
    assert_eq!(
        makeup,
        Makeup {
            positive: 3,
            nxdomain: 1,
            nodata: 0,
            servfail: 0,
            stale: 1,
            validated: 0
        },
        "gone.example (NXDOMAIN, TTL 30) is stale at 45 s"
    );
    // Nearest expiry: only fresh entries; b (60 s) before a (300 s) before c (600 s).
    let (top, _) = cache.top(TopBy::Expiring, 10, later);
    assert_eq!(names(&top), ["b.example", "a.example", "c.example"]);
    let (top, _) = cache.top(TopBy::Bytes, 10, later);
    assert_eq!(top.len(), 4);
    assert!(top.windows(2).all(|w| w[0].info.bytes >= w[1].info.bytes));
    // limit 0: the makeup alone.
    let (top, m0) = cache.top(TopBy::Hits, 0, later);
    assert!(top.is_empty() && m0 == makeup);
    assert_eq!(cache.stats().hits, hits_before, "looking isn't a hit");
}

/// REQ: DNS-006 — `top` bounds what it allocates whatever limit it is given: the API clamps to 200,
/// but the function is public, so an absurd limit must neither overflow (`limit + 1`) nor reserve
/// that much memory (`CodeQL` `rust/uncontrolled-allocation-size`).
#[test]
fn dns_006_top_bounds_its_limit() {
    use wrendns_cache::TopBy;
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    for name in ["a.example", "b.example", "c.example"] {
        let m = query_bytes(name, rtype::A, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
            .unwrap();
    }
    for limit in [
        usize::MAX,
        usize::MAX - 1,
        1 << 40,
        wrendns_cache::MAX_TOP + 1,
    ] {
        let (top, makeup) = cache.top(TopBy::Hits, limit, t0);
        assert_eq!(top.len(), 3, "limit {limit}");
        assert_eq!(makeup.positive, 3, "limit {limit}");
    }
}

/// REQ: DNS-006 (T6.15) — what a full scan costs: run with
/// `cargo test --release -p wrendns-cache --test cache dns_006_top_cost -- --ignored --nocapture`.
#[test]
#[ignore = "timing: run by hand"]
fn dns_006_top_cost() {
    use wrendns_cache::TopBy;
    let cache = Cache::new(CachePolicy {
        max_bytes: 256 << 20,
        ..CachePolicy::default()
    });
    let t0 = Instant::now();
    for i in 0..100_000 {
        let m = query_bytes(&format!("host{i}.example.com"), rtype::A, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
            .unwrap();
    }
    let entries = cache.stats().entries;
    let start = Instant::now();
    let (top, _) = cache.top(TopBy::Hits, 50, t0);
    let took = start.elapsed();
    println!(
        "top 50 of {entries} entries: {took:?} ({} returned)",
        top.len()
    );
}

#[test]
fn dns_006_byte_budget_is_respected() {
    let policy = CachePolicy {
        max_bytes: 64 * 1024,
        shards: 4,
        ..CachePolicy::default()
    };
    let cache = Cache::new(policy);
    let t0 = Instant::now();
    for i in 0..5000 {
        let m = query_bytes(&format!("host{i}.example.com"), rtype::A, None, 1);
        let q = parse_query(&m).unwrap();
        cache
            .insert(&key(&q), &q, &upstream_a(&q, &[300]), t0)
            .unwrap();
    }
    let s = cache.stats();
    assert!(s.bytes <= 64 * 1024, "{} bytes", s.bytes);
    assert!(s.evictions > 0);
}

/// REQ: OBS-021 (T11.2) — names asked again after they were evicted, while their answers would
/// still be fresh, count as hits a bigger cache would have served (estimated, cumulative by
/// size); the peak memory is kept. Lookups themselves are untouched.
#[test]
fn obs_021_cache_sizing_estimates() {
    let policy = CachePolicy {
        max_bytes: 64 * 1024,
        shards: 4,
        ..CachePolicy::default()
    };
    let cache = Cache::new(policy);
    let t0 = Instant::now();
    // About 1.5 times what fits, asked in a cycle: each round re-inserts evicted names.
    let names = 64 * 1024 / 250 * 3 / 2;
    for round in 0..10u64 {
        let now = t0 + Duration::from_secs(round);
        for i in 0..names {
            let m = query_bytes(&format!("host{i}.example.com"), rtype::A, None, 1);
            let q = parse_query(&m).unwrap();
            cache
                .insert(&key(&q), &q, &upstream_a(&q, &[300]), now)
                .unwrap();
        }
    }
    let s = cache.stats();
    assert!(s.ghost_hits[2] > 0, "{s:?}");
    assert!(
        s.ghost_hits[0] <= s.ghost_hits[1] && s.ghost_hits[1] <= s.ghost_hits[2],
        "cumulative: {s:?}"
    );
    assert_eq!(s.ghost_hits[2] % 16, 0, "a 1-in-16 sample, scaled");
    assert!(s.peak_bytes >= s.bytes && s.peak_bytes > 0);
    // Answers that would have expired don't count: a TTL of 1 s, re-inserted 5 s later.
    let cache = Cache::new(CachePolicy {
        max_bytes: 64 * 1024,
        shards: 4,
        ..CachePolicy::default()
    });
    for round in 0..10u64 {
        let now = t0 + Duration::from_secs(round * 5);
        for i in 0..names {
            let m = query_bytes(&format!("host{i}.example.com"), rtype::A, None, 1);
            let q = parse_query(&m).unwrap();
            cache
                .insert(&key(&q), &q, &upstream_a(&q, &[1]), now)
                .unwrap();
        }
    }
    assert_eq!(cache.stats().ghost_hits, [0; 3]);
}

#[tokio::test]
async fn dns_006_singleflight_coalesces_identical_misses() {
    let sf = Singleflight::new();
    let msg = query_bytes("example.com", rtype::A, None, 1);
    let q = parse_query(&msg).unwrap();
    let k = key(&q);
    let Flight::Leader(guard) = sf.join(k, q.qname.as_wire()) else {
        panic!("first is leader")
    };
    let Flight::Follower(rx) = sf.join(k, q.qname.as_wire()) else {
        panic!("second follows")
    };
    let waiter = tokio::spawn(Flight::wait(rx));
    let by = wrendns_cache::AnsweredBy {
        upstream: 3,
        numbered: 7,
    };
    guard.complete(Arc::from(&b"answer"[..]), by);
    let (answer, from) = waiter.await.unwrap().unwrap();
    assert_eq!((&answer[..], from), (&b"answer"[..], by));
    assert!(sf.is_empty());

    // A leader that gives up releases followers with None.
    let Flight::Leader(guard) = sf.join(k, q.qname.as_wire()) else {
        panic!()
    };
    let Flight::Follower(rx) = sf.join(k, q.qname.as_wire()) else {
        panic!()
    };
    drop(guard);
    assert_eq!(Flight::wait(rx).await, None);
}

/// REQ: DNS-015 (T9.9) — keys scoped to different client subnets never share an entry; an
/// unscoped key is unchanged by `with_ecs(0)`.
#[test]
fn dns_015_ecs_scoped_keys() {
    let req = query_bytes("cdn.example", rtype::A, None, 1);
    let q = parse_query(&req).unwrap();
    let base = CacheKey::new(&q, q.qname.hash64(SEED), 0);
    assert_eq!(base.with_ecs(0), base);
    assert_eq!(base.ecs(), 0);
    let (a, b) = (
        base.with_ecs((1 << 62) | 0xCB_0071),
        base.with_ecs((1 << 62) | 0xCB_0072),
    );
    assert_ne!(a, b);
    assert_ne!(a, base);
    let cache = Cache::new(CachePolicy::default());
    let client = Client::from_query(&q, None);
    let resp = upstream_a(&q, &[300]);
    let now = Instant::now();
    cache.insert(&a, &q, &resp, now).unwrap();
    let mut out = [0u8; 1500];
    assert!(matches!(
        cache.get(&a, &q.qname, &client, now, &mut out),
        Lookup::Hit { .. }
    ));
    assert!(matches!(
        cache.get(&b, &q.qname, &client, now, &mut out),
        Lookup::Miss
    ));
    assert!(matches!(
        cache.get(&base, &q.qname, &client, now, &mut out),
        Lookup::Miss
    ));
}

/// An upstream answer whose only record is an OPT counted as an answer is unusable: neither
/// rendered (it used to come out with ANCOUNT 1, no records, and ARCOUNT underflowed) nor
/// cached.
#[test]
fn dns_006_opt_counted_as_an_answer_is_unusable() {
    let req = query_bytes("opt.example", rtype::A, None, 7);
    let q = parse_query(&req).unwrap();
    let mut resp = [0u8; 512];
    let b = ResponseBuilder::new(&q, &mut resp, rcode::NOERROR).unwrap();
    let len = b.finish(Some(EdnsOut::new(1232))).unwrap();
    resp[7] = 1; // ANCOUNT
    resp[11] = 0; // ARCOUNT
    let client = Client::from_query(&q, None);
    let mut out = [0u8; 512];
    assert!(Cache::render(&q, &resp[..len], &client, &mut out).is_none());
    let cache = Cache::new(CachePolicy::default());
    assert_eq!(
        cache.insert(&key(&q), &q, &resp[..len], Instant::now()),
        Err(Uncacheable::Malformed)
    );
}

/// REQ: NFR-004 — bytes after an upstream answer's last record (fuzz target `cache_response`)
/// are dropped: kept, they sat between the records and the client's OPT, and the answer
/// didn't parse.
#[test]
fn nfr_004_bytes_after_the_last_record_are_dropped() {
    let req = query_bytes("fuzz.example.com", rtype::A, Some(EdnsOut::new(1232)), 7);
    let q = parse_query(&req).unwrap();
    let client = Client::from_query(&q, Some(EdnsOut::new(1232)));
    for with_opt in [false, true] {
        let mut resp = [0u8; 512];
        let mut b = ResponseBuilder::new(&q, &mut resp, rcode::NOERROR).unwrap();
        b.answer_a(300, Ipv4Addr::new(192, 0, 2, 1)).unwrap();
        let len = b.finish(with_opt.then(|| EdnsOut::new(1232))).unwrap();
        let mut v = resp[..len].to_vec();
        v.extend_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00]);
        let mut out = [0u8; 512];
        let n = Cache::render(&q, &v, &client, &mut out).unwrap();
        assert!(summarize(&out[..n]).is_ok(), "render, opt {with_opt}");
        let cache = Cache::new(CachePolicy::default());
        let now = Instant::now();
        cache.insert(&key(&q), &q, &v, now).unwrap();
        let Lookup::Hit { len, .. } = cache.get(&key(&q), &q.qname, &client, now, &mut out) else {
            panic!("cached but missed");
        };
        assert!(summarize(&out[..len]).is_ok(), "get, opt {with_opt}");
        assert_eq!(answer_ttls(&out[..len]), vec![300]);
    }
}

/// REQ: DNS-005, DNS-006 — a cached answer larger than the caller's buffer (a UDP worker's
/// 4 KiB) is served truncated from the cache: TC=1, the client's question and OPT, no
/// records. It is a hit, not a miss that resolves the name upstream again.
#[test]
fn dns_005_oversized_cached_answer_is_truncated_not_missed() {
    let cache = Cache::new(CachePolicy::default());
    let now = Instant::now();
    let req = query_bytes("big.example", rtype::TXT, Some(EdnsOut::new(1232)), 9);
    let q = parse_query(&req).unwrap();
    let mut resp = vec![0u8; 8192];
    let mut b = ResponseBuilder::new(&q, &mut resp, rcode::NOERROR).unwrap();
    let mut rdata = vec![255u8];
    rdata.extend_from_slice(&[b'x'; 255]);
    for _ in 0..20 {
        b.answer_rdata(None, rtype::TXT, 300, &rdata).unwrap();
    }
    let len = b.finish(None).unwrap();
    assert!(len > 4096);
    cache.insert(&key(&q), &q, &resp[..len], now).unwrap();
    let client = Client::from_query(&q, Some(EdnsOut::new(1232)));

    let mut small = [0u8; 4096];
    let got = cache.get(&key(&q), &q.qname, &client, now, &mut small);
    let Lookup::Hit { len: n, .. } = got else {
        unreachable!("a cached answer that doesn't fit must still be a hit: {got:?}");
    };
    let s = summarize(&small[..n]).unwrap();
    assert!(s.header.flags.tc(), "truncated");
    assert_eq!(
        (s.header.ancount, s.header.arcount),
        (0, 1),
        "question and OPT only"
    );
    assert_eq!(&small[12..q.question_end], q.question_bytes());

    let mut big = [0u8; 8192];
    let got = cache.get(&key(&q), &q.qname, &client, now, &mut big);
    let Lookup::Hit { len: n, .. } = got else {
        unreachable!("{got:?}");
    };
    let s = summarize(&big[..n]).unwrap();
    assert!(!s.header.flags.tc());
    assert_eq!(s.header.ancount, 20);
    assert_eq!(cache.stats().hits, 2);
}

/// REQ: DNS-905 (T40.4) — flushing one type for a name leaves its other types; flushing a kind
/// removes only that kind.
#[test]
fn dns_905_flush_by_type_and_by_kind() {
    let cache = Cache::new(CachePolicy::default());
    let t0 = Instant::now();
    let put = |name: &str, qtype: u16, resp: &dyn Fn(&Query<'_>) -> Vec<u8>| {
        let m = query_bytes(name, qtype, None, 1);
        let q = parse_query(&m).unwrap();
        cache.insert(&key(&q), &q, &resp(&q), t0).unwrap();
    };
    let positive = |q: &Query<'_>| upstream_a(q, &[300]);
    put("www.example.com", rtype::A, &positive);
    put("www.example.com", rtype::AAAA, &positive);
    put("other.example.com", rtype::AAAA, &positive);
    let www = NameBuf::from_presentation("www.example.com").unwrap();
    // AC 1: type AAAA for a name leaves its A answer.
    let removed = cache.flush_where(&FlushFilter {
        name: Some((&www, false)),
        qtype: Some(rtype::AAAA),
        kind: FlushKind::Any,
    });
    assert_eq!(removed, 1);
    assert_eq!(cache.stats().entries, 2);
    let info = cache.inspect(&www, t0);
    assert_eq!(info.iter().map(|e| e.qtype).collect::<Vec<_>>(), [rtype::A]);
    // A type with no name: every name's AAAA goes.
    let removed = cache.flush_where(&FlushFilter {
        qtype: Some(rtype::AAAA),
        ..FlushFilter::default()
    });
    assert_eq!(removed, 1);
    assert_eq!(cache.stats().entries, 1);

    // AC 2: negative removes NXDOMAIN and NODATA, never an answer or a SERVFAIL.
    put("nx.example.com", rtype::A, &|q| {
        upstream_negative(q, rcode::NXDOMAIN, Some(300))
    });
    put("nodata.example.com", rtype::A, &|q| {
        upstream_negative(q, rcode::NOERROR, Some(300))
    });
    put("fail.example.com", rtype::A, &|q| {
        upstream_negative(q, rcode::SERVFAIL, None)
    });
    assert_eq!(cache.stats().entries, 4);
    let removed = cache.flush_where(&FlushFilter {
        kind: FlushKind::Negative,
        ..FlushFilter::default()
    });
    assert_eq!(removed, 2);
    assert_eq!(cache.stats().entries, 2);
    // Failed lookups (how a validation failure is answered) go with `Bogus`.
    let removed = cache.flush_where(&FlushFilter {
        kind: FlushKind::Bogus,
        ..FlushFilter::default()
    });
    assert_eq!(removed, 1);
    assert_eq!(cache.stats().entries, 1);
    assert_eq!(cache.flush_where(&FlushFilter::default()), 1);
}

/// The first A or AAAA record of the answer section of `msg`, parsed, and where its RDATA
/// starts: what `answer_at` must name.
fn first_address_in(msg: &[u8]) -> Option<(usize, Vec<u8>)> {
    records(msg)
        .unwrap()
        .map(Result::unwrap)
        .find(|r| {
            r.section == wrendns_proto::Section::Answer
                && (r.rtype == rtype::A || r.rtype == rtype::AAAA)
        })
        .map(|r| (r.rdata_off, r.rdata(msg).to_vec()))
}

/// An upstream answer to `q` with these records (owner compressed to the question name).
fn upstream_records(q: &Query<'_>, recs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = [0u8; 1500];
    let mut b = ResponseBuilder::new(q, &mut out, rcode::NOERROR).unwrap();
    for (rt, rdata) in recs {
        b.answer_rdata(None, *rt, 300, rdata).unwrap();
    }
    let len = b.finish(None).unwrap();
    out[..len].to_vec()
}

/// REQ: OBS-902 (ADR-1122 section 1) — `answer_at` is where the first A or AAAA address of the
/// answer written starts, on a hit and on a render (the miss), whatever the client's ID, question
/// case and OPT do around it: the bytes there are the first address of the bytes sent, after a
/// CNAME chain and with several records; the other types and the answers without an address have
/// none.
#[test]
fn obs_003_answer_is_the_first_address_sent() {
    let t0 = Instant::now();
    let cname_target = NameBuf::from_presentation("edge.example.net").unwrap();
    // A CNAME chain, then three A records.
    let msg = query_bytes("WWW.Example.com", rtype::A, Some(EdnsOut::new(1232)), 7);
    let q = parse_query(&msg).unwrap();
    let mut out = [0u8; 1500];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    b.answer_cname(300, &cname_target).unwrap();
    for i in [5u8, 6, 7] {
        b.answer_a(300, Ipv4Addr::new(198, 51, 100, i)).unwrap();
    }
    let len = b.finish(None).unwrap();
    let upstream = out[..len].to_vec();

    let cache = Cache::new(CachePolicy::default());
    cache.insert(&key(&q), &q, &upstream, t0).unwrap();
    let client = Client::from_query(&q, Some(EdnsOut::new(1232)));
    let mut sent = [0u8; 1500];
    let Lookup::Hit { len, answer_at, .. } = cache.get(&key(&q), &q.qname, &client, t0, &mut sent)
    else {
        panic!("hit");
    };
    let (want_at, want) = first_address_in(&sent[..len]).unwrap();
    assert_eq!(want, [198, 51, 100, 5], "the first, after the CNAME");
    assert_eq!(wrendns_cache::answer_span(answer_at), (want_at, 4));
    assert_eq!(&sent[want_at..want_at + 4], &[198, 51, 100, 5]);
    // The miss: the same answer rendered for the client without caching it.
    let mut sent = [0u8; 1500];
    let (len, at) = Cache::render_answer(&q, &upstream, &client, &mut sent).unwrap();
    assert_eq!(
        wrendns_cache::answer_span(at).0,
        first_address_in(&sent[..len]).unwrap().0
    );
    // Stale: the same offset.
    let mut sent = [0u8; 1500];
    let late = t0 + Duration::from_secs(400);
    assert!(matches!(
        cache.get(&key(&q), &q.qname, &client, late, &mut sent),
        Lookup::Expired
    ));
    let (len, at) = cache
        .get_stale_answer(&key(&q), &q.qname, &client, late, &mut sent)
        .unwrap();
    assert_eq!(
        wrendns_cache::answer_span(at).0,
        first_address_in(&sent[..len]).unwrap().0
    );

    // AAAA with several records.
    let msg6 = query_bytes("six.example.com", rtype::AAAA, None, 8);
    let q6 = parse_query(&msg6).unwrap();
    let a1: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let a2: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    let up6 = upstream_records(
        &q6,
        &[
            (rtype::AAAA, a1.octets().to_vec()),
            (rtype::AAAA, a2.octets().to_vec()),
        ],
    );
    cache.insert(&key(&q6), &q6, &up6, t0).unwrap();
    let c6 = Client::from_query(&q6, None);
    let mut sent = [0u8; 1500];
    let Lookup::Hit { len, answer_at, .. } = cache.get(&key(&q6), &q6.qname, &c6, t0, &mut sent)
    else {
        panic!("hit");
    };
    let (want_at, want) = first_address_in(&sent[..len]).unwrap();
    assert_eq!(
        (wrendns_cache::answer_span(answer_at), want),
        ((want_at, 16), a1.octets().to_vec())
    );
}

/// REQ: OBS-902 (ADR-1122 section 1) — no address for NODATA, NXDOMAIN, a CNAME chain with no
/// address, and the types that are not address questions (HTTPS with an `ipv4hint`, SVCB, MX,
/// TXT): `answer_at` is 0.
#[test]
fn obs_003_answer_only_for_a_and_aaaa() {
    let t0 = Instant::now();
    let cname_target = NameBuf::from_presentation("edge.example.net").unwrap();
    let cache = Cache::new(CachePolicy::default());
    let neg = query_bytes("nodata.example.com", rtype::A, None, 9);
    let qn = parse_query(&neg).unwrap();
    cache
        .insert(
            &key(&qn),
            &qn,
            &upstream_negative(&qn, rcode::NOERROR, Some(60)),
            t0,
        )
        .unwrap();
    let nx = query_bytes("nx.example.com", rtype::A, None, 9);
    let qx = parse_query(&nx).unwrap();
    cache
        .insert(
            &key(&qx),
            &qx,
            &upstream_negative(&qx, rcode::NXDOMAIN, Some(60)),
            t0,
        )
        .unwrap();
    let chain = query_bytes("chain.example.com", rtype::A, None, 9);
    let qc = parse_query(&chain).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&qc, &mut out, rcode::NOERROR).unwrap();
    b.answer_cname(300, &cname_target).unwrap();
    let len = b.finish(None).unwrap();
    cache.insert(&key(&qc), &qc, &out[..len], t0).unwrap();
    // ANY (255) whose answer holds an A record: none is recorded for the type.
    let any = query_bytes("any.example.com", 255, None, 9);
    let qa = parse_query(&any).unwrap();
    cache
        .insert(
            &key(&qa),
            &qa,
            &upstream_records(&qa, &[(rtype::A, vec![192, 0, 2, 1])]),
            t0,
        )
        .unwrap();
    let https_hint = vec![0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 1];
    let others: [(&str, u16, Vec<u8>); 4] = [
        ("svc.example.com", 65, https_hint.clone()),
        ("svcb.example.com", 64, https_hint),
        ("mx.example.com", rtype::MX, vec![0, 10, 0]),
        ("txt.example.com", rtype::TXT, vec![2, b'h', b'i']),
    ];
    let mut all = vec![qn, qx, qc, qa];
    let mut keep = Vec::new();
    for (name, qtype, rdata) in &others {
        keep.push((query_bytes(name, *qtype, None, 9), *qtype, rdata.clone()));
    }
    for (m, qtype, rdata) in &keep {
        let qq = parse_query(m).unwrap();
        cache
            .insert(
                &key(&qq),
                &qq,
                &upstream_records(&qq, &[(*qtype, rdata.clone())]),
                t0,
            )
            .unwrap();
    }
    for (m, _, _) in &keep {
        all.push(parse_query(m).unwrap());
    }
    for qq in &all {
        let c = Client::from_query(qq, None);
        let mut sent = [0u8; 1500];
        let Lookup::Hit { answer_at, .. } = cache.get(&key(qq), &qq.qname, &c, t0, &mut sent)
        else {
            panic!("hit for {:?}", qq.qname.display().to_string());
        };
        assert_eq!(answer_at, 0, "{}", qq.qname.display());
    }
}

/// REQ: OBS-902, DNS-006 (ADR-1122 section 1) — the render of a miss builds no entry, and writes
/// what an entry written on a hit does, with the upstream's own TTLs: the same bytes as a hit
/// for the answer inserted a moment before (TTLs inside the cache's bounds), the TTLs unclamped
/// where they are outside them, TC with the question only when `out` is too small, an answer
/// that is no answer to the question refused.
#[test]
fn obs_902_render_is_what_a_hit_writes_with_the_upstream_ttls() {
    let t0 = Instant::now();
    for (edns, ttls) in [
        (Some(EdnsOut::new(1232)), vec![300u32, 120]),
        (None, vec![300]),
        (Some(EdnsOut::new(512)), vec![60, 60, 60]),
    ] {
        let msg = query_bytes("WwW.Example.org", rtype::A, edns, 0x1234);
        let q = parse_query(&msg).unwrap();
        let client = Client::from_query(&q, edns);
        let upstream = upstream_a(&q, &ttls);
        let cache = Cache::new(CachePolicy::default());
        cache.insert(&key(&q), &q, &upstream, t0).unwrap();
        let mut hit = [0u8; 1500];
        let Lookup::Hit { len: hl, .. } = cache.get(&key(&q), &q.qname, &client, t0, &mut hit)
        else {
            panic!("hit");
        };
        let mut rendered = [0u8; 1500];
        let (rl, _) = Cache::render_answer(&q, &upstream, &client, &mut rendered).unwrap();
        assert_eq!(&rendered[..rl], &hit[..hl], "edns {edns:?}, ttls {ttls:?}");
    }
    // TTLs outside the cache's bounds reach the client as the upstream sent them.
    let msg = query_bytes("odd.example.org", rtype::A, Some(EdnsOut::new(1232)), 9);
    let q = parse_query(&msg).unwrap();
    let client = Client::from_query(&q, Some(EdnsOut::new(1232)));
    let upstream = upstream_a(&q, &[7, 9_000_000]);
    let mut out = [0u8; 1500];
    let (len, _) = Cache::render_answer(&q, &upstream, &client, &mut out).unwrap();
    assert_eq!(answer_ttls(&out[..len]), vec![7, 9_000_000]);
    let s = summarize(&out[..len]).unwrap();
    assert_eq!((s.header.ancount, s.header.arcount), (2, 1));
    assert_eq!(s.header.id, 9);
    // A negative answer renders too (it is cacheable, but a REFUSED one is not: it renders).
    let neg = upstream_negative(&q, rcode::REFUSED, None);
    let (len, at) = Cache::render_answer(&q, &neg, &client, &mut out).unwrap();
    assert_eq!(at, 0);
    assert_eq!(summarize(&out[..len]).unwrap().rcode, rcode::REFUSED);
    // Too small for the answer: truncated, the question and the client's OPT only.
    let mut tiny = vec![0u8; q.question_end + 11 + 8];
    // (The offset is the answer's as it came; the pipeline drops it when TC is set.)
    let (len, _) = Cache::render_answer(&q, &upstream, &client, &mut tiny).unwrap();
    let s = summarize(&tiny[..len]).unwrap();
    assert!(s.header.flags.tc());
    assert_eq!((s.header.ancount, s.header.arcount), (0, 1));
    // Not an answer to this question.
    let other = query_bytes("other.example.org", rtype::A, None, 1);
    let qo = parse_query(&other).unwrap();
    assert!(Cache::render_answer(&qo, &upstream, &client, &mut out).is_none());
}

/// REQ: OBS-902, NFR-001 (ADR-1122 section 1) — a measurement tool, not a gate: what the cache
/// does for a miss that the answer address touches, with no sockets and no runtime: the insert
/// (one `prepare` under the policy, making the entry) and the render for the client (one walk of
/// the answer, no entry), once per iteration. Count it by the same method as the end-to-end miss
/// (`measure_miss_cost` in the `wrendns` binary): `scripts/callgrind-per-query.sh BIN
/// measure_miss_cache_cost 2000 6000 7` on a release test binary (`COUNT_N=2000` and `6000` under
/// callgrind with cache and branch simulation, the difference of the totals divided by 4000, the
/// median of 7 runs): the instructions per miss, comparable between two trees (REQ: NFR-001).
/// Time: `cargo test --release -p wrendns-cache --test cache measure_miss_cache_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand"]
fn measure_miss_cache_cost() {
    let cache = Cache::new(CachePolicy::default());
    let msg = query_bytes("www.example.org", rtype::A, Some(EdnsOut::new(1232)), 7);
    let q = parse_query(&msg).unwrap();
    let upstream = upstream_a(&q, &[300]);
    let client = Client::from_query(&q, Some(EdnsOut::new(1232)));
    let k = key(&q);
    let mut out = [0u8; 1500];
    let mut one = || {
        let now = Instant::now();
        cache.insert(&k, &q, &upstream, now).unwrap();
        Cache::render(&q, &upstream, &client, &mut out).unwrap()
    };
    for _ in 0..1000 {
        one();
    }
    let n: u64 = std::env::var("COUNT_N").map_or(200_000, |n| n.parse().unwrap());
    if std::env::var("COUNT_N").is_ok() {
        for _ in 0..n {
            one();
        }
        return;
    }
    let started = Instant::now();
    for _ in 0..n {
        one();
    }
    println!(
        "cache insert + render (a miss's share of the cache): {:?} per miss",
        started.elapsed() / u32::try_from(n).unwrap()
    );
}
