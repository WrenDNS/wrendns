//! REQ: DNS-011 — DNSSEC validation offline, against a signed test root (T9.24): the root's
//! key is the trust anchor (an anchors file), and a fake upstream serves the zone's records with
//! their signatures, NSEC denials, and one forged signature. Covers the validator's secure,
//! NODATA, NXDOMAIN, bogus, and wrong-anchor paths, and RFC 8198 answering from cached NSEC
//! ranges without another upstream query. The root also delegates `u.` without a DS: an
//! unsigned zone with a CNAME chain (T10.9).

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

include!("dnssec_fixture/fixture.rs");

/// REQ: DNS-011 — secure answers (AD for DO clients), signed NODATA and NXDOMAIN, a forged
/// signature is bogus (EDE 6).
#[tokio::test]
async fn dns_011_offline_signed_root() {
    let (v, g, _, _, _dir) = setup(true).await;
    let budget = Duration::from_secs(5);
    let r = v
        .resolve(&g, question("a", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Secure, "a. A");
    assert!(
        wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad(),
        "AD for a DO client"
    );

    let r = v
        .resolve(&g, question("a", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NOERROR),
        "NODATA"
    );

    let r = v
        .resolve(&g, question("zz-nope", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN),
        "NXDOMAIN"
    );

    let r = v
        .resolve(&g, question("bad", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Bogus, "forged signature");
    assert_eq!(r.ede, wrendns_proto::ede::DNSSEC_BOGUS);

    // Without DO (and AD not asked): no DNSSEC records, no AD.
    let r = v
        .resolve(&g, question("a", rtype::A), budget, false, false)
        .await
        .unwrap();
    assert!(!wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());
}

/// REQ: DNS-902 (RFC 9276) — an NSEC3 denial that hashes with more iterations than the soft
/// limit validates as insecure (hickory's own limit, 100, would have judged 60 iterations on
/// the proof, which is incomplete here and so bogus); above the hard limit it is bogus.
#[tokio::test]
async fn dns_902_offline_nsec3_iterations_above_the_limit_are_insecure() {
    const { assert!(wrendns_upstream::dnssec::NSEC3_SOFT_LIMIT < 60) };
    const { assert!(wrendns_upstream::dnssec::NSEC3_HARD_LIMIT < 600) };
    let (v, g, _, _, _dir) = setup(true).await;
    let budget = Duration::from_secs(5);
    let r = v
        .resolve(&g, question("n60", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Insecure, "60 iterations");
    // RFC 9276 §3.2: an insecure answer because of the count carries EDE 27.
    assert_eq!(r.ede, wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS);
    assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NXDOMAIN);
    let r = v
        .resolve(&g, question("n600", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Bogus, "600 iterations");
    assert_eq!(
        r.ede,
        wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS,
        "SERVFAIL because of the count says so"
    );
}

/// REQ: DNS-011 (T9.16) — RFC 8198: after one signed NXDOMAIN, another name in the same range is
/// answered from the cached NSEC records: no upstream query, counted as synthesized, NXDOMAIN
/// with AD.
#[tokio::test]
async fn dns_011_offline_aggressive_nsec() {
    let (v, g, asked, stats, _dir) = setup(true).await;
    let budget = Duration::from_secs(5);
    let r = v
        .resolve(&g, question("zz-one", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NXDOMAIN);
    let before = asked.load(Ordering::Relaxed);
    let r = v
        .resolve(&g, question("zz-two", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN)
    );
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());
    assert_eq!(
        asked.load(Ordering::Relaxed),
        before,
        "answered without asking upstream"
    );
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 1);
    // Switched off: it asks.
    let (v, g, asked, stats, _dir2) = setup(true).await;
    let v = v.with_aggressive_nsec(false);
    v.resolve(&g, question("zz-one", rtype::A), budget, true, false)
        .await
        .unwrap();
    let before = asked.load(Ordering::Relaxed);
    v.resolve(&g, question("zz-two", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert!(asked.load(Ordering::Relaxed) > before);
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0);
}

/// REQ: DNS-907 (T40.6) — an NSEC3-signed root, and the names that are in one span of its chain.
async fn nsec3_setup(
    cfg: Nsec3Cfg,
) -> (
    Validator,
    Arc<Group>,
    Arc<AtomicUsize>,
    Arc<Stats>,
    tempfile::TempDir,
    Nsec3Fix,
) {
    let z = zone_with(Some(cfg));
    let fix = z.nsec3.clone().unwrap();
    let (v, g, asked, stats, dir) = setup_zone(true, Arc::new(z)).await;
    (v, g, asked, stats, dir, fix)
}

/// REQ: DNS-011 (fork #346) — an NSEC3-signed root for the unsigned delegation `-u.z.`; with
/// `ns_servfail`, the library can't prove the zone unsigned itself and the validator's own proof
/// (`walk_zones`) must.
fn delegation_zone(cfg: Nsec3Cfg, ns_servfail: bool) -> Arc<Zone> {
    let z = zone_with(Some(cfg));
    z.ns_servfail.store(ns_servfail, Ordering::Relaxed);
    Arc::new(z)
}

fn nsec3_cfg(iterations: u16, opt_out: bool) -> Nsec3Cfg {
    Nsec3Cfg {
        iterations,
        salt: vec![0x12, 0x34],
        opt_out,
        omit_delegations: opt_out,
        omit_signed_child: false,
    }
}

/// REQ: DNS-907 (T40.6) — RFC 8198 with NSEC3: after one signed NXDOMAIN from a zone signed with
/// NSEC3 (salted, 3 iterations), another name in the same span is answered from the cached
/// records with the closest encloser proof, signed, with AD and no upstream query; a name in
/// another span asks; a NODATA at an existing name is made for another type of the name.
#[tokio::test]
async fn dns_907_offline_aggressive_nsec3() {
    let (v, g, asked, stats, _dir, fix) = nsec3_setup(nsec3_cfg(3, false)).await;
    let budget = Duration::from_secs(5);
    let q1 = n("zz-one.z.");
    let r = v
        .resolve(&g, question("zz-one.z", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN),
        "the NSEC3 denial validates"
    );
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0);
    let before = asked.load(Ordering::Relaxed);
    let same = fix.name_like(&q1, false);
    let r = v
        .resolve(&g, question(&same, rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN)
    );
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());
    assert_eq!(
        asked.load(Ordering::Relaxed),
        before,
        "answered without asking upstream"
    );
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 1);
    // The answer carries its proof: the SOA and NSEC3 records with signatures.
    let m = Message::from_vec(&r.bytes).unwrap();
    let kinds: Vec<RecordType> = m.authorities.iter().map(Record::record_type).collect();
    assert!(kinds.contains(&RecordType::SOA));
    let proof = kinds.iter().filter(|t| **t == RecordType::NSEC3).count();
    assert!(proof >= 2, "closest encloser, next closer and wildcard");
    assert_eq!(
        kinds.iter().filter(|t| **t == RecordType::RRSIG).count(),
        proof + 1
    );
    // Another span: it asks.
    let other = fix.name_like(&q1, true);
    let r = v
        .resolve(&g, question(&other, rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NXDOMAIN);
    assert!(asked.load(Ordering::Relaxed) > before, "asked upstream");
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 1);
    // NODATA: a. has no AAAA; once asked, its TXT is answered from the same record.
    let r = v
        .resolve(&g, question("a.z", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NOERROR)
    );
    let before = asked.load(Ordering::Relaxed);
    let r = v
        .resolve(&g, question("a.z", rtype::TXT), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NOERROR)
    );
    assert_eq!(asked.load(Ordering::Relaxed), before, "NODATA from cache");
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 2);
    // The type that exists is not denied.
    let r = v
        .resolve(&g, question("a.z", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NOERROR);
    assert!(asked.load(Ordering::Relaxed) > before);
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 2);
    // Flushing the ranges drops the NSEC3 ones too.
    v.flush_ranges();
    let before = asked.load(Ordering::Relaxed);
    v.resolve(&g, question(&same, rtype::A), budget, true, false)
        .await
        .unwrap();
    assert!(asked.load(Ordering::Relaxed) > before);
}

/// REQ: DNS-907 (T40.6) — an opt-out span doesn't deny: with every NSEC3 record flagged opt-out
/// (and the unsigned delegation `u.` left out of the chain), a second name in the span of the
/// first is asked of the upstream, never answered from the cache.
#[tokio::test]
async fn dns_907_offline_nsec3_opt_out_span_is_not_used() {
    let (v, g, asked, stats, _dir, fix) = nsec3_setup(nsec3_cfg(3, true)).await;
    let budget = Duration::from_secs(5);
    // A name whose next closer proof uses the span that covers the unsigned delegation `u.z.`
    // (left out of the chain), so that span is cached by the first answer.
    let u = n("u.z.");
    let want = fix.covering(&fix.hash(&u)).clone();
    let first = (0..10_000)
        .map(|i| format!("zz-{i}.z"))
        .find(|l| *fix.covering(&fix.hash(&n(&format!("{l}.")))) == want)
        .unwrap();
    let r = v
        .resolve(&g, question(&first, rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes)),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN),
        "the opt-out denial validates"
    );
    assert!(v.nsec3_range_count() > 0, "the cache learned the ranges");
    // The delegation itself and a name below it are asked, never denied from the span.
    for name in ["u.z", "www.u.z"] {
        let before = asked.load(Ordering::Relaxed);
        v.resolve(&g, question(name, rtype::A), budget, true, false)
            .await
            .unwrap();
        assert!(
            asked.load(Ordering::Relaxed) > before,
            "{name} asked upstream"
        );
    }
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0);
}

/// REQ: DNS-907 (T40.6) — records that hash with more iterations than the soft limit (60 > 50)
/// are never cached: the answer is insecure (EDE 27) and a second name in the span asks again.
#[tokio::test]
async fn dns_907_offline_nsec3_over_the_limit_is_never_cached() {
    let (v, g, asked, stats, _dir, fix) = nsec3_setup(nsec3_cfg(60, false)).await;
    let budget = Duration::from_secs(5);
    let q1 = n("zz-one.z.");
    let r = v
        .resolve(&g, question("zz-one.z", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Insecure);
    let same = fix.name_like(&q1, false);
    let before = asked.load(Ordering::Relaxed);
    v.resolve(&g, question(&same, rtype::A), budget, true, false)
        .await
        .unwrap();
    assert!(asked.load(Ordering::Relaxed) > before, "asked upstream");
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0);
}

/// REQ: DNS-905 (T40.4) — a flush drops the cached NSEC ranges: a name in the same range is
/// then asked of the upstream again, not answered NXDOMAIN from the old proof.
#[tokio::test]
async fn dns_905_flush_ranges_stops_synthesis() {
    let (v, g, asked, stats, _dir) = setup(true).await;
    let budget = Duration::from_secs(5);
    v.resolve(&g, question("zz-one", rtype::A), budget, true, false)
        .await
        .unwrap();
    v.flush_ranges();
    let before = asked.load(Ordering::Relaxed);
    v.resolve(&g, question("zz-two", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert!(
        asked.load(Ordering::Relaxed) > before,
        "asked upstream again"
    );
    assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0);
}

/// REQ: DNS-011 — with the real root's anchors (not the test key), the test root's answers
/// can't be proven: bogus.
#[tokio::test]
async fn dns_011_offline_wrong_anchor_is_bogus() {
    let (v, g, _, _, _dir) = setup(false).await;
    let r = v
        .resolve(
            &g,
            question("a", rtype::A),
            Duration::from_secs(5),
            true,
            false,
        )
        .await
        .unwrap();
    assert_ne!(r.verdict, Verdict::Secure);
}

/// REQ: DNS-011 (fork #362) — a label that starts with a hyphen (legal in DNS, RFC 2181
/// section 11; only hostname rules forbid it), holds a byte outside hostname syntax, or holds a
/// dot, is validated like any other: a signed NXDOMAIN, not an early error that the pipeline
/// reported as SERVFAIL with EDE 22 "no upstream answered". Each name gets a fresh validator (an
/// empty NSEC cache, RFC 8198) and must reach the upstream itself.
#[tokio::test]
async fn dns_011_offline_leading_hyphen_label_validates() {
    let budget = Duration::from_secs(5);
    let z = Arc::new(zone());
    for name in ["-x", "-abc123", "x\\032y", "x\\.y"] {
        // A fresh validator, group and server per name (the zone is shared).
        let (v, g, asked, stats, _dir) = setup_zone(true, Arc::clone(&z)).await;
        let r = v
            .resolve(&g, question(name, rtype::A), budget, true, false)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            (r.verdict, rcode(&r.bytes)),
            (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN),
            "{name}"
        );
        assert!(asked.load(Ordering::Relaxed) > 0, "{name}: asked upstream");
        assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0, "{name}");
    }
}

/// REQ: DNS-011 (fork #362 review) — names of several labels whose labels start with a hyphen or
/// hold a dot, under a signed delegation (`z.`, NSEC3) and under an unsigned one (`-u.z.`, whose
/// own label starts with a hyphen; its DS denied by a matching NSEC3 record that shows the cut).
/// Signed: a secure denial, asked of the upstream by a fresh validator. Unsigned: insecure, an
/// answer to serve, never bogus.
#[tokio::test]
async fn dns_011_offline_multi_label_names_under_delegations() {
    let budget = Duration::from_secs(5);
    let signed = Arc::new(zone_with(Some(nsec3_cfg(3, false))));
    for name in ["-x.a.z", "x\\.y.a.z", "-x.zz.z", "-x.-y.a.z", "x\\.-u.z"] {
        let (v, g, asked, stats, _dir) = setup_zone(true, Arc::clone(&signed)).await;
        let r = v
            .resolve(&g, question(name, rtype::A), budget, true, false)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            (r.verdict, rcode(&r.bytes)),
            (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN),
            "{name}"
        );
        assert!(asked.load(Ordering::Relaxed) > 0, "{name}: asked upstream");
        assert_eq!(stats.synthesized.load(Ordering::Relaxed), 0, "{name}");
    }
    // Without and with the library's own proof failing (then the validator's walk proves the
    // zone `-u.z.` unsigned from the matching NSEC3 record that shows the cut, and remembers that
    // zone only).
    for ns_servfail in [false, true] {
        let fixture = delegation_zone(nsec3_cfg(3, false), ns_servfail);
        for (name, rt, answered) in [
            ("www.-u.z", rtype::A, true),
            ("-w.www.-u.z", rtype::A, true),
            ("x\\.y.www.-u.z", rtype::A, false),
            ("-u.z", rtype::SOA, true),
        ] {
            let (v, g, asked, stats, _dir) = setup_zone(true, Arc::clone(&fixture)).await;
            let r = v
                .resolve(&g, question(name, rt), budget, true, false)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(r.verdict, Verdict::Insecure, "{name} ({ns_servfail})");
            // Insecure without bytes: the pipeline fetches the answer unvalidated, which only
            // happens after the library failed and the walk proved the zone unsigned. Either
            // way the answer that would be served is checked.
            let (bytes, fetched) = served(&r, &g, &question(name, rt)).await;
            assert!(!fetched || ns_servfail, "{name}: validated bytes to serve");
            if !fetched {
                assert!(
                    !wrendns_proto::Header::parse(&bytes).unwrap().flags.ad(),
                    "{name}: insecure, no AD"
                );
            }
            assert_eq!(rcode(&bytes), wrendns_proto::rcode::NOERROR, "{name}");
            let m = Message::from_vec(&bytes).unwrap();
            assert_eq!(!m.answers.is_empty(), answered, "{name} ({ns_servfail})");
            if answered {
                assert!(
                    m.answers.iter().all(|a| a.name == n(&format!("{name}."))),
                    "{name} ({ns_servfail}): the answer is for the name asked"
                );
            }
            assert!(asked.load(Ordering::Relaxed) > 0, "{name}: asked upstream");
            assert_eq!(stats.bogus.load(Ordering::Relaxed), 0, "{name}");
            if ns_servfail {
                assert!(
                    v.proven_unsigned("-u.z"),
                    "{name}: the walk proved -u.z. unsigned"
                );
                assert_eq!(v.proven_unsigned_count(), 1, "{name}: and nothing else");
            }
        }
    }
}

/// REQ: DNS-011 — the answer the pipeline serves for a verdict: the validated bytes, or, for a
/// verdict without any (a zone proven unsigned, T10.9), what it fetches unvalidated from the
/// group (`Pipeline::validated`, which clears AD on it). `true` when fetched. An empty answer is a
/// failure here, never passed over: there must be something to serve.
async fn served(r: &Validated, g: &Group, q: &Question) -> (Vec<u8>, bool) {
    if !r.bytes.is_empty() {
        return (r.bytes.clone(), false);
    }
    // Insecure without bytes: the unvalidated fetch must answer.
    let a = g.resolve(*q, Duration::from_secs(5)).await.unwrap();
    assert!(!a.bytes.is_empty(), "the unvalidated fetch is an answer");
    (a.bytes, true)
}

/// REQ: DNS-011 (fork #346; RFC 5155 §8.9 and §6, RFC 6840 §4.4) — `z.` (NSEC3, every record
/// opt-out) delegates `-u.z.` without a DS and without an NSEC3 record of its own: the DS is
/// denied by the closest encloser proof whose next closer span has the opt-out flag. Answers in
/// `-u.z.` are insecure (served, no AD), not bogus with "RRSIGs missing"; the proof walks to the
/// zone `-u.z.` (its label starts with a hyphen) and remembers that zone and nothing else. A name
/// in `z.` whose label holds a dot (`x\.-u.z`, two labels) is not under `-u.z.`: still validated.
#[tokio::test]
async fn dns_011_offline_nsec3_opt_out_delegation_is_insecure() {
    let budget = Duration::from_secs(5);
    for ns_servfail in [false, true] {
        let fixture = delegation_zone(nsec3_cfg(3, true), ns_servfail);
        for (name, rt) in [
            ("www.-u.z", rtype::A),
            ("-w.www.-u.z", rtype::A),
            ("-u.z", rtype::SOA),
        ] {
            let (v, g, _, stats, _dir) = setup_zone(true, Arc::clone(&fixture)).await;
            let r = v
                .resolve(&g, question(name, rt), budget, true, false)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(r.verdict, Verdict::Insecure, "{name} ({ns_servfail})");
            assert_eq!(r.ede, 0, "{name}");
            assert_ne!(r.bytes.len(), 0, "{name}: an answer to serve");
            assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NOERROR, "{name}");
            assert!(
                !wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad(),
                "{name}"
            );
            assert_eq!(stats.bogus.load(Ordering::Relaxed), 0, "{name}");
            if ns_servfail {
                assert!(
                    v.proven_unsigned("-u.z"),
                    "{name}: the walk proved -u.z. unsigned"
                );
                assert_eq!(v.proven_unsigned_count(), 1, "{name}: and nothing else");
                // A later name below it is known unsigned without another proof.
                let r = v
                    .resolve(
                        &g,
                        question("-later.www.-u.z", rtype::A),
                        budget,
                        true,
                        false,
                    )
                    .await
                    .unwrap();
                assert_eq!(r.verdict, Verdict::Insecure);
            }
            // The escaped-dot name in `z.` itself is validated, not taken as inside `-u.z.`.
            let r = v
                .resolve(&g, question("x\\.-u.z", rtype::A), budget, true, false)
                .await
                .unwrap();
            assert_ne!(
                r.bytes.len(),
                0,
                "x\\.-u.z: validated, not fetched as unsigned"
            );
            assert_eq!(rcode(&r.bytes), wrendns_proto::rcode::NXDOMAIN);
            assert_eq!(r.verdict, Verdict::Secure, "x\\.-u.z");
        }
    }
}

/// REQ: DNS-011 (fork #346) — the same delegation, left out of a chain whose records are not
/// opt-out: the span then proves `-u.z.` doesn't exist, not that it is unsigned, so unsigned
/// answers for names below it stay bogus and no zone is remembered as unsigned.
#[tokio::test]
async fn dns_011_offline_nsec3_span_without_opt_out_is_not_insecure() {
    let budget = Duration::from_secs(5);
    for ns_servfail in [false, true] {
        let cfg = Nsec3Cfg {
            omit_delegations: true,
            ..nsec3_cfg(3, false)
        };
        let (v, g, _, stats, _dir) = setup_zone(true, delegation_zone(cfg, ns_servfail)).await;
        let r = v
            .resolve(&g, question("www.-u.z", rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Bogus, "({ns_servfail})");
        assert_eq!(stats.insecure.load(Ordering::Relaxed), 0);
        assert_eq!(v.proven_unsigned_count(), 0);
    }
}

/// REQ: DNS-011 (fork #346) — an opt-out DS denial whose NSEC3 records come unsigned (forged, or
/// stripped on the way) proves nothing: answers below the delegation stay bogus.
#[tokio::test]
async fn dns_011_offline_forged_opt_out_denial_is_bogus() {
    let budget = Duration::from_secs(5);
    for ns_servfail in [false, true] {
        let z = zone_with(Some(nsec3_cfg(3, true)));
        z.forge_ds_denial.store(true, Ordering::Relaxed);
        z.ns_servfail.store(ns_servfail, Ordering::Relaxed);
        let (v, g, _, stats, _dir) = setup_zone(true, Arc::new(z)).await;
        let r = v
            .resolve(&g, question("www.-u.z", rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Bogus, "({ns_servfail})");
        assert_eq!(stats.insecure.load(Ordering::Relaxed), 0);
        assert_eq!(v.proven_unsigned_count(), 0);
    }
}

/// REQ: DNS-011 (fork #346) — a child with a DS under an opt-out parent (`s.z.` in `z.`) is on
/// the secure path; and when an attacker strips its signatures and answers its DS question with
/// real, signed opt-out records of the parent (a span that doesn't hold it), the answer stays
/// bogus: an opt-out record never proves anything for a name that has a DS.
#[tokio::test]
async fn dns_011_offline_opt_out_never_downgrades_a_signed_child() {
    let budget = Duration::from_secs(5);
    let z = Arc::new(zone_with(Some(nsec3_cfg(3, true))));
    let (v, g, _, _, _dir) = setup_zone(true, Arc::clone(&z)).await;
    let r = v
        .resolve(&g, question("www.s.z", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Secure, "www.s.z. A, signed by s.z.");
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());

    z.forge_signed_child.store(true, Ordering::Relaxed);
    let (v, g, _, stats, _dir2) = setup_zone(true, Arc::clone(&z)).await;
    for round in 1..=2 {
        let r = v
            .resolve(&g, question("www.s.z", rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(
            r.verdict,
            Verdict::Bogus,
            "stripped signatures (question {round})"
        );
    }
    assert_eq!(stats.insecure.load(Ordering::Relaxed), 0);
    assert_eq!(v.proven_unsigned_count(), 0);
}

/// REQ: DNS-011 (fork #346 review; RFC 5155 §6 and §8.9) — the opt-out bit, on its own, decides
/// whether a covering span proves a delegation unsigned. Two chains of `z.` that differ only in
/// that bit both leave the signed child `s.z.` out (`omit_signed_child`), so the replayed span
/// really covers its name; the library can't settle the zone itself (its NS questions fail), so
/// the validator's walk judges the replayed DS denial. Without the bit, the span proves that
/// `s.z.` doesn't exist, not that it is unsigned: bogus, nothing remembered (the library already
/// calls that denial bogus, so `ds_signed` gets an error and never reaches `opt_out_denies_ds`;
/// that function's own opt-out and span checks, without the library in front, are in the unit
/// test `dns_011_opt_out_ds_denial_conditions`). With it, the same denial is a secure NODATA,
/// `opt_out_denies_ds` accepts it and the walk takes `s.z.` as unsigned (fails if that function
/// is switched off). A zone that leaves a delegation with a DS out of its chain breaks RFC 5155
/// §7.1; a correct one gives it its own record, which
/// `dns_011_offline_opt_out_never_downgrades_a_signed_child` replays against.
#[tokio::test]
async fn dns_011_offline_only_the_opt_out_bit_turns_a_covering_span_into_a_proof() {
    let budget = Duration::from_secs(5);
    for opt_out in [false, true] {
        let cfg = Nsec3Cfg {
            iterations: 3,
            salt: vec![0x12, 0x34],
            opt_out,
            omit_delegations: false,
            omit_signed_child: true,
        };
        let z = zone_with(Some(cfg));
        z.forge_signed_child.store(true, Ordering::Relaxed);
        z.ns_servfail.store(true, Ordering::Relaxed);
        let (v, g, _, stats, _dir) = setup_zone(true, Arc::new(z)).await;
        let r = v
            .resolve(&g, question("www.s.z", rtype::A), budget, true, false)
            .await
            .unwrap();
        if opt_out {
            assert_eq!(r.verdict, Verdict::Insecure, "opt-out span");
            assert!(v.proven_unsigned("s.z"), "the walk proved s.z. unsigned");
            assert_eq!(v.proven_unsigned_count(), 1);
        } else {
            assert_eq!(r.verdict, Verdict::Bogus, "span without opt-out");
            assert_eq!(stats.insecure.load(Ordering::Relaxed), 0);
            assert_eq!(v.proven_unsigned_count(), 0);
        }
    }
}

/// REQ: DNS-011 (fork #346 review; RFC 9276 §3.2 and §6) — a DS denial the library can only
/// call insecure because its NSEC3 records hash with more iterations than the soft limit
/// (60 > 50) proves nothing about a zone cut. A spoofed, unsigned answer inside the signed `z.`
/// with a forged SOA (`b.a.z.`, whose genuine DS NODATA hashes with 60 iterations) stays bogus,
/// and `b.a.z.` is never remembered as unsigned. The same chain at 3 iterations is the control.
#[tokio::test]
async fn dns_011_offline_high_iteration_ds_denial_proves_no_unsigned_zone() {
    let budget = Duration::from_secs(5);
    for iterations in [3, 60] {
        let z = Arc::new(zone_with(Some(nsec3_cfg(iterations, false))));
        let (v, g, _, _, _dir) = setup_zone(true, Arc::clone(&z)).await;
        let r = v
            .resolve(&g, question("b.a.z", rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(
            r.verdict,
            Verdict::Secure,
            "b.a.z. A, signed ({iterations})"
        );

        z.forge.store(true, Ordering::Relaxed);
        let (v, g, _, stats, _dir2) = setup_zone(true, Arc::clone(&z)).await;
        for round in 1..=2 {
            let r = v
                .resolve(&g, question("b.a.z", rtype::A), budget, true, false)
                .await
                .unwrap();
            assert_eq!(
                r.verdict,
                Verdict::Bogus,
                "forged answer in z. at {iterations} iterations (question {round})"
            );
        }
        assert_eq!(stats.insecure.load(Ordering::Relaxed), 0, "{iterations}");
        assert_eq!(v.proven_unsigned_count(), 0, "{iterations}");
    }
}

/// REQ: DNS-011 (T10.9, ADR-098) — an answer in a zone delegated without a DS, reached through
/// a CNAME, is insecure (served, no AD), not bogus. Real resolvers answer the validator's DS
/// question about a CNAME's owner with the CNAME, as the fake root does.
#[tokio::test]
async fn dns_011_offline_unsigned_zone_through_cname_is_insecure() {
    let (v, g, _, stats, _dir) = setup(true).await;
    let budget = Duration::from_secs(5);
    let r = v
        .resolve(&g, question("www.u", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        r.verdict,
        Verdict::Insecure,
        "www.u. A (CNAME into the unsigned zone)"
    );
    assert_ne!(r.bytes.len(), 0, "an answer to serve");
    assert!(!wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());
    let r = v
        .resolve(&g, question("cdn.u", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Insecure, "cdn.u. A");
    // The signed root is unaffected: a forged signature is still bogus.
    let r = v
        .resolve(&g, question("bad", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Bogus);
    assert_eq!(
        stats.bogus.load(Ordering::Relaxed),
        1,
        "only the forged signature"
    );
}

/// REQ: DNS-011 (ADR-098) — a spoofed, unsigned answer for a name inside the signed root
/// stays bogus even when the spoofer also forges an SOA for it. The root's secure denial of a
/// DS at `b.a.` proves there is no DS there, not that `b.a.` is a zone cut (its NSEC has no
/// NS), so the unsigned-zone proof must not accept it, and must not remember `b.a.` as an
/// unsigned zone for the questions that follow.
#[tokio::test]
async fn dns_011_offline_forged_apex_inside_signed_zone_stays_bogus() {
    let z = Arc::new(zone());
    let budget = Duration::from_secs(5);
    let (v, g, _, _, _dir) = setup_zone(true, Arc::clone(&z)).await;
    let r = v
        .resolve(&g, question("b.a", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Secure, "b.a. A, signed");

    z.forge.store(true, Ordering::Relaxed);
    let (v, g, _, stats, _dir2) = setup_zone(true, Arc::clone(&z)).await;
    for round in 1..=2 {
        let r = v
            .resolve(&g, question("b.a", rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(
            r.verdict,
            Verdict::Bogus,
            "an unsigned answer inside the signed root (question {round})"
        );
    }
    assert_eq!(
        stats.insecure.load(Ordering::Relaxed),
        0,
        "never judged insecure"
    );
}

/// REQ: DNS-906 (T40.5) - a validator that follows the anchors with RFC 5011 validates from the
/// rollover's trusted set (no file), and a reading of the fixture root's DNSKEY set through the
/// upstream group, signed by that key, changes nothing and is recorded. A set no trusted key
/// signed is refused.
#[tokio::test]
async fn dns_906_offline_validator_follows_the_rollover_set() {
    use wrendns_upstream::rfc5011::{KeyEntry, KeyState, Mode, Rollover};
    let z = Arc::new(zone());
    let asked = Arc::new(AtomicUsize::new(0));
    let addr = serve(Arc::clone(&z), Arc::clone(&asked)).await;
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    let up = Upstream::build(
        1,
        "root",
        ep,
        &UpstreamOptions::default(),
        &TlsOptions::default(),
    )
    .unwrap();
    let group = Arc::new(Group::new(
        "default",
        vec![Arc::new(up)],
        Strategy::Failover,
    ));
    let key = |bytes: &[u8]| KeyEntry {
        algorithm: 15,
        flags: 257,
        public: bytes.to_vec(),
        state: KeyState::Valid,
        since: 0,
    };
    let rollover = Arc::new(Rollover::from_keys(vec![key(&z.key[4..])]));
    let v = Validator::new(&[], Arc::new(Stats::default())).with_rollover(&rollover);
    assert_eq!(rollover.mode(), Mode::Following);
    let budget = Duration::from_secs(5);
    let r = v
        .resolve(&group, question("a", rtype::A), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        r.verdict,
        Verdict::Secure,
        "validated from the rollover's keys"
    );

    // A reading of the root's keys: the set is signed by the trusted key, nothing changes.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let changes = rollover.read_through(&group, budget, now).await.unwrap();
    assert!(changes.is_empty(), "{changes:?}");
    let st = rollover.status();
    assert_eq!(st.last_reading, Some(now));
    assert_eq!(st.anchors.len(), 1);
    assert_eq!(st.anchors[0].state, KeyState::Valid);

    // With a different trusted key the same answer authenticates nothing.
    let other = Arc::new(Rollover::from_keys(vec![key(&[7u8; 32])]));
    let e = other.read_through(&group, budget, now).await.unwrap_err();
    assert!(e.contains("no trusted key"), "{e}");
    assert!(other.status().last_error.is_some());
}

/// REQ: DNS-011 (#400) — signed CNAME chains ending in authenticated NSEC/NSEC3 NODATA or
/// NXDOMAIN validate as Secure with AD=1 (cross-zone `PayPal` case, same-zone, and multi-hop).
#[tokio::test]
async fn dns_011_offline_signed_cname_authenticated_nodata_and_nxdomain() {
    let (v, g, _, _, _dir, _fix) = nsec3_setup(nsec3_cfg(0, false)).await;
    let budget = Duration::from_secs(5);

    // Cross-zone signed CNAME (z. -> s.z.) ending in signed NSEC NODATA for AAAA (PayPal shape).
    for qname in ["cn-cross.z", "cn-same.s.z", "cn-hop1.z"] {
        let r = v
            .resolve(&g, question(qname, rtype::AAAA), budget, true, false)
            .await
            .unwrap();
        assert_eq!(
            (r.verdict, rcode(&r.bytes), r.ede),
            (Verdict::Secure, wrendns_proto::rcode::NOERROR, 0),
            "{qname} AAAA"
        );
        assert!(
            wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad(),
            "{qname} AAAA sets AD"
        );
        // The positive A lookup across the same chain still validates as Secure.
        let r_a = v
            .resolve(&g, question(qname, rtype::A), budget, true, false)
            .await
            .unwrap();
        assert_eq!(r_a.verdict, Verdict::Secure, "{qname} A");
    }

    // Signed CNAME ending in signed NSEC3 NODATA.
    let r = v
        .resolve(&g, question("cn-nsec3.z", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes), r.ede),
        (Verdict::Secure, wrendns_proto::rcode::NOERROR, 0),
        "cn-nsec3.z AAAA"
    );
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());

    // Signed CNAME ending in signed NSEC NXDOMAIN.
    let r = v
        .resolve(&g, question("cn-nx.z", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes), r.ede),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN, 0),
        "cn-nx.z AAAA"
    );
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());

    // Signed CNAME ending in signed NSEC3 NXDOMAIN.
    let r = v
        .resolve(
            &g,
            question("cn-nsec3-nx.z", rtype::AAAA),
            budget,
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (r.verdict, rcode(&r.bytes), r.ede),
        (Verdict::Secure, wrendns_proto::rcode::NXDOMAIN, 0),
        "cn-nsec3-nx.z AAAA"
    );
    assert!(wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());
}

/// REQ: DNS-011 (#400) — fail-closed checks on CNAME chains: bogus bitmap, wrong-zone SOA,
/// stripped authority, CNAME loop, and unsigned CNAME/target boundaries.
#[tokio::test]
async fn dns_011_offline_cname_denial_fails_closed_and_tracks_unsigned() {
    let (v, g, _, _, _dir, _fix) = nsec3_setup(nsec3_cfg(0, false)).await;
    let budget = Duration::from_secs(5);

    for qname in [
        "cn-bad-bmp.z",
        "cn-wrong-soa.z",
        "cn-stripped.z",
        "cn-loop1.z",
    ] {
        let r = v
            .resolve(&g, question(qname, rtype::AAAA), budget, true, false)
            .await
            .unwrap();
        assert_eq!(r.verdict, Verdict::Bogus, "{qname} AAAA must be Bogus");
        assert_eq!(r.ede, wrendns_proto::ede::DNSSEC_BOGUS, "{qname} EDE 6");
    }

    // Signed CNAME pointing into unsigned zone u. -> Insecure (never Secure / AD=1).
    let r = v
        .resolve(&g, question("cn-to-u.z", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Insecure, "cn-to-u.z AAAA");
    assert!(!wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());

    // Unsigned CNAME pointing to signed target with valid NSEC NODATA -> Insecure (AD=0).
    let r = v
        .resolve(&g, question("u-to-sz.u", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Insecure, "u-to-sz.u AAAA");
    assert!(!wrendns_proto::Header::parse(&r.bytes).unwrap().flags.ad());

    // Unsigned CNAME pointing to signed target whose NSEC bitmap contains AAAA -> Bogus (must not
    // be rescued to Insecure via the CNAME owner's unsigned zone alone).
    let r = v
        .resolve(&g, question("u-to-bad.u", rtype::AAAA), budget, true, false)
        .await
        .unwrap();
    assert_eq!(r.verdict, Verdict::Bogus, "u-to-bad.u AAAA");
}
