//! REQ: DNS-011 (T9.16) — RFC 8198: aggressive use of DNSSEC-validated NSEC records.
//!
//! A validated, secure negative answer proves more than its own question: each NSEC record
//! says that no name exists between its owner and the next name (and which types its owner
//! has). Those ranges are kept, with the zone's SOA and every signature, and a later question
//! that falls inside one is answered here, without asking upstream:
//! - **NXDOMAIN** when the name is covered and so is the wildcard at its closest encloser
//!   (RFC 4035 §5.4); both NSEC records go into the answer.
//! - **NODATA** when an NSEC owned by the name lacks the type and CNAME (and isn't a
//!   delegation, unless the question is DS; a DS question is answered only from the parent's
//!   side, never from the NSEC at a zone's own apex, ADR-1145).
//!
//! Not answered here, so the question goes upstream: a name with names below it (it exists).
//!
//! Only NSEC (not NSEC3, whose hashed ranges need the zone's parameters for every lookup), and
//! only records the validator proved secure, signed by the zone whose SOA came with them.
//! Entries live for the smaller of the NSEC TTL and the SOA's negative TTL (RFC 8198 §5.4).
//! The cache is per upstream group and bounded; it's consulted on cache misses only.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use hickory_net::proto::dnssec::Proof;
use hickory_net::proto::dnssec::rdata::DNSSECRData;
use hickory_net::proto::op::{Message, ResponseCode};
use hickory_net::proto::rr::{Name, RData, Record, RecordType};

/// Ranges kept per upstream group at most; past it, the ones expiring first go.
const MAX_RANGES: usize = 20_000;
/// Zones (their SOA records) kept per upstream group at most.
const MAX_ZONES: usize = 2_000;

/// One NSEC range: no name exists strictly between its owner and `next`.
#[derive(Debug, Clone)]
struct Range {
    next: Name,
    /// The zone that signed it (its apex).
    zone: Name,
    types: Vec<RecordType>,
    /// The NSEC record and its signatures.
    records: Vec<Record>,
    expires: Instant,
}

/// A zone's SOA and its signatures (the authority of a synthesized answer).
#[derive(Debug, Clone)]
struct Soa {
    records: Vec<Record>,
    expires: Instant,
}

/// What a synthesized answer says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denial {
    NxDomain,
    NoData,
}

/// A synthesized negative answer: its rcode and its authority section (SOA, NSEC records,
/// signatures), with TTLs counted down.
#[derive(Debug, Clone)]
pub(crate) struct Synth {
    pub(crate) denial: Denial,
    pub(crate) authorities: Vec<Record>,
}

/// The validated NSEC ranges of one upstream group.
#[derive(Debug, Default)]
pub(crate) struct Ranges {
    by_owner: BTreeMap<Name, Range>,
    soas: HashMap<Name, Soa>,
}

fn rrsigs(m: &Message, owner: &Name, covered: RecordType) -> Vec<Record> {
    m.authorities
        .iter()
        .filter(|r| {
            r.name == *owner
                && matches!(&r.data, RData::DNSSEC(DNSSECRData::RRSIG(s)) if s.input().type_covered == covered)
        })
        .cloned()
        .collect()
}

fn signer(sigs: &[Record]) -> Option<Name> {
    sigs.iter().find_map(|r| match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s.input().signer_name.clone()),
        _ => None,
    })
}

/// The longest common ancestor of `a` and `b` (case-insensitive).
fn common_ancestor(a: &Name, b: &Name) -> Name {
    let n = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
        .count();
    a.trim_to(n)
}

impl Range {
    /// An NS without an SOA: a delegation point, so names below belong to another zone.
    fn delegation(&self) -> bool {
        self.types.contains(&RecordType::NS) && !self.types.contains(&RecordType::SOA)
    }

    /// Whether `q` (greater than `owner`) is strictly between `owner` and `next`. The last NSEC
    /// of a zone points back at the apex: it covers everything after its owner.
    ///
    /// REQ: DNS-011 (ADR-1145; upstream 07054cce2) — a name with names below it is not covered:
    /// the chain has no NSEC for a name that only has names below it (an empty non-terminal),
    /// and such a name exists. It sorts before the first name below it, which is where the
    /// range ends.
    fn covers(&self, owner: &Name, q: &Name) -> bool {
        q > owner
            && (*q < self.next || self.next == self.zone)
            && self.zone.zone_of(q)
            && (self.next == self.zone || !q.zone_of(&self.next))
    }
}

impl Ranges {
    /// REQ: DNS-011 (T9.16) — keeps the NSEC records of `m`, a validated negative answer.
    /// Records the validator didn't prove secure, or that another zone signed, are skipped.
    pub(crate) fn learn(&mut self, m: &Message, now: Instant) {
        let negative = m.answers.is_empty()
            && matches!(
                m.metadata.response_code,
                ResponseCode::NXDomain | ResponseCode::NoError
            );
        if !negative {
            return;
        }
        let Some(soa) = m
            .authorities
            .iter()
            .find(|r| r.record_type() == RecordType::SOA && r.proof == Proof::Secure)
        else {
            return;
        };
        let RData::SOA(s) = &soa.data else {
            return;
        };
        let zone = soa.name.clone();
        let negative_ttl = soa.ttl.min(s.minimum);
        if negative_ttl == 0 {
            return;
        }
        let mut learned = false;
        for r in &m.authorities {
            let RData::DNSSEC(DNSSECRData::NSEC(n)) = &r.data else {
                continue;
            };
            if r.proof != Proof::Secure || !zone.zone_of(&r.name) {
                continue;
            }
            // REQ: DNS-011 (ADR-1145; upstream 07054cce2) — only signatures the validator proved
            // secure are kept with a range.
            let mut sigs = rrsigs(m, &r.name, RecordType::NSEC);
            sigs.retain(|s| s.proof == Proof::Secure);
            if signer(&sigs).as_ref() != Some(&zone) {
                continue;
            }
            let ttl = r.ttl.min(negative_ttl);
            let mut records = vec![r.clone()];
            records.extend(sigs);
            self.by_owner.insert(
                r.name.clone(),
                Range {
                    next: n.next_domain_name().clone(),
                    zone: zone.clone(),
                    types: n.type_bit_maps().collect(),
                    records,
                    expires: now + Duration::from_secs(u64::from(ttl)),
                },
            );
            learned = true;
        }
        if learned {
            let mut records = vec![soa.clone()];
            records.extend(rrsigs(m, &zone, RecordType::SOA));
            self.soas.insert(
                zone,
                Soa {
                    records,
                    expires: now + Duration::from_secs(u64::from(negative_ttl)),
                },
            );
            self.trim(now);
        }
    }

    /// The range whose owner is the greatest name not after `q`, if it hasn't expired.
    fn find(&self, q: &Name, now: Instant) -> Option<(&Name, &Range)> {
        self.by_owner
            .range(..=q.clone())
            .next_back()
            .filter(|(_, r)| r.expires > now)
    }

    /// REQ: DNS-011 (T9.16) — a negative answer for `q`/`qtype` proven by cached ranges, or
    /// `None` when they don't prove one (then the question goes upstream as usual).
    pub(crate) fn synthesize(&self, q: &Name, qtype: RecordType, now: Instant) -> Option<Synth> {
        // ANY lists every type; a cached range can't say what the zone would answer (on main
        // since DNS-907; backported for 1.0.1 with ADR-1145's tests).
        if qtype == RecordType::ANY {
            return None;
        }
        let (owner, range) = self.find(q, now)?;
        let soa = self.soas.get(&range.zone).filter(|s| s.expires > now)?;
        let mut parts: Vec<(&[Record], Instant)> = vec![(&soa.records, soa.expires)];
        let denial = if owner == q {
            // NODATA (RFC 4035 §3.1.3.1).
            let delegation = range.delegation() && *owner != range.zone;
            // REQ: DNS-011 (ADR-1145; upstream 07054cce2) — whether a name has a DS is the
            // parent's to say (the NSEC at the delegation, in the parent's zone). The NSEC at a
            // zone's own apex (the zone's name, or a bitmap with SOA) lists what the child has.
            let child_side = *owner == range.zone || range.types.contains(&RecordType::SOA);
            if range.types.contains(&qtype)
                || range.types.contains(&RecordType::CNAME)
                || (delegation && qtype != RecordType::DS)
                || (qtype == RecordType::DS && child_side)
            {
                return None;
            }
            parts.push((&range.records, range.expires));
            Denial::NoData
        } else {
            // NXDOMAIN (RFC 4035 §5.4): the name is covered, and so is the wildcard at the
            // closest encloser.
            if !range.covers(owner, q) {
                return None;
            }
            // Below a delegation or a DNAME, names belong elsewhere.
            if owner.zone_of(q) && (range.delegation() || range.types.contains(&RecordType::DNAME))
            {
                return None;
            }
            let a = common_ancestor(q, owner);
            let b = common_ancestor(q, &range.next);
            let encloser = if a.num_labels() >= b.num_labels() {
                a
            } else {
                b
            };
            let wildcard = encloser.prepend_label("*").ok()?;
            let (wowner, wrange) = self.find(&wildcard, now)?;
            if wrange.zone != range.zone || !wrange.covers(wowner, &wildcard) {
                return None;
            }
            parts.push((&range.records, range.expires));
            if wowner != owner {
                parts.push((&wrange.records, wrange.expires));
            }
            Denial::NxDomain
        };
        // Every record counts down to the earliest expiry among them.
        let left = parts
            .iter()
            .map(|(_, e)| e.saturating_duration_since(now).as_secs())
            .min()
            .unwrap_or(0);
        let left = u32::try_from(left).unwrap_or(u32::MAX).max(1);
        let authorities = parts
            .iter()
            .flat_map(|(rs, _)| rs.iter())
            .map(|r| {
                let mut r = r.clone();
                r.ttl = r.ttl.min(left);
                r
            })
            .collect();
        Some(Synth {
            denial,
            authorities,
        })
    }

    /// Drops expired entries, then the soonest-expiring ones past the bounds.
    fn trim(&mut self, now: Instant) {
        if self.by_owner.len() > MAX_RANGES {
            self.by_owner.retain(|_, r| r.expires > now);
        }
        while self.by_owner.len() > MAX_RANGES {
            let Some(k) = self
                .by_owner
                .iter()
                .min_by_key(|(_, r)| r.expires)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.by_owner.remove(&k);
        }
        if self.soas.len() > MAX_ZONES {
            self.soas.retain(|_, s| s.expires > now);
            while self.soas.len() > MAX_ZONES {
                let Some(k) = self
                    .soas
                    .iter()
                    .min_by_key(|(_, s)| s.expires)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.soas.remove(&k);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_owner.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_net::proto::dnssec::rdata::{NSEC, RRSIG};
    use hickory_net::proto::dnssec::{Algorithm, rdata::sig::SigInput};
    use hickory_net::proto::rr::SerialNumber;
    use hickory_net::proto::rr::rdata::SOA;

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn sig(owner: &str, covered: RecordType, signer: &str) -> Record {
        let input = SigInput {
            type_covered: covered,
            algorithm: Algorithm::ED25519,
            num_labels: 1,
            original_ttl: 86_400,
            sig_expiration: SerialNumber::new(u32::MAX),
            sig_inception: SerialNumber::new(0),
            key_tag: 1,
            signer_name: n(signer),
        };
        let mut r = Record::from_rdata(
            n(owner),
            86_400,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64]))),
        );
        r.proof = Proof::Secure;
        r
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType], ttl: u32) -> Record {
        let mut r = Record::from_rdata(
            n(owner),
            ttl,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n(next), types.iter().copied()))),
        );
        r.proof = Proof::Secure;
        r
    }

    /// A secure denial from `zone` with these NSEC records.
    fn denial(zone: &str, rcode: ResponseCode, nsecs: &[Record]) -> Message {
        let mut m = Message::response(0, hickory_net::proto::op::OpCode::Query);
        m.metadata.response_code = rcode;
        let mut soa = Record::from_rdata(
            n(zone),
            86_400,
            RData::SOA(SOA::new(n("a.ns."), n("h.ns."), 1, 1, 1, 1, 3600)),
        );
        soa.proof = Proof::Secure;
        m.add_authority(soa);
        m.add_authority(sig(zone, RecordType::SOA, zone));
        for r in nsecs {
            m.add_authority(r.clone());
            m.add_authority(sig(&r.name.to_ascii(), RecordType::NSEC, zone));
        }
        m
    }

    /// REQ: DNS-011 (T9.16) — the root's NXDOMAIN for one made-up TLD proves the next: the
    /// name and the root wildcard are both covered; the answer carries both NSEC records,
    /// their signatures, and the SOA, with the negative TTL.
    #[test]
    fn dns_011_rfc8198_nxdomain_from_cached_ranges() {
        let t0 = Instant::now();
        let mut r = Ranges::default();
        let m = denial(
            ".",
            ResponseCode::NXDomain,
            &[
                nsec(
                    "zw.",
                    ".",
                    &[
                        RecordType::NS,
                        RecordType::DS,
                        RecordType::RRSIG,
                        RecordType::NSEC,
                    ],
                    86_400,
                ),
                nsec(
                    ".",
                    "aaa.",
                    &[
                        RecordType::NS,
                        RecordType::SOA,
                        RecordType::RRSIG,
                        RecordType::NSEC,
                        RecordType::DNSKEY,
                    ],
                    86_400,
                ),
            ],
        );
        r.learn(&m, t0);
        assert_eq!(r.len(), 2);
        let s = r
            .synthesize(&n("zz-wrendns-2."), RecordType::A, t0)
            .expect("proven");
        assert_eq!(s.denial, Denial::NxDomain);
        let types: Vec<RecordType> = s.authorities.iter().map(Record::record_type).collect();
        assert_eq!(types.iter().filter(|t| **t == RecordType::NSEC).count(), 2);
        assert_eq!(types.iter().filter(|t| **t == RecordType::RRSIG).count(), 3);
        assert!(
            s.authorities.iter().all(|x| x.ttl <= 3600),
            "negative TTL caps all"
        );
        // Expired: nothing.
        assert!(
            r.synthesize(
                &n("zz-wrendns-2."),
                RecordType::A,
                t0 + Duration::from_secs(3601)
            )
            .is_none()
        );
    }

    /// REQ: DNS-011 (T9.16) — what isn't proven goes upstream: a name below a delegation the
    /// range starts at, an existing name's other type with CNAME, a missing wildcard proof,
    /// another zone's signature, an insecure record.
    #[test]
    fn dns_011_rfc8198_only_what_is_proven() {
        let t0 = Instant::now();
        let mut r = Ranges::default();
        r.learn(
            &denial(
                ".",
                ResponseCode::NXDomain,
                &[nsec(
                    "com.",
                    "commbank.",
                    &[
                        RecordType::NS,
                        RecordType::DS,
                        RecordType::RRSIG,
                        RecordType::NSEC,
                    ],
                    86_400,
                )],
            ),
            t0,
        );
        // Inside com.'s span but below the delegation: com's own zone decides.
        assert!(
            r.synthesize(&n("nothing-here.com."), RecordType::A, t0)
                .is_none()
        );
        // Covered, but no NSEC proves the root wildcard absent.
        assert!(r.synthesize(&n("comm."), RecordType::A, t0).is_none());

        let mut r = Ranges::default();
        r.learn(
            &denial(
                "example.",
                ResponseCode::NoError,
                &[nsec(
                    "www.example.",
                    "zzz.example.",
                    &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
                    600,
                )],
            ),
            t0,
        );
        let s = r
            .synthesize(&n("www.example."), RecordType::AAAA, t0)
            .expect("NODATA");
        assert_eq!(s.denial, Denial::NoData);
        assert!(
            r.synthesize(&n("www.example."), RecordType::A, t0)
                .is_none(),
            "the type exists"
        );

        // Signed by another zone, or not proven secure: not learned.
        let mut r = Ranges::default();
        let mut m = denial("example.", ResponseCode::NoError, &[]);
        m.add_authority(nsec("a.example.", "b.example.", &[RecordType::A], 600));
        m.add_authority(sig("a.example.", RecordType::NSEC, "other."));
        let mut insecure = nsec("c.example.", "d.example.", &[RecordType::A], 600);
        insecure.proof = Proof::Insecure;
        m.add_authority(insecure);
        m.add_authority(sig("c.example.", RecordType::NSEC, "example."));
        r.learn(&m, t0);
        assert_eq!(r.len(), 0);
    }

    const NSEC_APEX_TYPES: [RecordType; 5] = [
        RecordType::SOA,
        RecordType::NS,
        RecordType::DNSKEY,
        RecordType::RRSIG,
        RecordType::NSEC,
    ];

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — the NSEC at a zone's own apex says what that zone has,
    /// not what its parent has at the delegation: a DS question is not answered from it, while
    /// every other type still is.
    #[test]
    fn dns_011_a_ds_question_is_not_answered_from_the_childs_apex_nsec() {
        let t0 = Instant::now();
        let mut r = Ranges::default();
        r.learn(
            &denial(
                "sub.example.",
                ResponseCode::NoError,
                &[nsec(
                    "sub.example.",
                    "www.sub.example.",
                    &NSEC_APEX_TYPES,
                    600,
                )],
            ),
            t0,
        );
        assert!(
            r.synthesize(&n("sub.example."), RecordType::DS, t0)
                .is_none(),
            "a DS question goes to the parent's side"
        );
        let s = r
            .synthesize(&n("sub.example."), RecordType::TXT, t0)
            .expect("the apex lacks TXT");
        assert_eq!(s.denial, Denial::NoData);
    }

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — a DS question is answered from the parent's NSEC at the
    /// delegation when its bitmap has no DS, and not when it lists one. The parent's entry for a
    /// name that the child's apex NSEC replaced (the same owner) is a miss, not a wrong answer.
    #[test]
    fn dns_011_a_ds_question_is_answered_from_the_parents_delegation_nsec() {
        let t0 = Instant::now();
        let deleg = |types: &[RecordType]| {
            denial(
                "example.",
                ResponseCode::NoError,
                &[nsec("sub.example.", "tt.example.", types, 600)],
            )
        };
        let mut r = Ranges::default();
        r.learn(
            &deleg(&[RecordType::NS, RecordType::RRSIG, RecordType::NSEC]),
            t0,
        );
        let s = r
            .synthesize(&n("sub.example."), RecordType::DS, t0)
            .expect("an unsigned delegation: no DS");
        assert_eq!(s.denial, Denial::NoData);
        assert!(
            r.synthesize(&n("sub.example."), RecordType::A, t0)
                .is_none(),
            "any other type belongs to the child"
        );

        let mut r = Ranges::default();
        r.learn(
            &deleg(&[
                RecordType::NS,
                RecordType::DS,
                RecordType::RRSIG,
                RecordType::NSEC,
            ]),
            t0,
        );
        assert!(
            r.synthesize(&n("sub.example."), RecordType::DS, t0)
                .is_none()
        );

        // The child's apex NSEC learned later takes the owner's place: still no DS answer.
        let mut r = Ranges::default();
        r.learn(
            &deleg(&[RecordType::NS, RecordType::RRSIG, RecordType::NSEC]),
            t0,
        );
        r.learn(
            &denial(
                "sub.example.",
                ResponseCode::NoError,
                &[nsec(
                    "sub.example.",
                    "www.sub.example.",
                    &NSEC_APEX_TYPES,
                    600,
                )],
            ),
            t0,
        );
        assert!(
            r.synthesize(&n("sub.example."), RecordType::DS, t0)
                .is_none()
        );
    }

    /// An NSEC chain with names of an example zone: the apex covering the wildcard, and an
    /// `_sip._tcp` name with the empty non-terminal `_tcp` above it, and a last one that wraps.
    fn zone_with_empty_non_terminals(t0: Instant) -> Ranges {
        let mut r = Ranges::default();
        r.learn(
            &denial(
                "example.com.",
                ResponseCode::NXDomain,
                &[
                    nsec("example.com.", "_dmarc.example.com.", &NSEC_APEX_TYPES, 600),
                    nsec(
                        "_dmarc.example.com.",
                        "_sip._tcp.example.com.",
                        &[RecordType::TXT, RecordType::RRSIG, RecordType::NSEC],
                        600,
                    ),
                    nsec(
                        "_sip._tcp.example.com.",
                        "x.example.com.",
                        &[RecordType::SRV, RecordType::RRSIG, RecordType::NSEC],
                        600,
                    ),
                    nsec(
                        "x.example.com.",
                        "_sip._tcp.x.example.com.",
                        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
                        600,
                    ),
                    nsec(
                        "_sip._tcp.x.example.com.",
                        "zzz.example.com.",
                        &[RecordType::SRV, RecordType::RRSIG, RecordType::NSEC],
                        600,
                    ),
                    nsec(
                        "zzz.example.com.",
                        "example.com.",
                        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
                        600,
                    ),
                ],
            ),
            t0,
        );
        r
    }

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — a name that has names below it exists even though no NSEC
    /// is at it: it is not proven absent (depth 1 and depth 2), and goes upstream.
    #[test]
    fn dns_011_an_empty_non_terminal_is_not_denied() {
        let t0 = Instant::now();
        let r = zone_with_empty_non_terminals(t0);
        for q in ["_tcp.example.com.", "_tcp.x.example.com."] {
            for qtype in [RecordType::A, RecordType::SRV, RecordType::TXT] {
                assert!(
                    r.synthesize(&n(q), qtype, t0).is_none(),
                    "{q} {qtype} exists, with names below it"
                );
            }
        }
    }

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — names that are not ancestors of the range's next name
    /// still get the NXDOMAIN, also in the same zone as an empty non-terminal, and after the
    /// zone's last NSEC, which wraps to the apex.
    #[test]
    fn dns_011_a_missing_name_is_still_denied_beside_empty_non_terminals() {
        let t0 = Instant::now();
        let r = zone_with_empty_non_terminals(t0);
        for q in [
            "_aaa.example.com.",
            "_dmarc2.example.com.",
            "_sip._udp.example.com.",
            "zzzz.example.com.",
        ] {
            let s = r
                .synthesize(&n(q), RecordType::A, t0)
                .unwrap_or_else(|| panic!("{q} is proven absent"));
            assert_eq!(s.denial, Denial::NxDomain, "{q}");
        }
    }

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — a question for every type at once (ANY) is never
    /// answered from a range, at a name with an NSEC or at a missing one.
    #[test]
    fn dns_011_an_any_question_is_not_answered_from_a_range() {
        let t0 = Instant::now();
        let r = zone_with_empty_non_terminals(t0);
        assert!(
            r.synthesize(&n("zzz.example.com."), RecordType::ANY, t0)
                .is_none()
        );
        assert!(
            r.synthesize(&n("_aaa.example.com."), RecordType::ANY, t0)
                .is_none()
        );
        assert!(
            r.synthesize(&n("zzz.example.com."), RecordType::AAAA, t0)
                .is_some(),
            "a type is still answered"
        );
    }

    /// REQ: DNS-011 (upstream 07054cce2, ADR-1145) — a signature the validator did not prove secure is not a
    /// signature of the range: the NSEC record is not kept with it.
    #[test]
    fn dns_011_a_signature_that_is_not_secure_is_not_kept() {
        let t0 = Instant::now();
        let mut r = Ranges::default();
        let mut m = denial("example.", ResponseCode::NoError, &[]);
        m.add_authority(nsec("a.example.", "b.example.", &[RecordType::A], 600));
        let mut s = sig("a.example.", RecordType::NSEC, "example.");
        s.proof = Proof::Indeterminate;
        m.add_authority(s);
        r.learn(&m, t0);
        assert_eq!(r.len(), 0);
    }
}
