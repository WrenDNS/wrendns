// SPDX-License-Identifier: AGPL-3.0-or-later
// The signed test root, its fake upstream and the setup shared by the offline DNSSEC test
// binaries (`dnssec_offline.rs`, `dnssec_offline_timing.rs`), which `include!` this file.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use hickory_net::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_net::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_net::proto::dnssec::{Algorithm, DigestType, Nsec3HashAlgorithm};
use hickory_net::proto::dnssec::{DnssecSigner, PublicKey as _, SigningKey};
use hickory_net::proto::op::{Message, OpCode, ResponseCode};
use hickory_net::proto::rr::rdata::{A, CNAME, NS, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use tokio::net::UdpSocket;
use wrendns_proto::{NameBuf, rtype};
use wrendns_upstream::dnssec::{Stats, Validated, Validator, Verdict};
use wrendns_upstream::{
    Endpoint, Group, Question, Strategy, TlsOptions, Upstream, UpstreamOptions,
};

/// A name from presentation form, label by label (hickory's own parser refuses names such as
/// `-u.z.`, legal in DNS).
fn n(s: &str) -> Name {
    Name::from_labels(NameBuf::from_presentation(s).unwrap().labels()).unwrap()
}

/// The signed test root: record sets with their signatures, by (owner, type).
struct Zone {
    sets: BTreeMap<(Name, RecordType), Vec<Record>>,
    /// T10.9 — the unsigned zone `u.`, delegated from the root without a DS.
    plain: BTreeMap<(Name, RecordType), Vec<Record>>,
    /// The DNSKEY's RDATA, for the anchors file.
    key: Vec<u8>,
    /// ADR-098 — spoof `b.a.` (and `b.a.z.` in the NSEC3 child `z.`): answer its A and SOA
    /// unsigned (an attacker's forgery for a name inside a signed zone, with a made-up SOA so
    /// that it looks like a zone apex).
    forge: AtomicBool,
    /// NFR-004 — milliseconds every answer is held back (a slow upstream).
    lag_ms: AtomicU64,
    /// REQ: DNS-907 (T40.6) — set when the root is signed with an NSEC3 chain instead of NSEC.
    nsec3: Option<Nsec3Fix>,
    /// REQ: DNS-011 (fork #346) — the DS denials of the unsigned delegations of `z.` come with
    /// their NSEC3 records unsigned (a forgery).
    forge_ds_denial: AtomicBool,
    /// REQ: DNS-011 (fork #346) — spoof the signed child `s.z.`: `www.s.z.` A without its
    /// signature, and the DS question for `s.z.` denied with real, signed records of `z.`: its
    /// apex's and the one whose span is nearest below the hash of `s.z.` (all an attacker can
    /// replay). That span ends at `s.z.`'s own record, so it doesn't cover the name, unless the
    /// chain leaves `s.z.` out (`omit_signed_child`).
    forge_signed_child: AtomicBool,
    /// REQ: DNS-011 (fork #346) — NS questions in `-u.z.` (and `s.z.`) get SERVFAIL, as some
    /// real unsigned zones' servers give (seen for `score.senderscore.com` through a recursive
    /// upstream): the validator library then can't tell the zone is unsigned and calls its
    /// answers bogus, and only the unsigned-zone proof (`walk_zones`) can rescue them.
    ns_servfail: AtomicBool,
    /// REQ: DNS-011 (#400) — signed CNAME chain + target NSEC records (kept separate from `sets`
    /// so existing NSEC/NSEC3 tests see their exact original chains).
    cname_sets: BTreeMap<(Name, RecordType), Vec<Record>>,
}

/// REQ: DNS-907 (T40.6) — the hash parameters of an NSEC3-signed test root.
#[derive(Clone)]
struct Nsec3Cfg {
    iterations: u16,
    salt: Vec<u8>,
    /// Every NSEC3 record carries the opt-out flag.
    opt_out: bool,
    /// The unsigned delegations (`u.z.`, `-u.z.`) have no NSEC3 record of their own: their DS
    /// is denied by the span that covers them (with `opt_out`, an opt-out denial).
    omit_delegations: bool,
    /// The signed delegation `s.z.` (it has a DS) has no NSEC3 record of its own either, so a
    /// span covers its name. RFC 5155 §7.1 forbids that; it is here so that a replayed span
    /// can cover a name with a DS, and a test can tell the opt-out bit apart from the rest.
    omit_signed_child: bool,
}

/// The names of the NSEC3 root and what exists at each (the chain is made from them).
const NSEC3_NAMES: [(&str, &[RecordType]); 7] = [
    (
        "z.",
        &[
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::DNSKEY,
        ],
    ),
    ("a.z.", &[RecordType::A, RecordType::RRSIG]),
    ("b.a.z.", &[RecordType::A, RecordType::RRSIG]),
    ("bad.z.", &[RecordType::A, RecordType::RRSIG]),
    ("u.z.", &[RecordType::NS]),
    // REQ: DNS-011 (fork #346) — an unsigned delegation whose label starts with a hyphen (it
    // has data: the zone below), and a signed delegation with a DS (the zone `s.z.`).
    ("-u.z.", &[RecordType::NS]),
    ("s.z.", &[RecordType::NS, RecordType::DS, RecordType::RRSIG]),
];

/// The unsigned delegations of `z.` (an NS and nothing else).
fn unsigned_delegation(name: &Name) -> bool {
    NSEC3_NAMES
        .iter()
        .any(|(nm, types)| *types == [RecordType::NS] && n(nm) == *name)
}

/// The apexes of the unsigned zones the fake server answers for.
const PLAIN_APEXES: [&str; 2] = ["u.", "-u.z."];

/// The chain: NSEC3 owner hashes, sorted, with the owner names of their records.
#[derive(Clone)]
struct Nsec3Fix {
    cfg: Nsec3Cfg,
    chain: Vec<(Vec<u8>, Name)>,
}

impl Nsec3Fix {
    fn hash(&self, name: &Name) -> Vec<u8> {
        Nsec3HashAlgorithm::SHA1
            .hash(&self.cfg.salt, name, self.cfg.iterations)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// The record owner whose hash is `h`.
    fn matching(&self, h: &[u8]) -> Option<&Name> {
        self.chain.iter().find(|(o, _)| o == h).map(|(_, n)| n)
    }

    /// The record owner whose span covers `h`: the greatest hash below it, or the last one.
    fn covering(&self, h: &[u8]) -> &Name {
        let (_, name) = self
            .chain
            .iter()
            .rev()
            .find(|(o, _)| o.as_slice() < h)
            .unwrap_or_else(|| self.chain.last().unwrap());
        name
    }

    /// A one-label name under `z.` (without the final dot) whose next closer proof uses the
    /// same covering record as `like` (or, with `other`, one that is neither that record nor the
    /// one that covers the wildcard `*.z.` or the apex's own, which the proof for `like` caches
    /// as well).
    fn name_like(&self, like: &Name, other: bool) -> String {
        let want = self.covering(&self.hash(like)).clone();
        let wild = self.covering(&self.hash(&n("*.z."))).clone();
        (0..10_000)
            .map(|i| format!("zz-{i}.z"))
            .find(|l| {
                let q = n(&format!("{l}."));
                let c = self.covering(&self.hash(&q));
                let cached =
                    *c == want || *c == wild || Some(c) == self.matching(&self.hash(&n("z.")));
                (cached != other) && q != *like
            })
            .unwrap()
    }
}

/// REQ: DNS-902 — iteration counts of the NSEC3 fixtures: above the soft limit (50) and the
/// default of hickory (100), and above the hard limit (500).
const NSEC3_ITERATIONS: [u16; 2] = [60, 600];

/// The NSEC3 owner name that matches the root for `iterations` (empty salt, SHA-1).
fn nsec3_owner(iterations: u16) -> Name {
    let hash = Nsec3HashAlgorithm::SHA1
        .hash(&[], &n("."), iterations)
        .unwrap();
    hash_owner(hash.as_ref(), "")
}

/// The NSEC3 owner name under `zone` (the root when empty) for a hash (base32hex).
fn hash_owner(hash: &[u8], zone: &str) -> Name {
    const T: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut label = String::new();
    for chunk in hash.chunks(5) {
        let mut block = [0u8; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let v = u64::from_be_bytes(block);
        for i in 0..(chunk.len() * 8).div_ceil(5) {
            label.push(char::from(
                T[usize::try_from((v >> (35 - 5 * i)) & 31).unwrap()],
            ));
        }
    }
    n(&format!("{label}.{zone}"))
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let v = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(
                    T[usize::try_from((v >> (18 - 6 * i)) & 63).unwrap()],
                ));
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn zone() -> Zone {
    zone_with(None)
}

fn zone_with(nsec3_cfg: Option<Nsec3Cfg>) -> Zone {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let public = key.to_public_key().unwrap();
    let dnskey = DNSKEY::new(true, true, false, public.clone());
    let signer = DnssecSigner::new(
        dnskey.clone(),
        Box::new(key),
        n("."),
        Duration::from_hours(24),
    );
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let ttl = 3600;
    let soa = SOA::new(
        n("a.root-servers.test."),
        n("nstld.test."),
        1,
        1800,
        900,
        604_800,
        600,
    );
    let rrsets: Vec<(Name, Vec<RData>)> = vec![
        (n("."), vec![RData::SOA(soa.clone())]),
        (n("."), vec![RData::NS(NS(n("ns.a.")))]),
        (
            n("."),
            vec![RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone()))],
        ),
        (
            n("."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("a."),
                [
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                    RecordType::DNSKEY,
                ],
            )))],
        ),
        (n("a."), vec![RData::A(A::new(192, 0, 2, 1))]),
        (
            n("a."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("b.a."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ),
        // An ordinary name inside the root (not a zone cut): its NSEC has no NS.
        (n("b.a."), vec![RData::A(A::new(192, 0, 2, 7))]),
        (
            n("b.a."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("bad."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ),
        (n("bad."), vec![RData::A(A::new(192, 0, 2, 66))]),
        (
            n("bad."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("u."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ),
        // T10.9 — `u.` is delegated without a DS: the NSEC proves NS and no DS.
        (
            n("u."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("."),
                [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ),
    ];
    // REQ: DNS-902 (RFC 9276) — `n<iterations>.` is a name denied by one signed NSEC3 record
    // (matching the root) that hashes with that many iterations.
    let mut rrsets = rrsets;
    for iterations in NSEC3_ITERATIONS {
        rrsets.push((
            nsec3_owner(iterations),
            vec![RData::DNSSEC(DNSSECRData::NSEC3(
                NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    false,
                    iterations,
                    Vec::new(),
                    vec![0xff; 20],
                    [
                        RecordType::NS,
                        RecordType::SOA,
                        RecordType::RRSIG,
                        RecordType::DNSKEY,
                    ],
                )
                .unwrap(),
            ))],
        ));
    }
    // REQ: DNS-907 (T40.6) — the secure child zone `z.`, signed with NSEC3 (hickory's NSEC3
    // validation asserts, in debug builds, that the zone is not the root): a second key, a DS
    // for it in the root, the root's NSEC chain with the delegation, and a signed NSEC3 chain
    // over the names of `z.` that exist.
    let mut nsec3_fix = None;
    let mut child_signer = None;
    let mut grandchild_signer = None;
    if let Some(cfg) = nsec3_cfg {
        let ckey =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let cdnskey = DNSKEY::new(true, true, false, ckey.to_public_key().unwrap());
        let ds = DS::new(
            cdnskey.calculate_key_tag().unwrap(),
            Algorithm::ED25519,
            DigestType::SHA256,
            cdnskey
                .to_digest(&n("z."), DigestType::SHA256)
                .unwrap()
                .as_ref()
                .to_vec(),
        );
        child_signer = Some(DnssecSigner::new(
            cdnskey.clone(),
            Box::new(ckey),
            n("z."),
            Duration::from_hours(24),
        ));
        // The root's NSEC chain: u. now points at z., which points back at the root.
        rrsets.retain(|(o, d)| {
            !(*o == n("u.") && matches!(d[0], RData::DNSSEC(DNSSECRData::NSEC(_))))
        });
        rrsets.push((
            n("u."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("z."),
                [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        rrsets.push((
            n("z."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("."),
                [
                    RecordType::NS,
                    RecordType::DS,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            )))],
        ));
        rrsets.push((n("z."), vec![RData::DNSSEC(DNSSECRData::DS(ds))]));
        rrsets.push((
            n("z."),
            vec![RData::SOA(SOA::new(
                n("ns.a.z."),
                n("admin.z."),
                1,
                1800,
                900,
                604_800,
                600,
            ))],
        ));
        rrsets.push((n("z."), vec![RData::NS(NS(n("ns.a.z.")))]));
        rrsets.push((n("z."), vec![RData::DNSSEC(DNSSECRData::DNSKEY(cdnskey))]));
        rrsets.push((n("a.z."), vec![RData::A(A::new(192, 0, 2, 1))]));
        rrsets.push((n("b.a.z."), vec![RData::A(A::new(192, 0, 2, 7))]));
        rrsets.push((n("bad.z."), vec![RData::A(A::new(192, 0, 2, 66))]));
        // REQ: DNS-011 (fork #346) — `s.z.`, a signed zone delegated from `z.` with a DS: its key,
        // the DS (signed by `z.`), its SOA, NS and one address.
        let skey =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let sdnskey = DNSKEY::new(true, true, false, skey.to_public_key().unwrap());
        rrsets.push((
            n("s.z."),
            vec![RData::DNSSEC(DNSSECRData::DS(DS::new(
                sdnskey.calculate_key_tag().unwrap(),
                Algorithm::ED25519,
                DigestType::SHA256,
                sdnskey
                    .to_digest(&n("s.z."), DigestType::SHA256)
                    .unwrap()
                    .as_ref()
                    .to_vec(),
            )))],
        ));
        rrsets.push((
            n("s.z."),
            vec![RData::DNSSEC(DNSSECRData::DNSKEY(sdnskey.clone()))],
        ));
        rrsets.push((
            n("s.z."),
            vec![RData::SOA(SOA::new(
                n("ns.s.z."),
                n("admin.s.z."),
                1,
                1800,
                900,
                604_800,
                600,
            ))],
        ));
        rrsets.push((n("s.z."), vec![RData::NS(NS(n("ns.s.z.")))]));
        rrsets.push((n("www.s.z."), vec![RData::A(A::new(192, 0, 2, 90))]));
        grandchild_signer = Some(DnssecSigner::new(
            sdnskey,
            Box::new(skey),
            n("s.z."),
            Duration::from_hours(24),
        ));
        let mut fix = Nsec3Fix {
            cfg: cfg.clone(),
            chain: Vec::new(),
        };
        let mut hashed: Vec<(Vec<u8>, &[RecordType])> = NSEC3_NAMES
            .iter()
            .filter(|(nm, _)| !(cfg.omit_delegations && unsigned_delegation(&n(nm))))
            .filter(|(nm, _)| !(cfg.omit_signed_child && *nm == "s.z."))
            .map(|(nm, types)| (fix.hash(&n(nm)), *types))
            .collect();
        hashed.sort();
        for (i, (h, types)) in hashed.iter().enumerate() {
            let next = hashed[(i + 1) % hashed.len()].0.clone();
            let owner = hash_owner(h, "z.");
            rrsets.push((
                owner.clone(),
                vec![RData::DNSSEC(DNSSECRData::NSEC3(
                    NSEC3::try_new(
                        Nsec3HashAlgorithm::SHA1,
                        cfg.opt_out,
                        cfg.iterations,
                        cfg.salt.clone(),
                        next,
                        types.iter().copied(),
                    )
                    .unwrap(),
                ))],
            ));
            fix.chain.push((h.clone(), owner));
        }
        nsec3_fix = Some(fix);
    }
    let mut sets = BTreeMap::new();
    for (name, datas) in rrsets {
        let rtype = datas[0].record_type();
        let mut rs = RecordSet::new(name.clone(), rtype, 0);
        let records: Vec<Record> = datas
            .into_iter()
            .map(|d| Record::from_rdata(name.clone(), ttl, d))
            .collect();
        for r in &records {
            rs.insert(r.clone(), 0);
        }
        // Each zone's records are signed by its key (the deepest zone holding the name); a
        // delegation's DS and NSEC at its apex by the parent's.
        let in_zone = |zone: &str| {
            let zone = n(zone);
            zone.zone_of(&name)
                && !(name == zone && matches!(rtype, RecordType::DS | RecordType::NSEC))
        };
        let sg = match (&grandchild_signer, &child_signer) {
            (Some(g), _) if in_zone("s.z.") => g,
            (_, Some(c)) if in_zone("z.") => c,
            _ => &signer,
        };
        let mut sig = RRSIG::from_rrset(&rs, DNSClass::IN, inception, sg).unwrap();
        if name == n("bad.") && rtype == RecordType::A {
            // A forged signature: the record set is bogus.
            let input = sig.input().clone();
            let mut bytes = sig.sig().to_vec();
            bytes[0] ^= 0xff;
            sig = RRSIG::from_sig(input, bytes);
        }
        let mut all = records;
        all.push(Record::from_rdata(
            name.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(sig)),
        ));
        sets.insert((name, rtype), all);
    }
    let mut key_rdata = vec![1u8, 1, 3, 15]; // flags 257, protocol 3, algorithm 15 (Ed25519)
    key_rdata.extend_from_slice(public.public_bytes());
    // The unsigned zone: `www.u.` is a CNAME to `cdn.u.`, which has an address.
    let u_soa = SOA::new(n("ns.u."), n("admin.u."), 1, 1800, 900, 604_800, 300);
    // REQ: DNS-011 (fork #346) — and `-u.z.`, delegated without a DS from `z.` (when `z.` is
    // signed with NSEC3), with names whose labels start with a hyphen.
    let pu_soa = SOA::new(n("ns.-u.z."), n("admin.-u.z."), 1, 1800, 900, 604_800, 300);
    let plain_sets: Vec<(Name, RData)> = vec![
        (n("u."), RData::SOA(u_soa)),
        (n("u."), RData::NS(NS(n("ns.u.")))),
        (n("www.u."), RData::CNAME(CNAME(n("cdn.u.")))),
        (n("cdn.u."), RData::A(A::new(192, 0, 2, 80))),
        (n("-u.z."), RData::SOA(pu_soa)),
        (n("-u.z."), RData::NS(NS(n("ns.-u.z.")))),
        (n("www.-u.z."), RData::A(A::new(192, 0, 2, 81))),
        (n("-w.www.-u.z."), RData::A(A::new(192, 0, 2, 82))),
    ];
    let mut plain = BTreeMap::new();
    for (name, d) in plain_sets {
        let t = d.record_type();
        plain.insert((name.clone(), t), vec![Record::from_rdata(name, ttl, d)]);
    }
    let mut cname_sets = BTreeMap::new();
    if let (Some(cs), Some(gs)) = (&child_signer, &grandchild_signer) {
        let mut add_signed = |name: &str, data: RData, sg: &DnssecSigner| {
            let owner = n(name);
            let rt = data.record_type();
            let rec = Record::from_rdata(owner.clone(), ttl, data);
            let mut rs = RecordSet::new(owner.clone(), rt, 0);
            rs.insert(rec.clone(), 0);
            let sig = RRSIG::from_rrset(&rs, DNSClass::IN, inception, sg).unwrap();
            cname_sets.insert(
                (owner.clone(), rt),
                vec![
                    rec,
                    Record::from_rdata(owner, ttl, RData::DNSSEC(DNSSECRData::RRSIG(sig))),
                ],
            );
        };
        add_signed(
            "s.z.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("www.s.z."),
                [
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                    RecordType::DNSKEY,
                ],
            ))),
            gs,
        );
        add_signed(
            "www.s.z.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("s.z."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ))),
            gs,
        );
        add_signed(
            "badbmp.s.z.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("s.z."),
                [
                    RecordType::A,
                    RecordType::AAAA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ))),
            gs,
        );
        add_signed(
            "cn-same.s.z.",
            RData::CNAME(CNAME(n("www.s.z."))),
            gs,
        );
        add_signed("cn-cross.z.", RData::CNAME(CNAME(n("www.s.z."))), cs);
        add_signed("cn-hop1.z.", RData::CNAME(CNAME(n("cn-hop2.z."))), cs);
        add_signed("cn-hop2.z.", RData::CNAME(CNAME(n("www.s.z."))), cs);
        add_signed("cn-nsec3.z.", RData::CNAME(CNAME(n("a.z."))), cs);
        add_signed("cn-nsec3-nx.z.", RData::CNAME(CNAME(n("zz-nope.z."))), cs);
        add_signed("cn-nx.z.", RData::CNAME(CNAME(n("zz-nope.s.z."))), cs);
        add_signed("cn-bad-bmp.z.", RData::CNAME(CNAME(n("badbmp.s.z."))), cs);
        add_signed("cn-wrong-soa.z.", RData::CNAME(CNAME(n("www.s.z."))), cs);
        add_signed("cn-stripped.z.", RData::CNAME(CNAME(n("www.s.z."))), cs);
        add_signed("cn-to-u.z.", RData::CNAME(CNAME(n("cdn.u."))), cs);
        add_signed("cn-loop1.z.", RData::CNAME(CNAME(n("cn-loop2.z."))), cs);
        add_signed("cn-loop2.z.", RData::CNAME(CNAME(n("cn-loop1.z."))), cs);
    }
    plain.insert(
        (n("u-to-sz.u."), RecordType::CNAME),
        vec![Record::from_rdata(
            n("u-to-sz.u."),
            ttl,
            RData::CNAME(CNAME(n("www.s.z."))),
        )],
    );
    plain.insert(
        (n("u-to-bad.u."), RecordType::CNAME),
        vec![Record::from_rdata(
            n("u-to-bad.u."),
            ttl,
            RData::CNAME(CNAME(n("badbmp.s.z."))),
        )],
    );
    Zone {
        sets,
        plain,
        key: key_rdata,
        forge: AtomicBool::new(false),
        lag_ms: AtomicU64::new(0),
        nsec3: nsec3_fix,
        forge_ds_denial: AtomicBool::new(false),
        forge_signed_child: AtomicBool::new(false),
        ns_servfail: AtomicBool::new(false),
        cname_sets,
    }
}

/// T10.9 — the unsigned zone `name` is in (`u.` or `-u.z.`; the delegation's DS question goes to
/// the parent).
fn plain_apex(qn: &Name, qt: RecordType) -> Option<Name> {
    PLAIN_APEXES
        .iter()
        .map(|a| n(a))
        .find(|apex| (*qn == *apex && qt != RecordType::DS) || (qn != apex && apex.zone_of(qn)))
}

/// T10.9 — an answer from the unsigned zone, chasing a CNAME the way a recursive resolver
/// does (also for a DS question about the CNAME's owner).
fn plain_answer(z: &Zone, m: &mut Message, apex: &Name, qn: &Name, qt: RecordType) {
    let mut name = qn.clone();
    for _ in 0..4 {
        if let Some(rs) = z.plain.get(&(name.clone(), qt)) {
            m.add_answers(rs.clone());
            return;
        }
        let Some(c) = z.plain.get(&(name.clone(), RecordType::CNAME)) else {
            break;
        };
        m.add_answers(c.clone());
        let RData::CNAME(CNAME(target)) = c[0].data.clone() else {
            break;
        };
        name = target;
    }
    if m.answers.is_empty() {
        m.add_authorities(z.plain[&(apex.clone(), RecordType::SOA)].clone());
    }
}

/// REQ: DNS-011 (#400) — answers the signed/unsigned CNAME-chain test cases like a recursive
/// resolver (CNAME chain in Answer, target zone's SOA + NSEC/NSEC3 proof in Authority).
fn answer_cname_case(z: &Zone, m: &mut Message, qn: &Name, qt: RecordType) -> bool {
    let q = qn.to_ascii();
    let cname_rec = |name: &str| z.cname_sets.get(&(n(name), RecordType::CNAME)).cloned();
    let sz_soa = || z.sets[&(n("s.z."), RecordType::SOA)].clone();
    let sz_nsec = |name: &str| z.cname_sets[&(n(name), RecordType::NSEC)].clone();
    let z_soa = || z.sets[&(n("z."), RecordType::SOA)].clone();
    if qt == RecordType::CNAME {
        if let Some(rs) = cname_rec(&q) {
            m.add_answers(rs);
            return true;
        }
        return false;
    }
    if qt == RecordType::A && matches!(q.as_str(), "cn-cross.z." | "cn-same.s.z." | "cn-hop1.z.") {
        if q == "cn-hop1.z." {
            m.add_answers(cname_rec("cn-hop1.z.").unwrap());
            m.add_answers(cname_rec("cn-hop2.z.").unwrap());
        } else {
            m.add_answers(cname_rec(&q).unwrap());
        }
        m.add_answers(z.sets[&(n("www.s.z."), RecordType::A)].clone());
        return true;
    }
    match q.as_str() {
        "cn-cross.z." | "cn-same.s.z." => {
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "cn-hop1.z." => {
            m.add_answers(cname_rec("cn-hop1.z.").unwrap());
            m.add_answers(cname_rec("cn-hop2.z.").unwrap());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "cn-bad-bmp.z." => {
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("badbmp.s.z."));
            true
        }
        "cn-wrong-soa.z." => {
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(z_soa());
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "cn-stripped.z." => {
            m.add_answers(cname_rec(&q).unwrap());
            true
        }
        "cn-nx.z." => {
            m.metadata.response_code = ResponseCode::NXDomain;
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("s.z."));
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "cn-nsec3.z." => {
            let fix = z.nsec3.as_ref().unwrap();
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(z_soa());
            let owner = fix.matching(&fix.hash(&n("a.z."))).unwrap().clone();
            m.add_authorities(z.sets[&(owner, RecordType::NSEC3)].clone());
            true
        }
        "cn-nsec3-nx.z." => {
            let fix = z.nsec3.as_ref().unwrap();
            m.metadata.response_code = ResponseCode::NXDomain;
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(z_soa());
            let target = n("zz-nope.z.");
            let enc = n("z.");
            let mut owners = vec![
                fix.matching(&fix.hash(&enc)).unwrap().clone(),
                fix.covering(&fix.hash(&target)).clone(),
                fix.covering(&fix.hash(&n("*.z."))).clone(),
            ];
            owners.sort();
            owners.dedup();
            for owner in owners {
                m.add_authorities(z.sets[&(owner, RecordType::NSEC3)].clone());
            }
            true
        }
        "cn-to-u.z." => {
            m.add_answers(cname_rec(&q).unwrap());
            m.add_authorities(z.plain[&(n("u."), RecordType::SOA)].clone());
            true
        }
        "cn-loop1.z." => {
            m.add_answers(cname_rec("cn-loop1.z.").unwrap());
            m.add_answers(cname_rec("cn-loop2.z.").unwrap());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "u-to-sz.u." => {
            m.add_answers(z.plain[&(n("u-to-sz.u."), RecordType::CNAME)].clone());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("www.s.z."));
            true
        }
        "u-to-bad.u." => {
            m.add_answers(z.plain[&(n("u-to-bad.u."), RecordType::CNAME)].clone());
            m.add_authorities(sz_soa());
            m.add_authorities(sz_nsec("badbmp.s.z."));
            true
        }
        _ => false,
    }
}

/// The fake root server: answers from the zone (with signatures), NODATA or NXDOMAIN with the
/// SOA and the NSEC records that prove it. Counts the questions it gets.
async fn serve(z: Arc<Zone>, asked: Arc<AtomicUsize>) -> std::net::SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, from)) = s.recv_from(&mut buf).await else {
                return;
            };
            let Ok(q) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(question) = q.queries.first().cloned() else {
                continue;
            };
            asked.fetch_add(1, Ordering::Relaxed);
            let lag = z.lag_ms.load(Ordering::Relaxed);
            if lag > 0 {
                tokio::time::sleep(Duration::from_millis(lag)).await;
            }
            let (qn, qt) = (question.name().clone(), question.query_type());
            let mut m = Message::response(q.metadata.id, OpCode::Query);
            m.metadata.recursion_desired = true;
            m.metadata.recursion_available = true;
            m.add_query(question);
            let authority = |m: &mut Message, owner: &Name| {
                m.add_authorities(z.sets[&(n("."), RecordType::SOA)].clone());
                m.add_authorities(z.sets[&(owner.clone(), RecordType::NSEC)].clone());
            };
            if z.forge.load(Ordering::Relaxed)
                && (qn == n("b.a.") || qn == n("b.a.z."))
                && matches!(qt, RecordType::A | RecordType::SOA)
            {
                let data = if qt == RecordType::A {
                    RData::A(A::new(192, 0, 2, 66))
                } else {
                    RData::SOA(SOA::new(
                        qn.prepend_label("ns").unwrap(),
                        qn.prepend_label("x").unwrap(),
                        1,
                        1800,
                        900,
                        604_800,
                        300,
                    ))
                };
                m.add_answers(vec![Record::from_rdata(qn.clone(), 300, data)]);
            } else if z.forge_signed_child.load(Ordering::Relaxed)
                && qn == n("www.s.z.")
                && qt == RecordType::A
            {
                // REQ: DNS-011 (fork #346) — the spoofed address, its signature stripped.
                let mut rs = z.sets[&(qn.clone(), qt)].clone();
                rs.retain(|r| r.record_type() != RecordType::RRSIG);
                m.add_answers(rs);
            } else if z.ns_servfail.load(Ordering::Relaxed)
                && qt == RecordType::NS
                && (n("-u.z.").zone_of(&qn) || n("s.z.").zone_of(&qn))
            {
                m.metadata.response_code = ResponseCode::ServFail;
            } else if answer_cname_case(&z, &mut m, &qn, qt) {
                // Handled by the #400 CNAME-chain fixture cases.
            } else if let Some(apex) = plain_apex(&qn, qt) {
                plain_answer(&z, &mut m, &apex, &qn, qt);
            } else if z.forge_signed_child.load(Ordering::Relaxed)
                && qn == n("s.z.")
                && qt == RecordType::DS
            {
                // REQ: DNS-011 (fork #346) — the spoofed denial of the signed child's DS: real,
                // signed records of `z.` (its apex's, the closest encloser, and the span nearest
                // below the hash of `s.z.`), NOERROR like a denial.
                let chain = z.nsec3.as_ref().unwrap();
                m.add_authorities(z.sets[&(n("z."), RecordType::SOA)].clone());
                let mut owners = vec![
                    chain.matching(&chain.hash(&n("z."))).unwrap().clone(),
                    chain.covering(&chain.hash(&n("s.z."))).clone(),
                ];
                owners.dedup();
                for o in owners {
                    m.add_authorities(z.sets[&(o, RecordType::NSEC3)].clone());
                }
            } else if let Some(rs) = z.sets.get(&(qn.clone(), qt)) {
                m.add_answers(rs.clone());
            } else if let Some(iterations) = NSEC3_ITERATIONS
                .into_iter()
                .find(|i| qn == n(&format!("n{i}.")))
            {
                // REQ: DNS-902 — NXDOMAIN, the root's SOA and the one NSEC3 record.
                m.metadata.response_code = ResponseCode::NXDomain;
                m.add_authorities(z.sets[&(n("."), RecordType::SOA)].clone());
                m.add_authorities(z.sets[&(nsec3_owner(iterations), RecordType::NSEC3)].clone());
            } else if let Some(f) = z.nsec3.as_ref().filter(|_| n("z.").zone_of(&qn)) {
                // REQ: DNS-907 (T40.6) — the NSEC3 root: NODATA from the record that matches
                // the name, NXDOMAIN with the closest encloser proof (RFC 5155 §7.2).
                m.add_authorities(z.sets[&(n("z."), RecordType::SOA)].clone());
                // REQ: DNS-011 (fork #346) — the DS denial of an unsigned delegation: NOERROR,
                // and with `forge_ds_denial` its NSEC3 records unsigned.
                let ds_denial = qt == RecordType::DS && unsigned_delegation(&qn);
                let strip = ds_denial && z.forge_ds_denial.load(Ordering::Relaxed);
                let set = |owner: &Name| {
                    let mut rs = z.sets[&(owner.clone(), RecordType::NSEC3)].clone();
                    if strip {
                        rs.retain(|r| r.record_type() != RecordType::RRSIG);
                    }
                    rs
                };
                if let Some(o) = f.matching(&f.hash(&qn)) {
                    m.add_authorities(set(o));
                } else {
                    let mut enc = qn.base_name();
                    while f.matching(&f.hash(&enc)).is_none() {
                        enc = enc.base_name();
                    }
                    let next_closer = qn.trim_to(usize::from(enc.num_labels()) + 1);
                    let wildcard = enc.prepend_label("*").unwrap();
                    let mut owners = vec![
                        f.matching(&f.hash(&enc)).unwrap().clone(),
                        f.covering(&f.hash(&next_closer)).clone(),
                    ];
                    if ds_denial {
                        // RFC 5155 §7.2.4: the delegation exists; no wildcard proof.
                    } else {
                        m.metadata.response_code = ResponseCode::NXDomain;
                        owners.push(f.covering(&f.hash(&wildcard)).clone());
                    }
                    owners.dedup();
                    owners.sort();
                    owners.dedup();
                    for o in owners {
                        m.add_authorities(set(&o));
                    }
                }
            } else if z.sets.keys().any(|(o, _)| *o == qn) {
                authority(&mut m, &qn);
            } else {
                // NXDOMAIN: the NSEC covering the name (the greatest owner before it), and the
                // root's own NSEC, which covers the wildcard `*.`.
                m.metadata.response_code = ResponseCode::NXDomain;
                let owners: Vec<&Name> = z
                    .sets
                    .keys()
                    .filter(|(_, t)| *t == RecordType::NSEC)
                    .map(|(o, _)| o)
                    .collect();
                let cover = owners
                    .iter()
                    .filter(|o| ***o < qn)
                    .max()
                    .map_or(n("."), |o| (*o).clone());
                authority(&mut m, &cover);
                if cover != n(".") {
                    m.add_authorities(z.sets[&(n("."), RecordType::NSEC)].clone());
                }
            }
            let mut edns = hickory_net::proto::op::Edns::new();
            edns.set_dnssec_ok(true);
            edns.set_max_payload(4096);
            m.set_edns(edns);
            if let Ok(out) = m.to_vec() {
                let _ = s.send_to(&out, from).await;
            }
        }
    });
    addr
}

fn question(name: &str, qtype: u16) -> Question {
    Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype,
        qclass: 1,
        dnssec_ok: true,
        checking_disabled: false,
        client_subnet: 0,
    }
}

async fn setup(
    anchor: bool,
) -> (
    Validator,
    Arc<Group>,
    Arc<AtomicUsize>,
    Arc<Stats>,
    tempfile::TempDir,
) {
    setup_zone(anchor, Arc::new(zone())).await
}

async fn setup_zone(
    anchor: bool,
    z: Arc<Zone>,
) -> (
    Validator,
    Arc<Group>,
    Arc<AtomicUsize>,
    Arc<Stats>,
    tempfile::TempDir,
) {
    let asked = Arc::new(AtomicUsize::new(0));
    let addr = serve(Arc::clone(&z), Arc::clone(&asked)).await;
    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("root.key");
    std::fs::write(
        &anchors,
        format!(". 3600 IN DNSKEY 257 3 15 {}\n", b64(&z.key[4..])),
    )
    .unwrap();
    let stats = Arc::new(Stats::default());
    let mut v = Validator::new(&[], Arc::clone(&stats));
    if anchor {
        v = v.with_anchors_file(Some(anchors.to_str().unwrap()));
    }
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
    (v, group, asked, stats, dir)
}

fn rcode(bytes: &[u8]) -> u16 {
    wrendns_proto::summarize(bytes).unwrap().rcode
}
