// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — RFC 8020 `harden-below-nxdomain`:
//! a DNSSEC-proven NXDOMAIN for a minimised query ends the iterative walk immediately, while
//! unsigned NXDOMAINs (including empty non-terminals), NSEC3 opt-out spans, NSEC3 records above
//! the soft iteration limit, forged proofs, CNAME chains, NTAs, and validation-off lookups all
//! keep the ADR-074 fallback to the full name.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_net::proto::dnssec::crypto::Ed25519SigningKey;
use hickory_net::proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG};
use hickory_net::proto::dnssec::{
    Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm, SigningKey,
};
use hickory_net::proto::op::{Edns, Message, OpCode, ResponseCode};
use hickory_net::proto::rr::rdata::{A, CNAME, NS, SOA};
use hickory_net::proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType};
use tokio::net::UdpSocket;
use wrendns_proto::{NameBuf, rcode as proto_rcode, rtype};
use wrendns_upstream::dnssec::{Stats, Validator, Verdict};
use wrendns_upstream::{
    Endpoint, Group, Question, Strategy, TlsOptions, Upstream, UpstreamOptions,
};

const ROOT_IP: [u8; 4] = [127, 0, 0, 10];
const CHILD_IP: [u8; 4] = [127, 0, 0, 11];
const PLAIN_IP: [u8; 4] = [127, 0, 0, 12];

fn n(s: &str) -> Name {
    Name::from_labels(NameBuf::from_presentation(s).unwrap().labels()).unwrap()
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

fn sign_sets(
    signer: &DnssecSigner,
    inception: time::OffsetDateTime,
    ttl: u32,
    raw: Vec<(Name, Vec<RData>)>,
) -> BTreeMap<(Name, RecordType), Vec<Record>> {
    let mut map = BTreeMap::new();
    for (owner, items) in raw {
        let rt = items[0].record_type();
        let mut rs = RecordSet::new(owner.clone(), rt, 0);
        let mut out = Vec::with_capacity(items.len() + 1);
        for d in items {
            let rec = Record::from_rdata(owner.clone(), ttl, d);
            rs.insert(rec.clone(), 0);
            out.push(rec);
        }
        let sig = RRSIG::from_rrset(&rs, DNSClass::IN, inception, signer).unwrap();
        out.push(Record::from_rdata(
            owner.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(sig)),
        ));
        map.insert((owner, rt), out);
    }
    map
}

fn tamper_rrsig(records: &mut [Record]) {
    for r in records {
        if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data {
            let mut bad = sig.sig().to_vec();
            if let Some(b) = bad.first_mut() {
                *b ^= 0xff;
            }
            let replaced = RRSIG::from_sig(sig.input().clone(), bad);
            r.data = RData::DNSSEC(DNSSECRData::RRSIG(replaced));
        }
    }
}

#[derive(Clone)]
struct Nsec3Mode {
    iterations: u16,
    chain: Vec<(Vec<u8>, Name)>,
}

impl Nsec3Mode {
    fn hash(&self, name: &Name) -> Vec<u8> {
        Nsec3HashAlgorithm::SHA1
            .hash(&[], name, self.iterations)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn matching(&self, h: &[u8]) -> Option<&Name> {
        self.chain.iter().find(|(o, _)| o == h).map(|(_, n)| n)
    }

    fn covering(&self, h: &[u8]) -> &Name {
        let (_, name) = self
            .chain
            .iter()
            .rev()
            .find(|(o, _)| o.as_slice() < h)
            .unwrap_or_else(|| self.chain.last().unwrap());
        name
    }
}

struct ChildCfg {
    nsec3: Option<(u16, bool)>,
    tamper_nxdomain: AtomicBool,
    signed_ent_nxdomain: AtomicBool,
    alias_nxdomain_quirk: AtomicBool,
}

impl Default for ChildCfg {
    fn default() -> Self {
        Self {
            nsec3: None,
            tamper_nxdomain: AtomicBool::new(false),
            signed_ent_nxdomain: AtomicBool::new(false),
            alias_nxdomain_quirk: AtomicBool::new(false),
        }
    }
}

type QueryLog = Arc<Mutex<Vec<(u8, String, RecordType, bool)>>>;

struct Tree {
    group: Arc<Group>,
    validator: Validator,
    log: QueryLog,
    child_cfg: Arc<ChildCfg>,
    _dir: tempfile::TempDir,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Tree {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn bind_three() -> (u16, UdpSocket, UdpSocket, UdpSocket) {
    loop {
        let s0 = UdpSocket::bind((std::net::Ipv4Addr::from(ROOT_IP), 0))
            .await
            .unwrap();
        let port = s0.local_addr().unwrap().port();
        if let (Ok(s1), Ok(s2)) = (
            UdpSocket::bind((std::net::Ipv4Addr::from(CHILD_IP), port)).await,
            UdpSocket::bind((std::net::Ipv4Addr::from(PLAIN_IP), port)).await,
        ) {
            return (port, s0, s1, s2);
        }
    }
}

fn new_key_signer(zone: Name) -> (DNSKEY, DnssecSigner) {
    let pkcs8 = Ed25519SigningKey::generate_pkcs8().unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
    let public = key.to_public_key().unwrap();
    let dnskey = DNSKEY::new(true, true, false, public);
    let signer = DnssecSigner::new(
        dnskey.clone(),
        Box::new(key),
        zone,
        Duration::from_hours(24),
    );
    (dnskey, signer)
}

fn ds_for(zone: &Name, dnskey: &DNSKEY) -> DS {
    DS::new(
        dnskey.calculate_key_tag().unwrap(),
        Algorithm::ED25519,
        DigestType::SHA256,
        dnskey
            .to_digest(zone, DigestType::SHA256)
            .unwrap()
            .as_ref()
            .to_vec(),
    )
}

fn add_edns(req: &Message, resp: &mut Message) {
    if let Some(ref req_edns) = req.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(req_edns.flags().dnssec_ok);
        resp.set_edns(edns);
    }
}

async fn spawn_tree(nsec3: Option<(u16, bool)>, nta: &[String]) -> Tree {
    let (port, root_sock, child_sock, plain_sock) = bind_three().await;
    let inception = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    let ttl = 3600;

    // 1. Signed root `.`
    let (root_dnskey, root_signer) = new_key_signer(n("."));
    let (child_dnskey, child_signer) = new_key_signer(n("example."));
    let root_key_b64 = {
        use hickory_net::proto::serialize::binary::BinEncodable;
        b64(&root_dnskey.to_bytes().unwrap()[4..])
    };
    let root_sets = Arc::new(sign_sets(
        &root_signer,
        inception,
        ttl,
        vec![
            (
                n("."),
                vec![RData::SOA(SOA::new(
                    n("ns.root-test."),
                    n("admin.root-test."),
                    1,
                    1800,
                    900,
                    604_800,
                    600,
                ))],
            ),
            (n("."), vec![RData::NS(NS(n("ns.root-test.")))]),
            (
                n("."),
                vec![RData::DNSSEC(DNSSECRData::DNSKEY(root_dnskey))],
            ),
            (
                n("."),
                vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    n("example."),
                    [
                        RecordType::NS,
                        RecordType::SOA,
                        RecordType::RRSIG,
                        RecordType::NSEC,
                        RecordType::DNSKEY,
                    ],
                )))],
            ),
            (
                n("example."),
                vec![RData::DNSSEC(DNSSECRData::DS(ds_for(
                    &n("example."),
                    &child_dnskey,
                )))],
            ),
            (
                n("example."),
                vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    n("plain."),
                    [
                        RecordType::NS,
                        RecordType::DS,
                        RecordType::RRSIG,
                        RecordType::NSEC,
                    ],
                )))],
            ),
            // Unsigned delegation `plain.` (NS present, DS absent).
            (
                n("plain."),
                vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    n("."),
                    [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
                )))],
            ),
        ],
    ));

    // 2. Signed child `example.` (NSEC or NSEC3)
    let mut child_raw = vec![
        (
            n("example."),
            vec![RData::SOA(SOA::new(
                n("ns.example."),
                n("admin.example."),
                1,
                1800,
                900,
                604_800,
                600,
            ))],
        ),
        (n("example."), vec![RData::NS(NS(n("ns.example.")))]),
        (
            n("example."),
            vec![RData::DNSSEC(DNSSECRData::DNSKEY(child_dnskey))],
        ),
        (n("a.example."), vec![RData::A(A::new(198, 51, 100, 1))]),
        (
            n("alias.example."),
            vec![RData::CNAME(CNAME(n("missing.example.")))],
        ),
        (
            n("deep.ent.example."),
            vec![RData::A(A::new(198, 51, 100, 42))],
        ),
        (
            n("sub.alias.example."),
            vec![RData::A(A::new(198, 51, 100, 7))],
        ),
        (n("z.example."), vec![RData::A(A::new(198, 51, 100, 8))]),
    ];

    let nsec3_mode = if let Some((iterations, opt_out)) = nsec3 {
        let existing: Vec<(&str, &[RecordType])> = vec![
            (
                "example.",
                &[
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::DNSKEY,
                ],
            ),
            ("a.example.", &[RecordType::A, RecordType::RRSIG]),
            ("z.example.", &[RecordType::A, RecordType::RRSIG]),
        ];
        let mut entries: Vec<(Vec<u8>, Name, &[RecordType])> = existing
            .into_iter()
            .map(|(nm, types)| {
                let h = Nsec3HashAlgorithm::SHA1
                    .hash(&[], &n(nm), iterations)
                    .unwrap()
                    .as_ref()
                    .to_vec();
                let owner = hash_owner(&h, "example.");
                (h, owner, types)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut chain = Vec::new();
        for i in 0..entries.len() {
            let next_h = entries[(i + 1) % entries.len()].0.clone();
            let (ref h, ref owner, types) = entries[i];
            let rec = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                opt_out,
                iterations,
                Vec::new(),
                next_h,
                types.iter().copied(),
            )
            .unwrap();
            child_raw.push((owner.clone(), vec![RData::DNSSEC(DNSSECRData::NSEC3(rec))]));
            chain.push((h.clone(), owner.clone()));
        }
        Some(Nsec3Mode { iterations, chain })
    } else {
        // Canonical DNS order (RFC 4034 §6.1, right-to-left):
        // example. < a. < alias. < sub.alias. < deep.ent. < z. < example.
        child_raw.push((
            n("example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("a.example."),
                [
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                    RecordType::DNSKEY,
                ],
            )))],
        ));
        child_raw.push((
            n("a.example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("alias.example."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        child_raw.push((
            n("alias.example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("sub.alias.example."),
                [RecordType::CNAME, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        child_raw.push((
            n("sub.alias.example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("deep.ent.example."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        child_raw.push((
            n("deep.ent.example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("z.example."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        child_raw.push((
            n("z.example."),
            vec![RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("example."),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            )))],
        ));
        None
    };

    let child_sets = Arc::new(sign_sets(&child_signer, inception, ttl, child_raw));
    let child_cfg = Arc::new(ChildCfg {
        nsec3,
        ..ChildCfg::default()
    });
    let log: QueryLog = Arc::default();

    // Spawn root server (127.0.0.10)
    let root_log = Arc::clone(&log);
    let root_data = Arc::clone(&root_sets);
    let root_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, peer)) = root_sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            let do_bit = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            let qn = q.name().to_lowercase();
            let qt = q.query_type();
            root_log
                .lock()
                .unwrap()
                .push((10, qn.to_ascii(), qt, do_bit));
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.recursion_available = false;
            resp.add_query(q);
            let send_sig = do_bit;
            let push_set = |target: &mut Vec<Record>, owner: &Name, rt: RecordType| {
                if let Some(rs) = root_data.get(&(owner.clone(), rt)) {
                    for r in rs {
                        if send_sig || r.record_type() != RecordType::RRSIG {
                            target.push(r.clone());
                        }
                    }
                }
            };
            if qn == n(".") && matches!(qt, RecordType::SOA | RecordType::NS | RecordType::DNSKEY) {
                resp.metadata.authoritative = true;
                push_set(&mut resp.answers, &n("."), qt);
            } else if n("example.").zone_of(&qn) {
                if qn == n("example.") && qt == RecordType::DS {
                    resp.metadata.authoritative = true;
                    push_set(&mut resp.answers, &n("example."), RecordType::DS);
                } else {
                    resp.metadata.authoritative = false;
                    resp.add_authority(Record::from_rdata(
                        n("example."),
                        ttl,
                        RData::NS(NS(n("ns.example."))),
                    ));
                    push_set(&mut resp.authorities, &n("example."), RecordType::DS);
                    resp.add_additional(Record::from_rdata(
                        n("ns.example."),
                        ttl,
                        RData::A(A::from(std::net::Ipv4Addr::from(CHILD_IP))),
                    ));
                }
            } else if n("plain.").zone_of(&qn) {
                if qn == n("plain.") && qt == RecordType::DS {
                    resp.metadata.authoritative = true;
                    push_set(&mut resp.authorities, &n("."), RecordType::SOA);
                    push_set(&mut resp.authorities, &n("plain."), RecordType::NSEC);
                } else {
                    resp.metadata.authoritative = false;
                    resp.add_authority(Record::from_rdata(
                        n("plain."),
                        ttl,
                        RData::NS(NS(n("ns.plain."))),
                    ));
                    resp.add_additional(Record::from_rdata(
                        n("ns.plain."),
                        ttl,
                        RData::A(A::from(std::net::Ipv4Addr::from(PLAIN_IP))),
                    ));
                }
            } else {
                // Non-existent TLD (e.g. missingtld., nope.missingtld., deep.sub.nope.missingtld.)
                resp.metadata.authoritative = true;
                resp.metadata.response_code = ResponseCode::NXDomain;
                push_set(&mut resp.authorities, &n("."), RecordType::SOA);
                // Canonical: example. < missingtld. < plain.
                let cover = if qn > n("plain.") {
                    n("plain.")
                } else if qn > n("example.") {
                    n("example.")
                } else {
                    n(".")
                };
                push_set(&mut resp.authorities, &cover, RecordType::NSEC);
                push_set(&mut resp.authorities, &n("."), RecordType::NSEC);
            }
            add_edns(&req, &mut resp);
            if let Ok(bytes) = resp.to_vec() {
                let _ = root_sock.send_to(&bytes, peer).await;
            }
        }
    });

    // Spawn child server (127.0.0.11)
    let child_log = Arc::clone(&log);
    let child_data = Arc::clone(&child_sets);
    let child_flags = Arc::clone(&child_cfg);
    let child_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, peer)) = child_sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            let do_bit = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            let qn = q.name().to_lowercase();
            let qt = q.query_type();
            child_log
                .lock()
                .unwrap()
                .push((11, qn.to_ascii(), qt, do_bit));
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.metadata.recursion_available = false;
            resp.add_query(q);
            let push_set = |target: &mut Vec<Record>, owner: &Name, rt: RecordType| {
                if let Some(rs) = child_data.get(&(owner.clone(), rt)) {
                    for r in rs {
                        if do_bit || r.record_type() != RecordType::RRSIG {
                            target.push(r.clone());
                        }
                    }
                }
            };
            let push_nsec3_nx = |auth: &mut Vec<Record>, mode: &Nsec3Mode, target: &Name| {
                push_set(auth, &n("example."), RecordType::SOA);
                let mut owners = Vec::new();
                owners.push(mode.matching(&mode.hash(&n("example."))).unwrap().clone());
                let nc = if target.num_labels() > 2 {
                    target.trim_to(2)
                } else {
                    target.clone()
                };
                for c in [
                    mode.covering(&mode.hash(&nc)),
                    mode.covering(&mode.hash(&n("*.example."))),
                ] {
                    if !owners.contains(c) {
                        owners.push(c.clone());
                    }
                }
                for o in owners {
                    push_set(auth, &o, RecordType::NSEC3);
                }
            };
            if child_flags.alias_nxdomain_quirk.load(Ordering::Relaxed)
                && qn == n("alias.example.")
                && qt == RecordType::A
            {
                resp.metadata.response_code = ResponseCode::NXDomain;
                push_set(&mut resp.answers, &n("alias.example."), RecordType::CNAME);
                push_set(&mut resp.authorities, &n("example."), RecordType::SOA);
                push_set(
                    &mut resp.authorities,
                    &n("deep.ent.example."),
                    RecordType::NSEC,
                );
                push_set(&mut resp.authorities, &n("example."), RecordType::NSEC);
            } else if child_flags.signed_ent_nxdomain.load(Ordering::Relaxed)
                && qn == n("ent.example.")
            {
                resp.metadata.response_code = ResponseCode::NXDomain;
                push_set(&mut resp.authorities, &n("example."), RecordType::SOA);
                push_set(
                    &mut resp.authorities,
                    &n("sub.alias.example."),
                    RecordType::NSEC,
                );
                push_set(&mut resp.authorities, &n("example."), RecordType::NSEC);
            } else if let Some(rs) = child_data.get(&(qn.clone(), qt)) {
                for r in rs {
                    if do_bit || r.record_type() != RecordType::RRSIG {
                        resp.add_answer(r.clone());
                    }
                }
            } else if qn == n("example.")
                || qn == n("a.example.")
                || qn == n("alias.example.")
                || qn == n("deep.ent.example.")
                || qn == n("sub.alias.example.")
                || qn == n("z.example.")
            {
                // NODATA
                push_set(&mut resp.authorities, &n("example."), RecordType::SOA);
                if nsec3_mode.is_none() {
                    push_set(&mut resp.authorities, &qn, RecordType::NSEC);
                }
            } else if qn == n("ent.example.") && nsec3_mode.is_none() {
                // Proper ENT NODATA (when quirk flag is off).
                push_set(&mut resp.authorities, &n("example."), RecordType::SOA);
                push_set(
                    &mut resp.authorities,
                    &n("sub.alias.example."),
                    RecordType::NSEC,
                );
            } else {
                // NXDOMAIN
                resp.metadata.response_code = ResponseCode::NXDomain;
                if let Some(ref mode) = nsec3_mode {
                    push_nsec3_nx(&mut resp.authorities, mode, &qn);
                } else {
                    push_set(&mut resp.authorities, &n("example."), RecordType::SOA);
                    push_set(
                        &mut resp.authorities,
                        &n("deep.ent.example."),
                        RecordType::NSEC,
                    );
                    push_set(&mut resp.authorities, &n("example."), RecordType::NSEC);
                }
                if child_flags.tamper_nxdomain.load(Ordering::Relaxed) && qn == n("nope.example.") {
                    tamper_rrsig(&mut resp.authorities);
                }
            }
            add_edns(&req, &mut resp);
            if let Ok(bytes) = resp.to_vec() {
                let _ = child_sock.send_to(&bytes, peer).await;
            }
        }
    });

    // Spawn unsigned child server `plain.` (127.0.0.12) with ENT NXDOMAIN quirk.
    let plain_log = Arc::clone(&log);
    let plain_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, peer)) = plain_sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let Some(q) = req.queries.first().cloned() else {
                continue;
            };
            let do_bit = req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            let qn = q.name().to_lowercase();
            let qt = q.query_type();
            plain_log
                .lock()
                .unwrap()
                .push((12, qn.to_ascii(), qt, do_bit));
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.authoritative = true;
            resp.metadata.recursion_available = false;
            resp.add_query(q);
            let soa = Record::from_rdata(
                n("plain."),
                ttl,
                RData::SOA(SOA::new(
                    n("ns.plain."),
                    n("admin.plain."),
                    1,
                    1800,
                    900,
                    604_800,
                    600,
                )),
            );
            if qn == n("plain.") && qt == RecordType::SOA {
                resp.add_answer(soa);
            } else if qn == n("plain.") && qt == RecordType::NS {
                resp.add_answer(Record::from_rdata(
                    n("plain."),
                    ttl,
                    RData::NS(NS(n("ns.plain."))),
                ));
            } else if qn == n("deep.ent.plain.") && qt == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    n("deep.ent.plain."),
                    ttl,
                    RData::A(A::new(198, 51, 100, 9)),
                ));
            } else if qn == n("ent.plain.") {
                // Broken server returning unsigned NXDOMAIN with AA + SOA for an ENT.
                resp.metadata.response_code = ResponseCode::NXDomain;
                resp.add_authority(soa);
            } else {
                resp.metadata.response_code = ResponseCode::NXDomain;
                resp.add_authority(soa);
            }
            add_edns(&req, &mut resp);
            if let Ok(bytes) = resp.to_vec() {
                let _ = plain_sock.send_to(&bytes, peer).await;
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("root.key");
    std::fs::write(
        &anchors,
        format!(". 3600 IN DNSKEY 257 3 15 {root_key_b64}\n"),
    )
    .unwrap();
    let stats = Arc::new(Stats::default());
    let validator = Validator::new(nta, stats)
        .with_anchors_file(Some(anchors.to_str().unwrap()))
        .with_aggressive_nsec(false);

    let rec = wrendns_recursor::Settings {
        roots: vec![IpAddr::from(ROOT_IP)],
        port,
        prime: false,
        hedge: false,
        qname_minimization: true,
        allow_local_servers: true,
        server_timeout: Duration::from_secs(2),
        ..wrendns_recursor::Settings::default()
    };

    let opts = UpstreamOptions {
        timeout: Duration::from_secs(3),
        recursive: rec,
        ..UpstreamOptions::default()
    };
    let up = Upstream::build(
        1,
        "recursive",
        Endpoint::parse("recursive://").unwrap(),
        &opts,
        &TlsOptions::default(),
    )
    .unwrap();
    let group = Arc::new(Group::new(
        "default",
        vec![Arc::new(up)],
        Strategy::Failover,
    ));

    let _ = child_cfg.nsec3;
    Tree {
        group,
        validator,
        log,
        child_cfg,
        _dir: dir,
        tasks: vec![root_task, child_task, plain_task],
    }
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

fn rcode(bytes: &[u8]) -> u16 {
    wrendns_proto::summarize(bytes).unwrap().rcode
}

fn has_ad(bytes: &[u8]) -> bool {
    wrendns_proto::Header::parse(bytes).unwrap().flags.ad()
}

fn first_a(bytes: &[u8]) -> Option<[u8; 4]> {
    for r in wrendns_proto::records(bytes).ok()?.flatten() {
        if r.section == wrendns_proto::Section::Answer && r.rtype == rtype::A && r.rdlen == 4 {
            let d = r.rdata(bytes);
            return Some([d[0], d[1], d[2], d[3]]);
        }
    }
    None
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — AC 1 (NSEC): a signed NSEC NXDOMAIN on a
/// minimised label stops the walk at once for both child-zone and root-zone queries.
#[tokio::test]
async fn dns_902_t40_12_signed_nsec_nxdomain_ends_minimised_walk() {
    let t = spawn_tree(None, &[]).await;
    let budget = Duration::from_secs(5);

    for (qname, qt) in [
        ("deep.sub.nope.example", rtype::A),
        ("deep.sub.nope.example", rtype::AAAA),
    ] {
        t.log.lock().unwrap().clear();
        let v = t
            .validator
            .resolve(&t.group, question(qname, qt), budget, true, false)
            .await
            .unwrap();
        assert_eq!(
            (v.verdict, rcode(&v.bytes), has_ad(&v.bytes)),
            (Verdict::Secure, proto_rcode::NXDOMAIN, true),
            "{qname} {qt}"
        );
        let seen = t.log.lock().unwrap().clone();
        assert!(
            !seen
                .iter()
                .any(|(_, nm, _, _)| nm.contains("sub.nope.example.")),
            "walk must stop at nope.example., saw: {seen:?}"
        );
    }

    t.log.lock().unwrap().clear();
    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.sub.nope.missingtld", rtype::A),
            budget,
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (v.verdict, rcode(&v.bytes), has_ad(&v.bytes)),
        (Verdict::Secure, proto_rcode::NXDOMAIN, true)
    );
    let seen = t.log.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|(_, nm, _, _)| nm.contains("nope.missingtld.")),
        "walk must stop at missingtld., saw: {seen:?}"
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — AC 1 (NSEC3): a signed non-opt-out NSEC3
/// NXDOMAIN within the soft iteration limit ends the minimised walk.
#[tokio::test]
async fn dns_902_t40_12_signed_nsec3_nxdomain_ends_minimised_walk() {
    let t = spawn_tree(Some((3, false)), &[]).await;
    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.sub.nope.example", rtype::A),
            Duration::from_secs(5),
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (v.verdict, rcode(&v.bytes), has_ad(&v.bytes)),
        (Verdict::Secure, proto_rcode::NXDOMAIN, true)
    );
    let seen = t.log.lock().unwrap().clone();
    assert!(
        !seen
            .iter()
            .any(|(srv, nm, _, _)| *srv == 11 && nm.contains("sub.nope.example.")),
        "walk must stop at nope.example. under NSEC3, saw: {seen:?}"
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — NSEC3 opt-out spans cannot prove absence
/// of unsigned delegations below the minimised label, so the walk falls back to the full name.
#[tokio::test]
async fn dns_902_t40_12_nsec3_opt_out_does_not_end_minimised_walk() {
    let t = spawn_tree(Some((3, true)), &[]).await;
    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.sub.nope.example", rtype::A),
            Duration::from_secs(5),
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(rcode(&v.bytes), proto_rcode::NXDOMAIN);
    let seen = t.log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(srv, nm, _, _)| *srv == 11 && nm == "deep.sub.nope.example."),
        "opt-out span must fall back to full name, saw: {seen:?}"
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — NSEC3 records above `NSEC3_SOFT_LIMIT`
/// (60 > 50) do not stop the walk; the full name is queried and returns Insecure with EDE 27.
#[tokio::test]
async fn dns_902_t40_12_nsec3_over_soft_limit_does_not_end_minimised_walk() {
    let t = spawn_tree(Some((60, false)), &[]).await;
    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.sub.nope.example", rtype::A),
            Duration::from_secs(5),
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(v.verdict, Verdict::Insecure);
    assert_eq!(v.ede, wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS);
    let seen = t.log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(srv, nm, _, _)| *srv == 11 && nm == "deep.sub.nope.example."),
        "high-iteration NSEC3 must fall back to full name, saw: {seen:?}"
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — a forged RRSIG on the minimised NXDOMAIN
/// and a signed empty non-terminal answered as NXDOMAIN both reject and fall back to the full name.
#[tokio::test]
async fn dns_902_t40_12_forged_nxdomain_and_signed_ent_fall_back_to_full_name() {
    let t = spawn_tree(None, &[]).await;
    let budget = Duration::from_secs(5);

    // Tampered RRSIG on minimised `nope.example.`.
    t.child_cfg.tamper_nxdomain.store(true, Ordering::Relaxed);
    let _ = t
        .validator
        .resolve(
            &t.group,
            question("deep.sub.nope.example", rtype::A),
            budget,
            true,
            false,
        )
        .await;
    let seen = t.log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(srv, nm, _, _)| *srv == 11 && nm == "deep.sub.nope.example."),
        "tampered RRSIG must fall back to full name, saw: {seen:?}"
    );

    // Signed ENT quirk on `ent.example.`.
    t.child_cfg.tamper_nxdomain.store(false, Ordering::Relaxed);
    t.child_cfg
        .signed_ent_nxdomain
        .store(true, Ordering::Relaxed);
    t.log.lock().unwrap().clear();
    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.ent.example", rtype::A),
            budget,
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (v.verdict, first_a(&v.bytes)),
        (Verdict::Secure, Some([198, 51, 100, 42]))
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — an NTA below the minimised label and a
/// CNAME chain in a minimised NXDOMAIN never stop the walk.
#[tokio::test]
async fn dns_902_t40_12_cname_chain_and_nta_do_not_end_minimised_walk() {
    let budget = Duration::from_secs(5);

    // NTA covering `x.nope.example.` (strictly below `nope.example.`).
    let t_nta_sub = spawn_tree(None, &["x.nope.example.".to_owned()]).await;
    let _ = t_nta_sub
        .validator
        .resolve(
            &t_nta_sub.group,
            question("deep.sub.nope.example", rtype::A),
            budget,
            true,
            false,
        )
        .await;
    let seen = t_nta_sub.log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(srv, nm, _, _)| *srv == 11 && nm == "deep.sub.nope.example."),
        "NTA below minimised label must fall back to full name, saw: {seen:?}"
    );

    // CNAME chain quirk at `alias.example.` (`!chain.is_empty()`).
    let t = spawn_tree(None, &[]).await;
    t.child_cfg
        .alias_nxdomain_quirk
        .store(true, Ordering::Relaxed);
    let v = t
        .validator
        .resolve(
            &t.group,
            question("sub.alias.example", rtype::A),
            budget,
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (v.verdict, first_a(&v.bytes)),
        (Verdict::Secure, Some([198, 51, 100, 7]))
    );
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — AC 2: an unsigned zone answering NXDOMAIN
/// (with AA + SOA) for an empty non-terminal still resolves names below it with validation ON and
/// validation OFF.
#[tokio::test]
async fn dns_902_t40_12_unsigned_ent_nxdomain_still_resolves_with_validation_on_and_off() {
    let t = spawn_tree(None, &[]).await;
    let budget = Duration::from_secs(5);

    let v = t
        .validator
        .resolve(
            &t.group,
            question("deep.ent.plain", rtype::A),
            budget,
            true,
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        (v.verdict, first_a(&v.bytes)),
        (Verdict::Insecure, Some([198, 51, 100, 9]))
    );

    let a = t
        .group
        .resolve(question("deep.ent.plain", rtype::A), budget)
        .await
        .unwrap();
    assert_eq!(first_a(&a.bytes), Some([198, 51, 100, 9]));
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — AC 3: with validation OFF, the recursor
/// sends DO=0 on minimised queries and still falls back to the full name even for a signed zone.
#[tokio::test]
async fn dns_902_t40_12_validation_off_keeps_full_name_fallback_and_do0() {
    let t = spawn_tree(None, &[]).await;
    let a = t
        .group
        .resolve(
            question("deep.sub.nope.example", rtype::A),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(rcode(&a.bytes), proto_rcode::NXDOMAIN);
    let seen = t.log.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|(srv, nm, _, do_bit)| *srv == 11 && nm == "nope.example." && !*do_bit),
        "validation off must keep DO=0 on minimised query, saw: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|(srv, nm, _, do_bit)| *srv == 11 && nm == "deep.sub.nope.example." && *do_bit),
        "validation off must fall back to full name, saw: {seen:?}"
    );
}
