// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-909 (T40.8, ADR-1201) — the local copy of the root zone against a signed fixture
//! root on loopback: a transfer server (TCP), a root server that counts its questions (UDP) and
//! a `com` server.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_net::proto::dnssec::{Algorithm, PublicKeyBuf, TrustAnchors};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use wrendns_proto::{HEADER_LEN, NameBuf, rcode, read_name, rtype};
use wrendns_recursor::rootzone::ZONEMD;
use wrendns_recursor::{Recursor, Settings};
use wrendns_upstream::rfc5011::unix_now;
use wrendns_upstream::rootzone::RootZone;

/// Base64 of a key whose length needs one `=` (32 bytes).
fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0u32;
    let (mut held, mut s) = (0u32, String::new());
    for b in data.iter().chain([&0]) {
        bits = (bits << 8) | u32::from(*b);
        held += 8;
        while held >= 6 {
            held -= 6;
            s.push(char::from(T[(bits >> held) as usize & 63]));
        }
    }
    s.truncate((data.len() * 8).div_ceil(6));
    s + "="
}

type Rec = (Vec<u8>, u16, u32, Vec<u8>);

fn wire(name: &str) -> Vec<u8> {
    NameBuf::from_presentation(name).unwrap().as_wire().to_vec()
}

fn write(r: &Rec) -> Vec<u8> {
    let mut o = r.0.clone();
    o.extend(r.1.to_be_bytes());
    o.extend(1u16.to_be_bytes());
    o.extend(r.2.to_be_bytes());
    o.extend(u16::try_from(r.3.len()).unwrap().to_be_bytes());
    o.extend(&r.3);
    o
}

/// The fixture's order: apex first, then the names, which the tests give in canonical order.
fn hash(zone: &[Rec]) -> Vec<u8> {
    let mut c = ring::digest::Context::new(&ring::digest::SHA384);
    for r in zone {
        let zonemd = r.1 == ZONEMD || (r.1 == rtype::RRSIG && r.3[..2] == ZONEMD.to_be_bytes());
        if !zonemd {
            c.update(&write(r));
        }
    }
    c.finish().as_ref().to_vec()
}

#[derive(Clone)]
struct Fixture {
    serial: u32,
    expire: u32,
    /// Seconds from now to the end of the signatures.
    signed_for: i64,
    key: Arc<Ed25519KeyPair>,
    /// The DNSKEY flags (257; 385 is revoked).
    flags: u16,
    com: [u8; 4],
    extra: Vec<Rec>,
}

impl Fixture {
    fn new(net: u8) -> Self {
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Self {
            serial: 100,
            expire: 604_800,
            signed_for: 86_400,
            key: Arc::new(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()),
            flags: 257,
            com: [127, 0, net, 2],
            extra: Vec::new(),
        }
    }

    fn anchors(&self) -> Arc<TrustAnchors> {
        let mut a = TrustAnchors::empty();
        a.insert(&PublicKeyBuf::new(
            self.key.public_key().as_ref().to_vec(),
            Algorithm::ED25519,
        ));
        Arc::new(a)
    }

    fn sign(&self, r: &Rec) -> Rec {
        let at = |d: i64| u32::try_from(i64::try_from(unix_now()).unwrap() + d).unwrap();
        let mut head = r.1.to_be_bytes().to_vec();
        head.extend([15, 0]);
        head.extend(r.2.to_be_bytes());
        head.extend(at(self.signed_for).to_be_bytes());
        head.extend(at(self.signed_for.min(0) - 3600).to_be_bytes());
        head.extend(1u16.to_be_bytes());
        head.push(0);
        let sig = self.key.sign(&[head.clone(), write(r)].concat());
        head.extend(sig.as_ref());
        (vec![0], rtype::RRSIG, r.2, head)
    }

    fn zone(&self) -> Vec<Rec> {
        self.zone_with(hash)
    }

    /// The zone in canonical order, its ZONEMD record made by `digest`.
    fn zone_with(&self, digest: impl Fn(&[Rec]) -> Vec<u8>) -> Vec<Rec> {
        let mut soa = [wire("a.root.example"), wire("admin.example")].concat();
        for v in [self.serial, 1800, 900, self.expire, 86_400] {
            soa.extend(v.to_be_bytes());
        }
        let soa: Rec = (vec![0], rtype::SOA, 86_400, soa);
        let mut key = self.flags.to_be_bytes().to_vec();
        key.extend([3, 15]);
        key.extend(self.key.public_key().as_ref());
        let key: Rec = (vec![0], rtype::DNSKEY, 172_800, key);
        let mut sigs = vec![self.sign(&soa), self.sign(&key)];
        sigs.sort_by(|a, b| a.3.cmp(&b.3));
        let mut z = vec![(vec![0], rtype::NS, 518_400, wire("a.root.example")), soa];
        z.extend(sigs);
        z.push((
            vec![0],
            rtype::NSEC,
            86_400,
            [wire("com"), vec![0, 1, 0x22]].concat(),
        ));
        z.push(key);
        z.push((wire("com"), rtype::NS, 172_800, wire("ns.com")));
        z.push((
            wire("com"),
            rtype::NSEC,
            86_400,
            [wire(""), vec![0, 1, 0x20]].concat(),
        ));
        z.push((wire("ns.com"), rtype::A, 172_800, self.com.to_vec()));
        z.extend(self.extra.clone());
        let mut md = self.serial.to_be_bytes().to_vec();
        md.extend([1, 1]);
        md.extend(digest(&z));
        let md: Rec = (vec![0], ZONEMD, 86_400, md);
        z.push(self.sign(&md));
        z.push(md);
        z
    }
}

type Served = Arc<Mutex<Vec<Rec>>>;

/// A server that answers SOA and AXFR over TCP from `zone`, some records a message.
async fn transfer_server(zone: Served) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let zone = Arc::clone(&zone);
            tokio::spawn(async move {
                let mut len = [0u8; 2];
                while c.read_exact(&mut len).await.is_ok() {
                    let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    c.read_exact(&mut q).await.unwrap();
                    let z = zone.lock().unwrap().clone();
                    let soa = z.iter().find(|r| r.1 == rtype::SOA).unwrap().clone();
                    let mut all = vec![soa.clone()];
                    if q[HEADER_LEN + 1..HEADER_LEN + 3] == rtype::AXFR.to_be_bytes() {
                        all.extend(z.into_iter().filter(|r| r.1 != rtype::SOA));
                        all.push(soa);
                    }
                    for part in all.chunks(100) {
                        let mut m = q[..2].to_vec();
                        m.extend([0x84, 0, 0, 1]);
                        m.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
                        m.extend([0; 4]);
                        m.extend(&q[HEADER_LEN..HEADER_LEN + 5]);
                        m.extend(part.iter().flat_map(write));
                        c.write_all(&u16::try_from(m.len()).unwrap().to_be_bytes())
                            .await
                            .unwrap();
                        c.write_all(&m).await.unwrap();
                    }
                }
            });
        }
    });
    addr
}

/// A root server (`.1`) that refers everything to `com` and counts, and the `com` server (`.2`)
/// that answers every name with 192.0.2.80. Returns the root's count and the port.
async fn dns_servers(net: u8) -> (Arc<AtomicU64>, u16) {
    let asked = Arc::new(AtomicU64::new(0));
    let root = UdpSocket::bind((Ipv4Addr::new(127, 0, net, 1), 0))
        .await
        .unwrap();
    let port = root.local_addr().unwrap().port();
    let com = UdpSocket::bind((Ipv4Addr::new(127, 0, net, 2), port))
        .await
        .unwrap();
    for (sock, is_root) in [(root, true), (com, false)] {
        let asked = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let q = &buf[..n];
                let mut name = NameBuf::default();
                let end = read_name(q, HEADER_LEN, &mut name).unwrap() + 4;
                let mut m = q[..2].to_vec();
                if is_root {
                    asked.fetch_add(1, Ordering::SeqCst);
                    m.extend([0x80, 0, 0, 1, 0, 0, 0, 1, 0, 1]);
                    m.extend(&q[HEADER_LEN..end]);
                    m.extend(write(&(wire("com"), rtype::NS, 3600, wire("ns.com"))));
                    m.extend(write(&(
                        wire("ns.com"),
                        rtype::A,
                        3600,
                        vec![127, 0, net, 2],
                    )));
                } else {
                    m.extend([0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
                    m.extend(&q[HEADER_LEN..end]);
                    let r = (name.as_wire().to_vec(), rtype::A, 60, vec![192, 0, 2, 80]);
                    m.extend(write(&r));
                }
                sock.send_to(&m, from).await.unwrap();
            }
        });
    }
    (asked, port)
}

fn recursor(net: u8, port: u16, zone: &RootZone) -> Recursor {
    Recursor::new(Settings {
        roots: vec![IpAddr::from([127, 0, net, 1])],
        port,
        prime: false,
        allow_local_servers: true,
        server_timeout: Duration::from_millis(500),
        root_copy: Some(Arc::clone(zone.slot())),
        ..Settings::default()
    })
}

async fn resolves(r: &Recursor) {
    let name = NameBuf::from_presentation("www.example.com").unwrap();
    let a = r.resolve(name, rtype::A, false).await.unwrap();
    assert_eq!(a.answer[0].rdata, [192, 0, 2, 80]);
}

/// Fetches `served` once into a new copy.
async fn fetch(served: Vec<Rec>, anchors: &Arc<TrustAnchors>) -> (RootZone, Result<(), String>) {
    let zone = RootZone::default();
    zone.enable(true);
    let at = transfer_server(Arc::new(Mutex::new(served))).await;
    let r = zone.refresh(&[at], None, anchors).await;
    (zone, r)
}

/// AC (1): with the copy loaded, a cold lookup sends no query to a root server, for a name that
/// exists and one whose top-level domain does not; without it, the same lookup does.
#[tokio::test]
async fn dns_909_a_cold_lookup_asks_no_root_server() {
    let f = Fixture::new(41);
    let (asked, port) = dns_servers(41).await;
    let (zone, r) = fetch(f.zone(), &f.anchors()).await;
    r.unwrap();
    let rec = recursor(41, port, &zone);
    resolves(&rec).await;
    let missing = NameBuf::from_presentation("www.missing").unwrap();
    let a = rec.resolve(missing, rtype::A, true).await.unwrap();
    assert_eq!(a.rcode, rcode::NXDOMAIN);
    assert!(a.authority.iter().any(|r| r.rtype == rtype::NSEC));
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    // `com`, then `missing` as the minimised and as the full name.
    let s = zone.status().unwrap();
    assert_eq!((s.state, s.serial, s.answers), ("active", Some(100), 3));
    assert_eq!(zone.reasons(unix_now()), []);

    let none = recursor(41, port, &RootZone::default());
    resolves(&none).await;
    assert!(asked.load(Ordering::SeqCst) > 0);
}

/// AC (1), traced: the root's step says it came from the local copy.
#[tokio::test]
async fn dns_909_the_trace_names_the_local_copy() {
    let f = Fixture::new(42);
    let (_, port) = dns_servers(42).await;
    let (zone, r) = fetch(f.zone(), &f.anchors()).await;
    r.unwrap();
    let name = NameBuf::from_presentation("www.example.com").unwrap();
    let (r, steps) = recursor(42, port, &zone)
        .resolve_traced(name, rtype::A, false, Duration::from_secs(5))
        .await;
    r.unwrap();
    let s = steps.iter().find(|s| s.kind == "query").unwrap();
    assert_eq!(
        (s.transport, s.outcome, s.server),
        ("local", "referral", None)
    );
}

/// AC (2): a copy with a wrong ZONEMD is refused, and recursion continues through the root
/// servers. The changed record is unsigned glue, which only the digest protects.
#[tokio::test]
async fn dns_909_a_wrong_zonemd_is_refused_and_recursion_continues() {
    let f = Fixture::new(43);
    let (asked, port) = dns_servers(43).await;
    let mut z = f.zone();
    let glue = z.iter_mut().find(|r| r.0 == wire("ns.com")).unwrap();
    glue.3 = vec![198, 51, 100, 66];
    let (zone, r) = fetch(z, &f.anchors()).await;
    assert!(r.unwrap_err().contains("digest"));
    assert!(zone.slot().usable().is_none());
    resolves(&recursor(43, port, &zone)).await;
    assert!(asked.load(Ordering::SeqCst) > 0);
    assert_eq!(zone.status().unwrap().state, "unavailable");
    assert_eq!(zone.reasons(unix_now())[0].0, "root_copy_unavailable");
}

/// A digest that was computed again after the change does not help: the ZONEMD record's
/// signature, the keys' and the SOA's all have to lead to a trust anchor, in their time.
#[tokio::test]
async fn dns_909_a_copy_no_trust_anchor_vouches_for_is_refused() {
    let f = Fixture::new(44);
    // The digest is right for the changed zone, but its record was not signed again.
    let mut z = f.zone();
    let glue = z.iter_mut().find(|r| r.0 == wire("ns.com")).unwrap();
    glue.3 = vec![198, 51, 100, 66];
    let good = hash(&z);
    let md = z.iter_mut().find(|r| r.1 == ZONEMD).unwrap();
    md.3.truncate(6);
    md.3.extend(good);
    let (_, r) = fetch(z, &f.anchors()).await;
    assert!(r.unwrap_err().contains("ZONEMD record's signature"));
    // A whole zone made and signed by someone else.
    let (_, r) = fetch(Fixture::new(44).zone(), &f.anchors()).await;
    assert!(r.unwrap_err().contains("trust anchor"));
    // Signatures that have ended, and a key with the revoke bit.
    let old = Fixture {
        signed_for: -60,
        ..f.clone()
    };
    let (_, r) = fetch(old.zone(), &f.anchors()).await;
    assert!(r.unwrap_err().contains("trust anchor"));
    let revoked = Fixture {
        flags: 385,
        ..f.clone()
    };
    let (_, r) = fetch(revoked.zone(), &f.anchors()).await;
    assert!(r.unwrap_err().contains("trust anchor"));
    // No ZONEMD record at all, and one of an unknown algorithm.
    let mut z = f.zone();
    z.retain(|r| r.1 != ZONEMD);
    assert!(fetch(z, &f.anchors()).await.1.is_err());
    let odd = f.zone_with(|z| [hash(z), vec![0]].concat());
    let (_, r) = fetch(odd, &f.anchors()).await;
    assert!(r.unwrap_err().contains("can check"));
}

/// AC (3): an expired copy is not used; the root server is asked again.
#[tokio::test]
async fn dns_909_an_expired_copy_falls_back_to_the_root_servers() {
    let f = Fixture {
        expire: 1,
        ..Fixture::new(45)
    };
    let (asked, port) = dns_servers(45).await;
    let (zone, r) = fetch(f.zone(), &f.anchors()).await;
    r.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    resolves(&recursor(45, port, &zone)).await;
    assert!(asked.load(Ordering::SeqCst) > 0);
    assert_eq!(zone.status().unwrap().state, "expired");
    assert_eq!(zone.reasons(unix_now())[0].0, "root_copy_unavailable");
}

/// The refresh: the same serial confirms, a newer one replaces, an older one and a bad newer
/// one leave the held copy in use, and the next server is asked after a bad one.
#[tokio::test]
async fn dns_909_the_copy_is_refreshed_by_its_serial() {
    let f = Fixture::new(46);
    let anchors = f.anchors();
    let served: Served = Arc::new(Mutex::new(f.zone()));
    let at = transfer_server(Arc::clone(&served)).await;
    let zone = RootZone::default();
    assert!(!zone.due(unix_now()), "off: nothing is fetched");
    zone.enable(true);
    assert!(zone.due(unix_now()));
    zone.refresh(&[at], None, &anchors).await.unwrap();
    assert!(!zone.due(unix_now() + 899) && zone.due(unix_now() + 2000));
    zone.refresh(&[at], None, &anchors).await.unwrap();
    let serial = |z: &RootZone| z.status().unwrap().serial;
    let next = |serial| Fixture {
        serial,
        ..f.clone()
    };
    *served.lock().unwrap() = next(99).zone();
    assert!(zone.refresh(&[at], None, &anchors).await.is_err());
    let mut bad = next(102).zone();
    bad.retain(|r| r.0 != wire("ns.com"));
    *served.lock().unwrap() = bad;
    assert!(zone.refresh(&[at], None, &anchors).await.is_err());
    assert_eq!(
        (serial(&zone), zone.status().unwrap().state),
        (Some(100), "active")
    );
    assert!(
        zone.reasons(unix_now()).is_empty(),
        "one failure is not news"
    );
    assert_eq!(
        zone.reasons(unix_now() + 90_000)[0].0,
        "root_copy_not_refreshed"
    );
    let good = transfer_server(Arc::new(Mutex::new(next(101).zone()))).await;
    zone.refresh(&[at, good], None, &anchors).await.unwrap();
    assert_eq!(serial(&zone), Some(101));
    // Off: the copy and its state go.
    zone.enable(false);
    assert!(zone.status().is_none() && zone.slot().held().is_none());
}

/// A trust anchor that is no longer trusted takes the copy it vouched for with it.
#[tokio::test]
async fn dns_909_a_trust_anchor_change_drops_the_copy() {
    let f = Fixture::new(47);
    let anchors = f.anchors();
    let (zone, r) = fetch(f.zone(), &anchors).await;
    r.unwrap();
    zone.follow_anchors(&anchors, unix_now());
    zone.follow_anchors(&f.anchors(), unix_now());
    assert!(zone.slot().usable().is_some(), "the same key in a new set");
    zone.follow_anchors(&Fixture::new(47).anchors(), unix_now());
    assert!(zone.slot().held().is_none());
    assert!(zone.due(unix_now()));
}

/// The anchors a copy is checked with: the file's when one is set, else the built-in ones, also
/// when the file holds no key.
#[test]
fn dns_909_the_anchors_file_decides() {
    let f = Fixture::new(49);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("root.key");
    let key = b64(f.key.public_key().as_ref());
    std::fs::write(&path, format!(". 172800 IN DNSKEY 257 3 15 {key}\n")).unwrap();
    let r = wrendns_upstream::rfc5011::Rollover::new();
    let built_in = r.root_anchors().len();
    r.use_file(path.to_str());
    let own = r.root_anchors();
    assert_eq!(own.len(), 1);
    assert!(own.contains(&PublicKeyBuf::new(
        f.key.public_key().as_ref().to_vec(),
        Algorithm::ED25519
    )));
    std::fs::write(&path, "; nothing\n").unwrap();
    r.use_file(path.to_str());
    assert_eq!(r.root_anchors().len(), built_in);
}

/// AC (4): the memory of a copy the size of today's root zone (about 1,450 top-level domains).
#[tokio::test]
async fn dns_909_a_root_sized_copy_stays_small() {
    let mut f = Fixture::new(48);
    for i in 0..1450u32 {
        let tld = wire(&format!("t{i:04}"));
        for k in 0..6 {
            let host = wire(&format!("ns{k}.nic.t{i:04}"));
            f.extra.push((tld.clone(), rtype::NS, 172_800, host));
        }
        f.extra.push((tld.clone(), rtype::DS, 86_400, vec![1; 36]));
        f.extra
            .push((tld.clone(), rtype::RRSIG, 86_400, [0, 43, 1].repeat(92)));
        f.extra
            .push((tld.clone(), rtype::RRSIG, 86_400, [0, 47, 1].repeat(92)));
        f.extra.push((
            tld.clone(),
            rtype::NSEC,
            86_400,
            [tld, vec![0, 6, 1, 1, 1, 1, 1, 1]].concat(),
        ));
        for k in 0..6 {
            let host = wire(&format!("ns{k}.nic.t{i:04}"));
            f.extra
                .push((host.clone(), rtype::A, 172_800, vec![192, 0, 2, 1]));
            f.extra.push((host, rtype::AAAA, 172_800, vec![1; 16]));
        }
    }
    let z = f.zone();
    let t0 = std::time::Instant::now();
    let (zone, r) = fetch(z, &f.anchors()).await;
    r.unwrap();
    let bytes = zone.status().unwrap().bytes;
    println!(
        "{} records, {} KiB, fetched and verified in {:?}",
        zone.slot().held().unwrap().0.records().count(),
        bytes / 1024,
        t0.elapsed()
    );
    assert!(bytes < 4 * 1024 * 1024, "{bytes}");
}

/// The real root zone, from the real root servers, against the built-in trust anchors. It needs
/// TCP port 53 to the Internet, so it runs only when asked for:
/// `cargo test -p wrendns-upstream --test root_copy -- --ignored --nocapture`
#[tokio::test]
#[ignore = "asks the real root servers"]
async fn dns_909_the_real_root_zone_verifies() {
    let anchors = wrendns_upstream::rfc5011::Rollover::new().root_anchors();
    let mut good = 0;
    for server in wrendns_upstream::rootzone::servers(false) {
        let zone = RootZone::default();
        zone.enable(true);
        let r = zone.refresh(&[server], None, &anchors).await;
        println!("{server}: {r:?} {:?}", zone.status());
        good += usize::from(r.is_ok());
    }
    assert!(good > 0, "no root server gave a copy that verifies");
}
