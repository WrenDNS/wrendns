// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-003, NFR-004 (T26.10) - the `MaxMind` DB reader must never panic, hang, read
//! past the end of its input or allocate by a size the input names, whatever the bytes.
//!
//! The reader is included by path, so the fuzzer runs the same source the node builds. The first
//! byte picks a mode:
//! - 0: the bytes are a file, read as-is: open, the install-time tree pass, then lookups of
//!   addresses taken from the input.
//! - 1: structure-aware: a valid file is written from the input (a record size, an IP version,
//!   networks with values), which must open and pass the tree pass; then the rest of the input is
//!   applied as byte edits to it and the result is read again like mode 0.
//! - 2: the bytes are the start of the data section of a valid tree, with networks pointing at
//!   offsets taken from the input: the decoder reads arbitrary control bytes, pointers and sizes.
#![no_main]
#![allow(dead_code, unreachable_pub, clippy::all, clippy::pedantic)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/wrendns/src/geoip/mmdb.rs"]
mod mmdb;
#[path = "../../crates/wrendns/src/geoip/mmdb/build.rs"]
mod build;

use build::{Rec, Spec, V};
use mmdb::{Error, Location, Mmdb, Pages, ReadAt};

/// A source that misbehaves as the input says: short reads, an error after some reads, and a file
/// that shrinks under positional reads (a truncated file, or one replaced while it is read).
#[derive(Debug)]
struct Flaky {
    data: Vec<u8>,
    chunk: usize,
    fail_after: u32,
    cut_after: u32,
    cut_to: usize,
    reads: AtomicU32,
}

impl ReadAt for Flaky {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let n = self.reads.fetch_add(1, Ordering::Relaxed);
        if n >= self.fail_after {
            return Err(io::Error::other("fuzz: read failed"));
        }
        let end = if n >= self.cut_after {
            self.cut_to.min(self.data.len())
        } else {
            self.data.len()
        };
        let Ok(start) = usize::try_from(off) else {
            return Ok(0);
        };
        if start >= end {
            return Ok(0);
        }
        let k = (end - start).min(buf.len()).min(self.chunk.max(1));
        buf[..k].copy_from_slice(&self.data[start..start + k]);
        Ok(k)
    }
}

/// What a kept string must be: short and without control characters (ADR-908).
fn clean_text(s: &Option<String>) {
    if let Some(s) = s {
        assert!(s.len() <= 256);
        assert!(!s.chars().any(char::is_control));
    }
}

fn check_location(l: &Location) {
    clean_text(&l.region_code);
    clean_text(&l.region);
    clean_text(&l.city);
    clean_text(&l.owner);
}

/// Addresses drawn from the input: both families, the mapped form, and the edges.
fn addresses(data: &[u8]) -> Vec<IpAddr> {
    let mut out = vec![
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::new(
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        )),
    ];
    for c in data.chunks(16).take(16) {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        if c.len() < 8 {
            out.push(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])));
        } else {
            out.push(IpAddr::V6(Ipv6Addr::from(b)));
            out.push(IpAddr::V6(
                Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_ipv6_mapped(),
            ));
        }
    }
    out
}

/// Reads a file the way the node does and asserts the reader's own promises.
fn exercise(bytes: Vec<u8>, probes: &[IpAddr]) {
    let bytes_again = bytes.clone();
    let Ok(db) = Mmdb::open(Box::new(bytes), 1 << 32) else {
        return;
    };
    check_text(&db);
    let verified = db.verify_tree(|_| true).is_ok();
    for ip in probes {
        let mut pages = Pages::new();
        if let Ok(Some(l)) = db.lookup(*ip, &mut pages) {
            check_location(&l);
        }
        assert!(pages.held() <= mmdb::MAX_PAGES);
        if verified {
            // A tree that passed the pass never gives a record that points outside the data.
            assert_ne!(db.find(*ip, &mut Pages::new()).err(), Some(Error::BadPointer));
        }
    }
    // One set for all of them, as one request has: still bounded.
    let mut pages = Pages::new();
    for ip in probes {
        let _ = db.lookup(*ip, &mut pages);
    }
    assert!(pages.held() <= mmdb::MAX_PAGES);
    // The same file through a source that fails and shrinks.
    exercise_flaky(&bytes_again, probes);
}

fn check_text(db: &Mmdb) {
    assert!(db.meta.database_type.len() <= 256);
    assert!(!db.meta.database_type.chars().any(char::is_control));
    assert!(!db.meta.description.chars().any(char::is_control));
}

/// The same reads through a source that fails, shortens and shrinks as the last bytes say.
fn exercise_flaky(bytes: &[u8], probes: &[IpAddr]) {
    let Some(k) = bytes.last_chunk::<4>() else {
        return;
    };
    let src = Flaky {
        data: bytes.to_vec(),
        chunk: 1 + usize::from(k[0] % 64),
        fail_after: if k[1] == 255 { u32::MAX } else { u32::from(k[1]) * 8 },
        cut_after: u32::from(k[2]) * 4,
        cut_to: usize::from(k[3]) * (bytes.len() / 256),
        reads: AtomicU32::new(0),
    };
    let Ok(db) = Mmdb::open(Box::new(src), 1 << 32) else {
        return;
    };
    let _ = db.verify_tree(|_| true);
    let mut pages = Pages::new();
    for ip in probes {
        let _ = db.lookup(*ip, &mut pages);
        assert!(pages.held() <= mmdb::MAX_PAGES);
    }
}

fn value(data: &mut &[u8], depth: u8) -> V {
    let Some((&b, rest)) = data.split_first() else {
        return V::Bool(true);
    };
    *data = rest;
    match b % 12 {
        0 => V::Str("Somewhere".to_owned()),
        1 => V::U16(u16::from(b)),
        2 => V::U32(u32::from(b) << 8),
        3 => V::F64(f64::from(b) - 100.0),
        4 => V::Bool(b % 2 == 0),
        5 => V::Bytes(vec![b; usize::from(b % 5)]),
        6 => V::U64(u64::from(b) << 33),
        7 => V::I32(-i32::from(b)),
        8 if depth < 4 => V::Arr((0..b % 3).map(|_| value(data, depth + 1)).collect()),
        9 | 10 if depth < 4 => {
            let keys = [
                "country",
                "iso_code",
                "city",
                "names",
                "en",
                "location",
                "latitude",
                "longitude",
                "subdivisions",
                "autonomous_system_number",
                "autonomous_system_organization",
                "accuracy_radius",
            ];
            V::Map(
                (0..b % 4)
                    .map(|i| {
                        let k = keys[usize::from(b.wrapping_add(i * 7)) % keys.len()];
                        (k.to_owned(), value(data, depth + 1))
                    })
                    .collect(),
            )
        }
        _ => V::Str(String::from_utf8_lossy(&[b'a' + b % 26; 3]).into_owned()),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => exercise(rest.to_vec(), &addresses(rest)),
        1 => {
            let Some((&head, mut rest)) = rest.split_first() else {
                return;
            };
            let rs = [24u16, 28, 32][usize::from(head % 3)];
            let ipv = if head & 4 == 0 { 4 } else { 6 };
            let mut spec = Spec::new(rs, ipv);
            let mut probes = Vec::new();
            while let Some((chunk, tail)) = rest.split_first_chunk::<6>() {
                rest = tail;
                if spec.nets.len() >= 12 {
                    break;
                }
                let len = chunk[4] % if chunk[5] & 1 == 0 { 33 } else { 129 };
                let (ip, len) = if chunk[5] & 1 == 0 {
                    (
                        IpAddr::V4(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3])),
                        len.max(1),
                    )
                } else {
                    let mut b = [0u8; 16];
                    b[..4].copy_from_slice(&chunk[..4]);
                    (IpAddr::V6(Ipv6Addr::from(b)), len.max(1))
                };
                probes.push(ip);
                spec.nets.push((ip, len, Rec::Val(value(&mut rest, 0))));
            }
            if spec.nets.is_empty() {
                return;
            }
            let Some(file) = build::build(&spec) else {
                return;
            };
            // A file the writer made opens and passes the tree pass.
            let db = Mmdb::open(Box::new(file.clone()), 1 << 32).expect("a written file opens");
            db.verify_tree(|_| true).expect("a written tree passes");
            // What the writer wrote reads back with clean text; the one error allowed is a walk
            // that ends on a node (the input's networks may overlap).
            for ip in &probes {
                match db.lookup(*ip, &mut Pages::new()) {
                    Ok(Some(l)) => check_location(&l),
                    Ok(None) => {}
                    Err(Error::Corrupt) => {}
                    Err(e) => panic!("a written file gave {e:?} for {ip}"),
                }
            }
            // Then the rest of the input edits it.
            let mut edited = file;
            for c in rest.chunks_exact(3) {
                let at = (usize::from(c[0]) << 8 | usize::from(c[1])) % edited.len();
                edited[at] ^= c[2] | 1;
            }
            exercise(edited, &probes);
        }
        _ => {
            let mut spec = Spec::new(28, 6);
            spec.data_prefix = rest.iter().take(1024).copied().collect();
            for i in 0..8u64 {
                let off = u64::from(*rest.get(usize::try_from(i).unwrap_or(0)).unwrap_or(&0)) * 4
                    % (spec.data_prefix.len() as u64 + 1);
                spec.nets.push((
                    IpAddr::V4(Ipv4Addr::new(10, 0, i as u8, 0)),
                    24,
                    Rec::At(off.min(spec.data_prefix.len() as u64)),
                ));
            }
            let Some(file) = build::build(&spec) else {
                return;
            };
            exercise(
                file,
                &(0..8u8)
                    .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, i, 1)))
                    .collect::<Vec<_>>(),
            );
        }
    }
});
