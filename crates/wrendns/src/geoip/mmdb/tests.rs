// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-003 (T26.10) - the reader: a golden lookup per record size, every refusal of
//! a corrupt file, the page set and the time budget, and that the heap does not follow the file.

use std::net::IpAddr;

use super::build::{self, Rec, Spec, V, assemble, header, map, parts, pointer, s};
use super::*;

const BIG: u64 = 1 << 42;

/// A piece of hand-made data, and an edit of the metadata map.
type Part<'a> = &'a dyn Fn(&mut Vec<u8>);
type Edit<'a> = &'a dyn Fn(&mut Vec<(String, V)>);

fn ip(x: &str) -> IpAddr {
    x.parse().unwrap()
}

fn city(cc: &str, name: &str, lat: f64, lon: f64) -> V {
    map(vec![
        (
            "country",
            map(vec![
                ("iso_code", s(cc)),
                ("names", map(vec![("en", s("Somewhere"))])),
            ]),
        ),
        ("city", map(vec![("names", map(vec![("en", s(name))]))])),
        (
            "subdivisions",
            V::Arr(vec![map(vec![
                ("iso_code", s("NH")),
                ("names", map(vec![("en", s("North Holland"))])),
            ])]),
        ),
        (
            "location",
            map(vec![
                ("latitude", V::F64(lat)),
                ("longitude", V::F64(lon)),
                ("accuracy_radius", V::U16(50)),
            ]),
        ),
    ])
}

fn asn(n: u32, org: &str) -> V {
    map(vec![
        ("autonomous_system_number", V::U32(n)),
        ("autonomous_system_organization", s(org)),
    ])
}

fn open(bytes: Vec<u8>) -> Result<Mmdb, Error> {
    Mmdb::open(Box::new(bytes), u64::MAX)
}

fn look(db: &Mmdb, x: &str) -> Result<Option<Location>, Error> {
    db.lookup(ip(x), &mut Pages::new())
}

fn spec(rs: u16, ipv: u16) -> Spec {
    let mut sp = Spec::new(rs, ipv)
        // a shared string in the data prefix, reached through a pointer
        .net("1.0.0.0", 24, city("AU", "Sydney", -33.86, 151.2))
        .net("8.8.8.0", 24, asn(15169, "Example Org"))
        .net("93.184.216.0", 24, city("US", "Norwell", 42.16, -70.82))
        // the edges of the space
        .net("0.0.0.0", 32, city("ZZ", "Zero", 0.0, 0.0))
        .net("255.255.255.255", 32, city("YY", "Top", 1.0, 2.0));
    if ipv == 6 {
        sp = sp
            .net("2001:db8::", 32, city("NL", "Amsterdam", 52.37, 4.89))
            .net("2606:4700::", 32, asn(13335, "Another Org"))
            .net(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                128,
                city("XX", "End", 3.0, 4.0),
            );
    }
    sp
}

/// REQ: OBS-902 (T26.10 AC 1) - a file the test writes, read at every record size, in a v4 and a
/// v6 tree: v4, v6, v4 in v6, an address with no data, and the edges.
#[test]
fn obs_902_mmdb_lookup_golden() {
    for rs in [24, 28, 32] {
        for ipv in [4, 6] {
            let bytes = build::build(&spec(rs, ipv)).unwrap();
            let db = open(bytes).unwrap();
            assert_eq!(db.meta.record_size, rs);
            assert_eq!(db.meta.ip_version, ipv);
            assert_eq!(db.meta.database_type, "Test-City");
            assert_eq!(db.meta.build_epoch, 1_700_000_000);
            let au = look(&db, "1.0.0.77").unwrap().unwrap();
            assert_eq!(au.country, Some(*b"AU"), "{rs} {ipv}");
            assert_eq!(au.city.as_deref(), Some("Sydney"));
            assert_eq!(au.region_code.as_deref(), Some("NH"));
            assert_eq!(au.region.as_deref(), Some("North Holland"));
            assert_eq!(au.lat, Some(-33.86));
            assert_eq!(au.lon, Some(151.2));
            assert_eq!(au.accuracy_km, Some(50));
            let a = look(&db, "8.8.8.8").unwrap().unwrap();
            assert_eq!(
                (a.asn, a.owner.as_deref()),
                (Some(15169), Some("Example Org"))
            );
            assert_eq!(a.country, None);
            // The edges of a /24 and of the address space.
            assert!(look(&db, "1.0.0.0").unwrap().is_some());
            assert!(look(&db, "1.0.0.255").unwrap().is_some());
            assert!(
                look(&db, "1.0.1.0").unwrap().is_none(),
                "past the end of the /24"
            );
            assert!(look(&db, "0.255.255.255").unwrap().is_none());
            assert_eq!(look(&db, "0.0.0.0").unwrap().unwrap().country, Some(*b"ZZ"));
            assert_eq!(
                look(&db, "255.255.255.255").unwrap().unwrap().country,
                Some(*b"YY")
            );
            assert!(look(&db, "255.255.255.254").unwrap().is_none());
            // No data.
            assert!(look(&db, "4.4.4.4").unwrap().is_none());
            // An IPv4-mapped IPv6 address is the IPv4 address.
            assert_eq!(
                look(&db, "::ffff:1.0.0.1").unwrap().unwrap().country,
                Some(*b"AU")
            );
            if ipv == 6 {
                assert_eq!(
                    look(&db, "2001:db8:1::1").unwrap().unwrap().city.as_deref(),
                    Some("Amsterdam")
                );
                assert!(look(&db, "2001:db9::1").unwrap().is_none());
                assert_eq!(look(&db, "2606:4700::1").unwrap().unwrap().asn, Some(13335));
                assert_eq!(
                    look(&db, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
                        .unwrap()
                        .unwrap()
                        .country,
                    Some(*b"XX")
                );
                assert!(
                    look(&db, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")
                        .unwrap()
                        .is_none()
                );
            } else {
                // An IPv4 tree has nothing for an IPv6 address that is not a mapped one.
                assert!(look(&db, "2001:db8::1").unwrap().is_none());
            }
        }
    }
}

/// REQ: OBS-902 (T26.10 AC 2) - an IPv6 tree whose IPv4 walk ends before 96 bits: a record at
/// `::/64` answers every IPv4 address, and a "no data" at `::/8` answers none.
#[test]
fn obs_902_mmdb_ipv4_walk_ends_before_96_bits() {
    for rs in [24, 28, 32] {
        let sp = Spec::new(rs, 6)
            .net("::", 64, city("AQ", "Whole", 1.0, 1.0))
            .net("2001:db8::", 32, city("NL", "Amsterdam", 52.0, 4.0));
        let db = open(build::build(&sp).unwrap()).unwrap();
        assert_eq!(db.v4, Next::Data(0));
        assert_eq!(
            look(&db, "9.9.9.9").unwrap().unwrap().city.as_deref(),
            Some("Whole")
        );
        assert_eq!(
            look(&db, "::ffff:9.9.9.9")
                .unwrap()
                .unwrap()
                .city
                .as_deref(),
            Some("Whole")
        );
        assert_eq!(
            look(&db, "2001:db8::5").unwrap().unwrap().city.as_deref(),
            Some("Amsterdam")
        );
        // a "no data" end of the walk: only v6 networks elsewhere
        let sp = Spec::new(rs, 6).net("2001:db8::", 32, city("NL", "Amsterdam", 52.0, 4.0));
        let db = open(build::build(&sp).unwrap()).unwrap();
        assert!(look(&db, "9.9.9.9").unwrap().is_none());
        assert!(matches!(db.v4, Next::Node(_) | Next::NoData));
    }
}

/// A shared value reached through pointers of every length, in the data and as map keys.
#[test]
fn obs_902_mmdb_pointers_of_every_form() {
    let mut prefix = Vec::new();
    // offset 0: the string "Amsterdam"; the key "iso_code" at its own offset
    let name = prefix.len() as u64;
    build::encode(&s("Amsterdam"), &mut prefix);
    let key = prefix.len() as u64;
    build::encode(&s("iso_code"), &mut prefix);
    let nl = prefix.len() as u64;
    build::encode(&s("NL"), &mut prefix);
    // Padding so the targets of the longer forms exist: 2048 bytes puts the next at a 19-bit one.
    prefix.extend(std::iter::repeat_n(0u8, 3000));
    let far = prefix.len() as u64;
    build::encode(&s("Far City"), &mut prefix);
    let mut rec = Vec::new();
    // { country: { <ptr key>: <ptr> }, city: { names: { en: <ptr> } } }
    header(7, 2, &mut rec);
    build::encode(&s("country"), &mut rec);
    header(7, 1, &mut rec);
    pointer(key, &mut rec);
    pointer(nl, &mut rec);
    build::encode(&s("city"), &mut rec);
    header(7, 1, &mut rec);
    build::encode(&s("names"), &mut rec);
    header(7, 1, &mut rec);
    build::encode(&s("en"), &mut rec);
    pointer(far, &mut rec);
    let rec_at = prefix.len() as u64;
    prefix.extend(rec);
    let mut sp = Spec::new(28, 6).at("10.0.0.0", 8, rec_at);
    sp.data_prefix = prefix;
    // a second record with the near string through a 11-bit pointer
    sp = sp.net(
        "11.0.0.0",
        8,
        map(vec![(
            "city",
            map(vec![("names", map(vec![("en", V::Ptr(name))]))]),
        )]),
    );
    let db = open(build::build(&sp).unwrap()).unwrap();
    let r = look(&db, "10.1.1.1").unwrap().unwrap();
    assert_eq!(r.country, Some(*b"NL"));
    assert_eq!(r.city.as_deref(), Some("Far City"));
    assert_eq!(
        look(&db, "11.2.2.2").unwrap().unwrap().city.as_deref(),
        Some("Amsterdam")
    );
    // the forms themselves
    for t in [
        0u64,
        2047,
        2048,
        526_335,
        526_336,
        600_000,
        134_000_000,
        3_000_000_000,
    ] {
        let mut b = Vec::new();
        pointer(t, &mut b);
        let mut pages = Pages::new();
        let src: Vec<u8> = b
            .iter()
            .copied()
            .chain(std::iter::repeat_n(0u8, 8))
            .collect();
        let mut d = Dec {
            src: &src,
            pages: &mut pages,
            base: 0,
            len: src.len() as u64,
            ops: 0,
            ptrs: 0,
        };
        let h = d.head(0).unwrap();
        assert_eq!(h.kind, Kind::Pointer(t), "{t}");
        assert_eq!(h.next, b.len() as u64);
    }
}

/// A file with `data` as the raw start of its data section, and one network pointing at it.
fn raw(data: &[u8]) -> Mmdb {
    let mut sp = Spec::new(24, 4).at("1.0.0.0", 8, 0);
    sp.data_prefix = data.to_vec();
    open(build::build(&sp).unwrap()).unwrap()
}

fn raw_err(data: &[u8]) -> Error {
    look(&raw(data), "1.2.3.4").unwrap_err()
}

fn v(parts: &[Part<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        p(&mut out);
    }
    out
}

/// REQ: OBS-902, NFR-003 (T26.10 AC 2) - the refusals of a corrupt file, one by one.
#[test]
#[allow(clippy::too_many_lines)] // one list of refusals
fn obs_902_mmdb_refuses_corrupt_files() {
    let good = build::build(&spec(28, 6)).unwrap();
    assert!(open(good.clone()).is_ok());

    // a bad marker
    let mut b = good.clone();
    let at = b.windows(MARKER.len()).rposition(|w| w == MARKER).unwrap();
    b[at + 3] ^= 0xff;
    assert_eq!(open(b).unwrap_err(), Error::NoMarker);
    assert_eq!(open(vec![1, 2, 3]).unwrap_err(), Error::NoMarker);
    assert_eq!(open(Vec::new()).unwrap_err(), Error::NoMarker);
    // a marker outside the last 128 KiB
    let mut b = good.clone();
    b.extend(std::iter::repeat_n(0u8, 130 * 1024));
    assert_eq!(open(b).unwrap_err(), Error::NoMarker);

    // the file past the limit
    assert_eq!(
        Mmdb::open(Box::new(good.clone()), 10).unwrap_err(),
        Error::TooLarge
    );

    // the metadata: a bad record size, a bad ip version, a bad major version, a missing key
    let sp = spec(28, 6);
    let (tree, data, nc) = parts(&sp).unwrap();
    let meta = |edit: Edit<'_>| {
        let V::Map(mut m) = build::metadata(&sp, nc) else {
            unreachable!()
        };
        edit(&mut m);
        assemble(&tree, &data, &V::Map(m))
    };
    let set = |k: &'static str, val: V| {
        move |m: &mut Vec<(String, V)>| {
            for e in m.iter_mut() {
                if e.0 == k {
                    e.1 = val.clone();
                }
            }
        }
    };
    assert_eq!(
        open(meta(&set("record_size", V::U16(26)))).unwrap_err(),
        Error::BadRecordSize
    );
    assert_eq!(
        open(meta(&set("record_size", V::U16(0)))).unwrap_err(),
        Error::BadRecordSize
    );
    assert_eq!(
        open(meta(&set("ip_version", V::U16(5)))).unwrap_err(),
        Error::BadVersion
    );
    assert_eq!(
        open(meta(&set("binary_format_major_version", V::U16(3)))).unwrap_err(),
        Error::BadVersion
    );
    assert_eq!(
        open(meta(&set("node_count", V::U32(0)))).unwrap_err(),
        Error::BadMetadata
    );
    assert_eq!(
        open(meta(&|m| m.retain(|e| e.0 != "database_type"))).unwrap_err(),
        Error::BadMetadata
    );
    // a tree past the end: more nodes than the file holds
    assert_eq!(
        open(meta(&set("node_count", V::U32(nc + 1000)))).unwrap_err(),
        Error::TreeOutOfBounds
    );
    assert_eq!(
        open(meta(&set("node_count", V::U32(u32::MAX)))).unwrap_err(),
        Error::TreeOutOfBounds
    );
    // no data section
    let mut empty = tree.clone();
    empty.extend_from_slice(&[0u8; 16]);
    empty.extend_from_slice(MARKER);
    build::encode(&build::metadata(&sp, nc), &mut empty);
    assert_eq!(open(empty).unwrap_err(), Error::EmptyData);
    // a metadata pointer outside the metadata
    let bad = meta(&set("database_type", V::Ptr(2_000_000)));
    assert_eq!(open(bad).unwrap_err(), Error::BadMetadata);
    // a data-cache container and an end marker in the metadata
    let mut m = Vec::new();
    header(7, 1, &mut m);
    build::encode(&s("node_count"), &mut m);
    header(12, 0, &mut m);
    let f = {
        let mut f = tree.clone();
        f.extend_from_slice(&[0u8; 16]);
        f.extend_from_slice(&data);
        f.extend_from_slice(MARKER);
        f.extend(m);
        f
    };
    assert_eq!(open(f).unwrap_err(), Error::BadMetadata);

    // a record that points outside the data section, caught at install and at the lookup
    let sp2 = Spec::new(24, 4).at("1.0.0.0", 8, 5_000);
    let mut sp2 = sp2;
    sp2.data_prefix = vec![0xa0];
    let db = open(build::build(&sp2).unwrap()).unwrap();
    assert_eq!(look(&db, "1.2.3.4").unwrap_err(), Error::BadPointer);
    assert_eq!(db.verify_tree(|_| true).unwrap_err(), Error::BadPointer);
    // a record in the reserved range just above node_count
    let (mut tree3, data3, nc3) =
        parts(&Spec::new(32, 4).net("1.0.0.0", 8, city("AU", "A", 1.0, 1.0))).unwrap();
    let mut sp3 = Spec::new(32, 4);
    sp3.nets
        .push((ip("1.0.0.0"), 8, Rec::Val(city("AU", "A", 1.0, 1.0))));
    // rewrite the first data record as node_count + 3
    let at = tree3
        .as_chunks::<4>()
        .0
        .iter()
        .position(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) == nc3 + 16)
        .unwrap();
    tree3[at * 4..at * 4 + 4].copy_from_slice(&(nc3 + 3).to_be_bytes());
    let db = open(assemble(&tree3, &data3, &build::metadata(&sp3, nc3))).unwrap();
    assert_eq!(db.verify_tree(|_| true).unwrap_err(), Error::BadPointer);
    // a walk that ends on a node after the last bit is corrupt, not a panic
    let mut sp4 = Spec::new(24, 4);
    sp4.data_prefix = vec![0xa0];
    let (mut tree4, data4, nc4) = parts(&sp4.clone().at("1.0.0.0", 1, 0)).unwrap();
    // every record of node 0 points back at node 0: a loop in the tree
    tree4.fill(0);
    let db = open(assemble(&tree4, &data4, &build::metadata(&sp4, nc4))).unwrap();
    assert_eq!(look(&db, "1.2.3.4").unwrap_err(), Error::Corrupt);

    // a pointer out of bounds, in the data
    assert_eq!(
        raw_err(&v(&[&|o| pointer(1_000_000, o)])),
        Error::BadPointer
    );
    // a pointer loop: a map whose value points back at the map, and a pointer to a pointer
    let mut looped = Vec::new();
    header(7, 1, &mut looped);
    build::encode(&s("city"), &mut looped);
    header(7, 1, &mut looped);
    build::encode(&s("names"), &mut looped);
    header(7, 1, &mut looped);
    build::encode(&s("en"), &mut looped);
    pointer(0, &mut looped);
    assert!(matches!(
        raw_err(&looped),
        Error::TooDeep | Error::PointerLoop
    ));
    let mut pp = Vec::new();
    pointer(2, &mut pp);
    pointer(0, &mut pp);
    assert_eq!(raw_err(&pp), Error::PointerLoop);
    // deep nesting
    let mut deep = Vec::new();
    for _ in 0..40 {
        header(7, 1, &mut deep);
        build::encode(&s("city"), &mut deep);
    }
    build::encode(&s("x"), &mut deep);
    assert_eq!(raw_err(&deep), Error::TooDeep);
    let mut deep_arr = Vec::new();
    for _ in 0..40 {
        header(11, 1, &mut deep_arr);
    }
    header(14, 1, &mut deep_arr);
    // arrays are only descended into where wanted: skipped ones are bounded too
    let mut skipped = Vec::new();
    header(7, 1, &mut skipped);
    build::encode(&s("registered_country"), &mut skipped);
    skipped.extend(deep_arr);
    assert_eq!(raw_err(&skipped), Error::TooDeep);
    // a huge size: a map of 100,000 entries, a string larger than the data, an array of 1,000
    let mut huge = Vec::new();
    header(7, 100_000, &mut huge);
    assert_eq!(raw_err(&huge), Error::TooBig);
    let mut huge = Vec::new();
    header(7, 1, &mut huge);
    build::encode(&s("city"), &mut huge);
    header(2, 16_000_000, &mut huge);
    huge.extend_from_slice(b"abc");
    assert_eq!(raw_err(&huge), Error::Corrupt);
    let mut huge = Vec::new();
    header(11, 1_000, &mut huge);
    assert_eq!(raw_err(&huge), Error::TooBig);
    // a map that visits more items than one record may
    let mut many = Vec::new();
    header(7, 500, &mut many);
    for i in 0..500 {
        build::encode(&s(&format!("k{i}")), &mut many);
        header(7, 20, &mut many);
        for j in 0..20 {
            build::encode(&s(&format!("j{j}")), &mut many);
            build::encode(&V::Bool(true), &mut many);
        }
    }
    assert_eq!(raw_err(&many), Error::TooBig);
    // bad UTF-8 in a value, in a key, and in the middle of a long string
    let mut bad = Vec::new();
    header(7, 1, &mut bad);
    build::encode(&s("autonomous_system_organization"), &mut bad);
    header(2, 2, &mut bad);
    bad.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(raw_err(&bad), Error::BadUtf8);
    let mut bad = Vec::new();
    header(7, 1, &mut bad);
    header(2, 2, &mut bad);
    bad.extend_from_slice(&[0xc3, 0x28]);
    build::encode(&V::Bool(true), &mut bad);
    assert_eq!(raw_err(&bad), Error::BadUtf8);
    let mut bad = Vec::new();
    header(7, 1, &mut bad);
    build::encode(&s("autonomous_system_organization"), &mut bad);
    header(2, 300, &mut bad);
    bad.extend(std::iter::repeat_n(b'a', 100));
    bad.push(0xff);
    bad.extend(std::iter::repeat_n(b'a', 199));
    assert_eq!(raw_err(&bad), Error::BadUtf8);
    // a data-cache container (12) and an end marker (13) in a record
    for ty in [12u8, 13] {
        let mut b = Vec::new();
        header(7, 1, &mut b);
        build::encode(&s("city"), &mut b);
        header(ty, 0, &mut b);
        assert_eq!(raw_err(&b), Error::BadType, "type {ty}");
        let mut top = Vec::new();
        header(ty, 0, &mut top);
        assert_eq!(raw_err(&top), Error::BadType, "type {ty}");
    }
    // an extended byte of 0, or past 15
    assert_eq!(raw_err(&[0x00, 0x00]), Error::BadType);
    assert_eq!(raw_err(&[0x00, 0x09]), Error::BadType);
    // a map key that is not a string
    let mut nk = Vec::new();
    header(7, 1, &mut nk);
    build::encode(&V::U16(1), &mut nk);
    build::encode(&V::U16(1), &mut nk);
    assert_eq!(raw_err(&nk), Error::BadType);
    // fixed-size types of the wrong size, in a wanted position and in a skipped one
    for (ty, size) in [
        (3u8, 4usize),
        (3, 9),
        (15, 8),
        (5, 3),
        (6, 5),
        (8, 5),
        (9, 9),
        (10, 17),
    ] {
        for key in ["latitude", "unwanted"] {
            let mut b = Vec::new();
            header(7, 1, &mut b);
            build::encode(&s("location"), &mut b);
            header(7, 1, &mut b);
            build::encode(&s(key), &mut b);
            header(ty, size, &mut b);
            b.extend(std::iter::repeat_n(0u8, size));
            assert_eq!(raw_err(&b), Error::BadSize, "type {ty} size {size} {key}");
        }
    }
    // a boolean with a size above 1
    let mut bo = Vec::new();
    header(7, 1, &mut bo);
    build::encode(&s("x"), &mut bo);
    header(14, 2, &mut bo);
    assert_eq!(raw_err(&bo), Error::BadSize);
    // a value that runs past the data section
    let mut cut = Vec::new();
    header(7, 1, &mut cut);
    build::encode(&s("autonomous_system_number"), &mut cut);
    header(6, 4, &mut cut);
    cut.push(1);
    let db = {
        let mut sp = Spec::new(24, 4).at("1.0.0.0", 8, 0);
        sp.data_prefix = cut;
        open(build::build(&sp).unwrap()).unwrap()
    };
    assert_eq!(look(&db, "1.1.1.1").unwrap_err(), Error::Corrupt);
}

/// REQ: OBS-902 (T26.10) - a value of a type the node does not use is skipped, a long string is
/// cut at a character boundary, and a float that is not a number places nothing.
#[test]
fn obs_902_mmdb_reads_what_it_uses_and_skips_the_rest() {
    let long = format!("{}\u{20ac}\u{20ac}{}", "a".repeat(254), "b".repeat(100));
    let rec = map(vec![
        (
            "zzz",
            V::Arr(vec![
                V::Bytes(vec![1, 2, 3]),
                V::I32(-5),
                V::U64(1 << 40),
                V::F32(1.5),
                V::Bool(true),
            ]),
        ),
        ("autonomous_system_organization", s(&long)),
        ("autonomous_system_number", V::U32(65_000)),
        (
            "location",
            map(vec![
                ("latitude", V::F64(f64::NAN)),
                ("longitude", V::F64(10.0)),
                ("accuracy_radius", V::U16(7)),
            ]),
        ),
        ("country", map(vec![("iso_code", s("a1"))])),
    ]);
    let sp = Spec::new(24, 4).net("1.0.0.0", 8, rec);
    let db = open(build::build(&sp).unwrap()).unwrap();
    let r = look(&db, "1.9.9.9").unwrap().unwrap();
    let org = r.owner.unwrap();
    assert!(org.len() <= MAX_STR && org.is_char_boundary(org.len()));
    assert_eq!(
        org.len(),
        254,
        "the euro sign would end at 260, so the cut is before it"
    );
    assert_eq!(r.asn, Some(65_000));
    assert_eq!((r.lat, r.lon), (None, None), "a coordinate is a pair");
    assert_eq!(r.accuracy_km, Some(7));
    assert_eq!(r.country, None, "a1 is not a country code (digits)");
}

/// REQ: OBS-902, OPS-011 (ADR-908) - the strings of a file lose control and format characters
/// where they enter: the metadata's `database_type` and `description.en`, and the city, region and
/// owner strings of a record.
#[test]
fn obs_902_mmdb_strings_are_cleaned() {
    assert_eq!(
        clean("\u{1b}[31mred\u{0}\n\ttab\u{202e}rtl\u{200b}\u{7f}\u{85} "),
        "[31mred  tabrtl"
    );
    assert_eq!(clean("  Zürich 東京  "), "Zürich 東京");
    let dirty = "A\u{1b}[2J\r\nB\u{0}C\u{202e}D";
    let mut sp = Spec::new(24, 6)
        .net(
            "1.0.0.0",
            24,
            map(vec![
                ("city", map(vec![("names", map(vec![("en", s(dirty))]))])),
                (
                    "subdivisions",
                    V::Arr(vec![map(vec![
                        ("iso_code", s("N\u{0}H")),
                        ("names", map(vec![("en", s(dirty))])),
                    ])]),
                ),
            ]),
        )
        .net(
            "8.8.8.0",
            24,
            map(vec![("autonomous_system_organization", s(dirty))]),
        );
    sp.database_type = dirty.to_owned();
    sp.description = dirty.to_owned();
    let db = open(build::build(&sp).unwrap()).unwrap();
    let want = "A[2J  BCD";
    assert_eq!(db.meta.database_type, want);
    assert_eq!(db.meta.description, want);
    let c = look(&db, "1.0.0.1").unwrap().unwrap();
    assert_eq!(c.city.as_deref(), Some(want));
    assert_eq!(c.region.as_deref(), Some(want));
    assert_eq!(c.region_code.as_deref(), Some("NH"));
    let o = look(&db, "8.8.8.8").unwrap().unwrap();
    assert_eq!(o.owner.as_deref(), Some(want));
}

/// REQ: OBS-902 - a page set belongs to one database: used with another it is emptied first, and
/// never answers with the other file's bytes.
#[test]
fn obs_902_mmdb_page_set_is_bound_to_one_database() {
    let file = |cc: &str, name: &str| {
        build::build(&Spec::new(24, 4).net("1.0.0.0", 24, city(cc, name, 1.0, 2.0))).unwrap()
    };
    let a = open(file("AU", "Sydney")).unwrap();
    let b = open(file("NL", "Utrecht")).unwrap();
    let mut pages = Pages::new();
    for _ in 0..2 {
        let x = a.lookup(ip("1.0.0.1"), &mut pages).unwrap().unwrap();
        let y = b.lookup(ip("1.0.0.1"), &mut pages).unwrap().unwrap();
        assert_eq!(x.city.as_deref(), Some("Sydney"));
        assert_eq!(y.city.as_deref(), Some("Utrecht"));
        assert_eq!(x.country, Some(*b"AU"));
        assert_eq!(y.country, Some(*b"NL"));
    }
}

/// REQ: OBS-902 - the install pass decodes records: a good file passes, a file of another kind
/// and a valid tree over garbage data do not.
#[test]
fn obs_902_mmdb_records_pass() {
    let good = open(build::build(&spec(28, 6)).unwrap()).unwrap();
    good.verify_records("city").unwrap();
    good.verify_records("CITY").unwrap();
    assert_eq!(good.verify_records("asn").unwrap_err(), Error::BadMetadata);
    let mut sp = Spec::new(24, 4).at("1.0.0.0", 8, 0);
    sp.data_prefix = vec![0xff; 8];
    let bad = open(build::build(&sp).unwrap()).unwrap();
    assert!(bad.verify_tree(|_| true).is_ok());
    assert!(bad.verify_records("city").is_err());
}

/// The fuzz seeds in `fuzz/seeds/mmdb`: mode-0 inputs (a zero byte, then a whole file): small files
/// at each record size and IP version, and the crafted files of the review findings (control
/// characters in every string; a good tree over garbage records). Run by hand to rewrite them:
/// `WRENDNS_MMDB_SEEDS=fuzz/seeds/mmdb cargo test -p wrendns --bin wrendns -- mmdb_write_fuzz_seeds --ignored`.
/// The test that always runs checks that they are still what the writer makes.
fn fuzz_seeds() -> Vec<(String, Vec<u8>)> {
    let dirty = "A\u{1b}[2J\r\nB\u{0}C\u{202e}D";
    let mut out = Vec::new();
    for rs in [24u16, 28, 32] {
        for ipv in [4u16, 6] {
            let sp = Spec::new(rs, ipv).net("1.0.0.0", 24, city("AU", "Sydney", -33.86, 151.2));
            out.push((format!("city-{rs}-v{ipv}"), build::build(&sp).unwrap()));
        }
    }
    let mut sp = Spec::new(28, 6).net(
        "8.8.8.0",
        24,
        map(vec![
            ("autonomous_system_number", V::U32(15169)),
            ("autonomous_system_organization", s(dirty)),
        ]),
    );
    sp.database_type = dirty.to_owned();
    sp.description = dirty.to_owned();
    out.push(("control-characters".to_owned(), build::build(&sp).unwrap()));
    let mut sp = Spec::new(24, 6).at("8.8.8.0", 24, 0);
    sp.data_prefix = vec![0xff; 8];
    out.push(("tree-over-garbage".to_owned(), build::build(&sp).unwrap()));
    out
}

#[test]
#[ignore = "rewrites the fuzz seeds: WRENDNS_MMDB_SEEDS=<dir>"]
fn obs_902_mmdb_write_fuzz_seeds() {
    let Some(dir) = std::env::var_os("WRENDNS_MMDB_SEEDS") else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    for (name, file) in fuzz_seeds() {
        let mut input = vec![0u8];
        input.extend_from_slice(&file);
        std::fs::write(Path::new(&dir).join(name), input).unwrap();
    }
}

/// REQ: OBS-902, NFR-004 - every fuzz seed opens or is refused cleanly, and is small enough for the
/// run's `-max_len`.
#[test]
fn obs_902_mmdb_fuzz_seeds_are_sound() {
    for (name, file) in fuzz_seeds() {
        assert!(file.len() < 1400, "{name}: {}", file.len());
        if let Ok(db) = open(file) {
            let _ = db.verify_tree(|_| true);
            let _ = db.verify_records("city");
        }
    }
}

/// A request keeps at most 64 pages (256 KiB), and reads the top of the tree once.
#[test]
fn obs_902_mmdb_page_set_is_bounded() {
    // a tree of a few thousand nodes so lookups touch many pages
    let mut sp = Spec::new(24, 4);
    for i in 0..2000u32 {
        sp = sp.net(
            &format!("{}.{}.0.0", i / 256 + 1, i % 256),
            16,
            city("AU", "S", 1.0, 1.0),
        );
    }
    let db = open(build::build(&sp).unwrap()).unwrap();
    let mut pages = Pages::new();
    for i in 0..2000u32 {
        let r = db
            .lookup(ip(&format!("{}.{}.1.1", i / 256 + 1, i % 256)), &mut pages)
            .unwrap();
        assert!(r.is_some());
        assert!(pages.held() <= MAX_PAGES);
    }
    let first = pages.reads;
    assert!(first > 0);
    // the same lookup again reads nothing it holds
    let mut pages = Pages::new();
    db.lookup(ip("1.1.1.1"), &mut pages).unwrap();
    let once = pages.reads;
    db.lookup(ip("1.1.1.2"), &mut pages).unwrap();
    assert_eq!(
        pages.reads, once,
        "the second lookup is served from the set"
    );
    // no time: the first read is refused
    let mut none = Pages::with_budget(Duration::ZERO);
    assert_eq!(
        db.lookup(ip("1.1.1.1"), &mut none).unwrap_err(),
        Error::Budget
    );
}

/// REQ: OBS-902 (T26.10 AC 2) - the install-time pass accepts a good file and refuses a damaged
/// tree, and can be stopped.
#[test]
fn obs_902_mmdb_tree_pass() {
    for rs in [24, 28, 32] {
        let good = build::build(&spec(rs, 6)).unwrap();
        let db = open(good.clone()).unwrap();
        let mut seen = 0u64;
        db.verify_tree(|n| {
            seen = n;
            true
        })
        .unwrap();
        assert_eq!(seen, u64::from(db.meta.node_count) * u64::from(rs) / 4);
        assert_eq!(db.verify_tree(|_| false).unwrap_err(), Error::Budget);
        // every record of the last node made huge
        let mut bad = good;
        let tree = usize::try_from(db.tree_size).unwrap();
        for b in &mut bad[tree - usize::from(rs / 4)..tree] {
            *b = 0xff;
        }
        let db = open(bad).unwrap();
        assert!(db.verify_tree(|_| true).is_err(), "{rs}");
    }
}

/// A deterministic mutation run: no panic, whatever the bytes. (The fuzz target runs the same
/// code for longer.)
#[test]
fn obs_902_mmdb_mutations_never_panic() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for rs in [24, 28, 32] {
        let good = build::build(&spec(rs, 6)).unwrap();
        for _ in 0..3000 {
            let mut b = good.clone();
            for _ in 0..=(rnd() % 4) {
                let i = usize::try_from(rnd()).unwrap() % b.len();
                b[i] = (rnd() & 0xff) as u8;
            }
            if let Ok(db) = open(b) {
                let _ = db.verify_tree(|_| true);
                for a in [
                    "1.0.0.1",
                    "8.8.8.8",
                    "2001:db8::1",
                    "::ffff:1.0.0.1",
                    "255.255.255.255",
                ] {
                    let _ = look(&db, a);
                }
            }
        }
    }
}

/// A file with a sparse data section of `pad` bytes (no disk is used): its heap cost must not
/// depend on it.
#[cfg(unix)]
fn sparse_file(path: &Path, pad: u64) {
    use std::io::{Seek, SeekFrom, Write};
    let sp = spec(28, 6);
    let (tree, data, nc) = parts(&sp).unwrap();
    let mut f = File::create(path).unwrap();
    f.write_all(&tree).unwrap();
    f.write_all(&[0u8; 16]).unwrap();
    f.write_all(&data).unwrap();
    f.seek(SeekFrom::Current(i64::try_from(pad).unwrap()))
        .unwrap();
    f.write_all(MARKER).unwrap();
    let mut m = Vec::new();
    build::encode(&build::metadata(&sp, nc), &mut m);
    f.write_all(&m).unwrap();
}

/// The child of `obs_902_mmdb_lookup_not_resident`: opens the file named by the environment,
/// looks up a few thousand addresses and prints its peak resident memory.
#[cfg(target_os = "linux")]
#[test]
fn obs_902_mmdb_memory_child() {
    let Some(p) = std::env::var_os("M26_MMDB_FILE") else {
        return;
    };
    let db = Mmdb::open_file(Path::new(&p), BIG).unwrap();
    let mut n = 0u32;
    for i in 0..20_000u32 {
        let mut pages = Pages::new();
        let a = IpAddr::from([1, 0, 0, (i % 250) as u8]);
        if db.lookup(a, &mut pages).unwrap().is_some() {
            n += 1;
        }
        let _ = db.lookup(ip("2001:db8::1"), &mut pages).unwrap();
    }
    assert!(n > 0);
    // Mapped, the file would not count below.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    assert!(!maps.contains(Path::new(&p).to_str().unwrap()), "{maps}");
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib = |key: &str| -> u64 {
        let v = status.lines().find_map(|l| l.strip_prefix(key)).unwrap();
        v.split_whitespace().next().unwrap().parse().unwrap()
    };
    // Without the pages of this program's own file: how many of them the kernel maps depends on what
    // is in its cache just then, and is megabytes in a test build.
    println!("PEAK_KIB={}", kib("VmHWM:").saturating_sub(kib("RssFile:")));
}

/// REQ: OBS-902, NFR-001 (T26.10 AC 3) - the heap does not grow with the file: the peak resident
/// memory, without the program's own file, of a process that looks up in a 16 MiB file is within
/// 1 MiB of one that does in a 64 GiB (sparse) file.
#[cfg(target_os = "linux")]
#[test]
fn obs_902_mmdb_lookup_not_resident() {
    let dir = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let name = module_path!()
        .split_once("::")
        .map_or(String::new(), |(_, m)| {
            format!("{m}::obs_902_mmdb_memory_child")
        });
    let run = |pad: u64, file: &str| -> u64 {
        let p = dir.path().join(file);
        sparse_file(&p, pad);
        let out = std::process::Command::new(&exe)
            .args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env("M26_MMDB_FILE", &p)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.split_once("PEAK_KIB=")
            .map(|(_, r)| {
                r.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .and_then(|x| x.parse().ok())
            .unwrap_or_else(|| panic!("no peak in {text}"))
    };
    let median3 = |pad: u64, file: &str| -> u64 {
        let mut samples = [run(pad, file), run(pad, file), run(pad, file)];
        samples.sort_unstable();
        samples[1]
    };
    let (small, big) = (
        median3(16 << 20, "small.mmdb"),
        median3(1 << 36, "big.mmdb"),
    );
    assert!(
        big <= small + 1024,
        "peak {small} KiB for 16 MiB, {big} KiB for 64 GiB"
    );
}

/// Checks a real file against the reader: `WRENDNS_MMDB_REAL=<path to an unpacked .mmdb>`. Not
/// run by default (the files are the providers' and are never kept in the repository).
#[test]
#[ignore = "needs a real database; WRENDNS_MMDB_REAL=<path>"]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)] // a one-off survey
fn obs_902_mmdb_real_file() {
    let Some(p) = std::env::var_os("WRENDNS_MMDB_REAL") else {
        return;
    };
    let db = Mmdb::open_file(Path::new(&p), BIG).unwrap();
    println!("{:?} size {}", db.meta, db.size());
    let t = Instant::now();
    db.verify_tree(|_| true).unwrap();
    println!("tree pass {:?}", t.elapsed());
    let mut pages = Pages::new();
    for a in [
        "8.8.8.8",
        "1.1.1.1",
        "9.9.9.9",
        "193.0.14.129",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
    ] {
        println!("{a}: {:?}", db.lookup(ip(a), &mut pages));
    }
    // Every distinct record the tree points at is decoded: no error, and how the keys fall.
    let mut seen = std::collections::HashSet::new();
    let mut pages = Pages::new();
    for n in 0..db.meta.node_count {
        let (l, r) = db.node(&mut pages, n).unwrap();
        for v in [l, r] {
            if let Next::Data(o) = db.next(v).unwrap() {
                seen.insert(o);
            }
        }
    }
    let (mut bad, mut with, mut without) = (0u64, 0u64, 0u64);
    let (
        mut city,
        mut region,
        mut region_code,
        mut coords,
        mut accuracy,
        mut asn,
        mut owner,
        mut country,
    ) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let t = Instant::now();
    for o in &seen {
        let mut d = Dec {
            src: &*db.src,
            pages: &mut pages,
            base: db.data_start,
            len: db.data_len,
            ops: 0,
            ptrs: 0,
        };
        match d.decode(*o, 0, &LOCATION) {
            Ok((v, _)) => {
                let l = Location::from_val(&v);
                if l == Location::default() {
                    without += 1;
                } else {
                    with += 1;
                }
                city += u64::from(l.city.is_some());
                region += u64::from(l.region.is_some());
                region_code += u64::from(l.region_code.is_some());
                coords += u64::from(l.lat.is_some() && l.lon.is_some());
                accuracy += u64::from(l.accuracy_km.is_some());
                asn += u64::from(l.asn.is_some());
                owner += u64::from(l.owner.is_some());
                country += u64::from(l.country.is_some());
            }
            Err(_) => bad += 1,
        }
    }
    println!(
        "records {} decoded in {:?}: {bad} refused, {with} with a location, {without} with none; country {country}, region {region}, region code {region_code}, city {city}, coordinates {coords}, accuracy radius {accuracy}, asn {asn}, owner {owner}",
        seen.len(),
        t.elapsed()
    );
    assert_eq!(bad, 0, "the real file has records the reader refuses");
}
