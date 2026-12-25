// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of the wire code. REQ: OPS-008.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use super::*;

fn cfg() -> ReplyConfig {
    ReplyConfig {
        server_ip: Ipv4Addr::new(192, 168, 1, 2),
        mask: Ipv4Addr::new(255, 255, 255, 0),
        router: Some(Ipv4Addr::new(192, 168, 1, 1)),
        dns: Vec::new(),
        ntp: vec![Ipv4Addr::new(192, 168, 1, 1)],
        domain: Some("lan".into()),
        search: vec!["lan".into(), "home.arpa".into()],
        lease_secs: 3600,
        t1_secs: 1800,
        t2_secs: 3150,
    }
}

fn msg(t: MessageType, mac_last: u8, ciaddr: Ipv4Addr) -> Packet {
    let mut hw = [0u8; 16];
    hw[..6].copy_from_slice(&[0xaa, 0xaa, 0xaa, 0xaa, 0xaa, mac_last]);
    Packet {
        xid: 0x1234_5678,
        flags: 0x8000,
        ciaddr,
        giaddr: Ipv4Addr::UNSPECIFIED,
        chaddr: hw,
        hlen: 6,
        htype: 1,
        msg_type: t,
        requested: None,
        server_id: None,
        client_id: None,
        hostname: None,
        param_list: Vec::new(),
        max_size: None,
    }
}

/// A request datagram with the given options bytes.
fn request(opts: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&[1, 2, 3, 4]);
    b[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    b[236..240].copy_from_slice(&MAGIC);
    b.extend_from_slice(opts);
    b
}

fn options(b: &[u8]) -> HashMap<u8, Vec<u8>> {
    let mut opts: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut i = 240;
    while b[i] != 255 {
        let (c, l) = (b[i], usize::from(b[i + 1]));
        opts.entry(c)
            .or_default()
            .extend_from_slice(&b[i + 2..i + 2 + l]);
        i += 2 + l;
    }
    opts
}

/// REQ: OPS-008 - the reply's wire format: header, cookie, and the options.
#[test]
fn ops_008_reply_options() {
    let p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    let b = build(
        &cfg(),
        &p,
        &Reply {
            msg_type: MessageType::Offer,
            yiaddr: Ipv4Addr::new(192, 168, 1, 100),
        },
    );
    assert_eq!(
        (b[0], &b[4..8], &b[16..20]),
        (2, &[0x12, 0x34, 0x56, 0x78][..], &[192, 168, 1, 100][..])
    );
    assert_eq!(&b[236..240], &MAGIC);
    let opts = options(&b);
    assert_eq!(opts[&53], vec![2]);
    assert_eq!(opts[&54], vec![192, 168, 1, 2]);
    assert_eq!(opts[&3], vec![192, 168, 1, 1]);
    assert_eq!(opts[&6], vec![192, 168, 1, 2], "DNS: ourselves by default");
    assert_eq!(opts[&15], b"lan".to_vec());
    assert_eq!(opts[&119], b"\x03lan\x00\x04home\x04arpa\x00".to_vec());
    assert_eq!(opts[&51], 3600u32.to_be_bytes().to_vec());
    assert_eq!(opts[&28], vec![192, 168, 1, 255]);
    assert_eq!(opts[&1], vec![255, 255, 255, 0]);
    assert_eq!(opts[&42], vec![192, 168, 1, 1]);
    assert_eq!(
        opts[&58],
        1800u32.to_be_bytes().to_vec(),
        "T1 is the decided one"
    );
    assert_eq!(
        opts[&59],
        3150u32.to_be_bytes().to_vec(),
        "T2 is the decided one"
    );
    assert!(b.len() >= MIN_REPLY_LEN);
    // Round trip of the request side.
    let mut req = b.clone();
    req[0] = 1;
    let q = parse(&req).unwrap();
    assert_eq!((q.xid, q.msg_type), (0x1234_5678, MessageType::Offer));
    assert_eq!(q.mac_text(), "aa:aa:aa:aa:aa:02");
}

#[test]
fn ops_008_reply_destination() {
    let mut p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    let offer = Reply {
        msg_type: MessageType::Offer,
        yiaddr: Ipv4Addr::new(192, 168, 1, 100),
    };
    assert_eq!(
        destination(&p, &offer, 68, 67),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 68)
    );
    p.giaddr = Ipv4Addr::new(10, 0, 0, 1);
    assert_eq!(
        destination(&p, &offer, 68, 67),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 67)
    );
    let mut p = msg(MessageType::Request, 2, Ipv4Addr::new(192, 168, 1, 100));
    let ack = Reply {
        msg_type: MessageType::Ack,
        yiaddr: p.ciaddr,
    };
    assert_eq!(
        destination(&p, &ack, 68, 67),
        SocketAddrV4::new(p.ciaddr, 68)
    );
    p.giaddr = Ipv4Addr::UNSPECIFIED;
    let nak = Reply {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
    };
    assert_eq!(destination(&p, &nak, 68, 67).ip(), &Ipv4Addr::BROADCAST);
}

#[test]
fn ops_008_parse_reads_options() {
    let b = request(&[
        53, 1, 3, 50, 4, 10, 0, 0, 9, 54, 4, 10, 0, 0, 1, 12, 8, b'M', b'y', b' ', b'P', b'C',
        b'_', b'1', b'!', 55, 2, 1, 3, 0, 0, 255,
    ]);
    let p = parse(&b).unwrap();
    assert_eq!(p.msg_type, MessageType::Request);
    assert_eq!(p.requested, Some(Ipv4Addr::new(10, 0, 0, 9)));
    assert_eq!(p.server_id, Some(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(p.hostname.as_deref(), Some("mypc1"));
    assert_eq!(p.param_list, vec![1, 3]);
    assert_eq!(
        p.client_key(),
        crate::types::ClientKey::Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])
    );
}

#[test]
fn ops_008_parse_client_id_and_hardware() {
    let b = request(&[53, 1, 1, 61, 3, 1, 9, 9, 255]);
    let p = parse(&b).unwrap();
    assert_eq!(p.client_key(), crate::types::ClientKey::Id(vec![1, 9, 9]));
    // No client id and a non-Ethernet hardware address: dropped.
    let mut b = request(&[53, 1, 1, 255]);
    b[2] = 8;
    assert_eq!(parse(&b), Err(WireError::UnsupportedHardware));
    b[1] = 6;
    b[2] = 6;
    assert_eq!(parse(&b), Err(WireError::UnsupportedHardware));
    b[2] = 17;
    assert_eq!(parse(&b), Err(WireError::BadHardwareLength));
}

#[test]
fn ops_008_parse_rejects_truncated_and_overlong_options() {
    // An option whose length runs past the end.
    assert_eq!(
        parse(&request(&[53, 1, 1, 12, 10, b'a'])),
        Err(WireError::TruncatedOption)
    );
    // A code with no length byte.
    assert_eq!(
        parse(&request(&[53, 1, 1, 12])),
        Err(WireError::TruncatedOption)
    );
    // An option 255 bytes long in a short message.
    assert_eq!(
        parse(&request(&[53, 1, 1, 61, 255, 1, 2])),
        Err(WireError::TruncatedOption)
    );
    // Fixed-size options with the wrong size.
    assert_eq!(
        parse(&request(&[53, 2, 1, 1, 255])),
        Err(WireError::BadOptionLength)
    );
    assert_eq!(
        parse(&request(&[53, 1, 1, 50, 3, 1, 2, 3, 255])),
        Err(WireError::BadOptionLength)
    );
    // Message type missing or unknown.
    assert_eq!(parse(&request(&[255])), Err(WireError::NoMessageType));
    assert_eq!(
        parse(&request(&[53, 1, 9, 255])),
        Err(WireError::UnknownMessageType)
    );
    // Header faults.
    assert_eq!(parse(&[1u8; 100]), Err(WireError::TooShort));
    assert_eq!(parse(&vec![1u8; 1501]), Err(WireError::TooLong));
    let mut b = request(&[53, 1, 1, 255]);
    b[0] = 2;
    assert_eq!(parse(&b), Err(WireError::NotRequest));
    b[0] = 1;
    b[236] = 0;
    assert_eq!(parse(&b), Err(WireError::BadCookie));
    // A repeated option 61 is one value, capped.
    let mut o = vec![53, 1, 1];
    for _ in 0..4 {
        o.extend_from_slice(&[61, 255]);
        o.extend_from_slice(&[7u8; 255]);
    }
    o.push(255);
    assert_eq!(parse(&request(&o)).unwrap().client_id.unwrap().len(), 255);
}

#[test]
fn ops_008_search_list_split_rfc3396() {
    let names: Vec<String> = (0..40)
        .map(|i| format!("host{i}.zone-number-{i}.example.org"))
        .collect();
    let encoded = search_list(&names);
    assert!(encoded.len() > 255, "test needs a list over one option");
    let mut c = cfg();
    c.search = names;
    let mut req = msg(MessageType::Request, 3, Ipv4Addr::UNSPECIFIED);
    req.max_size = Some(1500); // a list this long needs a client that takes large messages
    let b = build(
        &c,
        &req,
        &Reply {
            msg_type: MessageType::Ack,
            yiaddr: Ipv4Addr::new(192, 168, 1, 100),
        },
    );
    let mut pieces = Vec::new();
    let mut i = 240;
    while b[i] != 255 {
        let l = usize::from(b[i + 1]);
        if b[i] == 119 {
            assert!(l <= 255);
            pieces.push(b[i + 2..i + 2 + l].to_vec());
        }
        i += 2 + l;
    }
    assert!(pieces.len() >= 2, "several instances of option 119");
    assert_eq!(pieces.concat(), encoded);
    // A name too long to encode is skipped, a huge list is bounded.
    assert!(search_list(&[format!("{}.x", "a".repeat(300))]).len() < 255 + 3);
    let many: Vec<String> = (0..500).map(|i| format!("name{i}.example.org")).collect();
    assert!(search_list(&many).len() <= 1024);
}

#[test]
fn ops_008_nak_and_inform_replies() {
    let p = msg(MessageType::Request, 4, Ipv4Addr::UNSPECIFIED);
    let nak = build(
        &cfg(),
        &p,
        &Reply {
            msg_type: MessageType::Nak,
            yiaddr: Ipv4Addr::UNSPECIFIED,
        },
    );
    let o = options(&nak);
    assert_eq!(
        o.keys().copied().collect::<std::collections::BTreeSet<_>>(),
        [53, 54].into()
    );
    let inf = msg(MessageType::Inform, 4, Ipv4Addr::new(192, 168, 1, 50));
    let ack = build(
        &cfg(),
        &inf,
        &Reply {
            msg_type: MessageType::Ack,
            yiaddr: Ipv4Addr::UNSPECIFIED,
        },
    );
    assert_eq!(&ack[12..16], &[192, 168, 1, 50]);
    assert!(!options(&ack).contains_key(&51));
}

/// REQ: OPS-008 - a stand-in for the fuzz run where no nightly toolchain exists: 200,000
/// deterministic mutations and truncations of valid requests never panic, and what parses builds.
#[test]
fn ops_008_parse_total_on_mutated_input() {
    let base = request(&[
        53, 1, 3, 50, 4, 10, 0, 0, 9, 54, 4, 10, 0, 0, 1, 12, 3, b'a', b'b', b'c', 61, 3, 1, 2, 3,
        255,
    ]);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let c = cfg();
    for _ in 0..200_000 {
        let mut b = base.clone();
        for _ in 0..=(next() % 4) {
            let at = usize::try_from(next() % u64::try_from(b.len()).unwrap()).unwrap();
            b[at] = u8::try_from(next() % 256).unwrap();
        }
        b.truncate(usize::try_from(next() % (u64::try_from(b.len()).unwrap() + 1)).unwrap());
        if let Ok(p) = parse(&b) {
            let _ = build(
                &c,
                &p,
                &Reply {
                    msg_type: MessageType::Ack,
                    yiaddr: p.ciaddr,
                },
            );
        }
    }
}

/// REQ: OPS-008 - a reply stays within 548 bytes without option 57, and within the client's size with it.
#[test]
fn ops_008_reply_size_fit() {
    let mut c = cfg();
    c.dns = vec![Ipv4Addr::new(192, 168, 1, 2); 63];
    c.ntp = vec![Ipv4Addr::new(192, 168, 1, 1); 63];
    c.domain = Some("d".repeat(300));
    c.search = vec!["a.example.com".into(); 60];
    let offer = Reply {
        msg_type: MessageType::Offer,
        yiaddr: Ipv4Addr::new(192, 168, 1, 100),
    };
    let mut p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    let b = build(&c, &p, &offer);
    assert!(b.len() <= 548, "{}", b.len());
    assert!(options(&b).contains_key(&6), "DNS survives the fit");
    p.max_size = Some(1500);
    let b = build(&c, &p, &offer);
    assert!(b.len() <= 1472 && b.len() > 548, "{}", b.len());
    p.max_size = Some(100); // below the legal minimum: taken as 576
    assert!(build(&c, &p, &offer).len() <= 548);
    // Option 57 is parsed.
    let q = parse(&request(&[53, 1, 1, 57, 2, 0x05, 0xdc, 255])).unwrap();
    assert_eq!(q.max_size, Some(1500));
}

/// REQ: OPS-008 - the hardware type is echoed; a NAK through a relay is marked broadcast.
#[test]
fn ops_008_reply_htype_and_nak_flags() {
    let mut p = msg(MessageType::Request, 2, Ipv4Addr::UNSPECIFIED);
    p.htype = 32;
    p.flags = 0;
    p.giaddr = Ipv4Addr::new(10, 0, 0, 1);
    let nak = Reply {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
    };
    let b = build(&cfg(), &p, &nak);
    assert_eq!(b[1], 32);
    assert_eq!(&b[10..12], &[0x80, 0x00]);
    p.giaddr = Ipv4Addr::UNSPECIFIED;
    assert_eq!(&build(&cfg(), &p, &nak)[10..12], &[0, 0]);
}
