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
        boot: None,
        vendor: None,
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
        vendor_class: Vec::new(),
        user_class: Vec::new(),
        arch: None,
        machine_id: None,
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

/// A DISCOVER as bytes, with `extra` options after the message type.
fn discover_with(extra: &[(u8, &[u8])]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x55]);
    b[236..240].copy_from_slice(&MAGIC);
    b.extend_from_slice(&[53, 1, 1]);
    for (code, v) in extra {
        b.push(*code);
        b.push(u8::try_from(v.len()).unwrap());
        b.extend_from_slice(v);
    }
    b.push(255);
    b
}

const OFFER: Reply = Reply {
    msg_type: MessageType::Offer,
    yiaddr: Ipv4Addr::new(192, 0, 2, 100),
};

fn file_boot() -> BootReply {
    BootReply::File {
        server: Ipv4Addr::new(192, 0, 2, 20),
        file: "ipxe.efi".into(),
    }
}

#[test]
fn ops_906_boot_clients_are_recognised_by_what_they_say() {
    let pxe: &[u8] = b"PXEClient:Arch:00000:UNDI:002001";
    let http: &[u8] = b"HTTPClient:Arch:00016:UNDI:003001";
    for (vendor, arch, want) in [
        (pxe, 0u16, Some(BootClient::Bios)),
        (pxe, 6, Some(BootClient::UefiX86)),
        (pxe, 7, Some(BootClient::UefiX64)),
        (pxe, 9, Some(BootClient::UefiX64)),
        (pxe, 11, Some(BootClient::UefiArm64)),
        (pxe, 16, None),
        (pxe, 2, None),
        (http, 16, Some(BootClient::HttpX64)),
        (http, 19, Some(BootClient::HttpArm64)),
        (http, 7, None),
        (b"MSFT 5.0", 0, None),
        (b"", 7, None),
    ] {
        let p = parse(&discover_with(&[(60, vendor), (93, &arch.to_be_bytes())])).unwrap();
        assert_eq!(p.boot_client(), want, "{vendor:?} {arch}");
        // iPXE also says PXEClient, and wins.
        for class in [&b"iPXE"[..], b"\x04iPXE"] {
            let o: [(u8, &[u8]); 3] = [(60, vendor), (93, &arch.to_be_bytes()), (77, class)];
            let p = parse(&discover_with(&o)).unwrap();
            assert_eq!(p.boot_client(), Some(BootClient::Ipxe));
        }
    }
    // No architecture, or one that is cut short: an ordinary device, not an error.
    let p = parse(&discover_with(&[(60, pxe)])).unwrap();
    assert_eq!(p.boot_client(), None);
    let p = parse(&discover_with(&[(60, pxe), (93, &[7]), (97, &[0; 5])])).unwrap();
    assert_eq!((p.boot_client(), p.machine_id), (None, None));
}

#[test]
fn ops_906_a_file_entry_fills_the_header_and_the_options() {
    let id = [7u8; MACHINE_ID_LEN];
    let p = parse(&discover_with(&[
        (60, b"PXEClient"),
        (93, &[0, 7]),
        (97, &id),
    ]))
    .unwrap();
    let c = ReplyConfig {
        boot: Some(file_boot()),
        ..cfg()
    };
    let built = build_reply(&c, &p, &OFFER);
    assert!(!built.left_out);
    let reply = built.bytes;
    assert_eq!(reply[20..24], [192, 0, 2, 20]);
    assert_eq!(reply[108..117], *b"ipxe.efi\0");
    let o = options(&reply);
    assert_eq!(o[&66], b"192.0.2.20".to_vec());
    assert_eq!(o[&67], b"ipxe.efi".to_vec());
    assert_eq!(o[&97], id.to_vec());
    // Option 60 would send the ROM looking for a PXE boot server.
    assert!(!o.contains_key(&60));
}

#[test]
fn ops_906_a_url_entry_uses_option_67_and_names_http_boot() {
    let p = parse(&discover_with(&[(60, b"HTTPClient"), (93, &[0, 16])])).unwrap();
    for http_client in [true, false] {
        let c = ReplyConfig {
            boot: Some(BootReply::Url {
                url: "http://192.0.2.20/ipxe.efi".into(),
                http_client,
            }),
            ..cfg()
        };
        let b = build(&c, &p, &OFFER);
        let o = options(&b);
        assert_eq!(o[&67], b"http://192.0.2.20/ipxe.efi".to_vec());
        assert_eq!(
            o.get(&60).map(Vec::as_slice),
            http_client.then_some(&b"HTTPClient"[..])
        );
        assert!(b[20..24].iter().chain(&b[108..236]).all(|x| *x == 0));
    }
}

#[test]
fn ops_906_no_boot_fields_in_a_nak_or_an_inform_ack() {
    let plain = cfg();
    let c = ReplyConfig {
        boot: Some(file_boot()),
        ..cfg()
    };
    let p = msg(MessageType::Request, 2, Ipv4Addr::UNSPECIFIED);
    let nak = Reply {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
    };
    assert_eq!(build(&c, &p, &nak), build(&plain, &p, &nak));
    let p = msg(MessageType::Inform, 2, Ipv4Addr::new(192, 0, 2, 9));
    let ack = Reply {
        msg_type: MessageType::Ack,
        yiaddr: Ipv4Addr::UNSPECIFIED,
    };
    assert_eq!(build(&c, &p, &ack), build(&plain, &p, &ack));
}

#[test]
fn ops_906_boot_fields_that_do_not_fit_go_together() {
    let long = "x".repeat(MAX_BOOT_URL_LEN);
    let c = ReplyConfig {
        dns: vec![Ipv4Addr::new(192, 0, 2, 2); 8],
        boot: Some(BootReply::Url {
            url: long,
            http_client: true,
        }),
        ..cfg()
    };
    let mut p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    p.machine_id = Some([1; MACHINE_ID_LEN]);
    let small = build_reply(&c, &p, &OFFER);
    assert!(small.left_out);
    let plain = ReplyConfig {
        boot: None,
        ..c.clone()
    };
    assert_eq!(
        small.bytes,
        build(&plain, &p, &OFFER),
        "as if there were no entry"
    );
    p.max_size = Some(1500);
    let large = build_reply(&c, &p, &OFFER);
    assert!(!large.left_out);
    assert_eq!(options(&large.bytes)[&67].len(), MAX_BOOT_URL_LEN);
}

#[test]
fn ops_907_sub_options_encode_by_type() {
    let ip = Ipv4Addr::new(192, 0, 2, 30);
    // The UniFi form: 01 04 and the controller's address.
    let unifi = encode_sub_options(&[(1, SubValue::Ipv4(vec![ip]))]);
    assert_eq!(unifi, Some(vec![1, 4, 192, 0, 2, 30]));
    let all = encode_sub_options(&[
        (2, SubValue::Text("ab".into())),
        (3, SubValue::U8(7)),
        (4, SubValue::U16(0x0102)),
        (254, SubValue::U32(0x0102_0304)),
    ]);
    let want = vec![2, 2, b'a', b'b', 3, 1, 7, 4, 2, 1, 2, 254, 4, 1, 2, 3, 4];
    assert_eq!(all, Some(want));
    // One byte over the limit is refused, never cut.
    let text = |n: usize| [(9, SubValue::Text("x".repeat(n)))];
    assert_eq!(
        encode_sub_options(&text(253)).unwrap().len(),
        MAX_VENDOR_LEN
    );
    assert_eq!(encode_sub_options(&text(254)), None);
    assert_eq!(encode_sub_options(&text(300)), None);
}

#[test]
fn ops_907_a_vendor_entry_writes_only_its_options() {
    let p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    let plain = options(&build(&cfg(), &p, &OFFER));
    let vendor = VendorReply {
        sub_options: vec![1, 4, 192, 0, 2, 30],
        tftp_name: Some("provision.example.com".into()),
        tftp_servers: vec![Ipv4Addr::new(192, 0, 2, 31), Ipv4Addr::new(192, 0, 2, 32)],
    };
    let c = ReplyConfig {
        vendor: Some(vendor),
        ..cfg()
    };
    let mut got = options(&build(&c, &p, &OFFER));
    assert_eq!(got.remove(&43), Some(vec![1, 4, 192, 0, 2, 30]));
    assert_eq!(got.remove(&66), Some(b"provision.example.com".to_vec()));
    assert_eq!(got.remove(&150), Some(vec![192, 0, 2, 31, 192, 0, 2, 32]));
    assert_eq!(got, plain, "every other option is as before");
    // An empty field writes nothing, and a boot client gets boot options only.
    let c = ReplyConfig {
        vendor: Some(VendorReply::default()),
        ..cfg()
    };
    assert_eq!(options(&build(&c, &p, &OFFER)), plain);
}

#[test]
fn ops_907_vendor_fields_that_do_not_fit_go_together() {
    let c = ReplyConfig {
        vendor: Some(VendorReply {
            sub_options: vec![1; MAX_VENDOR_LEN],
            tftp_name: Some("a".repeat(200)),
            tftp_servers: vec![Ipv4Addr::new(192, 0, 2, 31)],
        }),
        ..cfg()
    };
    let p = msg(MessageType::Discover, 2, Ipv4Addr::UNSPECIFIED);
    let built = build_reply(&c, &p, &OFFER);
    assert!(built.left_out);
    assert_eq!(built.bytes, build(&cfg(), &p, &OFFER));
}
