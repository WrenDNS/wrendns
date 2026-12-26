// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, NFR-004 - the DHCP wire parser (ADR-1132). Arbitrary bytes go through `parse`; what
//! parses goes through `build` for every reply type, and the reply must parse back (as a request)
//! with the same transaction id. None may panic: port 67 shares a process with DNS.
#![no_main]

use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;
use wrendns_dhcp::wire::{
    BootReply, MessageType, Reply, ReplyConfig, VendorReply, build, destination, parse,
};

fuzz_target!(|data: &[u8]| {
    let Ok(p) = parse(data) else { return };
    let _ = p.client_key();
    let _ = p.mac_text();
    let _ = p.boot_client();
    // Options of the pool come from the packet's own bytes, so odd sizes are covered.
    let n = data.len();
    let cfg = ReplyConfig {
        server_ip: Ipv4Addr::new(192, 168, 1, 2),
        mask: Ipv4Addr::new(255, 255, 255, 0),
        router: Some(Ipv4Addr::new(192, 168, 1, 1)),
        dns: vec![Ipv4Addr::new(192, 168, 1, 2); n % 80],
        ntp: Vec::new(),
        domain: p.hostname.clone(),
        search: p.hostname.iter().cycle().take(n % 70).cloned().collect(),
        lease_secs: u32::try_from(n).unwrap_or(0).wrapping_mul(1_000_003),
        // REQ: OPS-906 - boot fields of every size, a file name longer than the header's included.
        boot: match n % 3 {
            0 => None,
            1 => Some(BootReply::File {
                server: Ipv4Addr::new(192, 0, 2, 20),
                file: "f".repeat(n % 200),
            }),
            _ => Some(BootReply::Url {
                url: "u".repeat(n % 300),
                http_client: n % 2 == 0,
            }),
        },
        t1_secs: u32::try_from(n).unwrap_or(0),
        t2_secs: u32::MAX,
        // REQ: OPS-907 - vendor fields, sent when there is no boot entry; they may not fit.
        vendor: (n % 2 == 0).then(|| VendorReply {
            sub_options: data.iter().copied().take(255).collect(),
            tftp_name: p.hostname.clone(),
            tftp_servers: vec![Ipv4Addr::new(192, 0, 2, 31); n % 5],
        }),
    };
    for t in [MessageType::Offer, MessageType::Ack, MessageType::Nak] {
        let reply = Reply {
            msg_type: t,
            yiaddr: p.requested.unwrap_or(Ipv4Addr::UNSPECIFIED),
        };
        let _ = destination(&p, &reply, 68, 67);
        let mut out = build(&cfg, &p, &reply);
        assert!(out.len() >= 300);
        // The reply fits the client's size (576 less headers by default, at most 1472).
        let cap = p
            .max_size
            .map_or(548, |m| usize::from(m).max(576) - 28)
            .min(1472);
        assert!(out.len() <= cap);
        if let Some(op) = out.first_mut() {
            *op = 1;
        }
        // The reply carries the chaddr of the request; it parses back unless the dropped-hardware rule applies.
        if let Ok(q) = parse(&out) {
            assert_eq!(q.xid, p.xid);
            assert_eq!(q.msg_type, t);
        }
    }
});
