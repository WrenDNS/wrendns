// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, NFR-004 - the DHCPv6 parser (T52.4, ADR-1210). Arbitrary bytes go through `parse6`;
//! what parses stays inside the parser's limits. None may panic: port 547 shares a process with DNS.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wrendns_dhcp::wire6::{
    MAX_DUID_LEN, MAX_REPLY6_LEN, MIN_DUID_LEN, Settings6, build_reply6, duid_uuid, foreign_server,
    may_answer, parse6,
};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = parse6(data) else { return };
    for id in [&m.client_id, &m.server_id].into_iter().flatten() {
        assert!((MIN_DUID_LEN..=MAX_DUID_LEN).contains(&id.len()));
    }
    assert!(m.requested.len() * 2 <= data.len());
    let known: Vec<Vec<u8>> = m.server_id.iter().cloned().collect();
    assert!(foreign_server(&m, &known).is_none());
    let _ = m.msg_type.name();
    // REQ: OPS-908 (T52.5) - a reply parses back, fits one packet and never holds an address.
    let own = duid_uuid([7; 16]);
    if may_answer(&m, true, &own).is_ok() {
        let s = Settings6 {
            server_id: own.clone(),
            dns: vec![std::net::Ipv6Addr::LOCALHOST; data.len() % 9],
            search: vec!["a.example".into(); data.len() % 200],
            refresh_secs: 600,
        };
        let b = build_reply6(&m, &s);
        assert!(b.len() <= MAX_REPLY6_LEN);
        let q = parse6(&b).unwrap();
        assert_eq!((q.xid, q.server_id, q.has_ia), (m.xid, Some(own), false));
    }
});
