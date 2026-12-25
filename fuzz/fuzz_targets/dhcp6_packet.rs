// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-908, NFR-004 - the DHCPv6 parser (T52.4, ADR-1210). Arbitrary bytes go through `parse6`;
//! what parses stays inside the parser's limits. None may panic: port 547 shares a process with DNS.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wrendns_dhcp::wire6::{MAX_DUID_LEN, MIN_DUID_LEN, foreign_server, parse6};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = parse6(data) else { return };
    for id in [&m.client_id, &m.server_id].into_iter().flatten() {
        assert!((MIN_DUID_LEN..=MAX_DUID_LEN).contains(&id.len()));
    }
    assert!(m.requested.len() * 2 <= data.len());
    let known: Vec<Vec<u8>> = m.server_id.iter().cloned().collect();
    assert!(foreign_server(&m, &known).is_none());
    let _ = m.msg_type.name();
});
