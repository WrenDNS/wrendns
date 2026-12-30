// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, NFR-004 — the check of a companion's certificate request reads bytes that anything
//! on the network may send. It must never panic, and it takes one form only: what it accepts is at
//! most 1 KiB, keeps its bytes, and names the name that was allowed.
//!
//! The first byte is the length of the allowed name, the name follows, and the rest is the request.
//! A seed file is a request alone, so it is also checked for the vectors' name.
//!
//! The check is included by path, so the fuzzer runs the same source the server builds.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/wrendns/src/acme/csr.rs"]
#[allow(dead_code)]
mod csr;

fn look(der: &[u8], name: &str) {
    match csr::check(der, name) {
        Ok(c) => {
            assert!(der.len() <= csr::MAX_DER);
            assert_eq!((c.der(), c.name()), (der, name));
            assert!(der.windows(name.len()).any(|w| w == name.as_bytes()));
            assert_eq!(c.spki().len(), 91);
        }
        Err(e) => assert!(!e.text(name).is_empty()),
    }
}

fuzz_target!(|data: &[u8]| {
    look(data, "films.home.example.net");
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let Some((name, der)) = rest.split_at_checked(usize::from(n)) else {
        return;
    };
    if let Ok(name) = std::str::from_utf8(name) {
        look(der, name);
    }
});
