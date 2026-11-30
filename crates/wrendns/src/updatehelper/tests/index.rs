// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-004 (T43.1, ADR-1124 point 10) — the index's new signed fields, read from
//! the fixture `testdata/selfupdate/make.py` makes the way the release workflow makes an index.

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(dir)
        .join(name);
    std::fs::read(p).unwrap()
}

// REQ: OPS-903, OPS-004 — an index with `upgrade_from`, `protocol` and `units` is read by the
// helper's reader and by the daily check's (`updates.rs`); an index without them reads as no
// limit, protocol unknown and units 1.
#[test]
fn ops_903_index_fields_and_older_indexes() {
    let key = String::from_utf8(fixture("selfupdate", "test.pub")).unwrap();
    let ix = fixture("selfupdate", "releases.json");
    let sig = fixture("selfupdate", "releases.json.minisig");
    let new = crate::updatehelper::index::verified(key.trim(), &ix, &sig).unwrap();
    assert_eq!(new.upgrade_from.as_deref(), Some("9.0.0"));
    assert_eq!((new.protocol, new.units()), (Some(1), 1));
    assert_eq!(
        new.asset(super::fakes::TARGET).unwrap().sha256,
        crate::updatehelper::sha256_hex(&fixture("selfupdate", "release-binary"))
    );
    assert_eq!(
        crate::updates::verified(key.trim(), &ix, &sig)
            .unwrap()
            .version,
        "9.9.9"
    );
    // A tampered index does not verify with the helper's reader.
    let mut bad = ix.clone();
    bad[5] ^= 1;
    let r = crate::updatehelper::index::verified(key.trim(), &bad, &sig).unwrap_err();
    assert_eq!(r.code, crate::updatehelper::Code::BadSignature);

    let old_key = String::from_utf8(fixture("updates", "test.pub")).unwrap();
    let ix = fixture("updates", "releases.json");
    let sig = fixture("updates", "releases.json.minisig");
    let old = crate::updatehelper::index::verified(old_key.trim(), &ix, &sig).unwrap();
    assert_eq!(
        (old.units(), old.protocol, old.upgrade_from),
        (1, None, None)
    );
}
