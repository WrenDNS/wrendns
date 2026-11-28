// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.1.1, §14.7, C12) — the pin set, the rollover announcements and the
//! verifier, with a tunnel CA of each key type.

use prost::Message;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{ServerName, UnixTime};

use crate::fake_broker::pki::TestCa;
use crate::proto::{CaRollover, CaRolloverSigned};
use crate::rollover_vectors as rv;
use crate::tls::{
    CaKey, KeyType, PinSet, Rollover, RolloverIgnored, Slot, TunnelVerifier, provider,
};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const ISSUED: u64 = 1_800_000_000;
const NOT_BEFORE: u64 = 1_802_592_000;

fn signed_of(seq: u64, new: &str, backup: &str) -> Vec<u8> {
    CaRolloverSigned {
        seq,
        new_spki: unhex(new),
        new_backup_spki: unhex(backup),
        not_before: NOT_BEFORE,
        issued: ISSUED,
    }
    .encode_to_vec()
}

fn key(h: &str) -> CaKey {
    CaKey::from_spki(&unhex(h)).unwrap()
}

// REQ: CLD-901 (§14.7 R1, C8) — the prost encoding of R1's `signed` is the 106 bytes the spec
// gives, and its Ed25519 signature verifies under the current key; the announcement is accepted.
#[test]
fn cld_901_r1_ed25519_rollover_is_accepted() {
    let signed = signed_of(1, rv::R1_NEW_SPKI, rv::R1_NEW_BACKUP_SPKI);
    assert_eq!(signed.len(), 106);
    assert_eq!(&signed[..4], &[0x08, 0x01, 0x12, 0x2c]);
    let mut pins = PinSet::new(key(rv::R1_CURRENT_SPKI), None);
    let r = CaRollover {
        signed,
        sig: unhex(rv::R1_SIG),
    };
    assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Applied));
    assert_eq!(pins.pending.len(), 1);
    assert_eq!(pins.pending[0].key, key(rv::R1_NEW_SPKI));
    assert_eq!(
        pins.pending[0].backup_after,
        Some(key(rv::R1_NEW_BACKUP_SPKI))
    );
    assert_eq!(pins.pending[0].not_before, NOT_BEFORE);
    assert_eq!(pins.last_seq, 1);
}

// REQ: CLD-901 (§14.7 R2, C12) — the P-256 current key verifies the fixed-length `r || s`
// signature over the 153-byte `signed`; the new backup is an Ed25519 key (the algorithm changes).
#[test]
fn cld_901_c12_r2_p256_rollover_is_accepted_by_the_key_type_of_the_pin() {
    let signed = signed_of(2, rv::R2_NEW_SPKI, rv::R2_NEW_BACKUP_SPKI);
    assert_eq!(signed.len(), 153);
    let cur = key(rv::R2_CURRENT_SPKI);
    assert_eq!(cur.kind(), KeyType::P256);
    assert_eq!(key(rv::R2_NEW_BACKUP_SPKI).kind(), KeyType::Ed25519);
    let mut pins = PinSet::new(cur, None);
    let r = CaRollover {
        signed,
        sig: unhex(rv::R2_SIG),
    };
    assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Applied));
    assert_eq!(pins.pending[0].key.kind(), KeyType::P256);
    assert_eq!(
        pins.pending[0].backup_after.as_ref().unwrap().kind(),
        KeyType::Ed25519
    );
}

// REQ: CLD-901 (§14.7) — R2 presented to a node whose current pin is R1's Ed25519 key is ignored.
#[test]
fn cld_901_r2_under_an_ed25519_pin_is_ignored() {
    let mut pins = PinSet::new(key(rv::R1_CURRENT_SPKI), None);
    let r = CaRollover {
        signed: signed_of(2, rv::R2_NEW_SPKI, rv::R2_NEW_BACKUP_SPKI),
        sig: unhex(rv::R2_SIG),
    };
    assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::BadSignature));
    assert!(pins.pending.is_empty() && pins.last_seq == 0);
}

// REQ: CLD-901 (§14.7) — a flipped bit, a 63- or 65-byte sig, and a DER-form sig are ignored.
#[test]
fn cld_901_damaged_signatures_are_ignored() {
    for (cur, new, bk, sig, seq) in [
        (
            rv::R1_CURRENT_SPKI,
            rv::R1_NEW_SPKI,
            rv::R1_NEW_BACKUP_SPKI,
            rv::R1_SIG,
            1,
        ),
        (
            rv::R2_CURRENT_SPKI,
            rv::R2_NEW_SPKI,
            rv::R2_NEW_BACKUP_SPKI,
            rv::R2_SIG,
            2,
        ),
    ] {
        let good = unhex(sig);
        let mut variants: Vec<(Vec<u8>, RolloverIgnored)> = Vec::new();
        let mut flipped = good.clone();
        flipped[63] ^= 1;
        variants.push((flipped, RolloverIgnored::BadSignature));
        variants.push((good[..63].to_vec(), RolloverIgnored::SigLength));
        let mut long = good.clone();
        long.push(0);
        variants.push((long, RolloverIgnored::SigLength));
        // ASN.1 DER ECDSA-Sig-Value of the same r and s (70 to 72 bytes).
        let mut der = vec![0x30, 0, 0x02, 33, 0];
        der.extend_from_slice(&good[..32]);
        der.extend_from_slice(&[0x02, 33, 0]);
        der.extend_from_slice(&good[32..]);
        der[1] = u8::try_from(der.len() - 2).unwrap();
        variants.push((der, RolloverIgnored::SigLength));
        for (s, why) in variants {
            let mut pins = PinSet::new(key(cur), None);
            let r = CaRollover {
                signed: signed_of(seq, new, bk),
                sig: s,
            };
            assert_eq!(pins.apply_rollover(&r), Err(why));
            assert!(pins.pending.is_empty());
        }
    }
}

fn announce(
    signer: &TestCa,
    seq: u64,
    new: Vec<u8>,
    backup: Vec<u8>,
    (issued, not_before): (u64, u64),
) -> CaRollover {
    let signed = CaRolloverSigned {
        seq,
        new_spki: new,
        new_backup_spki: backup,
        not_before,
        issued,
    }
    .encode_to_vec();
    let mut msg = crate::tls::ROLLOVER_DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(&signed);
    CaRollover {
        sig: signer.sign(&msg),
        signed,
    }
}

// REQ: CLD-901 (§2.1.1, §14.7) — correctly signed announcements naming a key of another type are
// ignored; so are an announcement under 30 days' notice and a `seq` not above the last accepted.
#[test]
fn cld_901_other_key_types_short_notice_and_old_seq_are_ignored() {
    for kind in [KeyType::Ed25519, KeyType::P256] {
        let cur = TestCa::new(kind);
        let next = TestCa::new(KeyType::P256);
        let bk = TestCa::new(KeyType::Ed25519);
        let mut pins = PinSet::new(CaKey::from_spki(&cur.spki()).unwrap(), None);
        let ok = (ISSUED, NOT_BEFORE);
        // RSA (a hand-made SPKI) and P-384 are refused whether they are the new key or the backup.
        let rsa = unhex("3014300d06092a864886f70d01010105000303000102");
        let p384 = rcgen::PublicKeyData::subject_public_key_info(
            &rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
        );
        for bad in [rsa, p384] {
            let r = announce(&cur, 1, bad.clone(), bk.spki(), ok);
            assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::KeyType));
            let r = announce(&cur, 1, next.spki(), bad, ok);
            assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::KeyType));
        }
        // Less than 30 days' notice.
        let r = announce(
            &cur,
            1,
            next.spki(),
            bk.spki(),
            (ISSUED, ISSUED + 29 * 24 * 3600),
        );
        assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::Notice));
        // Exactly 30 days is enough; then a lower seq is ignored and counted, and the same seq is
        // a no-op (ADR-1117 p58).
        let r = announce(&cur, 5, next.spki(), bk.spki(), ok);
        assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Applied));
        for seq in [4, 1] {
            let r = announce(&cur, seq, TestCa::new(kind).spki(), bk.spki(), ok);
            assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::Seq), "{seq}");
        }
        let before = pins.clone();
        let r = announce(&cur, 5, next.spki(), bk.spki(), ok);
        assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Repeat));
        assert_eq!(pins, before);
        // seq 0 is never valid.
        let r = announce(&cur, 0, TestCa::new(kind).spki(), bk.spki(), ok);
        assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::Seq));
        // Garbage that is correctly signed does not decode.
        let junk = vec![0xff, 0xff, 0xff];
        let mut msg = crate::tls::ROLLOVER_DOMAIN.to_vec();
        msg.push(0);
        msg.extend_from_slice(&junk);
        let r = CaRollover {
            sig: cur.sign(&msg),
            signed: junk,
        };
        assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::Undecodable));
    }
}

// REQ: CLD-901 (§2.1.1) — a pending key is accepted only from `not_before`; the first connection
// under it makes it current, drops the old key and takes the announced backup.
#[test]
fn cld_901_rollover_takes_effect_at_not_before_and_promotes_on_first_use() {
    let cur = TestCa::new(KeyType::Ed25519);
    let next = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let old_bk = TestCa::new(KeyType::Ed25519);
    let mut pins = PinSet::new(
        CaKey::from_spki(&cur.spki()).unwrap(),
        Some(CaKey::from_spki(&old_bk.spki()).unwrap()),
    );
    pins.apply_rollover(&announce(
        &cur,
        1,
        next.spki(),
        bk.spki(),
        (ISSUED, NOT_BEFORE),
    ))
    .unwrap();
    assert_eq!(pins.accepted(NOT_BEFORE - 1).len(), 2, "current and backup");
    let acc = pins.accepted(NOT_BEFORE);
    assert_eq!(acc.len(), 3);
    let (slot, k) = &acc[2];
    assert_eq!(*slot, Slot::Pending(0));
    assert_eq!(k.spki(), next.spki().as_slice());
    pins.connected_under(*slot);
    assert_eq!(pins.current.spki(), next.spki().as_slice());
    assert_eq!(pins.backup.as_ref().unwrap().spki(), bk.spki().as_slice());
    assert!(pins.pending.is_empty());
    assert!(
        pins.accepted(NOT_BEFORE)
            .iter()
            .all(|(_, k)| k.spki() != cur.spki().as_slice())
    );
}

// REQ: CLD-901 (§2.1.1, ADR-1117 p47, §14.7) — the backup promotion: after a connection under the
// backup key it is the current pin, the old key and pending keys are dropped, no backup until an
// announcement gives one; the recovery announcement is verified by the (new) current key, with a
// `seq` above the last, and its backup is the backup pin at once. The same announcement before the
// promotion is ignored.
#[test]
fn cld_901_backup_promotion_and_recovery_announcement() {
    let cur = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let newbk = TestCa::new(KeyType::P256);
    let mut pins = PinSet::new(
        CaKey::from_spki(&cur.spki()).unwrap(),
        Some(CaKey::from_spki(&bk.spki()).unwrap()),
    );
    // A pending key announced earlier is dropped by the promotion.
    pins.apply_rollover(&announce(
        &cur,
        1,
        TestCa::new(KeyType::P256).spki(),
        TestCa::new(KeyType::P256).spki(),
        (ISSUED, NOT_BEFORE),
    ))
    .unwrap();
    let recovery = announce(&bk, 2, bk.spki(), newbk.spki(), (ISSUED, 0));
    assert_eq!(
        pins.clone().apply_rollover(&recovery),
        Err(RolloverIgnored::BadSignature),
        "before any connection under the backup key it is checked against the current pin"
    );
    // A chain under the backup key is accepted at once.
    let acc = pins.accepted(0);
    assert!(acc.iter().any(|(s, _)| *s == Slot::Backup));
    pins.connected_under(Slot::Backup);
    assert_eq!(pins.current.spki(), bk.spki().as_slice());
    assert!(pins.backup.is_none() && pins.pending.is_empty());
    assert!(
        pins.accepted(u64::MAX)
            .iter()
            .all(|(_, k)| k.spki() != cur.spki().as_slice())
    );
    // The recovery announcement: `new_spki` equals the current key, `not_before` is not checked.
    assert_eq!(pins.apply_rollover(&recovery), Ok(Rollover::Applied));
    assert!(pins.pending.is_empty());
    assert_eq!(
        pins.backup.as_ref().unwrap().spki(),
        newbk.spki().as_slice()
    );
    assert_eq!(pins.last_seq, 2);
}

// REQ: CLD-901 (§2.1.1) — the file round-trips, is written atomically and, on Unix, mode 0600.
#[test]
fn cld_901_pin_file_round_trip() {
    let cur = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let next = TestCa::new(KeyType::Ed25519);
    let mut pins = PinSet::new(
        CaKey::from_spki(&cur.spki()).unwrap(),
        Some(CaKey::from_spki(&bk.spki()).unwrap()),
    );
    pins.apply_rollover(&announce(
        &cur,
        3,
        next.spki(),
        bk.spki(),
        (ISSUED, NOT_BEFORE),
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tunnel-ca.json");
    pins.save(&path).unwrap();
    assert_eq!(PinSet::load(&path).unwrap(), pins);
    assert!(!dir.path().join("tunnel-ca.json.tmp").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // A file naming a key of another type is refused, not half-loaded.
    std::fs::write(
        &path,
        r#"{"current_spki":"3014300d06092a864886f70d01010105000303000102"}"#,
    )
    .unwrap();
    assert!(PinSet::load(&path).is_err());
}

fn verifier_for(
    accepted: Vec<(Slot, CaKey)>,
) -> (
    std::sync::Arc<TunnelVerifier>,
    std::sync::Arc<crate::tls::VerifyOutcome>,
) {
    TunnelVerifier::new(accepted, provider(true))
}

fn check(v: &TunnelVerifier, ca: &TestCa, host: &str) -> Result<(), rustls::Error> {
    let (leaf, _) = ca.server_leaf(host);
    let name = ServerName::try_from("tunnel.wrendns.net").unwrap();
    v.verify_server_cert(&leaf, &[ca.cert.clone()], &name, &[], UnixTime::now())
        .map(|_| ())
}

// REQ: CLD-901 (§2.1.1, C12) — the broker's leaf under a CA of either key type passes the chain
// verifier when the CA's key is the pin; a chain under another key is refused and flagged untrusted;
// a chain under the backup key is accepted and reports the backup slot.
#[test]
fn cld_901_verifier_accepts_the_pinned_ca_of_either_type_and_refuses_others() {
    for kind in [KeyType::Ed25519, KeyType::P256] {
        let ca = TestCa::new(kind);
        let other = TestCa::new(kind);
        let backup = TestCa::new(KeyType::P256);
        let pins = PinSet::new(
            CaKey::from_spki(&ca.spki()).unwrap(),
            Some(CaKey::from_spki(&backup.spki()).unwrap()),
        );
        let (v, out) = verifier_for(pins.accepted(0));
        assert!(check(&v, &ca, "tunnel.wrendns.net").is_ok(), "{kind:?}");
        assert_eq!(out.matched(), Some(Slot::Current));
        assert!(!out.untrusted());
        // The wrong name is refused by path validation.
        assert!(check(&v, &ca, "other.wrendns.net").is_err());
        // The backup key is accepted at once.
        let (v, out) = verifier_for(pins.accepted(0));
        assert!(check(&v, &backup, "tunnel.wrendns.net").is_ok());
        assert_eq!(out.matched(), Some(Slot::Backup));
        // A chain under neither pin is refused with the untrusted flag.
        let (v, out) = verifier_for(pins.accepted(0));
        assert!(check(&v, &other, "tunnel.wrendns.net").is_err());
        assert!(out.untrusted() && out.matched().is_none());
    }
}

// REQ: CLD-901 (§2.1.1) — an expired leaf under the pinned CA is refused by path validation.
#[test]
fn cld_901_verifier_checks_the_leaf_dates() {
    let ca = TestCa::new(KeyType::Ed25519);
    let now = time::OffsetDateTime::now_utc();
    let (leaf, _) = ca.server_leaf_valid(
        "tunnel.wrendns.net",
        (
            now - time::Duration::days(40),
            now - time::Duration::days(10),
        ),
    );
    let (v, out) =
        verifier_for(PinSet::new(CaKey::from_spki(&ca.spki()).unwrap(), None).accepted(0));
    let name = ServerName::try_from("tunnel.wrendns.net").unwrap();
    assert!(
        v.verify_server_cert(&leaf, &[ca.cert.clone()], &name, &[], UnixTime::now())
            .is_err()
    );
    assert!(out.untrusted());
}

// REQ: CLD-901 (§2.1) — the suite order follows the CPU: ChaCha20-Poly1305 first without AES.
#[test]
fn cld_901_suite_order_by_cpu_capability() {
    use rustls::CipherSuite;
    let first = |aes| provider(aes).cipher_suites[0].suite();
    assert_eq!(first(false), CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    assert_ne!(first(true), CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    assert!(
        provider(true)
            .cipher_suites
            .iter()
            .all(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_)))
    );
}

// REQ: CLD-901 (§2.1.1) — the recovery shortcut (`new_spki` equals the current key, no 30 days'
// notice) is for the node that has no backup pin, right after a promotion. With a backup present,
// an announcement of {current, X} leaves the backup unchanged and is ignored.
#[test]
fn cld_901_current_key_announcement_cannot_replace_an_existing_backup() {
    let cur = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let attacker = TestCa::new(KeyType::P256);
    let mut pins = PinSet::new(
        CaKey::from_spki(&cur.spki()).unwrap(),
        Some(CaKey::from_spki(&bk.spki()).unwrap()),
    );
    let before = pins.clone();
    let r = announce(&cur, 1, cur.spki(), attacker.spki(), (ISSUED, 0));
    assert_eq!(pins.apply_rollover(&r), Err(RolloverIgnored::BackupPresent));
    assert_eq!(
        pins, before,
        "the backup, the pending list and seq are unchanged"
    );
}

// REQ: CLD-901 (§14.7 R3, ADR-1117 p58) — the recovery announcement. R3 is signed by the Ed25519
// key of seed 03 (the backup key, now the current pin after a promotion), names that same key as
// `new_spki` and a fresh Ed25519 backup (seed 04), `seq` 3, `not_before` equal to `issued`. Its
// `signed` bytes are what the prost struct encodes, and its signature (deterministic) verifies.
#[test]
fn cld_901_r3_recovery_announcement_vector() {
    let signed = signed_r3();
    assert_eq!(signed.len(), 106);
    assert_eq!(&signed[..4], &[0x08, 0x03, 0x12, 0x2c]);
    let mut msg = crate::tls::ROLLOVER_DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(&signed);
    // Ed25519 is deterministic: the signer of seed 03 produces exactly the vector's `sig`.
    let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
    assert_eq!(kp.sign(&msg).as_ref(), unhex(rv::R3_SIG).as_slice());
    assert!(key(rv::R3_CURRENT_SPKI).verify(&msg, &unhex(rv::R3_SIG)));
    let r3 = CaRollover {
        signed,
        sig: unhex(rv::R3_SIG),
    };
    // A node right after the promotion under the backup key: the last accepted `seq` is 2 and
    // there is no backup pin. The announced backup applies at once, with nothing pending.
    let mut pins = PinSet::new(key(rv::R3_CURRENT_SPKI), None);
    pins.last_seq = 2;
    assert_eq!(pins.apply_rollover(&r3), Ok(Rollover::Applied));
    assert_eq!(pins.backup, Some(key(rv::R3_NEW_BACKUP_SPKI)));
    assert!(pins.pending.is_empty());
    assert_eq!(pins.current, key(rv::R3_CURRENT_SPKI));
    assert_eq!(pins.last_seq, 3);
    // The repeat in the next BrokerHello (same `seq`) is a no-op.
    let after = pins.clone();
    assert_eq!(pins.apply_rollover(&r3), Ok(Rollover::Repeat));
    assert_eq!(pins, after);
    // Before the promotion (current pin P-256 of R2, backup pin seed 03) it is checked against the
    // current pin: ignored and counted.
    let mut early = PinSet::new(key(rv::R2_CURRENT_SPKI), Some(key(rv::R3_CURRENT_SPKI)));
    early.last_seq = 2;
    let before = early.clone();
    assert_eq!(
        early.apply_rollover(&r3),
        Err(RolloverIgnored::BadSignature)
    );
    assert_eq!(early, before);
    // With a backup pin held, the same announcement under the current key is refused (ADR-1117 p58).
    let mut held = PinSet::new(key(rv::R3_CURRENT_SPKI), Some(key(rv::R1_CURRENT_SPKI)));
    held.last_seq = 2;
    assert_eq!(
        held.apply_rollover(&r3),
        Err(RolloverIgnored::BackupPresent)
    );
}

fn signed_r3() -> Vec<u8> {
    CaRolloverSigned {
        seq: 3,
        new_spki: unhex(rv::R3_CURRENT_SPKI),
        new_backup_spki: unhex(rv::R3_NEW_BACKUP_SPKI),
        not_before: ISSUED,
        issued: ISSUED,
    }
    .encode_to_vec()
}

fn promoted_pins(old: &TestCa, bk: &TestCa) -> PinSet {
    let mut pins = PinSet::new(
        CaKey::from_spki(&old.spki()).unwrap(),
        Some(CaKey::from_spki(&bk.spki()).unwrap()),
    );
    pins.last_seq = 2;
    pins.connected_under(Slot::Backup);
    assert!(pins.backup.is_none(), "the backup was just promoted");
    pins
}

// REQ: CLD-901 (§2.1.1 "Backup", ADR-1117 p58 a) — in the recovery case (the announcement's
// `new_spki` is the current pin and the node holds no backup pin) the announced backup takes effect
// at once, whatever `not_before` says: `not_before` governs only when a new current key may be
// accepted, never when a backup is replaced in recovery.
#[test]
fn cld_901_recovery_announcement_applies_the_new_backup_at_once() {
    for not_before in [0, ISSUED, ISSUED + 1, NOT_BEFORE] {
        let old = TestCa::new(KeyType::P256);
        let bk = TestCa::new(KeyType::Ed25519);
        let fresh = TestCa::new(KeyType::P256);
        let mut pins = promoted_pins(&old, &bk);
        let r = announce(&bk, 3, bk.spki(), fresh.spki(), (ISSUED, not_before));
        assert_eq!(
            pins.apply_rollover(&r),
            Ok(Rollover::Applied),
            "{not_before}"
        );
        assert_eq!(
            pins.backup.as_ref().unwrap().spki(),
            fresh.spki().as_slice()
        );
        assert_eq!(pins.current.spki(), bk.spki().as_slice());
        assert!(pins.pending.is_empty(), "nothing is pending");
        assert_eq!(pins.last_seq, 3);
        // The new backup is accepted as a chain anchor at once, before any `not_before`.
        assert!(pins.accepted(0).iter().any(|(s, _)| *s == Slot::Backup));
    }
}

// REQ: CLD-901 (§2.1.1, ADR-1117 p58 b) — the broker repeats the announcement in every BrokerHello
// until the next rollover supersedes it. An announcement whose `seq` equals the last accepted one
// is a no-op (the pins and `seq` do not change and the outcome is not an ignore, which is what the
// caller counts); a lower `seq` stays "ignored and counted".
#[test]
fn cld_901_a_repeated_announcement_is_a_no_op_and_a_lower_seq_is_counted() {
    let old = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let fresh = TestCa::new(KeyType::P256);
    let mut pins = promoted_pins(&old, &bk);
    let r = announce(&bk, 3, bk.spki(), fresh.spki(), (ISSUED, NOT_BEFORE));
    assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Applied));
    let after = pins.clone();
    for _ in 0..3 {
        assert_eq!(pins.apply_rollover(&r), Ok(Rollover::Repeat));
        assert_eq!(pins, after, "nothing changes");
    }
    // The same `seq` with other contents is the same no-op: the first announcement of a `seq` wins.
    let other = announce(
        &bk,
        3,
        bk.spki(),
        TestCa::new(KeyType::P256).spki(),
        (ISSUED, 0),
    );
    assert_eq!(pins.apply_rollover(&other), Ok(Rollover::Repeat));
    assert_eq!(pins, after);
    // A lower `seq` is ignored and counted.
    let lower = announce(&bk, 2, bk.spki(), fresh.spki(), (ISSUED, NOT_BEFORE));
    assert_eq!(pins.apply_rollover(&lower), Err(RolloverIgnored::Seq));
    assert_eq!(pins, after);
    // An equal `seq` is a repeat only if the signature verifies: a bad one is still counted.
    let mut bad = r.clone();
    bad.sig[0] ^= 1;
    assert_eq!(
        pins.apply_rollover(&bad),
        Err(RolloverIgnored::BadSignature)
    );
    // A repeat of a pending-key announcement is a no-op as well.
    let cur = TestCa::new(KeyType::Ed25519);
    let next = TestCa::new(KeyType::Ed25519);
    let mut p2 = PinSet::new(CaKey::from_spki(&cur.spki()).unwrap(), None);
    let r = announce(&cur, 1, next.spki(), bk.spki(), (ISSUED, NOT_BEFORE));
    assert_eq!(p2.apply_rollover(&r), Ok(Rollover::Applied));
    let after = p2.clone();
    assert_eq!(p2.apply_rollover(&r), Ok(Rollover::Repeat));
    assert_eq!(p2, after);
}

// REQ: CLD-901 (§2.1.1, ADR-1117 p58 c) — the recovery shortcut stays refused and counted while
// the node holds a backup pin (a stolen current key cannot replace the offline backup), here the
// backup the recovery announcement itself just gave.
#[test]
fn cld_901_recovery_announcement_is_refused_while_a_backup_pin_is_held() {
    let old = TestCa::new(KeyType::P256);
    let bk = TestCa::new(KeyType::Ed25519);
    let fresh = TestCa::new(KeyType::P256);
    let mut pins = promoted_pins(&old, &bk);
    let first = announce(&bk, 3, bk.spki(), fresh.spki(), (ISSUED, NOT_BEFORE));
    assert_eq!(pins.apply_rollover(&first), Ok(Rollover::Applied));
    // A higher `seq` naming the current key while the backup pin is held: refused and counted.
    let before = pins.clone();
    let again = announce(
        &bk,
        4,
        bk.spki(),
        TestCa::new(KeyType::P256).spki(),
        (ISSUED, 0),
    );
    assert_eq!(
        pins.apply_rollover(&again),
        Err(RolloverIgnored::BackupPresent)
    );
    assert_eq!(pins, before);
}

// REQ: CLD-901 (§2.1.1, C12) — only Ed25519 and ECDSA P-256 are accepted as a tunnel CA key. A key
// of any other type (a P-384 key, an RSA key made by hand, a P-256 key in compressed form, an
// Ed25519 key with parameters, a SPKI with trailing bytes or cut short) is refused as a pin; a pin
// file that holds one as the current key, the backup or a pending key does not load (so the node
// never stores a pin of another type); and an announcement naming one as the new key or the new
// backup is ignored and counted (tested above).
#[test]
fn cld_901_a_tunnel_ca_pin_of_another_key_type_is_refused() {
    let rsa = unhex("3014300d06092a864886f70d01010105000303000102");
    let p384 = rcgen::PublicKeyData::subject_public_key_info(
        &rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
    );
    let good = unhex(rv::R2_CURRENT_SPKI);
    let mut trailing = good.clone();
    trailing.push(0);
    let cut = good[..good.len() - 1].to_vec();
    // A P-256 key whose point is not the uncompressed form (the 65-byte point starts with 04).
    let mut compressed = good.clone();
    let n = compressed.len();
    compressed[n - 65] = 0x02;
    let mut ed_params = unhex(rv::R1_CURRENT_SPKI);
    // AlgorithmIdentifier with NULL parameters: 30 0d 06 03 2b 65 70 05 00.
    ed_params.splice(4..9, [0x30, 0x0d, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00]);
    ed_params[1] += 2;
    let mut short = unhex(rv::R1_CURRENT_SPKI);
    short.truncate(short.len() - 1);
    for (name, bad) in [
        ("rsa", rsa),
        ("p384", p384),
        ("trailing", trailing),
        ("cut", cut),
        ("compressed", compressed),
        ("ed25519 with parameters", ed_params),
        ("ed25519 cut short", short),
    ] {
        assert!(
            CaKey::from_spki(&bad).is_err(),
            "{name} is refused as a pin"
        );
        let hexs = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tunnel-ca.json");
        let good_hex = rv::R1_CURRENT_SPKI;
        let bad_hex = hexs(&bad);
        for json in [
            format!(r#"{{"current_spki":"{bad_hex}","backup_spki":"{good_hex}"}}"#),
            format!(r#"{{"current_spki":"{good_hex}","backup_spki":"{bad_hex}"}}"#),
            format!(
                r#"{{"current_spki":"{good_hex}","pending":[{{"spki":"{bad_hex}","not_before":1}}]}}"#
            ),
            format!(
                r#"{{"current_spki":"{good_hex}","pending":[{{"spki":"{good_hex}","not_before":1,"backup_spki":"{bad_hex}"}}]}}"#
            ),
        ] {
            std::fs::write(&path, &json).unwrap();
            assert!(PinSet::load(&path).is_err(), "{name}: {json}");
        }
    }
    // The two accepted types do load, in every slot.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tunnel-ca.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"current_spki":"{}","backup_spki":"{}","pending":[{{"spki":"{}","not_before":1,"backup_spki":"{}"}}]}}"#,
            rv::R2_CURRENT_SPKI,
            rv::R1_CURRENT_SPKI,
            rv::R2_NEW_SPKI,
            rv::R1_NEW_SPKI
        ),
    )
    .unwrap();
    assert!(PinSet::load(&path).is_ok());
}
