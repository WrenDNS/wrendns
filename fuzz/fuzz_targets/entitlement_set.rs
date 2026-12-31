// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.37, `spec/14` §6.9 "What the node checks") — a set of entitlements and its
//! timestamp as they come from the cloud link.
//!
//! The input is a byte of flags and then, each ended by a zero byte, an envelope, a payload and a
//! timestamp's statement. With the flags the target makes the envelope that fits the payload and
//! signs the objects, so that the checks behind the form and the signature are reached.
//!
//! Every key here is a TEST KEY from a fixed seed in this file. Its private half is public.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use wrendns_platform::crypto::{encode_base64, sha256_hex};
use wrendns_platform::{
    CONTENT_DOMAIN, EntitlementStore, KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, ManifestKey,
    ManifestStore, PlatformScope, RootKeys, SetStatement, SetTimestamp, SignedManifest,
    TIMESTAMP_DOMAIN, TimestampStore, canonical_json_of, domain_input, take_set,
};

const T0: u64 = 1_800_000_000;
const TENANT: &str = "0123456789abcdef0123456789abcdef";
const CLUSTER: &str = "00000000000000aa";

// TEST KEYS. A P-256 key is its scalar (a fixed seed) and the point of that scalar.
const ENTITLEMENT_SCALAR: [u8; 32] = [0x11; 32];
const ENTITLEMENT_POINT: &str = "040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const TIMESTAMP_SCALAR: [u8; 32] = [0x12; 32];
const TIMESTAMP_POINT: &str = "0426159392acf77519ec45a097311687c7c5df05c45eeee45d63731bcc8775f79c847a8680e5cd688043e0c7c6951d9956b0ae2d675d1e6061f845ca9cf5b238bf";

struct Fixed {
    manifests: ManifestStore,
    entitlement: EcdsaKeyPair,
    timestamp: EcdsaKeyPair,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn p256(scalar: [u8; 32], point: &str) -> EcdsaKeyPair {
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &scalar,
        &unhex(point),
        &SystemRandom::new(),
    )
    .unwrap()
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let root = |seed| Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let public = |seed| root(seed).public_key().as_ref().try_into().unwrap();
        let key = |id: &str, point, scope| ManifestKey {
            id: id.to_owned(),
            alg: KeyAlgorithm::EcdsaP256,
            public: encode_base64(&unhex(point)),
            scopes: vec![scope],
            not_before: T0,
            not_after: u64::MAX >> 12,
        };
        let manifest = KeyManifest {
            seq: 1,
            issued: T0,
            expires: u64::MAX >> 12,
            keys: vec![
                key("test-ent", ENTITLEMENT_POINT, PlatformScope::Entitlement),
                key("test-ts", TIMESTAMP_POINT, PlatformScope::Timestamp),
            ],
            revoked: Vec::new(),
        };
        let message = domain_input(MANIFEST_DOMAIN, &canonical_json_of(&manifest).unwrap());
        let signed = SignedManifest {
            manifest,
            key_id: "root-a".to_owned(),
            signature: encode_base64(root(1).sign(&message).as_ref()),
        };
        let mut manifests = ManifestStore::new(RootKeys::from_raw(public(1), public(2)));
        manifests.apply(signed, T0).unwrap();
        Fixed {
            manifests,
            entitlement: p256(ENTITLEMENT_SCALAR, ENTITLEMENT_POINT),
            timestamp: p256(TIMESTAMP_SCALAR, TIMESTAMP_POINT),
        }
    })
}

fn sign(key: &EcdsaKeyPair, domain: &str, bytes: &[u8]) -> Vec<u8> {
    key.sign(&SystemRandom::new(), &domain_input(domain, bytes))
        .unwrap()
        .as_ref()
        .to_vec()
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let mut parts = rest.splitn(3, |&b| b == 0);
    let raw = parts.next().unwrap_or_default();
    let payload = parts.next().unwrap_or_default();
    let stamped = parts.next().unwrap_or_default();
    let fixed = fixed();

    // Flag 1: the canonical envelope of this payload, with the sequence of the flags' upper half.
    let made;
    let envelope = if flags & 1 == 0 {
        raw
    } else {
        made = format!(
            "{{\"expires\":{},\"issued\":{T0},\"scope\":\"entitlement\",\"seq\":{},\"sha256\":\"{}\",\"size\":{},\"stream\":\"entitlement:{CLUSTER}{CLUSTER}\",\"tenant\":\"{TENANT}\"}}",
            T0 + 1_000_000,
            flags >> 4,
            sha256_hex(payload),
            payload.len(),
        );
        made.as_bytes()
    };
    // Flag 2: signed with the right keys. Without it the signature is the input's own bytes.
    let (signature, stamp_signature) = if flags & 2 == 0 {
        (raw.to_vec(), payload.to_vec())
    } else {
        (
            sign(&fixed.entitlement, CONTENT_DOMAIN, envelope),
            sign(&fixed.timestamp, TIMESTAMP_DOMAIN, stamped),
        )
    };
    let statement = SetStatement {
        envelope,
        key_id: "test-ent",
        signature: &signature,
        payload,
    };
    let stamp = SetTimestamp {
        statement: stamped,
        key_id: "test-ts",
        signature: &stamp_signature,
    };
    // Flag 4: the node's time is far ahead.
    let now = if flags & 4 == 0 { T0 + 60 } else { u64::MAX };
    // Flag 8: the same statement twice in one set.
    let set = [statement, statement];
    let set = &set[..1 + usize::from(flags & 8 != 0)];

    let mut store = EntitlementStore::new(TENANT, CLUSTER);
    for _ in 0..2 {
        let out = take_set(&mut store, set, Some(stamp), &fixed.manifests, now);
        assert_eq!(out.statements.len(), set.len());
    }
    let products: Vec<String> = store.products().map(str::to_owned).collect();
    for product in &products {
        let _ =
            store.evaluate_with_manifest(product, now, &fixed.manifests, &TimestampStore::new());
        let _ = store.fetch_again(product);
    }
});
