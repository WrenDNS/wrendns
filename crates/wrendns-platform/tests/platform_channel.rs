// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912 (T36.18, ADR-1062), API-906 (T31.21, ADR-1121 point 17) — comprehensive
//! verification and adversarial test suite for `wrendns-platform`.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair as _,
};
use serde_json::json;
use wrendns_platform::crypto::{encode_base64, encode_ed25519_spki, encode_p256_spki, sha256_hex};
use wrendns_platform::{
    CHANGE_DOMAIN, CONTENT_DOMAIN, ClassMapMatchKind, ClassMapRule, ContentEnvelope, ContentHealth,
    ContentStore, EndedReason, EntitlementStatement, EntitlementStatus, EntitlementStore,
    FreshnessStatus, KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, MAX_BILLING_GRACE_DAYS,
    MAX_OFFLINE_GRACE_DAYS, MAX_TIMESTAMP_LIFETIME_SECS, ManifestHealth, ManifestKey,
    ManifestStore, PATTERN_HOLD_DURATION_SECS, PROTECTED_PARENT_DENYLIST, PatternHoldDecision,
    PatternHoldState, PlatformError, PlatformScope, RELEASE_ROOT_KEYS, ROOT_A_KEY_ID,
    ROOT_B_KEY_ID, RevocationLimits, RevocationOutcome, RevokedKey, RootKeys, RootSlot,
    SignedEnvelope, SignedManifest, SignedTimestamp, StaleReason, TIMESTAMP_DOMAIN,
    TenantExpectation, TimestampStatement, TimestampStore, canonical_json_of, domain_input,
    evaluate_pattern_hold, reject_change_assertion_value, reject_content_envelope_as_change,
    validate_class_map_rules, validate_platform_list_usage, verify_envelope, verify_envelope_json,
};

const T0: u64 = 1_780_000_000;
const DAY: u64 = 86_400;
const YEAR: u64 = 365 * DAY;

struct TestKeySet {
    rng: SystemRandom,
    root_a: Ed25519KeyPair,
    root_b: Ed25519KeyPair,
    release: Ed25519KeyPair,
    release_auto: Ed25519KeyPair,
    content_ed: Ed25519KeyPair,
    content_p256: EcdsaKeyPair,
    timestamp_p256: EcdsaKeyPair,
    entitlement_p256: EcdsaKeyPair,
}

impl TestKeySet {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        Self {
            root_a: gen_ed25519(&rng),
            root_b: gen_ed25519(&rng),
            release: gen_ed25519(&rng),
            release_auto: gen_ed25519(&rng),
            content_ed: gen_ed25519(&rng),
            content_p256: gen_p256_fixed(&rng),
            timestamp_p256: gen_p256_fixed(&rng),
            entitlement_p256: gen_p256_fixed(&rng),
            rng,
        }
    }

    fn roots(&self) -> RootKeys {
        RootKeys::from_raw(ed25519_raw(&self.root_a), ed25519_raw(&self.root_b))
    }

    fn default_manifest(&self, seq: u64, issued: u64, expires: u64) -> KeyManifest {
        KeyManifest {
            seq,
            issued,
            expires,
            keys: vec![
                ManifestKey {
                    id: "rel-1".to_owned(),
                    alg: KeyAlgorithm::Ed25519,
                    public: encode_base64(self.release.public_key().as_ref()),
                    scopes: vec![PlatformScope::Release],
                    not_before: issued,
                    not_after: expires + 60 * DAY,
                },
                ManifestKey {
                    id: "rel-auto-1".to_owned(),
                    alg: KeyAlgorithm::Ed25519,
                    public: encode_base64(self.release_auto.public_key().as_ref()),
                    scopes: vec![PlatformScope::ReleaseAuto],
                    not_before: issued,
                    not_after: expires + 60 * DAY,
                },
                ManifestKey {
                    id: "content-ed-1".to_owned(),
                    alg: KeyAlgorithm::Ed25519,
                    public: encode_base64(self.content_ed.public_key().as_ref()),
                    scopes: vec![PlatformScope::ClassMap, PlatformScope::Lists],
                    not_before: issued,
                    not_after: issued + 90 * DAY,
                },
                ManifestKey {
                    id: "content-p256-1".to_owned(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: encode_base64(self.content_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::ClassMap, PlatformScope::Lists],
                    not_before: issued,
                    not_after: issued + 90 * DAY,
                },
                ManifestKey {
                    id: "ts-1".to_owned(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: encode_base64(self.timestamp_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Timestamp],
                    not_before: issued,
                    not_after: issued + 90 * DAY,
                },
                ManifestKey {
                    id: "ent-1".to_owned(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: encode_base64(self.entitlement_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Entitlement],
                    not_before: issued,
                    not_after: issued + 90 * DAY,
                },
            ],
            revoked: Vec::new(),
        }
    }

    fn sign_manifest(&self, manifest: KeyManifest, use_root_b: bool) -> SignedManifest {
        let canon = canonical_json_of(&manifest).expect("canonical manifest");
        let input = domain_input(MANIFEST_DOMAIN, &canon);
        let (key_id, kp) = if use_root_b {
            (ROOT_B_KEY_ID, &self.root_b)
        } else {
            (ROOT_A_KEY_ID, &self.root_a)
        };
        let sig = kp.sign(&input);
        SignedManifest {
            manifest,
            key_id: key_id.to_owned(),
            signature: encode_base64(sig.as_ref()),
        }
    }

    fn sign_envelope_ed(
        envelope: ContentEnvelope,
        key_id: &str,
        kp: &Ed25519KeyPair,
    ) -> SignedEnvelope {
        let canon = canonical_json_of(&envelope).expect("canonical envelope");
        let input = domain_input(CONTENT_DOMAIN, &canon);
        let sig = kp.sign(&input);
        SignedEnvelope {
            envelope,
            key_id: key_id.to_owned(),
            signature: encode_base64(sig.as_ref()),
        }
    }

    fn sign_envelope_p256(
        &self,
        envelope: ContentEnvelope,
        key_id: &str,
        kp: &EcdsaKeyPair,
    ) -> SignedEnvelope {
        let canon = canonical_json_of(&envelope).expect("canonical envelope");
        let input = domain_input(CONTENT_DOMAIN, &canon);
        let sig = kp.sign(&self.rng, &input).expect("p256 sign");
        SignedEnvelope {
            envelope,
            key_id: key_id.to_owned(),
            signature: encode_base64(sig.as_ref()),
        }
    }

    fn sign_timestamp(
        &self,
        statement: TimestampStatement,
        key_id: &str,
        kp: &EcdsaKeyPair,
    ) -> SignedTimestamp {
        let canon = canonical_json_of(&statement).expect("canonical timestamp");
        let input = domain_input(TIMESTAMP_DOMAIN, &canon);
        let sig = kp.sign(&self.rng, &input).expect("p256 sign");
        SignedTimestamp {
            statement,
            key_id: key_id.to_owned(),
            signature: encode_base64(sig.as_ref()),
        }
    }

    /// The tenant's timestamp, signed, as `store` takes it.
    fn take_tenant_timestamp(
        &self,
        store: &mut EntitlementStore,
        statement: TimestampStatement,
        manifests: &ManifestStore,
        now: u64,
    ) -> Result<(), PlatformError> {
        let signed = self.sign_timestamp(statement, "ts-1", &self.timestamp_p256);
        let bytes = serde_json::to_vec(&signed).expect("timestamp json");
        store.apply_timestamp_json(&bytes, manifests, now)
    }

    fn make_entitlement(
        &self,
        stmt: &EntitlementStatement,
        stream: &str,
        issued: u64,
        expires: u64,
        key_id: &str,
        kp: &EcdsaKeyPair,
    ) -> (SignedEnvelope, Vec<u8>) {
        let payload = canonical_json_of(stmt).expect("canonical entitlement");
        let envelope = ContentEnvelope {
            scope: stmt.scope.clone(),
            tenant: stmt.tenant.clone(),
            stream: stream.to_owned(),
            seq: stmt.sequence,
            issued,
            expires,
            sha256: sha256_hex(&payload),
            size: u64::try_from(payload.len()).expect("len"),
        };
        let signed = self.sign_envelope_p256(envelope, key_id, kp);
        (signed, payload)
    }
}

fn gen_ed25519(rng: &SystemRandom) -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(rng).expect("ed25519 pkcs8");
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 keypair")
}

fn gen_p256_fixed(rng: &SystemRandom) -> EcdsaKeyPair {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng).expect("p256 pkcs8");
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), rng)
        .expect("p256 keypair")
}

fn ed25519_raw(kp: &Ed25519KeyPair) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(kp.public_key().as_ref());
    out
}

fn make_envelope(
    scope: PlatformScope,
    tenant: &str,
    stream: &str,
    seq: u64,
    issued: u64,
    expires: u64,
    payload: &[u8],
) -> ContentEnvelope {
    ContentEnvelope {
        scope,
        tenant: tenant.to_owned(),
        stream: stream.to_owned(),
        seq,
        issued,
        expires,
        sha256: sha256_hex(payload),
        size: u64::try_from(payload.len()).expect("len"),
    }
}

// ---------------------------------------------------------------------------
// T36.18 (CLD-912) Acceptance Criteria Tests
// ---------------------------------------------------------------------------

#[test]
fn cld_912_manifest_verifies_both_roots_and_rotates_without_reinstall() {
    let keys = TestKeySet::generate();
    let mut store = ManifestStore::new(keys.roots());

    // Manifest seq 1 signed by root_a.
    let m1 = keys.default_manifest(1, T0, T0 + YEAR);
    let slot1 = store
        .apply(keys.sign_manifest(m1, false), T0 + 10)
        .expect("root_a manifest verifies");
    assert_eq!(slot1, RootSlot::RootA);
    assert_eq!(store.current_seq(), Some(1));

    // Rotate content key in manifest seq 2 signed by backup root_b — no node reinstall needed.
    let rotated_content = gen_p256_fixed(&keys.rng);
    let mut m2 = keys.default_manifest(2, T0 + DAY, T0 + DAY + YEAR);
    m2.keys.push(ManifestKey {
        id: "content-p256-2".to_owned(),
        alg: KeyAlgorithm::EcdsaP256,
        public: encode_base64(rotated_content.public_key().as_ref()),
        scopes: vec![PlatformScope::ClassMap, PlatformScope::Lists],
        not_before: T0 + DAY,
        not_after: T0 + 91 * DAY,
    });
    let slot2 = store
        .apply(keys.sign_manifest(m2, true), T0 + DAY + 10)
        .expect("root_b manifest verifies");
    assert_eq!(slot2, RootSlot::RootB);
    assert_eq!(store.current_seq(), Some(2));

    // Content signed by rotated key verifies immediately under the same pinned RootKeys.
    let payload = br#"{"rules":[]}"#;
    let env = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + DAY + 5,
        T0 + 8 * DAY,
        payload,
    );
    let signed = keys.sign_envelope_p256(env, "content-p256-2", &rotated_content);
    let mut content = ContentStore::new();
    content
        .apply(
            signed,
            payload.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &store,
            T0 + DAY + 60,
        )
        .expect("rotated content key verifies without reinstall");
    assert_eq!(
        content.active_seq(&PlatformScope::ClassMap, "class_map:default"),
        Some(1)
    );

    // Equal or older manifest seq is refused (anti-rollback).
    let replay = keys.default_manifest(2, T0 + 2 * DAY, T0 + 2 * DAY + YEAR);
    assert_eq!(
        store.apply(keys.sign_manifest(replay, false), T0 + 2 * DAY),
        Err(PlatformError::ManifestRollback {
            current_seq: 2,
            incoming_seq: 2,
        })
    );
    let older = keys.default_manifest(1, T0 + 2 * DAY, T0 + 2 * DAY + YEAR);
    assert_eq!(
        store.apply(keys.sign_manifest(older, false), T0 + 2 * DAY),
        Err(PlatformError::ManifestRollback {
            current_seq: 2,
            incoming_seq: 1,
        })
    );
}

#[test]
fn cld_912_refuses_wrong_scope_release_key_revoked_key_wrong_tenant_rollback_expired() {
    let keys = TestKeySet::generate();
    let mut manifest = keys.default_manifest(1, T0, T0 + YEAR);
    // Add a revoked content key to test immediate refusal.
    let revoked_kp = gen_ed25519(&keys.rng);
    manifest.keys.push(ManifestKey {
        id: "content-revoked".to_owned(),
        alg: KeyAlgorithm::Ed25519,
        public: encode_base64(revoked_kp.public_key().as_ref()),
        scopes: vec![PlatformScope::ClassMap, PlatformScope::Lists],
        not_before: T0,
        not_after: T0 + 90 * DAY,
    });
    manifest.revoked.push(RevokedKey {
        id: "content-revoked".to_owned(),
        compromised_after: T0 + 100,
    });

    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(keys.sign_manifest(manifest, false), T0 + 200)
        .expect("apply manifest");

    let payload = b"example.com\n";
    let mut content = ContentStore::new();

    // 1. Signed by the release key (scope mismatch on key) -> refused.
    let rel_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        1,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let rel_signed = TestKeySet::sign_envelope_ed(rel_env, "rel-1", &keys.release);
    assert!(matches!(
        content.apply(
            rel_signed,
            payload.to_vec(),
            &PlatformScope::Lists,
            &TenantExpectation::PublicOrTenant(Some("tenant-a")),
            &manifests,
            T0 + 250,
        ),
        Err(PlatformError::ScopeNotAuthorized { ref key_id, .. }) if key_id == "rel-1"
    ));

    // 2. Envelope declaring forbidden scope `release` -> refused.
    let bad_scope_env = make_envelope(
        PlatformScope::Release,
        "*",
        "lists:ads",
        1,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let bad_scope_signed = TestKeySet::sign_envelope_ed(bad_scope_env, "rel-1", &keys.release);
    assert!(matches!(
        verify_envelope(
            &bad_scope_signed,
            payload,
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 250,
        ),
        Err(PlatformError::ForbiddenContentScope { .. })
    ));

    // 3. Envelope with scope `class_map` presented where `lists` is expected -> ScopeMismatch.
    let wrong_scope_env = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "lists:ads",
        1,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let wrong_scope_signed =
        TestKeySet::sign_envelope_ed(wrong_scope_env, "content-ed-1", &keys.content_ed);
    assert!(matches!(
        verify_envelope(
            &wrong_scope_signed,
            payload,
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 250,
        ),
        Err(PlatformError::ScopeMismatch { .. })
    ));

    // 4. Signed by a revoked key -> refused with KeyRevoked.
    let revoked_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        1,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let revoked_signed = TestKeySet::sign_envelope_ed(revoked_env, "content-revoked", &revoked_kp);
    assert_eq!(
        verify_envelope(
            &revoked_signed,
            payload,
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 250,
        ),
        Err(PlatformError::KeyRevoked {
            key_id: "content-revoked".to_owned(),
            compromised_after: T0 + 100,
        })
    );

    // 5. Signed for another tenant -> refused with TenantMismatch.
    let other_tenant_env = make_envelope(
        PlatformScope::Lists,
        "tenant-b",
        "lists:custom",
        1,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let other_tenant_signed =
        TestKeySet::sign_envelope_ed(other_tenant_env, "content-ed-1", &keys.content_ed);
    assert_eq!(
        verify_envelope(
            &other_tenant_signed,
            payload,
            &PlatformScope::Lists,
            &TenantExpectation::PublicOrTenant(Some("tenant-a")),
            &manifests,
            T0 + 250,
        ),
        Err(PlatformError::TenantMismatch {
            expected: "tenant-a".to_owned(),
            actual: "tenant-b".to_owned(),
        })
    );

    // 6. Already expired on arrival -> refused with ContentExpiredOnArrival.
    let expired_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        1,
        T0 + 100,
        T0 + 200,
        payload,
    );
    let expired_signed =
        TestKeySet::sign_envelope_ed(expired_env, "content-ed-1", &keys.content_ed);
    assert_eq!(
        verify_envelope(
            &expired_signed,
            payload,
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 200,
        ),
        Err(PlatformError::ContentExpiredOnArrival {
            expires: T0 + 200,
            now: T0 + 200,
        })
    );

    // 7. Accept seq 5, then refuse older/equal sequence (rollback).
    let good_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        5,
        T0 + 200,
        T0 + 7 * DAY,
        payload,
    );
    let good_signed = TestKeySet::sign_envelope_ed(good_env, "content-ed-1", &keys.content_ed);
    content
        .apply(
            good_signed,
            payload.to_vec(),
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 250,
        )
        .expect("valid seq 5 accepted");

    let rollback_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        4,
        T0 + 250,
        T0 + 8 * DAY,
        payload,
    );
    let rollback_signed =
        TestKeySet::sign_envelope_ed(rollback_env, "content-ed-1", &keys.content_ed);
    assert_eq!(
        content.apply(
            rollback_signed,
            payload.to_vec(),
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 260,
        ),
        Err(PlatformError::ContentRollback {
            stream: "lists:ads".to_owned(),
            current_seq: 5,
            incoming_seq: 4,
        })
    );

    // 8. Tampered payload hash / size refused.
    let bad_hash_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:ads",
        6,
        T0 + 250,
        T0 + 8 * DAY,
        b"different.com",
    );
    let bad_hash_signed =
        TestKeySet::sign_envelope_ed(bad_hash_env, "content-ed-1", &keys.content_ed);
    assert!(matches!(
        content.apply(
            bad_hash_signed,
            payload.to_vec(),
            &PlatformScope::Lists,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 260,
        ),
        Err(PlatformError::PayloadSizeMismatch { .. })
    ));
}

#[test]
fn cld_912_domain_separation_rejects_cross_role_signatures() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    let m1 = keys.default_manifest(1, T0, T0 + YEAR);
    manifests
        .apply(keys.sign_manifest(m1, false), T0 + 10)
        .expect("manifest");

    // 1. A content envelope signed under CHANGE_DOMAIN or MANIFEST_DOMAIN or TIMESTAMP_DOMAIN
    //    must fail verification under CONTENT_DOMAIN.
    let payload = b"data";
    let env = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + 10,
        T0 + DAY,
        payload,
    );
    let canon = canonical_json_of(&env).expect("canon");
    for wrong_domain in [CHANGE_DOMAIN, MANIFEST_DOMAIN, TIMESTAMP_DOMAIN] {
        let wrong_sig = keys.content_ed.sign(&domain_input(wrong_domain, &canon));
        let signed = SignedEnvelope {
            envelope: env.clone(),
            key_id: "content-ed-1".to_owned(),
            signature: encode_base64(wrong_sig.as_ref()),
        };
        assert_eq!(
            verify_envelope(
                &signed,
                payload,
                &PlatformScope::ClassMap,
                &TenantExpectation::PublicWildcard,
                &manifests,
                T0 + 20,
            ),
            Err(PlatformError::InvalidSignature),
            "domain {wrong_domain} must not verify as content"
        );
    }

    // 2. A timestamp signed under CONTENT_DOMAIN must fail verification under TIMESTAMP_DOMAIN.
    let ts_stmt = TimestampStatement {
        manifest_seq: 1,
        streams: BTreeMap::new(),
        issued: T0 + 10,
        expires: T0 + 10 + 3_600,
    };
    let ts_canon = canonical_json_of(&ts_stmt).expect("canon");
    let cross_sig = keys
        .timestamp_p256
        .sign(&keys.rng, &domain_input(CONTENT_DOMAIN, &ts_canon))
        .expect("sign");
    let mut ts_store = TimestampStore::new();
    assert_eq!(
        ts_store.apply(
            SignedTimestamp {
                statement: ts_stmt,
                key_id: "ts-1".to_owned(),
                signature: encode_base64(cross_sig.as_ref()),
            },
            &manifests,
            T0 + 20,
        ),
        Err(PlatformError::InvalidSignature)
    );

    // 3. A policy change assertion JSON presented as platform content is refused with a
    //    dedicated reason, and a signed content envelope presented as a policy change is refused.
    let change_assertion = json!({
        "v": 1,
        "change_id": "01940000-0000-7000-8000-000000000001",
        "signed_at": "node",
        "signer_key_id": "cred-1",
        "authenticatorData": "AAAA",
        "clientDataJSON": "e30",
        "entries": []
    });
    assert_eq!(
        reject_change_assertion_value(&change_assertion),
        Err(PlatformError::ChangeAssertionAsContent)
    );
    let raw_assertion = serde_json::to_vec(&change_assertion).expect("json");
    assert_eq!(
        verify_envelope_json(
            &raw_assertion,
            payload,
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 20,
        ),
        Err(PlatformError::ChangeAssertionAsContent)
    );

    let signed_content = TestKeySet::sign_envelope_ed(env, "content-ed-1", &keys.content_ed);
    let content_value = serde_json::to_value(&signed_content).expect("json value");
    assert_eq!(
        reject_content_envelope_as_change(&content_value),
        Err(PlatformError::ContentAsChangeAssertion)
    );
}

#[test]
fn cld_912_expired_manifest_keeps_last_good_and_raises_platform_keys_expired() {
    let keys = TestKeySet::generate();
    let manifest_exp = T0 + 30 * DAY;
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, manifest_exp), false),
            T0 + 10,
        )
        .expect("manifest");

    // Accept class map seq 1 while manifest is valid.
    let payload1 = br#"{"v":1}"#;
    let env1 = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + 10,
        T0 + 14 * DAY,
        payload1,
    );
    let mut content = ContentStore::new();
    content
        .apply(
            keys.sign_envelope_p256(env1, "content-p256-1", &keys.content_p256),
            payload1.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 20,
        )
        .expect("accept seq 1");

    // Advance past manifest expiry (`manifest_exp + 100`).
    let after_exp = manifest_exp + 100;
    assert!(manifests.is_expired(after_exp));
    assert_eq!(
        manifests.health(after_exp),
        ManifestHealth::Expired {
            seq: 1,
            expires: manifest_exp,
        }
    );
    assert_eq!(
        manifests.health(after_exp).health_reason(),
        Some("platform_keys_expired")
    );

    // Freeze rule: last good class map is still returned even though both content and manifest expired.
    let kept = content
        .active(&PlatformScope::ClassMap, "class_map:default")
        .expect("freeze rule keeps last good class map");
    assert_eq!(kept.payload, payload1);
    assert_eq!(
        content.stream_health(&PlatformScope::ClassMap, "class_map:default", after_exp),
        ContentHealth::FrozenExpired {
            expired_at: T0 + 14 * DAY,
        }
    );

    // New content is refused while manifest is expired.
    let payload2 = br#"{"v":2}"#;
    let env2 = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        2,
        after_exp,
        after_exp + 7 * DAY,
        payload2,
    );
    assert_eq!(
        content.apply(
            keys.sign_envelope_p256(env2, "content-p256-1", &keys.content_p256),
            payload2.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            after_exp + 10,
        ),
        Err(PlatformError::ManifestExpired {
            expires: manifest_exp,
            now: after_exp + 10,
        })
    );

    // Release keys inside their own `not_before..not_after` window STILL verify under an expired
    // manifest so the node can still verify emergency releases (`ADR-1062` point 2).
    assert!(
        manifests
            .lookup_key("rel-1", &PlatformScope::Release, after_exp)
            .is_ok()
    );
    assert!(
        manifests
            .lookup_key("rel-auto-1", &PlatformScope::ReleaseAuto, after_exp)
            .is_ok()
    );
}

#[test]
fn cld_912_class_map_scope_rules_protected_parents_and_allow_list_refusal() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest");

    // 1. Class map for a single tenant (not "*") is refused even if caller passed ExactTenant.
    let payload = br#"{"rules":[]}"#;
    let single_tenant_env = make_envelope(
        PlatformScope::ClassMap,
        "tenant-only-one",
        "class_map:default",
        1,
        T0 + 10,
        T0 + 7 * DAY,
        payload,
    );
    let signed = keys.sign_envelope_p256(single_tenant_env, "content-p256-1", &keys.content_p256);
    assert_eq!(
        verify_envelope(
            &signed,
            payload,
            &PlatformScope::ClassMap,
            &TenantExpectation::ExactTenant("tenant-only-one"),
            &manifests,
            T0 + 20,
        ),
        Err(PlatformError::ClassMapRequiresWildcardTenant {
            actual: "tenant-only-one".to_owned(),
        })
    );

    // 2. Protected-parent denylist: subtree rules at or above TLDs, shared infrastructure, or
    //    protected parent families are refused.
    assert!(PROTECTED_PARENT_DENYLIST.contains(&"googleapis.com"));
    assert!(PROTECTED_PARENT_DENYLIST.contains(&"cloudfront.net"));
    assert!(PROTECTED_PARENT_DENYLIST.contains(&"github.io"));

    let forbidden_subtrees = [
        "com",
        "net",
        "org",
        "io",
        "gov",
        "edu",
        "museum", // arbitrary single-label TLD
        "googleapis.com",
        "google.com",
        "microsoft.com",
        "azure.com",
        "windows.net",
        "core.windows.net", // strict ancestor ABOVE `blob.core.windows.net`
        "github.com",
        "github.io",
        "apple.com",
        "amazonaws.com",
        "cloudfront.net",
        "azureedge.net",
        "akamaiedge.net",
        "fastly.net",
        "cloudflare.net",
        "facebook.com",
        "x.com",
    ];
    for domain in forbidden_subtrees {
        let rules = vec![ClassMapRule {
            domain: domain.to_owned(),
            match_kind: ClassMapMatchKind::Subtree,
            class_id: 1,
        }];
        assert!(
            matches!(
                validate_class_map_rules(&rules),
                Err(PlatformError::ProtectedParentForbidden { .. })
            ),
            "subtree rule on '{domain}' must be refused"
        );
    }

    // Specific subtrees UNDER protected parents and exact hostnames ARE allowed.
    let valid_rules = vec![
        ClassMapRule {
            domain: "service.googleapis.com".to_owned(),
            match_kind: ClassMapMatchKind::Subtree,
            class_id: 1,
        },
        ClassMapRule {
            domain: "api.example.com".to_owned(),
            match_kind: ClassMapMatchKind::Exact,
            class_id: 2,
        },
        ClassMapRule {
            domain: "tenant-site.github.io".to_owned(),
            match_kind: ClassMapMatchKind::Subtree,
            class_id: 3,
        },
    ];
    validate_class_map_rules(&valid_rules).expect("specific subtrees and exact names are allowed");

    // Non-canonical domain (uppercase or trailing dot) is refused.
    let bad_case = vec![ClassMapRule {
        domain: "Api.Example.com".to_owned(),
        match_kind: ClassMapMatchKind::Exact,
        class_id: 1,
    }];
    assert!(matches!(
        validate_class_map_rules(&bad_case),
        Err(PlatformError::InvalidClassMapDomain { .. })
    ));

    // 3. Platform-signed lists are never accepted as allow sources.
    assert_eq!(
        validate_platform_list_usage(true),
        Err(PlatformError::AllowSourceForbidden)
    );
    assert!(validate_platform_list_usage(false).is_ok());
}

#[test]
fn cld_912_revocation_compromised_after_drops_bad_version_and_restores_earlier() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest 1");

    let mut content = ContentStore::new();

    // Version 1 signed at T0 + 100 (BEFORE compromise).
    let good_payload = br#"{"version":"good-v1"}"#;
    let env1 = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + 100,
        T0 + 14 * DAY,
        good_payload,
    );
    content
        .apply(
            keys.sign_envelope_p256(env1, "content-p256-1", &keys.content_p256),
            good_payload.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 120,
        )
        .expect("accept seq 1");

    // Version 2 signed at T0 + 500 by the SAME key AFTER it was compromised at T0 + 400.
    let bad_payload = br#"{"version":"malicious-v2"}"#;
    let env2 = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        2,
        T0 + 500,
        T0 + 14 * DAY,
        bad_payload,
    );
    content
        .apply(
            keys.sign_envelope_p256(env2, "content-p256-1", &keys.content_p256),
            bad_payload.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 520,
        )
        .expect("accept seq 2 before revocation arrives");
    assert_eq!(
        content
            .active(&PlatformScope::ClassMap, "class_map:default")
            .expect("active")
            .payload,
        bad_payload
    );

    // Manifest seq 2 revokes `content-p256-1` with `compromised_after = T0 + 400`.
    let mut m2 = keys.default_manifest(2, T0 + 600, T0 + 600 + YEAR);
    m2.revoked.push(RevokedKey {
        id: "content-p256-1".to_owned(),
        compromised_after: T0 + 400,
    });
    manifests
        .apply(keys.sign_manifest(m2, false), T0 + 610)
        .expect("manifest 2");

    // Apply revocations: seq 2 (issued T0 + 500 >= T0 + 400) is dropped and seq 1 (issued T0 + 100 < T0 + 400) restored!
    let outcomes = content.apply_manifest_revocations(&manifests);
    assert_eq!(
        outcomes,
        vec![RevocationOutcome::RolledBack {
            scope: PlatformScope::ClassMap,
            stream: "class_map:default".to_owned(),
            dropped_seq: 2,
            restored_seq: 1,
        }]
    );
    let restored = content
        .active(&PlatformScope::ClassMap, "class_map:default")
        .expect("restored seq 1");
    assert_eq!(restored.payload, good_payload);
    assert_eq!(restored.signed.envelope.seq, 1);
}

#[test]
fn cld_912_revocation_without_prior_version_clears_stream_with_severe_alert() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest 1");

    let mut content = ContentStore::new();
    let bad_payload = br#"{"version":"only-version-compromised"}"#;
    let env1 = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + 500,
        T0 + 14 * DAY,
        bad_payload,
    );
    content
        .apply(
            keys.sign_envelope_p256(env1, "content-p256-1", &keys.content_p256),
            bad_payload.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 510,
        )
        .expect("accept seq 1");

    // Revoke with compromised_after <= T0 + 500 -> no earlier good version exists!
    let mut m2 = keys.default_manifest(2, T0 + 600, T0 + 600 + YEAR);
    m2.revoked.push(RevokedKey {
        id: "content-p256-1".to_owned(),
        compromised_after: T0 + 500,
    });
    manifests
        .apply(keys.sign_manifest(m2, false), T0 + 610)
        .expect("manifest 2");

    let outcomes = content.apply_manifest_revocations(&manifests);
    assert_eq!(
        outcomes,
        vec![RevocationOutcome::ClearedNeedSevereAlert {
            scope: PlatformScope::ClassMap,
            stream: "class_map:default".to_owned(),
            dropped_seq: 1,
        }]
    );
    assert!(
        content
            .active(&PlatformScope::ClassMap, "class_map:default")
            .is_none()
    );
    assert_eq!(
        content.stream_health(&PlatformScope::ClassMap, "class_map:default", T0 + 610),
        ContentHealth::ClearedAfterRevocation
    );
}

#[test]
fn cld_912_pattern_growth_over_1000_holds_72_hours_until_release() {
    // Exactly +1,000 patterns (and shrinking) applies immediately.
    assert_eq!(
        evaluate_pattern_hold(2_000, 3_000, T0),
        PatternHoldDecision::ApplyImmediately { added: 1_000 }
    );
    assert_eq!(
        evaluate_pattern_hold(2_000, 1_500, T0),
        PatternHoldDecision::ApplyImmediately { added: 0 }
    );
    assert!(PatternHoldState::from_growth(2_000, 3_000, T0).is_none());

    // +1,001 patterns triggers 72-hour hold.
    assert_eq!(
        evaluate_pattern_hold(2_000, 3_001, T0),
        PatternHoldDecision::Hold {
            added: 1_001,
            release_at: T0 + PATTERN_HOLD_DURATION_SECS,
        }
    );
    assert_eq!(PATTERN_HOLD_DURATION_SECS, 72 * 3_600);

    let mut held = PatternHoldState::from_growth(2_000, 3_001, T0).expect("held");
    assert!(!held.can_apply(T0));
    assert!(!held.can_apply(T0 + PATTERN_HOLD_DURATION_SECS - 1));
    assert!(held.can_apply(T0 + PATTERN_HOLD_DURATION_SECS));

    // Admin early release allows immediate activation before 72 hours.
    held.admin_release();
    assert!(held.can_apply(T0 + 60));

    // Admin refusal keeps it permanently blocked even past 72 hours.
    let mut refused = PatternHoldState::from_growth(2_000, 5_000, T0).expect("held");
    refused.admin_refuse();
    assert!(!refused.can_apply(T0 + PATTERN_HOLD_DURATION_SECS + 10_000));
}

#[test]
fn cld_912_timestamp_withheld_24h_or_lagging_stream_raises_platform_stale() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest");

    let mut content = ContentStore::new();
    let payload = b"v1";
    let env = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        3,
        T0 + 10,
        T0 + 7 * DAY,
        payload,
    );
    content
        .apply(
            keys.sign_envelope_p256(env, "content-p256-1", &keys.content_p256),
            payload.to_vec(),
            &PlatformScope::ClassMap,
            &TenantExpectation::PublicWildcard,
            &manifests,
            T0 + 20,
        )
        .expect("content seq 3");

    let mut ts_store = TimestampStore::new();
    // Before any timestamp arrives, view is stale.
    assert_eq!(
        ts_store.check_stores(&manifests, &content, T0 + 20),
        FreshnessStatus::Stale(StaleReason::NoTimestamp)
    );

    // Valid timestamp matching manifest seq 1 and stream seq 3.
    let mut streams = BTreeMap::new();
    streams.insert("class_map:default".to_owned(), 3);
    let ts1 = TimestampStatement {
        manifest_seq: 1,
        streams: streams.clone(),
        issued: T0 + 100,
        expires: T0 + 100 + MAX_TIMESTAMP_LIFETIME_SECS,
    };
    ts_store
        .apply(
            keys.sign_timestamp(ts1, "ts-1", &keys.timestamp_p256),
            &manifests,
            T0 + 120,
        )
        .expect("apply ts1");
    assert_eq!(
        ts_store.check_stores(&manifests, &content, T0 + 120),
        FreshnessStatus::Fresh
    );
    assert_eq!(ts_store.clock_lower_bound(), Some(T0 + 100));

    // Withheld for 24 hours (`now == expires`) -> raises `platform_stale`.
    let expired_status =
        ts_store.check_stores(&manifests, &content, T0 + 100 + MAX_TIMESTAMP_LIFETIME_SECS);
    assert_eq!(expired_status.health_reason(), Some("platform_stale"));
    assert!(matches!(
        expired_status,
        FreshnessStatus::Stale(StaleReason::TimestampExpired { .. })
    ));

    // Newer timestamp naming stream seq 4 while node holds seq 3 -> raises `platform_stale`.
    streams.insert("class_map:default".to_owned(), 4);
    let ts2 = TimestampStatement {
        manifest_seq: 1,
        streams,
        issued: T0 + 3_700,
        expires: T0 + 3_700 + MAX_TIMESTAMP_LIFETIME_SECS,
    };
    ts_store
        .apply(
            keys.sign_timestamp(ts2, "ts-1", &keys.timestamp_p256),
            &manifests,
            T0 + 3_710,
        )
        .expect("apply ts2");
    let lag_status = ts_store.check_stores(&manifests, &content, T0 + 3_710);
    assert_eq!(lag_status.health_reason(), Some("platform_stale"));
    assert_eq!(
        lag_status,
        FreshnessStatus::Stale(StaleReason::StreamLagging {
            stream: "class_map:default".to_owned(),
            held: Some(3),
            expected: 4,
        })
    );

    // Timestamp exceeding 24h lifetime is refused on arrival.
    let too_long = TimestampStatement {
        manifest_seq: 1,
        streams: BTreeMap::new(),
        issued: T0 + 7_200,
        expires: T0 + 7_200 + MAX_TIMESTAMP_LIFETIME_SECS + 1,
    };
    assert_eq!(
        ts_store.apply(
            keys.sign_timestamp(too_long, "ts-1", &keys.timestamp_p256),
            &manifests,
            T0 + 7_210,
        ),
        Err(PlatformError::TimestampLifetimeExceeded {
            lifetime_secs: MAX_TIMESTAMP_LIFETIME_SECS + 1,
            max_secs: MAX_TIMESTAMP_LIFETIME_SECS,
        })
    );

    // Authenticated clock floor prevents a rolled-back system clock from hiding timestamp expiry.
    assert_eq!(ts_store.effective_now(T0), T0 + 3_700);
}

#[test]
fn cld_912_ecdsa_p256_content_key_verifies_hsm_style_signature() {
    let keys = TestKeySet::generate();

    // Test all three P-256 public key encodings (65-byte SEC1, 64-byte Key Vault JWK x||y,
    // 91-byte DER SPKI) plus both 64-byte fixed (r||s) HSM signatures and ASN.1 DER signatures.
    let p256_fixed_pub = keys.content_p256.public_key().as_ref();
    assert_eq!(p256_fixed_pub.len(), 65);
    let mut sec1 = [0u8; 65];
    sec1.copy_from_slice(p256_fixed_pub);
    let spki_der = encode_p256_spki(&sec1).expect("p256 spki");
    let raw_xy = &sec1[1..65]; // 64 bytes as exported by Key Vault JWK

    let asn1_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &keys.rng)
        .expect("p256 asn1 pkcs8");
    let asn1_kp = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        asn1_pkcs8.as_ref(),
        &keys.rng,
    )
    .expect("p256 asn1 kp");

    let ed_spki = encode_ed25519_spki(&ed25519_raw(&keys.content_ed));

    let manifest = KeyManifest {
        seq: 1,
        issued: T0,
        expires: T0 + YEAR,
        keys: vec![
            ManifestKey {
                id: "hsm-spki".to_owned(),
                alg: KeyAlgorithm::EcdsaP256,
                public: encode_base64(&spki_der),
                scopes: vec![PlatformScope::ClassMap],
                not_before: T0,
                not_after: T0 + 90 * DAY,
            },
            ManifestKey {
                id: "hsm-xy".to_owned(),
                alg: KeyAlgorithm::EcdsaP256,
                public: encode_base64(raw_xy),
                scopes: vec![PlatformScope::ClassMap],
                not_before: T0,
                not_after: T0 + 90 * DAY,
            },
            ManifestKey {
                id: "hsm-der-sig".to_owned(),
                alg: KeyAlgorithm::EcdsaP256,
                public: encode_base64(asn1_kp.public_key().as_ref()),
                scopes: vec![PlatformScope::Lists],
                not_before: T0,
                not_after: T0 + 90 * DAY,
            },
            ManifestKey {
                id: "ed-spki".to_owned(),
                alg: KeyAlgorithm::Ed25519,
                public: encode_base64(&ed_spki),
                scopes: vec![PlatformScope::Lists],
                not_before: T0,
                not_after: T0 + 90 * DAY,
            },
        ],
        revoked: Vec::new(),
    };

    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(keys.sign_manifest(manifest, false), T0 + 10)
        .expect("manifest with SPKI/XY P-256 and SPKI Ed25519 keys");

    let payload = br#"{"catalog_version":1}"#;
    let env = make_envelope(
        PlatformScope::ClassMap,
        "*",
        "class_map:default",
        1,
        T0 + 10,
        T0 + 7 * DAY,
        payload,
    );

    // Verify 64-byte fixed IEEE P1363 (r||s) HSM signature against both SPKI and raw X||Y keys.
    let sig_fixed = keys.sign_envelope_p256(env.clone(), "hsm-spki", &keys.content_p256);
    verify_envelope(
        &sig_fixed,
        payload,
        &PlatformScope::ClassMap,
        &TenantExpectation::PublicWildcard,
        &manifests,
        T0 + 20,
    )
    .expect("P-256 SPKI verifies fixed HSM signature");

    let sig_xy = keys.sign_envelope_p256(env, "hsm-xy", &keys.content_p256);
    verify_envelope(
        &sig_xy,
        payload,
        &PlatformScope::ClassMap,
        &TenantExpectation::PublicWildcard,
        &manifests,
        T0 + 20,
    )
    .expect("P-256 raw X||Y verifies fixed HSM signature");

    // Verify ASN.1 DER ECDSA P-256 signature.
    let list_env = make_envelope(
        PlatformScope::Lists,
        "*",
        "lists:core",
        1,
        T0 + 10,
        T0 + 7 * DAY,
        payload,
    );
    let sig_der = keys.sign_envelope_p256(list_env.clone(), "hsm-der-sig", &asn1_kp);
    verify_envelope(
        &sig_der,
        payload,
        &PlatformScope::Lists,
        &TenantExpectation::PublicWildcard,
        &manifests,
        T0 + 20,
    )
    .expect("P-256 verifies ASN.1 DER signature");

    // Verify Ed25519 SPKI key as well.
    let sig_ed = TestKeySet::sign_envelope_ed(list_env, "ed-spki", &keys.content_ed);
    verify_envelope(
        &sig_ed,
        payload,
        &PlatformScope::Lists,
        &TenantExpectation::PublicWildcard,
        &manifests,
        T0 + 20,
    )
    .expect("Ed25519 SPKI verifies signature");
}

#[test]
fn cld_912_manifest_preserves_unknown_future_scopes_and_rejects_unconfigured_roots() {
    // Production placeholder remains None until owner ceremony.
    assert!(RELEASE_ROOT_KEYS.is_none());

    // All-zero root keys never verify anything.
    let zero_roots = RootKeys::from_raw([0u8; 32], [0u8; 32]);
    let mut zero_store = ManifestStore::new(zero_roots);
    let keys = TestKeySet::generate();
    assert_eq!(
        zero_store.apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10
        ),
        Err(PlatformError::UnconfiguredRootKeys)
    );

    // Forward-compatible unknown scope parses cleanly and preserves exact JCS signature bytes.
    let mut m = keys.default_manifest(1, T0, T0 + YEAR);
    m.keys.push(ManifestKey {
        id: "future-key".to_owned(),
        alg: KeyAlgorithm::Ed25519,
        public: encode_base64(keys.content_ed.public_key().as_ref()),
        scopes: vec![
            PlatformScope::Unknown("dnssec_anchor_v2".to_owned()),
            PlatformScope::Lists,
        ],
        not_before: T0,
        not_after: T0 + 90 * DAY,
    });
    let signed = keys.sign_manifest(m, false);
    let raw = serde_json::to_vec(&signed).expect("json");
    let mut store = ManifestStore::new(keys.roots());
    store
        .apply_json(&raw, T0 + 10)
        .expect("future unknown scope manifest verifies");
    assert!(
        store
            .lookup_key("future-key", &PlatformScope::Lists, T0 + 10)
            .is_ok()
    );
    assert!(matches!(
        store.lookup_key("future-key", &PlatformScope::ClassMap, T0 + 10),
        Err(PlatformError::ScopeNotAuthorized { .. })
    ));
}

// ---------------------------------------------------------------------------
// T31.21 AC 7 / API-906 Licensed Companion Entitlement Tests
// ---------------------------------------------------------------------------

#[test]
fn api_906_entitlement_verifies_valid_and_rejects_wrong_scope_tenant_cluster_product_rollback() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest");

    let mut store = EntitlementStore::new("tenant-acme", "cluster-home-1");
    let ts_store = TimestampStore::new();

    // Unlicensed before any entitlement is applied.
    assert_eq!(
        store.evaluate("wrenhub", T0 + 10, &ts_store),
        EntitlementStatus::NotLicensed
    );
    assert_eq!(
        store.evaluate("wrenhub", T0 + 10, &ts_store).error_code(),
        Some("companion_not_licensed")
    );

    // 1. Valid entitlement verifies and reports Licensed.
    let mut limits = BTreeMap::new();
    limits.insert("devices".to_owned(), 250);
    let valid_stmt = EntitlementStatement {
        id: "ent-001".to_owned(),
        scope: PlatformScope::Entitlement,
        tenant: "tenant-acme".to_owned(),
        clusters: Some(vec!["cluster-home-1".to_owned()]),
        product: "wrenhub".to_owned(),
        edition: "pro".to_owned(),
        features: vec!["fleet".to_owned(), "audit".to_owned()],
        limits: limits.clone(),
        not_after: T0 + 30 * DAY,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: 5,
    };
    let (env, payload) = keys.make_entitlement(
        &valid_stmt,
        "entitlement:tenant-acme:wrenhub",
        T0 + 10,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    store
        .apply_for_product(env, payload, "wrenhub", &manifests, T0 + 20)
        .expect("valid entitlement applies");
    assert_eq!(
        store.evaluate("wrenhub", T0 + 20, &ts_store),
        EntitlementStatus::Licensed {
            days_left: 30,
            edition: "pro".to_owned(),
            features: vec!["fleet".to_owned(), "audit".to_owned()],
            limits,
        }
    );
    // Asking for a different product returns NotLicensed.
    assert_eq!(
        store.evaluate("example-xdr", T0 + 20, &ts_store),
        EntitlementStatus::NotLicensed
    );

    // 2. Wrong scope (signed by content key with Lists scope) -> rejected.
    let mut wrong_scope_stmt = valid_stmt.clone();
    wrong_scope_stmt.scope = PlatformScope::Lists;
    wrong_scope_stmt.sequence = 6;
    let (bad_scope_env, bad_scope_payload) = keys.make_entitlement(
        &wrong_scope_stmt,
        "entitlement:tenant-acme:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "content-p256-1",
        &keys.content_p256,
    );
    assert!(matches!(
        store.apply(bad_scope_env, bad_scope_payload, &manifests, T0 + 40),
        Err(PlatformError::ScopeMismatch { .. })
    ));

    // 3. Signed by content key (does not hold `entitlement` scope) -> rejected.
    let mut wrong_key_stmt = valid_stmt.clone();
    wrong_key_stmt.sequence = 6;
    let (bad_key_env, bad_key_payload) = keys.make_entitlement(
        &wrong_key_stmt,
        "entitlement:tenant-acme:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "content-p256-1",
        &keys.content_p256,
    );
    assert!(matches!(
        store.apply(bad_key_env, bad_key_payload, &manifests, T0 + 40),
        Err(PlatformError::ScopeNotAuthorized { .. })
    ));

    // 4. Wildcard tenant "*" is forbidden for entitlements.
    let mut wildcard_stmt = valid_stmt.clone();
    wildcard_stmt.tenant = "*".to_owned();
    wildcard_stmt.sequence = 6;
    let (wc_env, wc_payload) = keys.make_entitlement(
        &wildcard_stmt,
        "entitlement:all:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert_eq!(
        store.apply(wc_env, wc_payload, &manifests, T0 + 40),
        Err(PlatformError::EntitlementForbidsWildcardTenant)
    );

    // 5. Wrong tenant -> TenantMismatch.
    let mut other_tenant = valid_stmt.clone();
    other_tenant.tenant = "tenant-other".to_owned();
    other_tenant.sequence = 6;
    let (ot_env, ot_payload) = keys.make_entitlement(
        &other_tenant,
        "entitlement:tenant-other:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert_eq!(
        store.apply(ot_env, ot_payload, &manifests, T0 + 40),
        Err(PlatformError::TenantMismatch {
            expected: "tenant-acme".to_owned(),
            actual: "tenant-other".to_owned(),
        })
    );

    // 6. Wrong cluster -> ClusterNotEntitled.
    let mut wrong_cluster = valid_stmt.clone();
    wrong_cluster.clusters = Some(vec!["cluster-office-2".to_owned()]);
    wrong_cluster.sequence = 6;
    let (cl_env, cl_payload) = keys.make_entitlement(
        &wrong_cluster,
        "entitlement:tenant-acme:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    let mut elsewhere = store.clone();
    elsewhere
        .apply(cl_env, cl_payload, &manifests, T0 + 40)
        .expect("kept");
    assert_eq!(
        elsewhere.evaluate("wrenhub", T0 + 40, &TimestampStore::new()),
        EntitlementStatus::OtherClusters
    );

    // 7. Wrong expected product -> EntitlementStatementMismatch.
    let mut wrong_product = valid_stmt.clone();
    wrong_product.product = "other-companion".to_owned();
    wrong_product.sequence = 6;
    let (pr_env, pr_payload) = keys.make_entitlement(
        &wrong_product,
        "entitlement:tenant-acme:other",
        T0 + 30,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert!(matches!(
        store.apply_for_product(pr_env, pr_payload, "wrenhub", &manifests, T0 + 40),
        Err(PlatformError::EntitlementStatementMismatch(_))
    ));

    // 8. Sequence rollback (seq 5 or seq 4 after seq 5) -> EntitlementRollback.
    let mut rollback_stmt = valid_stmt.clone();
    rollback_stmt.sequence = 4;
    let (rb_env, rb_payload) = keys.make_entitlement(
        &rollback_stmt,
        "entitlement:tenant-acme:wrenhub",
        T0 + 30,
        T0 + 35 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert_eq!(
        store.apply(rb_env, rb_payload, &manifests, T0 + 40),
        Err(PlatformError::EntitlementRollback {
            product: "wrenhub".to_owned(),
            current_seq: 5,
            incoming_seq: 4,
        })
    );
}

#[test]
fn api_906_entitlement_grace_caps_billing_7d_and_offline_30d_with_timestamp_proof() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest");

    // Cloud tries to send oversized graces (60d billing, 365d offline); node MUST cap to 7d and 30d!
    let not_after = T0 + 10 * DAY;
    let stream = "entitlement:tenant-acme:wrenhub";
    let stmt = EntitlementStatement {
        id: "ent-cap".to_owned(),
        scope: PlatformScope::Entitlement,
        tenant: "tenant-acme".to_owned(),
        clusters: None, // applies to every cluster of the tenant
        product: "wrenhub".to_owned(),
        edition: "business".to_owned(),
        features: vec![],
        limits: BTreeMap::new(),
        not_after,
        billing_grace_days: 60,
        offline_grace_days: 365,
        sequence: 1,
    };
    assert_eq!(stmt.effective_billing_grace_days(), MAX_BILLING_GRACE_DAYS);
    assert_eq!(stmt.effective_offline_grace_days(), MAX_OFFLINE_GRACE_DAYS);

    let mut store = EntitlementStore::new("tenant-acme", "cluster-a");
    let (env, payload) = keys.make_entitlement(
        &stmt,
        stream,
        T0 + 10,
        T0 + 60 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    store
        .apply(env, payload, &manifests, T0 + 20)
        .expect("apply");

    // --- OFFLINE PATH: no timestamp issued after `not_after` ---
    let public = TimestampStore::new();
    let mut before_streams = BTreeMap::new();
    before_streams.insert(stream.to_owned(), 1);
    let ts_before = TimestampStatement {
        manifest_seq: 1,
        streams: before_streams,
        issued: not_after - 3_600,
        expires: not_after - 3_600 + MAX_TIMESTAMP_LIFETIME_SECS,
    };
    keys.take_tenant_timestamp(&mut store, ts_before, &manifests, not_after - 1_800)
        .expect("ts before not_after");

    // At `not_after` exactly: still Licensed (0 days left).
    assert!(matches!(
        store.evaluate("wrenhub", not_after, &public),
        EntitlementStatus::Licensed { days_left: 0, .. }
    ));

    // Past `not_after` without a newer timestamp -> OfflineGrace capped at 30 days.
    assert_eq!(
        store.evaluate("wrenhub", not_after + 1, &public),
        EntitlementStatus::OfflineGrace { days_left: 30 }
    );
    assert_eq!(
        store.evaluate("wrenhub", not_after + 29 * DAY + 1, &public),
        EntitlementStatus::OfflineGrace { days_left: 1 }
    );
    // At 30 days past `not_after`: Ended (even though statement asked for 365 days!).
    assert_eq!(
        store.evaluate("wrenhub", not_after + 30 * DAY, &public),
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired,
        }
    );

    // --- ONLINE PATH: signed timestamp issued AFTER `not_after` with matching seq 1 ---
    let mut online = store.clone();
    let mut after_streams = BTreeMap::new();
    after_streams.insert(stream.to_owned(), 1);
    let ts_after = TimestampStatement {
        manifest_seq: 1,
        streams: after_streams,
        issued: not_after + 60,
        expires: not_after + 60 + MAX_TIMESTAMP_LIFETIME_SECS,
    };
    keys.take_tenant_timestamp(&mut online, ts_after, &manifests, not_after + 120)
        .expect("ts after not_after");

    // Proven non-renewal -> BillingGrace capped at 7 days (NOT 60 days!).
    assert_eq!(
        online.evaluate("wrenhub", not_after + 120, &public),
        EntitlementStatus::BillingGrace { days_left: 7 }
    );
    assert_eq!(
        online.evaluate("wrenhub", not_after + 6 * DAY + 1, &public),
        EntitlementStatus::BillingGrace { days_left: 1 }
    );
    assert_eq!(
        online.evaluate("wrenhub", not_after + 7 * DAY, &public),
        EntitlementStatus::Ended {
            reason: EndedReason::BillingGraceExpired,
        }
    );

    // Cloud CAN shorten graces below node bounds (e.g. 2 days billing, 5 days offline).
    let short_stmt = EntitlementStatement {
        billing_grace_days: 2,
        offline_grace_days: 5,
        sequence: 2,
        ..stmt
    };
    assert_eq!(short_stmt.effective_billing_grace_days(), 2);
    assert_eq!(short_stmt.effective_offline_grace_days(), 5);
    let (short_env, short_payload) = keys.make_entitlement(
        &short_stmt,
        stream,
        T0 + 100,
        T0 + 60 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    store
        .apply(short_env, short_payload, &manifests, T0 + 110)
        .expect("short grace entitlement");
    assert_eq!(
        store.evaluate("wrenhub", not_after + 5 * DAY, &public),
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired,
        }
    );
}

#[test]
fn api_906_entitlement_newer_timestamp_seq_requests_fetch_without_starting_grace() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest");

    let not_after = T0 + 10 * DAY;
    let stream = "entitlement:tenant-acme:wrenhub";
    let stmt = EntitlementStatement {
        id: "ent-1".to_owned(),
        scope: PlatformScope::Entitlement,
        tenant: "tenant-acme".to_owned(),
        clusters: None,
        product: "wrenhub".to_owned(),
        edition: "pro".to_owned(),
        features: vec![],
        limits: BTreeMap::new(),
        not_after,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: 1,
    };

    let mut store = EntitlementStore::new("tenant-acme", "cluster-a");
    let (env, payload) = keys.make_entitlement(
        &stmt,
        stream,
        T0 + 10,
        T0 + 40 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    store
        .apply(env, payload, &manifests, T0 + 20)
        .expect("apply seq 1");

    // Timestamp issued after `not_after` names stream seq 2 (a renewal exists in the cloud!).
    let ts_store = TimestampStore::new();
    let mut streams = BTreeMap::new();
    streams.insert(stream.to_owned(), 2);
    let ts = TimestampStatement {
        manifest_seq: 1,
        streams,
        issued: not_after + 60,
        expires: not_after + 60 + MAX_TIMESTAMP_LIFETIME_SECS,
    };
    keys.take_tenant_timestamp(&mut store, ts, &manifests, not_after + 120)
        .expect("ts seq 2");

    // Must return FetchNeeded (not BillingGrace and not OfflineGrace!) and keep companion open.
    let status = store.evaluate("wrenhub", not_after + 120, &ts_store);
    assert_eq!(
        status,
        EntitlementStatus::FetchNeeded {
            held_seq: 1,
            available_seq: 2,
            days_left: 30,
        }
    );
    assert!(status.permits_access());
}

#[test]
fn api_906_entitlement_key_revocation_ends_after_billing_grace() {
    let keys = TestKeySet::generate();
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, T0 + YEAR), false),
            T0 + 10,
        )
        .expect("manifest 1");

    let stream = "entitlement:tenant-acme:wrenhub";
    let stmt = EntitlementStatement {
        id: "ent-rev".to_owned(),
        scope: PlatformScope::Entitlement,
        tenant: "tenant-acme".to_owned(),
        clusters: None,
        product: "wrenhub".to_owned(),
        edition: "pro".to_owned(),
        features: vec![],
        limits: BTreeMap::new(),
        not_after: T0 + 60 * DAY,
        billing_grace_days: 14, // capped to 7 days by node bound!
        offline_grace_days: 30,
        sequence: 1,
    };

    let mut store = EntitlementStore::new("tenant-acme", "cluster-a");
    let (env, payload) = keys.make_entitlement(
        &stmt,
        stream,
        T0 + 10,
        T0 + 65 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    store
        .apply(env, payload, &manifests, T0 + 20)
        .expect("apply");

    // Manifest seq 2 revokes `ent-1` at T0 + 2 * DAY.
    let revoke_now = T0 + 2 * DAY;
    let mut m2 = keys.default_manifest(2, revoke_now, revoke_now + YEAR);
    m2.revoked.push(RevokedKey {
        id: "ent-1".to_owned(),
        compromised_after: T0 + DAY,
    });
    manifests
        .apply(keys.sign_manifest(m2, false), revoke_now + 10)
        .expect("manifest 2");

    let affected = store.apply_manifest_revocations(&manifests, revoke_now + 10);
    assert_eq!(affected, vec!["wrenhub".to_owned()]);

    let ts_store = TimestampStore::new();
    // Immediately after revocation -> RevokedBillingGrace with 7 days left (capped from 14).
    assert_eq!(
        store.evaluate("wrenhub", revoke_now + 10, &ts_store),
        EntitlementStatus::RevokedBillingGrace { days_left: 7 }
    );
    assert!(
        store
            .evaluate("wrenhub", revoke_now + 10, &ts_store)
            .permits_access()
    );
    // After 7 days -> Ended(KeyRevoked) and access refused.
    let ended = store.evaluate("wrenhub", revoke_now + 10 + 7 * DAY, &ts_store);
    assert_eq!(
        ended,
        EntitlementStatus::Ended {
            reason: EndedReason::KeyRevoked,
        }
    );
    assert!(!ended.permits_access());
    assert_eq!(ended.error_code(), Some("companion_not_licensed"));
}

#[test]
fn api_906_entitlement_unlinked_cluster_needs_cloud_link_and_offline_manifest_freeze() {
    let keys = TestKeySet::generate();
    let manifest_exp = T0 + 20 * DAY;
    let mut manifests = ManifestStore::new(keys.roots());
    manifests
        .apply(
            keys.sign_manifest(keys.default_manifest(1, T0, manifest_exp), false),
            T0 + 10,
        )
        .expect("manifest 1");

    // 1. Unlinked cluster always yields NeedsCloudLink and refuses apply().
    assert_eq!(
        EntitlementStore::evaluate_unlinked(),
        EntitlementStatus::NeedsCloudLink
    );
    let mut unlinked = EntitlementStore::new_unlinked();
    let ts_store = TimestampStore::new();
    assert!(!unlinked.is_linked());
    let unlinked_status = unlinked.evaluate("wrenhub", T0 + 10, &ts_store);
    assert_eq!(unlinked_status, EntitlementStatus::NeedsCloudLink);
    assert!(!unlinked_status.permits_access());
    assert_eq!(
        unlinked_status.error_code(),
        Some("companion_needs_cloud_link")
    );

    let stmt = EntitlementStatement {
        id: "ent-1".to_owned(),
        scope: PlatformScope::Entitlement,
        tenant: "tenant-acme".to_owned(),
        clusters: None,
        product: "wrenhub".to_owned(),
        edition: "pro".to_owned(),
        features: vec![],
        limits: BTreeMap::new(),
        not_after: T0 + 25 * DAY,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: 1,
    };
    let (env, payload) = keys.make_entitlement(
        &stmt,
        "entitlement:tenant-acme:wrenhub",
        T0 + 10,
        T0 + 40 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert_eq!(
        unlinked.apply(env.clone(), payload.clone(), &manifests, T0 + 20),
        Err(PlatformError::ClusterNotLinked)
    );

    // 2. Linked cluster keeps verified entitlement when manifest expires offline, while refusing
    //    any new entitlement until a fresh manifest arrives (`§8.18`).
    let mut linked = EntitlementStore::new("tenant-acme", "cluster-a");
    linked
        .apply(env, payload, &manifests, T0 + 20)
        .expect("apply while manifest valid");

    // Past manifest expiry (T0 + 20d) but before `not_after` (T0 + 25d): still Licensed!
    assert!(matches!(
        linked.evaluate("wrenhub", manifest_exp + DAY, &ts_store),
        EntitlementStatus::Licensed { days_left: 4, .. }
    ));
    // Past `not_after` (T0 + 25d): enters OfflineGrace up to 30 days.
    assert_eq!(
        linked.evaluate("wrenhub", T0 + 25 * DAY + 1, &ts_store),
        EntitlementStatus::OfflineGrace { days_left: 30 }
    );
    // Applying a new entitlement while manifest is expired is refused.
    let mut stmt2 = stmt;
    stmt2.sequence = 2;
    stmt2.not_after = T0 + 60 * DAY;
    let (env2, payload2) = keys.make_entitlement(
        &stmt2,
        "entitlement:tenant-acme:wrenhub",
        manifest_exp + 100,
        T0 + 65 * DAY,
        "ent-1",
        &keys.entitlement_p256,
    );
    assert_eq!(
        linked.apply(env2, payload2, &manifests, manifest_exp + 110),
        Err(PlatformError::ManifestExpired {
            expires: manifest_exp,
            now: manifest_exp + 110,
        })
    );
}

// --- REQ: CLD-912, API-906 (T36.36, ADR-1249): the rules for licences ---------------------------

const STREAM: &str = "entitlement:test-stream-a";
const OTHER_STREAM: &str = "entitlement:test-stream-b";

/// A linked node with a manifest that names two entitlement keys, `ent-1` and `ent-2`.
struct Licences {
    keys: TestKeySet,
    manifests: ManifestStore,
    store: EntitlementStore,
}

impl Licences {
    fn new() -> Self {
        let keys = TestKeySet::generate();
        let mut manifests = ManifestStore::new(keys.roots());
        let first = Self::manifest(&keys, 1, T0, T0 + YEAR, &[]);
        manifests.apply(first, T0).expect("manifest");
        Self {
            keys,
            manifests,
            store: EntitlementStore::new("tenant-acme", "cluster-a"),
        }
    }

    /// `revoked` is a list of key IDs with their `compromised_after`.
    fn manifest(
        keys: &TestKeySet,
        seq: u64,
        issued: u64,
        expires: u64,
        revoked: &[(&str, u64)],
    ) -> SignedManifest {
        let mut manifest = keys.default_manifest(seq, issued, expires);
        let mut second = manifest
            .keys
            .iter()
            .find(|k| k.id == "ent-1")
            .expect("ent-1")
            .clone();
        "ent-2".clone_into(&mut second.id);
        manifest.keys.push(second);
        manifest.revoked = revoked
            .iter()
            .map(|&(id, compromised_after)| RevokedKey {
                id: id.to_owned(),
                compromised_after,
            })
            .collect();
        keys.sign_manifest(manifest, false)
    }

    fn revoke(&mut self, revoked: &[(&str, u64)], seen: u64) {
        let next = Self::manifest(&self.keys, 2, seen, seen + YEAR, revoked);
        self.manifests.apply(next, seen).expect("manifest");
        self.store.apply_manifest_revocations(&self.manifests, seen);
    }

    fn statement(sequence: u64, not_after: u64) -> EntitlementStatement {
        EntitlementStatement {
            id: format!("ent-{sequence}"),
            scope: PlatformScope::Entitlement,
            tenant: "tenant-acme".to_owned(),
            clusters: None,
            product: "wrenhub".to_owned(),
            edition: "pro".to_owned(),
            features: vec![],
            limits: BTreeMap::new(),
            not_after,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence,
        }
    }

    fn signed(
        &self,
        statement: &EntitlementStatement,
        stream: &str,
        key: &str,
        issued: u64,
    ) -> (SignedEnvelope, Vec<u8>) {
        let kp = &self.keys.entitlement_p256;
        self.keys
            .make_entitlement(statement, stream, issued, issued + 200 * DAY, key, kp)
    }

    fn take(
        &mut self,
        sequence: u64,
        not_after: u64,
        key: &str,
        issued: u64,
    ) -> Result<(), PlatformError> {
        let (signed, payload) =
            self.signed(&Self::statement(sequence, not_after), STREAM, key, issued);
        self.store
            .apply(signed, payload, &self.manifests, self.clock(issued))
            .map(|_| ())
    }

    /// A statement arrives after the manifest that is held, however long ago it was signed.
    fn clock(&self, issued: u64) -> u64 {
        issued.max(self.manifests.current().map_or(0, |m| m.issued))
    }

    fn timestamp(issued: u64, streams: &[(&str, u64)]) -> TimestampStatement {
        TimestampStatement {
            manifest_seq: 1,
            streams: streams.iter().map(|&(s, n)| (s.to_owned(), n)).collect(),
            issued,
            expires: issued + MAX_TIMESTAMP_LIFETIME_SECS,
        }
    }

    fn take_ts(&mut self, issued: u64, streams: &[(&str, u64)]) -> Result<(), PlatformError> {
        let statement = Self::timestamp(issued, streams);
        self.keys
            .take_tenant_timestamp(&mut self.store, statement, &self.manifests, issued)
    }

    fn status(&self, now: u64) -> EntitlementStatus {
        self.store
            .evaluate_with_manifest("wrenhub", now, &self.manifests, &TimestampStore::new())
    }

    fn sequences(&self) -> Vec<u64> {
        self.store
            .history("wrenhub")
            .iter()
            .map(|e| e.statement.sequence)
            .collect()
    }
}

#[test]
fn cld_912_a_new_manifest_is_judged_without_what_it_revokes() {
    let mut l = Licences::new();
    // The node's clock is behind what it holds, which is signed at T0 + 40 days.
    let clock = T0 + 10 * DAY;
    let ahead = T0 + 40 * DAY;
    let mut public = TimestampStore::new();
    let ts = Licences::timestamp(ahead, &[("class_map:default", 1)]);
    let signed_ts = l.keys.sign_timestamp(ts, "ts-1", &l.keys.timestamp_p256);
    public.apply(signed_ts, &l.manifests, ahead).expect("ts");
    let end = ahead + 100 * DAY;
    l.take(1, end, "ent-2", ahead).expect("statement");

    let next = |revoked: &[(&str, u64)], expires| {
        let manifest = Licences::manifest(&l.keys, 2, T0 + DAY, expires, revoked);
        serde_json::to_vec(&manifest).expect("manifest json")
    };
    let apply = |raw: &[u8]| {
        let held: Vec<_> = public
            .signed_time()
            .into_iter()
            .chain(l.store.signed_times())
            .collect();
        l.manifests.clone().apply_json_judged(raw, clock, &held)
    };
    // It ends before the signed time of what is held, and after the clock.
    let expires = T0 + 30 * DAY;
    let too_late = |raw: &[u8]| {
        matches!(
            apply(raw),
            Err(PlatformError::ManifestExpiredOnArrival { .. })
        )
    };
    assert!(too_late(&next(&[], expires)));
    // Revoking only one of the two leaves the other in the judgement.
    assert!(too_late(&next(&[("ts-1", T0 + DAY)], expires)));
    assert!(too_late(&next(&[("ent-2", T0 + DAY)], expires)));
    let both = [("ts-1", T0 + DAY), ("ent-2", T0 + DAY)];
    assert!(apply(&next(&both, expires)).is_ok());
    // A revocation from after the signed time drops nothing.
    let later = [("ts-1", ahead + 1), ("ent-2", ahead + 1)];
    assert!(too_late(&next(&later, expires)));
    // One that has expired by the clock too is refused.
    assert!(too_late(&next(&both, clock)));
}

#[test]
fn cld_912_the_clock_bound_follows_only_good_held_objects() {
    let mut l = Licences::new();
    let mut public = TimestampStore::new();
    let now = T0 + DAY;
    assert_eq!(public.clock_lower_bound(), None);
    l.take(1, T0 + 100 * DAY, "ent-1", T0 + 2 * DAY)
        .expect("seq 1");
    l.take(2, T0 + 100 * DAY, "ent-2", T0 + 20 * DAY)
        .expect("seq 2");
    l.take_ts(T0 + 30 * DAY, &[(STREAM, 2)]).expect("tenant ts");
    let ts = Licences::timestamp(T0 + 25 * DAY, &[("class_map:default", 1)]);
    let signed = l.keys.sign_timestamp(ts, "ts-1", &l.keys.timestamp_p256);
    public
        .apply(signed, &l.manifests, T0 + 25 * DAY)
        .expect("public ts");
    let bound = |l: &Licences, public: &TimestampStore| {
        l.store.licence_now(now, Some(&l.manifests), public)
    };
    assert_eq!(bound(&l, &public), T0 + 30 * DAY);

    l.revoke(&[("ts-1", T0 + 24 * DAY), ("ent-2", T0 + 10 * DAY)], now);
    public.apply_manifest_revocations(&l.manifests);
    assert_eq!(public.clock_lower_bound(), None);
    // What is left: the first statement, and the manifest that revokes, signed at `now`.
    assert_eq!(bound(&l, &public), T0 + 2 * DAY);
}

#[test]
fn api_906_a_revoked_statement_is_dropped_and_an_earlier_one_counts_again() {
    let mut l = Licences::new();
    for seq in 1..=5 {
        l.take(seq, T0 + 100 * DAY, "ent-1", T0 + seq)
            .expect("take");
    }
    // The newest one ends the licence early.
    l.take(6, T0 + 10 * DAY, "ent-2", T0 + 20 * DAY)
        .expect("seq 6");
    assert_eq!(l.sequences(), [2, 3, 4, 5, 6], "4 earlier ones are kept");

    let seen = T0 + 30 * DAY;
    l.revoke(&[("ent-2", T0 + 20 * DAY)], seen);
    assert_eq!(l.sequences(), [2, 3, 4, 5]);
    // Seq 5 runs to day 100, but gives its billing grace after the revocation and no longer.
    assert!(matches!(
        l.status(seen),
        EntitlementStatus::Licensed { days_left: 7, .. }
    ));
    assert_eq!(
        l.status(seen + 7 * DAY),
        EntitlementStatus::Ended {
            reason: EndedReason::KeyRevoked
        }
    );
    // The same holds after a restart.
    let mut restarted = EntitlementStore::new("tenant-acme", "cluster-a");
    for e in l.store.history("wrenhub") {
        restarted
            .restore_stored(
                e.signed.clone(),
                e.raw_payload.clone(),
                e.revoked_at,
                &l.manifests,
                seen + DAY,
            )
            .expect("restore");
    }
    let limits = l.store.limits("wrenhub").expect("limits").clone();
    restarted.restore_limits("wrenhub", limits);
    l.store = restarted;
    assert_eq!(
        l.status(seen + 7 * DAY),
        EntitlementStatus::Ended {
            reason: EndedReason::KeyRevoked
        }
    );
}

#[test]
fn api_906_only_a_later_timestamp_proves_no_renewal_of_what_counts_again() {
    let mut l = Licences::new();
    let seen = T0 + 30 * DAY;
    l.take(1, T0 + 28 * DAY, "ent-1", T0 + DAY).expect("seq 1");
    l.take(2, T0 + 60 * DAY, "ent-2", T0 + 20 * DAY)
        .expect("seq 2");
    l.take_ts(T0 + 29 * DAY, &[(STREAM, 1)]).expect("older ts");
    l.revoke(&[("ent-2", T0 + 15 * DAY)], seen);
    assert!(matches!(
        l.status(seen),
        EntitlementStatus::FetchNeeded {
            held_seq: 1,
            available_seq: 1,
            ..
        }
    ));
    l.take_ts(seen + 60, &[(STREAM, 1)]).expect("later ts");
    assert_eq!(
        l.status(seen + 60),
        EntitlementStatus::BillingGrace { days_left: 5 }
    );
}

#[test]
fn api_906_a_revoked_keys_statement_never_holds_up_one_of_a_good_key() {
    let compromised = T0 + 15 * DAY;
    let seen = T0 + 30 * DAY;
    let end = T0 + 200 * DAY;
    // Nothing is left after the drop.
    let mut l = Licences::new();
    l.take(5, end, "ent-2", T0 + 20 * DAY).expect("seq 5");
    l.revoke(&[("ent-2", compromised)], seen);
    assert_eq!(l.status(seen), EntitlementStatus::NotLicensed);
    let older = l.take(4, end, "ent-1", compromised - 1);
    assert!(matches!(
        older,
        Err(PlatformError::EntitlementRollback { .. })
    ));
    let mut higher = Licences::new();
    higher.take(5, end, "ent-2", T0 + 20 * DAY).expect("seq 5");
    higher.revoke(&[("ent-2", compromised)], seen);
    higher
        .take(6, end, "ent-1", compromised - 1)
        .expect("a higher sequence");
    l.take(4, end, "ent-1", compromised)
        .expect("signed at compromised_after");
    assert_eq!(l.sequences(), [4]);
    assert_eq!(
        l.store.limits("wrenhub"),
        Some(&RevocationLimits::default())
    );

    // A statement signed earlier keeps the billing grace, whatever a timestamp names.
    let mut l = Licences::new();
    l.take(5, end, "ent-2", T0 + DAY).expect("seq 5");
    l.revoke(&[("ent-2", compromised)], seen);
    l.take_ts(seen + 60, &[(STREAM, 9)]).expect("ts");
    assert_eq!(
        l.status(seen + 60),
        EntitlementStatus::RevokedBillingGrace { days_left: 7 }
    );
    assert!(l.take(3, end, "ent-1", compromised - 1).is_err());
    l.take(3, end, "ent-1", seen).expect("newer by its date");
    assert!(matches!(
        l.status(seen + 60),
        EntitlementStatus::Licensed { .. }
    ));
    // Among good keys the stream and the sequence still hold.
    let (signed, payload) = l.signed(&Licences::statement(8, end), OTHER_STREAM, "ent-1", seen);
    assert!(matches!(
        l.store.apply(signed, payload, &l.manifests, seen),
        Err(PlatformError::EntitlementStatementMismatch(_))
    ));
}

#[test]
fn cld_912_the_tenants_timestamps_are_kept_for_each_stream() {
    let mut l = Licences::new();
    let t = T0 + DAY;
    let used = |l: &Licences, stream: &str| {
        l.store
            .timestamps()
            .for_stream(stream)
            .map(|ts| ts.statement.issued)
    };
    // `issued` a few seconds ahead of the clock is taken.
    let ahead = Licences::timestamp(t + 5, &[(STREAM, 3), (OTHER_STREAM, 3)]);
    l.keys
        .take_tenant_timestamp(&mut l.store, ahead.clone(), &l.manifests, t)
        .expect("ahead of the clock");
    l.keys
        .take_tenant_timestamp(&mut l.store, ahead, &l.manifests, t + 9)
        .expect("the very same statement again is no fault");
    assert!(matches!(
        l.take_ts(t + 5, &[(STREAM, 4)]),
        Err(PlatformError::TimestampRollback { .. })
    ));
    // No entry for a stream, or a smaller number, does not replace for that stream.
    l.take_ts(t + 100, &[(OTHER_STREAM, 4)])
        .expect("one stream");
    assert_eq!(used(&l, STREAM), Some(t + 5));
    assert_eq!(used(&l, OTHER_STREAM), Some(t + 100));
    l.take_ts(t + 200, &[(STREAM, 2), (OTHER_STREAM, 4)])
        .expect("a smaller number");
    assert_eq!(used(&l, STREAM), Some(t + 5));
    assert_eq!(used(&l, OTHER_STREAM), Some(t + 200));
    l.take_ts(t + 300, &[(STREAM, 3)]).expect("the same number");
    assert_eq!(used(&l, STREAM), Some(t + 300));
}

#[test]
fn cld_912_each_timestamp_check_refuses_the_other_kind() {
    let mut l = Licences::new();
    let t = T0 + DAY;
    let mut public = TimestampStore::new();
    for streams in [
        &[(STREAM, 1)][..],
        &[("class_map:default", 1), (STREAM, 1)][..],
    ] {
        let ts = Licences::timestamp(t, streams);
        let signed = l.keys.sign_timestamp(ts, "ts-1", &l.keys.timestamp_p256);
        for refused in [
            public.apply(signed.clone(), &l.manifests, t),
            public.restore_persisted(Some(signed), &l.manifests),
        ] {
            assert!(matches!(
                refused,
                Err(PlatformError::TimestampStreamKind { .. })
            ));
        }
    }
    assert_eq!(public.freshest(), None);
    assert_eq!(public.clock_lower_bound(), None);
    for streams in [
        &[][..],
        &[("class_map:default", 1)][..],
        &[(STREAM, 1), ("lists:default", 1)][..],
    ] {
        assert!(matches!(
            l.take_ts(t, streams),
            Err(PlatformError::TimestampStreamKind { .. })
        ));
    }
    assert_eq!(l.store.timestamps().held().len(), 0);
}

#[test]
fn api_906_a_statement_for_other_clusters_is_kept_and_gives_no_licence() {
    let mut l = Licences::new();
    let end = T0 + 100 * DAY;
    l.take(1, end, "ent-1", T0 + 1).expect("seq 1");
    let mut elsewhere = Licences::statement(2, end);
    elsewhere.clusters = Some(vec!["cluster-b".to_owned()]);
    let (signed, payload) = l.signed(&elsewhere, STREAM, "ent-1", T0 + 2);
    l.store
        .apply(signed, payload, &l.manifests, T0 + 2)
        .expect("kept");
    let status = l.status(T0 + DAY);
    assert_eq!(status, EntitlementStatus::OtherClusters);
    assert!(!status.permits_access());
    assert_eq!(status.error_code(), Some("companion_not_licensed"));
    // The older one does not come back; a newer one that lists this cluster does.
    assert!(l.take(1, end, "ent-1", T0 + 1).is_err());
    l.take(3, end, "ent-1", T0 + 3).expect("seq 3");
    assert!(matches!(
        l.status(T0 + DAY),
        EntitlementStatus::Licensed { .. }
    ));
}

#[test]
fn api_906_fetch_again_ends_with_the_offline_grace() {
    let mut l = Licences::new();
    let not_after = T0 + 10 * DAY;
    l.take(1, not_after, "ent-1", T0 + 1).expect("seq 1");
    l.take_ts(not_after + 60, &[(STREAM, 2)]).expect("ts");
    assert_eq!(
        l.status(not_after + 29 * DAY + 1),
        EntitlementStatus::FetchNeeded {
            held_seq: 1,
            available_seq: 2,
            days_left: 1,
        }
    );
    assert_eq!(
        l.status(not_after + 30 * DAY),
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired
        }
    );
}
