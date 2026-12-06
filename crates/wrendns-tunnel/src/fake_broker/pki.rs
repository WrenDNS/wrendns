// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — test PKI for the fake broker: a tunnel CA of either key type (§2.1.1), the
//! broker's leaf for `tunnel.<suffix>`, and node client certificates that carry the three IDs.
//! The certificate profile here is the fake's own (spec/14 §2.1 leaves the real one to the
//! service): the common name is `<tenant hex>.<cluster hex>.<node hex>`.

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use time::{Duration, OffsetDateTime};

use crate::proto::CertIds;
use crate::tls::KeyType;

/// A test tunnel CA.
#[derive(Debug)]
pub struct TestCa {
    kind: KeyType,
    key_der: Vec<u8>,
    params: CertificateParams,
    /// The CA certificate, DER.
    pub cert: CertificateDer<'static>,
}

fn alg(kind: KeyType) -> &'static rcgen::SignatureAlgorithm {
    match kind {
        KeyType::Ed25519 => &rcgen::PKCS_ED25519,
        KeyType::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
    }
}

impl TestCa {
    /// A new CA with a fresh key of `kind`.
    #[must_use]
    pub fn new(kind: KeyType) -> Self {
        let kp = KeyPair::generate_for(alg(kind)).expect("key");
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "WrenDNS test tunnel CA");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::days(1);
        p.not_after = now + Duration::days(3650);
        let cert = p.self_signed(&kp).expect("self-signed");
        Self {
            kind,
            key_der: kp.serialize_der(),
            params: p,
            cert: cert.der().clone(),
        }
    }

    fn key(&self) -> KeyPair {
        KeyPair::try_from(self.key_der.as_slice()).expect("key")
    }

    /// The CA's key type.
    #[must_use]
    pub fn kind(&self) -> KeyType {
        self.kind
    }

    /// The DER SubjectPublicKeyInfo (what a node pins).
    #[must_use]
    pub fn spki(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(&self.key())
    }

    /// Signs `msg` in the key's algorithm: Ed25519, or ECDSA P-256 as `r || s` (64 bytes).
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self.kind {
            KeyType::Ed25519 => ring::signature::Ed25519KeyPair::from_pkcs8(&self.key_der)
                .expect("pkcs8")
                .sign(msg)
                .as_ref()
                .to_vec(),
            KeyType::P256 => {
                let rng = ring::rand::SystemRandom::new();
                ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &self.key_der,
                    &rng,
                )
                .expect("pkcs8")
                .sign(&rng, msg)
                .expect("sign")
                .as_ref()
                .to_vec()
            }
        }
    }

    fn issue(
        &self,
        mut p: CertificateParams,
        valid: (OffsetDateTime, OffsetDateTime),
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        p.not_before = valid.0;
        p.not_after = valid.1;
        let leaf = KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("leaf key");
        let issuer = Issuer::new(self.params.clone(), self.key());
        let cert = p.signed_by(&leaf, &issuer).expect("signed");
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.serialize_der())),
        )
    }

    /// The broker's leaf for `host`, valid now.
    #[must_use]
    pub fn server_leaf(&self, host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let now = OffsetDateTime::now_utc();
        self.server_leaf_valid(host, (now - Duration::hours(1), now + Duration::days(30)))
    }

    /// The broker's leaf with chosen dates.
    #[must_use]
    pub fn server_leaf_valid(
        &self,
        host: &str,
        valid: (OffsetDateTime, OffsetDateTime),
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut p = CertificateParams::new(vec![host.to_owned()]).expect("params");
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        self.issue(p, valid)
    }

    /// A node's client certificate carrying `ids`, valid now for `days`.
    #[must_use]
    pub fn client_cert(
        &self,
        ids: &CertIds,
        days: i64,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let now = OffsetDateTime::now_utc();
        self.client_cert_valid(ids, (now - Duration::hours(1), now + Duration::days(days)))
    }

    /// A node's client certificate carrying `ids` with chosen validity dates (for expired-grace
    /// renew-only tests, §4.1).
    #[must_use]
    pub fn client_cert_valid(
        &self,
        ids: &CertIds,
        valid: (OffsetDateTime, OffsetDateTime),
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn_of(ids));
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.issue(p, valid)
    }

    /// Signs a node's PKCS#10 DER CSR with `ids` and chosen validity dates, keeping the CSR's
    /// public key (for `MemberCertRequest` and same-key `CloudCertRenew` tests, ADR-057, §4).
    pub fn client_cert_for_csr(
        &self,
        ids: &CertIds,
        csr_der: &[u8],
        valid: (OffsetDateTime, OffsetDateTime),
    ) -> Result<CertificateDer<'static>, String> {
        let der = CertificateSigningRequestDer::from(csr_der.to_vec());
        let mut csr =
            CertificateSigningRequestParams::from_der(&der).map_err(|e| format!("bad CSR: {e}"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn_of(ids));
        csr.params.distinguished_name = dn;
        csr.params.is_ca = IsCa::ExplicitNoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        csr.params.not_before = valid.0;
        csr.params.not_after = valid.1;
        let issuer = Issuer::new(self.params.clone(), self.key());
        let cert = csr
            .signed_by(&issuer)
            .map_err(|e| format!("failed to sign CSR: {e}"))?;
        Ok(cert.der().clone())
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The common name the fake profile puts in a client certificate.
#[must_use]
pub fn cn_of(ids: &CertIds) -> String {
    format!(
        "{}.{}.{}",
        hex(&ids.tenant_id),
        hex(&ids.cluster_id),
        hex(&ids.node_id)
    )
}

/// Reads the IDs back out of a client certificate's common name.
#[must_use]
pub fn ids_of(cert: &CertificateDer<'_>) -> Option<CertIds> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
    let cn = c
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?
        .to_owned();
    let mut it = cn.split('.');
    let dec = |s: &str| -> Option<Vec<u8>> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
            .collect()
    };
    let t: [u8; 16] = dec(it.next()?)?.try_into().ok()?;
    let cl: [u8; 8] = dec(it.next()?)?.try_into().ok()?;
    let n: [u8; 8] = dec(it.next()?)?.try_into().ok()?;
    Some(CertIds {
        tenant_id: t,
        cluster_id: cl,
        node_id: n,
    })
}
