// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b; contract v1, `docs/design/companion-plugins.md` section 7.14.5) - the
//! TLS check of a call to a member, by its pins: `spki_sha256:<b64url>` authenticates the member
//! whatever the host (the SHA-256 of the leaf certificate's `SubjectPublicKeyInfo`, as the node
//! computes it); `webpki` is the ordinary check of the name against the Mozilla roots and the
//! configured CA. A certificate passes when any pin passes. The handshake's signatures are always
//! checked with the provider's own algorithms.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::http::ct_eq;

/// One DER element: its tag, and the whole element and its contents.
/// A DER element: (tag, the whole element, its contents, what follows).
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn tlv(b: &[u8]) -> Option<Tlv<'_>> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2 + i)?);
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    let whole = b.get(..end)?;
    Some((tag, whole, &whole[hdr..], b.get(end..)?))
}

/// The DER of a certificate's `SubjectPublicKeyInfo` (the whole element, tag and length
/// included), by walking `Certificate` -> `tbsCertificate`.
pub fn spki_of(cert: &[u8]) -> Option<&[u8]> {
    let (0x30, _, cert, _) = tlv(cert)? else {
        return None;
    };
    let (0x30, _, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut rest = tbs;
    // version [0] EXPLICIT, optional.
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.3;
    }
    // serialNumber, signature, issuer, validity, subject.
    for want in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, _, r) = tlv(rest)?;
        if tag != want {
            return None;
        }
        rest = r;
    }
    let (0x30, whole, _, _) = tlv(rest)? else {
        return None;
    };
    Some(whole)
}

/// `spki_sha256:<b64url>` of a certificate.
pub fn pin_of(cert: &[u8]) -> Option<String> {
    spki_of(cert).map(|s| {
        format!(
            "spki_sha256:{}",
            URL_SAFE_NO_PAD.encode(digest(&SHA256, s).as_ref())
        )
    })
}

#[derive(Debug)]
struct Pinned {
    spki: Vec<String>,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(pin) = pin_of(end_entity)
            && self
                .spki
                .iter()
                .any(|p| ct_eq(p.as_bytes(), pin.as_bytes()))
        {
            return Ok(ServerCertVerified::assertion());
        }
        match &self.webpki {
            Some(v) => v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now),
            None => Err(rustls::Error::General(
                "the member's certificate matches none of its pins".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client configuration for a member with `pins`, `extra_ca` being the configured CA
/// certificates (DER).
pub fn client_config(
    pins: &[String],
    extra_ca: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = if pins.iter().any(|p| p == "webpki") {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in extra_ca {
            roots.add(c.clone()).map_err(|e| e.to_string())?;
        }
        Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let verifier = Pinned {
        spki: pins
            .iter()
            .filter(|p| p.starts_with("spki_sha256:"))
            .cloned()
            .collect(),
        webpki,
        provider: provider.clone(),
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
