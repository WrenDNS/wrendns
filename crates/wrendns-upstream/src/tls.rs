//! TLS client configuration for DoT and DoH upstreams (rustls, aws-lc-rs backend; ADR-1079 amendment
//! 2026-12-18: the hybrid post-quantum group X25519MLKEM768 is offered first, classical groups after).
//!
//! Trust roots: the Mozilla set compiled in via `webpki-roots`, so the binary verifies
//! certificates in a `FROM scratch` image with no CA files (OPS-001). Extra roots can be added
//! (private resolvers, tests).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

/// Shared TLS settings for all upstreams.
#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// Additional trusted roots (DER).
    pub extra_roots: Vec<CertificateDer<'static>>,
}

/// REQ: UPS-011 (T7.16) — one upstream's own TLS settings: a CA to trust, a client
/// certificate (mTLS), and SPKI pins.
#[derive(Clone, Default)]
pub struct UpstreamTls {
    pub ca: Vec<CertificateDer<'static>>,
    pub client: Option<Arc<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>>,
    /// Base64 SHA-256 of the server certificate's `SubjectPublicKeyInfo` (HPKP style).
    pub pins: Vec<String>,
    /// REQ: UPS-003 (T9.17) — a DNS stamp's hashes: SHA-256 of the TBS part of some
    /// certificate in the chain the server presents.
    pub tbs_hashes: Vec<[u8; 32]>,
}

impl std::fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTls")
            .field("ca", &self.ca.len())
            .field("client_cert", &self.client.is_some())
            .field("pins", &self.pins)
            .field("tbs_hashes", &self.tbs_hashes.len())
            .finish()
    }
}

/// Builds a client config; `alpn` is e.g. `[b"h2"]` for DoH. `insecure` disables certificate
/// verification entirely (config `tls_insecure_skip_verify`, warned about at startup) except
/// for pins, which are still checked.
pub(crate) fn client_config(
    opts: &TlsOptions,
    up: &UpstreamTls,
    alpn: &[&[u8]],
    insecure: bool,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?;
    let verifier: Arc<dyn ServerCertVerifier> = if insecure {
        Arc::new(NoVerify(Arc::clone(&provider)))
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in opts.extra_roots.iter().chain(&up.ca) {
            roots.add(der.clone())?;
        }
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| rustls::Error::General(e.to_string()))?
    };
    let verifier: Arc<dyn ServerCertVerifier> = if up.pins.is_empty() && up.tbs_hashes.is_empty() {
        verifier
    } else {
        Arc::new(Pinned {
            inner: verifier,
            pins: up.pins.clone(),
            tbs_hashes: up.tbs_hashes.clone(),
        })
    };
    let builder = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match &up.client {
        Some(c) => builder.with_client_auth_cert(c.0.clone(), c.1.clone_key())?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    // Session resumption is on by default (in-memory cache), which speeds up reconnects.
    Ok(Arc::new(cfg))
}

/// The name to verify: `tls_server_name` if set, else the URL host (DNS name or IP literal).
pub(crate) fn server_name(name: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(name.to_owned())
        .map_err(|e| format!("invalid TLS server name `{name}`: {e}"))
}

/// One DER TLV: (tag, content, the whole TLV, what follows).
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn tlv(d: &[u8]) -> Option<Tlv<'_>> {
    let tag = *d.first()?;
    let first = *d.get(1)?;
    let (len, head) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for b in d.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let end = head.checked_add(len)?;
    let whole = d.get(..end)?;
    Some((tag, &whole[head..], whole, &d[end..]))
}

/// The DER of a certificate's `tbsCertificate` (with its header): what DNS stamp hashes cover.
pub(crate) fn tbs_der(cert: &[u8]) -> Option<&[u8]> {
    let (_, certificate, _, _) = tlv(cert)?;
    let (tag, _, whole, _) = tlv(certificate)?;
    (tag == 0x30).then_some(whole)
}

/// REQ: UPS-003 (T9.17) — SHA-256 of a certificate's `tbsCertificate`, as DNS stamps pin it.
pub fn tbs_hash(cert: &[u8]) -> Option<[u8; 32]> {
    let d = ring::digest::digest(&ring::digest::SHA256, tbs_der(cert)?);
    d.as_ref().try_into().ok()
}

/// The DER of a certificate's `SubjectPublicKeyInfo` (a minimal walk of the X.509 structure).
pub(crate) fn spki(cert: &[u8]) -> Option<&[u8]> {
    let (_, tbs, _, _) = tlv(tbs_der(cert)?)?;
    let mut rest = tbs;
    // [0] version (optional), then serial, signature, issuer, validity, subject.
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.3;
    }
    for _ in 0..5 {
        rest = tlv(rest)?.3;
    }
    let (tag, _, whole, _) = tlv(rest)?;
    (tag == 0x30).then_some(whole)
}

/// The pin of a certificate: base64 SHA-256 of its `SubjectPublicKeyInfo`.
pub fn spki_pin(cert: &[u8]) -> Option<String> {
    let d = ring::digest::digest(&ring::digest::SHA256, spki(cert)?);
    Some(crate::proxy::base64(d.as_ref()))
}

/// REQ: UPS-011 — the usual verification (or none, when insecure), then the key must match one
/// of the pins, and (UPS-003, T9.17) a certificate in the chain must match one of a stamp's
/// hashes.
#[derive(Debug)]
struct Pinned {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<String>,
    tbs_hashes: Vec<[u8; 32]>,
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
        let ok =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        if !self.pins.is_empty()
            && !spki_pin(end_entity.as_ref()).is_some_and(|pin| self.pins.contains(&pin))
        {
            return Err(rustls::Error::General(
                "the server's key doesn't match spki_pins".into(),
            ));
        }
        if !self.tbs_hashes.is_empty()
            && !std::iter::once(end_entity)
                .chain(intermediates)
                .filter_map(|c| tbs_hash(c.as_ref()))
                .any(|h| self.tbs_hashes.contains(&h))
        {
            return Err(rustls::Error::General(
                "no certificate in the server's chain matches the stamp's hashes".into(),
            ));
        }
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Accepts any certificate (signatures are still checked, so the handshake is sound, but the
/// server's identity is not). Only for `tls_insecure_skip_verify = true`.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: UPS-011 — the SPKI walked out of a certificate is exactly the key's SPKI.
    #[test]
    fn ups_011_spki_from_certificate() {
        let g = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        let der = g.cert.der();
        assert_eq!(
            spki(der.as_ref()).unwrap(),
            rcgen::PublicKeyData::subject_public_key_info(&g.signing_key).as_slice()
        );
        assert_eq!(spki_pin(der.as_ref()).unwrap().len(), 44);
        assert!(
            spki(&der.as_ref()[..20]).is_none(),
            "truncated: no panic, no key"
        );
    }

    /// One in-memory TLS handshake; returns the key-exchange group both sides agreed on.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> rustls::NamedGroup {
        let mut c =
            rustls::ClientConnection::new(client, server_name("dns.test").unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(server).unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
            buf.clear();
            c.write_tls(&mut buf).unwrap();
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
                s.process_new_packets().unwrap();
            }
            buf.clear();
            s.write_tls(&mut buf).unwrap();
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
                c.process_new_packets().unwrap();
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "handshake done");
        let group = c.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), group);
        group
    }

    /// Owner decision 2026-12-18 (rustls on aws-lc-rs): the node's TLS server (`wrendns-net`
    /// `CertStore`, used by DoT, DoH and DoQ) and its upstream TLS client offer the hybrid
    /// post-quantum group X25519MLKEM768 first and agree on it with each other; each still
    /// agrees on a classical group with a peer that lacks it.
    #[test]
    fn ups_001_tls_offers_x25519mlkem768_with_classical_fallback() {
        use rustls::NamedGroup;
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

        let g = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("tls.crt"), dir.path().join("tls.key"));
        std::fs::write(&cert, g.cert.pem()).unwrap();
        std::fs::write(&key, g.signing_key.serialize_pem()).unwrap();
        let store = wrendns_net::tls::CertStore::load(&cert, &key).unwrap();
        let server = store.server_config(&[]).unwrap();
        assert_eq!(
            server.crypto_provider().kx_groups.first().map(|k| k.name()),
            Some(NamedGroup::X25519MLKEM768),
            "server prefers the hybrid group"
        );

        let opts = TlsOptions {
            extra_roots: vec![g.cert.der().clone()],
        };
        let client = client_config(&opts, &UpstreamTls::default(), &[], false).unwrap();
        assert_eq!(
            client.crypto_provider().kx_groups.first().map(|k| k.name()),
            Some(NamedGroup::X25519MLKEM768),
            "client offers the hybrid group first"
        );
        let classical = |k: &&dyn rustls::crypto::SupportedKxGroup| {
            matches!(
                k.name(),
                NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1
            )
        };
        assert!(
            client.crypto_provider().kx_groups.iter().any(classical),
            "classical groups stay as fallback"
        );
        assert_eq!(
            handshake(Arc::clone(&client), Arc::clone(&server)),
            NamedGroup::X25519MLKEM768
        );

        // A client without post-quantum support still connects to the node's server.
        let mut p = default_provider();
        p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
        let mut roots = RootCertStore::empty();
        roots.add(g.cert.der().clone()).unwrap();
        let old_client = ClientConfig::builder_with_provider(Arc::new(p))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert_eq!(
            handshake(Arc::new(old_client), Arc::clone(&server)),
            NamedGroup::X25519
        );

        // And the node's client still connects to a server without it.
        let mut p = default_provider();
        p.kx_groups = vec![kx_group::SECP256R1];
        let key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            g.signing_key.serialize_der(),
        ));
        let old_server = rustls::ServerConfig::builder_with_provider(Arc::new(p))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![g.cert.der().clone()], key_der)
            .unwrap();
        assert_eq!(
            handshake(client, Arc::new(old_server)),
            NamedGroup::secp256r1
        );
    }
}
