// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926 (spec/14 §4.7, Appendix A; ADR-1180) — the frames of the feature group
//! `hosted-certs-v1`: a node's request for the certificate of its tenant's DNS site, and the answer.
//!
//! This module holds the wire forms and the checks that the bytes alone allow.

use prost::Message;

use crate::proto::{Body, Fault, is_code, is_id};

/// The feature group of §4.7.
pub const HOSTED_CERTS_V1: &str = "hosted-certs-v1";

/// The feature group of §4.8: the same frames, for the certificate of the web UI's names.
pub const HOSTED_UI_CERTS_V1: &str = "hosted-ui-certs-v1";

/// REQ: CLD-930 (§4.8 "The label"; ADR-1185 point 2) — the label of a node's own UI name,
/// `<label>.<slug>.<suffix>`: `n-` and the first 40 bits of a hash over both IDs, in base32. It is
/// public for good once a certificate names it, so it never shows the node's name.
#[must_use]
pub fn node_label(cluster_id: &[u8; 8], node_id: &[u8; 8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    for part in [
        b"wrendns-node-label-v1\0".as_slice(),
        cluster_id.as_slice(),
        node_id.as_slice(),
    ] {
        h.update(part);
    }
    let hash = h.finish();
    let bits = (hash.as_ref().iter().take(5)).fold(0u64, |n, b| n << 8 | u64::from(*b));
    let mut label = String::from("n-");
    for i in (0..8).rev() {
        let at = usize::try_from(bits >> (5 * i) & 31).unwrap_or(0);
        label.push(char::from(ALPHABET[at]));
    }
    label
}

/// The largest CSR, the most certificates of a chain, and the largest of them.
pub const MAX_CSR_BYTES: usize = 4096;
pub const MAX_CHAIN: usize = 6;
pub const MAX_CERT_BYTES: usize = 16 * 1024;
/// The longest wait that an answer can name: 7 days.
pub const MAX_RETRY_AFTER_S: u32 = 604_800;

/// The codes of [`CertChain::status`] (§11).
pub mod status {
    pub const ISSUED: &str = "cert_issued";
    pub const PENDING: &str = "issuance_pending";
    pub const LIMITED: &str = "issuance_limited";
    pub const FAILED: &str = "issuance_failed";
    pub const CSR_REFUSED: &str = "csr_refused";
    pub const NAMES_REFUSED: &str = "cert_names_refused";
    pub const NOT_CONFIRMED: &str = "node_not_confirmed";
    pub const STORE_UNAVAILABLE: &str = "store_unavailable";
}

/// Up (32): the node's PKCS#10 request for its tenant's DNS site.
#[derive(Clone, PartialEq, Message)]
pub struct CertRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub csr: Vec<u8>,
}

/// Down (33): the certificate, or how far it is.
#[derive(Clone, PartialEq, Message)]
pub struct CertChain {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// DER, the certificate first; only with `cert_issued`.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub certificate_chain: Vec<Vec<u8>>,
    #[prost(string, tag = "3")]
    pub status: String,
    #[prost(uint32, tag = "4")]
    pub retry_after_s: u32,
    /// Unix seconds from which to renew; 0 when the cloud does not know.
    #[prost(uint64, tag = "5")]
    pub renew_at: u64,
}

fn must(ok: bool, what: &'static str) -> Result<(), Fault> {
    if ok {
        Ok(())
    } else {
        Err(Fault::Protocol(what))
    }
}

/// REQ: CLD-926 (Appendix A) — the field rules of the group's frames; `Ok` for every other body.
/// What is inside the CSR and the certificates is judged by who uses them, never here.
pub fn check_hosted_frame(b: &Body) -> Result<(), Fault> {
    match b {
        Body::CertRequest(m) => {
            must(is_id(&m.request_id, 16), "request_id of CertRequest")?;
            must(
                (1..=MAX_CSR_BYTES).contains(&m.csr.len()),
                "csr of CertRequest",
            )
        }
        Body::CertChain(m) => {
            must(is_id(&m.request_id, 16), "request_id of CertChain")?;
            must(is_code(&m.status), "status of CertChain")?;
            let issued = m.status == status::ISSUED;
            must(
                if issued {
                    (2..=MAX_CHAIN).contains(&m.certificate_chain.len())
                        && m.certificate_chain
                            .iter()
                            .all(|c| (1..=MAX_CERT_BYTES).contains(&c.len()))
                } else {
                    m.certificate_chain.is_empty()
                },
                "certificate_chain of CertChain",
            )?;
            must(issued || m.renew_at == 0, "renew_at of CertChain")?;
            must(
                m.retry_after_s <= MAX_RETRY_AFTER_S,
                "retry_after_s of CertChain",
            )
        }
        _ => Ok(()),
    }
}
