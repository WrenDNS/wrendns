// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912, API-906 — `ring`-backed signature verification, SPKI/raw key decoding, and SHA-256.

use base64::Engine as _;
use ring::digest;
use ring::signature::{self, UnparsedPublicKey};

use crate::error::PlatformError;

/// Fixed 12-byte ASN.1 DER `SubjectPublicKeyInfo` prefix for Ed25519 (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Fixed 26-byte ASN.1 DER `SubjectPublicKeyInfo` prefix for ECDSA P-256 / prime256v1 (RFC 5480),
/// followed immediately by the 65-byte uncompressed SEC1 point (`0x04 || X || Y`).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Computes the raw 32-byte SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Encodes `bytes` as lowercase hexadecimal.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes a strict 64-character lowercase hexadecimal SHA-256 string.
pub(crate) fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], PlatformError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(PlatformError::InvalidSha256Format);
    }
    let mut out = [0u8; 32];
    let (chunks, _) = bytes.as_chunks::<2>();
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let hi = decode_lower_hex_nibble(chunk[0])?;
        let lo = decode_lower_hex_nibble(chunk[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(b: u8) -> Result<u8, PlatformError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(PlatformError::InvalidSha256Format),
    }
}

/// Constant-time equality over two 32-byte digests.
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encodes bytes as standard padded Base64.
pub fn encode_base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decodes canonical standard Base64 or Base64url (padded or unpadded).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, PlatformError> {
    if input.is_empty() {
        return Err(PlatformError::InvalidBase64);
    }
    let is_url = input.bytes().any(|b| b == b'-' || b == b'_');
    let has_pad = input.bytes().any(|b| b == b'=');
    let decoded = match (is_url, has_pad) {
        (true, true) => base64::engine::general_purpose::URL_SAFE.decode(input),
        (true, false) => base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input),
        (false, true) => base64::engine::general_purpose::STANDARD.decode(input),
        (false, false) => base64::engine::general_purpose::STANDARD_NO_PAD.decode(input),
    };
    decoded.map_err(|_| PlatformError::InvalidBase64)
}

/// Encodes a raw 32-byte Ed25519 public key into a 44-byte ASN.1 DER SPKI structure.
pub fn encode_ed25519_spki(raw: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    out[12..].copy_from_slice(raw);
    out
}

/// Encodes a 65-byte uncompressed SEC1 ECDSA P-256 public key into a 91-byte ASN.1 DER SPKI.
pub fn encode_p256_spki(uncompressed: &[u8; 65]) -> Result<[u8; 91], PlatformError> {
    if uncompressed[0] != 0x04 {
        return Err(PlatformError::InvalidPublicKey(
            "P-256 uncompressed key must start with 0x04".to_owned(),
        ));
    }
    let mut out = [0u8; 91];
    out[..26].copy_from_slice(&P256_SPKI_PREFIX);
    out[26..].copy_from_slice(uncompressed);
    Ok(out)
}

/// Decodes either a raw 32-byte Ed25519 public key or a 44-byte DER SPKI Ed25519 public key.
pub(crate) fn decode_ed25519_public_key(bytes: &[u8]) -> Result<[u8; 32], PlatformError> {
    let raw: &[u8] = if bytes.len() == 32 {
        bytes
    } else if bytes.len() == 44 && bytes.starts_with(&ED25519_SPKI_PREFIX) {
        &bytes[12..44]
    } else {
        return Err(PlatformError::InvalidPublicKey(format!(
            "expected 32-byte raw or 44-byte SPKI Ed25519 public key, got {} bytes",
            bytes.len()
        )));
    };
    let mut out = [0u8; 32];
    out.copy_from_slice(raw);
    if out == [0u8; 32] {
        return Err(PlatformError::InvalidPublicKey(
            "all-zero Ed25519 public key is invalid".to_owned(),
        ));
    }
    Ok(out)
}

/// Decodes an ECDSA P-256 public key from:
/// - 65-byte uncompressed SEC1 point (`0x04 || X || Y`),
/// - 64-byte raw coordinates (`X || Y`, as exported by Azure Key Vault JWK), or
/// - 91-byte ASN.1 DER `SubjectPublicKeyInfo` (RFC 5480).
pub(crate) fn decode_p256_public_key(bytes: &[u8]) -> Result<[u8; 65], PlatformError> {
    let mut out = [0u8; 65];
    match bytes.len() {
        65 if bytes[0] == 0x04 => {
            out.copy_from_slice(bytes);
        }
        64 => {
            out[0] = 0x04;
            out[1..].copy_from_slice(bytes);
        }
        91 if bytes.starts_with(&P256_SPKI_PREFIX) && bytes[26] == 0x04 => {
            out.copy_from_slice(&bytes[26..91]);
        }
        len => {
            return Err(PlatformError::InvalidPublicKey(format!(
                "expected 64/65-byte raw or 91-byte SPKI ECDSA P-256 public key, got {len} bytes"
            )));
        }
    }
    if out[1..].iter().all(|&b| b == 0) {
        return Err(PlatformError::InvalidPublicKey(
            "all-zero ECDSA P-256 public key is invalid".to_owned(),
        ));
    }
    Ok(out)
}

/// Verifies an Ed25519 signature over `message`.
pub(crate) fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), PlatformError> {
    if *public_key == [0u8; 32] {
        return Err(PlatformError::UnconfiguredRootKeys);
    }
    if signature_bytes.len() != 64 {
        return Err(PlatformError::InvalidSignatureEncoding(format!(
            "Ed25519 signature must be 64 bytes, got {}",
            signature_bytes.len()
        )));
    }
    UnparsedPublicKey::new(&signature::ED25519, public_key)
        .verify(message, signature_bytes)
        .map_err(|_| PlatformError::InvalidSignature)
}

/// Verifies an ECDSA P-256 SHA-256 signature over `message`.
///
/// Accepts fixed-width 64-byte IEEE P1363 `(r || s)` signatures (Azure Key Vault HSM / JOSE
/// `ES256`) as well as ASN.1 DER-encoded ECDSA signatures.
pub(crate) fn verify_ecdsa_p256(
    public_key: &[u8; 65],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), PlatformError> {
    let alg: &dyn signature::VerificationAlgorithm = if signature_bytes.len() == 64 {
        &signature::ECDSA_P256_SHA256_FIXED
    } else if signature_bytes.first() == Some(&0x30) && (8..=72).contains(&signature_bytes.len()) {
        &signature::ECDSA_P256_SHA256_ASN1
    } else {
        return Err(PlatformError::InvalidSignatureEncoding(format!(
            "ECDSA P-256 signature must be 64-byte fixed (r||s) or DER, got {} bytes",
            signature_bytes.len()
        )));
    };
    UnparsedPublicKey::new(alg, public_key)
        .verify(message, signature_bytes)
        .map_err(|_| PlatformError::InvalidSignature)
}
