// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLD-903 (design `companion-certificates`, section 2) - the certificate request (CSR)
//! that a companion sends.
//!
//! WrenDNS passes the request on to the authority unchanged, so it takes one form only. It builds the
//! signed part itself, from the allowed name and the 65 octets of the public key, and compares byte
//! for byte: no parser of ours can then see something else than the authority's. The form:
//!
//! - version 0, an empty subject, an EC P-256 key as an uncompressed point;
//! - one attribute, the extension request, with one extension, `subjectAltName`, not marked
//!   critical, with exactly one DNS name in lowercase;
//! - the signature algorithm ECDSA with SHA-256 without parameters, a signature that is right, and
//!   nothing after it.
//!
//! The fuzz target `csr_parse` includes this file by path: it uses `ring` and `base64` only.

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};

/// The most bytes of a request.
pub(crate) const MAX_DER: usize = 1024;
/// An uncompressed P-256 point: `04`, then x and y.
const POINT: usize = 65;

/// The key's `SubjectPublicKeyInfo` up to the point: id-ecPublicKey on prime256v1.
const EC_KEY: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// The attribute's type, extensionRequest.
const EXTENSION_REQUEST: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
];
/// The extension's type, subjectAltName.
const ALT_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x11];
/// The signature algorithm, ecdsa-with-SHA256 without parameters.
const ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// Why a request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The bytes differ from the template.
    Form,
    /// The signature is wrong, or the key isn't a point of the curve.
    Signature,
}

impl Refusal {
    /// The `reason` of the API's answer.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Form => "csr_form",
            Self::Signature => "csr_signature",
        }
    }

    /// The words of the answer, for a request that had to be for `name`.
    pub(crate) fn text(self, name: &str) -> String {
        match self {
            Self::Form => format!(
                "the certificate request is not in the form that is taken: an empty subject, a P-256 key and the one name `{name}`"
            ),
            Self::Signature => {
                "the certificate request's signature is wrong for its key".to_owned()
            }
        }
    }
}

/// A request that passed [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Csr {
    der: Vec<u8>,
    name: String,
    spki: Vec<u8>,
}

impl Csr {
    /// The request as it was sent, which is what the authority gets.
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    /// The one name it asks for.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The public key, as a certificate has it (`SubjectPublicKeyInfo`, DER).
    pub(crate) fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The key's name: `spki_sha256:<base64url>`. Two requests with the same key and name are the
    /// same request, whatever their signatures.
    pub(crate) fn key(&self) -> String {
        let d = ring::digest::digest(&ring::digest::SHA256, &self.spki);
        format!("spki_sha256:{}", BASE64_URL_SAFE_NO_PAD.encode(d))
    }
}

/// One DER element with a definite length, the shortest there is.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    if len >= 0x80 {
        // At most 8 bytes of length.
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or_default());
        out.extend_from_slice(&bytes[skip..]);
    } else {
        out.push(u8::try_from(len).unwrap_or_default());
    }
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// The signed part (`CertificationRequestInfo`) for `name` and the key `point`.
fn info(name: &str, point: &[u8]) -> Vec<u8> {
    let names = tlv(0x30, &[&tlv(0x82, &[name.as_bytes()])]);
    let extension = tlv(0x30, &[&ALT_NAME, &tlv(0x04, &[&names])]);
    let extensions = tlv(0x30, &[&extension]);
    let attribute = tlv(0x30, &[&EXTENSION_REQUEST, &tlv(0x31, &[&extensions])]);
    tlv(
        0x30,
        &[
            // Version 0 and an empty subject.
            &[0x02, 0x01, 0x00, 0x30, 0x00],
            &EC_KEY,
            point,
            &tlv(0xa0, &[&attribute]),
        ],
    )
}

/// What is inside the outer sequence.
fn inside(der: &[u8]) -> Option<&[u8]> {
    let (len, rest) = match *der {
        [0x30, n, ref rest @ ..] if n < 0x80 => (usize::from(n), rest),
        [0x30, 0x81, n, ref rest @ ..] => (usize::from(n), rest),
        [0x30, 0x82, a, b, ref rest @ ..] => (usize::from(u16::from_be_bytes([a, b])), rest),
        _ => return None,
    };
    (rest.len() == len).then_some(rest)
}

/// The signed part, the key and the signature of a request that has the form for `name`. The
/// signature is not looked at.
fn shape<'a>(der: &'a [u8], name: &str) -> Option<(Vec<u8>, &'a [u8], &'a [u8])> {
    let fine = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.';
    // The row's name is not trusted alone: a wildcard, upper case, an empty label and an address are
    // no names to ask for.
    if der.len() > MAX_DER
        || name.len() > 253
        || !name.bytes().all(fine)
        || !name.bytes().any(|b| b.is_ascii_lowercase())
        || name.split('.').any(str::is_empty)
    {
        return None;
    }
    let content = inside(der)?;
    let empty = info(name, &[0; POINT]);
    let at = empty.windows(EC_KEY.len()).position(|w| w == EC_KEY)? + EC_KEY.len();
    let point = content.get(at..at + POINT)?;
    if point[0] != 0x04 {
        return None;
    }
    let signed = info(name, point);
    let rest = content
        .strip_prefix(signed.as_slice())?
        .strip_prefix(&ECDSA_SHA256)?;
    let [0x03, len, 0x00, ref signature @ ..] = *rest else {
        return None;
    };
    if usize::from(len) != signature.len() + 1 {
        return None;
    }
    // Built again and compared: every length is the shortest one, and nothing follows.
    let bits = tlv(0x03, &[&[0x00], signature]);
    (tlv(0x30, &[&signed, &ECDSA_SHA256, &bits]) == der).then_some((signed, point, signature))
}

/// Takes the request `der` for the allowed name `name`, or says why not.
pub(crate) fn check(der: &[u8], name: &str) -> Result<Csr, Refusal> {
    let (signed, point, signature) = shape(der, name).ok_or(Refusal::Form)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, point)
        .verify(&signed, signature)
        .map_err(|_| Refusal::Signature)?;
    Ok(Csr {
        der: der.to_vec(),
        name: name.to_owned(),
        spki: [&EC_KEY[..], point].concat(),
    })
}

#[cfg(test)]
mod tests {
    use base64::prelude::BASE64_STANDARD;
    use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair};
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

    use super::*;

    const NAME: &str = "films.home.example.net";

    /// Requests for [`NAME`] as other libraries make them: .NET's `CertificateRequest`, and
    /// `openssl req -new -sha256 -subj / -addext subjectAltName=DNS:...`.
    const DOTNET: &str = "MIHwMIGWAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARtsdJPe3JDPOXohQRVaEg0oKCeudQe+3QdWVM+nt5OyaMatTJyYuhmfRyqOEfEukFpqh5IgHChBahUuoel6oZroDQwMgYJKoZIhvcNAQkOMSUwIzAhBgNVHREEGjAYghZmaWxtcy5ob21lLmV4YW1wbGUubmV0MAoGCCqGSM49BAMCA0kAMEYCIQCkP3cMudAsQMd4Y+BLEUUz57OqiBOn3DPYt/gj9IGDzAIhAMVQXcC6Ljz2OUr4sHfsdLTkrioJM78hQwSQe927yUPE";
    const OPENSSL: &str = "MIHuMIGWAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASAhrDgMRsMvOktfOWIIuHRz9QKcqCuVUEq70YEsM747tdF1tHKbxNfelsK7nr2baWLHLHHNI/rY7M/9RbnHJGaoDQwMgYJKoZIhvcNAQkOMSUwIzAhBgNVHREEGjAYghZmaWxtcy5ob21lLmV4YW1wbGUubmV0MAoGCCqGSM49BAMCA0cAMEQCIGaLAyVRHj0EeICub2DF5ItcbPA+bx8L/8ODvTWCcn4SAiAezQHxACwqEcCdJoQlud+6kjCEZdvt2Onf7L9mEitGzA==";
    /// The same with an RSA key of 2048 bits, from OpenSSL.
    const RSA: &str = "MIICeTCCAWECAQAwADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJtCxzaFb6cOdbmDx6WrFy69Piz/FbfZZFxgqO+I03qDfS8RF2cryo0huarQPqxdjvjngjpJemcdScov2CANm939dwv5zI8PVnFeatyRHm2XE4+vJkj9gbQab+S/TWCC7dl00y7wE5m1/xm7O35ssK7Hy1UsHhWUr8Os+IkHpgVZYYnk2M+7LpYmGFJKQkrqwWXe6UJJgwrOJ0Ppj/fiXegAkD6RAz4MSxetCvBMJVlDCGBiQV6LzJLQ4H11Bh5llnVPT+nQ0nZ00z8Ae+kptfVMsUgieLVkafMo9RlBGOV75/3ZKWWUJec0dJoNrsZK6EHu6wxtMZdj+Fz/0OmhIacCAwEAAaA0MDIGCSqGSIb3DQEJDjElMCMwIQYDVR0RBBowGIIWZmlsbXMuaG9tZS5leGFtcGxlLm5ldDANBgkqhkiG9w0BAQsFAAOCAQEAFCmjpwvVJRqzkVN4zbRoLLnQ9nAhXTc7ooUJ5b3xW5ppamnY9CbUb5ILfMzOBPBWOKnH1w2aU7Hh2OFx6DjJgj9lpVo0aiQCCeEw9d1bY8mtAABW9ODuIle08Q04pFtqEzxxZGcCnl6oesm5ok+f5E61ZOPgNuIoarzjoiBIAv3kdlZwa8xUJgElk+lLS1yyt+7et1fSphYeURUVCy/QdadBOEiKWEluQP2Fh0AAY+COJBBplnnJ1Pn0pcq7oSPV3Xa8E4LII3PY1f8gmc7LigkNqWMiwxYcphYS1wW296M8YdXfaOz/r14uPLZV+h1AKijDfXqLIxTXAf35yVYzbg==";

    fn der(b64: &str) -> Vec<u8> {
        BASE64_STANDARD.decode(b64).unwrap()
    }

    /// `rcgen` with these entries of `subjectAltName`. Its own `subject_alt_names` are marked
    /// critical when the subject is empty, so the extension is given whole.
    fn params_of(entries: &[Vec<u8>]) -> CertificateParams {
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        let names = tlv(0x30, &[&entries.concat()]);
        p.custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 5, 29, 17], names));
        p
    }

    fn params(names: &[&str]) -> CertificateParams {
        let all: Vec<_> = names.iter().map(|n| tlv(0x82, &[n.as_bytes()])).collect();
        params_of(&all)
    }

    /// As the `rcgen` library makes it.
    fn rcgen_request(p: &CertificateParams, alg: &'static rcgen::SignatureAlgorithm) -> Vec<u8> {
        let key = KeyPair::generate_for(alg).unwrap();
        p.serialize_request(&key).unwrap().der().to_vec()
    }

    fn key() -> EcdsaKeyPair {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    }

    /// A request with the signed part `signed`, signed rightly.
    fn sign(key: &EcdsaKeyPair, signed: &[u8]) -> Vec<u8> {
        let rng = ring::rand::SystemRandom::new();
        let signature = key.sign(&rng, signed).unwrap();
        let bits = tlv(0x03, &[&[0x00], signature.as_ref()]);
        tlv(0x30, &[signed, &ECDSA_SHA256, &bits])
    }

    /// A signed part with these attributes, made by hand.
    fn with(key: &EcdsaKeyPair, attributes: &[&[u8]]) -> Vec<u8> {
        let all = attributes.concat();
        tlv(
            0x30,
            &[
                &[0x02, 0x01, 0x00, 0x30, 0x00],
                &EC_KEY,
                key.public_key().as_ref(),
                &tlv(0xa0, &[&all]),
            ],
        )
    }

    fn request_of(extensions: &[&[u8]]) -> Vec<u8> {
        let all = tlv(0x30, &[&extensions.concat()]);
        tlv(0x30, &[&EXTENSION_REQUEST, &tlv(0x31, &[&all])])
    }

    fn alt_name(critical: bool) -> Vec<u8> {
        let names = tlv(0x30, &[&tlv(0x82, &[NAME.as_bytes()])]);
        let mark: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
        tlv(0x30, &[&ALT_NAME, mark, &tlv(0x04, &[&names])])
    }

    #[test]
    fn api_918_the_requests_of_common_libraries_are_taken() {
        let p = params(&[NAME]);
        let rcgen = rcgen_request(&p, &rcgen::PKCS_ECDSA_P256_SHA256);
        for d in [der(DOTNET), der(OPENSSL), rcgen] {
            let c = check(&d, NAME).unwrap();
            assert_eq!((c.der(), c.name()), (d.as_slice(), NAME));
            assert!(c.key().starts_with("spki_sha256:"), "{}", c.key());
            assert_eq!(c.spki().len(), 91);
            assert_eq!(check(&d, "other.home.example.net"), Err(Refusal::Form));
        }
        // The key's name is the SHA-256 of what a certificate has, and the same for each signature.
        let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let [a, b] = [0, 1].map(|_| p.serialize_request(&k).unwrap().der().to_vec());
        assert_ne!(a, b);
        let (a, b) = (check(&a, NAME).unwrap(), check(&b, NAME).unwrap());
        assert_eq!(a.key(), b.key());
        assert_eq!(a.spki(), rcgen::PublicKeyData::subject_public_key_info(&k));
    }

    #[test]
    fn api_918_a_request_in_any_other_form_is_refused() {
        let es256 = &rcgen::PKCS_ECDSA_P256_SHA256;
        let k = key();
        let good = sign(&k, &with(&k, &[&request_of(&[&alt_name(false)])]));
        assert!(check(&good, NAME).is_ok(), "the hand-made one is right");

        let mut common_name = params(&[NAME]);
        common_name
            .distinguished_name
            .push(DnType::CommonName, NAME);
        let address = params_of(&[tlv(0x82, &[NAME.as_bytes()]), tlv(0x87, &[&[192, 0, 2, 1]])]);
        // As `rcgen` writes the name by itself.
        let mut own = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        own.distinguished_name = DistinguishedName::new();
        // basicConstraints: cA TRUE.
        let authority: [u8; 14] = [
            0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
        ];
        // challengePassword.
        let password = tlv(
            0x30,
            &[
                &[
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x07,
                ],
                &tlv(0x31, &[&tlv(0x0c, &[b"x"])]),
            ],
        );
        let asked = request_of(&[&alt_name(false)]);
        let mut compressed = good.clone();
        let at = compressed
            .windows(EC_KEY.len())
            .position(|w| w == EC_KEY)
            .unwrap();
        compressed[at + EC_KEY.len()] = 0x02;
        let mut after = good.clone();
        after.push(0);
        // The outer length in two bytes where one is enough.
        let mut long = vec![0x30, 0x82, 0x00, good[2]];
        long.extend_from_slice(&good[3..]);
        assert_eq!(good[1], 0x81);
        // Something inside the outer sequence after the signature.
        let inside_after = tlv(0x30, &[&good[3..], &[0x05, 0x00]]);
        for (what, d) in [
            (
                "two names",
                rcgen_request(&params(&[NAME, "a.example.net"]), es256),
            ),
            ("an address", rcgen_request(&address, es256)),
            ("a common name", rcgen_request(&common_name, es256)),
            (
                "a CA flag",
                sign(
                    &k,
                    &with(&k, &[&request_of(&[&authority, &alt_name(false)])]),
                ),
            ),
            (
                "a second attribute",
                sign(&k, &with(&k, &[&asked, &password])),
            ),
            (
                "the name twice",
                sign(
                    &k,
                    &with(&k, &[&request_of(&[&alt_name(false), &alt_name(false)])]),
                ),
            ),
            (
                "critical",
                sign(&k, &with(&k, &[&request_of(&[&alt_name(true)])])),
            ),
            ("rcgen's own names", rcgen_request(&own, es256)),
            (
                "P-384",
                rcgen_request(&params(&[NAME]), &rcgen::PKCS_ECDSA_P384_SHA384),
            ),
            ("RSA", der(RSA)),
            ("a compressed point", compressed),
            ("bytes after the end", after),
            ("a long length", long),
            ("bytes after the signature", inside_after),
            ("too long", vec![0x30; MAX_DER + 1]),
            ("nothing", Vec::new()),
        ] {
            assert_eq!(check(&d, NAME), Err(Refusal::Form), "{what}");
        }
    }

    /// Also when the request is for that very name, byte for byte.
    #[test]
    fn api_918_a_name_that_is_not_a_plain_name_is_refused() {
        for name in [
            "*.home.example.net",
            "Films.home.example.net",
            "films..example.net",
            ".example.net",
            "films.example.net.",
            "192.0.2.1",
            "-",
            "",
        ] {
            let d = rcgen_request(&params(&[name]), &rcgen::PKCS_ECDSA_P256_SHA256);
            assert_eq!(check(&d, name), Err(Refusal::Form), "`{name}`");
        }
    }

    #[test]
    fn api_918_a_wrong_signature_or_a_point_off_the_curve_is_refused() {
        let mut bad = der(DOTNET);
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(check(&bad, NAME), Err(Refusal::Signature));
        // Signed by one key, for another's public key.
        let (mine, theirs) = (key(), key());
        let signed = with(&theirs, &[&request_of(&[&alt_name(false)])]);
        assert_eq!(check(&sign(&mine, &signed), NAME), Err(Refusal::Signature));
        let mut point = [0u8; POINT];
        point[0] = 0x04;
        let off = sign(&mine, &info(NAME, &point));
        assert_eq!(check(&off, NAME), Err(Refusal::Signature));
        assert_eq!(Refusal::Signature.reason(), "csr_signature");
        assert!(Refusal::Form.text(NAME).contains(NAME));
    }
}
