// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 - the code and the signatures, against the contract's vectors.

use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};

use super::super::model::{
    NameGrantAsk, NameGrantCertificate, NameGrantCertificateAsk, NameGrantCertificateRequest,
    NameGrantCertificateState, NameGrantDevice, NameGrantDevices, NameGrantHomeAssistant,
    NameGrantHomeAssistants, READS,
};
use super::*;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/companions/vectors/name-grant-vectors.json"
);
const ISSUER: &str = "wrendns:reg:AAAAAAAAAAAAAAAAAAAAAA";
const ADDRESS: &str = "192.0.2.80";
const CERTIFICATE: &str = "/api/v1/name-grants/films-app/certificate";
/// REQ: API-918 - a request for `films.home.example.net`, made once with a key that was thrown away.
const CSR: &str = "MIHvMIGWAgEAMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQeNFD_kXW2dHjYCyEXsjTND6qTl1LuUza2yt5fW4B2fQ9kbqVQ7lW8WjqtCYraSw9xEbHFAfK8kqBvc3UiKMfgoDQwMgYJKoZIhvcNAQkOMSUwIzAhBgNVHREEGjAYghZmaWxtcy5ob21lLmV4YW1wbGUubmV0MAoGCCqGSM49BAMCA0gAMEUCIQDHI3VDPbvCzYqM25tOCoPN-Dhvg2rNocp768mGq-noygIgei003NrCbIPKS1TogF_5eF5yfKxMw_4fGuzP2WgKDbg";

/// REQ: API-918 - the hash of the request's public key, as `SubjectPublicKeyInfo` in DER: what a
/// companion compares with `requestKey`.
fn request_key() -> String {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(CSR)
        .unwrap();
    // SEQUENCE, then `id-ecPublicKey`: the 91 octets of a P-256 SubjectPublicKeyInfo.
    let start = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07];
    let at = (der.windows(start.len()).position(|w| w == start)).unwrap();
    let hash = ring::digest::digest(&ring::digest::SHA256, &der[at..at + 91]);
    format!("spki_sha256:{}", text(hash.as_ref()))
}
const REACHED: &str = "192.0.2.41";

/// The key pairs of the vectors: the seeds are public, and are for tests only.
fn pair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn public(p: &Ed25519KeyPair) -> [u8; 32] {
    p.public_key().as_ref().try_into().unwrap()
}

fn header(counter: u64) -> SignedHeader {
    SignedHeader {
        id: "films-app".into(),
        address: ADDRESS.parse().unwrap(),
        mac: Some("02:00:5e:10:00:01".into()),
        counter,
        instance: "AAECAwQFBgcICQoLDA0ODw".into(),
        signature: String::new(),
    }
}

fn parts<'a>(key: &'a [u8; 32], nonces: &'a [[u8; 32]; 2]) -> CodeParts<'a> {
    CodeParts {
        issuer: ISSUER,
        node_spki: &[7; 32],
        public_key: key,
        id: "films-app",
        label: "films",
        address: ADDRESS.parse().unwrap(),
        nonce_c: &nonces[0],
        nonce_n: &nonces[1],
    }
}

/// The vectors as this build makes them.
#[allow(clippy::too_many_lines)] // one file, written out
fn made() -> Value {
    let (old, new) = (pair(1), pair(2));
    let nonces = [[3; 32], [4; 32]];
    let key = public(&old);
    let body = r#"{"addresses":["192.0.2.80"],"tcp":{"ports":[443],"txt":["path=/"]}}"#;
    let path = "/api/v1/name-grants/films-app/records";
    let call = |method: &str, path: &str, body: &str, h: SignedHeader| {
        let message = h.message(method, path, body.as_bytes(), ISSUER);
        let mac = h.mac.map_or_else(String::new, |m| format!("mac={m};"));
        json!({
            "method": method,
            "path": path,
            "body": body,
            "messageHex": hex(&message),
            "header": format!(
                "id={};address={ADDRESS};{mac}counter={};instance={};sig={}",
                h.id, h.counter, h.instance, text(old.sign(&message).as_ref())
            ),
        })
    };
    let bare = SignedHeader {
        mac: None,
        ..header(1_767_100_000_001)
    };
    let asked = r#"{"addresses":["192.0.2.31","192.0.2.99"]}"#;
    let request = serde_json::to_string(&NameGrantCertificateRequest {
        csr: CSR.into(),
        port: 443,
    })
    .unwrap();
    // REQ: API-917 (ADR-1243) - reached at another address than it calls from: the code and the call have
    // the address where it is reached, and nothing of the other one.
    let separate = CodeParts {
        address: REACHED.parse().unwrap(),
        ..parts(&key, &nonces)
    };
    let reached = SignedHeader {
        address: REACHED.parse().unwrap(),
        mac: None,
        ..header(1_767_100_000_005)
    };
    let set = r#"{"addresses":["192.0.2.41"]}"#;
    let message = reached.message("PUT", path, set.as_bytes(), ISSUER);
    let separate_address = json!({
        "request": NameGrantAsk {
            public_key: text(&key),
            id: "films-app".into(),
            label: "films".into(),
            display_name: "Films".into(),
            address: REACHED.into(),
            separate_address: true,
            mac: None,
            commit: text(&commit(&nonces[0])),
            reads: Vec::new(),
            certificate: None,
        },
        "callsFrom": ADDRESS,
        "code": code(&separate),
        "call": {
            "method": "PUT",
            "path": path,
            "body": set,
            "messageHex": hex(&message),
            "header": format!(
                "id={};address={REACHED};counter={};instance={};sig={}",
                reached.id, reached.counter, reached.instance, text(old.sign(&message).as_ref())
            ),
        },
    });
    let new_public = text(&public(&new));
    let new_message = new_key_message(ISSUER, "films-app", &new_public, 1_767_100_000_002);
    json!({
        "note": "Test vectors for docs/companions/contract-v1.md section 17. The seeds are for tests only. Octets are base64url without padding, unless a name says hex.",
        "issuer": ISSUER,
        "seed": text(&[1; 32]),
        "publicKey": text(&key),
        "commit": { "nonceC": text(&nonces[0]), "commit": text(&commit(&nonces[0])) },
        "code": {
            "nodeSpkiSha256": text(&[7; 32]),
            "id": "films-app",
            "label": "films",
            "address": ADDRESS,
            "nonceC": text(&nonces[0]),
            "nonceN": text(&nonces[1]),
            "code": code(&parts(&key, &nonces)),
        },
        "calls": [
            call("PUT", path, body, header(1_767_100_000_000)),
            call("DELETE", path, "", bare),
            call("POST", "/api/v1/name-grants/films-app/devices", asked, header(1_767_100_000_003)),
            call("GET", "/api/v1/name-grants/films-app/home-assistant", "", header(1_767_100_000_004)),
            call("PUT", CERTIFICATE, &request, header(1_767_100_000_005)),
            call("GET", CERTIFICATE, "", header(1_767_100_000_006)),
            call("DELETE", CERTIFICATE, "", header(1_767_100_000_007)),
        ],
        // What is sent and answered, in the node's own types.
        "request": NameGrantAsk {
            public_key: text(&key),
            id: "films-app".into(),
            label: "films".into(),
            display_name: "Films".into(),
            address: ADDRESS.into(),
            separate_address: false,
            mac: header(0).mac,
            commit: text(&commit(&nonces[0])),
            reads: READS.map(str::to_owned).into(),
            certificate: Some(NameGrantCertificateAsk { port: 443 }),
        },
        "answers": {
            // REQ: API-918 - the three calls' answer, and the part of the records answer.
            "certificateWaiting": NameGrantCertificate {
                state: "waiting".into(),
                name: "films.home.example.net".into(),
                reason: Some("queued".into()),
                detail: Some("The certificate is ordered when it is its turn.".into()),
                ask_again: Some(30),
                request_key: Some(request_key()),
                ..NameGrantCertificate::default()
            },
            "certificateReady": NameGrantCertificate {
                state: "ready".into(),
                name: "films.home.example.net".into(),
                request_key: Some(request_key()),
                chain: Some("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n".into()),
                chain_key: Some(request_key()),
                leaf: Some(format!("sha256:{}", text(&[5; 32]))),
                not_before: Some("2027-03-01T10:00:00Z".into()),
                not_after: Some("2027-05-04T09:59:59Z".into()),
                ..NameGrantCertificate::default()
            },
            "recordsCertificate": NameGrantCertificateState {
                state: "ready".into(),
                name: "films.home.example.net".into(),
                request_key: Some(request_key()),
                waiting_key: None,
                leaf: Some(format!("sha256:{}", text(&[5; 32]))),
            },
            "devices": NameGrantDevices {
                devices: vec![NameGrantDevice {
                    address: "192.0.2.31".into(),
                    name: Some("Living room TV".into()),
                    mac: Some("02:00:5e:10:00:31".into()),
                    cmdb_id: Some("dev_00000000000000000000000000000031".into()),
                }],
            },
            "homeAssistant": NameGrantHomeAssistants {
                home_assistant: vec![NameGrantHomeAssistant {
                    name: "home".into(),
                    url: "http://homeassistant.home.example.net:8123".into(),
                }],
            },
        },
        "separateAddress": separate_address,
        "newKey": {
            "seed": text(&[2; 32]),
            "publicKey": new_public,
            "counter": 1_767_100_000_002_u64,
            "messageHex": hex(&new_message),
            "proof": text(new.sign(&new_message).as_ref()),
        },
    })
}

fn hex(b: &[u8]) -> String {
    crate::auth::crypto::hex(b)
}

/// REQ: API-917 - the contract's vectors are what this build computes. `WRENDNS_WRITE_VECTORS=1` writes
/// them; a change breaks every companion, so it needs a new version in the texts that are hashed.
#[test]
fn api_917_the_contracts_vectors_hold() {
    let now = made();
    if std::env::var_os("WRENDNS_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&now).unwrap() + "\n";
        std::fs::write(VECTORS, text).unwrap();
    }
    let kept: Value = serde_json::from_slice(&std::fs::read(VECTORS).unwrap()).unwrap();
    assert_eq!(kept, now);
    let key = kept["publicKey"].as_str().unwrap();
    for call in kept["calls"].as_array().unwrap() {
        let s = |k: &str| call[k].as_str().unwrap();
        let h = SignedHeader::parse(s("header")).unwrap();
        let m = h.message(s("method"), s("path"), s("body").as_bytes(), ISSUER);
        assert_eq!(hex(&m), s("messageHex"));
        assert!(verified(key, &m, &h.signature));
    }
}

/// REQ: API-917 (threat 3) - each part changes the code: a certificate or an address in the middle does.
#[test]
fn api_917_every_part_changes_the_code() {
    let (a, b) = (public(&pair(1)), public(&pair(2)));
    let (n, other) = ([[3; 32], [4; 32]], [[4; 32], [3; 32]]);
    let base = parts(&a, &n);
    let was = code(&base);
    let changed = [
        CodeParts {
            issuer: "x",
            ..base
        },
        CodeParts {
            node_spki: &[8; 32],
            ..base
        },
        CodeParts {
            public_key: &b,
            ..base
        },
        CodeParts {
            id: "films-ap",
            label: "pfilms",
            ..base
        },
        CodeParts {
            label: "film",
            ..base
        },
        CodeParts {
            address: "192.0.2.81".parse().unwrap(),
            ..base
        },
        CodeParts {
            nonce_c: &other[0],
            ..base
        },
        CodeParts {
            nonce_n: &other[1],
            ..base
        },
    ];
    for c in changed {
        assert_ne!(code(&c), was, "{c:?}");
    }
    // An address that a dual-stack socket reports in IPv6 form is the same address.
    let mapped = CodeParts {
        address: "::ffff:192.0.2.80".parse().unwrap(),
        ..base
    };
    assert_eq!(code(&mapped), was);
}

#[test]
fn api_917_a_typed_code_is_read_kindly_and_strictly() {
    assert_eq!(typed_code("k7qd-9mxa").as_deref(), Some("K7QD9MXA"));
    assert_eq!(typed_code(" K7QD 9MXA ").as_deref(), Some("K7QD9MXA"));
    assert_eq!(typed_code("OIL0-0000").as_deref(), Some("01100000"));
    for bad in ["", "K7QD-9MX", "K7QD-9MXAA", "K7QD-9MXU", "K7QD-9MX\u{e9}"] {
        assert_eq!(typed_code(bad), None, "{bad}");
    }
    let made = code(&parts(&public(&pair(1)), &[[3; 32], [4; 32]]));
    assert_eq!(typed_code(&made).as_deref(), Some(made.as_str()));
}

#[test]
fn api_917_a_header_reads_in_one_form_only() {
    let ok = "id=films-app;address=192.0.2.80;mac=02:00:5e:10:00:01;counter=5;instance=AAECAwQFBgcICQoLDA0ODw;sig=x";
    let h = SignedHeader::parse(ok).unwrap();
    assert_eq!((h.counter, h.id.as_str()), (5, "films-app"));
    assert!(SignedHeader::parse(&ok.replace("mac=02:00:5e:10:00:01;", "")).is_ok());
    for bad in [
        ok.replace("192.0.2.80", "::ffff:192.0.2.80"),
        ok.replace("192.0.2.80", "2001:DB8::1"),
        ok.replace("counter=5", "counter=05"),
        ok.replace("counter=5", "counter=-5"),
        ok.replace("02:00:5e:10:00:01", "02:00:5E:10:00:01"),
        ok.replace("AAECAwQFBgcICQoLDA0ODw", "short"),
        ok.replace(";sig=x", ""),
        format!("{ok};sig=y"),
        format!("{ok};more=1"),
        String::new(),
    ] {
        let p = SignedHeader::parse(&bad).unwrap_err();
        assert_eq!(p.code, Code::Unauthorized, "{bad}");
    }
}

/// REQ: API-917 (section 6) - a call is good for its own method, path, body, address, counter and start.
#[test]
fn api_917_a_signature_holds_for_one_call() {
    let p = pair(1);
    let key = text(&public(&p));
    let h = header(9);
    let sign = |m: &[u8]| text(p.sign(m).as_ref());
    let sig = sign(&h.message("PUT", "/a", b"{}", ISSUER));
    let good = |h: &SignedHeader, method: &str, path: &str, body: &[u8], issuer: &str| {
        verified(&key, &h.message(method, path, body, issuer), &sig)
    };
    assert!(good(&h, "PUT", "/a", b"{}", ISSUER));
    assert!(!good(&h, "DELETE", "/a", b"{}", ISSUER));
    assert!(!good(&h, "PUT", "/b", b"{}", ISSUER));
    assert!(!good(&h, "PUT", "/a", b"{ }", ISSUER));
    assert!(!good(&h, "PUT", "/a", b"{}", "another"));
    let other = |f: &dyn Fn(&mut SignedHeader)| {
        let mut c = h.clone();
        f(&mut c);
        good(&c, "PUT", "/a", b"{}", ISSUER)
    };
    assert!(!other(&|c| c.counter = 10));
    assert!(!other(&|c| c.address = "192.0.2.81".parse().unwrap()));
    assert!(!other(&|c| c.instance.push('x')));
    assert!(!other(&|c| c.mac = None));
    assert!(!other(&|c| c.id = "other".into()));
    assert!(!verified("not a key", b"", &sig));
    assert!(!verified(&key, b"", "not a signature"));
}
