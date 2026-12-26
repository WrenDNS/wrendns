// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-902 (T36.5; ADR-1048 points 1 and 2) — the node's cloud identity files: the key made
// only when asked, modes, atomic writes, the certificate checks, the renewal time, the removal,
// and that none of it reaches a backup, a support package or a log line.

use std::path::Path;

use rcgen::{CertificateParams, Issuer, KeyPair};
use time::OffsetDateTime;
use wrendns_tunnel::tls::{CaKey, PinSet};

use super::binding::{BindingFile, BindingStore, CloudState, LinkBinding};
use super::identity::{
    CLOUD_CERT_CODE, CertRefusal, Clock, Fingerprint, Identity, IdentityError, NodeKind, Renewal,
    check_chain, layout,
};
use super::requests::Requests;

const FULL: NodeKind = NodeKind {
    witness: false,
    ephemeral: false,
};

struct At(u64);

impl Clock for At {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

fn ident(dir: &Path) -> Identity {
    Identity::open(dir, FULL).unwrap()
}

/// A test CA and its pin.
struct Ca {
    params: CertificateParams,
    key: KeyPair,
}

impl Ca {
    fn new() -> Self {
        Self::with(&rcgen::PKCS_ED25519)
    }

    /// An ECDSA P-256 CA (spec/14 §2.1.1 allows it for the tunnel CA).
    fn p256() -> Self {
        Self::with(&rcgen::PKCS_ECDSA_P256_SHA256)
    }

    /// Fixed dates around [`NOW`], so no test depends on the date it runs on.
    fn with(alg: &'static rcgen::SignatureAlgorithm) -> Self {
        let key = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let at = |t: u64| OffsetDateTime::from_unix_timestamp(i64::try_from(t).unwrap()).unwrap();
        params.not_before = at(NOW - 365 * DAY);
        params.not_after = at(NOW + 3650 * DAY);
        Self { params, key }
    }

    fn cert_der(&self) -> Vec<u8> {
        self.params.self_signed(&self.key).unwrap().der().to_vec()
    }

    fn pins(&self) -> PinSet {
        let spki = rcgen::PublicKeyData::subject_public_key_info(&self.key);
        PinSet::new(CaKey::from_spki(&spki).unwrap(), None)
    }

    /// A client certificate for the key `subject` (DER PKCS#8), valid for `(from, to)` Unix
    /// seconds, followed by the CA's own certificate: the chain, the leaf first.
    fn chain_for(&self, pkcs8: &[u8], from: u64, to: u64) -> Vec<Vec<u8>> {
        let subject = KeyPair::try_from(pkcs8).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let at = |t: u64| OffsetDateTime::from_unix_timestamp(i64::try_from(t).unwrap()).unwrap();
        p.not_before = at(from);
        p.not_after = at(to);
        let issuer = Issuer::new(
            self.params.clone(),
            KeyPair::try_from(self.key.serialize_der().as_slice()).unwrap(),
        );
        let leaf = p.signed_by(&subject, &issuer).unwrap();
        vec![leaf.der().to_vec(), self.cert_der()]
    }
}

fn key_der(i: &Identity) -> Vec<u8> {
    std::fs::read(i.dir().join(layout::KEY)).unwrap()
}

const DAY: u64 = 86_400;
const NOW: u64 = 1_800_000_000;

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn state() -> CloudState {
    CloudState {
        binding: LinkBinding {
            tenant_id: "0123456789abcdef0123456789abcdef".into(),
            slug: "home-net".into(),
            suffix: "wrendns.example.test".into(),
            tunnel_host: "tunnel.wrendns.example.test".into(),
            issuer_url: "https://issuer.example.test".into(),
        },
        portal_base: None,
        linked_at: NOW,
        linked_by: "00112233445566ff".into(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    }
}

fn binding() -> BindingFile {
    BindingFile::new(1, 1, state())
}

#[test]
fn cld_902_no_key_unless_asked_and_witness_or_ephemeral_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    // Opening, reading and asking about everything makes nothing on disk.
    assert!(!i.has_key());
    assert!(matches!(i.fingerprint(), Err(IdentityError::NoKey)));
    assert!(i.load_chain().unwrap().is_none() && i.load_pins().unwrap().is_none());
    assert!(i.load_binding().unwrap().is_none());
    assert!(matches!(i.renewal(&At(NOW)), Ok(Renewal::NoCertificate)));
    assert!(!tmp.path().join("cloud").exists());

    for kind in [
        NodeKind {
            witness: true,
            ephemeral: false,
        },
        NodeKind {
            witness: false,
            ephemeral: true,
        },
    ] {
        let e = Identity::open(tmp.path(), kind).unwrap_err();
        assert!(matches!(e, IdentityError::NotAFullMember(_)), "{e}");
    }
    assert!(!tmp.path().join("cloud").exists());
}

#[test]
fn cld_902_generate_stores_0600_and_never_overwrites() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    let fp = i.generate_key().unwrap();
    assert_eq!(i.fingerprint().unwrap(), fp);
    assert_eq!(fp.to_hex().len(), 64);
    assert!(matches!(i.generate_key(), Err(IdentityError::KeyExists)));
    assert_eq!(i.fingerprint().unwrap(), fp, "the key is untouched");
    assert_eq!(i.save_binding(&binding()).unwrap(), BindingStore::Stored);
    let ca = Ca::new();
    i.save_pins(&ca.pins()).unwrap();
    i.save_requests(&Requests::default()).unwrap();
    i.store_certificate(
        &ca.chain_for(&key_der(&i), NOW - DAY, NOW + 29 * DAY),
        &ca.pins(),
        &At(NOW),
    )
    .unwrap();
    // ADR-1120 point 3: the five files, by these names.
    let mut names: Vec<String> = std::fs::read_dir(i.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "binding.json",
            "cloud-cert.json",
            "cloud-key.der",
            "requests.json",
            "tunnel-ca.json"
        ]
    );
    #[cfg(unix)]
    {
        assert_eq!(mode(i.dir()), 0o700);
        for f in layout::ALL {
            assert_eq!(mode(&i.dir().join(f)), 0o600, "{f}");
        }
    }
    // No temporary file is left.
    let names: Vec<String> = std::fs::read_dir(i.dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".tmp")), "{names:?}");
}

#[test]
fn cld_902_atomic_replace_keeps_the_old_file_until_the_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    let old = i.generate_key().unwrap();
    let before = key_der(&i);
    // A leftover temporary file (a crash mid-write) never replaces the key and is ignored.
    std::fs::write(i.dir().join("node.key.tmp.1.1"), b"partial").unwrap();
    assert_eq!(i.fingerprint().unwrap(), old);
    #[cfg(unix)]
    let inode = |p: &Path| {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(p).unwrap().ino()
    };
    #[cfg(unix)]
    let ino_before = inode(&i.dir().join(layout::KEY));
    let new = i.replace_key().unwrap();
    assert_ne!(new, old);
    assert_eq!(i.fingerprint().unwrap(), new);
    assert_ne!(key_der(&i), before);
    // A rename-based write puts a new file in place; an in-place write would keep the inode.
    #[cfg(unix)]
    {
        assert_ne!(inode(&i.dir().join(layout::KEY)), ino_before);
        assert_eq!(mode(&i.dir().join(layout::KEY)), 0o600);
    }
}

#[test]
fn cld_902_a_failed_write_leaves_the_old_file_whole_and_no_temporary() {
    let tmp = tempfile::tempdir().unwrap();
    // The final step (the rename) fails when the target is a non-empty directory; the temporary
    // file has been written by then.
    let target = tmp.path().join("cloud-key.der");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"x").unwrap();
    assert!(super::identity::write_atomic(&target, b"new key bytes").is_err());
    assert!(
        target.is_dir() && target.join("keep").is_file(),
        "target untouched"
    );
    let left: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(left, ["cloud-key.der"], "no temporary file is left");
    // A good write over a good file replaces it whole.
    let f = tmp.path().join("f");
    std::fs::write(&f, b"old").unwrap();
    super::identity::write_atomic(&f, b"new").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"new");
}

#[test]
fn cld_902_two_concurrent_generates_make_exactly_one_key() {
    for _ in 0..20 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let results: Vec<_> = (0..4)
            .map(|_| {
                let d = dir.clone();
                std::thread::spawn(move || ident(&d).generate_key())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let ok: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(ok.len(), 1, "exactly one caller makes the key");
        assert!(
            results
                .iter()
                .filter(|r| r.is_err())
                .all(|r| matches!(r, Err(IdentityError::KeyExists)))
        );
        assert_eq!(ident(&dir).fingerprint().unwrap(), *ok[0]);
    }
}

#[test]
fn cld_902_a_chain_for_another_key_counts_as_no_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    i.store_certificate(
        &ca.chain_for(&key_der(&i), NOW - DAY, NOW + 29 * DAY),
        &ca.pins(),
        &At(NOW),
    )
    .unwrap();
    // Plant the old chain next to a new key, as an interrupted replacement would leave it.
    let old_file = std::fs::read(i.dir().join(layout::CERT)).unwrap();
    i.replace_key().unwrap();
    std::fs::write(i.dir().join(layout::CERT), &old_file).unwrap();
    assert!(i.load_chain().unwrap().is_none());
    assert!(i.validity().unwrap().is_none());
    assert_eq!(i.renewal(&At(NOW)).unwrap(), Renewal::NoCertificate);
}

#[test]
fn cld_902_a_p256_tunnel_ca_signs_an_ed25519_node_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::p256();
    let pins = ca.pins();
    let me = key_der(&i);
    let (from, to) = (NOW - DAY, NOW + 29 * DAY);
    let good = ca.chain_for(&me, from, to);
    i.store_certificate(&good, &pins, &At(NOW)).unwrap();
    // Wrong chain: another P-256 CA's certificate attached, or an unpinned P-256 CA.
    let rogue = Ca::p256();
    assert!(
        i.check_certificate(&rogue.chain_for(&me, from, to), &pins, &At(NOW))
            .is_err()
    );
    let mismatched = vec![rogue.chain_for(&me, from, to).remove(0), ca.cert_der()];
    assert!(i.check_certificate(&mismatched, &pins, &At(NOW)).is_err());
}

#[test]
fn cld_902_fingerprint_of_a_fixed_key() {
    // RFC 8032 test 1: the seed, wrapped as a PKCS#8 v1 document.
    let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let mut pkcs8 = hex_bytes("302e020100300506032b657004220420");
    pkcs8.extend(hex_bytes(seed));
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    std::fs::create_dir_all(i.dir()).unwrap();
    std::fs::write(i.dir().join(layout::KEY), &pkcs8).unwrap();
    assert_eq!(
        i.spki().unwrap(),
        hex_bytes(
            "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
    );
    // SHA-256 of that SubjectPublicKeyInfo (computed outside this code base).
    assert_eq!(
        i.fingerprint().unwrap().to_hex(),
        "06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9"
    );
    assert_eq!(
        Fingerprint::of_spki(&i.spki().unwrap()),
        i.fingerprint().unwrap()
    );
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn cld_902_csr_is_signed_by_the_cloud_key() {
    use x509_parser::prelude::FromDer as _;
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    assert!(matches!(i.csr("node"), Err(IdentityError::NoKey)));
    i.generate_key().unwrap();
    let der = i.csr("node-1").unwrap();
    let (rest, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&der).unwrap();
    assert_eq!(rest.len(), 0);
    csr.verify_signature()
        .expect("the request verifies under its own key");
    assert_eq!(
        csr.certification_request_info.subject_pki.raw,
        i.spki().unwrap().as_slice()
    );
    assert!(
        csr.certification_request_info
            .subject
            .to_string()
            .contains("node-1")
    );
}

#[test]
fn cld_902_a_good_certificate_is_stored_and_a_bad_one_is_not() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    let pins = ca.pins();
    let me = key_der(&i);
    let (from, to) = (NOW - DAY, NOW + 29 * DAY);
    let clock = At(NOW);

    // Good.
    let good = ca.chain_for(&me, from, to);
    let v = i.store_certificate(&good, &pins, &clock).unwrap();
    assert_eq!((v.not_before, v.not_after), (from, to));
    assert_eq!(i.load_chain().unwrap().unwrap(), good);
    #[cfg(unix)]
    assert_eq!(mode(&i.dir().join(layout::CERT)), 0o600);
    let stored = i.load_chain().unwrap();

    // Each refusal names the code string of spec/14 §4.4 and §11 and leaves the stored one alone.
    let refused = |chain: &[Vec<u8>], pins: &PinSet, clock: &dyn Clock, want: CertRefusal| {
        let e = i.store_certificate(chain, pins, clock).unwrap_err();
        let IdentityError::Certificate(got) = e else {
            panic!("{want:?}: {e}")
        };
        assert_eq!(got, want, "{got}");
        assert_eq!(i.load_chain().unwrap(), stored, "{want:?}: stored one kept");
    };
    let malformed = |chain: &[Vec<u8>]| {
        let e = i.store_certificate(chain, &pins, &clock).unwrap_err();
        assert!(
            matches!(e, IdentityError::Certificate(CertRefusal::Malformed(_))),
            "{e}"
        );
        assert_eq!(i.load_chain().unwrap(), stored);
    };
    // Rule 1, the key: another node's key.
    let other = KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_der();
    refused(
        &ca.chain_for(&other, from, to),
        &pins,
        &clock,
        CertRefusal::WrongKey,
    );
    // Rule 2, the dates: expired, not yet valid by more than 300 s, an empty life.
    refused(
        &ca.chain_for(&me, NOW - 40 * DAY, NOW - DAY),
        &pins,
        &clock,
        CertRefusal::Dates,
    );
    refused(
        &ca.chain_for(&me, NOW + DAY, NOW + 30 * DAY),
        &pins,
        &clock,
        CertRefusal::Dates,
    );
    refused(
        &ca.chain_for(&me, NOW, NOW),
        &pins,
        &clock,
        CertRefusal::Dates,
    );
    refused(&good, &pins, &At(to + 1), CertRefusal::Dates);
    refused(&good, &pins, &At(to), CertRefusal::Dates);
    // Rule 3, the signature under a pinned CA: an unpinned CA, and the leaf signed by one CA with
    // another's certificate attached.
    let rogue = Ca::new();
    refused(
        &rogue.chain_for(&me, from, to),
        &pins,
        &clock,
        CertRefusal::Untrusted,
    );
    let mismatched = vec![rogue.chain_for(&me, from, to).remove(0), ca.cert_der()];
    refused(&mismatched, &pins, &clock, CertRefusal::Untrusted);
    // Rule 4, the shape: 2 to 4 entries, each a DER certificate of at most 16 KiB.
    malformed(&good[..1]);
    malformed(&[]);
    let mut five = good.clone();
    five.extend(good.iter().cloned().cycle().take(3));
    malformed(&five);
    malformed(&[good[0].clone(), b"not a certificate".to_vec()]);
    malformed(&[b"not a certificate".to_vec(), good[1].clone()]);
    let mut big = good[1].clone();
    big.resize(layout::MAX_CERT_BYTES + 1, 0);
    malformed(&[good[0].clone(), big]);
    // A certificate with trailing bytes is not a DER certificate.
    let mut trailing = good[1].clone();
    trailing.push(0);
    malformed(&[good[0].clone(), trailing]);
    // Four entries are fine.
    let four = vec![
        good[0].clone(),
        rogue.cert_der(),
        rogue.cert_der(),
        good[1].clone(),
    ];
    i.store_certificate(&four, &pins, &clock).unwrap();
    assert_eq!(i.load_chain().unwrap().unwrap(), four);
}

#[test]
fn cld_902_the_dates_rule_has_its_limits_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    let me = key_der(&i);
    let ok = |from: u64, to: u64, now: u64| {
        i.check_certificate(&ca.chain_for(&me, from, to), &ca.pins(), &At(now))
    };
    // notBefore 300 s ahead is within the margin, 301 s is not.
    assert!(ok(NOW + 300, NOW + 30 * DAY, NOW).is_ok());
    assert!(matches!(
        ok(NOW + 301, NOW + 30 * DAY, NOW),
        Err(IdentityError::Certificate(CertRefusal::Dates))
    ));
    // notAfter must be after the clock: equal is refused, one second more is accepted.
    assert!(ok(NOW - DAY, NOW + 1, NOW).is_ok());
    assert!(matches!(
        ok(NOW - DAY, NOW, NOW),
        Err(IdentityError::Certificate(CertRefusal::Dates))
    ));
    // The codes the spec names.
    let e = ok(NOW - DAY, NOW, NOW).unwrap_err();
    let IdentityError::Certificate(r) = e else {
        panic!()
    };
    assert_eq!((r.code(), r.reason()), ("cert_refused", Some("dates")));
    assert_eq!(CertRefusal::WrongKey.reason(), Some("wrong_key"));
    assert_eq!(CertRefusal::Untrusted.reason(), Some("untrusted"));
    assert_eq!(CertRefusal::Malformed("x").code(), "link_malformed");
}

#[test]
fn cld_902_the_chain_may_be_anchored_at_the_backup_pin_and_either_ca_key_type() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let me = key_der(&i);
    let (from, to) = (NOW - DAY, NOW + 29 * DAY);
    // The CA is the backup pin, current is another key: stored. Both key types.
    for ca in [Ca::new(), Ca::p256()] {
        let other = Ca::p256();
        let mut pins = other.pins();
        pins.backup = Some(ca.pins().current);
        i.check_certificate(&ca.chain_for(&me, from, to), &pins, &At(NOW))
            .unwrap();
    }
}

#[test]
fn cld_902_the_certificate_file_is_json_the_tunnel_crate_reads() {
    // ADR-1120 point 3: `cloud-cert.json` is `{"format": 1, "chain": [base64 DER, ...]}` and the
    // tunnel crate's reader loads what this module writes, with the key from `cloud-key.der`.
    use base64::Engine as _;
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    let chain = ca.chain_for(&key_der(&i), NOW - DAY, NOW + 29 * DAY);
    i.store_certificate(&chain, &ca.pins(), &At(NOW)).unwrap();

    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(i.dir().join(layout::CERT)).unwrap()).unwrap();
    assert_eq!(raw["format"], 1);
    let want: Vec<String> = chain
        .iter()
        .map(|c| base64::engine::general_purpose::STANDARD.encode(c))
        .collect();
    assert_eq!(raw["chain"], serde_json::json!(want));

    let (read, key) =
        wrendns_tunnel::tls::load_identity(&i.dir().join(layout::CERT), &i.dir().join(layout::KEY))
            .unwrap();
    assert_eq!(
        read.iter().map(|c| c.as_ref().to_vec()).collect::<Vec<_>>(),
        chain
    );
    assert_eq!(key.secret_der(), key_der(&i).as_slice());

    // The pin file goes through the same two sides: written here, read by the tunnel crate.
    i.save_pins(&ca.pins()).unwrap();
    assert_eq!(
        wrendns_tunnel::tls::PinSet::load(&i.dir().join(layout::PINS)).unwrap(),
        ca.pins()
    );
    // A certificate file of another format is refused by the reader.
    std::fs::write(
        i.dir().join(layout::CERT),
        br#"{"format":2,"chain":["AAAA"]}"#,
    )
    .unwrap();
    assert!(
        wrendns_tunnel::tls::load_identity(&i.dir().join(layout::CERT), &i.dir().join(layout::KEY))
            .is_err()
    );
    // And a file that does not parse is an error here, left in place for the admin.
    assert!(i.load_chain().is_err());
    assert!(i.dir().join(layout::CERT).is_file());
}

#[test]
fn cld_902_the_request_state_file_is_written_and_read_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    assert!(i.load_requests().unwrap().is_none());
    let mut r = Requests::default();
    r.used_tokens.push("ab".repeat(32));
    i.save_requests(&r).unwrap();
    assert_eq!(i.load_requests().unwrap().unwrap(), r);
    #[cfg(unix)]
    assert_eq!(mode(&i.dir().join(layout::REQUESTS)), 0o600);
    // A file that does not parse is an error and stays in place.
    std::fs::write(i.dir().join(layout::REQUESTS), b"{").unwrap();
    assert!(i.load_requests().is_err());
    assert!(i.dir().join(layout::REQUESTS).is_file());
    // An unknown format number is refused.
    let bad = Requests {
        format: 9,
        ..Requests::default()
    };
    assert!(i.save_requests(&bad).is_err());
}

#[test]
fn cld_902_renewal_is_due_at_two_thirds_of_the_life() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    let (from, to) = (NOW, NOW + 30 * DAY);
    i.store_certificate(&ca.chain_for(&key_der(&i), from, to), &ca.pins(), &At(NOW))
        .unwrap();
    let due = from + 20 * DAY;
    assert_eq!(i.renewal(&At(NOW)).unwrap(), Renewal::NotYet(due));
    assert_eq!(i.renewal(&At(due - 1)).unwrap(), Renewal::NotYet(due));
    assert_eq!(i.renewal(&At(due)).unwrap(), Renewal::Due);
    assert_eq!(i.renewal(&At(to - 1)).unwrap(), Renewal::Due);
    assert_eq!(i.renewal(&At(to)).unwrap(), Renewal::Expired);
    assert_eq!(i.renewal(&At(to + 400 * DAY)).unwrap(), Renewal::Expired);
}

#[test]
fn cld_902_a_new_key_drops_the_old_certificate_and_delete_removes_everything() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    i.store_certificate(
        &ca.chain_for(&key_der(&i), NOW - DAY, NOW + 29 * DAY),
        &ca.pins(),
        &At(NOW),
    )
    .unwrap();
    i.save_pins(&ca.pins()).unwrap();
    i.save_binding(&binding()).unwrap();
    i.save_requests(&Requests::default()).unwrap();
    assert_eq!(i.load_binding().unwrap().unwrap(), binding());
    assert_eq!(i.load_pins().unwrap().unwrap(), ca.pins());

    i.replace_key().unwrap();
    assert!(
        i.load_chain().unwrap().is_none(),
        "the certificate was for the old key"
    );
    assert!(i.load_binding().unwrap().is_some() && i.load_pins().unwrap().is_some());

    std::fs::write(i.dir().join("tunnel-ca.json.tmp"), b"x").unwrap();
    i.delete().unwrap();
    assert!(!i.dir().exists(), "the directory and every file are gone");
    assert!(!tmp.path().join("cloud").exists());
    assert!(!i.has_key());
    i.delete().unwrap();
}

// REQ: CLD-902 — `<data_dir>/cloud/` is not in a backup: the backup works from a list of what it
// takes (`backup.rs`), and a populated cloud directory is not on it.
#[test]
fn cld_902_the_cloud_directory_never_appears_in_a_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let conf = tmp.path().join("wrendns.toml");
    std::fs::write(
        &conf,
        format!("[node]\nname = \"pi\"\ndata_dir = \"{}\"\n", data.display()),
    )
    .unwrap();
    let db = rusqlite::Connection::open(data.join("state.db")).unwrap();
    db.execute_batch("CREATE TABLE users (name TEXT);").unwrap();
    drop(db);
    std::fs::write(data.join("anomaly.json"), b"{}").unwrap();
    let i = ident(&data);
    i.generate_key().unwrap();
    let ca = Ca::new();
    let now = super::identity::SystemClock.now_unix();
    i.store_certificate(
        &ca.chain_for(&key_der(&i), now - DAY, now + DAY),
        &ca.pins(),
        &SystemAround,
    )
    .unwrap();
    i.save_pins(&ca.pins()).unwrap();
    i.save_binding(&binding()).unwrap();
    i.save_requests(&Requests::default()).unwrap();
    let key = key_der(&i);
    let cfg = wrendns_config::Loader::new()
        .file(&conf)
        .load()
        .unwrap()
        .config;
    let out = tmp.path().join("b.ttbk");
    crate::backup::create(&[conf], &cfg, true, &out).unwrap();
    let m = crate::backup::show(&out).unwrap();
    let names: Vec<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(names.iter().all(|n| !n.contains("cloud")), "{names:?}");
    // Not even as bytes: decompress the whole archive and look for the key and the fingerprint.
    let raw = std::fs::read(&out).unwrap();
    let plain = zstd::stream::decode_all(raw.as_slice()).unwrap();
    assert!(!contains(&plain, &key), "the key is in the backup");
    for name in layout::ALL {
        assert!(
            !contains(&plain, name.as_bytes()),
            "{name} is in the backup"
        );
    }
    // And a restore onto a new machine does not bring it back.
    let new = tmp.path().join("new");
    crate::backup::restore(&out, Some(&new.join("data")), Some(&new.join("etc")), false).unwrap();
    assert!(!new.join("data/cloud").exists());
}

/// A clock a little before the test certificates' end (the backup test's certificates are valid
/// for a day either side of the real now, whatever the date).
struct SystemAround;

impl Clock for SystemAround {
    fn now_unix(&self) -> u64 {
        super::identity::SystemClock.now_unix()
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// REQ: CLD-902 — the key is in no log line the module writes, nor in an error, a Debug output or
// a CSR's text form; the fingerprint is.
#[test]
fn cld_902_the_key_is_in_no_log_line_or_error() {
    let out = Captured::default();
    let mut texts = Vec::new();
    let (mut key, mut fp) = (Vec::new(), None);
    // The callsite cache is shared with the other tests: try again until the capture took.
    for _ in 0..5 {
        out.0.lock().unwrap().clear();
        texts.clear();
        let w = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();
        let tmp = tempfile::tempdir().unwrap();
        (key, fp) = tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            let i = ident(tmp.path());
            let fp = i.generate_key().unwrap();
            let key = key_der(&i);
            let ca = Ca::new();
            let now = super::identity::SystemClock.now_unix();
            i.store_certificate(
                &ca.chain_for(&key, now - DAY, now + 29 * DAY),
                &ca.pins(),
                &SystemAround,
            )
            .unwrap();
            texts.push(format!("{i:?}"));
            texts.push(format!("{:?}", i.generate_key().unwrap_err()));
            texts.push(i.generate_key().unwrap_err().to_string());
            let rogue = Ca::new();
            let e = i
                .store_certificate(
                    &rogue.chain_for(&key, now - DAY, now + DAY),
                    &ca.pins(),
                    &SystemAround,
                )
                .unwrap_err();
            texts.push(format!("{e:?} {e}"));
            i.replace_key().unwrap();
            i.delete().unwrap();
            (key, Some(fp))
        });
        if String::from_utf8_lossy(&out.0.lock().unwrap()).contains("made a new node key") {
            break;
        }
    }
    let fp = fp.unwrap();
    let log = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(
        log.contains("made a new node key"),
        "the log was captured: {log}"
    );
    assert!(
        log.contains(&fp.to_hex()),
        "the fingerprint is logged: {log}"
    );
    texts.push(log);
    // The seed is the last 32 bytes of a PKCS#8 v1 document and inside a v2 one; look for the whole
    // document and the seed, as bytes, hex, base64 and decimal list.
    let seed = &key[key.len().min(16)..key.len().min(48)];
    let b64 = |b: &[u8]| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(b)
    };
    let hex = |b: &[u8]| {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    };
    for t in &texts {
        for needle in [
            hex(&key),
            b64(&key),
            hex(seed),
            b64(seed),
            format!("{key:?}"),
        ] {
            assert!(!t.contains(&needle), "key material in: {t}");
        }
    }
}

/// Spec/14 §4.4 "The certificate profile" and ADR-1120 point 13 (e): "the pins of the same binding"
/// for a `CloudCert` include a pending rollover key whose `not_before` has passed, and not one whose
/// `not_before` is still ahead.
#[test]
fn cld_902_a_pending_rollover_key_counts_as_a_pin_once_its_not_before_has_passed() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let me = key_der(&i);
    let (from, to) = (NOW - DAY, NOW + 29 * DAY);
    let ca = Ca::new();
    let mut pins = Ca::p256().pins();
    pins.pending.push(wrendns_tunnel::tls::Pending {
        key: ca.pins().current,
        not_before: NOW + 100,
        backup_after: None,
    });
    let chain = ca.chain_for(&me, from, to);
    assert_eq!(
        check_chain(&chain, &i.spki().unwrap(), &pins, NOW),
        Err(CertRefusal::Untrusted)
    );
    assert!(check_chain(&chain, &i.spki().unwrap(), &pins, NOW + 100).is_ok());
}

/// ADR-1120 point 13 (g): "the tunnel CA certificate's own dates are not checked": a CA certificate
/// expired long before the node's clock still anchors a leaf whose own dates are good.
#[test]
fn cld_902_the_ca_certificates_own_dates_are_not_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let me = key_der(&i);
    let mut ca = Ca::new();
    let at = |t: u64| OffsetDateTime::from_unix_timestamp(i64::try_from(t).unwrap()).unwrap();
    ca.params.not_before = at(NOW - 3000 * DAY);
    ca.params.not_after = at(NOW - 2000 * DAY);
    let chain = ca.chain_for(&me, NOW - DAY, NOW + 29 * DAY);
    assert!(check_chain(&chain, &i.spki().unwrap(), &ca.pins(), NOW).is_ok());
}

/// ADR-1120 point 13 (d): a chain of the wrong shape is `link_malformed` in the link answer and
/// `cert_refused` with the reason `malformed` in a `CloudCert`; the other refusals keep their reason.
#[test]
fn cld_902_a_malformed_chain_is_cert_refused_malformed_in_a_cloud_cert() {
    let m = CertRefusal::Malformed("x");
    assert_eq!((m.code(), m.reason()), ("link_malformed", None));
    assert_eq!(CLOUD_CERT_CODE, "cert_refused");
    assert_eq!(m.cloud_cert_reason(), "malformed");
    for (r, why) in [
        (CertRefusal::WrongKey, "wrong_key"),
        (CertRefusal::Dates, "dates"),
        (CertRefusal::Untrusted, "untrusted"),
    ] {
        assert_eq!(r.cloud_cert_reason(), why);
    }
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    let ca = Ca::new();
    let chain = ca.chain_for(&key_der(&i), NOW - DAY, NOW + DAY);
    let mut trailing = chain.clone();
    trailing[0].push(0);
    for bad in [vec![chain[0].clone()], trailing, vec![vec![1, 2, 3]; 2]] {
        assert!(matches!(
            check_chain(&bad, &i.spki().unwrap(), &ca.pins(), NOW),
            Err(CertRefusal::Malformed(_))
        ));
    }
}
