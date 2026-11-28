// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-902 (T36.5; ADR-1048 points 1 and 2) — the node's cloud identity files: the key made
// only when asked, modes, atomic writes, the certificate checks, the renewal time, the removal,
// and that none of it reaches a backup, a support package or a log line.

use std::path::Path;

use rcgen::{CertificateParams, Issuer, KeyPair};
use time::OffsetDateTime;
use wrendns_tunnel::tls::{CaKey, PinSet};

use super::identity::{
    Binding, Clock, Fingerprint, Identity, IdentityError, NodeKind, Renewal, layout,
};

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
    /// seconds, followed by the CA's own certificate.
    fn chain_for(&self, pkcs8: &[u8], from: u64, to: u64) -> Vec<u8> {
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
        let mut v = leaf.der().to_vec();
        v.extend_from_slice(&self.cert_der());
        v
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

fn binding() -> Binding {
    Binding {
        tenant_id: "0123456789abcdef0123456789abcdef".into(),
        cluster_id: "00112233445566ff".into(),
        slug: "home-net".into(),
        suffix: "wrendns.example.test".into(),
        tunnel_host: "tunnel.example.test".into(),
        issuer_url: "https://issuer.example.test".into(),
        portal_base: None,
        linked_unix: NOW,
    }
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
    i.save_binding(&binding()).unwrap();
    i.save_pins(&Ca::new().pins()).unwrap();
    #[cfg(unix)]
    {
        assert_eq!(mode(i.dir()), 0o700);
        for f in [layout::KEY, layout::BINDING, layout::PINS] {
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
    let target = tmp.path().join("node.key.der");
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
    assert_eq!(left, ["node.key.der"], "no temporary file is left");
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
    let old_chain = i.load_chain().unwrap().unwrap();
    i.replace_key().unwrap();
    std::fs::write(i.dir().join(layout::CHAIN), &old_chain).unwrap();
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
    let mut mismatched = rogue.chain_for(&me, from, to);
    mismatched.truncate(mismatched.len() - rogue.cert_der().len());
    mismatched.extend_from_slice(&ca.cert_der());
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
    assert_eq!(mode(&i.dir().join(layout::CHAIN)), 0o600);
    let stored = i.load_chain().unwrap();

    let refused = |chain: &[u8], pins: &PinSet, clock: &dyn Clock, why: &str| {
        let e = i.store_certificate(chain, pins, clock).unwrap_err();
        assert!(matches!(e, IdentityError::Certificate(_)), "{why}: {e}");
        assert_eq!(
            i.load_chain().unwrap(),
            stored,
            "{why}: the stored one is unchanged"
        );
    };
    // Another node's key.
    let other = KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_der();
    refused(&ca.chain_for(&other, from, to), &pins, &clock, "wrong key");
    // Expired, not yet valid, and an empty life.
    refused(
        &ca.chain_for(&me, NOW - 40 * DAY, NOW - DAY),
        &pins,
        &clock,
        "expired",
    );
    refused(
        &ca.chain_for(&me, NOW + DAY, NOW + 30 * DAY),
        &pins,
        &clock,
        "not yet valid",
    );
    refused(&ca.chain_for(&me, NOW, NOW), &pins, &clock, "no life");
    // Under a CA that is not pinned.
    let rogue = Ca::new();
    refused(
        &rogue.chain_for(&me, from, to),
        &pins,
        &clock,
        "unpinned CA",
    );
    // A leaf alone (no chain certificate), and the leaf signed by one CA with another's certificate
    // attached.
    let leaf_only = &good[..good.len() - ca.cert_der().len()];
    refused(leaf_only, &pins, &clock, "no CA in the chain");
    let mut mismatched = rogue.chain_for(&me, from, to);
    mismatched.truncate(mismatched.len() - rogue.cert_der().len());
    mismatched.extend_from_slice(&ca.cert_der());
    refused(&mismatched, &pins, &clock, "signature under another key");
    // Garbage.
    refused(b"not a certificate", &pins, &clock, "garbage");
    refused(b"", &pins, &clock, "empty");
    // The same good chain, but the clock is past its end.
    refused(&good, &pins, &At(to + 1), "clock past notAfter");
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
    assert!(!i.has_key());
    i.delete().unwrap();
}

#[test]
fn cld_902_binding_refuses_what_the_node_refuses_at_linking() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    let bad = |f: &dyn Fn(&mut Binding)| {
        let mut b = binding();
        f(&mut b);
        assert!(
            matches!(i.save_binding(&b), Err(IdentityError::Invalid(_))),
            "{b:?}"
        );
    };
    bad(&|b| b.tenant_id = "abc".into());
    bad(&|b| b.tenant_id = "0".repeat(32));
    bad(&|b| b.cluster_id = "00112233445566".into());
    bad(&|b| b.cluster_id = "0".repeat(16));
    bad(&|b| b.slug = "short".into());
    bad(&|b| b.slug = "x".repeat(33));
    bad(&|b| b.slug = "Has_Upper".into());
    bad(&|b| b.issuer_url = "http://issuer.example.test".into());
    bad(&|b| b.issuer_url = "https://".into());
    bad(&|b| b.portal_base = Some("http://portal.example.test".into()));
    bad(&|b| b.suffix = "bad_suffix".into());
    bad(&|b| b.tunnel_host = String::new());
    bad(&|b| b.tunnel_host = "-x.example.test".into());
    assert!(!i.dir().exists(), "a refused binding writes nothing");
    i.save_binding(&binding()).unwrap();
    // A file edited by hand into something invalid is refused on load.
    std::fs::write(i.dir().join(layout::BINDING), b"{\"tenant_id\":\"x\"}").unwrap();
    assert!(i.load_binding().is_err());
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
    assert!(
        names
            .iter()
            .all(|n| !n.contains("cloud") && !n.contains("node.key")),
        "{names:?}"
    );
    // Not even as bytes: decompress the whole archive and look for the key and the fingerprint.
    let raw = std::fs::read(&out).unwrap();
    let plain = zstd::stream::decode_all(raw.as_slice()).unwrap();
    assert!(!contains(&plain, &key), "the key is in the backup");
    assert!(!contains(&plain, b"tunnel-ca.json") && !contains(&plain, b"binding.json"));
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
