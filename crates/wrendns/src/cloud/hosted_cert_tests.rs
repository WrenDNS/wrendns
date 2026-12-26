// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (ADR-1180; spec/14 §4.7, §14.11) — the node's side of the certificate of
//! its DNS site, with a certificate authority made here.

use rcgen::{BasicConstraints, IsCa, Issuer, SanType};
use x509_parser::certification_request::X509CertificationRequest;

use super::*;

pub(in crate::cloud) const SITE: &str = "example-dns.wrendns.net";
pub(in crate::cloud) const NOW: u64 = 1_800_000_000;
const DAY: i64 = 86_400;

pub(in crate::cloud) struct Ca {
    root: Vec<u8>,
    middle: Issuer<'static, KeyPair>,
    middle_der: Vec<u8>,
}

fn at(unix: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(unix).unwrap()
}

/// A root and an issuer below it, as a public authority has them.
pub(in crate::cloud) fn ca() -> Ca {
    let params = |name: &str| {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        (p.not_before, p.not_after) = (at(0), at(4_000_000_000));
        p
    };
    let root_key = KeyPair::generate().unwrap();
    let root_params = params("test root");
    let root = root_params.self_signed(&root_key).unwrap().der().to_vec();
    let root_issuer = Issuer::new(root_params, root_key);
    let key = KeyPair::generate().unwrap();
    let p = params("test issuer");
    let middle_der = p.signed_by(&key, &root_issuer).unwrap().der().to_vec();
    Ca {
        root,
        middle: Issuer::new(p, key),
        middle_der,
    }
}

impl Ca {
    pub(in crate::cloud) fn roots(&self) -> RootCertStore {
        let mut r = RootCertStore::empty();
        r.add(CertificateDer::from(self.root.clone())).unwrap();
        r
    }

    /// A chain for `key`, of 90 days that began 30 days before `NOW`; `edit` changes it.
    pub(in crate::cloud) fn chain(
        &self,
        key: &impl rcgen::PublicKeyData,
        edit: impl FnOnce(&mut CertificateParams),
    ) -> Vec<Vec<u8>> {
        let mut p = CertificateParams::new(vec![SITE.into(), format!("*.{SITE}")]).unwrap();
        let begin = NOW.cast_signed() - 30 * DAY;
        (p.not_before, p.not_after) = (at(begin), at(begin + 90 * DAY));
        edit(&mut p);
        let leaf = p.signed_by(key, &self.middle).unwrap().der().to_vec();
        vec![leaf, self.middle_der.clone()]
    }
}

/// Asks and names of the web UI's certificate for the node with the IDs of the shared vectors.
pub(in crate::cloud) const UI_SITE: &str = "n-yl4ylhz6.example.wrendns.net";

/// `p` for the web UI's names of `site` in place of the DNS site's.
pub(in crate::cloud) fn ui_names(p: &mut CertificateParams, site: &str) {
    let names = Kind::Ui.names(site).to_vec();
    p.subject_alt_names = CertificateParams::new(names).unwrap().subject_alt_names;
}

/// The public key of a request, as the cloud reads it.
pub(in crate::cloud) fn key_of(csr: &[u8]) -> rcgen::SubjectPublicKeyInfo {
    let (_, csr) = X509CertificationRequest::from_der(csr).unwrap();
    let spki = csr.certification_request_info.subject_pki.raw;
    rcgen::SubjectPublicKeyInfo::from_der(spki).unwrap()
}

fn files(dir: &Path, ca: &Ca) -> HostedFiles {
    HostedFiles::with_roots(dir, Arc::default(), ca.roots())
}

// REQ: CLD-926 — the request is the one form that spec/14 §4.7 allows, signed by its own key.
#[test]
fn cld_926_the_request_names_the_site_and_nothing_else() {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = request(Kind::Dns, &key, SITE).unwrap();
    let (rest, csr) = X509CertificationRequest::from_der(&der).unwrap();
    assert!(rest.is_empty() && csr.verify_signature().is_ok());
    let info = &csr.certification_request_info;
    assert_eq!(info.subject.iter_rdn().count(), 0);
    assert_eq!(info.subject_pki.raw, key.subject_public_key_info());
    assert_eq!(info.attributes().len(), 1);
    let asked: Vec<_> = csr.requested_extensions().unwrap().collect();
    let [x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san)] = asked[..] else {
        panic!("{asked:?}")
    };
    let wild = format!("*.{SITE}");
    let names = [GeneralName::DNSName(SITE), GeneralName::DNSName(&wild)];
    assert_eq!(san.general_names, names);
    assert_eq!(site_of("Example", "wrendns.net"), SITE);
}

// REQ: CLD-926 — a restart in the middle of an order asks with the same key again.
#[test]
fn cld_926_the_next_key_is_on_disk_before_it_is_used_and_survives_a_restart() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let first = files(dir.path(), &ca).next_key(SITE).unwrap();
    let again = files(dir.path(), &ca).next_key(SITE).unwrap();
    assert_eq!(first.serialize_der(), again.serialize_der());
    let path = dir.path().join("cloud").join(NEXT_KEY);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A file with no key in it is replaced, and a key that was refused is given up.
    std::fs::write(&path, "cut off").unwrap();
    let new = files(dir.path(), &ca).next_key(SITE).unwrap();
    assert_ne!(first.serialize_der(), new.serialize_der());
    files(dir.path(), &ca).drop_next_key().unwrap();
    files(dir.path(), &ca).drop_next_key().unwrap();
    let last = files(dir.path(), &ca).next_key(SITE).unwrap();
    assert_ne!(new.serialize_der(), last.serialize_der());
}

// REQ: CLD-926 — a chain that passes is in use at once and after a restart; one that is given again
// changes nothing.
#[test]
fn cld_926_a_good_chain_is_stored_with_its_key_and_used() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let f = files(dir.path(), &ca);
    assert!(!f.load().unwrap() && !f.shared.is_loaded());
    assert!(f.validity().is_none());
    let key = f.next_key(SITE).unwrap();
    let chain = ca.chain(&key, |_| {});
    assert_eq!(
        f.install(&chain, SITE, NOW, Asked::Next),
        Ok(Installed::New)
    );
    assert!(f.shared.is_loaded());
    assert!(!f.next_key.exists());
    let used = f.key_in_use().unwrap();
    assert_eq!(used.serialize_der(), key.serialize_der());
    let begin = NOW.cast_signed() - 30 * DAY;
    let v = f.validity().unwrap();
    assert_eq!((v.not_before, v.not_after), (begin, begin + 90 * DAY));
    let written = std::fs::metadata(&f.in_use).unwrap().modified().unwrap();
    assert_eq!(
        f.install(&chain, SITE, NOW, Asked::Next),
        Ok(Installed::Same)
    );
    assert_eq!(
        std::fs::metadata(&f.in_use).unwrap().modified().unwrap(),
        written
    );

    // After a restart with a wrong clock, or after its end, it is used all the same: no date is asked.
    let restarted = files(dir.path(), &ca);
    assert!(restarted.load().unwrap() && restarted.shared.is_loaded());

    // A crash after the first of the two steps: the key is still waiting, and goes.
    let waiting = format!("Site: {SITE}\n{}", key.serialize_pem());
    std::fs::write(&f.next_key, waiting).unwrap();
    assert!(files(dir.path(), &ca).load().unwrap());
    assert!(!f.next_key.exists());
    // A key that waits for the next certificate stays.
    let next = f.next_key(SITE).unwrap();
    assert!(files(dir.path(), &ca).load().unwrap());
    let kept = f.next_key(SITE).unwrap();
    assert_eq!(kept.serialize_der(), next.serialize_der());
}

// REQ: CLD-926 — nothing that fails a check replaces what works.
#[test]
fn cld_926_a_chain_that_fails_a_check_replaces_nothing() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let f = files(dir.path(), &ca);
    let key = f.next_key(SITE).unwrap();
    let good = ca.chain(&key, |_| {});
    // No key waits: a chain for any other key than the one in use is not this node's.
    f.install(&good, SITE, NOW, Asked::Next).unwrap();
    let stranger = KeyPair::generate().unwrap();
    let got = f.install(&ca.chain(&stranger, |_| {}), SITE, NOW, Asked::Next);
    assert_eq!(got, Err(ChainFault::WrongKey));

    let next = f.next_key(SITE).unwrap();
    let before = std::fs::read(&f.in_use).unwrap();
    let names = |list: &[&str]| {
        let list: Vec<_> = list.iter().map(|n| (*n).to_owned()).collect();
        ca.chain(&next, |p| {
            p.subject_alt_names = CertificateParams::new(list).unwrap().subject_alt_names;
        })
    };
    let wild = "*.example-dns.wrendns.net";
    let whole = ca.chain(&next, |_| {});
    let other_ca = self::ca();
    let cases = [
        ("no chain", vec![], ChainFault::Malformed),
        ("no certificate", vec![vec![0x30, 0]], ChainFault::Malformed),
        (
            "too many",
            vec![whole[0].clone(); MAX_CHAIN + 1],
            ChainFault::Malformed,
        ),
        (
            "too large",
            vec![whole[0].clone(), vec![0x30; MAX_CERT_BYTES + 1]],
            ChainFault::Malformed,
        ),
        (
            "the old key",
            ca.chain(&key, |p| p.serial_number = Some(7.into())),
            ChainFault::WrongKey,
        ),
        (
            "another key",
            ca.chain(&stranger, |_| {}),
            ChainFault::WrongKey,
        ),
        ("the site alone", names(&[SITE]), ChainFault::Names),
        (
            "a UI name too",
            names(&[SITE, wild, "example.wrendns.net"]),
            ChainFault::Names,
        ),
        (
            "another site",
            names(&["other-dns.wrendns.net", "*.other-dns.wrendns.net"]),
            ChainFault::Names,
        ),
        ("no names", names(&[]), ChainFault::Names),
        (
            "an address too",
            ca.chain(&next, |p| {
                let ip = "203.0.113.9".parse().unwrap();
                p.subject_alt_names.push(SanType::IpAddress(ip));
            }),
            ChainFault::Names,
        ),
        (
            "not yet",
            ca.chain(&next, |p| p.not_before = at(NOW.cast_signed() + DAY)),
            ChainFault::Dates,
        ),
        (
            "over",
            ca.chain(&next, |p| p.not_after = at(NOW.cast_signed() - DAY)),
            ChainFault::Dates,
        ),
        (
            "without its issuer",
            whole[..1].to_vec(),
            ChainFault::Untrusted,
        ),
        (
            "an unknown root",
            other_ca.chain(&next, |_| {}),
            ChainFault::Untrusted,
        ),
    ];
    for (what, chain, fault) in cases {
        assert_eq!(
            f.install(&chain, SITE, NOW, Asked::Next),
            Err(fault),
            "{what}"
        );
        assert_eq!(std::fs::read(&f.in_use).unwrap(), before, "{what}");
        assert!(f.next_key.exists() && f.shared.is_loaded(), "{what}");
    }
    // The clock is wrong now, and right later: the same chain is taken then.
    assert_eq!(
        f.install(&whole, SITE, 0, Asked::Next),
        Err(ChainFault::Dates)
    );
    assert_eq!(
        f.install(&whole, SITE, NOW, Asked::Next),
        Ok(Installed::New)
    );
}

// REQ: CLD-926 — the public roots are the default: a chain of an authority of its own is refused.
#[test]
fn cld_926_only_a_public_authority_is_trusted() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let f = HostedFiles::new(dir.path(), Arc::default());
    let key = f.next_key(SITE).unwrap();
    let got = f.install(&ca.chain(&key, |_| {}), SITE, NOW, Asked::Next);
    assert_eq!(got, Err(ChainFault::Untrusted));
    assert!(!f.in_use.exists());
}

// REQ: CLD-926 — the key in use can get another certificate, as when the cloud lost its record of the
// first; a key that waits is not touched by that.
#[test]
fn cld_926_the_key_in_use_can_get_another_certificate() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let f = files(dir.path(), &ca);
    let key = f.next_key(SITE).unwrap();
    let first = ca.chain(&key, |_| {});
    f.install(&first, SITE, NOW, Asked::Next).unwrap();
    let waiting = f.next_key(SITE).unwrap();
    let second = ca.chain(&key, |p| p.serial_number = Some(7.into()));
    let got = f.install(&second, SITE, NOW, Asked::Next);
    assert_eq!(got, Err(ChainFault::WrongKey));
    let got = f.install(&second, SITE, NOW, Asked::InUse);
    assert_eq!(got, Ok(Installed::New));
    assert_eq!(f.leaf_in_use().unwrap().as_ref(), second[0].as_slice());
    let kept = f.next_key(SITE).unwrap();
    assert_eq!(kept.serialize_der(), waiting.serialize_der());
    assert!(f.validity_for(SITE).is_some());
    assert!(f.validity_for("other-dns.wrendns.net").is_none());
    assert_eq!(f.site_in_use().as_deref(), Some(SITE));
}

// REQ: CLD-926 (ADR-1051 point 4, ADR-1180) — the files belong to one site. After a move they are gone
// and the certificate is out of use; after an unlink it is served until it ends, and the waiting key
// goes; the same site keeps both; a link that can't be read changes nothing.
#[test]
fn cld_926_another_site_gets_neither_the_certificate_nor_the_waiting_key() {
    use super::super::binding::{BindingFile, CloudState, LinkBinding, UnlinkMarker};
    let ca = ca();
    let link = |slug: &str, unlink: Option<UnlinkReason>| {
        let state = CloudState {
            binding: LinkBinding {
                tenant_id: "101112131415161718191a1b1c1d1e1f".into(),
                slug: slug.into(),
                suffix: "wrendns.net".into(),
                tunnel_host: "tunnel.wrendns.net".into(),
                issuer_url: "https://issuer.example/".into(),
            },
            portal_base: None,
            linked_at: NOW,
            linked_by: "fedcba9876543210".into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: unlink.map(|reason| UnlinkMarker { reason }),
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        };
        Some(BindingFile::new(1, 1, state))
    };
    let cases = [
        ("the same site", link("example", None), (true, true)),
        // Until the cloud confirms an unlink the node still has its place there.
        (
            "unlinking",
            link("example", Some(UnlinkReason::Unlink)),
            (true, true),
        ),
        (
            "moved away",
            link("example", Some(UnlinkReason::SlugMoved)),
            (false, false),
        ),
        ("another slug", link("another", None), (false, false)),
        ("no link", None, (true, false)),
    ];
    let cases = [Kind::Dns, Kind::Ui].map(|kind| cases.clone().map(|c| (kind, c)));
    for (kind, (what, link, (serves, waits))) in cases.into_iter().flatten() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = files(dir.path(), &ca);
        let mut site = SITE.to_owned();
        if kind == Kind::Ui {
            // REQ: CLD-930 — the same for the web UI's names, which this node's IDs make its own.
            f = f.for_ui();
            wrendns_cluster::node::Identity::init(dir.path(), "home", vec![], "pi-a").unwrap();
            site = own_ui_site(dir.path(), "example", "wrendns.net").unwrap();
        }
        let site = site.as_str();
        let key = f.next_key(site).unwrap();
        let chain = ca.chain(&key, |p| {
            if kind == Kind::Ui {
                ui_names(p, site);
            }
        });
        f.install(&chain, site, NOW, Asked::Next).unwrap();
        let waiting = f.next_key(site).unwrap();
        let binding = dir.path().join("cloud").join("binding.json");
        std::fs::write(&binding, "cut off").unwrap();
        f.settle(dir.path(), NOW);
        assert!(f.shared.is_loaded() && f.in_use.exists() && f.next_key.exists());
        std::fs::remove_file(&binding).unwrap();
        if let Some(l) = &link {
            let kind = NodeKind {
                witness: false,
                ephemeral: false,
            };
            let id = Identity::open(dir.path(), kind).unwrap();
            id.save_binding(l).unwrap();
        }
        f.settle(dir.path(), NOW);
        assert_eq!(f.shared.is_loaded(), serves, "{what}");
        assert_eq!(f.in_use.exists(), serves, "{what}");
        assert_eq!(f.next_key.exists(), waits, "{what}");
        let same = f.next_key(site).unwrap().serialize_der() == waiting.serialize_der();
        assert_eq!(same, waits, "{what}");
        // After its end only a node that is still linked serves it on.
        f.settle(dir.path(), NOW + 60 * DAY.cast_unsigned());
        assert_eq!(f.shared.is_loaded(), serves && link.is_some(), "{what}");
    }
    // Even with no tidying in between, a key for one site is not used for another.
    let dir = tempfile::tempdir().unwrap();
    let f = files(dir.path(), &ca);
    let first = f.next_key(SITE).unwrap();
    let other = f.next_key("other-dns.wrendns.net").unwrap();
    assert_ne!(first.serialize_der(), other.serialize_der());
}

// REQ: CLD-926 — a certificate that is being installed when the slug moves away is not put back after it
// was deleted, in whichever order the two come.
#[test]
fn cld_926_an_answer_does_not_bring_back_what_a_move_deleted() {
    let ca = ca();
    for _ in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let f = files(dir.path(), &ca);
        let key = f.next_key(SITE).unwrap();
        let chain = ca.chain(&key, |_| {});
        std::thread::scope(|s| {
            s.spawn(|| f.install(&chain, SITE, NOW, Asked::Next));
            s.spawn(|| f.keep_for(None));
        });
        assert!(!f.in_use.exists() && !f.shared.is_loaded());
        // Later too: the site was given up, even with a key that waits.
        let key = f.next_key(SITE).unwrap();
        let late = f.install(&ca.chain(&key, |_| {}), SITE, NOW, Asked::Next);
        assert_eq!(late, Err(ChainFault::Names));
        assert!(!f.in_use.exists() && !f.shared.is_loaded());
    }
}

// REQ: CLD-930 (ADR-1185 points 1 and 2; spec/14 §4.8) — the request for the web UI's names has the shared
// name and the node's own label, which is that of the shared vectors and not the node's name.
#[test]
fn cld_930_the_request_names_the_ui_and_this_nodes_label() {
    let (cluster, node) = (
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
    );
    let site = ui_site_of("Example", "wrendns.net", cluster, node);
    assert_eq!(site, UI_SITE);
    assert_eq!(Kind::Ui.main(&site), "example.wrendns.net");
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = request(Kind::Ui, &key, &site).unwrap();
    let (_, csr) = X509CertificationRequest::from_der(&der).unwrap();
    let asked: Vec<_> = csr.requested_extensions().unwrap().collect();
    let [x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san)] = asked[..] else {
        panic!("{asked:?}")
    };
    let names = [
        GeneralName::DNSName("example.wrendns.net"),
        GeneralName::DNSName(UI_SITE),
    ];
    assert_eq!(san.general_names, names);
}

// REQ: CLD-930 — the two certificates have files and keys of their own, and a chain is taken only for the
// names that it was asked for.
#[test]
fn cld_930_the_two_certificates_stand_beside_each_other() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let dns = files(dir.path(), &ca);
    let ui = files(dir.path(), &ca).for_ui();
    let (dns_key, ui_key) = (dns.next_key(SITE).unwrap(), ui.next_key(UI_SITE).unwrap());
    assert_ne!(dns_key.serialize_der(), ui_key.serialize_der());
    dns.install(&ca.chain(&dns_key, |_| {}), SITE, NOW, Asked::Next)
        .unwrap();
    let before = std::fs::read(&dns.in_use).unwrap();
    let with = |list: &[&str]| {
        let list: Vec<_> = list.iter().map(|n| (*n).to_owned()).collect();
        ca.chain(&ui_key, |p| {
            p.subject_alt_names = CertificateParams::new(list).unwrap().subject_alt_names;
        })
    };
    let main = "example.wrendns.net";
    for (what, chain) in [
        ("a wildcard", with(&[main, "*.example.wrendns.net"])),
        ("the node's name", with(&[main, "pi-a.example.wrendns.net"])),
        ("the DNS site's names", ca.chain(&ui_key, |_| {})),
        ("one more", with(&[main, UI_SITE, SITE])),
        ("the label alone", with(&[UI_SITE])),
    ] {
        let got = ui.install(&chain, UI_SITE, NOW, Asked::Next);
        assert_eq!(got, Err(ChainFault::Names), "{what}");
    }
    // The other key is not one that this certificate was asked for with.
    let crossed = ca.chain(&dns_key, |p| ui_names(p, UI_SITE));
    let got = ui.install(&crossed, UI_SITE, NOW, Asked::Next);
    assert_eq!(got, Err(ChainFault::WrongKey));
    assert!(!ui.shared.is_loaded() && !ui.in_use.exists());

    let good = ca.chain(&ui_key, |p| ui_names(p, UI_SITE));
    let got = ui.install(&good, UI_SITE, NOW, Asked::Next);
    assert_eq!(got, Ok(Installed::New));
    assert_eq!(std::fs::read(&dns.in_use).unwrap(), before);
    assert_eq!(ui.site_in_use().as_deref(), Some(UI_SITE));
    let valid = |at: u64| ui.shared.valid_for(Some(UI_SITE), at.cast_signed());
    assert_eq!(valid(NOW), Some(true));
    assert_eq!(valid(NOW + 60 * DAY.cast_unsigned() + 1), Some(false));
    let restarted = files(dir.path(), &ca).for_ui();
    assert!(restarted.load().unwrap());
    let main = restarted.shared.valid_for(Some(main), NOW.cast_signed());
    assert_eq!(main, Some(true));
    // The home's record has both, each under the name that the nodes share.
    let record = std::fs::read_to_string(super::super::own_certs::path(dir.path())).unwrap();
    assert!(record.contains("\"example.wrendns.net\"") && record.contains(SITE));
}
