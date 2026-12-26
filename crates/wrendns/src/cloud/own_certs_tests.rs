// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-929 (T36.7; ADR-1183 point 8) — the home's own record of its certificates.

#![allow(clippy::unwrap_used)] // test assertions

use wrendns_tunnel::hosted::{CertChain, CertRequest, status};

use super::super::hosted_cert::tests::{Ca, NOW, SITE, ca, key_of};
use super::super::hosted_loop::HostedLoop;
use super::*;

const ME: &str = "00000000000000aa";
const PEER: &str = "00000000000000bb";
const GONE: &str = "00000000000000cc";
const PRIMARY: &str = "00000000000000dd";

fn ids(list: &[&str]) -> HashSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn row(node: &str, key: u8, end: Option<u64>) -> CloudCertificate {
    CloudCertificate {
        node_id: node.into(),
        site: SITE.into(),
        key_sha256: hex_bytes(&[key; 32]),
        certificate_sha256: end.map(|_| hex_bytes(&[key ^ 0xff; 32])),
        asked_at: NOW,
        heard_at: NOW,
        not_before: end.map(|_| NOW),
        not_after: end,
        ..CloudCertificate::default()
    }
}

fn mine(dir: &Path, now: u64) -> Vec<CloudCertificate> {
    list(dir, ME, Some("pi-a"), &ids(&[ME]), now)
}

fn answer(ca: &Ca, ask: &CertRequest, from: u64) -> CertChain {
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    CertChain {
        request_id: ask.request_id.clone(),
        status: status::ISSUED.into(),
        certificate_chain: ca.chain(&key_of(&ask.csr), |p| {
            (p.not_before, p.not_after) = (at(from), at(from + 90 * DAY));
        }),
        ..CertChain::default()
    }
}

// The key is written down before the request is out, the certificate when it came, and the next key
// beside it; no key material is in the file.
#[test]
fn cld_929_a_key_is_written_down_before_it_is_asked_with() {
    use rcgen::PublicKeyData as _;
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let files = HostedFiles::with_roots(dir.path(), Arc::default(), ca.roots());
    let node = HostedLoop::new(files, SITE.into());
    assert_eq!(mine(dir.path(), NOW), []);

    let ask = node.next_request(NOW).unwrap();
    let rows = mine(dir.path(), NOW);
    assert_eq!(rows.len(), 1);
    let spki = key_of(&ask.csr).subject_public_key_info();
    assert_eq!(rows[0].key_sha256, sha256(&spki));
    assert_eq!((rows[0].node_id.as_str(), rows[0].removed), (ME, false));
    assert_eq!(rows[0].node.as_deref(), Some("pi-a"));
    assert_eq!((rows[0].asked_at, rows[0].not_after), (NOW, None));

    let chain = answer(&ca, &ask, NOW);
    assert!(node.on_answer(&chain, NOW));
    let rows = mine(dir.path(), NOW);
    assert_eq!(rows.len(), 1, "one record for a key");
    assert_eq!(
        rows[0].certificate_sha256,
        Some(sha256(&chain.certificate_chain[0]))
    );
    assert_eq!(rows[0].not_after, Some(NOW + 90 * DAY));

    let renewal = node.next_request(NOW + 61 * DAY).unwrap();
    let rows = mine(dir.path(), NOW + 61 * DAY);
    assert_eq!(rows.len(), 2);
    assert_ne!(renewal.csr, ask.csr);
    assert_eq!(rows[0].not_after, None, "the new key comes first");
    let text = std::fs::read_to_string(path(dir.path())).unwrap();
    assert!(!text.contains("PRIVATE"));
    // A certificate stays for a week after its end, and an unused key for 100 days.
    assert_eq!(mine(dir.path(), NOW + 97 * DAY).len(), 2);
    assert_eq!(mine(dir.path(), NOW + 97 * DAY + 1).len(), 1);
    assert_eq!(mine(dir.path(), NOW + 161 * DAY).len(), 1);
    assert_eq!(mine(dir.path(), NOW + 161 * DAY + 1).len(), 0);
    // A clock that was set back drops nothing.
    assert_eq!(mine(dir.path(), 0).len(), 2);
}

// What an older version left on disk is written down without a request, once.
#[test]
fn cld_929_a_certificate_from_before_the_record_is_in_it() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let files = HostedFiles::with_roots(dir.path(), Arc::default(), ca.roots());
    let node = HostedLoop::new(files, SITE.into());
    let ask = node.next_request(NOW).unwrap();
    assert!(node.on_answer(&answer(&ca, &ask, NOW), NOW));
    let before = mine(dir.path(), NOW);
    std::fs::remove_file(path(dir.path())).unwrap();
    note_present(dir.path(), NOW);
    assert_eq!(mine(dir.path(), NOW), before);
    let text = std::fs::read(path(dir.path())).unwrap();
    note_present(dir.path(), NOW + DAY - 1);
    assert_eq!(std::fs::read(path(dir.path())).unwrap(), text, "no write");
}

// A record that can't be read is put aside, and a request goes out all the same.
#[test]
fn cld_929_a_broken_record_stops_no_request_and_is_kept() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), ca());
    let file = path(dir.path());
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, b"{ broken").unwrap();
    let files = HostedFiles::with_roots(dir.path(), Arc::default(), ca.roots());
    let node = HostedLoop::new(files, SITE.into());
    assert!(node.next_request(NOW).is_some());
    assert_eq!(mine(dir.path(), NOW).len(), 1);
    let aside = file.with_extension("unreadable.json");
    assert_eq!(std::fs::read(aside).unwrap(), b"{ broken");

    // A record that can't be written either: a directory is in its place.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let files = HostedFiles::with_roots(dir.path(), Arc::default(), ca.roots());
    let again = HostedLoop::new(files, SITE.into());
    assert!(again.next_request(NOW).is_some());
}

// A member speaks for itself; only the primary speaks for nodes that are gone, and nobody for another
// member. What is not well formed is left out.
#[test]
fn cld_929_a_member_speaks_only_for_itself() {
    let here = ids(&[ME, PEER, PRIMARY]);
    let told = || {
        vec![
            row(PEER, 1, None),
            row(GONE, 2, None),
            row(ME, 3, None),
            row(PRIMARY, 4, None),
        ]
    };
    let nodes = |from: &str, is_primary: bool| -> Vec<String> {
        (admissible(told(), from, is_primary, &here).into_iter())
            .map(|c| c.node_id)
            .collect()
    };
    assert_eq!(nodes(PEER, false), [PEER]);
    assert_eq!(nodes(PRIMARY, true), [GONE, PRIMARY]);
    for broken in [
        CloudCertificate {
            key_sha256: "no hash".into(),
            ..row(PEER, 1, None)
        },
        CloudCertificate {
            certificate_sha256: Some(String::new()),
            ..row(PEER, 1, None)
        },
        CloudCertificate {
            site: "<script>".into(),
            ..row(PEER, 1, None)
        },
        CloudCertificate {
            node: Some("x".repeat(254)),
            ..row(PEER, 1, None)
        },
    ] {
        assert_eq!(admissible(vec![broken], PEER, false, &here), []);
    }
}

// A removed node's certificate stays in the list, marked, until a week after its end; what was told
// later completes a record and never empties it.
#[test]
fn cld_929_a_removed_node_stays_until_its_certificate_ended() {
    let dir = tempfile::tempdir().unwrap();
    let end = NOW + 10 * DAY;
    edit(&path(dir.path()), NOW, |all| {
        put(all, row(PEER, 1, Some(end))) | put(all, row(ME, 2, None))
    })
    .unwrap();
    let at = |here: &HashSet<String>, now| list(dir.path(), ME, None, here, now);
    let removed = |rows: &[CloudCertificate]| -> Vec<(String, bool)> {
        (rows.iter())
            .map(|c| (c.node_id.clone(), c.removed))
            .collect()
    };
    let both = ids(&[ME, PEER]);
    assert_eq!(
        removed(&at(&both, NOW)),
        [(ME.to_owned(), false), (PEER.to_owned(), false)]
    );
    let alone = ids(&[ME]);
    assert_eq!(
        removed(&at(&alone, NOW)),
        [(ME.to_owned(), false), (PEER.to_owned(), true)]
    );
    assert_eq!(at(&alone, end + 7 * DAY).len(), 2);
    assert_eq!(at(&alone, end + 7 * DAY + 1).len(), 1);

    let rows = merge(
        at(&both, NOW),
        [row(PEER, 1, None), row(PEER, 9, None)],
        &both,
    );
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().any(|c| c.not_after == Some(end)));
}

// One node can't push the records of the others out.
#[test]
fn cld_929_the_record_is_bounded_for_each_node() {
    let mut all: Vec<_> = (0..=255)
        .map(|k| CloudCertificate {
            heard_at: NOW + u64::from(k),
            ..row(PEER, k, None)
        })
        .collect();
    all.push(row(GONE, 1, None));
    prune(&mut all, NOW);
    assert_eq!(all.len(), MAX_OF_A_NODE + 1);
    assert!(all.iter().any(|c| c.node_id == GONE));
    let newest = hex_bytes(&[255; 32]);
    assert!(all.iter().any(|c| c.key_sha256 == newest));
}

// Nodes that a primary makes up, or that left long ago, push out neither this node's own records nor
// those of a member, however lately they were heard of.
#[test]
fn cld_929_nodes_that_left_push_out_no_own_key_and_no_member() {
    let dir = tempfile::tempdir().unwrap();
    let file = path(dir.path());
    let gone = |n: usize| CloudCertificate {
        node_id: format!("{:016x}", 0x1000 + n),
        removed: true,
        heard_at: NOW + DAY,
        ..row(GONE, 7, None)
    };
    edit(&file, NOW, |all| {
        put(all, row("", 1, None));
        put(all, row(PEER, 2, None));
        for n in 0..2 * MAX_NODES {
            put(all, gone(n));
        }
        true
    })
    .unwrap();
    let rows = list(dir.path(), ME, None, &ids(&[ME, PEER]), NOW);
    let of = |node: &str| rows.iter().filter(|c| c.node_id == node).count();
    assert_eq!((of(ME), of(PEER)), (1, 1));
    assert_eq!(
        rows.len(),
        1 + MAX_NODES,
        "its own, and the most of the others"
    );
    // A new key of this node finds its place in a full record.
    note(&file, SITE, b"another key", None, NOW);
    let rows = list(dir.path(), ME, None, &ids(&[ME, PEER]), NOW);
    assert_eq!(rows.iter().filter(|c| c.node_id == ME).count(), 2);
}

// The record says when it began, and that stays when its first key is long gone.
#[test]
fn cld_929_the_record_knows_when_it_began() {
    let dir = tempfile::tempdir().unwrap();
    let file = path(dir.path());
    assert_eq!(since(dir.path()), None);
    note(&file, SITE, b"first", None, NOW);
    note(&file, SITE, b"second", None, NOW + 101 * DAY);
    assert_eq!(mine(dir.path(), NOW + 101 * DAY).len(), 1);
    assert_eq!(since(dir.path()), Some(NOW));
    // A file of a version that did not say it: from its first own key on.
    let mut old: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    old.as_object_mut().unwrap().remove("since");
    std::fs::write(&file, old.to_string()).unwrap();
    note(&file, SITE, b"third", None, NOW + 102 * DAY);
    assert_eq!(since(dir.path()), Some(NOW + 101 * DAY));
}
