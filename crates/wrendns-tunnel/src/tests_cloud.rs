// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-921 to CLD-924 — what the frames and objects of `device-keys-v1` and `cloud-view-v1`
//! promise beyond their vector files.

use std::sync::Arc;

use prost::Message as _;

use crate::cloud::{
    ACCEPTED_DOMAIN, AcceptedSigned, AcceptedStatement, CloudView, CloudViewStatus, ObjectFault,
    VIEW_DOMAIN, open_accepted, open_view, privacy_level, signing_input,
};
use crate::fake_broker::fixture::Fixture;
use crate::proto::BrokerHello;
use crate::status::{Metrics, State, Status};
use crate::tests_support::*;
use crate::tls::CaKey;
use crate::vector_files::cloud::{owner, sha256};
use crate::vector_judge::{ed25519_sign, ed25519_spki, hx};

fn hello(features: &[&str], view_revision: u32) -> BrokerHello {
    BrokerHello {
        features: features.iter().map(|f| (*f).to_owned()).collect(),
        view_revision,
        ..Default::default()
    }
}

// REQ: CLD-922 (§6.4, ADR-1176 point 14) — a revision counts only with the group, and the group
// without a revision is revision 1.
#[test]
fn cld_922_the_served_view_revision_needs_the_group() {
    assert_eq!(hello(&[], 3).served_view_revision(), 0, "an older broker");
    assert_eq!(hello(&["device-keys-v1"], 3).served_view_revision(), 0);
    assert_eq!(hello(&["cloud-view-v1"], 0).served_view_revision(), 1);
    assert_eq!(hello(&["cloud-view-v1"], 3).served_view_revision(), 3);
}

// REQ: CLD-921 (§3 "The broker's features") — what the broker serves is known only while its tunnel
// is up, so nothing is sent on what an earlier broker said.
#[test]
fn cld_921_the_brokers_features_end_with_its_tunnel() {
    let s = Arc::new(Status::new(State::Up));
    s.set_broker(vec!["cloud-view-v1".into()], 2);
    assert_eq!(s.snapshot().broker_features, ["cloud-view-v1"]);
    assert_eq!(s.snapshot().view_revision, 2);
    s.set_state(State::Connecting);
    assert!(s.snapshot().broker_features.is_empty());
    assert_eq!(s.snapshot().view_revision, 0);
}

// REQ: CLD-922 (§6.4) — the signature is checked before the bytes are read, and over the bytes as
// they came: a re-encoding is never compared, so an unknown field does not break it.
#[test]
fn cld_922_nothing_is_read_before_the_signature() {
    let key = CaKey::from_spki(&ed25519_spki(0x0b)).unwrap();
    let garbage = CloudView {
        signed: vec![0xff; 40],
        sig: vec![0; 64],
        signer_spki_sha256: vec![],
    };
    assert_eq!(
        open_view(&garbage, &key, &owner()),
        Err(ObjectFault::BadSignature),
        "not `malformed`: the bytes were not decoded"
    );
    // A statement is not a view, though the same key signed it.
    let signed = AcceptedSigned {
        tenant_id: owner().tenant_id,
        cluster_id: owner().cluster_id,
        generation: 1,
        epoch: 0,
        seq: 1,
        view_sha256: vec![1; 32],
        issued: 1,
    }
    .encode_to_vec();
    let sig = ed25519_sign(0x0b, &signing_input(ACCEPTED_DOMAIN, &signed));
    assert!(
        open_accepted(
            &AcceptedStatement {
                signed: signed.clone(),
                sig: sig.clone()
            },
            &key,
            &owner()
        )
        .is_ok()
    );
    let as_view = CloudView {
        signed,
        sig,
        signer_spki_sha256: vec![],
    };
    assert_ne!(ACCEPTED_DOMAIN, VIEW_DOMAIN);
    assert_eq!(
        open_view(&as_view, &key, &owner()),
        Err(ObjectFault::BadSignature)
    );
}

// REQ: CLD-922 (§6.4 "The privacy level") — missing or unknown reads as the strictest.
#[test]
fn cld_922_a_missing_privacy_level_is_the_strictest() {
    let read: Vec<u8> = [0, 1, 2, 3, 4, 5, u32::MAX].map(privacy_level).to_vec();
    assert_eq!(read, [3, 0, 1, 2, 3, 3, 3]);
}

// REQ: CLD-924 (§6.5) — the list vector: the offer describes the frame, the view the text.
#[test]
fn cld_924_the_list_vector_has_two_hashes() {
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(crate::vector_files::vectors_dir().join("list_source.json"))
            .unwrap(),
    )
    .unwrap();
    let b = &doc["blob"];
    let text = b["text"].as_str().unwrap();
    assert_eq!(b["source_sha256"], sha256(text.as_bytes()));
    assert_eq!(b["size"], text.len());
    assert_ne!(b["offer"]["sha256"], b["source_sha256"]);
    assert!(
        b["blob_hex"]
            .as_str()
            .unwrap()
            .contains(&hx(text.as_bytes()))
    );
}

// REQ: CLD-923 (Appendix A) — the caps of a set of keys, which would make the vector file large:
// 1,024 key IDs are taken and one more is a malformed frame.
#[test]
fn cld_923_the_caps_of_a_set_of_keys() {
    use crate::cloud::{
        DeviceKeyEntry, DeviceKeyRegistered, DeviceKeyResult, DeviceKeyRevoked, MAX_DEVICE_KEYS,
        check_cloud_frame,
    };
    use crate::proto::Body;
    let ids =
        |n: usize| -> Vec<Vec<u8>> { (1..=n as u128).map(|i| i.to_be_bytes().to_vec()).collect() };
    let bodies = |n: usize| {
        [
            Body::DeviceKeyRegistered(DeviceKeyRegistered {
                request_id: vec![1; 16],
                generation: 1,
                seq: 1,
                replace_all: true,
                entries: ids(n)
                    .into_iter()
                    .map(|key_id| DeviceKeyEntry {
                        key_id,
                        ..Default::default()
                    })
                    .collect(),
            }),
            Body::DeviceKeyRevoked(DeviceKeyRevoked {
                request_id: vec![1; 16],
                generation: 1,
                seq: 1,
                key_ids: ids(n),
            }),
            Body::DeviceKeyResult(DeviceKeyResult {
                request_id: vec![1; 16],
                result: "keys_recorded".into(),
                revoked_key_ids: ids(n),
                ..Default::default()
            }),
        ]
    };
    for b in bodies(MAX_DEVICE_KEYS) {
        assert_eq!(check_cloud_frame(&b), Ok(()));
    }
    for b in bodies(MAX_DEVICE_KEYS + 1) {
        assert!(check_cloud_frame(&b).is_err(), "{b:?}");
    }
}

// REQ: CLD-922 (Appendix A) — the caps that would make a vector file too large, each by its own
// rule: one more than the cap is refused, and the cap itself is not.
#[test]
fn cld_922_the_caps_of_a_view() {
    use crate::cloud::{
        CloudViewSigned, MAX_DEVICE_KEYS, Omitted, SafeSearchEngine, ViewDevice, ViewEntry,
        ViewKey, ViewList, check_view,
    };
    type Fill = fn(&mut CloudViewSigned, usize);
    let mut base = CloudViewSigned {
        format: 1,
        generation: 1,
        seq: 1,
        revision: 1,
        timezone: "UTC".into(),
        ..Default::default()
    };
    fn entry(name: String, body: Vec<u8>) -> ViewEntry {
        ViewEntry {
            kind: "rule".into(),
            name,
            origin: 1,
            body_sha256: ring::digest::digest(&ring::digest::SHA256, &body)
                .as_ref()
                .to_vec(),
            body,
        }
    }
    fn list(name: String) -> ViewList {
        ViewList {
            name,
            kind: "block".into(),
            match_mode: "subtree".into(),
            format: "auto".into(),
            mode: "enforce".into(),
            source_sha256: vec![1; 32],
            ..Default::default()
        }
    }
    fn device(n: usize, keys: std::ops::Range<usize>) -> ViewDevice {
        ViewDevice {
            device_id: format!("dev_{n:032x}"),
            groups: vec![],
            keys: keys
                .map(|k| ViewKey {
                    key_id: (k as u128 + 1).to_be_bytes().to_vec(),
                    doh_sha256: (k as u128 + 1).to_be_bytes().repeat(2),
                    ..Default::default()
                })
                .collect(),
        }
    }
    // Rules beside the three entries that every view has.
    fn put(v: &mut CloudViewSigned, rules: Vec<ViewEntry>) {
        v.entries.splice(2..2, rules);
    }
    let caps: [(&str, usize, Fill); 11] = [
        ("entries", 4096, |v, n| {
            put(
                v,
                (3..n).map(|i| entry(format!("{i:05}"), vec![1])).collect(),
            );
        }),
        ("entry", 256, |v, n| {
            put(v, vec![entry("n".repeat(n), vec![1])]);
        }),
        ("body", 64 << 10, |v, n| {
            put(v, vec![entry("n".into(), vec![1; n])]);
        }),
        ("lists", 1024, |v, n| {
            v.lists = (0..n).map(|i| list(format!("{i:05}"))).collect();
        }),
        ("list name", 256, |v, n| v.lists = vec![list("n".repeat(n))]),
        ("devices", 1024, |v, n| {
            v.devices = (0..n).map(|i| device(i, i..i + 1)).collect();
        }),
        ("device groups", 64, |v, n| {
            let mut d = device(1, 0..1);
            d.groups = vec!["kids".into(); n];
            v.devices = vec![d];
        }),
        ("node_version", 64, |v, n| v.node_version = "1".repeat(n)),
        ("timezone", 64, |v, n| v.timezone = "U".repeat(n)),
        ("omitted", 256, |v, n| {
            v.omitted = (0..n)
                .map(|i| Omitted {
                    kind: format!("k{i:05}"),
                    code: "address_match".into(),
                    count: 1,
                    groups: vec![],
                })
                .collect();
        }),
        ("safe_search", 64, |v, n| {
            v.safe_search = (0..n)
                .map(|i| SafeSearchEngine {
                    id: format!("e{i:05}"),
                    target: "safe.example".into(),
                    domains: vec!["example".into()],
                    ..Default::default()
                })
                .collect();
        }),
    ];
    let always = |kind: &str, name: &str| ViewEntry {
        kind: kind.into(),
        ..entry(name.into(), vec![1])
    };
    base.entries = vec![
        always("filter", "filter"),
        always("group", "default"),
        always("special", "special"),
    ];
    assert_eq!(check_view(&base), Ok(()));
    for (what, cap, fill) in caps {
        let mut v = base.clone();
        fill(&mut v, cap);
        assert_eq!(check_view(&v), Ok(()), "{what}: the cap itself");
        let mut v = base.clone();
        fill(&mut v, cap + 1);
        assert_eq!(check_view(&v), Err(ObjectFault::Malformed(what)));
    }
    // Every device within its own cap, and one key too many in all.
    let per = crate::cloud::MAX_KEYS_PER_DEVICE;
    let mut v = base.clone();
    v.devices = (0..MAX_DEVICE_KEYS / per)
        .map(|d| device(d, d * per..(d + 1) * per))
        .collect();
    assert_eq!(check_view(&v), Ok(()));
    v.devices
        .push(device(9999, MAX_DEVICE_KEYS..MAX_DEVICE_KEYS + 1));
    assert_eq!(
        check_view(&v),
        Err(ObjectFault::Malformed("keys of the cluster"))
    );
}

// REQ: CLD-922 — the default status names no view and is not a valid frame by accident.
#[test]
fn cld_922_an_empty_status_is_malformed() {
    let b = crate::proto::Body::CloudViewStatus(CloudViewStatus::default());
    assert!(crate::cloud::check_cloud_frame(&b).is_err());
}

// REQ: CLD-921 (§2.4, §3, CLU-004) — a node that did not list the groups ignores and counts their
// frames and stays up; a malformed one closes the tunnel, as every malformed control frame does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_921_frames_of_a_group_not_listed_are_ignored() {
    use crate::cloud::{DeviceKeyResult, ListBlobRequest};
    use crate::proto::{Body, frame};
    let mut f = Fixture::new().await;
    let (_conn, mut ctl, _) = up(&mut f).await;
    let ask = ListBlobRequest {
        request_id: vec![7; 16],
        generation: 1,
        epoch: 0,
        seq: 1,
        source_sha256: vec![3; 32],
    };
    let status = CloudViewStatus {
        result: "view_none".into(),
        ..Default::default()
    };
    let keys = DeviceKeyResult {
        request_id: vec![8; 16],
        result: "keys_recorded".into(),
        ..Default::default()
    };
    // REQ: CLD-926 — the same for `hosted-certs-v1`.
    let chain = crate::hosted::CertChain {
        request_id: vec![9; 16],
        status: crate::hosted::status::PENDING.into(),
        ..Default::default()
    };
    for b in [
        Body::ListBlobRequest(ask.clone()),
        Body::CloudViewStatus(status),
        Body::DeviceKeyResult(keys),
        Body::CertChain(chain),
    ] {
        ctl.send(&frame(b)).await;
    }
    let m = &f.tunnel.status.metrics;
    until("four frames counted as ignored", || {
        Metrics::get(&m.frames_ignored) == 4
    })
    .await;
    assert_eq!(state(&f), State::Up);
    let mut bad = ask;
    bad.source_sha256.pop();
    ctl.send(&frame(Body::ListBlobRequest(bad))).await;
    let c = until_close(&mut ctl).await.expect("a Close");
    assert_eq!(c.reason, "protocol_error");
}

// REQ: CLD-921 (§3) — an older broker's hello names no feature: the tunnel comes up and the status
// says that nothing is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_921_an_older_broker_serves_nothing() {
    let mut f = Fixture::new().await;
    let (_conn, _ctl, _) = up(&mut f).await;
    let s = f.tunnel.status.snapshot();
    assert!(s.broker_features.is_empty());
    assert_eq!(s.view_revision, 0);
}

// REQ: CLD-921, CLD-922 (§3, §6.4) — what a newer broker's hello names reaches the status while the
// tunnel is up, and is gone when the tunnel is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_921_a_newer_brokers_features_reach_the_status() {
    use crate::proto::{Body, frame};
    let mut f = Fixture::new().await;
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    next_hello(&mut ctl).await;
    let h = BrokerHello {
        features: vec!["cloud-view-v1".into(), "later-v9".into()],
        view_revision: 2,
        ..broker_hello()
    };
    ctl.send(&frame(Body::BrokerHello(h))).await;
    let status = Arc::clone(&f.tunnel.status);
    until("the features in the status", || {
        let s = status.snapshot();
        s.broker_features == ["cloud-view-v1", "later-v9"] && s.view_revision == 2
    })
    .await;
    assert_eq!(state(&f), State::Up);
    drop(ctl);
    drop(conn);
    until("the end of the tunnel", || {
        status.snapshot().state != State::Up && status.snapshot().broker_features.is_empty()
    })
    .await;
}
