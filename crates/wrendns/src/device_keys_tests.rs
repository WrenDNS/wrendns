// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923, FLT-006, DNS-901 (T36.8a) - the device keys: storage, rotation, revocation, and what a
//! gated listener makes of them.

use std::net::SocketAddr;
use std::sync::Arc;

use wrendns_net::{ClientId, RequestMeta, Transport as Wire};
use wrendns_policy::ClientTable;

use super::*;
use crate::key_gate::{KeyGate, Verdict, presented};

const TABLET: &str = "dev_00000000000000000000000000000001";
const PHONE: &str = "dev_00000000000000000000000000000002";
const NOW: u64 = 1_800_000_000;

fn config() -> Config {
    let toml = format!(
        "[[group]]\nname = \"kids\"\n\
         [[client]]\nname = \"tablet\"\nid = \"{TABLET}\"\nmatch = [\"192.0.2.7\"]\ngroups = [\"kids\"]\n\
         [[client]]\nname = \"phone\"\nid = \"{PHONE}\"\nmatch = [\"192.0.2.8\", \"id:kids-phone\"]\n"
    );
    toml::from_str(&toml).unwrap()
}

fn state() -> (tempfile::TempDir, State) {
    let d = tempfile::tempdir().unwrap();
    let s = State::open(&d.path().join("state.db")).unwrap();
    (d, s)
}

/// The table a node with `s`'s rows serves from.
fn table(s: &State, cfg: &Config) -> ClientTable {
    let mut cfg = cfg.clone();
    cfg.device_key = keys_of(s);
    ClientTable::from_config(&cfg)
}

fn meta(wire: Wire, id: &str, gated: bool) -> RequestMeta {
    let peer: SocketAddr = "203.0.113.9:40000".parse().unwrap();
    RequestMeta {
        peer,
        local: None,
        transport: wire,
        client_id: ClientId::new(id),
        gated,
    }
}

/// The device a gated stream that presents `id` is answered as (`None`: refused).
fn gated(t: &ClientTable, wire: Wire, id: &str) -> Option<String> {
    let m = meta(wire, id, true);
    let known = presented(&m, t);
    if KeyGate::default().check(&m, known.as_ref(), t) != Verdict::Known {
        return None;
    }
    let who = t.identify_relayed(known.as_ref().map(ClientId::as_str));
    t.client(who).map(|c| c.name.to_string())
}

// REQ: CLD-923 AC 1 - a new DoH key and a new DoT label identify the device on a gated listener, each
// on its own transport only, and a readable ID still does not.
#[test]
fn cld_923_a_new_key_opens_a_gated_listener() {
    let (_d, s) = state();
    let cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let dot = create(&s, &cfg, TABLET, Transport::Dot, NOW, "admin").unwrap();
    assert!(is_key(&doh.value) && is_key(&dot.value));
    assert_ne!(doh.value, dot.value);
    assert_ne!(doh.info.key_id, dot.info.key_id);
    let t = table(&s, &cfg);
    assert_eq!(gated(&t, Wire::Doh, &doh.value).as_deref(), Some("tablet"));
    assert_eq!(gated(&t, Wire::Dot, &dot.value).as_deref(), Some("tablet"));
    assert_eq!(gated(&t, Wire::Doq, &dot.value).as_deref(), Some("tablet"));
    // A label is sent in clear: it does not open the DoH path, nor a DoH key a DoT name.
    assert_eq!(gated(&t, Wire::Doh, &dot.value), None);
    assert_eq!(gated(&t, Wire::Dot, &doh.value), None);
    assert_eq!(gated(&t, Wire::Doh, "kids-phone"), None);
    assert_eq!(gated(&t, Wire::Doh, "abcdefghijklmnopqrstuvwxyz"), None);
    // The key ID and the hash are no keys.
    assert_eq!(gated(&t, Wire::Doh, &doh.info.key_id), None);
    assert!(ClientId::new(&format!("key:{}", doh.info.key_id)).is_none());
}

// REQ: CLD-923 AC 9 (ADR-1177 point 3) - the path is hashed only on a gated or relayed stream.
#[test]
fn cld_923_an_open_listener_does_not_hash() {
    let (_d, s) = state();
    let cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let t = table(&s, &cfg);
    let open = presented(&meta(Wire::Doh, &doh.value, false), &t).unwrap();
    assert_eq!(open.as_str(), doh.value, "left as it came");
    let shut = presented(&meta(Wire::Doh, &doh.value, true), &t).unwrap();
    assert_eq!(shut.as_str(), format!("key:{}", doh.info.key_id));
}

// REQ: CLD-923 AC 2 - what is stored holds no DoH key, no value is in a log line, and a list of keys
// names neither the label nor the hash.
#[test]
fn cld_923_a_key_is_shown_once() {
    let (_d, s) = state();
    let cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let dot = create(&s, &cfg, TABLET, Transport::Dot, NOW, "admin").unwrap();
    let hash = hex(&crate::key_gate::doh_sha256(&doh.value));
    let stored = String::from_utf8(crate::node_managed::export(&s)).unwrap();
    assert!(!stored.contains(&doh.value) && stored.contains(&hash));
    let mut full = cfg.clone();
    full.device_key = keys_of(&s);
    let seen = format!("{doh:?} {dot:?} {:?} {full:?}", list(&s, NOW).unwrap());
    for secret in [&doh.value, &dot.value, &hash] {
        assert!(!seen.contains(secret.as_str()));
    }
    assert!(
        !toml::to_string(&full)
            .unwrap_or_default()
            .contains("device_key")
    );
}

// REQ: CLD-923 AC 3 (ADR-1177 point 4) - both values work until the grace ends, and only the new one
// after it; no write is needed for that.
#[test]
fn cld_923_a_rotation_has_a_grace() {
    let (_d, s) = state();
    let cfg = config();
    let now = wrendns_verdict::unix_now();
    let old = create(&s, &cfg, TABLET, Transport::Doh, now, "admin").unwrap();
    let new = rotate(&s, &cfg, &old.info.key_id, 3600, now, "admin").unwrap();
    assert_eq!(new.info.device, TABLET);
    let t = table(&s, &cfg);
    assert_eq!(gated(&t, Wire::Doh, &old.value).as_deref(), Some("tablet"));
    assert_eq!(gated(&t, Wire::Doh, &new.value).as_deref(), Some("tablet"));
    let h = crate::key_gate::doh_sha256(&old.value);
    assert!(t.key_of_doh(&h, || now + 3599).is_some());
    assert!(t.key_of_doh(&h, || now + 3600).is_none());
    let h = crate::key_gate::doh_sha256(&new.value);
    assert!(t.key_of_doh(&h, || now + 1_000_000).is_some());
    // Not twice, and never longer than the longest grace.
    assert!(matches!(
        rotate(&s, &cfg, &old.info.key_id, 60, now, "admin"),
        Err(KeyError::Rotated)
    ));
    rotate(&s, &cfg, &new.info.key_id, u64::MAX, now, "admin").unwrap();
    let ends = list(&s, now).unwrap().iter().map(|k| k.until).max();
    assert_eq!(ends, Some(now + MAX_GRACE_SECS));
    // Without a grace the old value ends at once.
    let first = create(&s, &cfg, PHONE, Transport::Dot, now, "admin").unwrap();
    let second = rotate(&s, &cfg, &first.info.key_id, 0, now, "admin").unwrap();
    let t = table(&s, &cfg);
    assert_eq!(gated(&t, Wire::Dot, &first.value), None);
    assert_eq!(
        gated(&t, Wire::Dot, &second.value).as_deref(),
        Some("phone")
    );
}

// REQ: CLD-923 AC 4 - a revoked value is refused at once, on this node and on a member that takes the
// blob; its row keeps no value.
#[test]
fn cld_923_a_revoked_key_is_refused_on_every_member() {
    let (_d, s) = state();
    let cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let member = |s: &State| {
        let mut c = cfg.clone();
        crate::node_managed::overlay_blob(&mut c, &crate::node_managed::export(s));
        ClientTable::from_config(&c)
    };
    assert_eq!(
        gated(&member(&s), Wire::Doh, &doh.value).as_deref(),
        Some("tablet")
    );
    revoke(&s, &doh.info.key_id, NOW, "admin").unwrap();
    assert_eq!(gated(&table(&s, &cfg), Wire::Doh, &doh.value), None);
    assert_eq!(gated(&member(&s), Wire::Doh, &doh.value), None);
    let hash = hex(&crate::key_gate::doh_sha256(&doh.value));
    let blob = String::from_utf8(crate::node_managed::export(&s)).unwrap();
    assert!(blob.contains(&doh.info.key_id) && !blob.contains(&hash));
    assert_eq!(list(&s, NOW).unwrap(), Vec::<KeyInfo>::new());
    assert!(matches!(
        revoke(&s, &doh.info.key_id, NOW, "admin"),
        Err(KeyError::NoKey)
    ));
}

// REQ: CLD-923 - a key belongs to the registry ID: a rename keeps it, and it ends with its device.
#[test]
fn cld_923_a_key_goes_by_the_registry_id() {
    let (_d, s) = state();
    let mut cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    assert!(matches!(
        create(&s, &cfg, "tablet", Transport::Doh, NOW, "admin"),
        Err(KeyError::NoDevice)
    ));
    cfg.client[0].name = wrendns_config::SafeString::new("slate").unwrap();
    assert_eq!(
        gated(&table(&s, &cfg), Wire::Doh, &doh.value).as_deref(),
        Some("slate")
    );
    assert!(!tidy(&s, &cfg, true, NOW), "nothing to end");
    cfg.client.remove(0);
    assert_eq!(gated(&table(&s, &cfg), Wire::Doh, &doh.value), None);
    assert!(tidy(&s, &cfg, true, NOW));
    // The device's ID given to a new entry does not bring the key back.
    assert_eq!(gated(&table(&s, &config()), Wire::Doh, &doh.value), None);
}

// REQ: CLD-923 (spec/14 §6.6 "One cap") - at most 8 keys for a device and 1,024 for the cluster.
#[test]
fn cld_923_the_caps_of_the_keys() {
    let (_d, s) = state();
    let cfg = config();
    let mut last = None;
    for _ in 0..MAX_KEYS_PER_DEVICE {
        last = Some(create(&s, &cfg, TABLET, Transport::Dot, NOW, "admin").unwrap());
    }
    let last = last.unwrap().info.key_id;
    let full = |r| matches!(r, Err(KeyError::DeviceFull));
    assert!(full(create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin")));
    // A rotation with a grace holds two keys for a while; one without does not.
    assert!(full(rotate(&s, &cfg, &last, 60, NOW, "admin")));
    rotate(&s, &cfg, &last, 0, NOW, "admin").unwrap();
    let rows: Vec<(String, String)> = (0..MAX_KEYS - MAX_KEYS_PER_DEVICE)
        .map(|i| {
            let (_, mut r, _) = fresh(PHONE, Transport::Doh, NOW).unwrap();
            r.device = format!("dev_{i:032x}");
            (format!("{:032x}", i + 1), r.body())
        })
        .collect();
    let puts: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|(n, b)| (KIND, n.as_str(), b.as_str()))
        .collect();
    s.put_managed_batch(&puts, None, NOW, "test").unwrap();
    assert!(matches!(
        create(&s, &cfg, PHONE, Transport::Doh, NOW, "admin"),
        Err(KeyError::ClusterFull)
    ));
}

// REQ: CLD-923 - the rows of revoked keys are bounded, the oldest go first, and a grace that is over
// leaves one.
#[test]
fn cld_923_the_rows_of_revoked_keys_are_bounded() {
    let (_d, s) = state();
    let cfg = config();
    let (_, row, _) = fresh(TABLET, Transport::Doh, NOW).unwrap();
    let rows_: Vec<(String, String)> = (0..MAX_REVOKED)
        .map(|i| (format!("{i:032x}"), row.ended(NOW + i as u64).body()))
        .collect();
    let puts: Vec<(&str, &str, &str)> = rows_
        .iter()
        .map(|(n, b)| (KIND, n.as_str(), b.as_str()))
        .collect();
    s.put_managed_batch(&puts, None, NOW, "test").unwrap();
    assert!(!tidy(&s, &cfg, true, NOW));
    let k = create(&s, &cfg, TABLET, Transport::Dot, NOW, "admin").unwrap();
    rotate(&s, &cfg, &k.info.key_id, 60, NOW, "admin").unwrap();
    assert!(!tidy(&s, &cfg, true, NOW + 59));
    assert!(tidy(&s, &cfg, true, NOW + 60));
    let left = rows(&s).unwrap();
    assert_eq!(
        left.iter().filter(|(_, r)| r.revoked != 0).count(),
        MAX_REVOKED
    );
    assert!(!left.iter().any(|(id, _)| *id == format!("{:032x}", 0)));
    assert!(
        left.iter()
            .any(|(id, r)| *id == k.info.key_id && r.revoked != 0)
    );
}

// REQ: CLD-923, CLU-004 - a damaged row is no key and stops nothing else.
#[test]
fn cld_923_a_damaged_row_is_skipped() {
    let (_d, s) = state();
    let cfg = config();
    let good = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let id = "00000000000000000000000000000009";
    for (n, b) in [
        (id, "{}".to_owned()),
        (
            "short",
            format!(
                "{{\"device\":\"{TABLET}\",\"transport\":\"dot\",\"value\":\"abcdefghijklmnopqrstuvwxyz\",\"created\":1}}"
            ),
        ),
        (
            "0000000000000000000000000000000a",
            format!(
                "{{\"device\":\"{TABLET}\",\"transport\":\"doh\",\"value\":\"abcdefghijklmnopqrstuvwxyz\",\"created\":1}}"
            ),
        ),
        (
            "0000000000000000000000000000000b",
            format!(
                "{{\"device\":\"{TABLET}\",\"transport\":\"dot\",\"value\":\"kids-tablet\",\"created\":1}}"
            ),
        ),
    ] {
        s.put_managed(KIND, n, &b, None, None, NOW, "test").unwrap();
    }
    assert_eq!(keys_of(&s).len(), 1);
    assert_eq!(
        gated(&table(&s, &cfg), Wire::Doh, &good.value).as_deref(),
        Some("tablet")
    );
}

// REQ: CLD-923 AC 1 - the whole path: a gated DoH query with a device's key is answered under that
// device's name, and one with another key is refused before the body is read.
#[test]
fn cld_923_the_pipeline_answers_a_key() {
    use wrendns_net::QueryHandler as _;
    let (_d, s) = state();
    let mut cfg = config();
    let doh = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    cfg.device_key = keys_of(&s);
    let p = crate::pipeline::tests_support::pipeline_from(&cfg);
    let h = crate::pipeline::Handler(Arc::clone(&p));
    assert!(h.admit(&meta(Wire::Doh, &doh.value, true)));
    assert!(!h.admit(&meta(Wire::Doh, "abcdefghijklmnopqrstuvwxyz", true)));
}

// ---- over the API ------------------------------------------------------------------------------

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};

use crate::credential_tests::{Harness, harness_with};

fn node() -> Harness {
    harness_with(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    )
}

async fn call(h: &Harness, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", h.bearer))
        .header("content-type", "application/json")
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    let request = builder
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap();
    let (status, _, text) = h.send(request).await;
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

// REQ: CLD-923 AC 1, AC 2, AC 3, AC 4 - over the API: a key is made with its value once, listed without
// it, rotated and revoked, and the audit log and the state hold no DoH key.
#[tokio::test(flavor = "multi_thread")]
async fn cld_923_keys_over_the_api() {
    let h = node();
    let (s, v) = call(
        &h,
        "PUT",
        "/api/v1/clients/tablet",
        Some(json!({"match": ["192.0.2.7"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, all) = call(&h, "GET", "/api/v1/clients/tablet", None).await;
    let id = all["id"].as_str().unwrap().to_owned();
    let keys = format!("/api/v1/clients/{id}/keys");
    let (s, plan) = call(
        &h,
        "POST",
        &keys,
        Some(json!({"transport": "doh", "dryRun": true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{plan}");
    assert_eq!(plan["applied"], false);
    assert!(plan.get("value").is_none() && plan.get("key").is_none());
    let (_, none) = call(&h, "GET", &keys, None).await;
    assert_eq!(none["keys"], json!([]));

    let (s, made) = call(&h, "POST", &keys, Some(json!({"transport": "doh"}))).await;
    assert_eq!(s, StatusCode::OK, "{made}");
    let value = made["value"].as_str().unwrap().to_owned();
    let key_id = made["key"]["keyId"].as_str().unwrap().to_owned();
    assert!(is_key(&value));
    let (_, listed) = call(&h, "GET", &keys, None).await;
    assert_eq!(listed["keys"][0]["keyId"], key_id.as_str());
    assert!(!listed.to_string().contains(&value));

    let one = format!("{keys}/{key_id}");
    let (s, new) = call(&h, "POST", &format!("{one}/rotate"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{new}");
    let (s, _) = call(&h, "POST", &format!("{one}/rotate"), Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "in its grace already");
    // A plan fails where the call would.
    let (s, _) = call(
        &h,
        "POST",
        &format!("{one}/rotate"),
        Some(json!({"dryRun": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, two) = call(&h, "GET", &keys, None).await;
    let until = two["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|k| k["until"].as_u64())
        .unwrap();
    let day = wrendns_api::device_keys_api::GRACE_SECS;
    assert!(until.abs_diff(wrendns_verdict::unix_now() + day) < 60);

    // A key of another device is not found under this one.
    let (_, _) = call(
        &h,
        "PUT",
        "/api/v1/clients/phone",
        Some(json!({"match": ["192.0.2.8"]})),
    )
    .await;
    let (_, phone) = call(&h, "GET", "/api/v1/clients/phone", None).await;
    let other = format!(
        "/api/v1/clients/{}/keys/{key_id}",
        phone["id"].as_str().unwrap()
    );
    assert_eq!(
        call(&h, "DELETE", &other, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (s, gone) = call(&h, "DELETE", &one, None).await;
    assert_eq!(s, StatusCode::OK, "{gone}");
    assert_eq!(
        call(&h, "DELETE", &one, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, left) = call(&h, "GET", &keys, None).await;
    assert_eq!(left["keys"].as_array().unwrap().len(), 1);
    assert_eq!(left["keys"][0]["keyId"], new["key"]["keyId"]);

    let (s, audit) = call(&h, "GET", "/api/v1/audit?limit=50", None).await;
    assert_eq!(s, StatusCode::OK, "{audit}");
    let audit = audit.to_string();
    for what in [
        "device_key.create",
        "device_key.rotate",
        "device_key.revoke",
    ] {
        assert!(audit.contains(what), "{what}: {audit}");
    }
    for v in [&value, new["value"].as_str().unwrap()] {
        assert!(!audit.contains(v));
    }
}

// REQ: CLD-923, CLU-013 - a pin to an older version brings no revoked key back: the pinned blob goes
// out with the keys of now, and with nothing else changed.
#[test]
fn cld_923_a_pinned_version_takes_the_keys_of_now() {
    let (_d, s) = state();
    let cfg = config();
    let old = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    s.put_managed("client_id", "lamp", "{\"id\":\"x\"}", None, None, NOW, "t")
        .unwrap();
    let pinned = crate::node_managed::export(&s);
    revoke(&s, &old.info.key_id, NOW, "admin").unwrap();
    let new = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    s.put_managed("client_id", "lamp", "{\"id\":\"y\"}", None, None, NOW, "t")
        .unwrap();
    let now = crate::node_managed::export(&s);
    assert!(
        crate::node_managed::with_rows_of_now(None, &now).is_some(),
        "a version without a blob"
    );
    let bare = crate::node_managed::encode(&[]);
    assert_eq!(
        crate::node_managed::with_rows_of_now(Some(bare.clone()), &bare),
        Some(bare.clone())
    );
    assert_eq!(crate::node_managed::with_rows_of_now(None, &bare), None);
    let out = crate::node_managed::with_rows_of_now(Some(pinned), &now).unwrap();
    let mut c = cfg.clone();
    crate::node_managed::overlay_blob(&mut c, &out);
    let t = ClientTable::from_config(&c);
    assert_eq!(gated(&t, Wire::Doh, &old.value), None);
    assert_eq!(gated(&t, Wire::Doh, &new.value).as_deref(), Some("tablet"));
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("\"x\"") && !text.contains("\"y\""), "{text}");
}

// REQ: CLD-923, CLU-013 - and the pinned primary itself serves with the keys of now: its own table is
// built from the pinned version, whose blob still names the key that was revoked since.
#[test]
fn cld_923_a_pinned_primary_refuses_a_revoked_key() {
    use wrendns_cluster::sync::{BlobStore, ClusterManifest, blob_ref};
    let dir = tempfile::tempdir().unwrap();
    let mut file = config();
    file.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    wrendns_cluster::node::Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let s = State::open(&dir.path().join("state.db")).unwrap();
    let old = create(&s, &file, TABLET, Transport::Doh, NOW, "admin").unwrap();
    let store = BlobStore::open(dir.path()).unwrap();
    let shared = serde_json::to_vec(&wrendns_config::shared::shared_part(&file)).unwrap();
    let managed = crate::node_managed::export(&s);
    let (conf, rows) = (
        blob_ref("config.json", &shared),
        blob_ref(crate::node_managed::BLOB, &managed),
    );
    store.put(&conf, &shared).unwrap();
    store.put(&rows, &managed).unwrap();
    let pin = ClusterManifest {
        config: conf,
        node_managed: Some(rows),
        ..ClusterManifest::default()
    };
    std::fs::write(
        wrendns_cluster::node::dir_of(dir.path()).join(crate::rollout::PINNED),
        serde_json::to_vec(&pin).unwrap(),
    )
    .unwrap();
    let serves = |v: &str| {
        let cfg = crate::replication::effective(&file);
        gated(&ClientTable::from_config(&cfg), Wire::Doh, v)
    };
    assert_eq!(serves(&old.value).as_deref(), Some("tablet"));
    revoke(&s, &old.info.key_id, NOW, "admin").unwrap();
    assert_eq!(serves(&old.value), None);
    let new = create(&s, &file, TABLET, Transport::Doh, NOW, "admin").unwrap();
    assert_eq!(serves(&new.value).as_deref(), Some("tablet"));
}

// ---- when the node ends a key itself (ADR-1179 point 8) -------------------------------------------

/// A standalone node's directory with the device `tablet` made through the API (in the group `kids`,
/// which the file defines) and a DoH key of it, and the node's file.
fn api_device() -> (tempfile::TempDir, State, Config, Made) {
    let (d, s) = state();
    let mut file: Config = toml::from_str("[[group]]\nname = \"kids\"\n").unwrap();
    file.node.data_dir = wrendns_config::SafeString::new(d.path().to_str().unwrap()).unwrap();
    let row = json!({"name": "tablet", "id": TABLET, "match": ["192.0.2.7"], "groups": ["kids"]});
    s.put_managed("client", "tablet", &row.to_string(), None, None, NOW, "t")
        .unwrap();
    let cfg = crate::replication::with_device_ids(&file, true);
    let key = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    (d, s, file, key)
}

/// The device as which the node that builds from `file` answers `value`, as a reload builds it.
fn after_a_build(file: &Config, value: &str) -> Option<String> {
    let cfg = crate::replication::with_device_ids(file, true);
    gated(&ClientTable::from_config(&cfg), Wire::Doh, value)
}

fn keeps_its_value(s: &State, key: &Made) -> bool {
    rows(s)
        .unwrap()
        .iter()
        .any(|(id, r)| *id == key.info.key_id && r.revoked == 0 && !r.value.is_empty())
}

// REQ: CLD-923 (ADR-1179) - a file change that makes the UI's entries unusable hides the device for a
// while. Its key is refused meanwhile, and opens the listener again after the repair.
#[test]
fn cld_923_a_failed_merge_ends_no_key() {
    let (_d, s, file, key) = api_device();
    assert_eq!(after_a_build(&file, &key.value).as_deref(), Some("tablet"));
    let mut broken = file.clone();
    broken.group.clear();
    let built = crate::replication::with_device_ids(&broken, true);
    assert!(built.client.is_empty(), "the build fell back to the file");
    assert_eq!(after_a_build(&broken, &key.value), None);
    assert!(keeps_its_value(&s, &key));
    assert_eq!(after_a_build(&file, &key.value).as_deref(), Some("tablet"));
}

// REQ: CLD-923 (ADR-1179) - so does a stored device that does not read; the build itself is whole.
#[test]
fn cld_923_a_device_row_that_does_not_read_ends_no_key() {
    let (_d, s, file, key) = api_device();
    let good = s.managed("client").unwrap().remove(0).body;
    let put = |b: &str| s.put_managed("client", "tablet", b, None, None, NOW, "t");
    put(&good.replace("[\"192.0.2.7\"]", "7")).unwrap();
    let built = crate::replication::with_device_ids(&file, true);
    assert!(built.client.is_empty(), "the row is skipped");
    assert!(keeps_its_value(&s, &key));
    put(&good).unwrap();
    assert_eq!(after_a_build(&file, &key.value).as_deref(), Some("tablet"));
}

// REQ: CLD-923 (ADR-1179) - a device that was really removed ends its key, and the same device added
// again does not get it back. The grace of a rotation ends in a fallback build too.
#[test]
fn cld_923_a_removed_device_ends_its_key() {
    let (_d, s, file, key) = api_device();
    let row = s.managed("client").unwrap().remove(0).body;
    s.put_and_remove_managed(&[], &[("client", "tablet")], None, NOW, "t", None)
        .unwrap();
    assert_eq!(after_a_build(&file, &key.value), None);
    assert!(!keeps_its_value(&s, &key));
    s.put_managed("client", "tablet", &row, None, None, NOW, "t")
        .unwrap();
    assert_eq!(after_a_build(&file, &key.value), None);

    let cfg = config();
    let old = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    rotate(&s, &cfg, &old.info.key_id, 60, NOW, "admin").unwrap();
    assert!(!tidy(&s, &Config::default(), false, NOW + 59));
    assert!(tidy(&s, &Config::default(), false, NOW + 60));
    assert!(!keeps_its_value(&s, &old));
}

// REQ: CLD-923, DSC-919 (ADR-1179) - a device of a file whose kept ID is not applied (a wrong `id`
// line elsewhere holds it) keeps its key until the file no longer names the device.
#[test]
fn cld_923_a_kept_device_id_keeps_the_key() {
    let (_d, s) = state();
    let mut cfg = config();
    let key = create(&s, &cfg, TABLET, Transport::Doh, NOW, "admin").unwrap();
    s.put_managed(
        "client_id",
        "tablet",
        &format!("{{\"id\":\"{TABLET}\"}}"),
        None,
        None,
        NOW,
        "t",
    )
    .unwrap();
    cfg.client[0].id = None;
    assert!(!tidy(&s, &cfg, true, NOW));
    assert!(keeps_its_value(&s, &key));
    cfg.client.remove(0);
    assert!(tidy(&s, &cfg, true, NOW));
    assert!(!keeps_its_value(&s, &key));
}

// REQ: CLD-923, CLU-015 (ADR-1179) - a primary that cannot use the version it inherited, or has not
// taken over its rows yet, ends no key: `state.db` alone does not show every device then.
#[test]
fn cld_923_a_primary_that_fell_back_ends_no_key() {
    use wrendns_cluster::sync::{BlobStore, ClusterManifest, blob_ref};
    let (d, s) = state();
    let mut file = Config::default();
    file.node.data_dir = wrendns_config::SafeString::new(d.path().to_str().unwrap()).unwrap();
    wrendns_cluster::node::Identity::init(
        d.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let key = create(&s, &config(), TABLET, Transport::Doh, NOW, "admin").unwrap();
    let store = BlobStore::open(d.path()).unwrap();
    // The cluster's version: the device is in it, and the blob of the rows is not on this node.
    let shared = |c: &Config| serde_json::to_vec(&wrendns_config::shared::shared_part(c)).unwrap();
    let apply = |conf: &[u8], rows: Option<&[u8]>, seq: u64| {
        let m = ClusterManifest {
            seq,
            config: blob_ref("config.json", conf),
            node_managed: rows.map(|r| blob_ref(crate::node_managed::BLOB, r)),
            ..ClusterManifest::default()
        };
        std::fs::write(
            wrendns_cluster::node::dir_of(d.path()).join(crate::replication::APPLIED),
            serde_json::to_vec(&m).unwrap(),
        )
        .unwrap();
    };
    let with = shared(&config());
    apply(&with, None, 1);
    assert_eq!(after_a_build(&file, &key.value), None);
    assert!(keeps_its_value(&s, &key), "the version cannot be read");

    let without = shared(&Config::default());
    store
        .put(&blob_ref("config.json", &without), &without)
        .unwrap();
    apply(&without, Some(b"not here"), 2);
    assert_eq!(after_a_build(&file, &key.value), None);
    assert!(keeps_its_value(&s, &key), "the rows are not taken over");

    apply(&without, None, 3);
    assert_eq!(after_a_build(&file, &key.value), None);
    assert!(
        !keeps_its_value(&s, &key),
        "the whole version has no such device"
    );
}
