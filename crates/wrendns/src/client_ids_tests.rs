// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, API-909 (T42.1) - the registry ID on `[[client]]`: minted once on the upgrade that
//! adds it (a device CI's id taken verbatim from an existing `cmdb.db`), kept through a rename, a
//! MAC change, a group change and the removal of `cmdb.db`, answered by `GET /api/v1/clients/{id}`
//! by ID and by name, and carried to older members without the field.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_store::cmdb::{CiRow, CmdbDb};

use super::*;
use crate::credential_tests::{Harness, harness_with};

const MAC_CI: &str = "aa:bb:cc:00:00:01";
const MAC_OTHER: &str = "aa:bb:cc:00:00:02";
const DEVICE_CI: &str = "ci_0123456789abcdef0123456789abcdef";
const NIC_CI: &str = "ci_ffffffffffffffffffffffffffff0001";

fn node(extra: &str) -> Harness {
    harness_with(
        extra,
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        auth::Settings::default(),
    )
}

fn get(h: &Harness, uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {}", h.bearer))
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::empty())
        .unwrap()
}

fn put(h: &Harness, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .header("authorization", format!("Bearer {}", h.bearer))
        .header("content-type", "application/json")
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(req).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// The devices' IDs in `cfg`, by name.
fn ids(cfg: &Config) -> BTreeMap<String, Option<String>> {
    cfg.client
        .iter()
        .map(|c| (c.name.to_string(), c.id.as_ref().map(ToString::to_string)))
        .collect()
}

/// A `cmdb.db` in `dir` whose device CI owns the interface that holds `MAC_CI`.
fn cmdb_with_device(dir: &Path) {
    let db = CmdbDb::open(&dir.join(wrendns_store::cmdb::FILE_NAME)).unwrap();
    db.write(|ops| {
        ops.ci_put(&CiRow {
            id: DEVICE_CI.to_owned(),
            ty: "device".to_owned(),
            kind: None,
            name: Some("tv".to_owned()),
            parent: None,
            flags: 0,
            first_seen: 1,
        })?;
        ops.ci_put(&CiRow {
            id: NIC_CI.to_owned(),
            ty: "interface".to_owned(),
            kind: Some("nic".to_owned()),
            name: Some(MAC_CI.to_owned()),
            parent: Some(DEVICE_CI.to_owned()),
            flags: 0,
            first_seen: 1,
        })?;
        ops.key_add("mac", MAC_CI, NIC_CI)
    })
    .unwrap();
}

/// Two devices in the file (a MAC and an address) and one stored by an older build (no `id`).
const FILE_DEVICES: &str = r#"
[[client]]
name = "tv"
match = ["aa:bb:cc:00:00:01"]
[[client]]
name = "nas"
match = ["192.0.2.10"]
"#;

fn store_old_api_device(h: &Harness) {
    h.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "laptop",
            r#"{"name":"laptop","match":["aa:bb:cc:00:00:02"],"groups":["default"]}"#,
            None,
            None,
            1,
            "an older build",
        )
        .unwrap();
}

/// REQ: DSC-919 - an upgrade gives every configured device an ID (a file's device through the
/// node's map, a stored device in its row), and a second start changes none: the same IDs, and no
/// new configuration version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_id_is_minted_once() {
    let h = node(FILE_DEVICES);
    store_old_api_device(&h);
    let file = h.src.file_config.load_full();
    let first = crate::replication::effective(&file);
    let got = ids(&first);
    assert_eq!(got.len(), 3, "{got:?}");
    for (name, id) in &got {
        let id = id.as_deref().unwrap_or_else(|| panic!("{name} has no ID"));
        assert!(
            id.starts_with("dev_") && is_device_id(id),
            "{name}: {id} (no cmdb.db: every ID is new)"
        );
    }
    let distinct: HashSet<_> = got.values().collect();
    assert_eq!(distinct.len(), 3, "three devices, three IDs");
    // Where they are kept: the stored device's row, the file's devices in the map.
    let st = h.auth.state();
    let row = st.managed(crate::managed::CLIENT).unwrap();
    let body: Value = serde_json::from_str(&row[0].body).unwrap();
    assert_eq!(body["id"].as_str(), got["laptop"].as_deref());
    let map: BTreeMap<String, String> = map_of(st).into_iter().collect();
    assert_eq!(map.len(), 2, "{map:?}");
    assert_eq!(map.get("tv").map(String::as_str), got["tv"].as_deref());
    assert!(!map.contains_key("laptop"));
    // The second start.
    let version = st.config_version().unwrap();
    let second = crate::replication::effective(&file);
    assert_eq!(ids(&second), got);
    assert_eq!(st.config_version().unwrap(), version, "nothing written");
    // The configuration validates with them.
    assert!(wrendns_config::validate_config(&second).is_ok());
}

/// REQ: DSC-919 - an upgrade with a `cmdb.db` gives the device whose MAC matcher selects a device
/// CI that CI's id verbatim and every other device a `dev_` ID; a second start changes none, and a
/// device added afterwards gets a `dev_` ID even when its MAC selects a device CI.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_id_migration_keeps_the_ci_id() {
    let h = node(FILE_DEVICES);
    store_old_api_device(&h);
    let file = h.src.file_config.load_full();
    let dir = Path::new(file.node.data_dir.as_str()).to_path_buf();
    cmdb_with_device(&dir);
    let first = ids(&crate::replication::effective(&file));
    assert_eq!(first["tv"].as_deref(), Some(DEVICE_CI), "{first:?}");
    assert!(
        first["nas"]
            .as_deref()
            .is_some_and(|i| i.starts_with("dev_"))
    );
    assert!(
        first["laptop"]
            .as_deref()
            .is_some_and(|i| i.starts_with("dev_")),
        "its MAC is no CI's: {first:?}"
    );
    let version = h.auth.state().config_version().unwrap();
    assert_eq!(ids(&crate::replication::effective(&file)), first);
    assert_eq!(h.auth.state().config_version().unwrap(), version);
    // A device added to the file after the upgrade, whose MAC selects the same kind of CI.
    let db = CmdbDb::open(&dir.join(wrendns_store::cmdb::FILE_NAME)).unwrap();
    db.write(|ops| {
        ops.ci_put(&CiRow {
            id: "ci_00000000000000000000000000000abc".to_owned(),
            ty: "device".to_owned(),
            kind: None,
            name: None,
            parent: None,
            flags: 0,
            first_seen: 1,
        })?;
        ops.key_add(
            "mac",
            "aa:bb:cc:00:00:03",
            "ci_00000000000000000000000000000abc",
        )
    })
    .unwrap();
    let mut later = (*file).clone();
    later.client.push(
        toml::from_str::<ClientConfig>("name = \"printer\"\nmatch = [\"aa:bb:cc:00:00:03\"]")
            .unwrap(),
    );
    let got = ids(&crate::replication::effective(&later));
    assert!(
        got["printer"]
            .as_deref()
            .is_some_and(|i| i.starts_with("dev_")),
        "CI ids are read on the upgrade only: {got:?}"
    );
    assert_eq!(got["tv"], first["tv"]);
}

/// REQ: DSC-919 - the ID survives a rename through the API (by name and by ID), a MAC change, a
/// group change and the removal of `cmdb.db`; and `GET /api/v1/clients/{id}` answers by ID and by
/// name with the same device (AC 4).
#[allow(clippy::too_many_lines)] // one device through every change
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_id_survives_a_rename() {
    let h = node(
        r#"
[[group]]
name = "kids"
"#,
    );
    let (s, v) = send(
        &h,
        put(&h, "/api/v1/clients/tablet", &json!({ "match": [MAC_CI] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["after"]["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("dev_") && is_device_id(&id), "{id}");
    // By ID and by name: the same device.
    let (s, by_id) = send(&h, get(&h, &format!("/api/v1/clients/{id}"))).await;
    assert_eq!(s, StatusCode::OK, "{by_id}");
    let (s, by_name) = send(&h, get(&h, "/api/v1/clients/tablet")).await;
    assert_eq!(s, StatusCode::OK, "{by_name}");
    assert_eq!(by_id, by_name);
    assert_eq!(by_id["name"], "tablet");
    assert_eq!(by_id["id"], id.as_str());
    // A rename through the path's name.
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tablet",
            &json!({ "name": "kids tablet", "match": [MAC_CI] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["id"], id.as_str(), "a rename keeps the ID");
    // A MAC change and a group change through the path's ID.
    let (s, v) = send(
        &h,
        put(
            &h,
            &format!("/api/v1/clients/{id}"),
            &json!({ "match": [MAC_OTHER], "groups": ["kids"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["name"], "kids tablet", "the ID named the device");
    assert_eq!(v["after"]["id"], id.as_str());
    // A rename through the path's ID.
    let (s, v) = send(
        &h,
        put(
            &h,
            &format!("/api/v1/clients/{id}"),
            &json!({ "name": "old tablet", "match": [MAC_OTHER], "groups": ["kids"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["id"], id.as_str());
    let (s, v) = send(&h, get(&h, &format!("/api/v1/clients/{id}"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["name"], "old tablet");
    assert_eq!(v["match"], json!([MAC_OTHER]));
    assert_eq!(v["groups"], json!(["kids"]));
    // The other `/clients/{id}` paths take the ID as they take the name.
    let (s1, p1) = send(&h, get(&h, &format!("/api/v1/clients/{id}/policy"))).await;
    let (s2, p2) = send(&h, get(&h, "/api/v1/clients/old%20tablet/policy")).await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK), "{p1} {p2}");
    assert_eq!(p1["groups"], p2["groups"]);
    // Nothing by an unknown ID or name.
    let (s, _) = send(
        &h,
        get(&h, "/api/v1/clients/dev_00000000000000000000000000000000"),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = send(&h, get(&h, "/api/v1/clients/nobody")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A new device named like an ID is refused.
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/dev_11111111111111111111111111111111",
            &json!({ "match": ["192.0.2.99"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // The removal of `cmdb.db` (here one the upgrade read): the ID stays.
    let file = h.src.file_config.load_full();
    let dir = Path::new(file.node.data_dir.as_str()).to_path_buf();
    cmdb_with_device(&dir);
    let before = ids(&crate::replication::effective(&file));
    std::fs::remove_file(dir.join(wrendns_store::cmdb::FILE_NAME)).unwrap();
    let after = ids(&crate::replication::effective(&file));
    assert_eq!(after, before);
    assert_eq!(after["old tablet"].as_deref(), Some(id.as_str()));
}

/// REQ: DSC-919 - a rename in the file is a new device (its name has no map entry), and the
/// old name's entry is never given to another device; an `id` written in the file wins over the
/// map, and the device list says which devices take theirs from the map.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_rename_in_the_file_is_a_new_device() {
    let h = node(FILE_DEVICES);
    let file = h.src.file_config.load_full();
    let first = ids(&crate::replication::effective(&file));
    let tv = first["tv"].clone().unwrap();
    let mut renamed = (*file).clone();
    renamed.client[0].name = SafeString::new("living room tv").unwrap();
    let got = ids(&crate::replication::effective(&renamed));
    let new = got["living room tv"].clone().unwrap();
    assert_ne!(new, tv, "a new device");
    // The line the UI offers, copied into the file: the same ID, now the file's.
    let mut kept = (*file).clone();
    kept.client[0].id = Some(SafeString::new(&tv).unwrap());
    let cfg = crate::replication::effective(&kept);
    assert_eq!(ids(&cfg)["tv"].as_deref(), Some(tv.as_str()));
    let map: BTreeMap<String, String> = map_of(h.auth.state()).into_iter().collect();
    let flagged = from_map(&kept, &cfg, &map);
    assert!(!flagged.contains("tv"), "the file has it now");
    assert!(flagged.contains("nas"));
}

/// REQ: DSC-919 - [`overlay`] never gives two devices one ID, and [`plan`] never takes an ID
/// another device holds.
#[test]
fn dsc_919_no_two_devices_share_an_id() {
    let mut cfg = crate::credential_tests::config(FILE_DEVICES);
    let id = "dev_0123456789abcdef0123456789abcdef".to_owned();
    cfg.client[1].id = Some(SafeString::new(&id).unwrap());
    overlay(&mut cfg, &[("tv".to_owned(), id.clone())]);
    assert!(cfg.client[0].id.is_none(), "the ID is the nas's");
    let rows = plan(&cfg, &[], &[("tv".to_owned(), id.clone())], None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "tv");
    let got: Value = serde_json::from_str(&rows[0].2).unwrap();
    assert_ne!(got["id"], id.as_str());
    let look = |_: &str| Some(id.clone());
    let rows = plan(&cfg, &[], &[], Some(&look));
    let got: Value = serde_json::from_str(&rows[0].2).unwrap();
    assert_ne!(
        got["id"],
        id.as_str(),
        "a CI id another device holds is not taken"
    );
}

/// REQ: DSC-919, CLU-010 - while a member does not know the IDs, the shared configuration carries
/// no `id` and the blob carries every device's ID as a `client_id` entry: an older build reads the
/// blob without the kind (N-1), and a member that knows it gives every device its ID back.
#[test]
fn dsc_919_ids_reach_members_and_an_older_build_skips_them() {
    let id_api = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let id_file = "dev_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let rows = vec![
        (
            crate::managed::CLIENT.to_owned(),
            "laptop".to_owned(),
            json!({ "name": "laptop", "match": ["192.0.2.20"], "id": id_api }).to_string(),
        ),
        (
            KIND.to_owned(),
            "nas".to_owned(),
            json!({ "id": id_file }).to_string(),
        ),
    ];
    let full = crate::node_managed::encode(&rows);
    // The node-managed kind travels; an older build (no `client_id`) skips it and reads the rest.
    let new = crate::node_managed::parse(&full).unwrap();
    assert!(new.iter().any(|e| e.kind == KIND && e.name == "nas"));
    let older: Vec<&str> = crate::node_managed::KINDS
        .iter()
        .copied()
        .filter(|k| *k != KIND)
        .collect();
    let old = crate::node_managed::parse_kinds(&full, &older).unwrap();
    assert!(old.iter().all(|e| e.kind != KIND));
    // Held back from an older member: no `id` on any device row, each in its own entry.
    let held = crate::node_managed::strip_ids(&full);
    let shared = crate::node_managed::parse_shared(&held).unwrap().unwrap();
    let laptop = shared
        .iter()
        .find(|e| e.kind == crate::managed::CLIENT)
        .unwrap();
    assert!(laptop.body.get("id").is_none(), "{laptop:?}");
    let entries = crate::node_managed::parse(&held).unwrap();
    let map = map_of_entries(&entries);
    assert!(
        map.contains(&("laptop".to_owned(), id_api.to_owned())),
        "{map:?}"
    );
    assert!(map.contains(&("nas".to_owned(), id_file.to_owned())));
    // An older build's `client` rows parse as the configuration's devices (no unknown field).
    let _: ClientConfig = serde_json::from_value(laptop.body.clone()).unwrap();
    // The shared configuration: every `id` out; a member that knows the kind puts them back.
    let mut cfg = crate::credential_tests::config(
        "[[client]]\nname = \"laptop\"\nmatch = [\"192.0.2.20\"]\nid = \"dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[[client]]\nname = \"nas\"\nmatch = [\"192.0.2.10\"]\n",
    );
    let mut part = wrendns_config::shared::shared_part(&cfg);
    strip_shared(&mut part);
    assert!(!part.to_string().contains(id_api), "{part}");
    cfg.client[0].id = None;
    crate::node_managed::overlay_blob(&mut cfg, &held);
    assert_eq!(cfg.client[0].id.as_deref(), Some(id_api));
    assert_eq!(cfg.client[1].id.as_deref(), Some(id_file));
    // A blob that is not a document is returned as it was.
    assert_eq!(crate::node_managed::strip_ids(b"nope"), b"nope".to_vec());
}
