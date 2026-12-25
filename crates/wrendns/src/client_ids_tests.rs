// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, API-909 (T42.1) - the registry ID on `[[client]]`: minted once on the upgrade that
//! adds it (a device CI's id taken verbatim from an existing `cmdb.db`), kept through a rename, a
//! MAC change, a group change and the removal of `cmdb.db`, answered by `GET /api/v1/clients/{id}`
//! by ID and by name, and carried to older members without the field.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use wrendns_api::auth;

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
    crate::cmdb::device_ids::seed(dir, DEVICE_CI, Some(NIC_CI), MAC_CI);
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
    // A device added to the file after the upgrade, whose MAC selects a device CI too.
    crate::cmdb::device_ids::seed(
        &dir,
        "ci_00000000000000000000000000000abc",
        None,
        "aa:bb:cc:00:00:03",
    );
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
    // A new device named like an ID is refused; a path of an ID no device holds finds nothing
    // (third review of T42.1).
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/new",
            &json!({ "name": "dev_11111111111111111111111111111111", "match": ["192.0.2.99"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/dev_11111111111111111111111111111111",
            &json!({ "match": ["192.0.2.99"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // The removal of `cmdb.db` (here one the upgrade read): the ID stays.
    let file = h.src.file_config.load_full();
    let dir = Path::new(file.node.data_dir.as_str()).to_path_buf();
    cmdb_with_device(&dir);
    let before = ids(&crate::replication::effective(&file));
    std::fs::remove_file(dir.join("cmdb.db")).unwrap();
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
/// another device holds. A file's `id` line that holds the map's ID for another device (pasted
/// into the wrong entry) leaves that device without an ID and its map entry as it was, so removing
/// the mistaken line gives the ID back (review of T42.1).
#[test]
fn dsc_919_no_two_devices_share_an_id() {
    let mut cfg = crate::credential_tests::config(FILE_DEVICES);
    let id = "dev_0123456789abcdef0123456789abcdef".to_owned();
    cfg.client[1].id = Some(SafeString::new(&id).unwrap());
    let map = [("tv".to_owned(), id.clone())];
    overlay(&mut cfg, &map);
    assert!(cfg.client[0].id.is_none(), "the ID is the nas's");
    let p = plan(&cfg, &[], &map, &[], None);
    assert!(p.puts.is_empty(), "the map's entry is kept: {p:?}");
    assert!(p.removes.is_empty(), "{p:?}");
    assert_eq!(p.held, vec![("tv".to_owned(), id.clone())]);
    // The mistaken line removed: the map's ID is the tv's again.
    cfg.client[1].id = None;
    overlay(&mut cfg, &map);
    assert_eq!(cfg.client[0].id.as_deref(), Some(id.as_str()));
    // A CI id another device holds is not taken.
    let mut cfg = crate::credential_tests::config(FILE_DEVICES);
    cfg.client[1].id = Some(SafeString::new(&id).unwrap());
    let look = |_: &str| Some(id.clone());
    let p = plan(&cfg, &[], &[], &[], Some(&look));
    assert_eq!(p.puts.len(), 1, "{p:?}");
    let got: Value = serde_json::from_str(&p.puts[0].2).unwrap();
    assert_ne!(
        got["id"],
        id.as_str(),
        "a CI id another device holds is not taken"
    );
}

/// The stored `client` row named `name`, as JSON.
fn stored_row(h: &Harness, name: &str) -> Option<Value> {
    h.auth
        .state()
        .managed(crate::managed::CLIENT)
        .unwrap()
        .into_iter()
        .find(|m| m.name == name)
        .map(|m| serde_json::from_str(&m.body).unwrap())
}

/// REQ: DSC-919 (review of T42.1) - a file's device that shadows a stored device of the same name
/// (the files win) gets its ID in the map, taken from the shadowed row, and the stored row is left
/// as it is: one stable ID, and the configuration version moves at most once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_file_device_shadowing_a_stored_one_keeps_one_id() {
    let x = "dev_cccccccccccccccccccccccccccccccc";
    let h = node("[[client]]\nname = \"tv\"\nmatch = [\"192.0.2.30\"]\n");
    let row = json!({ "name": "tv", "match": ["192.0.2.31"], "groups": ["default"], "id": x });
    h.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "tv",
            &row.to_string(),
            None,
            None,
            1,
            "a test",
        )
        .unwrap();
    let file = h.src.file_config.load_full();
    let version = h.auth.state().config_version().unwrap();
    let first = crate::replication::effective(&file);
    let tv = first
        .client
        .iter()
        .find(|c| c.name.as_str() == "tv")
        .unwrap();
    assert_eq!(tv.match_keys[0].as_str(), "192.0.2.30", "the file's device");
    assert_eq!(tv.id.as_deref(), Some(x), "the shadowed row's ID, kept");
    let second = crate::replication::effective(&file);
    assert_eq!(ids(&second), ids(&first));
    assert_eq!(
        stored_row(&h, "tv"),
        Some(row),
        "the stored row is unchanged"
    );
    assert!(
        h.auth.state().config_version().unwrap() <= version + 1,
        "the version moved at most once"
    );
}

/// REQ: DSC-919 (second review of T42.1) - a file's device that is identical to the stored device it
/// shadows is still the file's: which device is in force is decided by where it comes from, never
/// by comparing them. With and without an ID in the stored row, the device in force has one ID
/// from the first build on, the same on every later build, and the stored row is never written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_an_identical_file_device_shadowing_a_stored_one_keeps_one_id() {
    let x = "dev_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    for stored_id in [Some(x), None] {
        let h =
            node("[[client]]\nname = \"tv\"\nmatch = [\"192.0.2.31\"]\ngroups = [\"default\"]\n");
        let mut row = json!({ "name": "tv", "match": ["192.0.2.31"], "groups": ["default"] });
        if let Some(id) = stored_id {
            row["id"] = json!(id);
        }
        h.auth
            .state()
            .put_managed(
                crate::managed::CLIENT,
                "tv",
                &row.to_string(),
                None,
                None,
                1,
                "a test",
            )
            .unwrap();
        let file = h.src.file_config.load_full();
        let first = ids(&crate::replication::effective(&file));
        let got = first["tv"].clone();
        assert!(
            got.as_deref().is_some_and(is_device_id),
            "the device in force has an ID ({stored_id:?}): {first:?}"
        );
        if let Some(id) = stored_id {
            assert_eq!(got.as_deref(), Some(id), "the shadowed row's ID, kept");
        }
        let version = h.auth.state().config_version().unwrap();
        for _ in 0..2 {
            assert_eq!(ids(&crate::replication::effective(&file)), first);
        }
        assert_eq!(
            h.auth.state().config_version().unwrap(),
            version,
            "settled ({stored_id:?})"
        );
        assert_eq!(
            stored_row(&h, "tv"),
            Some(row),
            "the stored row is unchanged"
        );
    }
    // An `id` line on the identical file entry: the file's ID is in force, the row keeps its own.
    let y = "dev_ffffffffffffffffffffffffffffffff";
    let h = node(&format!(
        "[[client]]\nname = \"tv\"\nmatch = [\"192.0.2.31\"]\ngroups = [\"default\"]\nid = \"{y}\"\n"
    ));
    let row = json!({ "name": "tv", "match": ["192.0.2.31"], "groups": ["default"], "id": x });
    h.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            "tv",
            &row.to_string(),
            None,
            None,
            1,
            "a test",
        )
        .unwrap();
    let file = h.src.file_config.load_full();
    assert_eq!(
        ids(&crate::replication::effective(&file))["tv"].as_deref(),
        Some(y)
    );
    assert_eq!(
        stored_row(&h, "tv"),
        Some(row),
        "the stored row is unchanged"
    );
}

/// Puts `file` in force as a reload does on the node that takes the writes (the IDs settled), and
/// returns what `GET /api/v1/clients` then says of each device: `(id, idFromNodeMap)`.
async fn reload_with(h: &Harness, file: Config) -> BTreeMap<String, (Option<String>, bool)> {
    let cfg = crate::replication::effective(&file);
    h.src.file_config.store(Arc::new(file));
    h.src.config.store(Arc::new(cfg));
    let (s, v) = send(h, get(h, "/api/v1/clients")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let list = v
        .as_array()
        .or_else(|| v["items"].as_array())
        .unwrap_or_else(|| panic!("{v}"));
    list.iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_owned(),
                (
                    c["id"].as_str().map(str::to_owned),
                    c["idFromNodeMap"].as_bool().unwrap_or(false),
                ),
            )
        })
        .collect()
}

/// REQ: DSC-919 (second review of T42.1) - the steps `docs/running.md` gives an administrator to
/// rename a file's device and keep its ID: the Devices tab offers the `id` line for a device whose
/// ID is the node's; it is added to the entry, then the entry is renamed. The device keeps the ID
/// under its new name, and a new entry under the old name later is a new device with an ID of its
/// own (not left without one). The same when the rename and the new entry come in one edit, and
/// when the line and the rename come in one edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_the_documented_rename_keeps_the_id_and_frees_the_name() {
    for steps in 0..3 {
        let h = node(FILE_DEVICES);
        let file = (*h.src.file_config.load_full()).clone();
        let start = reload_with(&h, file.clone()).await;
        // The Devices tab: the ID is the node's, and the line to add is `id = "<id>"`.
        let (x, from_map) = start["tv"].clone();
        let x = x.unwrap_or_else(|| panic!("{start:?}"));
        assert!(from_map, "the line is offered: {start:?}");
        let line = format!("id = \"{x}\"");
        let with_line = |mut f: Config| {
            let entry: ClientConfig =
                toml::from_str(&format!("name = \"tv\"\nmatch = [\"{MAC_CI}\"]\n{line}\n"))
                    .unwrap();
            f.client[0] = entry;
            f
        };
        let renamed = |mut f: Config| {
            f.client[0].name = SafeString::new("old tv").unwrap();
            f
        };
        let new_tv = |mut f: Config| {
            f.client.push(
                toml::from_str::<ClientConfig>("name = \"tv\"\nmatch = [\"192.0.2.80\"]").unwrap(),
            );
            f
        };
        let last = match steps {
            // The line added (a reload), then the rename (a reload), then a new `tv` later.
            0 => {
                let got = reload_with(&h, with_line(file.clone())).await;
                assert_eq!(got["tv"], (Some(x.clone()), false), "{got:?}");
                let got = reload_with(&h, renamed(with_line(file.clone()))).await;
                assert_eq!(got["old tv"].0.as_deref(), Some(x.as_str()), "{got:?}");
                reload_with(&h, new_tv(renamed(with_line(file.clone())))).await
            }
            // The line added, then the rename and the new `tv` in one edit.
            1 => {
                reload_with(&h, with_line(file.clone())).await;
                reload_with(&h, new_tv(renamed(with_line(file.clone())))).await
            }
            // The line and the rename in one edit, then a new `tv`.
            _ => {
                let got = reload_with(&h, renamed(with_line(file.clone()))).await;
                assert_eq!(got["old tv"].0.as_deref(), Some(x.as_str()), "{got:?}");
                reload_with(&h, new_tv(renamed(with_line(file.clone())))).await
            }
        };
        assert_eq!(
            last["old tv"].0.as_deref(),
            Some(x.as_str()),
            "{steps}: {last:?}"
        );
        let tv = last["tv"].0.clone();
        assert!(
            tv.as_deref().is_some_and(|i| is_device_id(i) && i != x),
            "{steps}: the new `tv` is a new device with its own ID: {last:?}"
        );
        // Stable from then on.
        let again = reload_with(&h, new_tv(renamed(with_line(file.clone())))).await;
        assert_eq!(again, last, "{steps}");
    }
}

/// REQ: DSC-919 (third review of T42.1) - the `id` line the Devices tab offers, added to the entry
/// and later taken out again (a revert of the file, an older copy of it): the device has its old
/// ID back, not a new one, the Devices tab offers the line again, and it then stays settled. A
/// wrong paste of that line into another entry, after that, still leaves the ID to its device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_removing_the_id_line_gives_the_old_id_back() {
    let h = node(FILE_DEVICES);
    let file = (*h.src.file_config.load_full()).clone();
    let start = reload_with(&h, file.clone()).await;
    let x = start["tv"].0.clone().unwrap_or_else(|| panic!("{start:?}"));
    let mut with_line = file.clone();
    with_line.client[0].id = Some(SafeString::new(&x).unwrap());
    let got = reload_with(&h, with_line).await;
    assert_eq!(got["tv"], (Some(x.clone()), false), "{got:?}");
    // The line taken out again.
    let got = reload_with(&h, file.clone()).await;
    assert_eq!(
        got["tv"],
        (Some(x.clone()), true),
        "the old ID, back: {got:?}"
    );
    let version = h.auth.state().config_version().unwrap();
    assert_eq!(reload_with(&h, file.clone()).await, got);
    assert_eq!(h.auth.state().config_version().unwrap(), version, "settled");
    // The line pasted into the wrong entry, then removed: the ID is the tv's again.
    let mut wrong = file.clone();
    wrong.client[1].id = Some(SafeString::new(&x).unwrap());
    let got = reload_with(&h, wrong).await;
    assert_eq!(got["tv"].0, None, "{got:?}");
    let got = reload_with(&h, file.clone()).await;
    assert_eq!(got["tv"].0.as_deref(), Some(x.as_str()), "{got:?}");
}

/// REQ: DSC-919 (second review of T42.1) - the server builds its configuration before it holds the
/// data directory (no minting then, as for a command-line load); once it holds it, every device
/// gets its ID before anything is served: on an upgrade's start, and on a node's very first start,
/// before it has a state database.
#[test]
fn dsc_919_the_first_start_mints_before_serving() {
    for fresh in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut file = crate::credential_tests::config(FILE_DEVICES);
        file.node.data_dir = SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let db = dir.path().join("state.db");
        if !fresh {
            drop(State::open(&db).unwrap());
        }
        // `run()`: the build before the lock.
        let before_lock = crate::replication::with_device_ids(&file, false);
        assert!(before_lock.client.iter().all(|c| c.id.is_none()));
        assert_eq!(
            db.is_file(),
            !fresh,
            "the build before the lock writes nothing"
        );
        // The lock taken: the build the server serves.
        let served = crate::replication::ids_at_start(&file, before_lock, true);
        let got = ids(&served);
        assert!(
            got.values().all(|i| i.as_deref().is_some_and(is_device_id)),
            "fresh {fresh}: {got:?}"
        );
        // A later build (a reload) agrees.
        assert_eq!(ids(&crate::replication::with_device_ids(&file, true)), got);
        // A process without the lock creates nothing.
        let other = tempfile::tempdir().unwrap();
        let mut f2 = file.clone();
        f2.node.data_dir = SafeString::new(other.path().to_str().unwrap()).unwrap();
        let cfg = crate::replication::with_device_ids(&f2, false);
        let cfg = crate::replication::ids_at_start(&f2, cfg, false);
        assert!(cfg.client.iter().all(|c| c.id.is_none()));
        assert!(!other.path().join("state.db").exists());
    }
}

/// REQ: DSC-919 (second review of T42.1) - a minter whose configuration was built before another
/// writer stored the IDs writes nothing, and says the configuration must be built again: its build
/// lacks IDs the store holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_minter_that_lost_the_race_asks_for_a_rebuild() {
    let h = node(FILE_DEVICES);
    store_old_api_device(&h);
    let file = h.src.file_config.load_full();
    let stale = crate::replication::with_device_ids(&file, false);
    let st = h.auth.state();
    let dir = Path::new(file.node.data_dir.as_str());
    assert!(mint_in(st, &stale, dir));
    let version = st.config_version().unwrap();
    assert!(
        mint_in(st, &stale, dir),
        "the stale build lacks the stored IDs: build again"
    );
    assert_eq!(st.config_version().unwrap(), version, "nothing written");
    let fresh = crate::replication::with_device_ids(&file, false);
    assert!(
        !mint_in(st, &fresh, dir),
        "a build with them: nothing to do"
    );
}

/// REQ: DSC-919 (review of T42.1) - a stored device without an ID, whose ID the map holds (a
/// promoted primary seeded the entry while an older member held the IDs out), takes it into its
/// row, and the map entry goes: a later file device of the same name, after the stored one is
/// deleted, never gets the deleted device's ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_stored_device_takes_its_id_out_of_the_map() {
    let x = "dev_dddddddddddddddddddddddddddddddd";
    let h = node("");
    store_old_api_device(&h);
    let st = h.auth.state();
    st.put_managed(
        KIND,
        "laptop",
        &json!({ "id": x }).to_string(),
        None,
        None,
        1,
        "a test",
    )
    .unwrap();
    let file = h.src.file_config.load_full();
    let cfg = crate::replication::effective(&file);
    assert_eq!(ids(&cfg)["laptop"].as_deref(), Some(x));
    assert_eq!(stored_row(&h, "laptop").unwrap()["id"], x, "in its row");
    assert!(
        map_of(st).is_empty(),
        "the map holds only the files' devices"
    );
    // The stored device deleted, a file's device of the same name added.
    st.delete_managed(crate::managed::CLIENT, "laptop", None)
        .unwrap();
    let mut later = (*file).clone();
    later.client.push(
        toml::from_str::<ClientConfig>("name = \"laptop\"\nmatch = [\"192.0.2.40\"]").unwrap(),
    );
    let got = ids(&crate::replication::effective(&later));
    assert!(
        got["laptop"].as_deref().is_some_and(|i| i != x),
        "a new device, a new ID: {got:?}"
    );
}

/// REQ: DSC-919 (review of T42.1) - minting on a configuration built before another writer stored
/// IDs keeps the stored ones: the second minter writes nothing and replaces no ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_minting_twice_on_one_build_keeps_the_first_ids() {
    let h = node(FILE_DEVICES);
    store_old_api_device(&h);
    let file = h.src.file_config.load_full();
    // The build both minters started from: no device has an ID yet.
    let stale = crate::replication::with_device_ids(&file, false);
    assert!(
        stale.client.iter().all(|c| c.id.is_none()),
        "{:?}",
        ids(&stale)
    );
    let st = h.auth.state();
    let dir = Path::new(file.node.data_dir.as_str());
    assert!(mint_in(st, &stale, dir), "the first minter stores the IDs");
    let laptop = stored_row(&h, "laptop").unwrap()["id"].clone();
    let map = map_of(st);
    let version = st.config_version().unwrap();
    // It writes nothing, and asks for a build with the stored IDs (second review of T42.1).
    assert!(mint_in(st, &stale, dir), "the second asks for a rebuild");
    assert_eq!(st.config_version().unwrap(), version);
    assert_eq!(stored_row(&h, "laptop").unwrap()["id"], laptop);
    assert_eq!(map_of(st), map);
}

/// REQ: DSC-919 (review of T42.1) - a load that does not mint (a command-line command, which does
/// not hold the data directory) applies the stored IDs and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_load_that_does_not_mint_writes_nothing() {
    let h = node(FILE_DEVICES);
    store_old_api_device(&h);
    let file = h.src.file_config.load_full();
    let st = h.auth.state();
    let version = st.config_version().unwrap();
    let read = crate::replication::with_device_ids(&file, false);
    assert!(read.client.iter().all(|c| c.id.is_none()));
    assert_eq!(st.config_version().unwrap(), version, "nothing written");
    let minted = ids(&crate::replication::with_device_ids(&file, true));
    assert_eq!(
        ids(&crate::replication::with_device_ids(&file, false)),
        minted
    );
}

/// REQ: DSC-919 (review of T42.1) - a dry run of a new device previews no ID (the stored write
/// mints it), and a new device's name of an ID's form is refused by the profile editor and skipped
/// by the Pi-hole import, as `PUT /clients/{id}` refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_no_previewed_id_and_no_name_of_an_ids_form() {
    let h = node("[[group]]\nname = \"kids\"\n");
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tablet?dryRun=true",
            &json!({ "match": ["192.0.2.50"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], false, "{v}");
    assert!(v["after"].get("id").is_none(), "{v}");
    let like_id = "dev_22222222222222222222222222222222";
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/groups/kids/sources",
            &json!({ "devices": [{ "name": like_id, "match": ["192.0.2.51"] }] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(stored_row(&h, like_id).is_none());
    let state = Arc::clone(h.auth.state());
    let file = crate::api_backend::plan_files(&h.src);
    let wire = crate::pihole_import::wire_for_test(&format!(
        "[[client]]\nname = \"{like_id}\"\nmatch = [\"192.0.2.52\"]\n"
    ));
    let p = crate::pihole_import::build(&file, &state, wire, None, 1, "admin").unwrap();
    let item = p.items.iter().find(|i| i.name == like_id).unwrap();
    assert_eq!(item.action, "skip", "{item:?}");
    assert!(p.writes.iter().all(|w| w.name != like_id));
}

/// REQ: DSC-919, API-909 (review of T42.1) - a write addressed by ID goes to the device that holds
/// the ID when the write is applied, not to the device the entry node's older name now names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_write_by_id_follows_the_id() {
    use wrendns_api::Backend as _;
    let h = node("");
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tv",
            &json!({ "match": ["192.0.2.60"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let first_id = v["after"]["id"].as_str().unwrap().to_owned();
    // Renamed, and another device now has the old name.
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tv",
            &json!({ "name": "old tv", "match": ["192.0.2.60"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tv",
            &json!({ "match": ["192.0.2.61"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let other_id = v["after"]["id"].as_str().unwrap().to_owned();
    assert_ne!(first_id, other_id);
    // A delete the entry node resolved before the rename: the name it carries is `tv`.
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    let delete_by = |id: &str| wrendns_api::ClientWrite {
        name: "tv".to_owned(),
        input: None,
        dry_run: false,
        expect: None,
        by: "admin via node-b".to_owned(),
        simulate: None,
        origin: None,
        id: Some(id.to_owned()),
        role: None,
        role_name: None,
    };
    backend.write_client(delete_by(&first_id)).await.unwrap();
    assert!(stored_row(&h, "old tv").is_none(), "the ID's device went");
    assert_eq!(
        stored_row(&h, "tv").unwrap()["id"],
        other_id.as_str(),
        "the other stayed"
    );
    // An ID no device holds: 404.
    let err = backend
        .write_client(delete_by(&first_id))
        .await
        .unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::NotFound, "{err:?}");
}

/// REQ: DSC-919, API-909 (second review of T42.1) - a write forwarded by an entry node that did not
/// know the ID yet carries the ID as its name too: the applying node finds the device by the ID;
/// when none holds it, the write finds nothing (404), unless a device is named exactly like the
/// segment (third review of T42.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_write_by_an_id_the_entry_node_did_not_know() {
    use wrendns_api::Backend as _;
    let h = node("[[group]]\nname = \"kids\"\n");
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tv",
            &json!({ "match": ["192.0.2.90"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["after"]["id"].as_str().unwrap().to_owned();
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    let write =
        |id: &str, input: Option<wrendns_api::model::ClientInput>| wrendns_api::ClientWrite {
            name: id.to_owned(),
            input,
            dry_run: false,
            expect: None,
            by: "admin via node-b".to_owned(),
            simulate: None,
            origin: None,
            id: Some(id.to_owned()),
            role: None,
            role_name: None,
        };
    let input: wrendns_api::model::ClientInput =
        serde_json::from_value(json!({ "match": ["192.0.2.90"], "groups": ["kids"] })).unwrap();
    let out = backend
        .write_client(write(&id, Some(input.clone())))
        .await
        .unwrap();
    assert_eq!(out.after.as_ref().unwrap().name, "tv");
    assert_eq!(stored_row(&h, "tv").unwrap()["groups"], json!(["kids"]));
    let unknown = "dev_33333333333333333333333333333333";
    let err = backend
        .write_client(write(unknown, Some(input)))
        .await
        .unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::NotFound, "{err:?}");
    // With a name in the body too: no device is made under an ID no device holds.
    let named: wrendns_api::model::ClientInput =
        serde_json::from_value(json!({ "name": "ghost", "match": ["192.0.2.91"] })).unwrap();
    let err = backend
        .write_client(write(unknown, Some(named)))
        .await
        .unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::NotFound, "{err:?}");
    assert!(stored_row(&h, "ghost").is_none());
    let err = backend
        .write_client(write(unknown, None))
        .await
        .unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::NotFound, "{err:?}");
    backend.write_client(write(&id, None)).await.unwrap();
    assert!(stored_row(&h, "tv").is_none());
}

fn delete(h: &Harness, uri: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri(uri)
        .header("authorization", format!("Bearer {}", h.bearer))
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(Body::empty())
        .unwrap()
}

/// REQ: DSC-919, API-909 (third review of T42.1) - an ID is given by the node, never chosen by a
/// caller: `PUT` and `DELETE` addressed by an ID no device holds answer 404 and make no device,
/// with or without a name in the body, also for the ID of a device deleted before. A device named
/// exactly like the segment (stored by an older build) is still written by that name, and a new
/// device whose name has an ID's form is still refused (400).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_write_by_an_id_no_device_holds_makes_no_device() {
    let h = node("");
    let unknown = "dev_44444444444444444444444444444444";
    for body in [
        json!({ "name": "ghost", "match": ["192.0.2.92"] }),
        json!({ "match": ["192.0.2.92"] }),
    ] {
        let (s, v) = send(&h, put(&h, &format!("/api/v1/clients/{unknown}"), &body)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{body}: {v}");
    }
    assert!(stored_row(&h, "ghost").is_none());
    assert!(stored_row(&h, unknown).is_none());
    let (s, v) = send(&h, delete(&h, &format!("/api/v1/clients/{unknown}"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // A deleted device's ID, kept by a script, with a full replace: 404, and no `tv` again.
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tv",
            &json!({ "match": ["192.0.2.93"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["after"]["id"].as_str().unwrap().to_owned();
    let (s, v) = send(&h, delete(&h, &format!("/api/v1/clients/{id}"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = send(
        &h,
        put(
            &h,
            &format!("/api/v1/clients/{id}"),
            &json!({ "name": "tv", "match": ["192.0.2.93"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    assert!(stored_row(&h, "tv").is_none());
    // A new device whose name has an ID's form: 400.
    let (s, v) = send(
        &h,
        put(
            &h,
            "/api/v1/clients/tablet",
            &json!({ "name": unknown, "match": ["192.0.2.94"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(stored_row(&h, unknown).is_none());
    // A device an older build stored under a name of an ID's form is still written by that name.
    let like_id = "dev_55555555555555555555555555555555";
    h.auth
        .state()
        .put_managed(
            crate::managed::CLIENT,
            like_id,
            &json!({ "name": like_id, "match": ["192.0.2.95"], "groups": ["default"] }).to_string(),
            None,
            None,
            1,
            "an older build",
        )
        .unwrap();
    let file = h.src.file_config.load_full();
    h.src
        .config
        .store(Arc::new(crate::replication::effective(&file)));
    let (s, v) = send(
        &h,
        put(
            &h,
            &format!("/api/v1/clients/{like_id}"),
            &json!({ "match": ["192.0.2.96"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        stored_row(&h, like_id).unwrap()["match"],
        json!(["192.0.2.96"])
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
    let held = crate::node_managed::strip_ids(&full, &[]);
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
    assert_eq!(
        crate::node_managed::strip_ids(b"nope", &[]),
        b"nope".to_vec()
    );
}

/// REQ: DSC-919, CLU-010 (review of T42.1) - a file's device with an `id` line, held out of the
/// shared configuration for an older member, reaches a member that knows the IDs through the blob:
/// it has no stored row and no map entry to carry it otherwise.
#[test]
fn dsc_919_a_file_devices_own_id_reaches_members() {
    let x = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let primary = crate::credential_tests::config(&format!(
        "[[client]]\nname = \"tv\"\nmatch = [\"192.0.2.70\"]\nid = \"{x}\"\n"
    ));
    let mut part = wrendns_config::shared::shared_part(&primary);
    let out = strip_shared(&mut part);
    assert!(!part.to_string().contains(x), "{part}");
    assert_eq!(out, vec![("tv".to_owned(), x.to_owned())]);
    // The primary's blob: no rows at all for the device.
    let held = crate::node_managed::strip_ids(&crate::node_managed::encode(&[]), &out);
    // An aware member: the shared configuration without the `id`, the blob's entry put back.
    let mut member =
        crate::credential_tests::config("[[client]]\nname = \"tv\"\nmatch = [\"192.0.2.70\"]\n");
    crate::node_managed::overlay_blob(&mut member, &held);
    assert_eq!(member.client[0].id.as_deref(), Some(x));
}

/// REQ: DSC-919 (ADR-1190) - a primary that has not taken over the rows of the version it inherited,
/// or cannot use that version, gives a file's device no new ID; once it can, the device has the ID
/// the cluster gave it. At the start and at a reload.
#[test]
fn dsc_919_a_primary_that_fell_back_gives_no_new_id() {
    use wrendns_cluster::sync::{BlobStore, ClusterManifest, blob_ref};
    const KEPT: &str = "dev_0000000000000000000000000000000a";
    let dir = tempfile::tempdir().unwrap();
    let mut file = crate::credential_tests::config(FILE_DEVICES);
    file.node.data_dir = SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let name = file.client[0].name.to_string();
    wrendns_cluster::node::Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "lab",
    )
    .unwrap();
    let st = State::open(&dir.path().join("state.db")).unwrap();
    let conf = serde_json::to_vec(&wrendns_config::shared::shared_part(&file)).unwrap();
    let rows = {
        let other = tempfile::tempdir().unwrap();
        let s = State::open(&other.path().join("state.db")).unwrap();
        s.put_managed(
            KIND,
            &name,
            &format!("{{\"id\":\"{KEPT}\"}}"),
            None,
            None,
            1,
            "t",
        )
        .unwrap();
        crate::node_managed::export(&s)
    };
    let (conf_ref, rows_ref) = (
        blob_ref("config.json", &conf),
        blob_ref(crate::node_managed::BLOB, &rows),
    );
    let m = ClusterManifest {
        seq: 1,
        config: conf_ref.clone(),
        node_managed: Some(rows_ref.clone()),
        ..ClusterManifest::default()
    };
    std::fs::write(
        wrendns_cluster::node::dir_of(dir.path()).join(crate::replication::APPLIED),
        serde_json::to_vec(&m).unwrap(),
    )
    .unwrap();
    // The CMDB's hints go by the ID too: one of the device, and one of a device that is gone.
    let gone = "dev_0000000000000000000000000000000b";
    for id in [KEPT, gone] {
        st.put_managed("cmdb_hint", id, "{}", None, None, 1, "t")
            .unwrap();
    }
    let hints = || -> Vec<String> {
        let rows = st.managed("cmdb_hint").unwrap();
        rows.into_iter().map(|m| m.name).collect()
    };
    let builds_without_an_id = |why: &str| {
        let first = crate::replication::with_device_ids(&file, false);
        let first = crate::replication::ids_at_start(&file, first, true);
        let later = crate::replication::with_device_ids(&file, true);
        for cfg in [first, later] {
            assert!(cfg.client.iter().any(|c| c.name.as_str() == name), "{why}");
            assert!(cfg.client.iter().all(|c| c.id.is_none()), "{why}");
        }
        assert!(st.managed(KIND).unwrap().is_empty(), "{why}");
        assert_eq!(hints(), [KEPT, gone], "{why}");
    };
    builds_without_an_id("the version cannot be read");
    let store = BlobStore::open(dir.path()).unwrap();
    store.put(&conf_ref, &conf).unwrap();
    builds_without_an_id("the rows are not here yet");
    store.put(&rows_ref, &rows).unwrap();
    let cfg = crate::replication::with_device_ids(&file, true);
    assert_eq!(ids(&cfg)[&name].as_deref(), Some(KEPT));
    assert!(
        cfg.client.iter().all(|c| c.id.is_some()),
        "the others get one now"
    );
    assert_eq!(hints(), [KEPT]);
}

/// REQ: DSC-919 (ADR-1190) - stored IDs that cannot be read are not taken for none.
#[test]
fn dsc_919_unreadable_ids_are_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let st = State::open(&db).unwrap();
    let cfg = crate::credential_tests::config(FILE_DEVICES);
    st.put_managed(KIND, "x", "{}", None, None, 1, "t").unwrap();
    let raw = rusqlite::Connection::open(&db).unwrap();
    raw.execute(
        "UPDATE managed SET body = x'ff' WHERE kind = 'client_id'",
        [],
    )
    .unwrap();
    assert!(st.managed(KIND).is_err());
    assert!(!mint_in(&st, &cfg, dir.path()));
    raw.execute("DELETE FROM managed WHERE kind = 'client_id'", [])
        .unwrap();
    assert_eq!(st.managed(KIND).unwrap().len(), 0);
    assert!(mint_in(&st, &cfg, dir.path()));
}
