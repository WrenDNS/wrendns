// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, DSC-901 (T31.10a) - the CMDB companion's display hint and the device's owner:
//! one hint per registry device, 404 for an ID no device holds, the table bounded by the registry,
//! stale after 7 days, hashed at privacy level 1 with the owner, the display-name order, and the
//! hints carried to the members in the node-managed blob, which an older build skips.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use wrendns_api::auth;

use super::*;
use crate::credential_tests::{Harness, harness_with};

const UID: &str = "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const UID2: &str = "ci_00000000000000000000000000000002";

fn node(extra: &str) -> Harness {
    harness_with(
        extra,
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        auth::Settings::default(),
    )
}

fn req(h: &Harness, method: &str, uri: &str, body: Option<&Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {}", h.bearer))
        .header("content-type", "application/json")
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    b.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap()
}

async fn send(h: &Harness, r: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(r).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// Makes a device through the API and returns its registry ID.
async fn device(h: &Harness, name: &str, ip: &str, owner: Option<&str>) -> String {
    let mut body = json!({ "match": [ip] });
    if let Some(o) = owner {
        body["owner"] = json!(o);
    }
    let (s, v) = send(
        h,
        req(h, "PUT", &format!("/api/v1/clients/{name}"), Some(&body)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["after"]["id"].as_str().unwrap().to_owned()
}

async fn hint(h: &Harness, id: &str, body: &Value) -> (StatusCode, Value) {
    send(
        h,
        req(
            h,
            "PUT",
            &format!("/api/v1/clients/{id}/cmdb-hint"),
            Some(body),
        ),
    )
    .await
}

async fn clients(h: &Harness) -> Vec<Value> {
    let (s, v) = send(h, req(h, "GET", "/api/v1/clients", None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["items"].as_array().unwrap().clone()
}

fn named<'a>(items: &'a [Value], name: &str) -> &'a Value {
    items.iter().find(|c| c["name"] == name).unwrap()
}

/// REQ: DSC-919 (ADR-1118 point 2) - the display-name order: the configured name, then the hint,
/// then the inventory's ranked name; a blank one is no name.
#[test]
fn dsc_919_the_display_name_order() {
    assert_eq!(
        display_name(Some("Den TV"), Some("Sony KD-55"), Some("android-1")),
        Some(("Den TV", NameFrom::Configured))
    );
    assert_eq!(
        display_name(None, Some("Sony KD-55"), Some("android-1")),
        Some(("Sony KD-55", NameFrom::Hint))
    );
    assert_eq!(
        display_name(Some(" "), None, Some("android-1")),
        Some(("android-1", NameFrom::Inventory))
    );
    assert_eq!(display_name(None, Some(""), None), None);
}

/// REQ: DSC-919 (T31.10a AC 2) - a hint for an ID no configured device holds is 404 (a name is not
/// an ID either); a hint for a device replaces its last one; the hint table never holds a hint for
/// a device that is gone, so it never exceeds the registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_hint_for_an_unknown_id_is_404_and_the_hints_follow_the_registry() {
    let h = node("");
    let printer = device(&h, "printer", "192.0.2.30", None).await;
    let tv = device(&h, "tv", "192.0.2.31", None).await;
    for missing in ["dev_ffffffffffffffffffffffffffffffff", "printer", "ci_x"] {
        let (s, v) = hint(&h, missing, &json!({ "uid": UID, "name": "Printer" })).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{missing}: {v}");
    }
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 0);
    // A bad body is refused before anything is stored.
    for bad in [
        json!({ "uid": "dev_0123456789abcdef0123456789abcdef", "name": "Printer" }),
        json!({ "uid": UID, "name": "" }),
        json!({ "uid": UID, "name": "n".repeat(65) }),
        json!({ "uid": UID, "name": "Printer", "class": "laptop" }),
        json!({ "uid": UID, "name": "Printer", "groups": ["kids"] }),
    ] {
        let (s, v) = hint(&h, &printer, &bad).await;
        assert!(s.is_client_error(), "{bad}: {s} {v}");
    }
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 0);
    let (s, v) = hint(
        &h,
        &printer,
        &json!({ "uid": UID, "name": "Office printer", "class": "printer" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["id"], printer.as_str());
    assert_eq!(v["after"]["name"], "Office printer");
    assert!(v.get("before").is_none(), "{v}");
    // A second hint for the same device replaces it: one per entry.
    let (s, v) = hint(&h, &printer, &json!({ "uid": UID2, "name": "Printer 2" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["before"]["name"], "Office printer");
    assert_eq!(v["after"]["uid"], UID2);
    let (s, _) = hint(&h, &tv, &json!({ "uid": UID, "name": "Den TV" })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 2);
    // The device list shows each beside its configured name.
    let items = clients(&h).await;
    assert_eq!(named(&items, "printer")["cmdbHint"]["name"], "Printer 2");
    assert_eq!(named(&items, "printer")["cmdbHint"]["stale"], false);
    assert_eq!(named(&items, "tv")["cmdbHint"]["uid"], UID);
    // The TV goes: its hint is not shown, the next write drops it, and so does a reload's prune.
    let (s, v) = send(&h, req(&h, "DELETE", "/api/v1/clients/tv", None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(named_none(&clients(&h).await, "tv"));
    let (s, v) = hint(&h, &tv, &json!({ "uid": UID, "name": "Den TV" })).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let (s, _) = hint(&h, &printer, &json!({ "uid": UID2, "name": "Printer 2" })).await;
    assert_eq!(s, StatusCode::OK);
    let rows = h.auth.state().managed(KIND).unwrap();
    assert_eq!(
        rows.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
        [printer.as_str()]
    );
    // A row left by a device that is gone (a file entry taken out) is dropped by the prune.
    h.auth
        .state()
        .put_managed(
            KIND,
            "dev_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            &json!({ "uid": UID, "name": "Gone", "at": 1 }).to_string(),
            None,
            None,
            1,
            "a test",
        )
        .unwrap();
    assert!(prune_in(h.auth.state(), &h.src.config.load()));
    assert!(!prune_in(h.auth.state(), &h.src.config.load()));
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 1);
}

fn named_none(items: &[Value], name: &str) -> bool {
    items.iter().all(|c| c["name"] != name)
}

/// REQ: DSC-919, DSC-901 (T31.10a AC 1) - a hint changes nothing a query, a match or a group
/// reads: the configuration in force carries no hint value, and the device keeps its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_919_a_hint_reaches_no_configuration() {
    let h = node("");
    let id = device(&h, "tablet", "192.0.2.40", None).await;
    let before = serde_json::to_string(&**h.src.config.load()).unwrap();
    let (s, _) = hint(
        &h,
        &id,
        &json!({ "uid": UID, "name": "zz-hint-name", "class": "tablet" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let after = serde_json::to_string(&**h.src.config.load()).unwrap();
    assert!(!after.contains("zz-hint-name"), "{after}");
    assert!(!after.contains(UID));
    assert_eq!(before, after);
    let items = clients(&h).await;
    assert_eq!(named(&items, "tablet")["name"], "tablet");
}

/// REQ: DSC-919 (T31.10a AC 3) - the owner: kept when a write leaves it out, removed by an empty
/// string, and at privacy level 1 hashed like names (in the list, a change and the hint's name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names)] // the request helpers' (status, value) pairs
#[allow(clippy::too_many_lines)] // one device through each privacy case
async fn dsc_919_owner_is_kept_and_hashed_at_privacy_level_1() {
    let h = node("");
    let id = device(&h, "laptop", "192.0.2.50", Some(" Alex Example ")).await;
    let items = clients(&h).await;
    assert_eq!(named(&items, "laptop")["owner"], "Alex Example");
    assert!(named(&items, "laptop").get("ownerHidden").is_none());
    // A write without `owner` keeps it.
    let (s, v) = send(
        &h,
        req(
            &h,
            "PUT",
            &format!("/api/v1/clients/{id}"),
            Some(&json!({ "match": ["192.0.2.51"] })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["owner"], "Alex Example");
    let (s, _) = hint(&h, &id, &json!({ "uid": UID, "name": "Alex's laptop" })).await;
    assert_eq!(s, StatusCode::OK);
    // Privacy level 1: the owner and the hint's name are hashed labels.
    let mut cfg = (**h.src.config.load()).clone();
    cfg.telemetry.qlog.privacy_level = 1;
    h.src.config.store(std::sync::Arc::new(cfg));
    // And in the files, so a write's reload keeps the level.
    let mut files = (**h.src.file_config.load()).clone();
    files.telemetry.qlog.privacy_level = 1;
    h.src.file_config.store(std::sync::Arc::new(files));
    let items = clients(&h).await;
    let l = named(&items, "laptop");
    let shown = l["owner"].as_str().unwrap();
    assert_ne!(shown, "Alex Example");
    assert!(!shown.contains("Alex"), "{shown}");
    assert_eq!(
        shown,
        crate::api_backend::hashed_label(crate::api_backend::OWNER_FIELD, "Alex Example")
    );
    assert_eq!(l["ownerHidden"], true);
    assert_ne!(l["cmdbHint"]["name"], "Alex's laptop");
    assert_eq!(l["cmdbHint"]["nameHidden"], true);
    let (_, v) = send(&h, req(&h, "GET", &format!("/api/v1/clients/{id}"), None)).await;
    assert_eq!(v["owner"], shown);
    // A form at level 1 leaves `owner` out: the stored owner stays as it was.
    let (s, v) = send(
        &h,
        req(
            &h,
            "PUT",
            &format!("/api/v1/clients/{id}"),
            Some(&json!({ "match": ["192.0.2.51"], "kind": "laptop" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["owner"], shown, "the change shows it hashed too");
    let stored = h.src.config.load();
    let c = stored
        .client
        .iter()
        .find(|c| c.name.as_str() == "laptop")
        .unwrap();
    assert_eq!(c.owner.as_deref(), Some("Alex Example"));
    // REQ: DSC-919 (review of T31.10a) - a script that reads the device and writes it back whole
    // sends the hashed label as `owner`: the stored owner stays as it was.
    let (_, read) = send(&h, req(&h, "GET", &format!("/api/v1/clients/{id}"), None)).await;
    let echo = json!({
        "match": read["match"],
        "groups": read["groups"],
        "kind": read["kind"],
        "owner": read["owner"],
    });
    let (s, v) = send(
        &h,
        req(&h, "PUT", &format!("/api/v1/clients/{id}"), Some(&echo)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["owner"], shown, "{v}");
    let stored = h.src.config.load();
    let c = stored
        .client
        .iter()
        .find(|c| c.name.as_str() == "laptop")
        .unwrap();
    assert_eq!(c.owner.as_deref(), Some("Alex Example"));
    // REQ: DSC-919 (review of T31.10a) - each field is hashed apart: a hint named like the owner
    // does not show the owner's label, so one field cannot test a guess at another.
    let (s, v) = hint(&h, &id, &json!({ "uid": UID, "name": "Alex Example" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_ne!(v["after"]["name"], shown, "{v}");
    assert_eq!(v["after"]["nameHidden"], true, "{v}");
    // An empty string removes it.
    let (s, v) = send(
        &h,
        req(
            &h,
            "PUT",
            &format!("/api/v1/clients/{id}"),
            Some(&json!({ "match": ["192.0.2.51"], "owner": "" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["after"].get("owner").is_none(), "{v}");
    // Too long: refused with the field named.
    let (s, v) = send(
        &h,
        req(
            &h,
            "PUT",
            &format!("/api/v1/clients/{id}"),
            Some(&json!({ "match": ["192.0.2.51"], "owner": "o".repeat(129) })),
        ),
    )
    .await;
    assert!(s.is_client_error(), "{v}");
    assert!(v.to_string().contains("owner"), "{v}");
    // REQ: DSC-015 (review of T31.10a) - hidden and text-direction characters are refused, and
    // the device keeps no owner.
    for bad in [
        "Alex\u{202e}elpmaxE",
        "Al\u{200b}ex",
        "\u{2066}Alex\u{2069}",
    ] {
        let (s, v) = send(
            &h,
            req(
                &h,
                "PUT",
                &format!("/api/v1/clients/{id}"),
                Some(&json!({ "match": ["192.0.2.51"], "owner": bad })),
            ),
        )
        .await;
        assert!(s.is_client_error(), "{bad:?}: {v}");
        assert!(v.to_string().contains("owner"), "{v}");
    }
    let (_, v) = send(&h, req(&h, "GET", &format!("/api/v1/clients/{id}"), None)).await;
    assert!(v.get("owner").is_none(), "{v}");
}

/// REQ: DSC-919 (review of T31.10a) - the same text hashes to a different label in each field.
#[test]
fn dsc_919_labels_are_hashed_per_field() {
    let owner = crate::api_backend::hashed_label(crate::api_backend::OWNER_FIELD, "Alex Example");
    let hinted = crate::api_backend::hashed_label(LABEL_FIELD, "Alex Example");
    assert_ne!(owner, hinted);
    assert_eq!(
        owner,
        crate::api_backend::hashed_label(crate::api_backend::OWNER_FIELD, "Alex Example")
    );
    assert!(owner.starts_with('h') && owner.len() == 17, "{owner}");
}

/// REQ: DSC-919 (review of T31.10a; ADR-1118 note (n)(1)) - a hint confirmed again unchanged
/// within a day stores nothing (no new version, so no reload); a changed one, or the same one a
/// day later, is stored.
#[test]
fn dsc_919_an_unchanged_hint_is_not_stored_again_within_a_day() {
    let state = State::in_memory().unwrap();
    let cfg = crate::credential_tests::config(
        "[[client]]\nname = \"nas\"\nmatch = [\"192.0.2.10\"]\nid = \"dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
    );
    let w = CmdbHintWrite {
        id: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        uid: UID.to_owned(),
        name: "NAS".to_owned(),
        class: Some("server".to_owned()),
        by: "a test".to_owned(),
        role: None,
        agent: None,
    };
    let t0 = 1_800_000_000;
    let first = write(&state, &cfg, &w, 0, t0).unwrap();
    assert!(first.changed);
    let again = write(&state, &cfg, &w, 0, t0 + 3_600).unwrap();
    assert!(!again.changed);
    assert_eq!(again.version, first.version);
    assert_eq!(again.after.at, t0);
    assert_eq!(state.config_version().unwrap(), first.version);
    let renamed = CmdbHintWrite {
        name: "NAS 2".to_owned(),
        ..w.clone()
    };
    let changed = write(&state, &cfg, &renamed, 0, t0 + 3_601).unwrap();
    assert!(changed.changed);
    assert!(changed.version > first.version);
    let back = write(&state, &cfg, &w, 0, t0 + 3_602).unwrap();
    assert!(back.changed);
    let later = write(&state, &cfg, &w, 0, t0 + 3_602 + REFRESH_AFTER_SECS).unwrap();
    assert!(later.changed);
    assert_eq!(later.after.at, t0 + 3_602 + REFRESH_AFTER_SECS);
}

/// REQ: DSC-919 (ADR-1118 point 2) - a hint older than 7 days is shown marked stale, and is never
/// removed by time.
#[test]
fn dsc_919_a_hint_is_stale_after_7_days_and_kept() {
    let state = State::in_memory().unwrap();
    let cfg = crate::credential_tests::config(
        "[[client]]\nname = \"nas\"\nmatch = [\"192.0.2.10\"]\nid = \"dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
    );
    let id = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let w = CmdbHintWrite {
        id: id.to_owned(),
        uid: UID.to_owned(),
        name: "NAS".to_owned(),
        class: Some("server".to_owned()),
        by: "a test".to_owned(),
        role: None,
        agent: None,
    };
    let t0 = 1_800_000_000;
    let out = write(&state, &cfg, &w, 0, t0).unwrap();
    assert!(!out.after.stale);
    let fresh = display(Some(&state), &cfg, true, 0, t0 + STALE_AFTER_SECS);
    assert!(!fresh["nas"].stale);
    let old = display(Some(&state), &cfg, true, 0, t0 + STALE_AFTER_SECS + 1);
    assert!(old["nas"].stale);
    assert_eq!(old["nas"].name, "NAS");
    // Years later it is still there.
    assert!(!prune_in(&state, &cfg));
    let later = display(Some(&state), &cfg, true, 0, t0 + 10 * 365 * 86_400);
    assert!(later["nas"].stale);
    // A stored row that does not read as a hint (a damaged or newer one) is not shown.
    state
        .put_managed(
            KIND,
            id,
            r#"{"uid":"bad","name":"x","at":1}"#,
            None,
            None,
            1,
            "t",
        )
        .unwrap();
    assert!(display(Some(&state), &cfg, true, 0, t0).is_empty());
}

/// REQ: DSC-919, CLU-010 (T31.10a) - the hints travel to the members in the node-managed blob
/// (a member shows them from the blob it applied), an older build skips the kind, and while a
/// member does not know `owner` no device carries one in the shared configuration or the blob.
#[test]
fn dsc_919_hints_reach_members_and_an_older_build_skips_them() {
    let id = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let rows = vec![
        (
            crate::managed::CLIENT.to_owned(),
            "laptop".to_owned(),
            json!({ "name": "laptop", "match": ["192.0.2.20"], "id": id, "owner": "Alex Example" })
                .to_string(),
        ),
        (
            KIND.to_owned(),
            id.to_owned(),
            json!({ "uid": UID, "name": "Alex's laptop", "class": "computer", "at": 5 })
                .to_string(),
        ),
    ];
    let full = crate::node_managed::encode(&rows);
    let new = crate::node_managed::parse(&full).unwrap();
    let hints = of_entries(&new);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].0, id);
    assert_eq!(hints[0].1.name, "Alex's laptop");
    // An older build (no `cmdb_hint`) skips the entry and reads the rest.
    let older: Vec<&str> = crate::node_managed::KINDS
        .iter()
        .copied()
        .filter(|k| *k != KIND)
        .collect();
    let old = crate::node_managed::parse_kinds(&full, &older).unwrap();
    assert!(old.iter().all(|e| e.kind != KIND));
    // Held back from a member that does not know `owner`: no `client` row carries it, the hint
    // stays, and the row still parses as a device.
    let held = crate::client_ids::strip_owners_blob(&full);
    let shared = crate::node_managed::parse_shared(&held).unwrap().unwrap();
    let laptop = shared
        .iter()
        .find(|e| e.kind == crate::managed::CLIENT)
        .unwrap();
    assert!(laptop.body.get("owner").is_none(), "{laptop:?}");
    assert_eq!(laptop.body["id"], id);
    let _: wrendns_config::ClientConfig = serde_json::from_value(laptop.body.clone()).unwrap();
    // An older build skips the held owner (an unknown kind); a newer replica promoted meanwhile
    // puts it back on the device's row when it adopts the rows.
    assert!(
        crate::node_managed::parse_kinds(&held, &older)
            .unwrap()
            .iter()
            .all(|e| e.kind != crate::node_managed::OWNER_HELD && e.kind != KIND)
    );
    let adopted = crate::node_managed::fold_owners(shared);
    assert!(
        adopted
            .iter()
            .all(|e| e.kind != crate::node_managed::OWNER_HELD)
    );
    let laptop = adopted
        .iter()
        .find(|e| e.kind == crate::managed::CLIENT)
        .unwrap();
    assert_eq!(laptop.body["owner"], "Alex Example");
    assert_eq!(
        of_entries(&crate::node_managed::parse(&held).unwrap()).len(),
        1
    );
    // The shared configuration: every `owner` out.
    let cfg = crate::credential_tests::config(
        "[[client]]\nname = \"laptop\"\nmatch = [\"192.0.2.20\"]\nowner = \"Alex Example\"\n",
    );
    let mut part = wrendns_config::shared::shared_part(&cfg);
    assert!(part.to_string().contains("Alex Example"));
    crate::client_ids::strip_owners(&mut part);
    assert!(!part.to_string().contains("Alex Example"), "{part}");
    // A blob that is not a document is returned as it was.
    assert_eq!(
        crate::client_ids::strip_owners_blob(b"nope"),
        b"nope".to_vec()
    );
}

/// REQ: DSC-919, API-014 (review of T31.10a) - a hint forwarded by a member is checked again
/// on the primary (`forward::apply_cmdb_hint` hands it to this write as it came): an unclean or
/// over-long name, a bad uid, a name for an ID, no role, a viewer, an agent without
/// `cmdb:writeback` or with a group, and a forged writer are refused, and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // one table of refused writes
async fn dsc_919_a_forwarded_hint_is_checked_again_on_the_primary() {
    use wrendns_api::auth::Role;
    use wrendns_api::cmdb_hint_api::CmdbHintAgent;
    let h = crate::credential_tests::harness(
        "[[client]]\nname = \"printer\"\nmatch = [\"192.0.2.70\"]\nid = \"dev_abababababababababababababababab\"\n",
    );
    let local: wrendns_api::Shared = std::sync::Arc::new(crate::api_backend::ApiBackend {
        src: std::sync::Arc::clone(&h.src),
    });
    let ok = CmdbHintWrite {
        id: "dev_abababababababababababababababab".into(),
        uid: "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0".into(),
        name: "Office printer".into(),
        class: Some("printer".into()),
        by: "agent:cmdb (owner: root)".into(),
        role: Some(Role::Operator),
        agent: Some(CmdbHintAgent {
            scopes: ["cmdb:writeback".to_owned()].into(),
            group: None,
        }),
    };
    let forged: Vec<(&str, CmdbHintWrite)> = vec![
        (
            "an over-long name",
            CmdbHintWrite {
                name: "n".repeat(10_000),
                ..ok.clone()
            },
        ),
        (
            "an unclean name",
            CmdbHintWrite {
                name: "Office\u{202e}\u{0007}printer".into(),
                ..ok.clone()
            },
        ),
        (
            "a bad uid",
            CmdbHintWrite {
                uid: "anything".into(),
                ..ok.clone()
            },
        ),
        (
            "a bad class",
            CmdbHintWrite {
                class: Some("laptop".into()),
                ..ok.clone()
            },
        ),
        (
            "a name for an ID",
            CmdbHintWrite {
                id: "printer".into(),
                ..ok.clone()
            },
        ),
        (
            "no role",
            CmdbHintWrite {
                role: None,
                ..ok.clone()
            },
        ),
        (
            "a viewer",
            CmdbHintWrite {
                role: Some(Role::Viewer),
                ..ok.clone()
            },
        ),
        (
            "no scope",
            CmdbHintWrite {
                agent: Some(CmdbHintAgent {
                    scopes: ["config:write:*".to_owned()].into(),
                    group: None,
                }),
                ..ok.clone()
            },
        ),
        (
            "a group",
            CmdbHintWrite {
                agent: Some(CmdbHintAgent {
                    scopes: ["cmdb:writeback".to_owned()].into(),
                    group: Some("kids".into()),
                }),
                ..ok.clone()
            },
        ),
        (
            "a forged writer",
            CmdbHintWrite {
                by: "root\nsomeone else".into(),
                ..ok.clone()
            },
        ),
    ];
    for (why, w) in forged {
        let a = local.write_cmdb_hint(w).await;
        assert!(a.is_err(), "{why}: {a:?}");
    }
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 0);
    // The same write, well formed, is stored.
    let a = local.write_cmdb_hint(ok).await;
    assert!(a.is_ok(), "{a:?}");
    assert_eq!(h.auth.state().managed(KIND).unwrap().len(), 1);
}
