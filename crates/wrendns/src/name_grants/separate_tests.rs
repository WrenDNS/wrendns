// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-010 (ADR-1243, issue #595) - a companion that is reached at another address than it calls
//! from: it calls from [`HERE`] and is reached at [`AT`].

use super::*;

const AT: &str = "10.20.0.41";
const RECORDS: &str = "/api/v1/name-grants/films-app/records";
const DECIDE: &str = "/api/v1/name-grants/films-app/address";
const APPROVE: &str = "/api/v1/name-grants/approve";

fn behind(seed: u8) -> App {
    let mut app = App::new(seed);
    app.reached = Some(AT.parse().unwrap());
    app.mac = None;
    app
}

async fn set_up(extra: &str) -> (Harness, Session, App) {
    let (h, root) = node(extra).await;
    let mut app = behind(1);
    app.approved(&h, &root).await;
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("active")),
        "{v}"
    );
    (h, root, app)
}

/// Without the field, the refusal says what the field is for.
#[tokio::test]
async fn api_917_another_address_needs_the_field() {
    let (h, root) = node("").await;
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let app = behind(1);
    let mut ask = app.asking(&[9; 32]);
    ask.as_object_mut().unwrap().remove("separateAddress");
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/name-grants/requests");
    let (s, v) = send(&h, app.at(req, ask.to_string())).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["reason"], "not_the_source", "{v}");
    assert!(v.to_string().contains("separateAddress"), "{v}");
}

/// The approval shows both addresses and what is at each, and needs the box.
#[tokio::test]
async fn api_917_both_addresses_are_shown_and_confirmed() {
    let (h, root) = node(HOUSE).await;
    let mut leases = lease(HERE, MAC, "office-pc");
    leases.extend(lease(AT, OTHER_MAC, "other-box"));
    h.src.pipeline.router_leases.store(Arc::new(leases));
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut app = behind(1);
    app.reads = json!(["home_assistant"]);
    let (request, code) = app.code(&h).await;
    let v = ok(
        &h,
        &root,
        "POST",
        "/api/v1/name-grants/match",
        json!({ "code": code }),
    )
    .await;
    assert_eq!(v["address"], AT, "{v}");
    assert_eq!(v["callsFrom"], HERE, "{v}");
    assert_eq!(v["deviceName"], "other-box", "{v}");
    assert_eq!(v["callsFromDeviceName"], "office-pc", "{v}");
    assert!(
        v.get("obstacles").is_none(),
        "another device is no refusal: {v}"
    );

    let mut body = json!({ "code": code, "label": "films", "reads": ["home_assistant"] });
    let (s, v) = as_session(&h, &root, "POST", APPROVE, body.clone()).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("separate_address")),
        "{v}"
    );
    assert!(row(&h, "films-app").is_none(), "nothing is approved");
    body["separateAddress"] = json!(true);
    let v = ok(&h, &root, "POST", APPROVE, body).await;
    assert_eq!(v["callsFrom"], HERE, "{v}");

    // The request's result comes from the calling address only.
    let result = format!("/api/v1/name-grants/requests/{request}");
    app.address = THERE.parse().unwrap();
    let (s, v) = app.call(&h, "GET", &result, &Value::Null).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    app.address = HERE.parse().unwrap();
    let (_, v) = app.call(&h, "GET", &result, &Value::Null).await;
    assert_eq!(v["state"], "approved", "{v}");

    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("active")),
        "{v}"
    );
    assert!(answers(&h, HOST, AT) && !answers(&h, HOST, HERE));
    assert_eq!(
        app.call(&h, "GET", HA, &Value::Null).await.0,
        StatusCode::OK
    );
    // The calling address is not one that it can set.
    app.counter += 61_000;
    let both = json!({ "addresses": [AT, HERE] });
    let (_, v) = app.call(&h, "PUT", RECORDS, &both).await;
    assert_eq!(v["unconfirmed"], json!([HERE]), "{v}");
    let cfg = h.src.config.load();
    assert_eq!(cfg.name_grant[0].calls_from, Some(HERE.parse().unwrap()));
}

/// Another first or second address, or both, waits for an administrator whatever *Ask me first* says; the
/// old records stay, and only the records call says anything new.
#[tokio::test]
async fn api_917_another_pair_waits_for_an_administrator() {
    let (h, root, mut app) = set_up("").await;
    assert!(!row(&h, "films-app").unwrap().ask_first);
    let new_to = "10.20.0.42";
    for (from, to) in [(THERE, AT), (HERE, new_to), (THERE, new_to)] {
        app.address = from.parse().unwrap();
        app.reached = Some(to.parse().unwrap());
        let (s, v) = app.put(&h).await;
        assert_eq!(
            (s, v["state"].as_str()),
            (StatusCode::OK, Some("waiting_for_admin")),
            "{from} {to}: {v}"
        );
        assert!(answers(&h, HOST, AT), "the old records stay");
        for (method, path) in [
            ("DELETE", RECORDS),
            ("DELETE", "/api/v1/name-grants/films-app"),
        ] {
            let (_, v) = app.call(&h, method, path, &Value::Null).await;
            assert_eq!(v["reason"], "not_the_pair", "{v}");
        }
        let list = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
        let w = &list["grants"][0]["waiting"];
        assert_eq!(w["callsFrom"], from, "{list}");
        assert_eq!(w["addresses"], json!([to]));
        app.counter += 61_000;
    }
    assert!(answers(&h, HOST, AT));
    // What the administrator saw has to be what waits, also where the call came from.
    let stale = json!({ "addresses": [new_to], "callsFrom": HERE, "accept": true });
    let (s, _) = as_session(&h, &root, "POST", DECIDE, stale).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let yes = json!({ "addresses": [new_to], "callsFrom": THERE, "accept": true });
    let v = ok(&h, &root, "POST", DECIDE, yes).await;
    assert_eq!(v["callsFrom"], THERE, "{v}");
    assert!(answers(&h, HOST, new_to) && !answers(&h, HOST, AT));
    app.counter += 61_000;
    assert_eq!(app.put(&h).await.1["state"], "active");

    // It moves to an address of its own: once that is accepted, it is a companion like any other.
    app.address = AT.parse().unwrap();
    app.reached = None;
    assert_eq!(app.put(&h).await.1["state"], "waiting_for_admin");
    let yes = json!({ "addresses": [AT], "callsFrom": AT, "accept": true });
    ok(&h, &root, "POST", DECIDE, yes).await;
    assert!(row(&h, "films-app").unwrap().pair.is_none());
    assert!(answers(&h, HOST, AT));
}

/// The second address passes every check, also that no other grant has it.
#[tokio::test]
async fn api_917_a_second_address_is_checked() {
    let (h, root) = node(HOUSE).await;
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut other = App::new(2);
    other.id = "music";
    other.address = AT.parse().unwrap();
    let (_, code) = other.code(&h).await;
    let body = json!({ "code": code, "label": "music" });
    ok(&h, &root, "POST", APPROVE, body).await;
    assert_eq!(other.put(&h).await.0, StatusCode::OK);

    for (at, why) in [
        (AT, "another_grant"),
        ("198.51.100.7", "not_local"),
        ("127.0.0.1", ""),
    ] {
        let mut app = behind(1);
        app.reached = Some(at.parse().unwrap());
        let (s, v) = app.ask(&h, &[9; 32]).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{at}: {v}");
        assert!(why.is_empty() || v["reason"] == why, "{at}: {v}");
    }
    // Also at a later change.
    let mut app = behind(1);
    app.reached = Some("10.20.0.43".parse().unwrap());
    app.approved(&h, &root).await;
    app.put(&h).await;
    app.reached = Some(AT.parse().unwrap());
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("another_grant")),
        "{v}"
    );
}

/// After a restore the pair is kept, and nothing changes until the grant is confirmed. Silence with another
/// device at the second address stops the names.
#[tokio::test]
async fn api_917_a_pair_after_a_restore_and_a_lost_second_address() {
    let (h, root, mut app) = set_up("").await;
    let db = h.dir_path().join("state.db");
    assert_eq!(
        store::mark_restored(&db, crate::pipeline::unix_now()),
        Ok(1)
    );
    h.src.name_grants.reset();
    assert_eq!(app.put(&h).await.0, StatusCode::OK, "a sign of life");
    app.address = THERE.parse().unwrap();
    let (_, v) = app.put(&h).await;
    assert_eq!(v["code"], "name_grant_on_hold", "{v}");
    app.address = HERE.parse().unwrap();
    let c = "/api/v1/name-grants/confirm";
    ok(&h, &root, "POST", c, json!({ "ids": ["films-app"] })).await;
    let pair = row(&h, "films-app").unwrap().pair.unwrap();
    assert_eq!(pair.to, AT.parse::<IpAddr>().unwrap());

    let now = crate::pipeline::unix_now();
    let mine = lease(AT, MAC, "box");
    h.src.pipeline.router_leases.store(Arc::new(mine));
    // The router learns of the second address while the companion is heard.
    app.counter += 61_000;
    app.records_with_port(&h).await;
    let stranger = lease(AT, OTHER_MAC, "phone");
    h.src.pipeline.router_leases.store(Arc::new(stranger));
    upkeep::pass(&h.src, now + 21 * 60).await.unwrap();
    assert_eq!(
        row(&h, "films-app").unwrap().stopped,
        Some(Stopped::AddressLost)
    );
}

impl App {
    /// A change of the set, with the same addresses.
    async fn records_with_port(&mut self, h: &Harness) {
        let body = json!({ "addresses": [self.stated()], "tcp": { "ports": [8443] } });
        let (s, v) = self.call(h, "PUT", RECORDS, &body).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// CLU-010 - a member that doesn't know a second address holds such a companion back, and only that one.
#[tokio::test]
async fn api_917_an_older_member_takes_no_second_address() {
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "companion_separate_address");
    let t = two(Some(old)).await;
    let (s, v) = confirmed(&t, "POST", "/api/v1/name-grants/window", &json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = behind(1).ask(&t.primary, &[9; 32]).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("upgrade_required")),
        "{v}"
    );
    let (s, v) = App::new(2).ask(&t.primary, &[9; 32]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    t.stop();
}

/// The pair through a replica, and a row that an older build wrote again.
#[tokio::test]
#[allow(clippy::many_single_char_names)] // a status and a body for each step
async fn api_917_a_pair_goes_through_a_replica_and_is_lost_by_an_older_build() {
    let _turn = GATE.lock().await;
    let t = two(None).await;
    let (s, v) = confirmed(&t, "POST", "/api/v1/name-grants/window", &json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut app = behind(1);
    let (_, code) = app.code(&t.replica).await;
    let a = json!({ "code": code, "label": "films", "separateAddress": true });
    let (s, v) = confirmed(&t, "POST", APPROVE, &a).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = app.put(&t.replica).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("active")),
        "{v}"
    );
    assert!(answers(&t.primary, HOST, AT));

    let mut r = row(&t.primary, "films-app").unwrap();
    r.pair = None;
    let state = t.primary.auth.state();
    store::save(state, &[("films-app".into(), r)], &[], 1, "t").unwrap();
    app.counter += 61_000;
    let (s, v) = app.put(&t.replica).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("not_the_source")),
        "{v}"
    );
    t.stop();
}
