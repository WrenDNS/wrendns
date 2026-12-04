// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, CLU-010, DSC-919 (T51.3 stage 1, ADR-1132) - the DHCP pools and
//! reservations on a real node: made, read, replaced and removed through the API with the audit kinds
//! `dhcp.pool.create|update|delete` and `dhcp.reservation.create|update|delete`, the files winning,
//! admin only (an agent never), a lowered lease time setting the previous value, a reservation link
//! never changing a client's group, and the first write waiting for every member's build.

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth;

use crate::credential_tests::harness;
use crate::secrets_api_tests::{json_of, req_from, token};

const CLIENT_ID: &str = "ci_00000000000000000000000000000001";

fn pool() -> Value {
    json!({
        "network": "192.0.2.0/24",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.199",
        "router": "192.0.2.1",
        "lease_time_secs": 43200
    })
}

/// A pool is made, read, replaced and removed; each write is audited with its own kind.
#[tokio::test]
async fn ops_008_a_pool_is_created_read_updated_and_removed() {
    let h = harness("");
    let (s, _, v) = h
        .call("PUT", "/api/v1/dhcp/pools/lan?dryRun=true", Some(&pool()))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], false, "{v}");
    assert_eq!(
        h.src.config.load().dhcp.pool.len(),
        0,
        "a dry run stores nothing"
    );

    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], true, "{v}");
    assert_eq!(h.src.config.load().dhcp.pool.len(), 1);

    let (s, _, list) = h.call("GET", "/api/v1/dhcp/pools", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let item = &list["items"][0];
    assert_eq!(item["pool"]["name"], "lan");
    assert!(item["pool"]["mcltSecs"].is_null(), "snake_case body fields");
    assert_eq!(item["pool"]["mclt_secs"], 900, "{item}");
    assert_eq!(item["source"], "api");
    assert_eq!(item["setByFile"], false);
    let (s, _, _) = h.call("GET", "/api/v1/dhcp/pools/lan", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = h.call("GET", "/api/v1/dhcp/pools/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let mut b = pool();
    b["domain"] = json!("home.arpa");
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&b)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h.call("DELETE", "/api/v1/dhcp/pools/lan", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h.src.config.load().dhcp.pool.len(), 0);
    let (s, _, _) = h.call("DELETE", "/api/v1/dhcp/pools/lan", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let audit = h.audit_text();
    for kind in ["dhcp.pool.create", "dhcp.pool.update", "dhcp.pool.delete"] {
        assert!(audit.contains(kind), "{kind} missing from: {audit}");
    }
}

/// A lowered lease time or MCLT sets the previous value in the same change; a raise does not.
#[tokio::test]
async fn ops_008_lowered_lease_time_sets_previous() {
    let h = harness("");
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        h.src.config.load().dhcp.pool[0]
            .previous_lease_time_secs
            .is_none()
    );
    let mut lower = pool();
    lower["lease_time_secs"] = json!(3600);
    lower["mclt_secs"] = json!(600);
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&lower)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = h.src.config.load().dhcp.pool[0].clone();
    assert_eq!(p.lease_time_secs, 3600);
    assert_eq!(p.previous_lease_time_secs, Some(43_200));
    assert_eq!(p.previous_mclt_secs, Some(900));
    assert!(
        v["warnings"].to_string().contains("lowered"),
        "the answer says so: {v}"
    );
    // A raise keeps what was recorded.
    let mut up = pool();
    up["lease_time_secs"] = json!(7200);
    up["mclt_secs"] = json!(900);
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&up)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let p = h.src.config.load().dhcp.pool[0].clone();
    assert_eq!(p.lease_time_secs, 7200);
    assert_eq!(p.previous_lease_time_secs, Some(43_200));
}

/// A pool that overlaps another is refused naming the field, and the configuration is unchanged.
#[tokio::test]
async fn ops_008_pool_overlap_rejected_through_the_api() {
    let h = harness("");
    let (s, _, _) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK);
    let mut other = pool();
    other["range_start"] = json!("192.0.2.150");
    other["range_end"] = json!("192.0.2.220");
    let (s, _, v) = h
        .call("PUT", "/api/v1/dhcp/pools/other", Some(&other))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v["detail"].to_string().contains("overlaps"), "{v}");
    assert_eq!(h.src.config.load().dhcp.pool.len(), 1);
    // An unknown field and a body naming another pool are refused too.
    let (s, _, _) = h
        .call("PUT", "/api/v1/dhcp/pools/x", Some(&json!({"nonsense": 1})))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let mut named = pool();
    named["name"] = json!("else");
    let (s, _, _) = h.call("PUT", "/api/v1/dhcp/pools/x", Some(&named)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// A reservation is made, read, replaced and removed; it must be inside a pool; its MAC is
/// normalized; a link to a client changes no group and stores nothing else.
#[tokio::test]
async fn dsc_919_reservation_link_never_changes_group() {
    let toml = format!(
        "[[group]]\nname = \"kids\"\n[[client]]\nname = \"Printer\"\nmatch = [\"192.0.2.50\"]\nid = \"{CLIENT_ID}\"\ngroups = [\"kids\"]\n"
    );
    let h = harness(&toml);
    let before_clients = h.src.config.load().client.clone();
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Outside every pool: refused.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dhcp/reservations/AA-BB-CC-DD-EE-01",
            Some(&json!({"ip": "198.51.100.5"})),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let body = json!({"ip": "192.0.2.50", "hostname": "printer", "client": CLIENT_ID});
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dhcp/reservations/AA-BB-CC-DD-EE-01",
            Some(&body),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["mac"], "aa:bb:cc:dd:ee:01", "{v}");
    let cfg = h.src.config.load();
    assert_eq!(cfg.dhcp.reservation.len(), 1);
    assert_eq!(cfg.client, before_clients, "the client entry is untouched");
    assert_eq!(
        cfg.client[0]
            .groups
            .iter()
            .map(wrendns_config::SafeString::as_str)
            .collect::<Vec<_>>(),
        ["kids"]
    );
    drop(cfg);
    let (s, _, list) = h.call("GET", "/api/v1/dhcp/reservations", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"][0]["reservation"]["mac"], "aa:bb:cc:dd:ee:01");
    assert_eq!(list["items"][0]["clientName"], "Printer");
    let (s, _, _) = h
        .call("GET", "/api/v1/dhcp/reservations/AA:BB:CC:DD:EE:01", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    // Replace, then remove.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01",
            Some(&json!({"ip": "192.0.2.51"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h
        .call(
            "DELETE",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h.src.config.load().dhcp.reservation.len(), 0);
    let audit = h.audit_text();
    for kind in [
        "dhcp.reservation.create",
        "dhcp.reservation.update",
        "dhcp.reservation.delete",
    ] {
        assert!(audit.contains(kind), "{kind} missing from: {audit}");
    }
    assert_eq!(h.src.config.load().client, before_clients);
}

/// A pool and a reservation the files define win: read-only through the API, marked set by file.
#[tokio::test]
async fn ops_008_a_file_set_pool_shows_as_set_by_file() {
    let toml = r#"
[dhcp]
enabled = true
[[dhcp.pool]]
name = "lan"
network = "192.0.2.0/24"
range_start = "192.0.2.100"
range_end = "192.0.2.199"
[[dhcp.reservation]]
mac = "aa:bb:cc:dd:ee:01"
ip = "192.0.2.50"
"#;
    let h = harness(toml);
    let (s, _, list) = h.call("GET", "/api/v1/dhcp/pools", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["enabled"], true);
    assert_eq!(list["switchesSetByFile"], true);
    assert_eq!(list["items"][0]["source"], "file");
    assert_eq!(list["items"][0]["setByFile"], true);
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "set_by_file", "{v}");
    let (s, _, v) = h.call("DELETE", "/api/v1/dhcp/pools/lan", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01",
            Some(&json!({"ip": "192.0.2.60"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "set_by_file", "{v}");
    let (_, _, rl) = h.call("GET", "/api/v1/dhcp/reservations", None).await;
    assert_eq!(rl["items"][0]["setByFile"], true);
}

/// Only an admin writes; an operator and a viewer get 403, an agent token 403 `agent_not_allowed`
/// (a dry run included), and the agent has no scope for the reads either.
#[tokio::test]
async fn ops_008_only_an_admin_writes_and_no_agent_does() {
    let h = harness("");
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(&h, "bot-dhcp", auth::Role::Admin, Some(&every.join(" ")));
    let op = token(&h, "olive-dhcp", auth::Role::Operator, None);
    let viewer = token(&h, "vic-dhcp", auth::Role::Viewer, None);
    for (who, bearer) in [("operator", &op), ("viewer", &viewer), ("agent", &agent)] {
        for (m, uri, b) in [
            ("PUT", "/api/v1/dhcp/pools/x", Some(pool())),
            ("PUT", "/api/v1/dhcp/pools/x?dryRun=true", Some(pool())),
            ("DELETE", "/api/v1/dhcp/pools/x", None),
            (
                "PUT",
                "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:01",
                Some(json!({"ip": "192.0.2.50"})),
            ),
        ] {
            let (s, _, v) = json_of(&h, req_from(bearer, [127, 0, 0, 1], m, uri, b.as_ref())).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {m} {uri}: {v}");
        }
    }
    assert_eq!(
        h.src.config.load().dhcp.pool.len(),
        0,
        "a refused write stores nothing"
    );
    // A viewer reads.
    let (s, _, v) = json_of(
        &h,
        req_from(&viewer, [127, 0, 0, 1], "GET", "/api/v1/dhcp/pools", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An agent has no route to the DHCP reads in this stage (the scope map denies by default).
    let (s, _, v) = json_of(
        &h,
        req_from(&agent, [127, 0, 0, 1], "GET", "/api/v1/dhcp/pools", None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
}

/// REQ: CLU-010 - the first DHCP write is refused (409 `members_too_old`) while any member runs an
/// older version or one that cannot be read; at the current version it passes.
#[test]
fn clu_010_dhcp_first_write_refused_members_too_old() {
    let m = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let old = [m("a", "1.1.0"), m("b", "1.0.0")];
    let p = super::first_write_gate(&old).expect("an older member refuses");
    assert_eq!(p.code, wrendns_api::problem::Code::MembersTooOld);
    assert!(
        p.detail.contains('b') && p.detail.contains("DHCP"),
        "{}",
        p.detail
    );
    assert!(!p.detail.contains("inventory"), "{}", p.detail);
    assert!(super::first_write_gate(&[m("a", "1.1.0"), m("b", "unknown")]).is_some());
    assert!(super::first_write_gate(&[m("a", "1.1.0-dev"), m("b", "1.2.0")]).is_none());
}

/// REQ: OPS-008 - the empty DHCP handle: no pool, no store, until a later stage sets them.
#[test]
fn ops_008_dhcp_handle_starts_empty() {
    let h = crate::api_backend::dhcp_handle();
    assert_eq!(h.status().pools.len(), 0);
    assert!(h.store().is_none());
}
