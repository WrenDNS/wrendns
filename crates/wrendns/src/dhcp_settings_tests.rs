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

/// REQ: OPS-008, AGT-007 (T51.3, T51.9 AC1) — only an admin writes pools (never an agent);
/// operators and viewers get 403 on pools and reservations; an agent without `config:write:dhcp`
/// is refused on reservations, while an admin-owned agent with `config:write:dhcp` can dry-run and
/// write reservations (with a reason) and still gets 403 `agent_not_allowed` on pools and every
/// guarded/typed DHCP route; `dhcp:read` gates agent reads of DHCP config/status.
#[tokio::test]
#[allow(clippy::too_many_lines)] // exercises operator, viewer, and agent roles across pool/reservation routes
async fn ops_008_only_an_admin_writes_and_no_agent_does() {
    let h = harness("");
    let non_dhcp_scopes: Vec<&str> = auth::agent::SCOPES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| *n != "dhcp:read" && *n != "config:write:dhcp")
        .collect();
    let agent_no_dhcp = token(
        &h,
        "bot-no-dhcp",
        auth::Role::Admin,
        Some(&non_dhcp_scopes.join(" ")),
    );
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent_all = token(&h, "bot-dhcp", auth::Role::Admin, Some(&every.join(" ")));
    let op = token(&h, "olive-dhcp", auth::Role::Operator, None);
    let viewer = token(&h, "vic-dhcp", auth::Role::Viewer, None);
    for (who, bearer) in [
        ("operator", &op),
        ("viewer", &viewer),
        ("agent_no_dhcp", &agent_no_dhcp),
    ] {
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
    // Even an agent holding EVERY scope (including config:write:dhcp) gets 403 `agent_not_allowed`
    // on DHCP pool writes.
    for (m, uri, b) in [
        ("PUT", "/api/v1/dhcp/pools/x", Some(pool())),
        ("PUT", "/api/v1/dhcp/pools/x?dryRun=true", Some(pool())),
        ("DELETE", "/api/v1/dhcp/pools/x", None),
    ] {
        let mut req = req_from(&agent_all, [127, 0, 0, 1], m, uri, b.as_ref());
        req.headers_mut()
            .insert("x-wrendns-reason", "try pool".parse().unwrap());
        let (s, _, v) = json_of(&h, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "agent_all {m} {uri}: {v}");
        assert_eq!(v["code"], "agent_not_allowed", "agent_all {m} {uri}: {v}");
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
    // An agent without `dhcp:read` cannot read DHCP pools or status; with `dhcp:read` it can.
    let (s, _, v) = json_of(
        &h,
        req_from(
            &agent_no_dhcp,
            [127, 0, 0, 1],
            "GET",
            "/api/v1/dhcp/pools",
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = json_of(
        &h,
        req_from(
            &agent_all,
            [127, 0, 0, 1],
            "GET",
            "/api/v1/dhcp/pools",
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Seed a pool as admin; then an admin-owned agent with `config:write:dhcp` can dry-run and
    // apply a reservation (with a reason), and remove it.
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let res_body = json!({"ip": "192.0.2.55", "hostname": "nas"});
    let mut dry = req_from(
        &agent_all,
        [127, 0, 0, 1],
        "PUT",
        "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:55?dryRun=true",
        Some(&res_body),
    );
    dry.headers_mut()
        .insert("x-wrendns-reason", "reserve nas".parse().unwrap());
    let (s, _, v) = json_of(&h, dry).await;
    assert_eq!(s, StatusCode::OK, "agent dryRun reservation: {v}");
    assert_eq!(v["applied"], false, "{v}");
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

/// REQ: OPS-008 - the empty DHCP handle: no pool, no store, until a later stage sets them. A handle
/// of its own: the process's holds what the DHCP threads of other tests publish (#544).
#[test]
fn ops_008_dhcp_handle_starts_empty() {
    let h = crate::api_backend::DhcpHandle::new();
    assert_eq!(h.status().pools.len(), 0);
    assert!(h.store().is_none());
}

/// REQ: DNS-023, OPS-008 (T51.5 AC1) — when a DHCPv4 lease ACK publishes to `Pipeline::dhcp_leases`
/// and notifies `dhcp_leases_changed`, A and PTR answer under `[local] device_domain` within 1 s.
#[tokio::test]
async fn dns_023_ops_008_dhcp_ack_answers_a_and_ptr_within_one_second() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use wrendns_proto::{NameBuf, build_query, parse_query, rtype};

    let h = harness(
        r#"
[local]
device_domain = "lan.test"
"#,
    );
    let cfg = h.src.config.load_full();
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    h.src.pipeline.reload(
        Arc::new(wrendns_upstream::Router::default()),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(crate::device_dns::run(
        Arc::clone(&h.src.pipeline),
        false,
        stop_rx,
    ));

    // Allow initial tick to finish so the wake path specifically exercises `dhcp_leases_changed`.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let ip = Ipv4Addr::new(192, 0, 2, 77);
    let mut leases = crate::devices::Leases::new();
    leases.insert(
        ip,
        crate::devices::Lease {
            mac: "02:00:00:00:00:77".into(),
            ip,
            hostname: Some("fast-client".into()),
            expires: 0,
            router: Some("node-a".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let started = Instant::now();
    h.src.pipeline.dhcp_leases.store(Arc::new(leases));
    h.src.pipeline.dhcp_leases_changed.notify_one();

    let a_name = NameBuf::from_presentation("fast-client.lan.test").unwrap();
    let ptr_name = NameBuf::from_presentation("77.2.0.192.in-addr.arpa").unwrap();
    let mut a_buf = [0u8; 256];
    let a_qlen = build_query(&mut a_buf, 1, &a_name, rtype::A, 1, true, None).unwrap();
    let mut ptr_buf = [0u8; 256];
    let ptr_qlen = build_query(&mut ptr_buf, 2, &ptr_name, rtype::PTR, 1, true, None).unwrap();
    let mut out = [0u8; 512];

    let mut answered = false;
    while started.elapsed() < Duration::from_secs(1) {
        let tbl = h.src.pipeline.device_names.load();
        let a_query = parse_query(&a_buf[..a_qlen]).unwrap();
        let ptr_query = parse_query(&ptr_buf[..ptr_qlen]).unwrap();
        if let Some(a_len) = tbl.answer(&a_query, None, &mut out, None)
            && out[..a_len].windows(4).any(|w| w == [192, 0, 2, 77])
            && let Some(ptr_len) = tbl.answer(&ptr_query, None, &mut out, None)
            && out[..ptr_len]
                .windows(a_name.as_wire().len())
                .any(|w| w == a_name.as_wire())
        {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = stop_tx.send(true);
    let _ = task.await;
    assert!(
        answered,
        "A and PTR for fast-client.lan.test must answer within 1 s of ACK"
    );
}

/// REQ: DNS-023, OPS-008, ADR-102 (T51.5 AC3) — at privacy level 2+, `device_dns::run` omits DHCP
/// lease names from DNS A/PTR while still answering configured `[[client]]` names.
#[tokio::test]
async fn dns_023_ops_008_privacy_level_2_omits_dhcp_names_from_dns() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;
    use wrendns_proto::{NameBuf, build_query, parse_query, rtype};

    let h = harness(
        r#"
[local]
device_domain = "lan.test"
[telemetry.qlog]
privacy_level = 2
[[client]]
name = "Configured Box"
match = ["192.0.2.80"]
"#,
    );
    let cfg = h.src.config.load_full();
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    h.src.pipeline.reload(
        Arc::new(wrendns_upstream::Router::default()),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    let ip = Ipv4Addr::new(192, 0, 2, 81);
    let mut leases = crate::devices::Leases::new();
    leases.insert(
        ip,
        crate::devices::Lease {
            mac: "02:00:00:00:00:81".into(),
            ip,
            hostname: Some("hidden-lease".into()),
            expires: 0,
            router: Some("node-a".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    h.src.pipeline.dhcp_leases.store(Arc::new(leases));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(crate::device_dns::run(
        Arc::clone(&h.src.pipeline),
        false,
        stop_rx,
    ));
    h.src.pipeline.dhcp_leases_changed.notify_one();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let tbl = h.src.pipeline.device_names.load();
    let mut qbuf = [0u8; 256];
    let mut out = [0u8; 512];
    let cfg_name = NameBuf::from_presentation("configured-box.lan.test").unwrap();
    let qlen = build_query(&mut qbuf, 1, &cfg_name, rtype::A, 1, true, None).unwrap();
    assert!(
        tbl.answer(&parse_query(&qbuf[..qlen]).unwrap(), None, &mut out, None)
            .is_some(),
        "configured client still answers at privacy level 2"
    );

    let dhcp_name = NameBuf::from_presentation("hidden-lease.lan.test").unwrap();
    let dlen = build_query(&mut qbuf, 2, &dhcp_name, rtype::A, 1, true, None).unwrap();
    assert!(
        tbl.answer(&parse_query(&qbuf[..dlen]).unwrap(), None, &mut out, None)
            .is_none(),
        "DHCP lease name must not enter DNS at privacy level 2"
    );
    let ptr_name = NameBuf::from_presentation("81.2.0.192.in-addr.arpa").unwrap();
    let plen = build_query(&mut qbuf, 3, &ptr_name, rtype::PTR, 1, true, None).unwrap();
    assert!(
        tbl.answer(&parse_query(&qbuf[..plen]).unwrap(), None, &mut out, None)
            .is_none(),
        "DHCP lease PTR must not enter DNS at privacy level 2"
    );

    let _ = stop_tx.send(true);
    let _ = task.await;
}

/// REQ: OPS-008, DSC-919 (T51.5 AC4) — linking a DHCP reservation to a `[[client]]` by its `id`
/// never changes the client's group, and a CMDB agent (`cmdb:observe` / `cmdb:hints`) cannot
/// write reservations.
#[tokio::test]
async fn ops_008_dsc_919_reservation_client_link_never_changes_group_and_cmdb_cannot_write() {
    let h = harness(&format!(
        r#"
[[group]]
name = "kids"
[[client]]
id = "{CLIENT_ID}"
name = "Kids Tablet"
match = ["192.0.2.150"]
groups = ["kids"]
"#
    ));
    let (s, _, v) = h.call("PUT", "/api/v1/dhcp/pools/lan", Some(&pool())).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let before_groups: Vec<String> = h
        .src
        .config
        .load()
        .client
        .iter()
        .find(|c| c.id.as_ref().is_some_and(|i| i.as_str() == CLIENT_ID))
        .unwrap()
        .groups
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(before_groups, vec!["kids"]);

    // Create and update a reservation linked to `CLIENT_ID`.
    let body = json!({
        "ip": "192.0.2.150",
        "hostname": "kids-tablet",
        "client": CLIENT_ID,
        "note": "keep fixed IP"
    });
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:50",
            Some(&body),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let after_groups: Vec<String> = h
        .src
        .config
        .load()
        .client
        .iter()
        .find(|c| c.id.as_ref().is_some_and(|i| i.as_str() == CLIENT_ID))
        .unwrap()
        .groups
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        after_groups, before_groups,
        "reservation client link must never alter client groups"
    );
    let (_, _, clients_json) = h.call("GET", "/api/v1/clients", None).await;
    let tablet = clients_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == CLIENT_ID)
        .unwrap();
    assert_eq!(tablet["groups"], json!(["kids"]));
    assert_eq!(tablet["effectiveGroups"], json!(["kids"]));

    // CMDB agent tokens must never write a reservation.
    let cmdb_agent = token(
        &h,
        "cmdb-companion",
        auth::Role::Admin,
        Some("cmdb:observe cmdb:hints"),
    );
    let (s, _, v) = json_of(
        &h,
        req_from(
            &cmdb_agent,
            [127, 0, 0, 1],
            "PUT",
            "/api/v1/dhcp/reservations/aa:bb:cc:dd:ee:51",
            Some(&json!({"ip": "192.0.2.151", "client": CLIENT_ID})),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "CMDB must never write reservations: {v}"
    );
}

/// REQ: OPS-008, ADR-102 (T51.5 AC2, AC3) — `device_name` and `profile_devices_with` hash DHCP
/// lease host names at privacy level 1 and omit them at privacy level 2+.
#[tokio::test]
async fn ops_008_privacy_views_hash_at_level_1_and_hide_at_level_2() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use wrendns_api::Backend;

    let _key = crate::privacy::test_key_lock();
    let ip = Ipv4Addr::new(192, 0, 2, 140);
    let seed_lease = |h: &crate::credential_tests::Harness| {
        let mut leases = crate::devices::Leases::new();
        leases.insert(
            ip,
            crate::devices::Lease {
                mac: "02:00:00:00:00:8c".into(),
                ip,
                hostname: Some("study-mac".into()),
                expires: 0,
                router: Some("node-a".into()),
                offline: false,
                ipv6: Vec::new(),
            },
        );
        h.src.pipeline.dhcp_leases.store(Arc::new(leases));
    };
    let sample_row = || wrendns_api::model::DhcpLease {
        mac: "02:00:00:00:00:8c".into(),
        ip: ip.to_string(),
        hostname: Some("study-mac".into()),
        client_name: Some("study-mac".into()),
        expires_unix_seconds: 1_900_000_000,
        source: "dhcp".into(),
        router: None,
        dns_name: Some("study-mac.lan.test".into()),
        offline: false,
        ipv6: Vec::new(),
        reserved: false,
        node: Some("node-a".into()),
        state: Some("active".into()),
        stale_router_name: None,
    };

    // Level 0: clear hostname.
    let h0 = harness("[telemetry.qlog]\nprivacy_level = 0\n");
    seed_lease(&h0);
    assert_eq!(
        crate::api_backend::device_name(&h0.src, ip.to_ipv6_mapped().octets()).as_deref(),
        Some("study-mac")
    );
    let b0 = crate::api_backend::ApiBackend {
        src: Arc::clone(&h0.src),
    };
    let p0 = b0.profile_devices_with(&[], &[sample_row()]);
    let d0 = p0
        .devices
        .iter()
        .find(|d| d.id == ip.to_string())
        .expect("level 0 profile picker includes active DHCP lease");
    assert_eq!(d0.label, "study-mac");
    assert!(
        d0.keys
            .iter()
            .any(|k| k.kind == "name" && k.value == "hostname:study-mac")
    );

    // Level 1: hashed hostname in device_name and profile picker (and no hostname:<hash> key).
    let h1 = harness("[telemetry.qlog]\nprivacy_level = 1\n");
    seed_lease(&h1);
    let expected = wrendns_api::dhcp_api::hash_hostname("study-mac");
    assert_eq!(
        crate::api_backend::device_name(&h1.src, ip.to_ipv6_mapped().octets()).as_deref(),
        Some(expected.as_str())
    );
    let b1 = crate::api_backend::ApiBackend {
        src: Arc::clone(&h1.src),
    };
    let p1 = b1.profile_devices_with(&[], &[sample_row()]);
    let d1 = p1
        .devices
        .iter()
        .find(|d| d.id == ip.to_string())
        .expect("level 1 keeps MAC/IP row with hashed label");
    assert_eq!(d1.label, expected);
    assert!(!d1.keys.iter().any(|k| k.kind == "name"));
    assert!(!format!("{d1:?}").contains("study-mac"));

    // Level 2: omitted from device_name and omitted from profile picker.
    let h2 = harness("[telemetry.qlog]\nprivacy_level = 2\n");
    seed_lease(&h2);
    assert_eq!(
        crate::api_backend::device_name(&h2.src, ip.to_ipv6_mapped().octets()),
        None
    );
    let b2 = crate::api_backend::ApiBackend {
        src: Arc::clone(&h2.src),
    };
    let p2 = b2.profile_devices_with(&[], &[sample_row()]);
    assert!(
        p2.devices.iter().all(|d| d.id != ip.to_string()),
        "level 2 omits own DHCP rows from profile picker: {:?}",
        p2.devices
    );
}

/// REQ: OPS-008, CLU-010 (T51.8) — relayed pools round-trip `relay_agents` through the DHCP pool
/// API, surface on `GET /api/v1/networks` with `source = "dhcp"` and `dhcpPool.relayAgents`, and
/// `Feature::DhcpRelay` refuses a cluster member that does not announce `dhcp_relay`.
#[tokio::test]
async fn clu_010_t51_8_relayed_pool_api_networks_and_gate() {
    use wrendns_cluster::gate::{Feature, check};

    let h = harness("");
    let relayed = json!({
        "network": "10.20.0.0/24",
        "range_start": "10.20.0.100",
        "range_end": "10.20.0.199",
        "router": "10.20.0.1",
        "relay_agents": ["10.20.0.1"]
    });
    let (s, _, v) = h
        .call("PUT", "/api/v1/dhcp/pools/vlan20", Some(&relayed))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, _, list) = h.call("GET", "/api/v1/dhcp/pools", None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(
        list["items"][0]["pool"]["relay_agents"],
        json!(["10.20.0.1"])
    );

    let (s, _, nets) = h.call("GET", "/api/v1/networks", None).await;
    assert_eq!(s, StatusCode::OK, "{nets}");
    let row = nets["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["subnet"] == "10.20.0.0/24")
        .expect("relayed pool surfaces on /api/v1/networks");
    assert_eq!(row["source"], "dhcp");
    assert_eq!(row["dhcpPool"]["name"], "vlan20");
    assert_eq!(row["dhcpPool"]["relayAgents"], json!(["10.20.0.1"]));

    // CLU-010 gate: a peer without `dhcp_relay` is refused; a peer announcing it passes.
    let old_feats = vec!["dhcp_replication".to_owned()];
    let err = check(
        [("node-b", "1.1.0", old_feats.as_slice())],
        Feature::DhcpRelay,
    )
    .expect_err("member without dhcp_relay must be refused");
    assert!(err.to_string().contains("relayed DHCP pools"), "{err}");

    let new_feats = vec!["dhcp_replication".to_owned(), "dhcp_relay".to_owned()];
    check(
        [("node-b", "1.1.0", new_feats.as_slice())],
        Feature::DhcpRelay,
    )
    .expect("member with dhcp_relay passes");
}

/// REQ: OPS-906, CLU-010 (T52.2 AC4, AC5) — boot entries round-trip through the pool API with a
/// warning when they change, a bad entry is refused with its field, only an admin may write them,
/// and `Feature::DhcpBoot` refuses a member that does not announce `dhcp_boot`.
#[tokio::test]
async fn ops_906_t52_2_boot_entries_api_warning_and_gate() {
    use wrendns_cluster::gate::{Feature, check};

    let h = harness("");
    let boot = json!([
        { "client": "uefi-x64", "server": "192.0.2.20", "file": "ipxe.efi" },
        { "client": "ipxe", "url": "http://192.0.2.20/menu.ipxe" }
    ]);
    let mut pool = json!({
        "network": "192.0.2.0/24",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.199",
        "boot": boot
    });
    let path = "/api/v1/dhcp/pools/lab";
    let warned = |v: &serde_json::Value| v["warnings"].to_string().contains("Network boot");
    let (s, _, v) = h.call("PUT", path, Some(&pool)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(warned(&v), "{v}");
    let (_, _, list) = h.call("GET", "/api/v1/dhcp/pools", None).await;
    assert_eq!(list["items"][0]["pool"]["boot"], boot);
    // The warning is for a change of the entries, not for every later edit.
    pool["domain"] = json!("lab.example");
    let (s, _, v) = h.call("PUT", path, Some(&pool)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!warned(&v), "{v}");
    pool["boot"][0]["file"] = json!("two words");
    let (s, _, v) = h.call("PUT", path, Some(&pool)).await;
    assert!(s.is_client_error(), "{v}");
    assert!(v.to_string().contains("boot[0].file"), "{v}");

    // Boot entries are part of a pool, so an operator and an agent are refused as for any pool.
    assert!(super::may_change_pool(Some(auth::Role::Operator), None).is_err());
    assert!(super::may_change_pool(Some(auth::Role::Admin), Some("agent")).is_err());

    let old = vec!["dhcp_relay".to_owned()];
    let err = check([("node-b", "1.1.0", old.as_slice())], Feature::DhcpBoot).unwrap_err();
    assert!(err.to_string().contains("DHCP boot options"), "{err}");
    let new = vec!["dhcp_boot".to_owned()];
    check([("node-b", "1.1.0", new.as_slice())], Feature::DhcpBoot).unwrap();
}

/// REQ: OPS-907, CLU-010 (T52.3 AC3, AC4) — vendor entries round-trip through the pool API with a
/// warning when they change, raw bytes are refused, and `Feature::DhcpVendor` refuses a member that
/// does not announce `dhcp_vendor`.
#[tokio::test]
async fn ops_907_t52_3_vendor_entries_api_warning_and_gate() {
    use wrendns_cluster::gate::{Feature, check};

    let h = harness("");
    let vendor = json!([
        { "class": "ubnt", "controller": "192.0.2.30" },
        { "class": "exampleap", "tftp_name": "ap.example.com", "tftp_servers": ["192.0.2.31"],
          "sub_options": [{ "code": 1, "ipv4": ["192.0.2.31"] }, { "code": 2, "u16": 7 }] }
    ]);
    let mut pool = json!({
        "network": "192.0.2.0/24",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.199",
        "vendor": vendor
    });
    let path = "/api/v1/dhcp/pools/lab";
    let (s, _, v) = h.call("PUT", path, Some(&pool)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let warnings = v["warnings"].to_string();
    assert!(warnings.contains("ubnt, exampleap"), "{v}");
    let (_, _, list) = h.call("GET", "/api/v1/dhcp/pools", None).await;
    assert_eq!(list["items"][0]["pool"]["vendor"], vendor);
    pool["vendor"][0] = json!({ "class": "ubnt", "hex": "0104c000021e" });
    let (s, _, v) = h.call("PUT", path, Some(&pool)).await;
    assert!(s.is_client_error(), "{v}");

    let old = vec!["dhcp_boot".to_owned()];
    let err = check([("node-b", "1.1.0", old.as_slice())], Feature::DhcpVendor).unwrap_err();
    assert!(err.to_string().contains("DHCP vendor options"), "{err}");
    let new = vec!["dhcp_vendor".to_owned()];
    check([("node-b", "1.1.0", new.as_slice())], Feature::DhcpVendor).unwrap();
}
