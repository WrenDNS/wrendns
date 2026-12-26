// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-922 (T42.7) - the report of a linked computer over the node's routes: who may send one, who may
//! read it, and what it does not change.

use super::*;

const MAC: &str = "02:00:5e:00:53:01";
const TV_MAC: &str = "02:00:5e:00:53:02";

fn body(mac: &str) -> Value {
    json!({
        "schema": 1,
        "reportedAt": "2026-11-29T10:00:00Z",
        "appVersion": "1.0.0",
        "os": { "family": "linux", "version": "6.18" },
        "hostName": { "value": "PLANTED-HOST" },
        "serial": { "value": "PLANTED-SERIAL-77" },
        "adapters": [{
            "name": "wlan0", "kind": "wifi", "mac": { "value": mac.replace(':', "") },
            "addresses": [{ "address": "192.0.2.70", "prefixLength": 24 }],
        }],
        "encryptedDns": { "os": { "state": "on", "server": "https://PLANTED-KEY@planted-doh.example/q" } },
    })
}

impl Rig {
    async fn report(&self, token: &str, b: &Value) -> (u16, Value) {
        let me = Some((token, Some(INSTALL)));
        self.app("PUT", "/self/report", PC_IP, me, Some(b.clone()))
            .await
    }

    /// As if the last report came a minute earlier.
    fn a_minute_later(&self, id: &str) {
        let auth = &self.h.auth;
        auth.links()
            .change(auth.state(), 0, |r| {
                r.links.get_mut(id).unwrap().report.as_mut().unwrap().at = 1;
                Ok(())
            })
            .unwrap();
    }

    async fn read(&self, id: &str) -> (u16, Value) {
        self.admin("GET", &format!("/clients/{PC}/links/{id}/report"), None)
            .await
    }

    /// A signed-in user of `role`.
    fn user(&self, name: &str, role: Role) -> (String, String) {
        self.h
            .auth
            .create_user(name, "a long password", role, false, 1)
            .unwrap();
        session(&self.h, name)
    }

    fn with_macs(&self) {
        let mut cfg = (**self.h.src.config.load()).clone();
        cfg.client[1]
            .match_keys
            .push(wrendns_config::SafeString::new(TV_MAC).unwrap());
        in_force(&self.h.src, cfg);
    }
}

// REQ: DSC-922 (AC 3, 4, 9) - over the route: a report is taken and replaces the last one, a second within a
// minute waits, a large or wrong one is refused with its reason, and one in a removal gets 403.
#[tokio::test]
async fn dsc_922_a_report_over_the_api() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    let id = made["info"]["id"].as_str().unwrap();
    let (_, v) = r.open(&made["code"], INSTALL).await;
    let token = v["token"].as_str().unwrap();
    // The app learns that this node takes reports, and sends the first while it waits.
    let me = Some((token, Some(INSTALL)));
    let (_, v) = r.app("GET", "/self", PC_IP, me, None).await;
    assert_eq!(
        (&v["link"]["state"], &v["contracts"]["report"]),
        (&json!("pending"), &json!([1]))
    );
    assert_eq!(r.read(id).await.0, 404, "no report yet");

    let mut large = body(MAC);
    large["later"] = json!("x".repeat(16 * 1024));
    let (s, v) = r.report(token, &large).await;
    assert_eq!((s, &v["code"]), (413, &json!("too_large")));
    let (s, v) = r.report(token, &json!({ "schema": 2 })).await;
    assert_eq!((s, &v["field"]), (400, &json!("schema")));
    let (s, v) = r
        .report(token, &json!({ "schema": 1, "adapters": "x" }))
        .await;
    assert_eq!(
        (s, &v["code"], &v["field"]),
        (400, &json!("invalid_parameter"), &json!("adapters"))
    );
    // None of these took the minute.
    let (s, v) = r.report(token, &body(MAC)).await;
    assert_eq!((s, &v), (204, &Value::Null));
    let (s, v) = r.report(token, &body(MAC)).await;
    assert_eq!((s, &v["code"]), (429, &json!("rate_limited")));

    let (s, v) = r.read(id).await;
    assert_eq!(s, 200, "{v}");
    let c = &v["claimed"];
    assert_eq!(c["hostName"]["value"], "PLANTED-HOST");
    assert_eq!(c["encryptedDns"]["os"]["server"], "planted-doh.example");
    assert_eq!(c["adapters"][0]["mac"]["value"], "02005e005301");
    assert_eq!(v["addresses"][0]["address"], "192.0.2.70");
    r.a_minute_later(id);
    assert_eq!(r.report(token, &json!({ "schema": 1 })).await.0, 204);
    let (_, v) = r.read(id).await;
    assert!(v["claimed"]["hostName"].is_null(), "replaced: {v}");
    assert_eq!(v["addresses"][0]["address"], "192.0.2.70", "seen before");

    // Another device's page does not have it.
    let path = format!("/clients/{TV}/links/{id}/report");
    assert_eq!(r.admin("GET", &path, None).await.0, 404);

    r.a_minute_later(id);
    let remove = format!("/clients/{PC}/links/{id}/remove");
    assert_eq!(r.admin("POST", &remove, None).await.0, 200);
    let (s, v) = r.report(token, &body(MAC)).await;
    assert_eq!(
        (s, &v["code"], &v["reason"]),
        (403, &json!("link_not_active"), &json!("removing"))
    );
    let revoke = format!("/clients/{PC}/links/{id}");
    assert_eq!(r.admin("DELETE", &revoke, None).await.0, 200);
    assert_eq!(r.report(token, &body(MAC)).await.0, 401);
    assert_eq!(r.read(id).await.0, 404, "gone with its link");
    let left = r.h.auth.state().meta_keys("device_links.report.").unwrap();
    assert_eq!(left, Vec::<String>::new());
}

// REQ: DSC-922, API-907 (ADR-1123 points 2, 6 and 13) - only the linked computer's own install reports, over
// HTTPS; a second install is refused at its first report, before the finding is written.
#[tokio::test]
async fn dsc_922_only_the_linked_install_reports() {
    let r = rig();
    let (id, token) = r.linked(false, true).await;
    for install in [None, Some("another-install-id-000002")] {
        let me = Some((token.as_str(), install));
        let (s, v) = r
            .app("PUT", "/self/report", PC_IP, me, Some(body(MAC)))
            .await;
        assert_eq!(
            (s, &v["reason"]),
            (403, &json!("install_conflict")),
            "{install:?}"
        );
    }
    pass_uses(&r.h.src, &r.h.auth, &mut Progress::default()).await;
    assert_eq!(
        ours(&r.links().await, &id)["findings"],
        json!(["two_installs"])
    );
    let (s, v) = r.report(&token, &body(MAC)).await;
    assert_eq!(
        (s, &v["reason"]),
        (403, &json!("install_conflict")),
        "until it is cleared"
    );
    let clear = format!("/clients/{PC}/links/{id}/clear-installs");
    assert_eq!(r.admin("POST", &clear, None).await.0, 200);
    assert_eq!(r.report(&token, &body(MAC)).await.0, 204);

    // A person's session, however high their role, is no computer.
    let (s, v) = r.admin("PUT", "/self/report", Some(body(MAC))).await;
    assert_eq!((s, &v["code"]), (403, &json!("forbidden")));
    // Over plain HTTP the token is spent, and nothing is kept.
    r.a_minute_later(&id);
    let mut q = request("PUT", "/self/report", PC_IP, Some(&body(TV_MAC)));
    let v = format!("Bearer {token}").parse().unwrap();
    q.headers_mut().insert("authorization", v);
    let (s, v) = r.send(q).await;
    assert_eq!((s, &v["code"]), (403, &json!("insecure_transport")));
    assert_eq!(r.report(&token, &body(MAC)).await.0, 401);
}

// REQ: DSC-922 (AC 5) - a report that names another device's MAC is a finding and an audit entry. The
// configuration, who an address or a MAC is, and the groups are what they were.
#[tokio::test]
async fn dsc_922_report_never_becomes_a_matcher() {
    let r = rig();
    r.with_macs();
    let (id, token) = r.linked(false, true).await;
    let src = &r.h.src;
    let state = || {
        let clients = &src.pipeline.current().policy.clients;
        let who = |mac: Option<[u8; 6]>, ip: [u8; 4]| {
            let i = crate::explain::resolve_identity(
                clients,
                &src.pipeline.neighbors,
                &src.pipeline.workloads,
                ip.into(),
                None,
                mac,
            )
            .ident;
            (i.client, clients.primary_group(i).name.to_string())
        };
        let m = |last: u8| Some([0x02, 0x00, 0x5e, 0x00, 0x53, last]);
        (
            serde_json::to_value(&**src.config.load()).unwrap(),
            [
                who(m(2), [192, 0, 2, 99]),
                who(m(1), [192, 0, 2, 99]),
                who(None, PC_IP),
                who(None, [192, 0, 2, 80]),
            ],
            src.config.load_full(),
        )
    };
    let before = state();
    assert_eq!(before.1[0].0, Some(1), "the TV's MAC");
    assert_eq!(before.1[1].0, None, "nobody's");
    for mac in [MAC, TV_MAC] {
        let _ = r.report(&token, &body(mac)).await;
        r.a_minute_later(&id);
    }
    assert_eq!(r.report(&token, &body(TV_MAC)).await.0, 204);
    let after = state();
    assert_eq!((&after.0, &after.1), (&before.0, &before.1));
    assert!(
        Arc::ptr_eq(&before.2, &after.2),
        "no configuration was built"
    );
    assert!(source(src, TV, [192, 0, 2, 80].into()).attributed);
    assert!(!source(src, TV, PC_IP.into()).attributed);

    let list = r.links().await;
    let l = ours(&list, &id);
    assert_eq!(l["findings"], json!(["report_conflict"]));
    assert_eq!(
        l["reportConflicts"],
        json!([{ "field": "mac", "device": TV, "name": "tv" }])
    );
    let log = r.audit();
    assert_eq!(
        log.matches("device.report.conflict").count(),
        1,
        "told once: {log}"
    );
    for part in [TV, "192.0.2.70", &format!("device:{PC}/{id}")] {
        assert!(log.contains(part), "{part}: {log}");
    }
    assert!(!log.contains("PLANTED") && !log.contains("5e0053"), "{log}");
}

// REQ: DSC-922 (AC 6) - a viewer sees when a report came and nothing of it, not even that it conflicts; an
// operator reads it.
#[tokio::test]
async fn dsc_922_a_viewer_sees_only_the_time() {
    let r = rig();
    r.with_macs();
    let (id, token) = r.linked(false, true).await;
    assert_eq!(r.report(&token, &body(TV_MAC)).await.0, 204);
    let list = format!("/clients/{PC}/links");
    let one = format!("/clients/{PC}/links/{id}/report");
    for (name, role, reads) in [
        ("vic", Role::Viewer, false),
        ("olive", Role::Operator, true),
    ] {
        let (cookie, csrf) = r.user(name, role);
        let (s, v) = r.as_user(&cookie, &csrf, "GET", &list, None).await;
        assert_eq!(s, 200);
        let l = ours(&v, &id);
        assert!(l["reportedAt"].is_string(), "{name}: {l}");
        assert_eq!(
            l["findings"] == json!(["report_conflict"]),
            reads,
            "{name}: {l}"
        );
        assert_eq!(l.get("reportConflicts").is_some(), reads, "{name}: {l}");
        assert!(!v.to_string().contains("5e0053"), "{name}");
        let (s, v) = r.as_user(&cookie, &csrf, "GET", &one, None).await;
        assert_eq!(s, if reads { 200 } else { 403 }, "{name}: {v}");
        assert_eq!(v.to_string().contains("PLANTED"), reads, "{name}: {v}");
    }
    // The computer itself reads nothing back.
    let me = Some((token.as_str(), Some(INSTALL)));
    let (_, v) = r.app("GET", "/self", PC_IP, me, None).await;
    assert!(
        !v.to_string().contains("PLANTED") && !v.to_string().contains("onflict"),
        "{v}"
    );
}

// REQ: DSC-922, API-909 (design section 3, Confirmation) - the matcher that is offered comes from the node; the
// app's word confirms it, or takes the offer away with a finding. It never makes one.
#[tokio::test]
async fn dsc_922_the_reported_mac_beside_the_offered_matcher() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    let (_, v) = r.open(&made["code"], INSTALL).await;
    let token = v["token"].as_str().unwrap();
    let id = made["info"]["id"].as_str().unwrap();
    let mut cfg = (**r.h.src.config.load()).clone();
    cfg.client[0].match_keys = vec![wrendns_config::SafeString::new("192.0.2.0/24").unwrap()];
    cfg.client[0].fixed.clear();
    in_force(&r.h.src, cfg);
    let look = async || {
        let list = r.links().await;
        let l = ours(&list, id).clone();
        (l["findings"].clone(), l.get("offeredMatcher").cloned())
    };
    // The node holds no MAC for the address, so a reported one has nothing to agree with.
    assert_eq!(r.report(token, &body(MAC)).await.0, 204);
    let (f, m) = look().await;
    let m = m.unwrap();
    assert_eq!(
        (&f, &m["matcher"], &m["reported"]),
        (&json!([]), &json!("192.0.2.70"), &json!(false))
    );
    r.h.src
        .pipeline
        .neighbors
        .replace([(PC_IP.into(), [2, 0, 0x5e, 0, 0x53, 1])]);
    let (_, m) = look().await;
    let m = m.unwrap();
    assert_eq!((&m["matcher"], &m["reported"]), (&json!(MAC), &json!(true)));
    r.a_minute_later(id);
    assert_eq!(r.report(token, &body(TV_MAC)).await.0, 204);
    let (f, m) = look().await;
    assert_eq!((f, m), (json!(["other_mac"]), None));
}

// REQ: DSC-922, API-007 (ADR-1226 point 4) - no agent reads a report, whatever its scopes, and nobody reads one
// through the cloud, an administrator included. An administrator's own token on the local network does.
#[tokio::test]
async fn dsc_922_no_agent_and_no_cloud_relay_reads_a_report() {
    let r = rig();
    let (id, token) = r.linked(false, true).await;
    assert_eq!(r.report(&token, &body(MAC)).await.0, 204);
    let path = format!("/api/v1/clients/{PC}/links/{id}/report");
    let (s, v) = r.send(r.h.request("GET", &path, None)).await;
    assert_eq!(s, 200, "{v}");

    let state = r.h.auth.state();
    let made = wrendns_verdict::unix_now();
    let bot = agent(&r);
    let bearer = |path: &str| {
        let mut q = r.h.request("GET", path, None);
        let v = format!("Bearer {bot}").parse().unwrap();
        q.headers_mut().insert("authorization", v);
        q
    };
    let list = format!("/api/v1/clients/{PC}/links");
    let (s, v) = r.send(bearer(&list)).await;
    assert_eq!(s, 200, "{v}");
    assert!(
        !v.to_string().contains("sams-pc") && !v.to_string().contains("PLANTED"),
        "{v}"
    );
    let (s, v) = r.send(bearer(&path)).await;
    assert_eq!(s, 403, "{v}");

    // Signed in through the cloud, with all that this needs: the list of links is answered, a report is not.
    let sub = "sub-1";
    state
        .upsert_hosted_subject(
            sub,
            "https://id.example",
            "operator",
            None,
            false,
            "root",
            made,
        )
        .unwrap();
    state
        .set_hosted_totp(sub, Some(b"a secret of the test"), true, made)
        .unwrap();
    let user = state.user_by_name("root").unwrap().unwrap();
    let meta = wrendns_store::state::SessionMeta {
        origin: "relayed",
        auth_kind: "hosted_oidc",
        host_class: "hosted",
        node_factor_verified: true,
        made_on_lan: false,
        hosted_subject: Some(sub),
    };
    let from = [198, 51, 100, 42].into();
    let session = r.h.auth.start_session_with_meta(&user, from, made, meta);
    let cookie = format!("{HOST_COOKIE}={}", session.unwrap().cookie);
    let relayed = async |path: &str| {
        let mut q = r.h.request("GET", path, None);
        q.headers_mut().remove("authorization");
        q.headers_mut().insert("cookie", cookie.parse().unwrap());
        q.extensions_mut().insert(TlsConnection);
        q.extensions_mut().insert(wrendns_api::auth::RelayContext {
            reported_ip: from,
            correlation_id: None,
            from_tunnel_address: false,
        });
        // The router as the tunnel reaches it.
        let app = crate::http::relayed_api_router(Arc::clone(&r.h.src), Arc::clone(&r.h.auth));
        let answer = tower::ServiceExt::oneshot(app, q).await.unwrap();
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
        let v: Value = serde_json::from_slice(&bytes.unwrap()).unwrap_or_default();
        (status, v)
    };
    let (s, v) = relayed(&list).await;
    assert_eq!(s, 200, "{v}");
    assert!(!v.to_string().contains("PLANTED"), "{v}");
    let (s, v) = relayed(&path).await;
    assert_eq!((s, &v["code"]), (403, &json!("remote_not_allowed")), "{v}");
}

// REQ: DSC-922, API-909 (T42.8) - the tool for agents says when a computer last reported, and nothing of the report or of
// what it shares with another device, to an administrator's own token too.
#[tokio::test]
async fn dsc_922_the_tool_gives_only_the_time_of_a_report() {
    let r = rig();
    r.with_macs();
    let (id, token) = r.linked(false, true).await;
    assert_eq!(r.report(&token, &body(TV_MAC)).await.0, 204);
    let list = r.links().await;
    let l = ours(&list, &id);
    assert_eq!(l["findings"], json!(["report_conflict"]));
    for bearer in [agent(&r), r.h.bearer.clone()] {
        let v = ask_tool(&r, &bearer, PC).await;
        let said = &v["structuredContent"]["device"]["links"][0];
        assert_eq!(said["reportedAt"], l["reportedAt"], "{v}");
        let text = v.to_string().to_lowercase();
        for p in ["planted", "conflict\"", "reportconflicts", TV, "5e0053"] {
            assert!(!text.contains(p), "{p}: {text}");
        }
    }
}
