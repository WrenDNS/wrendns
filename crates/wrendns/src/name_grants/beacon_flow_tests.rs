// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919, CLU-010 (ADR-1242) - how a companion finds WrenDNS, through the API and through a DNS query, and
//! what an administrator changes of it.

use axum::http::request::Builder;
use wrendns_net::{QueryHandler as _, RequestMeta, Response, Transport};

use super::super::beacon;
use super::*;

const API: &str = "[api]\npublic_url = \"https://pi-a.example.org\"\n";
const URL: &str = "/.well-known/wrendns";
const LOCAL: &str = "/api/v1/local-settings/default";

/// A node whose administrator lets everybody ask it.
fn open_to_all() -> Harness {
    let settings = SETTINGS.split("[access]").next().unwrap();
    let all = "[access]\nallowed_networks = [\"0.0.0.0/0\"]\n";
    let h = harness_in(&format!("{settings}{all}{API}"), None);
    ready(&h);
    h
}

/// Puts the configuration in force into the pipeline, and works out what is found.
async fn refreshed(h: &Harness) {
    let cfg = h.src.config.load_full();
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    h.src.pipeline.reload(
        Arc::new(wrendns_upstream::Router::from_config(&cfg).unwrap_or_default()),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    beacon::refresh(&h.src).await;
}

fn from(address: &str) -> Builder {
    Request::builder()
        .method("GET")
        .uri(URL)
        .extension(axum::extract::ConnectInfo(SocketAddr::new(
            address.parse().unwrap(),
            40000,
        )))
}

async fn get(h: &Harness, req: Builder) -> (StatusCode, Value) {
    send(h, req.body(Body::empty()).unwrap()).await
}

/// REQ: API-919 - the answer without a sign-in: only at home, over the node's own HTTPS, never through a proxy, a
/// public listener or the remote connection, and limited.
#[tokio::test]
async fn api_919_only_a_caller_at_home_is_told() {
    let h = open_to_all();
    refreshed(&h).await;
    let (s, v) = get(&h, from(HERE).extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({
            "v": 1,
            "wrendns": { "url": "https://pi-a.example.org", "api": "/api/v1", "approval": true },
            "services": [],
        }),
        "no node, version or address"
    );

    // Away: as if it were switched off.
    let (s, away) = get(&h, from("198.51.100.7").extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{away}");
    // A forwarder on this machine would hide who calls.
    let (s, _) = get(&h, from("127.0.0.1").extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The remote connection, whatever address it states.
    let far = from(HERE)
        .extension(TlsConnection)
        .extension(wrendns_api::auth::ThroughTunnel);
    // The node's own door refuses it; the route's refusal is tested in `wrendns-api`.
    assert_eq!(get(&h, far).await.0, StatusCode::FORBIDDEN);
    let (s, v) = get(&h, from(HERE)).await;
    assert_eq!(
        (s, &v["code"]),
        (StatusCode::FORBIDDEN, &json!("insecure_transport"))
    );
    let proxied = from(HERE)
        .extension(TlsConnection)
        .header("x-forwarded-for", "10.20.0.9");
    assert_eq!(get(&h, proxied).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    for (public, proxy_protocol) in [(true, false), (false, true)] {
        let r = from(HERE)
            .extension(TlsConnection)
            .extension(wrendns_api::auth::ListenerMeta {
                public,
                proxy_protocol,
            });
        assert_eq!(get(&h, r).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // One was answered above; the callers that were turned away used up none.
    for _ in 1..30 {
        let (s, _) = get(&h, from(HERE).extension(TlsConnection)).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (s, v) = get(&h, from(HERE).extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    let (s, _) = get(&h, from(THERE).extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::OK, "another address has its own calls");

    let h = open_to_all();
    let mut off = (*h.src.config.load_full()).clone();
    off.local.companion_discovery = false;
    h.src.config.store(Arc::new(off));
    refreshed(&h).await;
    let (s, v) = get(&h, from(HERE).extension(TlsConnection)).await;
    assert_eq!((s, v), (StatusCode::NOT_FOUND, away));
}

/// REQ: API-919 - a companion is listed when the approval says so, until an administrator takes it back; and not
/// while it waits for a confirmation after a restore.
#[tokio::test]
async fn api_919_an_administrator_decides_who_is_listed() {
    let (h, root) = node(API).await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    assert_eq!(app.put(&h).await.0, StatusCode::OK);
    let listed = async || {
        refreshed(&h).await;
        let (s, v) = get(&h, from(THERE).extension(TlsConnection)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["services"].as_array().unwrap().clone()
    };
    // `approved` doesn't name it: nothing is listed that nobody ticked.
    assert_eq!(listed().await, Vec::<Value>::new());
    let url = "/api/v1/name-grants/films-app";
    let v = ok(&h, &root, "PATCH", url, json!({ "findable": true })).await;
    assert_eq!(v["findable"], true);
    let services = listed().await;
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["name"], "Films");
    assert_eq!(services[0]["url"], "https://films.home.example.net");
    let v = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(v["discovery"]["state"], "on");
    assert_eq!(v["discovery"]["services"], json!(["films-app"]));

    // On hold after a restore.
    let held = Row {
        on_hold: true,
        ..row(&h, "films-app").unwrap()
    };
    let grants = |r: &Row| {
        store::save(
            h.auth.state(),
            &[("films-app".into(), r.clone())],
            &[],
            1,
            "t",
        )
        .unwrap();
        store::grants_of(h.auth.state())
    };
    assert!(!grants(&held)[0].findable && grants(&held)[0].records.is_some());
    let back = Row {
        on_hold: false,
        ..held
    };
    assert!(grants(&back)[0].findable);

    ok(&h, &root, "PATCH", url, json!({ "findable": false })).await;
    assert_eq!(listed().await, Vec::<Value>::new());

    // The box in the approval.
    ok(&h, &root, "DELETE", url, Value::Null).await;
    let mut app = App::new(2);
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let (_, code) = app.code(&h).await;
    let body = json!({ "code": code, "label": "films", "findable": true });
    let v = ok(&h, &root, "POST", "/api/v1/name-grants/approve", body).await;
    assert_eq!(v["findable"], true);
    assert_eq!(listed().await.len(), 0, "it has set no records yet");
    assert_eq!(app.put(&h).await.0, StatusCode::OK);
    assert_eq!(listed().await.len(), 1);
}

/// A row of a build that doesn't know the choice isn't listed.
#[test]
fn api_919_a_row_without_the_choice_is_not_listed() {
    let old = r#"{"key":"k","issuer":"i","label":"films","name":"Films","created":1,"by":"a"}"#;
    let r: Row = serde_json::from_str(old).unwrap();
    assert!(!r.findable);
    assert!(!r.body().contains("findable"), "an older build reads it");
}

/// REQ: API-919, DNS-010 - the names through the whole query path: a client at home is answered, one away
/// isn't, and no device gets the companions' name.
#[tokio::test]
async fn api_919_the_names_are_answered_on_the_query_path() {
    let h = open_to_all();
    let p = &h.src.pipeline;
    p.router_leases
        .store(Arc::new(lease("10.20.0.66", OTHER_MAC, "companion")));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let table = tokio::spawn(crate::device_dns::run(Arc::clone(p), false, stopped));
    refreshed(&h).await;
    let taken_over = || *p.device_names.load().companions != beacon::Found::default();
    for _ in 0..100 {
        if taken_over() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(taken_over());
    let reserved = "companion.home.example.net";
    let names = p.device_names.load().named.clone();
    assert!(names.iter().all(|n| n.name != reserved), "{names:?}");

    let ask = |name: &str, peer: &str| {
        let mut req = [0u8; 512];
        let name = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        let qtype = wrendns_proto::rtype::SRV;
        let len = wrendns_proto::build_query(&mut req, 1, &name, qtype, 1, true, None).unwrap();
        let meta = RequestMeta {
            peer: SocketAddr::new(peer.parse().unwrap(), 1000),
            local: None,
            transport: Transport::Udp,
            client_id: None,
            gated: false,
        };
        let mut out = [0u8; 4096];
        match crate::pipeline::Handler(Arc::clone(p)).handle(&req[..len], &meta, &mut out) {
            Response::Ready(len) => wrendns_proto::summarize(&out[..len]).unwrap().answers,
            _ => 0,
        }
    };
    let service = "_wrendns._tcp.home.example.net";
    assert_eq!(ask(service, HERE), 1);
    assert_eq!(ask(service, "198.51.100.7"), 0, "away");
    let _ = stop.send(true);
    let _ = table.await;
}

/// REQ: API-919 - the two settings, through the API: on is left out of what is stored, and an address is no name.
#[tokio::test]
async fn api_919_the_settings_are_an_operators() {
    // `[local]` in the file has the domain, which the entry keeps.
    let (h, root) = node(API).await;
    let put = async |body: Value| as_session(&h, &root, "PUT", LOCAL, body).await;
    let (s, v) = put(json!({ "shared_name": "dns.home.example.net" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["shared_name"], "dns.home.example.net");
    assert_eq!(v["after"]["companion_discovery"], true);
    let (s, v) = put(json!({ "companion_discovery": false, "shared_name": "" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["companion_discovery"], false);
    assert_eq!(v["after"]["shared_name"], Value::Null);
    for bad in [
        "10.20.0.53",
        "dns",
        "companion.home.example.net",
        "a b.example.org",
    ] {
        let (s, v) = put(json!({ "shared_name": bad })).await;
        assert!(s.is_client_error(), "{bad}: {v}");
    }
}

/// REQ: CLU-010 - neither setting is stored while a member's build doesn't know it; saving the others goes on.
#[tokio::test]
async fn clu_010_the_settings_wait_for_every_member() {
    let _turn = GATE.lock().await;
    let (_replica, old) = crate::credential_tests::older_primary_and_replica_features(
        "1.2.0",
        None,
        Some(vec!["companion_names".into()]),
    )
    .await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in(SETTINGS, Some(Arc::clone(&old.primary)));
    for body in [
        json!({ "companion_discovery": false }),
        json!({ "shared_name": "dns.home.example.net" }),
    ] {
        let (s, _, v) = h.call("PUT", LOCAL, Some(&body)).await;
        assert_eq!(
            (s, &v["code"]),
            (StatusCode::CONFLICT, &json!("upgrade_required"))
        );
    }
    let (s, _, v) = h
        .call(
            "PUT",
            LOCAL,
            Some(&json!({ "device_ttl": 30, "companion_discovery": true })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e = crate::managed::entries(h.auth.state()).local.unwrap();
    for k in ["companion_discovery", "shared_name"] {
        assert!(e.get(k).is_none(), "an older member reads it: {e}");
    }
    // A file that sets one names it in every stored entry: any save waits.
    let named = SETTINGS.replace(
        "[api.tls]",
        "shared_name = \"dns.home.example.net\"\n[api.tls]",
    );
    let h = harness_in(&named, Some(Arc::clone(&old.primary)));
    let (s, _, v) = h
        .call("PUT", LOCAL, Some(&json!({ "device_ttl": 30 })))
        .await;
    assert_eq!(
        (s, &v["code"]),
        (StatusCode::CONFLICT, &json!("upgrade_required"))
    );
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();
}
