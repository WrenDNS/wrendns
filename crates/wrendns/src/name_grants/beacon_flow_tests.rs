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
    open_with("")
}

/// The same with `more`: fields of `[local]` first, then tables.
fn open_with(more: &str) -> Harness {
    let settings = SETTINGS.split("[access]").next().unwrap();
    let (local, tables) = more.split_at(more.find('[').unwrap_or(more.len()));
    let settings = settings.replace("[api.tls]", &format!("{local}[api.tls]"));
    let all = "[access]\nallowed_networks = [\"0.0.0.0/0\"]\n";
    let h = harness_in(&format!("{settings}{all}{API}{tables}"), None);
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

/// REQ: API-919, API-917 (ADR-1243) - a companion that is reached at another address than it calls from is listed by
/// the name that leads to where it is reached. The address that it calls from is told nowhere.
#[tokio::test]
async fn api_919_a_companion_is_listed_where_it_is_reached() {
    const AT: &str = "10.20.0.41";
    let (h, root) = node(API).await;
    let mut app = App::new(1);
    app.reached = Some(AT.parse().unwrap());
    app.mac = None;
    app.approved(&h, &root).await;
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = "/api/v1/name-grants/films-app";
    ok(&h, &root, "PATCH", url, json!({ "findable": true })).await;
    refreshed(&h).await;
    assert_eq!(
        h.src.config.load().name_grant[0].calls_from,
        Some(HERE.parse().unwrap())
    );
    let (s, v) = get(&h, from(THERE).extension(TlsConnection)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["services"][0]["host"], HOST, "{v}");
    assert!(!v.to_string().contains(HERE), "{v}");

    // What the listed instance leads to.
    let p = h.src.pipeline.current();
    let named = |n: &str| wrendns_proto::NameBuf::from_presentation(n).unwrap();
    let instance = named("films-app._films-app._tcp.home.example.net");
    assert!(p.policy.local.holds(&instance, wrendns_proto::rtype::SRV).1);
    let reached: Vec<IpAddr> = vec![AT.parse().unwrap()];
    assert_eq!(p.policy.local.addresses(&named(HOST)), reached);
}

/// A row of a build that doesn't know the choice isn't listed.
#[test]
fn api_919_a_row_without_the_choice_is_not_listed() {
    let old = r#"{"key":"k","issuer":"i","label":"films","name":"Films","created":1,"by":"a"}"#;
    let r: Row = serde_json::from_str(old).unwrap();
    assert!(!r.findable);
    assert!(!r.body().contains("findable"), "an older build reads it");
}

/// A node with `more` settings that lets everybody ask, and the task that takes the names over.
struct Asked {
    h: Harness,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Asked {
    async fn of(more: &str) -> Self {
        let h = open_with(more);
        let p = Arc::clone(&h.src.pipeline);
        p.router_leases
            .store(Arc::new(lease("10.20.0.66", OTHER_MAC, "companion")));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(crate::device_dns::run(Arc::clone(&p), false, stopped));
        refreshed(&h).await;
        for _ in 0..100 {
            let found = p.companion_discovery.load_full();
            if Arc::ptr_eq(&p.device_names.load().companions, &found) {
                return Self { h, stop };
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the table never took the names over");
    }

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut req = [0u8; 512];
        let name = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        let len = wrendns_proto::build_query(&mut req, 1, &name, qtype, 1, true, None).unwrap();
        req[..len].to_vec()
    }

    /// The code and the answers' data; `None` when nothing here answers.
    fn read(r: &Response, out: &[u8]) -> Option<(u16, Vec<Vec<u8>>)> {
        let Response::Ready(len) = r else { return None };
        let out = &out[..*len];
        let all = wrendns_proto::records(out).unwrap().map(Result::unwrap);
        let answers = all.filter(|r| r.section == wrendns_proto::Section::Answer);
        Some((
            wrendns_proto::summarize(out).unwrap().rcode,
            answers.map(|r| r.rdata(out).to_vec()).collect(),
        ))
    }

    fn ask(&self, name: &str, qtype: u16, peer: &str) -> Option<(u16, Vec<Vec<u8>>)> {
        let meta = RequestMeta {
            peer: SocketAddr::new(peer.parse().unwrap(), 1000),
            local: None,
            transport: Transport::Udp,
            client_id: None,
            gated: false,
        };
        let mut out = [0u8; 4096];
        let handler = crate::pipeline::Handler(Arc::clone(&self.h.src.pipeline));
        let r = handler.handle(&Self::query(name, qtype), &meta, &mut out);
        Self::read(&r, &out)
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

const COMPANION: &str = "companion.home.example.net";
const SERVICE: &str = "_wrendns._tcp.home.example.net";
const AWAY: &str = "198.51.100.7";

/// Records of the administrator's own.
fn own(name: &str, address: &str) -> String {
    format!("[[record]]\nname = \"{name}\"\ntype = \"A\"\nvalue = \"{address}\"\n")
}

/// REQ: API-919, DNS-010 - the names through the whole query path: a client at home is answered, one away
/// isn't, a type without a record is no data, and no device gets the companions' name.
#[tokio::test]
async fn api_919_the_names_are_answered_on_the_query_path() {
    use wrendns_proto::rtype;
    let shared = own("dns.home.example.net", "10.20.0.53");
    let a = Asked::of(&format!("shared_name = \"dns.home.example.net\"\n{shared}")).await;
    let names = a.h.src.pipeline.device_names.load().named.clone();
    assert!(names.iter().all(|n| n.name != COMPANION), "{names:?}");
    assert_eq!(
        a.ask(COMPANION, rtype::A, HERE),
        Some((0, vec![vec![10, 20, 0, 53]]))
    );
    // 65: HTTPS.
    for t in [rtype::AAAA, 65] {
        assert_eq!(a.ask(COMPANION, t, HERE), Some((0, vec![])), "type {t}");
    }
    // ANY is answered for every name alike, before the names are looked at.
    let any = a.ask(COMPANION, 255, HERE);
    assert_eq!(any, a.ask("dns.home.example.net", 255, HERE));
    assert_eq!(a.ask(SERVICE, rtype::SRV, HERE).unwrap().1.len(), 1);
    for (n, t) in [(COMPANION, rtype::A), (SERVICE, rtype::SRV)] {
        assert!(a.ask(n, t, AWAY).is_none_or(|(_, r)| r.is_empty()), "{n}");
        // A relayed query has no address that counts.
        let q = Asked::query(n, t);
        let q = wrendns_proto::parse_query(&q).unwrap();
        let names = a.h.src.pipeline.device_names.load();
        assert_eq!(names.answer(&q, None, &mut [0; 1500], None), None, "{n}");
    }
}

/// REQ: API-919 - an administrator's own record is what everybody gets.
#[tokio::test]
async fn api_919_an_own_record_wins_on_the_query_path() {
    let a = Asked::of(&own(COMPANION, "10.20.0.99")).await;
    for peer in [HERE, AWAY] {
        let got = a.ask(COMPANION, wrendns_proto::rtype::A, peer);
        assert_eq!(got, Some((0, vec![vec![10, 20, 0, 99]])), "{peer}");
    }
}

/// REQ: API-919 (ADR-1242 point 6) - a wildcard stays the answer for whom WrenDNS has none: a client away, and
/// everybody while nothing is known that could be called.
#[tokio::test]
async fn api_919_a_wildcard_stays_the_answer_where_wrendns_gives_none() {
    use wrendns_proto::rtype;
    let wild = own("*.home.example.net", "10.20.0.99");
    let shared = own("dns.home.example.net", "10.20.0.53");
    let a = Asked::of(&format!(
        "shared_name = \"dns.home.example.net\"\n{shared}{wild}"
    ))
    .await;
    let wildcard = Some((0, vec![vec![10, 20, 0, 99]]));
    let ours = Some((0, vec![vec![10, 20, 0, 53]]));
    assert_eq!(a.ask(COMPANION, rtype::A, HERE), ours);
    assert_eq!(a.ask(COMPANION, rtype::A, AWAY), wildcard);
    assert_eq!(a.ask("other.home.example.net", rtype::A, HERE), wildcard);
    assert_eq!(a.ask(SERVICE, rtype::SRV, HERE).unwrap().1.len(), 1);
    assert_eq!(a.ask(SERVICE, rtype::A, AWAY), wildcard);

    // Nothing to call: the API listens on this machine only.
    let h = harness_in(
        &format!("{SETTINGS}[api]\nlisten = \"127.0.0.1:8053\"\n{wild}"),
        None,
    );
    refreshed(&h).await;
    assert_eq!(beacon::shown(&h.src).state, "no_address");
    let (stop, _) = tokio::sync::watch::channel(false);
    let a = Asked { h, stop };
    assert_eq!(a.ask(COMPANION, rtype::A, "127.0.0.1"), wildcard);
}

/// REQ: API-919 - a request that leaves the two settings out keeps them: another page has the other fields.
#[tokio::test]
async fn api_919_a_request_without_the_settings_keeps_them() {
    let (h, root) = node(API).await;
    let body = json!({ "companion_discovery": false, "shared_name": "dns.home.example.net" });
    ok(&h, &root, "PUT", LOCAL, body).await;
    let v = ok(&h, &root, "PUT", LOCAL, json!({ "device_ttl": 30 })).await;
    assert_eq!(v["after"]["device_ttl"], 30);
    assert_eq!(v["after"]["companion_discovery"], false);
    assert_eq!(v["after"]["shared_name"], "dns.home.example.net");
    let body = json!({ "companion_discovery": true, "shared_name": null });
    let v = ok(&h, &root, "PUT", LOCAL, body).await;
    assert_eq!(v["after"]["shared_name"], Value::Null);
    assert_eq!(v["after"]["companion_discovery"], true);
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
