// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919, CLU-010 (ADR-1242) - how a companion finds WrenDNS, through the API and through a DNS query, and
//! what an administrator changes of it.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use axum::http::request::Builder;
use wrendns_net::{QueryHandler as _, RequestMeta, Response, Transport};

use super::super::{beacon, home_public};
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
    let mut policy = crate::pipeline::Policy::from_config(&cfg, local);
    policy.zones = Arc::new(crate::server::load_zones(&cfg).unwrap());
    h.src.pipeline.reload(
        Arc::new(wrendns_upstream::Router::from_config(&cfg).unwrap_or_default()),
        policy,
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
        let a = Self { h, stop };
        a.reloaded().await;
        a
    }

    /// Puts the configuration in force, and waits until the table of the device names has it.
    async fn reloaded(&self) {
        refreshed(&self.h).await;
        let p = &self.h.src.pipeline;
        for _ in 0..1_200 {
            let found = p.companion_discovery.load_full();
            if Arc::ptr_eq(&p.device_names.load().companions, &found) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the table never took the names over");
    }

    /// Changes the configuration and reloads.
    async fn change(&self, change: impl FnOnce(&mut wrendns_config::Config)) {
        let mut cfg = (*self.h.src.config.load_full()).clone();
        change(&mut cfg);
        self.h.src.config.store(Arc::new(cfg));
        self.reloaded().await;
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
        let (r, out) = self.handle(name, qtype, peer);
        Self::read(&r, &out)
    }

    /// The RDATA of the SOA of the answer, in whichever section it is.
    fn soa(&self, name: &str, qtype: u16, peer: &str) -> Vec<u8> {
        let (Response::Ready(len), out) = self.handle(name, qtype, peer) else {
            panic!("{name}: no answer");
        };
        let out = &out[..len];
        wrendns_proto::records(out)
            .unwrap()
            .map(Result::unwrap)
            .find(|r| r.rtype == wrendns_proto::rtype::SOA)
            .map_or_else(|| panic!("{name}: no SOA"), |r| r.rdata(out).to_vec())
    }

    fn handle(&self, name: &str, qtype: u16, peer: &str) -> (Response, Vec<u8>) {
        let meta = RequestMeta {
            peer: SocketAddr::new(peer.parse().unwrap(), 1000),
            local: None,
            transport: Transport::Udp,
            client_id: None,
            gated: false,
        };
        let mut out = vec![0u8; 4096];
        let handler = crate::pipeline::Handler(Arc::clone(&self.h.src.pipeline));
        let r = handler.handle(&Self::query(name, qtype), &meta, &mut out);
        (r, out)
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

const APEX: &str = "home.example.net";

fn wire(name: &str) -> Vec<u8> {
    wrendns_proto::NameBuf::from_presentation(name)
        .unwrap()
        .as_wire()
        .to_vec()
}

/// REQ: DNS-911, DNS-018 - through the whole query path: the home's domain answers with the shared address,
/// a reverse zone and a location's subtree name it in their SOA and name servers, only for a client at
/// home; and a reload that switches it off, or gives the domain a record of the owner's, takes over.
#[tokio::test]
async fn dns_911_the_home_domain_on_the_query_path() {
    use wrendns_proto::{rcode, rtype};
    let shared = own("dns.home.example.net", "10.20.0.53");
    let tables = "[[zone]]\nname = \"20.10.in-addr.arpa\"\n[[zone.record]]\nname = \"1.1.20.10.in-addr.arpa\"\ntype = \"PTR\"\nvalue = \"x.example.org\"\n[[location]]\nslug = \"lab\"\nnetworks = [\"10.21.0.0/16\"]\n[[location]]\nslug = \"shed\"\ndomain = \"cabin.lan\"\nnetworks = [\"10.22.0.0/16\"]\n";
    let a = Asked::of(&format!(
        "shared_name = \"dns.home.example.net\"\nhome_domain_answer = true\n{shared}{tables}"
    ))
    .await;
    let theirs = |r: Option<(u16, Vec<Vec<u8>>)>| r.is_none_or(|(_, d)| d.is_empty());
    let shared_address = Some((rcode::NOERROR, vec![vec![10, 20, 0, 53]]));
    let dns = wire("dns.home.example.net");
    let ns = Some((rcode::NOERROR, vec![dns.clone()]));
    let localhost = wire("localhost");

    assert_eq!(a.ask(APEX, rtype::A, HERE), shared_address);
    assert_eq!(
        a.ask(APEX, rtype::AAAA, HERE),
        Some((rcode::NOERROR, vec![]))
    );
    assert!(theirs(a.ask(APEX, rtype::A, AWAY)));

    let reverse = "20.10.in-addr.arpa";
    let unknown = "9.9.20.10.in-addr.arpa";
    assert_eq!(a.ask(reverse, rtype::NS, HERE), ns);
    assert!(a.soa(reverse, rtype::SOA, HERE).starts_with(&dns));
    assert!(a.soa(unknown, rtype::PTR, HERE).starts_with(&dns));
    assert!(a.soa(reverse, rtype::SOA, AWAY).starts_with(&localhost));
    assert_eq!(
        a.ask(reverse, rtype::NS, AWAY),
        Some((rcode::NOERROR, vec![localhost.clone()]))
    );

    // A location's subtree that no public zone can have: SOA and name servers, no address.
    let shed = "shed.cabin.lan";
    assert_eq!(a.ask(shed, rtype::NS, HERE), ns);
    let (code, soa) = a.ask(shed, rtype::SOA, HERE).unwrap();
    assert_eq!((code, soa.len()), (rcode::NOERROR, 1));
    assert!(soa[0].starts_with(&dns));
    assert_eq!(a.ask(shed, rtype::A, HERE), Some((rcode::NOERROR, vec![])));

    // One that may be in a public zone: no data, so that whoever looks for that zone goes on; the SOA
    // of the no-data answer names the node.
    let lab = "lab.home.example.net";
    for t in [rtype::SOA, rtype::NS] {
        assert_eq!(a.ask(lab, t, HERE), Some((rcode::NOERROR, vec![])), "{t}");
        assert!(a.soa(lab, t, HERE).starts_with(&dns), "{t}");
        assert!(a.soa(lab, t, AWAY).starts_with(&localhost), "{t}");
    }
    assert_eq!(a.ask(lab, rtype::A, HERE), Some((rcode::NOERROR, vec![])));
    let missing = "nothing.lab.home.example.net";
    assert!(a.soa(missing, rtype::A, HERE).starts_with(&dns));
    assert!(a.soa(missing, rtype::A, AWAY).starts_with(&localhost));
    assert_eq!(a.ask(shed, rtype::NS, AWAY), Some((rcode::NOERROR, vec![])));

    a.change(|c| c.local.home_domain_answer = Some(false)).await;
    assert!(theirs(a.ask(APEX, rtype::A, HERE)));
    assert!(a.soa(reverse, rtype::SOA, HERE).starts_with(&localhost));
    assert_eq!(a.ask(shed, rtype::NS, HERE), Some((rcode::NOERROR, vec![])));

    // A private home domain: the other types are no data, through the query path too.
    a.change(|c| {
        c.local.home_domain_answer = Some(true);
        c.local.device_domain = Some("home.arpa".into());
        c.local.shared_name = Some("dns.home.arpa".into());
        let mut record = c.record[0].clone();
        record.name = "dns.home.arpa".into();
        c.record.push(record);
    })
    .await;
    for t in [rtype::MX, rtype::TXT] {
        assert_eq!(
            a.ask("home.arpa", t, HERE),
            Some((rcode::NOERROR, vec![])),
            "{t}"
        );
    }
    a.change(|c| {
        c.local.device_domain = Some(APEX.into());
        c.local.shared_name = Some("dns.home.example.net".into());
    })
    .await;

    a.change(|c| {
        let mut record = c.record[0].clone();
        record.name = "home.example.net".into();
        record.value = "10.20.0.99".into();
        c.record.push(record);
    })
    .await;
    for peer in [HERE, AWAY] {
        assert_eq!(
            a.ask(APEX, rtype::A, peer),
            Some((rcode::NOERROR, vec![vec![10, 20, 0, 99]])),
            "{peer}"
        );
    }
}

/// What the test upstream says to every question: no such name, a public `A`, the `A` of a server at
/// home, a failure, nothing at all, the shared address of WrenDNS, or the addresses that block a name.
const NO_NAME: u8 = 0;
const PUBLIC: u8 = 1;
const PRIVATE: u8 = 2;
const FAILING: u8 = 3;
const SILENT: u8 = 4;
const OWN: u8 = 5;
const BLOCKING: u8 = 6;

#[derive(Default)]
struct Upstream {
    says: AtomicU8,
    asked: AtomicUsize,
    /// The types asked for: bit 0 `A`, bit 1 `AAAA`.
    types: AtomicU8,
}

impl Upstream {
    async fn start(says: u8) -> (Arc<Self>, SocketAddr) {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        let this = Arc::new(Self::default());
        this.say(says);
        let mine = Arc::clone(&this);
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut b).await {
                let q = wrendns_proto::parse_query(&b[..n]).unwrap();
                mine.asked.fetch_add(1, Ordering::Relaxed);
                match q.qtype {
                    wrendns_proto::rtype::A => mine.types.fetch_or(1, Ordering::Relaxed),
                    wrendns_proto::rtype::AAAA => mine.types.fetch_or(2, Ordering::Relaxed),
                    _ => 0,
                };
                let says = mine.says.load(Ordering::Relaxed);
                let code = match says {
                    NO_NAME => wrendns_proto::rcode::NXDOMAIN,
                    FAILING => wrendns_proto::rcode::SERVFAIL,
                    SILENT => continue,
                    _ => wrendns_proto::rcode::NOERROR,
                };
                let mut out = [0u8; 512];
                let mut r = wrendns_proto::ResponseBuilder::new(&q, &mut out, code).unwrap();
                match (says, q.qtype) {
                    (PUBLIC, wrendns_proto::rtype::A) => {
                        r.answer_a(60, Ipv4Addr::new(192, 0, 2, 7)).unwrap();
                    }
                    (PRIVATE, wrendns_proto::rtype::A) => {
                        r.answer_a(60, Ipv4Addr::new(10, 9, 9, 9)).unwrap();
                    }
                    (OWN, wrendns_proto::rtype::A) => {
                        r.answer_a(60, Ipv4Addr::new(10, 20, 0, 53)).unwrap();
                    }
                    (BLOCKING, wrendns_proto::rtype::A) => {
                        r.answer_a(60, Ipv4Addr::UNSPECIFIED).unwrap();
                    }
                    (BLOCKING, wrendns_proto::rtype::AAAA) => {
                        r.answer_aaaa(60, std::net::Ipv6Addr::LOCALHOST).unwrap();
                    }
                    _ => {}
                }
                let len = r.finish(None).unwrap();
                let _ = s.send_to(&out[..len], from).await;
            }
        });
        (this, addr)
    }

    fn say(&self, says: u8) {
        self.says.store(says, Ordering::Relaxed);
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::Relaxed)
    }

    /// Waits until a question has arrived: a lookup can give up before a loaded machine has read it.
    async fn was_asked(&self) {
        for _ in 0..3_000 {
            if self.asked() > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("never asked");
    }
}

/// A node with a shared address whose upstream says `says`; `line`: one more of `[local]`.
async fn with_upstream(says: u8, line: &str) -> (Asked, Arc<Upstream>) {
    let shared = own("dns.home.example.net", "10.20.0.53");
    let (up, at) = Upstream::start(says).await;
    let a = Asked::of(&format!(
        "shared_name = \"dns.home.example.net\"\n{line}\n{shared}"
    ))
    .await;
    let theirs: wrendns_config::Config = toml::from_str(&format!(
        "[[upstream]]\nname = \"u\"\nurl = \"udp://{at}\"\n[[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n"
    ))
    .unwrap();
    a.change(|c| {
        c.upstream = theirs.upstream.clone();
        c.upstream_group = theirs.upstream_group.clone();
    })
    .await;
    (a, up)
}

impl Asked {
    /// One lookup of the home's domain, and what follows from it; whether there was an answer.
    async fn looked(&self) -> bool {
        // Fresh upstreams each time: a failed one would be passed over for a while.
        self.reloaded().await;
        let answered = home_public::check(&self.h.src).await;
        self.reloaded().await;
        answered
    }

    /// Lookups until one has an answer, for upstreams that answer each question. A lookup waits 2
    /// seconds for an answer, which a loaded machine can miss; one that had none changes nothing.
    /// How many it took.
    async fn answered(&self) -> usize {
        for tries in 1..=30 {
            if self.looked().await {
                return tries;
            }
        }
        panic!("no lookup had an answer");
    }

    /// Whether the home's domain gets the shared address at home; else it is as if there were nothing.
    fn answers(&self) -> bool {
        let a = self.ask(APEX, wrendns_proto::rtype::A, HERE);
        a.is_some_and(|(_, d)| d == [vec![10, 20, 0, 53]])
    }

    /// The card's state, and the addresses of other servers that it names, the public ones first.
    fn card(&self) -> (&'static str, Vec<String>) {
        let s = beacon::home_status(&self.h.src);
        let theirs = s.public.iter().chain(&s.others);
        (s.state, theirs.map(ToString::to_string).collect())
    }
}

/// REQ: DNS-911 - not set: nothing until a lookup has said that there is no other server; an address of
/// WrenDNS's own and one that blocks are none; another that appears later, at home or in public, ends the
/// answer, and the card says so.
#[tokio::test]
async fn dns_911_automatic_answers_only_without_another_servers_address() {
    let (a, up) = with_upstream(NO_NAME, "").await;
    let none: Vec<String> = Vec::new();
    assert!(!a.answers(), "nothing is known yet");
    assert_eq!(a.card(), ("looking", none.clone()));
    assert_eq!(up.asked(), 0, "working the names out asks nobody");

    let lookups = a.answered().await;
    assert!(a.answers());
    assert_eq!(a.card(), ("answers", none.clone()));
    assert_eq!(up.types.load(Ordering::Relaxed), 3, "A and AAAA");
    assert!(up.asked() <= 2 * lookups, "and no more");

    for ours in [OWN, BLOCKING] {
        up.say(ours);
        a.answered().await;
        assert!(a.answers(), "{ours}");
        assert_eq!(a.card(), ("answers", none.clone()), "{ours}");
    }

    up.say(PRIVATE);
    a.answered().await;
    assert!(!a.answers());
    assert_eq!(a.card(), ("other_server", vec!["10.9.9.9".to_owned()]));

    up.say(PUBLIC);
    a.answered().await;
    assert!(!a.answers());
    assert_eq!(a.card(), ("public_address", vec!["192.0.2.7".to_owned()]));

    up.say(NO_NAME);
    a.answered().await;
    assert!(a.answers());
}

/// REQ: DNS-911 - a domain that no public zone can have is asked for too: while a gateway names a server at
/// home there, every question for it goes on to the gateway.
#[tokio::test]
async fn dns_911_a_server_at_home_under_a_private_domain_is_left_alone() {
    use wrendns_proto::rtype;
    for domain in ["home.lan", "home.arpa"] {
        let (a, up) = with_upstream(PRIVATE, "").await;
        a.change(|c| c.local.device_domain = Some(domain.into()))
            .await;
        assert_eq!(a.card().0, "looking", "{domain}");
        a.answered().await;
        assert_eq!(
            a.card(),
            ("other_server", vec!["10.9.9.9".to_owned()]),
            "{domain}"
        );
        // Passed on: nothing yet, or what the gateway said, which the cache may hold by now.
        for t in [rtype::A, rtype::AAAA, rtype::SOA, rtype::NS, rtype::MX] {
            let gateway = (t == rtype::A).then(|| vec![10, 9, 9, 9]);
            let got = a.ask(domain, t, HERE).map(|(_, d)| d).unwrap_or_default();
            assert!(
                got.iter().eq(gateway.iter().take(got.len())),
                "{domain} {t}: {got:?}"
            );
        }
        up.say(NO_NAME);
        a.answered().await;
        assert_eq!(a.card().0, "answers", "{domain}");
        let shared = Some((0, vec![vec![10, 20, 0, 53]]));
        assert_eq!(a.ask(domain, rtype::A, HERE), shared, "{domain}");
    }
}

/// REQ: DNS-911 - `[api] public_url` can name a proxy in front of the node, by name or by address: that
/// address isn't WrenDNS's own, so another site behind the same proxy is left alone.
#[tokio::test]
async fn dns_911_a_proxy_in_the_public_url_is_no_address_of_the_nodes() {
    const PROXY: &str = "10.9.9.9";
    for url in ["https://proxy.home.example.net", "https://10.9.9.9"] {
        let (a, _up) = with_upstream(PRIVATE, "").await;
        a.change(|c| {
            c.api.public_url = Some(wrendns_config::SafeString::from(url));
            let mut record = c.record[0].clone();
            record.name = "proxy.home.example.net".into();
            record.value = PROXY.into();
            c.record.push(record);
        })
        .await;
        a.answered().await;
        assert!(!a.answers(), "{url}");
        assert_eq!(a.card(), ("other_server", vec![PROXY.to_owned()]), "{url}");

        // Without a shared address the proxy's is what WrenDNS answers itself, so nothing is taken.
        a.change(|c| c.local.shared_name = None).await;
        a.answered().await;
        let answered = a.ask(APEX, wrendns_proto::rtype::A, HERE);
        assert_eq!(
            answered,
            Some((0, vec![vec![10, 9, 9, 9]])),
            "{url}: {:?}",
            a.card()
        );
    }
}

/// REQ: DNS-911 - a public address and the setting not set: left alone, also for HTTPS; "always" answers,
/// "never" doesn't; the card's entry, sent back as read, stores nothing of it.
#[tokio::test]
async fn dns_911_a_public_address_until_the_setting_is_always() {
    let (a, _up) = with_upstream(PUBLIC, "").await;
    let public = vec!["192.0.2.7".to_owned()];
    a.answered().await;
    assert!(!a.answers());
    let passed = a.ask(APEX, wrendns_proto::rtype::HTTPS, HERE);
    assert!(passed.is_none_or(|(_, d)| d.is_empty()));

    let root = sign_in(&a.h, "root");
    let uri = "/api/v1/config/entries?kind=local";
    let v = ok(&a.h, &root, "GET", uri, Value::Null).await;
    let mut entry = v["items"][0]["definition"].clone();
    assert_eq!(entry["home_domain_answer"], Value::Null, "{v}");
    assert_eq!(
        entry["home_domain_status"],
        json!({ "state": "public_address", "addresses": [], "public": ["192.0.2.7"], "others": [], "located": false }),
        "{v}"
    );
    a.change(|c| c.local.home_domain_answer = Some(true)).await;
    assert!(a.answers());
    assert_eq!(a.card(), ("answers", public.clone()));

    // "Never" forgets what was looked up: back to automatic, nothing is answered before a new lookup.
    a.change(|c| c.local.home_domain_answer = Some(false)).await;
    a.answered().await;
    assert_eq!(a.card().0, "off");
    a.change(|c| c.local.home_domain_answer = None).await;
    assert!(!a.answers());
    assert_eq!(a.card().0, "looking");
    a.answered().await;
    assert_eq!(a.card(), ("public_address", public));

    // The entry sent back as read. Last: the save reloads the harness from its files.
    entry["hosts_files"] = Value::Array(vec![]);
    let set = v["items"][0]["setByFile"].as_array().cloned();
    for k in set.unwrap_or_default() {
        entry.as_object_mut().unwrap().remove(k.as_str().unwrap());
    }
    ok(&a.h, &root, "PUT", LOCAL, entry).await;
    let stored = crate::managed::entries(a.h.auth.state()).local.unwrap();
    assert!(stored.get("home_domain_status").is_none(), "{stored}");
    assert!(stored.get("home_domain_answer").is_none(), "{stored}");
}

/// REQ: DNS-911 - an upstream that answers the domain with the address of another server at home (split
/// DNS) is left alone too: the card says that another server answers for it and shows the address.
/// "Always" answers in its place, "never" doesn't, and a record of one's own wins.
#[tokio::test]
async fn dns_911_another_server_at_home_is_left_alone_until_the_setting_is_always() {
    let (a, _up) = with_upstream(PRIVATE, "").await;
    let theirs = vec!["10.9.9.9".to_owned()];
    a.answered().await;
    assert!(!a.answers());
    assert_eq!(a.card(), ("other_server", theirs.clone()));
    let passed = a.ask(APEX, wrendns_proto::rtype::HTTPS, HERE);
    assert!(passed.is_none_or(|(_, d)| d.is_empty()));
    let root = sign_in(&a.h, "root");
    let uri = "/api/v1/config/entries?kind=local";
    let v = ok(&a.h, &root, "GET", uri, Value::Null).await;
    assert_eq!(
        v["items"][0]["definition"]["home_domain_status"],
        json!({ "state": "other_server", "addresses": [], "public": [], "others": ["10.9.9.9"], "located": false }),
        "{v}"
    );

    a.change(|c| c.local.home_domain_answer = Some(true)).await;
    assert!(a.answers());
    assert_eq!(a.card(), ("answers", theirs));

    a.change(|c| c.local.home_domain_answer = Some(false)).await;
    assert!(!a.answers());
    assert_eq!(a.card().0, "off");

    a.change(|c| {
        c.local.home_domain_answer = None;
        let mut record = c.record[0].clone();
        record.name = APEX.into();
        record.value = "10.9.9.9".into();
        c.record.push(record);
    })
    .await;
    assert_eq!(a.card().0, "own_record");
    let theirs = a.ask(APEX, wrendns_proto::rtype::A, HERE);
    assert_eq!(theirs.map(|(_, d)| d), Some(vec![vec![10, 9, 9, 9]]));
}

/// REQ: DNS-911 - a group of clients with its own upstreams (a route for the group, or the group's
/// `upstreams`) is asked too: an address of another server there holds the answer back for all, and no
/// answer there says nothing.
#[tokio::test]
async fn dns_911_the_upstreams_of_client_groups_are_asked_too() {
    let group = "[[group]]\nname = \"guests\"\nnetworks = [\"10.9.0.0/16\"]\n";
    let routed =
        format!("{group}[[route]]\nmatch_group = [\"guests\"]\nupstream_group = \"guests\"\n");
    let own_upstreams = format!("{group}upstreams = \"guests\"\n");
    for theirs in [routed, own_upstreams] {
        let (a, _up) = with_upstream(NO_NAME, "").await;
        let (guests, at) = Upstream::start(SILENT).await;
        let more: wrendns_config::Config = toml::from_str(&format!(
            "[[upstream]]\nname = \"g\"\nurl = \"udp://{at}\"\n[[upstream_group]]\nname = \"guests\"\nmembers = [\"g\"]\n{theirs}"
        ))
        .unwrap();
        a.change(|c| {
            c.upstream.extend(more.upstream.clone());
            c.upstream_group.extend(more.upstream_group.clone());
            c.group.extend(more.group.clone());
            c.route.extend(more.route.clone());
        })
        .await;

        assert!(!a.looked().await, "the guests' upstream says nothing");
        guests.was_asked().await;
        assert_eq!(a.card().0, "looking");

        for (says, state, address) in [
            (PUBLIC, "public_address", "192.0.2.7"),
            (PRIVATE, "other_server", "10.9.9.9"),
        ] {
            guests.say(says);
            a.answered().await;
            assert!(!a.answers(), "{state}");
            assert_eq!(a.card(), (state, vec![address.to_owned()]));
        }

        guests.say(NO_NAME);
        a.answered().await;
        assert!(a.answers());
    }
}

/// REQ: DNS-911 - a location of the home's domain's name, and routes for the domain and above it to
/// internal servers: the location answers before anything is forwarded, so the routes hold nothing back.
/// The lookup for another server asks the server that the deepest route names, and no query of a client
/// reaches either. Without the location the route wins again.
#[tokio::test]
async fn dns_911_a_route_behind_a_location_of_the_same_name() {
    use wrendns_proto::{rcode, rtype};
    let (a, public) = with_upstream(PUBLIC, "").await;
    let (above, above_at) = Upstream::start(PRIVATE).await;
    let (inner, inner_at) = Upstream::start(NO_NAME).await;
    let mut tables =
        "[[location]]\nslug = \"home\"\ndomain = \"example.net\"\nflat_names = false\nnetworks = [\"10.20.0.0/24\"]\n"
            .to_owned();
    for (group, at, suffix) in [
        ("above", above_at, "example.net"),
        ("inner", inner_at, APEX),
    ] {
        let _ = std::fmt::Write::write_fmt(
            &mut tables,
            format_args!(
                "[[upstream]]\nname = \"{group}\"\nurl = \"udp://{at}\"\n[[upstream_group]]\nname = \"{group}\"\nmembers = [\"{group}\"]\n[[route]]\nupstream_group = \"{group}\"\nmatch_suffix = [\"{suffix}\"]\n"
            ),
        );
    }
    let more: wrendns_config::Config = toml::from_str(&tables).unwrap();
    a.change(|c| {
        c.location = more.location.clone();
        c.upstream.extend(more.upstream.clone());
        c.upstream_group.extend(more.upstream_group.clone());
        c.route = more.route.clone();
    })
    .await;

    a.answered().await;
    assert!(a.answers());
    assert_eq!(a.card(), ("answers", Vec::new()));
    assert!(beacon::home_status(&a.h.src).located);
    inner.was_asked().await;
    assert_eq!(
        (above.asked(), public.asked()),
        (0, 0),
        "the deepest route's"
    );

    // Nothing of a client's goes to either.
    let asked = inner.asked();
    let no_data = Some((rcode::NOERROR, vec![]));
    assert_eq!(a.ask(APEX, rtype::AAAA, HERE), no_data);
    assert_eq!(a.ask(APEX, rtype::A, AWAY), no_data);
    assert_eq!((inner.asked(), above.asked()), (asked, 0));

    inner.say(PRIVATE);
    a.answered().await;
    assert_eq!(a.card(), ("other_server", vec!["10.9.9.9".to_owned()]));
    assert_eq!(a.ask(APEX, rtype::A, HERE), no_data);
    a.change(|c| c.local.home_domain_answer = Some(true)).await;
    assert!(a.answers());

    a.change(|c| {
        c.local.home_domain_answer = None;
        c.location.clear();
    })
    .await;
    assert_eq!(a.card().0, "own_route");
    // The route's server again: forwarded, or out of the cache.
    let routed = a.ask(APEX, rtype::A, HERE);
    assert!(routed.is_none_or(|(_, d)| d == [vec![10, 9, 9, 9]]));
}

/// REQ: DNS-911 - a lookup without an answer changes nothing: not before the first, and neither an answer
/// that is served nor the addresses that were found.
#[tokio::test]
async fn dns_911_a_failed_lookup_changes_nothing() {
    let (a, up) = with_upstream(FAILING, "").await;
    assert!(!a.looked().await);
    assert_eq!(a.card().0, "looking");
    assert!(!a.answers());

    up.say(NO_NAME);
    a.answered().await;
    for failure in [FAILING, SILENT] {
        up.say(failure);
        assert!(!a.looked().await);
        assert!(a.answers(), "an offline home keeps its answer");
    }

    up.say(PUBLIC);
    a.answered().await;
    up.say(FAILING);
    assert!(!a.looked().await);
    assert!(!a.answers());
    assert_eq!(a.card(), ("public_address", vec!["192.0.2.7".to_owned()]));
}

/// REQ: DNS-911 - what the last lookup said is kept in the data directory: a node that starts goes on with
/// it, offline too, and not for another domain.
#[tokio::test]
async fn dns_911_after_a_restart() {
    for (says, answered) in [(NO_NAME, true), (PUBLIC, false), (PRIVATE, false)] {
        let (a, _up) = with_upstream(says, "").await;
        a.answered().await;
        let data_dir = a.h.src.config.load().node.data_dir.clone();

        let (b, up) = with_upstream(FAILING, "").await;
        b.change(|c| c.node.data_dir = data_dir.clone()).await;
        assert_eq!(b.card().0, "looking");
        home_public::load(&b.h.src).await;
        b.reloaded().await;
        assert_eq!(b.answers(), answered);
        assert!(!b.looked().await, "offline");
        assert_eq!(b.answers(), answered);
        up.was_asked().await;
        b.change(|c| c.local.device_domain = Some("other.example.net".into()))
            .await;
        assert_eq!(b.card().0, "looking");
    }
}

/// REQ: DNS-911 - the running task looks by itself and answers; a lookup that hangs holds up neither the
/// names nor the stop.
#[tokio::test]
async fn dns_911_the_lookup_runs_beside_the_names() {
    let (a, up) = with_upstream(SILENT, "").await;
    let idle = Arc::strong_count(&a.h.src);
    let start = || {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        (
            stop,
            tokio::spawn(beacon::run(Arc::clone(&a.h.src), stopped)),
        )
    };
    let (stop, task) = start();
    for _ in 0..500 {
        if up.asked() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(up.asked() > 0, "the task asks");
    // The lookup hangs now.
    let stopped = std::time::Instant::now();
    stop.send(true).unwrap();
    task.await.unwrap();
    while Arc::strong_count(&a.h.src) > idle {
        assert!(stopped.elapsed() < Duration::from_secs(1), "still looking");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    up.say(NO_NAME);
    a.reloaded().await;
    let (stop, task) = start();
    // A lookup that a loaded machine answers too late is repeated after 30 seconds: wait for that, and
    // seldom enough to stay under the rate limit of one client.
    let mut answered = false;
    for _ in 0..400 {
        answered = a.answers();
        if answered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(answered, "without anybody else working the names out");
    stop.send(true).unwrap();
    task.await.unwrap();
}

/// REQ: DNS-911, CLU-010 - the setting through the API: automatic (`null`, the default) is left out of what
/// is stored, "always" and "never" are stored, and a request that leaves it out keeps it.
#[tokio::test]
async fn dns_911_the_setting_through_the_api() {
    let (h, root) = node(API).await;
    let stored = || crate::managed::entries(h.auth.state()).local.unwrap();
    for set in [false, true] {
        let body = json!({ "home_domain_answer": set });
        let v = ok(&h, &root, "PUT", LOCAL, body).await;
        assert_eq!(v["after"]["home_domain_answer"], set);
        let v = ok(&h, &root, "PUT", LOCAL, json!({ "device_ttl": 30 })).await;
        assert_eq!(v["after"]["home_domain_answer"], set);
        assert_eq!(stored()["home_domain_answer"], set);
    }
    let body = json!({ "home_domain_answer": null });
    let v = ok(&h, &root, "PUT", LOCAL, body).await;
    assert_eq!(v["after"]["home_domain_answer"], Value::Null);
    assert!(stored().get("home_domain_answer").is_none());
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
        json!({ "home_domain_answer": false }),
        json!({ "home_domain_answer": true }),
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
            Some(&json!({ "device_ttl": 30, "companion_discovery": true, "home_domain_answer": null })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e = crate::managed::entries(h.auth.state()).local.unwrap();
    for k in ["companion_discovery", "shared_name", "home_domain_answer"] {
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
