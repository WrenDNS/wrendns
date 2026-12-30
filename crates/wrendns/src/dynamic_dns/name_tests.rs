// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-917, CLU-004 (T36.10f; ADR-1097, ADR-1231) - publishing a chosen local name, with leases written
//! by the test and the in-memory provider: nothing here reaches a router or a DNS host. A
//! documentation address may never be published, so the tests that publish use the addresses of
//! well-known public resolvers.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth::{self, Role};
use wrendns_api::{DynamicDnsAction, DynamicDnsOp};

use super::{Entry, Kind, Worker};
use crate::credential_tests::{Harness, harness, harness_in};
use crate::devices::Lease;
use crate::dns_provider::fake::{self, FakeProvider};
use crate::dns_provider::{RecordSet, RecordType};
use crate::dns_provider_engine_tests::store_secret;
use crate::secrets_api_tests::{json_of, lone_primary, req_from, token};

const ONE: &str = "2606:4700:4700::1111";
const TWO: &str = "2606:4700:4700::1001";
const THREE: &str = "2620:fe::fe";
const NAME: &str = "files.home.example.net";
const MAC: &str = "02:00:00:00:00:01";
const MAC2: &str = "02:00:00:00:00:02";
const URI: &str = "/api/v1/public-names/files.home.example.net";

/// Two locations (one private), a device, a record and the fake provider; `entry` is a
/// `[[public_name]]` without its name and provider (empty: no entry). Dead settings aside, nothing
/// here is reached.
fn toml(provider: &str, entry: &str) -> String {
    let entry = if entry.is_empty() {
        String::new()
    } else {
        format!("[[public_name]]\nname = \"{NAME}\"\nprovider = \"{provider}\"\n{entry}\n")
    };
    format!(
        r#"
[local]
device_domain = "home.arpa"
[[location]]
slug = "home"
domain = "example.net"
networks = ["192.0.2.0/24"]
[[location]]
slug = "den"
domain = "example.net"
networks = ["198.51.100.0/24"]
visibility = "private"
[[dns_provider]]
name = "{provider}"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
dry_run = false
max_writes_per_minute = 60
max_writes_per_hour = 1000
{entry}"#
    )
}

const DEVICE: &str = "device = \"nas\"\nmac = \"02:00:00:00:00:01\"";

struct Rig {
    h: Harness,
    w: Worker,
    fake: Arc<FakeProvider>,
    t0: Instant,
}

/// What a device's lease says.
fn lease(ip: [u8; 4], mac: &str, v6: &[&str]) -> Lease {
    Lease {
        mac: mac.to_owned(),
        ip: ip.into(),
        hostname: Some("router-name".to_owned()),
        expires: 0,
        router: Some("gw".to_owned()),
        offline: false,
        ipv6: v6.iter().map(|a| a.parse().unwrap()).collect(),
    }
}

impl Rig {
    async fn on(provider: &str, h: Harness) -> Self {
        store_secret(&h).await;
        let r = Self {
            h,
            w: Worker::default(),
            fake: fake::for_entry(provider, "example.net"),
            t0: Instant::now(),
        };
        // A device and a record as an operator adds them.
        r.put("/api/v1/clients/nas", &json!({"match": [MAC]})).await;
        r.record(ONE).await;
        r.leases(vec![lease([192, 0, 2, 5], MAC, &["fd00::5", ONE])]);
        r.settle().await;
        r
    }

    async fn new(provider: &str, entry: &str) -> Self {
        Self::on(provider, harness(&toml(provider, entry))).await
    }

    async fn put(&self, uri: &str, body: &Value) {
        let (s, _, v) = self.h.call("PUT", uri, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{uri} {body}: {v}");
    }

    async fn record(&self, value: &str) {
        self.put(
            "/api/v1/records/nas.lan",
            &json!({"records": [{"type": "AAAA", "value": value}]}),
        )
        .await;
    }

    /// What the routers report.
    fn leases(&self, l: Vec<Lease>) {
        self.h
            .src
            .pipeline
            .router_leases
            .store(Arc::new(l.into_iter().map(|l| (l.ip, l)).collect()));
    }

    /// Gives the pipeline the policy of what is configured now, as the server's reload does, and lets
    /// the device-name task build its table once.
    async fn settle(&self) {
        let cfg = self.h.src.config.load_full();
        let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
        self.h.src.pipeline.reload(
            Arc::clone(&self.h.src.pipeline.current().router),
            crate::pipeline::Policy::from_config(&cfg, local),
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        self.h.src.pipeline.device_names.store(Arc::default());
        let t = tokio::spawn(crate::device_dns::run(
            Arc::clone(&self.h.src.pipeline),
            false,
            rx,
        ));
        for _ in 0..500 {
            if !self.h.src.pipeline.device_names.load().plan.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tx.send(true).unwrap();
        t.await.unwrap();
        assert!(!self.h.src.pipeline.device_names.load().plan.is_empty());
    }

    async fn at(&self, secs: u64) {
        self.w
            .tick(&self.h.src, self.t0 + Duration::from_secs(secs))
            .await;
    }

    async fn op(&self, action: DynamicDnsAction) -> Result<Value, wrendns_api::problem::Problem> {
        super::ops::run_on(
            &self.w,
            &self.h.src,
            DynamicDnsOp {
                action,
                session: true,
                by: "ada".to_owned(),
                remote: None,
                reason: None,
            },
        )
        .await
    }

    async fn now(&self, dry_run: bool) -> Value {
        self.op(DynamicDnsAction::NameUpdate {
            name: NAME.into(),
            dry_run,
        })
        .await
        .unwrap()["records"][0]
            .clone()
    }

    async fn status(&self) -> Value {
        self.op(DynamicDnsAction::NameStatus).await.unwrap()["items"][0]["records"][0].clone()
    }

    fn zone(&self) -> Option<Vec<String>> {
        self.fake.get(NAME, RecordType::Aaaa).map(|s| s.values)
    }

    /// Publishes [`ONE`] by the task, the way it goes when nothing is in the way.
    async fn published(&self) {
        self.at(0).await;
        assert_eq!(self.fake.writes(), 0, "still standing out the debounce");
        self.at(120).await;
        assert_eq!(self.zone(), Some(vec![ONE.to_owned()]));
        assert_eq!(self.status().await["state"], "published");
    }

    /// Nothing more was written, by the task or for an admin's "publish now", and the old record is
    /// still there; the state and its words.
    async fn stopped(&self, from: u64, state: &str, says: &str) {
        let writes = self.fake.writes();
        self.at(from).await;
        self.at(from + 5000).await;
        let s = self.status().await;
        assert_eq!(s["state"], state, "{s}");
        let why = s["reason"].as_str().unwrap();
        assert!(why.contains(says), "{says}: {why}");
        assert!(why.contains("still at the DNS host"), "{why}");
        let v = self.now(false).await;
        assert_eq!(v["action"], "refused", "{v}");
        assert_eq!(self.fake.writes(), writes, "{says}");
        assert_eq!(self.zone(), Some(vec![ONE.to_owned()]), "kept");
    }
}

/// AC 2: off by default, and an entry that is off writes nothing.
#[tokio::test]
async fn dsc_917_off_by_default_and_when_off() {
    let r = Rig::new("fake-pn-off", "").await;
    r.at(0).await;
    r.at(5000).await;
    assert_eq!(r.h.src.config.load().public_name.len(), 0);
    let r = Rig::new("fake-pn-off2", &format!("{DEVICE}\nenabled = false")).await;
    r.at(0).await;
    r.at(5000).await;
    assert_eq!(r.fake.calls().len(), 0);
    assert_eq!(r.status().await["state"], "off");
}

/// A device's address is followed: one change makes one write after the debounce, as the node's own.
#[tokio::test]
async fn dsc_917_a_device_is_followed_after_the_debounce() {
    let r = Rig::new("fake-pn-device", DEVICE).await;
    r.published().await;
    r.leases(vec![lease([192, 0, 2, 9], "02-00-00-00-00-01", &[TWO])]);
    r.at(1000).await;
    r.at(1110).await;
    assert_eq!(r.fake.writes(), 1);
    r.at(1120).await;
    r.at(2000).await;
    assert_eq!(r.zone(), Some(vec![TWO.to_owned()]));
    assert_eq!(r.fake.writes(), 2, "one change, one write");
    let row = crate::dns_provider::ledger::Ledger(r.h.auth.state())
        .get("fake-pn-device", RecordType::Aaaa, NAME)
        .unwrap();
    assert_eq!(row.by, format!("system: the published name {NAME}"));
    assert_eq!(row.addresses, vec![TWO.to_owned()]);
    // Asleep: nothing is reported, and the record stays.
    let mut asleep = lease([192, 0, 2, 9], MAC, &[THREE]);
    asleep.offline = true;
    r.leases(vec![asleep]);
    r.at(3000).await;
    r.at(4000).await;
    assert_eq!(r.status().await["state"], "no_read");
    assert_eq!(r.zone(), Some(vec![TWO.to_owned()]));
}

/// AC 1: an address that may not be published is refused before a write with the reason (which does
/// not hold the address), and the old record stays.
#[tokio::test]
async fn dsc_917_a_non_public_address_is_refused_before_a_write() {
    let r = Rig::new("fake-pn-private", DEVICE).await;
    r.published().await;
    for (i, (a, says)) in [
        ("fd00::7", "unique local"),
        ("fe80::7", "link-local"),
        ("2001:db8::7", "documentation"),
    ]
    .into_iter()
    .enumerate()
    {
        r.leases(vec![lease([192, 0, 2, 5], MAC, &[a])]);
        r.stopped(10_000 * (i as u64 + 1), "refused", says).await;
        assert!(!r.status().await["reason"].to_string().contains(a));
    }
    // IPv4: the usual LAN address, and carrier-grade NAT.
    let v4 = Rig::new(
        "fake-pn-private4",
        &format!("{DEVICE}\nipv4 = true\nipv6 = false"),
    )
    .await;
    for (ip, says) in [
        ([10, 0, 0, 5], "private"),
        ([192, 168, 1, 5], "private"),
        ([100, 64, 0, 5], "carrier-grade NAT"),
    ] {
        v4.leases(vec![lease(ip, MAC, &[])]);
        v4.at(0).await;
        v4.at(5000).await;
        let s = v4.status().await;
        assert_eq!(s["state"], "refused", "{s}");
        assert!(s["reason"].as_str().unwrap().contains(says), "{s}");
    }
    assert_eq!(v4.fake.calls().len(), 0);
}

/// The last check stands on its own: whatever was decided before, the one call that writes refuses.
#[tokio::test]
async fn dsc_917_the_write_itself_refuses_a_non_public_address() {
    let r = Rig::new("fake-pn-last", DEVICE).await;
    let d = Entry::Name(r.h.src.config.load().public_name[0].clone());
    let who = crate::dns_provider_engine_tests::user();
    for a in ["fd00::1", "fe80::1", "2001:db8::1", "::1"] {
        let e = super::send(
            &r.h.src,
            &d,
            RecordType::Aaaa,
            a.parse().unwrap(),
            &who,
            false,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("is not published"), "{a}: {e}");
    }
    assert_eq!(r.fake.calls().len(), 0);
}

/// A device with several public addresses: refused until an admin picks one, and when the picked one
/// is gone nothing else is published in its place.
#[tokio::test]
async fn dsc_917_several_addresses_need_a_pick_and_a_pick_has_no_fallback() {
    let r = Rig::new("fake-pn-several", DEVICE).await;
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[ONE, TWO])]);
    r.at(0).await;
    r.at(5000).await;
    let s = r.status().await;
    assert_eq!(s["state"], "refused", "{s}");
    assert!(s["reason"].as_str().unwrap().contains("pick one"), "{s}");
    assert_eq!(r.fake.calls().len(), 0);

    let r = Rig::new("fake-pn-pick", &format!("{DEVICE}\naddress6 = \"{ONE}\"")).await;
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[TWO, ONE])]);
    r.published().await;
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[TWO])]);
    r.stopped(1000, "refused", "no other is published").await;
}

/// The one a request names: `PUT` as an operator's token or as an agent's with every scope.
async fn as_other(r: &Rig, agent: bool, uri: &str, body: &Value) {
    let bearer = if agent {
        let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
        token(&r.h, "bot-pn", Role::Operator, Some(&every.join(" ")))
    } else {
        token(&r.h, "olive-pn", Role::Operator, None)
    };
    let (s, _, v) = json_of(
        &r.h,
        req_from(&bearer, [127, 0, 0, 1], "PUT", uri, Some(body)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "agent {agent} {uri} {body}: {v}");
}

/// The owner's condition: when an operator or an agent changes the record a published name stands for,
/// nothing more is written, the old record stays, and the panel asks for an admin. An admin's save
/// confirms the new address.
#[tokio::test]
async fn dsc_917_a_record_changed_by_an_operator_or_an_agent_waits_for_an_admin() {
    for agent in [false, true] {
        let p = format!("fake-pn-rec-{agent}");
        let r = Rig::new(&p, "").await;
        let body = json!({"provider": p, "record": "nas.lan"});
        r.put(URI, &body).await;
        assert_eq!(
            r.h.src.config.load().public_name[0].address6,
            Some(ONE.parse().unwrap()),
            "saving wrote down what the admin confirmed"
        );
        r.published().await;
        let to = json!({"records": [{"type": "AAAA", "value": TWO}]});
        as_other(&r, agent, "/api/v1/records/nas.lan", &to).await;
        r.stopped(1000, "confirm", "an admin has to confirm").await;
        let cfg = r.h.src.config.load_full();
        let reasons = crate::health::public_name_reasons(&r.w.failures(&cfg, Kind::Name));
        assert_eq!(reasons.len(), 1);
        assert_eq!(reasons[0].level, "degraded");
        r.put(URI, &body).await;
        r.at(20_000).await;
        r.at(20_120).await;
        assert_eq!(r.zone(), Some(vec![TWO.to_owned()]), "confirmed");
    }
}

/// The same for a device: another MAC, or no such device any more, would move the public name to
/// another machine.
#[tokio::test]
async fn dsc_917_a_device_changed_by_an_operator_or_an_agent_waits_for_an_admin() {
    for agent in [false, true] {
        let p = format!("fake-pn-dev-{agent}");
        let r = Rig::new(&p, "").await;
        r.put(URI, &json!({"provider": p, "device": "nas"})).await;
        assert_eq!(
            r.h.src.config.load().public_name[0]
                .mac
                .as_ref()
                .map(|m| m.as_str().to_owned()),
            Some(MAC.to_owned())
        );
        r.published().await;
        r.leases(vec![
            lease([192, 0, 2, 5], MAC, &[TWO]),
            lease([192, 0, 2, 6], MAC2, &[THREE]),
        ]);
        as_other(&r, agent, "/api/v1/clients/nas", &json!({"match": [MAC2]})).await;
        r.stopped(1000, "confirm", "an admin has to confirm").await;
        let (s, _, v) = r.h.call("DELETE", "/api/v1/clients/nas", None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        r.stopped(20_000, "confirm", "an admin has to confirm")
            .await;
    }
}

/// A device in a private location (by its network, or put there by an operator) is never published, and
/// while it is not known which networks are private, nothing is.
#[tokio::test]
async fn dsc_917_a_private_location_is_never_published() {
    let r = Rig::new("fake-pn-den", DEVICE).await;
    r.published().await;
    r.leases(vec![lease([198, 51, 100, 5], MAC, &[TWO])]);
    r.stopped(1000, "refused", "private").await;
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[TWO])]);
    r.put(
        "/api/v1/clients/nas",
        &json!({"match": [MAC], "location": "den"}),
    )
    .await;
    r.stopped(20_000, "refused", "private").await;
    // The table with the networks is not built yet.
    let r = Rig::new("fake-pn-den2", DEVICE).await;
    r.h.src.pipeline.device_names.store(Arc::default());
    r.at(0).await;
    r.at(5000).await;
    assert_eq!(r.status().await["state"], "no_read");
    assert_eq!(r.fake.calls().len(), 0);
}

/// The name a router gave a device, or an mDNS name, is no source: only a configured device or record is.
#[tokio::test]
async fn dsc_917_only_configured_names_are_published() {
    let r = Rig::new("fake-pn-conf", "").await;
    for (body, says) in [
        (json!({"device": "router-name"}), "no configured device"),
        (json!({"record": "router-name"}), "no shared AAAA record"),
        (json!({}), "one of them"),
    ] {
        let mut b = body.clone();
        b["provider"] = json!("fake-pn-conf");
        let (s, _, v) = r.h.call("PUT", URI, Some(&b)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert!(v.to_string().contains(says), "{body}: {v}");
    }
}

/// An admin confirms only what a check showed: with the check's MAC and address sent back, a record or a
/// device that an operator changed in between is refused, and nothing is stored. A followed device's
/// check has no address, so it stays followed.
#[tokio::test]
async fn dsc_917_a_save_confirms_only_what_the_check_showed() {
    let p = "fake-pn-seen";
    let r = Rig::new(p, "").await;
    let check = async |body: &Value| {
        let (s, _, v) =
            r.h.call("PUT", &format!("{URI}?dryRun=true"), Some(body))
                .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["after"].clone()
    };
    let refused = async |body: &Value, says: &str| {
        let (s, _, v) = r.h.call("PUT", URI, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert!(v.to_string().contains(says), "{says}: {v}");
        assert_eq!(r.h.src.config.load().public_name.len(), 0);
    };
    let record = json!({"provider": p, "record": "nas.lan"});
    let seen = check(&record).await;
    assert_eq!(seen["address6"], ONE);
    let to = json!({"records": [{"type": "AAAA", "value": TWO}]});
    as_other(&r, false, "/api/v1/records/nas.lan", &to).await;
    refused(&seen, "holds the address in `address6`").await;
    assert_eq!(check(&record).await["address6"], TWO);

    let device = json!({"provider": p, "device": "nas"});
    let seen = check(&device).await;
    assert_eq!(seen["mac"], MAC);
    assert!(seen.get("address6").is_none(), "followed: {seen}");
    r.put("/api/v1/clients/nas", &json!({"match": [MAC2]}))
        .await;
    refused(&seen, "does not have the MAC").await;
}

/// A published name for the location's WAN address, on a node with one UniFi router.
async fn wan_rig(provider: &str, entry: &str) -> Rig {
    let text = format!(
        "{}\n[[router]]\nname = \"gw\"\ntype = \"unifi\"\nurl = \"https://192.0.2.1\"\napi_key_file = \"/nonexistent/key\"\n",
        toml(provider, entry)
    );
    Rig::on(provider, harness(&text)).await
}

const WAN: &str = "location = \"home\"\nipv4 = true\nipv6 = false";

/// What the router's latest WAN read said, for the rig's worker or the process's.
fn wan_read(w: &Worker, v4: &str) {
    let link = super::wan::WanLink {
        id: "wan1".to_owned(),
        up: Some(true),
        active: false,
        v4: Some(v4.parse().unwrap()),
        v6: Vec::new(),
    };
    super::lock(&w.reads).insert("gw".to_owned(), (Ok(vec![link]), Instant::now()));
}

/// REQ: DSC-917 (ADR-1231 point 12) - a name for the location's WAN address: the router is read for it, it
/// follows the address after the debounce, a CGNAT or private one is refused with the reason and the
/// old record stays, and what someone else made is left alone.
#[tokio::test]
async fn dsc_917_a_wan_name_follows_the_router_and_keeps_every_check() {
    let r = wan_rig("fake-pn-wan", WAN).await;
    let cfg = r.h.src.config.load_full();
    assert!(super::routers_needed(&r.h.src, &cfg).contains("gw"));
    let a = |r: &Rig| r.fake.get(NAME, RecordType::A).map(|s| s.values);
    wan_read(&r.w, "8.8.8.8");
    r.at(0).await;
    assert_eq!(r.fake.writes(), 0, "still standing out the debounce");
    r.at(120).await;
    assert_eq!(a(&r), Some(vec!["8.8.8.8".to_owned()]));
    for (ip, says) in [
        ("100.64.1.2", "carrier-grade NAT"),
        ("192.168.1.2", "private"),
        ("203.0.113.9", "documentation"),
    ] {
        wan_read(&r.w, ip);
        r.at(5000).await;
        r.at(9000).await;
        let s = r.status().await;
        assert_eq!(s["state"], "refused", "{s}");
        let why = s["reason"].as_str().unwrap();
        assert!(why.contains(says) && !why.contains(ip), "{why}");
        assert_eq!(r.now(false).await["action"], "refused");
        assert_eq!(a(&r), Some(vec!["8.8.8.8".to_owned()]), "kept");
    }
    wan_read(&r.w, "9.9.9.9");
    r.at(20_000).await;
    r.at(20_120).await;
    assert_eq!(a(&r), Some(vec!["9.9.9.9".to_owned()]));
    assert_eq!(r.fake.writes(), 2);

    let r = wan_rig("fake-pn-wan-own", WAN).await;
    r.fake.seed(RecordSet {
        name: NAME.to_owned(),
        rtype: RecordType::A,
        ttl: 300,
        values: vec!["1.1.1.1".to_owned()],
    });
    wan_read(&r.w, "8.8.8.8");
    r.at(0).await;
    r.at(200).await;
    assert_eq!(r.status().await["state"], "not_owned");
    assert_eq!(r.fake.writes(), 0);

    let off = wan_rig("fake-pn-wan-off", &format!("{WAN}\nenabled = false")).await;
    let cfg = off.h.src.config.load_full();
    assert!(super::routers_needed(&off.h.src, &cfg).is_empty());
}

/// REQ: DSC-917 (ADR-1231 point 12) - only an admin's signed-in session adds, changes, publishes or removes
/// such a name: an admin's own token is refused on every write route, dry runs too, and so are an
/// operator and an agent. A token may not turn another entry into one either.
#[tokio::test]
async fn dsc_917_a_wan_name_is_never_changed_with_a_token() {
    let provider = "fake-pn-wan-auth";
    let rig = wan_rig(provider, "").await;
    let h = &rig.h;
    let body = json!({"provider": provider, "location": "home", "ipv4": true, "ipv6": false});
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(h, "bot-wan", Role::Admin, Some(&every.join(" ")));
    let op = token(h, "olive-wan", Role::Operator, None);
    let refused = async |stored: bool| {
        for (tail, method) in [
            ("", "PUT"),
            ("?dryRun=true", "PUT"),
            ("", "DELETE"),
            ("/update", "POST"),
            ("/update?dryRun=true", "POST"),
            ("/withdraw", "POST"),
        ] {
            if !stored && method != "PUT" {
                continue;
            }
            let uri = format!("{URI}{tail}");
            let sent = (method == "PUT").then_some(&body);
            let (s, _, v) = h.call(method, &uri, sent).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "admin token {method} {uri}: {v}");
            assert!(v.to_string().contains("signed-in session"), "{v}");
            for bearer in [&agent, &op] {
                let req = req_from(bearer, [127, 0, 0, 1], method, &uri, sent);
                let (s, _, v) = json_of(h, req).await;
                assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
            }
        }
    };
    refused(false).await;
    // An ordinary entry a token may write; one for the home's address it may not become.
    rig.put(URI, &json!({"provider": provider, "device": "nas"}))
        .await;
    refused(false).await;
    let (s, _, v) = h.call_session("PUT", URI, Some(&body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let impact = v["impact"].as_str().unwrap();
    assert!(
        impact.contains("Everyone on the internet") && impact.contains("home's own address"),
        "{impact}"
    );
    refused(true).await;
    let device = json!({"provider": provider, "device": "nas"});
    let (s, _, v) = h.call("PUT", URI, Some(&device)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "nor changed into another: {v}");
    assert!(
        h.src.config.load().public_name[0].location.is_some(),
        "nothing changed"
    );
    let (s, _, v) = h
        .call_session("POST", &format!("{URI}/update?dryRun=true"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h.call_session("DELETE", URI, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.audit_text().contains("public_name."));
}

/// REQ: DSC-917 (ADR-1231 point 12) - an import writes its rows itself, not through the checked save, and a
/// token may run one: it refuses a published name, whatever the plan holds.
#[test]
fn dsc_917_an_import_cannot_bring_a_published_name() {
    let w = crate::pihole_import::Write {
        kind: crate::managed::PUBLIC_NAME,
        name: NAME.to_owned(),
        body: json!({"name": NAME, "provider": "p", "location": "home"}).to_string(),
    };
    let mut entries = crate::managed::Entries::default();
    let e = crate::pihole_import::overlay(&mut entries, &w).unwrap_err();
    assert!(
        e.detail.contains("can't write a `public_name`"),
        "{}",
        e.detail
    );
    assert_eq!(entries.public_name.len(), 0);
}

/// The Rust files below `dir`, but for the test files.
fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") && !name.contains("test") {
            out.push(path);
        }
    }
}

/// REQ: DSC-917 (ADR-1231 point 12) - every place that writes stored entries, so that no route brings in a
/// name for the home's own address past the check for a signed-in session. When this fails, a new
/// writer was added: make sure that it cannot write a `public_name` entry for a token, then list it.
#[test]
fn dsc_917_every_writer_of_stored_entries_is_known() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let mut found = std::collections::BTreeMap::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let code = text
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        let n: usize = [
            ".put_managed(",
            ".put_managed_batch(",
            ".put_and_remove_managed(",
            ".replace_managed(",
            ".replace_managed_noted(",
            ".insert_missing_managed_noted(",
        ]
        .iter()
        .map(|w| code.matches(w).count())
        .sum();
        if n > 0 {
            let rel = f.strip_prefix(&root).unwrap();
            found.insert(rel.to_string_lossy().replace('\\', "/"), n);
        }
    }
    let known: std::collections::BTreeMap<String, usize> = [
        // The checked save: a published name goes through `settings::plan_name`. None of the rows
        // it writes beside the one asked for is a published name.
        ("api_backend.rs", 4),
        // The import: `dsc_917_an_import_cannot_bring_a_published_name`.
        ("pihole_import.rs", 1),
        // What the cluster published, taken over by a promoted member: no request does it.
        ("managed_adopt.rs", 4),
        ("node_managed.rs", 1),
        // The node's own repair, at its start, of names stored with HTML entities: no request does it, and a
        // published name is not among its kinds.
        ("names_repair.rs", 1),
        // Each writes only kinds of its own.
        ("acme/orders.rs", 1),
        ("client_ids.rs", 1),
        ("cmdb_hint.rs", 2),
        ("cloud/api.rs", 1),
        // `cloud_settings` only, and never for a token.
        ("cloud/sync_ops.rs", 1),
        // `rule` rows only, which hold no published name.
        ("companion_blocks.rs", 4),
        ("companion_keys.rs", 1),
        ("companions.rs", 5),
        ("device_keys.rs", 4),
        ("dns_provider/ledger.rs", 1),
        ("guarded/store.rs", 1),
        // `name_grant` rows only; the `record` rows that a companion takes over are removed, and put back
        // as they were when the change can't be applied.
        // `companion_cert` and `acme_orders` rows only (API-918): what was issued, and when.
        ("name_grants/issued.rs", 2),
        ("name_grants/mod.rs", 2),
        ("name_grants/store.rs", 1),
    ]
    .map(|(f, n)| (f.to_owned(), n))
    .into();
    assert_eq!(found, known);
}

/// REQ: DSC-917, CLU-010 (ADR-1231 point 12) - the first such name waits for every member's build.
#[tokio::test]
async fn dsc_917_the_first_wan_name_waits_for_every_members_build() {
    let before = crate::credential_tests::config(&toml("p", DEVICE));
    let after = crate::credential_tests::config(&toml("p", WAN));
    let known: Vec<String> = wrendns_cluster::gate::own_features()
        .into_iter()
        .filter(|f| f != "public_wan_names")
        .collect();
    let old = crate::secrets_api_tests::pair_features("1.1.0", "1.1.0-edge.40", Some(known)).await;
    let gate = |b, a| crate::upgrade_gate::enforce_public_wan_names(Some(&old.primary), b, a);
    let why = gate(&before, &after).unwrap_err();
    assert!(why.contains("home's internet address"), "{why}");
    gate(&after, &before).unwrap();
    gate(&after, &after).unwrap();
}

/// What an admin could not have meant for certain is refused when it is saved: a record of one node only,
/// a device without a MAC address, and one with several until the admin names one.
#[tokio::test]
async fn dsc_917_an_unclear_source_is_refused() {
    let p = "fake-pn-unclear";
    let r = Rig::new(p, "").await;
    let device = json!({"provider": p, "device": "nas"});
    let refused = async |body: &Value, says: &str| {
        let (s, _, v) = r.h.call("PUT", URI, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert!(v.to_string().contains(says), "{says}: {v}");
    };
    r.put(
        "/api/v1/records/nas.lan",
        &json!({"records": [{"type": "AAAA", "value": ONE, "nodeOnly": true}]}),
    )
    .await;
    refused(
        &json!({"provider": p, "record": "nas.lan"}),
        "kept on one node",
    )
    .await;
    r.put("/api/v1/clients/nas", &json!({"match": ["192.0.2.5"]}))
        .await;
    refused(&device, "not recognised by a MAC").await;
    r.put("/api/v1/clients/nas", &json!({"match": [MAC, MAC2]}))
        .await;
    refused(&device, "several MAC addresses").await;
    let mut named = device.clone();
    named["mac"] = json!(MAC);
    r.put(URI, &named).await;
}

/// While no router says which network a private location's VLAN is, a device may be in it: nothing is
/// published.
#[tokio::test]
async fn dsc_917_an_unknown_private_network_publishes_nothing() {
    let text = toml("fake-pn-vlan", DEVICE).replace(
        "networks = [\"198.51.100.0/24\"]",
        "networks = [\"vlan:30\"]",
    );
    assert!(text.contains("vlan:30"));
    let r = Rig::on("fake-pn-vlan", harness(&text)).await;
    r.at(0).await;
    r.at(5000).await;
    let s = r.status().await;
    assert_eq!(s["state"], "no_read", "{s}");
    assert!(s["reason"].as_str().unwrap().contains("VLAN 30"), "{s}");
    assert_eq!(r.fake.calls().len(), 0);
}

/// AC 1: what is refused when it is saved, with the reason; and a dry run of a good one stores nothing.
#[tokio::test]
async fn dsc_917_a_save_is_refused_with_the_reason() {
    let p = "fake-pn-save";
    let r = Rig::new(p, "").await;
    let device = json!({"provider": p, "device": "nas"});
    let refused = async |uri: &str, body: &Value, says: &str| {
        let (s, _, v) = r.h.call("PUT", uri, Some(body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert!(v.to_string().contains(says), "{says}: {v}");
    };
    for (a, says) in [
        ("fd00::9", "unique local"),
        ("fe80::9", "link-local"),
        ("2001:db8::9", "documentation"),
    ] {
        r.leases(vec![lease([192, 0, 2, 5], MAC, &[a])]);
        refused(URI, &device, says).await;
        r.record(a).await;
        refused(URI, &json!({"provider": p, "record": "nas.lan"}), says).await;
    }
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[ONE, TWO])]);
    refused(URI, &device, "pick one").await;
    refused(URI, &device, TWO).await;
    let mut other = device.clone();
    other["address6"] = json!(THREE);
    refused(URI, &other, "no longer has").await;
    let mut mac = device.clone();
    mac["mac"] = json!(MAC2);
    refused(URI, &mac, "does not have the MAC").await;
    r.leases(vec![lease([198, 51, 100, 5], MAC, &[ONE])]);
    refused(URI, &device, "private").await;
    refused(
        "/api/v1/public-names/nas.den.example.net",
        &device,
        "private",
    )
    .await;
    refused(
        "/api/v1/public-names/nas.example.org",
        &device,
        "outside the zone",
    )
    .await;
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[ONE])]);
    let (s, _, v) =
        r.h.call("PUT", &format!("{URI}?dryRun=true"), Some(&device))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let impact = v["impact"].as_str().unwrap();
    assert!(
        impact.contains("Everyone on the internet") && impact.contains(ONE),
        "{impact}"
    );
    assert_eq!(r.h.src.config.load().public_name.len(), 0);
}

/// AC 2: admin only and never an agent, on every write route; the write is audited; a reader does not
/// see an address that was not published.
#[tokio::test]
async fn dsc_917_writes_are_admin_only_never_an_agents_and_audited() {
    let provider = "fake-pn-authz";
    let r = Rig::new(provider, "").await;
    let h = &r.h;
    let body = json!({"provider": provider, "device": "nas"});
    r.put(URI, &body).await;
    assert!(
        h.audit_text().contains("public_name."),
        "{}",
        h.audit_text()
    );
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(h, "bot-pn", Role::Admin, Some(&every.join(" ")));
    let op = token(h, "olive-pn", Role::Operator, None);
    let viewer = token(h, "vic-pn", Role::Viewer, None);
    for (who, bearer, code) in [
        ("operator", &op, "forbidden"),
        ("viewer", &viewer, "forbidden"),
        ("agent", &agent, "agent_not_allowed"),
    ] {
        for (m, tail, b) in [
            ("PUT", "", Some(&body)),
            ("PUT", "?dryRun=true", Some(&body)),
            ("DELETE", "", None),
            ("POST", "/update", None),
            ("POST", "/update?dryRun=true", None),
            ("POST", "/withdraw", None),
        ] {
            let uri = format!("{URI}{tail}");
            let (s, _, v) = json_of(h, req_from(bearer, [127, 0, 0, 1], m, &uri, b)).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {m} {uri}: {v}");
            assert_eq!(v["code"], code, "{who} {m} {uri}: {v}");
        }
        let get = req_from(bearer, [127, 0, 0, 1], "GET", "/api/v1/public-names", None);
        let (s, _, v) = json_of(h, get).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_eq!(v["items"][0]["name"], NAME);
    }
    assert_eq!(h.src.config.load().public_name.len(), 1);
    // The process's worker, looked at once so that it has an address that is refused.
    r.leases(vec![lease([192, 0, 2, 5], MAC, &["fd00::77"])]);
    super::worker().tick(&h.src, Instant::now()).await;
    let (_, _, admin) = h.call("GET", "/api/v1/public-names", None).await;
    let get = req_from(&viewer, [127, 0, 0, 1], "GET", "/api/v1/public-names", None);
    let (_, _, seen) = json_of(h, get).await;
    assert!(admin.to_string().contains("fd00::77"), "{admin}");
    assert!(!seen.to_string().contains("fd00::77"), "{seen}");
    let (s, _, v) = h.call("DELETE", URI, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.audit_text().contains("public_name.delete"));
}

/// The plan checks the role itself, for a write another node forwards.
#[tokio::test]
async fn dsc_917_a_forwarded_write_needs_an_admins_role() {
    let h = harness("");
    for (role, agent, code) in [
        (Some(Role::Operator), None, "Forbidden"),
        (None, None, "UpgradeRequired"),
        (Some(Role::Admin), Some("bot"), "AgentNotAllowed"),
    ] {
        let e = super::settings::plan_name(
            &h.src,
            h.auth.state(),
            &wrendns_api::ManagedWrite {
                session: false,
                kind: wrendns_api::ManagedKind::PublicName,
                name: NAME.into(),
                body: None,
                dry_run: true,
                expect: None,
                by: "x".into(),
                simulate: None,
                role,
                role_name: None,
                agent: agent.map(str::to_owned),
                origin: None,
                node_view: None,
            },
        )
        .err()
        .unwrap();
        assert_eq!(format!("{:?}", e.code), code);
    }
}

/// AC 3: a dry run makes no provider write and leaves an audit entry, asked for or by the provider's own
/// dry run.
#[tokio::test]
async fn dsc_917_a_dry_run_writes_nothing_and_is_audited() {
    let r = Rig::new("fake-pn-dry", DEVICE).await;
    let v = r.now(true).await;
    assert_eq!(v["action"], "create", "{v}");
    assert_eq!(v["new"], json!([ONE]));
    assert_eq!(r.fake.writes(), 0);
    let audit = r.h.audit_text();
    assert!(
        audit.contains("dns_provider.ensure") && audit.contains("dry_run"),
        "{audit}"
    );

    let text = toml("fake-pn-dry2", DEVICE).replace("dry_run = false", "dry_run = true");
    let r = Rig::on("fake-pn-dry2", harness(&text)).await;
    for s in (0..1000).step_by(10) {
        r.at(s).await;
    }
    assert_eq!(r.fake.writes(), 0);
    assert_eq!(r.status().await["state"], "dry_run");
    assert_eq!(r.h.audit_text().matches("dns_provider.ensure").count(), 1);
}

/// A record someone else made is never overwritten or deleted; a withdrawal needs the entry off and
/// deletes only the node's own.
#[tokio::test]
async fn dsc_917_only_owned_records_are_changed_or_deleted() {
    let r = Rig::new("fake-pn-own", DEVICE).await;
    let theirs = RecordSet {
        name: NAME.to_owned(),
        rtype: RecordType::Aaaa,
        ttl: 300,
        values: vec![THREE.to_owned()],
    };
    r.fake.seed(theirs.clone());
    r.at(0).await;
    r.at(200).await;
    assert_eq!(r.status().await["state"], "not_owned");
    assert_eq!(r.now(false).await["action"], "refused");
    let off = |r: &Rig| {
        let mut cfg = (*r.h.src.config.load_full()).clone();
        cfg.public_name[0].enabled = false;
        r.h.src.config.store(Arc::new(cfg));
    };
    let withdraw = || DynamicDnsAction::NameWithdraw {
        name: NAME.into(),
        dry_run: false,
    };
    off(&r);
    let v = r.op(withdraw()).await.unwrap();
    assert_eq!(v["records"][1]["action"], "refused", "{v}");
    assert_eq!(r.fake.writes(), 0);
    assert_eq!(r.zone(), Some(vec![THREE.to_owned()]));

    let r = Rig::new("fake-pn-own2", DEVICE).await;
    r.published().await;
    let e = r.op(withdraw()).await.unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::Conflict);
    off(&r);
    r.at(500).await;
    assert!(r.zone().is_some(), "turning it off deletes nothing");
    r.op(withdraw()).await.unwrap();
    assert!(r.zone().is_none());
}

/// Only the primary, with its lease, writes.
#[tokio::test]
async fn dsc_917_a_primary_without_its_lease_never_writes() {
    let (c, _dir) = crate::secrets_api_tests::primary_without_a_lease();
    let r = Rig {
        h: harness_in(&toml("fake-pn-lease", DEVICE), Some(c)),
        w: Worker::default(),
        fake: fake::for_entry("fake-pn-lease", "example.net"),
        t0: Instant::now(),
    };
    r.at(0).await;
    r.at(500).await;
    let e = r
        .op(DynamicDnsAction::NameUpdate {
            name: NAME.into(),
            dry_run: false,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::Conflict);
    assert!(e.detail.contains("lost touch"), "{}", e.detail);
    assert_eq!(r.fake.calls().len(), 0);
}

/// AC 4: a provider that fails is a health reason; the node's own answers are what they were.
#[tokio::test]
async fn dsc_917_a_provider_failure_is_health_only() {
    use crate::dns_provider::{ProviderError, ProviderErrorKind};
    let r = Rig::new("fake-pn-fail", DEVICE).await;
    r.published().await;
    answers(&r).await;
    assert_eq!(ask(&r, NAME, 28), Some((0, 1)));
    r.fake.fail_next_write(ProviderError::new(
        ProviderErrorKind::Unavailable,
        "the host is away",
    ));
    r.leases(vec![lease([192, 0, 2, 5], MAC, &[TWO])]);
    r.at(1000).await;
    r.at(1200).await;
    assert_eq!(r.status().await["state"], "failed");
    let cfg = r.h.src.config.load_full();
    let reasons = crate::health::public_name_reasons(&r.w.failures(&cfg, Kind::Name));
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0].level, "degraded");
    answers(&r).await;
    assert_eq!(ask(&r, NAME, 28), Some((0, 1)), "still answered");
}

/// Takes what was published up into the answers, as the tasks do.
async fn answers(r: &Rig) {
    super::local::Answers::default().refresh(&r.h.src).await;
    r.settle().await;
}

/// The local answer for a name: its RCODE and how many answers it has. `None`: left to the resolver.
fn ask(r: &Rig, name: &str, qtype: u16) -> Option<(u8, u16)> {
    let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') {
        q.push(u8::try_from(l.len()).unwrap());
        q.extend_from_slice(l.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    let q = wrendns_proto::parse_query(&q).unwrap();
    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let mut out = [0u8; 512];
    let n =
        r.h.src
            .pipeline
            .device_names
            .load()
            .answer(&q, Some(peer), &mut out, None)?;
    assert!(n > 12);
    Some((out[3] & 15, u16::from_be_bytes([out[6], out[7]])))
}

/// The published value is answered at home, from the ledger: a name inside a location's own names too.
/// A type the node did not write is left to the resolver, except where the node owns the subtree;
/// a device's own local answer stays; a restart forgets nothing; a withdrawal ends the answer.
#[tokio::test]
async fn dsc_917_the_published_value_is_answered_at_home() {
    let public = NAME.to_owned();
    let device = "nas.home.example.net";
    let entry = |p: &str, name: &str| toml(p, DEVICE).replace(NAME, name);
    let r = Rig::on("fake-pn-local", harness(&entry("fake-pn-local", &public))).await;
    assert_eq!(ask(&r, &public, 28), Some((3, 0)), "not published yet");
    r.at(0).await;
    r.at(120).await;
    answers(&r).await;
    assert_eq!(ask(&r, &public, 28), Some((0, 1)));
    assert_eq!(ask(&r, &public, 1), Some((0, 0)), "it exists: no data");
    assert_eq!(ask(&r, "other.home.example.net", 28), Some((3, 0)));
    // The device's own name keeps its LAN answer (its A and both its AAAA).
    assert_eq!(ask(&r, device, 1), Some((0, 1)));
    assert_eq!(ask(&r, device, 28), Some((0, 2)));

    // Outside every location's names only the type that was written is answered here.
    let flat = "files.example.net";
    let r = Rig::on("fake-pn-local2", harness(&entry("fake-pn-local2", flat))).await;
    assert_eq!(ask(&r, flat, 28), None);
    r.at(0).await;
    r.at(120).await;
    answers(&r).await;
    assert_eq!(ask(&r, flat, 28), Some((0, 1)));
    assert_eq!(ask(&r, flat, 1), None, "an A of someone else may exist");
    let mut cfg = (*r.h.src.config.load_full()).clone();
    cfg.public_name[0].enabled = false;
    r.h.src.config.store(Arc::new(cfg));
    answers(&r).await;
    assert_eq!(ask(&r, flat, 28), Some((0, 1)), "still public");
    r.op(DynamicDnsAction::NameWithdraw {
        name: flat.into(),
        dry_run: false,
    })
    .await
    .unwrap();
    answers(&r).await;
    assert_eq!(ask(&r, flat, 28), None);
}

/// Only the configured entries' own rows are answered: not another record the node owns, not another
/// provider's.
#[test]
fn dsc_917_only_configured_names_are_answered_from_the_ledger() {
    use crate::dns_provider::ledger::{Owned, Owner};
    let cfg = crate::credential_tests::config(&toml("p", DEVICE));
    let row = |provider: &str, name: &str, address: &str| Owned {
        provider: provider.to_owned(),
        name: name.to_owned(),
        rtype: RecordType::Aaaa,
        owner: Owner::Created,
        by: "x".to_owned(),
        at: 0,
        change_id: None,
        wrote: None,
        addresses: vec![address.to_owned()],
    };
    let rows = [
        row("p", NAME, ONE),
        row("q", NAME, TWO),
        row("p", "www.example.net", THREE),
    ];
    assert_eq!(
        super::local::published(&cfg, &rows),
        vec![(NAME.to_owned(), ONE.parse().unwrap())]
    );
}

/// The first entry is refused while a member's build does not know the table, and waits for no one in a
/// cluster that does; a version that carried one is not held again; and the start-up hold takes the
/// names out when it takes out the table, the providers or the locations.
#[tokio::test]
async fn dsc_917_the_first_entry_waits_for_every_members_build() {
    use wrendns_cluster::gate::Feature;
    let mut before = crate::credential_tests::config(&toml("p", ""));
    let after = crate::credential_tests::config(&toml("p", DEVICE));
    let (alone, _dir) = lone_primary("api");
    crate::upgrade_gate::enforce_public_names(Some(&alone), &before, &after).unwrap();
    let known: Vec<String> = wrendns_cluster::gate::own_features()
        .into_iter()
        .filter(|f| f != "public_names")
        .collect();
    let old = crate::secrets_api_tests::pair_features("1.1.0", "1.1.0-edge.40", Some(known)).await;
    let why =
        crate::upgrade_gate::enforce_public_names(Some(&old.primary), &before, &after).unwrap_err();
    assert!(why.contains("published names"), "{why}");
    crate::upgrade_gate::enforce_public_names(Some(&old.primary), &after, &after).unwrap();
    for f in [
        Feature::PublicNames,
        // Without the locations nobody knows which names are private: the names go with them.
        Feature::Locations,
        Feature::DnsProviders,
    ] {
        let mut held = after.clone();
        crate::upgrade_gate::strip(&mut held, f);
        assert_eq!(held.public_name.len(), 0, "{f:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    before.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let cluster = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cluster).unwrap();
    std::fs::write(
        cluster.join("published-config.json"),
        serde_json::to_vec(&json!({"public_name": after.public_name})).unwrap(),
    )
    .unwrap();
    assert!(crate::replication::published_features(&before).contains(&Feature::PublicNames));
}
