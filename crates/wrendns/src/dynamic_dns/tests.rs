// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915, CLD-919, CLU-004 (T36.10e; ADR-1083, ADR-1230) - dynamic DNS with a fake router read and
//! the in-memory provider: nothing here reaches a router or a DNS host. A documentation address may
//! never be published, so the tests that publish use the addresses of well-known public resolvers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_api::{DynamicDnsAction, DynamicDnsOp};

use super::wan::{self, WanLink, WanRead, Wanted, wanted};
use super::{Entry, Kind, Worker, routers_needed, writer};
use crate::credential_tests::{Harness, harness, harness_in};
use crate::dns_provider::fake::{self, FakeProvider};
use crate::dns_provider::{ProviderError, ProviderErrorKind, RecordSet, RecordType};
use crate::dns_provider_engine_tests::store_secret;
use crate::secrets_api_tests::{json_of, lone_primary, req_from, token};

const ONE: &str = "8.8.8.8";
const TWO: &str = "9.9.9.9";
const THREE: &str = "1.1.1.1";
const NAME: &str = "wan.example.net";

/// A node with one location, one UniFi router and the fake provider `provider`; `entry` adds fields
/// to its dynamic DNS entry.
fn toml(provider: &str, entry: &str) -> String {
    format!(
        r#"
[local]
device_domain = "home.arpa"
[[location]]
slug = "home"
networks = ["192.0.2.0/24"]
[[router]]
name = "gw"
type = "unifi"
url = "https://192.0.2.1"
api_key_file = "/nonexistent/key"
[[dns_provider]]
name = "{provider}"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
dry_run = false
max_writes_per_minute = 60
max_writes_per_hour = 1000
[[dynamic_dns]]
location = "home"
name = "{NAME}"
provider = "{provider}"
{entry}
"#
    )
}

struct Rig {
    h: Harness,
    w: Worker,
    fake: Arc<FakeProvider>,
    t0: Instant,
}

async fn rig(provider: &str, entry: &str) -> Rig {
    let h = harness(&toml(provider, entry));
    store_secret(&h).await;
    Rig {
        h,
        w: Worker::default(),
        fake: fake::for_entry(provider, "example.net"),
        t0: Instant::now(),
    }
}

fn link(id: &str, v4: Option<&str>, v6: &[&str]) -> WanLink {
    WanLink {
        id: id.to_owned(),
        up: Some(true),
        active: false,
        v4: v4.map(|a| a.parse().unwrap()),
        v6: v6.iter().map(|a| a.parse().unwrap()).collect(),
    }
}

#[allow(clippy::unnecessary_wraps)] // it stands for a read, which can fail
fn read(links: Vec<WanLink>) -> WanRead {
    Ok(links)
}

impl Rig {
    /// What the router's latest WAN read said.
    fn router(&self, r: WanRead) {
        super::lock(&self.w.reads).insert("gw".to_owned(), (r, self.t0));
    }

    fn wan(&self, v4: &str) {
        self.router(read(vec![link("wan1", Some(v4), &[])]));
    }

    async fn at(&self, secs: u64) {
        self.w
            .tick(&self.h.src, self.t0 + Duration::from_secs(secs))
            .await;
    }

    async fn status(&self) -> Value {
        self.op(DynamicDnsAction::Status).await.unwrap()["items"][0]["records"][0].clone()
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

    fn zone(&self) -> Option<Vec<String>> {
        self.fake.get(NAME, RecordType::A).map(|s| s.values)
    }
}

fn a_record(value: &str) -> RecordSet {
    RecordSet {
        name: NAME.to_owned(),
        rtype: RecordType::A,
        ttl: 300,
        values: vec![value.to_owned()],
    }
}

/// AC 1: one WAN change makes one record update, after the debounce, audited as the node's own.
#[tokio::test]
async fn dsc_915_one_wan_change_makes_one_update_after_the_debounce() {
    let r = rig("fake-ddns-one", "").await;
    r.wan(ONE);
    r.at(0).await;
    r.at(110).await;
    assert_eq!(r.fake.writes(), 0, "still standing out the debounce");
    assert_eq!(r.status().await["state"], "waiting");
    r.at(120).await;
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
    for s in (130..2000).step_by(10) {
        r.at(s).await;
    }
    assert_eq!(
        r.fake.writes(),
        1,
        "an unchanged address is not written again"
    );
    r.wan(TWO);
    r.at(2000).await;
    r.at(2120).await;
    r.at(2130).await;
    assert_eq!(r.zone(), Some(vec![TWO.to_owned()]));
    assert_eq!(r.fake.writes(), 2, "one change, one update");
    let s = r.status().await;
    assert_eq!(s["state"], "published", "{s}");
    assert_eq!(s["publishedAddress"], TWO);
    assert!(r.h.audit_text().contains("dns_provider.ensure"));
    let row = crate::dns_provider::ledger::Ledger(r.h.auth.state())
        .get("fake-ddns-one", RecordType::A, NAME)
        .unwrap();
    assert_eq!(row.by, "system: dynamic DNS for home");
}

/// AC 1: an address that flaps inside the debounce is never written, and one that flaps slower is
/// written at most once in the minimum interval.
#[tokio::test]
async fn dsc_915_a_flapping_address_is_rate_limited() {
    let r = rig(
        "fake-ddns-flap",
        "debounce_secs = 30\nmin_interval_secs = 600",
    )
    .await;
    for i in 0..30u64 {
        r.wan(if i % 2 == 0 { ONE } else { TWO });
        r.at(i * 10).await;
    }
    assert_eq!(r.fake.writes(), 0, "no address stood for 30 seconds");
    // Each address now stands for 60 seconds, for an hour from t = 1000.
    for i in 0..360u64 {
        r.wan(if (i / 6) % 2 == 0 { ONE } else { TWO });
        r.at(1000 + i * 10).await;
    }
    let n = r.fake.writes();
    assert!(
        (2..=6).contains(&n),
        "{n} writes in an hour at one in 600 s"
    );
}

/// AC 2: a CGNAT, private or documentation address is not published and the panel says why, without
/// the address in the words; an address published before stays and is mentioned.
#[tokio::test]
async fn dsc_915_a_non_public_wan_address_is_refused_with_the_reason() {
    let r = rig("fake-ddns-cgnat", "").await;
    for (a, says) in [
        ("100.64.1.2", "carrier-grade NAT"),
        ("192.168.1.2", "private"),
        ("10.1.2.3", "private"),
        ("203.0.113.9", "documentation"),
    ] {
        r.wan(a);
        r.at(0).await;
        r.at(4000).await;
        let s = r.status().await;
        assert_eq!(s["state"], "refused", "{a}: {s}");
        let why = s["reason"].as_str().unwrap();
        assert!(why.contains(says) && !why.contains(a), "{a}: {why}");
        assert_eq!(s["currentAddress"], a);
        // An admin's "update now" does not get round it.
        let v = r
            .op(DynamicDnsAction::Update {
                location: "home".into(),
                dry_run: false,
            })
            .await
            .unwrap();
        assert_eq!(v["records"][0]["action"], "refused", "{v}");
    }
    assert!(r.fake.calls().is_empty(), "the provider was never called");
    r.wan(ONE);
    r.at(5000).await;
    r.at(5120).await;
    r.wan("100.64.1.2");
    r.at(9000).await;
    r.at(9500).await;
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]), "never deleted");
    let s = r.status().await;
    assert_eq!(s["state"], "refused");
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("still at the DNS host"),
        "{s}"
    );
}

/// The last check before a write stands on its own: whatever a caller decided, an address that is not
/// public never reaches the provider.
#[tokio::test]
async fn dsc_915_the_write_itself_refuses_a_non_public_address() {
    let r = rig("fake-ddns-last", "ipv6 = true").await;
    let d = r.h.src.config.load().dynamic_dns[0].clone();
    let who = crate::dns_provider_engine_tests::user();
    for (t, a) in [
        (RecordType::A, "100.64.0.1"),
        (RecordType::A, "192.168.0.1"),
        (RecordType::Aaaa, "fd00::1"),
        (RecordType::Aaaa, "fe80::1"),
        (RecordType::Aaaa, "2001:db8::1"),
    ] {
        let e = super::send(
            &r.h.src,
            &Entry::Wan(d.clone()),
            t,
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

/// ADR-1083 point 2: with no read, a failed read, or no router that can say, nothing is published.
#[tokio::test]
async fn dsc_915_no_router_read_publishes_nothing() {
    let r = rig("fake-ddns-noread", "").await;
    r.at(0).await;
    r.at(4000).await;
    let s = r.status().await;
    assert_eq!(s["state"], "no_read", "{s}");
    // A failure in the middle of the debounce starts it again: an old answer is not a current one.
    r.wan(ONE);
    r.at(5000).await;
    r.router(Err("the router's last read failed".into()));
    r.at(5110).await;
    r.wan(ONE);
    r.at(5120).await;
    assert_eq!(r.fake.calls().len(), 0);
}

/// A record someone else made is left alone, whatever it holds, until an admin adopts it.
#[tokio::test]
async fn dsc_915_a_record_the_node_did_not_make_is_never_overwritten() {
    let r = rig("fake-ddns-foreign", "").await;
    r.fake.seed(a_record("192.0.2.99"));
    r.wan(ONE);
    r.at(0).await;
    r.at(200).await;
    assert_eq!(r.zone(), Some(vec!["192.0.2.99".to_owned()]));
    assert_eq!(r.fake.writes(), 0);
    let s = r.status().await;
    assert_eq!(s["state"], "not_owned", "{s}");
    let cfg = r.h.src.config.load_full();
    let reasons = crate::health::dynamic_dns_reasons(&r.w.failures(&cfg, Kind::Wan));
    assert_eq!(reasons.len(), 1);
    assert_eq!(reasons[0].level, "degraded");
    // Neither the admin's update nor a withdrawal gets round it.
    let v = r
        .op(DynamicDnsAction::Update {
            location: "home".into(),
            dry_run: false,
        })
        .await
        .unwrap();
    assert_eq!(v["records"][0]["action"], "refused", "{v}");
    assert_eq!(r.fake.writes(), 0);
    // The admin adopts exactly this name: the node may change it from then on.
    let (st, _, v) =
        r.h.call(
            "POST",
            "/api/v1/dns-providers/fake-ddns-foreign/records/adopt",
            Some(&json!({"name": NAME, "recordType": "A"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    r.at(2000).await;
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
}

/// A record that already holds the right address but is someone else's is reported, not claimed.
#[tokio::test]
async fn dsc_915_a_matching_record_of_someone_else_is_not_claimed() {
    let r = rig("fake-ddns-same", "").await;
    r.fake.seed(RecordSet {
        ttl: 60,
        ..a_record(ONE)
    });
    r.wan(ONE);
    r.at(0).await;
    r.at(200).await;
    let s = r.status().await;
    assert_eq!(s["state"], "not_owned", "{s}");
    assert_eq!(r.fake.writes(), 0);
}

/// REQ: CLD-919 (ADR-1230 point 5) - a record of the node's own that someone changed at the DNS host is
/// left alone, for a write and for a delete, until an admin adopts it again.
#[tokio::test]
async fn cld_919_an_owned_record_changed_by_someone_else_is_left_alone() {
    let r = rig("fake-ddns-drift", "").await;
    r.wan(ONE);
    r.at(0).await;
    r.at(120).await;
    assert_eq!(r.fake.writes(), 1);
    r.fake.seed(a_record("192.0.2.99"));
    r.wan(TWO);
    r.at(1000).await;
    r.at(1120).await;
    assert_eq!(r.zone(), Some(vec!["192.0.2.99".to_owned()]));
    let s = r.status().await;
    assert_eq!(s["state"], "not_owned", "{s}");
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("was changed at the provider"),
        "{s}"
    );
    let cfg = r.h.src.config.load().dns_provider[0].clone();
    let handle = crate::dns_provider_ops::handle(&r.h.src, &cfg).unwrap();
    let e = crate::dns_provider::engine::engine()
        .delete(
            &r.h.auth,
            &cfg,
            &handle,
            &crate::dns_provider_engine_tests::user(),
            NAME,
            RecordType::A,
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("was changed at the provider"), "{e}");
    assert_eq!(r.fake.writes(), 1, "nothing was sent");
    let (st, _, v) =
        r.h.call(
            "POST",
            "/api/v1/dns-providers/fake-ddns-drift/records/adopt",
            Some(&json!({"name": NAME, "recordType": "A"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    r.at(3000).await;
    assert_eq!(r.zone(), Some(vec![TWO.to_owned()]));
}

/// AC 3: a provider that fails backs off, is a health reason only, leaves DNS answers as they were,
/// and its credential is in no state or audit entry.
#[tokio::test]
async fn dsc_915_a_provider_failure_is_health_only_and_backs_off() {
    let r = rig("fake-ddns-fail", "").await;
    let before = r.h.src.pipeline.current();
    r.wan(ONE);
    r.at(0).await;
    for _ in 0..3 {
        r.fake
            .fail_next_write(ProviderError::new(ProviderErrorKind::Unavailable, "down"));
    }
    for s in (120..320).step_by(10) {
        r.at(s).await;
    }
    // Tries at 120, 180 (the minimum interval) and 240; the wait then doubles past the window.
    assert_eq!(r.fake.writes(), 3, "{:?}", r.fake.calls());
    let s = r.status().await;
    assert_eq!(s["state"], "failed", "{s}");
    assert!(
        Arc::ptr_eq(&before, &r.h.src.pipeline.current()),
        "what answers queries was not touched"
    );
    r.at(2000).await;
    assert_eq!(r.status().await["state"], "published");
    let cfg = r.h.src.config.load_full();
    assert!(r.w.failures(&cfg, Kind::Wan).is_empty(), "health clears");
    r.wan(TWO);
    r.at(3000).await;
    r.fake.fail_next(fake::unauthorized_quoting(
        r.h.src.secrets.get("cf").unwrap().expose(),
    ));
    r.at(3120).await;
    let secret = r.h.src.secrets.get("cf").unwrap();
    let all = format!("{} {}", r.status().await, r.h.audit_text());
    assert!(all.contains("not accepted"), "{all}");
    assert!(!all.contains(secret.expose()), "the credential came back");
}

/// Dry run: a provider in dry run is asked for no write and the audit entry is made once, not on every
/// look; `dryRun` on an update says what would change and leaves the state alone.
#[tokio::test]
async fn dsc_915_dry_run_sends_nothing_and_is_audited_once() {
    let text = toml("fake-ddns-dry", "").replace("dry_run = false", "dry_run = true");
    let h = harness(&text);
    store_secret(&h).await;
    let r = Rig {
        h,
        w: Worker::default(),
        fake: fake::for_entry("fake-ddns-dry", "example.net"),
        t0: Instant::now(),
    };
    r.wan(ONE);
    for s in (0..1000).step_by(10) {
        r.at(s).await;
    }
    assert_eq!(r.fake.writes(), 0);
    assert_eq!(r.status().await["state"], "dry_run");
    assert_eq!(
        r.h.audit_text().matches("dns_provider.ensure").count(),
        1,
        "{}",
        r.h.audit_text()
    );

    let r = rig("fake-ddns-preview", "").await;
    r.wan(ONE);
    r.at(0).await;
    let v = r
        .op(DynamicDnsAction::Update {
            location: "home".into(),
            dry_run: true,
        })
        .await
        .unwrap();
    assert_eq!(v["dryRun"], true, "{v}");
    assert_eq!(v["records"][0]["action"], "create");
    assert_eq!(v["records"][0]["new"], json!([ONE]));
    assert_eq!(r.fake.writes(), 0);
    assert!(r.h.audit_text().contains("dry_run"));
    let v = r
        .op(DynamicDnsAction::Update {
            location: "home".into(),
            dry_run: false,
        })
        .await
        .unwrap();
    assert_eq!(v["dryRun"], false, "{v}");
    assert_eq!(
        r.zone(),
        Some(vec![ONE.to_owned()]),
        "no debounce for an admin"
    );
}

/// A withdrawal deletes only while the entry is off, only what the node made, and the task never
/// deletes by itself.
#[tokio::test]
async fn dsc_915_withdraw_needs_the_entry_off_and_an_owned_record() {
    let on = rig("fake-ddns-gone", "").await;
    on.wan(ONE);
    on.at(0).await;
    on.at(120).await;
    let withdraw = |dry_run| DynamicDnsAction::Withdraw {
        location: "home".into(),
        dry_run,
    };
    let e = on.op(withdraw(false)).await.unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::Conflict);
    assert!(on.zone().is_some());
    // The same node with the entry off.
    let mut cfg = (*on.h.src.config.load_full()).clone();
    cfg.dynamic_dns[0].enabled = false;
    on.h.src.config.store(Arc::new(cfg));
    on.at(200).await;
    assert!(on.zone().is_some(), "turning it off deletes nothing");
    assert_eq!(on.status().await["state"], "off");
    let v = on.op(withdraw(true)).await.unwrap();
    assert_eq!(v["records"][0]["action"], "delete", "{v}");
    assert!(on.zone().is_some(), "a dry run deletes nothing");
    let v = on.op(withdraw(false)).await.unwrap();
    assert_eq!(v["records"][0]["old"], json!([ONE]), "{v}");
    assert!(on.zone().is_none());
    // A record of someone else's under the name now is refused.
    on.fake.seed(a_record("192.0.2.99"));
    let v = on.op(withdraw(false)).await.unwrap();
    assert_eq!(v["records"][0]["action"], "refused", "{v}");
    assert!(on.zone().is_some());
}

/// One writer (owner decision, 2026-12-25): the primary writes, whatever node `[discovery]` names; the
/// same node writes nothing, reads no router for it and says why once it is not the primary.
#[tokio::test]
async fn dsc_915_only_the_primary_writes() {
    // The start-up hold is one per process: a test that sets it would answer `blocked` here.
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let (cluster, _dir) = lone_primary("api");
    let text = format!(
        "{}\n[discovery]\nnode = \"another-node\"\n",
        toml("fake-ddns-role", "")
    );
    let h = harness_in(&text, Some(Arc::clone(&cluster)));
    store_secret(&h).await;
    let r = Rig {
        h,
        w: Worker::default(),
        fake: fake::for_entry("fake-ddns-role", "example.net"),
        t0: Instant::now(),
    };
    let cfg = r.h.src.config.load_full();
    assert_eq!(writer(&r.h.src, Kind::Wan), Ok(()));
    assert!(routers_needed(&r.h.src, &cfg).contains("gw"));
    r.wan(ONE);
    r.at(0).await;
    r.at(120).await;
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
    for role in [
        wrendns_cluster::node::Role::Replica,
        wrendns_cluster::node::Role::Emergency,
    ] {
        cluster.set_role(role, cluster.role().1 + 1).unwrap();
        let calls = r.fake.calls().len();
        r.wan(TWO);
        r.at(1000).await;
        r.at(2000).await;
        assert_eq!(r.fake.calls().len(), calls, "{role:?}");
        assert!(routers_needed(&r.h.src, &cfg).is_empty());
        let v = r.op(DynamicDnsAction::Status).await.unwrap();
        assert!(v["blocked"].as_str().unwrap().contains("primary"), "{v}");
        let e = r
            .op(DynamicDnsAction::Update {
                location: "home".into(),
                dry_run: false,
            })
            .await
            .unwrap_err();
        assert_eq!(e.code, wrendns_api::problem::Code::Conflict);
    }
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
}

/// A primary without its lease (it lapsed, or was never given) writes nothing, not even for an admin:
/// another node may be the primary by now.
#[tokio::test]
async fn dsc_915_a_primary_without_its_lease_never_writes() {
    let (c, _dir) = crate::secrets_api_tests::primary_without_a_lease();
    let r = Rig {
        h: harness_in(&toml("fake-ddns-lease", ""), Some(c)),
        w: Worker::default(),
        fake: fake::for_entry("fake-ddns-lease", "example.net"),
        t0: Instant::now(),
    };
    let why = writer(&r.h.src, Kind::Wan).unwrap_err();
    assert!(why.contains("lost touch"), "{why}");
    let cfg = r.h.src.config.load_full();
    assert!(routers_needed(&r.h.src, &cfg).is_empty());
    r.wan(ONE);
    r.at(0).await;
    r.at(500).await;
    for action in [
        DynamicDnsAction::Update {
            location: "home".into(),
            dry_run: false,
        },
        DynamicDnsAction::Update {
            location: "home".into(),
            dry_run: true,
        },
    ] {
        let e = r.op(action).await.unwrap_err();
        assert_eq!(e.code, wrendns_api::problem::Code::Conflict);
    }
    assert_eq!(r.fake.calls().len(), 0);
}

/// After a failover the new primary goes on only with what it inherited: with the ledger row and its
/// digest it follows the address; without the row, or with a row that has no digest, it refuses.
#[tokio::test]
async fn dsc_915_a_new_primary_never_takes_over_what_its_ledger_does_not_vouch_for() {
    use crate::dns_provider::ledger::{KIND, Ledger};
    let old = rig("fake-ddns-failover", "").await;
    old.wan(ONE);
    old.at(0).await;
    old.at(120).await;
    assert_eq!(old.zone(), Some(vec![ONE.to_owned()]));
    let row = Ledger(old.h.auth.state())
        .get("fake-ddns-failover", RecordType::A, NAME)
        .unwrap();
    assert!(row.wrote.is_some());
    // The row as the published node-managed blob carries it.
    let blob = crate::node_managed::encode(&[(
        KIND.to_owned(),
        format!("fake-ddns-failover/A/{NAME}"),
        serde_json::to_string(&row).unwrap(),
    )]);
    let carried = crate::node_managed::parse(&blob).unwrap();
    let carried: crate::dns_provider::ledger::Owned = serde_json::from_value(
        serde_json::to_value(&carried.iter().find(|e| e.kind == KIND).unwrap().body).unwrap(),
    )
    .unwrap();
    assert_eq!(carried, row, "the digest replicates with the row");

    let without_digest = crate::dns_provider::ledger::Owned {
        wrote: None,
        addresses: Vec::new(),
        ..row.clone()
    };
    for (inherits, follows) in [
        (None, false),
        (Some(without_digest.clone()), false),
        (Some(carried), true),
    ] {
        let new = rig("fake-ddns-failover", "").await;
        if let Some(r) = &inherits {
            Ledger(new.h.auth.state()).put(r).unwrap();
        }
        new.wan(TWO);
        new.at(0).await;
        new.at(120).await;
        let (state, zone) = if follows {
            ("published", TWO)
        } else {
            ("not_owned", ONE)
        };
        assert_eq!(new.zone(), Some(vec![zone.to_owned()]), "{inherits:?}");
        assert_eq!(new.status().await["state"], state, "{inherits:?}");
    }
    // A row without a digest counts again once the record reads back as the node would write it.
    let same = rig("fake-ddns-failover", "").await;
    Ledger(same.h.auth.state()).put(&without_digest).unwrap();
    same.wan(TWO);
    same.at(0).await;
    same.at(120).await;
    assert_eq!(same.status().await["state"], "published");
    let healed = Ledger(same.h.auth.state())
        .get("fake-ddns-failover", RecordType::A, NAME)
        .unwrap();
    assert!(healed.wrote.is_some());
}

/// A new primary whose ledger is behind (the record moved on after its copy was made) refuses, says
/// why, and sends nothing.
#[tokio::test]
async fn dsc_915_a_new_primary_with_an_older_digest_refuses_and_says_why() {
    use crate::dns_provider::ledger::Ledger;
    let old = rig("fake-ddns-behind", "").await;
    old.wan(ONE);
    old.at(0).await;
    old.at(120).await;
    let copy = Ledger(old.h.auth.state())
        .get("fake-ddns-behind", RecordType::A, NAME)
        .unwrap();
    old.wan(TWO);
    old.at(1000).await;
    old.at(1120).await;
    assert_eq!(old.zone(), Some(vec![TWO.to_owned()]));
    let writes = old.fake.writes();
    let new = rig("fake-ddns-behind", "").await;
    Ledger(new.h.auth.state()).put(&copy).unwrap();
    new.wan(THREE);
    new.at(0).await;
    new.at(120).await;
    let s = new.status().await;
    assert_eq!(s["state"], "not_owned", "{s}");
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("changed at the provider"),
        "{s}"
    );
    assert_eq!(new.zone(), Some(vec![TWO.to_owned()]));
    assert_eq!(new.fake.writes(), writes);
}

/// The address, the entry or the writer changed between the decision and the write: nothing is sent,
/// and it is neither a failure nor a use of the interval between writes.
#[tokio::test]
async fn dsc_915_a_write_that_was_overtaken_is_not_a_failure() {
    use super::NotWritten;
    let r = rig("fake-ddns-race", "min_interval_secs = 3600").await;
    let d = r.h.src.config.load().dynamic_dns[0].clone();
    let ip = ONE.parse().unwrap();
    r.wan(TWO);
    let moved =
        r.w.write(&r.h.src, &Entry::Wan(d.clone()), RecordType::A, ip)
            .await;
    assert!(matches!(moved, Err(NotWritten::Overtaken)), "{moved:?}");
    r.wan(ONE);
    let edited = wrendns_config::DynamicDnsConfig {
        ttl: 300,
        ..d.clone()
    };
    let stale =
        r.w.write(&r.h.src, &Entry::Wan(edited), RecordType::A, ip)
            .await;
    assert!(matches!(stale, Err(NotWritten::Overtaken)), "{stale:?}");
    assert_eq!(r.fake.calls().len(), 0);
    // The record's track after it: waiting, no health reason, and free to write at once.
    r.at(0).await;
    super::lock(&r.w.tracks)
        .get_mut(&(Kind::Wan, "home".to_owned(), RecordType::A))
        .unwrap()
        .overtaken();
    assert_eq!(r.status().await["state"], "waiting");
    let cfg = r.h.src.config.load_full();
    assert_eq!(r.w.failures(&cfg, Kind::Wan).len(), 0);
    r.at(10).await;
    r.at(130).await;
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
}

/// A read that fails or comes back empty changes nothing that is already public.
#[tokio::test]
async fn dsc_915_a_lost_read_leaves_the_public_record_as_it_is() {
    let r = rig("fake-ddns-lost", "").await;
    r.wan(ONE);
    r.at(0).await;
    r.at(120).await;
    let calls = r.fake.calls().len();
    for lost in [
        Err("timed out".to_owned()),
        Ok(Vec::new()),
        read(vec![link("wan1", None, &[])]),
    ] {
        r.router(lost);
        r.at(1000).await;
        r.at(9000).await;
        assert_eq!(r.status().await["state"], "no_read");
    }
    assert_eq!(r.fake.calls().len(), calls, "the provider was not asked");
    assert_eq!(r.zone(), Some(vec![ONE.to_owned()]));
}

/// Off by default: with no entry, or one that is off, no router is read for its WAN address.
#[tokio::test]
async fn dsc_915_off_reads_no_wan_address() {
    let h = harness("");
    let cfg = h.src.config.load_full();
    assert_eq!(cfg.dynamic_dns.len(), 0);
    assert!(routers_needed(&h.src, &cfg).is_empty());
    let r = rig("fake-ddns-off", "enabled = false").await;
    r.wan(ONE);
    r.at(0).await;
    r.at(500).await;
    assert_eq!(r.fake.calls().len(), 0);
    let cfg = r.h.src.config.load_full();
    assert!(routers_needed(&r.h.src, &cfg).is_empty());
}

/// Admin only and never an agent, on every write route; a reader sees the state without an address
/// that was not published.
#[tokio::test]
async fn dsc_915_writes_are_admin_only_and_never_an_agents() {
    let r = rig("fake-ddns-authz", "").await;
    let h = &r.h;
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(h, "bot-ddns", auth::Role::Admin, Some(&every.join(" ")));
    let op = token(h, "olive-ddns", auth::Role::Operator, None);
    let viewer = token(h, "vic-ddns", auth::Role::Viewer, None);
    let body = json!({"name": NAME, "provider": "fake-ddns-authz"});
    for (who, bearer, code) in [
        ("operator", &op, "forbidden"),
        ("viewer", &viewer, "forbidden"),
        ("agent", &agent, "agent_not_allowed"),
    ] {
        for (m, uri, b) in [
            ("PUT", "/api/v1/dynamic-dns/home", Some(&body)),
            ("PUT", "/api/v1/dynamic-dns/home?dryRun=true", Some(&body)),
            ("DELETE", "/api/v1/dynamic-dns/home", None),
            ("POST", "/api/v1/dynamic-dns/home/update", None),
            ("POST", "/api/v1/dynamic-dns/home/update?dryRun=true", None),
            ("POST", "/api/v1/dynamic-dns/home/withdraw", None),
        ] {
            let (s, _, v) = json_of(h, req_from(bearer, [127, 0, 0, 1], m, uri, b)).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {m} {uri}: {v}");
            assert_eq!(v["code"], code, "{who} {m} {uri}: {v}");
        }
        let (s, _, v) = json_of(
            h,
            req_from(bearer, [127, 0, 0, 1], "GET", "/api/v1/dynamic-dns", None),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_eq!(v["items"][0]["location"], "home");
    }
    // The route itself drops the address for everyone but an admin (the process's worker, looked at
    // once so that it has one).
    super::lock(&super::worker().reads).insert(
        "gw".to_owned(),
        (
            read(vec![link("wan1", Some("100.64.1.2"), &[])]),
            Instant::now(),
        ),
    );
    super::worker().tick(&h.src, Instant::now()).await;
    let (_, _, admin) = h.call("GET", "/api/v1/dynamic-dns", None).await;
    let (_, _, seen) = json_of(
        h,
        req_from(&viewer, [127, 0, 0, 1], "GET", "/api/v1/dynamic-dns", None),
    )
    .await;
    assert!(!seen.to_string().contains("100.64.1.2"), "{seen}");
    assert!(admin.to_string().contains("100.64.1.2"), "{admin}");
}

/// The plan checks the role itself, for a write another node forwards.
#[tokio::test]
async fn dsc_915_a_forwarded_write_needs_an_admins_role() {
    use wrendns_api::auth::Role;
    let h = harness("");
    for (role, agent, code) in [
        (Some(Role::Operator), None, "Forbidden"),
        (None, None, "UpgradeRequired"),
        (Some(Role::Admin), Some("bot"), "AgentNotAllowed"),
    ] {
        let e = super::settings::plan(
            &h.src,
            h.auth.state(),
            &wrendns_api::ManagedWrite {
                session: false,
                kind: wrendns_api::ManagedKind::DynamicDns,
                name: "home".into(),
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

/// The entry through the API: a dry run changes nothing, a write is stored and audited, a bad one
/// names the field, and a file's entry is read-only.
#[tokio::test]
async fn dsc_915_the_entry_is_a_managed_audited_write() {
    let text = toml("fake-ddns-api", "");
    let (base, _) = text.split_once("[[dynamic_dns]]").unwrap();
    let h = harness(base);
    store_secret(&h).await;
    let body = json!({"name": NAME, "provider": "fake-ddns-api"});
    let uri = "/api/v1/dynamic-dns/home";
    let (s, _, v) = h
        .call("PUT", &format!("{uri}?dryRun=true"), Some(&body))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["impact"].as_str().unwrap().contains(NAME), "{v}");
    assert_eq!(h.src.config.load().dynamic_dns.len(), 0);
    for (bad, says) in [
        (
            json!({"name": "wan.example.org", "provider": "fake-ddns-api"}),
            "outside the zone",
        ),
        (
            json!({"name": "home.home.arpa", "provider": "fake-ddns-api"}),
            "outside the zone",
        ),
        (json!({"name": NAME, "provider": "nope"}), "no DNS provider"),
        (
            json!({"name": NAME, "provider": "fake-ddns-api", "url": "x"}),
            "unknown field",
        ),
    ] {
        let (s, _, v) = h.call("PUT", uri, Some(&bad)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
        assert!(v.to_string().contains(says), "{bad}: {v}");
    }
    let (s, _, v) = h.call("PUT", uri, Some(&body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h.src.config.load().dynamic_dns.len(), 1);
    // The provider and the location it names cannot go from under it.
    let (s, _, v) = h.call("DELETE", "/api/v1/locations/home", None).await;
    assert_ne!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h.call("DELETE", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let audit = h.audit_text();
    assert!(
        audit.contains("dynamic_dns.put") || audit.contains("dynamic_dns.create"),
        "{audit}"
    );
    assert!(audit.contains("dynamic_dns.delete"), "{audit}");

    let f = rig("fake-ddns-file", "").await;
    let body = json!({"name": NAME, "provider": "fake-ddns-file"});
    for (m, b) in [("PUT", Some(&body)), ("DELETE", None)] {
        let (s, _, v) = f.h.call(m, uri, b).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "set_by_file", "{v}");
    }
}

/// UniFi's gateway answer: only `wanN` objects are read, the uplink names the active one, and junk
/// gives no address instead of a panic.
#[test]
fn dsc_915_the_unifi_gateway_read() {
    let v = json!({"data": [
        {"type": "usw", "ip": "192.0.2.2", "uplink": {"ip": "192.0.2.2"}},
        {"type": "udm", "ip": "192.0.2.1",
         "uplink": {"name": "eth9", "ip": "8.8.8.8"},
         "wan1": {"ip": "100.64.3.4", "ifname": "eth8", "up": true},
         "wan2": {"ip": "8.8.8.8", "ifname": "eth9", "up": true,
                  "ipv6": ["fe80::1", "2606:4700:4700::1111/64"]}}
    ]});
    let links = wan::unifi(&v).unwrap();
    assert_eq!(links.len(), 2);
    assert_eq!((links[0].active, links[1].active), (false, true));
    let r = read(links);
    assert_eq!(
        wanted(&r, None, false, None),
        Wanted::Address(ONE.parse().unwrap()),
        "the active interface"
    );
    assert_eq!(
        wanted(&r, None, true, None),
        Wanted::Address("2606:4700:4700::1111".parse().unwrap()),
        "the link-local address is passed over"
    );
    assert!(matches!(
        wanted(&r, Some("wan1"), false, None),
        Wanted::Refused { .. }
    ));
    assert!(matches!(
        wanted(&r, Some("wan3"), false, None),
        Wanted::None(_)
    ));
    for junk in [json!({}), json!({"data": 3}), json!([]), Value::Null] {
        assert!(wan::unifi(&junk).is_err(), "{junk}");
    }
    let odd = json!({"data": [{"wan1": {"ip": 5, "ipv6": {"a": 1}}}, 7, {"wan1": "x"}]});
    let r = read(wan::unifi(&odd).unwrap());
    assert!(matches!(wanted(&r, None, false, None), Wanted::None(_)));
}

/// OPNsense's interface overview: `wan` and interfaces with a gateway, addresses with a prefix.
#[test]
fn dsc_915_the_opnsense_interface_read() {
    let v = json!({"rows": [
        {"identifier": "lan", "addr4": "192.0.2.1/24", "status": "up", "gateways": []},
        {"identifier": "wan", "addr4": "9.9.9.9/22", "status": "up", "gateways": ["198.51.100.1"],
         "ipv6": [{"ipaddr": "fe80::2/64"}, {"ipaddr": "2606:4700:4700::1001/128"}]},
        {"identifier": "opt1", "ipv4": [{"ipaddr": "8.8.8.8/24"}], "status": "down", "gateways": ["198.51.100.9"]},
        {"addr4": "1.1.1.1/24"}
    ]});
    let r = read(wan::opnsense(&v).unwrap());
    assert_eq!(
        wanted(&r, None, false, None),
        Wanted::Address(TWO.parse().unwrap()),
        "the other WAN interface is down"
    );
    assert!(matches!(wanted(&r, None, true, None), Wanted::Address(_)));
    assert!(matches!(wanted(&r, Some("opt1"), false, None), Wanted::None(w) if w.contains("down")));
    assert!(wan::opnsense(&json!({"rows": 1})).is_err());
}

/// Two interfaces and no word on which is active: no guess. Several IPv6 addresses: the one published
/// stays while the router still reports it.
#[test]
fn dsc_915_an_ambiguous_read_is_not_guessed() {
    let two = read(vec![
        link("wan1", Some(ONE), &[]),
        link("wan2", Some(THREE), &[]),
    ]);
    assert!(matches!(wanted(&two, None, false, None), Wanted::None(w) if w.contains("wan1, wan2")));
    let v6 = read(vec![link(
        "wan1",
        None,
        &["2606:4700:4700::1001", "2606:4700:4700::1111"],
    )]);
    let keep = "2606:4700:4700::1111".parse().unwrap();
    assert_eq!(wanted(&v6, None, true, Some(keep)), Wanted::Address(keep));
    assert!(matches!(wanted(&v6, None, false, None), Wanted::None(_)));
}

/// Records the thread each host name is looked up on.
#[derive(Debug, Default)]
struct Threads(std::sync::Mutex<Vec<String>>);
impl wrendns_filter::fetch::Resolve for Threads {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, String>> + Send + 'a>,
    > {
        let name = std::thread::current().name().unwrap_or("").to_owned();
        self.0.lock().unwrap().push(name);
        assert_eq!(host, "localhost", "nothing but the router is asked");
        Box::pin(async { Ok(vec![std::net::Ipv4Addr::LOCALHOST.into()]) })
    }
}

/// REQ: DSC-915, CLU-004 (ADR-1083 points 1 and 2, ADR-912) - the WAN interfaces are read from the
/// router, with the poll's session, on the `wrendns-ddns` thread and never on the runtime that
/// answers queries; only a router an entry needs is asked; a refused read is no address; and the
/// thread ends with the last entry.
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one life of the thread, from its start to its end
async fn dsc_915_the_wan_read_runs_on_its_own_thread_and_only_when_needed() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    static W: std::sync::LazyLock<Worker> = std::sync::LazyLock::new(Worker::default);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let refuse = Arc::new(AtomicBool::new(false));
    let (log, no) = (Arc::clone(&seen), Arc::clone(&refuse));
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (log, no) = (Arc::clone(&log), Arc::clone(&no));
        async move {
            log.lock().unwrap().push(uri.path().to_owned());
            if no.load(Ordering::SeqCst) {
                return (StatusCode::FORBIDDEN, axum::Json(json!({})));
            }
            let v = if uri.path().ends_with("stat/device") {
                json!({"data": [{"type": "udm", "wan1": {"ip": ONE, "up": true}}]})
            } else {
                json!({"rows": [{"identifier": "wan", "addr4": "9.9.9.9/24", "status": "up"}]})
            };
            (StatusCode::OK, axum::Json(v))
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", l.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    std::fs::write(&key, "k").unwrap();
    let key = key.to_str().unwrap();
    let text = toml("fake-ddns-thread", "router = \"gw\"")
        .replace("https://192.0.2.1", &url)
        .replace("/nonexistent/key", key);
    let h = harness(&format!(
        "{text}\n[[router]]\nname = \"spare\"\ntype = \"opnsense\"\nurl = \"{url}\"\napi_key_file = \"{key}\"\napi_secret_file = \"{key}\"\n"
    ));
    let cfg = h.src.config.load_full();
    let threads = Arc::new(Threads::default());
    let resolver: Arc<dyn wrendns_filter::fetch::Resolve> = Arc::clone(&threads) as _;
    // UniFi without the poll's session: no request, no address.
    let e = wan::read(&cfg.router[0], None, &h.src.secrets, &resolver)
        .await
        .unwrap_err();
    assert!(e.contains("not been read yet"), "{e}");
    assert_eq!(seen.lock().unwrap().len(), 0);
    let session = crate::routers::UnifiSession {
        root: format!("{url}/proxy/network"),
        site: "default".into(),
        auth: Arc::new(crate::routers::UnifiAuth::Key(zeroize::Zeroizing::new(
            "k".into(),
        ))),
    };
    h.src
        .routers
        .share()
        .store(Arc::new(crate::routers::Shared {
            unifi: vec![crate::routers::SharedUnifi {
                name: "gw".into(),
                config: cfg.router[0].clone(),
                session: session.clone(),
                raw: None,
                at: 1,
            }],
            ha: Vec::new(),
        }));
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let handle = super::start(
        &W,
        Arc::clone(&h.src),
        Arc::clone(&resolver),
        rx,
        Duration::from_millis(20),
    )
    .unwrap();
    let wait = |what: &'static str, done: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait("the read arrives", &|| {
        super::lock(&W.reads).contains_key("gw")
    });
    let first = super::lock(&W.reads)["gw"].0.clone();
    assert_eq!(first, read(vec![link("wan1", Some(ONE), &[])]));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        *seen.lock().unwrap(),
        ["/proxy/network/api/s/default/stat/device"],
        "one read in the router's interval, and not of the router no entry needs"
    );
    let ran = threads.0.lock().unwrap().clone();
    assert!(
        !ran.is_empty() && ran.iter().all(|t| t == "wrendns-ddns"),
        "{ran:?}"
    );
    // The last entry goes: so does the thread, and what it knew.
    let mut none = (*cfg).clone();
    none.dynamic_dns.clear();
    h.src.config.store(Arc::new(none));
    wait("the thread ends", &|| handle.is_finished());
    assert_eq!(super::lock(&W.reads).len(), 0);
    // OPNsense, and a console that refuses the read.
    let got = wan::read(&cfg.router[1], None, &h.src.secrets, &resolver)
        .await
        .unwrap();
    assert_eq!(got[0].v4, Some(TWO.parse().unwrap()));
    refuse.store(true, Ordering::SeqCst);
    for r in &cfg.router {
        let e = wan::read(r, Some(&session), &h.src.secrets, &resolver)
            .await
            .unwrap_err();
        assert!(e.contains("403"), "{e}");
    }
}
