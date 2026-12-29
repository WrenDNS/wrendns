// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9b) - the observation feed's producer, ring and reads.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use wrendns_api::observations_api::FeedRequest;
use wrendns_observation::{Kind, Observation, SourceSystem};

use super::*;
use crate::cmdb::adapters::records_from_observations;
use crate::cmdb::model::{RecKind, Record, SourceBatch, SourceId};
use crate::discovery::inventory::{NameKind as Inv, Observation as InvObs, Source};

const AT: i64 = 1_800_000_000;

fn nowhere(_: IpAddr) -> Option<String> {
    None
}

fn ctx(level: u8) -> Ctx<'static> {
    Ctx {
        level,
        locate: &nowhere,
        key_gen: 0,
    }
}

fn req(after: Option<String>) -> FeedRequest {
    FeedRequest {
        after,
        limit: PAGE_ITEMS,
        max_bytes: PAGE_BYTES,
        by: "companion".into(),
        min_level: 0,
    }
}

fn device(source: &str, n: u32, name: &str) -> Record {
    let mut r = Record::new(
        source,
        &format!("aa:bb:cc:00:{:02x}:{:02x}", n >> 8, n & 0xff),
        RecKind::Device,
        AT,
    );
    r.text(
        "mac",
        format!("aa:bb:cc:00:{:02x}:{:02x}", n >> 8, n & 0xff),
    );
    r.text("name", name);
    r.name_kind = Some(Inv::RouterAlias);
    r.list("addresses", vec![format!("192.0.2.{}", n % 250 + 1)]);
    r
}

fn batch(source: &str, records: Vec<Record>, at: i64) -> SourceBatch {
    SourceBatch::new(SourceId::test(source), records, true, at)
}

fn running(mib: u32, level: u8) -> (Arc<Feed>, Producer) {
    let feed = Arc::new(Feed::default());
    feed.start("node-a", mib, level);
    let p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    (feed, p)
}

fn kinds(items: &[Value]) -> Vec<String> {
    items
        .iter()
        .map(|i| i["kind"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn read_all(feed: &Feed, from: &str) -> (Vec<Value>, String) {
    read_all_at(feed, from, 0)
}

/// [`read_all`] on a node at privacy level `level`.
fn read_all_at(feed: &Feed, from: &str, level: u8) -> (Vec<Value>, String) {
    let mut after = from.to_owned();
    let mut out = Vec::new();
    loop {
        let p = feed.page(&req(Some(after.clone())), level).unwrap();
        out.extend(p.items);
        after = p.next;
        if !p.more {
            return (out, after);
        }
    }
}

/// REQ: DSC-918 - a record is sent `full` with the section 3.1 fields, through the crate's
/// normalisation: the envelope (`<cluster>/<router>#feed` instance, the node as collector), the
/// name and its kind, the MAC without separators, the address, the window, and its raw record.
#[test]
fn dsc_918_producer_builds_section_3_1_records() {
    let (feed, mut p) = running(2, 0);
    let mut r = device("unifi:home#devices", 1, "printer");
    r.text("serial", "sn-1234-x");
    r.text("model", "USW-24");
    r.text("device_key", "unifi:home#devices|abc123");
    r.num("vlan", 20);
    r.text("password", "never");
    p.observe(&batch("unifi:home#devices", vec![r], AT), &ctx(0));
    let s = feed.snapshot(&req(None), 0).unwrap();
    assert_eq!(s.items.len(), 1);
    let o = &s.items[0];
    assert_eq!(o["schema"], "wrendns.observation/1");
    assert_eq!(o["source_system"], "unifi");
    assert_eq!(o["source_instance"], "cluster-1/home#devices");
    assert_eq!(o["collector"], "node-a");
    assert_eq!(o["source_record_id"], "aa:bb:cc:00:00:01");
    assert_eq!(o["kind"], "full");
    assert_eq!(o["observed_at"], AT * 1000);
    assert_eq!(o["window"], AT - AT.rem_euclid(3600));
    assert_eq!(o["name"], "printer");
    assert_eq!(o["name_kind"], "router_alias");
    assert_eq!(o["macs"], json!(["aabbcc000001"]));
    assert_eq!(o["addresses"][0]["ip"], "192.0.2.2");
    assert_eq!(o["addresses"][0]["class"], 1);
    assert_eq!(o["ci_category"], "device");
    assert_eq!(o["serials"][0]["value"], "SN1234X");
    assert_eq!(
        o["serials"][0]["rank"], "identity",
        "a UniFi serial ranks identity"
    );
    assert_eq!(o["model"], "USW-24");
    assert_eq!(o["stable_keys"][0]["kind"], "unifi_device_key");
    assert_eq!(o["stable_keys"][0]["value"], "abc123");
    assert_eq!(o["attrs"]["vlan"], 20);
    assert_eq!(o["raw"]["name"], "printer");
    assert!(
        o["raw"].get("password").is_none(),
        "credentials are redacted"
    );
    assert!(o["attrs"].get("password").is_none());
    // It reads back through the crate: the normalised record is the same.
    let back: Observation = serde_json::from_value(o.clone()).unwrap();
    assert_eq!(serde_json::to_value(&back).unwrap(), *o);
}

/// REQ: DSC-918 (design section 3.1, ADR-910) - the inventory's name kinds reach the record, a
/// configured client's name is `client_name`, and a record without a name has no kind.
#[test]
fn dsc_918_name_kinds() {
    let mut o = InvObs::new(Source::Mdns, 1_000);
    o.mac = Some([0xaa, 0xbb, 0xcc, 0, 0, 9]);
    o.name = Some((Inv::Mdns, "tv.local".into()));
    let recs = records_from_observations(&[o], "mdns", 1_000);
    let (feed, mut p) = running(2, 0);
    p.observe(&batch("mdns", recs, AT), &ctx(0));
    let mut c = Record::new("config", "client:laptop", RecKind::Device, AT);
    c.text("name", "laptop");
    let mut n = Record::new("config", "subnet:192.0.2.0/24", RecKind::Network, AT);
    n.text("cidr", "192.0.2.0/24");
    p.observe(&batch("config", vec![c, n], AT), &ctx(0));
    let s = feed.snapshot(&req(None), 0).unwrap();
    let by = |id: &str| {
        s.items
            .iter()
            .find(|i| i["source_record_id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(by("aa:bb:cc:00:00:09")["name_kind"], "mdns");
    assert_eq!(by("aa:bb:cc:00:00:09")["source_instance"], "cluster-1/mdns");
    assert_eq!(by("client:laptop")["name_kind"], "client_name");
    assert!(by("subnet:192.0.2.0/24").get("name_kind").is_none());
}

/// REQ: DSC-918 (design sections 3.1 and 6.1, ADR-924) - an unchanged record is sent `seen` once
/// per window (not at every read), a changed one `full` at once, and one a complete batch left
/// out twice `gone`; a record of another feed is never made gone by this one.
#[test]
fn dsc_918_full_seen_and_gone() {
    let (feed, mut p) = running(2, 0);
    let w0 = AT - AT.rem_euclid(3600);
    let other = batch(
        "unifi:home#fields",
        vec![device("unifi:home#fields", 7, "x")],
        w0,
    );
    p.observe(&other, &ctx(0));
    let st = feed.status(true, 0);
    let start = cursor(u64::from_str_radix(&st.epoch.unwrap(), 16).unwrap(), 0);
    let one = |t: i64, name: &str| batch("unifi:home", vec![device("unifi:home", 1, name)], t);
    p.observe(&one(w0, "a"), &ctx(0));
    p.observe(&one(w0 + 60, "a"), &ctx(0));
    p.observe(&one(w0 + 120, "a"), &ctx(0));
    p.observe(&one(w0 + 3_600, "a"), &ctx(0));
    p.observe(&one(w0 + 3_660, "b"), &ctx(0));
    let (items, next) = read_all(&feed, &start);
    assert_eq!(kinds(&items), ["full", "full", "seen", "full"], "{items:?}");
    assert_eq!(items[2]["body_hash"], items[1]["body_hash"]);
    assert!(
        items[2].get("raw").is_none(),
        "a seen carries no raw record"
    );
    // Two complete batches without it: gone.
    let empty = |t| batch("unifi:home", Vec::new(), t);
    p.observe(&empty(w0 + 3_720), &ctx(0));
    p.observe(&empty(w0 + 3_780), &ctx(0));
    let (items, _) = read_all(&feed, &next);
    assert_eq!(kinds(&items), ["gone"]);
    assert_eq!(items[0]["source_record_id"], "aa:bb:cc:00:00:01");
    // The other feed's record is still present.
    let s = feed.snapshot(&req(None), 0).unwrap();
    assert_eq!(s.items.len(), 1);
    assert_eq!(s.items[0]["source_instance"], "cluster-1/home#fields");
    assert_eq!(p.tracked(), 1);
}

/// REQ: DSC-918 (owner decision 2026-12-01; ADR-1118 note (m) item (54); T31.9b tenth round) - on
/// a standalone node at level 1 a `gone` names the node as the `full` before it did: its
/// `collector` and the prefix of its `source_instance` are the node's label, never its clear name
/// (the producer is built as the thread builds it on a standalone node, with the node's name as
/// prefix and collector).
#[test]
fn dsc_918_a_gone_names_a_standalone_node_by_its_label() {
    const NAME: &str = "annas-pi";
    // The label computed here is compared with output made later.
    let _key = crate::privacy::test_key_lock();
    let feed = Arc::new(Feed::default());
    feed.start(NAME, 2, 1);
    let mut p = Producer::new(Arc::clone(&feed), NAME, NAME).with_named_prefix();
    let label = crate::cmdb::privacy::node_label(NAME, 1);
    assert!(!label.contains("annas"), "{label}");
    let st = feed.status(true, 1);
    let start = cursor(u64::from_str_radix(&st.epoch.unwrap(), 16).unwrap(), 0);
    let w0 = AT - AT.rem_euclid(3600);
    p.observe(
        &batch("unifi:home", vec![device("unifi:home", 1, "x")], w0),
        &ctx(1),
    );
    // Two complete batches without it: gone.
    p.observe(&batch("unifi:home", Vec::new(), w0 + 60), &ctx(1));
    p.observe(&batch("unifi:home", Vec::new(), w0 + 120), &ctx(1));
    let (items, _) = read_all_at(&feed, &start, 1);
    assert_eq!(kinds(&items), ["full", "gone"], "{items:?}");
    for o in &items {
        assert!(!o.to_string().contains("annas"), "{o}");
        assert_eq!(o["collector"], label.as_str(), "{o}");
        assert!(
            o["source_instance"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{label}/")),
            "{o}"
        );
    }
}

/// REQ: DSC-918 (`dsc_918_ring_never_exceeds_ring_mib`; was T31.9 AC 3) - the ring never holds
/// more than its size, whatever is pushed: the oldest go, the floor moves and the drops are
/// counted; a push never waits.
#[test]
fn dsc_918_ring_never_exceeds_ring_mib() {
    let mut r = Ring::new(7, 1 << 20);
    let mut pushed = 0u64;
    for i in 0..20_000usize {
        let len = 10 + (i * 7919) % 4_000;
        r.push(Arc::from(vec![b'x'; len]));
        pushed += 1;
        assert!(
            r.used() <= r.capacity(),
            "at {i}: {} > {}",
            r.used(),
            r.capacity()
        );
    }
    assert!(r.dropped() > 0);
    assert_eq!(r.head(), pushed);
    assert_eq!(r.floor() + u64::try_from(r.len()).unwrap(), pushed + 1);
    assert_eq!(r.dropped() + u64::try_from(r.len()).unwrap(), pushed);
    // An entry larger than the ring is dropped, not kept.
    let mut small = Ring::new(1, 1_000);
    small.push(Arc::from(vec![0u8; 5_000]));
    assert_eq!((small.len(), small.dropped(), small.used()), (0, 1, 0));
}

/// REQ: DSC-918 (`dsc_918_gap_answers_410_then_snapshot`; was T31.9 AC 3) - a cursor below the floor,
/// of another epoch, or missing is 410 `snapshot_required`; the snapshot then gives every present
/// record, in pages, and the companion resumes from its cursor without a gap.
#[test]
fn dsc_918_gap_answers_410_then_snapshot() {
    let (feed, mut p) = running(1, 0);
    let epoch = u64::from_str_radix(&feed.status(true, 0).epoch.unwrap(), 16).unwrap();
    let first = cursor(epoch, 0);
    // About 1,200 records with large attributes overflow a 1 MiB ring.
    let big = "y".repeat(150);
    let mut recs = Vec::new();
    for n in 0..1_200u32 {
        let mut r = device("unifi:home", n, &format!("dev-{n}"));
        for k in 0..6 {
            r.text(&format!("note{k}"), big.clone());
        }
        recs.push(r);
    }
    p.observe(&batch("unifi:home", recs, AT), &ctx(0));
    let st = feed.status(true, 0);
    assert!(st.dropped > 0, "{st:?}");
    assert!(st.ring_bytes <= st.ring_capacity_bytes);
    assert_eq!(st.records, 1_200);
    let gone = |r: Result<_, wrendns_api::problem::Problem>| {
        let e = r.unwrap_err();
        assert_eq!(
            (e.status, e.code),
            (410, wrendns_api::problem::Code::SnapshotRequired)
        );
    };
    gone(feed.page(&req(Some(first)), 0));
    gone(feed.page(&req(Some(cursor(epoch ^ 1, st.head))), 0));
    gone(feed.page(&req(None), 0));
    gone(feed.page(&req(Some(cursor(epoch, st.head + 5))), 0));
    let bad = feed.page(&req(Some("nonsense".into())), 0).unwrap_err();
    assert_eq!(bad.status, 400);
    // The snapshot pages every present record once.
    let mut seen = std::collections::BTreeSet::new();
    let mut after = None;
    let mut resume = None;
    loop {
        let s = feed.snapshot(&req(after.clone()), 0).unwrap();
        resume.get_or_insert(s.cursor.clone());
        let bytes: usize = s.items.iter().map(|i| i.to_string().len()).sum();
        assert!(s.items.len() <= PAGE_ITEMS && bytes <= PAGE_BYTES + 4_096);
        for i in &s.items {
            assert_eq!(i["kind"], "full");
            assert!(seen.insert(i["source_record_id"].as_str().unwrap().to_owned()));
        }
        match s.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(seen.len(), 1_200);
    // Resuming from the snapshot's cursor: no gap, and a change made since is there.
    let mut r = device("unifi:home", 3, "renamed");
    for k in 0..6 {
        r.text(&format!("note{k}"), big.clone());
    }
    let mut keep: Vec<Record> = (0..1_200u32)
        .filter(|n| *n != 3)
        .map(|n| {
            let mut r = device("unifi:home", n, &format!("dev-{n}"));
            for k in 0..6 {
                r.text(&format!("note{k}"), big.clone());
            }
            r
        })
        .collect();
    keep.push(r);
    p.observe(&batch("unifi:home", keep, AT + 30), &ctx(0));
    let (items, _) = read_all(&feed, &resume.unwrap());
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "renamed");
    // A page holds at most 500 items.
    assert_eq!(feed.status(true, 0).records, 1_200);
}

/// REQ: DSC-918 - a page stops at its item limit and its byte bound, never splitting one item.
#[test]
fn dsc_918_page_bounds() {
    let mut r = Ring::new(1, 16 << 20);
    for i in 0..1_000u32 {
        r.push(Arc::from(format!("{{\"n\":{i}}}").into_bytes()));
    }
    let (items, last, more) = r.read(0, 500, PAGE_BYTES).unwrap();
    assert_eq!((items.len(), last, more), (500, 500, true));
    let (items, last, more) = r.read(500, 500, 20).unwrap();
    assert_eq!(
        items.len(),
        2,
        "at least one, and no more than the bytes allow"
    );
    assert_eq!((last, more), (502, true));
    let (items, last, more) = r.read(1_000, 500, PAGE_BYTES).unwrap();
    assert_eq!((items.len(), last, more), (0, 1_000, false));
    assert_eq!(parse_cursor(&cursor(0xabc, 12)), Some((0xabc, 12)));
    assert_eq!(parse_cursor("abc.12"), None);
    assert_eq!(parse_cursor("0000000000000abc.x"), None);
}

/// A `wren_app` observation as T42.7's stored report would give it (the producer for stored
/// reports is built with T42.7): the report's fields, with the ones that must never leave the node.
fn wren_app(level: u8) -> Value {
    let mut o = Observation::new(
        SourceSystem::new("wren_app").unwrap(),
        "cluster-1/link-1",
        "node-a",
        "dev_0123456789abcdef0123456789abcdef",
        AT * 1000,
        AT - AT.rem_euclid(3600),
        Kind::Full,
    );
    o.name = Some("annas-laptop".into());
    o.os_name = Some("macOS".into());
    o.serials.push(wrendns_observation::Serial {
        value: "C02XK1Q2JGH5".into(),
        rank: wrendns_observation::SerialRank::Identity,
        role: wrendns_observation::SerialRole::Chassis,
    });
    o.macs
        .push(wrendns_observation::Mac::normalise("aa:bb:cc:dd:ee:01").unwrap());
    let raw = json!({
        "hostName": {"value": "annas-laptop", "since": "2026-11-30T10:00:00Z"},
        "serial": {"value": "C02XK1Q2JGH5"},
        "os": {"family": "macOS", "version": "15.1"},
        "appVersion": "1.0.0",
        "resolvers": [{"address": "192.0.2.53"}],
        "encryptedDns": {"state": "on", "server": "https://dns.example.net/dns-query"},
        "adapters": [{"mac": {"value": "aa:bb:cc:dd:ee:01"}, "server": "x"}],
    });
    o.raw = raw.as_object().cloned();
    apply_privacy(&mut o, &SourceId::fixed("wren_app"), level);
    serde_json::to_value(o.finish().unwrap()).unwrap()
}

/// REQ: DSC-918, DSC-922 (`dsc_918_feed_follows_privacy_levels`; ADR-1005 section 12, ADR-1118
/// notes (c) and (f)) - the status reports the privacy level; at level 1 names are hashed in the
/// body and in the raw record (a `wren_app` host name too) and a `wren_app` serial is left out; at
/// level 0 nothing is hashed; neither level ever sends a resolver or an encrypted-DNS server. The
/// validation error at levels 2 and 3 is `wrendns-config`'s test of the same name.
#[test]
fn dsc_918_feed_follows_privacy_levels() {
    for level in [0u8, 1] {
        let (feed, mut p) = running(2, level);
        let mut r = device("unifi:home", 1, "annas-phone");
        r.text("hostname", "annas-phone");
        p.observe(&batch("unifi:home", vec![r], AT), &ctx(level));
        let st = feed.status(true, level);
        assert_eq!(st.privacy_level, level);
        let o = feed.snapshot(&req(None), level).unwrap().items.remove(0);
        let text = o.to_string();
        if level == 0 {
            assert_eq!(o["name"], "annas-phone");
            assert_eq!(o["raw"]["hostname"], "annas-phone");
        } else {
            assert!(!text.contains("annas-phone"), "{text}");
            assert_eq!(
                o["name"], o["raw"]["name"],
                "the same hash in the body and raw"
            );
            assert_eq!(o["raw"]["hostname"], o["raw"]["name"]);
        }
        let w = wren_app(level);
        let text = w.to_string();
        assert!(!text.contains("192.0.2.53"), "{text}");
        assert!(!text.contains("dns.example.net"), "{text}");
        assert!(w["raw"].get("resolvers").is_none() && w["raw"].get("encryptedDns").is_none());
        assert_eq!(w["name_kind"], "device_report");
        if level == 0 {
            assert_eq!(w["name"], "annas-laptop");
            assert_eq!(w["serials"][0]["rank"], "asset");
            assert_eq!(w["raw"]["serial"]["value"], "C02XK1Q2JGH5");
        } else {
            assert!(!text.contains("annas-laptop"), "{text}");
            assert_eq!(w["raw"]["hostName"]["value"], w["name"]);
            assert!(w.get("serials").is_none(), "{text}");
            assert!(w["raw"].get("serial").is_none(), "{text}");
            assert!(!text.contains("C02XK1Q2JGH5"));
        }
    }
}

/// REQ: DSC-918, DSC-922 (T31.9b review; ADR-1005 section 12, ADR-1118 note (m)) - at level 1 no
/// name the inventory's view hides leaves in clear: not a configured client's record id
/// (`client:<name>`), not a workload's (`namespace/kind/name`), not an access point, a port's
/// label, a neighbour or a namespace, in `attrs` or in `raw`, not in a `seen` or a `gone`, and not
/// in the snapshot's page token. The hashed id is the view's and is stable: a later batch of the
/// same records sends no new `full`. Every record kind (device, port, network, node, service,
/// upstream) carries a name and a key in no list, a device carries its network's name and the
/// location is named, all with the searched word `annas` (fourth review: a class, not instances).
/// Every configured source's name holds it too (a router, an SNMP agent, an import; owner decision
/// 2026-12-01): one label per source in `source_instance`, device keys, port ids and `parent`, so
/// a source's records group, a port joins its device and a client its port.
#[test]
fn dsc_918_level_1_hides_every_name_the_view_hides() {
    // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
    // made later: no test may change the process-wide key between.
    let _key = crate::privacy::test_key_lock();
    let (feed, mut p) = running(2, 1);
    let epoch = u64::from_str_radix(&feed.status(true, 1).epoch.unwrap(), 16).unwrap();
    let w0 = AT - AT.rem_euclid(3600);
    let client = |t: i64| {
        let mut c = Record::new("config", "client:annas-phone", RecKind::Device, t);
        c.text("name", "annas-phone");
        c.text("mac", "aa:bb:cc:00:00:31");
        // A configured client's groups and client IDs are names a person gave.
        c.list("member_of", vec!["annas-devices".into()]);
        c.list("client_ids", vec!["annas-id".into()]);
        c
    };
    let workload = |t: i64| {
        let mut w = Record::new("k8s", "annas-ns/deployment/annas-app", RecKind::Device, t);
        w.text("name", "deployment/annas-app")
            .text("namespace", "annas-ns")
            .text("role", "workload");
        w
    };
    // Every configured source is named with the searched word (owner decision 2026-12-01): a
    // router (`unifi:annas-home`, `unifi:annas-office`), an SNMP agent and an import.
    let placed = || {
        let mut d = device("unifi:annas-home", 2, "annas-tablet");
        d.text("ap", "annas-office-ap");
        d.text("port", "annas-switch port 3");
        d.list("lldp", vec!["annas-switch".into()]);
        d.text("attached_owner", "unifi:annas-home|aa:bb:cc:00:00:99");
        d.text("attached_port", "port3");
        // The LAN or VLAN name the router reports (fourth review), and a key in no list.
        d.text("network", "annas-iot");
        d.text("note", "annas-note");
        d
    };
    // Every record kind carries a name and a key in no list: a switch port, a cluster member and
    // a listener too (their record ids, a node's ID and address and a CIDR stay clear by design).
    let port = || {
        let mut p = Record::new(
            "unifi:annas-home",
            "unifi:annas-home|aa:bb:cc:00:00:99|port3",
            RecKind::Port,
            AT,
        );
        p.text("owner", "unifi:annas-home|aa:bb:cc:00:00:99")
            .text("port_id", "port3")
            .text("name", "annas-desk-port")
            .text("note", "annas-port-note");
        p
    };
    // An SNMP agent named by a person: its own device is named after it and keyed by it, its
    // port's record id and a client's parent are scoped by it.
    let snmp = "snmp:annas-switch";
    let agent = || {
        let mut d = device(snmp, 30, "annas-switch");
        d.text("device_key", format!("{snmp}|device"));
        d
    };
    let agent_port = || {
        let mut p = Record::new(snmp, &format!("{snmp}|device|if3"), RecKind::Port, AT);
        p.text("owner", format!("{snmp}|device"))
            .text("port_id", "if3");
        p
    };
    let on_port = || {
        let mut d = device(snmp, 31, "annas-printer");
        d.text("attached_owner", format!("{snmp}|device"))
            .text("attached_port", "if3");
        d
    };
    // An import named by a person.
    let import = || {
        let mut d = device("import:annas-scan", 32, "annas-camera");
        d.text("device_key", "import:annas-scan|row1");
        d
    };
    let member = |t: i64| {
        let mut n = Record::new("cluster", "node:0a1b2c3d4e5f6071", RecKind::Node, t);
        n.text("key", "node:0a1b2c3d4e5f6071")
            .text("name", "annas-node")
            .text("address", "192.0.2.53:8443")
            .text("note", "annas-node-note");
        n
    };
    let listener = |t: i64| {
        let mut s = Record::new("config", "service:dns1|Udp:0.0.0.0:53", RecKind::Service, t);
        s.text("key", "service:dns1|Udp:0.0.0.0:53")
            .text("name", "annas-listener")
            .text("protocol", "udp")
            .text("node", "dns1")
            .text("note", "annas-service-note");
        s
    };
    // A router's network named after a person, and a configured upstream: their record ids
    // (`net:<cidr>|<name>`, `upstream:<name>`) and the upstream's `key` hold the name.
    let network = |t: i64| {
        let mut n = Record::new(
            "unifi:annas-office#networks",
            "net:192.0.2.0/24|annas-iot",
            RecKind::Network,
            t,
        );
        n.text("key", "network:192.0.2.0/24|0")
            .text("name", "annas-iot")
            .text("cidr", "192.0.2.0/24")
            .text("domain", "annas-house.example")
            .text("purpose", "corporate")
            .text("note", "annas-net-note");
        n
    };
    let upstream = |t: i64| {
        let mut u = Record::new("config", "upstream:annas-resolver", RecKind::Upstream, t);
        u.text("key", "upstream:annas-resolver")
            .text("name", "annas-resolver")
            .text("address", "https://annas-resolver.example/dns-query")
            .text("note", "annas-upstream-note");
        u
    };
    // The location an address is in is a `[[location]]` a person named.
    let place = |_: IpAddr| Some("annas-place".to_owned());
    let located = Ctx {
        level: 1,
        locate: &place,
        key_gen: 0,
    };
    for t in [w0, w0 + 60, w0 + 3_600] {
        p.observe(
            &batch("config", vec![client(t), upstream(t), listener(t)], t),
            &located,
        );
        p.observe(
            &batch("unifi:annas-office#networks", vec![network(t)], t),
            &located,
        );
        p.observe(&batch("cluster", vec![member(t)], t), &located);
        p.observe(&batch("k8s", vec![workload(t)], t), &located);
        p.observe(
            &batch("unifi:annas-home", vec![placed(), port()], t),
            &located,
        );
        p.observe(
            &batch(snmp, vec![agent(), agent_port(), on_port()], t),
            &located,
        );
        p.observe(&batch("import:annas-scan", vec![import()], t), &located);
    }
    // Two complete batches without the workload: gone.
    p.observe(&batch("k8s", Vec::new(), w0 + 3_660), &located);
    p.observe(&batch("k8s", Vec::new(), w0 + 3_720), &located);
    let (items, _) = read_all_at(&feed, &cursor(epoch, 0), 1);
    let mut fulls: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for i in items.iter().filter(|i| i["kind"] == "full") {
        *fulls
            .entry(i["source_record_id"].as_str().unwrap().to_owned())
            .or_default() += 1;
    }
    assert_eq!(fulls.len(), 12, "every record is sent: {fulls:?}");
    assert!(
        fulls.values().all(|n| *n == 1),
        "a stable hashed id: no new full ({items:?})"
    );
    assert_eq!(kinds(&items).iter().filter(|k| *k == "gone").count(), 1);
    assert_eq!(kinds(&items).iter().filter(|k| *k == "seen").count(), 12);
    let mut texts: Vec<String> = items.iter().map(Value::to_string).collect();
    let mut after = None;
    loop {
        let one = FeedRequest {
            limit: 1,
            ..req(after.clone())
        };
        let s = feed.snapshot(&one, 1).unwrap();
        texts.extend(s.items.iter().map(Value::to_string));
        let Some(n) = s.next else { break };
        texts.push(unhex(&n).unwrap());
        texts.push(n.clone());
        after = Some(n);
    }
    assert!(texts.len() > items.len() + 2, "{texts:?}");
    for t in &texts {
        assert!(!t.contains("annas"), "a clear name: {t}");
    }
    let id = format!("client:{}", crate::cmdb::view::shown("annas-phone", 1));
    assert!(
        items.iter().any(|i| i["source_record_id"] == id.as_str()),
        "the view's key ({id})"
    );
    let placed = items
        .iter()
        .find(|i| i["source_record_id"] == "aa:bb:cc:00:00:02" && i["kind"] == "full")
        .unwrap();
    let net = format!(
        "net:192.0.2.0/24|{}",
        crate::cmdb::view::shown("annas-iot", 1)
    );
    assert!(
        items.iter().any(|i| i["source_record_id"] == net.as_str()),
        "the network's CIDR stays, its name is hashed ({net})"
    );
    assert_eq!(placed["attrs"]["ap"], placed["raw"]["ap"]);
    // The device's network is the network's own name, hashed the same way (fourth review), and
    // its location is hashed.
    assert_eq!(
        placed["attrs"]["network"],
        crate::cmdb::view::shown("annas-iot", 1).as_str()
    );
    assert_eq!(placed["attrs"]["network"], placed["raw"]["network"]);
    assert_eq!(
        placed["location"],
        crate::cmdb::view::shown("annas-place", 1).as_str()
    );
    // What stays clear by design: a member's ID and address, a listener's key (its node's
    // configured name hashed, owner decision 2026-12-01), a CIDR.
    let all = items.iter().map(Value::to_string).collect::<String>();
    for clear in [
        "node:0a1b2c3d4e5f6071".to_owned(),
        "192.0.2.53:8443".to_owned(),
        format!(
            "service:{}|Udp:0.0.0.0:53",
            crate::cmdb::view::shown("dns1", 1)
        ),
    ] {
        assert!(all.contains(&clear), "{clear} stays clear");
    }
    assert!(!all.contains("dns1"), "the node's name is hashed: {all}");
    assert_eq!(placed["raw"]["lldp"].as_array().unwrap().len(), 1);
    let client = items
        .iter()
        .find(|i| i["source_record_id"] == id.as_str() && i["kind"] == "full")
        .unwrap();
    for k in ["member_of", "client_ids"] {
        assert_eq!(client["attrs"][k], client["raw"][k], "{k}");
        assert_eq!(client["attrs"][k].as_array().unwrap().len(), 1, "{k}");
    }
    let up = format!("upstream:{}", crate::cmdb::view::shown("annas-resolver", 1));
    let up = items
        .iter()
        .find(|i| i["source_record_id"] == up.as_str() && i["kind"] == "full")
        .unwrap();
    assert_eq!(
        up["raw"]["address"],
        crate::cmdb::view::shown("https://annas-resolver.example/dns-query", 1).as_str()
    );
    // A configured source's name is one label everywhere (owner decision 2026-12-01): the
    // records of a source share one `source_instance`, and the joins still hold.
    let full = |pred: &dyn Fn(&Value) -> bool| -> Value {
        items
            .iter()
            .find(|i| i["kind"] == "full" && pred(i))
            .cloned()
            .unwrap()
    };
    let label = crate::cmdb::view::shown("annas-switch", 1);
    let agent = full(&|i| i["macs"] == json!(["aabbcc00001e"]));
    let printer = full(&|i| i["macs"] == json!(["aabbcc00001f"]));
    let agent_port = full(&|i| i["ci_category"] == "interface" && i["source_system"] == "snmp");
    for o in [&agent, &printer, &agent_port] {
        assert_eq!(
            o["source_instance"],
            format!("cluster-1/{label}").as_str(),
            "{o}"
        );
    }
    assert_eq!(
        agent["raw"]["device_key"],
        format!("snmp:{label}|device").as_str()
    );
    assert_eq!(
        agent["stable_keys"][0]["value"], "device",
        "the stable key is the device's"
    );
    assert_eq!(
        agent_port["source_record_id"],
        format!("snmp:{label}|device|if3").as_str()
    );
    assert_eq!(agent_port["raw"]["owner"], agent["raw"]["device_key"]);
    assert_eq!(
        printer["parent"]["source_record_id"], agent_port["source_record_id"],
        "a child joins its port"
    );
    let home = crate::cmdb::view::shown("annas-home", 1);
    let unifi_port = full(&|i| i["ci_category"] == "interface" && i["source_system"] == "unifi");
    assert_eq!(
        placed["source_instance"],
        format!("cluster-1/{home}").as_str()
    );
    assert_eq!(unifi_port["source_instance"], placed["source_instance"]);
    assert_eq!(
        placed["parent"]["source_record_id"],
        unifi_port["source_record_id"]
    );
    let net = full(&|i| i["ci_category"] == "network");
    assert_eq!(
        net["source_instance"],
        format!(
            "cluster-1/{}#networks",
            crate::cmdb::view::shown("annas-office", 1)
        )
        .as_str(),
        "the feed suffix stays"
    );
    let scan = full(&|i| i["source_system"] == "import");
    assert_eq!(
        scan["raw"]["device_key"],
        format!("import:{}|row1", crate::cmdb::view::shown("annas-scan", 1)).as_str()
    );
    // Matching by MAC, serial and stable key reads clear identifiers.
    assert_eq!(scan["macs"], json!(["aabbcc000020"]));
    assert_eq!(scan["stable_keys"][0]["value"], "row1");
    odd_source_names_are_hashed_whole();
}

/// REQ: DSC-906, DSC-918 (T31.9b sixth review) - the part of
/// `dsc_918_level_1_hides_every_name_the_view_hides` for configured names that hold a separator
/// the labels and keys are built with (`#`, `|`, `:`, `/`, `\x1f`, `\0`) or a control,
/// bidirectional or format character, with the searched word on both sides of it: a router's
/// devices feed and an SNMP agent, each with a device, its port and a client on the port. No part
/// of a name leaves, in the ring, the snapshot or its page tokens; each source's records share one
/// `source_instance`, the port joins its device and the client its port.
fn odd_source_names_are_hashed_whole() {
    let (feed, mut p) = running(2, 1);
    let epoch = u64::from_str_radix(&feed.status(true, 1).epoch.unwrap(), 16).unwrap();
    let names = [
        "annas#annas-hash",
        "annas|annas-pipe",
        "annas:annas-colon",
        "annas/annas-slash",
        "annas\u{1f}annas-unit",
        "annas\0annas-nul",
        "annas\nannas-newline",
        "annas\u{202e}annas-bidi",
        "annas\u{200b}annas-zwsp",
        "annas\u{feff}annas-bom",
        "annas#devices",
        "annas|x#devices|y",
    ];
    let mut origins = Vec::new();
    for name in names {
        origins.push(SourceId::named("unifi", name).with_feed("devices"));
        origins.push(SourceId::named("snmp", name));
    }
    let mut n = 0x400u32;
    for origin in &origins {
        let key = origin.key();
        let mut d = device(&key, n, "annas-device");
        d.text("device_key", format!("{key}|dk"));
        let mut port = Record::new(&key, &format!("{key}|dk|if3"), RecKind::Port, AT);
        port.text("owner", format!("{key}|dk"))
            .text("port_id", "if3");
        let mut on = device(&key, n + 1, "annas-client");
        on.text("attached_owner", format!("{key}|dk"))
            .text("attached_port", "if3");
        n += 2;
        p.observe(
            &SourceBatch::new(origin.clone(), vec![d, port, on], true, AT),
            &ctx(1),
        );
    }
    let (items, _) = read_all_at(&feed, &cursor(epoch, 0), 1);
    assert_eq!(items.len(), origins.len() * 3, "{items:?}");
    let mut texts: Vec<String> = items.iter().map(Value::to_string).collect();
    let mut after = None;
    loop {
        let one = FeedRequest {
            limit: 1,
            ..req(after.clone())
        };
        let s = feed.snapshot(&one, 1).unwrap();
        texts.extend(s.items.iter().map(Value::to_string));
        let Some(n) = s.next else { break };
        texts.push(unhex(&n).unwrap());
        texts.push(n.clone());
        after = Some(n);
    }
    for t in &texts {
        assert!(!t.contains("annas"), "a clear name: {t}");
    }
    for origin in &origins {
        let name = origin.instance.as_deref().unwrap();
        let shown = crate::cmdb::view::shown(name, 1);
        let feed_part = origin
            .feed
            .as_ref()
            .map(|f| format!("#{f}"))
            .unwrap_or_default();
        let instance = format!("cluster-1/{shown}{feed_part}");
        let label = format!("{}:{shown}{feed_part}", origin.kind);
        let of: Vec<&Value> = items
            .iter()
            .filter(|i| i["source_instance"] == instance.as_str())
            .collect();
        assert_eq!(
            of.len(),
            3,
            "{name:?}: one instance for the source's records"
        );
        let dev = of
            .iter()
            .find(|i| i["raw"].get("device_key").is_some())
            .unwrap();
        let port = of.iter().find(|i| i["ci_category"] == "interface").unwrap();
        let client = of.iter().find(|i| i.get("parent").is_some()).unwrap();
        assert_eq!(
            dev["raw"]["device_key"],
            format!("{label}|dk").as_str(),
            "{name:?}"
        );
        assert_eq!(dev["stable_keys"][0]["value"], "dk", "{name:?}");
        assert_eq!(port["source_record_id"], format!("{label}|dk|if3").as_str());
        assert_eq!(port["raw"]["owner"], dev["raw"]["device_key"], "{name:?}");
        assert_eq!(
            client["parent"]["source_record_id"], port["source_record_id"],
            "{name:?}: the client joins its port"
        );
    }
}

/// REQ: DSC-918, DSC-922 (owner decision 2026-12-01; ADR-1118 note (m)) - a change of privacy level
/// is a new epoch: the companion's cursor of the old epoch answers 410 `snapshot_required`, the
/// snapshot gives every present record under its new identifiers, no record written at the old
/// level stays in the ring or the snapshot store (no old identifier, no clear name: nothing a
/// name could be recovered from), and no `gone` of an old identifier is ever sent. Back at level
/// 0 the identifiers are clear again, in another epoch.
#[test]
fn dsc_918_a_change_of_level_is_a_new_epoch() {
    // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
    // made later: no test may change the process-wide key between.
    let _key = crate::privacy::test_key_lock();
    let (feed, mut p) = running(2, 0);
    let w0 = AT - AT.rem_euclid(3600);
    let snmp = "snmp:annas-switch";
    let agent_batch = |t: i64| {
        let mut d = device(snmp, 1, "annas-switch");
        d.text("device_key", format!("{snmp}|device"));
        let mut port = Record::new(snmp, &format!("{snmp}|device|if3"), RecKind::Port, t);
        port.text("owner", format!("{snmp}|device"))
            .text("port_id", "if3");
        batch(snmp, vec![d, port], t)
    };
    let client_batch = |t: i64| {
        let mut c = Record::new("config", "client:annas-phone", RecKind::Device, t);
        c.text("name", "annas-phone")
            .text("mac", "aa:bb:cc:00:00:31");
        batch("config", vec![c], t)
    };
    p.observe(&agent_batch(w0), &ctx(0));
    p.observe(&client_batch(w0), &ctx(0));
    let st0 = feed.status(true, 0);
    let old = cursor(
        u64::from_str_radix(st0.epoch.as_ref().unwrap(), 16).unwrap(),
        st0.head,
    );
    let at0 = feed.snapshot(&req(None), 0).unwrap();
    assert!(
        Value::Array(at0.items.clone())
            .to_string()
            .contains("annas")
    );
    let old_ids: Vec<String> = at0
        .items
        .iter()
        .flat_map(|i| {
            [
                i["obs_id"].as_str().unwrap().to_owned(),
                i["source_record_id"].as_str().unwrap().to_owned(),
            ]
        })
        .collect();
    // The level is raised to 1: the next batch starts a new epoch.
    p.observe(&agent_batch(w0 + 60), &ctx(1));
    p.observe(&client_batch(w0 + 60), &ctx(1));
    let st1 = feed.status(true, 1);
    assert_ne!(st1.epoch, st0.epoch, "a new epoch");
    assert_eq!(st1.privacy_level, 1);
    let e = feed.page(&req(Some(old.clone())), 1).unwrap_err();
    assert_eq!(
        (e.status, e.code),
        (410, wrendns_api::problem::Code::SnapshotRequired),
        "{e:?}"
    );
    let at1 = feed.snapshot(&req(None), 1).unwrap();
    assert_eq!(at1.items.len(), 3, "every present record: {:?}", at1.items);
    let ids: std::collections::BTreeSet<&str> = at1
        .items
        .iter()
        .map(|i| i["source_record_id"].as_str().unwrap())
        .collect();
    let label = crate::cmdb::view::shown("annas-switch", 1);
    let client = format!("client:{}", crate::cmdb::view::shown("annas-phone", 1));
    let port = format!("snmp:{label}|device|if3");
    assert_eq!(
        ids,
        ["aa:bb:cc:00:00:01", client.as_str(), port.as_str()]
            .into_iter()
            .collect(),
        "the new identifiers"
    );
    // Two complete batches without the agent's records: they are gone under their new ids only.
    p.observe(&batch(snmp, Vec::new(), w0 + 120), &ctx(1));
    p.observe(&batch(snmp, Vec::new(), w0 + 180), &ctx(1));
    let epoch1 = u64::from_str_radix(st1.epoch.as_ref().unwrap(), 16).unwrap();
    let (items, _) = read_all_at(&feed, &cursor(epoch1, 0), 1);
    let gone: Vec<&str> = items
        .iter()
        .filter(|i| i["kind"] == "gone")
        .map(|i| i["source_record_id"].as_str().unwrap())
        .collect();
    assert_eq!(gone.len(), 2, "{items:?}");
    assert!(gone.contains(&port.as_str()), "{gone:?}");
    // Nothing the ring or the snapshot store holds is of the old level.
    let held = feed.held_text();
    assert!(held.contains(&port), "the ring holds the new ids: {held}");
    assert!(!held.contains("annas"), "a clear name is held: {held}");
    for id in &old_ids {
        if id.starts_with("aa:bb:cc") {
            continue; // a MAC is the same at both levels
        }
        assert!(!held.contains(id.as_str()), "{id} of level 0 is held");
    }
    // Back to level 0: another epoch, clear identifiers.
    p.observe(&client_batch(w0 + 240), &ctx(0));
    let st2 = feed.status(true, 0);
    assert_ne!(st2.epoch, st1.epoch);
    let at0 = feed.snapshot(&req(None), 0).unwrap();
    assert_eq!(at0.items.len(), 1);
    assert_eq!(at0.items[0]["source_record_id"], "client:annas-phone");
    assert!(!feed.held_text().contains(&client), "no level-1 id is held");
}

/// REQ: DSC-918 (T31.9b sixth review; ADR-1118 note (m)) - a new hash key at level 1 (a member
/// adopting the primary's) is a new epoch, as a change of level is: the old cursor answers 410 and
/// the snapshot holds each record once, not under both labels. At level 0 the key hashes nothing
/// and a new one changes nothing.
#[test]
fn dsc_918_a_new_hash_key_is_a_new_epoch() {
    // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
    // made later: no test may change the process-wide key between.
    let _key = crate::privacy::test_key_lock();
    let (feed, mut p) = running(2, 1);
    let w0 = AT - AT.rem_euclid(3600);
    let keyed = |key_gen: u64| Ctx {
        level: 1,
        locate: &nowhere,
        key_gen,
    };
    let records = || vec![device("snmp:core", 1, "a"), device("snmp:core", 2, "b")];
    p.observe(&batch("snmp:core", records(), w0), &keyed(1));
    let st = feed.status(true, 1);
    let old = cursor(
        u64::from_str_radix(st.epoch.as_ref().unwrap(), 16).unwrap(),
        st.head,
    );
    p.observe(&batch("snmp:core", records(), w0 + 60), &keyed(2));
    let st2 = feed.status(true, 1);
    assert_ne!(st2.epoch, st.epoch, "a new key is a new epoch");
    let e = feed.page(&req(Some(old)), 1).unwrap_err();
    assert_eq!(e.status, 410, "{e:?}");
    assert_eq!(feed.snapshot(&req(None), 1).unwrap().items.len(), 2);
    // The same key again: the same epoch.
    p.observe(&batch("snmp:core", records(), w0 + 120), &keyed(2));
    assert_eq!(feed.status(true, 1).epoch, st2.epoch);
    // At level 0 a new key changes nothing.
    let (feed0, mut p0) = running(2, 0);
    let plain = |key_gen: u64| Ctx {
        level: 0,
        locate: &nowhere,
        key_gen,
    };
    p0.observe(&batch("snmp:core", records(), w0), &plain(1));
    let e0 = feed0.status(true, 0).epoch;
    p0.observe(&batch("snmp:core", records(), w0 + 60), &plain(2));
    assert_eq!(feed0.status(true, 0).epoch, e0);
}

/// REQ: DSC-918 (T31.9b review; design section 3.2) - the raw record's redaction and the level-1
/// hashing reach into lists of objects: no credential, Wi-Fi key, SNMP community or PIN leaves,
/// whatever its depth, and a name inside a list is hashed at level 1.
#[test]
fn dsc_918_raw_redaction_and_names_reach_into_lists() {
    // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
    // made later: the process-wide key must not change between.
    let _key = crate::privacy::test_key_lock();
    for level in [0u8, 1] {
        let (feed, mut p) = running(2, level);
        let mut r = device("unifi:home", 4, "x");
        r.attrs.insert(
            "extra_items".into(),
            json!([
                {"name": "annas-switch", "password": "pw-1", "x_passphrase": "pp-1", "community": "cm-1"},
                [{"wpa_key": "wk-1", "bearer": "bt-1", "pin": "pn-1", "private": "pv-1"}],
                {"cookie_file": "cf-1", "api_key_path": "kp-1", "apikey_ref": "kr-1",
                 "bearer_file": "bf-1", "private_path": "pp-2", "api_key": "ak-2"},
                {"preshared_key": "sk-1", "pre_shared_key": "sk-2", "shared_key": "sk-3",
                 "x_iapp_key": "sk-4", "wlan_key": "sk-5", "encryption_key": "sk-6",
                 "key": "sk-7", "wlankey": "sk-8"},
                {"wep_key1": "wp-1", "wpa_keys": ["wp-2"], "auth_keys": "wp-3",
                 "auth_key_hex": "wp-4", "ssh_keys": "wp-5", "key_data": "wp-6"},
                // Camel case and no separator (fourth review): any key holding `key`, and
                // `pass`, `pwd` and `pmk`.
                {"wepKey1": "cc-1", "wepkey1": "cc-2", "keyData": "cc-3", "authKeyHex": "cc-4",
                 "key1": "cc-5", "keyfile": "cc-6", "pass": "cc-7", "pwd": "cc-8", "pmk": "cc-9",
                 "wifi_pass": "cc-10"},
            ]),
        );
        r.text("wpaKey", "cc-11");
        r.text("wep_key4", "wp-7");
        r.text("auth_key", "ak-1");
        r.text("device_key", "unifi:home|dk-1");
        p.observe(&batch("unifi:home", vec![r], AT), &ctx(level));
        let o = feed.snapshot(&req(None), level).unwrap().items.remove(0);
        let text = o.to_string();
        for s in [
            "pw-1", "pp-1", "cm-1", "wk-1", "bt-1", "pn-1", "pv-1", "ak-1", "cf-1", "kp-1", "kr-1",
            "bf-1", "pp-2", "ak-2", "sk-1", "sk-2", "sk-3", "sk-4", "sk-5", "sk-6", "sk-7", "sk-8",
            "wp-1", "wp-2", "wp-3", "wp-4", "wp-5", "wp-6", "wp-7", "cc-1", "cc-2", "cc-3", "cc-4",
            "cc-5", "cc-6", "cc-7", "cc-8", "cc-9", "cc-11",
        ] {
            assert!(!text.contains(s), "{s} left at level {level}: {text}");
        }
        // The adapters' own non-secret keys stay: a device's key (its source's configured name
        // shown as its label at level 1) and a record's `key`.
        assert_eq!(
            o["raw"]["device_key"],
            crate::cmdb::privacy::scoped_value(
                &SourceId::test("unifi:home"),
                "unifi:home|dk-1",
                level
            )
            .as_str(),
            "{text}"
        );
        assert_eq!(
            text.contains("annas-switch"),
            level == 0,
            "level {level}: {text}"
        );
        // A top-level key in no list is hashed itself at level 1 (T31.9b sixth review).
        let extra = crate::cmdb::view::shown("extra_items", level);
        assert!(o["raw"][extra.as_str()][0].get("name").is_some(), "{text}");
    }
}

/// REQ: DSC-918 (T31.9b review; ADR-1118 note (m)) - the snapshot store (the latest body of every
/// present record) never passes its cap, `ring_mib` and at least 4 MiB, whatever the records'
/// sizes: a new record past it is not tracked and a tracked one whose body grows past it is
/// forgotten (and sent `gone`), both counted `untracked`; the status and the metrics show the bytes.
#[test]
fn dsc_918_snapshot_store_never_exceeds_its_cap() {
    let (feed, mut p) = running(1, 0);
    let st = feed.status(true, 0);
    assert_eq!(st.snapshot_capacity_bytes, 4 << 20);
    // A large raw record each (`note`), and a name that grows the body in the second batch.
    let records = |grow: usize| -> Vec<Record> {
        (0..600u32)
            .map(|n| {
                let name = format!("dev-{n}-{}", "q".repeat(grow));
                let mut r = device("unifi:home", n, &name);
                r.text("note", "z".repeat(6 * 1024));
                r
            })
            .collect()
    };
    p.observe(&batch("unifi:home", records(0), AT), &ctx(0));
    let st = feed.status(true, 0);
    assert!(st.snapshot_bytes <= st.snapshot_capacity_bytes, "{st:?}");
    assert!(st.snapshot_bytes > st.snapshot_capacity_bytes / 2, "{st:?}");
    assert!(st.untracked > 0, "{st:?}");
    assert_eq!(st.records + st.untracked, 600);
    assert_eq!(u64::try_from(p.tracked()).unwrap(), st.records);
    let held: usize = {
        let mut after = None;
        let mut n = 0usize;
        loop {
            let s = feed.snapshot(&req(after.clone()), 0).unwrap();
            n += s.items.iter().map(|i| i.to_string().len()).sum::<usize>();
            match s.next {
                Some(x) => after = Some(x),
                None => break n,
            }
        }
    };
    assert!(held <= 4 << 20, "{held}");
    // Every body grows: those past the cap are forgotten, the store stays under it.
    let before = st;
    p.observe(&batch("unifi:home", records(200), AT + 60), &ctx(0));
    let st = feed.status(true, 0);
    assert!(st.snapshot_bytes <= st.snapshot_capacity_bytes, "{st:?}");
    assert!(st.records < before.records, "{before:?} {st:?}");
    assert!(
        st.untracked > before.untracked + (600 - before.records),
        "{st:?}"
    );
    assert_eq!(u64::try_from(p.tracked()).unwrap(), st.records);
    let mut w = wrendns_telemetry::prom::PromWriter::new();
    feed.render_metrics(&mut w);
    let text = w.finish();
    assert!(
        text.contains(&format!(
            "wrendns_cmdb_feed_snapshot_bytes {}",
            st.snapshot_bytes
        )),
        "{text}"
    );
}

/// REQ: DSC-918 (T31.9b second review; ADR-1118 note (m)) - a tracked record that grows while the
/// snapshot store is full loses its body but stays tracked: it is not sent `gone` while present (a
/// `gone` means absent from two complete batches), it is sent `gone` once it really leaves, so the
/// companion does not keep its stale body for ever, and `full` again once there is room. While a
/// source's latest batch leaves records out the health reason `cmdb_feed_full` says so (never a
/// DNS one), and it clears once that source's batches fit again.
#[test]
fn dsc_918_a_record_without_room_is_still_sent_gone_when_it_leaves() {
    let (feed, mut p) = running(1, 0);
    let epoch = u64::from_str_radix(&feed.status(true, 0).epoch.unwrap(), 16).unwrap();
    let first = "aa:bb:cc:00:00:00";
    let records = |first_note: Option<usize>, count: u32| -> Vec<Record> {
        (0..count)
            .filter_map(|n| {
                let size = if n == 0 { first_note? } else { 6 * 1024 };
                // The name changes with the note, so the record's body (and its hash) changes.
                let mut r = device("unifi:home", n, &format!("dev-{n}-{size}"));
                r.text("note", "z".repeat(size));
                Some(r)
            })
            .collect()
    };
    let of_first = |items: &[Value], kind: &str| {
        items
            .iter()
            .filter(|i| i["kind"] == kind && i["source_record_id"] == first)
            .count()
    };
    p.observe(
        &batch("unifi:home", records(Some(6 * 1024), 600), AT),
        &ctx(0),
    );
    let st = feed.status(true, 0);
    assert!(st.untracked > 0, "the store is full: {st:?}");
    assert!(feed.left_out().is_some());
    assert_eq!(
        crate::health::feed_full_reasons(feed.left_out()).len(),
        1,
        "records left out raise one reason"
    );
    assert_eq!(crate::health::feed_full_reasons(None).len(), 0);
    // The first record (stored) grows past the room left: its body leaves the snapshot, and
    // nothing is sent for it (it is still there).
    let head = st.head;
    p.observe(
        &batch("unifi:home", records(Some(15 * 1024), 600), AT + 60),
        &ctx(0),
    );
    let (items, _) = read_all_at(&feed, &cursor(epoch, head), 0);
    assert_eq!(of_first(&items, "gone"), 0, "{:?}", kinds(&items));
    assert_eq!(of_first(&items, "full"), 0, "{:?}", kinds(&items));
    let st = feed.status(true, 0);
    assert!(st.snapshot_bytes <= st.snapshot_capacity_bytes, "{st:?}");
    let in_snapshot = |feed: &Feed| {
        let mut after = None;
        let mut n = 0usize;
        loop {
            let s = feed.snapshot(&req(after.clone()), 0).unwrap();
            n += s
                .items
                .iter()
                .filter(|i| i["source_record_id"] == first)
                .count();
            match s.next {
                Some(x) => after = Some(x),
                None => break n,
            }
        }
    };
    assert_eq!(in_snapshot(&feed), 0, "its body is not in the snapshot");
    // It leaves: two complete batches without it send `gone`.
    let head = feed.status(true, 0).head;
    p.observe(&batch("unifi:home", records(None, 600), AT + 120), &ctx(0));
    p.observe(&batch("unifi:home", records(None, 600), AT + 180), &ctx(0));
    let (items, _) = read_all_at(&feed, &cursor(epoch, head), 0);
    assert_eq!(of_first(&items, "gone"), 1, "{:?}", kinds(&items));
    // The others leave too, so there is room: the reason clears, and it comes back `full`.
    p.observe(&batch("unifi:home", records(None, 3), AT + 240), &ctx(0));
    p.observe(&batch("unifi:home", records(None, 3), AT + 300), &ctx(0));
    let head = feed.status(true, 0).head;
    p.observe(
        &batch("unifi:home", records(Some(6 * 1024), 3), AT + 360),
        &ctx(0),
    );
    let (items, _) = read_all_at(&feed, &cursor(epoch, head), 0);
    assert_eq!(of_first(&items, "full"), 1, "{:?}", kinds(&items));
    assert_eq!(feed.left_out(), None);
}

/// REQ: DSC-918 (T31.9b third review; ADR-1118 note (m)) - a tracked record that lost its body for
/// want of room comes back `full` once its body fits again; `cmdb_feed_full` names the limit hit
/// (the snapshot store, which only a `ring_mib` above 4 raises, or the tracked records, which no
/// setting raises), and a reconcile forgets what each source left out, so a source that left the
/// configuration does not hold the reason up.
#[test]
fn dsc_918_a_record_without_room_comes_back_and_the_reason_names_its_limit() {
    let (feed, mut p) = running(1, 0);
    let epoch = u64::from_str_radix(&feed.status(true, 0).epoch.unwrap(), 16).unwrap();
    let first = "aa:bb:cc:00:00:00";
    let records = |first_note: usize, count: u32| -> Vec<Record> {
        (0..count)
            .map(|n| {
                let size = if n == 0 { first_note } else { 6 * 1024 };
                let mut r = device("unifi:home", n, &format!("dev-{n}-{size}"));
                r.text("note", "z".repeat(size));
                r
            })
            .collect()
    };
    p.observe(&batch("unifi:home", records(6 * 1024, 600), AT), &ctx(0));
    let st = feed.status(true, 0);
    let tracked = u32::try_from(st.records).unwrap();
    assert!(tracked > 1 && tracked < 600, "{st:?}");
    let l = feed.left_out().unwrap();
    assert_eq!((l.room, l.tracked), (600 - u64::from(tracked), 0), "{l:?}");
    let words = crate::health::feed_full_reasons(feed.left_out());
    let text = serde_json::to_string(&words).unwrap();
    assert!(text.contains("above 4"), "{text}");
    assert!(!text.contains("16384"), "{text}");
    // Only the tracked records from here, so no untracked one takes the room the first frees.
    p.observe(
        &batch("unifi:home", records(15 * 1024, tracked), AT + 60),
        &ctx(0),
    );
    assert_eq!(feed.left_out().map(|l| l.room), Some(1));
    let head = feed.status(true, 0).head;
    p.observe(
        &batch("unifi:home", records(6 * 1024, tracked), AT + 120),
        &ctx(0),
    );
    let (items, _) = read_all_at(&feed, &cursor(epoch, head), 0);
    let full = items
        .iter()
        .filter(|i| i["kind"] == "full" && i["source_record_id"] == first)
        .count();
    assert_eq!(full, 1, "{:?}", kinds(&items));
    assert_eq!(feed.left_out(), None);
    // A source fills the store again, then leaves the configuration: another source's batch
    // keeps the reason, a reconcile forgets it.
    p.observe(
        &batch("unifi:home", records(6 * 1024, 600), AT + 180),
        &ctx(0),
    );
    assert!(feed.left_out().is_some());
    p.observe(&batch("config", Vec::new(), AT + 190), &ctx(0));
    assert!(feed.left_out().is_some());
    p.forget_left_out();
    assert_eq!(feed.left_out(), None);
    // The router that filled it sends nothing more: another source's batch does not bring it back.
    p.observe(&batch("config", Vec::new(), AT + 200), &ctx(0));
    assert_eq!(feed.left_out(), None);
    // The tracked records' limit is named as such.
    let text = serde_json::to_string(&crate::health::feed_full_reasons(Some(LeftOut {
        room: 0,
        tracked: 3,
    })))
    .unwrap();
    assert!(
        text.contains("16384") && !text.contains("above 4"),
        "{text}"
    );
}

/// REQ: DSC-918, DSC-922 (T31.9b third review; ADR-1118 note (m)) - a forwarded read carries the
/// member's level (`min_level`): a ring written at a lower level refuses it (422 `privacy_level`)
/// with the read itself, and one at that level or above serves it.
#[test]
fn dsc_918_a_read_above_the_rings_level_is_refused_by_the_producer() {
    let (feed, mut p) = running(2, 0);
    p.observe(
        &batch("unifi:home", vec![device("unifi:home", 1, "a")], AT),
        &ctx(0),
    );
    let epoch = u64::from_str_radix(&feed.status(true, 0).epoch.unwrap(), 16).unwrap();
    let above = |after: Option<String>| FeedRequest {
        min_level: 1,
        ..req(after)
    };
    let e = feed.snapshot(&above(None), 0).unwrap_err();
    assert_eq!(
        (e.status, e.code),
        (422, wrendns_api::problem::Code::PrivacyLevel),
        "{e:?}"
    );
    let e = feed.page(&above(Some(cursor(epoch, 0))), 0).unwrap_err();
    assert_eq!(
        (e.status, e.code),
        (422, wrendns_api::problem::Code::PrivacyLevel),
        "{e:?}"
    );
    assert!(feed.snapshot(&req(None), 0).is_ok());
    let (feed, _p) = running(2, 1);
    assert!(feed.snapshot(&above(None), 1).is_ok());
}

/// REQ: DSC-918 (ADR-1118 note (m) item (60)) - while the level changes from 0 to 1 the old
/// epoch is still the running one: the status, which is not refused as the reads are, names a
/// standalone node by its label and never by its clear name.
#[test]
fn dsc_918_the_status_hides_the_producer_while_the_level_rises() {
    const NAME: &str = "annas-pi";
    let _key = crate::privacy::test_key_lock();
    let feed = Arc::new(Feed::default());
    feed.start(NAME, 2, 0);
    assert_eq!(feed.status(true, 0).producer.as_deref(), Some(NAME));
    let st = feed.status(true, 1);
    assert_eq!(st.privacy_level, 1);
    assert_eq!(
        st.producer.as_deref(),
        Some(crate::cmdb::privacy::node_label(NAME, 1).as_str())
    );
    let json = serde_json::to_string(&st).unwrap();
    assert!(!json.contains("annas"), "{json}");
}

/// REQ: DSC-918, DSC-922 (T31.9b review; ADR-1005 section 12) - a read is answered only at the
/// level the producer started at, and never at level 2 or 3: a level raised or lowered since the
/// start is refused until the producer restarts at it.
#[test]
fn dsc_918_reads_follow_the_level_now() {
    let (feed, mut p) = running(2, 1);
    p.observe(
        &batch("unifi:home", vec![device("unifi:home", 1, "a")], AT),
        &ctx(1),
    );
    let epoch = u64::from_str_radix(&feed.status(true, 1).epoch.unwrap(), 16).unwrap();
    assert!(feed.snapshot(&req(None), 1).is_ok());
    assert!(feed.page(&req(Some(cursor(epoch, 0))), 1).is_ok());
    for level in [2u8, 3] {
        let e = feed.snapshot(&req(None), level).unwrap_err();
        assert_eq!(e.code, wrendns_api::problem::Code::PrivacyLevel, "{e:?}");
        let e = feed.page(&req(Some(cursor(epoch, 0))), level).unwrap_err();
        assert_eq!(e.code, wrendns_api::problem::Code::PrivacyLevel, "{e:?}");
    }
    let e = feed.snapshot(&req(None), 0).unwrap_err();
    assert_eq!(e.status, 503, "{e:?}");
}

/// REQ: DSC-918 - the location is stamped from a current address (class 1 to 3) when exactly one
/// location holds it, and never from a claim.
#[test]
fn dsc_918_location_is_stamped() {
    let (feed, mut p) = running(2, 0);
    let home = |ip: IpAddr| (ip.to_string().starts_with("192.0.2.")).then(|| "home".to_owned());
    let c = Ctx {
        level: 0,
        locate: &home,
        key_gen: 0,
    };
    p.observe(
        &batch("unifi:home", vec![device("unifi:home", 1, "a")], AT),
        &c,
    );
    let mut claim = Record::new("config", "client:b", RecKind::Device, AT);
    claim.list("addresses", vec!["192.0.2.9".into()]);
    p.observe(&batch("config", vec![claim], AT), &c);
    let s = feed.snapshot(&req(None), 0).unwrap();
    let by = |id: &str| {
        s.items
            .iter()
            .find(|i| i["source_record_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(by("aa:bb:cc:00:00:01")["location"], "home");
    assert!(
        by("client:b").get("location").is_none(),
        "a claim is not stamped"
    );
}

/// REQ: DSC-918 - pulls are counted per token name; a status read is not a pull; the health
/// reason waits 24 hours from the start or the last pull.
#[test]
fn dsc_918_pulls_and_quiet_feed() {
    let (feed, _p) = running(2, 0);
    let st = feed.status(true, 0);
    assert_eq!((st.pulls, st.last_pull_unix_ms), (0, None));
    let started = st.started_unix_ms.unwrap();
    assert_eq!(feed.quiet_for(started + 1_000), None);
    assert!(feed.quiet_for(started + QUIET_PULL_MS).is_some());
    feed.snapshot(&req(None), 0).unwrap();
    let st = feed.status(true, 0);
    assert_eq!(st.pulls, 1);
    assert_eq!(st.pullers[0].name, "companion");
    let last = st.last_pull_unix_ms.unwrap();
    assert_eq!(feed.quiet_for(last + QUIET_PULL_MS - 1), None);
    assert_eq!(
        crate::health::feed_reasons(feed.quiet_for(last + QUIET_PULL_MS)).len(),
        1
    );
    feed.stop();
    assert_eq!(
        feed.quiet_for(i64::MAX),
        None,
        "a stopped feed raises nothing"
    );
    assert_eq!(feed.page(&req(None), 0).unwrap_err().status, 503);
}

/// REQ: DSC-918 (AC 8) - the producer runs on the CMDB's thread with `[discovery]` and `[cmdb]` off:
/// the thread's own reads (the configuration and the cluster) reach the ring, and no CMDB database
/// is opened.
#[test]
fn dsc_918_producer_runs_with_discovery_off() {
    let dir = tempfile::tempdir().unwrap();
    let feed = Arc::new(Feed::default());
    feed.start("n1", 1, 0);
    let cfg = wrendns_config::Loader::new()
        .toml_str(
            "t",
            "[cmdb_feed]\nenabled = true\n[[client]]\nname = \"laptop\"\nmatch = [\"aa:bb:cc:00:00:01\"]\n",
        )
        .load()
        .unwrap()
        .config;
    assert!(!cfg.discovery.enabled && !cfg.cmdb.enabled);
    let inbox = Arc::new(crate::cmdb::inbox::Inbox::default());
    let args = crate::cmdb::thread::Args {
        data_dir: dir.path().to_path_buf(),
        inbox: Arc::clone(&inbox),
        snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::cmdb::thread::Snapshot::default(),
        )),
        db: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
        cfg: Arc::new(arc_swap::ArcSwap::from_pointee(cfg)),
        feeds: crate::cmdb::thread::Feeds::default(),
        node: "n1".into(),
        clock: Some(Arc::new(|| AT)),
        cmdb: false,
        feed: Some(crate::cmdb::thread::FeedArgs {
            feed: Arc::clone(&feed),
            prefix: "c1".into(),
            named_prefix: false,
            collector: "n1".into(),
        }),
    };
    let h = crate::cmdb::thread::spawn(args).unwrap();
    let mut ok = false;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(50));
        if feed.status(true, 0).records >= 2 {
            ok = true;
            break;
        }
    }
    inbox.stop();
    h.join().unwrap();
    assert!(ok, "{:?}", feed.status(true, 0));
    let s = feed.snapshot(&req(None), 0).unwrap();
    assert!(
        s.items.iter().any(
            |i| i["source_record_id"] == "client:laptop" && i["source_instance"] == "c1/config"
        )
    );
    assert!(!dir.path().join("cmdb.db").exists());
}

/// REQ: DSC-918, DSC-920 (`dsc_918_t31_9d_snmp_serials_and_stack_id_reach_the_feed`, T31.9d) —
/// standalone and stacked SNMP fixtures flow end to end through poll -> interpret -> adapter ->
/// producer at privacy levels 0 and 1, keeping serials and `stack_id` clear while hashing agent
/// names at level 1, and refusing placeholder or over-64-char serials with `serial_refused`.
#[test]
fn dsc_918_t31_9d_snmp_serials_and_stack_id_reach_the_feed() {
    use crate::cmdb::adapters::batch_from_observations;
    use crate::discovery::snmp_fixtures::{Clock, FakeMib, STACKED_SWITCH, STANDALONE_SWITCH};
    use crate::discovery::snmp_job::{AuthSpec, Secret, SnmpRequest};
    use crate::discovery::snmp_tables::{Context, InfraSet, interpret};
    use crate::discovery::sources::Ipv4Subnet;
    use wrendns_config::SnmpTable;

    let _key = crate::privacy::test_key_lock();
    let subnets = [Ipv4Subnet::parse("10.0.10.0/24").unwrap()];
    let infra = InfraSet::default();
    let poll_obs = |agent: &str, walk: &str| {
        let clock = Clock::new();
        let mut mib = FakeMib::from_walk(walk, &clock);
        let req = SnmpRequest {
            agent: agent.into(),
            address: std::net::Ipv4Addr::new(10, 0, 10, 11),
            port: 161,
            auth: AuthSpec::V2c {
                community: Secret::new(b"c".to_vec()),
            },
            tables: vec![SnmpTable::Ifmib, SnmpTable::Lldp],
            max_repetitions: 10,
            known: None,
        };
        let rows = crate::discovery::snmp_poll::run(&mut mib, &mut clock.clone(), &req, false).rows;
        let empty_wifi = std::collections::HashSet::new();
        let cx = Context {
            agent,
            subnets: &subnets,
            infra: &infra,
            now: u64::try_from(AT).unwrap(),
            collect_topology: false,
            wifi_macs: &empty_wifi,
        };
        interpret(&rows, &cx).observations
    };

    let standalone_obs = poll_obs("edge-standalone", STANDALONE_SWITCH);
    let stacked_obs = poll_obs("core-stacked", STACKED_SWITCH);

    for level in [0u8, 1u8] {
        let (feed, mut p) = running(2, level);
        p.observe(
            &batch_from_observations(
                &standalone_obs,
                SourceId::named("snmp", "edge-standalone"),
                AT,
            ),
            &ctx(level),
        );
        p.observe(
            &batch_from_observations(&stacked_obs, SourceId::named("snmp", "core-stacked"), AT),
            &ctx(level),
        );
        let snap = feed.snapshot(&req(None), level).unwrap();
        let st = snap
            .items
            .iter()
            .find(|i| i["source_record_id"] == "94:60:d5:cc:00:01")
            .expect("standalone item");
        assert!(st.get("stack_id").is_none() || st["stack_id"].is_null());
        assert_eq!(st["serials"][0]["value"], "FOC2410X001");
        assert_eq!(st["serials"][0]["rank"], "identity");
        assert_eq!(st["serials"][0]["role"], "chassis");
        assert_eq!(st["serials"][1]["value"], "MOD2410A001");
        assert_eq!(st["serials"][1]["rank"], "asset");
        assert_eq!(st["serials"][1]["role"], "module");
        assert_eq!(st["serials"][2]["value"], "PSU2410P001");
        assert_eq!(st["serials"][2]["rank"], "asset");
        assert_eq!(st["serials"][2]["role"], "unknown");

        let sk = snap
            .items
            .iter()
            .find(|i| i["source_record_id"] == "94:60:d5:dd:00:01")
            .expect("stacked item");
        assert_eq!(sk["stack_id"], "STK2410S001");
        let serials = sk["serials"].as_array().unwrap();
        assert_eq!(serials.len(), 5);
        assert!(serials.iter().all(|s| s["rank"] == "asset"));

        if level == 0 {
            assert_eq!(st["name"], "edge-standalone");
            assert_eq!(sk["name"], "core-stacked");
        } else {
            let standalone_text = st.to_string();
            let stacked_text = sk.to_string();
            assert!(
                !standalone_text.contains("edge-standalone"),
                "{standalone_text}"
            );
            assert!(!stacked_text.contains("core-stacked"), "{stacked_text}");
            assert_eq!(st["raw"]["name"], st["name"]);
            assert_eq!(sk["raw"]["name"], sk["name"]);
        }
    }

    // Placeholder and over-64-char serials are refused by Observation::finish() with serial_refused.
    for bad in ["To be filled by O.E.M.", &"A1".repeat(40)] {
        let mut obs = crate::discovery::inventory::Observation::new(
            crate::discovery::inventory::Source::Snmp,
            u64::try_from(AT).unwrap(),
        );
        obs.mac = Some([0x94, 0x60, 0xd5, 0xaa, 0x00, 0x01]);
        obs.hint_mut().serials.push(wrendns_observation::Serial {
            value: bad.to_owned(),
            rank: wrendns_observation::SerialRank::Identity,
            role: wrendns_observation::SerialRole::Chassis,
        });
        let (feed, mut p) = running(2, 0);
        p.observe(
            &batch_from_observations(&[obs], SourceId::named("snmp", "bad-sw"), AT),
            &ctx(0),
        );
        let snap = feed.snapshot(&req(None), 0).unwrap();
        let item = &snap.items[0];
        assert!(
            item.get("serials").is_none()
                || item["serials"]
                    .as_array()
                    .is_some_and(std::vec::Vec::is_empty),
            "bad={bad}: {item}"
        );
        assert_eq!(item["attrs"]["serial_refused"], true, "bad={bad}: {item}");
    }
}
