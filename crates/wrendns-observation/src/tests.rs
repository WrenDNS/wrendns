// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a) — the normalisation tables, `obs_id`, and the record's round trip.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::lists::{PLACEHOLDER_SERIALS, REFUSED_MAC_PREFIXES, SOURCE_SYSTEMS};
use crate::*;

/// T31.9a AC 1 — every placeholder serial on the list is refused, however it is written, and
/// the rules for short, repeated and all-zero serials hold; real serials normalise.
#[test]
fn dsc_918_serial_table() {
    for p in PLACEHOLDER_SERIALS {
        assert!(normalise_serial(p).is_err(), "{p} must be refused");
        assert!(
            normalise_serial(&p.to_ascii_lowercase()).is_err(),
            "{p} in lower case must be refused"
        );
        // With separators and spaces between every character, in either case.
        let spaced: Vec<String> = p.chars().map(String::from).collect();
        for sep in ["-", " ", ".", "/", " - "] {
            let s = spaced.join(sep);
            assert!(normalise_serial(&s).is_err(), "{s:?} must be refused");
            assert!(
                normalise_serial(&s.to_ascii_lowercase()).is_err(),
                "{s:?} in lower case must be refused"
            );
        }
    }
    let cases: &[(&str, Result<&str, SerialRefused>)] = &[
        ("To Be Filled By O.E.M.", Err(SerialRefused::Placeholder)),
        ("N/A", Err(SerialRefused::TooShort)),
        ("none", Err(SerialRefused::Placeholder)),
        ("Default string", Err(SerialRefused::Placeholder)),
        ("Not Specified", Err(SerialRefused::Placeholder)),
        ("NULL", Err(SerialRefused::Placeholder)),
        ("1234567890", Err(SerialRefused::Placeholder)),
        // The rule is the whole normalised serial equal to an entry: a serial that holds a
        // listed word, or one that runs on past it, is a real serial.
        ("NULL-1234", Ok("NULL1234")),
        ("XNULL", Ok("XNULL")),
        ("12345678901", Ok("12345678901")),
        ("A1234567890", Ok("A1234567890")),
        ("DEFAULTSTRING1", Ok("DEFAULTSTRING1")),
        ("NOTSPECIFIED2", Ok("NOTSPECIFIED2")),
        ("System Serial Number", Err(SerialRefused::Placeholder)),
        ("Chassis Serial Number", Err(SerialRefused::Placeholder)),
        ("0123456789", Err(SerialRefused::Placeholder)),
        ("123456789", Err(SerialRefused::Placeholder)),
        ("unknown", Err(SerialRefused::Placeholder)),
        ("", Err(SerialRefused::TooShort)),
        ("ab1", Err(SerialRefused::TooShort)),
        ("--a-b-1--", Err(SerialRefused::TooShort)),
        ("0000000000", Err(SerialRefused::Repeated)),
        ("00-00-00", Err(SerialRefused::Repeated)),
        ("FFFFFFFF", Err(SerialRefused::Repeated)),
        ("xxxx", Err(SerialRefused::Repeated)),
        ("fcw2134l0ab", Ok("FCW2134L0AB")),
        ("SN: 12-34-AB", Ok("SN1234AB")),
        ("  c02x1234jgh5  ", Ok("C02X1234JGH5")),
        ("ÄBC-1234", Ok("BC1234")),
        ("1234", Ok("1234")),
    ];
    for (raw, want) in cases {
        let got = normalise_serial(raw);
        assert_eq!(got.as_deref().map_err(|e| *e), *want, "serial {raw:?}");
    }
}

/// T31.9a AC 1 — each refused MAC, and the accepted forms.
#[test]
fn dsc_918_mac_table() {
    let refused: &[(&str, MacRefused)] = &[
        ("00:00:00:00:00:00", MacRefused::AllZeros),
        ("000000000000", MacRefused::AllZeros),
        ("ff:ff:ff:ff:ff:ff", MacRefused::AllOnes),
        ("FF-FF-FF-FF-FF-FF", MacRefused::AllOnes),
        ("01:00:5e:00:00:fb", MacRefused::Multicast),
        ("33:33:00:00:00:01", MacRefused::Multicast),
        ("03:00:00:00:00:01", MacRefused::Multicast),
        ("00:00:5e:00:01:01", MacRefused::VirtualRouter),
        ("00:00:5e:00:01:ff", MacRefused::VirtualRouter),
        ("00:00:5e:00:02:0a", MacRefused::VirtualRouter),
        ("00:00:0c:07:ac:01", MacRefused::VirtualRouter),
        ("0000.0c07.ac2a", MacRefused::VirtualRouter),
        ("00:00:0c:9f:f0:00", MacRefused::VirtualRouter),
        ("00:00:0c:9f:ff:ff", MacRefused::VirtualRouter),
        ("0000.0C9F.F123", MacRefused::VirtualRouter),
        ("00:05:73:a0:00:00", MacRefused::VirtualRouter),
        ("00-05-73-A0-0F-FF", MacRefused::VirtualRouter),
        ("0005.73a0.0123", MacRefused::VirtualRouter),
        ("00:07:b4:00:01:00", MacRefused::VirtualRouter),
        ("00:07:B4:00:01:FF", MacRefused::VirtualRouter),
        ("0007.b400.0102", MacRefused::VirtualRouter),
        ("00:07:b4:00:02:00", MacRefused::VirtualRouter),
        ("00:07:b4:00:00:ff", MacRefused::VirtualRouter),
        ("00:07:b4:00:ff:ff", MacRefused::VirtualRouter),
        ("", MacRefused::NotAMac),
        ("00:11:22:33:44", MacRefused::NotAMac),
        ("00:11:22:33:44:55:66", MacRefused::NotAMac),
        ("00:11:22:33:44:5g", MacRefused::NotAMac),
        ("0:11:22:33:44:55", MacRefused::NotAMac),
    ];
    for (raw, want) in refused {
        assert_eq!(Mac::normalise(raw), Err(*want), "mac {raw:?}");
    }
    for p in REFUSED_MAC_PREFIXES {
        // Fill the prefix to 12 digits, in lower and in upper case and with `:` separators.
        let mac = format!("{p}{}", &"42".repeat(6)[..12 - p.len()]);
        let upper = mac.to_ascii_uppercase();
        let colons = mac
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        for form in [&mac, &upper, &colons] {
            assert_eq!(
                Mac::normalise(form),
                Err(MacRefused::VirtualRouter),
                "{form}"
            );
        }
    }
    let accepted: &[(&str, &str)] = &[
        ("00:11:22:AA:bb:CC", "001122aabbcc"),
        ("00-11-22-aa-bb-cc", "001122aabbcc"),
        ("0011.22aa.bbcc", "001122aabbcc"),
        ("001122AABBCC", "001122aabbcc"),
        (" 00 11 22 aa bb cc ", "001122aabbcc"),
        // The VRRP range's neighbours are ordinary addresses.
        ("00:00:5e:00:03:01", "00005e000301"),
        ("00:00:0c:07:ad:01", "00000c07ad01"),
        // The new ranges' edges: one step outside each is an ordinary address.
        ("00:00:0c:9f:ef:ff", "00000c9fefff"),
        ("00:00:0c:9e:f0:00", "00000c9ef000"),
        ("00:05:73:a0:10:00", "000573a01000"),
        ("00:05:73:a1:00:00", "000573a10000"),
        ("00:07:b4:01:00:00", "0007b4010000"),
        ("00:07:b3:ff:ff:ff", "0007b3ffffff"),
        // Locally administered: kept, and read by matching.
        ("da:a1:19:00:00:01", "daa119000001"),
    ];
    for (raw, want) in accepted {
        let m = Mac::normalise(raw).unwrap();
        assert_eq!(m.to_string(), *want, "mac {raw:?}");
    }
    assert!(
        Mac::normalise("da:a1:19:00:00:01")
            .unwrap()
            .is_locally_administered()
    );
    assert!(
        !Mac::normalise("00:11:22:33:44:55")
            .unwrap()
            .is_locally_administered()
    );
}

/// T31.9a AC 1 — FQDN cases.
#[test]
fn dsc_918_fqdn_table() {
    let long_label = "a".repeat(64);
    let ok_label = "a".repeat(63);
    let too_long = format!("{ok_label}.{ok_label}.{ok_label}.{ok_label}.com");
    let max = format!("{ok_label}.{ok_label}.{ok_label}.{}.io", "b".repeat(58));
    assert_eq!(max.len(), 253);
    let cases: Vec<(&str, Result<&str, FqdnRefused>)> = vec![
        ("Host.Example.COM.", Ok("host.example.com")),
        ("host.example.com", Ok("host.example.com")),
        ("  nas.home.example.  ", Ok("nas.home.example")),
        ("_srv.example.com", Ok("_srv.example.com")),
        ("bücher.example", Ok("xn--bcher-kva.example")),
        ("ü.example", Ok("xn--tda.example")),
        ("printer.local", Err(FqdnRefused::MdnsLocal)),
        ("Printer.LOCAL.", Err(FqdnRefused::MdnsLocal)),
        ("host", Err(FqdnRefused::SingleLabel)),
        ("host.", Err(FqdnRefused::SingleLabel)),
        ("", Err(FqdnRefused::BadLabel)),
        (".", Err(FqdnRefused::BadLabel)),
        ("a..example", Err(FqdnRefused::BadLabel)),
        ("-bad.example", Err(FqdnRefused::BadLabel)),
        ("bad-.example", Err(FqdnRefused::BadLabel)),
        ("sp ace.example", Err(FqdnRefused::BadLabel)),
        ("a/b.example", Err(FqdnRefused::BadLabel)),
        ("192.0.2.10", Err(FqdnRefused::Address)),
        ("2001:db8::1", Err(FqdnRefused::Address)),
        ("host.123", Err(FqdnRefused::Address)),
        (too_long.as_str(), Err(FqdnRefused::TooLong)),
    ];
    for (raw, want) in cases {
        assert_eq!(
            normalise_fqdn(raw).as_deref().map_err(|e| *e),
            want,
            "fqdn {raw:?}"
        );
    }
    assert_eq!(
        normalise_fqdn(&format!("{long_label}.example")),
        Err(FqdnRefused::BadLabel)
    );
    assert_eq!(normalise_fqdn(&max).as_deref(), Ok(max.as_str()));
    assert_eq!(
        normalise_fqdn(&format!("{max}.")).as_deref(),
        Ok(max.as_str()),
        "the trailing dot does not count"
    );
}

/// T31.9a — status as the sources say it.
#[test]
fn dsc_918_status_table() {
    assert_eq!(Status::from_unifi_state(1), Status::Operational);
    assert_eq!(Status::from_unifi_state(0), Status::NonOperational);
    for s in [2, 4, 5, 11, -1] {
        assert_eq!(Status::from_unifi_state(s), Status::Unknown, "state {s}");
    }
    assert_eq!(
        Status::from_home_assistant("unavailable"),
        Status::NonOperational
    );
    assert_eq!(Status::from_home_assistant("on"), Status::Unknown);
    assert_eq!(Status::from_lease(), Status::Unknown);
    for (raw, want) in [
        ("OPERATIONAL", Status::Operational),
        ("operational", Status::Operational),
        ("NON_OPERATIONAL", Status::NonOperational),
        ("non-operational", Status::NonOperational),
        ("UNKNOWN", Status::Unknown),
        ("broken", Status::Unknown),
        ("", Status::Unknown),
    ] {
        assert_eq!(Status::normalise(raw), want, "status {raw:?}");
    }
}

/// DSC-015 — strings cleaned and cut on a character boundary.
#[test]
fn dsc_918_string_cleaning() {
    assert_eq!(clean_text("  a\u{0}b\nc\u{7f}d  ", 255), "abcd");
    assert_eq!(clean_text("héllo", 2), "h");
    assert_eq!(clean_text("héllo", 3), "hé");
    assert_eq!(clean_text(&"x".repeat(300), 255).len(), 255);
    assert_eq!(clean_opt(" \t ", 255), None);
    assert!(SafeString::new("ok value").is_ok());
    assert!(SafeString::new("bad\nvalue").is_err());
    assert!(SafeString::new("bad\u{7f}").is_err());
    assert!(SafeString::new("tab\there").is_err());
}

fn unifi(observed_at: i64) -> Observation {
    let mut o = Observation::new(
        SourceSystem::new("unifi").unwrap(),
        "c1/gw1",
        "node-a",
        "aa:bb",
        observed_at,
        1_700_000_000,
        Kind::Full,
    );
    o.name = Some("Living room TV".into());
    o.name_kind = Some(NameKind::RouterAlias);
    o.macs = vec![Mac::normalise("00:11:22:33:44:55").unwrap()];
    o.finish().unwrap()
}

/// T31.9a AC 2 — the same observation sent twice has the same `obs_id`; a different time or
/// record gives another; the id is the first 128 bits of SHA-256 over the four fields,
/// NUL-separated.
#[test]
fn dsc_918_obs_id_is_stable() {
    let a = unifi(1_700_000_000_000);
    let b = unifi(1_700_000_000_000);
    assert_eq!(a.obs_id, b.obs_id);
    assert_eq!(a.obs_id.to_string(), "4727b55e970e8e3f0e78356df8577c7b");
    assert_eq!(a.body_hash, b.body_hash);
    let again: Observation = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
    assert_eq!(again.obs_id, a.obs_id, "sent twice: the same id");
    assert_ne!(unifi(1_700_000_000_001).obs_id, a.obs_id);
    assert_eq!(
        unifi(1_700_000_000_001).body_hash,
        a.body_hash,
        "the body does not depend on the time"
    );
    let mut later = unifi(1_700_000_000_000);
    later.last_seen = Some(1_700_000_100_000);
    assert_eq!(
        later.compute_body_hash(),
        a.body_hash,
        "last_seen is not part of the body"
    );
    later.name = Some("Kitchen TV".into());
    assert_ne!(later.compute_body_hash(), a.body_hash);
}

fn every_field() -> Value {
    let mut o = Observation::new(
        SourceSystem::new("snmp").unwrap(),
        "c1/agent-core",
        "node-a",
        "agent-core|12",
        1_700_000_123_456,
        1_700_000_000,
        Kind::Full,
    );
    o.ingested_at = Some(1_700_000_200_000);
    o.location = Some("home".into());
    o.ci_category = Some(CiCategory::Device);
    o.ci_class = Some("network".into());
    o.name = Some("core-switch".into());
    o.name_kind = Some(NameKind::Snmp);
    o.serials = vec![
        Serial {
            value: "fcw2134l0ab".into(),
            rank: SerialRank::Identity,
            role: SerialRole::Chassis,
        },
        Serial {
            value: "MOD-0042-X".into(),
            rank: SerialRank::Asset,
            role: SerialRole::Module,
        },
    ];
    o.stack_id = Some("STACK-7".into());
    o.macs = vec![Mac::normalise("00:11:22:33:44:55").unwrap()];
    o.addresses = vec![Address {
        ip: "192.0.2.10".parse().unwrap(),
        class: 1,
    }];
    o.fqdn = Some("Core.Example.NET.".into());
    o.manufacturer = Some("Example Networks".into());
    o.model = Some("EX-48".into());
    o.device_type = Some("switch".into());
    o.os_name = Some("ExOS".into());
    o.os_version = Some("9.1".into());
    o.firmware = Some("9.1.2".into());
    o.cpu_count = Some(4);
    o.ram_mib = Some(2048);
    o.disk_gib = Some(8);
    o.status = Status::Operational;
    o.last_seen = Some(1_700_000_123_000);
    o.disconnected_at = Some(1_699_999_000_000);
    o.assigned_to = Some("network team".into());
    o.used_by = Some("office".into());
    o.parent = Some(Parent {
        source_record_id: "stack-1".into(),
        relation: Relation::ContainedIn,
    });
    o.stable_keys = vec![StableKey {
        kind: "snmp_agent".into(),
        value: "agent-core".into(),
    }];
    o.port = Some("gi1/0/12".into());
    o.attrs = BTreeMap::from([
        ("vlan".to_owned(), json!(30)),
        ("network".to_owned(), json!("office")),
        ("lldp".to_owned(), json!(["ap-1", "ap-2"])),
    ]);
    o.raw = Some(
        json!({"sysName": "core-switch", "ifIndex": 12})
            .as_object()
            .unwrap()
            .clone(),
    );
    serde_json::to_value(o.finish().unwrap()).unwrap()
}

/// T31.9a AC 3 — every field of design section 3.1 is written and round-trips; a `wren_app`
/// serial is `asset` whatever the record claims; a `wren_app` record carries no `fqdn` and no
/// `stable_keys`; an unknown `name_kind` reads as unknown.
#[test]
#[allow(clippy::too_many_lines)] // one record, every field, then the wren_app and name_kind rules
fn dsc_918_schema_round_trip() {
    let v = every_field();
    let fields = [
        "schema",
        "obs_id",
        "source_system",
        "source_instance",
        "collector",
        "source_record_id",
        "observed_at",
        "ingested_at",
        "window",
        "kind",
        "body_hash",
        "location",
        "ci_category",
        "ci_class",
        "name",
        "name_kind",
        "serials",
        "stack_id",
        "macs",
        "addresses",
        "fqdn",
        "manufacturer",
        "model",
        "device_type",
        "os_name",
        "os_version",
        "firmware",
        "cpu_count",
        "ram_mib",
        "disk_gib",
        "status",
        "last_seen",
        "disconnected_at",
        "assigned_to",
        "used_by",
        "parent",
        "stable_keys",
        "port",
        "attrs",
        "raw",
    ];
    let obj = v.as_object().unwrap();
    for f in fields {
        assert!(obj.contains_key(f), "field {f} is written");
    }
    assert_eq!(obj.len(), fields.len(), "no field beyond section 3.1");
    assert_eq!(v["schema"], SCHEMA);
    assert_eq!(v["fqdn"], "core.example.net");
    assert_eq!(v["serials"][0]["value"], "FCW2134L0AB");
    assert_eq!(v["serials"][0]["rank"], "identity");
    assert_eq!(v["serials"][1]["value"], "MOD0042X");
    assert_eq!(v["macs"][0], "001122334455");
    assert_eq!(v["addresses"][0]["ip"], "192.0.2.10");
    assert_eq!(v["status"], "OPERATIONAL");
    assert_eq!(v["parent"]["relation"], "contained_in");
    assert_eq!(v["kind"], "full");
    assert_eq!(v["ci_category"], "device");
    // Read back: the same record, and written again: the same JSON, except `ingested_at`, which
    // the companion sets after reading and never takes from the sender.
    let back: Observation = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(back.ingested_at, None);
    let mut no_ingest = v.clone();
    no_ingest.as_object_mut().unwrap().remove("ingested_at");
    assert_eq!(serde_json::to_value(&back).unwrap(), no_ingest);

    // A `wren_app` record: the claimed identity serial is asset, fqdn and stable_keys go.
    let mut app = Observation::new(
        SourceSystem::new(SourceSystem::WREN_APP).unwrap(),
        "c1/link-1",
        "node-a",
        "dev_0001",
        1_700_000_000_000,
        1_700_000_000,
        Kind::Full,
    );
    app.name = Some("laptop".into());
    app.os_name = Some("Windows".into());
    app.serials = vec![Serial {
        value: "PF1ABCDE".into(),
        rank: SerialRank::Identity,
        role: SerialRole::Chassis,
    }];
    app.attrs
        .insert("app_version".into(), Value::String("1.0.0".into()));
    let mut wire = serde_json::to_value(app.finish().unwrap()).unwrap();
    assert_eq!(wire["serials"][0]["rank"], "asset");
    assert_eq!(wire["name_kind"], "device_report");
    // What a record that claims more says: it is read as the rules say.
    wire["serials"][0]["rank"] = json!("identity");
    wire["fqdn"] = json!("laptop.example.com");
    wire["stable_keys"] = json!([{"kind": "ha_device", "value": "abc"}]);
    wire["name_kind"] = json!("client_name");
    wire["manufacturer"] = json!("Example");
    wire["attrs"]["resolvers"] = json!(["192.0.2.53"]);
    wire["raw"] = json!({
        "hostName": {"value": "laptop"},
        "resolvers": [{"address": "192.0.2.53"}],
        "encryptedDns": {"os": {"state": "on", "server": "dns.example"}},
        "server": "dns.example"
    });
    let read: Observation = serde_json::from_value(wire).unwrap();
    assert_eq!(
        read.raw
            .as_ref()
            .map(|r| r.keys().map(String::as_str).collect::<Vec<_>>()),
        Some(vec!["hostName"]),
        "a wren_app raw record keeps no resolvers and no server"
    );
    assert_eq!(read.serials[0].rank, SerialRank::Asset);
    assert_eq!(read.fqdn, None);
    assert_eq!(read.stable_keys, Vec::new());
    assert_eq!(read.name_kind, Some(NameKind::DeviceReport));
    assert_eq!(read.manufacturer, None);
    assert_eq!(read.attrs.keys().collect::<Vec<_>>(), ["app_version"]);
    assert_eq!(read.os_name.as_deref(), Some("Windows"));
    let rewritten = serde_json::to_value(&read).unwrap();
    assert!(rewritten.get("fqdn").is_none() && rewritten.get("stable_keys").is_none());

    // An unknown name_kind reads as unknown and is written back as it came.
    let mut v2 = v.clone();
    v2["name_kind"] = json!("future_kind");
    let o: Observation = serde_json::from_value(v2).unwrap();
    assert_eq!(o.name_kind, Some(NameKind::Unknown("future_kind".into())));
    assert!(!o.name_kind.as_ref().unwrap().is_known());
    assert_eq!(
        serde_json::to_value(&o).unwrap()["name_kind"],
        "future_kind"
    );
    let mut v3 = v.clone();
    v3["name_kind"] = json!("Not A Kind!");
    let o: Observation = serde_json::from_value(v3).unwrap();
    assert_eq!(o.name_kind, Some(NameKind::Unknown("unknown".into())));
    for k in [
        "client_name",
        "ha_user",
        "router_alias",
        "ha_integration",
        "mdns",
        "snmp",
        "import",
        "history",
        "local_record",
        "dns_ptr",
        "device_report",
    ] {
        let nk = NameKind::parse(k);
        assert!(nk.is_known(), "{k}");
        assert_eq!(nk.as_str(), k);
    }
}

/// DSC-918 — what a reader refuses, ignores and fixes.
#[test]
fn dsc_918_reader_rules() {
    let v = every_field();
    let refuse = |f: fn(&mut Value)| {
        let mut w = v.clone();
        f(&mut w);
        serde_json::from_value::<Observation>(w).is_err()
    };
    assert!(refuse(|w| w["schema"] = json!("wrendns.observation/2")));
    assert!(refuse(
        |w| w["obs_id"] = json!("00000000000000000000000000000000")
    ));
    assert!(refuse(|w| w["obs_id"] = json!("not-hex")));
    assert!(refuse(|w| w["source_system"] = json!("carrier_pigeon")));
    assert!(refuse(|w| w["source_system"] = json!("UniFi")));
    assert!(refuse(|w| w["source_record_id"] = json!(" \u{1} ")));
    assert!(refuse(|w| w["kind"] = json!("maybe")));
    assert!(refuse(|w| {
        w["kind"] = json!("seen");
        w.as_object_mut().unwrap().remove("body_hash");
    }));
    // An external source is accepted, an unknown field is ignored, a missing obs_id computed.
    let mut w = v.clone();
    w["source_system"] = json!("external_netbox");
    w["a_field_from_a_later_version"] = json!(1);
    w.as_object_mut().unwrap().remove("obs_id");
    let o: Observation = serde_json::from_value(w).unwrap();
    assert_eq!(o.obs_id, o.compute_obs_id());
    assert!(o.source_system.is_external());
    for s in SOURCE_SYSTEMS {
        assert!(SourceSystem::new(s).is_ok(), "{s}");
    }
    assert!(SourceSystem::new("external_").is_err());
    // Values that fail a rule are dropped; a refused serial is marked.
    let mut w = v.clone();
    w["macs"] = json!([
        "00:00:00:00:00:00",
        "00-11-22-33-44-55",
        "001122334455",
        "x"
    ]);
    w["serials"] = json!([{"value": "To Be Filled By O.E.M.", "rank": "identity", "role": "chassis"},
                          {"value": "abc-1234", "rank": "superior", "role": "fan"}]);
    w["fqdn"] = json!("printer.local");
    w["location"] = json!("Not A Slug");
    w["addresses"] = json!([{"ip": "192.0.2.1", "class": 9}, {"ip": "2001:db8::1", "class": 2}]);
    w["attrs"] = json!({"ok": "x\ny", "Bad Key": 1, "obj": {"a": 1}});
    w["name"] = json!("a\u{0}b");
    w["kind"] = json!("full");
    w.as_object_mut().unwrap().remove("obs_id");
    let o: Observation = serde_json::from_value(w).unwrap();
    assert_eq!(o.macs.len(), 1);
    assert_eq!(o.serials.len(), 1);
    assert_eq!(o.serials[0].value, "ABC1234");
    assert_eq!(
        o.serials[0].rank,
        SerialRank::Asset,
        "an unknown rank is asset"
    );
    assert_eq!(o.serials[0].role, SerialRole::Unknown);
    assert_eq!(o.attrs.get("serial_refused"), Some(&Value::Bool(true)));
    assert_eq!(o.attrs.get("ok"), Some(&json!("xy")));
    assert!(!o.attrs.contains_key("obj") && !o.attrs.contains_key("Bad Key"));
    assert_eq!(o.fqdn, None);
    assert_eq!(o.location, None);
    assert_eq!(o.addresses.len(), 1);
    assert_eq!(o.name.as_deref(), Some("ab"));
    // A seen record carries no raw record, and keeps its body hash.
    let mut w = v.clone();
    w["kind"] = json!("seen");
    w["body_hash"] = json!("0011223344556677");
    let o: Observation = serde_json::from_value(w).unwrap();
    assert!(o.raw.is_none());
    assert_eq!(o.body_hash.to_string(), "0011223344556677");
    // No name, no name kind.
    let mut w = v.clone();
    w.as_object_mut().unwrap().remove("name");
    let o: Observation = serde_json::from_value(w).unwrap();
    assert_eq!(o.name_kind, None);
}

/// REQ: DSC-918 (ADR-1131 point 2, T38.10) — `attrs` keeps bounded arrays of numbers and flat
/// token-keyed objects (for `port_macs` and `neighbours`) while dropping top-level objects,
/// deeply nested objects, invalid nested keys, and capping arrays at `MAX_ATTR_LIST`.
#[test]
fn dsc_918_attrs_arrays_of_objects_and_numbers() {
    let mut o = Observation::new(
        SourceSystem::new("snmp").unwrap(),
        "c1/sw1",
        "node-a",
        "snmp:sw1|device|if3",
        10,
        0,
        Kind::Full,
    );
    o.attrs.insert("top_obj".to_owned(), json!({"a": 1}));
    o.attrs.insert(
        "port_macs".to_owned(),
        json!([
            {
                "mac": "02:00:00:00:00:01",
                "vlans": [10, 20, null, true, {"bad": 1}],
                "randomised": true,
                "BadKey": "dropped",
                "deep": {"nested": "dropped"},
                "n": null
            },
            null,
            true,
            {"BadOnly": "dropped"}
        ]),
    );
    let many_neighbours: Vec<Value> = (0..20)
        .map(|i| {
            json!({
                "mac": format!("02:00:00:00:01:{i:02x}"),
                "address": "192.0.2.10",
                "chassis_name": format!("sw\n{i}"),
                "sys_name": "core-sw",
                "remote_port": "eth0",
                "remote_port_subtype": 5,
                "alias": "uplink"
            })
        })
        .collect();
    o.attrs
        .insert("neighbours".to_owned(), Value::Array(many_neighbours));
    o.attrs.insert("vlans".to_owned(), json!([10, 20, 30]));
    let done = o.finish().unwrap();
    assert!(!done.attrs.contains_key("top_obj"));
    assert_eq!(
        done.attrs["port_macs"],
        json!([{
            "mac": "02:00:00:00:00:01",
            "vlans": [10, 20],
            "randomised": true
        }])
    );
    let neigh = done.attrs["neighbours"].as_array().unwrap();
    assert_eq!(neigh.len(), record::MAX_ATTR_LIST);
    assert_eq!(neigh[0]["chassis_name"], json!("sw0"));
    assert_eq!(done.attrs["vlans"], json!([10, 20, 30]));
    let back: Observation = serde_json::from_value(serde_json::to_value(&done).unwrap()).unwrap();
    assert_eq!(back.attrs, done.attrs);
    assert_eq!(back.body_hash, done.body_hash);
}

/// DSC-918 — the limits of section 3.1 hold on a record that exceeds them.
#[test]
fn dsc_918_limits() {
    let mut o = Observation::new(
        SourceSystem::new("import").unwrap(),
        "c1/import-1",
        "node-a",
        "import-1|7",
        1,
        0,
        Kind::Full,
    );
    o.macs = (0..300u32)
        .map(|i| {
            let b = i.to_be_bytes();
            Mac([0x00, 0x16, 0x3e, b[1], b[2], b[3]])
        })
        .collect();
    o.serials = (0..100)
        .map(|i| Serial {
            value: format!("SER{i:05}"),
            rank: SerialRank::Asset,
            role: SerialRole::Member,
        })
        .collect();
    o.addresses = (0..40u8)
        .map(|i| Address {
            ip: std::net::IpAddr::from([192, 0, 2, i]),
            class: 3,
        })
        .collect();
    o.stable_keys = (0..20)
        .map(|i| StableKey {
            kind: "k".into(),
            value: format!("v{i}"),
        })
        .collect();
    o.attrs = (0..50).map(|i| (format!("a{i}"), json!(i))).collect();
    o.name = Some("n".repeat(400));
    o.model = Some("m".repeat(400));
    let o = o.finish().unwrap();
    assert_eq!(o.macs.len(), record::MAX_MACS);
    assert_eq!(o.serials.len(), record::MAX_SERIALS);
    assert_eq!(o.addresses.len(), record::MAX_ADDRESSES);
    assert_eq!(o.stable_keys.len(), record::MAX_STABLE_KEYS);
    assert_eq!(o.attrs.len(), record::MAX_ATTRS);
    assert_eq!(o.name.as_ref().unwrap().len(), 255);
    assert_eq!(o.model.as_ref().unwrap().len(), record::FIELD_MAX);
}

fn app_record() -> Observation {
    let mut app = Observation::new(
        SourceSystem::new(SourceSystem::WREN_APP).unwrap(),
        "c1/link-1",
        "node-a",
        "dev_0001",
        1_700_000_000_000,
        1_700_000_000,
        Kind::Full,
    );
    app.name = Some("laptop".into());
    app.os_name = Some("windows".into());
    app
}

/// DSC-918 (T31.9a review) — a producer's `finish()` refuses the MACs a reader refuses, even
/// when it builds a `Mac` directly.
#[test]
fn dsc_918_finish_drops_refused_macs() {
    let mut o = Observation::new(
        SourceSystem::new("lease").unwrap(),
        "c1/dhcp",
        "node-a",
        "rec1",
        1,
        0,
        Kind::Full,
    );
    let good = Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    o.macs = vec![
        Mac([0; 6]),
        Mac([0xff; 6]),
        Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]),
        Mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x01]),
        Mac([0x00, 0x00, 0x0c, 0x07, 0xac, 0x01]),
        good,
    ];
    let o = o.finish().unwrap();
    assert_eq!(o.macs, vec![good]);
    assert_eq!(Mac([0; 6]).check(), Err(MacRefused::AllZeros));
    assert_eq!(good.check(), Ok(good));
}

/// DSC-918, DSC-922 (T31.9a review; design section 3.1) — a `wren_app` record's raw record holds
/// only the report's listed fields: never its resolvers, its encrypted-DNS state, a `server`, or
/// anything else, on write and on read.
#[test]
fn dsc_918_wren_app_raw_allow_list() {
    let raw = json!({
        "schema": 1,
        "hostName": {"value": "laptop", "since": "2026-11-30T10:00:00Z", "extra": "x"},
        "os": {"family": "windows", "version": "11", "server": "dns.example"},
        "appVersion": "1.0.0",
        "serial": {"value": "PF1ABCDE", "since": "2026-11-30T10:00:00Z"},
        "adapters": [{
            "name": "Ethernet",
            "kind": "ethernet",
            "mac": {"value": "001122334455", "since": "s", "randomised": false, "server": "x"},
            "addresses": [{"address": "192.0.2.7", "prefixLength": 24, "since": "s",
                           "server": "dns.example"}],
            "server": "dns.example"
        }],
        "resolvers": [{"address": "192.0.2.53", "adapter": 0, "source": "dhcp"}],
        "encryptedDns": {"os": {"state": "on", "server": "dns.example"}},
        "server": "dns.example",
        "token": "secret-token",
        "blob": "y".repeat(100_000)
    });
    let want = json!({
        "hostName": {"value": "laptop", "since": "2026-11-30T10:00:00Z"},
        "os": {"family": "windows", "version": "11"},
        "appVersion": "1.0.0",
        "serial": {"value": "PF1ABCDE", "since": "2026-11-30T10:00:00Z"},
        "adapters": [{
            "mac": {"value": "001122334455", "since": "s", "randomised": false},
            "addresses": [{"address": "192.0.2.7", "prefixLength": 24, "since": "s"}]
        }]
    });
    let mut app = app_record();
    app.raw = raw.as_object().cloned();
    let o = app.clone().finish().unwrap();
    assert_eq!(Value::Object(o.raw.clone().unwrap()), want, "on write");
    let mut wire = serde_json::to_value(app.finish().unwrap()).unwrap();
    wire["raw"] = raw;
    let read: Observation = serde_json::from_value(wire).unwrap();
    assert_eq!(Value::Object(read.raw.unwrap()), want, "on read");
}

/// DSC-918, DSC-922 (T31.9a review; design sections 3.1, 5.2 and 5.6) — a `wren_app` record
/// claims no serial role, status, class or category.
#[test]
fn dsc_918_wren_app_claims_no_role_status_or_class() {
    let mut app = app_record();
    app.serials = vec![Serial {
        value: "PF1ABCDE".into(),
        rank: SerialRank::Identity,
        role: SerialRole::Stack,
    }];
    app.status = Status::Operational;
    app.ci_class = Some("switch".into());
    app.ci_category = Some(CiCategory::Node);
    let mut wire = serde_json::to_value(app.finish().unwrap()).unwrap();
    assert_eq!(wire["serials"][0]["role"], "unknown");
    assert!(wire.get("status").is_none());
    assert!(wire.get("ci_class").is_none() && wire.get("ci_category").is_none());
    wire["serials"][0]["role"] = json!("stack");
    wire["status"] = json!("OPERATIONAL");
    wire["ci_class"] = json!("switch");
    wire["ci_category"] = json!("node");
    let read: Observation = serde_json::from_value(wire).unwrap();
    assert_eq!(read.serials[0].role, SerialRole::Unknown);
    assert_eq!(read.serials[0].rank, SerialRank::Asset);
    assert_eq!(read.status, Status::Unknown);
    assert_eq!(read.ci_class, None);
    assert_eq!(read.ci_category, None);
}

/// DSC-918 (T31.9a review; design section 3.2) — a raw record is at most 16 KiB: past that the
/// largest fields that are not identity fields go first and `raw_truncated` is set, on write and
/// on read; a record under the cap is unchanged, and a capped record reads back to itself.
#[test]
fn dsc_918_raw_cap() {
    let mut o = Observation::new(
        SourceSystem::new("external_netbox").unwrap(),
        "c1/netbox",
        "netbox-sync",
        "dcim.device.42",
        1,
        0,
        Kind::Full,
    );
    let small = json!({"mac": "00:11:22:33:44:55", "serial": "ABC1234", "site": "home"});
    o.raw = small.as_object().cloned();
    let kept = o.clone().finish().unwrap();
    assert_eq!(
        Value::Object(kept.raw.unwrap()),
        small,
        "under the cap: unchanged"
    );

    let big = json!({
        "mac": "00:11:22:33:44:55",
        "serial": "ABC1234",
        "comments": "c".repeat(5_000_000),
        "notes": "n".repeat(20_000),
        "site": "home"
    });
    o.raw = big.as_object().cloned();
    let capped = o.clone().finish().unwrap();
    let raw = capped.raw.clone().unwrap();
    assert!(serde_json::to_vec(&raw).unwrap().len() <= record::RAW_MAX);
    assert_eq!(raw.get(record::RAW_TRUNCATED), Some(&Value::Bool(true)));
    assert_eq!(raw.get("mac"), big.get("mac"), "an identity field stays");
    assert_eq!(
        raw.get("serial"),
        big.get("serial"),
        "an identity field stays"
    );
    assert_eq!(raw.get("site"), big.get("site"), "a small field stays");
    assert!(!raw.contains_key("comments") && !raw.contains_key("notes"));
    // On read: the same rule; and a capped record reads back to itself.
    let mut wire = serde_json::to_value(&capped).unwrap();
    let again: Observation = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(again.raw, capped.raw);
    wire["raw"] = big;
    let read: Observation = serde_json::from_value(wire).unwrap();
    assert_eq!(read.raw, capped.raw);
    // Identity fields alone over the cap: they go too, largest first.
    o.raw = json!({"serial": "s".repeat(40_000), "mac": "00:11:22:33:44:55"})
        .as_object()
        .cloned();
    let raw = o.finish().unwrap().raw.unwrap();
    assert!(serde_json::to_vec(&raw).unwrap().len() <= record::RAW_MAX);
    assert!(!raw.contains_key("serial") && raw.contains_key("mac"));
}

/// DSC-918 (T31.9a review) — the `serial_refused` marker is never pushed out by other `attrs`,
/// and a marker that is not `true` is dropped.
#[test]
fn dsc_918_serial_refused_marker() {
    let mut o = Observation::new(
        SourceSystem::new("import").unwrap(),
        "c1/import-1",
        "node-a",
        "import-1|7",
        1,
        0,
        Kind::Full,
    );
    o.serials = vec![Serial {
        value: "NONE".into(),
        rank: SerialRank::Asset,
        role: SerialRole::Unknown,
    }];
    o.attrs = (0..25).map(|i| (format!("a{i:02}"), json!(i))).collect();
    let done = o.clone().finish().unwrap();
    assert_eq!(done.attrs.len(), record::MAX_ATTRS);
    assert_eq!(done.attrs.get("serial_refused"), Some(&Value::Bool(true)));
    let back: Observation = serde_json::from_value(serde_json::to_value(&done).unwrap()).unwrap();
    assert_eq!(back.attrs, done.attrs, "reads back to itself");
    o.serials.clear();
    o.attrs = BTreeMap::from([("serial_refused".to_owned(), json!("yes"))]);
    assert!(
        o.finish().unwrap().attrs.is_empty(),
        "a marker that is not true"
    );
}

/// DSC-918 (T31.9a review) — the envelope's identifiers are refused, not cut or stripped, when
/// they are too long or hold a control character, so two records never share an id by cutting;
/// a serial longer than 64 characters is refused, not cut.
#[test]
fn dsc_918_envelope_refused_not_cut() {
    let make = |instance: &str, collector: &str, id: &str| {
        Observation::new(
            SourceSystem::new("import").unwrap(),
            instance,
            collector,
            id,
            1,
            0,
            Kind::Full,
        )
        .finish()
    };
    assert!(make("c1/i", "node-a", &"r".repeat(record::RECORD_ID_MAX)).is_ok());
    assert!(make("c1/i", "node-a", &"r".repeat(record::RECORD_ID_MAX + 1)).is_err());
    assert!(make(&"i".repeat(record::INSTANCE_MAX + 1), "node-a", "r").is_err());
    assert!(make("c1/i", &"n".repeat(record::COLLECTOR_MAX + 1), "r").is_err());
    assert!(make("c1/i", "node-a", "re\u{1}c1\u{0}  ").is_err());
    assert!(make("c1/i", "node-a", " rec1").is_err());
    assert!(make("c1\u{0}/i", "node-a", "rec1").is_err());
    assert!(make("c1/i", "node\na", "rec1").is_err());
    // A parent's id and a stable key's value are identifiers too: dropped, never cut or
    // stripped (T31.9a closure check, ADR-1118 note (k)).
    let with = |parent: &str, key: &str| {
        let mut o = Observation::new(
            SourceSystem::new("import").unwrap(),
            "c1/i",
            "node-a",
            "rec1",
            1,
            0,
            Kind::Full,
        );
        o.parent = Some(Parent {
            source_record_id: parent.to_owned(),
            relation: Relation::ContainedIn,
        });
        o.stable_keys = vec![StableKey {
            kind: "uuid".into(),
            value: key.to_owned(),
        }];
        o.finish().unwrap()
    };
    let o = with(&"p".repeat(record::RECORD_ID_MAX), &"k".repeat(255));
    assert!(
        o.parent.is_some() && o.stable_keys.len() == 1,
        "at the limits"
    );
    for (parent, key) in [
        (
            format!("{}A", "p".repeat(255)),
            format!("{}A", "k".repeat(255)),
        ),
        ("re\u{1}c1\u{0}  ".to_owned(), "k\u{200b}ey".to_owned()),
        (" rec1".to_owned(), "key\n".to_owned()),
    ] {
        let o = with(&parent, &key);
        assert_eq!(o.parent, None, "{parent:?}");
        assert!(o.stable_keys.is_empty(), "{key:?}");
    }
    let long = "A1".repeat(33);
    assert_eq!(normalise_serial(&long), Err(SerialRefused::TooLong));
    assert_eq!(
        normalise_serial(&"A1".repeat(32)).as_deref(),
        Ok("A1".repeat(32).as_str())
    );
}

/// DSC-918 (T31.9a review) — a reader's refusal does not echo the sender's text whole.
#[test]
fn dsc_918_schema_refusal_is_clean() {
    let mut w = every_field();
    w["schema"] = json!(format!(
        "evil\n2026 level=ERROR forged\u{1b}[31m{}",
        "x".repeat(2_000_000)
    ));
    let e = serde_json::from_value::<Observation>(w)
        .unwrap_err()
        .to_string();
    assert!(!e.contains('\n') && !e.contains('\u{1b}'), "{e:?}");
    assert!(
        without_position(&e).len() <= record::ERROR_MAX,
        "{} bytes",
        e.len()
    );
    // serde's own messages quote the value whole: an unknown variant of `kind`, `ci_category` or
    // `parent.relation`, and a wrong type (T31.9a closure check, ADR-1118 note (k)); through
    // every way in.
    let evil = format!("evil\nforged\u{1b}[31m{}", "x".repeat(2_000_000));
    let cases: [(&str, Value); 4] = [
        ("kind", json!(evil)),
        ("ci_category", json!(evil)),
        (
            "parent",
            json!({"source_record_id": "p1", "relation": evil}),
        ),
        ("observed_at", json!("1\u{1b}2".repeat(4_000))),
    ];
    for (field, bad) in cases {
        let mut w = every_field();
        w[field] = bad;
        let text = serde_json::to_string(&w).unwrap();
        for e in [
            serde_json::from_value::<Observation>(w)
                .unwrap_err()
                .to_string(),
            serde_json::from_str::<Observation>(&text)
                .unwrap_err()
                .to_string(),
            serde_json::from_slice::<Observation>(text.as_bytes())
                .unwrap_err()
                .to_string(),
        ] {
            assert!(
                !e.contains('\n') && !e.contains('\u{1b}'),
                "{field}: {}",
                clean_text(&e, 200)
            );
            assert!(
                without_position(&e).len() <= record::ERROR_MAX,
                "{field}: {} bytes",
                e.len()
            );
        }
    }
}

/// An error text without the position `serde_json` adds (" at line N column M"), which is the
/// reader's, not the sender's.
fn without_position(e: &str) -> &str {
    let Some(i) = e.rfind(" at line ") else {
        return e;
    };
    let tail = &e[i + " at line ".len()..];
    let mut parts = tail.split(" column ");
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match (parts.next(), parts.next(), parts.next()) {
        (Some(l), Some(c), None) if all_digits(l) && all_digits(c) => &e[..i],
        _ => e,
    }
}

/// DSC-918, DSC-015 (T31.9a closure check; ADR-1118 note (l)) — reading a record keeps
/// `serde_json`'s error class: a syntax error is still a syntax error and input that ends early
/// is still end of input (a stream reader waits for more bytes on `is_eof()`), while a refused
/// record is a data error; every text stays clean and within `ERROR_MAX` plus the position.
#[test]
fn dsc_918_reader_error_class_kept() {
    use serde_json::error::Category;
    let valid = every_field().to_string();
    let mut evil = every_field();
    evil["kind"] = json!(format!("evil\nforged\u{1b}[31m{}", "x".repeat(100_000)));
    let evil = evil.to_string();
    let mut mismatch = every_field();
    mismatch["obs_id"] = json!("0".repeat(32));
    let mismatch = mismatch.to_string();
    let cut = &valid[..valid.len() / 2];
    let cases: [(&str, String, Category); 9] = [
        ("empty", String::new(), Category::Eof),
        ("open brace", "{".into(), Category::Eof),
        ("record cut short", cut.into(), Category::Eof),
        ("bad token", r#"{"schema": !}"#.into(), Category::Syntax),
        ("trailing", format!("{valid} x"), Category::Syntax),
        ("list cut short", format!("[{valid},"), Category::Eof),
        (
            "list with a bad token",
            format!("[{valid}, !]"),
            Category::Syntax,
        ),
        ("unknown kind", evil, Category::Data),
        ("obs_id mismatch", mismatch, Category::Data),
    ];
    for (name, text, want) in cases {
        let errors = if name.starts_with("list") {
            [
                serde_json::from_str::<Vec<Observation>>(&text).unwrap_err(),
                serde_json::from_slice::<Vec<Observation>>(text.as_bytes()).unwrap_err(),
                serde_json::from_reader::<_, Vec<Observation>>(text.as_bytes()).unwrap_err(),
            ]
        } else {
            [
                serde_json::from_str::<Observation>(&text).unwrap_err(),
                serde_json::from_slice::<Observation>(text.as_bytes()).unwrap_err(),
                serde_json::from_reader::<_, Observation>(text.as_bytes()).unwrap_err(),
            ]
        };
        for e in errors {
            assert_eq!(e.classify(), want, "{name}: {e}");
            let e = e.to_string();
            assert_eq!(clean_text(&e, usize::MAX), e, "{name}: clean");
            assert!(
                without_position(&e).len() <= record::ERROR_MAX,
                "{name}: {} bytes",
                e.len()
            );
        }
    }
}

/// DSC-918 (T31.9a review; design section 3.1) — `ingested_at` is set by the companion, never
/// taken from the sender.
#[test]
fn dsc_918_ingested_at_not_read() {
    let mut w = every_field();
    w["ingested_at"] = json!(9_999_999_999_999_i64);
    let o: Observation = serde_json::from_value(w).unwrap();
    assert_eq!(o.ingested_at, None);
}

/// DSC-918 (T31.9a review) — FQDN: a long input is refused before any work, an `xn--` label goes
/// through IDNA in the ASCII path too, and a hex last label is an address.
#[test]
fn dsc_918_fqdn_review_cases() {
    assert_eq!(normalise_fqdn("xn--a.com"), Err(FqdnRefused::Idna));
    assert_eq!(
        normalise_fqdn("XN--BCHER-KVA.example").as_deref(),
        Ok("xn--bcher-kva.example")
    );
    assert_eq!(normalise_fqdn("1.2.3.0x4"), Err(FqdnRefused::Address));
    assert_eq!(normalise_fqdn("host.0xff"), Err(FqdnRefused::Address));
    let huge = format!("{}.example", "ü".repeat(600));
    assert_eq!(normalise_fqdn(&huge), Err(FqdnRefused::TooLong));
    assert_eq!(
        normalise_fqdn(&format!("{}example", "a.".repeat(600))),
        Err(FqdnRefused::TooLong)
    );
}

/// DSC-918, DSC-015 (T31.9a review; ADR-1118 note (j)) — the bidirectional, zero-width and
/// line-separator characters are removed with the control characters.
#[test]
fn dsc_918_string_cleaning_format_characters() {
    assert_eq!(
        clean_text(
            "ad\u{202e}min\u{200b}\u{2028}\u{feff}\u{7}x\u{85}\u{61c}\u{200e}\u{2066}\u{2060}",
            255
        ),
        "adminx"
    );
    // The rest of the default-ignorable and format characters (T31.9a closure check, ADR-1118
    // note (k)): the soft hyphen, U+034F, the Hangul fillers, the Mongolian selectors, U+2061 to
    // U+206F, variation selectors, the interlinear annotation characters, the tags, and the
    // Arabic, Syriac, Kaithi and Egyptian format characters.
    let hidden: String = [
        '\u{ad}',
        '\u{34f}',
        '\u{600}',
        '\u{6dd}',
        '\u{70f}',
        '\u{890}',
        '\u{8e2}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180b}',
        '\u{180e}',
        '\u{2061}',
        '\u{2064}',
        '\u{206a}',
        '\u{206f}',
        '\u{3164}',
        '\u{fe0f}',
        '\u{ffa0}',
        '\u{fff9}',
        '\u{fffb}',
        '\u{110bd}',
        '\u{13430}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{e0001}',
        '\u{e0020}',
        '\u{e007f}',
        '\u{e0100}',
    ]
    .iter()
    .flat_map(|c| ['a', *c])
    .collect();
    assert_eq!(clean_text(&hidden, 1024), "a".repeat(29));
    assert!(
        Observation::new(
            SourceSystem::new("import").unwrap(),
            "c1/i",
            "node-a",
            "a\u{ad}b",
            1,
            0,
            Kind::Full,
        )
        .finish()
        .is_err(),
        "an id holding a hidden character is refused"
    );
    assert_eq!(clean_text("é漢😀ß-", 64), "é漢😀ß-", "visible text kept");
}

/// DSC-918, DSC-922 (T31.9a closure check; ADR-1118 note (k)) — a `wren_app` raw record that
/// meets the cap reads back to itself with its `raw_truncated` flag; the report's texts are cut
/// to the report's limits and cleaned, its identifiers dropped rather than cut; and a
/// `raw_truncated: true` the sender set is kept.
#[test]
fn dsc_918_wren_app_raw_cap_reads_back() {
    // The reviewer's probe: long strings in allow-listed fields.
    let mut app = app_record();
    app.raw = json!({
        "hostName": {"value": "h".repeat(10_000), "since": "2026-11-30T10:00:00Z"},
        "serial": {"value": "s".repeat(3_000)},
        "os": {"family": "f".repeat(9_000), "version": "v\u{1b}[31m\n11"},
        "appVersion": format!("1.0.0{}", "a".repeat(100))
    })
    .as_object()
    .cloned();
    let done = app.finish().unwrap();
    let raw = done.raw.clone().unwrap();
    assert_eq!(
        Value::Object(raw.clone()),
        json!({
            "hostName": {"since": "2026-11-30T10:00:00Z"},
            "serial": {},
            "os": {"family": "f".repeat(32), "version": "v[31m11"},
            "appVersion": format!("1.0.0{}", "a".repeat(27))
        }),
        "texts cut and cleaned, identifiers over their limits dropped"
    );
    let back: Observation = serde_json::from_value(serde_json::to_value(&done).unwrap()).unwrap();
    assert_eq!(back.raw, done.raw, "reads back to itself");
    let mut app = app_record();
    app.raw = json!({"hostName": {"value": "h".repeat(253)}, "serial": {"value": "PF1\nABCDE"}})
        .as_object()
        .cloned();
    let raw = app.finish().unwrap().raw.unwrap();
    assert_eq!(
        Value::Object(raw),
        json!({"hostName": {"value": "h".repeat(253)}, "serial": {}}),
        "an identifier at its limit kept, an unclean one dropped"
    );

    // Over the cap after the allow-list: the adapters go, the flag is set and survives.
    let adapter = json!({
        "mac": {"value": "001122334455", "since": "2026-11-30T10:00:00Z", "randomised": false},
        "addresses": (0..16)
            .map(|i| json!({"address": format!("2001:db8::{i:x}"), "prefixLength": 64,
                            "since": "2026-11-30T10:00:00Z"}))
            .collect::<Vec<_>>()
    });
    let mut app = app_record();
    app.raw = json!({
        "hostName": {"value": "laptop"},
        "appVersion": "1.0.0",
        "adapters": vec![adapter; 16]
    })
    .as_object()
    .cloned();
    let done = app.finish().unwrap();
    let raw = done.raw.clone().unwrap();
    assert!(serde_json::to_vec(&raw).unwrap().len() <= record::RAW_MAX);
    assert_eq!(raw.get(record::RAW_TRUNCATED), Some(&Value::Bool(true)));
    assert!(!raw.contains_key("adapters"));
    let back: Observation = serde_json::from_value(serde_json::to_value(&done).unwrap()).unwrap();
    assert_eq!(back.raw, done.raw, "the flag survives a re-read");

    // A flag the sender set, exactly `true`, is kept; any other value is dropped.
    let mut app = app_record();
    app.raw = json!({"appVersion": "1.0.0", "raw_truncated": true})
        .as_object()
        .cloned();
    let raw = app.clone().finish().unwrap().raw.unwrap();
    assert_eq!(raw.get(record::RAW_TRUNCATED), Some(&Value::Bool(true)));
    app.raw = json!({"appVersion": "1.0.0", "raw_truncated": "yes"})
        .as_object()
        .cloned();
    assert!(
        !app.finish()
            .unwrap()
            .raw
            .unwrap()
            .contains_key(record::RAW_TRUNCATED)
    );

    // The `since`, MAC and address rules (T31.9a closure check, ADR-1118 note (l)): a `since`
    // over 64 bytes is cut, a MAC value over 17 bytes and an address over 64 bytes or holding a
    // control character are dropped.
    let mut app = app_record();
    app.raw = json!({"adapters": [{
        "mac": {"value": "0".repeat(18), "since": format!("2026-11-30T10:00:00Z{}", "9".repeat(60))},
        "addresses": [
            {"address": "2001:db8::1", "since": "2026-11-30T10:00:00Z"},
            {"address": format!("2001:db8::{}", "1".repeat(60))},
            {"address": "2001:db8::\n2"},
            {"address": "a".repeat(64), "prefixLength": 64}
        ]
    }]})
    .as_object()
    .cloned();
    let raw = app.finish().unwrap().raw.unwrap();
    assert_eq!(
        Value::Object(raw),
        json!({"adapters": [{
            "mac": {"since": format!("2026-11-30T10:00:00Z{}", "9".repeat(44))},
            "addresses": [
                {"address": "2001:db8::1", "since": "2026-11-30T10:00:00Z"},
                {},
                {},
                {"address": "a".repeat(64), "prefixLength": 64}
            ]
        }]}),
        "a long since cut to 64 bytes; a long MAC, a long address and an unclean one dropped"
    );
}

/// DSC-922, DSC-015 (T31.9a closure check; ADR-1118 note (l)) — the report's limits that
/// `docs/design/device-link.md` gives in characters are counted in characters (Unicode scalar
/// values after NFC), not bytes: multi-byte text at the limit is kept whole, text over it is cut
/// (`appVersion`, `os.version`) or dropped (`hostName.value`, `serial.value`) at the character
/// limit, and an identifier that is not in NFC is dropped rather than changed.
#[test]
fn dsc_922_wren_app_raw_limits_in_characters() {
    let raw_of = |raw: Value| {
        let mut app = app_record();
        app.raw = raw.as_object().cloned();
        let done = app.finish().unwrap();
        let back: Observation =
            serde_json::from_str(&serde_json::to_string(&done).unwrap()).unwrap();
        assert_eq!(back.raw, done.raw, "reads back to itself");
        Value::Object(done.raw.unwrap())
    };
    // At the limit, in two-, three- and four-byte characters: kept whole.
    let host = "é".repeat(200);
    let host_max = "ß".repeat(253);
    let serial = "漢".repeat(64);
    let app_version = "漢".repeat(32);
    let os_version = "😀".repeat(64);
    assert_eq!(
        raw_of(json!({
            "hostName": {"value": host},
            "serial": {"value": serial},
            "appVersion": app_version,
            "os": {"version": os_version}
        })),
        json!({
            "hostName": {"value": host},
            "serial": {"value": serial},
            "appVersion": app_version,
            "os": {"version": os_version}
        }),
        "a host name of 200 two-byte characters, and each field at its limit, kept"
    );
    assert_eq!(
        raw_of(json!({"hostName": {"value": host_max}})),
        json!({"hostName": {"value": host_max}}),
        "a host name of 253 two-byte characters kept"
    );
    // Over the limit: cut to it in characters, or dropped.
    assert_eq!(
        raw_of(json!({
            "hostName": {"value": "é".repeat(254)},
            "serial": {"value": "漢".repeat(65)},
            "appVersion": "漢".repeat(40),
            "os": {"version": "😀".repeat(70)}
        })),
        json!({
            "hostName": {},
            "serial": {},
            "appVersion": "漢".repeat(32),
            "os": {"version": "😀".repeat(64)}
        }),
        "cut to 32 and 64 characters, identifiers over their limits dropped"
    );
    // Counted after NFC: 32 decomposed `é` are 32 characters, written in NFC; a host name not in
    // NFC is dropped, not changed.
    assert_eq!(
        raw_of(json!({
            "appVersion": "e\u{301}".repeat(40),
            "hostName": {"value": "e\u{301}".repeat(10)}
        })),
        json!({"appVersion": "é".repeat(32), "hostName": {}}),
        "NFC before counting; an identifier not in NFC dropped"
    );
    // The byte ceiling is only a safety bound: four-byte characters at the limit do not meet it.
    assert_eq!(
        safe_string::clean_text_chars(&"😀".repeat(64), 64),
        "😀".repeat(64)
    );
    assert!(safe_string::is_clean_within_chars(&"😀".repeat(64), 64));
    assert!(!safe_string::is_clean_within_chars(&"😀".repeat(65), 64));
    assert!(!safe_string::is_clean_within_chars(" a", 64));
    assert!(!safe_string::is_clean_within_chars("a\u{200b}", 64));
    assert_eq!(
        safe_string::clean_text_chars("a\u{1b}\u{200b}é\n ", 64),
        "aé"
    );
}

/// A small deterministic generator (xorshift64*), so the property test needs no new dependency
/// and fails the same way on every run.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn usize_below(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
    fn int(&mut self) -> i64 {
        i64::from_ne_bytes(self.next().to_ne_bytes())
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize_below(items.len())]
    }
    /// A string of hostile and ordinary characters, now and then long.
    fn text(&mut self) -> String {
        const CHARS: &[char] = &[
            'a',
            'Z',
            '0',
            '9',
            '-',
            '_',
            '.',
            ':',
            ' ',
            'é',
            'ß',
            '漢',
            '😀',
            '\n',
            '\t',
            '\0',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0041}',
            '\u{3164}',
            '\u{fff9}',
            '"',
            '\\',
        ];
        let len = match self.below(10) {
            0 => self.usize_below(20_000),
            1 => 250 + self.usize_below(10),
            _ => self.usize_below(40),
        };
        (0..len).map(|_| *self.pick(CHARS)).collect()
    }
    fn opt_text(&mut self) -> Option<String> {
        self.chance(60).then(|| self.text())
    }
    /// A JSON scalar or a small nested value.
    fn value(&mut self, depth: u32) -> Value {
        match self.below(if depth == 0 { 6 } else { 8 }) {
            0 => Value::Null,
            1 => json!(self.chance(50)),
            2 => json!(self.int()),
            3 => json!(f64::from_bits(self.next() & 0x7fef_ffff_ffff_ffff)),
            4 => json!(f64::from(u32::try_from(self.below(1 << 20)).unwrap()) / 7.0),
            5 => Value::String(self.text()),
            6 => Value::Array(
                (0..self.usize_below(20))
                    .map(|_| self.value(depth - 1))
                    .collect(),
            ),
            _ => Value::Object(
                (0..self.usize_below(10))
                    .map(|_| (self.text(), self.value(depth - 1)))
                    .collect(),
            ),
        }
    }
    /// A raw record: the report's shape now and then (any source may send it), with hostile
    /// values, extra keys and sizes on both sides of the cap.
    fn raw(&mut self) -> Map<String, Value> {
        const KEYS: &[&str] = &[
            "hostName",
            "os",
            "serial",
            "appVersion",
            "adapters",
            "raw_truncated",
            "resolvers",
            "mac",
            "name",
            "comments",
        ];
        let mut m = Map::new();
        for _ in 0..self.usize_below(12) {
            let key = if self.chance(70) {
                (*self.pick(KEYS)).to_owned()
            } else {
                self.text()
            };
            let v = match key.as_str() {
                "hostName" | "serial" => json!({"value": self.text(), "since": self.text()}),
                "os" => json!({"family": self.text(), "version": self.value(1)}),
                "appVersion" => Value::String(self.text()),
                "raw_truncated" => self.value(0),
                "adapters" => Value::Array(
                    (0..self.usize_below(20))
                        .map(|_| {
                            json!({
                                "mac": {"value": self.text(), "since": self.text(),
                                        "randomised": self.value(0), "x": self.value(1)},
                                "addresses": (0..self.usize_below(20))
                                    .map(|_| json!({"address": self.text(),
                                                    "prefixLength": self.value(0),
                                                    "since": self.text()}))
                                    .collect::<Vec<_>>(),
                                "name": self.text()
                            })
                        })
                        .collect(),
                ),
                _ => self.value(2),
            };
            m.insert(key, v);
        }
        m
    }
    /// A clean text of `len` characters drawn from ASCII, two-byte, three-byte, four-byte and
    /// decomposed characters (each decomposed pair is one character in NFC).
    fn clean_text_of(&mut self, len: usize) -> String {
        const PARTS: &[&str] = &["a", "Z", "7", "-", ".", "é", "ß", "漢", "😀", "e\u{301}"];
        (0..len).map(|_| *self.pick(PARTS)).collect()
    }
    /// A `wren_app` report as the app sends it: clean values, long allow-listed strings near and
    /// over their limits, up to 16 adapters of up to 16 addresses each (over the 16 KiB cap when
    /// most are there), and `raw_truncated` absent, `true` or another value (T31.9a closure
    /// check, ADR-1118 note (l)).
    fn report_raw(&mut self) -> Map<String, Value> {
        let since = "2026-11-30T10:00:00Z";
        let host_len = 240 + self.usize_below(30);
        let os_len = 50 + self.usize_below(30);
        let app_len = 25 + self.usize_below(15);
        let serial_len = 50 + self.usize_below(30);
        let mut m = json!({
            "hostName": {"value": self.clean_text_of(host_len), "since": since},
            "os": {"family": "windows", "version": self.clean_text_of(os_len)},
            "appVersion": format!("1.{}", self.clean_text_of(app_len)),
            "serial": {"value": self.clean_text_of(serial_len), "since": since},
            "resolvers": [{"address": "192.0.2.1", "source": "dhcp"}]
        })
        .as_object()
        .cloned()
        .unwrap();
        // Most reports near the full 16 by 16 (over the cap), the rest of any size.
        let full = self.chance(70);
        let adapters = if full {
            14 + self.usize_below(3)
        } else {
            self.usize_below(17)
        };
        let adapters: Vec<Value> = (0..adapters)
            .map(|a| {
                let b = self.next().to_be_bytes();
                let randomised = self.chance(50);
                let count = if full {
                    13 + self.usize_below(4)
                } else {
                    self.usize_below(17)
                };
                let addresses: Vec<Value> = (0..count)
                    .map(|i| {
                        json!({"address": format!("2001:db8:{a:x}::{i:x}"),
                               "prefixLength": 64, "since": since})
                    })
                    .collect();
                json!({
                    "name": format!("en{a}"),
                    "kind": "ethernet",
                    "mac": {"value": format!("{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                                             b[0], b[1], b[2], b[3], b[4], b[5]),
                            "since": since, "randomised": randomised},
                    "addresses": addresses
                })
            })
            .collect();
        m.insert("adapters".into(), Value::Array(adapters));
        match self.below(4) {
            0 => {}
            1 => {
                m.insert(record::RAW_TRUNCATED.into(), json!(true));
            }
            _ => {
                let v = self
                    .pick(&[json!(false), json!("true"), json!(1), Value::Null])
                    .clone();
                m.insert(record::RAW_TRUNCATED.into(), v);
            }
        }
        m
    }
}

/// One generated record as a producer would build it, before `finish()`.
#[allow(clippy::too_many_lines)] // one record, every field
fn generated(g: &mut Gen) -> Observation {
    let source = *g.pick(&[
        "wren_app",
        "unifi",
        "snmp",
        "lease",
        "import",
        "external_netbox",
    ]);
    let kind = *g.pick(&[Kind::Full, Kind::Full, Kind::Seen, Kind::Gone]);
    let id = |g: &mut Gen, prefix: &str| {
        if g.chance(95) {
            format!("{prefix}-{}", g.below(1000))
        } else {
            g.text()
        }
    };
    let instance = id(g, "c1/i");
    let collector = id(g, "node");
    let record_id = id(g, "rec");
    let mut o = Observation::new(
        SourceSystem::new(source).unwrap(),
        &instance,
        &collector,
        &record_id,
        g.int(),
        g.int(),
        kind,
    );
    o.ingested_at = g.chance(20).then(|| g.int());
    o.location = g
        .chance(30)
        .then(|| (*g.pick(&["home", "lab-2", "Bad Slug"])).to_owned());
    o.ci_category = g
        .chance(30)
        .then(|| *g.pick(&[CiCategory::Device, CiCategory::Node]));
    o.ci_class = g.opt_text();
    o.name = g.opt_text();
    o.name_kind = g.chance(50).then(|| {
        g.pick(&[
            NameKind::Mdns,
            NameKind::DeviceReport,
            NameKind::Unknown("future_kind".into()),
            NameKind::Unknown("Not A Token".into()),
        ])
        .clone()
    });
    o.serials = (0..g.usize_below(5))
        .map(|_| Serial {
            value: if g.chance(50) {
                format!("PF{}X", g.below(1_000_000))
            } else {
                g.text()
            },
            rank: *g.pick(&[SerialRank::Identity, SerialRank::Asset]),
            role: *g.pick(&[SerialRole::Chassis, SerialRole::Unknown]),
        })
        .collect();
    o.stack_id = g.opt_text();
    o.macs = (0..g.usize_below(4))
        .map(|_| {
            let b = g.next().to_be_bytes();
            Mac([b[0], b[1], b[2], b[3], b[4], b[5]])
        })
        .collect();
    o.addresses = (0..g.usize_below(4))
        .map(|_| Address {
            ip: if g.chance(50) {
                std::net::IpAddr::from(u32::try_from(g.below(1 << 32)).unwrap().to_be_bytes())
            } else {
                std::net::IpAddr::from(u128::from(g.next()).to_be_bytes())
            },
            class: u8::try_from(g.below(8)).unwrap(),
        })
        .collect();
    o.fqdn = g.chance(50).then(|| {
        if g.chance(50) {
            (*g.pick(&[
                "Host.Example.NET.",
                "xn--bcher-kva.example",
                "bücher.example",
            ]))
            .to_owned()
        } else {
            g.text()
        }
    });
    for f in [
        &mut o.manufacturer,
        &mut o.model,
        &mut o.device_type,
        &mut o.os_name,
        &mut o.os_version,
        &mut o.firmware,
        &mut o.assigned_to,
        &mut o.used_by,
        &mut o.port,
    ] {
        *f = g.opt_text();
    }
    o.cpu_count = g.chance(50).then(|| u32::try_from(g.below(256)).unwrap());
    o.ram_mib = g.chance(50).then(|| g.next());
    o.disk_gib = g.chance(50).then(|| g.next());
    o.status = *g.pick(&[Status::Operational, Status::NonOperational, Status::Unknown]);
    o.last_seen = g.chance(50).then(|| g.int());
    o.disconnected_at = g.chance(50).then(|| g.int());
    o.parent = g.chance(40).then(|| Parent {
        source_record_id: id(g, "parent"),
        relation: *g.pick(&[Relation::ContainedIn, Relation::ConnectedTo]),
    });
    o.stable_keys = (0..g.usize_below(4))
        .map(|_| StableKey {
            kind: (*g.pick(&["snmp_agent", "Bad Kind", "uuid"])).to_owned(),
            value: id(g, "key"),
        })
        .collect();
    o.attrs = (0..g.usize_below(30))
        .map(|_| {
            let k = if g.chance(80) {
                format!("a{}", g.below(40))
            } else {
                (*g.pick(&["serial_refused", "app_version", "Bad Key"])).to_owned()
            };
            (k, g.value(2))
        })
        .collect();
    o.raw = if source == "wren_app" && g.chance(60) {
        Some(g.report_raw())
    } else {
        g.chance(70).then(|| g.raw())
    };
    o
}

/// DSC-918, DSC-922, DSC-015 (T31.9a closure check; ADR-1118 note (k)) — property: every record a
/// producer's `finish()` accepts, written, read and written again, gives the same bytes and the
/// same record, and its raw record is within the cap. `ingested_at` is the one field a reader
/// does not take (the companion sets it, note (j)(7)), so it is compared cleared.
#[test]
fn dsc_918_write_read_write_is_a_fixed_point() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut accepted = 0;
    // Accepted `wren_app` records the cap marked, whose sender set no `raw_truncated: true`.
    let mut capped_wren_app = 0;
    let mut wren_app = 0;
    for case in 0..3_000 {
        let generated = generated(&mut g);
        let flag = |r: &Option<Map<String, Value>>| {
            r.as_ref().and_then(|r| r.get(record::RAW_TRUNCATED)) == Some(&Value::Bool(true))
        };
        let sender_flag = flag(&generated.raw);
        let Ok(mut first) = generated.finish() else {
            continue;
        };
        first.ingested_at = None;
        accepted += 1;
        if first.source_system.is_wren_app() {
            wren_app += 1;
            if !sender_flag && flag(&first.raw) {
                capped_wren_app += 1;
            }
        }
        let w1 = serde_json::to_vec(&first).unwrap();
        let read: Observation = serde_json::from_slice(&w1)
            .unwrap_or_else(|e| panic!("case {case}: an accepted record is refused on read: {e}"));
        let w2 = serde_json::to_vec(&read).unwrap();
        assert!(
            w1 == w2,
            "case {case}: not a fixed point\n{}\n{}",
            String::from_utf8_lossy(&w1),
            String::from_utf8_lossy(&w2)
        );
        assert_eq!(read, first, "case {case}");
        if let Some(raw) = &read.raw {
            assert!(serde_json::to_vec(raw).unwrap().len() <= record::RAW_MAX);
        }
    }
    assert!(accepted > 2_000, "{accepted} records accepted");
    assert!(
        capped_wren_app >= 50,
        "{capped_wren_app} accepted wren_app records capped by the cap itself (of {wren_app})"
    );
}
