// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a) — the normalisation tables, `obs_id`, and the record's round trip.

use std::collections::BTreeMap;

use serde_json::{Value, json};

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
    }
    let cases: &[(&str, Result<&str, SerialRefused>)] = &[
        ("To Be Filled By O.E.M.", Err(SerialRefused::Placeholder)),
        ("N/A", Err(SerialRefused::TooShort)),
        ("none", Err(SerialRefused::Placeholder)),
        // Only `DEFAULT` is on the list, not `DEFAULTSTRING`: the list is data, not a guess.
        ("Default string", Ok("DEFAULTSTRING")),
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
        let mac = format!("{p}42");
        assert_eq!(
            Mac::normalise(&mac),
            Err(MacRefused::VirtualRouter),
            "{mac}"
        );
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
    // Read back: the same record, and written again: the same JSON.
    let back: Observation = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(serde_json::to_value(&back).unwrap(), v);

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
    let read: Observation = serde_json::from_value(wire).unwrap();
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

/// DSC-918 — the limits of section 3.1 hold on a record that exceeds them.
#[test]
fn dsc_918_limits() {
    let mut o = Observation::new(
        SourceSystem::new("import").unwrap(),
        &"i".repeat(300),
        "node-a",
        &"r".repeat(400),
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
    assert_eq!(o.source_instance.len(), record::INSTANCE_MAX);
    assert_eq!(o.source_record_id.len(), record::RECORD_ID_MAX);
    assert_eq!(o.macs.len(), record::MAX_MACS);
    assert_eq!(o.serials.len(), record::MAX_SERIALS);
    assert_eq!(o.addresses.len(), record::MAX_ADDRESSES);
    assert_eq!(o.stable_keys.len(), record::MAX_STABLE_KEYS);
    assert_eq!(o.attrs.len(), record::MAX_ATTRS);
    assert_eq!(o.name.as_ref().unwrap().len(), 255);
    assert_eq!(o.model.as_ref().unwrap().len(), record::FIELD_MAX);
}
