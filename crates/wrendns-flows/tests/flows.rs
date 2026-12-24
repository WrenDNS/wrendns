// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, NFR-001, ADR-102 (T48.1, ADR-1169) — unit and end-to-end tests for the
//! `NetFlow` v9 / IPFIX decoder, privacy aggregator, SQLite store, and standalone worker process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::assert_is_empty)]

use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};

use wrendns_flows::Decoder;
use wrendns_flows::aggregate::{Aggregator, ConvAgg, ConvKey, DEFAULT_MAX_CONVERSATIONS};
use wrendns_flows::capture::{
    self, CaptureConfig, CaptureProtocol, build_ipfix_sampling_options_packet,
    build_ipfix_template_packet, build_v9_sampling_options_packet, build_v9_template_packet,
};
use wrendns_flows::model::{DecodeError, FlowRecord, FlowVersion, PrivacyError, PrivacyLevel};
use wrendns_flows::store::{
    DEVICE_DEST_HOUR_RETENTION_HOURS, DEVICE_HOUR_RETENTION_HOURS, DEVICE_MINUTE_RETENTION_MINS,
    FlowStore, NETWORK_HOUR_RETENTION_HOURS,
};
use wrendns_flows::template::{MAX_TOTAL_TEMPLATES, Template, TemplateCache, TemplateKey};

const EXP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
const BASE_TS: u64 = 1_760_000_040;

#[test]
fn dsc_001_t48_1_netflow_v9_templates_and_data_v4_v6() {
    let mut dec = Decoder::new();
    let cfg = CaptureConfig {
        protocol: CaptureProtocol::NetFlowV9,
        total_flows: 100,
        devices: 8,
        remote_hosts: 32,
        flows_per_packet: 10,
        sampling_rate: 1,
        ipv6_pct: 40,
        start_ts: BASE_TS,
        seed: 42,
    };
    let packets = capture::generate_packets(&cfg);
    assert!(packets.len() >= 11);

    // Data before template increments unknown_template_sets without error.
    let mut pre_flows = Vec::new();
    let unknown_outcome = dec
        .decode_packet(EXP, &packets[1].bytes, BASE_TS, |f| pre_flows.push(f))
        .unwrap();
    assert_eq!(unknown_outcome.unknown_template_sets, 1);
    assert!(pre_flows.is_empty());

    // Now feed template + all data packets.
    let mut flows = Vec::new();
    for pkt in &packets {
        dec.decode_packet(EXP, &pkt.bytes, BASE_TS, |f| flows.push(f))
            .unwrap();
    }
    assert_eq!(flows.len(), 100);
    assert!(
        flows
            .iter()
            .any(|f| f.src_ip.is_ipv4() && f.dst_ip.is_ipv4())
    );
    assert!(
        flows
            .iter()
            .any(|f| f.src_ip.is_ipv6() && f.dst_ip.is_ipv6())
    );
    assert!(
        flows
            .iter()
            .all(|f| f.version == FlowVersion::NetFlowV9 && !f.estimated)
    );
    assert_eq!(dec.template_count(), 2);
}

#[test]
fn dsc_001_t48_1_ipfix_templates_withdrawal_enterprise_varlen() {
    let mut dec = Decoder::new();

    // Build an IPFIX template (id 300) containing:
    // - standard sourceIPv4Address (8, len 4)
    // - standard destinationIPv4Address (12, len 4)
    // - enterprise-specific IE (0x8000 | 100, len 4, enterprise 42424) -> skipped
    // - variable-length standard unknown IE (129, len 0xFFFF) -> skipped via RFC 7011 §7
    // - octetDeltaCount (1, len 8)
    // - packetDeltaCount (2, len 4)
    let mut tpl_body = Vec::new();
    tpl_body.extend_from_slice(&300u16.to_be_bytes());
    tpl_body.extend_from_slice(&6u16.to_be_bytes());
    tpl_body.extend_from_slice(&8u16.to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    tpl_body.extend_from_slice(&12u16.to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    tpl_body.extend_from_slice(&(0x8000u16 | 0x0064).to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    tpl_body.extend_from_slice(&42_424u32.to_be_bytes());
    tpl_body.extend_from_slice(&129u16.to_be_bytes());
    tpl_body.extend_from_slice(&0xFFFFu16.to_be_bytes());
    tpl_body.extend_from_slice(&1u16.to_be_bytes());
    tpl_body.extend_from_slice(&8u16.to_be_bytes());
    tpl_body.extend_from_slice(&2u16.to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());

    let tpl_pkt = wrap_ipfix_set(2, &tpl_body);
    let out = dec.decode_packet(EXP, &tpl_pkt, BASE_TS, |_| {}).unwrap();
    assert_eq!(out.template_records, 1);

    // Record 1: short varlen (< 255): 3 bytes.
    // Record 2: extended varlen (255 + u16 be len): 260 bytes.
    let mut data_body = Vec::new();
    data_body.extend_from_slice(&Ipv4Addr::new(10, 10, 1, 5).octets());
    data_body.extend_from_slice(&Ipv4Addr::new(192, 0, 2, 10).octets());
    data_body.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // enterprise IE
    data_body.push(3);
    data_body.extend_from_slice(b"abc");
    data_body.extend_from_slice(&1_500u64.to_be_bytes());
    data_body.extend_from_slice(&10u32.to_be_bytes());

    data_body.extend_from_slice(&Ipv4Addr::new(10, 10, 1, 6).octets());
    data_body.extend_from_slice(&Ipv4Addr::new(198, 51, 100, 20).octets());
    data_body.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    data_body.push(255);
    data_body.extend_from_slice(&260u16.to_be_bytes());
    data_body.extend_from_slice(&vec![0x5Au8; 260]);
    data_body.extend_from_slice(&4_200u64.to_be_bytes());
    data_body.extend_from_slice(&25u32.to_be_bytes());

    let data_pkt = wrap_ipfix_set(300, &data_body);
    let mut flows = Vec::new();
    dec.decode_packet(EXP, &data_pkt, BASE_TS, |f| flows.push(f))
        .unwrap();
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].src_ip, IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)));
    assert_eq!(flows[0].dst_ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    assert_eq!(flows[0].bytes, 1_500);
    assert_eq!(flows[0].packets, 10);
    assert_eq!(flows[1].src_ip, IpAddr::V4(Ipv4Addr::new(10, 10, 1, 6)));
    assert_eq!(flows[1].dst_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)));
    assert_eq!(flows[1].bytes, 4_200);
    assert_eq!(flows[1].packets, 25);

    // RFC 7011 §8.1 template withdrawal (field_count == 0).
    let mut withdraw_body = Vec::new();
    withdraw_body.extend_from_slice(&300u16.to_be_bytes());
    withdraw_body.extend_from_slice(&0u16.to_be_bytes());
    let withdraw_pkt = wrap_ipfix_set(2, &withdraw_body);
    let w_out = dec
        .decode_packet(EXP, &withdraw_pkt, BASE_TS, |_| {})
        .unwrap();
    assert_eq!(w_out.templates_withdrawn, 1);
    assert_eq!(dec.template_count(), 0);

    // Subsequent data packet now sees unknown template.
    let after = dec.decode_packet(EXP, &data_pkt, BASE_TS, |_| {}).unwrap();
    assert_eq!(after.unknown_template_sets, 1);
    assert_eq!(after.flow_records, 0);
}

#[test]
fn dsc_001_t48_1_sampling_options_scale_and_mark_estimated() {
    // NetFlow v9 sampling 1:100.
    let mut dec_v9 = Decoder::new();
    let v9_cfg = CaptureConfig {
        protocol: CaptureProtocol::NetFlowV9,
        total_flows: 5,
        devices: 2,
        remote_hosts: 4,
        flows_per_packet: 5,
        sampling_rate: 100,
        ipv6_pct: 0,
        start_ts: BASE_TS,
        seed: 7,
    };
    let v9_pkts = capture::generate_packets(&v9_cfg);
    let mut v9_flows = Vec::new();
    for pkt in &v9_pkts {
        dec_v9
            .decode_packet(EXP, &pkt.bytes, BASE_TS, |f| v9_flows.push(f))
            .unwrap();
    }
    assert_eq!(v9_flows.len(), 5);
    assert!(
        v9_flows
            .iter()
            .all(|f| f.estimated && f.sampling_rate == 100)
    );
    assert!(
        v9_flows
            .iter()
            .all(|f| f.bytes % 100 == 0 && f.packets % 100 == 0)
    );

    // Confirm raw (unsampled) bytes * 100 == sampled bytes using same seed.
    let mut raw_dec = Decoder::new();
    let raw_cfg = CaptureConfig {
        sampling_rate: 1,
        ..v9_cfg
    };
    let raw_pkts = capture::generate_packets(&raw_cfg);
    let mut raw_flows = Vec::new();
    for pkt in &raw_pkts {
        raw_dec
            .decode_packet(EXP, &pkt.bytes, BASE_TS, |f| raw_flows.push(f))
            .unwrap();
    }
    assert_eq!(v9_flows[0].bytes, raw_flows[0].bytes * 100);
    assert_eq!(v9_flows[0].packets, raw_flows[0].packets * 100);
    assert!(!raw_flows[0].estimated);

    // IPFIX sampling 1:50.
    let mut dec_ipfix = Decoder::new();
    let ipfix_cfg = CaptureConfig {
        protocol: CaptureProtocol::Ipfix,
        sampling_rate: 50,
        ..v9_cfg
    };
    let ipfix_pkts = capture::generate_packets(&ipfix_cfg);
    let mut ipfix_flows = Vec::new();
    for pkt in &ipfix_pkts {
        dec_ipfix
            .decode_packet(EXP, &pkt.bytes, BASE_TS, |f| ipfix_flows.push(f))
            .unwrap();
    }
    assert_eq!(ipfix_flows.len(), 5);
    assert!(
        ipfix_flows
            .iter()
            .all(|f| f.estimated && f.sampling_rate == 50)
    );

    // Direct smoke check of standalone options builders.
    assert!(!build_v9_sampling_options_packet(1, BASE_TS, 10).is_empty());
    assert!(!build_ipfix_sampling_options_packet(1, BASE_TS, 10).is_empty());
    assert!(!build_v9_template_packet(1, BASE_TS).is_empty());
    assert!(!build_ipfix_template_packet(1, BASE_TS).is_empty());
}

#[test]
fn dsc_001_t48_1_malformed_and_truncated_packets_never_panic() {
    let mut dec = Decoder::new();

    assert_eq!(
        dec.decode_packet(EXP, &[], BASE_TS, |_| {}),
        Err(DecodeError::PacketTooShort)
    );
    assert_eq!(
        dec.decode_packet(EXP, &[0, 9, 0], BASE_TS, |_| {}),
        Err(DecodeError::PacketTooShort)
    );
    assert_eq!(
        dec.decode_packet(
            EXP,
            &[0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            BASE_TS,
            |_| {}
        ),
        Err(DecodeError::UnsupportedVersion(5))
    );

    // IPFIX length larger than buffer.
    let mut bad_ipfix = vec![0u8; 20];
    bad_ipfix[0..2].copy_from_slice(&10u16.to_be_bytes());
    bad_ipfix[2..4].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(
        dec.decode_packet(EXP, &bad_ipfix, BASE_TS, |_| {}),
        Err(DecodeError::InvalidLength)
    );

    // NetFlow v9 FlowSet with length < 4 and length past EOF.
    let mut bad_v9 = vec![0u8; 24];
    bad_v9[0..2].copy_from_slice(&9u16.to_be_bytes());
    bad_v9[20..22].copy_from_slice(&0u16.to_be_bytes());
    bad_v9[22..24].copy_from_slice(&2u16.to_be_bytes());
    let o1 = dec.decode_packet(EXP, &bad_v9, BASE_TS, |_| {}).unwrap();
    assert_eq!(o1.truncated_sets, 1);

    bad_v9[22..24].copy_from_slice(&500u16.to_be_bytes());
    let o2 = dec.decode_packet(EXP, &bad_v9, BASE_TS, |_| {}).unwrap();
    assert_eq!(o2.truncated_sets, 1);

    // Template cache eviction cap across > MAX_TOTAL_TEMPLATES entries.
    let mut cache = TemplateCache::new();
    let mut evicted = 0u64;
    for i in 0..(MAX_TOTAL_TEMPLATES + 50) {
        let exp = IpAddr::V4(Ipv4Addr::new(
            10,
            20,
            u8::try_from((i / 250) % 40).unwrap(),
            u8::try_from(1 + (i % 250)).unwrap(),
        ));
        let key = TemplateKey {
            exporter: exp,
            version: FlowVersion::Ipfix,
            domain_id: 1,
            template_id: u16::try_from(256 + (i % 200)).unwrap(),
        };
        evicted += cache.insert(
            key,
            Template::new(false, 0, Vec::new(), BASE_TS + i as u64),
            BASE_TS + i as u64,
        );
    }
    assert!(cache.len() <= MAX_TOTAL_TEMPLATES);
    assert!(evicted > 0);
}

#[test]
fn dsc_001_t48_1_privacy_levels_0_1_2_and_3_refusal() {
    assert_eq!(PrivacyLevel::from_u8(3), Err(PrivacyError::RefusedAtLevel3));
    assert_eq!(PrivacyLevel::from_u8(4), Err(PrivacyError::InvalidLevel(4)));

    let flow = FlowRecord {
        exporter: EXP,
        version: FlowVersion::Ipfix,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 42)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
        src_port: 54321,
        dst_port: 443,
        proto: 6,
        bytes: 1_200,
        packets: 8,
        sampling_rate: 1,
        estimated: false,
        timestamp_secs: BASE_TS,
        direction_egress: Some(true),
    };
    let hash_key = [7u8; 32];
    let now_min = u32::try_from(BASE_TS / 60).unwrap();

    // Level 0 keeps raw device IP and destination address.
    let mut a0 = Aggregator::new(PrivacyLevel::Level0, hash_key, 100);
    a0.ingest(&flow);
    let b0 = a0.drain_flush_batch(10);
    assert_eq!(b0.device_minute.len(), 1);
    assert_eq!(b0.device_dest_hour.len(), 1);
    assert_eq!(b0.network_hour.len(), 1);

    // Level 1 hashes device key and stores zero destination addresses.
    let mut a1 = Aggregator::new(PrivacyLevel::Level1, hash_key, 100);
    a1.ingest(&flow);
    let b1 = a1.drain_flush_batch(10);
    assert_eq!(b1.device_minute.len(), 1);
    assert!(b1.device_minute[0].0.device.to_sql_key().starts_with("h:"));
    assert!(
        !b1.device_minute[0]
            .0
            .device
            .to_sql_key()
            .contains("10.10.1.42")
    );
    assert!(b1.device_dest_hour.is_empty());
    assert_eq!(b1.network_hour.len(), 1);

    // Level 2 drops inside address on decode; stores network_hour only.
    let mut a2 = Aggregator::new(PrivacyLevel::Level2, hash_key, 100);
    a2.ingest(&flow);
    let b2 = a2.drain_flush_batch(10);
    assert!(b2.device_minute.is_empty());
    assert!(b2.device_dest_hour.is_empty());
    assert_eq!(b2.network_hour.len(), 1);

    // Raising privacy level in SQLite deletes finer rows.
    let dir = tempfile::tempdir().unwrap();
    let mut store = FlowStore::open(&dir.path().join("flows.db")).unwrap();
    store.flush_batch(&b0, now_min).unwrap();
    assert_eq!(table_count(&store, "device_dest_hour"), 1);
    assert_eq!(table_count(&store, "device_minute"), 1);
    assert_eq!(table_count(&store, "device_hour"), 1);
    store.enforce_privacy_raise(PrivacyLevel::Level1).unwrap();
    assert_eq!(table_count(&store, "device_dest_hour"), 0);
    assert_eq!(table_count(&store, "device_minute"), 0);
    assert_eq!(table_count(&store, "device_hour"), 0);
    assert_eq!(table_count(&store, "network_hour"), 1);
}

#[test]
fn dsc_001_t48_1_conversation_entry_size_within_96_bytes() {
    let entry_bytes = std::mem::size_of::<ConvKey>() + std::mem::size_of::<ConvAgg>();
    assert!(
        entry_bytes <= 96,
        "ConvKey + ConvAgg is {entry_bytes} bytes (budget <= 96)"
    );
    assert_eq!(DEFAULT_MAX_CONVERSATIONS, 65_536);

    // Verify cap enforcement and overflow counter.
    let mut agg = Aggregator::new(PrivacyLevel::Level0, [1u8; 32], 3);
    for i in 1u8..=10 {
        let f = FlowRecord {
            exporter: EXP,
            version: FlowVersion::NetFlowV9,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)),
            src_port: 12345,
            dst_port: 443,
            proto: 6,
            bytes: 100,
            packets: 1,
            sampling_rate: 1,
            estimated: false,
            timestamp_secs: BASE_TS,
            direction_egress: Some(true),
        };
        agg.ingest(&f);
    }
    let stats = agg.stats();
    assert_eq!(stats.active_conversations, 3);
    assert_eq!(stats.overflow_flows, 7);
}

#[test]
fn dsc_001_t48_1_store_flush_and_retention_pruning() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("flows.db");
    let mut store = FlowStore::open(&db_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let journal_mode: String = store
        .connection()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let old_hour = 1_000u32;
    let now_hour = old_hour + DEVICE_HOUR_RETENTION_HOURS + 10;
    let now_min = now_hour * 60;

    let mut agg = Aggregator::new(PrivacyLevel::Level0, [3u8; 32], 100);
    // Old row outside 35 d retention.
    agg.ingest(&sample_flow(u64::from(old_hour) * 3600, false, 100));
    // Row 26 h ago: survives device_hour & network_hour (35 d), pruned from device_minute & device_dest_hour (24 h).
    let mid_hour = now_hour - DEVICE_DEST_HOUR_RETENTION_HOURS - 2;
    agg.ingest(&sample_flow(u64::from(mid_hour) * 3600, false, 200));
    // Current row: survives everywhere (plus sampled upsert merges into estimated = 1).
    agg.ingest(&sample_flow(u64::from(now_hour) * 3600, false, 300));
    agg.ingest(&sample_flow(u64::from(now_hour) * 3600, true, 400));

    let batch = agg.drain_flush_batch(0);
    store.flush_batch(&batch, now_min).unwrap();

    assert_eq!(table_count(&store, "device_minute"), 1);
    assert_eq!(table_count(&store, "device_dest_hour"), 1);
    assert_eq!(table_count(&store, "device_hour"), 2);
    assert_eq!(table_count(&store, "network_hour"), 2);

    let (bytes_out, est): (i64, i64) = store
        .connection()
        .query_row(
            "SELECT bytes_out, estimated FROM network_hour WHERE hour = ?1",
            [i64::from(now_hour)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(bytes_out, 700);
    assert_eq!(est, 1);

    // Sanity check retention constants match docs/design/network-topology.md §4.3.
    assert_eq!(DEVICE_MINUTE_RETENTION_MINS, 1_440);
    assert_eq!(DEVICE_DEST_HOUR_RETENTION_HOURS, 24);
    assert_eq!(DEVICE_HOUR_RETENTION_HOURS, 840);
    assert_eq!(NETWORK_HOUR_RETENTION_HOURS, 840);
}

#[test]
fn dsc_001_t48_1_worker_end_to_end_udp_decode_and_sqlite_flush() {
    let bin = env!("CARGO_BIN_EXE_wrendns-flows");
    let dir = tempfile::tempdir().unwrap();
    let capture_path = dir.path().join("mixed.wrfl");
    let db_path = dir.path().join("flows.db");
    let stats_path = dir.path().join("stats.json");

    let gen_out = Command::new(bin)
        .args([
            "generate",
            "--out",
            capture_path.to_str().unwrap(),
            "--protocol",
            "mixed",
            "--flows",
            "400",
            "--devices",
            "8",
            "--remote-hosts",
            "20",
            "--sampling",
            "10",
        ])
        .output()
        .unwrap();
    assert!(
        gen_out.status.success(),
        "generate failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );

    let mut worker = Command::new(bin)
        .args([
            "worker",
            "--listen",
            "127.0.0.1:0",
            "--db",
            db_path.to_str().unwrap(),
            "--privacy",
            "0",
            "--idle-exit-ms",
            "400",
            "--flush-secs",
            "1",
            "--stats-out",
            stats_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = BufReader::new(worker.stdout.take().unwrap());
    let mut ready_line = String::new();
    stdout.read_line(&mut ready_line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(&ready_line).unwrap();
    let addr = ready["addr"].as_str().unwrap().to_owned();

    let replay_out = Command::new(bin)
        .args([
            "replay",
            "--capture",
            capture_path.to_str().unwrap(),
            "--target",
            &addr,
            "--rate",
            "1000",
            "--duration-secs",
            "0.5",
        ])
        .output()
        .unwrap();
    assert!(
        replay_out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    let sent_flows = replay_json["flows_sent"].as_u64().unwrap();
    assert!(sent_flows >= 100);

    let status = worker.wait().unwrap();
    assert!(status.success());

    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&stats_path).unwrap()).unwrap();
    let decoded = report["decode"]["flow_records"].as_u64().unwrap();
    assert_eq!(decoded, sent_flows);
    assert_eq!(
        report["decode"]["sampled_flow_records"].as_u64().unwrap(),
        sent_flows
    );
    assert!(report["decode"]["v9_packets"].as_u64().unwrap() > 0);
    assert!(report["decode"]["ipfix_packets"].as_u64().unwrap() > 0);
    assert!(report["flush_count"].as_u64().unwrap() >= 1);

    let store = FlowStore::open(&db_path).unwrap();
    assert!(table_count(&store, "device_minute") > 0);
    assert!(table_count(&store, "device_dest_hour") > 0);
    assert!(table_count(&store, "network_hour") > 0);
}

fn sample_flow(ts: u64, estimated: bool, bytes: u64) -> FlowRecord {
    FlowRecord {
        exporter: EXP,
        version: FlowVersion::Ipfix,
        src_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0x10, 0x10, 0, 0, 0, 0, 1)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        src_port: 50_000,
        dst_port: 443,
        proto: 6,
        bytes,
        packets: 1,
        sampling_rate: if estimated { 10 } else { 1 },
        estimated,
        timestamp_secs: ts,
        direction_egress: Some(true),
    }
}

fn table_count(store: &FlowStore, table: &str) -> i64 {
    store
        .connection()
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn wrap_ipfix_set(set_id: u16, body: &[u8]) -> Vec<u8> {
    let set_len = u16::try_from(4 + body.len()).unwrap();
    let total_len = u16::try_from(16 + 4 + body.len()).unwrap();
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.extend_from_slice(&10u16.to_be_bytes());
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&u32::try_from(BASE_TS).unwrap().to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&set_id.to_be_bytes());
    pkt.extend_from_slice(&set_len.to_be_bytes());
    pkt.extend_from_slice(body);
    pkt
}
