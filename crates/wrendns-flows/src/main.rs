// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, NFR-001, CLU-004 (T48.1, ADR-1169) — standalone CLI and single-threaded UDP
//! worker process for the M48 E0 traffic-flows spike.
//!
//! Commands:
//! - `generate --out <path> --protocol <v9|ipfix|mixed> --flows <N> [...]`
//! - `worker   --listen <addr> --db <path> [--privacy <0|1|2>] [--max-conversations <N>]
//!             [--top-dest <N>] [--flush-secs <S>] [--idle-exit-ms <MS>] [--stats-out <path>]`
//! - `replay   --capture <path> --target <addr> --rate <flows_per_sec> --duration-secs <S>`

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use wrendns_flows::Decoder;
use wrendns_flows::aggregate::{
    AggregateStats, Aggregator, DEFAULT_MAX_CONVERSATIONS, DEFAULT_TOP_DEST_PER_MINUTE,
};
use wrendns_flows::capture::{self, CaptureConfig, CaptureProtocol};
use wrendns_flows::model::PrivacyLevel;
use wrendns_flows::store::FlowStore;

fn out_line(line: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
    let _ = stdout.flush();
}

fn err_line(msg: &str) {
    let _ = writeln!(std::io::stderr(), "wrendns-flows: {msg}");
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        err_line("usage: wrendns-flows <generate|worker|replay> [options]");
        return ExitCode::from(2);
    };
    let rest: Vec<String> = args.collect();
    let result = match cmd.as_str() {
        "generate" => cmd_generate(&rest),
        "worker" => cmd_worker(&rest),
        "replay" => cmd_replay(&rest),
        other => Err(format!("unknown subcommand '{other}'")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            err_line(&msg);
            ExitCode::FAILURE
        }
    }
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Result<Option<&'a str>, String> {
    let mut idx = 0usize;
    while idx < args.len() {
        if let Some(arg) = args.get(idx)
            && arg == name
        {
            let val = args
                .get(idx + 1)
                .ok_or_else(|| format!("missing value for {name}"))?;
            return Ok(Some(val.as_str()));
        }
        idx += 1;
    }
    Ok(None)
}

fn req_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    flag_value(args, name)?.ok_or_else(|| format!("missing required flag {name}"))
}

fn parse_flag<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> Result<T, String> {
    match flag_value(args, name)? {
        Some(raw) => raw
            .parse::<T>()
            .map_err(|_| format!("invalid value '{raw}' for {name}")),
        None => Ok(default),
    }
}

fn cmd_generate(args: &[String]) -> Result<(), String> {
    let out = PathBuf::from(req_flag(args, "--out")?);
    let proto_str = req_flag(args, "--protocol")?;
    let protocol = CaptureProtocol::parse(proto_str)
        .ok_or_else(|| format!("invalid protocol '{proto_str}' (expected v9, ipfix, mixed)"))?;
    let total_flows = parse_flag(args, "--flows", 20_000usize)?;
    let devices = parse_flag(args, "--devices", 128u16)?;
    let remote_hosts = parse_flag(args, "--remote-hosts", 2_000u32)?;
    let sampling_rate = parse_flag(args, "--sampling", 1u32)?;
    let flows_per_packet = parse_flag(args, "--flows-per-packet", 20usize)?;
    let ipv6_pct = parse_flag(args, "--ipv6-pct", 20u8)?;
    let seed = parse_flag(args, "--seed", 0x48_00_00_01u64)?;

    let cfg = CaptureConfig {
        protocol,
        total_flows,
        devices,
        remote_hosts,
        flows_per_packet,
        sampling_rate: sampling_rate.max(1),
        ipv6_pct: ipv6_pct.min(100),
        start_ts: now_unix_secs(),
        seed,
    };
    let packets = capture::generate_packets(&cfg);
    let total_bytes: usize = packets.iter().map(|p| p.bytes.len()).sum();
    capture::write_capture(&out, &packets).map_err(|e| format!("write capture: {e}"))?;

    let summary = serde_json::json!({
        "out": out.display().to_string(),
        "protocol": proto_str,
        "packets": packets.len(),
        "flows": total_flows,
        "payload_bytes": total_bytes,
        "devices": devices,
        "remote_hosts": remote_hosts,
        "sampling_rate": cfg.sampling_rate,
    });
    out_line(&summary.to_string());
    Ok(())
}

#[derive(Debug, Serialize)]
struct ReadyMsg {
    ready: bool,
    addr: String,
    pid: u32,
}

#[derive(Debug, Serialize)]
struct WorkerReport {
    pid: u32,
    privacy: u8,
    max_conversations: usize,
    top_dest_per_minute: usize,
    idle_rss_kib: u64,
    peak_rss_kib: u64,
    end_rss_kib: u64,
    peak_hwm_kib: u64,
    active_wall_s: f64,
    active_cpu_s: f64,
    active_cpu_pct: f64,
    total_wall_s: f64,
    total_cpu_s: f64,
    flush_count: u64,
    flush_total_us: u64,
    flush_max_us: u64,
    db_bytes: u64,
    templates_cached: usize,
    decode: wrendns_flows::model::DecodeStats,
    aggregate: AggregateStats,
}

#[allow(clippy::too_many_lines)]
fn cmd_worker(args: &[String]) -> Result<(), String> {
    let listen = req_flag(args, "--listen")?;
    let db_path = PathBuf::from(req_flag(args, "--db")?);
    let privacy_num = parse_flag(args, "--privacy", 0u8)?;
    let privacy = PrivacyLevel::from_u8(privacy_num).map_err(|e| e.to_string())?;
    let max_conv = parse_flag(args, "--max-conversations", DEFAULT_MAX_CONVERSATIONS)?;
    let top_dest = parse_flag(args, "--top-dest", DEFAULT_TOP_DEST_PER_MINUTE)?;
    let flush_secs = parse_flag(args, "--flush-secs", 5u64)?;
    let idle_exit_ms = parse_flag(args, "--idle-exit-ms", 1_500u64)?;
    let stats_out = flag_value(args, "--stats-out")?.map(PathBuf::from);

    let mut store = FlowStore::open(&db_path).map_err(|e| format!("open db: {e}"))?;
    let socket = UdpSocket::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    let local_addr = socket
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?
        .to_string();

    let mut decoder = Decoder::new();
    let hash_key = *blake3::hash(b"wrendns-flows-e0-spike-hash-key").as_bytes();
    let mut agg = Aggregator::new(privacy, hash_key, max_conv);

    let pid = std::process::id();
    let (idle_rss_kib, idle_hwm_kib) = read_proc_rss_kib();
    let mut peak_rss_kib = idle_rss_kib;
    let mut peak_hwm_kib = idle_hwm_kib;

    let ready = serde_json::to_string(&ReadyMsg {
        ready: true,
        addr: local_addr,
        pid,
    })
    .map_err(|e| format!("serialize ready: {e}"))?;
    out_line(&ready);

    let start_wall = Instant::now();
    let start_cpu = read_proc_cpu_s();
    let mut active_wall_start: Option<Instant> = None;
    let mut active_cpu_start: f64 = start_cpu;
    let mut last_pkt_at: Option<Instant> = None;
    let mut last_flush_at = Instant::now();
    let mut last_rss_sample_at = Instant::now();

    let flush_interval = Duration::from_secs(flush_secs.max(1));
    let idle_exit = Duration::from_millis(idle_exit_ms.max(200));

    let mut flush_count = 0u64;
    let mut flush_total_us = 0u64;
    let mut flush_max_us = 0u64;
    let mut buf = vec![0u8; 65_535];

    loop {
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => {
                let now = Instant::now();
                if active_wall_start.is_none() {
                    active_wall_start = Some(now);
                    active_cpu_start = read_proc_cpu_s();
                }
                last_pkt_at = Some(now);
                if let Some(pkt) = buf.get(..len) {
                    let unix = now_unix_secs();
                    let _ = decoder.decode_packet(src.ip(), pkt, unix, |flow| {
                        agg.ingest(&flow);
                    });
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("recv_from: {e}")),
        }

        let now = Instant::now();
        if now.duration_since(last_rss_sample_at) >= Duration::from_millis(500) {
            last_rss_sample_at = now;
            let (rss, hwm) = read_proc_rss_kib();
            peak_rss_kib = peak_rss_kib.max(rss);
            peak_hwm_kib = peak_hwm_kib.max(hwm);
        }

        if now.duration_since(last_flush_at) >= flush_interval {
            last_flush_at = now;
            let batch = agg.drain_flush_batch(top_dest);
            if !batch.device_minute.is_empty()
                || !batch.device_dest_hour.is_empty()
                || !batch.network_hour.is_empty()
            {
                let now_min = u32::try_from(now_unix_secs() / 60).unwrap_or(u32::MAX);
                let stats = store
                    .flush_batch(&batch, now_min)
                    .map_err(|e| format!("flush: {e}"))?;
                flush_count = flush_count.saturating_add(1);
                flush_total_us = flush_total_us.saturating_add(stats.duration_us);
                flush_max_us = flush_max_us.max(stats.duration_us);
            }
            let (rss, hwm) = read_proc_rss_kib();
            peak_rss_kib = peak_rss_kib.max(rss);
            peak_hwm_kib = peak_hwm_kib.max(hwm);
        }

        if let Some(last) = last_pkt_at
            && now.duration_since(last) >= idle_exit
        {
            break;
        }
    }

    // Final drain and flush to SQLite.
    let batch = agg.drain_flush_batch(top_dest);
    if !batch.device_minute.is_empty()
        || !batch.device_dest_hour.is_empty()
        || !batch.network_hour.is_empty()
    {
        let now_min = u32::try_from(now_unix_secs() / 60).unwrap_or(u32::MAX);
        let stats = store
            .flush_batch(&batch, now_min)
            .map_err(|e| format!("final flush: {e}"))?;
        flush_count = flush_count.saturating_add(1);
        flush_total_us = flush_total_us.saturating_add(stats.duration_us);
        flush_max_us = flush_max_us.max(stats.duration_us);
    }

    let (end_rss_kib, end_hwm_kib) = read_proc_rss_kib();
    peak_rss_kib = peak_rss_kib.max(end_rss_kib);
    peak_hwm_kib = peak_hwm_kib.max(end_hwm_kib);

    let total_wall_s = start_wall.elapsed().as_secs_f64();
    let end_cpu = read_proc_cpu_s();
    let total_cpu_s = (end_cpu - start_cpu).max(0.0);
    let active_wall_s = match (active_wall_start, last_pkt_at) {
        (Some(s), Some(e)) => e.duration_since(s).as_secs_f64().max(0.001),
        _ => 0.0,
    };
    let active_cpu_s = if active_wall_start.is_some() {
        (end_cpu - active_cpu_start).max(0.0)
    } else {
        0.0
    };
    let active_cpu_pct = if active_wall_s > 0.0 {
        (active_cpu_s / active_wall_s) * 100.0
    } else {
        0.0
    };

    let report = WorkerReport {
        pid,
        privacy: privacy.as_u8(),
        max_conversations: max_conv,
        top_dest_per_minute: top_dest,
        idle_rss_kib,
        peak_rss_kib,
        end_rss_kib,
        peak_hwm_kib,
        active_wall_s,
        active_cpu_s,
        active_cpu_pct,
        total_wall_s,
        total_cpu_s,
        flush_count,
        flush_total_us,
        flush_max_us,
        db_bytes: FlowStore::disk_bytes(&db_path),
        templates_cached: decoder.template_count(),
        decode: *decoder.stats(),
        aggregate: agg.stats(),
    };

    let json = serde_json::to_string(&report).map_err(|e| format!("serialize report: {e}"))?;
    if let Some(path) = stats_out {
        std::fs::write(&path, format!("{json}\n")).map_err(|e| format!("write stats: {e}"))?;
    }
    out_line(&json);
    Ok(())
}

fn cmd_replay(args: &[String]) -> Result<(), String> {
    let capture_path = PathBuf::from(req_flag(args, "--capture")?);
    let target = req_flag(args, "--target")?;
    let rate = parse_flag(args, "--rate", 1_000u64)?;
    let duration_secs = parse_flag(args, "--duration-secs", 10.0f64)?;

    let packets = capture::read_capture(&capture_path).map_err(|e| format!("read capture: {e}"))?;
    if packets.is_empty() {
        return Err("capture contains no packets".to_owned());
    }

    // Separate template/options packets from data packets and pre-count flows per data packet.
    let mut probe = Decoder::new();
    let probe_exp = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
    let mut templates = Vec::new();
    let mut data: Vec<(&[u8], usize)> = Vec::new();
    for pkt in &packets {
        let Ok(outcome) = probe.decode_packet(probe_exp, pkt, 0, |_| {}) else {
            continue;
        };
        if outcome.flow_records == 0
            && (outcome.template_records > 0 || outcome.options_template_records > 0)
        {
            templates.push(pkt.as_slice());
        } else if outcome.flow_records > 0 {
            let count = usize::try_from(outcome.flow_records).unwrap_or(0);
            data.push((pkt.as_slice(), count));
        }
    }
    if data.is_empty() {
        return Err("capture contains no decodable data packets".to_owned());
    }

    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("bind client: {e}"))?;
    socket
        .connect(target)
        .map_err(|e| format!("connect {target}: {e}"))?;

    let mut packets_sent = 0u64;
    let mut data_packets_sent = 0u64;
    let mut flows_sent = 0u64;
    let mut send_errors = 0u64;

    // Prime the worker with all templates first.
    for tpl in &templates {
        if socket.send(tpl).is_ok() {
            packets_sent = packets_sent.saturating_add(1);
        } else {
            send_errors = send_errors.saturating_add(1);
        }
    }
    // Brief pause so the worker caches templates before the paced burst starts.
    std::thread::sleep(Duration::from_millis(50));

    let duration = Duration::from_secs_f64(duration_secs.max(0.1));
    let start = Instant::now();
    let mut idx = 0usize;
    let mut since_tpl = 0usize;

    while start.elapsed() < duration {
        if rate > 0 {
            #[allow(clippy::cast_precision_loss)]
            let target_flows = start.elapsed().as_secs_f64() * (rate as f64);
            #[allow(clippy::cast_precision_loss)]
            if (flows_sent as f64) >= target_flows {
                std::thread::sleep(Duration::from_micros(500));
                continue;
            }
        }
        // Re-send templates periodically (every 500 data packets) to mirror real exporters.
        if since_tpl >= 500 {
            since_tpl = 0;
            for tpl in &templates {
                if socket.send(tpl).is_ok() {
                    packets_sent = packets_sent.saturating_add(1);
                } else {
                    send_errors = send_errors.saturating_add(1);
                }
            }
        }
        if let Some((pkt, count)) = data.get(idx) {
            if socket.send(pkt).is_ok() {
                packets_sent = packets_sent.saturating_add(1);
                data_packets_sent = data_packets_sent.saturating_add(1);
                flows_sent = flows_sent.saturating_add(u64::try_from(*count).unwrap_or(0));
                since_tpl = since_tpl.saturating_add(1);
            } else {
                send_errors = send_errors.saturating_add(1);
            }
        }
        idx = (idx + 1) % data.len();
    }

    let elapsed_s = start.elapsed().as_secs_f64().max(0.001);
    #[allow(clippy::cast_precision_loss)]
    let actual_rate = (flows_sent as f64) / elapsed_s;
    let summary = serde_json::json!({
        "packets_sent": packets_sent,
        "data_packets_sent": data_packets_sent,
        "flows_sent": flows_sent,
        "duration_s": elapsed_s,
        "actual_flows_per_s": actual_rate,
        "send_errors": send_errors,
        "template_packets_detected": templates.len(),
        "data_packets_detected": data.len(),
        "first_data_is_v9": data.first().and_then(|(b, _)| b.get(..2).map(|s| u16::from_be_bytes([s[0], s[1]]))) == Some(9),
    });
    out_line(&summary.to_string());
    Ok(())
}

fn read_proc_rss_kib() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = parse_leading_u64(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = parse_leading_u64(rest);
        }
    }
    (rss, hwm)
}

fn parse_leading_u64(s: &str) -> u64 {
    s.split_whitespace()
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_proc_cpu_s() -> f64 {
    let Ok(text) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let Some(end_comm) = text.rfind(')') else {
        return 0.0;
    };
    let Some(after) = text.get(end_comm + 2..) else {
        return 0.0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After ') ', state is field 0; utime is field 11, stime is field 12.
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    // Standard Linux USER_HZ is 100 ticks/s.
    #[allow(clippy::cast_precision_loss)]
    let secs = (utime.saturating_add(stime) as f64) / 100.0;
    secs
}
