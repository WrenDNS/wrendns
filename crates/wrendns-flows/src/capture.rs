// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001 (T48.1, ADR-1169) — deterministic synthetic `NetFlow` v9 and IPFIX capture
//! generator and framed file reader/writer (`b"WRFL\x01"`, `[u16 be len][bytes]`).
//! Uses only private `10.10.x.x` / `fd00:10:10::/64` LAN hosts and RFC 5737 / RFC 2544 / RFC 3849
//! documentation remote addresses.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Capture file magic + format version 1.
pub const CAPTURE_MAGIC: &[u8; 5] = b"WRFL\x01";

/// Protocol mix to emit in a synthetic capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtocol {
    NetFlowV9,
    Ipfix,
    Mixed,
}

impl CaptureProtocol {
    /// Parse CLI flag value (`v9`, `ipfix`, `mixed`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "v9" | "netflow-v9" => Some(Self::NetFlowV9),
            "ipfix" => Some(Self::Ipfix),
            "mixed" => Some(Self::Mixed),
            _ => None,
        }
    }
}

/// Parameters controlling synthetic capture generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureConfig {
    pub protocol: CaptureProtocol,
    pub total_flows: usize,
    pub devices: u16,
    pub remote_hosts: u32,
    pub flows_per_packet: usize,
    pub sampling_rate: u32,
    pub ipv6_pct: u8,
    pub start_ts: u64,
    pub seed: u64,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            protocol: CaptureProtocol::Mixed,
            total_flows: 20_000,
            devices: 128,
            remote_hosts: 2_000,
            flows_per_packet: 20,
            sampling_rate: 1,
            ipv6_pct: 20,
            start_ts: 1_760_000_000,
            seed: 0x48_00_00_01,
        }
    }
}

/// One framed datagram stored in a synthetic capture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturePacket {
    pub bytes: Vec<u8>,
    pub flow_count: usize,
    pub is_template: bool,
}

/// Generate a deterministic list of synthetic `NetFlow` v9 / IPFIX datagrams.
#[allow(clippy::too_many_lines)]
pub fn generate_packets(cfg: &CaptureConfig) -> Vec<CapturePacket> {
    let mut packets = Vec::new();
    let fpp = cfg.flows_per_packet.clamp(1, 30);
    let mut rng = Rng(cfg.seed);
    let mut seq = 1u32;

    let want_v9 = matches!(
        cfg.protocol,
        CaptureProtocol::NetFlowV9 | CaptureProtocol::Mixed
    );
    let want_ipfix = matches!(
        cfg.protocol,
        CaptureProtocol::Ipfix | CaptureProtocol::Mixed
    );

    if want_v9 {
        packets.push(CapturePacket {
            bytes: build_v9_template_packet(seq, cfg.start_ts),
            flow_count: 0,
            is_template: true,
        });
        seq = seq.wrapping_add(1);
        if cfg.sampling_rate > 1 {
            packets.push(CapturePacket {
                bytes: build_v9_sampling_options_packet(seq, cfg.start_ts, cfg.sampling_rate),
                flow_count: 0,
                is_template: true,
            });
            seq = seq.wrapping_add(1);
        }
    }
    if want_ipfix {
        packets.push(CapturePacket {
            bytes: build_ipfix_template_packet(seq, cfg.start_ts),
            flow_count: 0,
            is_template: true,
        });
        seq = seq.wrapping_add(1);
        if cfg.sampling_rate > 1 {
            packets.push(CapturePacket {
                bytes: build_ipfix_sampling_options_packet(seq, cfg.start_ts, cfg.sampling_rate),
                flow_count: 0,
                is_template: true,
            });
            seq = seq.wrapping_add(1);
        }
    }

    let mut emitted = 0usize;
    let mut pkt_idx = 0usize;
    while emitted < cfg.total_flows {
        let count = fpp.min(cfg.total_flows.saturating_sub(emitted));
        let use_ipfix = match cfg.protocol {
            CaptureProtocol::NetFlowV9 => false,
            CaptureProtocol::Ipfix => true,
            CaptureProtocol::Mixed => pkt_idx % 2 == 1,
        };
        let ts = cfg
            .start_ts
            .saturating_add(u64::try_from(pkt_idx / 50).unwrap_or(0));

        // Spread IPv6 packets evenly across the sequence so small captures also get both families.
        let pct = usize::from(cfg.ipv6_pct);
        let use_v6 = pct > 0
            && (pkt_idx.saturating_add(1).saturating_mul(pct) / 100)
                > (pkt_idx.saturating_mul(pct) / 100);
        let bytes = if use_ipfix {
            build_ipfix_data_packet(seq, ts, count, use_v6, cfg, &mut rng)
        } else {
            build_v9_data_packet(seq, ts, count, use_v6, cfg, &mut rng)
        };
        packets.push(CapturePacket {
            bytes,
            flow_count: count,
            is_template: false,
        });
        emitted = emitted.saturating_add(count);
        pkt_idx = pkt_idx.saturating_add(1);
        seq = seq.wrapping_add(1);
    }

    packets
}

/// Write capture packets to `path` using magic `WRFL\x01` + `[u16 be len][payload]` framing.
pub fn write_capture(path: &Path, packets: &[CapturePacket]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = io::BufWriter::new(std::fs::File::create(path)?);
    file.write_all(CAPTURE_MAGIC)?;
    for pkt in packets {
        let len = u16::try_from(pkt.bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds u16 length")
        })?;
        file.write_all(&len.to_be_bytes())?;
        file.write_all(&pkt.bytes)?;
    }
    file.flush()
}

/// Read framed datagrams from `path`, returning raw packet buffers.
pub fn read_capture(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let mut file = io::BufReader::new(std::fs::File::open(path)?);
    let mut magic = [0u8; 5];
    file.read_exact(&mut magic)?;
    if &magic != CAPTURE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid capture magic",
        ));
    }
    let mut out = Vec::new();
    let mut len_buf = [0u8; 2];
    loop {
        match file.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        out.push(buf);
    }
    Ok(out)
}

/// `NetFlow` v9 template packet defining template `256` (IPv4) and `257` (IPv6).
pub fn build_v9_template_packet(seq: u32, unix_secs: u64) -> Vec<u8> {
    let v4_fields: &[(u16, u16)] = &[
        (8, 4),  // IPV4_SRC_ADDR
        (12, 4), // IPV4_DST_ADDR
        (7, 2),  // L4_SRC_PORT
        (11, 2), // L4_DST_PORT
        (4, 1),  // PROTOCOL
        (61, 1), // DIRECTION
        (1, 4),  // IN_BYTES
        (2, 4),  // IN_PKTS
    ];
    let v6_fields: &[(u16, u16)] = &[
        (27, 16), // IPV6_SRC_ADDR
        (28, 16), // IPV6_DST_ADDR
        (7, 2),   // L4_SRC_PORT
        (11, 2),  // L4_DST_PORT
        (4, 1),   // PROTOCOL
        (61, 1),  // DIRECTION
        (1, 4),   // IN_BYTES
        (2, 4),   // IN_PKTS
    ];
    let mut body = Vec::new();
    push_v9_template(&mut body, 256, v4_fields);
    push_v9_template(&mut body, 257, v6_fields);
    pad_to_4(&mut body);

    let mut pkt = v9_header(1, unix_secs, seq, 1);
    push_set_header(&mut pkt, 0, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

/// `NetFlow` v9 options template (`260`) + options data packet advertising sampling interval.
pub fn build_v9_sampling_options_packet(seq: u32, unix_secs: u64, rate: u32) -> Vec<u8> {
    let mut opt_tpl = Vec::new();
    opt_tpl.extend_from_slice(&260u16.to_be_bytes());
    opt_tpl.extend_from_slice(&4u16.to_be_bytes()); // scope length: 1 field (4 bytes)
    opt_tpl.extend_from_slice(&4u16.to_be_bytes()); // option length: 1 field (4 bytes)
    opt_tpl.extend_from_slice(&1u16.to_be_bytes()); // scope: System
    opt_tpl.extend_from_slice(&4u16.to_be_bytes());
    opt_tpl.extend_from_slice(&34u16.to_be_bytes()); // SAMPLING_INTERVAL
    opt_tpl.extend_from_slice(&4u16.to_be_bytes());
    pad_to_4(&mut opt_tpl);

    let mut opt_data = Vec::new();
    opt_data.extend_from_slice(&1u32.to_be_bytes());
    opt_data.extend_from_slice(&rate.to_be_bytes());
    pad_to_4(&mut opt_data);

    let mut pkt = v9_header(2, unix_secs, seq, 1);
    push_set_header(&mut pkt, 1, opt_tpl.len());
    pkt.extend_from_slice(&opt_tpl);
    push_set_header(&mut pkt, 260, opt_data.len());
    pkt.extend_from_slice(&opt_data);
    pkt
}

/// IPFIX template packet defining template `256` (IPv4) and `257` (IPv6).
pub fn build_ipfix_template_packet(seq: u32, export_time: u64) -> Vec<u8> {
    let v4_fields: &[(u16, u16)] = &[
        (8, 4),  // sourceIPv4Address
        (12, 4), // destinationIPv4Address
        (7, 2),  // sourceTransportPort
        (11, 2), // destinationTransportPort
        (4, 1),  // protocolIdentifier
        (61, 1), // flowDirection
        (1, 8),  // octetDeltaCount
        (2, 4),  // packetDeltaCount
    ];
    let v6_fields: &[(u16, u16)] = &[
        (27, 16), // sourceIPv6Address
        (28, 16), // destinationIPv6Address
        (7, 2),   // sourceTransportPort
        (11, 2),  // destinationTransportPort
        (4, 1),   // protocolIdentifier
        (61, 1),  // flowDirection
        (1, 8),   // octetDeltaCount
        (2, 4),   // packetDeltaCount
    ];
    let mut body = Vec::new();
    push_v9_template(&mut body, 256, v4_fields);
    push_v9_template(&mut body, 257, v6_fields);

    let mut set = Vec::new();
    push_set_header(&mut set, 2, body.len());
    set.extend_from_slice(&body);
    wrap_ipfix(export_time, seq, 1, &set)
}

/// IPFIX options template (`260`) + options data packet advertising `samplingPacketInterval` (IE 305).
pub fn build_ipfix_sampling_options_packet(seq: u32, export_time: u64, rate: u32) -> Vec<u8> {
    let mut opt_tpl = Vec::new();
    opt_tpl.extend_from_slice(&260u16.to_be_bytes());
    opt_tpl.extend_from_slice(&2u16.to_be_bytes()); // field count
    opt_tpl.extend_from_slice(&1u16.to_be_bytes()); // scope field count
    opt_tpl.extend_from_slice(&149u16.to_be_bytes()); // observationDomainId
    opt_tpl.extend_from_slice(&4u16.to_be_bytes());
    opt_tpl.extend_from_slice(&305u16.to_be_bytes()); // samplingPacketInterval
    opt_tpl.extend_from_slice(&4u16.to_be_bytes());

    let mut opt_data = Vec::new();
    opt_data.extend_from_slice(&1u32.to_be_bytes());
    opt_data.extend_from_slice(&rate.to_be_bytes());

    let mut payload = Vec::new();
    push_set_header(&mut payload, 3, opt_tpl.len());
    payload.extend_from_slice(&opt_tpl);
    push_set_header(&mut payload, 260, opt_data.len());
    payload.extend_from_slice(&opt_data);
    wrap_ipfix(export_time, seq, 1, &payload)
}

fn build_v9_data_packet(
    seq: u32,
    unix_secs: u64,
    count: usize,
    use_v6: bool,
    cfg: &CaptureConfig,
    rng: &mut Rng,
) -> Vec<u8> {
    let mut body = Vec::new();
    for _ in 0..count {
        let egress = (rng.next() & 1) == 0;
        let proto = if rng.next().is_multiple_of(4) {
            17u8
        } else {
            6u8
        };
        let src_port = u16::try_from(1024 + (rng.next() % 60_000)).unwrap_or(1024);
        let dst_port: u16 = match rng.next() % 4 {
            0 => 443,
            1 => 80,
            2 => 53,
            _ => 8443,
        };
        let bytes = u32::try_from(64 + (rng.next() % 16_000)).unwrap_or(1000);
        let pkts = u32::try_from(1 + (rng.next() % 32)).unwrap_or(1);

        if use_v6 {
            let local = synth_local_v6(cfg.devices, rng);
            let remote = synth_remote_v6(cfg.remote_hosts, rng);
            let (s, d) = if egress {
                (local, remote)
            } else {
                (remote, local)
            };
            body.extend_from_slice(&s.octets());
            body.extend_from_slice(&d.octets());
        } else {
            let local = synth_local_v4(cfg.devices, rng);
            let remote = synth_remote_v4(cfg.remote_hosts, rng);
            let (s, d) = if egress {
                (local, remote)
            } else {
                (remote, local)
            };
            body.extend_from_slice(&s.octets());
            body.extend_from_slice(&d.octets());
        }
        body.extend_from_slice(&src_port.to_be_bytes());
        body.extend_from_slice(&dst_port.to_be_bytes());
        body.push(proto);
        body.push(u8::from(egress));
        body.extend_from_slice(&bytes.to_be_bytes());
        body.extend_from_slice(&pkts.to_be_bytes());
    }
    pad_to_4(&mut body);

    let count_u16 = u16::try_from(count).unwrap_or(u16::MAX);
    let mut pkt = v9_header(count_u16, unix_secs, seq, 1);
    let set_id = if use_v6 { 257 } else { 256 };
    push_set_header(&mut pkt, set_id, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

fn build_ipfix_data_packet(
    seq: u32,
    export_time: u64,
    count: usize,
    use_v6: bool,
    cfg: &CaptureConfig,
    rng: &mut Rng,
) -> Vec<u8> {
    let mut body = Vec::new();
    for _ in 0..count {
        let egress = (rng.next() & 1) == 0;
        let proto = if rng.next().is_multiple_of(4) {
            17u8
        } else {
            6u8
        };
        let src_port = u16::try_from(1024 + (rng.next() % 60_000)).unwrap_or(1024);
        let dst_port: u16 = match rng.next() % 4 {
            0 => 443,
            1 => 80,
            2 => 53,
            _ => 8443,
        };
        let bytes = 64 + (rng.next() % 16_000);
        let pkts = u32::try_from(1 + (rng.next() % 32)).unwrap_or(1);

        if use_v6 {
            let local = synth_local_v6(cfg.devices, rng);
            let remote = synth_remote_v6(cfg.remote_hosts, rng);
            let (s, d) = if egress {
                (local, remote)
            } else {
                (remote, local)
            };
            body.extend_from_slice(&s.octets());
            body.extend_from_slice(&d.octets());
        } else {
            let local = synth_local_v4(cfg.devices, rng);
            let remote = synth_remote_v4(cfg.remote_hosts, rng);
            let (s, d) = if egress {
                (local, remote)
            } else {
                (remote, local)
            };
            body.extend_from_slice(&s.octets());
            body.extend_from_slice(&d.octets());
        }
        body.extend_from_slice(&src_port.to_be_bytes());
        body.extend_from_slice(&dst_port.to_be_bytes());
        body.push(proto);
        body.push(u8::from(egress));
        body.extend_from_slice(&bytes.to_be_bytes());
        body.extend_from_slice(&pkts.to_be_bytes());
    }

    let mut set = Vec::new();
    let set_id = if use_v6 { 257 } else { 256 };
    push_set_header(&mut set, set_id, body.len());
    set.extend_from_slice(&body);
    wrap_ipfix(export_time, seq, 1, &set)
}

fn synth_local_v4(devices: u16, rng: &mut Rng) -> Ipv4Addr {
    let idx = rng.next() % u64::from(devices.max(1));
    let b3 = u8::try_from(1 + (idx / 254) % 250).unwrap_or(1);
    let b4 = u8::try_from(1 + (idx % 254)).unwrap_or(1);
    Ipv4Addr::new(10, 10, b3, b4)
}

/// Documentation/benchmarking ranges only: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
/// and `198.18.0.0/15` (RFC 5737 & RFC 2544).
fn synth_remote_v4(remote_hosts: u32, rng: &mut Rng) -> Ipv4Addr {
    let idx = u32::try_from(rng.next() % u64::from(remote_hosts.max(1))).unwrap_or(0);
    if idx < 254 {
        Ipv4Addr::new(192, 0, 2, u8::try_from(1 + idx).unwrap_or(1))
    } else if idx < 508 {
        Ipv4Addr::new(198, 51, 100, u8::try_from(1 + (idx - 254)).unwrap_or(1))
    } else if idx < 762 {
        Ipv4Addr::new(203, 0, 113, u8::try_from(1 + (idx - 508)).unwrap_or(1))
    } else {
        let off = idx - 762;
        let b2 = u8::try_from(18 + ((off / 65_024) % 2)).unwrap_or(18);
        let b3 = u8::try_from((off / 254) % 256).unwrap_or(0);
        let b4 = u8::try_from(1 + (off % 254)).unwrap_or(1);
        Ipv4Addr::new(198, b2, b3, b4)
    }
}

fn synth_local_v6(devices: u16, rng: &mut Rng) -> Ipv6Addr {
    let idx = u16::try_from(1 + (rng.next() % u64::from(devices.max(1)))).unwrap_or(1);
    Ipv6Addr::new(0xfd00, 0x0010, 0x0010, 0, 0, 0, 0, idx)
}

/// RFC 3849 documentation prefix `2001:db8::/32`.
fn synth_remote_v6(remote_hosts: u32, rng: &mut Rng) -> Ipv6Addr {
    let idx = u32::try_from(1 + (rng.next() % u64::from(remote_hosts.max(1)))).unwrap_or(1);
    let hi = u16::try_from((idx >> 16) & 0xFFFF).unwrap_or(0);
    let lo = u16::try_from(idx & 0xFFFF).unwrap_or(1);
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, hi, lo)
}

fn v9_header(count: u16, unix_secs: u64, seq: u32, source_id: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(20);
    h.extend_from_slice(&9u16.to_be_bytes());
    h.extend_from_slice(&count.to_be_bytes());
    h.extend_from_slice(&1_000u32.to_be_bytes()); // sys_uptime ms
    h.extend_from_slice(&u32::try_from(unix_secs).unwrap_or(u32::MAX).to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes());
    h.extend_from_slice(&source_id.to_be_bytes());
    h
}

fn wrap_ipfix(export_time: u64, seq: u32, domain_id: u32, payload: &[u8]) -> Vec<u8> {
    let total_len = u16::try_from(16usize.saturating_add(payload.len())).unwrap_or(u16::MAX);
    let mut h = Vec::with_capacity(usize::from(total_len));
    h.extend_from_slice(&10u16.to_be_bytes());
    h.extend_from_slice(&total_len.to_be_bytes());
    h.extend_from_slice(&u32::try_from(export_time).unwrap_or(u32::MAX).to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes());
    h.extend_from_slice(&domain_id.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn push_v9_template(out: &mut Vec<u8>, template_id: u16, fields: &[(u16, u16)]) {
    out.extend_from_slice(&template_id.to_be_bytes());
    let count = u16::try_from(fields.len()).unwrap_or(0);
    out.extend_from_slice(&count.to_be_bytes());
    for &(ft, len) in fields {
        out.extend_from_slice(&ft.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
    }
}

fn push_set_header(out: &mut Vec<u8>, id: u16, body_len: usize) {
    out.extend_from_slice(&id.to_be_bytes());
    let total = u16::try_from(4usize.saturating_add(body_len)).unwrap_or(u16::MAX);
    out.extend_from_slice(&total.to_be_bytes());
}

fn pad_to_4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Deterministic `SplitMix64` generator (zero external crate).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}
