//! REQ: OBS-003, NFR-004 — the query-log segment reader must never panic, hang, or
//! over-allocate on any input (`spec/10` T3.2 "format fuzzed").
//!
//! The first byte picks a mode:
//! - 0: the bytes are a segment, read as-is.
//! - 1: the same, after recomputing every section checksum, so mutations reach the
//!   decompression and column-decoding paths instead of stopping at the checksum.
//! - 2: structure-aware: the bytes describe query events (some with an answer address, ADR-1122
//!   section 2), which are encoded into a valid segment of version 2 or version 1 with the real
//!   writer; it must read back every row. Then trailing bytes are applied as XOR mutations,
//!   checksums repaired, and the result read again. A version 2 block header holds a 2 KiB bloom and a
//!   version 1 header a 1 KiB one (ADR-1122 section 6), so mutations of a header must be refused or
//!   read at the length of its own version, never at the other's.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wrendns_store::qlog::format::{VERSION, VERSION_1, repair_checksums};
use wrendns_store::qlog::{reader, writer};
use wrendns_telemetry::{Proto, QueryEvent, Status};

type Row = (QueryEvent, Vec<u8>, Option<[u8; 16]>);

fn events(data: &[u8]) -> (Vec<Row>, &[u8]) {
    let n = usize::from(*data.first().unwrap_or(&0)).min(64);
    let mut rows = Vec::new();
    let mut rest = data.get(1..).unwrap_or_default();
    for i in 0..n {
        let Some((chunk, tail)) = rest.split_first_chunk::<8>() else { break };
        rest = tail;
        let label_len = usize::from(chunk[0] % 20) + 1;
        let mut name = vec![u8::try_from(label_len).unwrap()];
        name.extend((0..label_len).map(|j| b'a' + (chunk[1].wrapping_add(j as u8) % 26)));
        name.extend_from_slice(b"\x07example\x00");
        let mut ip = [0u8; 16];
        ip[15] = chunk[2] % 8;
        let ev = QueryEvent {
            ts_us: 1_790_000_000_000_000 + u64::from(u32::from_le_bytes([chunk[3], chunk[4], chunk[5], 0])),
            client_ip: ip,
            client_ref: u32::from(chunk[2]),
            numbered: 0,
            group: u16::from(chunk[6] % 4),
            qtype: u16::from(chunk[7]),
            qclass: 1,
            rcode: (chunk[6] % 17 != 16).then_some(chunk[6] % 17),
            status: Status::ALL[usize::from(chunk[5]) % Status::ALL.len()],
            proto: Proto::ALL[i % 2],
            flags: u16::from_le_bytes([chunk[1], chunk[2]]),
            rule: None,
            upstream: u16::from(chunk[4] % 3),
            attempts: chunk[3] % 4,
            t_total_us: u32::from_le_bytes(*chunk.first_chunk::<4>().unwrap()),
            t_upstream_us: u32::from(chunk[7]),
            resp_size: u16::from(chunk[0]) * 3,
            answers: u16::from(chunk[1] % 9),
        };
        // A third of the rows carry no answer; the rest an IPv6 or a v4-mapped address, few
        // distinct ones so the dictionary repeats.
        let answer = match chunk[7] % 3 {
            0 => None,
            1 => {
                let mut a = [0u8; 16];
                a[0] = 0x20;
                a[1] = 0x01;
                a[15] = chunk[4] % 6;
                Some(a)
            }
            _ => {
                let mut a = [0u8; 16];
                a[10] = 0xFF;
                a[11] = 0xFF;
                a[15] = chunk[5] % 6;
                Some(a)
            }
        };
        rows.push((ev, name, answer));
    }
    (rows, rest)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    match mode % 3 {
        0 => {
            let _ = reader::read_all(rest);
        }
        1 => {
            let mut seg = rest.to_vec();
            repair_checksums(&mut seg);
            let _ = reader::read_all(&seg);
        }
        _ => {
            let version = if rest.first().is_some_and(|b| b & 1 == 1) {
                VERSION_1
            } else {
                VERSION
            };
            let (rows, mutations) = events(rest.get(1..).unwrap_or_default());
            let Ok(mut seg) = writer::encode_in_memory_with(&rows, 497_222, version) else {
                return;
            };
            let (_, n) = reader::read_all(&seg).expect("a freshly written segment reads back");
            assert_eq!(n, rows.len());
            if seg.is_empty() {
                return;
            }
            for pair in mutations.chunks_exact(3) {
                let at = usize::from(u16::from_le_bytes([pair[0], pair[1]])) % seg.len();
                seg[at] ^= pair[2] | 1;
            }
            repair_checksums(&mut seg);
            let _ = reader::read_all(&seg);
        }
    }
});
