// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, NFR-001, NFR-003, ADR-102 (T48.1, ADR-1169) — M48 traffic flows E0 spike crate.
//! Decodes `NetFlow` v9 (RFC 3954) and IPFIX (RFC 7011) packets in a standalone worker process,
//! aggregates per-minute conversations under privacy levels 0–2 (refusing level 3), and flushes
//! summaries to SQLite via `wrendns-sqlite`. Not linked into `wrendns` or `wrendns-cmdb`.

pub mod aggregate;
pub mod capture;
pub mod ipfix;
pub mod model;
pub mod store;
pub mod template;
pub mod v9;

use std::net::IpAddr;

use crate::model::{DecodeError, DecodeStats, FlowRecord, PacketOutcome};
use crate::template::{SamplingTable, TemplateCache, be_u16};

/// Unified `NetFlow` v9 and IPFIX stateful decoder.
#[derive(Debug, Default)]
pub struct Decoder {
    templates: TemplateCache,
    sampling: SamplingTable,
    stats: DecodeStats,
}

impl Decoder {
    /// Create an empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Dispatch a datagram by its 2-byte version header (`9` = `NetFlow` v9, `10` = IPFIX).
    pub fn decode_packet<F>(
        &mut self,
        exporter: IpAddr,
        packet: &[u8],
        now_secs: u64,
        mut on_flow: F,
    ) -> Result<PacketOutcome, DecodeError>
    where
        F: FnMut(FlowRecord),
    {
        let Some(version) = be_u16(packet, 0) else {
            self.stats.packets_err = self.stats.packets_err.saturating_add(1);
            return Err(DecodeError::PacketTooShort);
        };
        let mut sampled_in_pkt = 0u64;
        let res = match version {
            9 => v9::decode_packet(
                exporter,
                packet,
                &mut self.templates,
                &mut self.sampling,
                now_secs,
                |flow| {
                    if flow.estimated {
                        sampled_in_pkt = sampled_in_pkt.saturating_add(1);
                    }
                    on_flow(flow);
                },
            ),
            10 => ipfix::decode_packet(
                exporter,
                packet,
                &mut self.templates,
                &mut self.sampling,
                now_secs,
                |flow| {
                    if flow.estimated {
                        sampled_in_pkt = sampled_in_pkt.saturating_add(1);
                    }
                    on_flow(flow);
                },
            ),
            other => Err(DecodeError::UnsupportedVersion(other)),
        };
        match res {
            Ok(outcome) => {
                self.stats.record(outcome);
                self.stats.sampled_flow_records = self
                    .stats
                    .sampled_flow_records
                    .saturating_add(sampled_in_pkt);
                Ok(outcome)
            }
            Err(err) => {
                self.stats.packets_err = self.stats.packets_err.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Cumulative decoder counters.
    pub const fn stats(&self) -> &DecodeStats {
        &self.stats
    }

    /// Cached templates count.
    pub fn template_count(&self) -> usize {
        self.templates.len()
    }
}
