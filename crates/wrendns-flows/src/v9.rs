// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001 (T48.1, ADR-1169) — RFC 3954 `NetFlow` Version 9 packet decoder.

use std::net::IpAddr;

use crate::model::{DecodeError, FlowRecord, FlowVersion, PacketOutcome};
use crate::template::{
    DecodedRecord, FieldSpec, MAX_FIELDS_PER_TEMPLATE, SamplingTable, Template, TemplateCache,
    TemplateKey, be_u16, be_u32, decode_record_fields,
};

const V9_HEADER_LEN: usize = 20;
const FLOWSET_HEADER_LEN: usize = 4;
const FLOWSET_TEMPLATE: u16 = 0;
const FLOWSET_OPTIONS_TEMPLATE: u16 = 1;
const MIN_DATA_FLOWSET_ID: u16 = 256;

/// Decode a single `NetFlow` v9 UDP datagram, streaming decoded flows into `on_flow`.
pub fn decode_packet<F>(
    exporter: IpAddr,
    packet: &[u8],
    templates: &mut TemplateCache,
    sampling: &mut SamplingTable,
    now_secs: u64,
    mut on_flow: F,
) -> Result<PacketOutcome, DecodeError>
where
    F: FnMut(FlowRecord),
{
    if packet.len() < V9_HEADER_LEN {
        return Err(DecodeError::PacketTooShort);
    }
    let version = be_u16(packet, 0).ok_or(DecodeError::PacketTooShort)?;
    if version != FlowVersion::NetFlowV9.wire_version() {
        return Err(DecodeError::UnsupportedVersion(version));
    }

    let unix_secs = u64::from(be_u32(packet, 8).ok_or(DecodeError::PacketTooShort)?);
    let source_id = be_u32(packet, 16).ok_or(DecodeError::PacketTooShort)?;
    let ts = if unix_secs > 0 { unix_secs } else { now_secs };

    let mut outcome = PacketOutcome {
        version: Some(FlowVersion::NetFlowV9),
        ..PacketOutcome::default()
    };

    let mut pos = V9_HEADER_LEN;
    while pos < packet.len() {
        let Some(flowset_id) = be_u16(packet, pos) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let Some(flowset_len_u16) = be_u16(packet, pos.saturating_add(2)) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let flowset_len = usize::from(flowset_len_u16);
        let Some(end) = pos.checked_add(flowset_len) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        if flowset_len < FLOWSET_HEADER_LEN || end > packet.len() {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }
        let Some(body) = packet.get(pos.saturating_add(FLOWSET_HEADER_LEN)..end) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        pos = end;

        match flowset_id {
            FLOWSET_TEMPLATE => {
                parse_template_flowset(
                    exporter,
                    source_id,
                    body,
                    templates,
                    now_secs,
                    &mut outcome,
                );
            }
            FLOWSET_OPTIONS_TEMPLATE => {
                parse_options_template_flowset(
                    exporter,
                    source_id,
                    body,
                    templates,
                    now_secs,
                    &mut outcome,
                );
            }
            id if id >= MIN_DATA_FLOWSET_ID => {
                parse_data_flowset(
                    exporter,
                    source_id,
                    id,
                    body,
                    templates,
                    sampling,
                    ts,
                    now_secs,
                    &mut outcome,
                    &mut on_flow,
                );
            }
            _ => {}
        }
    }

    Ok(outcome)
}

fn parse_template_flowset(
    exporter: IpAddr,
    domain_id: u32,
    body: &[u8],
    templates: &mut TemplateCache,
    now_secs: u64,
    outcome: &mut PacketOutcome,
) {
    let mut off = 0usize;
    while off.saturating_add(4) <= body.len() {
        let Some(template_id) = be_u16(body, off) else {
            break;
        };
        let Some(field_count_u16) = be_u16(body, off.saturating_add(2)) else {
            break;
        };
        off = off.saturating_add(4);

        let field_count = usize::from(field_count_u16);
        let Some(fields_bytes) = field_count.checked_mul(4) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let Some(fields_end) = off.checked_add(fields_bytes) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        if fields_end > body.len() {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }
        if template_id < MIN_DATA_FLOWSET_ID
            || field_count == 0
            || field_count > MAX_FIELDS_PER_TEMPLATE
        {
            off = fields_end;
            continue;
        }

        let mut fields = Vec::with_capacity(field_count);
        let mut ok = true;
        for i in 0..field_count {
            let f_off = off.saturating_add(i.saturating_mul(4));
            let (Some(field_type), Some(length)) =
                (be_u16(body, f_off), be_u16(body, f_off.saturating_add(2)))
            else {
                ok = false;
                break;
            };
            fields.push(FieldSpec {
                enterprise_id: 0,
                field_type,
                length,
            });
        }
        off = fields_end;
        if !ok {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }

        let key = TemplateKey {
            exporter,
            version: FlowVersion::NetFlowV9,
            domain_id,
            template_id,
        };
        let evicted = templates.insert(key, Template::new(false, 0, fields, now_secs), now_secs);
        outcome.templates_evicted = outcome.templates_evicted.saturating_add(evicted);
        outcome.template_records = outcome.template_records.saturating_add(1);
    }
}

fn parse_options_template_flowset(
    exporter: IpAddr,
    domain_id: u32,
    body: &[u8],
    templates: &mut TemplateCache,
    now_secs: u64,
    outcome: &mut PacketOutcome,
) {
    let mut off = 0usize;
    while off.saturating_add(6) <= body.len() {
        let Some(template_id) = be_u16(body, off) else {
            break;
        };
        let Some(scope_len_u16) = be_u16(body, off.saturating_add(2)) else {
            break;
        };
        let Some(option_len_u16) = be_u16(body, off.saturating_add(4)) else {
            break;
        };
        off = off.saturating_add(6);

        let scope_len = usize::from(scope_len_u16);
        let option_len = usize::from(option_len_u16);
        let Some(total_len) = scope_len.checked_add(option_len) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let Some(end) = off.checked_add(total_len) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        if end > body.len() {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }

        let scope_count = scope_len / 4;
        let option_count = option_len / 4;
        let total_fields = scope_count.saturating_add(option_count);
        if template_id < MIN_DATA_FLOWSET_ID
            || total_fields == 0
            || total_fields > MAX_FIELDS_PER_TEMPLATE
            || !scope_len.is_multiple_of(4)
            || !option_len.is_multiple_of(4)
        {
            off = end;
            continue;
        }

        let mut fields = Vec::with_capacity(total_fields);
        let mut ok = true;
        for i in 0..total_fields {
            let f_off = off.saturating_add(i.saturating_mul(4));
            let (Some(field_type), Some(length)) =
                (be_u16(body, f_off), be_u16(body, f_off.saturating_add(2)))
            else {
                ok = false;
                break;
            };
            fields.push(FieldSpec {
                enterprise_id: 0,
                field_type,
                length,
            });
        }
        off = end;
        if !ok {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }

        let key = TemplateKey {
            exporter,
            version: FlowVersion::NetFlowV9,
            domain_id,
            template_id,
        };
        let evicted = templates.insert(
            key,
            Template::new(true, scope_count, fields, now_secs),
            now_secs,
        );
        outcome.templates_evicted = outcome.templates_evicted.saturating_add(evicted);
        outcome.options_template_records = outcome.options_template_records.saturating_add(1);
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_data_flowset<F>(
    exporter: IpAddr,
    domain_id: u32,
    template_id: u16,
    body: &[u8],
    templates: &mut TemplateCache,
    sampling: &mut SamplingTable,
    ts: u64,
    now_secs: u64,
    outcome: &mut PacketOutcome,
    on_flow: &mut F,
) where
    F: FnMut(FlowRecord),
{
    let key = TemplateKey {
        exporter,
        version: FlowVersion::NetFlowV9,
        domain_id,
        template_id,
    };
    let Some(tpl) = templates.get_mut(&key, now_secs) else {
        outcome.unknown_template_sets = outcome.unknown_template_sets.saturating_add(1);
        return;
    };
    let Some(rec_len) = tpl.fixed_len else {
        return;
    };
    if rec_len == 0 {
        return;
    }

    let rate = sampling.rate(exporter, FlowVersion::NetFlowV9, domain_id);
    let mut off = 0usize;
    while off.saturating_add(rec_len) <= body.len() {
        let Some(slice) = body.get(off..off.saturating_add(rec_len)) else {
            break;
        };
        let Some((decoded, consumed)) =
            decode_record_fields(tpl, slice, exporter, FlowVersion::NetFlowV9, ts, rate)
        else {
            break;
        };
        if consumed == 0 {
            break;
        }
        off = off.saturating_add(consumed);
        match decoded {
            DecodedRecord::Flow(flow) => {
                outcome.flow_records = outcome.flow_records.saturating_add(1);
                on_flow(flow);
            }
            DecodedRecord::Sampling(new_rate) => {
                sampling.set(
                    exporter,
                    FlowVersion::NetFlowV9,
                    domain_id,
                    new_rate,
                    now_secs,
                );
                outcome.options_data_records = outcome.options_data_records.saturating_add(1);
            }
            DecodedRecord::Skipped => {
                if tpl.is_options {
                    outcome.options_data_records = outcome.options_data_records.saturating_add(1);
                }
            }
        }
    }
}
