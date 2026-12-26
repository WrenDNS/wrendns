// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001 (T48.1, ADR-1169) — RFC 7011 IPFIX packet decoder supporting enterprise IEs,
//! variable-length fields (§7), and template withdrawal (§8.1).

use std::net::IpAddr;

use crate::model::{DecodeError, FlowRecord, FlowVersion, PacketOutcome};
use crate::template::{
    DecodedRecord, FieldSpec, MAX_FIELDS_PER_TEMPLATE, SamplingTable, Template, TemplateCache,
    TemplateKey, be_u16, be_u32, decode_record_fields,
};

const IPFIX_HEADER_LEN: usize = 16;
const SET_HEADER_LEN: usize = 4;
const SET_TEMPLATE: u16 = 2;
const SET_OPTIONS_TEMPLATE: u16 = 3;
const MIN_DATA_SET_ID: u16 = 256;
const ENTERPRISE_BIT: u16 = 0x8000;

/// Decode a single IPFIX (RFC 7011) UDP datagram, streaming decoded flows into `on_flow`.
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
    if packet.len() < IPFIX_HEADER_LEN {
        return Err(DecodeError::PacketTooShort);
    }
    let version = be_u16(packet, 0).ok_or(DecodeError::PacketTooShort)?;
    if version != FlowVersion::Ipfix.wire_version() {
        return Err(DecodeError::UnsupportedVersion(version));
    }
    let msg_len = usize::from(be_u16(packet, 2).ok_or(DecodeError::PacketTooShort)?);
    if msg_len < IPFIX_HEADER_LEN || msg_len > packet.len() {
        return Err(DecodeError::InvalidLength);
    }
    let message = packet.get(..msg_len).ok_or(DecodeError::InvalidLength)?;

    let export_time = u64::from(be_u32(message, 4).ok_or(DecodeError::PacketTooShort)?);
    let domain_id = be_u32(message, 12).ok_or(DecodeError::PacketTooShort)?;
    let ts = if export_time > 0 {
        export_time
    } else {
        now_secs
    };

    let mut outcome = PacketOutcome {
        version: Some(FlowVersion::Ipfix),
        ..PacketOutcome::default()
    };

    let mut pos = IPFIX_HEADER_LEN;
    while pos < message.len() {
        let Some(set_id) = be_u16(message, pos) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let Some(set_len_u16) = be_u16(message, pos.saturating_add(2)) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        let set_len = usize::from(set_len_u16);
        let Some(end) = pos.checked_add(set_len) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        if set_len < SET_HEADER_LEN || end > message.len() {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }
        let Some(body) = message.get(pos.saturating_add(SET_HEADER_LEN)..end) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        pos = end;

        match set_id {
            SET_TEMPLATE => {
                parse_template_set(exporter, domain_id, body, templates, now_secs, &mut outcome);
            }
            SET_OPTIONS_TEMPLATE => {
                parse_options_template_set(
                    exporter,
                    domain_id,
                    body,
                    templates,
                    now_secs,
                    &mut outcome,
                );
            }
            id if id >= MIN_DATA_SET_ID => {
                parse_data_set(
                    exporter,
                    domain_id,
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

fn read_field_spec(body: &[u8], off: &mut usize) -> Option<FieldSpec> {
    let raw_id = be_u16(body, *off)?;
    let length = be_u16(body, off.saturating_add(2))?;
    *off = off.checked_add(4)?;
    if raw_id & ENTERPRISE_BIT != 0 {
        let enterprise_id = be_u32(body, *off)?;
        *off = off.checked_add(4)?;
        Some(FieldSpec {
            enterprise_id,
            field_type: raw_id & !ENTERPRISE_BIT,
            length,
        })
    } else {
        Some(FieldSpec {
            enterprise_id: 0,
            field_type: raw_id,
            length,
        })
    }
}

fn parse_template_set(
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

        let key = TemplateKey {
            exporter,
            version: FlowVersion::Ipfix,
            domain_id,
            template_id,
        };

        // RFC 7011 §8.1: field_count == 0 withdraws the template.
        if field_count_u16 == 0 {
            if template_id >= MIN_DATA_SET_ID && templates.remove(&key) {
                outcome.templates_withdrawn = outcome.templates_withdrawn.saturating_add(1);
            }
            continue;
        }

        let field_count = usize::from(field_count_u16);
        let mut fields = Vec::with_capacity(field_count.min(MAX_FIELDS_PER_TEMPLATE));
        let mut truncated = false;
        for _ in 0..field_count {
            let Some(spec) = read_field_spec(body, &mut off) else {
                truncated = true;
                break;
            };
            if field_count <= MAX_FIELDS_PER_TEMPLATE {
                fields.push(spec);
            }
        }
        if truncated {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }
        if template_id < MIN_DATA_SET_ID || field_count > MAX_FIELDS_PER_TEMPLATE {
            continue;
        }

        let evicted = templates.insert(key, Template::new(false, 0, fields, now_secs), now_secs);
        outcome.templates_evicted = outcome.templates_evicted.saturating_add(evicted);
        outcome.template_records = outcome.template_records.saturating_add(1);
    }
}

fn parse_options_template_set(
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

        let key = TemplateKey {
            exporter,
            version: FlowVersion::Ipfix,
            domain_id,
            template_id,
        };

        // RFC 7011 §8.1: field_count == 0 withdraws the options template.
        if field_count_u16 == 0 {
            if template_id >= MIN_DATA_SET_ID && templates.remove(&key) {
                outcome.templates_withdrawn = outcome.templates_withdrawn.saturating_add(1);
            }
            continue;
        }

        let Some(scope_count_u16) = be_u16(body, off) else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        };
        off = off.saturating_add(2);

        let field_count = usize::from(field_count_u16);
        let scope_count = usize::from(scope_count_u16);
        let mut fields = Vec::with_capacity(field_count.min(MAX_FIELDS_PER_TEMPLATE));
        let mut truncated = false;
        for _ in 0..field_count {
            let Some(spec) = read_field_spec(body, &mut off) else {
                truncated = true;
                break;
            };
            if field_count <= MAX_FIELDS_PER_TEMPLATE {
                fields.push(spec);
            }
        }
        if truncated {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
            break;
        }
        if template_id < MIN_DATA_SET_ID
            || field_count > MAX_FIELDS_PER_TEMPLATE
            || scope_count > field_count
        {
            continue;
        }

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
fn parse_data_set<F>(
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
        version: FlowVersion::Ipfix,
        domain_id,
        template_id,
    };
    let Some(tpl) = templates.get_mut(&key, now_secs) else {
        outcome.unknown_template_sets = outcome.unknown_template_sets.saturating_add(1);
        return;
    };

    let rate = sampling.rate(exporter, FlowVersion::Ipfix, domain_id);
    let mut off = 0usize;
    while off < body.len() {
        // Skip trailing zero-padding bytes at the end of a fixed-length or variable-length set.
        if let Some(fixed) = tpl.fixed_len
            && body.len().saturating_sub(off) < fixed
        {
            break;
        }
        if tpl.fixed_len.is_none()
            && let Some(rem) = body.get(off..)
            && rem.len() < 4
            && rem.iter().all(|&b| b == 0)
        {
            break;
        }
        let Some(slice) = body.get(off..) else {
            break;
        };
        let Some((decoded, consumed)) =
            decode_record_fields(tpl, slice, exporter, FlowVersion::Ipfix, ts, rate)
        else {
            outcome.truncated_sets = outcome.truncated_sets.saturating_add(1);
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
                sampling.set(exporter, FlowVersion::Ipfix, domain_id, new_rate, now_secs);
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
