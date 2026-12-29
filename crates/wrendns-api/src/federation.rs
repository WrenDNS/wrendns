//! Federated reads (REQ: CLU-002, OBS-012; `spec/12` §6): merging what every node answers.
//!
//! - Counters sum (time buckets, by status, type, rcode, group).
//! - Top lists merge Space-Saving counts: per key, counts and error bounds add up, so the true
//!   count still lies in `[count - errorBound, count]`.
//! - Latency rows merge by count-weighted percentiles: approximate (each node sends its
//!   percentiles, not its histogram); exact HDR merging is a follow-up.
//! - Query-log pages are a k-way merge by time with a per-node position in the cursor.

use std::collections::{BTreeMap, HashMap};

use crate::model::{
    ClientStatusCounts, LatencyRow, QueryPage, QueryRow, ScanStats, TimeBucket, TopItem,
};

/// The most buckets one peer is asked for at once. A bucket is about 0.5–2 KB of JSON, so a
/// chunk stays well under the cluster channel's 1 MiB answer.
pub const TIMESERIES_CHUNK: u64 = 240;

/// REQ: CLU-002, CLU-004 (ADR-1141) — the most windows one federated time-series read asks of a
/// peer: 256 windows of [`TIMESERIES_CHUNK`] buckets. A longer range is cut to its newest
/// windows (the oldest are not asked for), so a request such as `step=second` over 30 days is
/// 256 calls, not ten thousand. The longest range any documented step asks for is 88 windows.
pub const TIMESERIES_MAX_WINDOWS: usize = 256;

/// REQ: CLU-002 (regression 2026-11-16) — `[from_s, to_s)` split into consecutive windows of
/// at most [`TIMESERIES_CHUNK`] buckets of `step`, each asked of a peer on its own: a busy
/// node's 24 hours of minutes is over the cluster channel's 1 MiB frame, and a peer whose
/// answer is too large is dropped as "didn't answer". Ranges are half-open, so the windows
/// partition the buckets: none is counted twice.
#[must_use]
pub fn timeseries_chunks(step: crate::model::Step, from_s: u64, to_s: u64) -> Vec<(u64, u64)> {
    use crate::model::Step;
    let width = match step {
        Step::Second => 1,
        Step::Minute => 60,
        Step::Hour => 3600,
        Step::Day => 86_400,
    };
    let span = width * TIMESERIES_CHUNK;
    let mut out = Vec::new();
    // REQ: CLU-004 (ADR-1141) — only the newest windows are asked for, and the older ones are not
    // even walked: the start moves up to where the last `TIMESERIES_MAX_WINDOWS` begin.
    let newest = u64::try_from(TIMESERIES_MAX_WINDOWS).unwrap_or(u64::MAX);
    let covered = span.saturating_mul(newest);
    let windows_from = from_s.max(to_s.saturating_sub(covered));
    // Keep the windows aligned to the original start, so a clamped read's windows are the same
    // ones an unclamped read would have made.
    let skipped = windows_from.saturating_sub(from_s) / span;
    let mut at = from_s.saturating_add(skipped.saturating_mul(span));
    while at < to_s {
        let end = to_s.min(at.saturating_add(span));
        out.push((at, end));
        at = end;
    }
    if out.len() > TIMESERIES_MAX_WINDOWS {
        out.drain(..out.len() - TIMESERIES_MAX_WINDOWS);
    }
    out
}

/// Sums buckets with the same start.
pub fn merge_timeseries(parts: Vec<Vec<TimeBucket>>) -> Vec<TimeBucket> {
    let mut by_start: BTreeMap<u64, TimeBucket> = BTreeMap::new();
    let add = |into: &mut BTreeMap<String, u32>, from: BTreeMap<String, u32>| {
        for (k, v) in from {
            *into.entry(k).or_default() += v;
        }
    };
    for b in parts.into_iter().flatten() {
        let t = by_start
            .entry(b.start_unix_seconds)
            .or_insert_with(|| TimeBucket {
                start_unix_seconds: b.start_unix_seconds,
                ..TimeBucket::default()
            });
        t.total += b.total;
        t.upstream_queries += b.upstream_queries;
        t.upstream_failures += b.upstream_failures;
        t.slow += b.slow;
        add(&mut t.by_status, b.by_status);
        add(&mut t.by_qtype, b.by_qtype);
        add(&mut t.by_rcode, b.by_rcode);
        add(&mut t.by_group, b.by_group);
        add(&mut t.blocked_by_group, b.blocked_by_group);
        // REQ: OBS-027 — the bad answers broken down add up the same way.
        add(&mut t.servfail_by_status, b.servfail_by_status);
        add(&mut t.slow_by_status, b.slow_by_status);
        add(&mut t.servfail_by_upstream, b.servfail_by_upstream);
        add(&mut t.slow_by_upstream, b.slow_by_upstream);
        add(&mut t.slow_by_rcode, b.slow_by_rcode);
        // REQ: OBS-032 — flow joints add by key.
        add(&mut t.flow, b.flow);
        // REQ: OBS-030 — latency rows add element-wise.
        for (k, row) in b.latency_hist {
            let into = t.latency_hist.entry(k).or_default();
            if into.len() < row.len() {
                into.resize(row.len(), 0);
            }
            for (x, y) in into.iter_mut().zip(row) {
                *x += y;
            }
        }
    }
    by_start.into_values().collect()
}

/// REQ: OBS-018 (ADR-109) — every node's shadow-list counts, merged by list: hits and devices
/// add (a device seen by two nodes counts twice), the top names add by name (20 kept), the
/// earliest start and the latest hit win.
pub fn merge_shadow(
    parts: Vec<Vec<crate::model::ShadowListStats>>,
) -> Vec<crate::model::ShadowListStats> {
    let mut by: BTreeMap<String, crate::model::ShadowListStats> = BTreeMap::new();
    for s in parts.into_iter().flatten() {
        let Some(t) = by.get_mut(&s.list) else {
            by.insert(s.list.clone(), s);
            continue;
        };
        t.hits += s.hits;
        t.devices += s.devices;
        t.since = match (t.since.take(), s.since) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        t.last_hit_at = t.last_hit_at.take().max(s.last_hit_at);
        for n in s.top_names {
            match t.top_names.iter_mut().find(|x| x.name == n.name) {
                Some(x) => x.count += n.count,
                None => t.top_names.push(n),
            }
        }
        t.nodes.extend(s.nodes);
    }
    by.into_values()
        .map(|mut s| {
            s.top_names
                .sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
            s.top_names.truncate(20);
            s
        })
        .collect()
}

/// REQ: OBS-009 (T7.14) — every node's hits per list, added up by list name.
pub fn merge_list_hits(parts: Vec<BTreeMap<String, u64>>) -> BTreeMap<String, u64> {
    let mut by: BTreeMap<String, u64> = BTreeMap::new();
    for (list, n) in parts.into_iter().flatten() {
        *by.entry(list).or_insert(0) += n;
    }
    by
}

/// REQ: OBS-018 (ADR-109) — every node's over-blocking suspects, merged by name and ranked:
/// a normal answer soon after a block weighs ten retry bursts; at most `limit`.
pub fn merge_overblocking(
    parts: Vec<Vec<crate::model::OverblockSuspect>>,
    limit: usize,
) -> Vec<crate::model::OverblockSuspect> {
    let mut by: BTreeMap<String, crate::model::OverblockSuspect> = BTreeMap::new();
    for s in parts.into_iter().flatten() {
        let Some(t) = by.get_mut(&s.name) else {
            by.insert(s.name.clone(), s);
            continue;
        };
        t.devices += s.devices;
        t.retry_bursts += s.retry_bursts;
        t.allowed_after_block += s.allowed_after_block;
        if s.last_seen > t.last_seen {
            t.last_seen = s.last_seen;
        }
        for l in s.lists {
            if !t.lists.contains(&l) {
                t.lists.push(l);
            }
        }
        t.nodes.extend(s.nodes);
    }
    let mut v: Vec<_> = by.into_values().collect();
    let score = |s: &crate::model::OverblockSuspect| s.allowed_after_block * 10 + s.retry_bursts;
    v.sort_by(|a, b| {
        score(b)
            .cmp(&score(a))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.name.cmp(&b.name))
    });
    v.truncate(limit);
    v
}

/// Merges top lists: counts and error bounds add per key; heaviest `limit` first.
pub fn merge_top(parts: Vec<Vec<TopItem>>, limit: usize) -> Vec<TopItem> {
    let mut by_key: HashMap<String, TopItem> = HashMap::new();
    for item in parts.into_iter().flatten() {
        match by_key.get_mut(&item.key) {
            Some(t) => {
                t.count += item.count;
                t.error_bound += item.error_bound;
                if t.name.is_none() {
                    t.name = item.name;
                }
                if t.groups.is_empty() {
                    t.groups = item.groups;
                }
                // A peer on an older build sends no split: its queries count in `count` only.
                t.by_status = match (t.by_status, item.by_status) {
                    (Some(a), Some(b)) => Some(ClientStatusCounts {
                        blocked: a.blocked + b.blocked,
                        cached: a.cached + b.cached,
                        forwarded: a.forwarded + b.forwarded,
                    }),
                    (a, b) => a.or(b),
                };
            }
            None => {
                by_key.insert(item.key.clone(), item);
            }
        }
    }
    let mut v: Vec<TopItem> = by_key.into_values().collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    v.truncate(limit);
    v
}

/// Merges latency rows per key: counts add, percentiles are count-weighted (approximate),
/// the maximum is exact.
pub fn merge_latency(parts: Vec<Vec<LatencyRow>>) -> Vec<LatencyRow> {
    let mut by_key: BTreeMap<String, Vec<LatencyRow>> = BTreeMap::new();
    for r in parts.into_iter().flatten() {
        by_key.entry(r.key.clone()).or_default().push(r);
    }
    by_key
        .into_iter()
        .map(|(key, rows)| {
            let count: u64 = rows.iter().map(|r| r.count).sum();
            #[allow(clippy::cast_precision_loss)] // counts far below 2^52
            let w = |f: fn(&LatencyRow) -> f64| {
                if count == 0 {
                    0.0
                } else {
                    rows.iter().map(|r| f(r) * r.count as f64).sum::<f64>() / count as f64
                }
            };
            LatencyRow {
                key,
                count,
                p50_ms: w(|r| r.p50_ms),
                p90_ms: w(|r| r.p90_ms),
                p99_ms: w(|r| r.p99_ms),
                p999_ms: w(|r| r.p999_ms),
                max_ms: rows.iter().map(|r| r.max_ms).fold(0.0, f64::max),
            }
        })
        .collect()
}

/// Prefix of a federated query-log cursor.
pub const CURSOR_PREFIX: &str = "fed:";

/// Where each node's next page starts: before this time (exclusive, Unix µs), or `None` once
/// the node has nothing more.
pub type Bounds = BTreeMap<String, Option<u64>>;

/// Reads a federated cursor (`None` for no cursor or a node-local one).
pub fn decode_cursor(c: Option<&str>) -> Option<Bounds> {
    let body = c?.strip_prefix(CURSOR_PREFIX)?;
    let bytes = data_encoding_base64url(body)?;
    serde_json::from_slice(&bytes).ok()
}

fn encode_cursor(b: &Bounds) -> String {
    let json = serde_json::to_vec(b).unwrap_or_default();
    format!("{CURSOR_PREFIX}{}", base64url(&json))
}

/// Where `node`'s next page ends (exclusive, Unix µs; 0 = no end), or `None` to skip it: it
/// ran out, or it wasn't part of the paging when it started.
pub fn until(prev: &Bounds, node: &str, to_us: u64) -> Option<u64> {
    match prev.get(node) {
        None if prev.is_empty() => Some(to_us),
        None | Some(None) => None,
        Some(Some(b)) => Some(if to_us == 0 { *b } else { to_us.min(*b) }),
    }
}

/// One node's page for a federated read.
#[derive(Debug)]
pub struct NodePage {
    /// The node's ID (the cursor key).
    pub node: String,
    /// What to show in each row's `node` (its site).
    pub label: String,
    pub page: QueryPage,
    /// How many rows were asked of it.
    pub asked: usize,
}

/// Merges nodes' pages newest first and builds the cursor for the next page. Rows sharing the
/// exact microsecond with the last row taken from a node may be skipped on the next page.
pub fn merge_queries(pages: Vec<NodePage>, limit: usize, prev: &Bounds) -> QueryPage {
    let mut rows: Vec<(String, QueryRow)> = Vec::new();
    let mut scanned = ScanStats::default();
    let mut returned: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let client_truncated = pages.iter().any(|p| p.page.client_truncated);
    for p in pages {
        scanned.segments += p.page.scanned.segments;
        scanned.blocks_read += p.page.scanned.blocks_read;
        scanned.blocks_total += p.page.scanned.blocks_total;
        scanned.rows_scanned += p.page.scanned.rows_scanned;
        returned.insert(p.node.clone(), (p.page.items.len(), p.asked));
        for mut r in p.page.items {
            // Rows a node stores for others (ship mode) already name their node.
            if r.node.is_none() {
                r.node = Some(p.label.clone());
            }
            rows.push((p.node.clone(), r));
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.1.ts_unix_micros));
    rows.truncate(limit);
    let mut bounds = prev.clone();
    let mut more = false;
    for (node, (n, asked)) in &returned {
        let taken: Vec<&QueryRow> = rows
            .iter()
            .filter(|(k, _)| k == node)
            .map(|(_, r)| r)
            .collect();
        let exhausted = *n < *asked && taken.len() == *n;
        let bound = if exhausted {
            None
        } else {
            more = true;
            taken.last().map_or_else(
                || prev.get(node).copied().flatten(),
                |r| Some(r.ts_unix_micros),
            )
        };
        bounds.insert(node.clone(), bound);
    }
    QueryPage {
        items: rows.into_iter().map(|(_, r)| r).collect(),
        next_cursor: more.then(|| encode_cursor(&bounds)),
        has_more: None,
        scanned,
        missing_nodes: Vec::new(),
        client_truncated,
        location_unavailable: None,
    }
}

/// Prefix of a federated forward query-log cursor (`order=asc` / `after`).
pub const FORWARD_CURSOR_PREFIX: &str = "fwd:";

const MAX_FORWARD_CURSOR_BYTES: usize = 65_536;
const MAX_FORWARD_CURSOR_NODES: usize = 256;
const MAX_FORWARD_NODE_CURSOR_BYTES: usize = 4_096;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// REQ: OBS-003, CLU-002 (#202) — per-node watermarks for forward (`order=asc`) query-log
/// polling. Nodes not yet in `nodes` start from `start_us`; unreachable nodes keep their prior
/// watermark untouched so late-arriving rows are picked up when they recover.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForwardBounds {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub start_us: u64,
    #[serde(default)]
    pub nodes: BTreeMap<String, String>,
}

fn is_valid_qlog_cursor(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_FORWARD_NODE_CURSOR_BYTES {
        return false;
    }
    let mut it = s.split('.');
    let valid = it.next().and_then(|v| v.parse::<u64>().ok()).is_some()
        && it.next().and_then(|v| v.parse::<u16>().ok()).is_some()
        && it.next().and_then(|v| v.parse::<u32>().ok()).is_some()
        && it.next().and_then(|v| v.parse::<u32>().ok()).is_some()
        && it.next().and_then(|v| v.parse::<u32>().ok()).is_some();
    valid && it.next().is_none()
}

fn decode_forward_cursor_depth(c: &str, max_nest: u8) -> Option<ForwardBounds> {
    let body = c.strip_prefix(FORWARD_CURSOR_PREFIX)?;
    let bytes = data_encoding_base64url(body)?;
    if bytes.len() > MAX_FORWARD_CURSOR_BYTES {
        return None;
    }
    let bounds: ForwardBounds = serde_json::from_slice(&bytes).ok()?;
    if bounds.nodes.len() > MAX_FORWARD_CURSOR_NODES {
        return None;
    }
    for v in bounds.nodes.values() {
        if v.is_empty() || v.len() > MAX_FORWARD_NODE_CURSOR_BYTES {
            return None;
        }
        let ok = if max_nest > 0 && v.starts_with(FORWARD_CURSOR_PREFIX) {
            decode_forward_cursor_depth(v, max_nest - 1).is_some()
        } else {
            is_valid_qlog_cursor(v)
        };
        if !ok {
            return None;
        }
    }
    Some(bounds)
}

/// Validates a single peer's forward watermark (either a raw `qlog::Cursor` or a bounded nested
/// `fwd:` cursor for a peer holding shipped logs).
#[must_use]
pub fn is_valid_forward_node_cursor(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_FORWARD_NODE_CURSOR_BYTES
        && (is_valid_qlog_cursor(s) || decode_forward_cursor_depth(s, 0).is_some())
}

/// Decodes and validates a forward cursor (`fwd:<base64url>`).
#[must_use]
pub fn decode_forward_cursor(c: &str) -> Option<ForwardBounds> {
    decode_forward_cursor_depth(c, 1)
}

/// Encodes forward bounds as an opaque `fwd:<base64url>` cursor string.
#[must_use]
pub fn encode_forward_cursor(b: &ForwardBounds) -> String {
    let json = serde_json::to_vec(b).unwrap_or_default();
    format!("{FORWARD_CURSOR_PREFIX}{}", base64url(&json))
}

struct NodeStream {
    had_more: bool,
    tip: Option<String>,
    queue: std::collections::VecDeque<QueryRow>,
}

/// REQ: OBS-003, CLU-002 (#202) — merges forward (`order=asc`) pages via a position-preserving
/// k-way merge so each node's rows are always consumed as a strict prefix of its returned
/// position order (even when blocks overlap in time from late events). Unreachable nodes absent
/// from `pages` keep their previous watermark untouched in `prev`.
#[allow(clippy::too_many_lines)] // k-way merge plus nested/plain watermark advancement
pub fn merge_queries_forward(
    pages: Vec<NodePage>,
    limit: usize,
    prev: &ForwardBounds,
) -> QueryPage {
    let mut bounds = prev.clone();
    let mut scanned = ScanStats::default();
    let mut streams: BTreeMap<String, NodeStream> = BTreeMap::new();
    let client_truncated = pages.iter().any(|p| p.page.client_truncated);
    for p in pages {
        scanned.segments += p.page.scanned.segments;
        scanned.blocks_read += p.page.scanned.blocks_read;
        scanned.blocks_total += p.page.scanned.blocks_total;
        scanned.rows_scanned += p.page.scanned.rows_scanned;
        let label = p.label;
        let queue = p
            .page
            .items
            .into_iter()
            .map(|mut r| {
                if r.node.is_none() && !label.is_empty() {
                    r.node = Some(label.clone());
                }
                r
            })
            .collect();
        streams.insert(
            p.node,
            NodeStream {
                had_more: p.page.has_more.unwrap_or(false),
                tip: p.page.next_cursor,
                queue,
            },
        );
    }
    let mut picked: Vec<(String, QueryRow)> = Vec::new();
    while picked.len() < limit {
        let next_key = streams
            .iter()
            .filter_map(|(k, s)| s.queue.front().map(|r| (k, r)))
            .min_by(|(ka, ra), (kb, rb)| {
                ra.ts_unix_micros
                    .cmp(&rb.ts_unix_micros)
                    .then_with(|| ka.cmp(kb))
                    .then_with(|| ra.id.cmp(&rb.id))
            })
            .map(|(k, _)| k.clone());
        let Some(key) = next_key else {
            break;
        };
        if let Some(row) = streams.get_mut(&key).and_then(|s| s.queue.pop_front()) {
            picked.push((key, row));
        }
    }
    let mut merged_has_more = streams.values().any(|s| !s.queue.is_empty() || s.had_more);
    for (node_key, stream) in &streams {
        let taken: Vec<&QueryRow> = picked
            .iter()
            .filter(|(k, _)| k == node_key)
            .map(|(_, r)| r)
            .collect();
        if !stream.queue.is_empty() {
            merged_has_more = true;
            if !taken.is_empty() {
                let is_nested = prev
                    .nodes
                    .get(node_key)
                    .is_some_and(|t| t.starts_with(FORWARD_CURSOR_PREFIX))
                    || stream
                        .tip
                        .as_deref()
                        .is_some_and(|t| decode_forward_cursor_depth(t, 0).is_some());
                if is_nested {
                    let mut inner = prev
                        .nodes
                        .get(node_key)
                        .and_then(|t| decode_forward_cursor_depth(t, 0))
                        .or_else(|| {
                            stream
                                .tip
                                .as_deref()
                                .and_then(|t| decode_forward_cursor_depth(t, 0))
                                .map(|b| ForwardBounds {
                                    start_us: b.start_us,
                                    nodes: BTreeMap::new(),
                                })
                        })
                        .unwrap_or_default();
                    for r in &taken {
                        if let Some((src_key, local_pos)) =
                            r.id.as_deref()
                                .and_then(|id| id.strip_prefix(node_key)?.strip_prefix(':'))
                                .and_then(|s| s.rsplit_once(':'))
                            && is_valid_qlog_cursor(local_pos)
                        {
                            inner.nodes.insert(src_key.to_owned(), local_pos.to_owned());
                        }
                    }
                    let encoded = encode_forward_cursor(&inner);
                    if encoded.len() <= MAX_FORWARD_NODE_CURSOR_BYTES {
                        bounds.nodes.insert(node_key.clone(), encoded);
                    }
                } else if let Some(last_pos) = taken
                    .last()
                    .and_then(|r| r.id.as_deref())
                    .and_then(|id| id.rsplit_once(':').map(|(_, pos)| pos).or(Some(id)))
                    .filter(|pos| is_valid_qlog_cursor(pos))
                {
                    bounds.nodes.insert(node_key.clone(), last_pos.to_owned());
                }
            }
        } else if let Some(tip) = stream.tip.as_deref()
            && is_valid_forward_node_cursor(tip)
        {
            bounds.nodes.insert(node_key.clone(), tip.to_owned());
        }
    }
    QueryPage {
        items: picked.into_iter().map(|(_, r)| r).collect(),
        next_cursor: Some(encode_forward_cursor(&bounds)),
        has_more: Some(merged_has_more),
        scanned,
        missing_nodes: Vec::new(),
        client_truncated,
        location_unavailable: None,
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn data_encoding_base64url(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = u32::try_from(B64.iter().position(|&b| b == c)?).ok()?;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NameCount, OverblockSuspect, ShadowListStats};

    // REQ: OBS-009 (T7.14) — list hits add up by name over nodes; a list only one node has
    // used keeps its count, and a node with none (the API's own, say) adds nothing.
    #[test]
    fn obs_009_list_hits_merge() {
        let node = |rows: &[(&str, u64)]| {
            rows.iter()
                .map(|(l, n)| ((*l).to_owned(), *n))
                .collect::<BTreeMap<_, _>>()
        };
        let m = merge_list_hits(vec![
            node(&[("ads", 0), ("trackers", 0)]),
            node(&[("ads", 40), ("trackers", 2)]),
            node(&[("ads", 9), ("malware", 1)]),
        ]);
        assert_eq!(
            m.into_iter().collect::<Vec<_>>(),
            vec![
                ("ads".to_owned(), 49),
                ("malware".to_owned(), 1),
                ("trackers".to_owned(), 2)
            ]
        );
        assert!(merge_list_hits(Vec::new()).is_empty());
    }

    // REQ: CLU-002 (regression 2026-11-16) — 48 hours of minutes go to a peer as 12 windows of
    // 4 hours, end to end; a short window is one; an empty one none.
    #[test]
    fn clu_002_timeseries_windows_partition_the_range() {
        use crate::model::Step;
        let from = 1_791_072_030;
        let w = timeseries_chunks(Step::Minute, from, from + 48 * 3600);
        assert_eq!(w.len(), 12);
        assert_eq!(w[0], (from, from + 4 * 3600));
        assert!(w.windows(2).all(|p| p[0].1 == p[1].0));
        assert_eq!(w.last().map(|x| x.1), Some(from + 48 * 3600));
        assert_eq!(
            timeseries_chunks(Step::Minute, from, from + 3600),
            [(from, from + 3600)]
        );
        assert_eq!(
            timeseries_chunks(Step::Hour, from, from + 400 * 86_400).len(),
            40
        );
        assert_eq!(timeseries_chunks(Step::Second, from, from), []);
        // REQ: CLU-004 (ADR-1141) — a huge range (seconds over 30 days, or from the epoch) is cut
        // to its newest windows, which still end at the range's end and don't overlap.
        let to = 1_900_000_000;
        for from in [to - 30 * 86_400, 0] {
            let w = timeseries_chunks(Step::Second, from, to);
            assert_eq!(w.len(), TIMESERIES_MAX_WINDOWS, "from {from}");
            assert_eq!(w.last().map(|x| x.1), Some(to));
            assert!(w.windows(2).all(|p| p[0].1 == p[1].0));
        }
        // A range of up to 256 windows is not cut.
        let w = timeseries_chunks(Step::Minute, to - 86_400, to);
        assert_eq!(w.first().map(|x| x.0), Some(to - 86_400));
    }

    // REQ: OBS-018 — two nodes' shadow counts add up by list, top names by name, the earliest
    // start and latest hit win; suspects merge by name and rank allows above retries.
    #[test]
    fn obs_018_shadow_and_suspects_merge() {
        let s = |node: &str, hits, since: &str, top: &[(&str, u64)]| ShadowListStats {
            list: "candidate".into(),
            since: Some(since.into()),
            hits,
            devices: 1,
            top_names: top
                .iter()
                .map(|(n, c)| NameCount {
                    name: (*n).into(),
                    count: *c,
                })
                .collect(),
            last_hit_at: Some(format!("{since}-last")),
            nodes: vec![node.into()],
        };
        let m = merge_shadow(vec![
            vec![s(
                "pi",
                3,
                "2026-10-09T01",
                &[("a.example", 2), ("b.example", 1)],
            )],
            vec![s("pod", 5, "2026-10-08T23", &[("b.example", 4)])],
        ]);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].hits, m[0].devices), (8, 2));
        assert_eq!(m[0].since.as_deref(), Some("2026-10-08T23"));
        assert_eq!(
            (m[0].top_names[0].name.as_str(), m[0].top_names[0].count),
            ("b.example", 5)
        );
        assert_eq!(m[0].nodes, ["pi", "pod"]);
        let o = |name: &str, retries, allowed, list: &str| OverblockSuspect {
            name: name.into(),
            lists: vec![list.into()],
            devices: 1,
            retry_bursts: retries,
            allowed_after_block: allowed,
            last_seen: "2026-10-09T00:00:00.000Z".into(),
            nodes: Vec::new(),
        };
        let v = merge_overblocking(
            vec![
                vec![
                    o("ads.example", 9, 0, "oisd"),
                    o("shop.example", 0, 1, "hagezi"),
                ],
                vec![o("shop.example", 1, 0, "oisd")],
            ],
            10,
        );
        assert_eq!(
            v[0].name, "shop.example",
            "an allow after a block weighs more"
        );
        assert_eq!(
            (v[0].retry_bursts, v[0].allowed_after_block, v[0].devices),
            (1, 1, 2)
        );
        assert_eq!(v[0].lists, ["hagezi", "oisd"]);
        assert_eq!(merge_overblocking(vec![v], 1).len(), 1, "limited");
    }

    fn bucket(start: u64, total: u32, blocked: u32, group: &str) -> TimeBucket {
        let mut b = TimeBucket {
            start_unix_seconds: start,
            total,
            ..TimeBucket::default()
        };
        b.by_status.insert("blocked".into(), blocked);
        b.by_group.insert(group.into(), total);
        b
    }

    fn row(ts: u64, name: &str) -> QueryRow {
        QueryRow {
            id: None,
            time: String::new(),
            ts_unix_micros: ts,
            client: "192.168.1.2".into(),
            client_name: None,
            group: None,
            name: name.into(),
            qtype: "A".into(),
            status: "forwarded".into(),
            rcode: None,
            proto: "udp".into(),
            list: None,
            rule: None,
            total_ms: 1.0,
            upstream_ms: 0.5,
            response_bytes: 40,
            answers: 1,
            answer: None,
            location: None,
            location_unavailable: None,
            node: None,
        }
    }

    // REQ: CLU-002 — counters sum per bucket, by every breakdown.
    #[test]
    fn clu_002_timeseries_sum_per_bucket() {
        let m = merge_timeseries(vec![
            vec![bucket(60, 10, 2, "IOT"), bucket(120, 5, 0, "IOT")],
            vec![bucket(60, 7, 1, "Trust")],
        ]);
        assert_eq!(m.len(), 2);
        assert_eq!(
            (
                m[0].start_unix_seconds,
                m[0].total,
                m[0].by_status["blocked"]
            ),
            (60, 17, 3)
        );
        assert_eq!((m[0].by_group["IOT"], m[0].by_group["Trust"]), (10, 7));
        assert_eq!(m[1].total, 5);
    }

    // REQ: OBS-012 — Space-Saving lists merge by adding counts and error bounds.
    #[test]
    fn obs_012_top_lists_merge_counts_and_bounds() {
        let item = |k: &str, c, e| TopItem {
            key: k.into(),
            name: None,
            count: c,
            error_bound: e,
            groups: Vec::new(),
            by_status: None,
        };
        let m = merge_top(
            vec![
                vec![item("a.test", 10, 1), item("b.test", 8, 0)],
                vec![item("b.test", 5, 2), item("c.test", 1, 0)],
            ],
            2,
        );
        assert_eq!(m.len(), 2);
        assert_eq!(
            (m[0].key.as_str(), m[0].count, m[0].error_bound),
            ("b.test", 13, 2)
        );
        assert_eq!((m[1].key.as_str(), m[1].count), ("a.test", 10));
    }

    // REQ: OBS-012 — clients' status splits add up across nodes; a node that sends none (an
    // older build) leaves the others' split as it is.
    #[test]
    fn obs_012_top_clients_merge_status_splits() {
        let item = |c, s: Option<(u64, u64, u64)>| TopItem {
            key: "10.0.0.7".into(),
            name: None,
            count: c,
            error_bound: 0,
            groups: Vec::new(),
            by_status: s.map(|(blocked, cached, forwarded)| ClientStatusCounts {
                blocked,
                cached,
                forwarded,
            }),
        };
        let m = merge_top(
            vec![
                vec![item(10, Some((4, 3, 2)))],
                vec![item(5, Some((1, 1, 3)))],
                vec![item(7, None)],
            ],
            5,
        );
        assert_eq!(m[0].count, 22);
        assert_eq!(
            m[0].by_status,
            Some(ClientStatusCounts {
                blocked: 5,
                cached: 4,
                forwarded: 5
            })
        );
        let only_old = merge_top(vec![vec![item(7, None)], vec![item(2, None)]], 5);
        assert_eq!(only_old[0].by_status, None);
    }

    #[test]
    fn obs_012_latency_merges_weighted_with_the_exact_max() {
        let r = |c, p, max| LatencyRow {
            key: "cache/udp".into(),
            count: c,
            p50_ms: p,
            p90_ms: p,
            p99_ms: p,
            p999_ms: p,
            max_ms: max,
        };
        let m = merge_latency(vec![vec![r(30, 1.0, 5.0)], vec![r(10, 5.0, 9.0)]]);
        assert_eq!(m[0].count, 40);
        assert!((m[0].p50_ms - 2.0).abs() < 1e-9);
        assert!((m[0].max_ms - 9.0).abs() < 1e-9);
    }

    // REQ: CLU-002 — query pages merge newest first, and the cursor resumes each node where
    // its rows stopped; a node that ran out stays out.
    #[test]
    fn clu_002_query_pages_merge_and_resume() {
        let page = |rows: Vec<QueryRow>| QueryPage {
            items: rows,
            next_cursor: None,
            has_more: None,
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        };
        let first = merge_queries(
            vec![
                NodePage {
                    node: "a".into(),
                    label: "k8s".into(),
                    page: page(vec![row(100, "a1"), row(80, "a2"), row(60, "a3")]),
                    asked: 3,
                },
                NodePage {
                    node: "b".into(),
                    label: "pi".into(),
                    page: page(vec![row(90, "b1")]),
                    asked: 3,
                },
            ],
            3,
            &Bounds::new(),
        );
        let names: Vec<_> = first.items.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a1", "b1", "a2"]);
        assert_eq!(first.items[1].node.as_deref(), Some("pi"));
        let bounds = decode_cursor(first.next_cursor.as_deref()).unwrap();
        assert_eq!(bounds["a"], Some(80));
        assert_eq!(
            bounds["b"], None,
            "b returned fewer rows than asked and all were taken"
        );
        assert!(decode_cursor(Some("not-federated")).is_none());
        // Everything exhausted: no next cursor.
        let last = merge_queries(
            vec![NodePage {
                node: "a".into(),
                label: "k8s".into(),
                page: page(vec![row(60, "a3")]),
                asked: 3,
            }],
            3,
            &bounds,
        );
        assert!(last.next_cursor.is_none());
        assert_eq!(base64url(b"hello?"), "aGVsbG8_");
        assert_eq!(data_encoding_base64url("aGVsbG8_").unwrap(), b"hello?");
    }

    // REQ: OBS-003, CLU-002 (#202) — unreachable nodes keep their prior watermark (or absent
    // entry starting from start_us) so late-arriving rows are delivered without duplicating others.
    #[test]
    fn clu_002_forward_cursor_survives_unreachable_and_late_node() {
        let frow = |node: &str, pos: &str, ts: u64, name: &str| {
            let mut r = row(ts, name);
            r.id = Some(format!("{node}:{pos}"));
            r
        };
        let fpage = |rows: Vec<QueryRow>, tip: Option<&str>, has_more: bool| QueryPage {
            items: rows,
            next_cursor: tip.map(str::to_owned),
            has_more: Some(has_more),
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        };
        let init = ForwardBounds {
            start_us: 100,
            nodes: BTreeMap::new(),
        };
        // Poll 1: node b unreachable; node a answers rows at ts 200 and 300.
        let p1 = merge_queries_forward(
            vec![NodePage {
                node: "a".into(),
                label: "site-a".into(),
                page: fpage(
                    vec![
                        frow("a", "10.0.0.0.0", 200, "a1"),
                        frow("a", "10.0.0.0.1", 300, "a2"),
                    ],
                    Some("10.0.0.0.1"),
                    false,
                ),
                asked: 10,
            }],
            10,
            &init,
        );
        assert_eq!(p1.has_more, Some(false));
        let b1 = decode_forward_cursor(p1.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(b1.start_us, 100);
        assert_eq!(b1.nodes.get("a").map(String::as_str), Some("10.0.0.0.1"));
        assert!(!b1.nodes.contains_key("b"));

        // Poll 2: node b recovers with a late row at ts 150 (older than node a's poll-1 rows).
        let p2 = merge_queries_forward(
            vec![
                NodePage {
                    node: "a".into(),
                    label: "site-a".into(),
                    page: fpage(vec![], Some("10.0.0.0.1"), false),
                    asked: 10,
                },
                NodePage {
                    node: "b".into(),
                    label: "site-b".into(),
                    page: fpage(
                        vec![frow("b", "10.1.0.0.0", 150, "b1")],
                        Some("10.1.0.0.0"),
                        false,
                    ),
                    asked: 10,
                },
            ],
            10,
            &b1,
        );
        let names2: Vec<_> = p2.items.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names2, ["b1"]);
        let b2 = decode_forward_cursor(p2.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(b2.nodes.get("a").map(String::as_str), Some("10.0.0.0.1"));
        assert_eq!(b2.nodes.get("b").map(String::as_str), Some("10.1.0.0.0"));

        // Poll 3: node b unreachable again; its poll-2 watermark must stay untouched.
        let p3 = merge_queries_forward(
            vec![NodePage {
                node: "a".into(),
                label: "site-a".into(),
                page: fpage(
                    vec![frow("a", "10.0.0.0.2", 400, "a3")],
                    Some("10.0.0.0.2"),
                    false,
                ),
                asked: 10,
            }],
            10,
            &b2,
        );
        let b3 = decode_forward_cursor(p3.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(b3.nodes.get("a").map(String::as_str), Some("10.0.0.0.2"));
        assert_eq!(b3.nodes.get("b").map(String::as_str), Some("10.1.0.0.0"));
        assert!(decode_forward_cursor("bad").is_none());
    }

    // REQ: OBS-003, CLU-002 (#202) — truncating a merged forward page never advances a node's
    // watermark past rows that did not fit in the returned page.
    #[test]
    fn clu_002_forward_cursor_truncation_does_not_skip_untaken_rows() {
        let frow = |node: &str, pos: &str, ts: u64, name: &str| {
            let mut r = row(ts, name);
            r.id = Some(format!("{node}:{pos}"));
            r
        };
        let fpage = |rows: Vec<QueryRow>, tip: Option<&str>, has_more: bool| QueryPage {
            items: rows,
            next_cursor: tip.map(str::to_owned),
            has_more: Some(has_more),
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        };
        let mut prev = ForwardBounds::default();
        prev.nodes.insert("b".into(), "10.1.0.0.0".into());
        // Node a takes slots 1 and 2; node b's rows are partially (ts 300) and completely deferred.
        let p = merge_queries_forward(
            vec![
                NodePage {
                    node: "a".into(),
                    label: "a".into(),
                    page: fpage(
                        vec![
                            frow("a", "10.0.0.0.0", 100, "a1"),
                            frow("a", "10.0.0.0.1", 200, "a2"),
                        ],
                        Some("10.0.0.0.1"),
                        false,
                    ),
                    asked: 3,
                },
                NodePage {
                    node: "b".into(),
                    label: "b".into(),
                    page: fpage(
                        vec![
                            frow("b", "10.1.0.0.1", 250, "b1"),
                            frow("b", "10.1.0.0.2", 300, "b2"),
                        ],
                        Some("10.1.0.0.2"),
                        false,
                    ),
                    asked: 3,
                },
            ],
            3,
            &prev,
        );
        assert_eq!(
            p.items.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["a1", "a2", "b1"]
        );
        assert_eq!(p.has_more, Some(true));
        let b = decode_forward_cursor(p.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(b.nodes.get("a").map(String::as_str), Some("10.0.0.0.1"));
        assert_eq!(
            b.nodes.get("b").map(String::as_str),
            Some("10.1.0.0.1"),
            "b must stop at b1, not b2"
        );

        // When 0 rows are taken from b, b's previous watermark stays unchanged.
        let p_zero = merge_queries_forward(
            vec![
                NodePage {
                    node: "a".into(),
                    label: "a".into(),
                    page: fpage(
                        vec![frow("a", "10.0.0.0.0", 100, "a1")],
                        Some("10.0.0.0.0"),
                        false,
                    ),
                    asked: 1,
                },
                NodePage {
                    node: "b".into(),
                    label: "b".into(),
                    page: fpage(
                        vec![frow("b", "10.1.0.0.1", 250, "b1")],
                        Some("10.1.0.0.1"),
                        false,
                    ),
                    asked: 1,
                },
            ],
            1,
            &prev,
        );
        assert_eq!(p_zero.has_more, Some(true));
        let b_zero = decode_forward_cursor(p_zero.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(
            b_zero.nodes.get("b").map(String::as_str),
            Some("10.1.0.0.0")
        );
    }

    // REQ: OBS-003, CLU-002, CLU-007 (#202) — truncating a nested shipped forward page keeps
    // per-source inner watermarks (including when node_key contains ':').
    #[test]
    fn clu_002_forward_cursor_nested_shipped_truncation() {
        let frow = |id: &str, ts: u64, name: &str| {
            let mut r = row(ts, name);
            r.id = Some(id.to_owned());
            r
        };
        let fpage = |rows: Vec<QueryRow>, tip: Option<&str>, has_more: bool| QueryPage {
            items: rows,
            next_cursor: tip.map(str::to_owned),
            has_more: Some(has_more),
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        };
        let mut inner_prev = ForwardBounds {
            start_us: 50,
            nodes: BTreeMap::new(),
        };
        inner_prev
            .nodes
            .insert("shipped:s1".into(), "10.1.0.0.0".into());
        let mut prev = ForwardBounds {
            start_us: 50,
            nodes: BTreeMap::new(),
        };
        prev.nodes
            .insert("site:node-a".into(), encode_forward_cursor(&inner_prev));
        let mut inner_tip = inner_prev.clone();
        inner_tip.nodes.insert("self".into(), "10.0.0.0.1".into());
        inner_tip
            .nodes
            .insert("shipped:s1".into(), "10.1.0.0.2".into());

        let p = merge_queries_forward(
            vec![
                NodePage {
                    node: "site:node-a".into(),
                    label: "site-a".into(),
                    page: fpage(
                        vec![
                            frow("site:node-a:self:10.0.0.0.0", 100, "a0"),
                            frow("site:node-a:shipped:s1:10.1.0.0.1", 150, "s1"),
                            frow("site:node-a:self:10.0.0.0.1", 300, "a1"),
                        ],
                        Some(&encode_forward_cursor(&inner_tip)),
                        false,
                    ),
                    asked: 3,
                },
                NodePage {
                    node: "node-b".into(),
                    label: String::new(),
                    page: fpage(
                        vec![frow("node-b:10.2.0.0.0", 120, "b0")],
                        Some("10.2.0.0.0"),
                        false,
                    ),
                    asked: 3,
                },
            ],
            3,
            &prev,
        );
        assert_eq!(
            p.items.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["a0", "b0", "s1"]
        );
        assert_eq!(p.items[1].node, None, "empty label does not set Some(\"\")");
        assert_eq!(p.has_more, Some(true));
        let outer = decode_forward_cursor(p.next_cursor.as_deref().unwrap()).unwrap();
        let inner =
            decode_forward_cursor(outer.nodes.get("site:node-a").unwrap()).expect("nested fwd:");
        assert_eq!(
            inner.nodes.get("self").map(String::as_str),
            Some("10.0.0.0.0")
        );
        assert_eq!(
            inner.nodes.get("shipped:s1").map(String::as_str),
            Some("10.1.0.0.1")
        );
        assert_eq!(
            outer.nodes.get("node-b").map(String::as_str),
            Some("10.2.0.0.0")
        );
    }

    // REQ: OBS-003, CLU-002 (#202) — when a node's blocks overlap in time (late events), the
    // k-way merge consumes each node strictly in its returned position order so truncation never
    // drops or duplicates rows.
    #[test]
    fn clu_002_forward_cursor_overlapping_blocks_no_drops_no_dups() {
        let frow = |node: &str, pos: &str, ts: u64, name: &str| {
            let mut r = row(ts, name);
            r.id = Some(format!("{node}:{pos}"));
            r
        };
        let fpage = |rows: Vec<QueryRow>, tip: Option<&str>, has_more: bool| QueryPage {
            items: rows,
            next_cursor: tip.map(str::to_owned),
            has_more: Some(has_more),
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        };
        // Node a has a late event in block 1 (ts=200) after block 0 row 5 (ts=300).
        let a_rows = vec![
            frow("a", "10.0.0.0.5", 300, "a-b0r5"),
            frow("a", "10.0.0.1.0", 200, "a-b1r0"),
        ];
        let b_rows = vec![frow("b", "10.1.0.0.0", 250, "b-b0r0")];
        let prev = ForwardBounds {
            start_us: 100,
            nodes: BTreeMap::new(),
        };

        // Two-node merge at limit=2 takes b (250) and a's head (300), leaving a's block 1 row (200).
        let p1 = merge_queries_forward(
            vec![
                NodePage {
                    node: "a".into(),
                    label: "a".into(),
                    page: fpage(a_rows.clone(), Some("10.0.0.1.0"), false),
                    asked: 2,
                },
                NodePage {
                    node: "b".into(),
                    label: "b".into(),
                    page: fpage(b_rows, Some("10.1.0.0.0"), false),
                    asked: 2,
                },
            ],
            2,
            &prev,
        );
        assert_eq!(
            p1.items.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["b-b0r0", "a-b0r5"]
        );
        assert_eq!(p1.has_more, Some(true));
        let b1 = decode_forward_cursor(p1.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(
            b1.nodes.get("a").map(String::as_str),
            Some("10.0.0.0.5"),
            "watermark stops at block 0 row 5, preserving block 1 row 0"
        );
        assert_eq!(b1.nodes.get("b").map(String::as_str), Some("10.1.0.0.0"));

        // Follow-up poll delivers the remaining block 1 row with no drops or duplicates.
        let p2 = merge_queries_forward(
            vec![NodePage {
                node: "a".into(),
                label: "a".into(),
                page: fpage(vec![a_rows[1].clone()], Some("10.0.0.1.0"), false),
                asked: 2,
            }],
            2,
            &b1,
        );
        assert_eq!(
            p2.items.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            ["a-b1r0"]
        );
        assert_eq!(p2.has_more, Some(false));

        // Single-node limit=1 also consumes strictly in position order.
        let single = merge_queries_forward(
            vec![NodePage {
                node: "a".into(),
                label: "a".into(),
                page: fpage(a_rows, Some("10.0.0.1.0"), false),
                asked: 2,
            }],
            1,
            &prev,
        );
        assert_eq!(single.items[0].name, "a-b0r5");
        let bs = decode_forward_cursor(single.next_cursor.as_deref().unwrap()).unwrap();
        assert_eq!(bs.nodes.get("a").map(String::as_str), Some("10.0.0.0.5"));
    }

    // REQ: OBS-003, CLU-002 (#202) — invalid, double-nested, or oversized peer forward tips are
    // rejected and never wedge subsequent client polls.
    #[test]
    fn clu_002_forward_cursor_rejects_invalid_and_oversized_peer_tip() {
        let mut inner = ForwardBounds {
            start_us: 10,
            nodes: BTreeMap::new(),
        };
        inner.nodes.insert("self".into(), "10.0.0.0.1".into());
        let nested = encode_forward_cursor(&inner);
        let mut double_inner = ForwardBounds {
            start_us: 10,
            nodes: BTreeMap::new(),
        };
        double_inner.nodes.insert("x".into(), nested.clone());
        let double_nested = encode_forward_cursor(&double_inner);
        let oversized = "1.".repeat(MAX_FORWARD_NODE_CURSOR_BYTES);

        assert!(is_valid_forward_node_cursor("10.0.0.0.1"));
        assert!(is_valid_forward_node_cursor(&nested));
        assert!(!is_valid_forward_node_cursor("garbage"));
        assert!(!is_valid_forward_node_cursor("10.0.0.0"));
        assert!(!is_valid_forward_node_cursor("10.0.0.0.1.2"));
        assert!(!is_valid_forward_node_cursor(&double_nested));
        assert!(!is_valid_forward_node_cursor(&oversized));
        assert!(decode_forward_cursor(&double_nested).is_some());
        let mut triple = ForwardBounds {
            start_us: 10,
            nodes: BTreeMap::new(),
        };
        triple.nodes.insert("outer".into(), double_nested);
        assert!(decode_forward_cursor(&encode_forward_cursor(&triple)).is_none());

        let mut prev = ForwardBounds {
            start_us: 10,
            nodes: BTreeMap::new(),
        };
        prev.nodes.insert("a".into(), "10.0.0.0.0".into());
        for bad_tip in ["garbage", oversized.as_str()] {
            let p = merge_queries_forward(
                vec![NodePage {
                    node: "a".into(),
                    label: "a".into(),
                    page: QueryPage {
                        items: Vec::new(),
                        next_cursor: Some(bad_tip.to_owned()),
                        has_more: Some(false),
                        scanned: ScanStats::default(),
                        missing_nodes: Vec::new(),
                        client_truncated: false,
                        location_unavailable: None,
                    },
                    asked: 10,
                }],
                10,
                &prev,
            );
            let encoded = p.next_cursor.expect("cursor emitted");
            let decoded = decode_forward_cursor(&encoded).expect("cursor stays decodable");
            assert_eq!(
                decoded.nodes.get("a").map(String::as_str),
                Some("10.0.0.0.0"),
                "invalid tip must leave prior watermark untouched"
            );
        }
    }
}
