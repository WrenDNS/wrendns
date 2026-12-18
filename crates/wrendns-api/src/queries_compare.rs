// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-907 (T58.4, ADR-1148 point 2) — what two or more devices had blocked, side by side: one
//! row per blocked name with a count for each device, the names every device had blocked first, and the
//! list or rule that blocked each. It reads the same cluster-wide query log as `GET /queries` (every
//! node, the same role, the same exclusions, a group-restricted token narrowed to its group) one device
//! at a time, so each count belongs to one device, and it is bounded in rows read and in time: a read
//! that hits a bound says so.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::RawQuery;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::model::{QueryParams, QueryRow, ScanStats};
use crate::problem::Problem;
use crate::{Shared, blocking, pick, time_param};

/// Most devices one comparison takes.
pub const MAX_DEVICES: usize = 8;
/// The longest window: 7 days.
pub const MAX_WINDOW_SECS: u64 = 7 * 86_400;
/// The default window: the last hour.
pub const DEFAULT_WINDOW_SECS: u64 = 3_600;
/// Most blocked rows read for one device.
pub const MAX_ROWS_PER_DEVICE: usize = 25_000;
/// The longest a comparison reads the log.
pub const MAX_READ: Duration = Duration::from_secs(8);
/// Most distinct names the sums hold; a name beyond that is left out and `namesTruncated` says so.
pub const MAX_NAMES: usize = 5_000;
/// Most names in the answer (the names every device blocked come first).
pub const MAX_ANSWER_NAMES: usize = 1_000;
/// Most distinct lists or rules kept for one name.
const MAX_BLOCKS: usize = 5;
/// The rows asked of the log in one page.
const PAGE: usize = 1_000;

/// `GET /api/v1/queries/compare` parameters. `client` is given once for each device (the parameter
/// repeats); one device that holds several addresses is one value with its addresses comma-separated.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CompareDevicesParams {
    /// A device: an address, `hostname:<label>`, a Kubernetes workload (`namespace/kind/name`), or
    /// several addresses of one device, comma-separated. Repeat it for each device: two to eight.
    pub client: Option<Vec<String>>,
    /// Start: RFC 3339 or relative. Default: `-1h`. At most 7 days before `to`.
    pub from: Option<String>,
    /// End. Default: now.
    pub to: Option<String>,
    /// Only devices in this group (a group name).
    pub group: Option<String>,
    /// `cluster` (default, every node), `site:<name>`, `node:<name or ID>`, or `node:local`.
    pub scope: Option<String>,
}

/// One device of a comparison, as it was named.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompareDevice {
    /// The `client` value, as given.
    pub client: String,
    /// Blocked queries read for it.
    pub rows_read: usize,
    /// Whether the read ended before the window was read through (`rows` or `time`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// A list or rule that blocked a name, and how many of the compared queries it blocked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompareBlock {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// `domain`, `modifier`, `regex`, `cname`, or `allow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub count: u64,
}

/// One blocked name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompareName {
    pub name: String,
    /// Blocked queries of this name for each device, in the order of `devices`.
    pub counts: Vec<u64>,
    /// Every compared device had it blocked.
    pub all: bool,
    /// The lists or rules that blocked it (at most five, most queries first).
    pub blocks: Vec<CompareBlock>,
    /// The first and last of the blocked queries read (Unix microseconds).
    pub first_us: u64,
    pub last_us: u64,
}

/// The answer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCompare {
    /// The window, Unix seconds.
    pub from: u64,
    pub to: u64,
    pub devices: Vec<CompareDevice>,
    /// Blocked names: those every device had blocked first, then by queries.
    pub names: Vec<CompareName>,
    /// How many names every device had blocked.
    pub shared: usize,
    /// Rows read over all devices.
    pub rows_read: usize,
    /// Why the read ended early: `rows` (a device's row bound) or `time` (the read took too long).
    /// Absent when the whole window was read: the counts are then complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_early: Option<String>,
    /// More names than the answer holds were seen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub names_truncated: bool,
    /// How much of the log was looked at, over every page.
    pub scanned: ScanStats,
    /// Cluster nodes that couldn't be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_nodes: Vec<String>,
    /// A device named a Kubernetes workload with more pods than were searched.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_truncated: bool,
}

/// The bounds of one read (the constants, except in tests).
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    pub rows_per_device: usize,
    pub read: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            rows_per_device: MAX_ROWS_PER_DEVICE,
            read: MAX_READ,
        }
    }
}

fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// A query-string value, percent-decoded (`+` is a space).
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() && unhex(b[i + 1]).is_some() && unhex(b[i + 2]).is_some() => {
                out.push(unhex(b[i + 1]).unwrap_or(0) * 16 + unhex(b[i + 2]).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The parameters, with `client` as often as it is given (a query string with a repeated key).
fn parse(raw: Option<&str>) -> Result<CompareDevicesParams, Problem> {
    let mut p = CompareDevicesParams::default();
    let mut clients = Vec::new();
    for kv in raw.unwrap_or_default().split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let v = decode(v);
        match decode(k).as_str() {
            "client" => clients.push(v),
            "from" => p.from = Some(v),
            "to" => p.to = Some(v),
            "group" => p.group = Some(v),
            "scope" => p.scope = Some(v),
            other => {
                return Err(
                    Problem::invalid(format!("`{other}` is not a parameter here"))
                        .hint("Use client (once for each device), from, to, group and scope."),
                );
            }
        }
    }
    p.client = Some(clients);
    Ok(p)
}

/// What each name has so far.
struct Sum {
    counts: Vec<u64>,
    blocks: BTreeMap<(Option<String>, Option<String>), u64>,
    first: u64,
    last: u64,
}

/// Compare devices.
///
/// What two to eight devices had blocked in a window (last hour by default, at most 7 days): one
/// row for each blocked name with a count for each device, the names every device had blocked
/// first (`all`), and the list or rule that blocked each. It reads the cluster's query log like
/// `GET /queries` (same role, same exclusions) one device at a time, at most 25,000 blocked
/// queries for each device and 8 seconds in all; `stoppedEarly` says when a bound ended the read
/// (the counts are then lower bounds, newest first). Repeat `client` for each device. Example:
/// `GET /api/v1/queries/compare?client=192.0.2.10&client=192.0.2.11&from=-1h`.
#[utoipa::path(get, path = "/api/v1/queries/compare", tag = "queries", params(CompareDevicesParams),
    responses(
        (status = 200, body = DeviceCompare, description = "The names, with a count for each device."),
        (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 503, body = Problem, description = "The query log is off.")))]
pub(crate) async fn queries_compare(
    State(shared): State<Shared>,
    RawQuery(raw): RawQuery,
) -> Result<Json<DeviceCompare>, Problem> {
    let p = parse(raw.as_deref())?;
    run(shared, p, Bounds::default()).await.map(Json)
}

/// The devices asked for: two to eight, each once.
fn devices_of(p: &CompareDevicesParams) -> Result<Vec<String>, Problem> {
    let clients: Vec<String> = p
        .client
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.trim().to_owned())
        .collect();
    if clients.len() < 2 || clients.len() > MAX_DEVICES || clients.iter().any(String::is_empty) {
        return Err(Problem::invalid(format!(
            "`client`: give two to {MAX_DEVICES} devices, one `client` for each"
        ))
        .hint("To look at one device, use the query log."));
    }
    for (i, c) in clients.iter().enumerate() {
        if clients[..i].contains(c) {
            return Err(Problem::invalid(format!("`client`: `{c}` is given twice")));
        }
    }
    Ok(clients)
}

/// The window in seconds, and the bounds in microseconds for the log (no `to`: up to the newest row,
/// not only to the second the request was made).
/// A window as `(from, to)`.
type Span = (u64, u64);

fn window_of(p: &CompareDevicesParams, now: u64) -> Result<(Span, Span), Problem> {
    let to = time_param(p.to.as_deref(), now, now, "to")?;
    let from = time_param(
        p.from.as_deref(),
        to.saturating_sub(DEFAULT_WINDOW_SECS),
        now,
        "from",
    )?;
    if from >= to {
        return Err(Problem::invalid("`from` must be before `to`"));
    }
    if to - from > MAX_WINDOW_SECS {
        return Err(
            Problem::invalid("`from`: the window is at most 7 days").hint(
                "Compare a shorter window, or search the query log for one name over a longer one.",
            ),
        );
    }
    let to_us = if p.to.is_some() {
        to.saturating_mul(1_000_000)
    } else {
        0
    };
    Ok(((from, to), (from.saturating_mul(1_000_000), to_us)))
}

/// What has been read so far.
#[derive(Default)]
struct Tally {
    names: BTreeMap<String, Sum>,
    scanned: ScanStats,
    missing: Vec<String>,
    names_truncated: bool,
    client_truncated: bool,
    total: usize,
}

impl Tally {
    /// Count a page of one device's rows (`at` is the device's place among `count` devices).
    fn add(&mut self, dev: &mut CompareDevice, at: usize, count: usize, items: &[QueryRow]) {
        for r in items.iter().filter(|r| r.status == "blocked") {
            dev.rows_read += 1;
            self.total += 1;
            let key = r.name.trim_end_matches('.').to_ascii_lowercase();
            if !self.names.contains_key(&key) && self.names.len() >= MAX_NAMES {
                self.names_truncated = true;
                continue;
            }
            let s = self.names.entry(key).or_insert_with(|| Sum {
                counts: vec![0; count],
                blocks: BTreeMap::new(),
                first: u64::MAX,
                last: 0,
            });
            s.counts[at] += 1;
            s.first = s.first.min(r.ts_unix_micros);
            s.last = s.last.max(r.ts_unix_micros);
            *s.blocks
                .entry((r.list.clone(), r.rule.clone()))
                .or_insert(0) += 1;
        }
    }

    /// The names, those every device blocked first.
    fn into_answer(mut self, devices: Vec<CompareDevice>, window: (u64, u64)) -> DeviceCompare {
        self.missing.sort();
        self.missing.dedup();
        let mut out: Vec<CompareName> = self
            .names
            .into_iter()
            .map(|(name, s)| {
                let mut blocks: Vec<CompareBlock> = s
                    .blocks
                    .into_iter()
                    .map(|((list, rule), count)| CompareBlock { list, rule, count })
                    .collect();
                blocks.sort_by_key(|b| std::cmp::Reverse(b.count));
                blocks.truncate(MAX_BLOCKS);
                CompareName {
                    all: s.counts.iter().all(|c| *c > 0),
                    name,
                    counts: s.counts,
                    blocks,
                    first_us: s.first,
                    last_us: s.last,
                }
            })
            .collect();
        let queries = |c: &CompareName| c.counts.iter().sum::<u64>();
        out.sort_by(|x, y| {
            y.all
                .cmp(&x.all)
                .then(queries(y).cmp(&queries(x)))
                .then(x.name.cmp(&y.name))
        });
        let shared = out.iter().filter(|c| c.all).count();
        if out.len() > MAX_ANSWER_NAMES {
            self.names_truncated = true;
            out.truncate(MAX_ANSWER_NAMES);
        }
        let stopped_early = devices.iter().find_map(|d| d.stopped.clone());
        DeviceCompare {
            from: window.0,
            to: window.1,
            devices,
            names: out,
            shared,
            rows_read: self.total,
            stopped_early,
            names_truncated: self.names_truncated,
            scanned: self.scanned,
            missing_nodes: self.missing,
            client_truncated: self.client_truncated,
        }
    }
}

/// The comparison, with its bounds.
pub(crate) async fn run(
    shared: Shared,
    p: CompareDevicesParams,
    bounds: Bounds,
) -> Result<DeviceCompare, Problem> {
    let backend = pick(&crate::request_backend(&shared), p.scope.as_deref())?;
    let clients = devices_of(&p)?;
    let (window, (from_us, to_us)) = window_of(&p, backend.now_unix_seconds())?;
    let started = Instant::now();
    let mut tally = Tally::default();
    let mut devices = Vec::with_capacity(clients.len());
    for (at, client) in clients.iter().enumerate() {
        let mut dev = CompareDevice {
            client: client.clone(),
            rows_read: 0,
            stopped: None,
        };
        let mut cursor: Option<String> = None;
        loop {
            if started.elapsed() >= bounds.read {
                dev.stopped = Some("time".into());
                break;
            }
            let q = QueryParams {
                client: Some(client.clone()),
                status: Some("blocked".into()),
                group: p.group.clone(),
                cursor: cursor.take(),
                ..QueryParams::default()
            };
            let bk = std::sync::Arc::clone(&backend);
            let page = blocking(move || bk.queries(&q, from_us, to_us, PAGE)).await?;
            tally.scanned.segments += page.scanned.segments;
            tally.scanned.blocks_read += page.scanned.blocks_read;
            tally.scanned.blocks_total += page.scanned.blocks_total;
            tally.scanned.rows_scanned += page.scanned.rows_scanned;
            tally.client_truncated |= page.client_truncated;
            tally.missing.extend(backend.missing_nodes());
            tally.missing.extend(page.missing_nodes);
            tally.add(&mut dev, at, clients.len(), &page.items);
            let Some(next) = page.next_cursor else { break };
            cursor = Some(next);
            if dev.rows_read >= bounds.rows_per_device {
                dev.stopped = Some("rows".into());
                break;
            }
        }
        devices.push(dev);
    }
    Ok(tally.into_answer(devices, window))
}
