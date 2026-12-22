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
/// Compare requests served at once on a node, and by one person.
pub const MAX_CONCURRENT: usize = 4;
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
    /// several addresses of one device, comma-separated. Repeat it for each device: two to eight. Two
    /// devices may not resolve to the same address (router names and Kubernetes workloads are resolved
    /// to their addresses in the window for that check).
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
    /// The oldest time (Unix microseconds) this device's read reached: the start of the window when it was
    /// read through, else the oldest row read (a device that stopped has nothing older counted).
    pub covered_from_us: u64,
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
    /// The counts, `all` and `shared` cover queries newer than this (Unix microseconds): the window's
    /// start when every device was read through, else the newest of the devices' oldest rows read, so
    /// every device is counted over the same span.
    pub covered_from_us: u64,
    /// Devices that stopped before any row was read (the time bound): their counts are 0 for no reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread_devices: Vec<String>,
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

/// Compare devices.
///
/// What two to eight devices had blocked in a window (last hour by default, at most 7 days): one
/// row for each blocked name with a count for each device, the names every device had blocked
/// first (`all`), and the list or rule that blocked each. It reads the cluster's query log like
/// `GET /queries` (same role, same exclusions), one page of each device in turn, at most 25,000 blocked
/// queries for each device and 8 seconds in all (each device's first page is always read); `stoppedEarly` says when a bound ended the read
/// (`time` before `rows`). Then every device is counted over the same span, newer than `coveredFromUs`. Repeat `client` for each device. Example:
/// `GET /api/v1/queries/compare?client=192.0.2.10&client=192.0.2.11&from=-1h`.
#[utoipa::path(get, path = "/api/v1/queries/compare", tag = "queries", params(CompareDevicesParams),
    responses(
        (status = 200, body = DeviceCompare, description = "The names, with a count for each device."),
        (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 503, body = Problem, description = "The query log is off (`unavailable`), or a comparison of yours (or four on this node) is still being read (`compare_busy`, with Retry-After).")))]
pub(crate) async fn queries_compare(
    State(shared): State<Shared>,
    principal: Option<axum::extract::Extension<crate::auth::Principal>>,
    RawQuery(raw): RawQuery,
) -> Result<Json<DeviceCompare>, Problem> {
    let p = parse(raw.as_deref())?;
    let place = std::sync::Arc::new(permit(
        principal.map_or(0, |e| e.0.user_id),
        std::sync::Arc::as_ptr(&shared).cast::<()>() as usize,
    )?);
    run(shared, p, Bounds::default(), Some(place))
        .await
        .map(Json)
}

/// The addresses of a `client` value, normalised (an IPv4-mapped one is the IPv4 address); a router name
/// or workload stays as text, lower case.
fn tokens_of(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| match t.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .map_or_else(|| std::net::IpAddr::V6(v6).to_string(), |v4| v4.to_string()),
            Ok(ip) => ip.to_string(),
            Err(_) => t.to_ascii_lowercase(),
        })
        .collect()
}

/// The devices asked for: two to eight, none sharing an address with another.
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
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (i, c) in clients.iter().enumerate() {
        // A token that is no address, router name or workload is refused before any page is read.
        for raw in c.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let router = raw.len() > 9
                && raw
                    .get(..9)
                    .is_some_and(|h| h.eq_ignore_ascii_case("hostname:"));
            let workload = raw.split('/').count() == 3
                && !raw.contains(':')
                && raw.split('/').all(|x| !x.is_empty());
            if !router && !workload && raw.parse::<std::net::IpAddr>().is_err() {
                return Err(Problem::invalid(format!(
                    "`client`: `{raw}` is not an IP address, a router name or a Kubernetes workload"
                ))
                .hint("Give addresses, `hostname:<label>`, or workloads as namespace/kind/name, comma-separated."));
            }
        }
        for t in tokens_of(c) {
            if let Some(&other) = seen.get(&t)
                && other != i
            {
                return Err(Problem::invalid(format!(
                    "`client`: `{t}` is in two of the devices"
                ))
                .hint("Each address belongs to one device, or the same queries would count for both."));
            }
            seen.insert(t, i);
        }
    }
    Ok(clients)
}

/// A window as `(from, to)`.
type Span = (u64, u64);

/// The window in seconds, and the bounds in microseconds for the log (no `to`: up to the newest row,
/// not only to the second the request was made).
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

/// A name's counts for each device, queries for each list or rule, and its first and last time.
type Sum = (Vec<u64>, BTreeMap<usize, u64>, u64, u64);

/// One blocked query read: which name, which device, when, which list and rule (by index).
struct Hit {
    name: usize,
    dev: usize,
    ts: u64,
    block: usize,
}

/// What has been read so far.
#[derive(Default)]
struct Tally {
    names: Vec<String>,
    name_ix: BTreeMap<String, usize>,
    blocks: Vec<(Option<String>, Option<String>)>,
    block_ix: BTreeMap<(Option<String>, Option<String>), usize>,
    hits: Vec<Hit>,
    scanned: ScanStats,
    missing: Vec<String>,
    client_truncated: bool,
}

/// What one device's read has done.
#[allow(clippy::struct_field_names)] // rows_read is the field the answer names
struct Read {
    client: String,
    cursor: Option<String>,
    done: bool,
    rows_read: usize,
    oldest: u64,
    stopped: Option<String>,
}

impl Tally {
    /// Keep the blocked rows of a page of one device's log.
    fn add(&mut self, dev: usize, items: &[QueryRow]) {
        for r in items.iter().filter(|r| r.status == "blocked") {
            let key = r.name.trim_end_matches('.').to_ascii_lowercase();
            let next = self.names.len();
            let name = *self.name_ix.entry(key.clone()).or_insert(next);
            if name == next {
                self.names.push(key);
            }
            let b = (r.list.clone(), r.rule.clone());
            let next = self.blocks.len();
            let block = *self.block_ix.entry(b.clone()).or_insert(next);
            if block == next {
                self.blocks.push(b);
            }
            self.hits.push(Hit {
                name,
                dev,
                ts: r.ts_unix_micros,
                block,
            });
        }
    }

    /// The names newer than `floor` (every device was read at least that far), those every device blocked first.
    fn into_answer(self, reads: &[Read], window: Span, from_us: u64) -> DeviceCompare {
        let n = reads.len();
        // A device that stopped before any row was read (`unreadDevices`) says nothing about how far back the
        // others can be compared, and has no oldest row: it is left out of the span.
        let floor = reads
            .iter()
            .filter(|r| r.stopped.is_some() && r.rows_read > 0)
            .map(|r| r.oldest)
            .max()
            .map(|f| f.max(from_us));
        let covered = floor.unwrap_or(from_us);
        let end_us = window.1.saturating_mul(1_000_000);
        let mut sums: BTreeMap<usize, Sum> = BTreeMap::new();
        for h in self.hits.iter().filter(|h| floor.is_none_or(|f| h.ts > f)) {
            let e = sums
                .entry(h.name)
                .or_insert_with(|| (vec![0; n], BTreeMap::new(), u64::MAX, 0));
            e.0[h.dev] += 1;
            *e.1.entry(h.block).or_insert(0) += 1;
            e.2 = e.2.min(h.ts);
            e.3 = e.3.max(h.ts);
        }
        let mut out: Vec<CompareName> = sums
            .into_iter()
            .map(|(name, (counts, blocks, first_us, last_us))| {
                let mut blocks: Vec<CompareBlock> = blocks
                    .into_iter()
                    .map(|(b, count)| CompareBlock {
                        list: self.blocks[b].0.clone(),
                        rule: self.blocks[b].1.clone(),
                        count,
                    })
                    .collect();
                blocks.sort_by_key(|b| std::cmp::Reverse(b.count));
                blocks.truncate(MAX_BLOCKS);
                CompareName {
                    all: counts.iter().all(|c| *c > 0),
                    name: self.names[name].clone(),
                    counts,
                    blocks,
                    first_us,
                    last_us,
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
        let names_truncated = out.len() > MAX_ANSWER_NAMES;
        out.truncate(MAX_ANSWER_NAMES);
        let mut missing = self.missing;
        missing.sort();
        missing.dedup();
        let devices: Vec<CompareDevice> = reads
            .iter()
            .map(|r| CompareDevice {
                client: r.client.clone(),
                rows_read: r.rows_read,
                stopped: r.stopped.clone(),
                covered_from_us: match (r.stopped.is_some(), r.rows_read) {
                    (false, _) => from_us,
                    // Nothing read: nothing is covered, so the end of the window.
                    (true, 0) => end_us,
                    (true, _) => r.oldest.max(from_us),
                },
            })
            .collect();
        DeviceCompare {
            from: window.0,
            to: window.1,
            stopped_early: reason(&devices),
            unread_devices: reads
                .iter()
                .filter(|r| r.stopped.is_some() && r.rows_read == 0)
                .map(|r| r.client.clone())
                .collect(),
            devices,
            names: out,
            shared,
            rows_read: reads.iter().map(|r| r.rows_read).sum(),
            covered_from_us: covered,
            names_truncated,
            scanned: self.scanned,
            missing_nodes: missing,
            client_truncated: self.client_truncated,
        }
    }
}

/// Why the read ended early: `time` when any device stopped on time (the worse case: a device may have
/// been read little or not at all), else `rows`.
fn reason(devices: &[CompareDevice]) -> Option<String> {
    let has = |w: &str| devices.iter().any(|d| d.stopped.as_deref() == Some(w));
    if has("time") {
        Some("time".into())
    } else if has("rows") {
        Some("rows".into())
    } else {
        None
    }
}

/// The people whose comparison is being read.
fn busy() -> &'static std::sync::Mutex<Vec<(i64, usize)>> {
    static BUSY: std::sync::Mutex<Vec<(i64, usize)>> = std::sync::Mutex::new(Vec::new());
    &BUSY
}

/// A place among the comparisons being served: one read of a week of every node's log is real work, so a
/// person has one at a time and a node four (`node` tells nodes apart: the address of its backend).
pub(crate) fn permit(who: i64, node: usize) -> Result<Permit, Problem> {
    let mut b = busy()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if b.iter().filter(|(_, n)| *n == node).count() >= MAX_CONCURRENT || b.contains(&(who, node)) {
        return Err(Problem::new(
            crate::problem::Code::CompareBusy,
            "a comparison of yours, or as many as this node allows, is still being read",
        )
        .hint("Wait for the other comparison to finish, then ask again. DNS is unaffected.")
        .retry_after(MAX_READ.as_secs()));
    }
    b.push((who, node));
    Ok(Permit(who, node))
}

/// Gives the place back when the request ends, however it ends.
pub(crate) struct Permit(i64, usize);

impl Drop for Permit {
    fn drop(&mut self) {
        let mut b = busy()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = b.iter().position(|x| *x == (self.0, self.1)) {
            b.swap_remove(i);
        }
    }
}

/// The comparison, with its bounds. The devices are read one page each in turn, so a slow or busy device
/// can't use up the time of the others: each device's first page is always read, then the time bound
/// (checked before every further page; a page that has begun is finished) ends what is left.
pub(crate) async fn run(
    shared: Shared,
    p: CompareDevicesParams,
    bounds: Bounds,
    place: Option<std::sync::Arc<Permit>>,
) -> Result<DeviceCompare, Problem> {
    let backend = pick(&crate::request_backend(&shared), p.scope.as_deref())?;
    let clients = devices_of(&p)?;
    let (window, (from_us, to_us)) = window_of(&p, backend.now_unix_seconds())?;
    let mut seen_ip: BTreeMap<std::net::IpAddr, usize> = BTreeMap::new();
    for (i, c) in clients.iter().enumerate() {
        for ip in backend.resolve_client_addresses(c, from_us, to_us)? {
            let ip = match ip {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
            };
            if let Some(&other) = seen_ip.get(&ip)
                && other != i
            {
                return Err(Problem::invalid(format!(
                    "`client`: `{}` and `{c}` share address `{ip}`",
                    clients[other]
                ))
                .hint(
                    "Each address belongs to one device, or the same queries would count for both.",
                ));
            }
            seen_ip.insert(ip, i);
        }
    }
    let started = Instant::now();
    let mut tally = Tally::default();
    let mut reads: Vec<Read> = clients
        .iter()
        .map(|c| Read {
            client: c.clone(),
            cursor: None,
            done: false,
            rows_read: 0,
            oldest: u64::MAX,
            stopped: None,
        })
        .collect();
    let mut round = 0usize;
    while reads.iter().any(|r| !r.done) {
        #[allow(clippy::needless_range_loop)] // the loop awaits, and the reads are changed by index
        for at in 0..reads.len() {
            if reads[at].done {
                continue;
            }
            if round > 0 && started.elapsed() >= bounds.read {
                reads[at].stopped = Some("time".into());
                reads[at].done = true;
                continue;
            }
            let q = QueryParams {
                client: Some(reads[at].client.clone()),
                status: Some("blocked".into()),
                group: p.group.clone(),
                cursor: reads[at].cursor.take(),
                ..QueryParams::default()
            };
            let bk = std::sync::Arc::clone(&backend);
            // The place is held until the page being read is done, even if the client has gone.
            let held = place.clone();
            let page = blocking(move || {
                let _held = held;
                bk.queries(&q, from_us, to_us, PAGE)
            })
            .await?;
            tally.scanned.segments += page.scanned.segments;
            tally.scanned.blocks_read += page.scanned.blocks_read;
            tally.scanned.blocks_total += page.scanned.blocks_total;
            tally.scanned.rows_scanned += page.scanned.rows_scanned;
            tally.client_truncated |= page.client_truncated;
            tally.missing.extend(backend.missing_nodes());
            tally.missing.extend(page.missing_nodes);
            tally.add(at, &page.items);
            let r = &mut reads[at];
            r.rows_read += page.items.iter().filter(|i| i.status == "blocked").count();
            r.oldest = page
                .items
                .iter()
                .map(|i| i.ts_unix_micros)
                .fold(r.oldest, u64::min);
            match page.next_cursor {
                None => r.done = true,
                Some(c) => {
                    r.cursor = Some(c);
                    if r.rows_read >= bounds.rows_per_device {
                        r.stopped = Some("rows".into());
                        r.done = true;
                    }
                }
            }
        }
        round += 1;
    }
    Ok(tally.into_answer(&reads, window, from_us))
}

/// [`reason`], for the tests.
#[cfg(test)]
pub(crate) fn reason_for_test(devices: &[CompareDevice]) -> Option<String> {
    reason(devices)
}
