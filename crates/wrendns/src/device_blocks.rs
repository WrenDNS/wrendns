// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6, ADR-1123 point 10, ADR-1225) - what was blocked for a linked computer: the mark that a
//! blocked row gets when it is logged, and the read of one device's rows on every member.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wrendns_api::device_link::blocked::{BlockedBy, BlockedNames, BlockedRow, Category};
use wrendns_config::{Config, categories};
use wrendns_filter::snapshot::Snapshot;
use wrendns_store::qlog::device::{self, Ask, Mark, Marker};
use wrendns_telemetry::event::{QueryEvent, Rule, RuleKind};

use crate::http::Sources;
use crate::link_seen::{Host, LinkSeen, address_of};
use crate::pipeline::Pipeline;

/// The cluster RPC by which a node asks another for its blocked rows of a device.
pub(crate) const KIND_BLOCKED: &str = "device.links.blocked";
/// How long a member may take over it.
pub(crate) const WAIT: Duration = Duration::from_secs(5);
/// By then no event numbers its list by the lists of before (as [`crate::link_seen`]).
const SETTLED: Duration = Duration::from_secs(60);
/// The most octets of names one member sends.
const MAX_SENT: usize = 512 * 1024;

const KIND_BITS: u32 = 3;
const LIST: u32 = 0;
const CATEGORY: u32 = 1;
const RULE: u32 = 2;
const SERVICE: u32 = 3;
const SCHEDULE: u32 = 4;

/// The number of a catalog source in a reason: 17 bits of a hash of its ID, which are the same in every
/// catalog. A test holds the sources apart.
fn source_number(id: &str) -> u32 {
    let h = blake3::hash(id.as_bytes());
    let b = h.as_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], 0]) & ((1 << (device::REASON_BITS - KIND_BITS)) - 1)
}

/// Why each list of `cfg` that has the address of a catalog source blocks, by its name.
pub(crate) fn reasons_of(cfg: &Config) -> HashMap<String, u32> {
    cfg.list
        .iter()
        .filter_map(|l| {
            let url = categories::normalize_url(l.url.as_ref()?.as_str());
            let all = &categories::catalog().sources;
            let s = all
                .iter()
                .find(|s| used(s) && categories::normalize_url(&s.url) == url)?;
            Some((l.name.to_string(), of_source(s)))
        })
        .collect()
}

fn used(s: &categories::Source) -> bool {
    !categories::categories_of_source(&s.id).is_empty()
}

fn of_source(s: &categories::Source) -> u32 {
    CATEGORY | source_number(&s.id) << KIND_BITS
}

/// Why the list `name` blocks. A list with the address of a source counts as that source's.
fn reason_of_list(given: &HashMap<String, u32>, name: &str) -> u32 {
    if name.starts_with(wrendns_config::services::PREFIX) {
        return SERVICE;
    }
    match categories::source_of_list(name) {
        Some(s) if used(s) => of_source(s),
        Some(_) => LIST,
        None => given.get(name).copied().unwrap_or(LIST),
    }
}

/// What a reason says to the computer.
fn told(reason: u32) -> (BlockedBy, Option<Category>) {
    let by = match reason & ((1 << KIND_BITS) - 1) {
        CATEGORY => BlockedBy::Category,
        RULE => BlockedBy::Rule,
        SERVICE => BlockedBy::Service,
        SCHEDULE => BlockedBy::Schedule,
        _ => BlockedBy::List,
    };
    if by != BlockedBy::Category {
        return (by, None);
    }
    let n = reason >> KIND_BITS;
    let source = categories::catalog()
        .sources
        .iter()
        .find(|s| source_number(&s.id) == n);
    let category = source.and_then(|s| {
        Some(Category {
            id: categories::categories_of_source(&s.id).first()?.id.clone(),
            title: categories::label_of_source(s)?,
        })
    });
    (by, category)
}

/// The lists in force, and what the configuration says of them.
type Following = (Arc<Snapshot>, Arc<HashMap<String, u32>>);

/// The reasons of the lists in force, by place, and those of before for as long as an event may mean them.
#[derive(Default)]
struct Reasons {
    of: Option<Following>,
    now: Vec<u32>,
    before: Option<(Instant, Vec<u32>)>,
}

impl Reasons {
    fn follow(&mut self, snapshot: &Arc<Snapshot>, given: &Arc<HashMap<String, u32>>) {
        let same = |(s, c): &Following| Arc::ptr_eq(s, snapshot) && Arc::ptr_eq(c, given);
        if self.of.as_ref().is_some_and(same) {
            return;
        }
        let lists = snapshot.manifest.lists.iter();
        let new: Vec<u32> = lists.map(|l| reason_of_list(given, &l.name)).collect();
        let old = std::mem::replace(&mut self.now, new);
        if self.of.is_some() {
            // Two changes within a minute: a place whose meaning differs in any of them says no category.
            let old = match self.before.take() {
                Some((at, b)) if at.elapsed() < SETTLED => {
                    let n = old.len().max(b.len());
                    let one = |i: usize| old.get(i).copied().filter(|x| b.get(i) == Some(x));
                    (0..n).map(|i| one(i).unwrap_or(LIST)).collect()
                }
                _ => old,
            };
            self.before = Some((Instant::now(), old));
        }
        self.of = Some((Arc::clone(snapshot), Arc::clone(given)));
    }

    /// A category is said only when it is surely the one: the lists may have changed places since the
    /// query was answered.
    fn of(&self, r: Rule) -> u32 {
        match r.kind {
            RuleKind::Quick | RuleKind::AnswerIp => return RULE,
            RuleKind::Schedule => return SCHEDULE,
            RuleKind::Domain | RuleKind::Modifier | RuleKind::Regex | RuleKind::Cname => {}
        }
        let at = usize::from(r.list);
        let now = self.now.get(at).copied();
        match &self.before {
            Some((t, b)) if t.elapsed() < SETTLED && b.get(at).copied() != now => LIST,
            _ => now.unwrap_or(LIST),
        }
    }
}

/// Marks the blocked rows of the devices that are known as one computer.
pub(crate) fn marker(seen: Arc<LinkSeen>, pipeline: Arc<Pipeline>) -> Marker {
    let mut reasons = Reasons::default();
    Marker::new(move |e: &QueryEvent| {
        if let Some(s) = pipeline
            .filter
            .load()
            .as_ref()
            .and_then(|f| f.matcher.snapshot().cloned())
        {
            reasons.follow(&s, &seen.lists());
        }
        let mac = |ip| pipeline.neighbors.get(ip);
        let device = seen.mark(e.ts_us, e.client_ref, address_of(e), e.by_id(), mac)?;
        Mark::new(device, e.rule.map_or(LIST, |r| reasons.of(r)))
    })
}

/// REQ: API-908 (design section 0) - why the node can show nothing of the device at `at`'s own: the same for its
/// use and for its blocked names.
pub(crate) fn why_not(cfg: &Config, at: usize) -> Option<&'static str> {
    let q = &cfg.telemetry.qlog;
    let host = Host::of(&cfg.client[at], cfg);
    if q.privacy_level > 0 {
        Some("privacy_level")
    } else if !q.enabled {
        Some("querylog_off")
    } else if cfg.client[at].match_keys.is_empty() && !host.by_id {
        Some("unmatched")
    } else if !host.per_host() {
        Some("shared_attribution")
    } else {
        None
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Asked {
    device: String,
    from_us: u64,
    to_us: u64,
    hours: bool,
}

/// One member's rows, as another node gets them.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Found {
    /// This member can't show the device's rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not: Option<String>,
    /// Name (wire form, base64), count, time, reason.
    rows: Vec<(String, u64, u64, u32)>,
    cut_us: u64,
}

/// This node's own log, and those shipped to it.
fn local(src: &Sources, a: &Asked) -> std::io::Result<Found> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
    let cfg = src.config.load_full();
    let not = |why: &str| Found {
        not: Some(why.to_owned()),
        ..Found::default()
    };
    let is =
        |c: &wrendns_config::ClientConfig| c.id.as_ref().is_some_and(|x| x.as_str() == a.device);
    let Some(at) = cfg.client.iter().position(is) else {
        return Ok(not("unmatched"));
    };
    if let Some(why) = why_not(&cfg, at) {
        return Ok(not(why));
    }
    // What an administrator keeps out of the log now is not told either, though it was logged before.
    let out = crate::server::log_exclusions(&cfg);
    let place = u32::try_from(at + 1).unwrap_or(0);
    if out.as_ref().is_some_and(|x| x.device(place)) {
        return Ok(not("querylog_off"));
    }
    let leave_out = |ip: &[u8; 16], name: &[u8]| out.as_ref().is_some_and(|x| x.row(ip, name));
    let devices = Host::of(&cfg.client[at], &cfg).hashes();
    let ask = Ask {
        devices: &devices,
        from_us: a.from_us,
        to_us: a.to_us,
        hours: a.hours,
    };
    let data = cfg.node.data_dir.to_string();
    let own = Path::new(&data).join("qlog");
    let shipped = crate::ship::shipped_dirs(&data);
    let mut found = Found::default();
    let mut size = 0;
    for dir in std::iter::once(&own).chain(shipped.iter().map(|(_, d)| d)) {
        if !dir.is_dir() {
            continue;
        }
        let b = device::blocked_of(dir, &ask, &leave_out)?;
        found.cut_us = found.cut_us.max(b.cut_us);
        for n in b.names {
            size += n.name.len() * 4 / 3 + 48;
            if size > MAX_SENT {
                found.cut_us = found.cut_us.max(n.at_us);
                continue;
            }
            let name = B64.encode(&n.name);
            found.rows.push((name, n.count, n.at_us, n.reason));
        }
    }
    Ok(found)
}

/// One read of the log at a time: it is work for a small machine, and a computer can ask often.
static ONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn read(src: &Arc<Sources>, a: Asked) -> Result<Found, String> {
    let _one = ONE.acquire().await.map_err(|e| e.to_string())?;
    let src = Arc::clone(src);
    let (tx, rx) = tokio::sync::oneshot::channel();
    // A thread of its own, for it gives way to DNS and never gets its priority back.
    std::thread::Builder::new()
        .name("wrendns-blocked".into())
        .spawn(move || {
            wrendns_net::background_thread();
            let _ = tx.send(local(&src, &a).map_err(|e| format!("query log: {e}")));
        })
        .map_err(|e| e.to_string())?;
    rx.await.map_err(|e| e.to_string())?
}

/// The answer to another node's [`KIND_BLOCKED`].
pub(crate) async fn answer(src: &Arc<Sources>, body: &[u8]) -> Result<Vec<u8>, String> {
    let a: Asked = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let found = read(src, a).await?;
    serde_json::to_vec(&found).map_err(|e| e.to_string())
}

/// REQ: API-908 (T42.6) - what was blocked for the device in `from_us..to_us`, on every member that answers.
pub(crate) async fn blocked(
    src: &Arc<Sources>,
    device: String,
    (from_us, to_us): (u64, u64),
    hours: bool,
) -> BlockedNames {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
    let ask = Asked {
        device,
        from_us,
        to_us,
        hours,
    };
    let others = async {
        let (Some(c), Ok(b)) = (&src.cluster, serde_json::to_vec(&ask)) else {
            return Default::default();
        };
        crate::device_links::ask_all(c, KIND_BLOCKED, b, WAIT).await
    };
    let (own, (others, mut silent)) = tokio::join!(read(src, ask.clone()), others);
    let mut out = BlockedNames::default();
    let mut found = Vec::new();
    match own {
        // This node's own settings decide whether anything is shown: they are the cluster's.
        Ok(Found { not: Some(why), .. }) => {
            out.not = Some(why);
            return out;
        }
        Ok(f) => found.push(f),
        Err(e) => {
            tracing::warn!("the blocked names of a linked computer can't be read: {e}");
            out.missing.push(crate::device_links::this_node(src));
        }
    }
    for (peer, a) in others {
        match serde_json::from_slice::<Found>(&a) {
            Ok(f) if f.not.is_none() => found.push(f),
            _ => silent.push(peer),
        }
    }
    if let Some(c) = &src.cluster {
        let members = c.members();
        let label = |n: &String| crate::federated::label_in(&members, n);
        out.missing.extend(silent.iter().map(label));
    }
    let mut all = HashMap::<Vec<u8>, (u64, u64, u32)>::new();
    for f in found {
        out.cut_us = out.cut_us.max(f.cut_us);
        for (name, count, at, reason) in f.rows {
            let Ok(name) = B64.decode(name) else { continue };
            let e = all.entry(name).or_insert((0, 0, u32::MAX));
            e.0 += count;
            if (at, std::cmp::Reverse(reason)) > (e.1, std::cmp::Reverse(e.2)) {
                (e.1, e.2) = (at, reason);
            }
        }
    }
    out.rows = all
        .into_iter()
        .filter(|(_, (_, at, _))| *at > out.cut_us)
        .map(|(name, (count, at_us, reason))| {
            let (by, category) = told(reason);
            BlockedRow {
                name,
                count,
                at_us,
                category,
                by,
            }
        })
        .collect();
    out
}

#[cfg(test)]
#[path = "device_blocks_tests.rs"]
pub(crate) mod tests;
