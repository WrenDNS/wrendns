//! Update status (REQ: OPS-004; T6.9, ADR-046): every `[updates] check_interval_secs` (an hour on
//! edge, a day on stable, ADR-1125 point 31), read this build's channel's
//! signed `releases.json`, verify it with the release key built into this binary, and compare
//! versions. Off with `[updates] check = false`, and then nothing leaves the node. Never on the
//! DNS path: a failing check only shows as `unknown`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::watch;
use tracing::{debug, info, warn};
use wrendns_api::model::UpdateStatus;

use crate::build_info;
use crate::selfupdate::{RELEASE_KEY, verify_signature};

const RELEASES: &str = "https://github.com/nbacheller/wrendns/releases";
const MAX_INDEX: u64 = 256 * 1024;

/// The signed index CI publishes next to each release's binaries.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Index {
    pub channel: String,
    pub version: String,
    pub commit: String,
    pub date: String,
    #[serde(default)]
    pub notes: Option<String>,
    /// REQ: CLU-902 (T43.5, ADR-1124 point 10) — the target triples the release has an asset for
    /// (their names and hashes are the helper's; the plan reads only which targets), the oldest
    /// version that may upgrade straight to it, and the cluster protocol it speaks. Absent from
    /// older indexes: no asset known, no limit, protocol unknown.
    #[serde(default)]
    pub assets: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub upgrade_from: Option<String>,
    #[serde(default)]
    pub protocol: Option<u32>,
}

/// REQ: CLU-902 (T43.5) — the last index this node verified, for the rollout's plan.
static LAST_INDEX: Mutex<Option<Index>> = Mutex::new(None);

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — when the last successful check read the index (Unix
/// seconds; 0: none yet).
static LAST_CHECKED_S: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The last index this node verified (none before the first check). Read only by the rollout, which
/// is built for Unix only (ADR-1125 point 22g: unused, and so a warning, elsewhere).
#[cfg(unix)]
pub(crate) fn last_index() -> Option<Index> {
    LAST_INDEX
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — the last verified index as the summary a heartbeat
/// carries (and the primary answers a replica's "check now" with): none before the first check.
#[cfg(unix)]
pub(crate) fn latest_summary() -> Option<wrendns_cluster::wire::UpdateLatestMsg> {
    let ix = last_index()?;
    Some(wrendns_cluster::wire::UpdateLatestMsg {
        version: ix.version,
        commit: ix.commit,
        channel: ix.channel,
        date: ix.date,
        notes_url: ix.notes.unwrap_or_default(),
        checked_s: LAST_CHECKED_S.load(std::sync::atomic::Ordering::Relaxed),
    })
}

/// Where this build's channel publishes its index (`[updates] index_url` overrides, e.g. a
/// local mirror; the signature is still checked with the built-in key).
fn index_url(override_url: Option<&str>) -> String {
    if let Some(u) = override_url {
        return u.to_owned();
    }
    if build_info::CHANNEL == "edge" {
        format!("{RELEASES}/download/edge/releases.json")
    } else {
        format!("{RELEASES}/latest/download/releases.json")
    }
}

/// `(major, minor, patch, edge run)`; a release sorts after every edge build of its version.
fn key(v: &str) -> Option<(u64, u64, u64, u64)> {
    let (core, pre) = v.split_once('-').unwrap_or((v, ""));
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let (a, b, c) = (it.next()??, it.next()??, it.next()??);
    let run = if pre.is_empty() {
        u64::MAX
    } else {
        pre.strip_prefix("edge.")?.parse().ok()?
    };
    Some((a, b, c, run))
}

/// `up_to_date`, `available`, or `newer` for this build against the index's latest.
pub(crate) fn compare(current: &str, latest: &str) -> &'static str {
    match (key(current), key(latest)) {
        (Some(c), Some(l)) if l > c => "available",
        (Some(c), Some(l)) if l == c => "up_to_date",
        // A dev build, or one newer than what's published.
        _ => "newer",
    }
}

/// How to update this kind of install (ADR-046): the UI never updates a node itself.
pub(crate) fn how(install: &str, channel: &str) -> String {
    let edge = channel == "edge";
    match install {
        "helm" => format!(
            "Upgrade the chart: helm upgrade <release> oci://ghcr.io/nbacheller/charts/wrendns{} (or bump the chart version in your GitOps values). In a cluster, replicas first.",
            if edge { " --devel" } else { "" }
        ),
        "container" => format!(
            "Pull the new image and restart: docker compose pull && docker compose up -d (image tag :{}). In a cluster, replicas first.",
            if edge {
                "edge"
            } else {
                "latest or the new version"
            }
        ),
        _ => format!(
            "Run: sudo wrendns self-update{} --restart. In a cluster, replicas first.",
            if edge { " --channel edge" } else { "" }
        ),
    }
}

/// Parses and verifies an index and its `.minisig` with `key`.
pub(crate) fn verified(key: &str, index: &[u8], sig: &[u8]) -> Result<Index, String> {
    verify_signature(key, index, sig).map_err(|_| {
        "the release index's signature doesn't verify with the release key: ignored".to_owned()
    })?;
    serde_json::from_slice(index).map_err(|e| format!("release index: {e}"))
}

/// The status before any check.
pub(crate) fn initial(check: bool) -> UpdateStatus {
    let b = build_info::api();
    UpdateStatus {
        state: if check { "unknown" } else { "off" }.into(),
        latest: None,
        latest_commit: None,
        latest_date: None,
        notes_url: None,
        checked_unix_seconds: None,
        error: None,
        how: how(&b.install, &b.channel),
        helper: None,
    }
}

async fn fetch(client: &wrendns_filter::fetch::Client, url: &str) -> Result<Vec<u8>, String> {
    use wrendns_filter::fetch::{Conditional, Response};
    match client.get(url, &Conditional::default(), MAX_INDEX).await {
        Ok(Response::Body { data, .. }) => Ok(data),
        Ok(Response::NotModified) => Err(format!("{url}: unexpected 304")),
        Err(e) => Err(format!("{url}: {}", e.message)),
    }
}

/// One check: the index and its signature, verified, compared.
async fn check_once(override_url: Option<&str>) -> Result<Index, String> {
    // REQ: OPS-004 (ADR-1125 point 31) — the fetch client bounds only the connect: a stalled server
    // would otherwise hold the loop, a plan and a "check now" for ever.
    tokio::time::timeout(CHECK_TIMEOUT, Box::pin(check_once_unbounded(override_url)))
        .await
        .map_err(|_| format!("reading the release index took longer than {CHECK_TIMEOUT:?}"))?
}

/// The longest a whole check (the index and its signature) may take.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// The longest a plan waits for the index to be read again; after it the plan is made from the
/// index already held.
pub(crate) const PLAN_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);

/// REQ: CLU-902 (ADR-1125 point 31) — waits for `refresh` at most `bound`; false when it ran out.
pub(crate) async fn bounded(
    bound: Duration,
    refresh: impl std::future::Future<Output = ()>,
) -> bool {
    tokio::time::timeout(bound, refresh).await.is_ok()
}

async fn check_once_unbounded(override_url: Option<&str>) -> Result<Index, String> {
    let client = wrendns_filter::fetch::Client::new(crate::node_resolver::shared(), &[])?;
    let url = index_url(override_url);
    let index = fetch(&client, &url).await?;
    let sig = fetch(&client, &format!("{url}.minisig")).await?;
    verified(RELEASE_KEY, &index, &sig)
}

/// REQ: OPS-004 (ADR-1125 point 31) — the wait after a check: the interval, or after a failure the
/// interval or an hour, whichever is shorter. Read again while waiting (see [`run`]).
pub(crate) fn wait_after(ok: bool, interval: Duration) -> Duration {
    if ok {
        interval
    } else {
        interval.min(Duration::from_secs(3600))
    }
}

/// Checks a minute after start and then every `interval()` until `stop`, keeping `status`
/// current. `interval` is read afresh while waiting, so a changed setting applies on reload
/// without a restart (REQ: OPS-004, ADR-1125 point 31).
pub(crate) async fn run(
    status: Arc<Mutex<UpdateStatus>>,
    check: bool,
    override_url: Option<String>,
    interval: impl Fn() -> Duration,
    mut stop: watch::Receiver<bool>,
) {
    if !check {
        return;
    }
    // A local build has no channel to compare with.
    if build_info::CHANNEL == "dev" {
        let mut st = status.lock().unwrap_or_else(PoisonError::into_inner);
        st.state = "newer".into();
        st.error = Some("a development build: not compared with releases".into());
        return;
    }
    // Not at start-up: let the node settle (and keep restarts from hammering GitHub).
    tokio::select! {
        _ = stop.changed() => return,
        () = tokio::time::sleep(Duration::from_secs(60)) => {}
    }
    loop {
        let ok = check_and_record(&status, override_url.as_deref()).await;
        let at = tokio::time::Instant::now();
        loop {
            let wait = wait_after(ok, interval()).saturating_sub(at.elapsed());
            if wait.is_zero() {
                break;
            }
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(wait.min(Duration::from_secs(60))) => {}
            }
        }
    }
}

/// One check, recorded in `status`; false when it failed.
async fn check_and_record(status: &Mutex<UpdateStatus>, override_url: Option<&str>) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let result = check_once(override_url).await;
    let mut s = status.lock().unwrap_or_else(PoisonError::into_inner);
    match result {
        Ok(ix) => {
            *LAST_INDEX.lock().unwrap_or_else(PoisonError::into_inner) = Some(ix.clone());
            LAST_CHECKED_S.store(now, std::sync::atomic::Ordering::Relaxed);
            let state = compare(build_info::VERSION, &ix.version);
            if state == "available" && s.state != "available" {
                info!(latest = %ix.version, "a newer WrenDNS build is available");
            }
            debug!(latest = %ix.version, state, "update check");
            s.state = state.into();
            s.latest = Some(ix.version);
            s.latest_commit = Some(ix.commit);
            s.latest_date = Some(ix.date);
            s.notes_url = ix.notes;
            s.checked_unix_seconds = Some(now);
            s.error = None;
            true
        }
        Err(e) => {
            warn!("update check failed: {e}");
            if s.checked_unix_seconds.is_none() {
                s.state = "unknown".into();
            }
            s.error = Some(e);
            false
        }
    }
}

/// When "Check now" last fetched the index (at most once a minute).
static LAST_MANUAL: Mutex<Option<std::time::Instant>> = Mutex::new(None);

/// REQ: OPS-004 (ADR-046) — "Check now": the same check as the daily one, at once. Off
/// (`[updates] check = false`) or a local build: the status as it is, nothing fetched. A
/// second request within a minute returns the current status without fetching.
pub(crate) async fn check_now(
    status: Arc<Mutex<UpdateStatus>>,
    check: bool,
    override_url: Option<String>,
) -> UpdateStatus {
    let current =
        |s: &Mutex<UpdateStatus>| s.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !check || build_info::CHANNEL == "dev" {
        return current(&status);
    }
    {
        let mut last = LAST_MANUAL.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return current(&status);
        }
        *last = Some(std::time::Instant::now());
    }
    check_and_record(&status, override_url.as_deref()).await;
    current(&status)
}

/// REQ: CLU-902 (ADR-1125 point 31) — a check older than this is read again before a plan.
const FRESH_SECS: u64 = 60;

/// Whether the last successful check (Unix seconds, none yet) is too old for a plan to use.
pub(crate) fn stale(last_checked_s: Option<u64>, now_s: u64) -> bool {
    last_checked_s.is_none_or(|t| now_s.saturating_sub(t) >= FRESH_SECS)
}

/// REQ: CLU-902 (ADR-1125 point 31) — runs `refresh` when the last check is stale. The primary calls
/// it before it plans, so the plan names the newest release it can verify.
pub(crate) async fn refresh_if_stale(
    last_checked_s: Option<u64>,
    now_s: u64,
    refresh: impl std::future::Future<Output = ()>,
) {
    if stale(last_checked_s, now_s) {
        refresh.await;
    }
}

/// When the last successful check read the index (Unix seconds), none before the first.
pub(crate) fn last_checked_s() -> Option<u64> {
    match LAST_CHECKED_S.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        t => Some(t),
    }
}

/// REQ: CLU-902 (ADR-1125 point 31) — reads the index again when the last check is older than a
/// minute, within [`check_now`]'s one-minute limit (every caller shares it). Off or a local build:
/// nothing. Never an error: a failing check leaves the plan on the index already held.
pub(crate) async fn ensure_fresh(
    status: Arc<Mutex<UpdateStatus>>,
    check: bool,
    override_url: Option<String>,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    refresh_if_stale(last_checked_s(), now, async {
        check_now(status, check, override_url).await;
    })
    .await;
}

#[cfg(test)]
mod tests;
