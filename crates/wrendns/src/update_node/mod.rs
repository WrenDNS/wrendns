// SPDX-License-Identifier: AGPL-3.0-or-later
//! The node's side of updates from the UI (REQ: OPS-903, CLU-902, API-910; OPS-010, API-901,
//! API-902, CLU-010; T43.4, ADR-1124 points 3, 7, 11 and 20; `docs/design/ui-updates.md` 4.7,
//! 4.8, 6.1, 6.2, 7.2 and 8.4).
//!
//! The node runs as `wrendns` and cannot replace its binary: it asks its root helper, over the two
//! sockets the helper's units listen on (`client`), and reads the helper's `status.json` (`view`).
//! This module:
//! - reads `status.json` at start and every heartbeat (5 s), asks the main socket's `status` at
//!   start, every 5 minutes, and at every heartbeat while a job is under way (the severe
//!   `restore_mismatch` note comes from that answer), and reports the helper and its job in the
//!   heartbeat's new optional fields and in the API's update status;
//! - sends `ready` from the node's main process once its listeners are bound and its configuration
//!   applied, while the helper's job waits for it (the helper takes it only from the unit's
//!   `MainPID`);
//! - takes the cluster's orders (`order`): `update.step`, `update.commit`, `update.restore` and
//!   `update.extend`, from the member it knows as primary only, with its own checks first;
//! - refuses **Restart now** while the helper reports a probation (`probation_until`, read by the
//!   guarded engine's host), so a restart-only change waits until it is judged;
//! - words the "how to update" step for a native node with and without the helper (`how`).
//!
//! It never decides that an install may happen: the helper does, from root's inputs. Nothing here
//! is on the query path.

pub(crate) mod client;
pub(crate) mod order;
pub(crate) mod view;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::{debug, info, warn};
use wrendns_api::model::{UpdateHelperJob, UpdateHelperStatus, UpdateHelperSwitches};
use wrendns_cluster::net::Member;
use wrendns_cluster::wire::{UpdateHelperMsg, UpdateJobMsg};

use self::client::AskError;
use self::view::{HelperState, HelperView, Probe};

/// Where the helper's units listen and write (design 4.1, 4.3).
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    pub(crate) main_socket: PathBuf,
    pub(crate) job_socket: PathBuf,
    pub(crate) status: PathBuf,
    /// REQ: CLU-902 (ADR-1125 point 22b) — after `busy` to an install, how many reads of `status.json`,
    /// and how far apart, before the step's window ends ([`order::BUSY_READS`] and
    /// [`order::BUSY_EVERY`]; tests shorten them).
    pub(crate) busy_reads: u32,
    pub(crate) busy_every: Duration,
}

/// The installed paths.
pub(crate) fn paths() -> Paths {
    Paths {
        main_socket: PathBuf::from("/run/wrendns-update.sock"),
        job_socket: PathBuf::from("/run/wrendns-update-job.sock"),
        status: PathBuf::from("/var/lib/wrendns-update/status.json"),
        busy_reads: order::BUSY_READS,
        busy_every: order::BUSY_EVERY,
    }
}

/// REQ: OPS-903 (design 6.2) — how often `status.json` is read (the heartbeat's period).
const TICK: Duration = wrendns_cluster::net::HEARTBEAT;
/// REQ: OPS-903 (ADR-1125 point 19) — how often the main socket is asked `status` while no job is
/// under way, so a stopped socket is seen (`unreachable`). Each connection starts a root helper
/// instance, so it is not every heartbeat; a socket restarted by hand therefore reads `unreachable`
/// for up to this long (ADR-1125 point 19c).
const PROBE_EVERY: Duration = Duration::from_mins(5);
/// REQ: OPS-903 (design 4.6) — `ready` is sent for at most the helper's start check and a margin.
const READY_FOR: Duration = Duration::from_secs(210);

/// What the node last read of its helper (none before the first look).
static CURRENT: Mutex<Option<HelperView>> = Mutex::new(None);
/// REQ: CLU-902 (ADR-1124 point 11) — when this node first saw each member's mid-job claim.
static CLAIMS: Mutex<Option<HashMap<(String, String), u64>>> = Mutex::new(None);

/// The helper as last read.
pub(crate) fn current() -> Option<HelperView> {
    CURRENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn set_current(v: HelperView) {
    *CURRENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(v);
}

/// REQ: API-910, OPS-903 (ADR-1124 point 7) — while the helper reports a probation, when it is
/// judged at the latest (Unix seconds): **Restart now** waits until then.
pub(crate) fn probation_until() -> Option<u64> {
    current().and_then(|v| v.probation_until())
}

/// The claims' first sightings, updated with the members as they are now.
pub(crate) fn claims_now(members: &[Member], now_ms: u64) -> HashMap<(String, String), u64> {
    let mut g = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
    let claims = g.get_or_insert_with(HashMap::new);
    order::observe_claims(claims, members, now_ms);
    claims.clone()
}

/// REQ: OPS-903, CLU-902 (T43.4 AC 1) — the library call that asks this node's helper to install
/// the newest release of its channel, if it is `expect` (no route calls it yet: the rollout of
/// T43.5 and the API of T43.6 do). The helper answers after the restart, which ends this process,
/// so a caller that gets an answer got a refusal or a job ID from a helper that did not restart it.
// The callers are T43.5's rollout and T43.6's routes; the tests call [`install_at`].
#[allow(dead_code)]
pub(crate) async fn install(expect: &str) -> Result<String, InstallError> {
    install_at(&paths(), expect).await
}

/// [`install`] on the sockets at `p`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn install_at(p: &Paths, expect: &str) -> Result<String, InstallError> {
    let v = client::ask(
        &p.main_socket,
        &client::install_line(expect),
        client::INSTALL_WAIT,
    )
    .await
    .map_err(InstallError::NoAnswer)?;
    if let Some((code, sentence)) = client::refusal(&v) {
        return Err(InstallError::Refused { code, sentence });
    }
    Ok(v.get("job")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned())
}

/// Why [`install`] did not start a job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum InstallError {
    NoAnswer(AskError),
    Refused { code: String, sentence: String },
}

/// REQ: OPS-903, CLU-902 (design 6.2) — the heartbeat's helper field.
pub(crate) fn helper_msg(v: &HelperView) -> UpdateHelperMsg {
    UpdateHelperMsg {
        state: v.state.as_str().to_owned(),
        off_by: v.off_by.iter().map(|s| (*s).to_owned()).collect(),
        helper_version: v
            .status
            .as_ref()
            .map(|s| s.helper_version.clone())
            .unwrap_or_default(),
        units: v.status.as_ref().map_or(0, |s| s.units),
        note: v.note.clone().unwrap_or_default(),
        // REQ: CLU-902 (T43.5, design 6.3, 6.10) — what the primary's plan skips by.
        install: crate::build_info::api().install,
        channel: crate::build_info::CHANNEL.to_owned(),
        target: crate::build_info::TARGET.to_owned(),
    }
}

/// REQ: OPS-903, CLU-902 (design 6.2) — the heartbeat's job field.
pub(crate) fn job_msg(v: &HelperView) -> Option<UpdateJobMsg> {
    v.job().map(job_msg_of)
}

fn job_msg_of(j: &view::JobView) -> UpdateJobMsg {
    UpdateJobMsg {
        id: j.id.clone(),
        state: j.state.clone(),
        code: j.code.clone().unwrap_or_default(),
        from_version: j.from_version.clone(),
        to_version: j.to_version.clone().unwrap_or_default(),
        started_s: j.started,
        probation_until_s: j.probation().unwrap_or(0),
    }
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 19f) — before the cluster's streams open, the
/// heartbeat's job field from `status.json`, so a node its helper just restarted reports its job
/// (`waiting_ready`, `probation`) from its first heartbeat: until [`run`] first publishes, the
/// others would otherwise read no job on it and forget its claim. Nothing on a container or Helm
/// install.
pub(crate) fn seed(cluster: &wrendns_cluster::net::Cluster) {
    let native = crate::build_info::api().install == "native";
    seed_at(&paths(), native, cluster);
}

/// [`seed`] with the helper's paths and the install type given (tests).
pub(crate) fn seed_at(p: &Paths, native: bool, cluster: &wrendns_cluster::net::Cluster) {
    if !native {
        return;
    }
    if let Some(job) = view::read_status(&p.status).and_then(|s| s.job) {
        let job = job_msg_of(&job);
        cluster.set_update(|u| u.job = Some(job));
    }
}

/// REQ: OPS-903, API-910 (T43.4) — the API's view of the helper (read-only).
pub(crate) fn api_status(v: &HelperView) -> UpdateHelperStatus {
    let sw = v.status.as_ref().map(|s| s.switches).unwrap_or_default();
    UpdateHelperStatus {
        state: v.state.as_str().to_owned(),
        off_by: v.off_by.iter().map(|s| (*s).to_owned()).collect(),
        switches: UpdateHelperSwitches {
            marker: sw.marker,
            file: sw.file,
            environment: sw.environment,
        },
        from_ui: v.from_ui,
        helper_version: v
            .status
            .as_ref()
            .map(|s| s.helper_version.clone())
            .filter(|s| !s.is_empty()),
        units: v.status.as_ref().map(|s| s.units),
        job: v.job().map(|j| UpdateHelperJob {
            id: j.id.clone(),
            state: j.state.clone(),
            code: j.code.clone(),
            from_version: j.from_version.clone(),
            to_version: j.to_version.clone(),
            started_unix_seconds: j.started,
            probation_until_unix_seconds: j.probation(),
        }),
        note: v.note.clone(),
    }
}

/// REQ: OPS-903 (design 7.2, 8.4; T43.4 AC 7) — how to update this install, for a native node by
/// what it knows of its helper (`None`: not looked yet, worded as today). The one-time command keeps
/// `--channel edge` on edge: a node that still needs it may run a build from before `self-update`
/// followed the running build's channel (ADR-1124 point 23).
pub(crate) fn how(install: &str, channel: &str, helper: Option<&HelperView>) -> String {
    let edge = channel == "edge";
    let by_hand = format!(
        "sudo wrendns self-update{} --restart",
        if edge { " --channel edge" } else { "" }
    );
    if install != "native" {
        return crate::updates::how(install, channel);
    }
    let Some(v) = helper else {
        return crate::updates::how(install, channel);
    };
    match v.state {
        HelperState::Absent => format!(
            "This node can't install updates from here yet. Run this once on it: {by_hand}. It installs the small update helper; after that, Update works from here."
        ),
        // REQ: OPS-903 (ADR-1125 point 30) — the remedy: a tripped socket comes back by itself on
        // units version 3, and root's restart and status for anything else.
        HelperState::Unreachable => format!(
            "The update helper on this node does not answer: its sockets are stopped or failed. A socket systemd stopped after too many connections starts again by itself within about a minute (units version 3 or later); otherwise restart them on the node: sudo systemctl restart wrendns-update.socket wrendns-update-job.socket (sudo wrendns update-helper status shows their state). To update by hand meanwhile: {by_hand}."
        ),
        HelperState::UnitsOutdated => format!(
            "The update helper's units on this node are older than this build needs. Run this once on it: {by_hand} (or sudo wrendns update-helper install). After that, Update works from here."
        ),
        HelperState::Off if v.off_by.iter().any(|s| *s != "ui") => format!(
            "Updates from the UI are locked off on this node by root ([updates] from_ui = false in /etc/wrendns/wrendns.toml, or sudo wrendns update-helper disable). To update by hand: {by_hand}. In a cluster, replicas first."
        ),
        HelperState::Off => format!(
            "Updates from the web UI are turned off for this node (Allow updates from the web UI, on Settings → System). To update by hand: {by_hand}. In a cluster, replicas first."
        ),
        // REQ: OPS-903, API-910 (ADR-1125 point 31, issue #323) - the button is the way; the by-hand
        // command is not named here (the UI keeps it under "Update by hand instead").
        HelperState::Present => {
            "The update helper is installed on this node, so it can be updated from here: when a newer release is available, start it with Update cluster (Update this node on a single node) on this page.".to_owned()
        }
    }
}

/// REQ: OPS-903, CLU-902 (T43.4) — the node's helper loop: reads `status.json` every heartbeat,
/// asks `status` when due, sends `ready` while the helper waits for it, and reports what it read.
/// Nothing on a container or Helm install (no helper there).
pub(crate) async fn run(src: Arc<crate::http::Sources>, stop: tokio::sync::watch::Receiver<bool>) {
    let native = crate::build_info::api().install == "native";
    run_with(src, paths(), native, stop).await;
}

/// [`run`] with the helper's paths and the install type given (tests).
pub(crate) async fn run_with(
    src: Arc<crate::http::Sources>,
    p: Paths,
    native: bool,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let started = tokio::time::Instant::now();
    let mut last_probe: Option<tokio::time::Instant> = None;
    let mut probe = Probe::Unknown;
    let mut note: Option<String> = None;
    let mut ready_sent: Option<String> = None;
    loop {
        let status = if native {
            view::read_status(&p.status)
        } else {
            None
        };
        let socket_exists = native && p.main_socket.exists();
        let mid_job = status
            .as_ref()
            .and_then(|s| s.job.as_ref())
            .is_some_and(view::JobView::mid_job);
        // REQ: OPS-903 (design 4.6, 4.7) — `ready` from the main process, once serving.
        if native
            && src.readiness.serving()
            && started.elapsed() < READY_FOR
            && let Some(job) = status.as_ref().and_then(|s| s.job.as_ref())
            && matches!(job.state.as_str(), "installing" | "waiting_ready")
            && ready_sent.as_deref() != Some(job.id.as_str())
        {
            match client::ask(
                &p.job_socket,
                &client::job_line("ready", &job.id),
                client::JOB_WAIT,
            )
            .await
            {
                Ok(v) if client::refusal(&v).is_none() => {
                    info!(job = %job.id, "told the update helper this node is serving");
                    ready_sent = Some(job.id.clone());
                }
                Ok(v) => {
                    debug!(job = %job.id, answer = %v, "the update helper did not take `ready` yet");
                }
                Err(e) => debug!(job = %job.id, "`ready` not delivered yet: {e}"),
            }
        }
        // REQ: OPS-903 (design 4.7) — `status` on the main socket: at start, every 5 minutes, and
        // every heartbeat while a job is under way.
        let due = last_probe.is_none_or(|t| t.elapsed() >= PROBE_EVERY) || mid_job;
        if socket_exists && due {
            last_probe = Some(tokio::time::Instant::now());
            match client::ask(&p.main_socket, &client::status_line(), client::STATUS_WAIT).await {
                Ok(v) => {
                    probe = Probe::Answered;
                    note = v
                        .get("note")
                        .and_then(|n| n.get("code"))
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned);
                }
                Err(AskError::Missing) => probe = Probe::Unknown,
                Err(e) => {
                    if probe != Probe::Failed {
                        warn!("the update helper does not answer: {e}");
                    }
                    probe = Probe::Failed;
                }
            }
        }
        if native {
            end_rollout_window(&src, status.as_ref(), crate::maintenance::now_ms());
        }
        let from_ui = src.config.load().updates.from_ui;
        let v = view::derive(native, socket_exists, probe, status, from_ui, note.clone());
        publish(&src, &v, native);
        set_current(v);
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(TICK) => {}
        }
    }
}

/// REQ: CLU-902, OPS-010 (T43.5, ADR-1124 point 13, design 6.4 step 4) — the step's maintenance
/// window ends once the node is back and its helper took `ready` (the job, started inside the
/// window, is in probation), and on every end of that job (restored, failed, refused, committed).
/// The window's own limit (the step's 20 minutes) ends it otherwise.
pub(crate) fn end_rollout_window(
    src: &crate::http::Sources,
    status: Option<&view::StatusView>,
    now_ms: u64,
) {
    let Some(w) = src.maintenance.current(now_ms) else {
        return;
    };
    let Some(rollout) = w.update.clone() else {
        return;
    };
    let Some(job) = status.and_then(|s| s.job.as_ref()) else {
        return;
    };
    // A job from before the window (the last update's) says nothing about this step.
    if !order::job_inside_window(job, &w) {
        return;
    }
    if job.state == "probation" || !job.mid_job() {
        order::end_step_window(
            src,
            &rollout,
            &format!("the update helper's job is {}", job.state),
        );
    }
}

/// Puts what the node read into its heartbeat and its API status.
fn publish(src: &crate::http::Sources, v: &HelperView, native: bool) {
    if let Some(c) = &src.cluster {
        let helper = helper_msg(v);
        let job = job_msg(v);
        c.set_update(|u| {
            u.helper = Some(helper);
            u.job = job;
        });
        let _ = claims_now(&c.members(), crate::maintenance::now_ms());
    }
    let b = crate::build_info::api();
    let mut st = src.update.lock().unwrap_or_else(PoisonError::into_inner);
    st.helper = Some(api_status(v));
    st.how = how(
        if native { "native" } else { &b.install },
        &b.channel,
        Some(v),
    );
}
