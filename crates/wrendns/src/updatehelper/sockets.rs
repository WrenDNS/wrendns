// SPDX-License-Identifier: AGPL-3.0-or-later
//! The two sockets' own state (REQ: OPS-903, OPS-904; owner decision 2026-12-01, ADR-1125 point
//! 26f option 3, recorded as point 30): what `update-helper status` reports of them, and
//! `update-helper restart-sockets`, the one run of `wrendns-update-restart.service`.
//!
//! On a systemd older than 255, which has no poll limit, a connection storm from the node's user
//! makes systemd stop a socket (`Result=trigger-limit-hit`): it stays failed until root restarts
//! it. Each socket names `OnFailure=wrendns-update-restart.timer`, so systemd itself starts that
//! timer when a socket fails, and nothing runs while both sockets are healthy. The timer fires
//! once, 60 s after it was started; its service runs this command, which first stops the timer (a
//! timer still active while its service runs would let a socket failing during the run start
//! nothing: point 30i), then restarts a socket only when systemd stopped it for its trigger limit
//! (`ActiveState=failed`, `Result=trigger-limit-hit`), the socket is still enabled, the units are
//! installed and root's marker is not set. A socket an administrator stopped while it listened
//! reads `inactive` with `Result=success` and is never restarted; one stopped while it was already
//! failed keeps its failed state (systemd 252, 255 and 257 alike), so the enablement is what tells
//! an administrator's `systemctl disable --now`, `update-helper remove` or `mask` apart. The
//! command takes no input from the node user: its argv is fixed, it reads only systemd's view and
//! root's own state, and its only actions are `systemctl stop` of its own timer and `systemctl
//! reset-failed` and `systemctl start` of exactly the two sockets.

use super::state::State;
use super::{Code, Helper, Refusal, Systemd};

/// REQ: OPS-903 — the helper's two sockets, in the order they are checked and reported.
pub(crate) const SOCKETS: [&str; 2] = ["wrendns-update.socket", "wrendns-update-job.socket"];
/// REQ: OPS-903 (ADR-1125 point 30) — the timer each socket's `OnFailure=` starts, and its
/// service (neither is enabled: nothing starts them but a socket's failure, or root).
pub(crate) const RESTART_TIMER: &str = "wrendns-update-restart.timer";
pub(crate) const RESTART_SERVICE: &str = "wrendns-update-restart.service";
/// The units version that brought the restart timer and service.
pub(crate) const RESTART_UNITS_SINCE: u32 = 3;
/// The properties a socket's view reads.
pub(crate) const SOCKET_PROPS: [&str; 4] = ["ActiveState", "SubState", "Result", "UnitFileState"];
/// The `Result=` systemd gives a socket it stopped for its trigger limit.
pub(crate) const TRIGGER_LIMIT_HIT: &str = "trigger-limit-hit";
/// The root command that restarts both sockets by hand (the node's health note names it too).
pub(crate) const RESTART_BY_HAND: &str =
    "sudo systemctl restart wrendns-update.socket wrendns-update-job.socket";

/// REQ: OPS-903 (ADR-1125 point 30j) — whether a tripped socket has a restart coming, as
/// `update-helper status` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Restart {
    /// The restart timer is active and root's marker is not set.
    Pending,
    /// Root's marker is set: the restart service leaves the sockets as they are.
    MarkerSet,
    /// The restart timer is not active (or its state cannot be read).
    NotPending,
}

/// One socket as systemd shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SocketView {
    pub(crate) unit: &'static str,
    pub(crate) active: String,
    pub(crate) sub: String,
    pub(crate) result: String,
    /// `enabled`, `disabled`, `masked`, ... (empty when systemd gave none).
    pub(crate) file_state: String,
}

impl SocketView {
    /// Listening: the node's connections reach the helper.
    pub(crate) fn up(&self) -> bool {
        self.active == "active"
    }
    /// REQ: OPS-903 (ADR-1125 point 30) — stopped by systemd for its trigger limit and still
    /// enabled: the one state the restart acts on.
    pub(crate) fn tripped(&self) -> bool {
        self.active == "failed" && self.result == TRIGGER_LIMIT_HIT && self.file_state == "enabled"
    }
    /// The line `update-helper status` prints for a socket that is not listening. `pending` is
    /// [`Restart::Pending`] only when the restart timer is active and root's marker is not set:
    /// the line promises a restart only then (ADR-1125 point 30j).
    pub(crate) fn status_line(&self, pending: Restart) -> String {
        let state = format!(
            "{} ({}, Result={})",
            self.active,
            if self.sub.is_empty() { "?" } else { &self.sub },
            if self.result.is_empty() {
                "?"
            } else {
                &self.result
            }
        );
        if self.tripped() {
            match pending {
                Restart::Pending => format!(
                    "socket {}: {state}: systemd stopped it after too many connections; {RESTART_TIMER} restarts it within about a minute, or restart it now: {RESTART_BY_HAND}",
                    self.unit
                ),
                Restart::MarkerSet => format!(
                    "socket {}: {state}: systemd stopped it after too many connections; it is not restarted by itself while root's marker is set (sudo wrendns update-helper enable removes the marker and starts {RESTART_TIMER}, which brings it back a minute later), or restart it now: {RESTART_BY_HAND}",
                    self.unit
                ),
                Restart::NotPending => format!(
                    "socket {}: {state}: systemd stopped it after too many connections, and no restart is pending ({RESTART_TIMER} is not active): updates from the web UI do not reach the helper until root restarts it: {RESTART_BY_HAND}",
                    self.unit
                ),
            }
        } else if self.active == "failed" && self.result == TRIGGER_LIMIT_HIT {
            format!(
                "socket {}: {state}, and not enabled ({}), so it is not restarted by itself: updates from the web UI do not reach the helper until root restarts it: {RESTART_BY_HAND}",
                self.unit,
                if self.file_state.is_empty() {
                    "?"
                } else {
                    &self.file_state
                }
            )
        } else {
            format!(
                "socket {}: {state}: updates from the web UI do not reach the helper until root restarts it: {RESTART_BY_HAND}",
                self.unit
            )
        }
    }
}

/// Reads one socket's view; a property systemd did not give reads as empty.
pub(crate) fn socket_view(sd: &dyn Systemd, unit: &'static str) -> Result<SocketView, String> {
    let props = sd.show(unit, &SOCKET_PROPS)?;
    let get = |k: &str| {
        props
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_owned())
            .unwrap_or_default()
    };
    let active = get("ActiveState");
    if active.is_empty() {
        return Err(format!("systemctl show gave no ActiveState for {unit}"));
    }
    Ok(SocketView {
        unit,
        active,
        sub: get("SubState"),
        result: get("Result"),
        file_state: get("UnitFileState"),
    })
}

/// What one run of `restart-sockets` did with each socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocketOutcome {
    /// Listening, or stopped for another reason than its trigger limit: left as it is.
    Left(String),
    /// Restarted after systemd stopped it for its trigger limit.
    Restarted,
}

impl Helper<'_> {
    /// REQ: OPS-903 (ADR-1125 point 30) — `update-helper restart-sockets`, the run of
    /// `wrendns-update-restart.service`: each of the two sockets that systemd stopped for its
    /// trigger limit, and that is still enabled, is reset (`systemctl reset-failed`) and started
    /// again, unless the units are not installed (recorded version 0, `update-helper remove`) or
    /// root's marker is set (`update-helper disable`). It takes no lock (an install's download
    /// may hold it for minutes) and changes no file of the helper's.
    pub(crate) fn restart_sockets(&self) -> Result<Vec<(&'static str, SocketOutcome)>, Refusal> {
        let st = State::open(&self.paths)?;
        if st.units() == 0 {
            return Ok(SOCKETS
                .iter()
                .map(|u| {
                    (
                        *u,
                        SocketOutcome::Left("the units are not installed".into()),
                    )
                })
                .collect());
        }
        // REQ: OPS-903 (ADR-1125 point 30i) — the restart timer is stopped before anything is
        // read. While this run lasts, the timer that started it stays active (`running`), so a
        // socket failing now would start nothing (its `OnFailure=` finds the timer active) and
        // stay failed with no restart pending. Stopped, the timer is inactive, and any failure
        // from here on starts it afresh: 60 s after that failure, which is after this run began,
        // so the cadence holds. A timer whose units are older than version 3 does not exist.
        // A failed stop is reported, and the sockets are still handled.
        let mut errors = Vec::new();
        if st.units() >= RESTART_UNITS_SINCE
            && let Err(e) = self.systemd.stop_units(&[RESTART_TIMER])
        {
            errors.push(format!("{RESTART_TIMER}: {e}"));
        }
        if st.marker_set() {
            if !errors.is_empty() {
                return Err(Refusal::new(Code::SystemdFailed, errors.join("; ")));
            }
            return Ok(SOCKETS
                .iter()
                .map(|u| {
                    (
                        *u,
                        SocketOutcome::Left(
                            "root turned updates from the web UI off (update-helper disable)"
                                .into(),
                        ),
                    )
                })
                .collect());
        }
        let mut out = Vec::new();
        for unit in SOCKETS {
            let view = match socket_view(self.systemd, unit) {
                Ok(v) => v,
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            if !view.tripped() {
                out.push((
                    unit,
                    SocketOutcome::Left(format!(
                        "{} (Result={}, {})",
                        view.active, view.result, view.file_state
                    )),
                ));
                continue;
            }
            match self
                .systemd
                .reset_failed(unit)
                .and_then(|()| self.systemd.start(unit))
            {
                Ok(()) => out.push((unit, SocketOutcome::Restarted)),
                Err(e) => errors.push(format!("{unit}: {e}")),
            }
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(Refusal::new(Code::SystemdFailed, errors.join("; ")))
        }
    }

    /// REQ: OPS-903 (ADR-1125 point 30j) — after `update-helper enable`: a socket systemd stopped
    /// for its trigger limit while root's marker was set was left failed by the restart service,
    /// and nothing would start the timer again. When a socket is tripped (failed, `Result=
    /// trigger-limit-hit`, enabled) on units of version 3 or later and the marker is not set, the
    /// restart timer is started (`systemctl start`; one already active keeps its time), so its
    /// service restarts the socket within about a minute. Not at once: systemd keeps the trigger
    /// limit's count across `reset-failed` and `start`, so a socket started again inside the
    /// window that tripped it fails again on its next connection (measured on 252, 255 and 257),
    /// while the timer's 60 s after the failure always reach past that window. Returns the
    /// sockets found tripped.
    pub(crate) fn rearm_after_enable(&self) -> Result<Vec<&'static str>, Refusal> {
        let st = State::open(&self.paths)?;
        if st.units() < RESTART_UNITS_SINCE || st.marker_set() {
            return Ok(Vec::new());
        }
        let mut tripped = Vec::new();
        let mut errors = Vec::new();
        for unit in SOCKETS {
            match socket_view(self.systemd, unit) {
                Ok(v) if v.tripped() => tripped.push(unit),
                Ok(_) => {}
                Err(e) => errors.push(e),
            }
        }
        if !tripped.is_empty()
            && let Err(e) = self.systemd.start(RESTART_TIMER)
        {
            errors.push(format!("{RESTART_TIMER}: {e}"));
        }
        if errors.is_empty() {
            Ok(tripped)
        } else {
            Err(Refusal::new(Code::SystemdFailed, errors.join("; ")))
        }
    }

    /// REQ: OPS-903, OPS-904 (ADR-1125 point 30) — the two sockets as `update-helper status`
    /// reports them: each one's view, or why it could not be read.
    pub(crate) fn socket_views(&self) -> Vec<Result<SocketView, String>> {
        SOCKETS
            .iter()
            .map(|u| socket_view(self.systemd, u))
            .collect()
    }
}

/// REQ: OPS-903 (ADR-1125 point 30) — `wrendns update-helper restart-sockets`: the one run of
/// `wrendns-update-restart.service`. Exit status 0, or 1 when systemd could not be asked or a
/// restart failed (the socket stays failed; a failed start fails it again, which starts the timer
/// again).
pub(crate) fn restart_main() -> u8 {
    use super as uh;
    super::serve::init_log();
    let bin = match super::serve::bin_dir() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("{e}");
            return 1;
        }
    };
    let systemctl = uh::Systemctl::find();
    let systemd: &dyn uh::Systemd = match &systemctl {
        Some(s) => s,
        None => &uh::NoSystemd,
    };
    let h = uh::Helper {
        build: uh::Build::this(),
        paths: uh::Paths::installed(&bin),
        limits: uh::Limits::default(),
        systemd,
        clock: &uh::SystemClock,
        fetch: &uh::InProcess,
        test_run: &uh::DirectRun,
        in_container: uh::in_container(),
        #[cfg(test)]
        crash_after: std::cell::Cell::new(None),
    };
    match h.restart_sockets() {
        Ok(done) => {
            for (unit, o) in done {
                match o {
                    SocketOutcome::Restarted => tracing::info!(
                        "{unit}: restarted after systemd stopped it for its trigger limit"
                    ),
                    SocketOutcome::Left(why) => tracing::info!("{unit}: left as it is: {why}"),
                }
            }
            0
        }
        Err(r) => {
            tracing::warn!("restart-sockets: {r}");
            1
        }
    }
}
