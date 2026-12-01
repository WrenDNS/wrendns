// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-904 (owner decision 2026-12-01, ADR-1125 point 26f option 3, recorded as
//! point 30) — the restart of a socket systemd stopped for its trigger limit, the library part:
//! the restart timer and service as embedded, `update-helper restart-sockets` against a fake
//! `systemctl` (only a tripped, enabled socket of installed units with no root marker is reset and
//! started), `update-helper remove` stopping the restart timer first, `update-helper status`
//! reporting a socket that is stopped or failed with its own exit status, and the target version
//! of a `self-update` entry. The real systemd runs are `deploy/systemd/e2e.sh`'s.

use std::path::Path;

use super::fakes::{Fixture, Release};
use crate::updatehelper::setup::{
    AddUser, ENABLED, EXIT_JOB_OPEN, EXIT_SOCKET_DOWN, RootCommand, job_line, run_root,
};
use crate::updatehelper::sockets::{
    RESTART_SERVICE, RESTART_TIMER, RESTART_UNITS_SINCE, SOCKETS, SocketOutcome, TRIGGER_LIMIT_HIT,
};
use crate::updatehelper::units::{UNITS, render, values};
use crate::updatehelper::{Code, sha256_hex};

struct NoAccounts;

impl AddUser for NoAccounts {
    fn add_update_user(&self) -> Result<(), String> {
        Err("not expected".into())
    }
}

/// A fixture with the helper's units installed, recorded as version 3 (the version that brought
/// the restart units; the fixture's build asks for 1), and no systemd call recorded yet.
fn installed() -> Fixture {
    let fx = Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    fx.state().record_units(RESTART_UNITS_SINCE).unwrap();
    fx.systemd.calls.borrow_mut().clear();
    fx
}

fn calls(fx: &Fixture) -> Vec<String> {
    fx.systemd.calls.borrow().clone()
}

/// The first call of every `restart-sockets` run on units of version 3 (ADR-1125 point 30i).
fn stop_timer() -> String {
    format!("stop {RESTART_TIMER}")
}

/// `update-helper status` through the root entry: its exit status and output.
fn status(fx: &Fixture) -> (u8, String) {
    let mut out = Vec::new();
    let code = run_root(&fx.helper(), &RootCommand::Status, &NoAccounts, &mut out);
    (code, String::from_utf8(out).unwrap())
}

/// A duration such as `60s` or `10min` in seconds.
fn secs(v: &str) -> u64 {
    if let Some(m) = v.strip_suffix("min") {
        return m.parse::<u64>().unwrap() * 60;
    }
    v.strip_suffix('s').unwrap().parse().unwrap()
}

/// One embedded unit with the prefix `/opt/wren`.
fn unit(name: &str) -> String {
    render(Path::new("/opt/wren"))
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, t)| t)
        .unwrap()
}

// REQ: OPS-903 (ADR-1125 point 30) — the restart as embedded: both sockets name the timer in
// `OnFailure=` (systemd starts it only when a socket fails, so nothing runs while both are
// healthy); the timer fires once, 60 s after it was started, goes inactive again, and is never
// enabled, nor is its service. The arithmetic: a run at most once per `OnActiveSec` (60 s, the
// trigger limit's own interval, so a restarted socket opens at most one more window of 6,000
// connections a minute, at most 4 served at once), at most 11 runs in any 10 minutes from the
// timer, and the start limit (12 in 10 minutes) as the bound should anything else start it.
#[test]
fn ops_903_restart_timer_is_fixed() {
    assert_eq!(UNITS.len(), 8);
    let get = unit;
    for s in SOCKETS {
        let t = get(s);
        assert_eq!(values(&t, "OnFailure"), vec![RESTART_TIMER], "{s}");
        assert!(values(&t, "OnFailureJobMode").is_empty(), "{s}");
    }
    let timer = get(RESTART_TIMER);
    assert_eq!(values(&timer, "OnActiveSec"), vec!["60s"]);
    assert_eq!(values(&timer, "AccuracySec"), vec!["1s"]);
    assert_eq!(values(&timer, "RemainAfterElapse"), vec!["no"]);
    assert_eq!(values(&timer, "Unit"), vec![RESTART_SERVICE]);
    for k in [
        "OnBootSec",
        "OnCalendar",
        "OnUnitActiveSec",
        "OnUnitInactiveSec",
        "Persistent",
    ] {
        assert!(values(&timer, k).is_empty(), "the restart timer has {k}=");
    }
    let service = get(RESTART_SERVICE);
    for (name, text) in [(RESTART_TIMER, &timer), (RESTART_SERVICE, &service)] {
        assert!(!text.contains("[Install]"), "{name} can be enabled");
        assert!(values(text, "WantedBy").is_empty(), "{name}");
    }
    assert!(!ENABLED.contains(&RESTART_TIMER));
    assert!(!ENABLED.contains(&RESTART_SERVICE));
    // The arithmetic.
    let cadence = secs(values(&timer, "OnActiveSec")[0]);
    let main = get("wrendns-update.socket");
    let window = secs(values(&main, "TriggerLimitIntervalSec")[0]);
    assert!(
        cadence >= window,
        "a restart could open trigger-limit windows faster than one a minute"
    );
    let interval = secs(values(&service, "StartLimitIntervalSec")[0]);
    let burst: u64 = values(&service, "StartLimitBurst")[0].parse().unwrap();
    assert!(
        interval / cadence + 1 < burst,
        "the timer's own cadence could reach the start limit"
    );
    assert!(
        burst <= interval / 50,
        "the start limit allows more than about one run a minute"
    );
}

// REQ: OPS-903, NFR-003 (ADR-1125 point 30) — the restart service runs the fixed command as root
// (no `User=` line, as the other services) with no capability (asking systemd over its private
// socket as uid 0 needs none: measured on systemd 252, 255 and 257), nothing writable, no
// network, `@privileged` filtered out too, and a start limit.
#[test]
fn ops_903_restart_service_is_fixed() {
    let service = unit(RESTART_SERVICE);
    assert_eq!(
        values(&service, "ExecStart"),
        vec!["/opt/wren/bin/wrendns update-helper restart-sockets"]
    );
    for (k, v) in [
        ("Type", "oneshot"),
        ("StandardInput", "null"),
        ("CapabilityBoundingSet", ""),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        (
            "ReadOnlyPaths",
            "/run -/dev/shm -/dev/mqueue -/dev/hugepages",
        ),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("PrivateNetwork", "yes"),
        ("ProtectProc", "invisible"),
        ("MemoryDenyWriteExecute", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("IPAddressDeny", "any"),
        ("MemoryMax", "64M"),
        ("TasksMax", "8"),
        ("UMask", "0077"),
        ("KillMode", "control-group"),
        ("StartLimitIntervalSec", "10min"),
        ("StartLimitBurst", "12"),
        ("TimeoutStartSec", "5min"),
    ] {
        assert_eq!(values(&service, k), vec![v], "{RESTART_SERVICE} {k}");
    }
    assert_eq!(
        values(&service, "SystemCallFilter"),
        vec![
            "@system-service",
            "~@mount @module @reboot @swap @raw-io @clock @debug @cpu-emulation @obsolete @privileged"
        ]
    );
    for k in [
        "User",
        "Group",
        "DynamicUser",
        "SupplementaryGroups",
        "AmbientCapabilities",
        "ReadWritePaths",
        "StateDirectory",
        "Environment",
        "EnvironmentFile",
    ] {
        assert!(values(&service, k).is_empty(), "{RESTART_SERVICE} has {k}=");
    }
}

// REQ: OPS-903 (ADR-1125 point 30) — only a socket systemd stopped for its trigger limit, still
// enabled, is reset and started; the other is left as it is, and nothing else is asked.
#[test]
fn ops_903_restart_sockets_restarts_only_a_tripped_socket() {
    let fx = installed();
    let (main, job) = (SOCKETS[0], SOCKETS[1]);
    fx.systemd
        .socket(main, "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    let done = fx.helper().restart_sockets().unwrap();
    assert_eq!(done[0], (main, SocketOutcome::Restarted));
    assert!(matches!(done[1], (u, SocketOutcome::Left(_)) if u == job));
    assert_eq!(
        calls(&fx),
        vec![
            stop_timer(),
            format!("reset-failed {main}"),
            format!("start {main}")
        ]
    );
    // Both tripped: both restarted, in order.
    fx.systemd.calls.borrow_mut().clear();
    for s in SOCKETS {
        fx.systemd
            .socket(s, "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    }
    let done = fx.helper().restart_sockets().unwrap();
    assert!(done.iter().all(|(_, o)| *o == SocketOutcome::Restarted));
    assert_eq!(
        calls(&fx),
        vec![
            stop_timer(),
            format!("reset-failed {main}"),
            format!("start {main}"),
            format!("reset-failed {job}"),
            format!("start {job}"),
        ]
    );
    // Both healthy now: a run only stops its own timer.
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().restart_sockets().unwrap();
    assert_eq!(calls(&fx), vec![stop_timer()]);
}

// REQ: OPS-903 (ADR-1125 point 30) — what an administrator did is never undone: a socket stopped
// while it listened (`inactive`, `Result=success`), a tripped socket disabled (`systemctl disable
// --now`, `update-helper remove`) or masked, and a socket failed for another reason (it could not
// bind) are left alone. On systemd 252, 255 and 257 a stop of an already failed socket keeps
// `failed` with `trigger-limit-hit`: the enablement is what tells it apart.
#[test]
fn ops_903_restart_sockets_leaves_what_an_administrator_did() {
    let cases = [
        ("inactive", "dead", "success", "enabled"),
        ("failed", "failed", TRIGGER_LIMIT_HIT, "disabled"),
        ("failed", "failed", TRIGGER_LIMIT_HIT, "masked"),
        ("failed", "failed", TRIGGER_LIMIT_HIT, ""),
        ("failed", "failed", "resources", "enabled"),
        ("failed", "failed", "service-start-limit-hit", "enabled"),
        ("activating", "start-pre", "success", "enabled"),
    ];
    for (active, sub, result, file) in cases {
        let fx = installed();
        for s in SOCKETS {
            fx.systemd.socket(s, active, sub, result, file);
        }
        let done = fx.helper().restart_sockets().unwrap();
        assert!(
            done.iter()
                .all(|(_, o)| matches!(o, SocketOutcome::Left(_))),
            "{active} {result} {file}: {done:?}"
        );
        assert_eq!(calls(&fx), vec![stop_timer()], "{active} {result} {file}");
    }
}

// REQ: OPS-903 (ADR-1125 point 30) — nothing is restarted when the units are not installed
// (recorded version 0: `update-helper remove` ran, or an install failed part-way) or root's
// marker is set (`update-helper disable`); with no state directory at all the run is an error and
// asks systemd nothing.
#[test]
fn ops_903_restart_sockets_respects_remove_and_the_root_marker() {
    let tripped = |fx: &Fixture| {
        for s in SOCKETS {
            fx.systemd
                .socket(s, "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
        }
    };
    let fx = installed();
    tripped(&fx);
    fx.state().record_units(0).unwrap();
    let done = fx.helper().restart_sockets().unwrap();
    assert!(
        done.iter()
            .all(|(_, o)| matches!(o, SocketOutcome::Left(w) if w.contains("not installed")))
    );
    assert_eq!(calls(&fx), Vec::<String>::new());

    let fx = installed();
    tripped(&fx);
    fx.helper().setup_switch(true).unwrap();
    let done = fx.helper().restart_sockets().unwrap();
    assert!(
        done.iter().all(
            |(_, o)| matches!(o, SocketOutcome::Left(w) if w.contains("update-helper disable"))
        )
    );
    assert_eq!(calls(&fx), vec![stop_timer()]);
    fx.helper().setup_switch(false).unwrap();
    fx.systemd.calls.borrow_mut().clear();
    assert_eq!(fx.helper().restart_sockets().unwrap().len(), 2);
    assert_eq!(calls(&fx).len(), 5);

    let fx = installed();
    tripped(&fx);
    std::fs::remove_dir_all(&fx.paths.state).unwrap();
    let r = fx.helper().restart_sockets().unwrap_err();
    assert_eq!(r.code, Code::StateUnwritable, "{r}");
    assert_eq!(calls(&fx), Vec::<String>::new());
}

// REQ: OPS-903 (ADR-1125 point 30) — a restart that fails, or a socket whose state cannot be
// read, is an error (the unit's run fails and the journal says why); the other socket is still
// handled.
#[test]
fn ops_903_restart_sockets_reports_a_failed_restart() {
    let fx = installed();
    for s in SOCKETS {
        fx.systemd
            .socket(s, "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    }
    *fx.systemd.fail_call.borrow_mut() = Some(format!("start {}", SOCKETS[0]));
    let r = fx.helper().restart_sockets().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains(SOCKETS[0]), "{r}");
    assert!(
        calls(&fx).contains(&format!("start {}", SOCKETS[1])),
        "{:?}",
        calls(&fx)
    );
    let fx = installed();
    *fx.systemd.unreadable_socket.borrow_mut() = Some(SOCKETS[1].into());
    let r = fx.helper().restart_sockets().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert_eq!(calls(&fx), vec![stop_timer()]);
}

// REQ: OPS-903 (ADR-1125 point 30i; the fix review's MEDIUM finding) — a run stops its own timer
// before it reads a socket. While the run lasts the timer is active, so a socket that failed then
// started nothing and stayed failed with no restart pending (measured on systemd 252, 255 and
// 257); stopped first, the timer is inactive and that failure starts it afresh. Units older than
// version 3 have no such timer and nothing is stopped; a failed stop is an error, and the sockets
// are still restarted.
#[test]
fn ops_903_restart_sockets_stops_its_timer_before_it_reads() {
    let fx = installed();
    fx.systemd
        .socket(SOCKETS[1], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    fx.systemd.order.borrow_mut().clear();
    fx.helper().restart_sockets().unwrap();
    let order = fx.systemd.order.borrow().clone();
    assert_eq!(
        order,
        vec![
            stop_timer(),
            format!("show {}", SOCKETS[0]),
            format!("show {}", SOCKETS[1]),
            format!("reset-failed {}", SOCKETS[1]),
            format!("start {}", SOCKETS[1]),
        ]
    );

    // Root's marker set: the timer is stopped all the same.
    let fx = installed();
    fx.helper().setup_switch(true).unwrap();
    fx.systemd.order.borrow_mut().clear();
    fx.helper().restart_sockets().unwrap();
    assert_eq!(fx.systemd.order.borrow().clone(), vec![stop_timer()]);

    // Units of version 2: no restart timer to stop.
    let fx = installed();
    fx.state().record_units(2).unwrap();
    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    fx.helper().restart_sockets().unwrap();
    assert!(
        !calls(&fx).iter().any(|c| c.contains(RESTART_TIMER)),
        "{:?}",
        calls(&fx)
    );
    assert!(calls(&fx).contains(&format!("start {}", SOCKETS[0])));

    // A failed stop: reported, and the tripped socket still restarted.
    let fx = installed();
    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    *fx.systemd.fail_call.borrow_mut() = Some(stop_timer());
    let r = fx.helper().restart_sockets().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains(RESTART_TIMER), "{r}");
    assert!(calls(&fx).contains(&format!("start {}", SOCKETS[0])));
}

// REQ: OPS-903 (ADR-1125 point 30j; the fix review's first LOW finding) — a socket tripped while
// root's marker was set is left failed by the restart service, and nothing would start the
// restart timer again: `update-helper enable` starts it (not the socket at once: systemd keeps
// the trigger limit's count across a restart, so a socket started inside the window that
// tripped it fails again on its next connection), says so, and the status then promises the
// restart; with nothing tripped, or units older than version 3, it asks systemd nothing; a
// timer that cannot be started exits 1 with the marker removed all the same.
#[test]
fn ops_903_enable_starts_the_restart_timer_for_a_socket_tripped_while_the_marker_was_set() {
    let enable = |fx: &Fixture| {
        let mut out = Vec::new();
        let code = run_root(&fx.helper(), &RootCommand::Enable, &NoAccounts, &mut out);
        (code, String::from_utf8(out).unwrap())
    };
    let start_timer = format!("start {RESTART_TIMER}");
    let fx = installed();
    fx.helper().setup_switch(true).unwrap();
    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    // The restart service's run with the marker set leaves the socket failed.
    fx.helper().restart_sockets().unwrap();
    fx.systemd.calls.borrow_mut().clear();
    let (code, text) = enable(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(!fx.paths.marker().exists());
    assert!(
        text.contains(
            "wrendns-update.socket: systemd stopped it after too many connections; wrendns-update-restart.timer restarts it within about a minute."
        ),
        "{text}"
    );
    assert!(!text.contains("wrendns-update-job.socket"), "{text}");
    assert_eq!(calls(&fx), vec![start_timer.clone()]);
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert!(
        text.contains("wrendns-update-restart.timer restarts it within about a minute"),
        "{text}"
    );

    // Nothing tripped: nothing asked of systemd beyond the sockets' state.
    let fx = installed();
    fx.helper().setup_switch(true).unwrap();
    let (code, text) = enable(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("too many connections"), "{text}");
    assert_eq!(calls(&fx), Vec::<String>::new());

    // Units older than version 3 have no restart timer.
    let fx = installed();
    fx.state().record_units(2).unwrap();
    fx.helper().setup_switch(true).unwrap();
    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    let (code, text) = enable(&fx);
    assert_eq!(code, 0, "{text}");
    assert_eq!(calls(&fx), Vec::<String>::new());

    // A timer that cannot be started.
    let fx = installed();
    fx.helper().setup_switch(true).unwrap();
    fx.systemd
        .socket(SOCKETS[1], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    *fx.systemd.fail_call.borrow_mut() = Some(start_timer.clone());
    let (code, text) = enable(&fx);
    assert_eq!(code, 1, "{text}");
    assert!(!fx.paths.marker().exists());
    assert_eq!(calls(&fx), vec![start_timer]);
}

// REQ: OPS-903, OPS-904 (ADR-1125 point 30) — `update-helper remove` stops the restart timer
// before it disables the sockets, so a socket that fails during the remove is not started again
// behind it; a failed stop removes nothing. With the timer's file already gone, it is stopped only
// when systemd still runs it.
#[test]
fn ops_904_remove_stops_the_restart_timer_first() {
    let fx = installed();
    *fx.systemd.fail_call.borrow_mut() = Some(format!("stop {RESTART_TIMER}"));
    let r = fx.helper().setup_remove().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains("nothing was removed"), "{r}");
    assert!(fx.paths.units_dir.join(RESTART_TIMER).exists());
    assert!(!calls(&fx).iter().any(|c| c.starts_with("disable")));
    *fx.systemd.fail_call.borrow_mut() = None;

    let fx = installed();
    std::fs::remove_file(fx.paths.units_dir.join(RESTART_TIMER)).unwrap();
    fx.systemd
        .others
        .borrow_mut()
        .insert(RESTART_TIMER.into(), "active".into());
    fx.helper().setup_remove().unwrap();
    assert_eq!(calls(&fx)[0], format!("stop {RESTART_TIMER}"));

    let fx = installed();
    std::fs::remove_file(fx.paths.units_dir.join(RESTART_TIMER)).unwrap();
    fx.helper().setup_remove().unwrap();
    assert!(
        !calls(&fx).iter().any(|c| c.contains(RESTART_TIMER)),
        "{:?}",
        calls(&fx)
    );
}

// REQ: OPS-903, OPS-904 (design 4.1 "update-helper status says so"; ADR-1125 point 30) — with the
// units installed, `update-helper status` names a socket that is stopped or failed, with its
// state and `Result`, and the way it comes back, and exits 6 (after 4, 5 and 3); healthy sockets
// are one line and exit 0; a socket whose state cannot be read is said so and not counted as
// down; with no units installed nothing is asked of the sockets.
#[test]
fn ops_904_status_reports_a_socket_that_is_down() {
    let fx = installed();
    let (code, text) = status(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("sockets: both listening"), "{text}");

    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    // REQ: OPS-903 (ADR-1125 point 30j) — a restart is promised only when the timer is active
    // and root's marker is not set.
    let promise = "wrendns-update-restart.timer restarts it within about a minute";
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert!(!text.contains(promise), "{text}");
    assert!(
        text.contains(
            "socket wrendns-update.socket: failed (failed, Result=trigger-limit-hit): systemd stopped it after too many connections, and no restart is pending (wrendns-update-restart.timer is not active)"
        ),
        "{text}"
    );
    fx.helper().setup_switch(true).unwrap();
    fx.systemd
        .others
        .borrow_mut()
        .insert(RESTART_TIMER.into(), "active".into());
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert!(!text.contains(promise), "{text}");
    assert!(
        text.contains("not restarted by itself while root's marker is set"),
        "{text}"
    );
    fx.helper().setup_switch(false).unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert_eq!(EXIT_SOCKET_DOWN, 6);
    assert!(
        text.contains(
            "socket wrendns-update.socket: failed (failed, Result=trigger-limit-hit): systemd stopped it after too many connections; wrendns-update-restart.timer restarts it within about a minute"
        ),
        "{text}"
    );
    assert!(
        text.contains("sudo systemctl restart wrendns-update.socket wrendns-update-job.socket"),
        "{text}"
    );
    assert!(!text.contains("sockets: both listening"), "{text}");

    fx.systemd.socket(
        SOCKETS[0],
        "failed",
        "failed",
        TRIGGER_LIMIT_HIT,
        "disabled",
    );
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert!(text.contains("not enabled (disabled)"), "{text}");

    fx.systemd
        .socket(SOCKETS[0], "active", "listening", "success", "enabled");
    fx.systemd
        .socket(SOCKETS[1], "inactive", "dead", "success", "enabled");
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_SOCKET_DOWN, "{text}");
    assert!(
        text.contains("socket wrendns-update-job.socket: inactive (dead, Result=success)"),
        "{text}"
    );

    // An open job comes first: install.sh stops on it.
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_JOB_OPEN, "{text}");
    assert!(text.contains("socket wrendns-update-job.socket"), "{text}");

    // A state that cannot be read is not "down".
    let fx = installed();
    *fx.systemd.unreadable_socket.borrow_mut() = Some(SOCKETS[1].into());
    let (code, text) = status(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("a socket's state cannot be read"), "{text}");

    // No units: no socket line, the sockets are not asked.
    let fx = installed();
    fx.systemd
        .socket(SOCKETS[0], "failed", "failed", TRIGGER_LIMIT_HIT, "enabled");
    fx.state().record_units(0).unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("socket"), "{text}");
}

// REQ: OPS-904, OPS-004 (ADR-1125 point 30b) — a `self-update` (or `install-binary`) entry keeps
// the version and commit the staged binary reported in its test run, so `update-helper status`
// prints the target instead of "to ?" (the CLI passes only the bytes and their hash, so the
// entry's "to" was never set); a binary whose `--version` is not plain leaves it unrecorded, and
// the line says so in words.
#[test]
fn ops_904_status_prints_a_self_update_target_version() {
    let fx = installed();
    let rel = Release::new("1.5.0");
    fx.helper()
        .cli_install(&rel.binary, &sha256_hex(&rel.binary))
        .unwrap();
    let job = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(job.to_version.as_deref(), Some("1.5.0"));
    assert!(
        job.to_commit
            .as_deref()
            .is_some_and(|c| c.len() >= 7 && rel.commit.starts_with(c)),
        "{job:?}"
    );
    let (code, text) = status(&fx);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains(" to 1.5.0, committed"), "{text}");
    assert!(!text.contains("to ?"), "{text}");

    // Not plain: not recorded, and said so.
    let odd = b"#!/bin/sh\necho 'wrendns 1.5.0;rm (commit abcdef0, built x)'\n".to_vec();
    let fx = installed();
    fx.helper().cli_install(&odd, &sha256_hex(&odd)).unwrap();
    let job = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(job.to_version, None);
    assert!(
        job_line(&job).contains("to a version not recorded"),
        "{}",
        job_line(&job)
    );
    // A rollback with no job goes to the kept binary.
    fx.helper().cli_rollback(false).unwrap();
    let job = fx.state().journal().unwrap().job.unwrap();
    assert!(
        job_line(&job).contains("to the previous binary"),
        "{}",
        job_line(&job)
    );
}
