// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-904, OPS-004 (T43.3, the review of feat/update-helper-install; ADR-1125 point 16) —
//! each test fails on that branch: `self-update`'s helper step after a swap needs no path of
//! the running binary; a refresh restarts the sockets and the timer whose unit files changed; a
//! failed `systemctl` call is `systemd_failed` and records no units version; `remove` stops on
//! a failed `disable --now`; a refused install leaves no state directory; the unit's `User=`
//! and `Group=` are the node's; `disable` is not kept waiting by an action holding the lock;
//! `status` tells a held lock from an open job and names a job a stopped process left.

use std::cell::Cell;
use std::time::Duration;

use super::fakes::{Fixture, write};
use crate::updatehelper::Code;
use crate::updatehelper::setup::{AddUser, ENABLED, EXIT_BUSY, EXIT_STALE, RootCommand, run_root};
use crate::updatehelper::state::JobState;

/// An account tool that must not be called (the node's accounts already hold `wrendns-upd`).
struct NoAccounts(Cell<u32>);

impl AddUser for NoAccounts {
    fn add_update_user(&self) -> Result<(), String> {
        self.0.set(self.0.get() + 1);
        Err("not expected".into())
    }
}

fn calls(fx: &Fixture) -> Vec<String> {
    fx.systemd.calls.borrow().clone()
}

fn enable_now() -> String {
    format!("enable --now {}", ENABLED.join(" "))
}

// REQ: OPS-904 (T43.3 AC 2; ADR-1125 point 16h) — after a swap `/proc/self/exe` names a deleted
// file that cannot be resolved (shown here on a copied binary), so `self-update` finds its path
// before the swap, and the step after a swap needs none: the new binary is the one beside the
// kept `wrendns.prev`. When up to date, a path that cannot be found is an error the command
// prints, never a step skipped in silence.
#[test]
fn ops_904_the_helper_step_after_a_swap_needs_no_path_of_the_running_binary() {
    use crate::selfupdate::{Channel, HelperStep, Options, Outcome, helper_step};
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("wrendns");

    // What the kernel shows for a running binary renamed over.
    // A shell, not `sleep`: where the core utilities are one multi-call binary, a copy of
    // `sleep` under another name exits at once. The `:` keeps the shell from replacing itself.
    let sleep = ["/bin/sh", "/usr/bin/sh"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap();
    std::fs::copy(sleep, &exe).unwrap();
    let running = std::fs::canonicalize(&exe).unwrap();
    // A file just written can be busy for an instant while another test thread's fork still
    // holds a copy of its write descriptor (ETXTBSY), as in `DirectRun`: try again a few times.
    // Under QEMU user emulation (the aarch64 CI step) `spawn` returns before the child has
    // executed the copy, and an exec error is the child's exit status 127, not an error here:
    // qemu runs glibc's `posix_spawn` clone as a plain fork, so the parent neither waits for the
    // exec nor sees its error, and `/proc/<pid>/exe` names `qemu-aarch64` until the exec
    // (CI 2026-11-30, ADR-1125 point 18d). So the copy counts as running once the child's
    // `/proc/<pid>/exe` names it; a child that exited first is started again.
    let mut tries = 0;
    let mut child = loop {
        tries += 1;
        assert!(tries <= 40, "the copy never ran");
        let mut child = match std::process::Command::new(&exe)
            .args(["-c", "sleep 5; :"])
            .spawn()
        {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
            other => other.unwrap(),
        };
        let started = std::time::Instant::now();
        let ran = loop {
            if std::fs::read_link(format!("/proc/{}/exe", child.id())).ok() == Some(running.clone())
            {
                break true;
            }
            if child.try_wait().unwrap().is_some() || started.elapsed() > Duration::from_secs(10) {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if ran {
            break child;
        }
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(Duration::from_millis(25));
    };
    let other = dir.path().join("wrendns.new");
    std::fs::copy(sleep, &other).unwrap();
    std::fs::rename(&other, &exe).unwrap();
    let link = std::fs::read_link(format!("/proc/{}/exe", child.id())).unwrap();
    let canon = std::fs::canonicalize(&link);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        link.to_string_lossy().ends_with(" (deleted)"),
        "{}",
        link.display()
    );
    assert!(canon.is_err(), "{canon:?}");

    let opts = Options {
        channel: Channel::Stable,
        check: false,
        restart: false,
        base_url: None,
        exe: None,
        rollback: false,
        close_probation: false,
        paths: None,
    };
    let lost: Result<&std::path::Path, &str> = Err("cannot locate this binary: not found");
    assert_eq!(
        helper_step(
            &opts,
            &Outcome::Updated {
                previous: dir.path().join("wrendns.prev")
            },
            lost
        ),
        Ok(Some(HelperStep::New(exe.clone())))
    );
    let e = helper_step(&opts, &Outcome::UpToDate, lost).unwrap_err();
    assert!(e.contains("cannot locate this binary"), "{e}");
}

// REQ: OPS-904 (design 7.1, 7.3; ADR-1125 point 16a) — a re-run that changes a socket's or the
// timer's unit file restarts that unit after `enable --now` (which starts only what is not
// running), so the live socket takes the new text before the units version is recorded; a
// re-run that changes nothing restarts nothing; with an older units version recorded every one
// already there is restarted.
#[test]
fn ops_904_a_refresh_restarts_the_sockets_and_the_timer_it_changed() {
    let fx = Fixture::new();
    let add = NoAccounts(Cell::new(0));
    fx.helper().setup_install(&add).unwrap();
    assert_eq!(calls(&fx), vec!["daemon-reload".to_owned(), enable_now()]);

    // One socket written by an older units version.
    fx.systemd.calls.borrow_mut().clear();
    let socket = fx.paths.units_dir.join("wrendns-update.socket");
    write(&socket, b"[Socket]\nMaxConnections=64\n", 0o644);
    fx.helper().setup_install(&add).unwrap();
    assert_eq!(
        calls(&fx),
        vec![
            "daemon-reload".to_owned(),
            enable_now(),
            "restart wrendns-update.socket".to_owned()
        ]
    );

    // Nothing changed: nothing restarted.
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().setup_install(&add).unwrap();
    assert_eq!(calls(&fx), vec!["daemon-reload".to_owned(), enable_now()]);

    // An older units version recorded: all three restarted.
    fx.systemd.calls.borrow_mut().clear();
    fx.state().record_units(0).unwrap();
    fx.helper().setup_install(&add).unwrap();
    assert_eq!(
        calls(&fx),
        vec![
            "daemon-reload".to_owned(),
            enable_now(),
            format!("restart {}", ENABLED.join(" "))
        ]
    );
    assert_eq!(fx.state().units(), 1);
    assert_eq!(add.0.get(), 0);
}

// REQ: OPS-904 (ADR-1125 point 16a) — a `systemctl` call of `update-helper install` that fails
// is `systemd_failed` (not `not_native`) and records no units version; the next run, with the
// files already written, still restarts the socket it changed before.
#[test]
fn ops_904_a_failed_systemctl_call_records_no_units_version() {
    for failing in ["daemon-reload", "enable --now", "restart"] {
        let fx = Fixture::new();
        let add = NoAccounts(Cell::new(0));
        fx.helper().setup_install(&add).unwrap();
        fx.state().record_units(0).unwrap();
        let socket = fx.paths.units_dir.join("wrendns-update-job.socket");
        write(&socket, b"[Socket]\n", 0o644);
        *fx.systemd.fail_call.borrow_mut() = Some(failing.into());
        let r = fx.helper().setup_install(&add).unwrap_err();
        assert_eq!(r.code, Code::SystemdFailed, "{failing}: {r}");
        assert!(r.sentence.contains("not recorded"), "{r}");
        assert_eq!(fx.state().units(), 0, "{failing}");
        *fx.systemd.fail_call.borrow_mut() = None;
        fx.systemd.calls.borrow_mut().clear();
        fx.helper().setup_install(&add).unwrap();
        assert!(
            calls(&fx)
                .iter()
                .any(|c| c.starts_with("restart ") && c.contains("wrendns-update-job.socket")),
            "{failing}: {:?}",
            calls(&fx)
        );
        assert_eq!(fx.state().units(), 1);
    }
}

// REQ: OPS-904 (design 7.1; ADR-1125 point 16c) — `remove` whose `disable --now` fails removes
// nothing and says so (`systemd_failed`), so no socket stays active with its unit file gone; a
// `daemon-reload` that fails after the files are gone is an error too; a second remove, with
// no unit file left, asks systemd to disable nothing.
#[test]
fn ops_904_remove_stops_on_a_failed_disable() {
    let fx = Fixture::new();
    let add = NoAccounts(Cell::new(0));
    fx.helper().setup_install(&add).unwrap();
    *fx.systemd.fail_call.borrow_mut() = Some("disable".into());
    let r = fx.helper().setup_remove().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains("nothing was removed"), "{r}");
    assert!(fx.paths.units_dir.join("wrendns-update.socket").exists());
    assert_eq!(fx.state().units(), 1);

    *fx.systemd.fail_call.borrow_mut() = Some("daemon-reload".into());
    let r = fx.helper().setup_remove().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains("daemon-reload"), "{r}");
    assert!(!fx.paths.units_dir.join("wrendns-update.socket").exists());
    assert_eq!(fx.state().units(), 0);

    *fx.systemd.fail_call.borrow_mut() = None;
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().setup_remove().unwrap();
    assert_eq!(calls(&fx), vec!["daemon-reload".to_owned()]);
}

// REQ: OPS-904 (ADR-1125 point 16a) — the refusals that need no state come before the state
// directory is made: a container, no `wrendns.service`, a unit that runs another binary or as
// another user leave no `/var/lib/wrendns-update` behind.
#[test]
fn ops_904_a_refused_install_leaves_no_state_directory() {
    type Case = (&'static str, fn(&mut Fixture));
    let cases: [Case; 4] = [
        ("a container", |fx| fx.in_container = true),
        ("no wrendns.service", |fx| {
            fx.systemd.set(|u| u.load = "not-found".into());
        }),
        ("another binary", |fx| {
            let other = fx.root().join("opt/other/wrendns");
            fx.systemd
                .set(|u| u.exec_start = vec![super::fakes::exec_line(&other, "run")]);
        }),
        ("another user", |fx| {
            fx.systemd.set(|u| u.user = "root".into());
        }),
    ];
    for (what, set) in cases {
        let mut fx = Fixture::new();
        std::fs::remove_dir_all(&fx.paths.state).unwrap();
        set(&mut fx);
        let r = fx
            .helper()
            .setup_install(&NoAccounts(Cell::new(0)))
            .unwrap_err();
        assert!(
            matches!(r.code, Code::NotNative | Code::UnitMismatch),
            "{what}: {r}"
        );
        assert!(
            !fx.paths.state.exists(),
            "{what}: the state directory was made"
        );
    }
}

// REQ: OPS-903, OPS-904 (design 4.3 `-p User`; ADR-1125 point 16a) — the node's own install is
// refused (`unit_mismatch`) while `wrendns.service` runs as another account: the sockets serve
// only `wrendns`.
#[test]
fn ops_904_the_helper_serves_only_a_unit_running_as_wrendns() {
    let fx = Fixture::new();
    fx.systemd.set(|u| u.user = "root".into());
    let r = fx.refused("1.5.0", Code::UnitMismatch);
    assert!(r.sentence.contains("User=root"), "{r}");
    fx.systemd.set(|u| {
        u.user = "wrendns".into();
        u.group = String::new();
    });
    fx.later();
    fx.helper().install("1.5.0").unwrap();
}

// REQ: OPS-904, OPS-903 (design 4.1 "root is never starved"; ADR-1125 point 16e) — `disable` and
// `enable` do not wait for the helper's lock: with an action holding it they set or remove the
// marker at once (installs refused by it as soon as the lock is free), and write `status.json`
// only when the lock is free.
#[test]
fn ops_904_disable_is_not_kept_waiting_by_an_action_holding_the_lock() {
    let fx = Fixture::new();
    let st = fx.state();
    let held = st.lock(Duration::ZERO).unwrap();
    assert_eq!(fx.helper().setup_switch(true), Ok(false));
    assert!(fx.paths.marker().exists());
    let mut out = Vec::new();
    let code = run_root(
        &fx.helper(),
        &RootCommand::Enable,
        &NoAccounts(Cell::new(0)),
        &mut out,
    );
    assert_eq!(code, 0);
    assert!(!fx.paths.marker().exists());
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("Another update action is running"),
    );
    assert_eq!(fx.helper().setup_switch(true), Ok(false));
    drop(held);
    fx.refused("1.5.0", Code::Disabled);
    assert_eq!(fx.helper().setup_switch(false), Ok(true));
    assert!(!fx.state().status().unwrap().switches.marker);
}

// REQ: OPS-904 (T43.3 AC 6; ADR-1125 point 16d) — `status` exits 4 while another action holds
// the lock with no job open (install.sh waits), 3 with a job open; a job a stopped process
// left in its download is named so, not as a probation.
#[test]
fn ops_904_status_tells_a_held_lock_from_an_open_job() {
    let fx = Fixture::new();
    let add = NoAccounts(Cell::new(0));
    let status = |fx: &Fixture| {
        let mut out = Vec::new();
        let code = run_root(&fx.helper(), &RootCommand::Status, &add, &mut out);
        (code, String::from_utf8(out).unwrap())
    };
    let st = fx.state();
    let held = st.lock(Duration::ZERO).unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_BUSY, "{text}");
    assert!(text.contains("another update action is running"), "{text}");
    assert!(text.contains("job open: no"), "{text}");
    assert!(!text.contains("in probation"), "{text}");
    drop(held);

    // A job a dead helper left in its download.
    fx.helper().install("1.5.0").unwrap();
    let mut j = st.journal().unwrap();
    if let Some(job) = j.job.as_mut() {
        job.state = JobState::Downloading;
    }
    st.write_journal(&j).unwrap();
    st.set_swapped(false).unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_STALE, "{text}");
    assert!(text.contains("has stopped"), "{text}");
    assert!(!text.contains("in probation"), "{text}");
}
