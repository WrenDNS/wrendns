// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-904, OPS-004 (T43.3 AC 2 to 6 and 8, the library part) — root's one-time step:
//! `update-helper install` writing the units, the user and the units version, refusing before
//! it writes anything; `remove`, `disable`, `enable`, `status` and `install-binary` under the
//! lock; `self-update`'s helper step. The `native` CI job runs the same on a real systemd
//! (`deploy/systemd/e2e.sh`).

use std::cell::Cell;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use super::fakes::{Fixture, GROUP, PASSWD, Release, exec_line, script, version_line, write};
use crate::updatehelper::Code;
use crate::updatehelper::setup::{
    AddUser, BinaryOutcome, ENABLED, EXIT_JOB_OPEN, RootCommand, install_text, run_root,
};
use crate::updatehelper::state::{JobState, Origin};
use crate::updatehelper::units::UNITS;

/// A `useradd` that appends a safe `wrendns-upd` to the test's account files.
struct FakeAccounts {
    passwd: PathBuf,
    group: PathBuf,
    calls: Cell<u32>,
    /// The account line it writes (a safe one by default).
    line: String,
}

impl FakeAccounts {
    fn new(fx: &Fixture) -> Self {
        Self {
            passwd: fx.paths.passwd.clone(),
            group: fx.paths.group.clone(),
            calls: Cell::new(0),
            line: "wrendns-upd:x:989:989:WrenDNS update helper:/nonexistent:/usr/sbin/nologin\n"
                .into(),
        }
    }
}

impl AddUser for FakeAccounts {
    fn add_update_user(&self) -> Result<(), String> {
        self.calls.set(self.calls.get() + 1);
        let mut p = std::fs::read_to_string(&self.passwd).unwrap();
        p.push_str(&self.line);
        write(&self.passwd, p.as_bytes(), 0o644);
        let mut g = std::fs::read_to_string(&self.group).unwrap();
        g.push_str("wrendns-upd:x:989:\n");
        write(&self.group, g.as_bytes(), 0o644);
        Ok(())
    }
}

/// The node's accounts without `wrendns-upd`, as on a node before the step.
fn without_update_user(fx: &Fixture) {
    let keep = |text: &str| {
        let mut out = String::new();
        for l in text.lines().filter(|l| !l.starts_with("wrendns-upd:")) {
            out.push_str(l);
            out.push('\n');
        }
        out
    };
    let (p, g) = (keep(PASSWD), keep(GROUP));
    write(&fx.paths.passwd, p.as_bytes(), 0o644);
    write(&fx.paths.group, g.as_bytes(), 0o644);
}

/// The unit files in the test's `/etc/systemd/system`, by name.
fn unit_files(fx: &Fixture) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(&fx.paths.units_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn calls(fx: &Fixture) -> Vec<String> {
    fx.systemd.calls.borrow().clone()
}

/// The refusal, with nothing written: no unit, no user, no systemd call, the units version as
/// it was.
fn refused_cleanly(fx: &Fixture, add: &FakeAccounts, code: Code) {
    let units_before = fx.state().units();
    let r = fx.helper().setup_install(add).unwrap_err();
    assert_eq!(r.code, code, "{r}");
    assert_eq!(
        unit_files(fx),
        Vec::<String>::new(),
        "a unit was written: {r}"
    );
    assert_eq!(add.calls.get(), 0, "a user was created: {r}");
    assert_eq!(calls(fx), Vec::<String>::new(), "systemd was asked: {r}");
    assert_eq!(fx.state().units(), units_before);
}

// REQ: OPS-904 (T43.3 AC 1, 2, the library part; design 7.1) — on a node with no helper: the
// user created, the eight units written with the prefix (root `0644`), systemd reloaded and the
// two sockets and the timer enabled, the units version recorded and in `status.json`. A second
// run keeps them and creates no second user.
#[test]
fn ops_904_install_writes_the_units_the_user_and_the_version() {
    let fx = Fixture::new();
    fx.state().record_units(0).unwrap();
    without_update_user(&fx);
    let add = FakeAccounts::new(&fx);
    let rep = fx.helper().setup_install(&add).unwrap();
    assert!(rep.user_created);
    assert_eq!(add.calls.get(), 1);
    assert_eq!(rep.units, 1);
    assert_eq!(rep.files, Some(vec![fx.paths.default_config.clone()]));
    let mut want: Vec<String> = UNITS.iter().map(|(n, _)| (*n).to_owned()).collect();
    want.sort();
    assert_eq!(unit_files(&fx), want);
    let prefix = fx.paths.bin.parent().unwrap().display().to_string();
    for (name, _) in UNITS {
        let p = fx.paths.units_dir.join(name);
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.mode() & 0o777, 0o644, "{name}");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("@PREFIX@"), "{name}");
        if name.ends_with(".service") {
            assert!(
                text.contains(&format!("{prefix}/bin/wrendns")),
                "{name}: {text}"
            );
        }
    }
    assert_eq!(
        calls(&fx),
        vec![
            "daemon-reload".to_owned(),
            format!("enable --now {}", ENABLED.join(" "))
        ]
    );
    assert_eq!(fx.state().units(), 1);
    assert_eq!(fx.state().status().unwrap().units, 1);
    let text = install_text(&rep);
    assert!(
        text.contains("Created the system user wrendns-upd"),
        "{text}"
    );
    assert!(
        text.contains(&fx.paths.default_config.display().to_string()),
        "{text}"
    );

    // A re-run keeps them: the same files, no new user.
    let again = FakeAccounts::new(&fx);
    let rep = fx.helper().setup_install(&again).unwrap();
    assert!(!rep.user_created);
    assert_eq!(again.calls.get(), 0);
    assert_eq!(unit_files(&fx), want);
    assert_eq!(fx.state().units(), 1);
}

// REQ: OPS-904 (T43.3 AC 4; ADR-1124 point 9; design 7.1) — refusals before anything is
// written: a unit that runs another binary (`unit_mismatch`), a group-writable `$PREFIX/bin`
// (`unsafe_prefix`), an existing `wrendns-upd` with a login shell or in the group `wrendns`
// (`unsafe_user`), a container or no `wrendns.service` (`not_native`), and not root.
#[test]
fn ops_904_install_refuses_before_writing_anything() {
    // Another binary in the unit.
    let fx = Fixture::new();
    let other = fx.root().join("opt/other/wrendns");
    fx.systemd
        .set(|u| u.exec_start = vec![exec_line(&other, "run")]);
    refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::UnitMismatch);

    // A group-writable $PREFIX/bin.
    let fx = Fixture::new();
    std::fs::set_permissions(&fx.paths.bin, std::fs::Permissions::from_mode(0o775)).unwrap();
    refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::UnsafePrefix);

    // An existing wrendns-upd with a login shell, then one in the group wrendns.
    let fx = Fixture::new();
    let shell = PASSWD.replace(
        "wrendns-upd:x:989:989:WrenDNS updates:/nonexistent:/usr/sbin/nologin",
        "wrendns-upd:x:989:989:WrenDNS updates:/nonexistent:/bin/bash",
    );
    write(&fx.paths.passwd, shell.as_bytes(), 0o644);
    refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::UnsafeUser);
    let fx = Fixture::new();
    let member = GROUP.replace("wrendns:x:990:", "wrendns:x:990:wrendns-upd");
    write(&fx.paths.group, member.as_bytes(), 0o644);
    let r = fx
        .helper()
        .setup_install(&FakeAccounts::new(&fx))
        .unwrap_err();
    assert_eq!(r.code, Code::UnsafeUser);
    assert!(r.sentence.contains("in the group wrendns"), "{r}");
    assert_eq!(unit_files(&fx), Vec::<String>::new());

    // A user the system tool makes unsafe is never used either, and the refusal says this
    // command made it.
    let fx = Fixture::new();
    without_update_user(&fx);
    let mut bad = FakeAccounts::new(&fx);
    bad.line = "wrendns-upd:x:989:990:x:/nonexistent:/usr/sbin/nologin\n".into();
    let r = fx.helper().setup_install(&bad).unwrap_err();
    assert_eq!(r.code, Code::UnsafeUser, "{r}");
    assert!(r.sentence.contains("created wrendns-upd"), "{r}");
    assert!(r.sentence.contains("userdel wrendns-upd"), "{r}");
    assert_eq!(unit_files(&fx), Vec::<String>::new());

    // A container, and a host with no wrendns.service.
    let mut fx = Fixture::new();
    fx.in_container = true;
    refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::NotNative);
    let fx = Fixture::new();
    fx.systemd.set(|u| u.load = "not-found".into());
    refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::NotNative);

    // A unit running as another account (root by an unset User=, or another user).
    for (user, group) in [
        ("", ""),
        ("root", "root"),
        ("nobody", ""),
        ("wrendns", "root"),
    ] {
        let fx = Fixture::new();
        fx.systemd.set(|u| {
            u.user = user.into();
            u.group = group.into();
        });
        refused_cleanly(&fx, &FakeAccounts::new(&fx), Code::UnitMismatch);
    }

    // Not root (the owner the trust walks expect).
    let mut fx = Fixture::new();
    fx.paths.owner += 1;
    let r = fx
        .helper()
        .setup_install(&FakeAccounts::new(&fx))
        .unwrap_err();
    assert!(r.sentence.contains("run it as root"), "{r}");
    assert_eq!(unit_files(&fx), Vec::<String>::new());
}

// REQ: OPS-904 (T43.3 AC 4 and 5; design 4.1 "units are never written while a job is open") —
// `install` and `remove` are refused (`busy`) while a job is open, and change nothing.
#[test]
fn ops_904_install_and_remove_wait_for_an_open_job() {
    let fx = Fixture::new();
    let add = FakeAccounts::new(&fx);
    fx.helper().setup_install(&add).unwrap();
    let written = unit_files(&fx);
    // Mark one unit, so a rewrite would show.
    let probe = fx.paths.units_dir.join("wrendns-update.socket");
    write(&probe, b"# kept\n", 0o644);
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().install("1.5.0").unwrap();
    assert!(fx.state().journal().unwrap().open_job().is_some());
    let r = fx.helper().setup_install(&add).unwrap_err();
    assert_eq!(r.code, Code::Busy, "{r}");
    assert!(r.sentence.contains("update-helper status"), "{r}");
    let r = fx.helper().setup_remove().unwrap_err();
    assert_eq!(r.code, Code::Busy, "{r}");
    assert_eq!(unit_files(&fx), written);
    assert_eq!(std::fs::read(&probe).unwrap(), b"# kept\n");
    assert_eq!(calls(&fx), Vec::<String>::new());
    assert_eq!(fx.state().units(), 1);
}

// REQ: OPS-904 (T43.3 AC 5; design 7.1) — with no job open, `remove` disables the two sockets
// and the timer (the restart timer stopped first), removes the eight units and clears the units
// version (so the helper refuses installs, `units_outdated`, and the status shows none); the
// user and the state stay.
#[test]
fn ops_904_remove_takes_the_units_away() {
    let fx = Fixture::new();
    let add = FakeAccounts::new(&fx);
    fx.helper().setup_install(&add).unwrap();
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().setup_remove().unwrap();
    assert_eq!(unit_files(&fx), Vec::<String>::new());
    assert_eq!(
        calls(&fx),
        vec![
            // REQ: OPS-903 (ADR-1125 point 30) — the restart timer first, so no tripped socket is
            // started again behind the remove.
            "stop wrendns-update-restart.timer".to_owned(),
            format!("disable --now {}", ENABLED.join(" ")),
            "daemon-reload".to_owned()
        ]
    );
    assert_eq!(fx.state().units(), 0);
    assert_eq!(fx.state().status().unwrap().units, 0);
    fx.refused("1.5.0", Code::UnitsOutdated);
    // A second remove finds nothing to remove and still succeeds.
    fx.helper().setup_remove().unwrap();
}

// REQ: OPS-904 (T43.3 AC 5; design 4.3) — `disable` sets the root marker (the status file
// shows it, the helper refuses installs with `disabled`); `enable` removes it and installs
// work again. A job open carries on: the marker refuses installs only.
#[test]
fn ops_904_disable_and_enable_set_the_root_marker() {
    let fx = Fixture::new();
    fx.helper().setup_switch(true).unwrap();
    assert!(fx.paths.marker().exists());
    assert_eq!(
        std::fs::metadata(fx.paths.marker()).unwrap().mode() & 0o777,
        0o644
    );
    assert!(fx.state().status().unwrap().switches.marker);
    let before = fx.server.count();
    fx.refused("1.5.0", Code::Disabled);
    assert_eq!(fx.server.count(), before);
    fx.helper().setup_switch(false).unwrap();
    assert!(!fx.paths.marker().exists());
    assert!(!fx.state().status().unwrap().switches.marker);
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    // During the job, disable is taken and the job's verbs still are.
    fx.helper().setup_switch(true).unwrap();
    assert!(fx.state().journal().unwrap().open_job().is_some());
    fx.helper().setup_switch(false).unwrap();
}

// REQ: OPS-904 (T43.3 AC 4 and 6; design 4.3, 7.1) — the configuration files the helper reads
// are printed by `install` and `status`: two `-c` files in order, or `WRENDNS_CONFIG`; a
// configuration the helper cannot trust is named, installs are refused for it, and the units
// are still written.
#[test]
fn ops_904_install_and_status_print_the_configuration_files() {
    let fx = Fixture::new();
    let a = fx.root().join("etc/wrendns/a.toml");
    let b = fx.root().join("etc/wrendns/b.toml");
    write(&a, b"[updates]\nfrom_ui = true\n", 0o640);
    write(&b, b"[updates]\ncheck = true\n", 0o640);
    let exe = fx.paths.exe();
    fx.systemd.set(|u| {
        u.exec_start = vec![exec_line(
            &exe,
            &format!("run -c {} --config={}", a.display(), b.display()),
        )];
    });
    let add = FakeAccounts::new(&fx);
    let rep = fx.helper().setup_install(&add).unwrap();
    assert_eq!(rep.files, Some(vec![a.clone(), b.clone()]));
    let text = install_text(&rep);
    let (ia, ib) = (
        text.find(&a.display().to_string()).unwrap(),
        text.find(&b.display().to_string()).unwrap(),
    );
    assert!(ia < ib, "{text}");
    assert!(text.contains("does not read only"), "{text}");
    let st = fx.helper().setup_status().unwrap();
    assert!(
        st.text.contains(&format!(
            "configuration files: {}, {}",
            a.display(),
            b.display()
        )),
        "{}",
        st.text
    );

    // WRENDNS_CONFIG in the unit's environment.
    let c = fx.root().join("etc/wrendns/c.toml");
    write(&c, b"", 0o640);
    fx.systemd.set(|u| {
        u.exec_start = vec![exec_line(&exe, "run")];
        u.environment = format!("WRENDNS_CONFIG={}", c.display());
    });
    let rep = fx.helper().setup_install(&add).unwrap();
    assert_eq!(rep.files, Some(vec![c.clone()]));

    // A group-writable file: named, installs refused for it, the units still written.
    std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o660)).unwrap();
    let rep = fx.helper().setup_install(&add).unwrap();
    assert_eq!(rep.files, None);
    assert!(
        rep.notes.iter().any(|n| n.contains("config_untrusted")),
        "{:?}",
        rep.notes
    );
    assert_eq!(unit_files(&fx).len(), 8);
    let st = fx.helper().setup_status().unwrap();
    assert!(st.text.contains("config_untrusted"), "{}", st.text);
}

// REQ: OPS-904 (T43.3 AC 6) — `status` prints the state, the units version, the off switches,
// the configuration files and the last job, and exits 3 while a job is open (install.sh stops
// on it); with no state at all it says the helper is not installed and exits 0.
#[test]
fn ops_904_status_prints_the_helper_and_exits_3_while_a_job_is_open() {
    let fx = Fixture::new();
    let add = FakeAccounts::new(&fx);
    let status = |fx: &Fixture| {
        let mut out = Vec::new();
        let code = run_root(&fx.helper(), &RootCommand::Status, &add, &mut out);
        (code, String::from_utf8(out).unwrap())
    };
    let (code, text) = status(&fx);
    assert_eq!(code, 0, "{text}");
    for want in [
        "units version 1 installed",
        "job open: no",
        "last job: none",
        "root marker not set",
        "from_ui = false not set",
        "WRENDNS_UPDATES_FROM_UI=false not set",
        "configuration files: ",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    fx.helper().setup_switch(true).unwrap();
    let (_, text) = status(&fx);
    assert!(text.contains("root marker set"), "{text}");
    fx.helper().setup_switch(false).unwrap();

    fx.helper().install("1.5.0").unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, EXIT_JOB_OPEN, "{text}");
    assert!(text.contains("job open: yes"), "{text}");
    assert!(text.contains("waiting_ready"), "{text}");
    assert!(text.contains("1.4.0 to 1.5.0"), "{text}");
    assert!(text.contains("in probation"), "{text}");

    // A status read changes no file.
    let journal = std::fs::read(fx.paths.private().join("journal.json")).unwrap();
    let _ = status(&fx);
    assert_eq!(
        std::fs::read(fx.paths.private().join("journal.json")).unwrap(),
        journal
    );

    // An outdated units version is named.
    let fx = Fixture::new();
    fx.state().record_units(0).unwrap();
    let (_, text) = status(&fx);
    assert!(text.contains("units not installed"), "{text}");

    // No state directory: not installed.
    let fx = Fixture::new();
    std::fs::remove_dir_all(&fx.paths.state).unwrap();
    let (code, text) = status(&fx);
    assert_eq!(code, 0);
    assert!(text.contains("not installed"), "{text}");
    assert!(!fx.paths.state.exists(), "status created the state");
}

// REQ: OPS-904, OPS-903 (T43.3 AC 3; design 7.3) — a release whose index asks for a higher
// `units` is refused (`units_outdated`) until `update-helper install` of a binary with those
// units runs; then it installs.
#[test]
fn ops_904_a_release_needing_newer_units_installs_after_the_step() {
    let mut fx = Fixture::new();
    fx.build.units = 2;
    fx.publish(&Release::new("1.5.0").field("units", 2.into()));
    let r = fx.refused("1.5.0", Code::UnitsOutdated);
    assert!(r.sentence.contains("update-helper install"), "{r}");
    let rep = fx.helper().setup_install(&FakeAccounts::new(&fx)).unwrap();
    assert_eq!(rep.units, 2);
    assert_eq!(fx.state().units(), 2);
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    assert_ne!(fx.exe(), fx.old);
}

// REQ: OPS-004, OPS-904 (ADR-1124 point 21; T43.3) — `wrendns.old` is removed once
// `wrendns.prev` exists, and kept while it is the only previous binary.
#[test]
fn ops_904_wrendns_old_goes_once_wrendns_prev_exists() {
    let fx = Fixture::new();
    let add = FakeAccounts::new(&fx);
    write(&fx.paths.old(), b"old", 0o755);
    fx.helper().setup_install(&add).unwrap();
    assert!(
        fx.paths.old().exists(),
        "the only previous binary was removed"
    );
    write(&fx.paths.prev(), &fx.old, 0o755);
    fx.helper().setup_install(&add).unwrap();
    assert!(!fx.paths.old().exists());
}

/// A verified binary `install.sh` hands over, outside `$PREFIX/bin`.
fn handed(fx: &Fixture, version: &str) -> (PathBuf, Vec<u8>) {
    let dir = fx.root().join("tmp-install");
    std::fs::create_dir_all(&dir).unwrap();
    let data = script(&version_line(version, "cccccccccccc"));
    let p = dir.join("wrendns-x86_64-linux");
    write(&p, &data, 0o755);
    (p, data)
}

// REQ: OPS-904, OPS-004 (T43.3 AC 8, the library part; design 4.6 "install.sh under the
// lock") — `install-binary` replaces the binary under the lock as `self-update` does: a `cli`
// entry that ends `committed`, `wrendns.prev` the old binary, no job marker left; the same
// binary again changes nothing; while a job is open it is refused and changes no file.
#[test]
fn ops_904_install_binary_swaps_under_the_lock() {
    let fx = Fixture::new();
    let (file, data) = handed(&fx, "1.6.0");
    let out = fx.helper().install_binary(&file).unwrap();
    assert_eq!(out, BinaryOutcome::Replaced(fx.paths.prev()));
    assert_eq!(fx.exe(), data);
    assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), fx.old);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(j.origin, Origin::Cli);
    assert_eq!(j.state, JobState::Committed);
    assert!(!fx.paths.swapped().exists());
    assert_eq!(
        fx.systemd.restarts.get(),
        0,
        "install-binary restarted the service"
    );

    // The same file again: nothing changes, `wrendns.prev` stays the old binary.
    let out = fx.helper().install_binary(&file).unwrap();
    assert_eq!(out, BinaryOutcome::Unchanged);
    assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), fx.old);

    // A file that is a link is refused.
    let link = fx.root().join("tmp-install/link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    let r = fx.helper().install_binary(&link).unwrap_err();
    assert_eq!(r.code, Code::BadRequest, "{r}");
}

// REQ: OPS-904 (T43.3 AC 8) — `install-binary` while a job is open: refused, the binary, the
// kept binary and the journal unchanged, whether the file is new or the binary already there.
#[test]
fn ops_904_install_binary_is_refused_while_a_job_is_open() {
    let fx = Fixture::new();
    fx.helper().install("1.5.0").unwrap();
    let exe = fx.exe();
    let prev = std::fs::read(fx.paths.prev()).unwrap();
    let journal = std::fs::read(fx.paths.private().join("journal.json")).unwrap();
    let (file, _) = handed(&fx, "1.6.0");
    let r = fx.helper().install_binary(&file).unwrap_err();
    assert_eq!(r.code, Code::Busy, "{r}");
    std::fs::write(&file, &exe).unwrap();
    let r = fx.helper().install_binary(&file).unwrap_err();
    assert_eq!(r.code, Code::Busy, "{r}");
    assert_eq!(fx.exe(), exe);
    assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), prev);
    assert_eq!(
        std::fs::read(fx.paths.private().join("journal.json")).unwrap(),
        journal
    );
}

// REQ: OPS-904 (T43.3 AC 2, the library part; ADR-1124 point 9) — `self-update`'s helper step:
// after a swap the new binary's `update-helper install` (run as its own process, with no
// argument beyond those two), when up to date this binary's own, after `--check` nothing; a
// step that fails is an error the command reports.
#[test]
fn ops_904_self_update_runs_the_helper_step() {
    use crate::selfupdate::{Channel, HelperStep, Options, Outcome, helper_step, run_helper_step};
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("wrendns");
    let opts = |check: bool| Options {
        channel: Channel::Stable,
        check,
        restart: false,
        base_url: None,
        exe: Some(exe.clone()),
        rollback: false,
        close_probation: false,
        paths: None,
    };
    let prev = dir.path().join("wrendns.prev");
    assert_eq!(
        helper_step(
            &opts(false),
            &Outcome::Updated {
                previous: prev.clone()
            },
            Ok(&exe)
        ),
        Ok(Some(HelperStep::New(exe.clone())))
    );
    assert_eq!(
        helper_step(&opts(false), &Outcome::UpToDate, Ok(&exe)),
        Ok(Some(HelperStep::Own(exe.clone())))
    );
    assert_eq!(
        helper_step(&opts(true), &Outcome::UpToDate, Ok(&exe)),
        Ok(None)
    );
    for o in [
        Outcome::Available { sha256: "x".into() },
        Outcome::RolledBack { restarted: true },
        Outcome::ProbationClosed,
    ] {
        assert_eq!(helper_step(&opts(false), &o, Ok(&exe)), Ok(None), "{o:?}");
    }

    // The new binary runs `update-helper install`, nothing else, with an empty environment.
    let args = dir.path().join("args");
    let new = format!(
        "#!/bin/sh\necho \"$@\" > {}\nenv | grep -c . >> {}\n",
        args.display(),
        args.display()
    );
    write(&exe, new.as_bytes(), 0o755);
    run_helper_step(&opts(false), &HelperStep::New(exe.clone())).unwrap();
    let got = std::fs::read_to_string(&args).unwrap();
    let mut lines = got.lines();
    assert_eq!(lines.next(), Some("update-helper install"));
    // `sh` sets a few variables of its own (PWD, SHLVL, _): nothing is inherited.
    let n: u32 = lines.next().unwrap().trim().parse().unwrap();
    assert!(n <= 4, "{got}");
    write(&exe, b"#!/bin/sh\nexit 1\n", 0o755);
    let e = run_helper_step(&opts(false), &HelperStep::New(exe.clone())).unwrap_err();
    assert!(e.contains("exited"), "{e}");
}

// REQ: OPS-904 — the plain-prefix rule: the units name the prefix as it is, so a prefix with
// a space, `%`, `$` or a quote is refused (`unsafe_prefix`) before anything is written.
#[test]
fn ops_904_install_refuses_a_prefix_a_unit_cannot_carry() {
    let fx = Fixture::new();
    let odd = fx.root().join("opt/we%ird/bin");
    std::fs::create_dir_all(&odd).unwrap();
    for d in [
        odd.as_path(),
        odd.parent().unwrap(),
        odd.parent().unwrap().parent().unwrap(),
    ] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    write(&odd.join("wrendns"), &fx.old, 0o755);
    let mut paths = fx.paths.clone();
    paths.bin = odd.clone();
    paths.running_exe = odd.join("wrendns");
    fx.systemd
        .set(|u| u.exec_start = vec![exec_line(&odd.join("wrendns"), "run")]);
    let mut h = fx.helper();
    h.paths = paths;
    let add = FakeAccounts::new(&fx);
    // The unit's ExecStart reader may refuse the `%` before the prefix rule does: either way
    // nothing is written.
    let r = h.setup_install(&add).unwrap_err();
    assert!(
        matches!(r.code, Code::UnsafePrefix | Code::ConfigUntrusted),
        "{r}"
    );
    assert_eq!(unit_files(&fx), Vec::<String>::new());
}

// REQ: OPS-904 (T43.3; design 7.1) — root's commands on the command line: `install`, `remove`,
// `status`, `disable` and `enable` take no argument, `install-binary` exactly one file.
#[test]
fn ops_904_root_commands_take_their_arguments_only() {
    use clap::Parser as _;
    for cmd in ["install", "remove", "status", "disable", "enable"] {
        assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", cmd]).is_ok());
        assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", cmd, "x"]).is_err());
        assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", cmd, "--x"]).is_err());
    }
    assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", "install-binary"]).is_err());
    assert!(
        crate::Cli::try_parse_from(["wrendns", "update-helper", "install-binary", "/tmp/w"])
            .is_ok()
    );
    assert!(
        crate::Cli::try_parse_from(["wrendns", "update-helper", "install-binary", "/a", "/b"])
            .is_err()
    );
}
