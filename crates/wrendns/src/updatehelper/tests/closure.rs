// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-904 (ADR-1125 point 17) — the fixes after the closure checks of T43.2 and
//! T43.3, and the fetch child's resolver after main's node resolver (T26.8) was merged.

/// REQ: OPS-903, UPS-009 (ADR-1125 point 17a) — the fetch child resolves through a resolver
/// that no node state configured: its state is the fixed one (no bootstrap servers, no
/// upstreams, no listeners, no block-list explainer, `/etc/resolv.conf`), the child's code never
/// configures the node resolver or reads the node's configuration, and `get_blocks` builds its
/// client on that resolver, not on the process-wide one.
#[test]
fn ops_903_fetch_child_resolver_is_never_configured_from_node_state() {
    assert!(
        crate::updatehelper::fetch::child_resolver().reads_no_node_state(),
        "the fetch child's resolver carries node state"
    );
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updatehelper");
    let read = |f: &str| std::fs::read_to_string(src.join(f)).unwrap();
    let fetch = read("fetch.rs");
    let blocks = fetch
        .split("pub(crate) fn get_blocks(")
        .nth(1)
        .expect("get_blocks is in fetch.rs");
    assert!(blocks.contains("Client::new(Arc::new(child_resolver())"));
    let child = read("child.rs");
    for forbidden in [
        "node_resolver::configure",
        "node_resolver::shared",
        "wrendns_config::",
        "Config::load",
    ] {
        assert!(
            !child.contains(forbidden) && !blocks.contains(forbidden),
            "the fetch child's code names {forbidden}"
        );
    }
}

/// REQ: OPS-903 (ADR-1125 point 17d) — the flaky `busy` of
/// `ops_903_unit_environment_turns_installs_off`: another test's thread forked a child while
/// this test's install held its lock, the child's copy of the descriptor (closed only at its `exec`) kept the
/// `flock` after the holder closed its own, and the next `install`, which does not wait, was
/// refused `busy`. A copy of the descriptor (`dup`, the same open file description, as a
/// forked child has) stands for that child here; the lock is released for every copy.
#[test]
fn ops_903_a_copy_of_the_lock_descriptor_does_not_keep_the_lock() {
    let fx = super::fakes::Fixture::new();
    let st = fx.state();
    let held = st.lock(std::time::Duration::ZERO).unwrap();
    let copy = held.file().try_clone().unwrap();
    drop(held);
    assert!(
        st.lock(std::time::Duration::ZERO).is_ok(),
        "a copy of the descriptor kept the lock"
    );
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    drop(copy);
}

/// The account tool must not be called: the fixture's accounts already hold `wrendns-upd`.
struct NoAccounts;

impl crate::updatehelper::setup::AddUser for NoAccounts {
    fn add_update_user(&self) -> Result<(), String> {
        Err("not expected".into())
    }
}

/// REQ: OPS-904 (ADR-1125 point 17b) — the units version is this binary's, a socket's file
/// differs (an operator's edit), and the run that writes it fails at `restart`: the version
/// is cleared, so the next run still restarts that socket instead of finding the files equal
/// and the version current, and the failure's sentence (installs refused) is true.
#[test]
fn ops_904_a_failed_refresh_with_a_current_version_still_restarts_next_time() {
    use crate::updatehelper::Code;
    let fx = super::fakes::Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    let units = fx.state().units();
    assert!(units > 0);
    let socket = fx.paths.units_dir.join("wrendns-update-job.socket");
    super::fakes::write(&socket, b"[Socket]\nMaxConnections=64\n", 0o644);
    *fx.systemd.fail_call.borrow_mut() = Some("restart".into());
    let r = fx.helper().setup_install(&NoAccounts).unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert_eq!(fx.state().units(), 0, "the version still reads current");
    *fx.systemd.fail_call.borrow_mut() = None;
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().setup_install(&NoAccounts).unwrap();
    let calls = fx.systemd.calls.borrow().clone();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("restart ") && c.contains("wrendns-update-job.socket")),
        "{calls:?}"
    );
    assert_eq!(fx.state().units(), units);
}

/// REQ: OPS-904 (ADR-1125 point 17e) — `disable` and `enable` report a lock file that cannot
/// be opened as that error, not as "another update action is running": the marker is still
/// set or removed, and the sentence says so.
#[test]
fn ops_904_switch_reports_a_lock_it_cannot_open() {
    use crate::updatehelper::Code;
    use crate::updatehelper::setup::{RootCommand, run_root};
    let fx = super::fakes::Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    let lock = fx.paths.private().join("lock");
    let _ = std::fs::remove_file(&lock);
    super::fakes::mkdir(&lock, 0o700);
    let r = fx.helper().setup_switch(true).unwrap_err();
    assert_eq!(r.code, Code::StateUnwritable, "{r}");
    assert!(r.sentence.contains("root marker is set"), "{r}");
    assert!(fx.paths.marker().exists());
    let mut out = Vec::new();
    let code = run_root(&fx.helper(), &RootCommand::Enable, &NoAccounts, &mut out);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(!text.contains("Another update action is running"), "{text}");
    assert!(!fx.paths.marker().exists());
}

/// REQ: OPS-904 (ADR-1125 point 17e) — `status` tells a held lock from a lock file it cannot
/// open: only the first is "another update action is running" (exit 4); the second is the
/// error itself (exit 1).
#[test]
fn ops_904_status_reports_a_lock_it_cannot_open() {
    use crate::updatehelper::Code;
    use crate::updatehelper::setup::{RootCommand, run_root};
    let fx = super::fakes::Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    let lock = fx.paths.private().join("lock");
    let _ = std::fs::remove_file(&lock);
    super::fakes::mkdir(&lock, 0o700);
    let r = fx.helper().setup_status().unwrap_err();
    assert_eq!(r.code, Code::StateUnwritable, "{r}");
    let mut out = Vec::new();
    let code = run_root(&fx.helper(), &RootCommand::Status, &NoAccounts, &mut out);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(code, 1, "{text}");
    assert!(!text.contains("another update action is running"), "{text}");
}

/// REQ: OPS-903 (ADR-1125 point 17h) — a host without the helper's own cgroup v2 (no `0::`
/// line, or a `cgroup.procs` that cannot be read, as on a legacy or hybrid hierarchy) is
/// refused before any request and before the job is counted, with a sentence naming the cause;
/// before, the whole asset was downloaded and the sweep refused it `fetch_failed`.
#[test]
fn ops_903_no_cgroup_v2_is_refused_before_the_download() {
    use crate::updatehelper::Code;
    use crate::updatehelper::child::ChildFetch;
    let fx = super::fakes::Fixture::new();
    for cgroup in [
        Err("this process has no cgroup v2 path".to_owned()),
        Ok(fx
            .root()
            .join("sys/fs/cgroup/system.slice/x.service/cgroup.procs")),
    ] {
        let mut f = ChildFetch::new(fx.paths.exe(), Err("not started".into()));
        f.cgroup = Some(cgroup);
        let mut h = fx.helper();
        h.fetch = &f;
        fx.later();
        let before = fx.server.count();
        let r = h.install("1.5.0").unwrap_err();
        assert_eq!(r.code, Code::NotNative, "{r}");
        assert!(r.sentence.contains("cgroup v2"), "{r}");
        assert!(r.sentence.contains("self-update"), "{r}");
        assert_eq!(fx.server.count(), before, "a request was made");
        assert!(
            fx.state().counters().unwrap().jobs.is_empty(),
            "a job was counted"
        );
        assert!(
            fx.state().journal().unwrap().job.is_none(),
            "a job was opened"
        );
    }
}

/// REQ: OPS-904 (ADR-1125 point 17g) — `remove` asks systemd about a socket whose unit file is
/// gone: one still active is stopped (a root socket never stays listening with no file), and a
/// failed stop removes nothing; inactive ones are left alone.
#[test]
fn ops_904_remove_stops_an_active_socket_whose_file_is_gone() {
    use crate::updatehelper::Code;
    let fx = super::fakes::Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    std::fs::remove_file(fx.paths.units_dir.join("wrendns-update.socket")).unwrap();
    fx.systemd
        .others
        .borrow_mut()
        .insert("wrendns-update.socket".into(), "active".into());
    *fx.systemd.fail_call.borrow_mut() = Some("stop".into());
    fx.systemd.calls.borrow_mut().clear();
    let r = fx.helper().setup_remove().unwrap_err();
    assert_eq!(r.code, Code::SystemdFailed, "{r}");
    assert!(r.sentence.contains("nothing was removed"), "{r}");
    // The stop that failed came before any disable, so "nothing was removed" is true.
    let failed = fx.systemd.calls.borrow().clone();
    assert!(
        !failed.iter().any(|c| c.starts_with("disable")),
        "a unit was disabled before the stop failed: {failed:?}"
    );
    assert!(
        fx.paths
            .units_dir
            .join("wrendns-update-job.socket")
            .exists()
    );
    *fx.systemd.fail_call.borrow_mut() = None;
    fx.systemd.calls.borrow_mut().clear();
    fx.helper().setup_remove().unwrap();
    let calls = fx.systemd.calls.borrow().clone();
    let stop = calls
        .iter()
        .position(|c| c == "stop wrendns-update.socket")
        .unwrap_or_else(|| panic!("{calls:?}"));
    let disable = calls
        .iter()
        .position(|c| c.starts_with("disable --now"))
        .unwrap_or_else(|| panic!("{calls:?}"));
    assert!(
        stop < disable,
        "the stop comes before the disable: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("disable --now") && !c.contains("wrendns-update.socket")),
        "{calls:?}"
    );
    assert_eq!(fx.state().units(), 0);
}

/// REQ: OPS-904 (ADR-1125 point 17c) — a helper job a stopped process left in its swap with no
/// job marker (`installing`, phase install) is named as left by a stopped process, with its own
/// exit status (5, so `install.sh` does not print the probation message) and a remedy that
/// takes the lock with no check before it; the remedy settles it.
#[test]
fn ops_904_status_names_a_stale_installing_job() {
    use crate::updatehelper::setup::{EXIT_STALE, RootCommand, STALE_REMEDY, run_root};
    use crate::updatehelper::state::{JobState, Phase};
    let fx = super::fakes::Fixture::new();
    fx.helper().setup_install(&NoAccounts).unwrap();
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    let st = fx.state();
    let mut j = st.journal().unwrap();
    let job = j.job.as_mut().unwrap();
    job.state = JobState::Installing;
    job.phase = Phase::Install;
    job.ended = None;
    job.code = None;
    // The binary on disk is the "from": the swap had not put the new one in place.
    job.from_sha256 = Some(crate::updatehelper::sha256_hex(&fx.exe()));
    st.write_journal(&j).unwrap();
    st.set_swapped(false).unwrap();
    let mut out = Vec::new();
    let code = run_root(&fx.helper(), &RootCommand::Status, &NoAccounts, &mut out);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(code, EXIT_STALE, "{text}");
    assert!(text.contains(STALE_REMEDY), "{text}");
    assert!(!text.contains("in probation"), "{text}");
    // The remedy settles it: the job is closed and the binary did not change.
    let r = fx.helper().cli_close_probation();
    assert!(st.journal().unwrap().open_job().is_none(), "{r:?}");
}

/// REQ: OPS-904 (ADR-1125 point 17c) — `install.sh` stops on status 5 with the remedy, not
/// with the probation message (its function, run with a fake binary).
#[test]
fn ops_904_install_sh_names_the_remedy_for_a_stale_job() {
    let run = install_sh_wait(5);
    let err = String::from_utf8_lossy(&run.stderr);
    assert_ne!(run.status.code(), Some(0), "{err}");
    assert!(err.contains("self-update --close-probation"), "{err}");
    assert!(err.contains("stopped"), "{err}");
    assert!(!err.contains("in probation"), "{err}");
}

/// REQ: OPS-904 (ADR-1125 point 17f) — `install.sh` waits the 15 minutes it states, counted in
/// real time: each `update-helper status` here takes 10 s (its own wait for the lock) and each
/// pause 5 s, so a count of the pauses alone waited 45 minutes, about 180 asks.
#[test]
fn ops_904_install_sh_waits_fifteen_minutes_of_real_time() {
    let run = install_sh_wait(4);
    let err = String::from_utf8_lossy(&run.stderr);
    let out = String::from_utf8_lossy(&run.stdout);
    assert_ne!(run.status.code(), Some(0), "{err}");
    assert!(err.contains("15 minutes"), "{err}");
    let value = |key: &str| -> u64 {
        out.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|n| n.trim().parse().ok())
            .unwrap()
    };
    let (asks, clock) = (value("asks="), value("clock="));
    assert!(
        (900..=915).contains(&clock),
        "waited {clock} s in {asks} asks"
    );
    assert!(asks <= 61, "{asks} asks");
}

/// Runs `install.sh`'s `stop_if_job_open` (its text taken from the script) against a fake
/// installed binary whose `update-helper status` exits `status` and moves a fake clock on 10 s,
/// with `sleep` and `date` reading and moving the same clock; prints `asks=` and `clock=`.
fn install_sh_wait(status: u8) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt as _;
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd/install.sh"),
    )
    .unwrap();
    let body = &script[script.find("JOB_OPEN_MSG=").unwrap()..];
    let fun = body.find("stop_if_job_open() {").unwrap();
    let end = fun + body[fun..].find("\n}\n").unwrap() + 3;
    let dir = tempfile::tempdir().unwrap();
    let clock = dir.path().join("clock");
    let asks = dir.path().join("asks");
    std::fs::write(&clock, "0").unwrap();
    std::fs::write(&asks, "0").unwrap();
    std::fs::create_dir(dir.path().join("bin")).unwrap();
    let bin = dir.path().join("bin/wrendns");
    let (c, a) = (clock.display(), asks.display());
    std::fs::write(
        &bin,
        format!(
            "#!/bin/sh\n[ \"$2\" = install-binary ] && exit 0\nn=$(cat {c}); echo $((n + 10)) > {c}\nn=$(cat {a}); echo $((n + 1)) > {a}\necho 'state: test'\nexit {status}\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let report = format!("echo asks=$(cat {a}); echo clock=$(cat {c})");
    let harness = format!(
        "set -eu\nPREFIX={p}\nCONFIG_ONLY=\nsay() {{ :; }}\ndie() {{ printf 'error: %s\\n' \"$*\" >&2; {report}; exit 1; }}\nsleep() {{ n=$(cat {c}); echo $((n + $1)) > {c}; }}\ndate() {{ cat {c}; }}\n{fun}\nstop_if_job_open\n{report}\n",
        p = dir.path().display(),
        fun = &body[..end],
    );
    std::process::Command::new("sh")
        .arg("-c")
        .arg(harness)
        .output()
        .unwrap()
}
