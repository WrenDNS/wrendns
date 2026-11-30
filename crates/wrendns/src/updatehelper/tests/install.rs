// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903 (T43.1 AC 1, 2, 4, 5, 9) — the install's refusals, each ending with the binary
//! unchanged and no restart asked; the checks before the network making no request; the rate
//! limits with a test clock; and a good install.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fakes::{
    ASSET, Fixture, INDEX, NEW_COMMIT, Release, Signer, mkdir, script, version_line, write,
};
use crate::updatehelper::Code;
use crate::updatehelper::clock::Stamp;
use crate::updatehelper::state::{Counters, JobState, Origin};

/// The refusal and no request at all to the release server.
fn refused_offline(fx: &Fixture, code: Code) {
    let before = fx.server.count();
    fx.refused("1.5.0", code);
    assert_eq!(fx.server.count(), before, "{code:?} made a request");
}

// REQ: OPS-903 — `channel_mismatch`: an index signed for another channel.
#[test]
fn ops_903_refuses_an_index_for_another_channel() {
    let fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.channel = "edge".into();
    fx.publish(&r);
    fx.refused("1.5.0", Code::ChannelMismatch);
}

// REQ: OPS-903 — `not_newer`: a lower version, and the same version (up to date, nothing
// restarted).
#[test]
fn ops_903_refuses_a_lower_or_equal_version() {
    let fx = Fixture::new();
    fx.publish(&Release::new("1.3.9"));
    let r = fx.refused("1.3.9", Code::NotNewer);
    assert!(r.sentence.contains("older"), "{r}");
    fx.later();
    fx.publish(&Release::new("1.4.0"));
    let r = fx.refused("1.4.0", Code::NotNewer);
    assert!(r.sentence.contains("up to date"), "{r}");
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(j.state, JobState::Refused);
    assert_eq!(j.code, Some(Code::NotNewer));
}

// REQ: OPS-903 — `index_moved`: the index offers another version than the one asked for.
#[test]
fn ops_903_refuses_when_the_index_moved() {
    let fx = Fixture::new();
    fx.publish(&Release::new("1.6.0"));
    fx.refused("1.5.0", Code::IndexMoved);
}

// REQ: OPS-903 — `too_old`: the index says this release cannot upgrade from this version.
#[test]
fn ops_903_refuses_a_release_that_cannot_upgrade_from_this_version() {
    let fx = Fixture::new();
    fx.publish(&Release::new("1.5.0").field("upgrade_from", "1.4.5".into()));
    fx.refused("1.5.0", Code::TooOld);
    // From exactly the oldest allowed it installs.
    fx.later();
    fx.publish(&Release::new("1.5.0").field("upgrade_from", "1.4.0".into()));
    fx.helper().install("1.5.0").unwrap();
}

// REQ: OPS-903 — `units_outdated`: the installed units behind the binary's (before any
// request), and a release that needs newer units than are installed.
#[test]
fn ops_903_refuses_outdated_units() {
    let fx = Fixture::new();
    fx.state().record_units(0).unwrap();
    let before = fx.server.count();
    let r = fx.refused("1.5.0", Code::UnitsOutdated);
    assert!(r.sentence.contains("older than this binary"), "{r}");
    assert_eq!(fx.server.count(), before);
    fx.state().record_units(1).unwrap();
    fx.later();
    fx.publish(&Release::new("1.5.0").field("units", 2.into()));
    let r = fx.refused("1.5.0", Code::UnitsOutdated);
    assert!(r.sentence.contains("release needs newer"), "{r}");
}

// REQ: OPS-903 — `bad_signature`: another key, a tampered index, a truncated index, a missing
// signature file.
#[test]
fn ops_903_refuses_a_bad_signature() {
    let fx = Fixture::new();
    fx.server.publish(&Release::new("1.5.0"), &Signer::new(9));
    fx.refused("1.5.0", Code::BadSignature);
    for cut in [true, false] {
        fx.later();
        fx.publish(&Release::new("1.5.0"));
        let mut ix = Release::new("1.5.0").index_json();
        if cut {
            ix.truncate(ix.len() / 2);
        } else {
            ix[10] ^= 1;
        }
        fx.server.put("/stable/releases.json", ix);
        fx.refused("1.5.0", Code::BadSignature);
    }
    fx.later();
    fx.server
        .files
        .lock()
        .unwrap()
        .remove("/stable/releases.json.minisig");
    fx.refused("1.5.0", Code::FetchFailed);
}

// REQ: OPS-903 — `bad_hash`: the asset is not the one the signed index names, or arrives
// truncated.
#[test]
fn ops_903_refuses_a_wrong_or_truncated_asset() {
    let fx = Fixture::new();
    fx.server.put(&format!("/stable/{ASSET}"), script("evil"));
    fx.refused("1.5.0", Code::BadHash);
    fx.later();
    let mut short = Release::new("1.5.0").binary;
    short.truncate(10);
    fx.server.put(&format!("/stable/{ASSET}"), short);
    fx.refused("1.5.0", Code::BadHash);
}

// REQ: OPS-903 — `no_asset`: no binary for this target in the index.
#[test]
fn ops_903_refuses_a_release_without_this_target() {
    let fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.with_asset = false;
    fx.publish(&r);
    fx.refused("1.5.0", Code::NoAsset);
    // An asset name that is a path is no asset either.
    fx.later();
    let r = Release::new("1.5.0").field(
        "assets",
        serde_json::json!({ super::fakes::TARGET: {"name": "../wrendns", "sha256": "0".repeat(64)} }),
    );
    fx.publish(&r);
    fx.refused("1.5.0", Code::NoAsset);
}

// REQ: OPS-903 — `too_large`: an oversized download.
#[test]
fn ops_903_refuses_an_oversized_asset() {
    let mut fx = Fixture::new();
    fx.limits.asset_max = 16;
    fx.refused("1.5.0", Code::TooLarge);
}

// REQ: OPS-903 — `no_space`: less free space than twice the asset plus the margin.
#[test]
fn ops_903_refuses_without_space() {
    let mut fx = Fixture::new();
    fx.limits.space_margin = u64::MAX / 4;
    fx.refused("1.5.0", Code::NoSpace);
}

// REQ: OPS-903 — `wont_run`: a binary that fails its test run, or does not finish in time.
#[test]
fn ops_903_refuses_a_binary_that_does_not_run() {
    let mut fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.binary = b"#!/bin/sh\nexit 3\n".to_vec();
    fx.publish(&r);
    fx.refused("1.5.0", Code::WontRun);
    fx.later();
    r.binary = b"#!/bin/sh\n/bin/sleep 5\n".to_vec();
    fx.publish(&r);
    fx.limits.test_run = Duration::from_millis(300);
    fx.refused("1.5.0", Code::WontRun);
}

// REQ: OPS-903 — `version_mismatch`: the binary does not report the index's version and commit.
#[test]
fn ops_903_refuses_a_binary_reporting_another_version() {
    let fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.binary = script(&version_line("1.4.9", NEW_COMMIT));
    fx.publish(&r);
    fx.refused("1.5.0", Code::VersionMismatch);
    fx.later();
    r.binary = script(&version_line("1.5.0", "cccccccccccc"));
    fx.publish(&r);
    fx.refused("1.5.0", Code::VersionMismatch);
}

// REQ: OPS-903 — `bad_version`: an index version that does not parse, a stamp that does not
// parse, and a `dev` build, which refuses every install.
#[test]
fn ops_903_refuses_versions_that_do_not_parse_and_dev_builds() {
    let mut fx = Fixture::new();
    fx.publish(&Release::new("1.5"));
    fx.refused("1.5.0", Code::BadVersion);
    fx.later();
    fx.publish(&Release::new("1.5.0").field("upgrade_from", "one".into()));
    fx.refused("1.5.0", Code::BadVersion);
    for (version, channel) in [("1.4.0-dev", "stable"), ("1.4.0", "dev")] {
        fx.later();
        fx.build.version = version.into();
        fx.build.channel = channel.into();
        let before = fx.server.count();
        fx.refused("1.5.0", Code::BadVersion);
        assert_eq!(fx.server.count(), before, "a dev build fetched");
    }
}

// REQ: OPS-903 — `busy`: the lock held by another instance, and a job open; neither fetches,
// and the refused request still counts.
#[test]
fn ops_903_refuses_a_second_run_while_the_lock_is_held() {
    let fx = Fixture::new();
    let st = fx.state();
    let lock = st.lock(Duration::ZERO).unwrap();
    refused_offline(&fx, Code::Busy);
    drop(lock);
    // Within 60 s of the refused one: counted.
    fx.clock.advance(Duration::from_secs(30));
    refused_offline(&fx, Code::RateLimited);
    // A job open (waiting for ready) is busy too.
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    fx.later();
    let restarts = fx.systemd.restarts.get();
    let before = fx.server.count();
    let r = fx.helper().install("1.5.0").unwrap_err();
    assert_eq!(r.code, Code::Busy);
    assert_eq!(fx.server.count(), before);
    assert_eq!(fx.systemd.restarts.get(), restarts);
}

// REQ: OPS-903 — `rate_limited`: the second request within 60 s and the 31st in 24 hours
// (refused requests count), with no request to the server.
#[test]
fn ops_903_request_limits_count_every_request() {
    let fx = Fixture::new();
    std::fs::write(fx.paths.marker(), b"").unwrap();
    refused_offline(&fx, Code::Disabled);
    fx.clock.advance(Duration::from_secs(59));
    refused_offline(&fx, Code::RateLimited);
    for _ in 0..28 {
        fx.clock.advance(Duration::from_secs(61));
        refused_offline(&fx, Code::Disabled);
    }
    // 30 counted (the rate-limited one included); the 31st within 24 hours is refused.
    fx.clock.advance(Duration::from_secs(61));
    refused_offline(&fx, Code::RateLimited);
    // A day later the window is clear again.
    fx.clock.advance(Duration::from_hours(24));
    refused_offline(&fx, Code::Disabled);
}

// REQ: OPS-903 — the job limit: a job within 10 minutes of the last, and the 7th in 24 hours.
#[test]
fn ops_903_job_limits() {
    let fx = Fixture::new();
    fx.publish(&Release::new("1.4.0"));
    fx.refused("1.4.0", Code::NotNewer);
    fx.clock.advance(Duration::from_mins(5));
    refused_offline(&fx, Code::RateLimited);
    for _ in 0..5 {
        fx.later();
        fx.refused("1.4.0", Code::NotNewer);
    }
    fx.later();
    refused_offline(&fx, Code::RateLimited);
}

// REQ: OPS-903 — a counter stamp from another boot that lies ahead of the wall clock is read as
// now; within one boot the windows follow the boot-time clock whatever the wall clock does.
#[test]
fn ops_903_counters_clamp_future_stamps_and_follow_the_boot_clock() {
    let fx = Fixture::new();
    std::fs::write(fx.paths.marker(), b"").unwrap();
    let now = fx.clock.0.borrow().clone();
    let future = Stamp {
        boot_id: "boot-0".into(),
        boottime_ms: 1,
        wall: now.wall + 10 * 86_400,
    };
    fx.state()
        .write_counters(&Counters {
            requests: vec![future],
            ..Counters::default()
        })
        .unwrap();
    refused_offline(&fx, Code::RateLimited);
    fx.clock.advance(Duration::from_secs(61));
    refused_offline(&fx, Code::Disabled);
}

// REQ: OPS-903 — within one boot the request window follows the boot-time clock whatever the
// wall clock does.
#[test]
fn ops_903_request_window_follows_the_boot_clock() {
    let fx = Fixture::new();
    std::fs::write(fx.paths.marker(), b"").unwrap();
    refused_offline(&fx, Code::Disabled);
    // The wall clock jumps an hour ahead: still within the minute by the boot-time clock.
    fx.clock.advance(Duration::from_secs(10));
    fx.clock.wall(3600);
    refused_offline(&fx, Code::RateLimited);
    // The wall clock goes back two hours: the boot-time clock still says a minute has passed.
    fx.clock.advance(Duration::from_secs(61));
    fx.clock.wall(-7200);
    refused_offline(&fx, Code::Disabled);
}

// REQ: OPS-903 — `disabled` by the root marker, and the checks before the network: `disabled`,
// `config_untrusted`, `unsafe_prefix` and `state_unwritable` make no request.
#[test]
fn ops_903_offline_refusals_make_no_request() {
    let fx = Fixture::new();
    std::fs::write(fx.paths.marker(), b"").unwrap();
    refused_offline(&fx, Code::Disabled);
    std::fs::remove_file(fx.paths.marker()).unwrap();
    fx.later();
    write(
        &fx.paths.default_config,
        b"[updates]\nfrom_ui = \"maybe\"\n",
        0o644,
    );
    refused_offline(&fx, Code::ConfigUntrusted);
    write(&fx.paths.default_config, b"", 0o644);
    fx.later();
    std::fs::set_permissions(&fx.paths.bin, std::fs::Permissions::from_mode(0o775)).unwrap();
    refused_offline(&fx, Code::UnsafePrefix);
    std::fs::set_permissions(&fx.paths.bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    fx.later();
    // The counters cannot be written: a directory where their temporary file goes.
    std::fs::create_dir(fx.paths.private().join(".counters.json.tmp")).unwrap();
    refused_offline(&fx, Code::StateUnwritable);
}

// REQ: OPS-903 — `state_unwritable` also for a private directory open to others, and
// `state_unknown` for a journal of a format this build does not know.
#[test]
fn ops_903_refuses_unsafe_or_unknown_state() {
    let fx = Fixture::new();
    std::fs::set_permissions(fx.paths.private(), std::fs::Permissions::from_mode(0o755)).unwrap();
    refused_offline(&fx, Code::StateUnwritable);
    std::fs::set_permissions(fx.paths.private(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        fx.paths.private().join("journal.json"),
        br#"{"version": 99, "job": null}"#,
    )
    .unwrap();
    refused_offline(&fx, Code::StateUnknown);
    // The status is still served.
    assert!(
        fx.helper()
            .status()
            .is_err_and(|r| r.code == Code::StateUnknown)
    );
}

// REQ: OPS-903 — `unsafe_prefix`: a group-writable prefix or parent, a binary that is a link,
// a group-writable `wrendns.prev`.
#[test]
fn ops_903_refuses_an_unsafe_prefix() {
    let fx = Fixture::new();
    let local = fx.root().join("usr/local");
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o777)).unwrap();
    refused_offline(&fx, Code::UnsafePrefix);
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o755)).unwrap();
    fx.later();
    write(&fx.paths.prev(), b"old", 0o775);
    refused_offline(&fx, Code::UnsafePrefix);
    std::fs::remove_file(fx.paths.prev()).unwrap();
    fx.later();
    let real = fx.root().join("real-wrendns");
    std::fs::rename(fx.paths.exe(), &real).unwrap();
    std::os::unix::fs::symlink(&real, fx.paths.exe()).unwrap();
    let before = fx.server.count();
    let r = fx.helper().install("1.5.0").unwrap_err();
    assert_eq!(r.code, Code::UnsafePrefix, "{r}");
    assert_eq!(fx.server.count(), before);
}

// REQ: OPS-903 — `not_native`: no `wrendns.service`, and a binary in a container.
#[test]
fn ops_903_refuses_when_not_native() {
    let mut fx = Fixture::new();
    fx.systemd.set(|u| u.load = "not-found".into());
    refused_offline(&fx, Code::NotNative);
    fx.systemd.set(|u| u.load = "loaded".into());
    fx.in_container = true;
    fx.later();
    refused_offline(&fx, Code::NotNative);
}

// REQ: OPS-903 — `unit_mismatch`: the unit runs another binary.
#[test]
fn ops_903_refuses_a_unit_running_another_binary() {
    let fx = Fixture::new();
    let other = fx.root().join("opt/wrendns");
    fx.systemd
        .set(|u| u.exec_start = vec![super::fakes::exec_line(&other, "run")]);
    refused_offline(&fx, Code::UnitMismatch);
}

// REQ: OPS-903 — `fetch_failed`: a server that stalls past the limit.
#[test]
fn ops_903_refuses_a_stalled_fetch() {
    let mut fx = Fixture::new();
    fx.limits.fetch = Duration::from_millis(300);
    fx.server.stall.store(true, Ordering::SeqCst);
    let r = fx.refused("1.5.0", Code::FetchFailed);
    assert!(r.sentence.contains("did not arrive"), "{r}");
}

// REQ: OPS-903 — the running version is the binary's stamp, whatever the node asks for: a
// stamp equal to the index is up to date even when the request names it, and the journal's
// "from" is the stamp.
#[test]
fn ops_903_running_version_is_the_stamp() {
    let mut fx = Fixture::new();
    fx.build.version = "1.5.0".into();
    fx.refused("1.5.0", Code::NotNewer);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(j.from_version, "1.5.0");
    assert_eq!(
        fx.helper().status().unwrap().file.unwrap().helper_version,
        "1.5.0"
    );
}

// REQ: OPS-903 — a good install: the new binary in place, `wrendns.prev` the old one, the
// journal with both hashes and the restart's counters, `status.json` in `waiting_ready`, a
// restart asked through systemd, an existing `.wrendns.new` link removed and not followed, and
// no `SHA256SUMS` fetched.
#[test]
fn ops_903_good_install_swaps_and_waits_for_ready() {
    let fx = Fixture::new();
    let decoy = fx.root().join("decoy");
    write(&decoy, b"keep me", 0o644);
    std::os::unix::fs::symlink(&decoy, fx.paths.staged()).unwrap();
    let new = Release::new("1.5.0").binary;
    let a = fx.helper().install("1.5.0").unwrap();
    assert_eq!(fx.exe(), new);
    assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), fx.old);
    assert_eq!(std::fs::read(&decoy).unwrap(), b"keep me");
    assert!(!fx.paths.staged().exists());
    assert_eq!(fx.systemd.restarts.get(), 1);
    assert_eq!(
        *fx.systemd.starts.borrow(),
        vec!["wrendns-update-recover.timer".to_owned()]
    );
    assert!(fx.paths.swapped().exists());
    let st = fx.state();
    let j = st.journal().unwrap().job.unwrap();
    assert_eq!(j.id, a.job);
    assert_eq!(j.origin, Origin::Helper);
    assert_eq!(j.state, JobState::WaitingReady);
    assert_eq!(
        j.from_sha256.as_deref(),
        Some(crate::updatehelper::sha256_hex(&fx.old).as_str())
    );
    assert_eq!(
        j.to_sha256.as_deref(),
        Some(crate::updatehelper::sha256_hex(&new).as_str())
    );
    let r = j.restart.unwrap();
    let u = fx.systemd.unit.borrow().clone();
    assert_eq!(
        (r.nrestarts, r.start_mono, r.main_pid),
        (u.nrestarts, u.start_mono, u.main_pid)
    );
    let status = st.status().unwrap();
    assert_eq!(status.job.unwrap().state, JobState::WaitingReady);
    let paths = fx.server.paths();
    assert!(paths.iter().all(|p| !p.contains("SHA256SUMS")), "{paths:?}");
    assert_eq!(
        *fx.fetcher.urls.borrow(),
        vec![
            INDEX.to_owned(),
            format!("{INDEX}.minisig"),
            format!("https://releases.example.net/stable/{ASSET}")
        ]
    );
}

// REQ: OPS-903 — the user part of `index_url` is in no status, answer or journal line (an
// `index_url` with user information is `config_untrusted` before any request, and its
// sentence quotes no part of it, a password with an unencoded `/` included); the lock,
// journal, probation record and counters are in a `0700` directory.
#[test]
fn ops_903_index_credentials_are_never_written() {
    let fx = Fixture::new();
    for url in [
        "https://mirror-user:s3cr3t-pw@releases.example.net/stable/releases.json",
        "https://mirror-user:s3cr3t/pw@releases.example.net/stable/releases.json",
    ] {
        write(
            &fx.paths.default_config,
            format!("[updates]\nindex_url = \"{url}\"\n").as_bytes(),
            0o640,
        );
        let before = fx.server.count();
        let r = fx.refused("1.5.0", Code::ConfigUntrusted);
        assert_eq!(fx.server.count(), before);
        assert!(
            !r.sentence.contains("s3cr3t") && !r.sentence.contains("mirror-user"),
            "{r}"
        );
        let text = std::fs::read_to_string(fx.paths.status_file()).unwrap();
        assert!(!text.contains("s3cr3t") && !text.contains("mirror-user"));
        fx.later();
    }
    assert_eq!(
        crate::updatehelper::redact_url("https://u:p/w@h.example.net/r.json"),
        "https://h.example.net/r.json"
    );
    write(&fx.paths.default_config, b"[updates]\n", 0o640);
    fx.helper().install("1.5.0").unwrap();
    for f in [
        "status.json",
        "private/journal.json",
        "private/counters.json",
    ] {
        let text = std::fs::read_to_string(fx.paths.state.join(f)).unwrap();
        assert!(
            !text.contains("s3cr3t") && !text.contains("mirror-user"),
            "{f}: {text}"
        );
    }
    let status = fx.state().status().unwrap();
    assert_eq!(status.index.as_deref(), Some(INDEX));
    let mode = std::fs::metadata(fx.paths.private())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    for f in ["lock", "journal.json", "counters.json"] {
        assert!(fx.paths.private().join(f).exists(), "{f}");
    }
    let status_mode = std::fs::metadata(fx.paths.status_file())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(status_mode & 0o777, 0o644);
}

// REQ: OPS-903 — `bad_request` for a job verb naming another job, and `no_job` with none open.
#[test]
fn ops_903_job_verbs_check_the_job() {
    let fx = Fixture::new();
    let other = "0123456789abcdef0123456789abcdef";
    assert_eq!(fx.helper().commit(other).unwrap_err().code, Code::NoJob);
    fx.helper().install("1.5.0").unwrap();
    assert_eq!(
        fx.helper().commit(other).unwrap_err().code,
        Code::BadRequest
    );
    assert_eq!(
        fx.helper().restore(other).unwrap_err().code,
        Code::BadRequest
    );
    assert_eq!(
        fx.helper().ready(other, 1).unwrap_err().code,
        Code::BadRequest
    );
}

/// A directory that is group-writable above the state is refused too.
#[test]
fn ops_903_state_under_a_writable_directory_is_unwritable() {
    let fx = Fixture::new();
    let lib = fx.root().join("var/lib");
    mkdir(&lib, 0o777);
    refused_offline(&fx, Code::StateUnwritable);
}
