// REQ: OPS-004 — self-update: signature, checksum, up-to-date detection, atomic swap.

use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const TEST_KEY: &str = "RWRxa7qPQZx87vFVWwd3kD8gEc4i5GfW6Os1bsd1rVJeHqQwUq8i657m";
const ASSET: &str = "wrendns-x86_64-linux";

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/selfupdate")
        .join(name);
    std::fs::read(p).unwrap()
}

/// Serves `files` (path → body) over plain HTTP; everything else is 404.
async fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let files = files.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let (status, body) = files
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map_or(("404 Not Found", Vec::new()), |(_, b)| {
                        ("200 OK", b.clone())
                    });
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            });
        }
    });
    format!("http://{addr}/r")
}

fn release() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("/r/SHA256SUMS", fixture("SHA256SUMS")),
        ("/r/SHA256SUMS.minisig", fixture("SHA256SUMS.minisig")),
        ("/r/wrendns-x86_64-linux", fixture("release-binary")),
    ]
}

fn options(base: String, check: bool) -> Options {
    Options {
        channel: Channel::Stable,
        check,
        restart: false,
        base_url: Some(base),
        exe: None,
        rollback: false,
        close_probation: false,
        paths: None,
    }
}

/// The helper's layout inside a test directory (REQ: OPS-903): the binary in `dir`, the state
/// in `dir/state`, the trust walk starting at `dir` with its owner as "root".
fn test_paths(dir: &Path) -> crate::updatehelper::Paths {
    use std::os::unix::fs::MetadataExt as _;
    crate::updatehelper::Paths {
        bin: dir.to_path_buf(),
        state: dir.join("state"),
        trust_root: dir.to_path_buf(),
        owner: std::fs::metadata(dir).unwrap().uid(),
        default_config: dir.join("etc/wrendns.toml"),
        legacy_config: dir.join("etc/telltale.toml"),
        running_exe: dir.join("wrendns"),
        passwd: dir.join("etc/passwd"),
        group: dir.join("etc/group"),
        units_dir: dir.join("etc/systemd/system"),
    }
}

fn in_dir(mut o: Options, dir: &Path) -> Options {
    o.paths = Some(test_paths(dir));
    o
}

fn old_binary(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    // The test directory is the trust walk's root: 0755 whatever the umask (a user's umask 002
    // leaves it group-writable, which the walk refuses).
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exe = dir.join("wrendns");
    std::fs::write(&exe, b"#!/bin/sh\necho old\n").unwrap();
    set_executable(&exe).unwrap();
    exe
}

// REQ: OPS-904 — self-update's channel defaults to the build's own channel (ADR-1124 point 23).
#[test]
fn ops_904_edge_build_without_flag_picks_edge() {
    assert_eq!(channel_for(None, "edge"), Channel::Edge);
}

#[test]
fn ops_904_stable_build_without_flag_picks_stable() {
    assert_eq!(channel_for(None, "stable"), Channel::Stable);
}

#[test]
fn ops_904_dev_build_without_flag_picks_stable() {
    assert_eq!(channel_for(None, "dev"), Channel::Stable);
}

#[test]
fn ops_904_explicit_channel_wins_on_every_build() {
    for build in ["edge", "stable", "dev"] {
        assert_eq!(channel_for(Some(Channel::Stable), build), Channel::Stable);
        assert_eq!(channel_for(Some(Channel::Edge), build), Channel::Edge);
    }
}

// REQ: OPS-904 — `wrendns self-update --help` says that `--channel` defaults to the build's channel.
#[test]
fn ops_904_self_update_help_names_the_default() {
    use clap::CommandFactory;
    let mut root = crate::Cli::command();
    let sub = root
        .find_subcommand_mut("self-update")
        .expect("self-update subcommand");
    let channel = sub
        .get_arguments()
        .find(|a| a.get_id() == "channel")
        .expect("channel argument");
    let help = channel.get_help().expect("channel help text").to_string();
    assert!(
        help.contains("Without it, the channel this build was made from"),
        "{help}"
    );
}

/// The index URL a bare or flagged `self-update` on a build stamped `build` would fetch.
fn index_base(build: &str, flag: Option<Channel>) -> String {
    base_url(&Options {
        channel: channel_for(flag, build),
        check: true,
        restart: false,
        base_url: None,
        exe: None,
        rollback: false,
        close_probation: false,
        paths: None,
    })
}

// REQ: OPS-004, OPS-904 — with no flag, an edge build fetches the edge index, a stable or dev
// build the stable one (the index URLs `base_url` gives for each channel).
#[test]
fn ops_004_self_update_defaults_to_the_build_channel() {
    let edge = format!("{RELEASES}/download/edge");
    let stable = format!("{RELEASES}/latest/download");
    assert_eq!(index_base("edge", None), edge);
    assert_eq!(index_base("stable", None), stable);
    assert_eq!(index_base("dev", None), stable);
}

// REQ: OPS-004, OPS-904 — `--channel` picks the index on every build, whatever it is stamped with.
#[test]
fn ops_004_self_update_channel_flag_overrides() {
    let edge = format!("{RELEASES}/download/edge");
    let stable = format!("{RELEASES}/latest/download");
    assert_eq!(index_base("edge", Some(Channel::Stable)), stable);
    assert_eq!(index_base("stable", Some(Channel::Edge)), edge);
}

#[test]
fn ops_004_signature_and_checksums() {
    let sums = fixture("SHA256SUMS");
    let sig = fixture("SHA256SUMS.minisig");
    verify_signature(TEST_KEY, &sums, &sig).unwrap();
    // The release key didn't sign the fixtures, and a tampered file fails too.
    assert!(verify_signature(RELEASE_KEY, &sums, &sig).is_err());
    let mut tampered = sums.clone();
    tampered[0] ^= 1;
    assert!(verify_signature(TEST_KEY, &tampered, &sig).is_err());

    let want = sha256_hex(&fixture("release-binary"));
    assert_eq!(expected_sha256(&sums, ASSET).unwrap(), want);
    assert_eq!(
        expected_sha256(format!("{want} *{ASSET}\n").as_bytes(), ASSET).unwrap(),
        want
    );
    assert!(expected_sha256(&sums, "wrendns-riscv-linux").is_err());
    assert!(expected_sha256(b"nothex  wrendns-x86_64-linux\n", ASSET).is_err());
    assert!(asset_name().is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn ops_004_update_check_and_swap() {
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let base = serve(release()).await;

    // --check reports the update and changes nothing.
    let out = update(
        &in_dir(options(base.clone(), true), dir.path()),
        &exe,
        ASSET,
        TEST_KEY,
    )
    .await
    .unwrap();
    assert!(matches!(out, Outcome::Available { .. }));
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");

    // The update swaps the binary in and keeps the old one.
    let out = update(
        &in_dir(options(base.clone(), false), dir.path()),
        &exe,
        ASSET,
        TEST_KEY,
    )
    .await
    .unwrap();
    let Outcome::Updated { previous } = out else {
        panic!("{out:?}")
    };
    assert_eq!(std::fs::read(&exe).unwrap(), fixture("release-binary"));
    assert_eq!(std::fs::read(previous).unwrap(), b"#!/bin/sh\necho old\n");
    assert!(!dir.path().join(".wrendns.new").exists());

    // Now it matches the release.
    let out = update(
        &in_dir(options(base, false), dir.path()),
        &exe,
        ASSET,
        TEST_KEY,
    )
    .await
    .unwrap();
    assert_eq!(out, Outcome::UpToDate);
}

#[cfg(unix)]
#[tokio::test]
async fn ops_004_refuses_bad_signature_or_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());

    // Wrong key: nothing is downloaded or changed.
    let base = serve(release()).await;
    let err = update(
        &in_dir(options(base, false), dir.path()),
        &exe,
        ASSET,
        RELEASE_KEY,
    )
    .await
    .unwrap_err();
    assert!(err.contains("signature"), "{err}");

    // Signed checksums, but the binary was swapped on the server.
    let mut files = release();
    files[2].1 = b"#!/bin/sh\necho evil\n".to_vec();
    let base = serve(files).await;
    let err = update(
        &in_dir(options(base, false), dir.path()),
        &exe,
        ASSET,
        TEST_KEY,
    )
    .await
    .unwrap_err();
    assert!(err.contains("checksum mismatch"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");

    // Missing signature file.
    let mut files = release();
    files.remove(1);
    let base = serve(files).await;
    assert!(
        update(
            &in_dir(options(base, false), dir.path()),
            &exe,
            ASSET,
            TEST_KEY
        )
        .await
        .is_err()
    );
}

/// REQ: OPS-004, OPS-903 — the lock, open-job and prefix checks run before the binary is
/// downloaded: with the asset missing on the server, a prefix writable by others is refused
/// for the prefix, not for the download.
#[cfg(unix)]
#[tokio::test]
async fn ops_004_self_update_checks_the_prefix_before_the_download() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let exe = old_binary(dir.path());
    let mut files = release();
    files.remove(2);
    let base = serve(files).await;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = update(
        &in_dir(options(base, false), dir.path()),
        &exe,
        ASSET,
        TEST_KEY,
    )
    .await
    .unwrap_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(err.contains("writable by its group or by others"), "{err}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"#!/bin/sh\necho old\n");
}

/// REQ: OPS-014, API-014 (ADR-903 §3) — the self-update's checks and restart don't inherit the
/// secrets keys, the bootstrap password, or the API token.
#[test]
fn ops_014_self_update_commands_have_no_secrets_key() {
    let c = scrubbed("systemctl");
    let removed: Vec<String> = c
        .get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    for k in wrendns_config::NEVER_INHERITED {
        assert!(removed.iter().any(|r| r == k), "{k}: {removed:?}");
    }
}

/// The key built into the binary, the published `.pub` file and `install.sh`'s default are one
/// key (ADR-1034): a rotation that misses one of them fails here, not on a user's node.
#[test]
fn ops_004_release_key_is_the_same_in_all_three_places() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pubfile = std::fs::read_to_string(root.join("deploy/release/wrendns-release.pub")).unwrap();
    assert_eq!(pubfile.lines().nth(1), Some(RELEASE_KEY));
    let install = std::fs::read_to_string(root.join("deploy/systemd/install.sh")).unwrap();
    assert!(install.contains(&format!("PUBKEY_DEFAULT=\"{RELEASE_KEY}\"")));
    assert!(minisign_verify::PublicKey::from_base64(RELEASE_KEY).is_ok());
}
