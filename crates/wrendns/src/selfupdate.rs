//! `wrendns self-update` for native installs (REQ: OPS-004, `spec/08` §4, ADR-038).
//!
//! A release publishes one static binary per architecture, `SHA256SUMS`, and
//! `SHA256SUMS.minisig` (minisign, Ed25519). The update downloads the checksums and their
//! signature, verifies the signature against the release key built into this binary, compares
//! this binary's SHA-256 with the release's, and only if they differ downloads the new
//! binary, checks its SHA-256, test-runs it (`--version`), and swaps it in with an atomic
//! rename (the previous binary stays next to it as `wrendns.prev`, ADR-1124 point 6).
//! Containers are refused: they update by pulling a new image.
//!
//! REQ: OPS-903 (T43.1) — the staging, the test run, the swap, the lock and the journal are the
//! update helper's (`updatehelper`), with the signed `SHA256SUMS`'s hash as the expected one:
//! `self-update` refuses while an update from the UI is open, writes an `origin: cli` journal
//! entry that ends `committed`, and leaves no job marker. `--rollback` and `--close-probation`
//! act under the same lock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use wrendns_filter::fetch::{Client, Conditional, Response, SystemResolver};

/// The release signing key (`deploy/release/wrendns-release.pub`).
pub(crate) const RELEASE_KEY: &str = "RWRXU7+PSlC/THqf7tUqrCWT0rNnxIU3Z+bxy85CoSNkTzYQzOa+qMln";
const RELEASES: &str = "https://github.com/nbacheller/wrendns/releases";
const MAX_SUMS: u64 = 64 * 1024;
const MAX_BINARY: u64 = 128 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(300);

/// Which releases to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Channel {
    /// The newest tagged release.
    Stable,
    /// Built from every commit to main.
    Edge,
}

/// The channel `self-update` follows (REQ: OPS-904, ADR-1124 point 23). An explicit
/// `--channel` always wins; without one, the channel stamped into this build: an edge build
/// stays on edge, and a stable or dev build follows stable.
pub(crate) fn channel_for(explicit: Option<Channel>, build_channel: &str) -> Channel {
    explicit.unwrap_or(if build_channel == "edge" {
        Channel::Edge
    } else {
        Channel::Stable
    })
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Options {
    pub(crate) channel: Channel,
    /// Only report whether an update is available.
    pub(crate) check: bool,
    /// Run `systemctl restart wrendns` after updating.
    pub(crate) restart: bool,
    /// Where to download from (tests, mirrors); default: GitHub releases for the channel.
    pub(crate) base_url: Option<String>,
    /// The binary to replace (default: this one).
    pub(crate) exe: Option<PathBuf>,
    /// Put `wrendns.prev` back (under the helper's lock; during an open job, under its hash
    /// rule).
    pub(crate) rollback: bool,
    /// End an open job from the UI as committed, without running `wrendns.prev`.
    pub(crate) close_probation: bool,
    /// Where the helper's state and trust walk are (tests); default: the installed layout.
    #[cfg(unix)]
    pub(crate) paths: Option<crate::updatehelper::Paths>,
}

/// What happened.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    UpToDate,
    Available {
        sha256: String,
    },
    Updated {
        previous: PathBuf,
    },
    /// `restarted`: the unit was restarted (asked with `--restart`, or always during a job).
    RolledBack {
        restarted: bool,
    },
    ProbationClosed,
}

/// This build's release asset name.
pub(crate) fn asset_name() -> Option<&'static str> {
    if cfg!(target_arch = "x86_64") {
        Some("wrendns-x86_64-linux")
    } else if cfg!(target_arch = "aarch64") {
        Some("wrendns-aarch64-linux")
    } else if cfg!(target_arch = "arm") {
        Some("wrendns-armv7-linux")
    } else {
        None
    }
}

fn base_url(o: &Options) -> String {
    o.base_url.clone().unwrap_or_else(|| match o.channel {
        Channel::Stable => format!("{RELEASES}/latest/download"),
        Channel::Edge => format!("{RELEASES}/download/edge"),
    })
}

fn in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
}

/// Runs the update with the built-in release key.
pub(crate) fn run(o: &Options) -> Result<Outcome, String> {
    if o.exe.is_none() && in_container() {
        return Err("running in a container: update by pulling a newer image \
                    (ghcr.io/nbacheller/wrendns) instead"
            .into());
    }
    let asset = asset_name().ok_or("no release binaries for this architecture")?;
    let exe = match &o.exe {
        Some(p) => p.clone(),
        None => std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("cannot locate this binary: {e}"))?,
    };
    #[cfg(unix)]
    if o.rollback {
        let restarted = with_helper(o, &exe, |h| h.cli_rollback(o.restart))?;
        return Ok(Outcome::RolledBack { restarted });
    }
    #[cfg(unix)]
    if o.close_probation {
        #[allow(clippy::redundant_closure_for_method_calls)]
        with_helper(o, &exe, |h| h.cli_close_probation())?;
        return Ok(Outcome::ProbationClosed);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let outcome = rt.block_on(update(o, &exe, asset, RELEASE_KEY))?;
    if o.restart && matches!(outcome, Outcome::Updated { .. }) {
        restart_service()?;
    }
    Ok(outcome)
}

/// REQ: OPS-903 (design 4.6 step 0) — `systemctl restart wrendns`, by an absolute path.
#[cfg(unix)]
fn restart_service() -> Result<(), String> {
    use crate::updatehelper::Systemd as _;
    let sd = crate::updatehelper::Systemctl::find()
        .ok_or("updated, but systemctl was not found at /usr/bin/systemctl or /bin/systemctl")?;
    sd.restart("wrendns")
        .map_err(|e| format!("updated, but `systemctl restart wrendns` failed: {e}"))
}

#[cfg(not(unix))]
fn restart_service() -> Result<(), String> {
    Err("updated, but there is no systemd here".into())
}

/// Runs `f` on the update helper's core for the binary `exe`.
#[cfg(unix)]
fn with_helper<T>(
    o: &Options,
    exe: &Path,
    f: impl FnOnce(&crate::updatehelper::Helper<'_>) -> Result<T, crate::updatehelper::Refusal>,
) -> Result<T, String> {
    use crate::updatehelper as uh;
    let paths = if let Some(p) = &o.paths {
        p.clone()
    } else {
        if exe.file_name().and_then(|n| n.to_str()) != Some("wrendns") {
            return Err(format!(
                "{} is not named wrendns: self-update replaces $PREFIX/bin/wrendns",
                exe.display()
            ));
        }
        uh::Paths::installed(exe.parent().ok_or("binary has no parent directory")?)
    };
    let systemctl = uh::Systemctl::find();
    let systemd: &dyn uh::Systemd = match &systemctl {
        Some(s) => s,
        None => &uh::NoSystemd,
    };
    let h = uh::Helper {
        build: uh::Build::this(),
        paths,
        limits: uh::Limits::default(),
        systemd,
        clock: &uh::SystemClock,
        fetch: &uh::InProcess,
        test_run: &uh::DirectRun,
        in_container: o.exe.is_none() && uh::in_container(),
        #[cfg(test)]
        crash_after: std::cell::Cell::new(None),
    };
    f(&h).map_err(|r| r.sentence)
}

/// REQ: OPS-904 (T43.3; ADR-1124 point 9, design 7.1) — the helper's one-time step after
/// `self-update`: the new binary's `update-helper install` after a swap, this binary's own when
/// it is up to date. Nothing after `--check`, `--rollback` or `--close-probation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HelperStep {
    /// This binary's own `update-helper install`, in this process.
    Own(PathBuf),
    /// The binary now at this path (the new release) runs its `update-helper install`.
    New(PathBuf),
}

/// The step `outcome` calls for; none for `--check`, which only reports. `exe` is this binary's
/// path as [`this_exe`] found it **before** [`run`]: after a swap `/proc/self/exe` names a
/// deleted file and can no longer be resolved, so the path is taken first. After a swap the
/// new binary is found from the kept `wrendns.prev` beside it, which needs no `exe`; when up to
/// date a path that could not be found is an error the command prints, never a step skipped in
/// silence.
pub(crate) fn helper_step(
    o: &Options,
    outcome: &Outcome,
    exe: Result<&Path, &str>,
) -> Result<Option<HelperStep>, String> {
    if o.check {
        return Ok(None);
    }
    match outcome {
        Outcome::UpToDate => exe
            .map(|e| Some(HelperStep::Own(e.to_path_buf())))
            .map_err(str::to_owned),
        Outcome::Updated { previous } => {
            Ok(Some(HelperStep::New(previous.with_file_name("wrendns"))))
        }
        Outcome::Available { .. } | Outcome::RolledBack { .. } | Outcome::ProbationClosed => {
            Ok(None)
        }
    }
}

/// This binary's path, as `run` finds it; called before `run`, which may replace the file.
pub(crate) fn this_exe(o: &Options) -> Result<PathBuf, String> {
    match &o.exe {
        Some(p) => Ok(p.clone()),
        None => std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("cannot locate this binary: {e}")),
    }
}

/// REQ: OPS-904 — runs `step`: the new binary as its own process (`update-helper install`, its
/// output to this command's, an empty environment, at most 5 minutes), or this binary's own
/// install in this process. `Err` names why the helper was not installed.
#[cfg(unix)]
pub(crate) fn run_helper_step(o: &Options, step: &HelperStep) -> Result<String, String> {
    match step {
        HelperStep::Own(exe) => with_helper(o, exe, |h| {
            h.setup_install(&crate::updatehelper::setup::SystemAccounts)
        })
        .map(|r| crate::updatehelper::setup::install_text(&r)),
        HelperStep::New(exe) => {
            let mut child = scrubbed(exe)
                .args(["update-helper", "install"])
                .env_clear()
                .current_dir("/")
                .stdin(std::process::Stdio::null())
                .spawn()
                .map_err(|e| format!("{}: {e}", exe.display()))?;
            let status = crate::updatehelper::wait_helper(&mut child, HELPER_STEP_LIMIT)
                .ok_or("the new binary's update-helper install did not finish within 5 minutes")?
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(String::new())
            } else {
                Err(format!(
                    "the new binary's update-helper install exited with {status}"
                ))
            }
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn run_helper_step(_: &Options, _: &HelperStep) -> Result<String, String> {
    Err("the update helper runs only on Linux with systemd".into())
}

/// REQ: OPS-904 — the longest the new binary's `update-helper install` may take.
const HELPER_STEP_LIMIT: Duration = Duration::from_mins(5);

/// Verifies and installs the release binary for `asset` over `exe`.
pub(crate) async fn update(
    o: &Options,
    exe: &Path,
    asset: &str,
    key: &str,
) -> Result<Outcome, String> {
    let base = base_url(o);
    let client = Client::new(Arc::new(SystemResolver), &[])?;
    let sums = fetch(&client, &format!("{base}/SHA256SUMS"), MAX_SUMS).await?;
    let sig = fetch(&client, &format!("{base}/SHA256SUMS.minisig"), MAX_SUMS).await?;
    verify_signature(key, &sums, &sig)?;
    let want = expected_sha256(&sums, asset)?;
    let current = std::fs::read(exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
    if sha256_hex(&current) == want {
        return Ok(Outcome::UpToDate);
    }
    if o.check {
        return Ok(Outcome::Available { sha256: want });
    }
    precheck(o, exe)?;
    let new = fetch(&client, &format!("{base}/{asset}"), MAX_BINARY).await?;
    if sha256_hex(&new) != want {
        return Err(format!("{asset}: checksum mismatch, not installed"));
    }
    let previous = install(o, exe, &new, &want)?;
    Ok(Outcome::Updated { previous })
}

async fn fetch(client: &Client, url: &str, max: u64) -> Result<Vec<u8>, String> {
    match tokio::time::timeout(TIMEOUT, client.get(url, &Conditional::default(), max)).await {
        Err(_) => Err(format!("{url}: timed out")),
        Ok(Err(e)) => Err(format!("{url}: {}", e.message)),
        Ok(Ok(Response::Body { data, .. })) => Ok(data),
        Ok(Ok(Response::NotModified)) => Err(format!("{url}: unexpected 304")),
    }
}

/// Checks `sig` (a `.minisig` file) over `data` with the base64 public key `key`.
pub(crate) fn verify_signature(key: &str, data: &[u8], sig: &[u8]) -> Result<(), String> {
    let pk = minisign_verify::PublicKey::from_base64(key).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(sig).map_err(|_| "signature file is not text")?;
    let sig =
        minisign_verify::Signature::decode(text).map_err(|e| format!("bad signature file: {e}"))?;
    pk.verify(data, &sig, false)
        .map_err(|_| "the signature does not verify with the release key: not trusted".into())
}

/// The SHA-256 listed for `asset` (`sha256sum` format: `<hex>  <name>` or `<hex> *<name>`).
pub(crate) fn expected_sha256(sums: &[u8], asset: &str) -> Result<String, String> {
    let text = std::str::from_utf8(sums).map_err(|_| "SHA256SUMS is not text")?;
    text.lines()
        .filter_map(|l| l.split_once(char::is_whitespace))
        .find(|(_, name)| name.trim().trim_start_matches('*') == asset)
        .map(|(hex, _)| hex.to_ascii_lowercase())
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("SHA256SUMS has no entry for {asset}"))
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// REQ: OPS-004, OPS-903 — installs `new` (whose SHA-256 is `want`) over `exe` through the
/// update helper's shared steps. Returns the kept binary's path (`wrendns.prev`).
#[cfg(unix)]
fn install(o: &Options, exe: &Path, new: &[u8], want: &str) -> Result<PathBuf, String> {
    with_helper(o, exe, |h| h.cli_install(new, want))
}

/// REQ: OPS-004, OPS-903 — the lock, open-job and prefix checks before the binary is
/// downloaded, so a refusal costs no download.
#[cfg(unix)]
fn precheck(o: &Options, exe: &Path) -> Result<(), String> {
    #[allow(clippy::redundant_closure_for_method_calls)]
    with_helper(o, exe, |h| h.cli_precheck())
}

#[cfg(not(unix))]
fn precheck(_: &Options, _: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(not(unix))]
fn install(_: &Options, _: &Path, _: &[u8], _: &str) -> Result<PathBuf, String> {
    Err("self-update runs on Linux".into())
}

#[cfg(all(test, unix))]
fn set_executable(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
}

/// REQ: OPS-014, API-014 (ADR-903 §3) — a command that doesn't inherit the secrets keys, the
/// bootstrap admin's password, or an API token (`wrendns_config::NEVER_INHERITED`).
pub(crate) fn scrubbed(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    for v in wrendns_config::NEVER_INHERITED {
        c.env_remove(v);
    }
    c
}

#[cfg(test)]
#[path = "selfupdate_tests.rs"]
mod tests;
