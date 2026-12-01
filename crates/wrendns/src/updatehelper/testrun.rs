// SPDX-License-Identifier: AGPL-3.0-or-later
//! The test run of a staged binary (REQ: OPS-903, OPS-004; ADR-1124 point 6, design 4.6 step 3):
//! `<staged> --version` within a time limit, with an empty environment, `/` as working directory,
//! null standard input and error, in a process group of its own. A run that fails, or does not
//! finish in time, is `wont_run`; its output is only read to compare with the index. T43.2 runs
//! it as `wrendns-upd` and kills its whole group; [`DirectRun`] runs it as the caller.

use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

/// REQ: OPS-903 (ADR-1125 point 10) — the most of a test run's output read (a `--version`
/// line is far shorter).
const OUTPUT_MAX: u64 = 4096;

/// Runs `path --version` and returns what it printed.
pub(crate) trait TestRun {
    fn version(&self, path: &Path, limit: Duration) -> Result<String, String>;
}

/// The test run in a child of this process.
#[derive(Debug, Default)]
pub(crate) struct DirectRun;

impl TestRun for DirectRun {
    fn version(&self, path: &Path, limit: Duration) -> Result<String, String> {
        let spawn = || {
            crate::selfupdate::scrubbed(path)
                .arg("--version")
                .env_clear()
                .current_dir("/")
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
        };
        // A file just written can be busy for an instant while another thread's fork still
        // holds a copy of a write descriptor (ETXTBSY): try again a few times.
        let mut tries = 0;
        let mut child = loop {
            match spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                other => break other.map_err(|e| format!("does not start: {e}"))?,
            }
        };
        let mut stdout = child.stdout.take();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(s) = stdout.as_mut() {
                let _ = s.take(OUTPUT_MAX).read_to_end(&mut out);
            }
            let _ = tx.send(out);
        });
        let started = Instant::now();
        let late = || format!("did not finish within {} s", limit.as_secs());
        let status = super::systemd::wait_within(&mut child, limit)
            .ok_or_else(late)?
            .map_err(|e| e.to_string())?;
        // REQ: OPS-903 (ADR-1124 point 5) — the output too is waited for only within the
        // limit: a process the binary left behind holding the pipe cannot hang the caller.
        let out = rx
            .recv_timeout(limit.saturating_sub(started.elapsed()))
            .map_err(|_| late())?;
        if !status.success() {
            return Err(format!("exited with {status}"));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

/// REQ: OPS-903 (design 4.5) — the version and commit a `--version` line reports:
/// `wrendns <version> (commit <commit>, built ..., channel ..., <target>)`.
pub(crate) fn reported(output: &str) -> Option<(&str, &str)> {
    let line = output.lines().next()?;
    let rest = line.strip_prefix("wrendns ")?;
    let (version, rest) = rest.split_once(' ')?;
    let commit = rest.strip_prefix("(commit ")?.split([',', ')']).next()?;
    Some((version, commit))
}

/// REQ: OPS-904, OPS-004 (ADR-1125 point 30b) — the version and commit a binary root installed
/// itself (`self-update`, `install-binary`) reports, kept as the journal entry's "to" for
/// `update-helper status`: only when both are short and plain (a version of at most 40 of
/// `A-Z a-z 0-9 . + -`, a commit of at most 40 letters and digits), so its text reaches no
/// file or terminal as it is.
pub(crate) fn recorded(output: &str) -> Option<(String, String)> {
    let (v, c) = reported(output)?;
    let plain_version = !v.is_empty()
        && v.len() <= super::VERSION_MAX_LEN
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    let plain_commit =
        !c.is_empty() && c.len() <= 40 && c.bytes().all(|b| b.is_ascii_alphanumeric());
    (plain_version && plain_commit).then(|| (v.to_owned(), c.to_owned()))
}

/// The binary reports the index's version and commit (the binary stamps at most 12 characters
/// of the commit, so the shorter is a prefix of the longer, and at least 7 are compared).
pub(crate) fn matches(output: &str, version: &str, commit: &str) -> bool {
    reported(output).is_some_and(|(v, c)| {
        let n = c.len().min(commit.len());
        v == version && n >= 7 && c.as_bytes()[..n] == commit.as_bytes()[..n]
    })
}
