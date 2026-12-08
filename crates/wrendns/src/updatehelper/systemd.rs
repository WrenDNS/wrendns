// SPDX-License-Identifier: AGPL-3.0-or-later
//! systemd's own view, read as root (REQ: OPS-903; ADR-1124 points 3, 6 and 7): `systemctl
//! show`, `systemctl show-environment`, and the restart and timer start, by an absolute path
//! from a fixed list (design 4.6 step 0), never through `PATH`.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use super::{SYSTEMCTL_LIMIT, SYSTEMCTL_PATHS};

/// REQ: OPS-903 (ADR-1125 point 10) — the most output read from one `systemctl` call.
const OUTPUT_MAX: u64 = 256 * 1024;

/// What the helper asks systemd. Tests use a fake; [`Systemctl`] runs the real one.
pub(crate) trait Systemd {
    /// `systemctl show <unit> -p <prop>...`: each `Key=Value` line, in order (a property may
    /// repeat, as `EnvironmentFiles` does).
    fn show(&self, unit: &str, props: &[&str]) -> Result<Vec<(String, String)>, String>;
    /// `systemctl show-environment`: the manager's environment, one `KEY=VALUE` a line.
    fn show_environment(&self) -> Result<String, String>;
    fn restart(&self, unit: &str) -> Result<(), String>;
    fn start(&self, unit: &str) -> Result<(), String>;
    /// REQ: OPS-904 (T43.3, design 7.1) — `systemctl daemon-reload`, after root's
    /// `update-helper install` or `remove` wrote or removed the units.
    fn daemon_reload(&self) -> Result<(), String>;
    /// REQ: OPS-904 — `systemctl enable --now <units>` (`update-helper install`).
    fn enable_now(&self, units: &[&str]) -> Result<(), String>;
    /// REQ: OPS-904 — `systemctl disable --now <units>` (`update-helper remove`).
    fn disable_now(&self, units: &[&str]) -> Result<(), String>;
    /// REQ: OPS-904 (ADR-1125 point 16a) — `systemctl restart <units>`: a socket or timer whose
    /// unit file `update-helper install` changed takes the new text (`enable --now` does not
    /// restart a unit that is already active).
    fn restart_units(&self, units: &[&str]) -> Result<(), String>;
    /// REQ: OPS-904 (ADR-1125 point 17g) — `systemctl stop <units>` (`update-helper remove`,
    /// for a socket or the timer systemd still runs while its unit file is gone).
    fn stop_units(&self, units: &[&str]) -> Result<(), String>;
    /// REQ: OPS-903 (ADR-1125 point 30) — `systemctl reset-failed <unit>`, before the start of a
    /// socket systemd stopped for its trigger limit (`update-helper restart-sockets`).
    fn reset_failed(&self, unit: &str) -> Result<(), String>;
}

/// The real `systemctl`, at an absolute path.
#[derive(Debug, Clone)]
pub(crate) struct Systemctl {
    pub(crate) path: PathBuf,
    /// The longest one call may take (`SYSTEMCTL_LIMIT`; tests shorten it).
    pub(crate) limit: Duration,
}

impl Systemctl {
    /// The first of the fixed paths that exists.
    pub(crate) fn find() -> Option<Self> {
        Self::find_in(&SYSTEMCTL_PATHS.map(Path::new))
    }
    pub(crate) fn find_in(paths: &[&Path]) -> Option<Self> {
        paths
            .iter()
            .find(|p| p.is_absolute() && p.is_file())
            .map(|p| Self {
                path: p.to_path_buf(),
                limit: SYSTEMCTL_LIMIT,
            })
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut child = crate::selfupdate::scrubbed(&self.path)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("SYSTEMD_PAGER", "")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        // The output is read to its end on a thread (what passes the bound is dropped, so a
        // long output never blocks the child on a full pipe), and the call has a time limit.
        let stdout = child.stdout.take();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(mut s) = stdout {
                let kept = (&mut s).take(OUTPUT_MAX).read_to_end(&mut out);
                let rest = std::io::copy(&mut s, &mut std::io::sink());
                let _ = tx.send(kept.and(rest).map(|_| out));
            } else {
                let _ = tx.send(Ok(out));
            }
        });
        let what = format!("systemctl {}", args.join(" "));
        let status = wait_within(&mut child, self.limit)
            .ok_or_else(|| format!("{what} did not finish within {} s", self.limit.as_secs()))?
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("{what} exited with {status}"));
        }
        let out = rx
            .recv_timeout(OUTPUT_WAIT)
            .map_err(|_| format!("{what}'s output did not end"))?
            .map_err(|e| e.to_string())?;
        String::from_utf8(out).map_err(|_| "systemctl wrote something that is not UTF-8".into())
    }
}

/// REQ: OPS-903 (ADR-1125 point 10) — how long the output may stay open after `systemctl`
/// exited (a process it left holding the pipe cannot hold the helper).
const OUTPUT_WAIT: Duration = Duration::from_secs(5);

/// Waits for `child` at most `limit`; past it the child is killed and `None` returned.
pub(crate) fn wait_within(
    child: &mut std::process::Child,
    limit: Duration,
) -> Option<std::io::Result<std::process::ExitStatus>> {
    wait_within_with(child, limit, |c| {
        let _ = c.kill();
    })
}

/// [`wait_within`], with `kill` doing the kill past the limit (a child's whole process group,
/// `child.rs`).
pub(crate) fn wait_within_with(
    child: &mut std::process::Child,
    limit: Duration,
    kill: impl FnOnce(&mut std::process::Child),
) -> Option<std::io::Result<std::process::ExitStatus>> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(Ok(status)),
            Ok(None) if started.elapsed() >= limit => {
                kill(child);
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Some(Err(e)),
        }
    }
}

/// Splits `systemctl show` output into its `Key=Value` lines.
pub(crate) fn parse_show(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

impl Systemd for Systemctl {
    fn show(&self, unit: &str, props: &[&str]) -> Result<Vec<(String, String)>, String> {
        let mut args = vec!["show", unit, "--no-pager"];
        for p in props {
            args.push("-p");
            args.push(p);
        }
        self.run(&args).map(|t| parse_show(&t))
    }
    fn show_environment(&self) -> Result<String, String> {
        self.run(&["show-environment"])
    }
    fn restart(&self, unit: &str) -> Result<(), String> {
        self.run(&["restart", unit]).map(drop)
    }
    fn start(&self, unit: &str) -> Result<(), String> {
        self.run(&["start", unit]).map(drop)
    }
    fn daemon_reload(&self) -> Result<(), String> {
        self.run(&["daemon-reload"]).map(drop)
    }
    fn enable_now(&self, units: &[&str]) -> Result<(), String> {
        let mut args = vec!["enable", "--now"];
        args.extend_from_slice(units);
        self.run(&args).map(drop)
    }
    fn disable_now(&self, units: &[&str]) -> Result<(), String> {
        let mut args = vec!["disable", "--now"];
        args.extend_from_slice(units);
        self.run(&args).map(drop)
    }
    fn restart_units(&self, units: &[&str]) -> Result<(), String> {
        let mut args = vec!["restart"];
        args.extend_from_slice(units);
        self.run(&args).map(drop)
    }
    fn stop_units(&self, units: &[&str]) -> Result<(), String> {
        let mut args = vec!["stop"];
        args.extend_from_slice(units);
        self.run(&args).map(drop)
    }
    fn reset_failed(&self, unit: &str) -> Result<(), String> {
        self.run(&["reset-failed", unit]).map(drop)
    }
}

/// A host with no `systemctl` at the fixed paths: every call fails.
#[derive(Debug, Default)]
pub(crate) struct NoSystemd;

impl Systemd for NoSystemd {
    fn show(&self, _: &str, _: &[&str]) -> Result<Vec<(String, String)>, String> {
        Err("systemctl not found".into())
    }
    fn show_environment(&self) -> Result<String, String> {
        Err("systemctl not found".into())
    }
    fn restart(&self, _: &str) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn start(&self, _: &str) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn daemon_reload(&self) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn enable_now(&self, _: &[&str]) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn disable_now(&self, _: &[&str]) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn restart_units(&self, _: &[&str]) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn stop_units(&self, _: &[&str]) -> Result<(), String> {
        Err("systemctl not found".into())
    }
    fn reset_failed(&self, _: &str) -> Result<(), String> {
        Err("systemctl not found".into())
    }
}

/// The unit's run state as the start check and the judgment read it (design 4.6, 4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnitState {
    pub(crate) active: String,
    pub(crate) nrestarts: u64,
    pub(crate) start_mono: u64,
    pub(crate) main_pid: u32,
}

/// The properties [`unit_state`] reads.
pub(crate) const STATE_PROPS: [&str; 4] = [
    "ActiveState",
    "NRestarts",
    "ExecMainStartTimestampMonotonic",
    "MainPID",
];

/// REQ: OPS-903 (ADR-1125 point 10) — the unit's main process as `(MainPID, start time)`,
/// read just before the helper's restart: a later view with the same pair shows the restart did
/// not happen.
pub(crate) fn main_process(sd: &dyn Systemd, unit: &str) -> Result<(u32, u64), String> {
    let props = sd.show(unit, &["MainPID", "ExecMainStartTimestampMonotonic"])?;
    let num = |k: &str| -> Result<u64, String> {
        props
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .ok_or_else(|| format!("systemctl show gave no {k}"))?
            .1
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("systemctl show: {k} is not a number"))
    };
    let pid = u32::try_from(num("MainPID")?).map_err(|_| "MainPID is out of range")?;
    Ok((pid, num("ExecMainStartTimestampMonotonic")?))
}

/// Reads `wrendns.service`'s state; a value that does not parse is an error.
pub(crate) fn unit_state(sd: &dyn Systemd, unit: &str) -> Result<UnitState, String> {
    let props = sd.show(unit, &STATE_PROPS)?;
    let get = |k: &str| {
        props
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_owned())
            .ok_or_else(|| format!("systemctl show gave no {k}"))
    };
    let num = |k: &str| -> Result<u64, String> {
        get(k)?
            .parse::<u64>()
            .map_err(|_| format!("systemctl show: {k} is not a number"))
    };
    Ok(UnitState {
        active: get("ActiveState")?,
        nrestarts: num("NRestarts")?,
        start_mono: num("ExecMainStartTimestampMonotonic")?,
        main_pid: u32::try_from(num("MainPID")?).map_err(|_| "MainPID is out of range")?,
    })
}
