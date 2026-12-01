// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one-time step (REQ: OPS-904, OPS-004, OPS-903; T43.3, ADR-1124 points 6 and 9, design
//! 4.6 "install.sh under the lock" and 7.1): root's `wrendns update-helper install`, `remove`,
//! `status`, `disable`, `enable` and `install-binary`, each in its own process, never through a
//! socket, under the helper's lock (`status` changes no file and takes the lock only to read
//! a settled state).
//!
//! `install` refuses a container or a host with no `wrendns.service` (`not_native`), a unit that
//! runs another binary or as another user, or whose command line it cannot read
//! (`unit_mismatch`, `config_untrusted`), a prefix a unit cannot carry (`unsafe_prefix`), all
//! before the state directory is made or settled; then, under the lock, an open job (`busy`:
//! units are never written under a job), a prefix root does not hold alone (`unsafe_prefix`),
//! and an existing `wrendns-upd` that fails the checks of design 4.9 (`unsafe_user`); only then
//! does it write anything: the user when it is missing, the six embedded units with the prefix,
//! `daemon-reload`, `enable --now` of the two sockets and the timer, a restart of those whose
//! unit file changed, the units version, and `status.json`. It prints the configuration files
//! the helper reads. `wrendns.old` is removed once `wrendns.prev` exists.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tracing::warn;

use super::install::{EXE, OLD, PREV, hash_of};
use super::sockets::RESTART_TIMER;
use super::state::{Job, JobState, Origin, Phase, State};
use super::systemd::wait_within;
use super::trust::Dir;
use super::units::render;
use super::users::{NODE_USER, UPD_USER, check_upd};
use super::{ASSET_MAX, Code, Helper, RECOVER_TIMER, Refusal};

/// REQ: OPS-904 (design 7.1) — what `update-helper install` enables and `remove` disables.
pub(crate) const ENABLED: [&str; 3] = [
    "wrendns-update.socket",
    "wrendns-update-job.socket",
    RECOVER_TIMER,
];

/// REQ: OPS-904 (T43.3) — `update-helper status`'s exit status when a job is open: `install.sh`
/// stops on it (design 4.6).
pub(crate) const EXIT_JOB_OPEN: u8 = 3;
/// REQ: OPS-904 (ADR-1125 point 16d) — `update-helper status`'s exit status when another update
/// action holds the lock now (a node's download, a `self-update`): `install.sh` waits and asks
/// again instead of stopping with the probation message.
pub(crate) const EXIT_BUSY: u8 = 4;
/// REQ: OPS-904 (ADR-1125 point 17c) — `update-helper status`'s exit status when a job is open
/// that a process which stopped left (no one holds the lock, nothing runs it): `install.sh`
/// stops with the remedy for it, not with the probation message.
pub(crate) const EXIT_STALE: u8 = 5;
/// REQ: OPS-903, OPS-904 (ADR-1125 point 30) — `update-helper status`'s exit status when the units
/// are installed and a socket is not listening (stopped, or failed, with its state and `Result`
/// printed), and no job is open: the node's connections do not reach the helper. The lowest of
/// the codes: a held lock (4), a job a stopped process left (5) and an open job (3) come first.
/// `install.sh` goes on (its `update-helper install` starts the sockets again).
pub(crate) const EXIT_SOCKET_DOWN: u8 = 6;
/// The remedy `status` and `install.sh` name for such a job: a root command that takes the lock
/// and settles what a stopped process left before anything else (point 11), with none of
/// `update-helper install`'s checks before the lock.
pub(crate) const STALE_REMEDY: &str = "the process that ran this job has stopped: run sudo wrendns self-update --close-probation, which settles it first (undone, closed, or handed to the recovery unit) and then says what is left, then run this again";
/// The most of a unit file read to compare it with the embedded one.
const UNIT_FILE_MAX: u64 = 64 * 1024;

/// Where the account tools may be, never found through `PATH` (design 4.6 step 0's rule).
const USERADD: [&str; 2] = ["/usr/sbin/useradd", "/sbin/useradd"];
const BUSYBOX_ADDUSER: [&str; 2] = ["/usr/sbin/adduser", "/sbin/adduser"];
const BUSYBOX_ADDGROUP: [&str; 2] = ["/usr/sbin/addgroup", "/sbin/addgroup"];
/// A shell that allows no login (design 4.9), the first that exists.
const NO_LOGIN: [&str; 4] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/usr/bin/false",
    "/bin/false",
];
/// A home that does not exist, so the user can write none (design 4.9).
const NO_HOME: &str = "/nonexistent";
/// REQ: OPS-904 — the longest an account tool may run.
const ACCOUNT_TOOL_LIMIT: Duration = Duration::from_secs(60);

/// Creates the system user `wrendns-upd` (its own group, no home, no login shell). Tests use a
/// fake; [`SystemAccounts`] runs the system's tools at fixed paths.
pub(crate) trait AddUser {
    fn add_update_user(&self) -> Result<(), String>;
}

/// The system's `useradd` (or busybox's `addgroup` and `adduser` where there is none).
#[derive(Debug, Default)]
pub(crate) struct SystemAccounts;

fn first_of(paths: &[&'static str]) -> Option<&'static str> {
    paths.iter().copied().find(|p| Path::new(p).is_file())
}

/// Runs an account tool with an empty environment and a time limit; its error output, bounded,
/// is the error.
fn run_tool(program: &str, args: &[&str]) -> Result<(), String> {
    let mut child = crate::selfupdate::scrubbed(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let stderr = child.stderr.take();
    let status = wait_within(&mut child, ACCOUNT_TOOL_LIMIT)
        .ok_or_else(|| format!("{program} did not finish within a minute"))?
        .map_err(|e| e.to_string())?;
    if status.success() {
        return Ok(());
    }
    let mut msg = String::new();
    if let Some(s) = stderr {
        let _ = s.take(300).read_to_string(&mut msg);
    }
    Err(format!("{program} exited with {status}: {}", msg.trim()))
}

impl AddUser for SystemAccounts {
    fn add_update_user(&self) -> Result<(), String> {
        let shell = first_of(&NO_LOGIN).ok_or("no nologin or false shell was found")?;
        if let Some(useradd) = first_of(&USERADD) {
            return run_tool(
                useradd,
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--home-dir",
                    NO_HOME,
                    "--shell",
                    shell,
                    "--comment",
                    "WrenDNS update helper",
                    UPD_USER,
                ],
            );
        }
        // Busybox (Alpine): the group first, then the user in it.
        let (Some(addgroup), Some(adduser)) =
            (first_of(&BUSYBOX_ADDGROUP), first_of(&BUSYBOX_ADDUSER))
        else {
            return Err("neither useradd nor adduser was found".into());
        };
        run_tool(addgroup, &["-S", UPD_USER])?;
        run_tool(
            adduser,
            &[
                "-S",
                "-D",
                "-H",
                "-h",
                NO_HOME,
                "-s",
                shell,
                "-G",
                UPD_USER,
                "-g",
                "WrenDNS update helper",
                UPD_USER,
            ],
        )
    }
}

/// What `update-helper install` did, for the person who ran it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetupReport {
    /// The configuration files the helper reads, in order (`None` when they cannot be worked
    /// out; the reason is in `notes`).
    pub(crate) files: Option<Vec<PathBuf>>,
    /// The user `wrendns-upd` was created now.
    pub(crate) user_created: bool,
    /// The units version written and recorded.
    pub(crate) units: u32,
    /// Warnings: a configuration the helper cannot trust (installs are refused until it is
    /// fixed), a configuration path that is not the default.
    pub(crate) notes: Vec<String>,
}

/// What `update-helper install-binary` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BinaryOutcome {
    /// The file is the binary already installed: nothing changed.
    Unchanged,
    /// Swapped in; the previous binary is kept at this path.
    Replaced(PathBuf),
}

/// What `update-helper status` prints, and whether a job is open.
// Each flag is one of the status's documented exit statuses, read in a fixed order (`run_root`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusText {
    pub(crate) text: String,
    /// A job is open: `install.sh` stops.
    pub(crate) job_open: bool,
    /// Another update action holds the lock now: `install.sh` waits.
    pub(crate) busy: bool,
    /// The open job was left by a process that stopped: `install.sh` names the remedy.
    pub(crate) stale: bool,
    /// REQ: OPS-903 (ADR-1125 point 30) — a socket of installed units is stopped or failed.
    pub(crate) socket_down: bool,
}

/// What a unit file holds now: `None` when there is none; one that cannot be read reads as
/// empty, so it counts as changed.
fn unit_text(dir: &Dir, name: &str) -> Option<Vec<u8>> {
    match dir.open_read(name) {
        Ok(None) => None,
        Ok(Some(f)) => {
            let mut v = Vec::new();
            if f.take(UNIT_FILE_MAX).read_to_end(&mut v).is_err() {
                v.clear();
            }
            Some(v)
        }
        Err(_) => Some(Vec::new()),
    }
}

/// A `systemctl` call of root's commands that failed (`systemd_failed`, ADR-1125 point 16a).
fn systemd_failed(what: &str, e: &str) -> Refusal {
    Refusal::new(Code::SystemdFailed, format!("{what}: {e}"))
}

/// REQ: OPS-904 — a prefix the units can name as it is: only `A-Z a-z 0-9 / . _ -`, so no
/// space, `%` specifier, `$` variable, quote or line break reaches a unit file.
fn plain_prefix(p: &Path) -> bool {
    p.to_str().is_some_and(|s| {
        s.starts_with('/')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    })
}

impl Helper<'_> {
    /// REQ: OPS-904 — these commands are root's (the owner the trust walks expect).
    fn require_root(&self, what: &str) -> Result<(), Refusal> {
        if rustix::process::geteuid().as_raw() == self.paths.owner {
            return Ok(());
        }
        Err(Refusal::new(
            Code::StateUnwritable,
            format!("run it as root: sudo wrendns update-helper {what}"),
        ))
    }

    /// The open job (or a marker) refuses: units, the binary and the helper itself are never
    /// changed under a job.
    fn refuse_open_job(st: &State, what: &str) -> Result<(), Refusal> {
        if st.journal()?.open_job().is_some() || st.swapped() {
            return Err(Refusal::new(
                Code::Busy,
                format!(
                    "an update job is open on this node, so {what} waits: run 'sudo wrendns update-helper status', then 'sudo wrendns self-update --close-probation' to keep the release or '--rollback' to go back"
                ),
            ));
        }
        Ok(())
    }

    /// `$PREFIX` (the directory above `$PREFIX/bin`), checked for the units.
    fn unit_prefix(&self) -> Result<PathBuf, Refusal> {
        let bad = |why: String| Refusal::new(Code::UnsafePrefix, why);
        if self.paths.bin.file_name().and_then(|n| n.to_str()) != Some("bin") {
            return Err(bad(format!(
                "{} is not a directory named bin: the units name $PREFIX/bin/wrendns",
                self.paths.bin.display()
            )));
        }
        let prefix = self
            .paths
            .bin
            .parent()
            .ok_or_else(|| bad("the binary's directory has no parent".into()))?;
        if !plain_prefix(prefix) {
            return Err(bad(format!(
                "the prefix {} holds a character a unit file cannot carry as it is",
                prefix.display()
            )));
        }
        Ok(prefix.to_path_buf())
    }

    /// REQ: OPS-904 (design 4.9, 7.1) — `wrendns-upd` created when it is missing, then checked:
    /// an account that fails the checks is never used (`unsafe_user`). The node's user must exist
    /// first.
    fn ensure_update_user(&self, add: &dyn AddUser) -> Result<bool, Refusal> {
        let unsafe_user = |why: String| Refusal::new(Code::UnsafeUser, why);
        let users = super::users::read(&self.paths).map_err(unsafe_user)?;
        users.node_uid().map_err(|e| {
            unsafe_user(format!("{e}: install WrenDNS first ({NODE_USER} runs it)"))
        })?;
        let mut created = false;
        if !users.passwd.iter().any(|p| p.name == UPD_USER) {
            add.add_update_user().map_err(|e| {
                unsafe_user(format!("the user {UPD_USER} could not be created: {e}"))
            })?;
            created = true;
        }
        let users = super::users::read(&self.paths).map_err(unsafe_user)?;
        check_upd(&users, &self.paths.trust_root).map_err(|why| {
            // An account this run made stays on the system (the helper runs no `userdel`): the
            // sentence says so (ADR-1125 point 16a).
            unsafe_user(if created {
                format!(
                    "{why}: the helper does not use it; this command created {UPD_USER} with the system's tool just now, so remove it (userdel {UPD_USER}), fix what made it so and run this again"
                )
            } else {
                format!(
                    "{why}: the helper does not use it; remove or fix the account and run this again"
                )
            })
        })?;
        Ok(created)
    }

    /// REQ: OPS-904, OPS-903 (T43.3; ADR-1124 points 6 and 9; design 7.1) — `update-helper
    /// install`: the checks that need no state before the state directory is made or settled,
    /// the others under the lock, every refusal before a unit, the user or the units version is
    /// written; then the user, the units, systemd and the units version.
    pub(crate) fn setup_install(&self, add: &dyn AddUser) -> Result<SetupReport, Refusal> {
        self.require_root("install")?;
        if self.in_container {
            return Err(Refusal::new(
                Code::NotNative,
                "this binary runs in a container: the update helper is for native installs",
            ));
        }
        let props = self.unit_props()?;
        self.unit_exec(&props)?;
        let prefix = self.unit_prefix()?;
        let units_dir = super::trust::open_dir(
            &self.paths.trust_root,
            self.paths.owner,
            &self.paths.units_dir,
        )
        .map_err(|e| Refusal::new(Code::StateUnwritable, format!("the units directory: {e}")))?
        .ok_or_else(|| {
            Refusal::new(
                Code::NotNative,
                format!("{} does not exist", self.paths.units_dir.display()),
            )
        })?;
        let (st, _lock) = self.cli_state()?;
        Self::refuse_open_job(&st, "the helper's units are not written")?;
        let bin = self.check_prefix()?;
        self.check_running_image(&bin)?;
        let user_created = self.ensure_update_user(add)?;

        // The files the helper will read, and what it cannot trust (installs are refused until
        // that is fixed; the units are still written, so status and the job verbs work).
        let mut notes = Vec::new();
        let inputs = self.inputs(&st, &props);
        let files = match &inputs {
            Ok(i) => {
                if i.files != [self.paths.default_config.clone()] {
                    notes.push(format!(
                        "wrendns.service does not read only {}: the helper reads the same files it does",
                        self.paths.default_config.display()
                    ));
                }
                Some(i.files.clone())
            }
            Err(r) => {
                notes.push(format!(
                    "updates from the web UI will be refused ({}) until this is fixed: {}",
                    r.code.as_str(),
                    r.sentence
                ));
                None
            }
        };

        let io = |e: std::io::Error| {
            Refusal::new(
                Code::StateUnwritable,
                format!("a unit file was not written: {e}"),
            )
        };
        // A socket or the timer already running keeps the unit text it was started with until
        // it is restarted (`enable --now` starts only what is not running): each one whose file
        // this run changed, or each that was there while the recorded version is not this
        // binary's (a run that wrote the files and failed before its restart), is restarted.
        let stale = st.units() != self.build.units;
        // REQ: OPS-904 (ADR-1125 point 17b) — the version is cleared before any file is
        // written, so a run that changes a file and then fails leaves the next run `stale`:
        // the files then equal the embedded text, and only the version still says that a
        // running socket or timer may keep the old one. Installs stay refused
        // (`units_outdated`) until a run succeeds, as the failure's sentence says.
        st.record_units(0)?;
        let mut restart: Vec<&str> = Vec::new();
        for (name, text) in render(&prefix) {
            let before = unit_text(&units_dir, name);
            let changed = before.as_deref().is_some_and(|b| b != text.as_bytes());
            if ENABLED.contains(&name) && before.is_some() && (changed || stale) {
                restart.push(name);
            }
            units_dir
                .write_atomic(name, text.as_bytes(), 0o644)
                .map_err(io)?;
        }
        let failed = |what: &str, e: String| {
            systemd_failed(
                &format!(
                    "systemctl {what} failed (the unit files are written, the units version is not recorded, so installs stay refused until this runs again)"
                ),
                &e,
            )
        };
        self.systemd
            .daemon_reload()
            .map_err(|e| failed("daemon-reload", e))?;
        self.systemd
            .enable_now(&ENABLED)
            .map_err(|e| failed("enable --now", e))?;
        if !restart.is_empty() {
            self.systemd
                .restart_units(&restart)
                .map_err(|e| failed("restart", e))?;
        }
        // Recorded once the units run with the text written, so a version on disk means units
        // systemd took.
        st.record_units(self.build.units)?;
        // REQ: OPS-004 (ADR-1124 point 21) — `wrendns.prev` replaces `wrendns.old`.
        if bin.exists(PREV)
            && let Err(e) = bin.unlink(OLD)
        {
            warn!("wrendns.old was not removed: {e}");
        }
        self.publish(&st, None, None, inputs.as_ref().ok(), None);
        Ok(SetupReport {
            files,
            user_created,
            units: self.build.units,
            notes,
        })
    }

    /// REQ: OPS-904 (design 7.1) — `update-helper remove`: refused while a job is open; the two
    /// sockets and the timer stopped and disabled (a failure there removes nothing), the six
    /// units removed, the units version cleared (a failed `daemon-reload` after that is still an
    /// error). The user, the state and the kept binaries stay (`install.sh --uninstall` removes
    /// them).
    pub(crate) fn setup_remove(&self) -> Result<(), Refusal> {
        self.require_root("remove")?;
        let (st, _lock) = self.cli_state()?;
        Self::refuse_open_job(&st, "the helper is not removed")?;
        let units_dir = super::trust::open_dir(
            &self.paths.trust_root,
            self.paths.owner,
            &self.paths.units_dir,
        )
        .map_err(|e| Refusal::new(Code::StateUnwritable, format!("the units directory: {e}")))?;
        // Only the units whose files are there are disabled (systemctl refuses a unit it does
        // not know, so a second remove still succeeds); a failure removes nothing, so the
        // sockets never stay active with their unit files gone.
        // REQ: OPS-903 (ADR-1125 point 30) — the restart timer is stopped first, so a socket that
        // failed before or during the remove is not started again behind it. It is never enabled:
        // a timer whose file is there is stopped (a stop of an inactive unit succeeds), one whose
        // file is gone only when systemd still runs it.
        let timer_file = units_dir.as_ref().is_some_and(|d| d.exists(RESTART_TIMER));
        let timer_running = timer_file
            || {
                let view = self.systemd.show(RESTART_TIMER, &["ActiveState"]).map_err(|e| {
                systemd_failed(
                    &format!(
                        "systemctl show {RESTART_TIMER} failed, so nothing was removed (it may still run)"
                    ),
                    &e,
                )
            })?;
                !view
                    .iter()
                    .any(|(k, v)| k == "ActiveState" && matches!(v.as_str(), "inactive" | "failed"))
            };
        if timer_running {
            self.systemd.stop_units(&[RESTART_TIMER]).map_err(|e| {
                systemd_failed(
                    &format!("systemctl stop {RESTART_TIMER} failed, so nothing was removed"),
                    &e,
                )
            })?;
        }
        let present: Vec<&str> = ENABLED
            .iter()
            .copied()
            .filter(|u| units_dir.as_ref().is_some_and(|d| d.exists(u)))
            .collect();
        // REQ: OPS-904 (ADR-1125 point 17g) — one whose file is gone is asked of systemd, which
        // may still run it (a file deleted by hand, an earlier remove stopped part-way): one
        // that is not `inactive` or `failed` is stopped, so no root socket stays listening.
        let mut running: Vec<&str> = Vec::new();
        for unit in ENABLED.iter().copied().filter(|u| !present.contains(u)) {
            let view = self.systemd.show(unit, &["ActiveState"]).map_err(|e| {
                systemd_failed(
                    &format!(
                        "systemctl show {unit} failed, so nothing was removed (it may still run)"
                    ),
                    &e,
                )
            })?;
            let active = view
                .iter()
                .find(|(k, _)| k == "ActiveState")
                .map(|(_, v)| v.as_str());
            if !matches!(active, Some("inactive" | "failed")) {
                running.push(unit);
            }
        }
        // The units whose files are gone are stopped first: when that fails nothing was
        // disabled or removed, so "nothing was removed" is true.
        if !running.is_empty() {
            self.systemd.stop_units(&running).map_err(|e| {
                systemd_failed(
                    "systemctl stop failed for a socket or the timer whose unit file is gone, so nothing was removed (it may still run)",
                    &e,
                )
            })?;
        }
        if !present.is_empty() {
            self.systemd.disable_now(&present).map_err(|e| {
                systemd_failed(
                    "systemctl disable --now failed, so nothing was removed (the sockets and the timer may still run)",
                    &e,
                )
            })?;
        }
        if let Some(dir) = units_dir {
            for (name, _) in super::units::UNITS {
                dir.unlink(name).map_err(|e| {
                    Refusal::new(
                        Code::StateUnwritable,
                        format!("{name} was not removed: {e}"),
                    )
                })?;
            }
            dir.sync()
                .map_err(|e| Refusal::new(Code::StateUnwritable, e.to_string()))?;
        }
        let reload = self.systemd.daemon_reload();
        st.record_units(0)?;
        self.publish(&st, None, None, None, None);
        reload.map_err(|e| {
            systemd_failed(
                "the unit files are removed, but systemctl daemon-reload failed (run sudo systemctl daemon-reload)",
                &e,
            )
        })
    }

    /// REQ: OPS-904, OPS-903 (design 4.1, 4.3; ADR-1125 point 16e) — `update-helper disable`
    /// (`off`) and `enable`: the root-only marker set or removed **without** the helper's lock
    /// (one atomic create or unlink in root's directory, which every reader reads live), so an
    /// action holding the lock (a node's download, up to 10 minutes) never keeps root from the
    /// switch. `status.json` is written now when the lock is free: `Ok(false)` when it is held
    /// (the holder writes the file, marker included, when it next publishes). It refuses
    /// installs only; a job open carries on.
    pub(crate) fn setup_switch(&self, off: bool) -> Result<bool, Refusal> {
        self.require_root(if off { "disable" } else { "enable" })?;
        let st = self.allocated_state()?;
        st.set_marker(off)?;
        match st.lock(Duration::ZERO) {
            Ok(_lock) => {
                self.publish(&st, None, None, None, None);
                Ok(true)
            }
            Err(r) if r.code == Code::Busy => Ok(false),
            // REQ: OPS-904 (ADR-1125 point 17e) — a lock file that cannot be opened is not
            // "another action is running": the marker is set or removed, and the error says so.
            Err(r) => Err(Refusal::new(
                r.code,
                format!(
                    "the root marker is {}, but status.json was not written: {}",
                    if off { "set" } else { "removed" },
                    r.sentence
                ),
            )),
        }
    }

    /// REQ: OPS-904, OPS-004 (design 4.6 "install.sh under the lock") — `update-helper
    /// install-binary <file>`: `install.sh` replaces the binary through the shared module, after
    /// its own signature and hash checks, as `self-update` does (a `cli` journal entry, no
    /// marker left, `wrendns.prev` kept). The same binary changes nothing.
    pub(crate) fn install_binary(&self, file: &Path) -> Result<BinaryOutcome, Refusal> {
        use std::os::unix::fs::OpenOptionsExt as _;
        self.require_root("install-binary")?;
        let bad = |why: String| Refusal::new(Code::BadRequest, why);
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(file)
            .map_err(|e| bad(format!("{}: {e}", file.display())))?;
        let meta = f.metadata().map_err(|e| bad(e.to_string()))?;
        if !meta.is_file() {
            return Err(bad(format!("{} is not a file", file.display())));
        }
        if meta.len() > ASSET_MAX {
            return Err(Refusal::new(
                Code::TooLarge,
                format!("{} is larger than 128 MiB", file.display()),
            ));
        }
        let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        f.take(ASSET_MAX + 1)
            .read_to_end(&mut data)
            .map_err(|e| bad(format!("{}: {e}", file.display())))?;
        let want = super::sha256_hex(&data);
        if let Ok(bin) = self.bin_dir()
            && hash_of(&bin, EXE).as_deref() == Some(want.as_str())
        {
            // Still refused while a job is open, so install.sh never reads "unchanged" then.
            let (st, _lock) = self.cli_state()?;
            Self::refuse_open_job(&st, "the binary is not replaced")?;
            return Ok(BinaryOutcome::Unchanged);
        }
        self.cli_install(&data, &want).map(BinaryOutcome::Replaced)
    }

    /// REQ: OPS-904 (design 7.1; T43.3 AC 6) — `update-helper status`: the state, the units
    /// version, the off switches, the configuration files and the last job. It changes no file;
    /// it takes the lock to read a settled state, and an action that holds it reads as a job in
    /// progress.
    pub(crate) fn setup_status(&self) -> Result<StatusText, Refusal> {
        use std::fmt::Write as _;
        self.require_root("status")?;
        let mut out = String::new();
        match super::trust::open_dir(&self.paths.trust_root, self.paths.owner, &self.paths.state) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Ok(StatusText {
                    text: format!(
                        "update helper: not installed (no {}); run sudo wrendns update-helper install\n",
                        self.paths.state.display()
                    ),
                    job_open: false,
                    busy: false,
                    stale: false,
                    socket_down: false,
                });
            }
            Err(e) => {
                return Err(Refusal::new(
                    Code::StateUnwritable,
                    format!("the helper's state cannot be trusted: {e}"),
                ));
            }
        }
        let st = State::open(&self.paths)?;
        // REQ: OPS-904 (ADR-1125 point 17e) — only a held lock reads as another action running;
        // a lock that cannot be opened is returned (exit 1), not shown as exit 4.
        let lock = match st.lock(self.limits.lock_wait) {
            Ok(lock) => Some(lock),
            Err(r) if r.code == Code::Busy => None,
            Err(r) => return Err(r),
        };
        let busy = lock.is_none();
        let report = self.status()?;
        let journal = st.journal()?;
        let open = journal.open_job().is_some() || st.swapped();
        // With the lock held here nothing else runs: a job left in its download, or a `cli`
        // entry left open, was left by a process that stopped, and the next root command that
        // takes the lock settles it (point 11); `status` itself changes no file.
        // REQ: OPS-904 (ADR-1125 point 17c) — a helper job in its swap with no job marker is
        // one too: nothing runs it (the recovery units' condition is the marker), and the next
        // lock holder settles it (`settle_dead`).
        let stale = !busy
            && journal.open_job().is_some_and(|j| {
                j.origin == Origin::Cli
                    || matches!(j.state, JobState::Downloading | JobState::Verifying)
                    || (j.state == JobState::Installing
                        && j.phase == Phase::Install
                        && !st.swapped())
            });
        let installed = report.units;
        let _ = writeln!(
            out,
            "update helper: {}",
            if installed == 0 {
                "units not installed (sudo wrendns update-helper install)".to_owned()
            } else if installed < self.build.units {
                format!(
                    "units version {installed}, older than this binary's {} (sudo wrendns update-helper install)",
                    self.build.units
                )
            } else {
                format!("units version {installed} installed")
            }
        );
        let socket_down = installed != 0 && self.status_sockets(&st, &mut out);
        let _ = writeln!(
            out,
            "binary: wrendns {} ({})",
            self.build.version, self.build.channel
        );
        if busy {
            let _ = writeln!(out, "state: another update action is running now");
        }
        let _ = writeln!(out, "job open: {}", if open { "yes" } else { "no" });
        match &journal.job {
            Some(j) => {
                let _ = writeln!(out, "last job: {}", job_line(j));
            }
            None => {
                let _ = writeln!(out, "last job: none");
            }
        }
        self.status_inputs(&st, report.file.as_ref(), &mut out);
        if let Some(r) = report.file.as_ref().and_then(|f| f.last_refusal.as_ref()) {
            let _ = writeln!(out, "last refusal: {}: {}", r.code.as_str(), r.sentence);
        }
        if let Some(n) = &report.note {
            let _ = writeln!(out, "{} ({}): {}", n.health, n.severity, n.sentence);
        }
        if stale {
            let _ = writeln!(out, "{STALE_REMEDY}");
        } else if open {
            let _ = writeln!(out, "{}", super::cli::JOB_OPEN);
        }
        drop(lock);
        Ok(StatusText {
            text: out,
            job_open: open,
            busy,
            stale,
            socket_down,
        })
    }
}

impl Helper<'_> {
    /// REQ: OPS-903, OPS-904 (design 4.1 "update-helper status says so"; ADR-1125 point 30) — for
    /// installed units, each socket that is not listening, with its state and `Result` and the way
    /// it comes back; one whose state cannot be read is said so and not counted as down. Returns
    /// whether a socket is down.
    fn status_sockets(&self, st: &State, out: &mut String) -> bool {
        use super::sockets::Restart;
        use std::fmt::Write as _;
        let mut down = false;
        let mut lines = Vec::new();
        // REQ: OPS-903 (ADR-1125 point 30j) — a restart is promised only when one is coming:
        // root's marker not set and the restart timer active (read once, only for a tripped
        // socket; a timer whose state cannot be read counts as not active).
        let pending = std::cell::OnceCell::new();
        let pending = || {
            *pending.get_or_init(|| {
                if st.marker_set() {
                    return Restart::MarkerSet;
                }
                let active = self
                    .systemd
                    .show(RESTART_TIMER, &["ActiveState"])
                    .is_ok_and(|p| p.iter().any(|(k, v)| k == "ActiveState" && v == "active"));
                if active {
                    Restart::Pending
                } else {
                    Restart::NotPending
                }
            })
        };
        for view in self.socket_views() {
            match view {
                Ok(v) if v.up() => {}
                Ok(v) => {
                    down = true;
                    let p = if v.tripped() {
                        pending()
                    } else {
                        Restart::NotPending
                    };
                    lines.push(v.status_line(p));
                }
                Err(e) => lines.push(format!("a socket's state cannot be read: {e}")),
            }
        }
        if lines.is_empty() {
            let _ = writeln!(out, "sockets: both listening");
        }
        for l in lines {
            let _ = writeln!(out, "{l}");
        }
        down
    }

    /// The off switches and the configuration files, read live from systemd's view and the
    /// files (the last `status.json`'s switches when that cannot be read), for the status.
    fn status_inputs(&self, st: &State, file: Option<&super::state::StatusFile>, out: &mut String) {
        use std::fmt::Write as _;
        let live = self.unit_props().and_then(|p| self.inputs(st, &p));
        let switches = match &live {
            Ok(i) => i.switches,
            Err(_) => file.map(|f| f.switches).unwrap_or_default(),
        };
        let on = |b: bool| if b { "set" } else { "not set" };
        let _ = writeln!(
            out,
            "off switches: root marker {} (update-helper disable), [updates] from_ui = false {}, WRENDNS_UPDATES_FROM_UI=false {}",
            on(st.marker_set()),
            on(switches.file),
            on(switches.environment),
        );
        match &live {
            Ok(i) => {
                let list: Vec<String> = i.files.iter().map(|p| p.display().to_string()).collect();
                let _ = writeln!(out, "configuration files: {}", list.join(", "));
            }
            Err(r) => {
                let _ = writeln!(
                    out,
                    "configuration: updates from the web UI are refused ({}): {}",
                    r.code.as_str(),
                    r.sentence
                );
            }
        }
    }
}

/// One line for a job: its ID, state, versions, and code with its sentence. A job whose target
/// version was not recorded says so: a `self-update` or `install-binary` entry written before the
/// staged binary's own `--version` was kept (ADR-1125 point 30b), or a `--rollback` with no job,
/// whose "to" is the kept `wrendns.prev`.
pub(crate) fn job_line(j: &Job) -> String {
    use std::fmt::Write as _;
    let to = j
        .to_version
        .as_deref()
        .unwrap_or(match (j.origin, j.phase) {
            (Origin::Cli, Phase::Restore) => "the previous binary",
            _ => "a version not recorded",
        });
    let mut s = format!(
        "{} {} ({:?}), {} to {}",
        j.id,
        j.state.as_str(),
        j.origin,
        j.from_version,
        to
    );
    if let Some(c) = j.code {
        let _ = write!(s, ", {}", c.as_str());
    }
    if !j.sentence.is_empty() {
        let _ = write!(s, ": {}", j.sentence);
    }
    s
}

/// Root's commands from the command line (REQ: OPS-904).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RootCommand {
    Install,
    Remove,
    Status,
    Disable,
    Enable,
    InstallBinary(PathBuf),
}

/// REQ: OPS-904 — runs one of root's commands for the binary this process runs (`$PREFIX/bin`
/// its directory) and prints what it did. Exit status 0, 1 for a refusal, and for `status`
/// [`EXIT_JOB_OPEN`] when a job is open.
pub(crate) fn root_main(cmd: &RootCommand) -> u8 {
    use super as uh;
    let bin = match std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|p| {
            p.parent()
                .map(PathBuf::from)
                .ok_or_else(|| "no directory".into())
        }) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: this binary's path: {e}");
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
    run_root(&h, cmd, &SystemAccounts, &mut std::io::stdout().lock())
}

/// REQ: OPS-903 (ADR-1125 point 30j) — after `update-helper enable`: a socket systemd stopped for
/// its trigger limit while the marker was set was left failed by the restart service, and nothing
/// would start the restart timer again, so `enable` starts it ([`Helper::rearm_after_enable`]).
/// Exit status 0, or 1 when systemd could not be asked or the timer not started (the marker is
/// removed all the same).
fn enable_restart(h: &Helper<'_>, out: &mut dyn std::io::Write) -> u8 {
    match h.rearm_after_enable() {
        Ok(tripped) => {
            for unit in tripped {
                let _ = writeln!(
                    out,
                    "{unit}: systemd stopped it after too many connections; {} restarts it within about a minute.",
                    super::sockets::RESTART_TIMER
                );
            }
            0
        }
        Err(r) => {
            eprintln!(
                "error: {}: the root marker is removed, but a socket systemd stopped may not come back by itself: {} (restart it: {})",
                r.code.as_str(),
                r.sentence,
                super::sockets::RESTART_BY_HAND
            );
            1
        }
    }
}

/// [`root_main`] on a given helper, writing to `out` (the tests' entry).
pub(crate) fn run_root(
    h: &Helper<'_>,
    cmd: &RootCommand,
    add: &dyn AddUser,
    out: &mut dyn std::io::Write,
) -> u8 {
    let refused = |r: &Refusal| {
        eprintln!("error: {}: {}", r.code.as_str(), r.sentence);
        1
    };
    match cmd {
        RootCommand::Install => match h.setup_install(add) {
            Ok(rep) => {
                let _ = writeln!(out, "{}", install_text(&rep));
                0
            }
            Err(r) => refused(&r),
        },
        RootCommand::Remove => match h.setup_remove() {
            Ok(()) => {
                let _ = writeln!(
                    out,
                    "The update helper's units are removed: updates from the web UI are off on this node."
                );
                0
            }
            Err(r) => refused(&r),
        },
        RootCommand::Status => match h.setup_status() {
            Ok(s) => {
                let _ = write!(out, "{}", s.text);
                if s.busy {
                    EXIT_BUSY
                } else if s.stale {
                    EXIT_STALE
                } else if s.job_open {
                    EXIT_JOB_OPEN
                } else if s.socket_down {
                    EXIT_SOCKET_DOWN
                } else {
                    0
                }
            }
            Err(r) => refused(&r),
        },
        RootCommand::Disable | RootCommand::Enable => {
            let off = *cmd == RootCommand::Disable;
            match h.setup_switch(off) {
                Ok(published) => {
                    let _ = writeln!(
                        out,
                        "{}",
                        if off {
                            "Updates from the web UI are turned off by root on this node (sudo wrendns update-helper enable turns them back on)."
                        } else {
                            "The root marker is removed: updates from the web UI follow the configuration again."
                        }
                    );
                    if !published {
                        let _ = writeln!(
                            out,
                            "Another update action is running: the helper reads the marker at once, and status.json shows it when that action ends."
                        );
                    }
                    if off { 0 } else { enable_restart(h, out) }
                }
                Err(r) => refused(&r),
            }
        }
        RootCommand::InstallBinary(file) => match h.install_binary(file) {
            Ok(BinaryOutcome::Unchanged) => {
                let _ = writeln!(
                    out,
                    "The installed binary is already this one: nothing changed."
                );
                0
            }
            Ok(BinaryOutcome::Replaced(prev)) => {
                let _ = writeln!(
                    out,
                    "Installed. The previous binary is kept at {}.",
                    prev.display()
                );
                0
            }
            Err(r) => refused(&r),
        },
    }
}

/// `update-helper install`'s report as printed.
pub(crate) fn install_text(r: &SetupReport) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if r.user_created {
        let _ = writeln!(s, "Created the system user {UPD_USER}.");
    }
    let _ = writeln!(
        s,
        "The update helper is installed (units version {}): its two sockets and its recovery timer are enabled.",
        r.units
    );
    match &r.files {
        Some(files) => {
            s.push_str("The helper reads these configuration files, in this order:\n");
            for f in files {
                let _ = writeln!(s, "  {}", f.display());
            }
        }
        None => s.push_str("The helper cannot work out the configuration files it reads.\n"),
    }
    for n in &r.notes {
        let _ = writeln!(s, "note: {n}");
    }
    s.trim_end().to_owned()
}
