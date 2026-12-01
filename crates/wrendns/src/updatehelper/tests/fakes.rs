// SPDX-License-Identifier: AGPL-3.0-or-later
//! The test doubles: a throwaway minisign signer, the fake release server (counting requests),
//! a fetcher that points the helper's `https` URLs at it, a fake `systemctl`, a test clock, and
//! the layout of a node in a test directory.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use blake2::Digest as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::updatehelper::clock::Stamp;
use crate::updatehelper::state::State;
use crate::updatehelper::{
    Build, Clock, Code, DirectRun, Fetch, FetchError, Helper, Limits, Paths, Refusal, Systemd,
};

pub(crate) const INDEX: &str = "https://releases.example.net/stable/releases.json";
pub(crate) const TARGET: &str = "x86_64-unknown-linux-musl";
pub(crate) const ASSET: &str = "wrendns-x86_64-linux";
pub(crate) const OLD_COMMIT: &str = "aaaaaaaaaaaa";
/// The node's user (uid 990) and a safe `wrendns-upd` (uid 989), as `install.sh` and T43.3 make
/// them.
pub(crate) const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
wrendns:x:990:990:WrenDNS:/var/lib/wrendns:/usr/sbin/nologin\n\
wrendns-upd:x:989:989:WrenDNS updates:/nonexistent:/usr/sbin/nologin\n";
pub(crate) const GROUP: &str = "root:x:0:\nwrendns:x:990:\nwrendns-upd:x:989:\n";
pub(crate) const NEW_COMMIT: &str = "bbbbbbbbbbbb0123456789";

/// A throwaway minisign key (never the release key).
pub(crate) struct Signer {
    kp: ring::signature::Ed25519KeyPair,
    id: [u8; 8],
}

impl Signer {
    pub(crate) fn new(seed: u8) -> Self {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        Self { kp, id: [seed; 8] }
    }
    pub(crate) fn public(&self) -> String {
        use ring::signature::KeyPair as _;
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(self.kp.public_key().as_ref());
        base64::engine::general_purpose::STANDARD.encode(b)
    }
    /// A `.minisig` in minisign's prehashed (`ED`) form.
    pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let digest = blake2::Blake2b512::digest(data);
        let sig = self.kp.sign(&digest);
        let mut line = b"ED".to_vec();
        line.extend_from_slice(&self.id);
        line.extend_from_slice(sig.as_ref());
        let trusted = "timestamp:1791201600\tfile:releases.json\thashed";
        let mut g = sig.as_ref().to_vec();
        g.extend_from_slice(trusted.as_bytes());
        let global = self.kp.sign(&g);
        format!(
            "untrusted comment: signature from a WrenDNS test key\n{}\ntrusted comment: {trusted}\n{}\n",
            b64(&line),
            b64(global.as_ref())
        )
        .into_bytes()
    }
}

/// A `--version` line as a WrenDNS binary prints it.
pub(crate) fn version_line(version: &str, commit: &str) -> String {
    let short: String = commit.chars().take(12).collect();
    format!("wrendns {version} (commit {short}, built 2026-11-29, channel stable, {TARGET})")
}

/// A shell script that prints `line` for `--version`.
pub(crate) fn script(line: &str) -> Vec<u8> {
    format!("#!/bin/sh\necho \"{line}\"\n").into_bytes()
}

/// A release: its index fields and its binary.
#[derive(Clone)]
pub(crate) struct Release {
    pub(crate) channel: String,
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) binary: Vec<u8>,
    pub(crate) extra: serde_json::Map<String, serde_json::Value>,
    /// The hash the index names (default: the binary's).
    pub(crate) sha256: Option<String>,
    pub(crate) with_asset: bool,
}

impl Release {
    pub(crate) fn new(version: &str) -> Self {
        Self {
            channel: "stable".into(),
            version: version.into(),
            commit: NEW_COMMIT.into(),
            binary: script(&version_line(version, NEW_COMMIT)),
            extra: serde_json::Map::new(),
            sha256: None,
            with_asset: true,
        }
    }
    pub(crate) fn field(mut self, k: &str, v: serde_json::Value) -> Self {
        self.extra.insert(k.into(), v);
        self
    }
    pub(crate) fn index_json(&self) -> Vec<u8> {
        let sha = self
            .sha256
            .clone()
            .unwrap_or_else(|| crate::updatehelper::sha256_hex(&self.binary));
        let mut assets = serde_json::Map::new();
        if self.with_asset {
            assets.insert(
                TARGET.into(),
                serde_json::json!({"name": ASSET, "sha256": sha}),
            );
        }
        let mut v = serde_json::json!({
            "channel": self.channel,
            "version": self.version,
            "commit": self.commit,
            "date": "2026-11-29T10:00:00Z",
            "notes": "https://releases.example.net/notes",
            "assets": assets,
        });
        if let Some(o) = v.as_object_mut() {
            o.extend(self.extra.clone());
        }
        serde_json::to_vec_pretty(&v).unwrap()
    }
}

/// The fake release server: path → body, every request counted, some paths stalling.
#[derive(Clone, Default)]
pub(crate) struct Server {
    pub(crate) files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub(crate) requests: Arc<Mutex<Vec<String>>>,
    pub(crate) stall: Arc<AtomicBool>,
    /// Bodies are cut short: the `Content-Length` promises more than is sent.
    pub(crate) truncate: Arc<AtomicBool>,
    pub(crate) addr: String,
    /// Ends the server's thread (its listener and runtime): the [`Fixture`] signals it when
    /// dropped, so a test process does not keep one server per test it ran (with a soft limit
    /// of 1024 descriptors, a run of the module ran out of them: "Too many open files").
    pub(crate) stop: Arc<tokio::sync::Notify>,
}

impl Server {
    pub(crate) fn start() -> Self {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let mut s = Self {
            addr: std_listener.local_addr().unwrap().to_string(),
            ..Self::default()
        };
        let me = s.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                let stop = Arc::clone(&me.stop);
                let stopped = stop.notified();
                tokio::pin!(stopped);
                loop {
                    let accepted = tokio::select! {
                        a = listener.accept() => a,
                        () = &mut stopped => return,
                    };
                    let Ok((sock, _)) = accepted else {
                        return;
                    };
                    tokio::spawn(me.clone().answer(sock));
                }
            });
        });
        s.addr = format!("http://{}", s.addr);
        s
    }

    async fn answer(self, mut s: tokio::net::TcpStream) {
        let mut buf = vec![0u8; 4096];
        let n = s.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
        self.requests.lock().unwrap().push(path.clone());
        if self.stall.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }
        let body = self.files.lock().unwrap().get(&path).cloned();
        let (status, body) = body.map_or(("404 Not Found", Vec::new()), |b| ("200 OK", b));
        let extra = if self.truncate.load(Ordering::SeqCst) {
            1000
        } else {
            0
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len() + extra
        );
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(&body).await;
    }

    pub(crate) fn put(&self, path: &str, body: Vec<u8>) {
        self.files.lock().unwrap().insert(path.into(), body);
    }

    /// Publishes `r` signed by `signer` at `/stable/`.
    pub(crate) fn publish(&self, r: &Release, signer: &Signer) {
        let ix = r.index_json();
        self.put("/stable/releases.json.minisig", signer.sign(&ix));
        self.put("/stable/releases.json", ix);
        self.put(&format!("/stable/{ASSET}"), r.binary.clone());
    }

    pub(crate) fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
    pub(crate) fn paths(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// Points the helper's `https://releases.example.net/...` at the fake server (dropping any
/// user part, which the server never needs).
pub(crate) struct Fetcher {
    pub(crate) base: String,
    pub(crate) urls: RefCell<Vec<String>>,
}

impl Fetch for Fetcher {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError> {
        self.urls.borrow_mut().push(url.to_owned());
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| FetchError::Failed("not https".into()))?;
        let path = &rest[rest.find('/').unwrap_or(rest.len())..];
        let target = format!("{}{path}", self.base);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(crate::updatehelper::fetch::get_async(&target, max, limit))
    }
}

/// The unit as the fake `systemctl` shows it.
#[derive(Debug, Clone)]
pub(crate) struct Unit {
    pub(crate) load: String,
    pub(crate) exec_start: Vec<String>,
    pub(crate) environment: String,
    pub(crate) env_files: Vec<String>,
    pub(crate) manager_env: String,
    pub(crate) active: String,
    pub(crate) nrestarts: u64,
    pub(crate) start_mono: u64,
    pub(crate) main_pid: u32,
    /// `User=` and `Group=` as `systemctl show` prints them (empty: not set).
    pub(crate) user: String,
    pub(crate) group: String,
}

/// A fake `systemctl`: a restart moves the start time and the main pid on, as systemd does.
pub(crate) struct FakeSystemd {
    pub(crate) unit: RefCell<Unit>,
    pub(crate) restarts: Cell<u32>,
    pub(crate) starts: RefCell<Vec<String>>,
    /// What the restarted unit looks like (`active` by default).
    pub(crate) after_restart: RefCell<String>,
    /// `systemctl restart` fails (and changes nothing).
    pub(crate) fail_restart: Cell<bool>,
    /// `systemctl restart` returns success but changes nothing (the old process still runs).
    pub(crate) quiet_restart: Cell<bool>,
    /// The next this many reads of the unit's run state fail, as a transient error would.
    pub(crate) fail_shows: Cell<u32>,
    /// The next this many reads of the main process alone (the read just before a restart)
    /// fail.
    pub(crate) fail_before: Cell<u32>,
    /// REQ: OPS-904 (T43.3) — root's `daemon-reload`, `enable --now` and `disable --now`, in
    /// order, as `systemctl` arguments.
    pub(crate) calls: RefCell<Vec<String>>,
    /// REQ: OPS-904 — a root `systemctl` call (`daemon-reload`, `enable --now`, `disable --now`,
    /// `restart <units>`) whose text starts with this fails, and is still recorded.
    pub(crate) fail_call: RefCell<Option<String>>,
    /// REQ: OPS-904 (ADR-1125 point 17g) — the `ActiveState` of the helper's own sockets and
    /// timer, by name (`inactive` when not named).
    pub(crate) others: RefCell<BTreeMap<String, String>>,
    /// REQ: OPS-903 (ADR-1125 point 30) — the helper's sockets as `update-helper status` and
    /// `restart-sockets` read them (`ActiveState`, `SubState`, `Result`, `UnitFileState`), by
    /// name; a socket not named listens, enabled. A start or `reset-failed` of a socket is
    /// recorded in `calls`; a start makes the socket listen.
    pub(crate) sockets: RefCell<BTreeMap<String, [String; 4]>>,
    /// REQ: OPS-903 (ADR-1125 point 30) — the socket whose view cannot be read.
    pub(crate) unreadable_socket: RefCell<Option<String>>,
    /// REQ: OPS-903 (ADR-1125 point 30i) — every root `systemctl` call and every read of a
    /// socket's view (`show <unit>`), in order: what was asked before what was read.
    pub(crate) order: RefCell<Vec<String>>,
}

impl FakeSystemd {
    pub(crate) fn new(exe: &Path, config: &Path) -> Self {
        Self {
            unit: RefCell::new(Unit {
                load: "loaded".into(),
                exec_start: vec![exec_line(exe, &format!("run -c {}", config.display()))],
                environment: "WRENDNS_LOG=info WRENDNS_INSTALL=native".into(),
                env_files: Vec::new(),
                manager_env: "LANG=C.UTF-8\nPATH=/usr/bin:/bin\n".into(),
                active: "active".into(),
                nrestarts: 0,
                start_mono: 1_000,
                main_pid: 4242,
                user: "wrendns".into(),
                group: "wrendns".into(),
            }),
            restarts: Cell::new(0),
            starts: RefCell::new(Vec::new()),
            after_restart: RefCell::new("active".into()),
            fail_restart: Cell::new(false),
            quiet_restart: Cell::new(false),
            fail_shows: Cell::new(0),
            fail_before: Cell::new(0),
            calls: RefCell::new(Vec::new()),
            fail_call: RefCell::new(None),
            others: RefCell::new(BTreeMap::new()),
            sockets: RefCell::new(BTreeMap::new()),
            unreadable_socket: RefCell::new(None),
            order: RefCell::new(Vec::new()),
        }
    }
    /// REQ: OPS-903 (ADR-1125 point 30) — sets a socket's view.
    pub(crate) fn socket(&self, unit: &str, active: &str, sub: &str, result: &str, file: &str) {
        self.sockets.borrow_mut().insert(
            unit.into(),
            [active.into(), sub.into(), result.into(), file.into()],
        );
    }
    /// Records a root `systemctl` call; an error when [`FakeSystemd::fail_call`] names it.
    fn call(&self, what: &str) -> Result<(), String> {
        let fails = self
            .fail_call
            .borrow()
            .as_deref()
            .is_some_and(|f| what.starts_with(f));
        self.calls.borrow_mut().push(what.to_owned());
        self.order.borrow_mut().push(what.to_owned());
        if fails {
            return Err(format!("systemctl {what} exited with exit status: 1"));
        }
        Ok(())
    }
    pub(crate) fn set(&self, f: impl FnOnce(&mut Unit)) {
        f(&mut self.unit.borrow_mut());
    }
}

/// `ExecStart`'s value as `systemctl show` prints it.
pub(crate) fn exec_line(exe: &Path, args: &str) -> String {
    let e = exe.display();
    format!(
        "{{ path={e} ; argv[]={e} {args} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"
    )
}

impl Systemd for FakeSystemd {
    fn show(&self, unit: &str, props: &[&str]) -> Result<Vec<(String, String)>, String> {
        if unit != "wrendns.service" && props == crate::updatehelper::sockets::SOCKET_PROPS {
            assert!(unit.ends_with(".socket"), "{unit}");
            self.order.borrow_mut().push(format!("show {unit}"));
            if self.unreadable_socket.borrow().as_deref() == Some(unit) {
                return Err(format!("systemctl show {unit} exited with exit status: 1"));
            }
            let v =
                self.sockets.borrow().get(unit).cloned().unwrap_or_else(|| {
                    ["active", "listening", "success", "enabled"].map(String::from)
                });
            return Ok(props
                .iter()
                .zip(v)
                .map(|(p, v)| ((*p).to_owned(), v))
                .collect());
        }
        if unit != "wrendns.service" {
            assert_eq!(props, ["ActiveState"], "{unit}");
            let active = self.others.borrow().get(unit).cloned();
            return Ok(vec![(
                "ActiveState".into(),
                active.unwrap_or_else(|| "inactive".into()),
            )]);
        }
        if props.contains(&"ActiveState") && self.fail_shows.get() > 0 {
            self.fail_shows.set(self.fail_shows.get() - 1);
            return Err("systemctl show: a transient error".into());
        }
        if props == ["MainPID", "ExecMainStartTimestampMonotonic"] && self.fail_before.get() > 0 {
            self.fail_before.set(self.fail_before.get() - 1);
            return Err("systemctl show: a transient error".into());
        }
        let u = self.unit.borrow();
        let mut out = Vec::new();
        for p in props {
            match *p {
                "LoadState" => out.push((p.to_string(), u.load.clone())),
                "ExecStart" => out.extend(u.exec_start.iter().map(|v| (p.to_string(), v.clone()))),
                "Environment" => out.push((p.to_string(), u.environment.clone())),
                "EnvironmentFiles" => {
                    out.extend(u.env_files.iter().map(|v| (p.to_string(), v.clone())));
                }
                "ActiveState" => out.push((p.to_string(), u.active.clone())),
                "NRestarts" => out.push((p.to_string(), u.nrestarts.to_string())),
                "ExecMainStartTimestampMonotonic" => {
                    out.push((p.to_string(), u.start_mono.to_string()));
                }
                "MainPID" => out.push((p.to_string(), u.main_pid.to_string())),
                "User" => out.push((p.to_string(), u.user.clone())),
                "Group" => out.push((p.to_string(), u.group.clone())),
                other => panic!("unexpected property {other}"),
            }
        }
        Ok(out)
    }
    fn show_environment(&self) -> Result<String, String> {
        Ok(self.unit.borrow().manager_env.clone())
    }
    fn restart(&self, unit: &str) -> Result<(), String> {
        assert_eq!(unit, "wrendns.service");
        if self.fail_restart.get() {
            return Err("Job for wrendns.service failed".into());
        }
        self.restarts.set(self.restarts.get() + 1);
        if self.quiet_restart.get() {
            return Ok(());
        }
        let mut u = self.unit.borrow_mut();
        u.start_mono += 1_000_000;
        u.main_pid += 1;
        u.active = self.after_restart.borrow().clone();
        Ok(())
    }
    fn start(&self, unit: &str) -> Result<(), String> {
        self.starts.borrow_mut().push(unit.into());
        if unit.ends_with(".socket") {
            self.call(&format!("start {unit}"))?;
            self.socket(unit, "active", "listening", "success", "enabled");
        }
        // REQ: OPS-903 (ADR-1125 point 30j) — the restart timer `update-helper enable` starts.
        if unit == crate::updatehelper::sockets::RESTART_TIMER {
            self.call(&format!("start {unit}"))?;
            self.others
                .borrow_mut()
                .insert(unit.into(), "active".into());
        }
        Ok(())
    }
    fn daemon_reload(&self) -> Result<(), String> {
        self.call("daemon-reload")
    }
    fn enable_now(&self, units: &[&str]) -> Result<(), String> {
        self.call(&format!("enable --now {}", units.join(" ")))
    }
    fn disable_now(&self, units: &[&str]) -> Result<(), String> {
        self.call(&format!("disable --now {}", units.join(" ")))
    }
    fn restart_units(&self, units: &[&str]) -> Result<(), String> {
        self.call(&format!("restart {}", units.join(" ")))
    }
    fn stop_units(&self, units: &[&str]) -> Result<(), String> {
        self.call(&format!("stop {}", units.join(" ")))
    }
    fn reset_failed(&self, unit: &str) -> Result<(), String> {
        self.call(&format!("reset-failed {unit}"))
    }
}

/// A test clock: `sleep` moves both clocks on.
pub(crate) struct TestClock(pub(crate) RefCell<Stamp>);

impl TestClock {
    pub(crate) fn new() -> Self {
        Self(RefCell::new(Stamp {
            boot_id: "boot-1".into(),
            boottime_ms: 10_000_000,
            wall: 1_800_000_000,
        }))
    }
    pub(crate) fn advance(&self, d: Duration) {
        let mut s = self.0.borrow_mut();
        s.boottime_ms += u64::try_from(d.as_millis()).unwrap();
        s.wall += d.as_secs();
    }
    pub(crate) fn wall(&self, delta: i64) {
        let mut s = self.0.borrow_mut();
        s.wall = s.wall.checked_add_signed(delta).unwrap();
    }
    pub(crate) fn reboot(&self, id: &str) {
        let mut s = self.0.borrow_mut();
        s.boot_id = id.into();
        s.boottime_ms = 5_000;
        s.wall += 120;
    }
}

impl Clock for TestClock {
    fn now(&self) -> Stamp {
        self.0.borrow().clone()
    }
    fn sleep(&self, d: Duration) {
        self.advance(d);
    }
}

/// `p` with `mode`, and each parent it creates with 0755 whatever the umask (a user's umask 002
/// would leave them group-writable, which the trust walk refuses).
pub(crate) fn mkdir(p: &Path, mode: u32) {
    let mut missing = Vec::new();
    let mut cur = Some(p);
    while let Some(d) = cur.filter(|d| !d.exists()) {
        missing.push(d);
        cur = d.parent();
    }
    for d in missing.iter().rev() {
        std::fs::create_dir(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub(crate) fn write(p: &Path, data: &[u8], mode: u32) {
    std::fs::write(p, data).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A node in a test directory: `$PREFIX/bin/wrendns` 1.4.0, its configuration, the helper's
/// allocated state with the units recorded, a signed 1.5.0 release on the fake server.
pub(crate) struct Fixture {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) paths: Paths,
    pub(crate) build: Build,
    pub(crate) server: Server,
    pub(crate) signer: Signer,
    pub(crate) systemd: FakeSystemd,
    pub(crate) clock: TestClock,
    pub(crate) fetcher: Fetcher,
    pub(crate) limits: Limits,
    pub(crate) in_container: bool,
    pub(crate) old: Vec<u8>,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let owner = std::fs::metadata(&root).unwrap().uid();
        for d in [
            "usr/local/bin",
            "etc/wrendns",
            "etc/systemd/system",
            "var/lib",
        ] {
            mkdir(&root.join(d), 0o755);
        }
        let paths = Paths {
            bin: root.join("usr/local/bin"),
            state: root.join("var/lib/wrendns-update"),
            trust_root: root.clone(),
            owner,
            default_config: root.join("etc/wrendns/wrendns.toml"),
            legacy_config: root.join("etc/telltale/telltale.toml"),
            running_exe: root.join("usr/local/bin/wrendns"),
            passwd: root.join("etc/passwd"),
            group: root.join("etc/group"),
            units_dir: root.join("etc/systemd/system"),
        };
        let old = script(&version_line("1.4.0", OLD_COMMIT));
        write(&paths.exe(), &old, 0o755);
        write(&paths.default_config, b"[updates]\ncheck = true\n", 0o640);
        write(&paths.passwd, PASSWD.as_bytes(), 0o644);
        write(&paths.group, GROUP.as_bytes(), 0o644);
        State::allocate(&paths).unwrap();
        State::open(&paths).unwrap().record_units(1).unwrap();
        let signer = Signer::new(7);
        let build = Build {
            version: "1.4.0".into(),
            commit: OLD_COMMIT.into(),
            channel: "stable".into(),
            target: TARGET.into(),
            key: signer.public(),
            default_index: INDEX.into(),
            units: 1,
        };
        let server = Server::start();
        server.publish(&Release::new("1.5.0"), &signer);
        let systemd = FakeSystemd::new(&paths.exe(), &paths.default_config);
        let fetcher = Fetcher {
            base: server.addr.clone(),
            urls: RefCell::new(Vec::new()),
        };
        Self {
            dir,
            paths,
            build,
            server,
            signer,
            systemd,
            clock: TestClock::new(),
            fetcher,
            limits: Limits {
                lock_wait: Duration::from_millis(200),
                ..Limits::default()
            },
            in_container: false,
            old,
        }
    }

    pub(crate) fn root(&self) -> PathBuf {
        self.dir.path().to_path_buf()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A stored permit: the server ends even when it is not waiting yet.
        self.server.stop.notify_one();
    }
}

impl Fixture {
    pub(crate) fn helper(&self) -> Helper<'_> {
        Helper {
            build: self.build.clone(),
            paths: self.paths.clone(),
            limits: self.limits.clone(),
            systemd: &self.systemd,
            clock: &self.clock,
            fetch: &self.fetcher,
            test_run: &DirectRun,
            in_container: self.in_container,
            crash_after: Cell::new(None),
        }
    }

    pub(crate) fn publish(&self, r: &Release) {
        self.server.publish(r, &self.signer);
    }

    pub(crate) fn exe(&self) -> Vec<u8> {
        std::fs::read(self.paths.exe()).unwrap()
    }

    pub(crate) fn state(&self) -> State {
        State::open(&self.paths).unwrap()
    }

    /// Moves the clocks past the request and job gaps.
    pub(crate) fn later(&self) {
        self.clock.advance(Duration::from_mins(11));
    }

    /// An install of `expect` that must be refused with `code`, leaving the binary as it was
    /// and asking no restart.
    pub(crate) fn refused(&self, expect: &str, code: Code) -> Refusal {
        let restarts = self.systemd.restarts.get();
        let r = self.helper().install(expect).unwrap_err();
        assert_eq!(r.code, code, "{r}");
        assert_eq!(self.exe(), self.old, "the binary changed");
        assert_eq!(self.systemd.restarts.get(), restarts, "a restart was asked");
        assert!(!self.paths.staged().exists(), "a staged file is left");
        r
    }
}
