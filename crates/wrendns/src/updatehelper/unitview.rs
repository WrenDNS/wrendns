// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the helper reads about the node it updates (REQ: OPS-903; ADR-1124 point 3, design
//! 4.3), all of it root's: systemd's view of `wrendns.service` (its `ExecStart`, `Environment=`
//! and `EnvironmentFile=`), the manager's environment, the configuration files that view names
//! (by the node's own resolver, `config_paths`) and the root marker. It fails closed: a list it
//! cannot reproduce, a file that is a link, not root's, writable by group or others, unreadable
//! or not parsing, and an `index_url` that is not `https`, are `config_untrusted`; only a
//! missing file means its keys are unset. The helper's own environment, `state.db`, a
//! node-managed entry and `/var/lib/wrendns` are never read.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{Code, Helper, Refusal, SERVICE};

/// The variables the helper takes from the service's environment.
const VARS: [&str; 3] = [
    "WRENDNS_CONFIG",
    "WRENDNS_UPDATES_FROM_UI",
    "WRENDNS_UPDATES_INDEX_URL",
];
/// REQ: OPS-903 (ADR-1125 point 10) — the largest configuration or environment file read; a
/// larger one is `config_untrusted`.
const FILE_MAX: u64 = 1024 * 1024;

/// Which off switch is set (design 4.3: any one makes installs `disabled`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Switches {
    /// `/var/lib/wrendns-update/disabled` (`update-helper disable`).
    pub(crate) marker: bool,
    /// `[updates] from_ui = false` as the merged files give it.
    pub(crate) file: bool,
    /// `WRENDNS_UPDATES_FROM_UI` false in the service's environment.
    pub(crate) environment: bool,
}

impl Switches {
    pub(crate) fn any(self) -> bool {
        self.marker || self.file || self.environment
    }
}

/// The trusted inputs of one install.
#[derive(Debug, Clone)]
pub(crate) struct Inputs {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) index_url: String,
    pub(crate) switches: Switches,
}

fn untrusted(why: impl Into<String>) -> Refusal {
    Refusal::new(Code::ConfigUntrusted, why)
}

/// One command of a parsed `ExecStart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecCmd {
    pub(crate) path: String,
    pub(crate) argv: Vec<String>,
}

/// Parses `systemctl show -p ExecStart`'s value: `{ path=... ; argv[]=... ; ... }` per command.
pub(crate) fn parse_exec_start(value: &str) -> Result<Vec<ExecCmd>, String> {
    let mut out = Vec::new();
    for group in value.split('{').skip(1) {
        let body = group.split('}').next().unwrap_or("");
        let field = |name: &str| {
            body.split(" ; ")
                .map(str::trim)
                .find_map(|f| f.strip_prefix(name))
                .map(str::to_owned)
        };
        let path = field("path=").ok_or("ExecStart has no path")?;
        let argv = field("argv[]=").ok_or("ExecStart has no argv")?;
        if argv.contains(['"', '\'', '\\', ';']) {
            return Err("ExecStart has quoting this helper does not reproduce".into());
        }
        out.push(ExecCmd {
            path,
            argv: argv.split_whitespace().map(str::to_owned).collect(),
        });
    }
    Ok(out)
}

/// REQ: OPS-903 — the `-c` files of `wrendns run`: `-c X`, `-cX`, `-c=X`, `--config X` and
/// `--config=X`, in order. Any other argument, a `$`-variable or `%`-specifier, or a relative
/// path is a list the helper cannot reproduce.
pub(crate) fn config_args(argv: &[String]) -> Result<Vec<PathBuf>, String> {
    if argv.iter().any(|a| a.contains(['$', '%'])) {
        return Err("ExecStart has a variable or a specifier".into());
    }
    let mut it = argv.iter().skip(1);
    if it.next().map(String::as_str) != Some("run") {
        return Err("ExecStart does not run `wrendns run`".into());
    }
    let mut files = Vec::new();
    while let Some(a) = it.next() {
        let path = if a == "-c" || a == "--config" {
            it.next().ok_or("`-c` has no file")?.clone()
        } else if let Some(p) = a.strip_prefix("--config=") {
            p.to_owned()
        } else if let Some(p) = a.strip_prefix("-c") {
            p.strip_prefix('=').unwrap_or(p).to_owned()
        } else {
            return Err(format!(
                "ExecStart has an argument this helper does not know: {a}"
            ));
        };
        if !Path::new(&path).is_absolute() {
            return Err(format!(
                "the configuration file {path} is not an absolute path"
            ));
        }
        files.push(PathBuf::from(path));
    }
    Ok(files)
}

/// Splits a value into words: whitespace outside quotes separates; double and single quotes
/// group; a backslash escapes the next character outside single quotes.
fn words(value: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"') | None, '\\') => cur.push(chars.next().ok_or("a dangling backslash")?),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                started = false;
            }
            (_, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("an unterminated quote".into());
    }
    if started || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// One `NAME=value`. The error never quotes the text: an environment file is often root's
/// alone and may hold secrets, and the sentence reaches `status.json` (0644).
fn assignment(word: &str) -> Result<(String, String), String> {
    let (k, v) = word.split_once('=').ok_or("an assignment with no `=`")?;
    let ok = !k.is_empty()
        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !k.as_bytes()[0].is_ascii_digit();
    if !ok {
        return Err("an assignment whose name is not a variable name".into());
    }
    Ok((k.to_owned(), v.to_owned()))
}

/// `systemctl show -p Environment`'s value: assignments separated by spaces, quoted as needed.
pub(crate) fn parse_environment(value: &str) -> Result<Vec<(String, String)>, String> {
    words(value)?.iter().map(|w| assignment(w)).collect()
}

/// An `EnvironmentFile=`: `KEY=VALUE` lines, `#` and `;` comments, values quoted or plain. A
/// line continuation or an escape in a plain value is refused (fail closed). An error names
/// the line by its number only, never its content (REQ: OPS-903, ADR-1124 point 8).
pub(crate) fn parse_env_file(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let pair = env_file_line(line).map_err(|why| format!("line {}: {why}", n + 1))?;
        out.push(pair);
    }
    Ok(out)
}

fn env_file_line(line: &str) -> Result<(String, String), String> {
    let (k, v) = line.split_once('=').ok_or("a line with no `=`")?;
    let v = v.trim();
    let value = if v.starts_with('"') || v.starts_with('\'') {
        let w = words(v).map_err(|_| "a value with quoting this helper does not reproduce")?;
        if w.len() != 1 {
            return Err("a quoted value followed by more text".into());
        }
        w.into_iter().next().unwrap_or_default()
    } else if v.contains('\\') {
        return Err("an escape or line continuation".into());
    } else {
        v.to_owned()
    };
    assignment(&format!("{}={value}", k.trim()))
}

/// `systemctl show-environment`: `KEY=VALUE` a line; a value systemd shows in `$'...'` form is
/// refused when it is one the helper reads.
pub(crate) fn parse_manager_env(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (k, v) = line.split_once('=').ok_or("a line with no `=`")?;
        if VARS.contains(&k) && v.starts_with("$'") {
            return Err(format!("{k} in the manager's environment is quoted"));
        }
        out.push((k.to_owned(), v.to_owned()));
    }
    Ok(out)
}

/// Takes a `TELLTALE_*` value where the `WRENDNS_*` one is unset, as the node does (ADR-1028).
fn adopt_legacy(env: &mut BTreeMap<String, String>) {
    for v in VARS {
        let legacy = v.replacen("WRENDNS_", "TELLTALE_", 1);
        if !env.contains_key(v)
            && let Some(val) = env.get(&legacy).cloned()
        {
            env.insert(v.to_owned(), val);
        }
    }
}

/// A boolean as the node's environment reader takes it.
fn boolean(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// REQ: OPS-903 — an index URL the helper may use: `https`, a host, no whitespace or control
/// characters, no query or fragment (the asset's URL is the index's directory plus its name).
/// An `@` anywhere is refused with a sentence that does not quote the URL (ADR-1125 point 9):
/// it may carry a password (one with an unencoded `/` would pass a split at the first `/`),
/// and the HTTP client refuses user information in any case.
pub(crate) fn check_index_url(url: &str) -> Result<(), Refusal> {
    if url.contains('@') {
        return Err(untrusted(
            "index_url carries user information (an `@`): not used, and not shown here",
        ));
    }
    let host = url
        .strip_prefix("https://")
        .map(|r| &r[..r.find('/').unwrap_or(r.len())]);
    let ok = host.is_some_and(|h| !h.is_empty())
        && url.contains("://")
        && url[8..].contains('/')
        && !url.contains(['?', '#'])
        && !url.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(())
    } else {
        Err(untrusted(format!(
            "index_url {} is not an https URL of an index file",
            super::redact_url(url)
        )))
    }
}

/// What the files say about the two keys, merged as the node merges them.
#[derive(Debug, Default)]
struct FileKeys {
    from_ui: Option<bool>,
    index_url: Option<String>,
}

impl Helper<'_> {
    fn read_trusted(&self, path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
        super::trust::read_file(&self.paths.trust_root, self.paths.owner, path, FILE_MAX)
            .map_err(untrusted)
    }

    /// The service's environment: the manager's, then the unit's `Environment=`, then each
    /// `EnvironmentFile=` in order, each overriding the one before (systemd's own order).
    fn service_env(&self, props: &[(String, String)]) -> Result<BTreeMap<String, String>, Refusal> {
        let manager = self
            .systemd
            .show_environment()
            .map_err(|e| untrusted(format!("the manager's environment cannot be read: {e}")))?;
        let mut env: BTreeMap<String, String> = parse_manager_env(&manager)
            .map_err(untrusted)?
            .into_iter()
            .collect();
        for (k, v) in props.iter().filter(|(k, _)| k == "Environment") {
            let _ = k;
            env.extend(parse_environment(v).map_err(untrusted)?);
        }
        for (_, v) in props.iter().filter(|(k, _)| k == "EnvironmentFiles") {
            let path = v.rsplit_once(" (").map_or(v.as_str(), |(p, _)| p).trim();
            if path.is_empty() {
                continue;
            }
            // systemd expands a glob here, and `systemctl show` prints it unexpanded: a list the
            // helper cannot reproduce (fail closed, design 4.3).
            if path.contains(['*', '?', '[']) {
                return Err(untrusted(format!(
                    "the EnvironmentFile= {path} is a glob this helper does not expand"
                )));
            }
            let p = Path::new(path);
            if let Some(bytes) = self.read_trusted(p)? {
                let text = String::from_utf8(bytes)
                    .map_err(|_| untrusted(format!("{path} is not UTF-8")))?;
                env.extend(parse_env_file(&text).map_err(|e| untrusted(format!("{path}: {e}")))?);
            }
        }
        adopt_legacy(&mut env);
        Ok(env)
    }

    fn file_keys(&self, files: &[PathBuf]) -> Result<FileKeys, Refusal> {
        let mut keys = FileKeys::default();
        for path in files {
            let Some(bytes) = self.read_trusted(path)? else {
                continue;
            };
            let shown = path.display();
            let text =
                String::from_utf8(bytes).map_err(|_| untrusted(format!("{shown} is not UTF-8")))?;
            let doc: toml::Table =
                toml::from_str(&text).map_err(|_| untrusted(format!("{shown} does not parse")))?;
            let Some(updates) = doc.get("updates") else {
                continue;
            };
            let updates = updates
                .as_table()
                .ok_or_else(|| untrusted(format!("{shown}: [updates] is not a table")))?;
            if let Some(v) = updates.get("from_ui") {
                keys.from_ui = Some(v.as_bool().ok_or_else(|| {
                    untrusted(format!("{shown}: updates.from_ui is not true or false"))
                })?);
            }
            if let Some(v) = updates.get("index_url") {
                keys.index_url = Some(
                    v.as_str()
                        .ok_or_else(|| {
                            untrusted(format!("{shown}: updates.index_url is not text"))
                        })?
                        .to_owned(),
                );
            }
        }
        Ok(keys)
    }

    /// REQ: OPS-903 — systemd's view of the unit; `not_native` when there is none.
    pub(crate) fn unit_props(&self) -> Result<Vec<(String, String)>, Refusal> {
        let props = self
            .systemd
            .show(
                SERVICE,
                &[
                    "LoadState",
                    "ExecStart",
                    "Environment",
                    "EnvironmentFiles",
                    "User",
                    "Group",
                ],
            )
            .map_err(|e| Refusal::new(Code::NotNative, format!("systemd cannot be read: {e}")))?;
        let loaded = props
            .iter()
            .any(|(k, v)| k == "LoadState" && v.trim() == "loaded");
        if !loaded {
            return Err(Refusal::new(Code::NotNative, "there is no wrendns.service"));
        }
        Ok(props)
    }

    /// REQ: OPS-903, OPS-904 (ADR-1124 points 3 and 9) — the unit's one command line, which
    /// must run this helper's binary: `unit_mismatch` when it runs another, `config_untrusted`
    /// when it cannot be read as one command (root's `update-helper install` refuses both).
    /// The unit must also run as the account the sockets serve (design 4.3's `-p User`,
    /// ADR-1125 point 16a): `User=wrendns`, and `Group=` unset or `wrendns`; anything else,
    /// unset `User=` (root) or a number included, is `unit_mismatch`.
    pub(crate) fn unit_exec(&self, props: &[(String, String)]) -> Result<ExecCmd, Refusal> {
        unit_account(props)?;
        let execs: Vec<ExecCmd> = props
            .iter()
            .filter(|(k, _)| k == "ExecStart")
            .map(|(_, v)| parse_exec_start(v).map_err(untrusted))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect();
        let [exec] = execs.as_slice() else {
            return Err(untrusted(
                "wrendns.service has no single ExecStart command line",
            ));
        };
        let exe = self.paths.exe();
        if Path::new(&exec.path) != exe || exec.argv.first().map(Path::new) != Some(exe.as_path()) {
            return Err(Refusal::new(
                Code::UnitMismatch,
                format!("wrendns.service runs {}, not {}", exec.path, exe.display()),
            ));
        }
        Ok(exec.clone())
    }

    /// REQ: OPS-903 (ADR-1124 point 3) — the configuration files the node reads, its index URL
    /// and the off switches, from root's inputs only. `unit_mismatch` when the unit runs another
    /// binary; `config_untrusted` when anything cannot be trusted or reproduced.
    pub(crate) fn inputs(
        &self,
        st: &super::state::State,
        props: &[(String, String)],
    ) -> Result<Inputs, Refusal> {
        let exec = self.unit_exec(props)?;
        let cli = config_args(&exec.argv).map_err(untrusted)?;
        let env = self.service_env(props)?;
        let files = crate::config_paths::resolve(
            &cli,
            env.get("WRENDNS_CONFIG").map(String::as_str),
            &self.paths.default_config,
            &self.paths.legacy_config,
            // Through the trust walk, not a path check: a default file a node user could
            // remove from a directory it may write reads as there, so reading it refuses.
            |p| super::trust::present(&self.paths.trust_root, self.paths.owner, p),
        )
        .files;
        if let Some(bad) = files.iter().find(|p| !p.is_absolute()) {
            return Err(untrusted(format!(
                "{} is not an absolute path",
                bad.display()
            )));
        }
        let keys = self.file_keys(&files)?;
        let env_from_ui = match env.get("WRENDNS_UPDATES_FROM_UI") {
            None => None,
            Some(v) => Some(boolean(v).ok_or_else(|| {
                untrusted("WRENDNS_UPDATES_FROM_UI in the service's environment is not a boolean")
            })?),
        };
        let index_url = env
            .get("WRENDNS_UPDATES_INDEX_URL")
            .cloned()
            .or(keys.index_url)
            .unwrap_or_else(|| self.build.default_index.clone());
        check_index_url(&index_url)?;
        Ok(Inputs {
            files,
            index_url,
            switches: Switches {
                marker: st.marker_set(),
                file: keys.from_ui == Some(false),
                environment: env_from_ui == Some(false),
            },
        })
    }
}

/// REQ: OPS-903, OPS-904 (design 4.3, ADR-1125 point 16a) — `wrendns.service` runs as the user
/// whose uid the helper's sockets serve: `User=` exactly `wrendns` (one value), `Group=` unset or
/// `wrendns`. A unit with another account (root by an unset `User=`, another name, a number)
/// is `unit_mismatch`: the sockets would serve an account that is not the node.
pub(crate) fn unit_account(props: &[(String, String)]) -> Result<(), Refusal> {
    use super::users::NODE_USER;
    let values = |key: &str| -> Vec<&str> {
        props
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.trim())
            .collect()
    };
    let user = values("User");
    if user != [NODE_USER] {
        return Err(Refusal::new(
            Code::UnitMismatch,
            format!(
                "wrendns.service does not run as the user {NODE_USER} (User={}): the helper serves only {NODE_USER}",
                user.first().copied().unwrap_or("")
            ),
        ));
    }
    let group = values("Group");
    if !(group.is_empty() || group == [""] || group == [NODE_USER]) {
        return Err(Refusal::new(
            Code::UnitMismatch,
            format!(
                "wrendns.service runs with the group {} rather than {NODE_USER}",
                group.join(" ")
            ),
        ));
    }
    Ok(())
}
