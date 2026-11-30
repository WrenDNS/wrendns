//! `wrendns ctl` (REQ: API-008; T7.25): the REST API from a shell. Friendly commands for the
//! common jobs (status, the query log, top lists, block/allow, pause, flush, the running
//! configuration, agent plans) and `get`/`post`/`put`/`delete` for everything else, with an
//! API token (`WRENDNS_TOKEN` or `--token-file`) against a running node. `--json` prints the
//! API's own JSON, for scripts.

use std::fmt::Write as _;
use std::path::Path;

use clap::Subcommand;
use serde_json::{Value, json};

/// Most bytes one answer may have.
const MAX_ANSWER: u64 = 32 << 20;

/// `wrendns ctl` commands.
#[derive(Debug, Subcommand)]
pub(crate) enum CtlCommand {
    /// Version, node, uptime, and the last day's numbers.
    Status,
    /// The query log, newest first.
    Queries {
        /// Names containing this.
        #[arg(long)]
        name: Option<String>,
        /// One device (its address).
        #[arg(long)]
        client: Option<String>,
        /// `blocked`, `cached`, `forwarded`, ...
        #[arg(long)]
        status: Option<String>,
        /// Since (RFC 3339 or relative: `-1h`).
        #[arg(long, default_value = "-1h")]
        from: String,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Top `domains`, `blocked`, `nxdomain`, or `clients`.
    Top {
        kind: String,
        #[arg(long, default_value = "-24h")]
        from: String,
        #[arg(long, default_value_t = 10)]
        limit: u32,
    },
    /// Block a domain (and its subdomains) now: a quick rule.
    Block(RuleArgs),
    /// Allow a domain (and its subdomains) now: a quick rule.
    Allow(RuleArgs),
    /// Remove a quick rule.
    Unrule {
        id: String,
    },
    /// Quick rules.
    Rules,
    /// Pause blocking (everyone, or one group).
    Pause {
        #[arg(long, default_value_t = 10)]
        minutes: u32,
        #[arg(long)]
        group: Option<String>,
    },
    /// Resume blocking.
    Resume {
        #[arg(long)]
        group: Option<String>,
    },
    /// Node maintenance (OPS-010): not ready for new traffic, still answering every query.
    #[command(subcommand)]
    Maintenance(MaintenanceCmd),
    /// Failover drills (CLU-014): a node stops answering chosen devices for a short time; the
    /// report says who switched to another node.
    #[command(subcommand)]
    Drill(DrillCmd),
    /// Staged rollouts (CLU-013): the version baking on the canary nodes, the guard, and the
    /// pin; promote or abort.
    #[command(subcommand)]
    Rollout(RolloutCmd),
    /// Stored secrets (API-015): list them (never a value), set one, or clear one. Admins only,
    /// over HTTPS or on the node itself.
    #[command(subcommand)]
    Secrets(SecretsCmd),
    /// The cluster versions the primary keeps, newest first (what to pin back to).
    Versions,
    /// Pin the cluster to a kept version: every node serves its configuration and filter
    /// snapshot (published as a new version) until `unpin`. Changes wait meanwhile.
    Pin {
        /// `<epoch>.<seq>` from `versions`.
        version: String,
        /// Why (shown on the Cluster page, in the alert, and in the audit log).
        #[arg(long)]
        reason: String,
        /// Show what would change without pinning.
        #[arg(long)]
        dry_run: bool,
    },
    /// Unpin the cluster: the primary publishes its current configuration again (through a
    /// staged rollout when canaries are set).
    Unpin {
        /// Show what would change without unpinning.
        #[arg(long)]
        dry_run: bool,
    },
    /// REQ: CLU-001 (ADR-155) — remove a node from the cluster: out of the member list (it stops
    /// voting and being listed) and onto the list of removed nodes, so no node accepts it again.
    /// For a stale record (a node that rejoined under a new ID) or a node being retired. The
    /// primary can't be removed; a node that is up needs `--force`.
    RemoveNode {
        /// The node's ID, as the Cluster page and `wrendns cluster status` list it.
        node: String,
        /// Remove it although it is up: its connection is closed and it is refused afterwards.
        #[arg(long)]
        force: bool,
        /// Check and say what would happen, without removing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Flush the cache (everything, one name, one type, one kind), or the recursive
    /// resolver's memory.
    Flush {
        #[arg(long)]
        name: Option<String>,
        /// Also every name under `--name`.
        #[arg(long)]
        subtree: bool,
        /// Only this query type (A, AAAA, HTTPS, TYPE65), for `--name` or for every name.
        #[arg(long = "type")]
        qtype: Option<String>,
        /// Only `negative` answers (NXDOMAIN, no data) or `bogus` ones (failed lookups).
        #[arg(long)]
        kind: Option<String>,
        /// Empty the recursive resolver's memory instead: `cuts` (zone cuts and server
        /// addresses; the next lookup starts from the root), `rtts` (server round-trip
        /// times), or `all`. Not combined with the other flags.
        #[arg(long)]
        recursor: Option<String>,
        /// Only this node (its site, pod or ID); default: every node.
        #[arg(long)]
        node: Option<String>,
    },
    /// REQ: OBS-024 — what a shared configuration (a TOML file, as a Git commit would hold)
    /// would have done to the logged queries, compared with the one in effect. Changes nothing.
    Simulate {
        /// The candidate configuration (shared sections; node-local ones are ignored).
        file: std::path::PathBuf,
        /// How far back: 30m, 24h, 7d (default: `[simulate] default_window`).
        #[arg(long)]
        window: Option<String>,
        /// Where the window ends (RFC 3339 or relative, e.g. -1h; default now).
        #[arg(long)]
        until: Option<String>,
    },
    /// Why a name is or isn't blocked for a device.
    Explain {
        name: String,
        #[arg(long)]
        client: Option<String>,
    },
    /// REQ: DNS-904 (T40.3) — how the built-in recursive resolver resolves a name: where it
    /// began, then each query to each authoritative server, with the outcome and time. Really
    /// resolves the name (the resolver's zone cuts are cached afterwards).
    Trace {
        name: String,
        /// The query type (default A).
        #[arg(long = "type")]
        qtype: Option<String>,
        /// The `recursive://` upstream to ask (default: the first one).
        #[arg(long)]
        upstream: Option<String>,
    },
    /// Filter lists, with download state, unique names, and hits; `lists refresh` downloads
    /// them again now.
    Lists {
        #[command(subcommand)]
        cmd: Option<ListsCmd>,
    },
    Groups,
    Clients,
    Upstreams,
    /// Device anomalies.
    Anomalies {
        #[arg(long, default_value = "-7d")]
        since: String,
    },
    /// Agent change plans (pending first).
    Plans,
    /// Approve an agent's plan.
    Approve {
        id: String,
    },
    /// Reject an agent's plan.
    Reject {
        id: String,
    },
    /// GET any API path (`/api/v1/` may be left out), with `key=value` query parameters.
    Get {
        path: String,
        params: Vec<String>,
    },
    /// POST JSON (`--data`) to any API path.
    Post {
        path: String,
        #[arg(long)]
        data: Option<String>,
    },
    /// PUT JSON (`--data`) to any API path.
    Put {
        path: String,
        #[arg(long)]
        data: String,
    },
    /// DELETE any API path.
    Delete {
        path: String,
    },
}

/// REQ: FLT-004 — the nodes `GET /lists` names as unanswering (`missingNodes`).
fn missing_nodes(v: &Value) -> Vec<String> {
    v["missingNodes"]
        .as_array()
        .map(|m| {
            m.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// REQ: FLT-004 — whether the primary is among the unanswering nodes. The downloads are the
/// primary's, so only its silence stops `--wait`. `names` are the primary's names as
/// `missingNodes` may spell them (see `primary_names`); no known name counts as silent.
fn primary_missing(missing: &[String], names: &[String]) -> bool {
    if missing.is_empty() {
        return false;
    }
    names.is_empty() || names.iter().any(|n| missing.contains(n))
}

/// REQ: FLT-004 — the names `missingNodes` may use for the primary, from `GET /cluster`: its
/// pod, site and node ID, the non-empty ones (the API names it by the first it has, as
/// `label_of` does). Empty when the cluster can't be read or has no primary.
fn primary_names(cluster: &Value) -> Vec<String> {
    cluster["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|n| n["role"].as_str() == Some("primary")))
        .map(|n| {
            ["pod", "site", "nodeId"]
                .iter()
                .filter_map(|k| n[*k].as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Reads the primary's names (see `primary_names`); empty when the cluster can't be read.
async fn read_primary_names(api: &Api) -> Vec<String> {
    api.get("cluster")
        .await
        .map(|c| primary_names(&c))
        .unwrap_or_default()
}

/// REQ: FLT-004 — `wrendns ctl lists`.
#[derive(Debug, Subcommand)]
pub(crate) enum ListsCmd {
    /// Download every enabled list again now (or only the ones named), like `pihole -g`. In a
    /// cluster the primary downloads them (a replica forwards). Unchanged lists cost one
    /// conditional request; the filter is recompiled only if something changed.
    Refresh {
        /// Only these lists (default: every enabled list).
        names: Vec<String>,
        /// Show what would be downloaded without downloading anything.
        #[arg(long)]
        dry_run: bool,
        /// Wait until the downloads end (at most 5 minutes; exits non-zero if they haven't),
        /// then print the lists.
        #[arg(long)]
        wait: bool,
        /// Why, for the audit log (sent as `X-Wrendns-Reason`; agent tokens must give one).
        #[arg(long)]
        reason: Option<String>,
    },
}

/// REQ: OPS-010 — `wrendns ctl maintenance`.
#[derive(Debug, Subcommand)]
pub(crate) enum MaintenanceCmd {
    /// Put a node in maintenance: /readyz answers 503 (balancers and Kubernetes stop sending
    /// it new queries), every listener keeps answering, alerts and the health level leave it
    /// out until the window ends. Starting again replaces the window.
    Start {
        /// How long: `90s`, `30m`, `2h`, `1d`, or seconds (default: the node's
        /// `[node] maintenance_default_secs`, an hour).
        #[arg(long = "for", value_parser = parse_duration)]
        for_secs: Option<u32>,
        /// Why (shown on the Cluster page and in the audit log).
        #[arg(long)]
        reason: String,
        /// The node: `local` (the one `--url` points at), or a node's ID, site, or pod name.
        #[arg(long, default_value = "local")]
        node: String,
        /// On the primary under automatic failover: keep the primary role instead of handing it
        /// to another node first.
        #[arg(long)]
        no_handover: bool,
    },
    /// End a node's maintenance now.
    End {
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// Which nodes are in maintenance, until when, and why.
    Status,
}

/// REQ: CLU-014 — `wrendns ctl drill`.
#[derive(Debug, Subcommand)]
pub(crate) enum DrillCmd {
    /// Start a failover drill: for 15 s to 5 min the node stops answering the targets
    /// (everyone, `--group`, or `--client`s) while the other nodes serve. Devices without a
    /// working second DNS server lose DNS meanwhile: start with one device.
    Start {
        /// How long: `15s` to `5m`, or seconds (default 60).
        #[arg(long = "for", value_parser = parse_duration)]
        for_secs: Option<u32>,
        /// Drill one group's devices.
        #[arg(long, conflicts_with = "client")]
        group: Option<String>,
        /// Drill these devices (addresses, names, or workloads); repeat for several. With
        /// neither `--group` nor `--client`: everyone.
        #[arg(long)]
        client: Vec<String>,
        /// Why (shown with the report and in the audit log).
        #[arg(long)]
        reason: String,
        /// The node: `local` (the one `--url` points at), or a node's ID, site, or pod name.
        #[arg(long, default_value = "local")]
        node: String,
        /// Check the preconditions and list the devices without dropping anything.
        #[arg(long)]
        dry_run: bool,
        /// Answer REFUSED at once instead of nothing (faster; some devices don't try their
        /// next server on REFUSED).
        #[arg(long)]
        refused: bool,
    },
    /// End a node's drill now (the report still comes).
    Stop {
        #[arg(long, default_value = "local")]
        node: String,
    },
    /// The newest drills, or one drill's report.
    Report { id: Option<String> },
}

/// REQ: API-015, API-008 — `wrendns ctl secrets`.
#[derive(Debug, Subcommand)]
pub(crate) enum SecretsCmd {
    /// The stored secrets (name, kind, when and by whom set, which fields use them), the node's
    /// store, and every credential field with its source. Never a value.
    List,
    /// Set (or replace) a secret. The value comes from a file, or from standard input (`-`, or
    /// no `--from-file`), never from the command line (it would be in the shell's history).
    Set {
        /// The secret's name (lowercase letters, digits, `.`, `_` and `-`), as `*_ref` fields
        /// name it.
        name: String,
        /// Read the value from this file (`-`: standard input). Surrounding space is trimmed.
        #[arg(long, value_name = "FILE")]
        from_file: Option<std::path::PathBuf>,
        /// `text` (the default).
        #[arg(long, default_value = "text")]
        kind: String,
        /// Check it and say what would change, storing nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete a secret (refused while a field names it).
    Clear {
        name: String,
        /// Go ahead although a cluster member's references can't be read now (it is offline).
        #[arg(long)]
        force: bool,
        /// Say what would happen, deleting nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

/// REQ: API-015 — a secret's value from `file` (`-` or none: standard input), wiped after use.
fn secret_value(file: Option<&std::path::Path>) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut text = zeroize::Zeroizing::new(String::new());
    match file {
        Some(p) if p != std::path::Path::new("-") => {
            let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
            f.read_to_string(&mut text)
                .map_err(|e| format!("{}: {e}", p.display()))?;
        }
        _ => {
            // A terminal would echo the value and keep it in the scrollback.
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err("standard input is a terminal, which would show the value: give it with --from-file FILE, or pipe it in (`... | wrendns ctl secrets set NAME`)".into());
            }
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("standard input: {e}"))?;
        }
    }
    if text.trim().is_empty() {
        return Err(
            "the value is empty (give it with --from-file FILE, or on standard input)".into(),
        );
    }
    Ok(text)
}

/// REQ: API-015 — the stored secrets as text.
fn secrets_text(v: &Value) -> String {
    let st = &v["store"];
    let mut out = format!(
        "store on {}: {}{}{}\n",
        s(st, "node"),
        s(st, "state"),
        if s(st, "keyId").is_empty() {
            String::new()
        } else {
            format!(" (key {} from {})", s(st, "keyId"), s(st, "keySource"))
        },
        if s(st, "reason").is_empty() {
            String::new()
        } else {
            format!(": {}", s(st, "reason"))
        },
    );
    if v["stale"] == true {
        out.push_str("the primary couldn't be asked: this is this node's own copy\n");
    }
    let rows: Vec<Vec<String>> = items(v)
        .iter()
        .map(|i| {
            let used: Vec<String> = i["usedBy"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|u| format!("{} {}.{}", s(u, "kind"), s(u, "name"), s(u, "field")))
                .collect();
            vec![
                s(i, "name"),
                if i["set"] == true {
                    s(i, "health")
                } else {
                    "not set".into()
                },
                s(i, "updated"),
                s(i, "updatedBy"),
                used.join(", "),
            ]
        })
        .collect();
    out.push_str(&table(
        &["NAME", "STATE", "UPDATED", "BY", "USED BY"],
        &rows,
    ));
    let creds: Vec<Vec<String>> = v["credentials"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|c| {
            vec![
                format!("{} {}", s(c, "kind"), s(c, "entry")),
                s(c, "field"),
                s(c, "source"),
                s(c, "at"),
                if c["readable"] == true {
                    "yes".into()
                } else {
                    format!("no: {}", s(c, "reason"))
                },
            ]
        })
        .collect();
    if !creds.is_empty() {
        out.push('\n');
        out.push_str(&table(
            &["ENTRY", "FIELD", "SOURCE", "AT", "READABLE"],
            &creds,
        ));
    }
    out
}

/// REQ: API-015 — what a set or clear did.
fn secret_change_text(v: &Value) -> String {
    let name = s(&v["secret"], "name");
    let mut out = if v["applied"] == true {
        if v["wouldDelete"] == true {
            format!("deleted `{name}`\n")
        } else if v["wouldReplace"] == true {
            format!("replaced `{name}`\n")
        } else {
            format!("stored `{name}`\n")
        }
    } else if v["wouldDelete"] == true {
        format!("would delete `{name}` (dry run)\n")
    } else if v["wouldReplace"] == true {
        format!("would replace `{name}` (dry run)\n")
    } else {
        format!("would store `{name}` (dry run)\n")
    };
    for u in v["usedBy"].as_array().map_or(&[][..], Vec::as_slice) {
        let _ = writeln!(
            out,
            "  used by {} {}.{}",
            s(u, "kind"),
            s(u, "name"),
            s(u, "field")
        );
    }
    for w in v["warnings"].as_array().map_or(&[][..], Vec::as_slice) {
        let _ = writeln!(out, "note: {}", w.as_str().unwrap_or_default());
    }
    out
}

/// REQ: CLU-013 — `wrendns ctl rollout`.
#[derive(Debug, Subcommand)]
pub(crate) enum RolloutCmd {
    /// The version baking, the canaries and what each runs, the time left, the guard's
    /// readings, and the pin.
    Status,
    /// Give the version baking to every node now.
    Promote,
    /// Stop the version baking: pin the cluster to the stable version before it.
    Abort,
}

/// A value safe in one path segment (node names are IDs, sites, or pod names).
fn path_segment(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `90s`, `30m`, `2h`, `1d`, or plain seconds.
pub(crate) fn parse_duration(s: &str) -> Result<u32, String> {
    let s = s.trim();
    let (num, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    let n: u32 = num
        .parse()
        .map_err(|_| format!("`{s}`: a number with s, m, h, or d (e.g. 2h)"))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("`{s}`: the unit is s, m, h, or d (e.g. 30m)")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("`{s}` is too long"))
}

/// What a quick rule applies to.
#[derive(Debug, clap::Args)]
pub(crate) struct RuleArgs {
    pub(crate) domain: String,
    /// Stop after this many minutes (default: until removed).
    #[arg(long = "for")]
    pub(crate) minutes: Option<u32>,
    /// Only these groups (repeatable).
    #[arg(long = "group")]
    pub(crate) groups: Vec<String>,
    /// Only these devices: names, IPs, or CIDRs (repeatable).
    #[arg(long = "device")]
    pub(crate) devices: Vec<String>,
    /// Why (shown with every decision it makes).
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// Show what would change without changing it.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

/// A connection to one node's API.
struct Api {
    client: wrendns_filter::fetch::Client,
    base: String,
    token: String,
}

impl Api {
    fn url(&self, path: &str) -> String {
        let p = path.trim_start_matches('/');
        let p = p.strip_prefix("api/v1/").unwrap_or(p);
        format!("{}/api/v1/{p}", self.base.trim_end_matches('/'))
    }

    async fn call(
        &self,
        method: http::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        self.call_with_reason(method, path, body, None).await
    }

    /// [`Self::call`] with an `X-Wrendns-Reason` header (AGT-005: agent tokens must say why).
    async fn call_with_reason(
        &self,
        method: http::Method,
        path: &str,
        body: Option<&Value>,
        reason: Option<&str>,
    ) -> Result<Value, String> {
        let url = self.url(path);
        let mut req = http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header("authorization", format!("Bearer {}", self.token))
            .header("accept", "application/json");
        if let Some(r) = reason.map(str::trim).filter(|r| !r.is_empty()) {
            // REQ: AGT-005 (ADR-1028) — both spellings, for a node not yet upgraded.
            req = req
                .header(wrendns_api::auth::routes::REASON, r)
                .header(wrendns_api::legacy::REASON, r);
        }
        let bytes = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                serde_json::to_vec(b).map_err(|e| e.to_string())?
            }
            None => Vec::new(),
        };
        let req = req.body(bytes).map_err(|e| e.to_string())?;
        let resp = self
            .client
            .request(req, MAX_ANSWER)
            .await
            .map_err(|e| format!("can't reach {url}: {}", e.message))?;
        let status = resp.status();
        let body = resp.into_body();
        let v: Value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()))
        };
        if status.is_success() {
            Ok(v)
        } else {
            // problem+json: say what's wrong and how to fix it.
            let title = v
                .get("detail")
                .or_else(|| v.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let hint = v
                .get("hint")
                .and_then(Value::as_str)
                .map_or_else(String::new, |h| format!(" ({h})"));
            Err(format!("HTTP {status}: {title}{hint}"))
        }
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        self.call(http::Method::GET, path, None).await
    }
}

/// A query string from `(key, value)` pairs (values percent-encoded).
fn query(pairs: &[(&str, Option<String>)]) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    char::from(b).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    let parts: Vec<String> = pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", enc(v))))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

/// A table: columns padded to their widest cell.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if let Some(x) = w.get_mut(i) {
                *x = (*x).max(c.chars().count());
            }
        }
    }
    let mut out = String::new();
    let line = |cells: Vec<String>, out: &mut String| {
        let s: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w.get(i).copied().unwrap_or(0)))
            .collect();
        let _ = writeln!(out, "{}", s.join("  ").trim_end());
    };
    line(head.iter().map(|h| (*h).to_owned()).collect(), &mut out);
    for r in rows {
        line(r.clone(), &mut out);
    }
    out
}

/// REQ: DNS-904 — the text of a recursive lookup's trace: one line per step.
fn trace_text(v: &Value) -> String {
    let mut out = format!(
        "{} {} via {}: {}",
        s(v, "name"),
        s(v, "qtype"),
        s(v, "upstream"),
        match (v.get("rcode").and_then(Value::as_str), v.get("error")) {
            (Some(rc), _) => format!("{rc}, {} records", s(v, "answers")),
            (None, Some(e)) if !e.is_null() => format!("failed: {}", s(v, "error")),
            _ => "no answer".to_owned(),
        }
    );
    let _ = writeln!(out, " ({} us)", s(v, "totalMicros"));
    for st in v
        .get("steps")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        if s(st, "kind") == "start" {
            let _ = writeln!(
                out,
                "  start at {} from the {} ({})",
                s(st, "zone"),
                s(st, "outcome"),
                s(st, "detail")
            );
        } else {
            let _ = writeln!(
                out,
                "  {} {} -> ask {} {} of {}: {} {} ({} us)",
                s(st, "server"),
                s(st, "transport"),
                s(st, "qname"),
                s(st, "qtype"),
                s(st, "zone"),
                s(st, "outcome"),
                s(st, "detail"),
                s(st, "micros")
            );
        }
    }
    out
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Null) | None => String::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))
            .collect::<Vec<_>>()
            .join(", "),
        Some(x) => x.to_string(),
    }
}

fn items(v: &Value) -> &[Value] {
    v.get("items")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A quick rule's ID from its domain (`block ads.example.com` → `ads-example-com`).
fn rule_id(action: &str, domain: &str) -> String {
    let d: String = domain
        .trim_end_matches('.')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    format!("{action}-{d}")
}

/// The HTTP client for a node's API, also trusting the certificates in `ca` (a node's
/// self-signed `[api] tls`, ADR-149).
pub(crate) fn client(ca: Option<&Path>) -> Result<wrendns_filter::fetch::Client, String> {
    let resolver = crate::node_resolver::shared();
    match ca {
        Some(p) => wrendns_filter::fetch::Client::with_ca_file(resolver, &p.to_string_lossy()),
        None => wrendns_filter::fetch::Client::new(resolver, &[]),
    }
}

/// Runs `cmd` against `base` with `token`; returns the text to print. `ca`: see [`client`].
#[allow(clippy::too_many_lines)] // one arm per command
pub(crate) async fn run(
    base: &str,
    ca: Option<&Path>,
    token: &str,
    cmd: CtlCommand,
    json_out: bool,
) -> Result<String, String> {
    let api = Api {
        client: client(ca)?,
        base: base.to_owned(),
        token: token.to_owned(),
    };
    let pretty = |v: &Value| serde_json::to_string_pretty(v).unwrap_or_default();
    // Raw calls print JSON whatever --json says.
    let (v, render): Rendered = match cmd {
        CtlCommand::Get { path, params } => {
            let pairs: Vec<(String, String)> = params
                .iter()
                .filter_map(|p| p.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
                .collect();
            let q: Vec<(&str, Option<String>)> = pairs
                .iter()
                .map(|(k, v)| (k.as_str(), Some(v.clone())))
                .collect();
            (api.get(&format!("{path}{}", query(&q))).await?, None)
        }
        CtlCommand::Post { path, data } => {
            let body = data
                .map(|d| serde_json::from_str(&d).map_err(|e| format!("--data: {e}")))
                .transpose()?;
            (
                api.call(http::Method::POST, &path, Some(&body.unwrap_or(json!({}))))
                    .await?,
                None,
            )
        }
        CtlCommand::Put { path, data } => {
            let body: Value = serde_json::from_str(&data).map_err(|e| format!("--data: {e}"))?;
            (api.call(http::Method::PUT, &path, Some(&body)).await?, None)
        }
        CtlCommand::Delete { path } => (api.call(http::Method::DELETE, &path, None).await?, None),
        CtlCommand::Simulate {
            file,
            window,
            until,
        } => {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let config: Value = toml::from_str::<toml::Value>(&text)
                .map_err(|e| format!("{}: {e}", file.display()))
                .and_then(|t| serde_json::to_value(t).map_err(|e| e.to_string()))?;
            let body = json!({"config": config, "window": window, "until": until});
            (
                api.call(http::Method::POST, "simulate", Some(&body))
                    .await?,
                Some(Box::new(simulation_text) as Box<dyn Fn(&Value) -> String>),
            )
        }
        CtlCommand::Status => {
            let info = api.get("system/info").await?;
            let sum = api.get("stats/summary?from=-24h").await?;
            let v = json!({"system": info, "summary": sum});
            (
                v,
                Some(Box::new(|v: &Value| {
                    let i = &v["system"];
                    let su = &v["summary"];
                    format!(
                        "WrenDNS {} on {} (up {}s)\nlast 24 h: {} queries, {}% blocked, {}% from cache, {} clients\n",
                        s(i, "version"),
                        s(i, "node"),
                        s(i, "uptimeSeconds"),
                        s(su, "queries"),
                        s(su, "blockedPercent"),
                        s(su, "cacheHitPercent"),
                        s(su, "activeClients"),
                    )
                })),
            )
        }
        CtlCommand::Queries {
            name,
            client,
            status,
            from,
            limit,
        } => {
            let q = query(&[
                ("name", name),
                ("client", client),
                ("status", status),
                ("from", Some(from)),
                ("limit", Some(limit.to_string())),
            ]);
            (
                api.get(&format!("queries{q}")).await?,
                Some(Box::new(|v: &Value| {
                    let rows: Vec<Vec<String>> = items(v)
                        .iter()
                        .map(|r| {
                            let who = s(r, "clientName");
                            vec![
                                s(r, "time"),
                                if who.is_empty() { s(r, "client") } else { who },
                                s(r, "qtype"),
                                s(r, "name"),
                                s(r, "status"),
                                s(r, "list"),
                                format!("{} ms", s(r, "totalMs")),
                            ]
                        })
                        .collect();
                    table(
                        &["TIME", "CLIENT", "TYPE", "NAME", "STATUS", "LIST", "TOOK"],
                        &rows,
                    )
                })),
            )
        }
        CtlCommand::Top { kind, from, limit } => {
            let q = query(&[
                ("kind", Some(kind)),
                ("from", Some(from)),
                ("limit", Some(limit.to_string())),
            ]);
            (
                api.get(&format!("stats/top{q}")).await?,
                Some(Box::new(|v: &Value| {
                    let rows: Vec<Vec<String>> = items(v)
                        .iter()
                        .map(|r| {
                            let label = s(r, "name");
                            vec![
                                if label.is_empty() { s(r, "key") } else { label },
                                s(r, "count"),
                            ]
                        })
                        .collect();
                    table(&["NAME", "COUNT"], &rows)
                })),
            )
        }
        CtlCommand::Block(a) => (rule(&api, "block", a).await?, Some(Box::new(rule_done))),
        CtlCommand::Allow(a) => (rule(&api, "allow", a).await?, Some(Box::new(rule_done))),
        CtlCommand::Unrule { id } => (
            api.call(http::Method::DELETE, &format!("rules/{id}"), None)
                .await?,
            Some(Box::new(|_: &Value| "removed\n".to_owned())),
        ),
        CtlCommand::Rules => (
            api.get("rules").await?,
            Some(Box::new(|v: &Value| {
                let rows: Vec<Vec<String>> = items(v)
                    .iter()
                    .map(|r| {
                        vec![
                            s(r, "id"),
                            s(r, "action"),
                            s(r, "domain"),
                            s(r, "groups"),
                            s(r, "devices"),
                            s(r, "expires"),
                            s(r, "note"),
                        ]
                    })
                    .collect();
                table(
                    &[
                        "ID", "ACTION", "DOMAIN", "GROUPS", "DEVICES", "EXPIRES", "NOTE",
                    ],
                    &rows,
                )
            })),
        ),
        CtlCommand::Pause { minutes, group } => (
            api.call(
                http::Method::POST,
                "blocking/pause",
                Some(&json!({"minutes": minutes, "group": group})),
            )
            .await?,
            Some(Box::new(move |_: &Value| {
                format!("blocking paused for {minutes} minutes\n")
            })),
        ),
        CtlCommand::Resume { group } => (
            api.call(
                http::Method::POST,
                "blocking/resume",
                Some(&json!({"group": group})),
            )
            .await?,
            Some(Box::new(|_: &Value| "blocking resumed\n".to_owned())),
        ),
        // REQ: CLU-013
        CtlCommand::Rollout(c) => rollout(&api, c).await?,
        // REQ: API-015
        CtlCommand::Secrets(SecretsCmd::List) => {
            (api.get("secrets").await?, Some(Box::new(secrets_text)))
        }
        CtlCommand::Secrets(SecretsCmd::Set {
            name,
            from_file,
            kind,
            dry_run,
        }) => {
            let value = secret_value(from_file.as_deref())?;
            let body = json!({"value": value.trim(), "kind": kind});
            drop(value);
            (
                api.call(
                    http::Method::PUT,
                    &format!(
                        "secrets/{}{}",
                        path_segment(&name),
                        if dry_run { "?dryRun=true" } else { "" }
                    ),
                    Some(&body),
                )
                .await?,
                Some(Box::new(secret_change_text)),
            )
        }
        CtlCommand::Secrets(SecretsCmd::Clear {
            name,
            force,
            dry_run,
        }) => (
            api.call(
                http::Method::DELETE,
                &format!(
                    "secrets/{}?force={force}&dryRun={dry_run}",
                    path_segment(&name)
                ),
                None,
            )
            .await?,
            Some(Box::new(secret_change_text)),
        ),
        CtlCommand::Versions => (
            api.get("cluster/versions").await?,
            Some(Box::new(versions_text)),
        ),
        CtlCommand::Pin {
            version,
            reason,
            dry_run,
        } => (
            api.call(
                http::Method::POST,
                &format!(
                    "cluster/versions/{}/pin{}",
                    path_segment(&version),
                    if dry_run { "?dryRun=true" } else { "" }
                ),
                Some(&json!({ "reason": reason })),
            )
            .await?,
            Some(Box::new(action_text)),
        ),
        CtlCommand::Unpin { dry_run } => (
            api.call(
                http::Method::DELETE,
                &format!("cluster/pin{}", if dry_run { "?dryRun=true" } else { "" }),
                None,
            )
            .await?,
            Some(Box::new(action_text)),
        ),
        // REQ: CLU-001 (ADR-155)
        CtlCommand::RemoveNode {
            node,
            force,
            dry_run,
        } => (
            api.call(
                http::Method::DELETE,
                &format!(
                    "cluster/nodes/{}?force={force}&dryRun={dry_run}",
                    path_segment(&node)
                ),
                None,
            )
            .await?,
            Some(Box::new(removal_text)),
        ),
        // REQ: OPS-010
        CtlCommand::Maintenance(MaintenanceCmd::Start {
            for_secs,
            reason,
            node,
            no_handover,
        }) => (
            api.call(
                http::Method::POST,
                &format!("nodes/{}/maintenance", path_segment(&node)),
                Some(&json!({"forSecs": for_secs, "reason": reason, "handover": !no_handover})),
            )
            .await?,
            Some(Box::new(|v: &Value| {
                let w = &v["window"];
                let mut out = format!(
                    "{} is in maintenance until {} ({}): not ready for new traffic, still answering\n",
                    s(v, "node"),
                    s(w, "until"),
                    s(w, "reason")
                );
                match s(v, "handover").as_str() {
                    "started" => out.push_str("handing the primary role to another node (configuration changes pause for about 30 s)\n"),
                    _ if !s(v, "note").is_empty() => {
                        let _ = writeln!(out, "note: {}", s(v, "note"));
                    }
                    _ => {}
                }
                out
            })),
        ),
        CtlCommand::Maintenance(MaintenanceCmd::End { node }) => (
            api.call(
                http::Method::DELETE,
                &format!("nodes/{}/maintenance", path_segment(&node)),
                None,
            )
            .await?,
            Some(Box::new(|v: &Value| {
                let note = s(v, "note");
                if note.is_empty() {
                    format!(
                        "{}: maintenance ended; ready for traffic again\n",
                        s(v, "node")
                    )
                } else {
                    format!("{}: {note}\n", s(v, "node"))
                }
            })),
        ),
        CtlCommand::Maintenance(MaintenanceCmd::Status) => (
            api.get("system/health").await?,
            Some(Box::new(|v: &Value| {
                let rows: Vec<Vec<String>> = v["maintenance"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .map(|m| vec![s(m, "node"), s(m, "until"), s(m, "reason"), s(m, "by")])
                    .collect();
                if rows.is_empty() {
                    "no node is in maintenance\n".to_owned()
                } else {
                    table(&["NODE", "UNTIL", "REASON", "BY"], &rows)
                }
            })),
        ),
        // REQ: CLU-014
        CtlCommand::Drill(DrillCmd::Start {
            for_secs,
            group,
            client,
            reason,
            node,
            dry_run,
            refused,
        }) => {
            let mode = if refused { "refused" } else { "drop" };
            let targets = match (group, client.is_empty()) {
                (Some(g), _) => json!({ "group": g }),
                (None, false) => json!({ "clients": client }),
                (None, true) => json!("all"),
            };
            (
                api.call(
                    http::Method::POST,
                    &format!(
                        "nodes/{}/drill{}",
                        path_segment(&node),
                        if dry_run { "?dryRun=true" } else { "" }
                    ),
                    Some(&json!({"forSecs": for_secs, "targets": targets, "reason": reason, "mode": mode})),
                )
                .await?,
                Some(Box::new(|v: &Value| {
                    let mut out = String::new();
                    for c in v["checks"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        let ok = c["ok"].as_bool().unwrap_or(false);
                        let _ = writeln!(
                            out,
                            "{} {}",
                            if ok { "ok  " } else { "FAIL" },
                            s(c, "detail")
                        );
                    }
                    if v["dryRun"].as_bool().unwrap_or(false) {
                        let _ = writeln!(
                            out,
                            "would stop answering {} of the {} devices seen in the last hour: {}",
                            v["targetsResolved"],
                            v["baseline"],
                            v["devices"]
                                .as_array()
                                .map(Vec::as_slice)
                                .unwrap_or_default()
                                .iter()
                                .map(|d| d["name"]
                                    .as_str()
                                    .unwrap_or_else(|| d["client"].as_str().unwrap_or(""))
                                    .to_owned())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "drill {} on {} until {}: {}\nthe report follows about a minute after it ends: wrendns ctl drill report {}",
                            s(v, "id"),
                            s(v, "node"),
                            s(v, "until"),
                            s(v, "preview"),
                            s(v, "id")
                        );
                    }
                    out
                })),
            )
        }
        CtlCommand::Drill(DrillCmd::Stop { node }) => (
            api.call(
                http::Method::DELETE,
                &format!("nodes/{}/drill", path_segment(&node)),
                None,
            )
            .await?,
            Some(Box::new(|v: &Value| {
                format!("{}: {}\n", s(v, "node"), s(v, "preview"))
            })),
        ),
        CtlCommand::Drill(DrillCmd::Report { id: Some(id) }) => (
            api.get(&format!("drills/{}", path_segment(&id))).await?,
            Some(Box::new(|v: &Value| {
                let mut out = format!(
                    "{} on {}: {} followed, {} stuck, {} quiet; coverage {}\n",
                    s(v, "targets"),
                    s(v, "node"),
                    v["followed"],
                    v["stuck"],
                    v["quiet"],
                    v.get("coveragePercent")
                        .map_or_else(|| "–".to_owned(), |c| format!("{c} %"))
                );
                let rows: Vec<Vec<String>> = v["devices"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .map(|d| {
                        vec![
                            d["name"]
                                .as_str()
                                .map_or_else(|| s(d, "client"), str::to_owned),
                            s(d, "verdict"),
                            d["dropped"].to_string(),
                            d.get("timeToFailoverMs")
                                .map_or_else(String::new, |t| format!("{t} ms")),
                            match d.get("returned").and_then(Value::as_bool) {
                                Some(true) => "came back".into(),
                                Some(false) => "stayed".into(),
                                None => String::new(),
                            },
                        ]
                    })
                    .collect();
                out.push_str(&table(
                    &["DEVICE", "VERDICT", "UNANSWERED", "FAILOVER", "AFTER"],
                    &rows,
                ));
                out
            })),
        ),
        CtlCommand::Drill(DrillCmd::Report { id: None }) => (
            api.get("drills?limit=10").await?,
            Some(Box::new(|v: &Value| {
                let rows: Vec<Vec<String>> = v["items"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .map(|d| {
                        vec![
                            s(d, "id"),
                            s(d, "node"),
                            s(d, "since"),
                            s(d, "targets"),
                            s(d, "status"),
                            d.get("coveragePercent")
                                .map_or_else(String::new, |c| format!("{c} %")),
                            d["stuck"].to_string(),
                        ]
                    })
                    .collect();
                if rows.is_empty() {
                    "no drills yet\n".to_owned()
                } else {
                    table(
                        &[
                            "ID", "NODE", "SINCE", "TARGETS", "STATUS", "COVERAGE", "STUCK",
                        ],
                        &rows,
                    )
                }
            })),
        ),
        CtlCommand::Flush {
            name,
            subtree,
            qtype,
            kind,
            recursor,
            node,
        } => (
            api.call(
                http::Method::POST,
                "cache/flush",
                Some(&flush_body(name, subtree, qtype, kind, recursor, node)),
            )
            .await?,
            Some(Box::new(|v: &Value| {
                let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
                let recursor: u64 = v.get("nodes").and_then(Value::as_array).map_or(0, |a| {
                    a.iter()
                        .filter_map(|x| x.get("recursorRemoved")?.as_u64())
                        .sum()
                });
                if recursor > 0 {
                    format!("flushed {recursor} recursor entries\n")
                } else {
                    format!("flushed {} entries\n", n("totalRemoved"))
                }
            })),
        ),
        CtlCommand::Explain { name, client } => (
            api.get(&format!(
                "explain{}",
                query(&[("name", Some(name)), ("client", client)])
            ))
            .await?,
            Some(Box::new(|v: &Value| format!("{}\n", s(v, "summary")))),
        ),
        CtlCommand::Trace {
            name,
            qtype,
            upstream,
        } => (
            api.get(&format!(
                "recursor/trace{}",
                query(&[
                    ("name", Some(name)),
                    ("qtype", qtype),
                    ("upstream", upstream)
                ])
            ))
            .await?,
            Some(Box::new(trace_text)),
        ),
        CtlCommand::Lists { cmd: None } => (api.get("lists").await?, Some(Box::new(lists_text))),
        // REQ: FLT-004 — "update lists now".
        CtlCommand::Lists {
            cmd:
                Some(ListsCmd::Refresh {
                    names,
                    dry_run,
                    wait,
                    reason,
                }),
        } => {
            let body = if names.is_empty() {
                json!({})
            } else {
                json!({ "names": names })
            };
            let r = api
                .call_with_reason(
                    http::Method::POST,
                    &format!("lists/refresh{}", if dry_run { "?dryRun=true" } else { "" }),
                    Some(&body),
                    reason.as_deref(),
                )
                .await?;
            if wait && !dry_run {
                let queued: Vec<String> = r["queued"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
                let mut primary = read_primary_names(&api).await;
                let mut polls: u32 = 0;
                let lists = loop {
                    let v = api.get("lists").await?;
                    // A replica whose primary didn't answer shows its own view: it can't tell
                    // whether the downloads ended. A peer that misses only its hits doesn't stop
                    // the wait (REQ: FLT-004). The primary's names are read once and again only
                    // when unknown or every 10 polls (a failover moves them).
                    let missing = missing_nodes(&v);
                    if !missing.is_empty() {
                        polls += 1;
                        if primary.is_empty() || polls.is_multiple_of(10) {
                            primary = read_primary_names(&api).await;
                        }
                    }
                    if !missing.is_empty() && primary_missing(&missing, &primary) {
                        return Err(format!(
                            "{}can't follow the downloads: {} didn't answer; check again with `wrendns ctl lists`",
                            refresh_text(&r),
                            missing.join(", ")
                        ));
                    }
                    let busy = items(&v).iter().any(|l| {
                        l["refreshing"].as_bool() == Some(true)
                            && queued.iter().any(|q| l["name"].as_str() == Some(q))
                    });
                    if !busy {
                        break v;
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "{}{}lists still downloading after 5 minutes; check again with `wrendns ctl lists`",
                            refresh_text(&r),
                            lists_text(&v)
                        ));
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                };
                (
                    json!({ "refresh": r, "lists": lists }),
                    Some(Box::new(|v: &Value| {
                        format!("{}{}", refresh_text(&v["refresh"]), lists_text(&v["lists"]))
                    })),
                )
            } else {
                (r, Some(Box::new(refresh_text)))
            }
        }
        CtlCommand::Groups => {
            named(&api, "groups", &["name", "lists", "blockMode", "networks"]).await?
        }
        CtlCommand::Clients => named(&api, "clients", &["name", "match", "groups"]).await?,
        CtlCommand::Upstreams => {
            named(
                &api,
                "upstreams",
                &["name", "endpoint", "breaker", "latencyEwmaMs"],
            )
            .await?
        }
        CtlCommand::Anomalies { since } => (
            api.get(&format!(
                "analytics/anomalies{}",
                query(&[("since", Some(since))])
            ))
            .await?,
            Some(Box::new(|v: &Value| {
                let rows: Vec<Vec<String>> = items(v)
                    .iter()
                    .map(|r| {
                        let who = s(r, "clientName");
                        vec![
                            s(r, "windowStart"),
                            if who.is_empty() { s(r, "client") } else { who },
                            s(r, "kind"),
                            s(r, "detail"),
                        ]
                    })
                    .collect();
                table(&["WHEN", "DEVICE", "KIND", "DETAIL"], &rows)
            })),
        ),
        CtlCommand::Plans => {
            named(&api, "plans", &["id", "state", "tool", "summary", "reason"]).await?
        }
        CtlCommand::Approve { id } => (
            api.call(
                http::Method::POST,
                &format!("plans/{id}/approve"),
                Some(&json!({})),
            )
            .await?,
            Some(Box::new(|_: &Value| {
                "approved: the agent can apply it now\n".to_owned()
            })),
        ),
        CtlCommand::Reject { id } => (
            api.call(
                http::Method::POST,
                &format!("plans/{id}/reject"),
                Some(&json!({})),
            )
            .await?,
            Some(Box::new(|_: &Value| "rejected\n".to_owned())),
        ),
    };
    Ok(match render {
        Some(r) if !json_out => r(&v),
        _ => format!("{}\n", pretty(&v)),
    })
}

type Rendered = (Value, Option<Box<dyn Fn(&Value) -> String>>);

/// REQ: FLT-004 — `wrendns ctl lists`: one row per list.
fn lists_text(v: &Value) -> String {
    let rows: Vec<Vec<String>> = items(v)
        .iter()
        .map(|r| {
            vec![
                s(r, "name"),
                s(r, "kind"),
                if r["refreshing"].as_bool() == Some(true) {
                    "refreshing".to_owned()
                } else {
                    s(r, "state")
                },
                s(r, "entries"),
                s(r, "unique"),
                s(r, "hits"),
            ]
        })
        .collect();
    table(&["LIST", "KIND", "STATE", "NAMES", "UNIQUE", "HITS"], &rows)
}

/// REQ: FLT-004 — what a refresh queued.
fn refresh_text(v: &Value) -> String {
    let mut out = String::new();
    let queued = s(v, "queued");
    let node = s(v, "node");
    let on = if node.is_empty() {
        String::new()
    } else {
        format!(" on {node}")
    };
    if v["dryRun"].as_bool() == Some(true) {
        let _ = writeln!(out, "would refresh{on}: {}", or_none(&queued));
    } else {
        let _ = writeln!(out, "refreshing{on}: {}", or_none(&queued));
    }
    for k in v["skipped"].as_array().map_or(&[][..], Vec::as_slice) {
        let _ = writeln!(out, "skipped {} ({})", s(k, "name"), s(k, "reason"));
    }
    let _ = writeln!(out, "{}", s(v, "note"));
    out
}

fn or_none(v: &str) -> &str {
    if v.is_empty() { "nothing" } else { v }
}

/// REQ: OBS-024 — a simulation as text: the counts, then the top names of each kind.
fn simulation_text(v: &Value) -> String {
    let mut out = String::new();
    if v["available"] == Value::Bool(false) {
        let _ = writeln!(out, "not simulated: {}", s(v, "reason"));
        return out;
    }
    if v["applicable"] == Value::Bool(false) {
        out.push_str("nothing to simulate: the change can't affect how queries are answered\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{} logged queries from {} to {}{}",
        s(v, "rows"),
        s(v, "from"),
        s(v, "to"),
        if v["partial"] == Value::Bool(true) {
            " (partial: the row or time bound was reached)"
        } else {
            ""
        }
    );
    let classes = [
        ("newlyBlocked", "newly blocked"),
        ("newlyAllowed", "newly allowed"),
        ("changedRoute", "changed route"),
        ("changedAnswer", "changed answer"),
    ];
    let rows: Vec<Vec<String>> = classes
        .iter()
        .map(|(k, label)| {
            vec![
                (*label).to_owned(),
                s(&v[*k], "queries"),
                s(&v[*k], "devices"),
            ]
        })
        .chain([vec![
            "unchanged".to_owned(),
            s(v, "unchanged"),
            String::new(),
        ]])
        .collect();
    out.push_str(&table(&["", "QUERIES", "DEVICES"], &rows));
    for (k, label) in classes {
        let names = v[k]["topNames"].as_array().map_or(&[][..], Vec::as_slice);
        if names.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{label}:");
        let rows: Vec<Vec<String>> = names
            .iter()
            .map(|n| vec![s(n, "name"), s(n, "queries"), s(n, "devices"), s(n, "list")])
            .collect();
        out.push_str(&table(&["NAME", "QUERIES", "DEVICES", "BY"], &rows));
    }
    for k in ["notes", "missingNodes"] {
        let t = s(v, k);
        if !t.is_empty() {
            let _ = writeln!(out, "\n{k}: {t}");
        }
    }
    out
}

/// REQ: CLU-013 — `rollout status|promote|abort`.
async fn rollout(api: &Api, c: RolloutCmd) -> Result<Rendered, String> {
    Ok(match c {
        RolloutCmd::Status => (
            api.get("cluster/rollout").await?,
            Some(Box::new(rollout_text)),
        ),
        RolloutCmd::Promote => (
            api.call(
                http::Method::POST,
                "cluster/rollout/promote",
                Some(&json!({})),
            )
            .await?,
            Some(Box::new(action_text)),
        ),
        RolloutCmd::Abort => (
            api.call(
                http::Method::POST,
                "cluster/rollout/abort",
                Some(&json!({})),
            )
            .await?,
            Some(Box::new(action_text)),
        ),
    })
}

/// REQ: CLU-013 — a rollout status as text.
#[allow(clippy::too_many_lines)] // stage, guard, pin, then the nodes
fn rollout_text(v: &Value) -> String {
    let mut out = String::new();
    let canaries = s(v, "canaries");
    let _ = writeln!(
        out,
        "stable version {}; canaries: {}",
        s(v, "stable"),
        if canaries.is_empty() {
            "none (changes reach every node at once)".to_owned()
        } else {
            canaries
        }
    );
    match s(v, "stage").as_str() {
        "canary" => {
            let _ = writeln!(
                out,
                "version {} bakes on {} and the primary: {} s left (until {})",
                s(v, "version"),
                s(v, "rolloutCanaries"),
                s(v, "secondsLeft"),
                s(v, "bakeEnds")
            );
        }
        "waiting" => {
            let _ = writeln!(
                out,
                "a change waits for a canary node to come online (since {})",
                s(v, "waitingSince")
            );
        }
        _ => {}
    }
    if let Some(r) = v.get("readings").filter(|r| !r.is_null()) {
        let pct = |k: &str| {
            r.get(k)
                .and_then(Value::as_f64)
                .map_or_else(|| "-".to_owned(), |x| format!("{x:.1}%"))
        };
        let _ = writeln!(
            out,
            "guard: SERVFAIL {} before, {} during ({} answers){}",
            pct("beforePercent"),
            pct("afterPercent"),
            s(r, "answers"),
            r.get("reason")
                .and_then(Value::as_str)
                .map_or_else(String::new, |x| format!(": {x}"))
        );
    }
    if let Some(p) = v.get("pinned").filter(|p| !p.is_null()) {
        let _ = writeln!(
            out,
            "PINNED to version {} since {} by {}: {}",
            s(p, "to"),
            s(p, "since"),
            s(p, "by"),
            s(p, "reason")
        );
        let changes = s(p, "changes");
        if !changes.is_empty() {
            let _ = writeln!(out, "held back: {changes}");
        }
    }
    if let Some(skipped) = v.get("skipped").and_then(Value::as_str) {
        let _ = writeln!(out, "last change went to every node at once: {skipped}");
    }
    let rows: Vec<Vec<String>> = v["nodes"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|n| {
            vec![
                s(n, "node"),
                s(n, "site"),
                if n["canary"] == Value::Bool(true) {
                    "canary"
                } else {
                    ""
                }
                .to_owned(),
                s(n, "appliedSeq"),
                if n["connected"] == Value::Bool(false) {
                    "gone"
                } else if n["ready"] == Value::Bool(true) {
                    "ready"
                } else {
                    "not ready"
                }
                .to_owned(),
                format!("{}%", s(n, "servfailPercent")),
            ]
        })
        .collect();
    if !rows.is_empty() {
        out.push_str(&table(
            &["NODE", "SITE", "", "RUNS", "STATE", "SERVFAIL"],
            &rows,
        ));
    }
    out
}

/// REQ: CLU-013 — the kept versions as a table.
fn versions_text(v: &Value) -> String {
    let rows: Vec<Vec<String>> = items(v)
        .iter()
        .map(|r| {
            let mut outcome = s(r, "outcome");
            if !s(r, "pinnedTo").is_empty() {
                outcome = format!("{outcome} {}", s(r, "pinnedTo"));
            }
            vec![
                format!(
                    "{}{}",
                    s(r, "version"),
                    if r["current"] == Value::Bool(true) {
                        " *"
                    } else {
                        ""
                    }
                ),
                s(r, "created"),
                outcome,
                s(r, "by"),
                if r["pinnable"] == Value::Bool(true) {
                    "yes"
                } else {
                    "no"
                }
                .to_owned(),
            ]
        })
        .collect();
    table(&["VERSION", "CREATED", "OUTCOME", "BY", "PINNABLE"], &rows)
}

/// REQ: CLU-013 — what a rollout or pin action did.
/// REQ: CLU-001 (ADR-155) — what removing a node did, or would do.
fn removal_text(v: &Value) -> String {
    let done = v["removed"] == Value::Bool(true);
    let site = s(v, "site");
    let mut out = format!(
        "{} {}{}: {} voter(s) left, automatic failover {}\n",
        if done {
            "removed"
        } else {
            "dry run: would remove"
        },
        s(v, "nodeId"),
        if site.is_empty() {
            String::new()
        } else {
            format!(" (site {site})")
        },
        v["votersAfter"],
        if v["automaticFailoverAfter"] == Value::Bool(true) {
            "still on"
        } else {
            "off"
        },
    );
    if let Some(notes) = v["notes"].as_array() {
        for n in notes.iter().filter_map(Value::as_str) {
            let _ = writeln!(out, "note: {n}");
        }
    }
    out
}

fn action_text(v: &Value) -> String {
    let mut out = format!(
        "{}{}
",
        if v["dryRun"] == Value::Bool(true) {
            "dry run: "
        } else {
            ""
        },
        s(v, "done")
    );
    let changes = s(v, "changes");
    if !changes.is_empty() {
        let _ = writeln!(out, "changes: {changes}");
    }
    out
}

fn rule_done(v: &Value) -> String {
    if v.get("dryRun").and_then(Value::as_bool) == Some(true) {
        format!("dry run: {}\n", s(v, "summary"))
    } else {
        format!("done: {}\n", s(v, "summary"))
    }
}

async fn rule(api: &Api, action: &str, a: RuleArgs) -> Result<Value, String> {
    let id = rule_id(action, &a.domain);
    let body = json!({
        "action": action,
        "domain": a.domain,
        "forMinutes": a.minutes,
        "groups": a.groups,
        "devices": a.devices,
        "note": a.note,
    });
    let path = format!("rules/{id}{}", if a.dry_run { "?dryRun=true" } else { "" });
    api.call(http::Method::PUT, &path, Some(&body)).await
}

/// A list endpoint shown as a table of `cols`.
async fn named(
    api: &Api,
    path: &'static str,
    cols: &'static [&'static str],
) -> Result<Rendered, String> {
    let v = api.get(path).await?;
    Ok((
        v,
        Some(Box::new(move |v: &Value| {
            let rows: Vec<Vec<String>> = items(v)
                .iter()
                .map(|r| cols.iter().map(|c| s(r, c)).collect())
                .collect();
            let head: Vec<String> = cols.iter().map(|c| c.to_ascii_uppercase()).collect();
            let head: Vec<&str> = head.iter().map(String::as_str).collect();
            table(&head, &rows)
        })),
    ))
}

/// REQ: DNS-905 (T40.4) — the body of `POST /api/v1/cache/flush` from the flags: only what was
/// given is sent, so a plain flush stays the original request.
fn flush_body(
    name: Option<String>,
    subtree: bool,
    qtype: Option<String>,
    kind: Option<String>,
    recursor: Option<String>,
    node: Option<String>,
) -> Value {
    let mut b = serde_json::Map::new();
    if let Some(n) = name {
        b.insert("name".into(), json!(n));
        b.insert("subtree".into(), json!(subtree));
    } else if subtree {
        // Sent as given: the API says `--subtree` needs a `--name`.
        b.insert("subtree".into(), json!(true));
    }
    for (k, v) in [
        ("type", qtype),
        ("kind", kind),
        ("recursor", recursor),
        ("node", node),
    ] {
        if let Some(v) = v {
            b.insert(k.into(), json!(v));
        }
    }
    Value::Object(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: FLT-004 — `--wait` follows the primary's downloads: a replica missing its hits
    /// doesn't stop it, the primary missing does, and an unnamed primary does.
    #[test]
    fn flt_004_wait_follows_the_primary_not_a_replica_that_misses_its_hits() {
        let replica = vec!["node-b".to_owned()];
        let primary = vec!["home-pi".to_owned()];
        let home_pi = vec!["home-pi".to_owned()];
        assert!(!primary_missing(&replica, &home_pi));
        assert!(primary_missing(&primary, &home_pi));
        assert!(primary_missing(&replica, &[]));
        assert!(!primary_missing(&[], &[]));
        let v = json!({ "missingNodes": ["node-b"], "items": [] });
        assert_eq!(missing_nodes(&v), replica);
        assert_eq!(missing_nodes(&json!({ "items": [] })), Vec::<String>::new());
    }

    /// REQ: FLT-004 — the primary is named as `missingNodes` names it: by its pod on Kubernetes
    /// (pods share a site, so a replica pod at that site isn't the primary), and by node ID
    /// when its site is empty (an empty name would never match).
    #[test]
    fn flt_004_wait_names_the_primary_as_missing_nodes_does() {
        let k8s = json!({ "nodes": [
            { "role": "primary", "nodeId": "n-0", "site": "home", "pod": "tt-0" },
            { "role": "resolver", "nodeId": "n-1", "site": "home", "pod": "tt-1" },
        ] });
        let names = primary_names(&k8s);
        assert!(primary_missing(&["tt-0".to_owned()], &names));
        assert!(!primary_missing(&["tt-1".to_owned()], &names));
        let no_site = json!({ "nodes": [
            { "role": "primary", "nodeId": "n-0", "site": "", "pod": null },
        ] });
        let names = primary_names(&no_site);
        assert!(primary_missing(&["n-0".to_owned()], &names));
        assert!(!primary_missing(&["node-b".to_owned()], &names));
        // A cluster that can't be read names no primary, so a missing node stops the wait.
        assert_eq!(primary_names(&json!({})), Vec::<String>::new());
        assert!(primary_missing(&["node-b".to_owned()], &[]));
    }

    /// REQ: API-008 — paths, queries, IDs, and tables.
    #[test]
    fn api_008_helpers() {
        assert_eq!(
            query(&[("name", Some("a b&c".into())), ("x", None)]),
            "?name=a%20b%26c"
        );
        assert_eq!(
            rule_id("block", "Ads.Example.com."),
            "block-ads-example-com"
        );
        let t = table(&["A", "BB"], &[vec!["xyz".into(), "1".into()]]);
        assert_eq!(t, "A    BB\nxyz  1\n");
        let api = Api {
            client: wrendns_filter::fetch::Client::new(crate::node_resolver::shared(), &[])
                .unwrap(),
            base: "http://127.0.0.1:8053/".into(),
            token: String::new(),
        };
        assert_eq!(api.url("lists"), "http://127.0.0.1:8053/api/v1/lists");
        assert_eq!(
            api.url("/api/v1/stats/top?kind=blocked"),
            "http://127.0.0.1:8053/api/v1/stats/top?kind=blocked"
        );
    }

    /// REQ: FLT-004 — what a refresh queued, as text.
    #[test]
    fn flt_004_ctl_refresh_text() {
        let v = json!({"dryRun": false, "queued": ["hagezi", "mine"], "skipped": [{"name": "old", "reason": "disabled"}],
            "alreadyRefreshing": [], "node": "pi", "note": "2 lists queued."});
        let t = refresh_text(&v);
        assert!(t.starts_with("refreshing on pi: hagezi, mine\n"), "{t}");
        assert!(t.contains("skipped old (disabled)"), "{t}");
        let dry = refresh_text(
            &json!({"dryRun": true, "queued": [], "skipped": [], "note": "Nothing to download."}),
        );
        assert!(dry.starts_with("would refresh: nothing\n"), "{dry}");
        let l = lists_text(
            &json!({"items": [{"name": "mine", "kind": "block", "state": "ok", "refreshing": true, "entries": 3, "unique": 1, "hits": 0}]}),
        );
        assert!(l.contains("refreshing"), "{l}");
    }

    /// REQ: OPS-010 — `--for` takes seconds or a unit; node names go into the path safely.
    #[test]
    fn ops_010_ctl_durations_and_node_paths() {
        assert_eq!(parse_duration("2h"), Ok(7200));
        assert_eq!(parse_duration("30m"), Ok(1800));
        assert_eq!(parse_duration("90s"), Ok(90));
        assert_eq!(parse_duration("1d"), Ok(86_400));
        assert_eq!(parse_duration("600"), Ok(600));
        assert!(parse_duration("2w").is_err() && parse_duration("h").is_err());
        assert_eq!(path_segment("wrendns-0"), "wrendns-0");
        assert_eq!(path_segment("a/b c"), "a%2Fb%20c");
    }

    /// REQ: DNS-904 — the trace's text has the answer, the start and one line per query.
    #[test]
    fn dns_904_ctl_trace_text() {
        let v = json!({"name": "www.example.com", "qtype": "A", "upstream": "recursive",
            "rcode": "NOERROR", "answers": 1, "totalMicros": 1500,
            "steps": [
                {"kind": "start", "zone": ".", "outcome": "root", "detail": "13 servers",
                 "qname": "www.example.com.", "qtype": "A", "transport": "", "micros": 0},
                {"kind": "query", "zone": ".", "server": "198.41.0.4", "qname": "com.",
                 "qtype": "A", "outcome": "referral", "detail": "com.", "transport": "udp",
                 "micros": 900}]});
        let t = trace_text(&v);
        assert!(
            t.starts_with("www.example.com A via recursive: NOERROR, 1 records (1500 us)"),
            "{t}"
        );
        assert!(t.contains("start at . from the root (13 servers)"), "{t}");
        assert!(
            t.contains("198.41.0.4 udp -> ask com. A of .: referral com. (900 us)"),
            "{t}"
        );
        let f = json!({"name": "x.test", "qtype": "A", "upstream": "r", "error": "no server for test. answered usefully",
            "answers": 0, "totalMicros": 5, "steps": []});
        assert!(
            trace_text(&f).contains("failed: no server for test."),
            "{}",
            trace_text(&f)
        );
    }

    /// REQ: DNS-905 (T40.4) — `wrendns ctl flush` sends only the flags given.
    #[test]
    fn dns_905_ctl_flush_body_carries_only_what_was_given() {
        assert_eq!(flush_body(None, false, None, None, None, None), json!({}));
        assert_eq!(
            flush_body(
                Some("a.example".into()),
                false,
                Some("AAAA".into()),
                None,
                None,
                None
            ),
            json!({"name": "a.example", "subtree": false, "type": "AAAA"})
        );
        assert_eq!(
            flush_body(
                None,
                false,
                None,
                Some("negative".into()),
                None,
                Some("n1".into())
            ),
            json!({"kind": "negative", "node": "n1"})
        );
        assert_eq!(
            flush_body(None, false, None, None, Some("cuts".into()), None),
            json!({"recursor": "cuts"})
        );
    }
}
