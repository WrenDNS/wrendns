//! REQ: API-016, OBS-010, OBS-006 (T23.11, ADR-903 sections 6-7, ADR-984) - event sinks and the
//! OTLP export as node-managed kinds: `[[telemetry.sink]]` entries (by name) and the one
//! `[telemetry.otlp]` destination made through the API or UI, stored in `state.db` on the primary
//! (or a standalone node) and replicated to every member as the manifest's `node_managed` blob
//! (`node_managed.rs`).
//!
//! - **Admin only.** An operator is refused (403) and an agent never writes one (no scope; the
//!   agent forbidden list is the default). A forwarded write without a role (an older node) is
//!   refused (409 `upgrade_required`), as credential writes are.
//! - **The files win.** A sink the configuration files define is read-only here (409
//!   `set_by_file`), and so is the OTLP export when the files set an `endpoint`, `headers` or
//!   `header_refs`: ADR-040's rule. One exception (ADR-1129): a `DELETE` of a sink the files
//!   define removes the stored row of that name that the file's sink hides, when there is one;
//!   the file's sink is untouched and keeps running. A `PUT` is still refused, and with no stored
//!   row so is the `DELETE`.
//! - **Credentials are names.** A sink's `token_ref` and OTLP's `header_refs` name stored secrets
//!   (422 `secret_missing` when none has the name). The API takes no file path for a credential
//!   (`token_file`, `tls_ca`), no inline header value and no password in a URL: those are set in
//!   the configuration file (ADR-921's reason: a path the API can set is a path an admin can
//!   point at any readable file, and a value in the body would sit in the audit log and the blob).
//! - **A file sink is a file name.** It is written under `<data_dir>/sinks/` on every node, so
//!   the API can't point the process at another file.
//! - **Bounds.** At most 16 sinks, a buffer of at most a million events and kept batches of at most
//!   1 GiB, so that a body can't make a node allocate without limit.

use wrendns_api::ManagedKind;
use wrendns_api::ManagedWrite;
use wrendns_api::auth::Role;
use wrendns_api::model::{OtlpCa, OtlpEntry, OtlpHeader, SinkEntry, SinkList};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{Config, OtlpConfig, SinkConfig, SinkKind};

use crate::api_backend::{ManagedPlan, secret_references};
use crate::http::Sources;
use crate::managed::Entries;

/// Body fields of a sink the files set (a path to a credential or a CA).
const FILE_FIELDS: [&str; 2] = ["token_file", "tls_ca"];
/// The most sinks the UI can add (each has a thread and a buffer).
const MAX_SINKS: usize = 16;
/// The largest event buffer a sink made through the API may ask for.
const MAX_BUFFER: u32 = 100_000;
/// The largest set of kept batches a sink made through the API may ask for.
const MAX_SPILL: u64 = 1 << 30;
/// Headers the export sets itself (`content-encoding` when `compression = "gzip"`).
const RESERVED_HEADERS: [&str; 9] = [
    "te",
    "grpc-encoding",
    "content-type",
    "content-encoding",
    "content-length",
    "host",
    "user-agent",
    "transfer-encoding",
    "connection",
];

/// Who may change one: an admin, through the API (never an agent). A write whose role an older
/// node didn't send is refused until that node is upgraded.
pub(crate) fn may_change(role: Option<Role>, agent: Option<&str>) -> Result<(), Problem> {
    if agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agents can't change event sinks or the OTLP export",
        )
        .hint("Ask an admin to make this change in the UI."));
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            "this change needs an admin, and the node it was made on is too old to say who made it",
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            "only an admin can add, change or remove an event sink or the OTLP export",
        )
        .hint("Ask an admin to make this change.")),
    }
}

/// A sink's name through the API: letters, digits, `.`, `_` and `-`, starting with a letter or digit.
fn valid_sink_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A file sink's file name through the API: no directory part, nothing hidden, and not a name the
/// sink's own bookkeeping uses.
fn valid_file_name(n: &str) -> bool {
    valid_sink_name(n)
        && !n.starts_with('.')
        && ![".spill", ".pos", ".tmp"]
            .iter()
            .any(|ext| n.to_ascii_lowercase().ends_with(ext))
        // `a` rotates to `a.1`, `a.2`: another sink's file can't be named like that.
        && !n
            .rsplit_once('.')
            .is_some_and(|(_, e)| !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()))
}

/// REQ: API-016 (T23.11) — the API's limits, applied again to a sink that arrives by another
/// road (a replicated blob, a stored row): the file name, the sizes, no password in an address.
pub(crate) fn stored_limits(s: &SinkConfig) -> Result<(), String> {
    if s.kind == SinkKind::File {
        if !s.path.as_deref().is_some_and(valid_file_name) {
            return Err("`path` isn't a plain file name".into());
        }
    } else if s.path.is_some() {
        return Err("`path`: only a file sink has one".into());
    }
    if s.max_buffer > MAX_BUFFER {
        return Err(format!("`max_buffer`: at most {MAX_BUFFER} events"));
    }
    if s.spill_max_bytes.is_some_and(|b| b.bytes() > MAX_SPILL) {
        return Err("`spill_max_bytes`: at most 1 GiB".into());
    }
    // REQ: API-014 (review of 2026-12-01) - a sink an older version stored with a secret query
    // value it did not yet count as one (`?secret=`) is left out at start like any other bad entry:
    // the reason says what was found (redacted) and what to do.
    for (f, v) in [("url", s.url.as_deref()), ("address", s.address.as_deref())] {
        if let Some(shown) = v.and_then(wrendns_config::credentials::redact_url) {
            return Err(format!(
                "`{f}` carries a credential (shown as `{shown}`): a sink made in the UI holds none, so it is left out and not running; save it again without the credential (name a stored secret in `token_ref`) or define it in the configuration file"
            ));
        }
    }
    Ok(())
}

/// REQ: API-014, CLU-004 (ADR-1118) — the API's rule for the OTLP export's `endpoint`, applied
/// again to a stored export (a stored row, a replicated blob), as [`stored_limits`] does for a
/// sink: an export an older version stored with a credential this version counts (`?jwt=`) is
/// left out at start with this reason.
pub(crate) fn stored_otlp_limits(o: &OtlpConfig) -> Result<(), String> {
    if let Some(shown) = o
        .endpoint
        .as_deref()
        .and_then(wrendns_config::credentials::redact_url)
    {
        return Err(format!(
            "`endpoint` carries a credential (shown as `{shown}`): an export made in the UI holds none, so it is left out and not exporting; save it again without the credential (send it as a header from a stored secret in `header_refs`) or define it in the configuration file"
        ));
    }
    Ok(())
}

/// The most sinks a node takes from the API (and from a replicated blob).
pub(crate) const fn max_sinks() -> usize {
    MAX_SINKS
}

/// 422 when `value` is a URL that carries a credential (a password, a secret query value).
fn no_url_credentials(field: &str, value: Option<&str>) -> Result<(), Problem> {
    if value.is_some_and(|v| wrendns_config::credentials::redact_url(v).is_some()) {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{field}`: a password in an address is set in the configuration file, not through the API"),
        )
        .hint("Store the secret (Settings -> Integrations & secrets) and name it in `token_ref`, or send it as a header."));
    }
    Ok(())
}

/// Parses an API body into a sink, named by the path. Paths to credentials, a directory in a
/// file name, passwords in URLs and unbounded sizes are refused.
pub(crate) fn parse_sink(name: &str, body: &serde_json::Value) -> Result<SinkConfig, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (a sink's fields)",
        ));
    };
    for f in FILE_FIELDS {
        if obj.get(f).is_some_and(|v| !v.is_null()) {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!("`{f}`: a sink's file paths are set in the configuration file, not through the API"),
            )
            .hint("Store the token (Settings -> Integrations & secrets) and name it in `token_ref`."));
        }
    }
    if let Some(n) = obj.get("name").and_then(serde_json::Value::as_str)
        && n != name
    {
        return Err(Problem::invalid(format!(
            "the body's name `{n}` isn't the path's `{name}`"
        )));
    }
    let mut v = body.clone();
    v["name"] = serde_json::Value::String(name.to_owned());
    let s = serde_json::from_value::<SinkConfig>(v)
        .map_err(|e| Problem::new(Code::InvalidConfig, format!("sink `{name}`: {e}")))?;
    no_url_credentials("url", s.url.as_deref())?;
    no_url_credentials("address", s.address.as_deref())?;
    if s.kind == SinkKind::File {
        let ok = s.path.as_deref().is_some_and(valid_file_name);
        if !ok {
            return Err(Problem::new(
                Code::InvalidConfig,
                "`path`: a file sink made here is a file name (letters, digits, `.`, `_`, `-`), written under the node's data directory in `sinks/`",
            ));
        }
    } else if s.path.is_some() {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`path`: only a file sink has one",
        ));
    }
    if s.max_buffer > MAX_BUFFER {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`max_buffer`: at most {MAX_BUFFER} events"),
        ));
    }
    if s.spill_max_bytes.is_some_and(|b| b.bytes() > MAX_SPILL) {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`spill_max_bytes`: at most 1 GiB",
        ));
    }
    let errs = wrendns_config::sink_errors(&s);
    if !errs.is_empty() {
        return Err(Problem::new(Code::InvalidConfig, errs.join("; ")));
    }
    Ok(s)
}

/// Parses an API body into the OTLP export. Inline headers, trace settings and credentials in the
/// URL are refused (they are set in the configuration file).
pub(crate) fn parse_otlp(body: &serde_json::Value) -> Result<OtlpConfig, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (the export's fields)",
        ));
    };
    if obj
        .get("headers")
        .is_some_and(|v| v.as_object().is_none_or(|m| !m.is_empty()))
    {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`headers`: a header's value is a secret: store it (Settings -> Integrations & secrets) and name it in `header_refs`",
        ));
    }
    for f in ["traces_sample_every", "traces_slow_ms"] {
        if obj
            .get(f)
            .is_some_and(|v| !v.is_null() && v.as_u64() != Some(0))
        {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!(
                    "`{f}`: trace export is set in the configuration file (it is read at start)"
                ),
            ));
        }
    }
    // REQ: OBS-006 (T41.2) - a CA file is a path the API would let an admin point at any file: the
    // file sets it; the API names a stored `pem` secret (`tls_ca_ref`).
    if obj.get("tls_ca").is_some_and(|v| !v.is_null()) {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`tls_ca`: a CA file is set in the configuration file; store the certificate as a secret of the `pem` kind and name it in `tls_ca_ref`",
        ));
    }
    let o = serde_json::from_value::<OtlpConfig>(body.clone())
        .map_err(|e| Problem::new(Code::InvalidConfig, format!("OTLP export: {e}")))?;
    let Some(endpoint) = o.endpoint.as_deref().filter(|e| !e.is_empty()) else {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`endpoint`: the collector's address is required (DELETE the entry to turn the export off)",
        ));
    };
    no_url_credentials("endpoint", Some(endpoint))?;
    for h in o.header_refs.keys() {
        if RESERVED_HEADERS.contains(&h.to_ascii_lowercase().as_str()) {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!(
                    "`header_refs.{h}`: the export sets this header itself (content-type, content-length, content-encoding when compression is gzip, host, user-agent, transfer-encoding, connection, te and grpc-encoding are reserved)"
                ),
            ));
        }
    }
    let errs = wrendns_config::otlp_errors(&o);
    if !errs.is_empty() {
        return Err(Problem::new(Code::InvalidConfig, errs.join("; ")));
    }
    Ok(o)
}

/// `v` with each URL field of `fields` shown as the list shows it (its credential redacted).
fn urls_shown(mut v: serde_json::Value, fields: &[&str]) -> serde_json::Value {
    for f in fields {
        if let Some(u) = v.get(*f).and_then(serde_json::Value::as_str) {
            v[*f] = serde_json::Value::String(wrendns_config::credentials::url_shown(u));
        }
    }
    v
}

/// REQ: API-016 - plans a `PUT` or `DELETE` of a sink or of the OTLP export.
pub(crate) fn plan(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change(w.role, w.agent.as_deref())?;
    match w.kind {
        ManagedKind::Sink => plan_sink(src, state, w),
        ManagedKind::Otlp => plan_otlp(src, state, w),
        _ => Err(Problem::internal("not a telemetry kind")),
    }
}

/// REQ: API-016, API-014 (ADR-1129, narrowing ADR-040 for this one delete) - a sink the files
/// define is read-only here, a `PUT` always. A `DELETE` removes the stored row of that name, the
/// one the file's sink hides, when there is one: then this returns that row as the answer shows it
/// (URL and address redacted), and the file's sink stays and keeps running. With no stored row the
/// `DELETE` is refused as before. `Ok(None)`: the files do not define `name` (a normal write).
fn file_sink_gate(
    file: &Config,
    entries: &Entries,
    w: &ManagedWrite,
    name: &str,
) -> Result<Option<serde_json::Value>, Problem> {
    if !file.telemetry.sink.iter().any(|s| s.name.as_str() == name) {
        return Ok(None);
    }
    let hidden = entries.sinks.iter().find(|(n, _)| n == name);
    if w.body.is_some() || hidden.is_none() {
        let p = Problem::new(
            Code::SetByFile,
            format!(
                "sink `{name}` is defined in the configuration files, which win: it's read-only here"
            ),
        );
        return Err(if hidden.is_some() {
            p.hint("Change it in the configuration file. The UI shows it as set by file. A copy stored through the API is hidden by it and not running: DELETE removes that copy and leaves the file's sink as it is.")
        } else {
            p.hint("Change it in the configuration file. The UI shows it as set by file.")
        });
    }
    let shown = hidden
        .and_then(|(_, s)| serde_json::to_value(s).ok())
        .map(|mut v| {
            v["name"] = serde_json::Value::String(name.to_owned());
            urls_shown(v, &["url", "address"])
        });
    Ok(shown)
}

/// The impact of deleting the stored copy a file's sink hides. A standalone node has no member, so
/// the sentence about members that run the copy is said on a cluster only.
fn hidden_copy_impact(cluster: bool) -> String {
    let members = if cluster {
        " A member whose files do not define the name runs the stored copy: there it stops."
    } else {
        ""
    };
    format!(
        "Removes the copy of this sink stored through the API, which the sink of the same name in this node's configuration file hides and which is not running here. The sink defined in the file stays and keeps running, and the batches it kept on disk stay.{members}"
    )
}

fn plan_sink(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    let name = w.name.trim().to_owned();
    if !valid_sink_name(&name) {
        return Err(Problem::invalid(
            "the name is 1-64 letters, digits, `.`, `_` or `-`, starting with a letter or digit",
        ));
    }
    let file = src.file_config.load_full();
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let hidden_before = file_sink_gate(&file, &entries, w, &name)?;
    let by_file = hidden_before.is_some();
    let find = |c: &Config| {
        c.telemetry
            .managed_sink
            .iter()
            .find(|s| s.name.as_str() == name)
            .and_then(|s| serde_json::to_value(s).ok())
    };
    // REQ: API-014, CLU-004 (ADR-1118) - a stored sink left out at load (at upgrade, one whose URL
    // holds a credential this version counts) exists: a DELETE removes its row, and a PUT is seen
    // to replace it. Its URL and address are shown redacted.
    let before = find(&before_cfg).or(hidden_before).or_else(|| {
        before_cfg
            .telemetry
            .managed_sink_left_out
            .iter()
            .find(|(s, _)| s.name.as_str() == name)
            .and_then(|(s, _)| serde_json::to_value(s).ok())
            .map(|v| urls_shown(v, &["url", "address"]))
    });
    let (body, stored_body) = if let Some(v) = &w.body {
        let s = parse_sink(&name, v)?;
        // REQ: OBS-905, OBS-906, CLU-010 (T55.1, ADR-1139) — SIEM formats and `events` wait until
        // every member knows them (older members refuse unknown `SinkFormat` variants or `events`).
        if s.uses_siem_features()
            && let Err(why) = crate::upgrade_gate::enforce(
                src.cluster.as_deref(),
                wrendns_cluster::gate::Feature::SiemSinks,
            )
        {
            return Err(Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again."));
        }
        if before.is_none() && entries.sinks.len() >= MAX_SINKS {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!("at most {MAX_SINKS} event sinks can be made in the UI"),
            ));
        }
        let text = serde_json::to_string(&s).map_err(|e| Problem::internal(e.to_string()))?;
        entries.sinks.retain(|(n, _)| *n != name);
        entries.sinks.push((name.clone(), s));
        (Some(v.clone()), Some(text))
    } else {
        if before.is_none() {
            return Err(Problem::not_found(format!("no sink is named `{name}`")));
        }
        entries.sinks.retain(|(n, _)| *n != name);
        (None, None)
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let after = find(&merged);
    // OPS-014 (ADR-903 section 4) - the reference names a stored secret; one pointed at another
    // kind's secret is a redirect, audited as such.
    let redirect = match &body {
        Some(b) => secret_references(src, w, &name, &before_cfg, b)?,
        None => None,
    };
    let warnings = sink_warnings(
        src,
        &merged,
        &name,
        body.as_ref(),
        by_file,
        redirect.is_some(),
    );
    Ok(ManagedPlan {
        name,
        before,
        after,
        body: stored_body,
        recent_queries: 0,
        impact: if by_file {
            // REQ: API-016, API-014 (ADR-1129) - only the stored copy goes; nothing runs differently.
            hidden_copy_impact(src.cluster.is_some())
        } else {
            "Started, changed or stopped on every node within seconds, without a restart. A removed sink sends what it holds and ends, and the batches it kept on disk are deleted.".to_owned()
        },
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect,
        node: None,
        hidden_by_file: by_file,
    })
}

fn sink_warnings(
    src: &Sources,
    merged: &Config,
    name: &str,
    body: Option<&serde_json::Value>,
    by_file: bool,
    redirect: bool,
) -> Vec<String> {
    let mut warnings = wrendns_config::validate_config(merged).unwrap_or_default();
    if src.cluster.is_some() {
        // REQ: CLU-010 - a member older than this feature ignores the blob.
        warnings.push(
            "members older than this version ignore event sinks made in the UI until they're upgraded."
                .to_owned(),
        );
        if body.is_some_and(|b| b.get("token_ref").is_some_and(|t| !t.is_null())) {
            warnings.push(
                "resolver pods hold no stored secrets: a sink that names a stored token isn't started on them."
                    .to_owned(),
            );
        }
    }
    if by_file && src.cluster.is_some() {
        // REQ: API-016, CLU-003 (ADR-1129) - the telemetry settings are node-local: the stored row
        // is hidden only on the nodes whose files define the name.
        warnings.push(format!(
            "On this node the file's sink stays. Members whose configuration files do not define `{name}` run this stored sink: there it stops and its kept batches are deleted."
        ));
    }
    if redirect {
        warnings.push(format!(
            "This points `{name}`'s token at a secret another entry uses: the change is audited as credential.redirect and raises the credential_redirected alert."
        ));
    }
    warnings
}

fn plan_otlp(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    let file = src.file_config.load_full();
    if file.telemetry.otlp_set_by_file() {
        return Err(Problem::new(
            Code::SetByFile,
            "the configuration files set the OTLP destination (endpoint, headers or header_refs), which wins: it's read-only here",
        )
        .hint("Change it in the configuration file. The UI shows it as set by file."));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let find = |c: &Config| {
        c.telemetry
            .managed_otlp
            .as_ref()
            .and_then(|o| serde_json::to_value(o).ok())
    };
    // REQ: API-014, CLU-004 (ADR-1118) - a stored export left out at load exists, as a left-out
    // sink does: a DELETE removes its row, a PUT is seen to replace it, its endpoint redacted.
    let before = find(&before_cfg).or_else(|| {
        before_cfg
            .telemetry
            .managed_otlp_left_out
            .as_ref()
            .and_then(|(o, _)| serde_json::to_value(o).ok())
            .map(|v| urls_shown(v, &["endpoint"]))
    });
    let (stored_body, redirect) = if let Some(v) = &w.body {
        let o = parse_otlp(v)?;
        let redirect = otlp_references(src, &before_cfg, &o)?;
        let text = serde_json::to_string(&o).map_err(|e| Problem::internal(e.to_string()))?;
        // REQ: OBS-006 (issue #155) - gzip waits until every member's build reads the field
        // (the same feature gate as the dnstap settings; plain JSON is never held).
        if o.compression != wrendns_config::OtlpCompression::None
            && let Err(why) = crate::upgrade_gate::enforce(
                src.cluster.as_deref(),
                wrendns_cluster::gate::Feature::OtlpCompression,
            )
        {
            return Err(Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again."));
        }
        // REQ: OBS-006 (T41.2) - the protobuf encoding, resource attributes and a private CA wait
        // the same way (an older member refuses an entry with fields it does not know).
        if (o.encoding != wrendns_config::OtlpEncoding::Json
            || !o.resource_attributes.is_empty()
            || o.tls_ca_ref.is_some())
            && let Err(why) = crate::upgrade_gate::enforce(
                src.cluster.as_deref(),
                wrendns_cluster::gate::Feature::OtlpOptions,
            )
        {
            return Err(Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then make this change again."));
        }
        entries.otlp = Some(o);
        (Some(text), redirect)
    } else {
        if before.is_none() {
            return Err(Problem::not_found("the API sets no OTLP export"));
        }
        entries.otlp = None;
        (None, None)
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let after = find(&merged);
    let mut warnings = wrendns_config::validate_config(&merged).unwrap_or_default();
    if src.cluster.is_some() {
        warnings.push(
            "members older than this version ignore the OTLP export made in the UI until they're upgraded."
                .to_owned(),
        );
    }
    if redirect.is_some() {
        warnings.push(
            "This points a header at a secret another entry uses: the change is audited as credential.redirect and raises the credential_redirected alert."
                .to_owned(),
        );
    }
    Ok(ManagedPlan {
        name: crate::managed::OTLP_NAME.to_owned(),
        before,
        after,
        body: stored_body,
        recent_queries: 0,
        impact: "Applied on every node at its next export, without a restart; the headers are read for every export.".to_owned(),
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect,
        node: None,
        hidden_by_file: false,
    })
}

/// OPS-014 (ADR-903 section 4) - each header reference names a stored secret (422
/// `secret_missing`), and one changed to a secret another kind uses is a redirect (the audit
/// detail returned).
fn otlp_references(
    src: &Sources,
    current: &Config,
    o: &OtlpConfig,
) -> Result<Option<serde_json::Value>, Problem> {
    // REQ: OBS-006 (T41.2) - the private CA is a stored secret of the `pem` kind (a certificate
    // is parsed out of it and nothing is sent, so naming one is no redirect).
    if let Some(n) = &o.tls_ca_ref {
        let n = n.as_str();
        if !src.secrets.exists(n) {
            return Err(Problem::new(
                Code::SecretMissing,
                format!("`tls_ca_ref`: no stored secret is named `{n}` on this node"),
            )
            .hint("Store the CA certificate first (Settings -> Integrations & secrets, kind pem), then name it here."));
        }
        if let Err(e) = src.secrets.readable_pem(n)
            && matches!(e, crate::secrets::Unavailable::NotPem)
        {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!("`tls_ca_ref`: {e}"),
            ));
        }
    }
    let used = wrendns_config::secret_refs::references(current);
    let before = current.telemetry.otlp_effective().header_refs.clone();
    let mut redirect = None;
    for (header, secret) in &o.header_refs {
        let secret = secret.as_str();
        if !src.secrets.exists(secret) {
            return Err(Problem::new(
                Code::SecretMissing,
                format!(
                    "`header_refs.{header}`: no stored secret is named `{secret}` on this node"
                ),
            )
            .hint(
                "Set the secret first (Settings -> Integrations & secrets), then name it here.",
            ));
        }
        let was = before.get(header).map(ToString::to_string);
        let others: Vec<&str> = used
            .iter()
            .filter(|r| r.name == secret && r.kind != "otlp")
            .map(|r| r.kind)
            .collect();
        if was.as_deref() != Some(secret) && !others.is_empty() && redirect.is_none() {
            redirect = Some(serde_json::json!({
                "kind": "otlp",
                "name": "default",
                "field": format!("header_refs.{header}"),
                "from": was,
                "to": secret,
                "secretUsedBy": others,
            }));
        }
    }
    Ok(redirect)
}

/// A readable token, as the list shows it.
fn token_view(src: &Sources, s: &SinkConfig) -> (&'static str, Option<String>, Option<bool>) {
    if let Some(r) = s.token_ref.as_ref() {
        (
            "stored",
            Some(r.to_string()),
            Some(src.secrets.readable(r.as_str()).is_ok()),
        )
    } else if s.token_file.is_some() {
        (
            "file",
            None,
            Some(
                crate::secrets::Credential::of(s.token_file.as_ref(), None)
                    .resolve(Some(&src.secrets))
                    .is_ok(),
            ),
        )
    } else {
        ("none", None, None)
    }
}

/// `GET /api/v1/config/entries?kind=sink`: one sink as the generic entry editor reads it (the
/// files' are read-only there; a UI sink's file name is its `path`).
pub(crate) fn config_entry(
    cfg: &Config,
    s: &SinkConfig,
    from_file: bool,
) -> wrendns_api::model::ConfigEntry {
    let mut definition = urls_shown(
        serde_json::to_value(s).unwrap_or_default(),
        &["url", "address"],
    );
    if !from_file && s.kind == SinkKind::File {
        let dir = std::path::Path::new(cfg.node.data_dir.as_str()).join("sinks");
        if let Some(n) = s
            .path
            .as_ref()
            .and_then(|p| std::path::Path::new(p.as_str()).strip_prefix(&dir).ok())
            .and_then(|p| p.to_str())
        {
            definition["path"] = serde_json::Value::String(n.to_owned());
        }
    }
    let set_by_file = if from_file {
        ["token_file", "tls_ca"]
            .into_iter()
            .filter(|k| definition.get(*k).is_some_and(|v| !v.is_null()))
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    wrendns_api::model::ConfigEntry {
        kind: "sink".to_owned(),
        name: s.name.to_string(),
        source: if from_file { "file" } else { "added" }.to_owned(),
        definition: Some(definition),
        redacted: Vec::new(),
        credential_issues: Vec::new(),
        set_by_file,
        answering: None,
    }
}

/// `GET /api/v1/sinks`: the sinks in effect on this node, the files' first.
pub(crate) fn list(src: &Sources) -> SinkList {
    let cfg = src.config.load_full();
    let t = &cfg.telemetry;
    let dir = std::path::Path::new(cfg.node.data_dir.as_str()).join("sinks");
    let states = src.sinks.states();
    let drops = src.sinks.drops();
    let entry = |s: &SinkConfig, from_file: bool| -> SinkEntry {
        let mut definition = serde_json::to_value(s).unwrap_or_default();
        let mut location = match s.kind {
            SinkKind::File => s.path.as_ref().map(ToString::to_string).unwrap_or_default(),
            SinkKind::Syslog => s
                .address
                .as_ref()
                .map(|a| wrendns_config::credentials::url_shown(a.as_str()))
                .unwrap_or_default(),
            SinkKind::Webhook => s
                .url
                .as_ref()
                .map(|u| wrendns_config::credentials::url_shown(u.as_str()))
                .unwrap_or_default(),
        };
        // A file sink made in the UI shows (and edits) its file name; the files' show the path.
        if !from_file && s.kind == SinkKind::File {
            let full = std::path::Path::new(&location);
            if let Some(n) = full.strip_prefix(&dir).ok().and_then(|p| p.to_str()) {
                definition["path"] = serde_json::Value::String(n.to_owned());
            }
        }
        // A URL's password is never in the definition.
        if let Some(u) = definition.get("url").and_then(serde_json::Value::as_str) {
            definition["url"] =
                serde_json::Value::String(wrendns_config::credentials::url_shown(u));
        }
        if let Some(a) = definition
            .get("address")
            .and_then(serde_json::Value::as_str)
        {
            definition["address"] =
                serde_json::Value::String(wrendns_config::credentials::url_shown(a));
        }
        if location.is_empty() {
            "-".clone_into(&mut location);
        }
        let (token_source, token, token_readable) = token_view(src, s);
        let st = states.iter().find(|x| x.name == s.name.as_str());
        let (running, reason) = match st {
            Some(x) => (x.running, x.reason.clone()),
            None => (false, Some("not applied on this node yet".to_owned())),
        };
        SinkEntry {
            name: s.name.to_string(),
            kind: match s.kind {
                SinkKind::File => "file",
                SinkKind::Syslog => "syslog",
                SinkKind::Webhook => "webhook",
            }
            .to_owned(),
            source: if from_file { "file" } else { "api" }.to_owned(),
            location,
            definition,
            token_source: token_source.to_owned(),
            token,
            token_readable,
            running,
            reason,
            dropped: drops
                .iter()
                .find(|(n, _)| n == s.name.as_str())
                .map_or(0, |(_, d)| *d),
            hidden_by_file: false,
        }
    };
    let mut items: Vec<SinkEntry> = t.sink.iter().map(|s| entry(s, true)).collect();
    items.extend(t.managed_sink.iter().map(|s| entry(s, false)));
    // REQ: API-014, CLU-004 (ADR-1118) - a stored sink left out at load (at upgrade, one whose
    // URL holds a credential this version counts) stays in the list, not running, with why.
    items.extend(t.managed_sink_left_out.iter().map(|(s, why)| SinkEntry {
        running: false,
        reason: Some(format!("left out at load, not running: {why}")),
        ..entry(s, false)
    }));
    // REQ: API-016, API-014 (ADR-1129) - a stored sink the files' sink of the same name hides is
    // listed as its own item (`hiddenByFile`), not running, so that an admin can find and delete it.
    items.extend(t.managed_sink_hidden.iter().map(|s| SinkEntry {
        running: false,
        reason: Some(
            "hidden by the sink of the same name in the configuration file, not running".to_owned(),
        ),
        dropped: 0,
        hidden_by_file: true,
        ..entry(s, false)
    }));
    SinkList {
        items,
        files_dir: dir.to_string_lossy().into_owned(),
    }
}

/// `GET /api/v1/otlp`: the OTLP export in effect on this node.
pub(crate) fn otlp_entry(src: &Sources) -> OtlpEntry {
    let cfg = src.config.load_full();
    let t = &cfg.telemetry;
    // REQ: API-014, CLU-004 (ADR-1118) - an export made in the UI that was left out at load
    // (at upgrade, an endpoint holding a credential this version counts) is shown, not
    // exporting, with why; the files win over it.
    let left_out = t
        .managed_otlp_left_out
        .as_ref()
        .filter(|_| !t.otlp_set_by_file() && t.managed_otlp.is_none());
    let o = match left_out {
        Some((stored, _)) => std::borrow::Cow::Owned(stored.clone()),
        None => t.otlp_effective(),
    };
    let source = if t.otlp_set_by_file() {
        "file"
    } else if t.managed_otlp.is_some() || left_out.is_some() {
        "api"
    } else {
        "none"
    };
    let mut headers: Vec<OtlpHeader> = o
        .headers
        .keys()
        .map(|k| OtlpHeader {
            name: k.to_string(),
            source: "inline".to_owned(),
            secret: None,
            readable: None,
            value: Some(wrendns_config::credentials::MARKER.to_owned()),
        })
        .collect();
    headers.extend(o.header_refs.iter().map(|(k, n)| OtlpHeader {
        name: k.to_string(),
        source: "stored".to_owned(),
        secret: Some(n.to_string()),
        readable: Some(src.secrets.readable(n.as_str()).is_ok()),
        value: None,
    }));
    let pod_skips = cfg.cluster.ephemeral && (!o.header_refs.is_empty() || o.tls_ca_ref.is_some());
    // REQ: OBS-006 (T41.2) - where the private CA comes from (never its text), and whether this
    // node can use it now.
    let tls_ca = if let Some(n) = &o.tls_ca_ref {
        Some(OtlpCa {
            source: "stored".to_owned(),
            secret: Some(n.to_string()),
            readable: src.secrets.readable_pem(n.as_str()).is_ok(),
        })
    } else {
        o.tls_ca.as_ref().map(|p| OtlpCa {
            source: "file".to_owned(),
            secret: None,
            readable: std::fs::read_to_string(p.as_str()).is_ok(),
        })
    };
    let (active, reason) = match (&o.endpoint, pod_skips) {
        _ if left_out.is_some() => (
            false,
            left_out.map(|(_, why)| format!("left out at load, not exporting: {why}")),
        ),
        (None, _) => (false, None),
        (Some(_), true) => (
            false,
            Some("this resolver pod holds no stored secrets: an export that needs one isn't made here".to_owned()),
        ),
        (Some(_), false) => (true, None),
    };
    OtlpEntry {
        source: source.to_owned(),
        endpoint: o
            .endpoint
            .as_ref()
            .map(|e| wrendns_config::credentials::url_shown(e.as_str())),
        interval_secs: o.interval_secs,
        headers,
        traces_sample_every: o.traces_sample_every,
        traces_slow_ms: o.traces_slow_ms,
        compression: o.compression.as_str().to_owned(),
        encoding: o.encoding.as_str().to_owned(),
        resource_attributes: o
            .resource_attributes
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        tls_ca,
        active,
        reason,
    }
}
