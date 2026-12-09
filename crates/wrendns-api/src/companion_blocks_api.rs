// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-912 (T55.2; ADR-1139 points 1 to 6 and 12, ADR-1138 point 3; API-906, API-004, API-901):
//! blocks from a companion. A companion granted the `block:write` scope adds, lists and removes
//! block entries of its own under `/api/v1/companions/self/blocks`; the companion comes from its
//! token, never from the path. An entry is a quick rule (`action = block`, `created_by =
//! companion:<id>`, ID `c-<id>-<entry>`, the reason in `note`), so it takes effect at once, rides
//! the shared `RULE` kind to every node, expires through the quick-rule sweeper and costs the DNS
//! path nothing. An administrator lists a companion's entries and removes one or all of them under
//! `/api/v1/companions/{id}/blocks`.
//!
//! The checks that decide what a companion may write are plain functions here ([`check_input`],
//! [`check_domain`], [`check_slot`], [`check_rule_body`]) that the node's backend runs again,
//! under the configuration write lock, on the node that stores the rule: a write forwarded from a
//! replica is judged by the primary, never taken on the entry node's word.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_config::companion::{
    BLOCK_ENTRY_MAX, BLOCK_WRITE_SCOPE, block_rule_id, block_rule_prefix, split_block_rule_id,
    valid_block_entry, valid_companion_id,
};

use crate::auth::routes::{body, principal, reason, remote};
use crate::auth::{Actor, Auth, Principal, Role, Via, is_relayed};
use crate::model::{RuleInfo, RuleInput};
use crate::problem::{Code, Problem};
use crate::{Backend, ManagedKind, ManagedWrite, Shared};

/// Most block entries one companion holds (ADR-1139 point 2).
pub const MAX_ENTRIES: usize = 500;
/// Longest reason, in characters (ADR-1139 point 3).
pub const REASON_MAX: usize = 200;
/// Default lifetime of an entry: 24 hours (ADR-1139 point 3).
pub const EXPIRES_DEFAULT_SECS: u64 = 86_400;
/// Shortest lifetime of an entry: 1 minute.
pub const EXPIRES_MIN_SECS: u64 = 60;
/// Longest lifetime of an entry: 30 days.
pub const EXPIRES_MAX_SECS: u64 = 2_592_000;
/// Most devices or groups one entry may name.
pub const TARGETS_MAX: usize = 32;

/// The audit action of an added (or replaced) entry.
pub const ACTION_ADD: &str = "companion.block.add";
/// The audit action of a removed entry (by the companion or an administrator).
pub const ACTION_REMOVE: &str = "companion.block.remove";
/// The audit action of a lapsed entry the sweeper removed.
pub const ACTION_EXPIRE: &str = "companion.block.expire";

/// The `created_by` of a companion's entries.
#[must_use]
pub fn created_by(companion: &str) -> String {
    format!("companion:{companion}")
}

/// The companion a writer name stands for: `companion:<id>`, with or without the ` via <node>` a
/// primary adds to a forwarded write. `None` for any other writer (a username cannot hold a `:`).
#[must_use]
pub fn companion_of_writer(by: &str) -> Option<&str> {
    let who = by.split(" via ").next().unwrap_or(by);
    let id = who.strip_prefix("companion:")?;
    valid_companion_id(id).then_some(id)
}

/// The body of `PUT /api/v1/companions/self/blocks/{entry}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompanionBlockInput {
    /// One domain; the entry covers it and its subdomains, as a quick rule does. No wildcard,
    /// no address. The node refuses its own names and the cluster's, the root, public suffixes
    /// and single-label names.
    #[schema(example = "tracker.example.net")]
    pub domain: String,
    /// Why (1 to 200 characters); shown with every decision the entry makes and in the audit.
    #[schema(example = "command-and-control host seen in a detection")]
    pub reason: String,
    /// Seconds until the entry lapses: 60 to 2,592,000 (30 days); default 86,400 (24 hours).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = 86_400)]
    pub expires_in: Option<u64>,
    /// Groups the entry applies to. With neither groups nor devices it applies to everyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Devices (names, addresses or networks) the entry applies to. Not together with `groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
}

/// One block entry of a companion, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionBlock {
    /// The entry's name (the last path segment of its route).
    #[schema(example = "det_4411")]
    pub entry: String,
    /// The companion that made it.
    #[schema(example = "xdr")]
    pub companion: String,
    /// The blocked domain (its subdomains too).
    pub domain: String,
    /// The reason it was written with.
    pub reason: String,
    /// When it lapses (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Seconds until it lapses (0 once it has, before the sweeper removes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// Groups it applies to (empty with `devices`: everyone).
    pub groups: Vec<String>,
    /// Devices it applies to.
    pub devices: Vec<String>,
    /// When it was first written (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
}

/// A companion's block entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionBlocks {
    /// The companion whose entries these are.
    pub companion: String,
    /// The entries that still apply, by name.
    pub items: Vec<CompanionBlock>,
    /// The most entries a companion may hold.
    pub limit: usize,
}

/// What a write of one entry did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionBlockChange {
    /// The configuration version after the write.
    pub config_version: u64,
    /// True when the write replaced an entry of the same name.
    pub replaced: bool,
    /// The entry now.
    pub block: CompanionBlock,
}

/// What an administrator's removal of all of a companion's entries did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CompanionBlocksRemoved {
    /// The companion.
    pub companion: String,
    /// How many entries were removed.
    pub removed: usize,
    /// The configuration version after the removal.
    pub config_version: u64,
}

/// An entry's input once checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// Lowercase, no final dot.
    pub domain: String,
    /// Cleaned, 1 to [`REASON_MAX`] characters.
    pub reason: String,
    /// Seconds from now.
    pub expires_in: u64,
    pub groups: Vec<String>,
    pub devices: Vec<String>,
}

fn refused(detail: impl Into<String>) -> Problem {
    Problem::new(Code::BlockDomainRefused, detail)
}

/// Multi-label public suffixes (a short built-in list: the node carries no copy of the Public
/// Suffix List). A block on one of these would cover every site under it. Single labels need no
/// entry here: [`check_domain`] refuses any name of fewer than two labels.
const PUBLIC_SUFFIXES: &[&str] = &[
    // Reverse and special-use zones.
    "in-addr.arpa",
    "ip6.arpa",
    "home.arpa",
    // Country-code second levels in wide use.
    "co.uk",
    "org.uk",
    "me.uk",
    "ac.uk",
    "gov.uk",
    "ltd.uk",
    "plc.uk",
    "net.uk",
    "sch.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.nz",
    "org.nz",
    "net.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "com.br",
    "net.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.mx",
    "com.ar",
    "com.tr",
    "com.tw",
    "com.hk",
    "com.sg",
    "com.my",
    "co.kr",
    "or.kr",
    "co.id",
    "co.il",
    // Hosting suffixes under which unrelated parties publish.
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "blogspot.com",
    "cloudfront.net",
    "amazonaws.com",
    "azurewebsites.net",
    "appspot.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "onrender.com",
];

/// Normalizes `raw` to the form a rule stores (lowercase, no final dot) and checks that it is one
/// domain name: ASCII (an internationalized name comes as punycode), labels of 1 to 63 characters
/// from letters, digits, `-` and `_`, no label starting or ending with `-`, at most 253
/// characters, and not an address.
///
/// # Errors
/// 422 `block_domain_refused` with what is wrong.
pub fn normalize_domain(raw: &str) -> Result<String, Problem> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return Err(refused(
            "`domain`: the root (or an empty name) cannot be blocked",
        ));
    }
    if d.len() > 253 {
        return Err(refused("`domain`: at most 253 characters"));
    }
    if d.parse::<std::net::IpAddr>().is_ok() {
        return Err(refused("`domain`: an address is not a domain name"));
    }
    for label in d.split('.') {
        let ok = (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(refused(format!(
                "`domain`: `{label}` is not a valid label (letters, digits, `-` and `_`; internationalized names as punycode; no wildcard)"
            )));
        }
    }
    Ok(d)
}

/// Checks a normalized domain against what a companion may never block: a name of fewer than two
/// labels (the root and every top-level domain), a public suffix, anything under `.arpa`, and any
/// of `protected` (the node's own names and the cluster's) or an ancestor of one, which would
/// cover it.
///
/// # Errors
/// 422 `block_domain_refused` with the reason.
pub fn check_domain(domain: &str, protected: &[String]) -> Result<(), Problem> {
    if !domain.contains('.') {
        return Err(refused(format!(
            "`domain`: `{domain}` is a single label (the root or a top-level domain), which would cover whole zones"
        ))
        .hint("Name a domain below a registered name, such as tracker.example.net."));
    }
    if domain.rsplit('.').next() == Some("arpa") || PUBLIC_SUFFIXES.contains(&domain) {
        return Err(refused(format!(
            "`domain`: `{domain}` is a public suffix or a reverse zone, which would cover unrelated sites"
        ))
        .hint("Name the registered domain below the suffix."));
    }
    for p in protected {
        let p = p.trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        let covers = p == domain || p.ends_with(&format!(".{domain}"));
        if covers {
            return Err(refused(format!(
                "`domain`: `{domain}` is, or covers, a name of this node or its cluster (`{p}`)"
            ))
            .hint("A companion cannot block the names WrenDNS itself answers or is reached by."));
        }
    }
    Ok(())
}

/// Checks a write's body: the entry's domain (normalized), the reason (cleaned), the lifetime and
/// the targets.
///
/// # Errors
/// 400 `invalid_parameter` for a bad reason, lifetime or target list; 422 `block_domain_refused`
/// for a domain a companion may not block.
pub fn check_input(input: &CompanionBlockInput, protected: &[String]) -> Result<Checked, Problem> {
    let domain = normalize_domain(&input.domain)?;
    check_domain(&domain, protected)?;
    let reason = clean_reason(&input.reason)?;
    let expires_in = input.expires_in.unwrap_or(EXPIRES_DEFAULT_SECS);
    if !(EXPIRES_MIN_SECS..=EXPIRES_MAX_SECS).contains(&expires_in) {
        return Err(Problem::invalid(format!(
            "`expires_in`: {EXPIRES_MIN_SECS} to {EXPIRES_MAX_SECS} seconds (default {EXPIRES_DEFAULT_SECS})"
        )));
    }
    if !input.groups.is_empty() && !input.devices.is_empty() {
        return Err(Problem::invalid("give `groups` or `devices`, not both")
            .hint("Leave both out to block for everyone."));
    }
    for (what, list) in [("groups", &input.groups), ("devices", &input.devices)] {
        if list.len() > TARGETS_MAX {
            return Err(Problem::invalid(format!(
                "`{what}`: at most {TARGETS_MAX} entries"
            )));
        }
        if list
            .iter()
            .any(|t| t.trim().is_empty() || t.len() > 128 || t.chars().any(char::is_control))
        {
            return Err(Problem::invalid(format!(
                "`{what}`: each entry is a non-empty name of at most 128 characters"
            )));
        }
    }
    Ok(Checked {
        domain,
        reason,
        expires_in,
        groups: input.groups.iter().map(|g| g.trim().to_owned()).collect(),
        devices: input.devices.iter().map(|d| d.trim().to_owned()).collect(),
    })
}

/// The reason cleaned (control and hidden format characters out, DSC-015) and checked: 1 to
/// [`REASON_MAX`] characters.
///
/// # Errors
/// 400 `invalid_parameter`.
pub fn clean_reason(raw: &str) -> Result<String, Problem> {
    if raw.len() > REASON_MAX * 4 + 64 {
        return Err(Problem::invalid(format!(
            "`reason`: at most {REASON_MAX} characters"
        )));
    }
    let r = wrendns_observation::safe_string::clean_text_chars(raw, REASON_MAX + 1);
    if r.is_empty() {
        return Err(Problem::invalid(
            "`reason`: needed (1 to 200 characters, control and hidden characters taken out)",
        ));
    }
    if r.chars().count() > REASON_MAX {
        return Err(Problem::invalid(format!(
            "`reason`: at most {REASON_MAX} characters"
        )));
    }
    Ok(r)
}

/// One stored rule, as far as the slot check needs it.
#[derive(Debug, Clone, Copy)]
pub struct Existing<'a> {
    pub id: &'a str,
    pub created_by: Option<&'a str>,
}

/// Checks that `companion` may write `id` now, over `existing` (every stored rule, files'
/// included) of which `total` is the count: the ID is not held by a rule another writer made,
/// the companion's own entries stay at most [`MAX_ENTRIES`] and all rules at most `max_rules`.
/// Returns whether the write replaces one of the companion's own entries.
///
/// # Errors
/// 409 `block_entry_taken` or `block_limit_reached`.
pub fn check_slot<'a>(
    companion: &str,
    id: &str,
    existing: impl IntoIterator<Item = Existing<'a>>,
    max_rules: usize,
) -> Result<bool, Problem> {
    let me = created_by(companion);
    let prefix = block_rule_prefix(companion);
    let (mut mine, mut total, mut replaces) = (0_usize, 0_usize, false);
    for r in existing {
        total += 1;
        let owned = r.created_by == Some(me.as_str());
        if r.id.eq_ignore_ascii_case(id) {
            if !owned {
                return Err(Problem::new(
                    Code::BlockEntryTaken,
                    format!("the entry ID `{id}` is held by another rule"),
                )
                .hint("Choose another entry name."));
            }
            replaces = true;
        }
        if owned && r.id.len() >= prefix.len() && r.id[..prefix.len()].eq_ignore_ascii_case(&prefix)
        {
            mine += 1;
        }
    }
    if !replaces && mine >= MAX_ENTRIES {
        return Err(Problem::new(
            Code::BlockLimitReached,
            format!("this companion already holds {MAX_ENTRIES} block entries"),
        )
        .hint("Remove entries that are no longer needed, or let them lapse."));
    }
    if !replaces && total >= max_rules {
        return Err(Problem::new(
            Code::BlockLimitReached,
            format!("the configuration already holds the most quick rules it may ({max_rules})"),
        )
        .hint("Remove quick rules that are no longer needed."));
    }
    Ok(replaces)
}

/// Checks a rule body a companion's write carries, as stored by the node that applies it: block
/// only, a reason in `note`, an expiry in the future and at most 30 days away, one scope kind, and
/// a domain a companion may block. The entry node builds the body; the node that stores the rule
/// checks it again here, so a forwarded write is never taken on trust.
///
/// # Errors
/// As [`check_input`], plus 400 `invalid_parameter` for an action other than `block`, a missing
/// or out-of-range expiry or a missing reason.
pub fn check_rule_body(
    input: &RuleInput,
    now_secs: u64,
    protected: &[String],
) -> Result<(), Problem> {
    if input.action.trim() != "block" {
        return Err(Problem::new(
            Code::Forbidden,
            "a companion can only write block entries, never allow",
        ));
    }
    let Some(expires) = input.expires.as_deref() else {
        return Err(Problem::invalid("a companion's entry needs an expiry"));
    };
    let at = wrendns_config::parse_rfc3339(expires)
        .and_then(|t| u64::try_from(t).ok())
        .ok_or_else(|| Problem::invalid("`expires` isn't an RFC 3339 time"))?;
    if at <= now_secs || at > now_secs + EXPIRES_MAX_SECS + 5 {
        return Err(Problem::invalid(
            "`expires`: in the future, and at most 30 days from now",
        ));
    }
    if input.for_minutes.is_some() {
        return Err(Problem::invalid("a companion's entry takes `expires` only"));
    }
    let note = input.note.as_deref().unwrap_or_default();
    if clean_reason(note)? != note.trim() {
        return Err(Problem::invalid(
            "`note`: a clean reason of 1 to 200 characters",
        ));
    }
    let as_input = CompanionBlockInput {
        domain: input.domain.clone(),
        reason: note.to_owned(),
        expires_in: Some(EXPIRES_MIN_SECS),
        groups: input.groups.clone(),
        devices: input.devices.clone(),
    };
    check_input(&as_input, protected)?;
    Ok(())
}

/// The API view of one of a companion's rules.
fn block_of(r: &RuleInfo, companion: &str, entry: &str) -> CompanionBlock {
    CompanionBlock {
        entry: entry.to_owned(),
        companion: companion.to_owned(),
        domain: r.domain.clone(),
        reason: r.note.clone().unwrap_or_default(),
        expires: r.expires.clone(),
        expires_in: r.expires_in_seconds,
        groups: r.groups.clone(),
        devices: r.devices.clone(),
        created: r.created.clone(),
    }
}

/// The rules that are `companion`'s own: made by it and in its ID space.
fn owned_by<'a>(
    rules: &'a [RuleInfo],
    companion: &'a str,
) -> impl Iterator<Item = (&'a RuleInfo, &'a str)> {
    let me = created_by(companion);
    rules.iter().filter_map(move |r| {
        if r.action != "block" || r.created_by.as_deref() != Some(me.as_str()) {
            return None;
        }
        let (owner, entry) = split_block_rule_id(&r.id)?;
        (owner == companion).then_some((r, entry))
    })
}

/// A companion's entries that still apply.
#[must_use]
pub fn blocks_of(rules: &[RuleInfo], companion: &str) -> CompanionBlocks {
    let mut items: Vec<CompanionBlock> = owned_by(rules, companion)
        .filter(|(r, _)| r.expires_in_seconds != Some(0))
        .map(|(r, e)| block_of(r, companion, e))
        .collect();
    items.sort_by(|a, b| a.entry.cmp(&b.entry));
    CompanionBlocks {
        companion: companion.to_owned(),
        items,
        limit: MAX_ENTRIES,
    }
}

#[derive(Clone)]
pub(crate) struct BlocksState {
    backend: Shared,
    auth: Arc<Auth>,
}

/// The companion's own routes (operator layer; the handler needs a companion token with the
/// scope, and [`crate::auth::companion_allows`] has refused every other caller already).
pub(crate) fn self_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/companions/self/blocks", get(self_list))
        .route(
            "/api/v1/companions/self/blocks/{entry}",
            put(self_put).delete(self_delete),
        )
        .with_state(BlocksState { backend, auth })
}

/// An administrator's routes (interactive administrator session).
pub(crate) fn admin_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route(
            "/api/v1/companions/{id}/blocks",
            get(admin_list).delete(admin_delete_all),
        )
        .route(
            "/api/v1/companions/{id}/blocks/{entry}",
            delete(admin_delete),
        )
        .with_state(BlocksState { backend, auth })
}

/// The companion behind this request: a companion token that holds `block:write`.
fn companion_with_scope(p: &Principal) -> Result<String, Problem> {
    match &p.companion {
        Some(g) if !g.rotated_pull_only && g.scopes.contains(BLOCK_WRITE_SCOPE) => {
            Ok(g.companion_id.clone())
        }
        _ => Err(Problem::new(
            Code::CompanionTokenRefused,
            "this route is for a companion's own token with the `block:write` scope",
        )
        .hint("An administrator grants the scope in the companion's registration (Settings, Companions).")),
    }
}

fn admin_session(ext: &axum::http::Extensions) -> Result<Principal, Problem> {
    let p = principal(ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "agent tokens cannot manage a companion's block entries",
        ));
    }
    if !matches!(p.via, Via::Session { .. }) || p.role < Role::Admin || p.companion.is_some() {
        return Err(Problem::new(
            Code::Forbidden,
            "this needs an interactive administrator session",
        )
        .hint("Sign in to the web UI as an administrator."));
    }
    if is_relayed(ext) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            "a companion's block entries are managed on the home network, not through the remote tunnel",
        ));
    }
    Ok(p)
}

fn now_secs(backend: &dyn Backend) -> u64 {
    backend.now_unix_seconds()
}

fn json_of<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or_default()
}

/// The audit detail of an entry's change.
fn audit_detail(
    companion: &str,
    entry: &str,
    rule: Option<&serde_json::Value>,
    version: u64,
) -> serde_json::Value {
    let f = |k: &str| rule.and_then(|r| r.get(k)).cloned().unwrap_or_default();
    serde_json::json!({
        "companion": companion,
        "entry": entry,
        "domain": f("domain"),
        "reason": f("note"),
        "expires": f("expires"),
        "groups": f("groups"),
        "devices": f("devices"),
        "configVersion": version,
    })
}

fn managed_write(
    name: String,
    body: Option<serde_json::Value>,
    by: String,
    role: Role,
    role_name: &str,
) -> ManagedWrite {
    ManagedWrite {
        kind: ManagedKind::Rule,
        name,
        body,
        dry_run: false,
        expect: None,
        by,
        simulate: None,
        role: Some(role),
        role_name: Some(role_name.to_owned()),
        agent: None,
        origin: None,
        node_view: None,
    }
}

async fn protected_names(backend: &Shared) -> Result<Vec<String>, Problem> {
    let b = Arc::clone(backend);
    tokio::task::spawn_blocking(move || b.companion_block_protected_names())
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))
}

async fn rules_of(backend: &Shared) -> Result<Vec<RuleInfo>, Problem> {
    let b = Arc::clone(backend);
    tokio::task::spawn_blocking(move || b.rules())
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))
}

/// List this companion's block entries.
///
/// The entries the calling companion wrote and that still apply. Needs a companion token with
/// the `block:write` scope.
#[utoipa::path(get, path = "/api/v1/companions/self/blocks", tag = "config",
    responses(
        (status = 200, body = CompanionBlocks, description = "The entries."),
        (status = 403, body = Problem, description = "Not a companion token, or it lacks `block:write`."),
    ))]
pub(crate) async fn self_list(
    State(st): State<BlocksState>,
    ext: axum::http::Extensions,
) -> Response {
    let result = async {
        let p = principal(&ext)?;
        let companion = companion_with_scope(&p)?;
        let rules = rules_of(&st.backend).await?;
        Ok::<_, Problem>(Json(blocks_of(&rules, &companion)))
    }
    .await;
    match result {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    }
}

/// Add or replace one block entry.
///
/// Blocks `domain` and its subdomains for everyone (or the named groups or devices) at once, for
/// `expires_in` seconds (default 24 hours, 1 minute to 30 days), with a required reason. Block
/// only: there is no way to allow. The entry name is yours; it is one to 64 characters of
/// `a-z`, `0-9`, `_` and `.` (no `-`). Replaces your entry of the same name. At most 500 entries
/// per companion and 60 writes a minute. Refused: the node's own and the cluster's names, the
/// root, public suffixes and single-label names. Needs a companion token with the `block:write`
/// scope. Audited as `companion.block.add`.
#[utoipa::path(put, path = "/api/v1/companions/self/blocks/{entry}", tag = "config",
    params(("entry" = String, Path, description = "The entry's name: 1 to 64 characters of a-z, 0-9, `_` and `.`.")),
    request_body = CompanionBlockInput,
    responses(
        (status = 200, body = CompanionBlockChange, description = "Stored; every node applies it with the next configuration version."),
        (status = 400, body = Problem, description = "A bad entry name, reason, lifetime or target list."),
        (status = 403, body = Problem, description = "Not a companion token, or it lacks `block:write`."),
        (status = 409, body = Problem, description = "500 entries held, the rule table is full, the entry name belongs to another rule, or this node is a read-only replica."),
        (status = 422, body = Problem, description = "A domain a companion may not block."),
        (status = 429, body = Problem, description = "More than 60 block writes in a minute."),
    ))]
pub(crate) async fn self_put(
    State(st): State<BlocksState>,
    Path(entry): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<CompanionBlockInput>, JsonRejection>,
) -> Response {
    match put_inner(&st, &entry, &headers, &ext, b).await {
        Ok(c) => Json(c).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn put_inner(
    st: &BlocksState,
    entry: &str,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    b: Result<Json<CompanionBlockInput>, JsonRejection>,
) -> Result<CompanionBlockChange, Problem> {
    let p = principal(ext)?;
    let companion = companion_with_scope(&p)?;
    let now = now_secs(st.backend.as_ref());
    st.auth.check_companion_block_rate(&companion, now)?;
    let input = body(b)?;
    if !valid_block_entry(entry) {
        return Err(Problem::invalid(format!(
            "`entry`: 1 to {BLOCK_ENTRY_MAX} characters of a-z, 0-9, `_` and `.` (no `-`), starting with a letter or digit"
        )));
    }
    st.backend.check_companion_blocks_gate()?;
    let protected = protected_names(&st.backend).await?;
    let checked = check_input(&input, &protected)?;
    let id = block_rule_id(&companion, entry);
    let rules = rules_of(&st.backend).await?;
    check_slot(
        &companion,
        &id,
        rules.iter().map(|r| Existing {
            id: &r.id,
            created_by: r.created_by.as_deref(),
        }),
        wrendns_config::schema::MAX_RULES,
    )?;
    let expires = crate::time::format_us((now + checked.expires_in) * 1_000_000);
    let rule = RuleInput {
        action: "block".to_owned(),
        domain: checked.domain.clone(),
        devices: checked.devices.clone(),
        groups: checked.groups.clone(),
        expires: Some(expires),
        for_minutes: None,
        note: Some(checked.reason.clone()),
    };
    let actor = st.auth.actor(&p, remote(&st.auth, ext, headers), None);
    let w = managed_write(
        id.clone(),
        Some(json_of(&rule)),
        actor.name.clone(),
        p.role,
        &p.role_name,
    );
    let change = st.backend.write_managed(w).await?;
    let stored = change.after.clone();
    let replaced = change.before.is_some();
    let actor = Actor {
        reason: Some(checked.reason.clone()),
        ..actor
    };
    st.auth.record(
        &actor,
        ACTION_ADD,
        &id,
        &audit_detail(&companion, entry, stored.as_ref(), change.config_version),
    );
    let info = RuleInfo {
        id: id.clone(),
        action: "block".to_owned(),
        domain: checked.domain,
        devices: checked.devices,
        groups: checked.groups,
        expires: stored
            .as_ref()
            .and_then(|r| r["expires"].as_str())
            .map(str::to_owned),
        expires_in_seconds: Some(checked.expires_in),
        note: Some(checked.reason),
        created_by: Some(created_by(&companion)),
        created: stored
            .as_ref()
            .and_then(|r| r["created"].as_str())
            .map(str::to_owned),
        source: "api".to_owned(),
    };
    Ok(CompanionBlockChange {
        config_version: change.config_version,
        replaced,
        block: block_of(&info, &companion, entry),
    })
}

/// Remove one of this companion's block entries.
///
/// Needs a companion token with the `block:write` scope; another companion's entry, an
/// administrator's rule or an unknown name is 404. Audited as `companion.block.remove`.
#[utoipa::path(delete, path = "/api/v1/companions/self/blocks/{entry}", tag = "config",
    params(("entry" = String, Path, description = "The entry's name.")),
    responses(
        (status = 200, body = CompanionBlockChange, description = "Removed."),
        (status = 403, body = Problem, description = "Not a companion token, or it lacks `block:write`."),
        (status = 404, body = Problem, description = "This companion has no such entry."),
        (status = 429, body = Problem, description = "More than 60 block writes in a minute."),
    ))]
pub(crate) async fn self_delete(
    State(st): State<BlocksState>,
    Path(entry): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    match delete_inner(&st, &entry, &headers, &ext).await {
        Ok(c) => Json(c).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn delete_inner(
    st: &BlocksState,
    entry: &str,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
) -> Result<CompanionBlockChange, Problem> {
    let p = principal(ext)?;
    let companion = companion_with_scope(&p)?;
    let now = now_secs(st.backend.as_ref());
    st.auth.check_companion_block_rate(&companion, now)?;
    let not_found = || Problem::not_found(format!("this companion has no block entry `{entry}`"));
    if !valid_block_entry(entry) {
        return Err(not_found());
    }
    let id = block_rule_id(&companion, entry);
    let rules = rules_of(&st.backend).await?;
    let Some((rule, _)) = owned_by(&rules, &companion).find(|(r, _)| r.id == id) else {
        return Err(not_found());
    };
    let block = block_of(rule, &companion, entry);
    let actor = st.auth.actor(&p, remote(&st.auth, ext, headers), None);
    let w = managed_write(id.clone(), None, actor.name.clone(), p.role, &p.role_name);
    let change = st.backend.write_managed(w).await?;
    let actor = Actor {
        reason: Some(block.reason.clone()),
        ..actor
    };
    st.auth.record(
        &actor,
        ACTION_REMOVE,
        &id,
        &audit_detail(
            &companion,
            entry,
            change.before.as_ref(),
            change.config_version,
        ),
    );
    Ok(CompanionBlockChange {
        config_version: change.config_version,
        replaced: false,
        block,
    })
}

/// List a companion's block entries (administrator).
///
/// The entries a companion wrote that still apply, with their reasons and expiry. Needs an
/// administrator session.
#[utoipa::path(get, path = "/api/v1/companions/{id}/blocks", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionBlocks, description = "The entries."),
        (status = 403, body = Problem, description = "An administrator session is needed."),
    ))]
pub(crate) async fn admin_list(
    State(st): State<BlocksState>,
    Path(id): Path<String>,
    ext: axum::http::Extensions,
) -> Response {
    let result = async {
        admin_session(&ext)?;
        if !valid_companion_id(&id) {
            return Err(Problem::not_found(format!("no companion `{id}`")));
        }
        let rules = rules_of(&st.backend).await?;
        Ok::<_, Problem>(Json(blocks_of(&rules, &id)))
    }
    .await;
    match result {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    }
}

/// Remove one of a companion's block entries (administrator).
///
/// Audited as `companion.block.remove` with the administrator as the actor.
#[utoipa::path(delete, path = "/api/v1/companions/{id}/blocks/{entry}", tag = "config",
    params(("id" = String, Path, description = "Companion identifier."), ("entry" = String, Path, description = "The entry's name.")),
    responses(
        (status = 200, body = CompanionBlockChange, description = "Removed."),
        (status = 403, body = Problem, description = "An administrator session is needed."),
        (status = 404, body = Problem, description = "No such entry."),
    ))]
pub(crate) async fn admin_delete(
    State(st): State<BlocksState>,
    Path((id, entry)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let result = async {
        let p = admin_session(&ext)?;
        let not_found = || Problem::not_found(format!("`{id}` has no block entry `{entry}`"));
        if !valid_companion_id(&id) || !valid_block_entry(&entry) {
            return Err(not_found());
        }
        let rid = block_rule_id(&id, &entry);
        let rules = rules_of(&st.backend).await?;
        let Some((rule, _)) = owned_by(&rules, &id).find(|(r, _)| r.id == rid) else {
            return Err(not_found());
        };
        let block = block_of(rule, &id, &entry);
        let actor = st
            .auth
            .actor(&p, remote(&st.auth, &ext, &headers), reason(&headers));
        let w = managed_write(rid.clone(), None, actor.name.clone(), Role::Admin, "admin");
        let change = st.backend.write_managed(w).await?;
        st.auth.record(
            &actor,
            ACTION_REMOVE,
            &rid,
            &audit_detail(&id, &entry, change.before.as_ref(), change.config_version),
        );
        Ok::<_, Problem>(Json(CompanionBlockChange {
            config_version: change.config_version,
            replaced: false,
            block,
        }))
    }
    .await;
    match result {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    }
}

/// Remove all of a companion's block entries (administrator).
///
/// One change: every entry the companion holds goes with the next configuration version.
/// Audited as one `companion.block.remove` per entry with the administrator as the actor.
#[utoipa::path(delete, path = "/api/v1/companions/{id}/blocks", tag = "config",
    params(("id" = String, Path, description = "Companion identifier.")),
    responses(
        (status = 200, body = CompanionBlocksRemoved, description = "Removed (0 when it had none)."),
        (status = 403, body = Problem, description = "An administrator session is needed."),
    ))]
pub(crate) async fn admin_delete_all(
    State(st): State<BlocksState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let result = async {
        let p = admin_session(&ext)?;
        if !valid_companion_id(&id) {
            return Err(Problem::not_found(format!("no companion `{id}`")));
        }
        let rules = rules_of(&st.backend).await?;
        let held: Vec<(String, String)> = owned_by(&rules, &id)
            .map(|(r, e)| (r.id.clone(), e.to_owned()))
            .collect();
        if held.is_empty() {
            return Ok(Json(CompanionBlocksRemoved {
                companion: id,
                removed: 0,
                config_version: 0,
            }));
        }
        let actor = st
            .auth
            .actor(&p, remote(&st.auth, &ext, &headers), reason(&headers));
        let w = managed_write(
            format!("{}*", block_rule_prefix(&id)),
            None,
            actor.name.clone(),
            Role::Admin,
            "admin",
        );
        let change = st.backend.write_managed(w).await?;
        let removed: Vec<serde_json::Value> = match change.before {
            Some(serde_json::Value::Array(a)) => a,
            _ => Vec::new(),
        };
        for r in &removed {
            let rid = r["id"].as_str().unwrap_or_default();
            let entry = split_block_rule_id(rid).map_or("", |(_, e)| e);
            st.auth.record(
                &actor,
                ACTION_REMOVE,
                rid,
                &audit_detail(&id, entry, Some(r), change.config_version),
            );
        }
        Ok::<_, Problem>(Json(CompanionBlocksRemoved {
            companion: id,
            removed: removed.len(),
            config_version: change.config_version,
        }))
    }
    .await;
    match result {
        Ok(j) => j.into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(domain: &str, reason: &str) -> CompanionBlockInput {
        CompanionBlockInput {
            domain: domain.to_owned(),
            reason: reason.to_owned(),
            expires_in: None,
            groups: Vec::new(),
            devices: Vec::new(),
        }
    }

    // REQ: API-912 (T55.2) - what a companion may name: a normal domain is normalized; the root,
    // single labels, public suffixes, reverse zones, addresses and wildcards are refused.
    #[test]
    fn api_912_refused_names() {
        let ok = check_input(&input("Tracker.Example.NET.", "seen in a detection"), &[]).unwrap();
        assert_eq!(ok.domain, "tracker.example.net");
        assert_eq!(ok.expires_in, EXPIRES_DEFAULT_SECS);
        for bad in [
            "",
            ".",
            "com",
            "localhost",
            "co.uk",
            "github.io",
            "in-addr.arpa",
            "1.0.0.10.in-addr.arpa",
            "10.0.0.1",
            "*.example.net",
            "exa mple.net",
            "-x.example.net",
            "x-.example.net",
            "a..example.net",
            "bücher.example.net",
        ] {
            let e = check_input(&input(bad, "r"), &[]).unwrap_err();
            assert_eq!(e.code, Code::BlockDomainRefused, "{bad}");
        }
        assert!(check_input(&input(&format!("{}.net", "a".repeat(64)), "r"), &[]).is_err());
        assert!(
            check_input(
                &input(&format!("{}.example.net", "a.".repeat(130)), "r"),
                &[]
            )
            .is_err()
        );
    }

    // REQ: API-912 (T55.2, ADR-1139 point 5) - the node's and the cluster's names, and any domain
    // that covers one, are refused; an unrelated sibling is not.
    #[test]
    fn api_912_protected_names_and_their_ancestors() {
        let protected = vec![
            "pi-01.home.example.net".to_owned(),
            "wrendns.example.net.".to_owned(),
        ];
        for bad in [
            "pi-01.home.example.net",
            "home.example.net",
            "wrendns.example.net",
            "example.net",
        ] {
            let e = check_input(&input(bad, "r"), &protected).unwrap_err();
            assert_eq!(e.code, Code::BlockDomainRefused, "{bad}");
        }
        for ok in [
            "evil.example.net",
            "x.pi-01.home.example.net",
            "pi-02.home.example.net",
            "notexample.net",
        ] {
            check_input(&input(ok, "r"), &protected)
                .unwrap_or_else(|e| panic!("{ok}: {}", e.detail));
        }
    }

    // REQ: API-912 (T55.2, ADR-1139 point 3) - the reason is required, cleaned and at most 200
    // characters; the lifetime is 60 to 2,592,000 seconds; groups and devices are not mixed.
    #[test]
    fn api_912_reason_lifetime_and_targets() {
        assert!(check_input(&input("a.example.net", ""), &[]).is_err());
        assert!(check_input(&input("a.example.net", " \u{200b}\n "), &[]).is_err());
        assert_eq!(
            check_input(&input("a.example.net", "x\u{202e}y\n"), &[])
                .unwrap()
                .reason,
            "xy"
        );
        assert!(check_input(&input("a.example.net", &"x".repeat(200)), &[]).is_ok());
        assert!(check_input(&input("a.example.net", &"x".repeat(201)), &[]).is_err());
        for (secs, ok) in [
            (59, false),
            (60, true),
            (2_592_000, true),
            (2_592_001, false),
        ] {
            let mut i = input("a.example.net", "r");
            i.expires_in = Some(secs);
            assert_eq!(check_input(&i, &[]).is_ok(), ok, "{secs}");
        }
        let mut both = input("a.example.net", "r");
        both.groups = vec!["kids".into()];
        both.devices = vec!["tv".into()];
        assert!(check_input(&both, &[]).is_err());
    }

    fn rule<'a>(id: &'a str, by: Option<&'a str>) -> Existing<'a> {
        Existing { id, created_by: by }
    }

    // REQ: API-912 (T55.2, ADR-1139 points 2 and 4) - a companion cannot take over a rule it did
    // not make, holds at most 500 entries, and the shared rule limit still applies.
    #[test]
    fn api_912_slots_cap_and_ownership() {
        let mine = "companion:xdr";
        let held: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("c-xdr-e{i}")).collect();
        let all = |extra: &'static str| {
            held.iter()
                .map(|id| rule(id, Some(mine)))
                .chain([rule(extra, Some("companion:other"))])
                .collect::<Vec<_>>()
        };
        assert_eq!(
            check_slot("xdr", "c-xdr-new", all("c-other-x"), 1000)
                .unwrap_err()
                .code,
            Code::BlockLimitReached
        );
        // Replacing one of its own entries is not a new one.
        assert!(check_slot("xdr", "c-xdr-e7", all("c-other-x"), 1000).unwrap());
        // Another companion's rule, or an administrator's, at the same ID is not taken over.
        assert_eq!(
            check_slot("xdr", "c-other-x", all("c-other-x"), 1000)
                .unwrap_err()
                .code,
            Code::BlockEntryTaken
        );
        assert_eq!(
            check_slot("xdr", "c-xdr-a", [rule("c-xdr-a", Some("root"))], 1000)
                .unwrap_err()
                .code,
            Code::BlockEntryTaken
        );
        assert_eq!(
            check_slot("xdr", "c-xdr-a", [rule("C-XDR-A", None)], 1000)
                .unwrap_err()
                .code,
            Code::BlockEntryTaken
        );
        // The shared limit.
        let few = [rule("a", None), rule("b", None)];
        assert_eq!(
            check_slot("xdr", "c-xdr-a", few, 2).unwrap_err().code,
            Code::BlockLimitReached
        );
        assert!(!check_slot("xdr", "c-xdr-a", few, 3).unwrap());
    }

    // REQ: API-912 (T55.2) - a companion's rule ID is unambiguous: the entry has no `-`, so a
    // companion whose ID holds `-` cannot reach another's space.
    #[test]
    fn api_912_rule_ids_split_one_way() {
        assert_eq!(split_block_rule_id("c-xdr-det_1"), Some(("xdr", "det_1")));
        assert_eq!(split_block_rule_id("c-ab-c-x"), Some(("ab-c", "x")));
        assert!(!valid_block_entry("c-x"));
        assert_eq!(block_rule_id("ab", "x"), "c-ab-x");
        assert_ne!(block_rule_id("ab", "x"), block_rule_id("ab-c", "x"));
        assert_eq!(companion_of_writer("companion:xdr"), Some("xdr"));
        assert_eq!(companion_of_writer("companion:xdr via pi-b"), Some("xdr"));
        assert_eq!(companion_of_writer("root"), None);
        assert_eq!(companion_of_writer("agent:t (owner: root)"), None);
    }

    // REQ: API-912 (T55.2) - the rule body the node that stores the rule sees is checked again.
    #[test]
    fn api_912_stored_body_is_rechecked() {
        let now = 1_800_000_000;
        let at = |s: u64| crate::time::format_us((now + s) * 1_000_000);
        let ok = RuleInput {
            action: "block".into(),
            domain: "a.example.net".into(),
            devices: Vec::new(),
            groups: Vec::new(),
            expires: Some(at(3600)),
            for_minutes: None,
            note: Some("why".into()),
        };
        check_rule_body(&ok, now, &[]).unwrap();
        let mut allow = ok.clone();
        allow.action = "allow".into();
        assert!(check_rule_body(&allow, now, &[]).is_err());
        let mut forever = ok.clone();
        forever.expires = None;
        assert!(check_rule_body(&forever, now, &[]).is_err());
        let mut far = ok.clone();
        far.expires = Some(at(EXPIRES_MAX_SECS + 1000));
        assert!(check_rule_body(&far, now, &[]).is_err());
        let mut past = ok.clone();
        past.expires = Some(at(0));
        assert!(check_rule_body(&past, now, &[]).is_err());
        let mut mute = ok.clone();
        mute.note = None;
        assert!(check_rule_body(&mute, now, &[]).is_err());
        let mut root = ok.clone();
        root.domain = "com".into();
        assert!(check_rule_body(&root, now, &[]).is_err());
        let protected = ["x.a.example.net".to_owned()];
        assert!(check_rule_body(&ok, now, &protected).is_err());
    }

    // REQ: API-912 (T55.2, ADR-1139 point 5) - the companion allow-list names the block routes
    // only with the scope, and never the removal of all of them or an administrator's route.
    #[test]
    fn api_912_the_allow_list_names_the_self_block_routes_with_the_scope_only() {
        use axum::http::Method;
        let grant = |scopes: &[&str]| crate::auth::CompanionGrant {
            companion_id: "xdr".to_owned(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            rotated_pull_only: false,
        };
        let with = grant(&["companion:self", BLOCK_WRITE_SCOPE]);
        let without = grant(&["companion:self", "dns:queries:read"]);
        let routes = [
            (Method::GET, "/api/v1/companions/self/blocks"),
            (Method::PUT, "/api/v1/companions/self/blocks/e1"),
            (Method::DELETE, "/api/v1/companions/self/blocks/e1"),
        ];
        for (m, p) in &routes {
            assert!(crate::auth::companion_allows(m, p, &with), "{m} {p}");
            assert!(!crate::auth::companion_allows(m, p, &without), "{m} {p}");
        }
        for (m, p) in [
            (Method::DELETE, "/api/v1/companions/self/blocks"),
            (Method::POST, "/api/v1/companions/self/blocks"),
            (Method::PUT, "/api/v1/companions/self/blocks"),
            (Method::PUT, "/api/v1/companions/self/blocks/a/b"),
            (Method::PUT, "/api/v1/companions/self/blocks/"),
            (Method::GET, "/api/v1/companions/xdr/blocks"),
            (Method::DELETE, "/api/v1/companions/xdr/blocks/e1"),
            (Method::PUT, "/api/v1/rules/c-xdr-e1"),
            (Method::GET, "/api/v1/rules"),
        ] {
            assert!(!crate::auth::companion_allows(&m, p, &with), "{m} {p}");
        }
        let mut rotated = with;
        rotated.rotated_pull_only = true;
        assert!(!crate::auth::companion_allows(
            &Method::GET,
            "/api/v1/companions/self/blocks",
            &rotated
        ));
    }
}
