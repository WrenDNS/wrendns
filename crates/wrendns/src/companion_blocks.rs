// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-912, API-906, CLU-010 (T55.2, ADR-1138 point 3, ADR-1139 points 1–6, 12) —
//! blocks from a companion (`block:write` scope).
//!
//! Entries are ordinary quick rules (`action = block`, `match = subdomains`,
//! `created_by = companion:<id>`, ID `c-<id>-<entry>`, reason in `note`), replicated through
//! `managed::RULE` and evaluated by the existing `QuickRules` lookup with no new DNS-path logic.
//! Ownership is always checked against `created_by == "companion:<id>"`, preventing hyphenated
//! companion-ID prefix collisions (`xdr` vs `xdr-lab`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use wrendns_api::companions_api::{
    CompanionBlockEntry, CompanionBlockInput, CompanionBlocksList, CompanionBlocksRemoved,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::time::format_us;
use wrendns_config::companion::{companion_rule_id, is_companion_rule_id};
use wrendns_config::{Config, MatchKind, RuleAction, RuleConfig, SafeString};

use crate::http::Sources;

/// Cluster RPC kind for forwarding companion block writes from a replica to the primary.
pub(crate) const KIND_BLOCKS: &str = "companions.blocks";

/// Maximum active (non-expired) block entries per companion (ADR-1139 point 2).
pub(crate) const MAX_COMPANION_BLOCKS: usize = 500;
/// Default entry lifetime: 24 hours (ADR-1139 point 3).
pub(crate) const DEFAULT_EXPIRY_SECS: u64 = 24 * 3600;
/// Minimum entry lifetime: 1 minute (ADR-1139 point 3).
pub(crate) const MIN_EXPIRY_SECS: u64 = 60;
/// Maximum entry lifetime: 30 days (ADR-1139 point 3).
pub(crate) const MAX_EXPIRY_SECS: u64 = 30 * 86_400;
/// Maximum reason length in Unicode scalar characters (ADR-1139 point 3).
pub(crate) const MAX_REASON_CHARS: usize = 200;
/// Maximum `devices` plus `groups` on one entry (ADR-1160 point 7).
pub(crate) const MAX_BLOCK_TARGETS: usize = 32;

/// Two-label ccTLD second-level labels that behave as public suffixes (e.g. `co.uk`, `com.au`).
const SECOND_LEVEL_PUBLIC: &[&str] = &[
    "co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "mil", "nic", "sch", "ltd", "plc",
    "me", "nom", "gob", "gouv", "gv", "gr", "go", "lg", "ad", "ed", "id", "web", "biz", "info",
    "ind", "gen", "firm",
];

/// Multi-label public and multi-tenant hosting suffixes refused as block targets.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "github.io",
    "gitlab.io",
    "blogspot.com",
    "githubusercontent.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "fly.dev",
    "onrender.com",
    "r2.dev",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudapp.azure.com",
    "amazonaws.com",
    "s3.amazonaws.com",
    "execute-api.amazonaws.com",
    "blob.core.windows.net",
    "cloudfront.net",
    "fastly.net",
    "akamaiedge.net",
    "googleapis.com",
    "eu.org",
    "uk.com",
    "us.com",
    "de.com",
    "fed.us",
    "k12.us",
    "state.us",
    "mil.uk",
    "mod.uk",
    "nhs.uk",
    "police.uk",
    "parliament.uk",
    "priv.at",
    "co.at",
    "or.at",
    "gv.at",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "localhost.localdomain",
];

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Checks caller-supplied entry identifier (`[a-z0-9][a-z0-9._-]{0,63}`, no `..`).
pub(crate) fn valid_entry_id(entry: &str) -> bool {
    let b = entry.as_bytes();
    if b.is_empty() || b.len() > 64 || entry.contains("..") {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub(crate) fn is_disallowed_reason_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202F}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        )
}

/// Validates and trims a companion block reason (1..=200 chars, no control/bidi/format chars).
pub(crate) fn validate_reason(raw: &str) -> Result<SafeString, Problem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`reason` is required (1 to 200 characters)",
        ));
    }
    if trimmed.chars().count() > MAX_REASON_CHARS {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`reason` must be at most {MAX_REASON_CHARS} characters"),
        ));
    }
    if trimmed.chars().any(is_disallowed_reason_char) {
        return Err(Problem::new(
            Code::InvalidConfig,
            "`reason` must not contain control, bidirectional, or format characters",
        ));
    }
    SafeString::new(trimmed)
        .map_err(|e| Problem::new(Code::InvalidConfig, format!("`reason`: {e}")))
}

/// Validates expiry (`expires` RFC 3339 or `for_minutes`, default 24 h; bounds 1 min to 30 days).
pub(crate) fn validate_expiry(
    expires: Option<&str>,
    for_minutes: Option<u32>,
    now: i64,
) -> Result<(SafeString, i64), Problem> {
    let at = match (expires, for_minutes) {
        (Some(_), Some(_)) => {
            return Err(Problem::new(
                Code::InvalidConfig,
                "give `expires` or `forMinutes`, not both",
            ));
        }
        (None, None) => now.saturating_add(i64::try_from(DEFAULT_EXPIRY_SECS).unwrap_or(86_400)),
        (None, Some(m)) => {
            let secs = u64::from(m).saturating_mul(60);
            if !(MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&secs) {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    "`forMinutes` must be between 1 and 43200 (1 minute to 30 days)",
                ));
            }
            now.saturating_add(i64::try_from(secs).unwrap_or(i64::MAX))
        }
        (Some(text), None) => {
            let parsed = wrendns_config::parse_rfc3339(text.trim()).ok_or_else(|| {
                Problem::new(
                    Code::InvalidConfig,
                    format!("`expires`: `{text}` is not a valid RFC 3339 timestamp"),
                )
            })?;
            let min_at = now.saturating_add(i64::try_from(MIN_EXPIRY_SECS).unwrap_or(60));
            let max_at = now.saturating_add(i64::try_from(MAX_EXPIRY_SECS).unwrap_or(2_592_000));
            if parsed < min_at {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    "`expires` must be at least 1 minute in the future",
                ));
            }
            if parsed > max_at {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    "`expires` must be at most 30 days in the future",
                ));
            }
            parsed
        }
    };
    let canonical = format_us(u64::try_from(at).unwrap_or(0).saturating_mul(1_000_000));
    let safe = SafeString::new(&canonical)
        .map_err(|e| Problem::new(Code::InvalidConfig, format!("`expires`: {e}")))?;
    Ok((safe, at))
}

/// True when `domain` (normalized lowercase, no trailing dot) is the root, a single-label TLD,
/// or a known multi-label public or shared-hosting suffix.
pub(crate) fn is_public_suffix(domain: &str) -> bool {
    if domain.is_empty() || !domain.contains('.') {
        return true;
    }
    if MULTI_LABEL_PUBLIC_SUFFIXES.contains(&domain) {
        return true;
    }
    // A name below a reverse tree stands for a range of addresses (`10.in-addr.arpa` is all of
    // 10/8). Hosts below a special-use zone, such as `printer.home.arpa`, are not such a range.
    if domain.ends_with(".in-addr.arpa") || domain.ends_with(".ip6.arpa") {
        return true;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() == 2 {
        let sld = labels[0];
        let tld = labels[1];
        if tld == "arpa" {
            return true;
        }
        if tld.len() == 2
            && tld.bytes().all(|b| b.is_ascii_alphabetic())
            && SECOND_LEVEL_PUBLIC.contains(&sld)
        {
            return true;
        }
    }
    false
}

/// Extracts a normalized lowercase hostname (ignoring IP literals) from a URL or `host:port` string.
fn host_from_addr_or_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let after_scheme = s.split_once("://").map_or(s, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit_once('@')
        .map_or_else(
            || after_scheme.split(['/', '?', '#']).next().unwrap_or(""),
            |(_, host)| host,
        );
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if authority.matches(':').count() == 1 {
        authority.split_once(':')?.0
    } else {
        authority
    };
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(norm)
}

fn push_name(out: &mut BTreeSet<String>, raw: &str, home_domain: Option<&str>) {
    let Some(host) = host_from_addr_or_url(raw) else {
        return;
    };
    out.insert(host.clone());
    if !host.contains('.')
        && let Some(dom) = home_domain.filter(|d| !d.is_empty())
    {
        out.insert(format!("{host}.{dom}"));
    }
}

/// Collects normalized lowercase hostnames that a companion may never block (nor block an ancestor of).
pub(crate) fn protected_names(
    cfg: &Config,
    cluster: Option<&wrendns_cluster::net::Cluster>,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    set.insert("localhost".to_owned());
    set.insert("wrendns.internal".to_owned());
    let home = cfg
        .local
        .device_domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let home_ref = home.as_deref();
    if let Some(d) = home_ref {
        set.insert(d.to_owned());
    }
    if !cfg.node.name.as_str().is_empty() {
        push_name(&mut set, cfg.node.name.as_str(), home_ref);
    }
    push_name(&mut set, &crate::http::node_name(cfg), home_ref);
    if let Some(pub_url) = cfg.api.public_url.as_deref() {
        push_name(&mut set, pub_url, home_ref);
    }
    for origin in &cfg.api.companion_origins {
        push_name(&mut set, origin.as_str(), home_ref);
    }
    if !cfg.cluster.name.as_str().is_empty() {
        push_name(&mut set, cfg.cluster.name.as_str(), home_ref);
    }
    if let Some(init) = &cfg.cluster.init {
        for adv in &init.advertise {
            push_name(&mut set, adv.as_str(), home_ref);
        }
    }
    if let Some(join_url) = cfg.cluster.join_url.as_deref() {
        push_name(&mut set, join_url, home_ref);
    }
    if let Some(c) = cluster {
        push_name(&mut set, &c.identity.meta.node_id, home_ref);
        for adv in &c.identity.meta.advertise {
            push_name(&mut set, adv, home_ref);
        }
        for primary_url in &c.identity.meta.primary_urls {
            push_name(&mut set, primary_url, home_ref);
        }
        for m in c.identity.registry() {
            push_name(&mut set, &m.node_id, home_ref);
            for adv in &m.advertise {
                push_name(&mut set, adv, home_ref);
            }
        }
        for m in c.members() {
            push_name(&mut set, &m.node_id, home_ref);
            for adv in &m.advertise {
                push_name(&mut set, adv, home_ref);
            }
            if !m.api_url.is_empty() {
                push_name(&mut set, &m.api_url, home_ref);
            }
        }
    }
    set.into_iter().collect()
}

/// [`protected_names`] plus the cloud names and API certificate names (ADR-1160 point 5).
pub(crate) fn all_protected_names(src: &Sources, cfg: &Config) -> Vec<String> {
    let mut set: BTreeSet<String> = protected_names(cfg, src.cluster.as_deref())
        .into_iter()
        .collect();
    let home = cfg
        .local
        .device_domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
    for name in crate::companion_keys::ui_names_of(src) {
        push_name(&mut set, &name, home.as_deref());
    }
    set.into_iter().collect()
}

/// Validates a domain name requested by a companion block entry.
pub(crate) fn validate_block_domain(
    raw: &str,
    protected: &[String],
) -> Result<SafeString, Problem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Err(Problem::new(
            Code::InvalidConfig,
            "the root domain cannot be blocked by a companion",
        ));
    }
    if trimmed.contains(['*', '/', ' ', '\t', '\r', '\n']) {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{raw}` is not a single domain name (no wildcards, paths, or spaces)"),
        ));
    }
    let norm = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 253 {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{raw}` is not a valid domain name"),
        ));
    }
    if norm.parse::<IpAddr>().is_ok() {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{raw}` is an IP address, not a domain name"),
        ));
    }
    if wrendns_proto::NameBuf::from_presentation(&norm).is_err()
        || norm.split('.').any(|l| l.is_empty() || l.len() > 63)
    {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{raw}` is not a valid DNS domain name"),
        ));
    }
    if is_public_suffix(&norm) {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!(
                "`{norm}` is a top-level or public suffix and cannot be blocked by a companion"
            ),
        ));
    }
    if norm == "localhost"
        || norm.ends_with(".localhost")
        || norm == "wrendns.internal"
        || norm.ends_with(".wrendns.internal")
    {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!(
                "`{norm}` is a reserved local or internal name and cannot be blocked by a companion"
            ),
        ));
    }
    let under = format!(".{norm}");
    if protected.iter().any(|p| p == &norm || p.ends_with(&under)) {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{norm}` covers a node or cluster name and cannot be blocked by a companion"),
        ));
    }
    SafeString::new(&norm).map_err(|e| Problem::new(Code::InvalidConfig, format!("`domain`: {e}")))
}

/// Exact ownership match preventing hyphenated companion-ID prefix collisions (`xdr` vs `xdr-lab`).
pub(crate) fn owned_by_companion(r: &RuleConfig, companion_id: &str) -> bool {
    r.created_by
        .as_deref()
        .is_some_and(|c| c == format!("companion:{companion_id}"))
}

fn rule_expires_at(r: &RuleConfig) -> Option<i64> {
    r.expires.as_deref().and_then(wrendns_config::parse_rfc3339)
}

fn rule_active_at(r: &RuleConfig, now: i64) -> bool {
    rule_expires_at(r).is_some_and(|e| e > now)
}

fn entry_from_rule(r: &RuleConfig, companion_id: &str, now: i64) -> CompanionBlockEntry {
    let prefix = format!("c-{companion_id}-");
    let entry =
        r.id.as_str()
            .strip_prefix(&prefix)
            .unwrap_or(r.id.as_str())
            .to_owned();
    let exp_at = rule_expires_at(r).unwrap_or(now);
    let left = u64::try_from(exp_at.saturating_sub(now).max(0)).unwrap_or(0);
    CompanionBlockEntry {
        entry,
        id: r.id.to_string(),
        companion: companion_id.to_owned(),
        domain: r.domain.to_string(),
        reason: r.note.as_deref().unwrap_or("").to_owned(),
        devices: r.devices.iter().map(ToString::to_string).collect(),
        groups: r.groups.iter().map(ToString::to_string).collect(),
        expires: r.expires.as_deref().unwrap_or("").to_owned(),
        expires_in_seconds: left,
        created: r.created.as_deref().map(str::to_owned),
    }
}

/// Counts active (non-expired) block entries owned by `companion_id` in `cfg`.
pub(crate) fn active_count_for(cfg: &Config, companion_id: &str, now: i64) -> u32 {
    let n = cfg
        .rule
        .iter()
        .filter(|r| owned_by_companion(r, companion_id) && rule_active_at(r, now))
        .count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Lists active (non-expired) block entries owned by `companion_id`.
pub(crate) fn list_blocks(
    src: &Sources,
    companion_id: &str,
    as_companion: bool,
) -> Result<CompanionBlocksList, Problem> {
    let cfg = src.config.load();
    let now = unix_now_i64();
    let has_comp = cfg.companion.iter().any(|c| c.id.as_str() == companion_id);
    if as_companion {
        let ok = cfg.companion.iter().any(|c| {
            c.id.as_str() == companion_id
                && c.enabled
                && c.scopes.iter().any(|s| s.as_str() == "block:write")
        });
        if !ok {
            return Err(Problem::new(
                Code::CompanionTokenRefused,
                "this companion is disabled or does not hold `block:write`",
            ));
        }
    }
    let mut blocks: Vec<CompanionBlockEntry> = cfg
        .rule
        .iter()
        .filter(|r| owned_by_companion(r, companion_id) && rule_active_at(r, now))
        .map(|r| entry_from_rule(r, companion_id, now))
        .collect();
    if !as_companion && !has_comp && blocks.is_empty() {
        return Err(Problem::new(
            Code::CompanionNotFound,
            format!("no companion `{companion_id}`"),
        ));
    }
    blocks.sort_by(|a, b| a.entry.cmp(&b.entry));
    Ok(CompanionBlocksList {
        companion: companion_id.to_owned(),
        blocks,
        limit: u32::try_from(MAX_COMPANION_BLOCKS).unwrap_or(500),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ClusterBlockOp {
    Put {
        companion_id: String,
        entry: String,
        input: CompanionBlockInput,
        as_companion: bool,
    },
    DeleteOne {
        companion_id: String,
        entry: String,
        as_companion: bool,
    },
    DeleteAll {
        companion_id: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct ClusterBlockReply {
    ok: bool,
    #[serde(default)]
    refused: Option<crate::forward::WireProblem>,
    #[serde(default)]
    entry: Option<CompanionBlockEntry>,
    #[serde(default)]
    removed: Option<CompanionBlocksRemoved>,
}

/// The primary's reply, or its refusal with the same code, detail and hint.
fn read_reply(bytes: &[u8]) -> Result<ClusterBlockReply, Problem> {
    let mut reply: ClusterBlockReply = serde_json::from_slice(bytes)
        .map_err(|e| Problem::internal(format!("bad companion block reply: {e}")))?;
    if reply.ok {
        return Ok(reply);
    }
    Err(reply.refused.take().map_or_else(
        || Problem::internal("the primary refused the companion block update"),
        Problem::from,
    ))
}

#[cfg(test)]
pub(crate) fn read_reply_for_test(bytes: &[u8]) -> Result<(), Problem> {
    read_reply(bytes).map(|_| ())
}

async fn forward_block_op(
    c: &wrendns_cluster::net::Cluster,
    op: ClusterBlockOp,
) -> Result<ClusterBlockReply, Problem> {
    let Some(primary) = c.reachable_primary() else {
        return Err(Problem::new(
            Code::PrimaryUnreachable,
            "this node cannot reach the primary to update companion blocks",
        ));
    };
    let body = serde_json::to_vec(&op).map_err(|e| Problem::internal(e.to_string()))?;
    let reply_bytes = c
        .call(&primary, KIND_BLOCKS, body, Duration::from_secs(15))
        .await
        .map_err(|e| {
            Problem::new(
                Code::PrimaryUnreachable,
                format!("the primary did not accept the companion block update: {e}"),
            )
        })?;
    read_reply(&reply_bytes)
}

async fn wait_rule_match(src: &Arc<Sources>, saved: &CompanionBlockEntry) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let matched = src.config.load().rule.iter().any(|r| {
            r.id.as_str() == saved.id
                && r.domain.as_str() == saved.domain
                && r.expires.as_deref() == Some(saved.expires.as_str())
                && r.note.as_deref().unwrap_or("") == saved.reason
        });
        if matched || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_rule_state(src: &Arc<Sources>, rule_id: &str, expect_present: bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let present = src
            .config
            .load()
            .rule
            .iter()
            .any(|r| r.id.as_str() == rule_id);
        if present == expect_present || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_companion_cleared(src: &Arc<Sources>, companion_id: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let any = src
            .config
            .load()
            .rule
            .iter()
            .any(|r| owned_by_companion(r, companion_id));
        if !any || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Adds or replaces one companion block entry (forwarding to the primary on a replica).
pub(crate) async fn put_block(
    src: &Arc<Sources>,
    companion_id: String,
    entry: String,
    input: CompanionBlockInput,
    as_companion: bool,
) -> Result<CompanionBlockEntry, Problem> {
    if !valid_entry_id(&entry) {
        return Err(Problem::new(
            Code::InvalidParameter,
            "entry ID must be 1-64 lowercase letters, digits, `.`, `_`, or `-`, starting with a letter or digit and without `..`",
        ));
    }
    if let Some(c) = src.cluster.as_deref()
        && !c.is_primary()
    {
        let reply = forward_block_op(
            c,
            ClusterBlockOp::Put {
                companion_id,
                entry,
                input,
                as_companion,
            },
        )
        .await?;
        let saved = reply
            .entry
            .ok_or_else(|| Problem::internal("primary returned no block entry"))?;
        wait_rule_match(src, &saved).await;
        return Ok(saved);
    }
    apply_put_local(src, &companion_id, &entry, &input, as_companion).await
}

/// Deletes one companion block entry (forwarding to the primary on a replica).
pub(crate) async fn delete_block(
    src: &Arc<Sources>,
    companion_id: String,
    entry: String,
    as_companion: bool,
) -> Result<CompanionBlockEntry, Problem> {
    if !valid_entry_id(&entry) {
        return Err(Problem::new(
            Code::InvalidParameter,
            "entry ID must be 1-64 lowercase letters, digits, `.`, `_`, or `-`, starting with a letter or digit and without `..`",
        ));
    }
    if let Some(c) = src.cluster.as_deref()
        && !c.is_primary()
    {
        let rule_id = companion_rule_id(&companion_id, &entry);
        let reply = forward_block_op(
            c,
            ClusterBlockOp::DeleteOne {
                companion_id,
                entry,
                as_companion,
            },
        )
        .await?;
        wait_rule_state(src, &rule_id, false).await;
        return reply
            .entry
            .ok_or_else(|| Problem::internal("primary returned no removed block entry"));
    }
    apply_delete_one_local(src, &companion_id, &entry, as_companion).await
}

/// Deletes all block entries owned by `companion_id` (forwarding to the primary on a replica).
pub(crate) async fn delete_all_blocks(
    src: &Arc<Sources>,
    companion_id: String,
) -> Result<CompanionBlocksRemoved, Problem> {
    if let Some(c) = src.cluster.as_deref()
        && !c.is_primary()
    {
        let reply = forward_block_op(
            c,
            ClusterBlockOp::DeleteAll {
                companion_id: companion_id.clone(),
            },
        )
        .await?;
        wait_companion_cleared(src, &companion_id).await;
        return reply
            .removed
            .ok_or_else(|| Problem::internal("primary returned no removal count"));
    }
    apply_delete_all_local(src, &companion_id).await
}

fn check_companion_authorized(cfg: &Config, companion_id: &str) -> Result<(), Problem> {
    let ok = cfg.companion.iter().any(|c| {
        c.id.as_str() == companion_id
            && c.enabled
            && c.scopes.iter().any(|s| s.as_str() == "block:write")
    });
    if ok {
        Ok(())
    } else {
        Err(Problem::new(
            Code::CompanionTokenRefused,
            "this companion is disabled or does not hold the `block:write` scope",
        ))
    }
}

fn build_companion_rule(
    protected: &[String],
    file_cfg: &Config,
    entries: &crate::managed::Entries,
    companion_id: &str,
    entry: &str,
    input: &CompanionBlockInput,
    now: i64,
) -> Result<(String, String, RuleConfig), Problem> {
    if input
        .action
        .as_deref()
        .is_some_and(|a| !a.trim().is_empty() && !a.trim().eq_ignore_ascii_case("block"))
    {
        return Err(Problem::new(
            Code::InvalidConfig,
            "companion entries are block-only (cannot create allow rules)",
        ));
    }
    let now_u64 = u64::try_from(now).unwrap_or(0);
    let reason = validate_reason(&input.reason)?;
    let (expires, _) = validate_expiry(input.expires.as_deref(), input.for_minutes, now)?;
    let domain = validate_block_domain(&input.domain, protected)?;
    if input.devices.len() + input.groups.len() > MAX_BLOCK_TARGETS {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("at most {MAX_BLOCK_TARGETS} `devices` and `groups` together per block entry"),
        ));
    }
    let devices: Vec<SafeString> = input
        .devices
        .iter()
        .map(|d| {
            SafeString::new(d.trim())
                .map_err(|e| Problem::new(Code::InvalidConfig, format!("`devices`: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let groups: Vec<SafeString> = input
        .groups
        .iter()
        .map(|g| {
            SafeString::new(g.trim())
                .map_err(|e| Problem::new(Code::InvalidConfig, format!("`groups`: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let rule_id = companion_rule_id(companion_id, entry);
    if file_cfg.rule.iter().any(|r| r.id.as_str() == rule_id) {
        return Err(Problem::new(
            Code::SetByFile,
            format!("rule `{rule_id}` is defined in the configuration files"),
        ));
    }
    let existing = entries.rules.iter().find(|r| r.id.as_str() == rule_id);
    if let Some(prev) = existing
        && !owned_by_companion(prev, companion_id)
    {
        return Err(Problem::new(
            Code::Forbidden,
            "that block entry ID belongs to another owner",
        ));
    }
    let active_others = entries
        .rules
        .iter()
        .filter(|r| {
            r.id.as_str() != rule_id
                && owned_by_companion(r, companion_id)
                && rule_active_at(r, now)
        })
        .count();
    if active_others >= MAX_COMPANION_BLOCKS {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("at most {MAX_COMPANION_BLOCKS} active block entries per companion"),
        ));
    }
    let owner = format!("companion:{companion_id}");
    let created = existing.and_then(|p| p.created.clone()).unwrap_or_else(|| {
        SafeString::new(format_us(now_u64.saturating_mul(1_000_000))).unwrap_or_default()
    });
    let rule = RuleConfig {
        id: SafeString::new(&rule_id)
            .map_err(|e| Problem::new(Code::InvalidConfig, format!("`entry`: {e}")))?,
        action: RuleAction::Block,
        domain,
        match_kind: MatchKind::Subdomains,
        devices,
        groups,
        expires: Some(expires),
        note: Some(reason),
        created_by: Some(SafeString::new(&owner).map_err(|e| Problem::internal(e.clone()))?),
        created: Some(created),
    };
    Ok((rule_id, owner, rule))
}

/// Why this primary takes no configuration write now, as for a rule write: the cluster is pinned,
/// the lease is lapsed, or the configuration comes from Git.
pub(crate) fn write_refusal(src: &Sources) -> Option<Problem> {
    if let Some(p) = crate::rollout::surface::pinned_problem(src) {
        return Some(p);
    }
    let c = src.cluster.as_deref()?;
    if c.is_primary() && !c.may_publish() {
        return Some(crate::federated::no_lease());
    }
    (c.identity.reload().meta.config_authority == "gitops").then(crate::api_backend::gitops_problem)
}

async fn apply_put_local(
    src: &Arc<Sources>,
    companion_id: &str,
    entry: &str,
    input: &CompanionBlockInput,
    as_companion: bool,
) -> Result<CompanionBlockEntry, Problem> {
    let _guard = src.config_writes.lock().await;
    if let Some(p) = write_refusal(src) {
        return Err(p);
    }
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database is not open yet"))?;
    let file_cfg = src.file_config.load_full();
    let before_cfg = src.config.load_full();
    if as_companion {
        check_companion_authorized(&before_cfg, companion_id)?;
    }
    let now = unix_now_i64();
    let now_u64 = u64::try_from(now).unwrap_or(0);
    crate::api_backend::refuse_unadopted(src, &state)?;
    let protected = all_protected_names(src, &before_cfg);
    let mut entries = crate::managed::entries(&state);
    let (rule_id, owner, rule) = build_companion_rule(
        &protected,
        &file_cfg,
        &entries,
        companion_id,
        entry,
        input,
        now,
    )?;
    entries.rules.retain(|r| r.id.as_str() != rule_id);
    entries.rules.push(rule.clone());
    let plan_cfg = crate::api_backend::plan_files(src);
    let _merged = crate::managed::merge_on(&plan_cfg, &file_cfg, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;

    let prev_body = state
        .managed(crate::managed::RULE)
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.name == rule_id).map(|r| r.body));
    let json = serde_json::to_string(&rule).map_err(|e| Problem::internal(e.to_string()))?;
    let state_w = Arc::clone(&state);
    let rid_w = rule_id.clone();
    let owner_w = owner.clone();
    tokio::task::spawn_blocking(move || {
        state_w
            .put_managed(
                crate::managed::RULE,
                &rid_w,
                &json,
                None,
                None,
                now_u64,
                &owner_w,
            )
            .map_err(|e| Problem::internal(e.to_string()))
    })
    .await
    .map_err(|e| Problem::internal(format!("companion block write worker failed: {e}")))??;

    let (tx, rx) = oneshot::channel();
    let reloaded = if src.reload.send(tx).await.is_ok() {
        rx.await.unwrap_or(false)
    } else {
        false
    };
    if !reloaded {
        let state_rb = Arc::clone(&state);
        let rid_rb = rule_id.clone();
        let owner_rb = owner.clone();
        let _ = tokio::task::spawn_blocking(move || match prev_body {
            Some(old) => {
                let _ = state_rb.put_managed(
                    crate::managed::RULE,
                    &rid_rb,
                    &old,
                    None,
                    None,
                    now_u64,
                    &owner_rb,
                );
            }
            None => {
                let _ = state_rb.delete_managed(crate::managed::RULE, &rid_rb, None);
            }
        })
        .await;
        return Err(Problem::internal(
            "configuration reload failed; companion block change rolled back",
        ));
    }
    Ok(entry_from_rule(&rule, companion_id, now))
}

async fn apply_delete_one_local(
    src: &Arc<Sources>,
    companion_id: &str,
    entry: &str,
    as_companion: bool,
) -> Result<CompanionBlockEntry, Problem> {
    let _guard = src.config_writes.lock().await;
    if let Some(p) = write_refusal(src) {
        return Err(p);
    }
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database is not open yet"))?;
    let before_cfg = src.config.load_full();
    if as_companion {
        check_companion_authorized(&before_cfg, companion_id)?;
    }
    let rule_id = companion_rule_id(companion_id, entry);
    let entries = crate::managed::entries(&state);
    let Some(existing) = entries
        .rules
        .iter()
        .find(|r| r.id.as_str() == rule_id && owned_by_companion(r, companion_id))
        .cloned()
    else {
        return Err(Problem::not_found(format!(
            "no block entry `{entry}` owned by companion `{companion_id}`"
        )));
    };
    let prev_body = state
        .managed(crate::managed::RULE)
        .ok()
        .and_then(|rows| rows.into_iter().find(|r| r.name == rule_id).map(|r| r.body));
    let now = unix_now_i64();
    let now_u64 = u64::try_from(now).unwrap_or(0);
    let state_d = Arc::clone(&state);
    let rid_d = rule_id.clone();
    tokio::task::spawn_blocking(move || {
        state_d
            .delete_managed(crate::managed::RULE, &rid_d, None)
            .map_err(|e| Problem::internal(e.to_string()))
    })
    .await
    .map_err(|e| Problem::internal(format!("companion block delete worker failed: {e}")))??;

    let (tx, rx) = oneshot::channel();
    let reloaded = if src.reload.send(tx).await.is_ok() {
        rx.await.unwrap_or(false)
    } else {
        false
    };
    if !reloaded {
        if let Some(old) = prev_body {
            let state_rb = Arc::clone(&state);
            let rid_rb = rule_id;
            let owner_rb = format!("companion:{companion_id}");
            let _ = tokio::task::spawn_blocking(move || {
                let _ = state_rb.put_managed(
                    crate::managed::RULE,
                    &rid_rb,
                    &old,
                    None,
                    None,
                    now_u64,
                    &owner_rb,
                );
            })
            .await;
        }
        return Err(Problem::internal(
            "configuration reload failed; companion block deletion rolled back",
        ));
    }
    Ok(entry_from_rule(&existing, companion_id, now))
}

async fn apply_delete_all_local(
    src: &Arc<Sources>,
    companion_id: &str,
) -> Result<CompanionBlocksRemoved, Problem> {
    let _guard = src.config_writes.lock().await;
    if let Some(p) = write_refusal(src) {
        return Err(p);
    }
    let state = src
        .auth
        .get()
        .map(|a| Arc::clone(a.state()))
        .ok_or_else(|| Problem::unavailable("the state database is not open yet"))?;
    let before_cfg = src.config.load_full();
    let has_comp = before_cfg
        .companion
        .iter()
        .any(|c| c.id.as_str() == companion_id);
    let entries = crate::managed::entries(&state);
    let targets: Vec<String> = entries
        .rules
        .iter()
        .filter(|r| owned_by_companion(r, companion_id))
        .map(|r| r.id.to_string())
        .collect();
    if targets.is_empty() {
        if !has_comp {
            return Err(Problem::new(
                Code::CompanionNotFound,
                format!("no companion `{companion_id}`"),
            ));
        }
        return Ok(CompanionBlocksRemoved {
            companion: companion_id.to_owned(),
            removed: 0,
        });
    }
    let prev_rows: Vec<(String, String)> = state
        .managed(crate::managed::RULE)
        .ok()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| targets.contains(&r.name))
        .map(|r| (r.name, r.body))
        .collect();
    let count = u32::try_from(targets.len()).unwrap_or(u32::MAX);
    let now_u64 = u64::try_from(unix_now_i64()).unwrap_or(0);
    let state_d = Arc::clone(&state);
    let targets_d = targets.clone();
    tokio::task::spawn_blocking(move || -> Result<(), Problem> {
        for rid in &targets_d {
            state_d
                .delete_managed(crate::managed::RULE, rid, None)
                .map_err(|e| Problem::internal(e.to_string()))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| Problem::internal(format!("companion block bulk delete failed: {e}")))??;

    let (tx, rx) = oneshot::channel();
    let reloaded = if src.reload.send(tx).await.is_ok() {
        rx.await.unwrap_or(false)
    } else {
        false
    };
    if !reloaded {
        let state_rb = Arc::clone(&state);
        let owner_rb = format!("companion:{companion_id}");
        let _ = tokio::task::spawn_blocking(move || {
            for (rid, body) in prev_rows {
                let _ = state_rb.put_managed(
                    crate::managed::RULE,
                    &rid,
                    &body,
                    None,
                    None,
                    now_u64,
                    &owner_rb,
                );
            }
        })
        .await;
        return Err(Problem::internal(
            "configuration reload failed; companion block removal rolled back",
        ));
    }
    Ok(CompanionBlocksRemoved {
        companion: companion_id.to_owned(),
        removed: count,
    })
}

/// REQ: API-906, API-912 (issue #555, ADR-1236) — deletes the stored block entries of the companions that
/// are only a link in `cfg`, so that they don't come back when the entry is a full companion again.
/// For an entry of the files, at the start and after a reload; an API write has done it already. The
/// configuration leaves them out by itself. Blocking.
pub(crate) fn clear_links(auth: &wrendns_api::auth::Auth, cfg: &Config) {
    if auth.identity_primary().is_some() || !cfg.companion.iter().any(|c| c.link) {
        return;
    }
    let state = auth.state();
    let rules = crate::managed::entries(state).rules;
    for c in cfg.companion.iter().filter(|c| c.link) {
        let id = c.id.as_str();
        let gone = rules
            .iter()
            .filter(|r| owned_by_companion(r, id))
            .filter(|r| {
                state
                    .delete_managed(crate::managed::RULE, r.id.as_str(), None)
                    .is_ok()
            })
            .count();
        if gone > 0 {
            auth.record(
                &wrendns_api::auth::Actor::system("companion made a link"),
                "companion.block.remove",
                &format!("companion:{id}"),
                &serde_json::json!({ "companion": id, "via": "companion.link", "removed": gone }),
            );
        }
    }
}

/// Primary RPC handler for `KIND_BLOCKS`.
pub(crate) async fn handle_cluster_blocks(
    src: Arc<Sources>,
    cluster: Arc<wrendns_cluster::net::Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !cluster.is_primary() {
        return Err("only the primary writes companion blocks".to_owned());
    }
    if cluster
        .identity
        .registry()
        .iter()
        .find(|n| n.node_id == peer)
        .is_none_or(|n| n.ephemeral)
    {
        return Err("an unknown or ephemeral member cannot write companion blocks".to_owned());
    }
    run_cluster_blocks(&src, &body).await
}

async fn run_cluster_blocks(src: &Arc<Sources>, body: &[u8]) -> Result<Vec<u8>, String> {
    let op: ClusterBlockOp =
        serde_json::from_slice(body).map_err(|e| format!("bad companion block body: {e}"))?;
    let done = match op {
        ClusterBlockOp::Put {
            companion_id,
            entry,
            input,
            as_companion,
        } => apply_put_local(src, &companion_id, &entry, &input, as_companion)
            .await
            .map(|saved| (Some(saved), None)),
        ClusterBlockOp::DeleteOne {
            companion_id,
            entry,
            as_companion,
        } => apply_delete_one_local(src, &companion_id, &entry, as_companion)
            .await
            .map(|removed| (Some(removed), None)),
        ClusterBlockOp::DeleteAll { companion_id } => apply_delete_all_local(src, &companion_id)
            .await
            .map(|removed| (None, Some(removed))),
    };
    let reply = match done {
        Ok((entry, removed)) => ClusterBlockReply {
            ok: true,
            refused: None,
            entry,
            removed,
        },
        Err(p) => ClusterBlockReply {
            ok: false,
            refused: Some(p.into()),
            entry: None,
            removed: None,
        },
    };
    serde_json::to_vec(&reply).map_err(|e| e.to_string())
}

#[cfg(test)]
pub(crate) async fn run_cluster_blocks_for_test(
    src: &Arc<Sources>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    run_cluster_blocks(src, body).await
}

/// Defence-in-depth guard for `ManagedKind::Rule` writes via `/api/v1/rules/{id}` (API-912).
pub(crate) fn check_managed_rule_write(
    rule_id: &str,
    existing_created_by: Option<&str>,
    is_full_admin: bool,
) -> Result<(), Problem> {
    let is_comp = is_companion_rule_id(rule_id)
        || existing_created_by.is_some_and(|s| s.starts_with("companion:"));
    if is_comp && !is_full_admin {
        return Err(Problem::new(
            Code::Forbidden,
            "companion block rules (ids starting with `c-`) can only be changed or removed by an administrator",
        ));
    }
    Ok(())
}
