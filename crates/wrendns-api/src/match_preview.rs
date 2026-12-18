// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-005, OBS-903 (T58.3, ADR-1148 point 4) — which of the most recent logged names a
//! quick rule or a log exclusion would match, before it is saved. One bounded read of the query
//! log (the newest 1,000 rows), the same pattern checks as a write, no change made.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::auth::routes::principal;
use crate::model::QueryParams;
use crate::problem::Code;
use crate::problem::Problem;
use crate::{Shared, blocking, pick, request_backend};

/// REQ: FLT-005 (T58.3) — at most this many previews per person in ten seconds: each reads the
/// newest 1,000 logged queries (the form asks again after a pause in typing).
const PREVIEWS_PER_TEN_SECONDS: usize = if cfg!(test) { 1000 } else { 20 };

fn admit(user: i64) -> Result<(), Problem> {
    use std::sync::{Mutex, PoisonError};
    use std::time::{Duration, Instant};
    static ASKED: Mutex<Vec<(i64, Instant)>> = Mutex::new(Vec::new());
    let mut asked = ASKED.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    asked.retain(|(_, t)| now.duration_since(*t) < Duration::from_secs(10));
    if asked.iter().filter(|(u, _)| *u == user).count() >= PREVIEWS_PER_TEN_SECONDS {
        return Err(Problem::new(Code::RateLimited, "too many previews")
            .hint("Wait a few seconds, then type again."));
    }
    asked.push((user, now));
    Ok(())
}

/// How many of the newest logged queries one preview reads.
pub const PREVIEW_ROWS: usize = 1000;

/// The longest one preview searches the names for.
const PREVIEW_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

/// Most distinct names one preview lists.
pub const PREVIEW_NAMES: usize = 100;

/// Query parameters of the preview.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct MatchPreviewParams {
    /// What `pattern` matches: `subdomains` (the name and everything under it; the default),
    /// `exact`, or `regex`.
    #[serde(rename = "match")]
    #[param(rename = "match")]
    pub kind: Option<String>,
    /// The domain, or with `match=regex` the regular expression (at most 256 characters).
    pub pattern: String,
    /// `cluster` (default) or `node:local`, as for the query log.
    pub scope: Option<String>,
}

/// One logged name a pattern matches.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MatchedName {
    pub name: String,
    /// How many of the scanned queries asked for it.
    pub queries: u64,
}

/// What a pattern would match among the newest logged queries.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MatchPreview {
    /// Logged queries read (at most 1,000, newest first).
    pub scanned: u64,
    /// Distinct names among them.
    pub distinct_names: u64,
    /// Queries whose name the pattern matches.
    pub matched_queries: u64,
    /// The matching names, most asked first (at most 100).
    pub names: Vec<MatchedName>,
    /// More matching names than the list holds.
    pub more: bool,
    /// Cluster nodes that couldn't be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_nodes: Vec<String>,
}

/// Preview what a match would catch.
///
/// Reads the newest 1,000 logged queries and says which names `pattern` matches, with the kind
/// of match a quick rule or a log exclusion takes: `exact` (that name), `subdomains` (the name
/// and everything under it) or `regex` (a regular expression matched against the whole
/// lower-case name). A pattern that a write would refuse is a 400 with the same reason. Nothing
/// is changed. Needs the viewer role (agents: `querylog:read`; not a token restricted to a group).
#[utoipa::path(get, path = "/api/v1/queries/match-preview", tag = "queries", params(MatchPreviewParams),
    responses((status = 200, body = MatchPreview, description = "The matching names."),
        (status = 400, body = Problem, description = "The pattern is not valid, with the reason."),
        (status = 429, body = Problem, description = "More than 20 previews in ten seconds."),
        (status = 503, body = Problem, description = "The query log is off.")))]
pub(crate) async fn match_preview(
    State(shared): State<Shared>,
    ext: axum::http::Extensions,
    Query(p): Query<MatchPreviewParams>,
) -> Result<Json<MatchPreview>, Problem> {
    admit(principal(&ext)?.user_id)?;
    let b = pick(&request_backend(&shared), p.scope.as_deref())?;
    let now_us = b.now_unix_seconds().saturating_mul(1_000_000) + 1_000_000;
    // The pattern is built, the rows are read and the names are searched in one blocking task,
    // never on the async runtime; the search stops at a time budget (a name takes at most 253 table
    // steps, so it is never reached in practice) and says so with `more`.
    let (kind, pattern) = (p.kind, p.pattern);
    let out = blocking(move || {
        let started = std::time::Instant::now();
        let matcher = Matcher::new(kind.as_deref(), &pattern)?;
        let page = b.queries(&QueryParams::default(), 0, now_us, PREVIEW_ROWS)?;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut scanned = 0u64;
        for row in page.items.iter().take(PREVIEW_ROWS) {
            scanned += 1;
            *counts
                .entry(wrendns_config::lower_name(&row.name))
                .or_default() += 1;
        }
        let distinct_names = counts.len() as u64;
        let mut out_of_time = false;
        let mut names: Vec<MatchedName> = Vec::new();
        for (name, queries) in counts {
            if started.elapsed() > PREVIEW_BUDGET {
                out_of_time = true;
                break;
            }
            if matcher.matches(&name) {
                names.push(MatchedName { name, queries });
            }
        }
        let matched_queries = names.iter().map(|n| n.queries).sum();
        names.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.name.cmp(&b.name)));
        let more = out_of_time || names.len() > PREVIEW_NAMES;
        names.truncate(PREVIEW_NAMES);
        Ok(MatchPreview {
            scanned,
            distinct_names,
            matched_queries,
            names,
            more,
            missing_nodes: page.missing_nodes,
        })
    })
    .await?;
    Ok(Json(out))
}

/// A pattern ready to test names with.
enum Matcher {
    Exact(String),
    Under(String),
    Regex(std::sync::Arc<wrendns_config::NameSet>),
}

impl Matcher {
    fn new(kind: Option<&str>, pattern: &str) -> Result<Self, Problem> {
        let pattern = pattern.trim();
        let kind = match kind.map(str::trim) {
            None | Some("") => wrendns_config::MatchKind::Subdomains,
            Some(k) => wrendns_config::MatchKind::parse(k).ok_or_else(|| {
                Problem::invalid(format!(
                    "`match`: `{k}` (use `exact`, `subdomains` or `regex`)"
                ))
            })?,
        };
        if kind == wrendns_config::MatchKind::Regex {
            wrendns_config::check_pattern(pattern)
                .map_err(|why| Problem::invalid(format!("`pattern`: {why}")))?;
            let set = wrendns_config::NameSet::build([pattern])
                .map_err(|why| Problem::invalid(format!("`pattern`: {why}")))?
                .ok_or_else(|| Problem::invalid("`pattern`: empty"))?;
            return Ok(Self::Regex(set));
        }
        let name = wrendns_config::lower_name(pattern.trim_start_matches("*."));
        if name.is_empty() || name.len() > 253 || name.contains([' ', '/', '*']) {
            return Err(Problem::invalid(format!(
                "`pattern`: `{pattern}` isn't a domain name"
            )));
        }
        Ok(if kind == wrendns_config::MatchKind::Exact {
            Self::Exact(name)
        } else {
            Self::Under(name)
        })
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(n) => name == n,
            Self::Under(n) => {
                name == n
                    || name
                        .strip_suffix(n.as_str())
                        .is_some_and(|head| head.ends_with('.'))
            }
            Self::Regex(set) => set.is_match(name.as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flt_005_regex_preview_is_limited_per_person() {
        for _ in 0..PREVIEWS_PER_TEN_SECONDS {
            admit(9_001).unwrap();
        }
        assert!(admit(9_001).is_err(), "the next one is refused");
        assert!(admit(9_002).is_ok(), "another person is not");
    }

    #[test]
    fn flt_005_regex_preview_matchers() {
        let m = Matcher::new(
            Some("regex"),
            r"^([a-z0-9-]+\.)*events\.data\.microsoft\.com$",
        )
        .unwrap();
        assert!(m.matches("mobile.events.data.microsoft.com"));
        assert!(!m.matches("events.data.microsoft.com.example"));
        let m = Matcher::new(None, "Example.COM.").unwrap();
        assert!(m.matches("example.com") && m.matches("a.example.com"));
        assert!(!m.matches("notexample.com"));
        let m = Matcher::new(Some("exact"), "example.com").unwrap();
        assert!(m.matches("example.com") && !m.matches("a.example.com"));
        assert!(Matcher::new(Some("regex"), "a(b").is_err());
        assert!(Matcher::new(Some("glob"), "a").is_err());
    }
}
