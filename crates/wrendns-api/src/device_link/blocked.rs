// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.6, ADR-1123 point 10, ADR-1225) - `GET /api/v1/self/blocked`: the names blocked for this
//! computer lately, for its app. Only its own; without names, and in whole hours, where several people
//! use the computer.

use std::cmp::Reverse;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::api::{OwnCtx, no_store};
use super::rows::{LinkState, Rows};
use super::store::Linked;
use crate::auth::routes::now;
use crate::problem::{Code, Problem};
use crate::time::format_us;

const SECOND: u64 = 1_000_000;
const HOUR: u64 = 3600;
/// How far back a read goes.
const MAX_BACK: u64 = 7 * 24 * HOUR;
/// The most octets of items: the rest of the answer fits in what is left of 64 KiB.
const MAX_ITEMS: usize = 56 * 1024;

/// What blocked a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockedBy {
    Category,
    List,
    Rule,
    Service,
    Schedule,
}

/// A category of the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Category {
    #[schema(example = "adult")]
    pub id: String,
    #[schema(example = "Adult content")]
    pub title: String,
}

/// One name, as the members found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedRow {
    /// Wire form, lower case.
    pub name: Vec<u8>,
    pub count: u64,
    /// The last time; in whole hours, the start of its hour.
    pub at_us: u64,
    pub category: Option<Category>,
    pub by: BlockedBy,
}

/// What the members found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockedNames {
    /// Why there is nothing to show.
    pub not: Option<String>,
    pub rows: Vec<BlockedRow>,
    /// Members that could not be read.
    pub missing: Vec<String>,
    /// Names whose last time is not after this are left out: there were too many.
    pub cut_us: u64,
}

/// A blocked name, for the computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfBlockedItem {
    /// In ASCII: any octet but `a-z`, `0-9`, `-` and `_` is `\DDD`. Null when `read.names` is `hidden`.
    pub name: Option<String>,
    /// How often, in the time that was asked for.
    pub count: u64,
    /// The last time. When names are hidden: the start of its hour.
    pub last_at: String,
    /// Null when no category's list did it.
    pub category: Option<Category>,
    pub blocked_by: BlockedBy,
}

/// `GET /api/v1/self/blocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelfBlocked {
    pub items: Vec<SelfBlockedItem>,
    /// False when the node has nothing that it can show.
    pub available: bool,
    /// `privacy_level`, `querylog_off`, `unmatched` or `shared_attribution`.
    pub reason: Option<String>,
    pub next_cursor: Option<String>,
    /// Members that could not be read.
    pub missing_nodes: Vec<String>,
}

/// The parameters as they came: each is checked by itself, so that the answer names it.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Asked {
    from: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

fn wrong(field: &'static str, why: &str) -> Problem {
    Problem::invalid(why).field(field)
}

/// REQ: API-908 (AC 6) - the start of the read, in seconds. Nothing is made to fit: what is too early is refused.
fn from_of(text: Option<&str>, now: u64) -> Result<u64, Problem> {
    let text = text.unwrap_or("-24h");
    let form = "`from` is `-` with a number and `s`, `m`, `h` or `d`, or an RFC 3339 time";
    if !text.starts_with(|c: char| c == '-' || c.is_ascii_digit()) || text.trim() != text {
        return Err(wrong("from", form));
    }
    let at = crate::time::parse_time(text, now).map_err(|_| wrong("from", form))?;
    if at < now.saturating_sub(MAX_BACK) {
        return Err(wrong("from", "`from` is at most 7 days back"));
    }
    Ok(at)
}

fn limit_of(text: Option<&str>) -> Result<usize, Problem> {
    let Some(t) = text else { return Ok(20) };
    let digits = !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    t.parse()
        .ok()
        .filter(|n| digits && (1..=50).contains(n))
        .ok_or_else(|| wrong("limit", "`limit` is 1 to 50"))
}

/// Where a page ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cursor {
    /// The time asked for, which stays the same over the pages, and the last row's place.
    Shown {
        from: u64,
        to: u64,
        at: u64,
        key: String,
    },
    /// REQ: API-908 (AC 3) - the hour and the row's key, and nothing else.
    Hidden { hour: u64, key: String },
}

impl Cursor {
    fn text(&self) -> String {
        match self {
            Self::Shown { from, to, at, key } => format!("s.{from}.{to}.{at}.{key}"),
            Self::Hidden { hour, key } => format!("h.{hour}.{key}"),
        }
    }

    fn read(t: &str) -> Option<Self> {
        let p: Vec<&str> = t.split('.').collect();
        let n = |s: &str| s.parse::<u64>().ok();
        let key = |s: &str| {
            let hex = s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
            hex.then(|| s.to_owned())
        };
        match p.as_slice() {
            ["s", from, to, at, k] => Some(Self::Shown {
                from: n(from)?,
                to: n(to)?,
                at: n(at)?,
                key: key(k)?,
            }),
            ["h", hour, k] => Some(Self::Hidden {
                hour: n(hour)?,
                key: key(k)?,
            }),
            _ => None,
        }
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().take(16).fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The name in ASCII, as the contract writes it.
fn ascii(wire: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut rest = wire;
    while let Some((&len, more)) = rest.split_first() {
        let Some((label, next)) = more.split_at_checked(usize::from(len)) else {
            break;
        };
        if len == 0 {
            break;
        }
        if !out.is_empty() {
            out.push('.');
        }
        for b in label {
            let b = b.to_ascii_lowercase();
            if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "\\{b:03}");
            }
        }
        rest = next;
    }
    out
}

/// What is asked of the members: the window in microseconds, and whether in whole hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    from: u64,
    to: u64,
    hidden: bool,
}

/// REQ: API-908 (AC 3) - a hidden read covers whole hours of the node's clock and ends where the current
/// hour starts, so it changes once an hour and shows no use inside one.
fn window(
    asked: &Asked,
    cursor: Option<&Cursor>,
    hidden: bool,
    now_us: u64,
) -> Result<Window, Problem> {
    let now = now_us / SECOND;
    let from = from_of(asked.from.as_deref(), now)?;
    let bad = || wrong("cursor", "this cursor is not one of this list");
    if hidden {
        if matches!(cursor, Some(Cursor::Shown { .. })) {
            return Err(bad());
        }
        return Ok(Window {
            from: (from - from % HOUR) * SECOND,
            to: (now - now % HOUR) * SECOND,
            hidden,
        });
    }
    let (from, to) = match cursor {
        None => (from * SECOND, now_us),
        Some(Cursor::Shown { from, to, .. }) => {
            // An hour more, for a list that is paged through slowly.
            if *from < now_us.saturating_sub((MAX_BACK + HOUR) * SECOND) || *to > now_us {
                return Err(bad());
            }
            (*from, *to)
        }
        Some(Cursor::Hidden { .. }) => return Err(bad()),
    };
    Ok(Window { from, to, hidden })
}

/// A row with its place in the list.
struct Placed {
    row: BlockedRow,
    key: String,
}

/// REQ: API-908 (AC 3, AC 4) - the order of a hidden read: the hour, then the count, then the category, then a
/// hash of the name with that hour's key. Nothing in it tells the order inside an hour, every member has
/// the same one, and the key ties no hour's row to another's.
fn hidden_order(rows: Vec<BlockedRow>, held: &Rows) -> Result<Vec<Placed>, Problem> {
    let mut keys = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let hour = row.at_us / SECOND / HOUR;
        let k = match keys.entry(hour) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let text = held.hour_keys.get(&hour).ok_or_else(|| {
                    Problem::unavailable("this node has not the latest state of the links yet")
                        .reason("identities_stale")
                })?;
                e.insert(hmac::Key::new(hmac::HMAC_SHA256, text.as_bytes()))
            }
        };
        let key = hex(hmac::sign(k, &row.name).as_ref());
        out.push(Placed { row, key });
    }
    out.sort_by(|a, b| {
        let of = |p: &Placed| (Reverse(p.row.at_us), Reverse(p.row.count));
        let category = |p: &Placed| p.row.category.as_ref().map(|c| c.id.clone());
        of(a)
            .cmp(&of(b))
            // Without a category last.
            .then_with(|| category(a).is_none().cmp(&category(b).is_none()))
            .then_with(|| category(a).cmp(&category(b)))
            .then_with(|| a.key.cmp(&b.key))
    });
    Ok(out)
}

/// The names of `rows` in the order of a hidden read, for the test that members agree on it.
#[doc(hidden)]
pub fn hidden_names(rows: Vec<BlockedRow>, held: &Rows) -> Result<Vec<Vec<u8>>, Problem> {
    let all = hidden_order(rows, held)?;
    Ok(all.into_iter().map(|p| p.row.name).collect())
}

fn shown_order(rows: Vec<BlockedRow>) -> Vec<Placed> {
    let mut out: Vec<Placed> = rows
        .into_iter()
        .map(|row| Placed {
            key: hex(digest::digest(&digest::SHA256, &row.name).as_ref()),
            row,
        })
        .collect();
    out.sort_by(|a, b| (Reverse(a.row.at_us), &a.key).cmp(&(Reverse(b.row.at_us), &b.key)));
    out
}

/// Where the page after `c` begins.
fn after(all: &[Placed], c: &Cursor) -> usize {
    match c {
        Cursor::Shown { at, key, .. } => {
            all.partition_point(|p| (Reverse(p.row.at_us), &p.key) <= (Reverse(*at), key))
        }
        Cursor::Hidden { hour, key } => {
            let start = hour * HOUR * SECOND;
            let here = |p: &Placed| p.row.at_us == start && p.key == *key;
            // The row moved to a later hour since: that hour once more, for no row may be passed over.
            all.iter()
                .position(here)
                .map_or_else(|| all.partition_point(|p| p.row.at_us > start), |i| i + 1)
        }
    }
}

/// One page of `found`.
fn page(
    found: BlockedNames,
    w: Window,
    limit: usize,
    cursor: Option<&Cursor>,
    held: &Rows,
) -> Result<SelfBlocked, Problem> {
    let missing = found.missing.iter().take(16);
    let missing_nodes = missing.map(|n| n.chars().take(64).collect()).collect();
    if let Some(why) = found.not {
        return Ok(SelfBlocked {
            items: Vec::new(),
            available: false,
            reason: Some(why),
            next_cursor: None,
            missing_nodes,
        });
    }
    let all = if w.hidden {
        hidden_order(found.rows, held)?
    } else {
        shown_order(found.rows)
    };
    let mut items = Vec::new();
    let mut size = 0;
    let mut last = None;
    let mut more = false;
    for p in all.iter().skip(cursor.map_or(0, |c| after(&all, c))) {
        let item = SelfBlockedItem {
            name: (!w.hidden).then(|| ascii(&p.row.name)),
            count: p.row.count,
            last_at: format_us(p.row.at_us),
            category: p.row.category.clone(),
            blocked_by: p.row.by,
        };
        // REQ: API-908 (AC 7) - a page ends early rather than pass 64 KiB.
        size += serde_json::to_string(&item).map_or(0, |s| s.len() + 1);
        if items.len() == limit || (size > MAX_ITEMS && !items.is_empty()) {
            more = true;
            break;
        }
        items.push(item);
        last = Some(p);
    }
    let next = last.filter(|_| more).map(|p| {
        let key = p.key.clone();
        if w.hidden {
            let hour = p.row.at_us / SECOND / HOUR;
            Cursor::Hidden { hour, key }
        } else {
            Cursor::Shown {
                from: w.from,
                to: w.to,
                at: p.row.at_us,
                key,
            }
        }
    });
    Ok(SelfBlocked {
        items,
        available: true,
        reason: None,
        next_cursor: next.map(|c| c.text()),
        missing_nodes,
    })
}

/// The names blocked for this computer lately (the app on the computer).
///
/// API-908. With the link token, over HTTPS. One row for each name, the latest first. Only what this node and
/// the other members logged for this computer by a matcher that is its alone: a device that shares its
/// matcher, or has none, gets `available: false`. Where more than one person uses the computer, names are
/// left out and times are whole hours, unless an administrator shows them on this link. Counts as one of
/// the 12 reads a minute.
#[utoipa::path(get, path = "/api/v1/self/blocked", tag = "auth",
    params(
        ("from" = Option<String>, Query, description = "`-24h` (the default), `-90m`, `-7d`, or an RFC 3339 time: at most 7 days back."),
        ("limit" = Option<u32>, Query, description = "1 to 50, 20 when absent."),
        ("cursor" = Option<String>, Query, description = "`nextCursor` of the page before."),
    ),
    responses(
        (status = 200, body = SelfBlocked, description = "The names, or why there are none to show."),
        (status = 400, body = Problem, description = "`field`: `from`, `limit` or `cursor`."),
        (status = 401, body = Problem, description = "The token is not accepted. The answer never says why."),
        (status = 403, body = Problem, description = "`link_not_active` with `reason` `pending` or `removing`, not a link token, or `insecure_transport`."),
        (status = 429, body = Problem, description = "More than 12 calls in a minute; `Retry-After` says when."),
        (status = 503, body = Problem, description = "`reason: identities_stale`: this node has not heard from the primary."),
    ))]
pub(crate) async fn read_self_blocked(
    State((backend, auth, _)): State<OwnCtx>,
    Query(asked): Query<Asked>,
    ext: axum::http::Extensions,
) -> Result<Response, Problem> {
    let l = ext.get::<Linked>().ok_or_else(super::store::unknown)?;
    let not = |why: &'static str| {
        Problem::new(Code::LinkNotActive, "this link is not active").reason(why)
    };
    match l.link.state {
        LinkState::Active => {}
        LinkState::Pending => return Err(not("pending")),
        LinkState::Removing => return Err(not("removing")),
        LinkState::Offered | LinkState::Ended => return Err(super::store::unknown()),
    }
    let held = auth.links().held()?;
    let hidden = held.rows.names_hidden(&l.id);
    let limit = limit_of(asked.limit.as_deref())?;
    let cursor = match asked.cursor.as_deref().filter(|c| !c.is_empty()) {
        None => None,
        Some(t) => {
            let c = Cursor::read(t).filter(|_| t.len() <= 256);
            Some(c.ok_or_else(|| wrong("cursor", "this cursor is not one of this list"))?)
        }
    };
    let w = window(&asked, cursor.as_ref(), hidden, now() * SECOND)?;
    let found = backend
        .device_link_blocked(l.link.device.clone(), (w.from, w.to), w.hidden)
        .await;
    let out = page(found, w, limit, cursor.as_ref(), &held.rows)?;
    Ok(no_store(StatusCode::OK, Json(out)))
}

#[cfg(test)]
#[path = "blocked_tests.rs"]
mod tests;
