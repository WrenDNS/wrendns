// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-921 (T31.12; ADR-1118 point 6; design `docs/design/cmdb-companion.md`
//! sections 3.1, 4.3, 5.7, 5.8, and 7.1) - read models for the companion's UI and REST API:
//! CI list (server-side filter/sort/cursor paging and address-to-records search), CI detail (side-
//! by-side sources, diff highlights, Viewer redaction on `wren_app`, timeline, relations), raw
//! record inspection, review queue, quarantine, and sources + location crosswalk.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wrendns_observation::Observation;

use crate::identity;
use crate::matching::MatchingSettings;
use crate::review::QUARANTINE_CAP;
use crate::store::{Result, Tx};

/// Maximum serialized JSON byte size for a single paginated list page (256 KiB, ADR-1005 §8).
pub const MAX_PAGE_BYTES: usize = 256 * 1024;

/// Slices `rows` from `cursor` taking at most `limit` items while serialized JSON stays within
/// [`MAX_PAGE_BYTES`] (always returning at least one item when `cursor < rows.len()`).
pub fn paginate_values(rows: &[Value], cursor: usize, limit: usize) -> (Vec<Value>, Option<usize>) {
    let offset = cursor.min(rows.len());
    let cap = limit.max(1);
    let mut out = Vec::new();
    let mut bytes = 2usize;
    for row in rows.iter().skip(offset).take(cap) {
        let sz = serde_json::to_string(row).map_or(0, |s| s.len()) + usize::from(!out.is_empty());
        if !out.is_empty() && bytes + sz > MAX_PAGE_BYTES {
            break;
        }
        bytes += sz;
        out.push(row.clone());
    }
    let next_cursor = (offset + out.len() < rows.len()).then_some(offset + out.len());
    (out, next_cursor)
}

/// The badges `list_cis` can filter on (`all` is no filter).
pub const BADGES: [&str; 10] = [
    "all",
    "quarantine",
    "review",
    "randomised",
    "confirmed",
    "conflict",
    "fallback",
    "protected",
    "macd",
    "flagged",
];

/// Refuses an unknown badge, so a typo cannot widen the result.
pub fn check_badge(badge: Option<&str>) -> std::result::Result<(), String> {
    match badge.filter(|b| !b.is_empty()) {
        Some(b) if !BADGES.contains(&b) => Err(format!(
            "unknown badge `{}`: use one of {}",
            wrendns_observation::clean_text(b, 64),
            BADGES.join(", ")
        )),
        _ => Ok(()),
    }
}

/// The registry device a CI is joined to: an unlinked record no longer joins it.
pub fn joined_registry_id(tx: &Tx<'_>, uid: &str) -> Result<Option<String>> {
    Ok(tx
        .c
        .query_row(
            "SELECT source_record_id FROM xwalk
             WHERE uid = ?1 AND source_system = 'wrendns_registry' AND state IN ('active', 'gone')
             ORDER BY source_record_id ASC LIMIT 1",
            [uid],
            |r| r.get(0),
        )
        .optional()?)
}

struct CiRow {
    uid: String,
    category: String,
    class: String,
    name: String,
    confirmed_name: Option<String>,
    confirmed_class: Option<String>,
    location: Option<String>,
    manufacturer: Option<String>,
    model: Option<String>,
    state: String,
    randomised: bool,
    created: i64,
    last_seen: i64,
    source_count: i64,
    source_systems: BTreeSet<String>,
    quarantine_open: i64,
    review_open: i64,
    held_count: i64,
    protected: bool,
    conflict_count: usize,
    fallback_count: usize,
    macd_open: i64,
    unexpected_flags: usize,
    aliases: Vec<String>,
}

struct RawCiRow {
    uid: String,
    cat: Option<String>,
    class: Option<String>,
    name: Option<String>,
    cname: Option<String>,
    confirmed_class: Option<String>,
    loc: Option<String>,
    mfr: Option<String>,
    model: Option<String>,
    st_name: String,
    rand: bool,
    protected: bool,
    created: i64,
}

struct RawCiDetail {
    uid: String,
    cat: Option<String>,
    class: Option<String>,
    name: Option<String>,
    cname: Option<String>,
    confirmed_class: Option<String>,
    loc: Option<String>,
    mfr: Option<String>,
    model: Option<String>,
    state: String,
    rand: bool,
    created: i64,
    lw: i64,
    last_seen_ms: i64,
    days_seen: i64,
}

struct XwRow {
    rid: Option<i64>,
    sys: String,
    inst: String,
    rec: String,
    auth: bool,
    method: String,
    state: String,
    first: i64,
    last: i64,
    body: Option<String>,
    rec_loc: Option<String>,
}

struct RRow {
    id: i64,
    kind: String,
    reason: String,
    sys: String,
    inst: String,
    rec: String,
    loc: Option<String>,
    cands: Vec<String>,
    detail: Option<String>,
    state: String,
    first_seen: i64,
    last_seen: i64,
    resolved_at: Option<i64>,
    resolved_by: Option<String>,
    resolution: Option<String>,
}

/// Query parameters for `GET /api/v1/cis`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CiQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub class: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<usize>,
}

fn obs_display_fields(
    obs: &Observation,
    loc_override: Option<&str>,
) -> BTreeMap<&'static str, String> {
    let mut m = BTreeMap::new();
    let put = |map: &mut BTreeMap<&'static str, String>, k: &'static str, v: Option<String>| {
        if let Some(s) = v.filter(|x| !x.is_empty()) {
            map.insert(k, s);
        }
    };
    put(&mut m, "name", obs.name.clone());
    put(&mut m, "class", obs.ci_class.clone());
    put(
        &mut m,
        "location",
        loc_override
            .map(str::to_owned)
            .or_else(|| obs.location.clone()),
    );
    put(&mut m, "fqdn", obs.fqdn.clone());
    put(&mut m, "manufacturer", obs.manufacturer.clone());
    put(&mut m, "model", obs.model.clone());
    put(&mut m, "os_name", obs.os_name.clone());
    put(&mut m, "os_version", obs.os_version.clone());
    put(&mut m, "firmware", obs.firmware.clone());
    put(
        &mut m,
        "status",
        Some(
            match obs.status {
                wrendns_observation::Status::Operational => "OPERATIONAL",
                wrendns_observation::Status::NonOperational => "NON_OPERATIONAL",
                wrendns_observation::Status::Unknown => "UNKNOWN",
            }
            .into(),
        ),
    );
    if !obs.macs.is_empty() {
        m.insert(
            "macs",
            obs.macs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if !obs.serials.is_empty() {
        m.insert(
            "serials",
            obs.serials
                .iter()
                .map(|s| format!("{} ({:?}/{:?})", s.value, s.rank, s.role).to_lowercase())
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if !obs.addresses.is_empty() {
        m.insert(
            "addresses",
            obs.addresses
                .iter()
                .map(|a| a.ip.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    put(&mut m, "assigned_to", obs.assigned_to.clone());
    put(&mut m, "used_by", obs.used_by.clone());
    put(&mut m, "port", obs.port.clone());
    m
}

/// Lists CIs with server-side filtering, sorting, cursor paging, facets, and separate
/// address-to-records matches (never linking by address).
#[allow(clippy::too_many_lines)]
pub fn list_cis(tx: &Tx<'_>, q: &CiQuery, viewer: bool) -> Result<Value> {
    let state_filter = q.state.as_deref().unwrap_or("active");
    let raw_q = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let parsed_ip = raw_q.and_then(|s| s.parse::<IpAddr>().ok());
    let search_lower = raw_q
        .filter(|_| parsed_ip.is_none())
        .map(str::to_ascii_lowercase);
    let mac_compact = search_lower
        .as_deref()
        .map(|s| s.replace([':', '-', '.', ' '], ""))
        .filter(|s| s.len() >= 4 && s.bytes().all(|b| b.is_ascii_hexdigit()));

    // Separate address search over obs_addr -> records (never used as a CI identity key).
    let address_matches: Vec<Value> = if let Some(ip) = parsed_ip {
        let ip_s = ip.to_string();
        let mut st = tx.c.prepare(
            "SELECT DISTINCT s.rid, s.source_system, s.source_instance, s.source_record_id,
                    s.name, s.location, s.last_seen, a.class, x.uid, x.state
             FROM obs_addr a
             JOIN source_record s ON s.body = a.body
             LEFT JOIN xwalk x ON x.source_system = s.source_system
               AND x.source_instance = s.source_instance
               AND x.source_record_id = s.source_record_id
             WHERE a.ip = ?1
             ORDER BY s.last_seen DESC LIMIT 100",
        )?;
        st.query_map([ip_s], |r| {
            let sys: String = r.get(1)?;
            let is_app = sys == "wren_app";
            let name: Option<String> = r.get(4)?;
            Ok(json!({
                "rid": r.get::<_, i64>(0)?,
                "source_system": sys,
                "source_instance": r.get::<_, String>(2)?,
                "source_record_id": r.get::<_, String>(3)?,
                "name": if is_app && viewer { None } else { name },
                "redacted": is_app && viewer,
                "location": r.get::<_, Option<String>>(5)?,
                "last_seen": r.get::<_, i64>(6)?,
                "ip": ip.to_string(),
                "address_class": r.get::<_, i64>(7)?,
                "uid": r.get::<_, Option<String>>(8)?,
                "xwalk_state": r.get::<_, Option<String>>(9)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    } else {
        Vec::new()
    };

    // Facets across active CIs.
    let mut categories = BTreeSet::new();
    let mut classes = BTreeSet::new();
    let mut locations = BTreeSet::new();
    let mut sources = BTreeSet::new();

    // Open quarantine and review counts per CI.
    let mut q_counts: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut st =
            tx.c.prepare("SELECT uid, COUNT(*) FROM quarantine WHERE state = 'open' GROUP BY uid")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (u, c) = row?;
            q_counts.insert(u, c);
        }
    }
    let mut r_counts: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut st =
            tx.c.prepare("SELECT candidates FROM review WHERE state = 'open'")?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            if let Ok(cands) = serde_json::from_str::<Vec<String>>(&row?) {
                for u in cands {
                    *r_counts.entry(u).or_default() += 1;
                }
            }
        }
    }
    let mut macd_counts: BTreeMap<String, i64> = BTreeMap::new();
    {
        let mut st = tx.c.prepare(
            "SELECT uid, COUNT(*) FROM macd WHERE state IN ('requested', 'approved') GROUP BY uid",
        )?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (u, c) = row?;
            macd_counts.insert(u, c);
        }
    }
    let mut flag_counts: BTreeMap<String, usize> = BTreeMap::new();
    {
        let mut st = tx.c.prepare(
            "SELECT uid, COUNT(DISTINCT attribute) FROM macd_baseline WHERE flagged = 1 GROUP BY uid",
        )?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (u, c) = row?;
            flag_counts.insert(u, usize::try_from(c).unwrap_or(0));
        }
    }

    let now_ms = crate::now_ms();
    let rules = crate::resolve::load_precedence(tx)?;

    // Load CIs and enrich with crosswalk / identity values.
    let raw_cis: Vec<RawCiRow> = {
        let mut st = tx.c.prepare(
            "SELECT uid, category, class, name, confirmed_name, confirmed_class, location,
                    manufacturer, model, state, randomised, protected, created
             FROM ci",
        )?;
        st.query_map([], |r| {
            Ok(RawCiRow {
                uid: r.get(0)?,
                cat: r.get(1)?,
                class: r.get(2)?,
                name: r.get(3)?,
                cname: r.get(4)?,
                confirmed_class: r.get(5)?,
                loc: r.get(6)?,
                mfr: r.get(7)?,
                model: r.get(8)?,
                st_name: r.get(9)?,
                rand: r.get::<_, i64>(10)? != 0,
                protected: r.get::<_, i64>(11)? != 0,
                created: r.get(12)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let mut xwalk_map: BTreeMap<String, (i64, i64, i64, BTreeSet<String>)> = BTreeMap::new();
    {
        let mut st = tx.c.prepare(
            "SELECT uid, source_system, last_seen, state FROM xwalk WHERE state IN ('active', 'gone', 'held')",
        )?;
        for row in st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (u, sys, ls, st_name) = row?;
            let e = xwalk_map.entry(u).or_default();
            if st_name == "held" {
                e.2 += 1;
            } else {
                e.0 += 1;
            }
            e.1 = e.1.max(ls);
            e.3.insert(sys);
        }
    }

    let mut alias_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    {
        let mut st =
            tx.c.prepare("SELECT uid, alias FROM ci_alias WHERE reverted = 0")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (u, a) = row?;
            alias_map.entry(u).or_default().push(a);
        }
    }

    let mut ident_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    {
        let mut st = tx.c.prepare("SELECT uid, value FROM ci_ident")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (u, v) = row?;
            ident_map.entry(u).or_default().push(v);
        }
    }

    let mut rows: Vec<CiRow> = Vec::new();
    for RawCiRow {
        uid,
        cat,
        class,
        name,
        cname,
        confirmed_class,
        loc,
        mfr,
        model,
        st_name,
        rand,
        protected,
        created,
    } in raw_cis
    {
        let category = cat.unwrap_or_else(|| "device".into());
        let class = class.unwrap_or_else(|| "unknown".into());
        let (scount, ls, held, sys_set) = xwalk_map.remove(&uid).unwrap_or_default();
        if st_name == "active" {
            categories.insert(category.clone());
            classes.insert(class.clone());
            if let Some(l) = &loc {
                locations.insert(l.clone());
            }
            for s in &sys_set {
                sources.insert(s.clone());
            }
        }
        if state_filter != "all" && st_name != state_filter {
            continue;
        }
        if let Some(cf) = q.category.as_deref().filter(|s| !s.is_empty())
            && category != cf
        {
            continue;
        }
        if let Some(cf) = q.class.as_deref().filter(|s| !s.is_empty())
            && class != cf
        {
            continue;
        }
        if let Some(lf) = q.location.as_deref().filter(|s| !s.is_empty())
            && loc.as_deref() != Some(lf)
        {
            continue;
        }
        if let Some(sf) = q.source.as_deref().filter(|s| !s.is_empty())
            && !sys_set.contains(sf)
        {
            continue;
        }
        let quarantine_open = q_counts.get(&uid).copied().unwrap_or(0);
        let review_open = r_counts.get(&uid).copied().unwrap_or(0);
        let macd_open = macd_counts.get(&uid).copied().unwrap_or(0);
        let unexpected_flags = flag_counts.get(&uid).copied().unwrap_or(0);
        let resolved = crate::resolve::resolve_ci_with_rules(tx, &uid, &rules, now_ms)?;
        let conflict_count = resolved.as_ref().map_or(0, |r| r.conflict_count);
        let fallback_count = resolved.as_ref().map_or(0, |r| r.fallback_count);
        let resolved_name = resolved
            .as_ref()
            .and_then(|r| r.attributes.iter().find(|a| a.name == "name"))
            .and_then(|a| a.value.clone());
        if let Some(bf) = q.badge.as_deref().filter(|s| !s.is_empty() && *s != "all") {
            let ok = match bf {
                "quarantine" => quarantine_open > 0 || held > 0,
                "review" => review_open > 0,
                "randomised" => rand,
                "confirmed" => cname.is_some() || confirmed_class.is_some(),
                "conflict" => conflict_count > 0,
                "fallback" => fallback_count > 0,
                "protected" => protected,
                "macd" => macd_open > 0,
                "flagged" => unexpected_flags > 0,
                _ => false,
            };
            if !ok {
                continue;
            }
        }
        let aliases = alias_map.remove(&uid).unwrap_or_default();
        let idents = ident_map.remove(&uid).unwrap_or_default();
        let display_name = cname
            .clone()
            .or(resolved_name)
            .or(name)
            .unwrap_or_else(|| uid.clone());
        if let Some(needle) = &search_lower {
            let hit = uid.to_ascii_lowercase().contains(needle)
                || display_name.to_ascii_lowercase().contains(needle)
                || mfr
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                || model
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(needle))
                || aliases
                    .iter()
                    .any(|a| a.to_ascii_lowercase().contains(needle))
                || idents.iter().any(|v| {
                    let vl = v.to_ascii_lowercase();
                    vl.contains(needle) || mac_compact.as_deref().is_some_and(|mc| vl.contains(mc))
                });
            if !hit {
                continue;
            }
        } else if parsed_ip.is_some() {
            // Address queries display matching records under `address_matches`, never as CI keys.
            continue;
        }
        rows.push(CiRow {
            uid,
            category,
            class,
            name: display_name,
            confirmed_name: cname,
            confirmed_class,
            location: loc,
            manufacturer: mfr,
            model,
            state: st_name,
            randomised: rand,
            created,
            last_seen: ls,
            source_count: scount,
            source_systems: sys_set,
            quarantine_open,
            review_open,
            held_count: held,
            protected,
            conflict_count,
            fallback_count,
            macd_open,
            unexpected_flags,
            aliases,
        });
    }

    let desc = q.dir.as_deref() == Some("desc");
    let sort = q.sort.as_deref().unwrap_or("name");
    rows.sort_by(|a, b| {
        let ord = match sort {
            "class" => a.class.cmp(&b.class).then_with(|| a.name.cmp(&b.name)),
            "location" => a
                .location
                .cmp(&b.location)
                .then_with(|| a.name.cmp(&b.name)),
            "last_seen" => a
                .last_seen
                .cmp(&b.last_seen)
                .then_with(|| a.uid.cmp(&b.uid)),
            "created" => a.created.cmp(&b.created).then_with(|| a.uid.cmp(&b.uid)),
            "sources" => a
                .source_count
                .cmp(&b.source_count)
                .then_with(|| a.name.cmp(&b.name)),
            "uid" => a.uid.cmp(&b.uid),
            _ => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| a.uid.cmp(&b.uid)),
        };
        if desc { ord.reverse() } else { ord }
    });

    let total = rows.len();
    let offset = q.cursor.unwrap_or(0).min(total);
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let mut items: Vec<Value> = Vec::new();
    let mut bytes = 2usize;
    for r in rows.iter().skip(offset).take(limit) {
        let item = json!({
            "uid": r.uid,
            "category": r.category,
            "class": r.class,
            "name": r.name,
            "confirmed_name": r.confirmed_name,
            "confirmed_class": r.confirmed_class,
            "location": r.location,
            "manufacturer": r.manufacturer,
            "model": r.model,
            "state": r.state,
            "randomised": r.randomised,
            "created": r.created,
            "last_seen": (r.last_seen > 0).then_some(r.last_seen),
            "source_count": r.source_count,
            "sources": r.source_systems.iter().cloned().collect::<Vec<_>>(),
            "quarantine_open": r.quarantine_open,
            "review_open": r.review_open,
            "held_count": r.held_count,
            "protected": r.protected,
            "conflict_count": r.conflict_count,
            "fallback_count": r.fallback_count,
            "macd_open": r.macd_open,
            "unexpected_flags": r.unexpected_flags,
            "aliases": r.aliases,
        });
        let sz =
            serde_json::to_string(&item).map_or(0, |s| s.len()) + usize::from(!items.is_empty());
        if !items.is_empty() && bytes + sz > MAX_PAGE_BYTES {
            break;
        }
        bytes += sz;
        items.push(item);
    }
    let next_cursor = (offset + items.len() < total).then_some(offset + items.len());

    Ok(json!({
        "items": items,
        "next_cursor": next_cursor,
        "total": total,
        "address_query": parsed_ip.map(|ip| ip.to_string()),
        "address_matches": address_matches,
        "facets": {
            "categories": categories.into_iter().collect::<Vec<_>>(),
            "classes": classes.into_iter().collect::<Vec<_>>(),
            "locations": locations.into_iter().collect::<Vec<_>>(),
            "sources": sources.into_iter().collect::<Vec<_>>(),
        }
    }))
}

/// Loads one CI (resolving permanent aliases) with side-by-side sources, diff flags, Viewer
/// redaction for `wren_app`, relations, observation timeline, quarantine, review, and decisions.
#[allow(clippy::too_many_lines)]
pub fn get_ci(tx: &Tx<'_>, uid_or_alias: &str, viewer: bool) -> Result<Option<Value>> {
    let resolved = identity::resolve(tx, uid_or_alias)?;
    let ci_row: Option<RawCiDetail> =
        tx.c.query_row(
            "SELECT uid, category, class, name, confirmed_name, confirmed_class, location,
                    manufacturer, model, state, randomised, created, last_window,
                    last_seen_ms, days_seen
             FROM ci WHERE uid = ?1",
            [&resolved],
            |r| {
                Ok(RawCiDetail {
                    uid: r.get(0)?,
                    cat: r.get(1)?,
                    class: r.get(2)?,
                    name: r.get(3)?,
                    cname: r.get(4)?,
                    confirmed_class: r.get(5)?,
                    loc: r.get(6)?,
                    mfr: r.get(7)?,
                    model: r.get(8)?,
                    state: r.get(9)?,
                    rand: r.get::<_, i64>(10)? != 0,
                    created: r.get(11)?,
                    lw: r.get(12)?,
                    last_seen_ms: r.get(13)?,
                    days_seen: r.get(14)?,
                })
            },
        )
        .optional()?;
    let Some(RawCiDetail {
        uid,
        cat,
        class,
        name,
        cname,
        confirmed_class,
        loc,
        mfr,
        model,
        state,
        rand,
        created,
        lw,
        last_seen_ms,
        days_seen,
    }) = ci_row
    else {
        return Ok(None);
    };

    let aliases: Vec<Value> = {
        let mut st = tx.c.prepare(
            "SELECT alias, at_ms, by_who, reverted FROM ci_alias WHERE uid = ?1 ORDER BY at_ms",
        )?;
        st.query_map([&uid], |r| {
            Ok(json!({
                "alias": r.get::<_, String>(0)?,
                "at_ms": r.get::<_, i64>(1)?,
                "by_who": r.get::<_, String>(2)?,
                "reverted": r.get::<_, i64>(3)? != 0,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let idents: Vec<Value> = {
        let mut st =
            tx.c.prepare("SELECT kind, value FROM ci_ident WHERE uid = ?1 ORDER BY kind, value")?;
        st.query_map([&uid], |r| {
            Ok(json!({
                "kind": r.get::<_, String>(0)?,
                "value": r.get::<_, String>(1)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    // Sources linked through xwalk.
    let xw_rows: Vec<XwRow> = {
        let mut st = tx.c.prepare(
            "SELECT s.rid, x.source_system, x.source_instance, x.source_record_id,
                    x.authoritative, x.method, x.state, x.first_seen, x.last_seen, s.body, s.location
             FROM xwalk x
             LEFT JOIN source_record s ON s.source_system = x.source_system
               AND s.source_instance = x.source_instance
               AND s.source_record_id = x.source_record_id
             WHERE x.uid = ?1
             ORDER BY x.authoritative DESC, x.source_system ASC, x.source_instance ASC, x.source_record_id ASC",
        )?;
        st.query_map([&uid], |r| {
            Ok(XwRow {
                rid: r.get(0)?,
                sys: r.get(1)?,
                inst: r.get(2)?,
                rec: r.get(3)?,
                auth: r.get::<_, i64>(4)? != 0,
                method: r.get(5)?,
                state: r.get(6)?,
                first: r.get(7)?,
                last: r.get(8)?,
                body: r.get(9)?,
                rec_loc: r.get(10)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let mut registry_device_id: Option<String> = None;
    let mut rids = Vec::new();
    let mut field_values: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let mut parsed_sources = Vec::new();
    let mut last_seen_max: i64 = 0;

    for row in xw_rows {
        if row.sys == "wrendns_registry" && registry_device_id.is_none() {
            registry_device_id = Some(row.rec.clone());
        }
        if let Some(rid) = row.rid {
            rids.push(rid);
        }
        last_seen_max = last_seen_max.max(row.last);
        let is_app = row.sys == "wren_app";
        let redacted = is_app && viewer;
        let mut attrs = BTreeMap::new();
        let mut parent_info: Option<Value> = None;
        let mut has_raw = false;
        if !redacted
            && let Some(key) = &row.body
            && let Some((obs, _)) = crate::ingest::read_body(tx, key)?
        {
            has_raw = obs.raw.is_some();
            attrs = obs_display_fields(&obs, row.rec_loc.as_deref());
            if let Some(p) = &obs.parent {
                parent_info = Some(json!({
                    "source_record_id": p.source_record_id,
                    "relation": p.relation,
                }));
            }
            if !is_app && row.state == "active" {
                for (k, v) in &attrs {
                    field_values.entry(*k).or_default().insert(v.clone());
                }
            }
        }
        parsed_sources.push((row, is_app, redacted, attrs, parent_info, has_raw));
    }

    let diff_fields: BTreeSet<&'static str> = field_values
        .into_iter()
        .filter(|(_, vals)| vals.len() > 1)
        .map(|(k, _)| k)
        .collect();

    let sources: Vec<Value> = parsed_sources
        .into_iter()
        .map(|(row, is_app, redacted, attrs, parent_info, has_raw)| {
            let mut attrs_json = serde_json::Map::new();
            if redacted {
                attrs_json.insert("reported_at".into(), json!(row.last));
            } else {
                for (k, v) in attrs {
                    attrs_json.insert(k.into(), json!(v));
                }
            }
            json!({
                "rid": row.rid,
                "source_system": row.sys,
                "source_instance": row.inst,
                "source_record_id": row.rec,
                "authoritative": row.auth,
                "method": row.method,
                "state": row.state,
                "first_seen": row.first,
                "last_seen": row.last,
                "claimed_by_app": is_app,
                "redacted": redacted,
                "attrs": attrs_json,
                "parent": parent_info,
                "raw_available": has_raw && !redacted,
            })
        })
        .collect();

    // Timeline: recent obs_window rows and compacted obs_run rows across linked records.
    let mut timeline = Vec::new();
    for rid in &rids {
        let mut st = tx.c.prepare_cached(
            "SELECT s.source_system, s.source_record_id, w.window, w.kind, w.outbound, w.observed_at
             FROM obs_window w JOIN source_record s ON s.rid = w.rid
             WHERE w.rid = ?1 ORDER BY w.window DESC, w.observed_at DESC LIMIT 20",
        )?;
        for row in st.query_map([rid], |r| {
            let kind: i64 = r.get(3)?;
            Ok(json!({
                "type": "window",
                "source_system": r.get::<_, String>(0)?,
                "source_record_id": r.get::<_, String>(1)?,
                "window": r.get::<_, i64>(2)?,
                "kind": match kind { 1 => "seen", 2 => "gone", _ => "full" },
                "outbound": r.get::<_, i64>(4)? != 0,
                "observed_at": r.get::<_, i64>(5)?,
            }))
        })? {
            timeline.push(row?);
        }
        let mut st = tx.c.prepare_cached(
            "SELECT s.source_system, s.source_record_id, r.first_window, r.last_window, r.count, r.gone
             FROM obs_run r JOIN source_record s ON s.rid = r.rid
             WHERE r.rid = ?1 ORDER BY r.last_window DESC LIMIT 10",
        )?;
        for row in st.query_map([rid], |r| {
            Ok(json!({
                "type": "run",
                "source_system": r.get::<_, String>(0)?,
                "source_record_id": r.get::<_, String>(1)?,
                "first_window": r.get::<_, i64>(2)?,
                "last_window": r.get::<_, i64>(3)?,
                "count": r.get::<_, i64>(4)?,
                "gone": r.get::<_, i64>(5)? != 0,
            }))
        })? {
            timeline.push(row?);
        }
    }
    timeline.sort_by(|a, b| {
        let ta = a
            .get("window")
            .or_else(|| a.get("last_window"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let tb = b
            .get("window")
            .or_else(|| b.get("last_window"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        tb.cmp(&ta)
    });
    timeline.truncate(60);

    let quarantine: Vec<Value> = {
        let mut st = tx.c.prepare(
            "SELECT id, source_system, source_instance, source_record_id, conflict_kind,
                    existing_value, incoming_value, detail, state, first_seen, last_seen
             FROM quarantine WHERE uid = ?1 ORDER BY (state = 'open') DESC, last_seen DESC LIMIT 50",
        )?;
        st.query_map([&uid], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "source_system": r.get::<_, String>(1)?,
                "source_instance": r.get::<_, String>(2)?,
                "source_record_id": r.get::<_, String>(3)?,
                "conflict_kind": r.get::<_, String>(4)?,
                "existing_value": r.get::<_, String>(5)?,
                "incoming_value": r.get::<_, String>(6)?,
                "detail": r.get::<_, Option<String>>(7)?,
                "state": r.get::<_, String>(8)?,
                "first_seen": r.get::<_, i64>(9)?,
                "last_seen": r.get::<_, i64>(10)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let review: Vec<Value> = {
        let mut st = tx.c.prepare(
            "SELECT id, reason, source_system, source_record_id, candidates, detail, state, last_seen
             FROM review WHERE state = 'open' ORDER BY last_seen DESC LIMIT 200",
        )?;
        let mut out = Vec::new();
        for row in st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })? {
            let (id, reason, sys, rec, cands_json, detail, st_name, ls) = row?;
            let cands: Vec<String> = serde_json::from_str(&cands_json).unwrap_or_default();
            if cands.contains(&uid) {
                let hide = viewer && reason == "wren_app_claim";
                out.push(json!({
                    "id": id,
                    "reason": reason,
                    "source_system": sys,
                    "source_record_id": rec,
                    "detail": if hide { Some("A desktop app report exists (values hidden for Viewer)".into()) } else { detail },
                    "redacted": hide,
                    "state": st_name,
                    "last_seen": ls,
                }));
            }
        }
        out
    };

    let decisions: Vec<Value> = {
        let mut st = tx.c.prepare(
            "SELECT id, at_ms, kind, source_system, source_record_id, method, by_who, detail
             FROM decision WHERE uid = ?1 ORDER BY id DESC LIMIT 30",
        )?;
        st.query_map([&uid], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "at_ms": r.get::<_, i64>(1)?,
                "kind": r.get::<_, String>(2)?,
                "source_system": r.get::<_, Option<String>>(3)?,
                "source_record_id": r.get::<_, Option<String>>(4)?,
                "method": r.get::<_, Option<String>>(5)?,
                "by_who": r.get::<_, String>(6)?,
                "detail": r.get::<_, Option<String>>(7)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let resolution = crate::resolve::resolve_ci(tx, &uid, crate::now_ms())?;
    let protected = resolution.as_ref().is_some_and(|r| r.protected);
    let override_sources = resolution
        .as_ref()
        .map_or_else(Vec::new, |r| r.override_sources.clone());
    let pin_override_count = resolution.as_ref().map_or(0, |r| r.pin_override_count);
    let pin_override_cap = resolution
        .as_ref()
        .map_or(crate::catalog::MAX_PINS_PER_CI, |r| r.pin_override_cap);
    let manual_count = resolution.as_ref().map_or(0, |r| r.manual_count);
    let manual_cap = resolution
        .as_ref()
        .map_or(crate::catalog::MAX_MANUAL_PER_CI, |r| r.manual_cap);
    let conflict_count = resolution.as_ref().map_or(0, |r| r.conflict_count);
    let fallback_count = resolution.as_ref().map_or(0, |r| r.fallback_count);
    let resolved_name = resolution
        .as_ref()
        .and_then(|r| r.attributes.iter().find(|a| a.name == "name"))
        .and_then(|a| a.value.clone());
    let attributes_json = resolution
        .as_ref()
        .map_or_else(|| json!([]), |r| json!(r.attributes));
    let macd_rows = crate::macd::list_ci_macd(tx, &uid)?;
    let history_rows = crate::macd::list_ci_history(tx, &uid, 100)?;
    let unexpected_flags = crate::macd::flagged_attrs(tx, &uid)?;
    let policy_device_id = joined_registry_id(tx, &uid)?;

    Ok(Some(json!({
        "ci": {
            "uid": uid,
            "requested_uid": uid_or_alias,
            "aliased": uid_or_alias != uid,
            "category": cat.unwrap_or_else(|| "device".into()),
            "class": class.unwrap_or_else(|| "unknown".into()),
            "name": cname.clone().or(resolved_name).or(name.clone()).unwrap_or_else(|| uid.clone()),
            "observed_name": name,
            "confirmed_name": cname,
            "confirmed_class": confirmed_class,
            "location": loc,
            "manufacturer": mfr,
            "model": model,
            "state": state,
            "randomised": rand,
            "protected": protected,
            "conflict_count": conflict_count,
            "fallback_count": fallback_count,
            "created": created,
            "last_window": lw,
            "last_seen": (last_seen_max > 0).then_some(last_seen_max),
            "last_seen_ms": (last_seen_ms > 0).then_some(last_seen_ms),
            "days_seen": days_seen,
            "registry_device_id": registry_device_id,
            "aliases": aliases,
            "idents": idents,
        },
        "attributes": attributes_json,
        "override_sources": override_sources,
        "pin_override_count": pin_override_count,
        "pin_override_cap": pin_override_cap,
        "manual_count": manual_count,
        "manual_cap": manual_cap,
        "sources": sources,
        "diff_fields": diff_fields.into_iter().collect::<Vec<_>>(),
        "timeline": timeline,
        "quarantine": quarantine,
        "review": review,
        "decisions": decisions,
        "macd": macd_rows,
        "history": history_rows,
        "unexpected_flags": unexpected_flags,
        "policy": policy_device_id.as_ref().map(|dev_id| json!({
            "registry_device_id": dev_id,
            "node_path": format!("/api/v1/clients/{}/policy", crate::client::enc(dev_id)),
            "href": format!("/api/v1/cis/{}/policy", crate::client::enc(&uid)),
        })),
    })))
}

/// Returns the raw JSON record of a linked source record, denying Viewers access to `wren_app`.
pub fn get_source_raw(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    rid: i64,
    viewer: bool,
) -> Result<std::result::Result<Value, (u16, String)>> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let row: Option<(String, String, String, Option<String>)> =
        tx.c.query_row(
            "SELECT s.source_system, s.source_instance, s.source_record_id, s.body
             FROM source_record s
             JOIN xwalk x ON x.source_system = s.source_system
               AND x.source_instance = s.source_instance
               AND x.source_record_id = s.source_record_id
             WHERE s.rid = ?1 AND x.uid = ?2",
            params![rid, uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((sys, inst, rec, body_key)) = row else {
        return Ok(Err((404, format!("no source record {rid} on CI {uid}"))));
    };
    if sys == "wren_app" && viewer {
        return Ok(Err((
            403,
            "wren_app report details are restricted to Operator and Admin".into(),
        )));
    }
    let Some(key) = body_key else {
        return Ok(Err((404, "no stored body for this record".into())));
    };
    let Some((obs, _)) = crate::ingest::read_body(tx, &key)? else {
        return Ok(Err((404, "stored body could not be read".into())));
    };
    Ok(Ok(json!({
        "rid": rid,
        "source_system": sys,
        "source_instance": inst,
        "source_record_id": rec,
        "raw": obs.raw,
        "body_key": key,
    })))
}

/// Lists review queue items with optional filters and expanded `address_group` members.
#[allow(clippy::too_many_lines)]
pub fn list_review(
    tx: &Tx<'_>,
    state: Option<&str>,
    reason: Option<&str>,
    location: Option<&str>,
    limit: usize,
    cursor: usize,
    viewer: bool,
) -> Result<Value> {
    let st_filter = state.unwrap_or("open");
    let cfg = MatchingSettings::load(tx)?;
    let total_open: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM review WHERE state = 'open'",
        [],
        |r| r.get(0),
    )?;
    let overflow: i64 = tx
        .meta("review_overflow")?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut reasons = BTreeSet::new();
    let mut locations = BTreeSet::new();
    let all: Vec<RRow> = {
        let mut st = tx.c.prepare(
            "SELECT id, kind, reason, source_system, source_instance, source_record_id, location,
                    candidates, detail, state, first_seen, last_seen, resolved_at, resolved_by, resolution
             FROM review ORDER BY (state = 'open') DESC, last_seen DESC, id DESC",
        )?;
        st.query_map([], |r| {
            let cj: String = r.get(7)?;
            Ok(RRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                reason: r.get(2)?,
                sys: r.get(3)?,
                inst: r.get(4)?,
                rec: r.get(5)?,
                loc: r.get(6)?,
                cands: serde_json::from_str(&cj).unwrap_or_default(),
                detail: r.get(8)?,
                state: r.get(9)?,
                first_seen: r.get(10)?,
                last_seen: r.get(11)?,
                resolved_at: r.get(12)?,
                resolved_by: r.get(13)?,
                resolution: r.get(14)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    let mut filtered = Vec::new();
    for r in all {
        reasons.insert(r.reason.clone());
        if let Some(l) = &r.loc {
            locations.insert(l.clone());
        }
        if st_filter != "all" && r.state != st_filter {
            continue;
        }
        if let Some(rf) = reason.filter(|s| !s.is_empty())
            && r.reason != rf
        {
            continue;
        }
        if let Some(lf) = location.filter(|s| !s.is_empty())
            && r.loc.as_deref() != Some(lf)
        {
            continue;
        }
        filtered.push(r);
    }

    let total = filtered.len();
    let offset = cursor.min(total);
    let cap = limit.clamp(1, 500);
    let mut items = Vec::new();
    let mut bytes = 2usize;
    for r in filtered.iter().skip(offset).take(cap) {
        let hide = viewer && r.reason == "wren_app_claim";
        let members: Vec<Value> = if r.kind == "address_group" {
            let mut st = tx.c.prepare_cached(
                "SELECT source_system, source_instance, source_record_id, name, first_seen, last_seen, state
                 FROM review_member WHERE review_id = ?1 ORDER BY last_seen DESC LIMIT 100",
            )?;
            st.query_map([r.id], |m| {
                Ok(json!({
                    "source_system": m.get::<_, String>(0)?,
                    "source_instance": m.get::<_, String>(1)?,
                    "source_record_id": m.get::<_, String>(2)?,
                    "name": m.get::<_, Option<String>>(3)?,
                    "first_seen": m.get::<_, i64>(4)?,
                    "last_seen": m.get::<_, i64>(5)?,
                    "state": m.get::<_, String>(6)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?
        } else {
            Vec::new()
        };
        let member_open = if r.kind == "address_group" {
            tx.c.query_row(
                "SELECT COUNT(*) FROM review_member WHERE review_id = ?1 AND state = 'open'",
                [r.id],
                |x| x.get::<_, i64>(0),
            )?
        } else {
            0
        };
        let item = json!({
            "id": r.id,
            "kind": r.kind,
            "reason": r.reason,
            "source_system": r.sys,
            "source_instance": r.inst,
            "source_record_id": r.rec,
            "location": r.loc,
            "candidates": r.cands,
            "detail": if hide { Some("A desktop app report exists (values hidden for Viewer)".into()) } else { r.detail.clone() },
            "redacted": hide,
            "state": r.state,
            "first_seen": r.first_seen,
            "last_seen": r.last_seen,
            "resolved_at": r.resolved_at,
            "resolved_by": r.resolved_by,
            "resolution": r.resolution,
            "member_count": member_open,
            "members": members,
        });
        let sz =
            serde_json::to_string(&item).map_or(0, |s| s.len()) + usize::from(!items.is_empty());
        if !items.is_empty() && bytes + sz > MAX_PAGE_BYTES {
            break;
        }
        bytes += sz;
        items.push(item);
    }
    let next_cursor = (offset + items.len() < total).then_some(offset + items.len());

    Ok(json!({
        "items": items,
        "next_cursor": next_cursor,
        "total": total,
        "total_open": total_open,
        "overflow": overflow,
        "cap": cfg.review_cap,
        "reasons": reasons.into_iter().collect::<Vec<_>>(),
        "locations": locations.into_iter().collect::<Vec<_>>(),
    }))
}

/// Lists quarantine items with cursor pagination and the 256 KiB page cap.
pub fn list_quarantine(
    tx: &Tx<'_>,
    state: Option<&str>,
    limit: usize,
    cursor: usize,
) -> Result<Value> {
    let st_filter = state.unwrap_or("open");
    let total_open: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM quarantine WHERE state = 'open'",
        [],
        |r| r.get(0),
    )?;
    let overflow: i64 = tx
        .meta("quarantine_overflow")?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut st = tx.c.prepare(
        "SELECT q.id, q.uid, c.name, c.class, q.source_system, q.source_instance,
                q.source_record_id, q.conflict_kind, q.existing_value, q.incoming_value,
                q.detail, q.state, q.first_seen, q.last_seen, q.resolved_at, q.resolved_by
         FROM quarantine q
         LEFT JOIN ci c ON c.uid = q.uid
         WHERE (?1 = 'all' OR q.state = ?1)
         ORDER BY (q.state = 'open') DESC, q.last_seen DESC, q.id DESC",
    )?;
    let all_items: Vec<Value> = st
        .query_map(params![st_filter], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "uid": r.get::<_, String>(1)?,
                "ci_name": r.get::<_, Option<String>>(2)?,
                "ci_class": r.get::<_, Option<String>>(3)?,
                "source_system": r.get::<_, String>(4)?,
                "source_instance": r.get::<_, String>(5)?,
                "source_record_id": r.get::<_, String>(6)?,
                "conflict_kind": r.get::<_, String>(7)?,
                "existing_value": r.get::<_, String>(8)?,
                "incoming_value": r.get::<_, String>(9)?,
                "detail": r.get::<_, Option<String>>(10)?,
                "state": r.get::<_, String>(11)?,
                "first_seen": r.get::<_, i64>(12)?,
                "last_seen": r.get::<_, i64>(13)?,
                "resolved_at": r.get::<_, Option<i64>>(14)?,
                "resolved_by": r.get::<_, Option<String>>(15)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let total = all_items.len();
    let (items, next_cursor) = paginate_values(&all_items, cursor, limit.clamp(1, 500));
    Ok(json!({
        "items": items,
        "next_cursor": next_cursor,
        "total": total,
        "total_open": total_open,
        "overflow": overflow,
        "cap": QUARANTINE_CAP,
    }))
}

/// Lists observed sources, source authority/serial overrides, and location crosswalk rows.
#[allow(clippy::too_many_lines)]
pub fn list_sources(tx: &Tx<'_>) -> Result<Value> {
    let mut cfg_map: BTreeMap<(String, String), (Option<bool>, Option<bool>)> = BTreeMap::new();
    {
        let mut st = tx.c.prepare(
            "SELECT source_system, source_instance, authoritative, identity_serials FROM source_config",
        )?;
        for row in st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?.map(|v| v != 0),
                r.get::<_, Option<i64>>(3)?.map(|v| v != 0),
            ))
        })? {
            let (s, i, a, iser) = row?;
            cfg_map.insert((s, i), (a, iser));
        }
    }
    let mut st = tx.c.prepare(
        "SELECT s.source_system, s.source_instance,
                COUNT(*),
                SUM(CASE WHEN s.state = 'present' THEN 1 ELSE 0 END),
                SUM(CASE WHEN s.state = 'gone' THEN 1 ELSE 0 END),
                MAX(s.last_seen),
                SUM(CASE WHEN x.state = 'active' THEN 1 ELSE 0 END),
                SUM(CASE WHEN x.state = 'held' THEN 1 ELSE 0 END),
                SUM(CASE WHEN x.state = 'muted' THEN 1 ELSE 0 END)
         FROM source_record s
         LEFT JOIN xwalk x ON x.source_system = s.source_system
           AND x.source_instance = s.source_instance
           AND x.source_record_id = s.source_record_id
         GROUP BY s.source_system, s.source_instance
         ORDER BY s.source_system, s.source_instance",
    )?;
    let silent_findings = crate::resolve::silent_findings(tx, crate::now_ms())?;
    let silent_map: BTreeMap<(String, String), i64> = silent_findings
        .iter()
        .map(|f| {
            (
                (f.source_system.clone(), f.source_instance.clone()),
                f.silent_secs,
            )
        })
        .collect();
    let mut seen_keys = BTreeSet::new();
    let mut sources: Vec<Value> = st
        .query_map([], |r| {
            let sys: String = r.get(0)?;
            let inst: String = r.get(1)?;
            let ov = cfg_map
                .get(&(sys.clone(), inst.clone()))
                .copied()
                .unwrap_or((None, None));
            let locked = sys == "wren_app";
            let silent_secs = silent_map.get(&(sys.clone(), inst.clone())).copied();
            Ok((
                (sys.clone(), inst.clone()),
                json!({
                    "source_system": sys,
                    "source_instance": inst,
                    "records": r.get::<_, i64>(2)?,
                    "present": r.get::<_, i64>(3)?,
                    "gone": r.get::<_, i64>(4)?,
                    "last_seen": r.get::<_, i64>(5)?,
                    "linked": r.get::<_, i64>(6)?,
                    "held": r.get::<_, i64>(7)?,
                    "muted": r.get::<_, i64>(8)?,
                    "authoritative_override": if locked { None } else { ov.0 },
                    "identity_serials_override": if locked { None } else { ov.1 },
                    "locked_non_auth": locked,
                    "silent": silent_secs.is_some(),
                    "silent_secs": silent_secs,
                }),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|(k, v)| {
            seen_keys.insert(k);
            v
        })
        .collect();
    for ((sys, inst), (a, iser)) in cfg_map {
        if !seen_keys.contains(&(sys.clone(), inst.clone())) {
            let locked = sys == "wren_app";
            sources.push(json!({
                "source_system": sys,
                "source_instance": inst,
                "records": 0,
                "present": 0,
                "gone": 0,
                "last_seen": null,
                "linked": 0,
                "held": 0,
                "muted": 0,
                "authoritative_override": if locked { None } else { a },
                "identity_serials_override": if locked { None } else { iser },
                "locked_non_auth": locked,
                "silent": false,
                "silent_secs": null,
            }));
        }
    }

    let locations: Vec<Value> = {
        let mut st = tx.c.prepare(
            "SELECT location, source_system, source_instance, source_site_id, method, confidence, first_seen, last_seen
             FROM site_xwalk ORDER BY source_system, source_instance, source_site_id",
        )?;
        st.query_map([], |r| {
            Ok(json!({
                "location": r.get::<_, String>(0)?,
                "source_system": r.get::<_, String>(1)?,
                "source_instance": r.get::<_, String>(2)?,
                "source_site_id": r.get::<_, String>(3)?,
                "method": r.get::<_, String>(4)?,
                "confidence": r.get::<_, i64>(5)?,
                "first_seen": r.get::<_, i64>(6)?,
                "last_seen": r.get::<_, i64>(7)?,
            }))
        })?
        .collect::<rusqlite::Result<_>>()?
    };

    Ok(json!({
        "sources": sources,
        "locations": locations,
        "silent_findings": silent_findings,
    }))
}
