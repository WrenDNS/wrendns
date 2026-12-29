// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-904 (T31.14; ADR-1004 §§5–6, ADR-1118) — five-step definitive-source resolution,
//! silence handling (`next` fallback with badge, `hold` with `hold_days`, stale hold when no fresh
//! next source exists, `source_silent` findings), conflict detection, Accept / Keep (mute with
//! expiry and 1,024 cap) / Raise a MACD, per-CI pins / overrides / manual values, and admin-only
//! precedence and `protected` guards.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wrendns_observation::Observation;

use crate::catalog::{
    self, AttrSpec, Cardinality, DEFAULT_HOLD_DAYS, MAX_CONFLICT_MUTES, MAX_MANUAL_PER_CI,
    MAX_PINS_PER_CI, MAX_PRECEDENCE_RULES, SILENT_SOURCE_THRESHOLD_MS, ValueType,
};
use crate::identity;
use crate::store::{DAY, Result, Tx};

/// Result type for API-oriented mutations returning HTTP `(status, detail)` on user error.
pub type ApiResult<T> = std::result::Result<T, (u16, String)>;

/// One stored precedence rule (`precedence` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrecedenceRule {
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub position: i64,
    pub ci_type: String,
    pub attribute: String,
    #[serde(default)]
    pub scope: String,
    pub sources: Vec<String>,
    #[serde(default = "default_silent")]
    pub silent: String,
    #[serde(default = "default_hold_days")]
    pub hold_days: i64,
}

fn default_silent() -> String {
    "next".into()
}

fn default_hold_days() -> i64 {
    DEFAULT_HOLD_DAYS
}

/// Fallback badge metadata when a definitive source went silent and another fresh source won.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FallbackInfo {
    pub definitive_source: String,
    pub definitive_value: String,
    pub age_secs: i64,
}

/// One differing fresh source value in a single-attribute conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DifferingValue {
    pub source: String,
    pub source_system: String,
    pub source_instance: String,
    pub value: String,
    pub norm: String,
    pub last_seen: i64,
}

/// Mute state for a conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MuteInfo {
    pub reason: String,
    pub created_at: i64,
    pub created_by: String,
    pub expires_at: Option<i64>,
}

/// Open conflict-raised MACD request summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenMacdInfo {
    pub id: i64,
    pub to_value: Option<String>,
    pub source: String,
    pub state: String,
    pub created_at: i64,
}

/// Conflict details attached to a resolved single-value attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttrConflict {
    pub definitive_source: String,
    pub definitive_value: String,
    pub differing: Vec<DifferingValue>,
    pub muted: Option<MuteInfo>,
    pub open_macd: Option<OpenMacdInfo>,
    pub oldest_seen: i64,
}

/// One resolved attribute in a CI's merged view.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)] // JSON view mirroring catalog and resolution flags
pub struct ResolvedAttr {
    pub name: String,
    pub cardinality: Cardinality,
    pub value_type: ValueType,
    pub allow_manual: bool,
    pub manual_only: bool,
    pub admin_only: bool,
    pub value: Option<String>,
    pub values: Vec<String>,
    pub deciding_source: Option<String>,
    pub decided_by_step: Option<u8>,
    pub step_label: Option<&'static str>,
    pub silent_mode: String,
    pub hold_days: i64,
    pub stale: bool,
    pub held: bool,
    pub fallback: Option<FallbackInfo>,
    pub pin_source: Option<String>,
    pub manual_value: Option<String>,
    pub attr_protected: bool,
    pub unexpected_flag: bool,
    pub conflict: Option<AttrConflict>,
}

/// Complete resolved view for one CI.
#[derive(Debug, Clone, Serialize)]
pub struct CiResolution {
    pub uid: String,
    pub ci_type: String,
    pub protected: bool,
    pub attributes: Vec<ResolvedAttr>,
    pub override_sources: Vec<String>,
    pub pin_count: usize,
    pub pin_override_count: usize,
    pub pin_override_cap: usize,
    pub manual_count: usize,
    pub manual_cap: usize,
    pub conflict_count: usize,
    pub fallback_count: usize,
}

/// One conflict row returned by `GET /api/v1/conflicts`.
#[derive(Debug, Clone, Serialize)]
pub struct ConflictItem {
    pub uid: String,
    pub ci_name: String,
    pub ci_type: String,
    pub protected: bool,
    pub attribute: String,
    pub definitive_source: String,
    pub definitive_value: String,
    pub differing: Vec<DifferingValue>,
    pub muted: Option<MuteInfo>,
    pub open_macd: Option<OpenMacdInfo>,
    pub oldest_seen: i64,
    pub age_secs: i64,
}

/// One polled source instance silent for more than 24 hours (`source_silent` finding).
#[derive(Debug, Clone, Serialize)]
pub struct SilentFinding {
    pub kind: &'static str,
    pub source_system: String,
    pub source_instance: String,
    pub last_seen: i64,
    pub silent_secs: i64,
}

/// Filter parameters for `GET /api/v1/conflicts`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConflictFilter {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub attribute: Option<String>,
    #[serde(default)]
    pub ci_type: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<usize>,
}

#[derive(Debug, Clone)]
struct Candidate {
    source_system: String,
    source_instance: String,
    name_token: Option<String>,
    raw: String,
    norm: String,
    addr_class: u8,
    fresh: bool,
    last_seen: i64,
}

impl Candidate {
    fn display_source(&self) -> String {
        if self.source_system == "manual" {
            "manual".into()
        } else if self.source_instance.is_empty() {
            self.source_system.clone()
        } else {
            format!("{}:{}", self.source_system, self.source_instance)
        }
    }

    fn matches_spec(&self, spec: &str) -> bool {
        if spec == "manual" {
            return self.source_system == "manual";
        }
        if let Some((sys, inst)) = spec.split_once(':') {
            return (self.source_system == sys || self.name_token.as_deref() == Some(sys))
                && self.source_instance == inst;
        }
        self.source_system == spec || self.name_token.as_deref() == Some(spec)
    }
}

fn step_label(step: u8) -> &'static str {
    match step {
        1 => "pin",
        2 => "override",
        3 => "scoped",
        4 => "rule",
        _ => "default",
    }
}

/// Loads all precedence rules ordered by `(position, id)`.
pub fn load_precedence(tx: &Tx<'_>) -> Result<Vec<PrecedenceRule>> {
    let mut st = tx.c.prepare(
        "SELECT id, position, ci_type, attribute, scope, sources, silent, hold_days
         FROM precedence ORDER BY position ASC, id ASC",
    )?;
    let rows = st
        .query_map([], |r| {
            let src_json: String = r.get(5)?;
            Ok(PrecedenceRule {
                id: Some(r.get(0)?),
                position: r.get(1)?,
                ci_type: r.get(2)?,
                attribute: r.get(3)?,
                scope: r.get(4)?,
                sources: serde_json::from_str(&src_json).unwrap_or_default(),
                silent: r.get(6)?,
                hold_days: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Returns polled source instances silent for longer than 24 hours.
pub fn silent_findings(tx: &Tx<'_>, now_ms: i64) -> Result<Vec<SilentFinding>> {
    let cutoff = now_ms.saturating_sub(SILENT_SOURCE_THRESHOLD_MS);
    let mut st = tx.c.prepare(
        "SELECT source_system, source_instance, MAX(last_seen)
         FROM source_record
         GROUP BY source_system, source_instance
         ORDER BY source_system, source_instance",
    )?;
    let mut out = Vec::new();
    for row in st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (sys, inst, ls) = row?;
        if catalog::is_polled_source(&sys) && ls < cutoff {
            out.push(SilentFinding {
                kind: "source_silent",
                source_system: sys,
                source_instance: inst,
                last_seen: ls,
                silent_secs: now_ms.saturating_sub(ls).max(0) / 1_000,
            });
        }
    }
    Ok(out)
}

struct PinRow {
    source: String,
    accepted: BTreeSet<String>,
}

struct ManualRow {
    value: String,
    protected: bool,
}

struct LinkedObs {
    obs: Observation,
    loc_override: Option<String>,
    last_seen: i64,
    rec_state: String,
}

fn load_ci_linked(tx: &Tx<'_>, uid: &str) -> Result<Vec<LinkedObs>> {
    let mut st = tx.c.prepare(
        "SELECT x.last_seen, s.state, s.body, s.location
         FROM xwalk x
         JOIN source_record s ON s.source_system = x.source_system
           AND s.source_instance = x.source_instance
           AND s.source_record_id = x.source_record_id
         WHERE x.uid = ?1
           AND x.state IN ('active', 'gone')
           AND x.source_system <> 'wren_app'
           AND s.body IS NOT NULL
         ORDER BY x.authoritative DESC, x.source_system ASC, x.source_instance ASC, x.source_record_id ASC",
    )?;
    let rows: Vec<(i64, String, String, Option<String>)> = st
        .query_map([uid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    for (ls, rec_state, key, loc) in rows {
        if let Some((obs, _)) = crate::ingest::read_body(tx, &key)?
            && !obs.source_system.is_wren_app()
        {
            out.push(LinkedObs {
                last_seen: ls.max(obs.observed_at),
                rec_state,
                obs,
                loc_override: loc,
            });
        }
    }
    Ok(out)
}

fn scopes_of(ci_loc: Option<&str>, linked: &[LinkedObs]) -> BTreeSet<String> {
    let mut scopes = BTreeSet::new();
    if let Some(l) = ci_loc.map(str::trim).filter(|s| !s.is_empty()) {
        scopes.insert(format!("location:{l}"));
    }
    for lo in linked {
        if let Some(l) = lo
            .loc_override
            .as_deref()
            .or(lo.obs.location.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            scopes.insert(format!("location:{l}"));
        }
        for net in catalog::extract_attr(&lo.obs, lo.loc_override.as_deref(), "device", "network") {
            let n = catalog::normalise_value(ValueType::Text, &net.raw);
            if !n.is_empty() {
                scopes.insert(format!("network:{n}"));
            }
        }
        for grp in catalog::extract_attr(&lo.obs, lo.loc_override.as_deref(), "device", "member_of")
        {
            let g = grp.raw.trim();
            if !g.is_empty() {
                scopes.insert(format!("group:{g}"));
            }
        }
    }
    scopes
}

fn push_unique(chain: &mut Vec<(String, u8)>, spec: &str, step: u8) {
    if !chain.iter().any(|(existing, _)| existing == spec) {
        chain.push((spec.to_owned(), step));
    }
}

fn build_chain(
    spec: &AttrSpec,
    pin: Option<&PinRow>,
    override_sources: &[String],
    scoped_rule: Option<&PrecedenceRule>,
    type_rule: Option<&PrecedenceRule>,
) -> (Vec<(String, u8)>, String, i64) {
    let active_rule = scoped_rule.or(type_rule);
    let silent = active_rule.map_or_else(default_silent, |r| r.silent.clone());
    let hold_days = active_rule.map_or(DEFAULT_HOLD_DAYS, |r| r.hold_days);

    let mut chain: Vec<(String, u8)> = Vec::new();
    if let Some(p) = pin {
        push_unique(&mut chain, &p.source, 1);
    }
    if !spec.manual_only {
        for s in override_sources {
            push_unique(&mut chain, s, 2);
        }
    }
    if let Some(sr) = scoped_rule {
        for s in &sr.sources {
            push_unique(&mut chain, s, 3);
        }
    }
    if let Some(tr) = type_rule {
        for s in &tr.sources {
            push_unique(&mut chain, s, 4);
        }
    }
    for s in spec.default_precedence {
        push_unique(&mut chain, s, 5);
    }
    (chain, silent, hold_days)
}

fn build_candidates(
    spec: &AttrSpec,
    manual: Option<&ManualRow>,
    linked: &[LinkedObs],
    ci_protected: bool,
    now_ms: i64,
) -> Vec<Candidate> {
    let mut cands = Vec::new();
    if spec.ci_type == "device" && spec.name == "protected" {
        let v = if ci_protected { "true" } else { "false" };
        cands.push(Candidate {
            source_system: "manual".into(),
            source_instance: String::new(),
            name_token: None,
            raw: v.into(),
            norm: v.into(),
            addr_class: 6,
            fresh: true,
            last_seen: now_ms,
        });
        return cands;
    }
    if let Some(m) = manual {
        if spec.cardinality == Cardinality::Set {
            for part in m.value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                cands.push(Candidate {
                    source_system: "manual".into(),
                    source_instance: String::new(),
                    name_token: None,
                    raw: part.to_owned(),
                    norm: catalog::normalise_value(spec.value_type, part),
                    addr_class: 6,
                    fresh: true,
                    last_seen: now_ms,
                });
            }
        } else if !m.value.trim().is_empty() {
            cands.push(Candidate {
                source_system: "manual".into(),
                source_instance: String::new(),
                name_token: None,
                raw: m.value.clone(),
                norm: catalog::normalise_value(spec.value_type, &m.value),
                addr_class: 6,
                fresh: true,
                last_seen: now_ms,
            });
        }
    }
    if spec.manual_only {
        return cands;
    }
    for lo in linked {
        let fresh = catalog::is_fresh(
            lo.obs.source_system.as_str(),
            &lo.rec_state,
            lo.last_seen,
            now_ms,
        );
        let name_token = (spec.ci_type == "device" && spec.name == "name")
            .then(|| catalog::name_kind_token(&lo.obs).to_owned());
        for ev in
            catalog::extract_attr(&lo.obs, lo.loc_override.as_deref(), spec.ci_type, spec.name)
        {
            let norm = catalog::normalise_value(spec.value_type, &ev.raw);
            if norm.is_empty() {
                continue;
            }
            cands.push(Candidate {
                source_system: lo.obs.source_system.as_str().to_owned(),
                source_instance: lo.obs.source_instance.clone(),
                name_token: name_token.clone(),
                raw: ev.raw,
                norm,
                addr_class: ev.addr_class,
                fresh,
                last_seen: lo.last_seen,
            });
        }
    }
    cands
}

fn rank_of(cand: &Candidate, chain: &[(String, u8)]) -> Option<(usize, u8)> {
    for (idx, (spec, step)) in chain.iter().enumerate() {
        if cand.matches_spec(spec) {
            return Some((idx, *step));
        }
    }
    None
}

fn resolve_set(
    spec: &AttrSpec,
    cands: &[Candidate],
    chain: &[(String, u8)],
    silent_mode: String,
    hold_days: i64,
    pin: Option<&PinRow>,
    manual: Option<&ManualRow>,
) -> ResolvedAttr {
    let any_fresh = cands.iter().any(|c| c.fresh);
    let mut best_by_norm: BTreeMap<String, (u8, String)> = BTreeMap::new();
    let mut first_source: Option<(usize, u8, String)> = None;
    for c in cands {
        if any_fresh && !c.fresh {
            continue;
        }
        let rank = rank_of(c, chain).unwrap_or((usize::MAX, 5));
        if first_source.as_ref().is_none_or(|(r, _, _)| rank.0 < *r) {
            first_source = Some((rank.0, rank.1, c.display_source()));
        }
        let entry = best_by_norm
            .entry(c.norm.clone())
            .or_insert_with(|| (c.addr_class, c.raw.clone()));
        if c.addr_class < entry.0 {
            *entry = (c.addr_class, c.raw.clone());
        }
    }
    let mut items: Vec<(u8, String, String)> = best_by_norm
        .into_iter()
        .map(|(norm, (cls, raw))| (cls, norm, raw))
        .collect();
    if spec.value_type == ValueType::Ip {
        items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    } else {
        items.sort_by(|a, b| a.1.cmp(&b.1));
    }
    let values: Vec<String> = items.into_iter().map(|(_, _, raw)| raw).collect();
    let stale = !values.is_empty() && !any_fresh;
    let joined = (!values.is_empty()).then(|| values.join(", "));
    ResolvedAttr {
        name: spec.name.into(),
        cardinality: spec.cardinality,
        value_type: spec.value_type,
        allow_manual: spec.allow_manual,
        manual_only: spec.manual_only,
        admin_only: spec.admin_only,
        value: joined,
        values,
        deciding_source: first_source.as_ref().map(|(_, _, s)| s.clone()),
        decided_by_step: first_source.as_ref().map(|(_, st, _)| *st),
        step_label: first_source.as_ref().map(|(_, st, _)| step_label(*st)),
        silent_mode,
        hold_days,
        stale,
        held: stale,
        fallback: None,
        pin_source: pin.map(|p| p.source.clone()),
        manual_value: manual.map(|m| m.value.clone()),
        attr_protected: spec.admin_only || manual.is_some_and(|m| m.protected),
        unexpected_flag: false,
        conflict: None,
    }
}

type RankKey = (usize, u8, i64, String);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_single(
    spec: &AttrSpec,
    cands: &[Candidate],
    chain: &[(String, u8)],
    silent_mode: String,
    hold_days: i64,
    pin: Option<&PinRow>,
    manual: Option<&ManualRow>,
    mute: Option<MuteInfo>,
    open_macd: Option<OpenMacdInfo>,
    now_ms: i64,
) -> ResolvedAttr {
    let mut ranked: Vec<(RankKey, &Candidate)> = cands
        .iter()
        .map(|c| {
            let (idx, step) = rank_of(c, chain).unwrap_or((usize::MAX, 5));
            let key = (idx, step, -c.last_seen, c.display_source());
            (key, c)
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0));

    let Some(&((_, def_step, _, _), def_cand)) = ranked.first() else {
        return ResolvedAttr {
            name: spec.name.into(),
            cardinality: spec.cardinality,
            value_type: spec.value_type,
            allow_manual: spec.allow_manual,
            manual_only: spec.manual_only,
            admin_only: spec.admin_only,
            value: None,
            values: Vec::new(),
            deciding_source: None,
            decided_by_step: None,
            step_label: None,
            silent_mode,
            hold_days,
            stale: false,
            held: false,
            fallback: None,
            pin_source: pin.map(|p| p.source.clone()),
            manual_value: manual.map(|m| m.value.clone()),
            attr_protected: spec.admin_only || manual.is_some_and(|m| m.protected),
            unexpected_flag: false,
            conflict: None,
        };
    };

    let next_fresh = ranked
        .iter()
        .skip(1)
        .find(|(_, c)| c.fresh)
        .map(|((_, st, _, _), c)| (*st, *c));

    let (winner, win_step, stale, held, fallback) = if def_cand.fresh {
        (def_cand, def_step, false, false, None)
    } else {
        let age_ms = now_ms.saturating_sub(def_cand.last_seen).max(0);
        let hold_ms = hold_days.max(0).saturating_mul(DAY).saturating_mul(1_000);
        let use_hold = silent_mode == "hold" && age_ms <= hold_ms;
        match (use_hold, next_fresh) {
            (true, _) | (false, None) => (def_cand, def_step, true, true, None),
            (false, Some((nf_step, nf))) => (
                nf,
                nf_step,
                false,
                false,
                Some(FallbackInfo {
                    definitive_source: def_cand.display_source(),
                    definitive_value: def_cand.raw.clone(),
                    age_secs: age_ms / 1_000,
                }),
            ),
        }
    };

    // Conflict detection: fresh non-wren_app candidates that disagree with the winner after
    // normalisation (excluding accepted values when a Step 1 pin is active and won).
    let pin_accepted = (win_step == 1).then(|| pin.map(|p| &p.accepted)).flatten();
    let win_src = winner.display_source();
    let mut seen_diff = BTreeSet::new();
    let mut differing = Vec::new();
    let mut oldest_seen = winner.last_seen;
    for (_, c) in &ranked {
        if !c.fresh || c.norm == winner.norm || c.display_source() == win_src {
            continue;
        }
        if pin_accepted.is_some_and(|acc| acc.contains(&c.norm)) {
            continue;
        }
        let dsrc = c.display_source();
        if seen_diff.insert((dsrc.clone(), c.norm.clone())) {
            oldest_seen = oldest_seen.min(c.last_seen);
            differing.push(DifferingValue {
                source: dsrc,
                source_system: c.source_system.clone(),
                source_instance: c.source_instance.clone(),
                value: c.raw.clone(),
                norm: c.norm.clone(),
                last_seen: c.last_seen,
            });
        }
    }
    let conflict = (!differing.is_empty()).then(|| AttrConflict {
        definitive_source: win_src.clone(),
        definitive_value: winner.raw.clone(),
        differing,
        muted: mute,
        open_macd,
        oldest_seen,
    });

    ResolvedAttr {
        name: spec.name.into(),
        cardinality: spec.cardinality,
        value_type: spec.value_type,
        allow_manual: spec.allow_manual,
        manual_only: spec.manual_only,
        admin_only: spec.admin_only,
        value: Some(winner.raw.clone()),
        values: vec![winner.raw.clone()],
        deciding_source: Some(win_src),
        decided_by_step: Some(win_step),
        step_label: Some(step_label(win_step)),
        silent_mode,
        hold_days,
        stale,
        held,
        fallback,
        pin_source: pin.map(|p| p.source.clone()),
        manual_value: manual.map(|m| m.value.clone()),
        attr_protected: spec.admin_only || manual.is_some_and(|m| m.protected),
        unexpected_flag: false,
        conflict,
    }
}

/// Resolves every catalog attribute for one CI using the five-step order.
pub fn resolve_ci(tx: &Tx<'_>, uid_or_alias: &str, now_ms: i64) -> Result<Option<CiResolution>> {
    let rules = load_precedence(tx)?;
    resolve_ci_with_rules(tx, uid_or_alias, &rules, now_ms)
}

/// Same as [`resolve_ci`], reusing an already-loaded slice of precedence rules.
#[allow(clippy::too_many_lines)]
pub fn resolve_ci_with_rules(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    rules: &[PrecedenceRule],
    now_ms: i64,
) -> Result<Option<CiResolution>> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let ci_row: Option<(Option<String>, Option<String>, bool)> =
        tx.c.query_row(
            "SELECT category, location, protected FROM ci WHERE uid = ?1",
            [&uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
        )
        .optional()?;
    let Some((cat_opt, ci_loc, ci_protected)) = ci_row else {
        return Ok(None);
    };
    let ci_type = cat_opt
        .filter(|c| catalog::is_valid_ci_type(c))
        .unwrap_or_else(|| "device".into());
    let linked = load_ci_linked(tx, &uid)?;
    let scopes = scopes_of(ci_loc.as_deref(), &linked);

    let pins: BTreeMap<String, PinRow> = {
        let mut st = tx.c.prepare_cached(
            "SELECT attribute, source, accepted_values FROM ci_attr_pin WHERE uid = ?1",
        )?;
        let mut map = BTreeMap::new();
        for row in st.query_map([&uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (attr, source, acc_json) = row?;
            let accepted: BTreeSet<String> = serde_json::from_str(&acc_json).unwrap_or_default();
            map.insert(attr, PinRow { source, accepted });
        }
        map
    };
    let manuals: BTreeMap<String, ManualRow> = {
        let mut st = tx.c.prepare_cached(
            "SELECT attribute, value, protected FROM ci_manual_attr WHERE uid = ?1",
        )?;
        let mut map = BTreeMap::new();
        for row in st.query_map([&uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })? {
            let (attr, value, prot) = row?;
            map.insert(
                attr,
                ManualRow {
                    value,
                    protected: prot,
                },
            );
        }
        map
    };
    let override_sources: Vec<String> = {
        let mut st = tx.c.prepare_cached(
            "SELECT source FROM ci_override WHERE uid = ?1 ORDER BY position ASC",
        )?;
        st.query_map([&uid], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mutes: BTreeMap<String, MuteInfo> = {
        let mut st = tx.c.prepare_cached(
            "SELECT attribute, reason, created_at, created_by, expires_at
             FROM conflict_mute WHERE uid = ?1",
        )?;
        let mut map = BTreeMap::new();
        for row in st.query_map([&uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                MuteInfo {
                    reason: r.get(1)?,
                    created_at: r.get(2)?,
                    created_by: r.get(3)?,
                    expires_at: r.get(4)?,
                },
            ))
        })? {
            let (attr, m) = row?;
            if m.expires_at.is_none_or(|exp| exp > now_ms) {
                map.insert(attr, m);
            }
        }
        map
    };
    let open_macds: BTreeMap<String, OpenMacdInfo> = {
        let mut st = tx.c.prepare_cached(
            "SELECT attribute, id, to_value, source_key, state, created_at
             FROM macd
             WHERE uid = ?1 AND state IN ('requested', 'approved') AND attribute IS NOT NULL
             ORDER BY id DESC",
        )?;
        let mut map = BTreeMap::new();
        for row in st.query_map([&uid], |r| {
            Ok((
                r.get::<_, String>(0)?,
                OpenMacdInfo {
                    id: r.get(1)?,
                    to_value: r.get(2)?,
                    source: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    state: r.get(4)?,
                    created_at: r.get(5)?,
                },
            ))
        })? {
            let (attr, info) = row?;
            map.entry(attr).or_insert(info);
        }
        map
    };

    let mut attributes = Vec::new();
    let mut conflict_count = 0usize;
    let mut fallback_count = 0usize;
    for spec in catalog::specs_for(&ci_type) {
        let scoped_rule = rules.iter().find(|r| {
            r.ci_type == ci_type
                && r.attribute == spec.name
                && !r.scope.is_empty()
                && scopes.contains(&r.scope)
        });
        let type_rule = rules
            .iter()
            .find(|r| r.ci_type == ci_type && r.attribute == spec.name && r.scope.is_empty());
        let pin = pins.get(spec.name);
        let manual = manuals.get(spec.name);
        let (chain, silent_mode, hold_days) =
            build_chain(spec, pin, &override_sources, scoped_rule, type_rule);
        let cands = build_candidates(spec, manual, &linked, ci_protected, now_ms);
        let mut attr = match spec.cardinality {
            Cardinality::Set => {
                resolve_set(spec, &cands, &chain, silent_mode, hold_days, pin, manual)
            }
            Cardinality::Single => resolve_single(
                spec,
                &cands,
                &chain,
                silent_mode,
                hold_days,
                pin,
                manual,
                mutes.get(spec.name).cloned(),
                open_macds.get(spec.name).cloned(),
                now_ms,
            ),
        };
        // REQ: DSC-905 - reflect unexpected-change flags from rejected observed baselines.
        attr.unexpected_flag = crate::macd::is_attr_flagged(tx, &uid, spec.name)?;
        if attr.conflict.as_ref().is_some_and(|c| c.muted.is_none()) {
            conflict_count += 1;
        }
        if attr.fallback.is_some() {
            fallback_count += 1;
        }
        attributes.push(attr);
    }

    let pin_count = pins.len();
    let pin_override_count = pin_count + override_sources.len();
    let manual_count = manuals.len();

    Ok(Some(CiResolution {
        uid,
        ci_type,
        protected: ci_protected,
        attributes,
        override_sources,
        pin_count,
        pin_override_count,
        pin_override_cap: MAX_PINS_PER_CI,
        manual_count,
        manual_cap: MAX_MANUAL_PER_CI,
        conflict_count,
        fallback_count,
    }))
}

/// Lists all active conflicts (and muted conflicts when requested) plus `source_silent` findings.
#[allow(clippy::too_many_lines)]
pub fn list_conflicts(tx: &Tx<'_>, filter: &ConflictFilter, now_ms: i64) -> Result<Value> {
    let rules = load_precedence(tx)?;
    let ci_rows: Vec<(String, Option<String>, Option<String>)> = {
        let mut st = tx.c.prepare(
            "SELECT uid, name, confirmed_name FROM ci WHERE state = 'active' ORDER BY uid",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    let state_filter = filter.state.as_deref().unwrap_or("open");
    let mut items = Vec::new();
    let mut attr_facet = BTreeSet::new();
    let mut type_facet = BTreeSet::new();
    let mut src_facet = BTreeSet::new();
    let mut total_open = 0usize;
    let mut total_muted = 0usize;

    for (uid, raw_name, cname) in ci_rows {
        let Some(res) = resolve_ci_with_rules(tx, &uid, &rules, now_ms)? else {
            continue;
        };
        let resolved_name = res
            .attributes
            .iter()
            .find(|a| a.name == "name")
            .and_then(|a| a.value.clone());
        let ci_name = cname
            .or(resolved_name)
            .or(raw_name)
            .unwrap_or_else(|| uid.clone());
        for a in res.attributes {
            let Some(c) = a.conflict else { continue };
            let is_muted = c.muted.is_some();
            if is_muted {
                total_muted += 1;
            } else {
                total_open += 1;
            }
            attr_facet.insert(a.name.clone());
            type_facet.insert(res.ci_type.clone());
            src_facet.insert(c.definitive_source.clone());
            for d in &c.differing {
                src_facet.insert(d.source.clone());
            }
            match state_filter {
                "open" if is_muted => continue,
                "muted" if !is_muted => continue,
                _ => {}
            }
            if let Some(af) = filter.attribute.as_deref().filter(|s| !s.is_empty())
                && a.name != af
            {
                continue;
            }
            if let Some(tf) = filter.ci_type.as_deref().filter(|s| !s.is_empty())
                && res.ci_type != tf
            {
                continue;
            }
            if let Some(sf) = filter.source.as_deref().filter(|s| !s.is_empty())
                && c.definitive_source != sf
                && !c
                    .differing
                    .iter()
                    .any(|d| d.source == sf || d.source_system == sf)
            {
                continue;
            }
            items.push(ConflictItem {
                uid: uid.clone(),
                ci_name: ci_name.clone(),
                ci_type: res.ci_type.clone(),
                protected: res.protected,
                attribute: a.name,
                definitive_source: c.definitive_source,
                definitive_value: c.definitive_value,
                differing: c.differing,
                muted: c.muted,
                open_macd: c.open_macd,
                oldest_seen: c.oldest_seen,
                age_secs: now_ms.saturating_sub(c.oldest_seen).max(0) / 1_000,
            });
        }
    }
    items.sort_by(|a, b| {
        b.age_secs
            .cmp(&a.age_secs)
            .then_with(|| a.ci_name.cmp(&b.ci_name))
            .then_with(|| a.attribute.cmp(&b.attribute))
    });
    let all_values: Vec<Value> = items
        .into_iter()
        .map(|it| serde_json::to_value(it).unwrap_or_else(|_| json!({})))
        .collect();
    let total = all_values.len();
    let cursor = filter.cursor.unwrap_or(0);
    let limit = filter.limit.unwrap_or(100).clamp(1, 500);
    let (page_items, next_cursor) = crate::queries::paginate_values(&all_values, cursor, limit);
    let silent = silent_findings(tx, now_ms)?;
    Ok(json!({
        "items": page_items,
        "next_cursor": next_cursor,
        "total": total,
        "total_open": total_open,
        "total_muted": total_muted,
        "mute_cap": MAX_CONFLICT_MUTES,
        "silent_findings": silent,
        "facets": {
            "attributes": attr_facet.into_iter().collect::<Vec<_>>(),
            "ci_types": type_facet.into_iter().collect::<Vec<_>>(),
            "sources": src_facet.into_iter().collect::<Vec<_>>(),
        }
    }))
}

/// Validates and replaces the full precedence table (Admin-only, cap 256).
#[allow(clippy::too_many_lines)]
pub fn replace_precedence(
    tx: &Tx<'_>,
    rules: &[PrecedenceRule],
    actor: &str,
    reason: &str,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    if rules.len() > MAX_PRECEDENCE_RULES {
        return Ok(Err((
            409,
            format!("precedence rule cap exceeded ({MAX_PRECEDENCE_RULES})"),
        )));
    }
    let mut seen_keys = BTreeSet::new();
    let mut cleaned = Vec::with_capacity(rules.len());
    for (idx, r) in rules.iter().enumerate() {
        let Some(spec) = catalog::spec(r.ci_type.trim(), r.attribute.trim()) else {
            return Ok(Err((
                422,
                format!("unknown catalog attribute `{}.{}`", r.ci_type, r.attribute),
            )));
        };
        if spec.cardinality == Cardinality::Set {
            return Ok(Err((
                422,
                format!(
                    "set attribute `{}.{}` never uses precedence",
                    spec.ci_type, spec.name
                ),
            )));
        }
        if spec.manual_only {
            return Ok(Err((
                422,
                format!(
                    "manual-only attribute `{}.{}` cannot have a precedence rule",
                    spec.ci_type, spec.name
                ),
            )));
        }
        let scope = match catalog::validate_scope(&r.scope) {
            Ok(s) => s,
            Err(e) => return Ok(Err((422, e))),
        };
        let key = (spec.ci_type, spec.name, scope.clone());
        if !seen_keys.insert(key) {
            return Ok(Err((
                422,
                format!(
                    "duplicate precedence rule for `{}.{}` scope `{scope}`",
                    spec.ci_type, spec.name
                ),
            )));
        }
        if r.sources.is_empty() {
            return Ok(Err((
                422,
                format!(
                    "precedence rule for `{}.{}` needs at least one source",
                    spec.ci_type, spec.name
                ),
            )));
        }
        let mut src_out = Vec::with_capacity(r.sources.len());
        let mut src_seen = BTreeSet::new();
        for s in &r.sources {
            let valid = match catalog::validate_source_spec(s) {
                Ok(v) => v,
                Err(e) => return Ok(Err((422, e))),
            };
            if !src_seen.insert(valid.clone()) {
                return Ok(Err((422, format!("duplicate source `{valid}` in rule"))));
            }
            src_out.push(valid);
        }
        let silent = r.silent.trim();
        if silent != "next" && silent != "hold" {
            return Ok(Err((422, "silent must be `next` or `hold`".into())));
        }
        if !(1..=365).contains(&r.hold_days) {
            return Ok(Err((422, "hold_days must be 1..=365".into())));
        }
        cleaned.push(PrecedenceRule {
            id: None,
            position: i64::try_from(idx).unwrap_or(i64::MAX),
            ci_type: spec.ci_type.into(),
            attribute: spec.name.into(),
            scope,
            sources: src_out,
            silent: silent.into(),
            hold_days: r.hold_days,
        });
    }
    if dry_run {
        return Ok(Ok(json!({ "dry_run": true, "rules": cleaned })));
    }
    tx.c.execute("DELETE FROM precedence", [])?;
    for r in &cleaned {
        let src_json = serde_json::to_string(&r.sources).unwrap_or_else(|_| "[]".into());
        tx.c.execute(
            "INSERT INTO precedence (position, ci_type, attribute, scope, sources, silent, hold_days, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                r.position,
                r.ci_type,
                r.attribute,
                r.scope,
                src_json,
                r.silent,
                r.hold_days,
                now_ms,
                actor
            ],
        )?;
    }
    identity::decide(
        tx,
        now_ms,
        "precedence",
        None,
        None,
        Some("manual"),
        actor,
        Some(&json!({ "count": cleaned.len(), "reason": reason }).to_string()),
    )?;
    let stored = load_precedence(tx)?;
    Ok(Ok(json!({ "dry_run": false, "rules": stored })))
}

/// Request body for `PUT /api/v1/cis/{uid}/attributes/{name}`.
#[derive(Debug, Default, Deserialize)]
pub struct AttrEditInput {
    /// Manual value (`Some(Some(v))` sets, `Some(None)` clears, `None` leaves unchanged).
    #[serde(default, deserialize_with = "double_option")]
    pub manual_value: Option<Option<String>>,
    /// Per-CI attribute pin (`Some(Some(src))` pins, `Some(None)` unpins, `None` leaves unchanged).
    #[serde(default, deserialize_with = "double_option")]
    pub pin_source: Option<Option<String>>,
    /// Toggle protection on this manual attribute (Admin-only).
    #[serde(default)]
    pub protected: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[allow(clippy::option_option)] // distinguishes omitted, explicit null, and string value in JSON
fn double_option<'de, D>(d: D) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(d)?))
}

fn check_pin_cap(
    tx: &Tx<'_>,
    uid: &str,
    adding_pin: bool,
    new_override_len: Option<usize>,
) -> Result<Option<String>> {
    let pin_count: usize = tx.c.query_row(
        "SELECT COUNT(*) FROM ci_attr_pin WHERE uid = ?1",
        [uid],
        |r| Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
    )?;
    let ov_count: usize = match new_override_len {
        Some(n) => n,
        None => tx.c.query_row(
            "SELECT COUNT(*) FROM ci_override WHERE uid = ?1",
            [uid],
            |r| Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
        )?,
    };
    let total = pin_count + usize::from(adding_pin) + ov_count;
    if total > MAX_PINS_PER_CI {
        return Ok(Some(format!(
            "pin and override cap exceeded ({MAX_PINS_PER_CI} per CI)"
        )));
    }
    Ok(None)
}

/// Edits a CI's manual attribute value, per-CI attribute pin, or `protected` state.
#[allow(clippy::too_many_lines)]
pub fn put_ci_attribute(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attr: &str,
    input: &AttrEditInput,
    is_admin: bool,
    actor: &str,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let ci_row: Option<(Option<String>, bool)> =
        tx.c.query_row(
            "SELECT category, protected FROM ci WHERE uid = ?1",
            [&uid],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()?;
    let Some((cat_opt, ci_protected)) = ci_row else {
        return Ok(Err((404, format!("no CI `{uid}`"))));
    };
    let ci_type = cat_opt
        .filter(|c| catalog::is_valid_ci_type(c))
        .unwrap_or_else(|| "device".into());
    let Some(spec) = catalog::spec(&ci_type, attr) else {
        return Ok(Err((
            422,
            format!("unknown attribute `{attr}` on CI type `{ci_type}`"),
        )));
    };
    let existing_manual_prot: bool =
        tx.c.query_row(
            "SELECT protected FROM ci_manual_attr WHERE uid = ?1 AND attribute = ?2",
            params![uid, attr],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )
        .optional()?
        .unwrap_or(false);

    if (spec.admin_only
        || input
            .protected
            .is_some_and(|p| p || p != existing_manual_prot)
        || ci_protected
        || existing_manual_prot)
        && !is_admin
    {
        return Ok(Err((
            403,
            "modifying protected CIs or protected attributes requires the admin role".into(),
        )));
    }

    // Special case: `device.protected` updates `ci.protected`.
    if spec.ci_type == "device" && spec.name == "protected" {
        let next_prot = match (&input.manual_value, input.protected) {
            (Some(Some(v)), _) => catalog::normalise_value(ValueType::Bool, v) == "true",
            (Some(None), _) => false,
            (None, Some(b)) => b,
            (None, None) => ci_protected,
        };
        if input.dry_run {
            return Ok(Ok(json!({
                "dry_run": true,
                "uid": uid,
                "attribute": attr,
                "protected": next_prot,
            })));
        }
        tx.c.execute(
            "UPDATE ci SET protected = ?2 WHERE uid = ?1",
            params![uid, i64::from(next_prot)],
        )?;
        let why = input.reason.as_deref().unwrap_or("");
        identity::decide(
            tx,
            now_ms,
            "protect",
            Some(&uid),
            None,
            Some("manual"),
            actor,
            Some(&json!({ "protected": next_prot, "reason": why }).to_string()),
        )?;
        return Ok(Ok(json!({
            "dry_run": false,
            "uid": uid,
            "attribute": attr,
            "protected": next_prot,
        })));
    }

    // Validate manual value change.
    if let Some(mv_opt) = &input.manual_value {
        if !spec.allow_manual {
            return Ok(Err((
                422,
                format!("attribute `{ci_type}.{attr}` does not allow manual values"),
            )));
        }
        if let Some(v) = mv_opt {
            let cleaned = wrendns_observation::clean_text(v, 255);
            if cleaned.is_empty() {
                return Ok(Err((422, "manual value must be non-empty".into())));
            }
            let exists: bool =
                tx.c.query_row(
                    "SELECT 1 FROM ci_manual_attr WHERE uid = ?1 AND attribute = ?2",
                    params![uid, attr],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if !exists {
                let count: usize = tx.c.query_row(
                    "SELECT COUNT(*) FROM ci_manual_attr WHERE uid = ?1",
                    [&uid],
                    |r| Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
                )?;
                if count >= MAX_MANUAL_PER_CI {
                    return Ok(Err((
                        409,
                        format!("manual attribute cap exceeded ({MAX_MANUAL_PER_CI} per CI)"),
                    )));
                }
            }
        }
    }

    // Validate pin change.
    let validated_pin = if let Some(pin_opt) = &input.pin_source {
        if spec.cardinality == Cardinality::Set {
            return Ok(Err((
                422,
                format!("set attribute `{ci_type}.{attr}` cannot be pinned"),
            )));
        }
        match pin_opt {
            Some(s) => {
                let valid = match catalog::validate_source_spec(s) {
                    Ok(v) => v,
                    Err(e) => return Ok(Err((422, e))),
                };
                let exists: bool =
                    tx.c.query_row(
                        "SELECT 1 FROM ci_attr_pin WHERE uid = ?1 AND attribute = ?2",
                        params![uid, attr],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if !exists && let Some(err) = check_pin_cap(tx, &uid, true, None)? {
                    return Ok(Err((409, err)));
                }
                Some(Some(valid))
            }
            None => Some(None),
        }
    } else {
        None
    };

    if input.dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "uid": uid,
            "attribute": attr,
            "manual_value": input.manual_value,
            "pin_source": validated_pin,
            "protected": input.protected,
        })));
    }

    let old_merged: Option<String> = if input.manual_value.is_some() {
        resolve_ci(tx, &uid, now_ms)?
            .and_then(|r| r.attributes.into_iter().find(|a| a.name == attr))
            .and_then(|a| a.value)
    } else {
        None
    };

    if let Some(mv_opt) = &input.manual_value {
        match mv_opt {
            Some(v) => {
                let cleaned = wrendns_observation::clean_text(v, 255);
                let prot = input.protected.unwrap_or(existing_manual_prot);
                tx.c.execute(
                    "INSERT INTO ci_manual_attr (uid, attribute, value, protected, updated_at, updated_by)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(uid, attribute) DO UPDATE SET
                       value = excluded.value, protected = excluded.protected,
                       updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                    params![uid, attr, cleaned, i64::from(prot), now_ms, actor],
                )?;
            }
            None => {
                tx.c.execute(
                    "DELETE FROM ci_manual_attr WHERE uid = ?1 AND attribute = ?2",
                    params![uid, attr],
                )?;
            }
        }
    } else if let Some(prot) = input.protected {
        tx.c.execute(
            "UPDATE ci_manual_attr SET protected = ?3, updated_at = ?4, updated_by = ?5
             WHERE uid = ?1 AND attribute = ?2",
            params![uid, attr, i64::from(prot), now_ms, actor],
        )?;
    }

    if let Some(pin_opt) = validated_pin {
        match pin_opt {
            Some(src) => {
                tx.c.execute(
                    "INSERT INTO ci_attr_pin (uid, attribute, source, accepted_values, updated_at, updated_by)
                     VALUES (?1, ?2, ?3, '[]', ?4, ?5)
                     ON CONFLICT(uid, attribute) DO UPDATE SET
                       source = excluded.source, accepted_values = '[]',
                       updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                    params![uid, attr, src, now_ms, actor],
                )?;
            }
            None => {
                tx.c.execute(
                    "DELETE FROM ci_attr_pin WHERE uid = ?1 AND attribute = ?2",
                    params![uid, attr],
                )?;
            }
        }
    }

    let why = input.reason.as_deref().unwrap_or("");
    identity::decide(
        tx,
        now_ms,
        "attr_edit",
        Some(&uid),
        None,
        Some("manual"),
        actor,
        Some(
            &json!({
                "attribute": attr,
                "manual_value": input.manual_value,
                "pin_source": input.pin_source,
                "protected": input.protected,
                "reason": why,
            })
            .to_string(),
        ),
    )?;
    let resolved = resolve_ci(tx, &uid, now_ms)?;
    if input.manual_value.is_some() {
        let new_merged = resolved
            .as_ref()
            .and_then(|r| r.attributes.iter().find(|a| a.name == attr))
            .and_then(|a| a.value.as_deref());
        // REQ: DSC-905 - record merged-value history when a manual edit changes the merged value.
        crate::macd::record_manual_history(
            tx,
            &uid,
            &ci_type,
            attr,
            old_merged.as_deref(),
            new_merged,
            now_ms,
        )?;
    }
    Ok(Ok(
        json!({ "dry_run": false, "uid": uid, "resolution": resolved }),
    ))
}

/// Replaces the per-CI source override list (Step 2 of the five-step order).
#[allow(clippy::too_many_arguments)]
pub fn put_ci_override(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    sources: &[String],
    is_admin: bool,
    actor: &str,
    reason: &str,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let ci_protected: Option<bool> =
        tx.c.query_row("SELECT protected FROM ci WHERE uid = ?1", [&uid], |r| {
            Ok(r.get::<_, i64>(0)? != 0)
        })
        .optional()?;
    let Some(ci_protected) = ci_protected else {
        return Ok(Err((404, format!("no CI `{uid}`"))));
    };
    if ci_protected && !is_admin {
        return Ok(Err((
            403,
            "modifying override order on a protected CI requires the admin role".into(),
        )));
    }
    let mut cleaned = Vec::with_capacity(sources.len());
    let mut seen = BTreeSet::new();
    for s in sources {
        let v = match catalog::validate_source_spec(s) {
            Ok(v) => v,
            Err(e) => return Ok(Err((422, e))),
        };
        if !seen.insert(v.clone()) {
            return Ok(Err((
                422,
                format!("duplicate source `{v}` in override list"),
            )));
        }
        cleaned.push(v);
    }
    if let Some(err) = check_pin_cap(tx, &uid, false, Some(cleaned.len()))? {
        return Ok(Err((409, err)));
    }
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "uid": uid,
            "override_sources": cleaned,
        })));
    }
    tx.c.execute("DELETE FROM ci_override WHERE uid = ?1", [&uid])?;
    for (idx, src) in cleaned.iter().enumerate() {
        tx.c.execute(
            "INSERT INTO ci_override (uid, position, source, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                uid,
                i64::try_from(idx).unwrap_or(i64::MAX),
                src,
                now_ms,
                actor
            ],
        )?;
    }
    identity::decide(
        tx,
        now_ms,
        "ci_override",
        Some(&uid),
        None,
        Some("manual"),
        actor,
        Some(&json!({ "sources": cleaned, "reason": reason }).to_string()),
    )?;
    let resolved = resolve_ci(tx, &uid, now_ms)?;
    Ok(Ok(
        json!({ "dry_run": false, "uid": uid, "resolution": resolved }),
    ))
}

/// Resolves a conflict by pinning `source` for `(uid, attr)` and recording currently differing
/// normalised values in `accepted_values` so the conflict clears without using a mute slot.
#[allow(clippy::too_many_arguments)]
pub fn accept_conflict(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attr: &str,
    source: &str,
    is_admin: bool,
    actor: &str,
    reason: &str,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    let valid_src = match catalog::validate_source_spec(source) {
        Ok(v) => v,
        Err(e) => return Ok(Err((422, e))),
    };
    let Some(res) = resolve_ci(tx, uid_or_alias, now_ms)? else {
        return Ok(Err((404, format!("no CI `{uid_or_alias}`"))));
    };
    if res.protected && !is_admin {
        return Ok(Err((
            403,
            "resolving conflicts on a protected CI requires the admin role".into(),
        )));
    }
    let Some(a) = res.attributes.iter().find(|x| x.name == attr) else {
        return Ok(Err((422, format!("unknown attribute `{attr}`"))));
    };
    if a.cardinality == Cardinality::Set {
        return Ok(Err((422, "set attributes never conflict".into())));
    }
    if a.attr_protected && !is_admin {
        return Ok(Err((
            403,
            "resolving a protected attribute requires the admin role".into(),
        )));
    }
    let exists: bool =
        tx.c.query_row(
            "SELECT 1 FROM ci_attr_pin WHERE uid = ?1 AND attribute = ?2",
            params![res.uid, attr],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !exists && let Some(err) = check_pin_cap(tx, &res.uid, true, None)? {
        return Ok(Err((409, err)));
    }
    let mut accepted = BTreeSet::new();
    if let Some(c) = &a.conflict {
        accepted.insert(catalog::normalise_value(a.value_type, &c.definitive_value));
        for d in &c.differing {
            accepted.insert(d.norm.clone());
        }
    }
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "action": "accept",
            "uid": res.uid,
            "attribute": attr,
            "source": valid_src,
            "accepted_values": accepted.into_iter().collect::<Vec<_>>(),
        })));
    }
    let acc_json = serde_json::to_string(&accepted.into_iter().collect::<Vec<_>>())
        .unwrap_or_else(|_| "[]".into());
    tx.c.execute(
        "INSERT INTO ci_attr_pin (uid, attribute, source, accepted_values, updated_at, updated_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(uid, attribute) DO UPDATE SET
           source = excluded.source, accepted_values = excluded.accepted_values,
           updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        params![res.uid, attr, valid_src, acc_json, now_ms, actor],
    )?;
    tx.c.execute(
        "DELETE FROM conflict_mute WHERE uid = ?1 AND attribute = ?2",
        params![res.uid, attr],
    )?;
    identity::decide(
        tx,
        now_ms,
        "conflict_accept",
        Some(&res.uid),
        None,
        Some("manual"),
        actor,
        Some(&json!({ "attribute": attr, "source": valid_src, "reason": reason }).to_string()),
    )?;
    Ok(Ok(json!({
        "dry_run": false,
        "uid": res.uid,
        "attribute": attr,
        "pinned_source": valid_src,
    })))
}

/// Mutes a conflict ("Keep"), with optional expiry (`expires_at` Unix ms) and 1,024 cap.
#[allow(clippy::too_many_arguments)]
pub fn keep_conflict(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attr: &str,
    expires_at: Option<i64>,
    reason: &str,
    evict_oldest: bool,
    actor: &str,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    let Some(res) = resolve_ci(tx, uid_or_alias, now_ms)? else {
        return Ok(Err((404, format!("no CI `{uid_or_alias}`"))));
    };
    let Some(a) = res.attributes.iter().find(|x| x.name == attr) else {
        return Ok(Err((422, format!("unknown attribute `{attr}`"))));
    };
    if a.cardinality == Cardinality::Set {
        return Ok(Err((422, "set attributes never conflict".into())));
    }
    if let Some(exp) = expires_at
        && exp <= now_ms
    {
        return Ok(Err((422, "expires_at must be in the future".into())));
    }
    let existing: bool =
        tx.c.query_row(
            "SELECT 1 FROM conflict_mute WHERE uid = ?1 AND attribute = ?2",
            params![res.uid, attr],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    let active_mutes: usize = tx.c.query_row(
        "SELECT COUNT(*) FROM conflict_mute WHERE expires_at IS NULL OR expires_at > ?1",
        [now_ms],
        |r| Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
    )?;
    if !existing && active_mutes >= MAX_CONFLICT_MUTES && !evict_oldest {
        return Ok(Err((
            409,
            format!("conflict mute cap exceeded ({MAX_CONFLICT_MUTES})"),
        )));
    }
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "action": "keep",
            "uid": res.uid,
            "attribute": attr,
            "expires_at": expires_at,
            "would_evict_oldest": !existing && active_mutes >= MAX_CONFLICT_MUTES && evict_oldest,
        })));
    }
    tx.c.execute(
        "DELETE FROM conflict_mute WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        [now_ms],
    )?;
    let mut evicted = 0usize;
    if !existing {
        let count: usize =
            tx.c.query_row("SELECT COUNT(*) FROM conflict_mute", [], |r| {
                Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0))
            })?;
        if count >= MAX_CONFLICT_MUTES {
            evicted = tx.c.execute(
                "DELETE FROM conflict_mute WHERE id IN (
                    SELECT id FROM conflict_mute ORDER BY created_at ASC, id ASC LIMIT ?1
                )",
                [i64::try_from(count + 1 - MAX_CONFLICT_MUTES).unwrap_or(1)],
            )?;
        }
    }
    let def_val = a.value.clone().unwrap_or_default();
    tx.c.execute(
        "INSERT INTO conflict_mute (uid, attribute, definitive_value, reason, created_at, created_by, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(uid, attribute) DO UPDATE SET
           definitive_value = excluded.definitive_value, reason = excluded.reason,
           created_at = excluded.created_at, created_by = excluded.created_by,
           expires_at = excluded.expires_at",
        params![res.uid, attr, def_val, reason, now_ms, actor, expires_at],
    )?;
    identity::decide(
        tx,
        now_ms,
        "conflict_keep",
        Some(&res.uid),
        None,
        Some("manual"),
        actor,
        Some(&json!({ "attribute": attr, "expires_at": expires_at, "reason": reason, "evicted": evicted }).to_string()),
    )?;
    Ok(Ok(json!({
        "dry_run": false,
        "uid": res.uid,
        "attribute": attr,
        "muted": true,
        "expires_at": expires_at,
        "evicted": evicted,
    })))
}

/// Removes an active conflict mute.
pub fn unmute_conflict(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attr: &str,
    actor: &str,
    now_ms: i64,
) -> Result<Value> {
    let uid = identity::resolve(tx, uid_or_alias)?;
    let n = tx.c.execute(
        "DELETE FROM conflict_mute WHERE uid = ?1 AND attribute = ?2",
        params![uid, attr],
    )?;
    if n > 0 {
        identity::decide(
            tx,
            now_ms,
            "conflict_unmute",
            Some(&uid),
            None,
            Some("manual"),
            actor,
            Some(&json!({ "attribute": attr }).to_string()),
        )?;
    }
    Ok(json!({ "uid": uid, "attribute": attr, "removed": n > 0 }))
}

/// Records a conflict-raised MACD change request (staged until T31.15 builds the full MACD queue).
#[allow(clippy::too_many_arguments)]
pub fn raise_conflict_macd(
    tx: &Tx<'_>,
    uid_or_alias: &str,
    attr: &str,
    to_value: Option<&str>,
    source: &str,
    reason: &str,
    actor: &str,
    dry_run: bool,
    now_ms: i64,
) -> Result<ApiResult<Value>> {
    let Some(res) = resolve_ci(tx, uid_or_alias, now_ms)? else {
        return Ok(Err((404, format!("no CI `{uid_or_alias}`"))));
    };
    let Some(a) = res.attributes.iter().find(|x| x.name == attr) else {
        return Ok(Err((422, format!("unknown attribute `{attr}`"))));
    };
    if a.cardinality == Cardinality::Set {
        return Ok(Err((422, "set attributes never conflict".into())));
    }
    if dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "action": "macd",
            "uid": res.uid,
            "attribute": attr,
            "from_value": a.value,
            "to_value": to_value,
            "source": source,
        })));
    }
    let (id, is_existing) = crate::macd::insert_conflict_macd(
        tx,
        &res.uid,
        attr,
        a.value.as_deref(),
        to_value,
        source,
        reason,
        actor,
        now_ms,
    )?;
    Ok(Ok(json!({
        "dry_run": false,
        "id": id,
        "uid": res.uid,
        "attribute": attr,
        "state": "requested",
        "existing": is_existing,
    })))
}
