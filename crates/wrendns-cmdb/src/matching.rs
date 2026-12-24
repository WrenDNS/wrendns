// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-921 (T31.12; ADR-1118 point 6; design `docs/design/cmdb-companion.md`
//! sections 3.1, 4.2, 4.3, and 5.1 to 5.9) - the matching engine.
//!
//! Matching evaluates an [`IdentityEvidence`] value that holds **no address field**, over a fixed
//! set of lookups on the crosswalk, identity-serial, stack, MAC, and FQDN indexes. Addresses are
//! never read here and never used as an identity key (section 5.9).
//!
//! Order of evaluation:
//! - Pre-step: `wren_app` links only through its matching `wrendns_registry` device ID, never
//!   mints a CI, never enters the CI MAC set or identity index, and flags claimed conflicts.
//! - Pre-step: `unlinked` / `muted` crosswalk rows and rejections are honoured.
//! - Step 1: crosswalk hit (global; non-authoritative hits re-checked against identity).
//! - Step 2: identity-bearing serial, `stack_id`, or stack member-serial intersection fallback.
//! - Step 3: MAC strength (`|O ∩ C| / |O|`), excluding shared MACs, scoped by location with the
//!   globally-administered move rule.
//! - Step 4: FQDN equal (proposes a review item; never links).
//! - Step 5: name + location candidates (returned to [`crate::review`] to check shared address
//!   for reviewer display only; never links).
//! - Fallback: a record with a key mints a CI; a keyless record goes to the review queue.
//!
//! Every match step is gated by [`class_compat`] (section 5.6) and followed by quarantine checks
//! (section 5.7).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, params};
use wrendns_observation::{Mac, Observation, Serial, SerialRank, SerialRole, StableKey};

use crate::identity::{self, category_str};
use crate::store::{Result, Tx};

/// Configurable matching and review queue thresholds (design sections 5.4, 5.8, and 6.1).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MatchingSettings {
    /// Minimum MAC intersection ratio to link (`0.3..=0.9`, default `0.5`).
    pub link_strength: f64,
    /// Minimum MAC intersection ratio to send to review (`0.05..link_strength`, default `0.2`).
    pub review_strength: f64,
    /// Maximum open review items before overflow counting (`200..=20_000`, default `2_000`).
    pub review_cap: i64,
    /// Observation window size in minutes (`15..=1_440`, default `60`).
    pub window_minutes: i64,
}

impl Default for MatchingSettings {
    fn default() -> Self {
        Self {
            link_strength: 0.5,
            review_strength: 0.2,
            review_cap: 2_000,
            window_minutes: 60,
        }
    }
}

impl MatchingSettings {
    /// Loads thresholds from `meta["settings.*"]`, falling back to defaults.
    pub fn load(tx: &Tx<'_>) -> Result<Self> {
        let mut s = Self::default();
        if let Some(v) = tx
            .meta("settings.link_strength")?
            .and_then(|v| v.parse().ok())
        {
            s.link_strength = v;
        }
        if let Some(v) = tx
            .meta("settings.review_strength")?
            .and_then(|v| v.parse().ok())
        {
            s.review_strength = v;
        }
        if let Some(v) = tx.meta("settings.review_cap")?.and_then(|v| v.parse().ok()) {
            s.review_cap = v;
        }
        if let Some(v) = tx
            .meta("settings.window_minutes")?
            .and_then(|v| v.parse().ok())
        {
            s.window_minutes = v;
        }
        Ok(s)
    }

    /// Validates bounds before saving.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(0.3..=0.9).contains(&self.link_strength) || !self.link_strength.is_finite() {
            return Err("link_strength must be between 0.3 and 0.9".into());
        }
        if !(0.05..self.link_strength).contains(&self.review_strength)
            || !self.review_strength.is_finite()
        {
            return Err("review_strength must be at least 0.05 and less than link_strength".into());
        }
        if !(200..=20_000).contains(&self.review_cap) {
            return Err("review_cap must be between 200 and 20,000".into());
        }
        if !(15..=1_440).contains(&self.window_minutes) {
            return Err("window_minutes must be between 15 and 1,440".into());
        }
        Ok(())
    }

    /// Saves validated thresholds to `meta["settings.*"]`.
    pub fn save(&self, tx: &Tx<'_>) -> Result<()> {
        tx.set_meta("settings.link_strength", &self.link_strength.to_string())?;
        tx.set_meta(
            "settings.review_strength",
            &self.review_strength.to_string(),
        )?;
        tx.set_meta("settings.review_cap", &self.review_cap.to_string())?;
        tx.set_meta("settings.window_minutes", &self.window_minutes.to_string())?;
        Ok(())
    }
}

/// REQ: DSC-920 (design section 5.9) - the matching input type. It holds **no address field**.
#[derive(Debug, Clone)]
pub struct IdentityEvidence {
    pub serials: Vec<Serial>,
    pub stack_id: Option<String>,
    pub macs: Vec<Mac>,
    pub stable_keys: Vec<StableKey>,
    pub fqdn: Option<String>,
    pub name: Option<String>,
    pub location: Option<String>,
}

impl IdentityEvidence {
    /// Extracts only identity evidence from an observation (addresses are intentionally omitted).
    pub fn from_observation(obs: &Observation, raise_identity_serials: bool) -> Self {
        let serials = obs
            .serials
            .iter()
            .cloned()
            .map(|mut s| {
                if obs.source_system.is_wren_app() {
                    s.rank = SerialRank::Asset;
                } else if raise_identity_serials
                    && s.role != SerialRole::Member
                    && s.role != SerialRole::Module
                {
                    s.rank = SerialRank::Identity;
                }
                s
            })
            .collect();
        Self {
            serials,
            stack_id: if obs.source_system.is_wren_app() {
                None
            } else {
                obs.stack_id.clone()
            },
            macs: obs.macs.clone(),
            stable_keys: if obs.source_system.is_wren_app() {
                Vec::new()
            } else {
                obs.stable_keys.clone()
            },
            fqdn: if obs.source_system.is_wren_app() {
                None
            } else {
                obs.fqdn.clone()
            },
            name: obs.name.clone(),
            location: obs.location.clone(),
        }
    }

    /// Whether this record carries a non-address identity key (design section 5.1, last row).
    pub fn has_key(&self) -> bool {
        !self.macs.is_empty()
            || !self.serials.is_empty()
            || self.stack_id.is_some()
            || !self.stable_keys.is_empty()
    }

    /// Identity-bearing serial values (uppercase alphanumeric, already normalised).
    pub fn identity_serials(&self) -> Vec<String> {
        self.serials
            .iter()
            .filter(|s| s.rank == SerialRank::Identity)
            .map(|s| s.value.clone())
            .collect()
    }

    /// Asset-bearing serial values.
    pub fn asset_serials(&self) -> Vec<String> {
        self.serials
            .iter()
            .filter(|s| s.rank == SerialRank::Asset)
            .map(|s| s.value.clone())
            .collect()
    }

    /// Stack-member serial values (`role == SerialRole::Member`).
    pub fn member_serials(&self) -> Vec<String> {
        self.serials
            .iter()
            .filter(|s| s.role == SerialRole::Member)
            .map(|s| s.value.clone())
            .collect()
    }
}

/// Non-address metadata needed alongside [`IdentityEvidence`] to evaluate matching and quarantine.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct RecordCtx<'a> {
    pub source_system: &'a str,
    pub source_instance: &'a str,
    pub source_record_id: &'a str,
    pub site_id: &'a str,
    pub body_key: &'a str,
    pub observed_at: i64,
    pub window: i64,
    pub is_gone: bool,
    pub is_full: bool,
    pub is_wren_app: bool,
    pub authoritative: bool,
    pub category: Option<&'a str>,
    pub class: Option<&'a str>,
    pub manufacturer: Option<&'a str>,
    pub model: Option<&'a str>,
    pub now_ms: i64,
}

impl<'a> RecordCtx<'a> {
    /// Builds context from an observation and its resolved authority flag.
    pub fn from_obs(
        obs: &'a Observation,
        body_key: &'a str,
        site_id: &'a str,
        authoritative: bool,
        now_ms: i64,
    ) -> Self {
        Self {
            source_system: obs.source_system.as_str(),
            source_instance: &obs.source_instance,
            source_record_id: &obs.source_record_id,
            site_id,
            body_key,
            observed_at: obs.observed_at,
            window: obs.window,
            is_gone: obs.kind == wrendns_observation::Kind::Gone,
            is_full: obs.kind == wrendns_observation::Kind::Full,
            is_wren_app: obs.source_system.is_wren_app(),
            authoritative,
            category: obs.ci_category.map(category_str),
            class: obs.ci_class.as_deref(),
            manufacturer: obs.manufacturer.as_deref(),
            model: obs.model.as_deref(),
            now_ms,
        }
    }
}

/// Class compatibility outcome (design section 5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compat {
    Yes,
    Review,
    No,
}

/// Canonical class name for the compatibility matrix.
pub fn normalise_class(class: Option<&str>) -> &'static str {
    match class.map(str::to_ascii_lowercase).as_deref() {
        Some("computer" | "laptop" | "desktop" | "workstation") => "computer",
        Some("phone" | "mobile") => "phone",
        Some("tablet") => "tablet",
        Some("tv") => "tv",
        Some("iot") => "iot",
        Some("camera") => "camera",
        Some("printer") => "printer",
        Some("server") => "server",
        Some("hypervisor_host" | "hypervisor") => "hypervisor_host",
        Some("virtual_machine" | "vm") => "virtual_machine",
        Some("workload" | "container") => "workload",
        Some("network" | "router" | "switch" | "ap" | "access_point" | "firewall" | "gateway") => {
            "network"
        }
        Some("interface" | "nic" | "port") => "interface",
        Some("node") => "node",
        Some("service") => "service",
        Some("upstream") => "upstream",
        _ => "unknown",
    }
}

fn is_personal_or_iot(c: &str) -> bool {
    matches!(
        c,
        "computer" | "phone" | "tablet" | "tv" | "iot" | "camera" | "printer"
    )
}

/// REQ: DSC-920 (design section 5.6) - gates every matching step.
pub fn class_compat(
    ci_cat: Option<&str>,
    ci_class: Option<&str>,
    rec_cat: Option<&str>,
    rec_class: Option<&str>,
) -> Compat {
    if let (Some(a), Some(b)) = (ci_cat, rec_cat)
        && a != b
    {
        return Compat::No;
    }
    if let Some(cat) = ci_cat.or(rec_cat)
        && cat != "device"
    {
        return Compat::Yes;
    }
    let a = normalise_class(ci_class);
    let b = normalise_class(rec_class);
    if a == "unknown" || b == "unknown" || a == b {
        return Compat::Yes;
    }
    if is_personal_or_iot(a) && is_personal_or_iot(b) {
        return Compat::Review;
    }
    match (a, b) {
        (x, "server") | ("server", x) if is_personal_or_iot(x) => Compat::Review,
        ("server", "hypervisor_host" | "network") | ("hypervisor_host" | "network", "server") => {
            Compat::Review
        }
        _ => Compat::No,
    }
}

/// MAC strength band (design section 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacBand {
    Link,
    Review,
    None,
}

/// REQ: DSC-920 (`dsc_920_mac_strength_table`, design section 5.4) - pure strength classifier:
/// `s = n / |O|`; link when `s >= link_strength && n >= min(|O|, 2)`; review when
/// `review_strength <= s < link_strength` or `n == 1 && |O| >= 2` (and `s >= review_strength`);
/// none when `s < review_strength`.
#[allow(clippy::cast_precision_loss)]
pub fn evaluate_mac_strength(n: usize, o_len: usize, cfg: &MatchingSettings) -> MacBand {
    if o_len == 0 || n == 0 {
        return MacBand::None;
    }
    let s = n as f64 / o_len as f64;
    if s < cfg.review_strength {
        return MacBand::None;
    }
    if s >= cfg.link_strength && n >= o_len.min(2) {
        MacBand::Link
    } else {
        MacBand::Review
    }
}

/// Normalises a manufacturer or model name for quarantine comparison (section 5.7).
pub fn normalise_label(s: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts.join(" ")
}

/// A review notice raised during matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReview {
    pub reason: &'static str,
    pub candidates: Vec<String>,
    pub detail: String,
    pub location: Option<String>,
}

/// A quarantine conflict detected after matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineConflict {
    pub uid: String,
    pub conflict_kind: &'static str,
    pub existing_value: String,
    pub incoming_value: String,
    pub detail: String,
}

/// Result of running [`match_observation`] for one observation.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct MatchOutcome {
    /// The CI the record is linked to (or held under, if `quarantine.is_some()`).
    pub uid: Option<String>,
    /// True if a brand-new CI was minted on this call.
    pub minted: bool,
    /// True if the record is intentionally unlinked/muted or refused.
    pub unlinked: bool,
    /// Review items to open (never replaces a link unless `uid.is_none()`).
    pub reviews: Vec<PendingReview>,
    /// Candidate CIs matching by name + location for Step 5 address check in `review.rs`.
    pub name_candidates: Vec<String>,
    /// Resolved location (slug) after location crosswalk lookup.
    pub location: Option<String>,
    /// Whether this observation should enter the keyless review queue (or address group).
    pub keyless_review: bool,
    /// Quarantine conflict detected after a match; record is held and not indexed.
    pub quarantine: Option<QuarantineConflict>,
    /// True when the record linked cleanly and its previously open review items may withdraw.
    pub withdraw_reviews: bool,
    /// True when this was a `wren_app` observation (handled outside Steps 1–5).
    pub is_wren_app: bool,
}

/// Resolves `(location, confidence)` from `site_xwalk` + observation's stamped location.
fn resolve_location(
    tx: &Tx<'_>,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
) -> Result<(Option<String>, i64)> {
    let from_xwalk: Option<(String, i64)> =
        tx.c.query_row(
            "SELECT location, confidence FROM site_xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
            params![ctx.source_system, ctx.source_instance, ctx.site_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((loc, conf)) = from_xwalk {
        return Ok((Some(loc), conf));
    }
    if let Some(loc) = &ev.location {
        return Ok((Some(loc.clone()), 100));
    }
    Ok((None, 0))
}

type CiMeta = (Option<String>, Option<String>, Option<String>, String);

fn ci_meta(tx: &Tx<'_>, uid: &str) -> Result<Option<CiMeta>> {
    Ok(tx
        .c
        .query_row(
            "SELECT category, class, location, state FROM ci WHERE uid = ?1",
            [uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?)
}

fn is_rejected(tx: &Tx<'_>, ctx: &RecordCtx<'_>, uid: &str) -> Result<bool> {
    Ok(tx
        .c
        .query_row(
            "SELECT 1 FROM ci_reject
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND (uid = ?4 OR uid = '*') LIMIT 1",
            params![
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id,
                uid
            ],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

fn is_wildcard_rejected(tx: &Tx<'_>, ctx: &RecordCtx<'_>) -> Result<bool> {
    Ok(tx
        .c
        .query_row(
            "SELECT 1 FROM ci_reject
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND uid = '*' LIMIT 1",
            params![ctx.source_system, ctx.source_instance, ctx.source_record_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

fn is_shared_mac(tx: &Tx<'_>, mac: &str, window: i64) -> Result<bool> {
    let flagged: bool =
        tx.c.query_row("SELECT 1 FROM shared_mac WHERE mac = ?1", [mac], |_| {
            Ok(true)
        })
        .optional()?
        .unwrap_or(false);
    if flagged {
        return Ok(true);
    }
    let cnt: i64 = tx.c.query_row(
        "SELECT COUNT(DISTINCT uid) FROM window_mac WHERE window = ?1 AND mac = ?2",
        params![window, mac],
        |r| r.get(0),
    )?;
    Ok(cnt >= 2)
}

fn ci_seen_in_location_window(tx: &Tx<'_>, uid: &str, location: &str, window: i64) -> Result<bool> {
    Ok(tx
        .c
        .query_row(
            "SELECT 1 FROM window_mac WHERE window = ?1 AND uid = ?2 AND location = ?3 LIMIT 1",
            params![window, uid, location],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

fn candidates_by_ident(tx: &Tx<'_>, kind: &str, value: &str) -> Result<Vec<String>> {
    let mut st = tx.c.prepare_cached(
        "SELECT DISTINCT i.uid FROM ci_ident i
         JOIN ci c ON c.uid = i.uid
         WHERE i.kind = ?1 AND i.value = ?2 AND c.state = 'active'
         ORDER BY i.uid",
    )?;
    let rows = st.query_map(params![kind, value], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn detect_quarantine(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
) -> Result<Option<QuarantineConflict>> {
    let id_serials = ev.identity_serials();
    // Existing identity serials from other active non-held rows (or migrated/seeded ci_ident).
    if !id_serials.is_empty() {
        let existing = other_identity_serials(tx, uid, ctx)?;
        if !existing.is_empty() && !id_serials.iter().any(|s| existing.contains(s)) {
            let ex = existing.into_iter().next().unwrap_or_default();
            let inc = id_serials[0].clone();
            return Ok(Some(QuarantineConflict {
                uid: uid.to_owned(),
                conflict_kind: "serial",
                existing_value: ex.clone(),
                incoming_value: inc.clone(),
                detail: format!("Identity serial differs: existing {ex}, incoming {inc}"),
            }));
        }
    }
    let ci_class: Option<String> =
        tx.c.query_row("SELECT class FROM ci WHERE uid = ?1", [uid], |r| r.get(0))
            .optional()?
            .flatten();
    let eff_class = normalise_class(ci_class.as_deref().or(ctx.class));
    if let Some(inc_mfr) = ctx
        .manufacturer
        .map(normalise_label)
        .filter(|s| !s.is_empty())
        && let Some(ex_mfr) = other_ci_attr(tx, uid, ctx, "manufacturer")?
        && ex_mfr != inc_mfr
    {
        return Ok(Some(QuarantineConflict {
            uid: uid.to_owned(),
            conflict_kind: "manufacturer",
            existing_value: ex_mfr.clone(),
            incoming_value: inc_mfr.clone(),
            detail: format!("Manufacturer differs: existing {ex_mfr}, incoming {inc_mfr}"),
        }));
    }
    if matches!(eff_class, "network" | "server" | "hypervisor_host")
        && let Some(inc_model) = ctx.model.map(normalise_label).filter(|s| !s.is_empty())
        && let Some(ex_model) = other_ci_attr(tx, uid, ctx, "model")?
        && ex_model != inc_model
    {
        return Ok(Some(QuarantineConflict {
            uid: uid.to_owned(),
            conflict_kind: "model",
            existing_value: ex_model.clone(),
            incoming_value: inc_model.clone(),
            detail: format!("Model differs: existing {ex_model}, incoming {inc_model}"),
        }));
    }
    Ok(None)
}

fn other_identity_serials(tx: &Tx<'_>, uid: &str, ctx: &RecordCtx<'_>) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    // Read from other active non-held non-wren_app records linked to uid.
    let mut st = tx.c.prepare_cached(
        "SELECT s.body FROM xwalk x
         JOIN source_record s ON s.source_system = x.source_system
           AND s.source_instance = x.source_instance
           AND s.source_record_id = x.source_record_id
         WHERE x.uid = ?1 AND x.state = 'active' AND x.source_system <> 'wren_app'
           AND NOT (x.source_system = ?2 AND x.source_instance = ?3 AND x.source_record_id = ?4)
           AND s.body IS NOT NULL",
    )?;
    let bodies: Vec<String> = st
        .query_map(
            params![
                uid,
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id
            ],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    for key in bodies {
        if let Some((obs, _)) = crate::ingest::read_body(tx, &key)? {
            let raise = identity::effective_identity_serials(tx, &obs)?;
            for s in obs.serials {
                if s.rank == SerialRank::Identity
                    || (raise && s.role != SerialRole::Member && s.role != SerialRole::Module)
                {
                    out.insert(s.value);
                }
            }
        }
    }
    // Also honour migrated/manual identity serials present only in `ci_ident` when no other body
    // exists yet.
    if out.is_empty() {
        let mut st = tx.c.prepare_cached(
            "SELECT value FROM ci_ident WHERE uid = ?1 AND kind = 'serial' ORDER BY value",
        )?;
        for s in st.query_map([uid], |r| r.get::<_, String>(0))? {
            out.insert(s?);
        }
    }
    Ok(out)
}

fn other_ci_attr(
    tx: &Tx<'_>,
    uid: &str,
    ctx: &RecordCtx<'_>,
    field: &str,
) -> Result<Option<String>> {
    let mut st = tx.c.prepare_cached(
        "SELECT s.body FROM xwalk x
         JOIN source_record s ON s.source_system = x.source_system
           AND s.source_instance = x.source_instance
           AND s.source_record_id = x.source_record_id
         WHERE x.uid = ?1 AND x.state = 'active' AND x.source_system <> 'wren_app'
           AND NOT (x.source_system = ?2 AND x.source_instance = ?3 AND x.source_record_id = ?4)
           AND s.body IS NOT NULL
         ORDER BY x.authoritative DESC, x.first_seen ASC, x.source_system ASC, x.source_instance ASC, x.source_record_id ASC",
    )?;
    let bodies: Vec<String> = st
        .query_map(
            params![
                uid,
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id
            ],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?;
    for key in bodies {
        if let Some((obs, _)) = crate::ingest::read_body(tx, &key)? {
            let val = match field {
                "manufacturer" => obs.manufacturer.as_deref(),
                "model" => obs.model.as_deref(),
                _ => None,
            };
            if let Some(v) = val.map(normalise_label).filter(|s| !s.is_empty()) {
                return Ok(Some(v));
            }
        }
    }
    Ok(None)
}

fn other_registry_device_on_ci(tx: &Tx<'_>, uid: &str, ctx: &RecordCtx<'_>) -> Result<bool> {
    if ctx.source_system != "wrendns_registry" {
        return Ok(false);
    }
    Ok(tx
        .c
        .query_row(
            "SELECT 1 FROM xwalk
             WHERE uid = ?1 AND source_system = 'wrendns_registry' AND state IN ('active', 'gone')
               AND NOT (source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4)
             LIMIT 1",
            params![
                uid,
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id
            ],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false))
}

fn check_stack_churn(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
) -> Result<Option<PendingReview>> {
    let incoming: BTreeSet<String> = ev.member_serials().into_iter().collect();
    if incoming.is_empty() {
        return Ok(None);
    }
    let prev: BTreeSet<String> = {
        let mut st = tx.c.prepare_cached(
            "SELECT serial FROM ci_member_serial WHERE uid = ?1 AND last_window < ?2",
        )?;
        st.query_map(params![uid, ctx.window], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    if prev.len() >= 2 {
        let common = prev.intersection(&incoming).count();
        let changed = prev.len() - common;
        if changed * 2 > prev.len() {
            return Ok(Some(PendingReview {
                reason: "stack_churn",
                candidates: vec![uid.to_owned()],
                detail: format!(
                    "Stack member serials changed by more than half ({changed} of {} replaced in one window)",
                    prev.len()
                ),
                location: ev.location.clone(),
            }));
        }
    }
    Ok(None)
}

fn record_asset_moves_and_members(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
) -> Result<()> {
    for s in ev.member_serials() {
        let owners: Vec<String> = {
            let mut st = tx.c.prepare_cached(
                "SELECT uid FROM ci_member_serial WHERE serial = ?1 AND uid <> ?2",
            )?;
            st.query_map(params![s, uid], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for old_uid in owners {
            identity::decide(
                tx,
                ctx.now_ms,
                "asset_move",
                Some(uid),
                Some((ctx.source_system, ctx.source_instance, ctx.source_record_id)),
                Some("serial"),
                "system",
                Some(&serde_json::json!({"serial": s, "from": old_uid}).to_string()),
            )?;
            tx.c.execute(
                "DELETE FROM ci_member_serial WHERE uid = ?1 AND serial = ?2",
                params![old_uid, s],
            )?;
        }
        tx.c.execute(
            "INSERT INTO ci_member_serial (uid, serial, last_window) VALUES (?1, ?2, ?3)
             ON CONFLICT(uid, serial) DO UPDATE SET last_window = MAX(last_window, excluded.last_window)",
            params![uid, s, ctx.window],
        )?;
    }
    // Also detect asset-bearing serials that previously appeared on another CI's active records.
    for s in ev.asset_serials() {
        let prev_ci: Option<String> = tx
            .c
            .query_row(
                "SELECT uid FROM ci_ident WHERE kind = 'asset_serial' AND value = ?1 AND uid <> ?2 LIMIT 1",
                params![s, uid],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old_uid) = prev_ci {
            identity::decide(
                tx,
                ctx.now_ms,
                "asset_move",
                Some(uid),
                Some((ctx.source_system, ctx.source_instance, ctx.source_record_id)),
                Some("asset_serial"),
                "system",
                Some(&serde_json::json!({"serial": s, "from": old_uid}).to_string()),
            )?;
            tx.c.execute(
                "DELETE FROM ci_ident WHERE uid = ?1 AND kind = 'asset_serial' AND value = ?2",
                params![old_uid, s],
            )?;
        }
        tx.c.execute(
            "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, 'asset_serial', ?2)",
            params![uid, s],
        )?;
    }
    Ok(())
}

/// Indexes a non-held, non-`wren_app` observation's identity evidence into `ci_ident` and
/// `window_mac`, marks any newly shared MACs, and updates the CI's summary fields.
pub fn index_evidence(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    location: Option<&str>,
) -> Result<()> {
    let put = |kind: &str, value: &str| -> Result<()> {
        tx.c.execute(
            "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, ?2, ?3)",
            params![uid, kind, value],
        )?;
        Ok(())
    };
    for m in &ev.macs {
        let ms = m.to_string();
        put("mac", &ms)?;
        tx.c.execute(
            "INSERT OR REPLACE INTO window_mac (window, mac, uid, location) VALUES (?1, ?2, ?3, ?4)",
            params![ctx.window, ms, uid, location],
        )?;
        let cnt: i64 = tx.c.query_row(
            "SELECT COUNT(DISTINCT uid) FROM window_mac WHERE window = ?1 AND mac = ?2",
            params![ctx.window, ms],
            |r| r.get(0),
        )?;
        if cnt >= 2 {
            tx.c.execute(
                "INSERT INTO shared_mac (mac, first_window, last_window) VALUES (?1, ?2, ?2)
                 ON CONFLICT(mac) DO UPDATE SET last_window = MAX(last_window, excluded.last_window)",
                params![ms, ctx.window],
            )?;
        }
    }
    for s in ev.identity_serials() {
        put("serial", &s)?;
    }
    if let Some(st) = &ev.stack_id {
        put("stack", st)?;
    }
    if let Some(f) = &ev.fqdn {
        put("fqdn", f)?;
    }
    for k in &ev.stable_keys {
        put("stable_key", &format!("{}:{}", k.kind, k.value))?;
    }
    if ctx.source_system == "wrendns_registry" {
        put("reg_id", ctx.source_record_id)?;
    }
    record_asset_moves_and_members(tx, uid, ev, ctx)?;
    update_ci_summary(tx, uid, ev, ctx, location)?;
    Ok(())
}

fn update_ci_summary(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    location: Option<&str>,
) -> Result<()> {
    struct CiSummaryRow {
        cur_cat: Option<String>,
        cur_class: Option<String>,
        cur_name: Option<String>,
        cur_loc: Option<String>,
        cur_mfr: Option<String>,
        cur_model: Option<String>,
        last_win: i64,
    }
    let CiSummaryRow {
        cur_cat,
        cur_class,
        cur_name,
        cur_loc,
        cur_mfr,
        cur_model,
        last_win,
    } = tx.c.query_row(
        "SELECT category, class, name, location, manufacturer, model, last_window FROM ci WHERE uid = ?1",
        [uid],
        |r| {
            Ok(CiSummaryRow {
                cur_cat: r.get(0)?,
                cur_class: r.get(1)?,
                cur_name: r.get(2)?,
                cur_loc: r.get(3)?,
                cur_mfr: r.get(4)?,
                cur_model: r.get(5)?,
                last_win: r.get(6)?,
            })
        },
    )?;
    let next_cat = cur_cat.or_else(|| ctx.category.map(str::to_owned));
    let next_class = match cur_class.as_deref() {
        None | Some("unknown") => ctx.class.map(str::to_owned).or(cur_class),
        Some(_) => cur_class,
    };
    let next_name = cur_name
        .filter(|n| !n.is_empty())
        .or_else(|| ev.name.clone());
    let next_loc = if ctx.window >= last_win {
        location.map(str::to_owned).or(cur_loc)
    } else {
        cur_loc.or_else(|| location.map(str::to_owned))
    };
    let next_mfr = cur_mfr
        .filter(|s| !s.is_empty())
        .or_else(|| ctx.manufacturer.map(str::to_owned));
    let next_model = cur_model
        .filter(|s| !s.is_empty())
        .or_else(|| ctx.model.map(str::to_owned));
    tx.c.execute(
        "UPDATE ci SET category = ?2, class = ?3, name = ?4, location = ?5,
                manufacturer = ?6, model = ?7, last_window = MAX(last_window, ?8)
         WHERE uid = ?1",
        params![
            uid, next_cat, next_class, next_name, next_loc, next_mfr, next_model, ctx.window
        ],
    )?;
    Ok(())
}

/// Handles a `wren_app` observation strictly outside Steps 1–5 (design section 3.1).
fn match_wren_app(
    tx: &Tx<'_>,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    location: Option<&str>,
) -> Result<MatchOutcome> {
    let mut out = MatchOutcome {
        is_wren_app: true,
        location: location.map(str::to_owned),
        ..MatchOutcome::default()
    };
    let reg_uid: Option<String> = tx
        .c
        .query_row(
            "SELECT uid FROM xwalk WHERE source_system = 'wrendns_registry' AND source_record_id = ?1
               AND state IN ('active', 'gone') LIMIT 1",
            [ctx.source_record_id],
            |r| r.get(0),
        )
        .optional()?;
    let linked_uid = match reg_uid {
        Some(u) => Some(identity::resolve(tx, &u)?),
        None => None,
    };
    if let Some(uid) = &linked_uid {
        let state = if ctx.is_gone { "gone" } else { "active" };
        tx.c.execute(
            "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                method, first_seen, last_seen, state)
             VALUES (?1, ?2, ?3, ?4, 0, 'registry', ?5, ?5, ?6)
             ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
               uid = excluded.uid, last_seen = MAX(last_seen, excluded.last_seen), state = excluded.state",
            params![
                uid,
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id,
                ctx.observed_at,
                state
            ],
        )?;
        out.uid = Some(uid.clone());
    }
    // Check if any claimed MAC or serial is held by another CI; raise one review item if so.
    let mut claimants = BTreeSet::new();
    let mut claimed_items = Vec::new();
    for m in &ev.macs {
        let ms = m.to_string();
        for c_uid in candidates_by_ident(tx, "mac", &ms)? {
            if linked_uid.as_deref() != Some(c_uid.as_str()) {
                claimants.insert(c_uid);
                claimed_items.push(format!("mac:{ms}"));
            }
        }
    }
    for s in &ev.serials {
        for kind in ["serial", "asset_serial"] {
            for c_uid in candidates_by_ident(tx, kind, &s.value)? {
                if linked_uid.as_deref() != Some(c_uid.as_str()) {
                    claimants.insert(c_uid);
                    claimed_items.push(format!("serial:{}", s.value));
                }
            }
        }
    }
    if !claimants.is_empty() {
        claimed_items.sort();
        claimed_items.dedup();
        out.reviews.push(PendingReview {
            reason: "wren_app_claim",
            candidates: claimants.into_iter().collect(),
            detail: format!("claimed by the app ({})", claimed_items.join(", ")),
            location: out.location.clone(),
        });
    }
    Ok(out)
}

/// Attaches any waiting `wren_app` source records that share this `wrendns_registry` device ID.
fn attach_waiting_wren_app(tx: &Tx<'_>, uid: &str, device_id: &str, now_ms: i64) -> Result<()> {
    let waiting: Vec<(String, String, i64, String)> = {
        let mut st = tx.c.prepare_cached(
            "SELECT source_instance, source_record_id, last_obs, state FROM source_record
             WHERE source_system = 'wren_app' AND source_record_id = ?1",
        )?;
        st.query_map([device_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (inst, rid, last_obs, st) in waiting {
        let xstate = if st == "gone" { "gone" } else { "active" };
        let seen = if last_obs > 0 { last_obs } else { now_ms };
        tx.c.execute(
            "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                method, first_seen, last_seen, state)
             VALUES (?1, 'wren_app', ?2, ?3, 0, 'registry', ?4, ?4, ?5)
             ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
               uid = excluded.uid, last_seen = MAX(last_seen, excluded.last_seen), state = excluded.state",
            params![uid, inst, rid, seen, xstate],
        )?;
    }
    Ok(())
}

/// Checks whether a non-authoritative crosswalk hit contradicts the record's identity evidence.
fn non_auth_contradicts(
    tx: &Tx<'_>,
    uid: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    cfg: &MatchingSettings,
) -> Result<bool> {
    let id_serials = ev.identity_serials();
    if !id_serials.is_empty() {
        let existing = other_identity_serials(tx, uid, ctx)?;
        if !existing.is_empty() && !id_serials.iter().any(|s| existing.contains(s)) {
            return Ok(true);
        }
    }
    if let Some(stack) = &ev.stack_id {
        let existing_stacks: BTreeSet<String> = {
            let mut st = tx
                .c
                .prepare_cached("SELECT value FROM ci_ident WHERE uid = ?1 AND kind = 'stack'")?;
            st.query_map([uid], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        if !existing_stacks.is_empty() && !existing_stacks.contains(stack) {
            return Ok(true);
        }
    }
    if !ev.macs.is_empty() {
        let obs_macs: BTreeSet<String> = ev.macs.iter().map(ToString::to_string).collect();
        let ci_macs: BTreeSet<String> = {
            let mut st =
                tx.c.prepare_cached("SELECT value FROM ci_ident WHERE uid = ?1 AND kind = 'mac'")?;
            st.query_map([uid], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        if !ci_macs.is_empty() {
            let shared = obs_macs.intersection(&ci_macs).count();
            if shared == 0 {
                // Only flag contradiction if another CI actually matches the new MACs strongly, or
                // the current CI has another active authoritative source with disjoint MACs.
                let has_other_auth: bool = tx
                    .c
                    .query_row(
                        "SELECT 1 FROM xwalk WHERE uid = ?1 AND authoritative = 1 AND state = 'active'
                         AND NOT (source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4)
                         LIMIT 1",
                        params![uid, ctx.source_system, ctx.source_instance, ctx.source_record_id],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if has_other_auth {
                    return Ok(true);
                }
                let mut counts: BTreeMap<String, usize> = BTreeMap::new();
                for m in &obs_macs {
                    if is_shared_mac(tx, m, ctx.window)? {
                        continue;
                    }
                    for c_uid in candidates_by_ident(tx, "mac", m)? {
                        if c_uid != uid {
                            *counts.entry(c_uid).or_default() += 1;
                        }
                    }
                }
                if counts
                    .values()
                    .any(|&n| evaluate_mac_strength(n, obs_macs.len(), cfg) == MacBand::Link)
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Completes a link onto `uid`, enforcing two-registry-device refusal, stack churn, and
/// quarantine checks before updating `xwalk` and the CI index.
#[allow(clippy::too_many_arguments)]
fn finish_link(
    tx: &Tx<'_>,
    uid: &str,
    method: &str,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    location: Option<&str>,
    is_step1: bool,
    mut out: MatchOutcome,
) -> Result<MatchOutcome> {
    // Two registry devices are always two devices (design section 2.3).
    if !is_step1 && other_registry_device_on_ci(tx, uid, ctx)? {
        out.reviews.push(PendingReview {
            reason: "two_registry_devices",
            candidates: vec![uid.to_owned()],
            detail: "two configured devices look like one".into(),
            location: out.location.clone(),
        });
        return Ok(out);
    }
    if ctx.is_full
        && let Some(churn) = check_stack_churn(tx, uid, ev, ctx)?
    {
        out.reviews.push(churn);
        if !is_step1 {
            return Ok(out);
        }
    }
    if ctx.is_full
        && let Some(q) = detect_quarantine(tx, uid, ev, ctx)?
    {
        tx.c.execute(
            "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                method, first_seen, last_seen, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'held')
             ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
               uid = excluded.uid, state = 'held', last_seen = MAX(last_seen, excluded.last_seen)",
            params![
                uid,
                ctx.source_system,
                ctx.source_instance,
                ctx.source_record_id,
                ctx.authoritative,
                method,
                ctx.observed_at
            ],
        )?;
        out.uid = Some(uid.to_owned());
        out.quarantine = Some(q);
        return Ok(out);
    }
    let state = if ctx.is_gone { "gone" } else { "active" };
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)
         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
           uid = excluded.uid,
           authoritative = CASE WHEN xwalk.method IN ('manual', 'review', 'migrated') THEN xwalk.authoritative ELSE excluded.authoritative END,
           method = CASE WHEN xwalk.method IN ('manual', 'review', 'migrated') THEN xwalk.method ELSE excluded.method END,
           state = CASE WHEN xwalk.last_seen <= excluded.last_seen THEN ?8 ELSE xwalk.state END,
           last_seen = MAX(last_seen, excluded.last_seen)",
        params![
            uid,
            ctx.source_system,
            ctx.source_instance,
            ctx.source_record_id,
            ctx.authoritative,
            method,
            ctx.observed_at,
            state
        ],
    )?;
    if ctx.is_full {
        index_evidence(tx, uid, ev, ctx, location)?;
    }
    if ctx.source_system == "wrendns_registry" {
        attach_waiting_wren_app(tx, uid, ctx.source_record_id, ctx.now_ms)?;
    }
    out.uid = Some(uid.to_owned());
    out.withdraw_reviews = true;
    Ok(out)
}

type Step2Outcome = (Option<(String, &'static str)>, Vec<PendingReview>);

/// Evaluates Step 2: identity-bearing serial, `stack_id`, and stack member-serial fallback.
#[allow(clippy::too_many_lines)]
fn step2_serial_or_stack(
    tx: &Tx<'_>,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
) -> Result<Step2Outcome> {
    let mut reviews = Vec::new();
    let mut found: BTreeMap<String, &'static str> = BTreeMap::new();
    if let Some(stack) = &ev.stack_id {
        for u in candidates_by_ident(tx, "stack", stack)? {
            if !is_rejected(tx, ctx, &u)? {
                found.insert(u, "stack");
            }
        }
    }
    for s in ev.identity_serials() {
        for u in candidates_by_ident(tx, "serial", &s)? {
            if !is_rejected(tx, ctx, &u)? {
                found.entry(u).or_insert("serial");
            }
        }
    }
    // Stack member-serial intersection fallback when no stack_id or identity serial is present.
    if found.is_empty() && ev.stack_id.is_none() && ev.identity_serials().is_empty() {
        let members: BTreeSet<String> = ev.member_serials().into_iter().collect();
        if members.len() >= 2 {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for s in &members {
                let mut st = tx.c.prepare_cached(
                    "SELECT DISTINCT m.uid FROM ci_member_serial m
                     JOIN ci c ON c.uid = m.uid
                     WHERE m.serial = ?1 AND c.state = 'active'",
                )?;
                for u in st.query_map([s], |r| r.get::<_, String>(0))? {
                    let u = u?;
                    if !is_rejected(tx, ctx, &u)? {
                        *counts.entry(u).or_default() += 1;
                    }
                }
            }
            let cfg = MatchingSettings::load(tx)?;
            for (u, n) in counts {
                let total_prev: i64 = tx.c.query_row(
                    "SELECT COUNT(*) FROM ci_member_serial WHERE uid = ?1",
                    [&u],
                    |r| r.get(0),
                )?;
                let band = evaluate_mac_strength(n, members.len(), &cfg);
                if band == MacBand::Link {
                    let prev_n = usize::try_from(total_prev).unwrap_or(0);
                    if prev_n >= 2 && (prev_n.saturating_sub(n)) * 2 > prev_n {
                        reviews.push(PendingReview {
                            reason: "stack_churn",
                            candidates: vec![u],
                            detail: format!(
                                "Stack member serial set changed by more than half ({n} of {prev_n} retained)"
                            ),
                            location: ev.location.clone(),
                        });
                    } else {
                        found.insert(u, "stack");
                    }
                } else if band == MacBand::Review {
                    reviews.push(PendingReview {
                        reason: "stack_churn",
                        candidates: vec![u],
                        detail: format!(
                            "Stack member serial overlap in review band ({n} of {})",
                            members.len()
                        ),
                        location: ev.location.clone(),
                    });
                }
            }
        }
    }
    if found.is_empty() {
        return Ok((None, reviews));
    }
    let mut yes = Vec::new();
    let mut rev = Vec::new();
    let mut incompat = Vec::new();
    for (u, method) in found {
        let Some((ci_cat, ci_class, _, _)) = ci_meta(tx, &u)? else {
            continue;
        };
        match class_compat(
            ci_cat.as_deref(),
            ci_class.as_deref(),
            ctx.category,
            ctx.class,
        ) {
            Compat::Yes => yes.push((u, method)),
            Compat::Review => rev.push(u),
            Compat::No => incompat.push(u),
        }
    }
    if !incompat.is_empty() {
        reviews.push(PendingReview {
            reason: "class_incompatible",
            candidates: incompat,
            detail: format!(
                "Identity serial or stack matched incompatible class ({})",
                ctx.class.unwrap_or("unknown")
            ),
            location: ev.location.clone(),
        });
    }
    if yes.len() == 1 && rev.is_empty() {
        return Ok((Some(yes.remove(0)), reviews));
    }
    if yes.len() > 1 || !rev.is_empty() {
        let mut cands: Vec<String> = yes.into_iter().map(|(u, _)| u).collect();
        cands.extend(rev);
        cands.sort();
        cands.dedup();
        let reason = if cands.len() > 1 {
            "multi_candidate"
        } else {
            "class_incompatible"
        };
        reviews.push(PendingReview {
            reason,
            candidates: cands,
            detail: "Multiple or class-uncertain candidates matched serial/stack".into(),
            location: ev.location.clone(),
        });
        return Ok((Some(("__stop__".into(), "review")), reviews));
    }
    // Only `Compat::No` candidates existed (e.g. VM sharing hypervisor host serial): return None
    // so the VM continues and mints its own separate CI (AC 6).
    Ok((None, reviews))
}

/// Evaluates Step 3: MAC strength formula with shared-MAC exclusion, location scoping, and the
/// globally-administered move rule (design sections 5.4 and 5.5).
#[allow(clippy::too_many_lines)]
fn step3_mac_strength(
    tx: &Tx<'_>,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    rec_loc: Option<&str>,
    low_loc_conf: bool,
    cfg: &MatchingSettings,
) -> Result<(Option<String>, Vec<PendingReview>, bool)> {
    let mut reviews = Vec::new();
    if ev.macs.is_empty() {
        return Ok((None, reviews, false));
    }
    let mut usable_macs: Vec<Mac> = Vec::new();
    for m in &ev.macs {
        if !is_shared_mac(tx, &m.to_string(), ctx.window)? {
            usable_macs.push(*m);
        }
    }
    if usable_macs.is_empty() {
        return Ok((None, reviews, false));
    }
    let mut matches: BTreeMap<String, Vec<Mac>> = BTreeMap::new();
    for m in &usable_macs {
        for u in candidates_by_ident(tx, "mac", &m.to_string())? {
            if !is_rejected(tx, ctx, &u)? {
                matches.entry(u).or_default().push(*m);
            }
        }
    }
    if matches.is_empty() {
        return Ok((None, reviews, false));
    }
    let mut links = Vec::new();
    let mut rev_cands = Vec::new();
    let mut incompat = Vec::new();
    let mut multi_loc = Vec::new();
    let o_len = usable_macs.len();
    for (u, matched_macs) in matches {
        let Some((ci_cat, ci_class, ci_loc, _)) = ci_meta(tx, &u)? else {
            continue;
        };
        let mut band = evaluate_mac_strength(matched_macs.len(), o_len, cfg);
        if band == MacBand::None {
            continue;
        }
        // Location scope and move rule (section 5.5).
        let diff_loc = match (ci_loc.as_deref(), rec_loc) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        if diff_loc {
            let any_global = matched_macs.iter().any(|m| !m.is_locally_administered());
            if !any_global {
                // Randomised/locally-administered MACs never match across locations.
                continue;
            }
            if let Some(other_loc) = ci_loc.as_deref()
                && ci_seen_in_location_window(tx, &u, other_loc, ctx.window)?
            {
                multi_loc.push(u);
                continue;
            }
        }
        if low_loc_conf && band == MacBand::Link {
            band = MacBand::Review;
        }
        match class_compat(
            ci_cat.as_deref(),
            ci_class.as_deref(),
            ctx.category,
            ctx.class,
        ) {
            Compat::Yes => match band {
                MacBand::Link => links.push(u),
                MacBand::Review => rev_cands.push(u),
                MacBand::None => {}
            },
            Compat::Review => rev_cands.push(u),
            Compat::No => incompat.push(u),
        }
    }
    if !multi_loc.is_empty() {
        reviews.push(PendingReview {
            reason: "mac_multi_location",
            candidates: multi_loc,
            detail: "Globally administered MAC seen in two locations in the same window".into(),
            location: rec_loc.map(str::to_owned),
        });
    }
    if !incompat.is_empty() {
        reviews.push(PendingReview {
            reason: "class_incompatible",
            candidates: incompat,
            detail: format!(
                "MAC matched incompatible class ({})",
                ctx.class.unwrap_or("unknown")
            ),
            location: rec_loc.map(str::to_owned),
        });
    }
    if links.len() == 1 {
        // Section 5.4 row 6: one link candidate beats another candidate in the review band.
        return Ok((Some(links.remove(0)), reviews, false));
    }
    if links.len() > 1 {
        links.sort();
        reviews.push(PendingReview {
            reason: "multi_candidate",
            candidates: links,
            detail: "Multiple CIs reached the MAC link threshold".into(),
            location: rec_loc.map(str::to_owned),
        });
        return Ok((None, reviews, true));
    }
    if !rev_cands.is_empty() {
        rev_cands.sort();
        let reason = if rev_cands.len() > 1 {
            "multi_candidate"
        } else {
            "mac_review_band"
        };
        reviews.push(PendingReview {
            reason,
            candidates: rev_cands,
            detail: "MAC intersection fell in the review band".into(),
            location: rec_loc.map(str::to_owned),
        });
        return Ok((None, reviews, true));
    }
    let blocked = !reviews.is_empty();
    Ok((None, reviews, blocked))
}

fn same_location_candidates(
    tx: &Tx<'_>,
    kind: &str,
    value: &str,
    rec_loc: Option<&str>,
    ctx: &RecordCtx<'_>,
) -> Result<Vec<String>> {
    let raw_uids: Vec<String> = if kind == "name" {
        let mut st = tx.c.prepare_cached(
            "SELECT uid FROM ci WHERE state = 'active' AND LOWER(name) = ?1
             UNION
             SELECT DISTINCT x.uid FROM xwalk x
             JOIN source_record s ON s.source_system = x.source_system
               AND s.source_instance = x.source_instance
               AND s.source_record_id = x.source_record_id
             JOIN ci c ON c.uid = x.uid
             WHERE c.state = 'active' AND x.state = 'active' AND x.source_system <> 'wren_app'
               AND LOWER(s.name) = ?1
             ORDER BY 1",
        )?;
        st.query_map([value], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?
    } else {
        candidates_by_ident(tx, kind, value)?
    };
    let mut out = Vec::new();
    for u in raw_uids {
        if is_rejected(tx, ctx, &u)? {
            continue;
        }
        let Some((ci_cat, ci_class, ci_loc, _)) = ci_meta(tx, &u)? else {
            continue;
        };
        if ci_loc.as_deref() != rec_loc {
            continue;
        }
        if class_compat(
            ci_cat.as_deref(),
            ci_class.as_deref(),
            ctx.category,
            ctx.class,
        ) != Compat::No
        {
            out.push(u);
        }
    }
    Ok(out)
}

/// Runs the full precedence chain of design section 5.1.
#[allow(clippy::too_many_lines)]
pub fn match_observation(
    tx: &Tx<'_>,
    ev: &IdentityEvidence,
    ctx: &RecordCtx<'_>,
    cfg: &MatchingSettings,
    room: &mut i64,
) -> Result<MatchOutcome> {
    let (rec_loc, loc_conf) = resolve_location(tx, ev, ctx)?;
    let low_loc_conf = loc_conf > 0 && loc_conf < 50;
    let loc_ref = rec_loc.as_deref();

    if ctx.is_wren_app {
        return match_wren_app(tx, ev, ctx, loc_ref);
    }

    let mut out = MatchOutcome {
        location: rec_loc.clone(),
        ..MatchOutcome::default()
    };

    // Step 1: crosswalk hit (global).
    if let Some(hit) = identity::lookup(
        tx,
        ctx.source_system,
        ctx.source_instance,
        ctx.source_record_id,
    )? {
        if hit.state == "unlinked" || hit.state == "muted" {
            out.unlinked = true;
            return Ok(out);
        }
        let uid = identity::resolve(tx, &hit.uid)?;
        if hit.state == "held" {
            if ctx.is_full {
                if let Some(q) = detect_quarantine(tx, &uid, ev, ctx)? {
                    tx.c.execute(
                        "UPDATE xwalk SET last_seen = MAX(last_seen, ?4)
                         WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                        params![ctx.source_system, ctx.source_instance, ctx.source_record_id, ctx.observed_at],
                    )?;
                    out.uid = Some(uid);
                    out.quarantine = Some(q);
                    return Ok(out);
                }
                // Conflict cleared: promote out of held.
                return finish_link(tx, &uid, "review", ev, ctx, loc_ref, true, out);
            }
            out.uid = Some(uid);
            return Ok(out);
        }
        // Re-check non-authoritative crosswalk hits (section 4.2).
        let method: String = tx
            .c
            .query_row(
                "SELECT method FROM xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                params![ctx.source_system, ctx.source_instance, ctx.source_record_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        let locked = matches!(method.as_str(), "manual" | "review" | "migrated");
        if ctx.is_full
            && !ctx.authoritative
            && !locked
            && non_auth_contradicts(tx, &uid, ev, ctx, cfg)?
        {
            tx.c.execute(
                "UPDATE xwalk SET last_seen = MAX(last_seen, ?4)
                 WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                params![
                    ctx.source_system,
                    ctx.source_instance,
                    ctx.source_record_id,
                    ctx.observed_at
                ],
            )?;
            out.uid = Some(uid.clone());
            out.reviews.push(PendingReview {
                reason: "non_auth_contradiction",
                candidates: vec![uid],
                detail: "Non-authoritative source record now contradicts the linked CI's identity"
                    .into(),
                location: rec_loc.clone(),
            });
            return Ok(out);
        }
        return finish_link(tx, &uid, &method, ev, ctx, loc_ref, true, out);
    }

    if !ctx.is_full {
        return Ok(out);
    }
    if is_wildcard_rejected(tx, ctx)? {
        out.unlinked = true;
        return Ok(out);
    }

    // Step 2: identity-bearing serial, stack_id, or member-serial intersection fallback.
    let (s2_uid, s2_reviews) = step2_serial_or_stack(tx, ev, ctx)?;
    out.reviews.extend(s2_reviews);
    if let Some((uid, method)) = s2_uid {
        if uid == "__stop__" {
            return Ok(out);
        }
        return finish_link(tx, &uid, method, ev, ctx, loc_ref, false, out);
    }

    // Step 3: MAC strength with location scoping and move rule.
    let (s3_uid, s3_reviews, s3_blocked) =
        step3_mac_strength(tx, ev, ctx, loc_ref, low_loc_conf, cfg)?;
    out.reviews.extend(s3_reviews);
    if let Some(uid) = s3_uid {
        return finish_link(tx, &uid, "mac", ev, ctx, loc_ref, false, out);
    }
    if s3_blocked {
        return Ok(out);
    }

    // Step 4: FQDN equal — proposes only, never links (owner decision 3).
    if let Some(fqdn) = &ev.fqdn {
        let fqdn_cands = same_location_candidates(tx, "fqdn", fqdn, loc_ref, ctx)?;
        if !fqdn_cands.is_empty() {
            out.reviews.push(PendingReview {
                reason: "fqdn_match",
                candidates: fqdn_cands,
                detail: format!("FQDN {fqdn} matches an existing CI (proposal only)"),
                location: rec_loc.clone(),
            });
        }
    }

    // Step 5: name + location candidates — caller checks shared address for reviewer display only.
    if let Some(name) = ev.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let name_cands =
            same_location_candidates(tx, "name", &name.to_ascii_lowercase(), loc_ref, ctx)?;
        if !name_cands.is_empty() {
            out.name_candidates = name_cands;
        }
    }

    // Fallback: a record with a key mints a CI; a keyless record goes to review.
    if !ev.has_key() {
        out.unlinked = true;
        if out.reviews.is_empty() {
            out.keyless_review = true;
        }
        return Ok(out);
    }

    // Mint a new CI (keeping any Step 4/5 proposal open so a reviewer may merge later).
    let decided = identity::decided_uid(
        tx,
        ctx.source_system,
        ctx.source_instance,
        ctx.source_record_id,
    )?;
    let uid = if let Some(u) = decided {
        u
    } else {
        if *room <= 0 {
            return Ok(out);
        }
        *room -= 1;
        identity::mint_uid()
    };
    let randomised = !ev.macs.is_empty()
        && ev.identity_serials().is_empty()
        && ev.stack_id.is_none()
        && ev.stable_keys.is_empty()
        && ev.macs.iter().all(|m| m.is_locally_administered());
    tx.c.execute(
        "INSERT OR IGNORE INTO ci (uid, category, class, name, state, created, location, manufacturer, model, randomised, last_window)
         VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            uid,
            ctx.category,
            ctx.class,
            ev.name,
            ctx.now_ms,
            loc_ref,
            ctx.manufacturer,
            ctx.model,
            randomised,
            ctx.window
        ],
    )?;
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, ?5, 'minted', ?6, ?6, 'active')",
        params![
            uid,
            ctx.source_system,
            ctx.source_instance,
            ctx.source_record_id,
            ctx.authoritative,
            ctx.observed_at
        ],
    )?;
    if identity::decided_uid(
        tx,
        ctx.source_system,
        ctx.source_instance,
        ctx.source_record_id,
    )?
    .is_none()
    {
        identity::decide(
            tx,
            ctx.now_ms,
            "mint",
            Some(&uid),
            Some((ctx.source_system, ctx.source_instance, ctx.source_record_id)),
            Some("minted"),
            "system",
            Some(if ctx.authoritative {
                "{\"authoritative\":true}"
            } else {
                "{\"authoritative\":false}"
            }),
        )?;
    }
    index_evidence(tx, &uid, ev, ctx, loc_ref)?;
    if ctx.source_system == "wrendns_registry" {
        attach_waiting_wren_app(tx, &uid, ctx.source_record_id, ctx.now_ms)?;
    }
    out.uid = Some(uid);
    out.minted = true;
    out.withdraw_reviews = true;
    Ok(out)
}
