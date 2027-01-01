// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, API-902, CLU-010 (T31.20; ADR-1121 point 3, amends ADR-956 point 5) — guarded
//! applier for the cluster-wide `companions` row (`POST /api/v1/guarded/companions{/preview}`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{Value, json};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_config::companion::{
    CompanionConfig, CompanionEdgeFacts, CompanionNodeFacts, CompanionRecord, companion_widened,
    parse_upstream,
};

use super::engine::{Applier, CheckCx, Checked};

/// Guarded applier for `wrendns_config::guarded::COMPANIONS` (`companions`).
pub(crate) struct Companions;

/// Parses `value` (either `{"companion": [...]}` or `[...]`) and `options` (`adoptRecords`) for
/// the `companions` guarded row.
pub(crate) fn parse_apply(
    value: &Value,
    options: &Value,
) -> Result<(Vec<CompanionConfig>, Vec<String>), Problem> {
    let arr = value
        .as_array()
        .or_else(|| value.get("companion").and_then(Value::as_array))
        .ok_or_else(|| {
            Problem::invalid("`value` must be a list of companions or `{\"companion\": [...]}`")
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let c: CompanionConfig = serde_json::from_value(item.clone())
            .map_err(|e| Problem::new(Code::InvalidConfig, format!("companion[{idx}]: {e}")))?;
        out.push(c);
    }
    let adopt_records = options
        .get("adoptRecords")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok((out, adopt_records))
}

/// REQ: API-906 (ADR-1253) - which state of the registry `list` is. The order of the entries doesn't
/// count: a replica may hold them in another one.
pub(crate) fn list_version(list: &[CompanionConfig]) -> String {
    let mut sorted: Vec<&CompanionConfig> = list.iter().collect();
    sorted.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let bytes = serde_json::to_vec(&sorted).unwrap_or_default();
    let hash = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut hex = String::with_capacity(32);
    for b in &hash.as_ref()[..16] {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// REQ: API-906 (ADR-1253) - refuses a change made from another state of the registry than `list`.
pub(crate) fn check_list_version(
    list: &[CompanionConfig],
    stated: Option<&str>,
) -> Result<(), Problem> {
    match stated {
        Some(v) if v != list_version(list) => Err(list_changed(
            "the companion list has changed since this change was made from it",
        )),
        _ => Ok(()),
    }
}

/// REQ: API-906 (ADR-1253) - the refusal that both rules give.
pub(crate) fn list_changed(why: impl Into<String>) -> Problem {
    Problem::new(Code::CompanionListChanged, why)
        .hint("The list has changed. Load it again (`GET /api/v1/companions`) and repeat the change, with its `version` as `listVersion`.")
}

/// The state that the options of a guarded change name.
pub(crate) fn stated_version(options: &Value) -> Result<Option<&str>, Problem> {
    match options.get("listVersion") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| Problem::invalid("`options.listVersion` must be a string")),
    }
}

/// REQ: API-906 (ADR-1253) - for a change that names no state: it is taken to be made from an old list
/// when it registers a companion that was `removed` and changes something else too. A change that only
/// registers it again is meant.
fn brings_back(
    current: &[CompanionConfig],
    next: &[CompanionConfig],
    removed: &[String],
) -> Option<String> {
    let has = |list: &[CompanionConfig], id: &str| list.iter().any(|c| c.id.as_str() == id);
    let back = next
        .iter()
        .find(|c| removed.iter().any(|r| r == c.id.as_str()) && !has(current, c.id.as_str()))?;
    let others = next.iter().filter(|c| c.id != back.id);
    let same =
        others.clone().count() == current.len() && others.clone().all(|c| current.contains(c));
    (!same).then(|| back.id.to_string())
}

/// Returns true when `value` would modify or remove a companion entry defined in `file_cfg`.
pub(crate) fn touches_file_entry(file_cfg: &Config, value: &Value) -> bool {
    if file_cfg.companion.is_empty() {
        return false;
    }
    let Ok((next, _)) = parse_apply(value, &Value::Null) else {
        return false;
    };
    for f in &file_cfg.companion {
        match next.iter().find(|c| c.id == f.id) {
            Some(c) if c == f => {}
            _ => return true,
        }
    }
    false
}

/// Computes domain audit events (`companion.registered`, `companion.changed`, `companion.removed`)
/// comparing `before` and `after` companion lists.
pub(crate) fn audit_deltas(
    before: &[CompanionConfig],
    after: &[CompanionConfig],
) -> Vec<(&'static str, String)> {
    let before_map: BTreeMap<&str, &CompanionConfig> =
        before.iter().map(|c| (c.id.as_str(), c)).collect();
    let after_map: BTreeMap<&str, &CompanionConfig> =
        after.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut events = Vec::new();
    for (id, cur) in &after_map {
        match before_map.get(id) {
            None => events.push(("companion.registered", (*id).to_owned())),
            Some(prev) if *prev != *cur => events.push(("companion.changed", (*id).to_owned())),
            Some(_) => {}
        }
    }
    for id in before_map.keys() {
        if !after_map.contains_key(id) {
            events.push(("companion.removed", (*id).to_owned()));
        }
    }
    events
}

/// REQ: API-920 — the entries whose right to read the node facts is changed, with the entry before (none
/// for a new one that sets it) and after.
pub(crate) fn node_facts_changes<'a>(
    before: &'a [CompanionConfig],
    after: &'a [CompanionConfig],
) -> Vec<(String, Option<&'a CompanionConfig>, &'a CompanionConfig)> {
    after
        .iter()
        .filter_map(|c| {
            let prev = before.iter().find(|p| p.id == c.id);
            let was = prev.map_or_else(Default::default, |p| p.node_facts);
            (was != c.node_facts).then(|| (c.id.to_string(), prev, c))
        })
        .collect()
}

/// REQ: API-921 — the entries whose right to read the edge facts is changed, with the entry before (none
/// for a new one that sets it) and after.
pub(crate) fn edge_facts_changes<'a>(
    before: &'a [CompanionConfig],
    after: &'a [CompanionConfig],
) -> Vec<(String, Option<&'a CompanionConfig>, &'a CompanionConfig)> {
    after
        .iter()
        .filter_map(|c| {
            let prev = before.iter().find(|p| p.id == c.id);
            let was = prev.map_or_else(Default::default, |p| p.edge_facts);
            (was != c.edge_facts).then(|| (c.id.to_string(), prev, c))
        })
        .collect()
}

/// REQ: API-906 (issue #555, ADR-1236) — what an existing pairing comes to when an entry becomes a link,
/// or a link becomes a full companion.
fn link_change_warning(cfg: &Config, next: &CompanionConfig) -> Option<String> {
    let prev = cfg.companion.iter().find(|p| p.id == next.id)?;
    match (prev.link, next.link) {
        (false, true) => Some(format!(
            "{}: becomes only a link. Its pairing ends at once on every node: its token stops working for good, and its DNS block entries are removed.",
            next.label
        )),
        (true, false) => Some(format!(
            "{}: becomes a full companion. It has no pairing: make a pairing bundle and import it there. A bundle from before it was a link stays refused.",
            next.label
        )),
        _ => None,
    }
}

impl Applier for Companions {
    fn current(&self, cfg: &Config) -> Value {
        json!({ "companion": cfg.companion })
    }

    #[allow(clippy::too_many_lines)]
    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        let (next, adopt_records) = parse_apply(cx.value, cx.options)?;
        let file_cfg = cx.host.file_config();
        if touches_file_entry(&file_cfg, cx.value) {
            return Err(Problem::new(
                Code::SetByFile,
                "cannot modify or remove a companion defined in a configuration file",
            ));
        }

        // REQ: API-906 (ADR-1253) - a change made from an old list is refused before anything else
        // is judged.
        let stated = stated_version(cx.options)?;
        check_list_version(&cx.cfg.companion, stated)?;
        if stated.is_none()
            && let Some(id) = brings_back(&cx.cfg.companion, &next, &cx.host.removed_companions())
        {
            return Err(list_changed(format!(
                "`{id}` was removed, and this change would register it again along with other changes"
            )));
        }

        let mut candidate = cx.cfg.clone();
        // P3: drop adopted ordinary records from the candidate config before validating.
        let adopt_set: BTreeSet<String> = adopt_records.iter().cloned().collect();
        if !adopt_set.is_empty() {
            for host in &adopt_set {
                if file_cfg.record.iter().any(|r| {
                    r.name
                        .as_str()
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(host)
                }) {
                    return Err(Problem::new(
                        Code::NameTaken,
                        format!(
                            "`{host}` is defined in a configuration file and cannot be adopted"
                        ),
                    ));
                }
                let Some(comp) = next.iter().find(|c| {
                    c.record == CompanionRecord::Managed
                        && c.upstream_host()
                            .is_some_and(|h| h.eq_ignore_ascii_case(host))
                }) else {
                    return Err(Problem::new(
                        Code::InvalidConfig,
                        format!("`adoptRecords` names `{host}`, which no managed companion owns"),
                    ));
                };
                let existing: Vec<&wrendns_config::LocalRecord> = cx
                    .cfg
                    .record
                    .iter()
                    .filter(|r| {
                        r.name
                            .as_str()
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(host)
                    })
                    .collect();
                if !crate::companions::is_adoptable_record_set(&existing, &comp.address) {
                    return Err(Problem::new(
                        Code::NameTaken,
                        format!(
                            "`{host}` does not match the companion's addresses and cannot be adopted"
                        ),
                    ));
                }
            }
            candidate.record.retain(|r| {
                !adopt_set.contains(&r.name.as_str().trim_end_matches('.').to_ascii_lowercase())
            });
        }
        candidate.companion.clone_from(&next);

        let errs = wrendns_config::companion::problems(&candidate);
        if !errs.is_empty() {
            let msg = errs
                .into_iter()
                .map(|(path, why)| format!("{path}: {why}"))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(Problem::new(Code::InvalidConfig, msg));
        }

        // REQ: API-906 (T31.20, §7.2) — no address of any member (same host is refused by
        // address, at the preview as well as at the write).
        let member_ips = cx.host.companion_member_ips();
        for (ci, c) in next.iter().enumerate() {
            for (ai, ip) in c.address.iter().enumerate() {
                if member_ips
                    .iter()
                    .any(|m| m.to_canonical() == ip.to_canonical())
                {
                    return Err(Problem::new(
                        Code::AddressRefused,
                        format!(
                            "companion[{ci}].address[{ai}]: {ip} belongs to a WrenDNS cluster member (a companion must not share a node's host)"
                        ),
                    ));
                }
            }
        }

        // Check licensed companions against live PlatformService entitlements (REQ: API-906, CLD-912, §8.18).
        for c in &next {
            if c.enabled
                && let Some(product) = &c.product
            {
                cx.host
                    .check_companion_entitlement(c.id.as_str(), product.as_str())?;
            }
        }

        // REQ: API-906 (T31.20 AC 4; §7.3) — the clash rule: a configured record, a zone's record,
        // a hosts-file name, another companion or a node already holding the name refuses the
        // registration, and the refusal names the holder (a device name loses to the companion).
        // Only a new or moved entry is held to the rule, so a stale line in a hosts file never
        // blocks a write that does not touch the name. The hosts files are read once, here at the
        // preview (the write reads them again, off the runtime); the check is best effort and per
        // node, since a member's files may differ.
        // The check is synchronous, so it cannot hand the read to `spawn_blocking`; it reads the
        // (small) files only when an entry is new or moved.
        let moved: Vec<&CompanionConfig> = next
            .iter()
            .filter(|c| crate::companions::is_moved(cx.cfg, c))
            .collect();
        let (hosts, zones) = if moved.is_empty() {
            (
                crate::companions::HostsIndex::default(),
                crate::companions::ZoneIndex::default(),
            )
        } else {
            (
                crate::companions::HostsIndex::read(&candidate),
                crate::companions::ZoneIndex::read(&candidate),
            )
        };
        for c in moved {
            if c.record != CompanionRecord::Managed {
                continue;
            }
            let Some(host) = c.upstream_host() else {
                continue;
            };
            if let Some(why) = crate::companions::granted_name(cx.cfg, c.id.as_str(), &host) {
                return Err(Problem::new(Code::NameTaken, format!("`{host}`: {why}")));
            }
            if let Some(holder) = crate::companions::check_name_holder(
                &host,
                &c.address,
                &candidate,
                &file_cfg,
                Some(c.id.as_str()),
                &hosts,
                &zones,
            ) {
                let mut p = Problem::new(
                    Code::NameTaken,
                    format!(
                        "`{host}` is already held ({}): {}",
                        holder.kind, holder.detail
                    ),
                );
                if holder.kind == "record" && !holder.adoptable {
                    p = p.hint("Choose a different hostname.");
                } else if holder.kind == "record" {
                    p = p.hint("Pass it in `options.adoptRecords` to use the existing record, or choose a different hostname.");
                }
                return Err(p);
            }
        }

        // Check cluster compatibility gate when introducing the first companion.
        if !cx.cfg.companion.is_empty() || !next.is_empty() {
            cx.host.check_companions_gate(cx.cfg, &candidate)?;
        }

        let mut warnings = Vec::new();
        let mut summaries = Vec::new();
        for c in &next {
            let parsed = parse_upstream(c.upstream.as_str()).ok();
            let is_http = parsed.as_ref().is_some_and(|p| !p.https);
            if let Some(w) = link_change_warning(cx.cfg, c) {
                warnings.push(w);
            }
            if is_http {
                warnings.push(format!(
                    "{}: Traffic between browsers/nodes and {} is not encrypted (plain http://). It will open in a new tab only, never in a frame.",
                    c.label, c.upstream
                ));
            }
            let claims_text = if c.claims.is_empty() {
                "no optional claims".to_owned()
            } else {
                c.claims
                    .iter()
                    .map(wrendns_config::SafeString::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let scopes_text = c
                .scopes
                .iter()
                .map(wrendns_config::SafeString::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if c.scopes.iter().any(|s| s.as_str() == "block:write") {
                warnings.push(format!(
                    "{}: granted scope `block:write` — this companion can add and remove DNS block rules taking effect at once (up to 500 entries, expiring in at most 30 days).",
                    c.label
                ));
            }
            let dns_text = if c.record == CompanionRecord::Managed {
                format!(
                    "managed DNS {} -> {}",
                    c.upstream_host().unwrap_or_default(),
                    c.address
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                "own DNS".to_owned()
            };
            if c.link {
                summaries.push(format!(
                    "{} ({}) at {} [{}], only a link that opens in a new tab: no token, no claims, no scopes; min role: {}",
                    c.label,
                    c.id,
                    c.upstream,
                    dns_text,
                    c.min_role.as_str()
                ));
                continue;
            }
            // REQ: API-920 - a right that comes by the default gets a line of its own.
            let had = cx
                .cfg
                .companion
                .iter()
                .any(|p| p.id == c.id && p.node_facts_allowed());
            if c.node_facts == CompanionNodeFacts::Automatic && c.node_facts_allowed() && !had {
                warnings.push(format!(
                    "{}: Can read what this node is and which DNS servers it asks (on by default for the ID `{}`; the switch at its entry turns it off).",
                    c.label, c.id
                ));
            }
            // REQ: API-921 - a right that comes by the default gets a line of its own.
            let had = cx
                .cfg
                .companion
                .iter()
                .any(|p| p.id == c.id && p.edge_facts_allowed());
            if c.edge_facts == CompanionEdgeFacts::Automatic && c.edge_facts_allowed() && !had {
                warnings.push(format!(
                    "{}: Can read which ports the gateway opens to the internet (on by default for the ID `{}`; the switch at its entry turns it off).",
                    c.label, c.id
                ));
            }
            summaries.push(format!(
                "{} ({}) at {} [{}]; claims: {}; scopes: {}; node facts: {}; port forwards: {}; min role: {}",
                c.label,
                c.id,
                c.upstream,
                dns_text,
                claims_text,
                scopes_text,
                if c.node_facts_allowed() { "yes" } else { "no" },
                if c.edge_facts_allowed() { "yes" } else { "no" },
                c.min_role.as_str()
            ));
        }
        if !adopt_records.is_empty() {
            warnings.push(format!(
                "Existing ordinary local DNS record(s) adopted into companion management: {}.",
                adopt_records.join(", ")
            ));
        }

        let effect = if summaries.is_empty() {
            "Removes all registered companion pages from the cluster.".to_owned()
        } else {
            format!(
                "Updates the cluster-wide companion registry on every node: {}.",
                summaries.join("; ")
            )
        };

        let weakening = companion_widened(&self.current(cx.cfg), cx.value);
        Ok(Checked {
            effect,
            warnings,
            weakening,
            ..Checked::default()
        })
    }
}
