// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-912 (T55.2; ADR-1139 points 2 to 5, ADR-1121) - the node's side of blocks from a
//! companion: who may write a rule in the companions' ID space, the names a block must never
//! cover, the removal of all of one companion's entries in one change, and the audit of a lapsed
//! entry. The entries themselves are quick rules (`[[rule]]`, shared kind `RULE`), written on the
//! primary and carried to the replicas in the signed manifest like every other rule; nothing here
//! is on the DNS path.

use std::collections::BTreeSet;

use wrendns_api::ManagedWrite;
use wrendns_api::companion_blocks_api::{
    ACTION_EXPIRE, Existing, check_rule_body, check_slot, companion_of_writer, created_by,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::companion::{
    block_rule_prefix, is_block_rule_namespace, split_block_rule_id, valid_companion_id,
};
use wrendns_config::{Config, RuleConfig};

use crate::api_backend::ManagedPlan;
use crate::http::Sources;
use crate::managed::Entries;

/// The host of a URL or `host:port` text (no scheme, port, path or brackets), lowercase.
fn host_of(text: &str) -> Option<String> {
    let rest = text.split_once("://").map_or(text, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or(v6)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty() && host.parse::<std::net::IpAddr>().is_err()).then_some(host)
}

/// REQ: API-912 (T55.2, ADR-1139 point 5) - the names a companion's block may not cover: this
/// node's name, the cluster members' names and the hosts they announce, the web UI's host, the
/// home domain and each member's name under it, the zones and local records the node answers, and
/// the companions' own hosts. A block on one of these, or on a domain above one, is refused.
pub(crate) fn protected_names(src: &Sources) -> Vec<String> {
    let cfg = src.config.load();
    let mut out = BTreeSet::new();
    let mut add = |s: &str| {
        let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
        if !s.is_empty() {
            out.insert(s);
        }
    };
    let domain = cfg
        .local
        .device_domain
        .as_ref()
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty());
    let node = crate::http::node_name(&cfg);
    add(&node);
    if let Some(d) = &domain {
        add(d);
        if !node.is_empty() {
            add(&format!("{node}.{d}"));
        }
    }
    if let Some(u) = cfg
        .api
        .public_url
        .as_ref()
        .and_then(|u| host_of(u.as_str()))
    {
        add(&u);
    }
    if let Some(c) = src.cluster.as_deref() {
        let mut hosts: Vec<String> = c.identity.meta.advertise.clone();
        for m in c.members() {
            add(&m.node_id);
            if let Some(d) = &domain {
                add(&format!("{}.{d}", m.node_id));
            }
            hosts.push(m.api_url.clone());
            hosts.extend(m.advertise.iter().cloned());
        }
        for h in hosts.iter().filter_map(|h| host_of(h)) {
            add(&h);
        }
    }
    for z in &cfg.zone {
        add(z.name.as_str());
        for r in &z.record {
            add(r.name.as_str());
        }
    }
    for r in &cfg.record {
        add(r.name.as_str());
    }
    for c in &cfg.companion {
        if let Some(h) = c.upstream_host() {
            add(&h);
        }
    }
    out.into_iter().collect()
}

fn forbidden(detail: impl Into<String>) -> Problem {
    Problem::new(Code::Forbidden, detail)
}

/// REQ: API-912 (T55.2, ADR-1139 point 4) - the gate on a quick-rule write, run on the node that
/// stores it (the primary, for a write forwarded from a replica), under the configuration write
/// lock. A rule ID in the companions' space (`c-...`) is written by an administrator (or the
/// node's expiry sweeper, which holds the same role) or by the companion it names, with a body
/// that [`check_rule_body`] accepts and a slot [`check_slot`] allows; a companion writes nothing
/// outside its own space, and no one else writes inside it.
pub(crate) fn gate(
    src: &Sources,
    w: &ManagedWrite,
    name: &str,
    file: &Config,
    entries: &Entries,
) -> Result<(), Problem> {
    let companion = companion_of_writer(&w.by);
    let in_space = is_block_rule_namespace(name);
    let Some(me) = companion else {
        if in_space && !(w.role == Some(wrendns_api::auth::Role::Admin) && w.agent.is_none()) {
            return Err(forbidden(format!(
                "rule IDs starting with `c-` (`{name}`) belong to companions' block entries; an administrator changes them"
            )));
        }
        return Ok(());
    };
    // A companion: only inside its own space, one entry at a time.
    let own = split_block_rule_id(name).is_some_and(|(owner, _)| owner == me);
    if !own || name.ends_with('*') {
        return Err(forbidden(format!(
            "companion `{me}` writes only its own entries (`{}...`)",
            block_rule_prefix(me)
        )));
    }
    let mine = created_by(me);
    let before = entries
        .rules
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(name));
    match &w.body {
        None => {
            // Only an entry it made; anything else looks absent.
            if before.is_none_or(|r| r.created_by.as_deref() != Some(mine.as_str())) {
                return Err(Problem::not_found(format!(
                    "`{me}` has no block entry `{name}`"
                )));
            }
            Ok(())
        }
        Some(v) => {
            let input: wrendns_api::model::RuleInput = serde_json::from_value(v.clone())
                .map_err(|e| Problem::invalid(format!("body: {e}")))?;
            let now = crate::pipeline::unix_now();
            check_rule_body(&input, now, &protected_names(src))?;
            check_slot(
                me,
                name,
                file.rule
                    .iter()
                    .chain(entries.rules.iter())
                    .map(|r| Existing {
                        id: r.id.as_str(),
                        created_by: r.created_by.as_deref(),
                    }),
                wrendns_config::schema::MAX_RULES,
            )?;
            Ok(())
        }
    }
}

/// REQ: API-912 (T55.2, ADR-1139 point 1) - `c-<companion>-*` removes every entry the companion
/// holds in one change (an administrator's "remove all"): the version moves once per row but the
/// configuration is reloaded once. Only an administrator's write (or the node's own) names it.
pub(crate) fn plan_remove_all(
    src: &Sources,
    w: &ManagedWrite,
    name: &str,
    file: &Config,
    entries: &mut Entries,
) -> Result<ManagedPlan, Problem> {
    let companion = name
        .strip_prefix(wrendns_config::companion::BLOCK_RULE_PREFIX)
        .and_then(|r| r.strip_suffix("-*"))
        .filter(|c| valid_companion_id(c))
        .ok_or_else(|| Problem::invalid(format!("`{name}` is not a rule ID")))?;
    if w.role != Some(wrendns_api::auth::Role::Admin)
        || w.agent.is_some()
        || companion_of_writer(&w.by).is_some()
    {
        return Err(forbidden(
            "removing all of a companion's block entries is an administrator's",
        ));
    }
    let me = created_by(companion);
    let (gone, kept): (Vec<RuleConfig>, Vec<RuleConfig>) = std::mem::take(&mut entries.rules)
        .into_iter()
        .partition(|r| {
            r.created_by.as_deref() == Some(me.as_str())
                && split_block_rule_id(r.id.as_str()).is_some_and(|(o, _)| o == companion)
        });
    entries.rules = kept;
    let Some(last) = gone.last() else {
        return Err(Problem::not_found(format!(
            "`{companion}` has no block entries"
        )));
    };
    let merged = crate::managed::merge(file, entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let also: crate::api_backend::AlsoStored = gone[..gone.len() - 1]
        .iter()
        .map(|r| (crate::managed::RULE, r.id.to_string(), None))
        .collect();
    let _ = src;
    Ok(ManagedPlan {
        name: last.id.to_string(),
        before: Some(serde_json::to_value(&gone).unwrap_or_default()),
        after: None,
        body: None,
        recent_queries: 0,
        impact: format!(
            "Removes {} block entr{} of companion `{companion}`; every node stops applying them with the next configuration version.",
            gone.len(),
            if gone.len() == 1 { "y" } else { "ies" }
        ),
        warnings: Vec::new(),
        also,
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// REQ: API-912 (T55.2, ADR-1139 point 3) - the audit of a lapsed companion entry: action
/// `companion.block.expire`, the companion as the actor and its reason filled.
pub(crate) fn audit_expiry(
    auth: &wrendns_api::auth::Auth,
    rule: &wrendns_api::model::RuleInfo,
    removed: &serde_json::Value,
    version: u64,
) -> bool {
    let Some((companion, entry)) = split_block_rule_id(&rule.id) else {
        return false;
    };
    if rule.created_by.as_deref() != Some(created_by(companion).as_str()) {
        return false;
    }
    let actor = wrendns_api::auth::Actor {
        name: created_by(companion),
        kind: "companion",
        remote: None,
        reason: rule.note.clone(),
        relay: None,
    };
    auth.record(
        &actor,
        ACTION_EXPIRE,
        &rule.id,
        &serde_json::json!({
            "companion": companion,
            "entry": entry,
            "domain": rule.domain,
            "reason": rule.note,
            "expires": rule.expires,
            "before": removed,
            "configVersion": version,
        }),
    );
    true
}

/// A companion's own block entries in `cfg` (the ones made by it, in its space).
#[cfg(test)]
pub(crate) fn entries_of<'a>(cfg: &'a Config, companion: &str) -> Vec<&'a RuleConfig> {
    let me = created_by(companion);
    cfg.rule
        .iter()
        .filter(|r| {
            r.created_by.as_deref() == Some(me.as_str())
                && split_block_rule_id(r.id.as_str()).is_some_and(|(o, _)| o == companion)
        })
        .collect()
}
