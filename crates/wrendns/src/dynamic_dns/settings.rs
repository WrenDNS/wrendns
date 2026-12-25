// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e, ADR-1230) - dynamic DNS as a managed kind: `[[dynamic_dns]]` entries made
//! through the API or UI, by location, shared by the cluster. Admin only, never an agent; the files
//! win; the first entry waits for every member's build.

use wrendns_api::ManagedWrite;
use wrendns_api::auth::Role;
use wrendns_api::model::{DynamicDnsEntry, DynamicDnsList};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::{Config, DynamicDnsConfig};

use crate::api_backend::ManagedPlan;
use crate::http::Sources;
use crate::managed::Entries;

/// Who may change an entry: an admin, through the API (never an agent). A write whose role an older
/// node didn't send is refused until that node is upgraded.
fn may_change(role: Option<Role>, agent: Option<&str>) -> Result<(), Problem> {
    if agent.is_some() {
        return Err(
            Problem::new(Code::AgentNotAllowed, "agents can't change dynamic DNS")
                .hint("Ask an admin to make this change in the UI."),
        );
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            "a change to dynamic DNS needs an admin, and the node it was made on is too old to say who made it",
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            "only an admin can add, change or remove dynamic DNS",
        )
        .hint("Ask an admin to make this change.")),
    }
}

/// Parses an API body into an entry for the location the path names.
fn parse(location: &str, body: &serde_json::Value) -> Result<DynamicDnsConfig, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (the entry's fields)",
        ));
    };
    if let Some(l) = obj.get("location").and_then(serde_json::Value::as_str)
        && l != location
    {
        return Err(Problem::invalid(format!(
            "the body's location `{l}` isn't the path's `{location}`"
        )));
    }
    let mut v = body.clone();
    v["location"] = serde_json::Value::String(location.to_owned());
    serde_json::from_value(v).map_err(|e| {
        Problem::new(
            Code::InvalidConfig,
            format!("dynamic DNS for `{location}`: {e}"),
        )
    })
}

/// Plans a `PUT` or `DELETE` of an entry.
pub(crate) fn plan(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change(w.role, w.agent.as_deref())?;
    let location = w.name.trim().to_owned();
    let file = src.file_config.load_full();
    if file
        .dynamic_dns
        .iter()
        .any(|d| d.location.as_str() == location)
    {
        return Err(Problem::new(
            Code::SetByFile,
            format!("dynamic DNS for `{location}` is defined in the configuration files, which win: it's read-only here"),
        )
        .hint("Change it in the configuration file."));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let find = |c: &Config| {
        c.dynamic_dns
            .iter()
            .find(|d| d.location.as_str() == location)
            .and_then(|d| serde_json::to_value(d).ok())
    };
    let before = find(&before_cfg);
    entries.dynamic_dns.retain(|(n, _)| *n != location);
    let mut warnings = Vec::new();
    let (body, impact) = if let Some(v) = &w.body {
        let d = parse(&location, v)?;
        if before_cfg
            .dns_provider
            .iter()
            .any(|p| p.name == d.provider && p.dry_run)
        {
            warnings.push(format!(
                "The DNS provider `{}` is in dry run: changes are recorded in the audit log and nothing is sent until its first successful test.",
                d.provider
            ));
        }
        if d.enabled
            && let Err(why) = super::router_of(&before_cfg, &d)
        {
            warnings.push(format!("Nothing is published yet: {why}."));
        }
        let text = serde_json::to_string(&d).map_err(|e| Problem::internal(e.to_string()))?;
        let impact = if d.enabled {
            format!(
                "`{}` follows the router's WAN address in public DNS, where anyone can read it, once the address has stood for {} seconds. A record of that name that this node did not make is left alone until an admin adopts it. No DNS answer of this node changes.",
                d.name, d.debounce_secs
            )
        } else {
            format!(
                "Nothing is written while it is off. A record already published for `{}` stays at the DNS host until an admin removes it.",
                d.name
            )
        };
        entries.dynamic_dns.push((location.clone(), d));
        (Some(text), impact)
    } else {
        if before.is_none() {
            return Err(Problem::not_found(format!(
                "location `{location}` has no dynamic DNS"
            )));
        }
        (
            None,
            "The node stops following the address. The record already published stays at the DNS host: to take it away, turn dynamic DNS off and remove the record before you delete the entry.".to_owned(),
        )
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    // REQ: DSC-908, CLU-010 - the first entry waits for every member's build to know the table.
    crate::upgrade_gate::enforce_dynamic_dns(src.cluster.as_deref(), &src.config.load(), &merged)
        .map_err(|why| {
        Problem::new(Code::UpgradeRequired, why)
            .hint("Upgrade the member named, then repeat the write. DNS is unaffected.")
    })?;
    warnings.extend(wrendns_config::validate_config(&merged).unwrap_or_default());
    Ok(ManagedPlan {
        name: location.clone(),
        before,
        after: find(&merged),
        body,
        recent_queries: 0,
        impact,
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// The entries as this node configures them, without the state of their records.
pub(crate) fn list(src: &Sources) -> DynamicDnsList {
    let held = crate::upgrade_gate::HOLD.held_features();
    let held = [
        Feature::DynamicDns,
        Feature::Locations,
        Feature::DnsProviders,
    ]
    .iter()
    .any(|f| held.contains(f));
    let cfg = if held && let Some(c) = src.unheld.load_full() {
        c
    } else {
        src.config.load_full()
    };
    let file = src.file_config.load();
    let blocked = if held {
        crate::upgrade_gate::HOLD.reason(src.cluster.as_deref())
    } else if cfg.dynamic_dns.is_empty() {
        None
    } else {
        super::writer(src, &cfg).err()
    };
    DynamicDnsList {
        items: cfg
            .dynamic_dns
            .iter()
            .map(|d| DynamicDnsEntry {
                location: d.location.to_string(),
                source: if file.dynamic_dns.iter().any(|f| f.location == d.location) {
                    "file"
                } else {
                    "api"
                }
                .to_owned(),
                definition: serde_json::to_value(d).unwrap_or_default(),
                provider_dry_run: cfg
                    .dns_provider
                    .iter()
                    .any(|p| p.name == d.provider && p.dry_run),
                records: Vec::new(),
            })
            .collect(),
        blocked,
    }
}
