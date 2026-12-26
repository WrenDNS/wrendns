// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e, ADR-1230) - dynamic DNS as a managed kind: `[[dynamic_dns]]` entries made
//! through the API or UI, by location, shared by the cluster. Admin only, never an agent; the files
//! win; the first entry waits for every member's build. REQ: DSC-917 (T36.10f, ADR-1231) - so are the
//! `[[public_name]]` entries, by the public name.

use wrendns_api::ManagedWrite;
use wrendns_api::auth::Role;
use wrendns_api::model::{DynamicDnsEntry, DynamicDnsList, PublicNameEntry, PublicNameList};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::{Config, DynamicDnsConfig, PublicNameConfig};

use super::wan::Wanted;
use super::{Entry, Kind};
use crate::api_backend::ManagedPlan;
use crate::http::Sources;
use crate::managed::Entries;

/// Who may change an entry: an admin, through the API (never an agent). A write whose role an older
/// node didn't send is refused until that node is upgraded.
fn may_change(kind: Kind, role: Option<Role>, agent: Option<&str>) -> Result<(), Problem> {
    let what = match kind {
        Kind::Wan => "dynamic DNS",
        Kind::Name => "a published name",
    };
    if agent.is_some() {
        return Err(
            Problem::new(Code::AgentNotAllowed, format!("agents can't change {what}"))
                .hint("Ask an admin to make this change in the UI."),
        );
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            format!("a change to {what} needs an admin, and the node it was made on is too old to say who made it"),
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            format!("only an admin can add, change or remove {what}"),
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
    may_change(Kind::Wan, w.role, w.agent.as_deref())?;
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
        warnings.extend(dry_run_note(&before_cfg, d.provider.as_str()));
        if d.enabled
            && let Err(why) = super::router_of(&before_cfg, d.router.as_deref())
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

fn dry_run_note(cfg: &Config, provider: &str) -> Option<String> {
    in_dry_run(cfg, provider).then(|| {
            format!(
                "The DNS provider `{provider}` is in dry run: changes are recorded in the audit log and nothing is sent until its first successful test."
            )
        })
}

/// REQ: DSC-917 (T36.10f; ADR-1097 point 2, ADR-1231 points 2 to 5) - plans a `PUT` or `DELETE` of a
/// published name. What the admin confirms by saving is written into the entry: the device's MAC, the
/// record's address.
pub(crate) fn plan_name(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change(Kind::Name, w.role, w.agent.as_deref())?;
    let name = w.name.trim().to_owned();
    let file = src.file_config.load_full();
    if file.public_name.iter().any(|d| d.name.as_str() == name) {
        return Err(Problem::new(
            Code::SetByFile,
            format!("the published name `{name}` is defined in the configuration files, which win: it's read-only here"),
        )
        .hint("Change it in the configuration file."));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let find = |c: &Config| {
        c.public_name
            .iter()
            .find(|d| d.name.as_str() == name)
            .and_then(|d| serde_json::to_value(d).ok())
    };
    let before = find(&before_cfg);
    // An entry that is, or becomes, one for the home's own address: whoever changes it is signed in.
    let of_location = |v: &serde_json::Value| v.get("location").is_some_and(|l| !l.is_null());
    if !w.session && (before.iter().chain(&w.body).any(of_location)) {
        return Err(no_session());
    }
    entries.public_name.retain(|(n, _)| *n != name);
    let mut warnings = Vec::new();
    let mut saved = None;
    let (body, impact) = if let Some(v) = &w.body {
        let d = parse_name(&before_cfg, &name, v)?;
        warnings.extend(dry_run_note(&before_cfg, d.provider.as_str()));
        let text = serde_json::to_string(&d).map_err(|e| Problem::internal(e.to_string()))?;
        entries.public_name.push((name.clone(), d.clone()));
        saved = Some(d);
        (Some(text), String::new())
    } else {
        if before.is_none() {
            return Err(Problem::not_found(format!(
                "`{name}` is not a published name"
            )));
        }
        (
            None,
            "The node stops publishing the name. The record already published stays in public DNS: to take it away, turn the entry off and remove the record before you delete the entry.".to_owned(),
        )
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let impact = match &saved {
        Some(d) => judge_name(src, &merged, d, &mut warnings)?,
        None => impact,
    };
    // REQ: DSC-908, CLU-010 - the first entry waits for every member's build to know the table.
    let (cluster, running) = (src.cluster.as_deref(), src.config.load());
    crate::upgrade_gate::enforce_public_names(cluster, &running, &merged)
        .and_then(|()| crate::upgrade_gate::enforce_public_wan_names(cluster, &running, &merged))
        .map_err(|why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then repeat the write. DNS is unaffected.")
        })?;
    warnings.extend(wrendns_config::validate_config(&merged).unwrap_or_default());
    Ok(ManagedPlan {
        name: name.clone(),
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

/// REQ: DSC-917 (ADR-1231 point 12) - the refusal of a token for a name that stands for a location's WAN
/// address.
pub(super) fn no_session() -> Problem {
    Problem::new(
        Code::Forbidden,
        "a name for a location's internet address is changed only from an admin's signed-in session, never with a token",
    )
    .hint("Sign in to the web UI as an admin and make the change on the Locations page.")
}

fn wrong(why: impl Into<String>) -> Problem {
    Problem::new(Code::InvalidConfig, why.into())
}

/// Parses the body and fills in what it does not say and the admin so confirms.
fn parse_name(
    cfg: &Config,
    name: &str,
    body: &serde_json::Value,
) -> Result<PublicNameConfig, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (the entry's fields)",
        ));
    };
    if let Some(n) = obj.get("name").and_then(serde_json::Value::as_str)
        && n != name
    {
        return Err(Problem::invalid(format!(
            "the body's name `{n}` isn't the path's `{name}`"
        )));
    }
    let mut v = body.clone();
    v["name"] = serde_json::Value::String(name.to_owned());
    let mut d: PublicNameConfig = serde_json::from_value(v)
        .map_err(|e| wrong(format!("the published name `{name}`: {e}")))?;
    if let Some(device) = &d.device {
        let c = super::source::device(cfg, device.as_str())
            .ok_or_else(|| wrong(format!("no configured device is named `{device}`")))?;
        let macs = super::source::macs(c);
        let given = d
            .mac
            .as_ref()
            .map(|m| wrendns_config::dhcp::normalize_mac(m.as_str()).unwrap_or_default());
        let mac = match (given, macs.as_slice()) {
            (Some(m), have) if have.contains(&m) => m,
            (Some(_), _) => {
                return Err(wrong(format!(
                    "the device `{device}` does not have the MAC address in `mac`"
                )));
            }
            (None, [one]) => one.clone(),
            (None, []) => {
                return Err(wrong(format!(
                    "the device `{device}` is not recognised by a MAC address, so its address can't be followed safely: add its MAC to the device, or publish a record"
                )));
            }
            (None, _) => {
                return Err(wrong(format!(
                    "the device `{device}` has several MAC addresses: set `mac` to one of {}",
                    macs.join(", ")
                )));
            }
        };
        d.mac = Some(wrendns_config::SafeString::new(mac).map_err(wrong)?);
    } else if let Some(record) = &d.record {
        for v6 in [false, true] {
            if !(if v6 { d.ipv6 } else { d.ipv4 }) {
                continue;
            }
            let (field, t) = if v6 {
                ("address6", "AAAA")
            } else {
                ("address4", "A")
            };
            let have = super::source::record_addresses(cfg, record.as_str(), v6);
            let one = match (d.confirmed(v6), have.as_slice()) {
                (Some(a), have) if have.contains(&a) => a,
                (Some(_), _) => {
                    return Err(wrong(format!(
                        "no {t} record `{record}` holds the address in `{field}`"
                    )));
                }
                (None, [one]) => *one,
                (None, []) => {
                    return Err(wrong(format!(
                        "no shared {t} record is named `{record}` (a record kept on one node can't be published)"
                    )));
                }
                (None, _) => {
                    return Err(wrong(format!(
                        "the {t} record `{record}` holds several addresses: set `{field}` to one of them"
                    )));
                }
            };
            match one {
                std::net::IpAddr::V4(a) => d.address4 = Some(a),
                std::net::IpAddr::V6(a) => d.address6 = Some(a),
            }
        }
    }
    Ok(d)
}

/// REQ: DSC-917 (ADR-1097 point 2) - the checks of a write, made when the entry is saved: refused when
/// what it stands for may not be published now. An address nobody can tell yet is a warning: it is
/// checked before every write.
fn judge_name(
    src: &Sources,
    merged: &Config,
    d: &PublicNameConfig,
    warnings: &mut Vec<String>,
) -> Result<String, Problem> {
    let mut now = Vec::new();
    for rtype in Entry::Name(d.clone()).families() {
        let v6 = rtype == crate::dns_provider::RecordType::Aaaa;
        let entry = Entry::Name(d.clone());
        match super::wanted_now(super::worker(), src, merged, &entry, rtype, None) {
            Wanted::Address(a) => now.push(a.to_string()),
            Wanted::Refused { why, .. } | Wanted::Confirm(why) => {
                return Err(wrong(format!(
                    "`{}` {}: {why}{}",
                    d.name,
                    rtype.as_str(),
                    choices(src, merged, d, v6)
                )));
            }
            Wanted::None(why) => warnings.push(format!(
                "Nothing is published yet for {}: {why}.",
                rtype.as_str()
            )),
        }
    }
    if let Some(l) = d.location.as_ref().filter(|_| d.enabled) {
        let address = if now.is_empty() {
            String::new()
        } else {
            format!(": {}", now.join(" and "))
        };
        return Ok(format!(
            "Everyone on the internet can look up `{}` and see the internet address of `{l}`, your home's own address{address}. It follows the router's WAN address and opens no port. A record of that name that this node did not make is left alone until an admin adopts it.",
            d.name
        ));
    }
    Ok(if d.enabled {
        format!(
            "Everyone on the internet can look up `{}`{}. {} A record of that name that this node did not make is left alone until an admin adopts it.",
            d.name,
            if now.is_empty() {
                " and its address".to_owned()
            } else {
                format!(" and see {}", now.join(" and "))
            },
            if d.device.is_some() {
                "It follows the device's address as the router reports it."
            } else {
                "When the record changes, nothing more is written until an admin confirms the new address here."
            }
        )
    } else {
        format!(
            "Nothing is written while it is off. A record already published for `{}` stays in public DNS until an admin removes it.",
            d.name
        )
    })
}

/// The public addresses an admin can pick from, for the refusal of a device that has several.
fn choices(src: &Sources, cfg: &Config, d: &PublicNameConfig, v6: bool) -> String {
    let list = super::source::public_addresses(src, cfg, d, v6);
    if list.len() < 2 || d.confirmed(v6).is_some() {
        return String::new();
    }
    let list: Vec<String> = list.iter().map(ToString::to_string).collect();
    format!(
        " (`{}`: {})",
        if v6 { "address6" } else { "address4" },
        list.join(", ")
    )
}

/// The configuration the lists show, and why nothing of `kind` is published now.
fn shown(src: &Sources, kind: Kind) -> (std::sync::Arc<Config>, Option<String>) {
    let held = crate::upgrade_gate::HOLD.held_features();
    let held = [
        match kind {
            Kind::Wan => Feature::DynamicDns,
            Kind::Name => Feature::PublicNames,
        },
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
    let blocked = if held {
        crate::upgrade_gate::HOLD.reason(src.cluster.as_deref())
    } else if Entry::all(&cfg).all(|d| d.kind() != kind) {
        None
    } else {
        super::writer(src, kind).err()
    };
    (cfg, blocked)
}

const fn source_word(file: bool) -> &'static str {
    if file { "file" } else { "api" }
}

fn in_dry_run(cfg: &Config, provider: &str) -> bool {
    cfg.dns_provider
        .iter()
        .any(|p| p.name.as_str() == provider && p.dry_run)
}

/// The entries as this node configures them, without the state of their records.
pub(crate) fn list(src: &Sources) -> DynamicDnsList {
    let (cfg, blocked) = shown(src, Kind::Wan);
    let file = src.file_config.load();
    DynamicDnsList {
        items: cfg
            .dynamic_dns
            .iter()
            .map(|d| DynamicDnsEntry {
                location: d.location.to_string(),
                source: source_word(file.dynamic_dns.iter().any(|f| f.location == d.location))
                    .to_owned(),
                definition: serde_json::to_value(d).unwrap_or_default(),
                provider_dry_run: in_dry_run(&cfg, d.provider.as_str()),
                records: Vec::new(),
            })
            .collect(),
        blocked,
    }
}

/// REQ: DSC-917 (T36.10f) - the published names, the same way.
pub(crate) fn list_names(src: &Sources) -> PublicNameList {
    let (cfg, blocked) = shown(src, Kind::Name);
    let file = src.file_config.load();
    PublicNameList {
        items: cfg
            .public_name
            .iter()
            .map(|d| PublicNameEntry {
                name: d.name.to_string(),
                source: source_word(file.public_name.iter().any(|f| f.name == d.name)).to_owned(),
                definition: serde_json::to_value(d).unwrap_or_default(),
                provider_dry_run: in_dry_run(&cfg, d.provider.as_str()),
                records: Vec::new(),
            })
            .collect(),
        blocked,
    }
}
