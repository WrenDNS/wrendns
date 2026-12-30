// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (T36.10d, ADR-1232) - certificates as a managed kind: `[[certificate]]` entries made
//! through the API or UI, by name, shared by the cluster. Admin only, never an agent; the files win;
//! the first entry waits for every member's build.

use wrendns_api::ManagedWrite;
use wrendns_api::auth::Role;
use wrendns_api::model::{CertificateEntry, CertificateList};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::{CertificateConfig, Config};

use crate::api_backend::ManagedPlan;
use crate::http::Sources;
use crate::managed::Entries;

/// Who may change an entry: an admin, through the API (never an agent). A write whose role an older
/// node didn't send is refused until that node is upgraded.
fn may_change(role: Option<Role>, agent: Option<&str>) -> Result<(), Problem> {
    if agent.is_some() {
        return Err(
            Problem::new(Code::AgentNotAllowed, "agents can't change a certificate")
                .hint("Ask an admin to make this change in the UI."),
        );
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            "a change to a certificate needs an admin, and the node it was made on is too old to say who made it",
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            "only an admin can add, change or remove a certificate",
        )
        .hint("Ask an admin to make this change.")),
    }
}

fn parse(name: &str, body: &serde_json::Value) -> Result<CertificateConfig, Problem> {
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
    serde_json::from_value(v).map_err(|e| {
        Problem::new(
            Code::InvalidConfig,
            format!("the certificate `{name}`: {e}"),
        )
    })
}

/// REQ: CLD-903 (ADR-1232 point 2) - an admin's write confirms the names of a location's certificate. Left
/// out of a change, they stay the ones confirmed before; a new entry gets the ones the location has
/// now, which the answer (a dry run's too) shows. Given, they must be those, or the ones confirmed
/// before: what the admin saw may have changed since.
fn confirm(
    d: &mut CertificateConfig,
    cfg: &Config,
    before: Option<&CertificateConfig>,
) -> Result<(), Problem> {
    let now = d.current_names(cfg);
    if d.names.is_empty()
        && let Some(b) = before.filter(|b| !b.names.is_empty())
    {
        d.names.clone_from(&b.names);
        return Ok(());
    }
    if d.names.is_empty() {
        d.names = (now.iter())
            .filter_map(|n| wrendns_config::SafeString::new(n).ok())
            .collect();
        return Ok(());
    }
    let given = d.order_names();
    if now.is_empty() || given == now || before.is_some_and(|b| b.order_names() == given) {
        return Ok(());
    }
    Err(Problem::new(
        Code::InvalidConfig,
        format!(
            "certificate `{}`: names: the location's names are {} now, not {}",
            d.name,
            now.join(" and "),
            given.join(" and ")
        ),
    )
    .hint("Check the names again, then confirm them, or leave `names` out."))
}

/// What saving an entry leads to.
fn impact(cfg: &Config, d: &CertificateConfig) -> String {
    if !d.enabled {
        return "Nothing is ordered or renewed while it is off. A certificate in use is served until it ends.".to_owned();
    }
    // REQ: API-918 - it names nothing: the grants say what is ordered.
    if d.is_companions() {
        return "The primary orders certificates for approved companions only, those that an admin allows one, and renews them by itself. Each such name is public for ever, in the certificate logs.".to_owned();
    }
    format!(
        "The primary orders a certificate for {} and renews it by itself. These names are public for ever, in the certificate logs. {}{}",
        d.order_names().join(" and "),
        d.unconfirmed(cfg).map_or_else(String::new, |n| format!(
            "The location's names are {} now: they are not ordered until you confirm them. ",
            n.join(" and ")
        )),
        if d.staging {
            "It comes from the staging service, so browsers and phones do not trust it: when it worked, turn that off."
        } else {
            "Let's Encrypt gives at most 5 for the same names in 7 days."
        }
    )
}

/// 409 `upgrade_required`, naming the member, for the first entry, and for `_companions` when it
/// appears or changes (dry runs too).
fn gate(src: &Sources, after: &Config) -> Result<(), Problem> {
    let served = src.config.load_full();
    // REQ: API-918 - while the hold keeps only `_companions` out, the served configuration lacks it
    // though `after` has it: compare with the build kept before the strip, so that an unchanged held
    // entry is not taken for a new one and the cluster's own entries stay changeable.
    let before = match src.unheld.load_full() {
        Some(unheld)
            if crate::upgrade_gate::HOLD
                .held_features()
                .contains(&Feature::CompanionCertificates) =>
        {
            let mut before = (*served).clone();
            before.certificate.retain(|c| !c.is_companions());
            (before.certificate).extend(wrendns_config::certificate::companions(&unheld).cloned());
            std::sync::Arc::new(before)
        }
        _ => served,
    };
    crate::upgrade_gate::enforce_certificates(src.cluster.as_deref(), &before, after).map_err(
        |why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then repeat the write. DNS is unaffected.")
        },
    )
}

/// Plans a `PUT` or `DELETE` of an entry.
pub(crate) fn plan(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change(w.role, w.agent.as_deref())?;
    let name = w.name.trim().to_owned();
    let file = src.file_config.load_full();
    if file.certificate.iter().any(|d| d.name.as_str() == name) {
        return Err(Problem::new(
            Code::SetByFile,
            format!("the certificate `{name}` is defined in the configuration files, which win: it's read-only here"),
        )
        .hint("Change it in the configuration file."));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let find = |c: &Config| {
        c.certificate
            .iter()
            .find(|d| d.name.as_str() == name)
            .and_then(|d| serde_json::to_value(d).ok())
    };
    let before = find(&before_cfg);
    entries.certificate.retain(|(n, _)| *n != name);
    let mut saved = None;
    let body = if let Some(v) = &w.body {
        let mut d = parse(&name, v)?;
        let was = (before_cfg.certificate.iter()).find(|c| c.name.as_str() == name);
        confirm(&mut d, &before_cfg, was)?;
        let text = serde_json::to_string(&d).map_err(|e| Problem::internal(e.to_string()))?;
        entries.certificate.push((name.clone(), d.clone()));
        saved = Some(d);
        Some(text)
    } else {
        if before.is_none() {
            return Err(Problem::not_found(format!(
                "there is no certificate `{name}`"
            )));
        }
        None
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    // REQ: DSC-908, CLU-010 - the first entry waits for every member's build to know the table.
    gate(src, &merged)?;
    let mut warnings = Vec::new();
    if let Some(d) = &saved
        && let Some(c) = d.challenge(&merged, "x")
        && (merged.dns_provider.iter()).any(|p| p.name.as_str() == c.provider && p.dry_run)
    {
        warnings.push(format!(
            "The DNS provider `{}` is in dry run: nothing can be ordered until its first successful test.",
            c.provider
        ));
    }
    warnings.extend(wrendns_config::validate_config(&merged).unwrap_or_default());
    Ok(ManagedPlan {
        name: name.clone(),
        before,
        after: find(&merged),
        body,
        recent_queries: 0,
        impact: saved.as_ref().map_or_else(
            || {
                "The certificate is not renewed any more. The one in use is served until it ends."
                    .to_owned()
            },
            |d| impact(&merged, d),
        ),
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// The entries as this node configures them, without their state.
pub(crate) fn list(src: &Sources) -> CertificateList {
    let all_held = crate::upgrade_gate::HOLD.held_features();
    // REQ: API-918 - a held `_companions` alone says nothing about the other entries: its state says why.
    let companions_held = all_held.contains(&Feature::CompanionCertificates);
    let held = [
        Feature::Certificates,
        Feature::Locations,
        Feature::DnsProviders,
    ]
    .iter()
    .any(|f| all_held.contains(f));
    let cfg = if (held || companions_held)
        && let Some(c) = src.unheld.load_full()
    {
        c
    } else {
        src.config.load_full()
    };
    let file = src.file_config.load();
    let blocked = if held {
        crate::upgrade_gate::HOLD.reason(src.cluster.as_deref())
    } else if cfg.certificate.is_empty() {
        None
    } else {
        super::issuer(src).err()
    };
    let own = src.config.load();
    CertificateList {
        // REQ: API-918 - the card's part about the companions is the primary's to fill. It is there with the
        // entry, and also without it while a certificate was issued.
        companions: (wrendns_config::certificate::companions(&cfg).is_some()
            || crate::name_grants::certificate::View::of(src).any())
        .then(Default::default),
        items: cfg
            .certificate
            .iter()
            .map(|d| CertificateEntry {
                name: d.name.to_string(),
                source: if file.certificate.iter().any(|f| f.name == d.name) {
                    "file"
                } else {
                    "api"
                }
                .to_owned(),
                definition: serde_json::to_value(d).unwrap_or_default(),
                names: d.order_names(),
                new_names: d.unconfirmed(&cfg).unwrap_or_default(),
                listeners: own
                    .listen
                    .iter()
                    .filter(|l| l.certificate.as_ref() == Some(&d.name))
                    .map(crate::gate_host::key)
                    .collect(),
                state: None,
            })
            .collect(),
        blocked,
    }
}
