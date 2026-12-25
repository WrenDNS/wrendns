// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, CLU-010, DSC-919 (T51.3 stage 1, ADR-1132) - DHCP pools and
//! reservations as managed kinds: `[[dhcp.pool]]` and `[[dhcp.reservation]]` entries made through the
//! API or UI, stored in `state.db` (by pool name, and by MAC) and shared by the cluster.
//!
//! - **Admin only.** An operator is refused (403); pools are never writable by agents, and
//!   reservations may only be planned/written by an admin or an admin-owned agent holding
//!   `config:write:dhcp` (T51.9). A forwarded write without a role (an older node) is refused
//!   (409 `upgrade_required`).
//! - **The files win.** A pool or reservation the configuration files define is read-only here (409
//!   `set_by_file`), and the reads say so.
//! - **The gate.** The first write waits until every cluster member runs a build that knows
//!   `[dhcp]` (409 `members_too_old`; dry runs too).
//! - **Lowering.** A lowered lease time or MCLT sets the matching "previous" value in the same
//!   change (`DhcpPoolConfig::record_lowering`).
//! - **Stored only.** Nothing here opens a socket or answers a client. A reservation never changes a
//!   client's group and never writes the CMDB: it is one row in `state.db` and the plan carries no
//!   other entry.
//!
//! The empty DHCP handle (`DhcpHandle`) lives in `api_backend.rs`.

use wrendns_api::ManagedWrite;
use wrendns_api::auth::Role;
use wrendns_api::dhcp_config_api::{
    DhcpBootBody, DhcpPoolBody, DhcpPoolEntry, DhcpPoolList, DhcpReservationBody,
    DhcpReservationEntry, DhcpReservationList, DhcpSubOptionBody, DhcpVendorBody,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{Config, DhcpPoolConfig, DhcpReservation, DhcpVendorEntry};

use crate::api_backend::ManagedPlan;
use crate::http::Sources;
use crate::managed::Entries;

/// Who may change a DHCP pool: an admin, through the API (never an agent). A write whose
/// role an older node didn't send is refused until that node is upgraded.
pub(crate) fn may_change_pool(role: Option<Role>, agent: Option<&str>) -> Result<(), Problem> {
    if agent.is_some() {
        return Err(
            Problem::new(Code::AgentNotAllowed, "agents can't change DHCP pools")
                .hint("Ask an admin to make this change in the UI."),
        );
    }
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            "this change to the DHCP configuration needs an admin, and the node it was made on is too old to say who made it",
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            "only an admin can add, change or remove a DHCP pool",
        )
        .hint("Ask an admin to make this change.")),
    }
}

/// REQ: OPS-008, AGT-007 (T51.9, ADR-1132) — who may change a DHCP reservation: an admin, or an
/// admin-owned agent token with the `config:write:dhcp` scope (enforced in `auth::agent::check`).
pub(crate) fn may_change_reservation(role: Option<Role>) -> Result<(), Problem> {
    match role {
        Some(Role::Admin) => Ok(()),
        None => Err(Problem::new(
            Code::UpgradeRequired,
            "this change to the DHCP configuration needs an admin, and the node it was made on is too old to say who made it",
        )
        .hint("Upgrade that node first, or make the change on the primary.")),
        Some(_) => Err(Problem::new(
            Code::Forbidden,
            "only an admin (or an admin-owned agent with config:write:dhcp) can add, change or remove a DHCP reservation",
        )
        .hint("Ask an admin to make this change.")),
    }
}

/// Parses an API body into a pool, named by the path.
pub(crate) fn parse_pool(name: &str, body: &serde_json::Value) -> Result<DhcpPoolConfig, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (a pool's fields)",
        ));
    };
    if let Some(n) = obj.get("name").and_then(serde_json::Value::as_str)
        && !n.is_empty()
        && n != name
    {
        return Err(Problem::invalid(format!(
            "the body's name `{n}` isn't the path's `{name}`"
        )));
    }
    let mut v = body.clone();
    v["name"] = serde_json::Value::String(name.to_owned());
    // A null for an optional field reads as left out.
    if let Some(o) = v.as_object_mut() {
        o.retain(|_, x| !x.is_null());
    }
    serde_json::from_value::<DhcpPoolConfig>(v)
        .map_err(|e| Problem::new(Code::InvalidConfig, format!("DHCP pool `{name}`: {e}")))
}

/// Parses an API body into a reservation, keyed by the path's MAC.
pub(crate) fn parse_reservation(
    mac: &str,
    body: &serde_json::Value,
) -> Result<DhcpReservation, Problem> {
    let Some(obj) = body.as_object() else {
        return Err(Problem::invalid(
            "the body must be a JSON object (a reservation's fields)",
        ));
    };
    let key = wrendns_config::normalize_mac(mac).ok_or_else(|| {
        Problem::new(
            Code::InvalidConfig,
            format!("`{mac}` is not a MAC address (aa:bb:cc:dd:ee:ff)"),
        )
    })?;
    if let Some(m) = obj.get("mac").and_then(serde_json::Value::as_str)
        && !m.is_empty()
        && wrendns_config::normalize_mac(m).as_deref() != Some(key.as_str())
    {
        return Err(Problem::invalid(format!(
            "the body's mac `{m}` isn't the path's `{mac}`"
        )));
    }
    let mut v = body.clone();
    v["mac"] = serde_json::Value::String(key.clone());
    if let Some(o) = v.as_object_mut() {
        o.retain(|_, x| !x.is_null());
    }
    serde_json::from_value::<DhcpReservation>(v).map_err(|e| {
        Problem::new(
            Code::InvalidConfig,
            format!("DHCP reservation `{key}`: {e}"),
        )
    })
}

/// REQ: CLU-010 (T51.3, ADR-1132) - the first release that knows `[dhcp]`, the pool and reservation
/// kinds: an older member refuses the section (`deny_unknown_fields`), so the first write waits until
/// every member runs this version (409 `members_too_old`). The workspace version is that release.
pub(crate) const DHCP_SINCE: (u64, u64, u64) = (1, 1, 0);

/// REQ: CLU-010 - 409 `members_too_old` naming the members while any runs a version older than
/// [`DHCP_SINCE`]; `members` is (node ID, version) for each member, this node included.
pub(crate) fn first_write_gate(members: &[(String, String)]) -> Option<Problem> {
    let mut p = crate::settings_kinds::members_too_old(members, DHCP_SINCE)?;
    p.detail = p
        .detail
        .replace("the network inventory", "DHCP")
        .replace("[discovery]", "[dhcp]");
    Some(p)
}

/// Whether the cluster, if there is one, lets the first DHCP row be written. `none_stored` is true
/// when no pool or reservation is stored yet.
///
/// REQ: CLU-010, CLU-903 (T51.3, T51.6 AC4) — refuses when any cluster member is older than
/// `DHCP_SINCE` OR does not announce `Feature::DhcpReplication`.
fn gate(src: &Sources, entries: &Entries, writing: bool) -> Result<(), Problem> {
    if !(writing && entries.dhcp_pools.is_empty() && entries.dhcp_reservations.is_empty()) {
        return Ok(());
    }
    let Some(c) = &src.cluster else {
        return Ok(());
    };
    let mut members: Vec<(String, String)> = c
        .members()
        .into_iter()
        .map(|m| (m.node_id, m.version))
        .collect();
    // This node is a member of its own cluster, and its own version is the gate's too.
    members.push((
        c.identity.meta.node_id.clone(),
        crate::build_info::VERSION.to_owned(),
    ));
    if let Some(p) = first_write_gate(&members) {
        return Err(p);
    }
    if let Err(msg) =
        crate::upgrade_gate::enforce(Some(c), wrendns_cluster::gate::Feature::DhcpReplication)
    {
        return Err(Problem::new(Code::MembersTooOld, msg));
    }
    Ok(())
}

fn set_by_file(what: &str, name: &str) -> Problem {
    Problem::new(
        Code::SetByFile,
        format!("DHCP {what} `{name}` is defined in the configuration files, which win: it's read-only here"),
    )
    .hint("Change it in the configuration file. The UI shows it as set by file.")
}

/// REQ: OPS-906, OPS-907 (ADR-1210) - what the preview says when a pool's boot or vendor entries
/// change: they can decide what code a device runs, or hand it to another controller.
fn option_warnings(before: Option<&DhcpPoolConfig>, after: &DhcpPoolConfig) -> Vec<String> {
    let mut out = Vec::new();
    if !after.vendor.is_empty() && before.is_none_or(|b| b.vendor != after.vendor) {
        let classes: Vec<&str> = after.vendor.iter().map(|v| v.class.as_str()).collect();
        out.push(format!(
            "Vendor options: devices whose vendor class starts with {} are sent to the controllers and servers named here, and may take their settings from them. Check every address. Other devices are not affected.",
            classes.join(", "),
        ));
    }
    if !after.boot.is_empty() && before.is_none_or(|b| b.boot != after.boot) {
        out.push(
            "Network boot: a device on this network that boots from the network runs the file named here, with full control of that device. Check every server and file name. Devices that do not ask to boot are not affected.".to_owned(),
        );
    }
    out
}

/// REQ: OPS-008 - plans a `PUT` or `DELETE` of a DHCP pool (see the module comment).
pub(crate) fn plan_pool(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change_pool(w.role, w.agent.as_deref())?;
    let name = w.name.trim().to_owned();
    if name.is_empty() {
        return Err(Problem::invalid("the name is empty"));
    }
    let file = src.file_config.load_full();
    if file.dhcp.pool.iter().any(|p| p.name.as_str() == name) {
        return Err(set_by_file("pool", &name));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let before_pool = before_cfg
        .dhcp
        .pool
        .iter()
        .find(|p| p.name.as_str() == name)
        .cloned();
    let before = before_pool
        .as_ref()
        .and_then(|p| serde_json::to_value(p).ok());
    let mut warnings_extra: Vec<String> = Vec::new();
    let stored = if let Some(v) = &w.body {
        let mut p = parse_pool(&name, v)?;
        // REQ: OPS-008 (ADR-1132 point 10) - a lowered lease time or MCLT sets the previous value
        // in the same change.
        if let Some(b) = &before_pool
            && p.record_lowering(b)
        {
            warnings_extra.push(format!(
                "Lease time or MCLT lowered: the previous values ({} s lease time, {} s MCLT) are kept in the pool, so clients that still hold the longer time are honoured.",
                p.previous_lease_time_secs.unwrap_or(p.lease_time_secs),
                p.previous_mclt_secs.unwrap_or(p.mclt_secs),
            ));
        }
        let text = serde_json::to_string(&p).map_err(|e| Problem::internal(e.to_string()))?;
        gate(src, &entries, true)?;
        entries.dhcp_pools.retain(|(n, _)| *n != name);
        entries.dhcp_pools.push((name.clone(), p));
        Some(text)
    } else {
        if before_pool.is_none() {
            return Err(Problem::not_found(format!(
                "no DHCP pool is named `{name}`"
            )));
        }
        entries.dhcp_pools.retain(|(n, _)| *n != name);
        None
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    // REQ: CLU-010, OPS-008 (T51.8) — writing a relayed pool waits until every cluster member
    // runs a build that announces `Feature::DhcpRelay`.
    if let Err(msg) =
        crate::upgrade_gate::enforce_dhcp_relay(src.cluster.as_deref(), &before_cfg, &merged)
    {
        return Err(Problem::new(Code::MembersTooOld, msg));
    }
    // REQ: CLU-010, OPS-906 (T52.2) - the same for a pool with boot entries.
    if let Err(msg) =
        crate::upgrade_gate::enforce_dhcp_boot(src.cluster.as_deref(), &before_cfg, &merged)
    {
        return Err(Problem::new(Code::MembersTooOld, msg));
    }
    // REQ: CLU-010, OPS-907 (T52.3) - and with vendor entries.
    if let Err(msg) =
        crate::upgrade_gate::enforce_dhcp_vendor(src.cluster.as_deref(), &before_cfg, &merged)
    {
        return Err(Problem::new(Code::MembersTooOld, msg));
    }
    if let Some(p) = merged.dhcp.pool.iter().find(|p| p.name.as_str() == name) {
        warnings_extra.extend(option_warnings(before_pool.as_ref(), p));
    }
    let after = merged
        .dhcp
        .pool
        .iter()
        .find(|p| p.name.as_str() == name)
        .and_then(|p| serde_json::to_value(p).ok());
    let mut warnings = wrendns_config::validate_config(&merged).unwrap_or_default();
    warnings.extend(warnings_extra);
    Ok(ManagedPlan {
        name,
        before,
        after,
        body: stored,
        recent_queries: 0,
        impact: "Stored and shared by the cluster with no restart. DNS answering is unaffected."
            .to_owned(),
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

/// REQ: OPS-008, DSC-919 - plans a `PUT` or `DELETE` of a DHCP reservation. The plan carries no other
/// entry: a reservation never writes the CMDB and never changes a client's group.
pub(crate) fn plan_reservation(
    src: &Sources,
    state: &wrendns_store::state::State,
    w: &ManagedWrite,
) -> Result<ManagedPlan, Problem> {
    may_change_reservation(w.role)?;
    let raw = w.name.trim();
    let Some(name) = wrendns_config::normalize_mac(raw) else {
        return Err(Problem::new(
            Code::InvalidConfig,
            format!("`{raw}` is not a MAC address (aa:bb:cc:dd:ee:ff)"),
        ));
    };
    let file = src.file_config.load_full();
    if file.dhcp.reservation.iter().any(|r| r.name() == name) {
        return Err(set_by_file("reservation", &name));
    }
    let mut entries: Entries = crate::managed::entries(state);
    let before_cfg: Config =
        crate::managed::merge(&file, &entries).unwrap_or_else(|_| (*file).clone());
    let find = |c: &Config| {
        c.dhcp
            .reservation
            .iter()
            .find(|r| r.name() == name)
            .and_then(|r| serde_json::to_value(r).ok())
    };
    let before = find(&before_cfg);
    let stored = if let Some(v) = &w.body {
        let r = parse_reservation(&name, v)?;
        let text = serde_json::to_string(&r).map_err(|e| Problem::internal(e.to_string()))?;
        gate(src, &entries, true)?;
        entries.dhcp_reservations.retain(|(n, _)| *n != name);
        entries.dhcp_reservations.push((name.clone(), r));
        Some(text)
    } else {
        if before.is_none() {
            return Err(Problem::not_found(format!(
                "no DHCP reservation for `{name}`"
            )));
        }
        entries.dhcp_reservations.retain(|(n, _)| *n != name);
        None
    };
    let merged = crate::managed::merge(&file, &entries)
        .map_err(|errs| Problem::new(Code::InvalidConfig, errs.join("; ")))?;
    let after = find(&merged);
    let warnings = wrendns_config::validate_config(&merged).unwrap_or_default();
    Ok(ManagedPlan {
        name,
        before,
        after,
        body: stored,
        recent_queries: 0,
        impact: "Stored and shared by the cluster with no restart. The device's client entry, its group and the CMDB are not changed.".to_owned(),
        warnings,
        also: Vec::new(),
        candidate: merged,
        redirect: None,
        node: None,
        hidden_by_file: false,
    })
}

fn vendor_body(v: &DhcpVendorEntry) -> DhcpVendorBody {
    DhcpVendorBody {
        class: v.class.to_string(),
        controller: v.controller.map(|a| a.to_string()),
        sub_options: v
            .sub_options
            .iter()
            .map(|o| DhcpSubOptionBody {
                code: o.code,
                ipv4: o.ipv4.iter().map(ToString::to_string).collect(),
                text: o.text.as_ref().map(ToString::to_string),
                u8_value: o.u8_value,
                u16_value: o.u16_value,
                u32_value: o.u32_value,
            })
            .collect(),
        tftp_name: v.tftp_name.as_ref().map(ToString::to_string),
        tftp_servers: v.tftp_servers.iter().map(ToString::to_string).collect(),
    }
}

fn pool_body(p: &DhcpPoolConfig) -> DhcpPoolBody {
    DhcpPoolBody {
        name: p.name.to_string(),
        network: p.network.to_string(),
        range_start: p.range_start.to_string(),
        range_end: p.range_end.to_string(),
        router: p.router.map(|a| a.to_string()),
        dns: p.dns.iter().map(ToString::to_string).collect(),
        domain: p.domain.as_ref().map(ToString::to_string),
        search: p.search.iter().map(ToString::to_string).collect(),
        ntp: p.ntp.iter().map(ToString::to_string).collect(),
        lease_time_secs: Some(p.lease_time_secs),
        t1_secs: p.t1_secs,
        t2_secs: p.t2_secs,
        mclt_secs: Some(p.mclt_secs),
        previous_lease_time_secs: p.previous_lease_time_secs,
        previous_mclt_secs: p.previous_mclt_secs,
        exclusions: p.exclusions.iter().map(ToString::to_string).collect(),
        listen_only_min_secs: Some(p.listen_only_min_secs),
        relay_agents: p.relay_agents.iter().map(ToString::to_string).collect(),
        boot: p
            .boot
            .iter()
            .map(|b| DhcpBootBody {
                client: serde_json::to_value(b.client)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                server: b.server.map(|a| a.to_string()),
                file: b.file.as_ref().map(ToString::to_string),
                url: b.url.as_ref().map(ToString::to_string),
            })
            .collect(),
        vendor: p.vendor.iter().map(vendor_body).collect(),
    }
}

fn reservation_body(r: &DhcpReservation) -> DhcpReservationBody {
    DhcpReservationBody {
        mac: r.name(),
        ip: r.ip.to_string(),
        hostname: r.hostname.as_ref().map(ToString::to_string),
        client: r.client.as_ref().map(ToString::to_string),
        note: r.note.as_ref().map(ToString::to_string),
    }
}

/// REQ: OPS-008 - the pools in effect, for `GET /api/v1/dhcp/pools`, each with where it comes from,
/// and the section's switches.
pub(crate) fn pools(src: &Sources) -> DhcpPoolList {
    let cfg = src.config.load();
    let file = src.file_config.load();
    DhcpPoolList {
        enabled: cfg.dhcp.enabled,
        eligible_nodes: cfg
            .dhcp
            .eligible_nodes
            .iter()
            .map(ToString::to_string)
            .collect(),
        switches_set_by_file: file.dhcp.enabled || !file.dhcp.eligible_nodes.is_empty(),
        items: cfg
            .dhcp
            .pool
            .iter()
            .map(|p| {
                let by_file = file.dhcp.pool.iter().any(|f| f.name == p.name);
                DhcpPoolEntry {
                    pool: pool_body(p),
                    source: if by_file { "file" } else { "api" }.to_owned(),
                    set_by_file: by_file,
                }
            })
            .collect(),
    }
}

/// REQ: OPS-008, DSC-919 - the reservations in effect, for `GET /api/v1/dhcp/reservations`.
pub(crate) fn reservations(src: &Sources) -> DhcpReservationList {
    let cfg = src.config.load();
    let file = src.file_config.load();
    DhcpReservationList {
        items: cfg
            .dhcp
            .reservation
            .iter()
            .map(|r| {
                let by_file = file.dhcp.reservation.iter().any(|f| f.name() == r.name());
                let client_name = r.client.as_ref().and_then(|id| {
                    cfg.client
                        .iter()
                        .find(|c| c.id.as_ref().is_some_and(|i| i.as_str() == id.as_str()))
                        .map(|c| c.name.to_string())
                });
                DhcpReservationEntry {
                    reservation: reservation_body(r),
                    source: if by_file { "file" } else { "api" }.to_owned(),
                    set_by_file: by_file,
                    client_name,
                }
            })
            .collect(),
    }
}

#[cfg(test)]
#[path = "dhcp_settings_tests.rs"]
mod tests;
