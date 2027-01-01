// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-908, CLD-920 (ADR-1096 point 5; T36.10a0) — this node's side of the compatibility
//! gate for new shared sections and secret kinds: the check the API and the file loader call, and
//! the record that lets health say a gate is holding a change back.
//!
//! The rule itself is `wrendns_cluster::gate`; nothing here is on the query path.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Mutex, PoisonError};

use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::Cluster;

/// Features whose first use was refused, until a later check passes.
static HELD: Mutex<BTreeSet<Feature>> = Mutex::new(BTreeSet::new());

fn held() -> std::sync::MutexGuard<'static, BTreeSet<Feature>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A test that made a gate refuse leaves no refusal standing for the tests that read `standing`.
#[cfg(test)]
pub(crate) fn forget_held() {
    held().clear();
}

/// The peers heard from and the full members the identity registry names (this node and removed
/// nodes left out): a registered member this process has not heard from since it started has
/// not reported its build, and the gate counts it as not knowing the feature.
pub(crate) fn judge(cluster: Option<&Cluster>, f: Feature) -> Result<(), gate::Refusal> {
    let Some(c) = cluster else {
        return gate::check_members(&[], &[], f);
    };
    let own = c.identity.meta.node_id.as_str();
    let removed = c.identity.removed();
    let registered: Vec<String> = c
        .identity
        .registry()
        .into_iter()
        .map(|n| n.node_id)
        .filter(|id| id != own && !removed.contains(id))
        .collect();
    gate::check_members(&c.members(), &registered, f)
}

/// Whether every member's build knows `f`, for a feature nobody asked for by name: no refusal is
/// recorded for health.
pub(crate) fn known(cluster: Option<&Cluster>, f: Feature) -> bool {
    judge(cluster, f).is_ok()
}

/// Judges `f` against `cluster`'s members (a standalone node has none, so it passes), records a
/// refusal for health, and returns the words that name the member and its version.
pub(crate) fn enforce(cluster: Option<&Cluster>, f: Feature) -> Result<(), String> {
    match judge(cluster, f) {
        Ok(()) => {
            #[cfg(not(test))] // see `standing`: the tests of the crate share the set
            held().remove(&f);
            Ok(())
        }
        Err(r) => {
            held().insert(f);
            Err(r.to_string())
        }
    }
}

/// The refusals still standing now: each held feature is judged again against the members as
/// they are, so a gate that has dropped away stops showing.
pub(crate) fn standing(cluster: Option<&Cluster>) -> Vec<String> {
    let features: Vec<Feature> = held().iter().copied().collect();
    let mut out = Vec::new();
    for f in features {
        match judge(cluster, f) {
            Ok(()) => {
                // The set is one per process. The tests of a whole crate share it, and any of them
                // reading the health of a cluster that knows the feature would take the entry away
                // from a test that is still asserting on it, so a test build leaves it in place
                // (the answer does not depend on the removal: each entry is judged again above).
                #[cfg(not(test))]
                held().remove(&f);
            }
            Err(r) => out.push(r.to_string()),
        }
    }
    out
}

/// REQ: DSC-908, DSC-910 (T36.10a; ADR-1096 point 5) - whether a configuration uses what an older
/// replica refuses to read: a `[[location]]` entry, or a `location` on a `[[client]]` (both are
/// shared, and `deny_unknown_fields` makes a build without them refuse the whole section).
pub(crate) fn uses_locations(cfg: &wrendns_config::Config) -> bool {
    !cfg.location.is_empty() || cfg.client.iter().any(|c| c.location.is_some())
}

/// REQ: FLT-906 (T40.9) - the RPZ lists `after` holds that `before` did not hold as they are now
/// (new, or changed): a member whose build does not know the format refuses a `format` field in
/// the replicated lists, so these wait for every member to announce `rpz_lists`.
pub(crate) fn new_rpz_lists(
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> bool {
    after
        .list
        .iter()
        .filter(|l| l.format == wrendns_config::ListFormat::Rpz)
        .any(|l| !before.list.iter().any(|b| b == l))
}

/// REQ: FLT-906 (T40.9) - `Ok` unless `after` holds a new or changed RPZ list while a member's
/// build does not know the format. Used by the API write path (dry runs too) and the file loader.
pub(crate) fn enforce_rpz(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !new_rpz_lists(before, after) {
        return Ok(());
    }
    enforce(cluster, Feature::RpzLists)
}

/// REQ: API-908, CLU-010 (T42.5) - `Ok` unless `after` sets a device link's setting anew (`fixed`,
/// `display_name`, `resolvers`) while a member's build does not know it. Taking one away never waits.
pub(crate) fn enforce_device_link_settings(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let new_fixed = after.client.iter().any(|c| {
        !c.fixed.is_empty()
            && !before
                .client
                .iter()
                .any(|b| b.id == c.id && b.fixed == c.fixed)
    });
    let new_name = after.group.iter().any(|g| {
        g.display_name.is_some()
            && !before
                .group
                .iter()
                .any(|b| b.name == g.name && b.display_name == g.display_name)
    });
    let new_resolvers =
        !after.clients.resolvers.is_empty() && after.clients.resolvers != before.clients.resolvers;
    if new_fixed || new_name || new_resolvers {
        return enforce(cluster, Feature::DeviceLinkSettings);
    }
    Ok(())
}

/// REQ: DNS-909, CLU-010 (T40.8, ADR-1201) - `Ok` unless `after` adds or changes an upstream with
/// `local_root` while a member's build does not know the field. An upstream only this node keeps
/// (`node_only`) is not shared, so it waits for no one; turning it off never does.
pub(crate) fn enforce_local_root(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .upstream
        .iter()
        .filter(|u| u.recursive.local_root && !u.node_only)
        .any(|u| !before.upstream.contains(u));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::LocalRoot)
}

/// REQ: DNS-908, CLU-010 (T40.7, ADR-1202) - `Ok` unless `after` changes `[edns]` to something
/// other than its defaults, or adds or changes a shared upstream with `cookies`, while a member's
/// build knows neither. Turning them off is never held.
pub(crate) fn enforce_edns_options(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let section = after.edns != before.edns && after.edns != wrendns_config::EdnsConfig::default();
    let upstream = after
        .upstream
        .iter()
        .filter(|u| u.recursive.cookies && !u.node_only)
        .any(|u| !before.upstream.contains(u));
    if !section && !upstream {
        return Ok(());
    }
    enforce(cluster, Feature::EdnsOptions)
}

/// REQ: CLU-010, OPS-008 (T51.8) - whether a configuration holds any relayed DHCP pool
/// (`[[dhcp.pool]]` with non-empty `relay_agents`), which an older replica refuses to parse
/// (`deny_unknown_fields`).
pub(crate) fn uses_dhcp_relay(cfg: &wrendns_config::Config) -> bool {
    cfg.dhcp
        .pool
        .iter()
        .any(wrendns_config::DhcpPoolConfig::is_relayed)
}

/// REQ: CLU-010, OPS-008 (T51.8) - `Ok` unless `after` holds a new or changed relayed DHCP pool
/// while a cluster member's build does not announce `dhcp_relay`. Removing a relayed pool or
/// clearing `relay_agents` is never held.
pub(crate) fn enforce_dhcp_relay(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_dhcp_relay(after) {
        return Ok(());
    }
    let new = after
        .dhcp
        .pool
        .iter()
        .filter(|p| p.is_relayed())
        .any(|p| !before.dhcp.pool.iter().any(|b| b == p));
    if !new {
        return Ok(());
    }
    enforce(cluster, Feature::DhcpRelay)
}

/// REQ: CLU-010, OPS-906 (T52.2) - `Ok` unless `after` holds a new or changed pool with boot entries
/// while a cluster member's build does not announce `dhcp_boot`. Removing the entries is never held.
pub(crate) fn enforce_dhcp_boot(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let new = after
        .dhcp
        .pool
        .iter()
        .any(|p| !p.boot.is_empty() && !before.dhcp.pool.contains(p));
    if !new {
        return Ok(());
    }
    enforce(cluster, Feature::DhcpBoot)
}

/// REQ: CLU-010, OPS-907 (T52.3) - the same for vendor entries and `dhcp_vendor`.
pub(crate) fn enforce_dhcp_vendor(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let new = after
        .dhcp
        .pool
        .iter()
        .any(|p| !p.vendor.is_empty() && !before.dhcp.pool.contains(p));
    if !new {
        return Ok(());
    }
    enforce(cluster, Feature::DhcpVendor)
}

/// REQ: CLU-010, OPS-908 (T52.4) - `Ok` unless `[dhcp.v6]` is set or changed while a member's build
/// does not announce `dhcp_v6`. Setting it back to its defaults is never held.
pub(crate) fn enforce_dhcp_v6(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if after.dhcp.v6.is_default() || after.dhcp.v6 == before.dhcp.v6 {
        return Ok(());
    }
    enforce(cluster, Feature::DhcpV6)?;
    // REQ: OPS-908 (T52.5) - what devices get came later than listening.
    if after.dhcp.v6.has_answer_settings() {
        return enforce(cluster, Feature::DhcpV6Answers);
    }
    Ok(())
}

/// REQ: DSC-908 (T36.10a) - the gate for the first location: `Ok` unless `after` starts using
/// locations (`before` did not) while a member's build does not know them. Used by the API write
/// path (dry runs too) and by the file loader on a reload; once the table is in use, every
/// member already knew it when it was let in, so later changes are not held. A node that joins
/// later with an older build refuses the table itself and says so (the replica's own refusal).
pub(crate) fn enforce_locations(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_locations(after) || uses_locations(before) {
        return Ok(());
    }
    enforce(cluster, Feature::Locations)
}

/// REQ: DSC-908, CLD-904 (T36.10b; ADR-1096 point 5) - whether a configuration uses the table of DNS
/// providers, which an older replica refuses to read (`deny_unknown_fields`).
pub(crate) fn uses_dns_providers(cfg: &wrendns_config::Config) -> bool {
    !cfg.dns_provider.is_empty()
}

/// REQ: DSC-908, CLD-904 (T36.10b) - the gate for the first DNS provider: `Ok` unless `after`
/// starts using the table (`before` did not) while a member's build does not know it. Used by the
/// API write path (dry runs too) and by the file loader on a reload, as [`enforce_locations`] is.
pub(crate) fn enforce_dns_providers(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_dns_providers(after) || uses_dns_providers(before) {
        return Ok(());
    }
    enforce(cluster, Feature::DnsProviders)
}

/// REQ: CLD-904 (T36.10b step b5, ADR-1115) - whether a configuration holds a `delegated` DNS
/// provider, which a build that does not know the kind refuses (the whole table with it).
pub(crate) fn uses_dns_delegation(cfg: &wrendns_config::Config) -> bool {
    cfg.dns_provider
        .iter()
        .any(wrendns_config::DnsProviderConfig::is_delegated)
}

/// REQ: CLD-904 (T36.10b step b5, ADR-1115) - the gate for a `delegated` provider: `Ok` unless
/// `after` holds a delegated entry that `before` did not hold as it is now (new or changed) while a
/// member's build does not announce `dns_provider_delegation`. Used by the API write path (dry
/// runs too) and by the file loader on a reload. Removing a delegated entry is never held.
pub(crate) fn enforce_dns_delegation(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let new = after
        .dns_provider
        .iter()
        .filter(|p| p.is_delegated())
        .any(|p| !before.dns_provider.iter().any(|b| b == p));
    if !new {
        return Ok(());
    }
    enforce(cluster, Feature::DnsProviderDelegation)
}

/// REQ: DSC-915, CLU-010 (T36.10e) - whether a configuration uses `[[dynamic_dns]]`, which an older
/// replica refuses to read.
pub(crate) fn uses_dynamic_dns(cfg: &wrendns_config::Config) -> bool {
    !cfg.dynamic_dns.is_empty()
}

/// REQ: DSC-915, CLU-010 (T36.10e) - the gate for the first dynamic DNS entry, judged as
/// [`enforce_dns_providers`] is.
pub(crate) fn enforce_dynamic_dns(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_dynamic_dns(after) || uses_dynamic_dns(before) {
        return Ok(());
    }
    enforce(cluster, Feature::DynamicDns)
}

/// REQ: DSC-917, CLU-010 (T36.10f) - whether a configuration uses `[[public_name]]`, which an older replica
/// refuses to read.
pub(crate) fn uses_public_names(cfg: &wrendns_config::Config) -> bool {
    !cfg.public_name.is_empty()
}

/// REQ: DSC-917, CLU-010 (T36.10f) - the gate for the first published name, as above.
pub(crate) fn enforce_public_names(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_public_names(after) || uses_public_names(before) {
        return Ok(());
    }
    enforce(cluster, Feature::PublicNames)
}

/// REQ: DSC-917, CLU-010 (ADR-1231 point 12) - `Ok` unless `after` adds or changes a published name that
/// stands for a location's WAN address while a member's build does not know those fields.
pub(crate) fn enforce_public_wan_names(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .public_name
        .iter()
        .filter(|d| d.location.is_some())
        .any(|d| !before.public_name.contains(d));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::PublicWanNames)
}

/// REQ: CLD-903, CLU-010 (T36.10d) - whether a configuration uses `[[certificate]]`, which an older replica
/// refuses to read.
pub(crate) fn uses_certificates(cfg: &wrendns_config::Config) -> bool {
    !cfg.certificate.is_empty()
}

/// REQ: API-918, CLU-010 - whether a configuration has the entry `_companions`, which a build that
/// knows `[[certificate]]` but not certificates for companions refuses.
pub(crate) fn uses_companion_certificates(cfg: &wrendns_config::Config) -> bool {
    wrendns_config::certificate::companions(cfg).is_some()
}

/// REQ: CLD-903, CLU-010 (T36.10d) - the gate for the first certificate, as above. REQ: API-918 - and
/// for the entry `_companions` whenever it appears or changes, whatever other entries there are. Both are
/// judged every time, so a hold that follows a refusal covers both.
pub(crate) fn enforce_certificates(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let mut refused = Vec::new();
    if uses_certificates(after) && !uses_certificates(before) {
        refused.extend(enforce(cluster, Feature::Certificates).err());
    }
    let entry = wrendns_config::certificate::companions(after);
    if entry.is_some() && entry != wrendns_config::certificate::companions(before) {
        refused.extend(enforce(cluster, Feature::CompanionCertificates).err());
    }
    if refused.is_empty() {
        Ok(())
    } else {
        Err(refused.join("; "))
    }
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — whether a configuration uses `[cloud]`, which an
/// older replica refuses to read (`deny_unknown_fields`).
pub(crate) fn uses_cloud(cfg: &wrendns_config::Config) -> bool {
    !cfg.cloud.is_default()
}

/// REQ: CLD-927 (ADR-1180 point 8) — whether a configuration names the home address of the DNS site,
/// which a build that knows only the rest of `[cloud]` refuses.
pub(crate) fn uses_home_addresses(cfg: &wrendns_config::Config) -> bool {
    !cfg.cloud.home_addresses.is_empty()
}

/// REQ: CLD-922 (T36.16b) — whether a configuration uses `[cloud.sync]`, which a build that knows only the
/// rest of `[cloud]` refuses.
pub(crate) fn uses_cloud_sync(cfg: &wrendns_config::Config) -> bool {
    !cfg.cloud.sync.is_default()
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the gate for the first `[cloud]` setting: `Ok` unless
/// `after` starts using `[cloud]` (`before` did not) while a member's build does not announce
/// `cloud`. Used by the file loader on reload and by the API write path.
pub(crate) fn enforce_cloud(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if uses_cloud(after) && !uses_cloud(before) {
        enforce(cluster, Feature::Cloud)?;
    }
    if uses_home_addresses(after) && !uses_home_addresses(before) {
        enforce(cluster, Feature::CloudHomeAddresses)?;
    }
    if uses_cloud_sync(after) && !uses_cloud_sync(before) {
        enforce(cluster, Feature::CloudSync)?;
    }
    Ok(())
}

/// REQ: API-906, CLU-010 (T31.20; ADR-1121 point 2) - whether a configuration uses `[[companion]]`,
/// which an older replica refuses to read (`deny_unknown_fields`).
pub(crate) fn uses_companions(cfg: &wrendns_config::Config) -> bool {
    !cfg.companion.is_empty()
}

/// REQ: API-912, CLU-010 (T55.2; ADR-1139) - whether any companion holds `block:write`, which an
/// older member rejects as an unknown scope.
pub(crate) fn uses_companion_blocks(cfg: &wrendns_config::Config) -> bool {
    cfg.companion
        .iter()
        .any(|c| c.scopes.iter().any(|s| s.as_str() == "block:write"))
}

/// REQ: API-906, CLU-010 (issue #555, ADR-1236) - whether any companion is only a link, a field that an
/// older member refuses.
pub(crate) fn uses_companion_links(cfg: &wrendns_config::Config) -> bool {
    cfg.companion.iter().any(|c| c.link)
}

/// REQ: API-920, CLU-010 (ADR-1248) - whether any companion has `node_facts` set to `on` or `off`, a key
/// that an older member refuses.
pub(crate) fn uses_companion_node_facts(cfg: &wrendns_config::Config) -> bool {
    cfg.companion
        .iter()
        .any(|c| c.node_facts != wrendns_config::companion::CompanionNodeFacts::Automatic)
}

/// REQ: API-921, CLU-010 (ADR-1254) - whether any companion has `edge_facts` set to `on` or `off`, a key
/// that an older member refuses.
pub(crate) fn uses_companion_edge_facts(cfg: &wrendns_config::Config) -> bool {
    cfg.companion
        .iter()
        .any(|c| c.edge_facts != wrendns_config::companion::CompanionEdgeFacts::Automatic)
}

/// REQ: API-917, CLU-010 (ADR-1237) - whether any companion holds `names:own`, which an older member rejects
/// as an unknown scope.
fn uses_own_names(cfg: &wrendns_config::Config) -> bool {
    cfg.companion
        .iter()
        .any(|c| c.scopes.iter().any(|s| s.as_str() == "names:own"))
}

/// REQ: API-906, API-912, CLU-010 (T31.20, T55.2; ADR-1121 point 2, ADR-1139, ADR-1236) - the gate for
/// the first companion entry, the first link and for newly granted `block:write` scopes. Used by the guarded/API write
/// path and by the file loader on reload.
pub(crate) fn enforce_companions(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if uses_companions(after) && !uses_companions(before) {
        enforce(cluster, Feature::Companions)?;
    }
    if uses_companion_blocks(after) && !uses_companion_blocks(before) {
        enforce(cluster, Feature::CompanionBlocks)?;
    }
    if uses_companion_links(after) && !uses_companion_links(before) {
        enforce(cluster, Feature::CompanionLinks)?;
    }
    if uses_own_names(after) && !uses_own_names(before) {
        enforce(cluster, Feature::CompanionNames)?;
    }
    if uses_companion_node_facts(after) && !uses_companion_node_facts(before) {
        enforce(cluster, Feature::CompanionNodeFacts)?;
    }
    if uses_companion_edge_facts(after) && !uses_companion_edge_facts(before) {
        enforce(cluster, Feature::CompanionEdgeFacts)?;
    }
    Ok(())
}

/// REQ: FLT-005, OBS-903, CLU-010 (T58.3; ADR-1148 point 4) - whether a configuration uses a match
/// kind an older member refuses to read: a quick rule with `match` other than the default, or
/// `names` in the log exclusions.
pub(crate) fn uses_match_kinds(cfg: &wrendns_config::Config) -> bool {
    cfg.rule.iter().any(|r| !r.match_kind.is_default()) || !cfg.exclusions.log.names.is_empty()
}

/// REQ: FLT-005, OBS-903, CLU-010 (T58.3) - `Ok` unless `after` starts using match kinds (`before`
/// did not) while a member's build does not announce `match_kinds`. Used by the file loader on
/// reload; the API write path judges the entry it is given.
pub(crate) fn enforce_match_kinds(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    if !uses_match_kinds(after) || uses_match_kinds(before) {
        return Ok(());
    }
    enforce(cluster, Feature::MatchKinds)
}

/// REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — `Ok` unless `after` adds or changes non-default
/// `[probe.network_dns]` or a `dns_down` / `dns_slow` / `dns_local` alert rule while a cluster
/// member does not announce `network_dns_checks`.
pub(crate) fn enforce_network_dns_checks(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed_probe = !after.probe.network_dns.is_default()
        && after.probe.network_dns != before.probe.network_dns;
    let is_net_dns_rule = |r: &wrendns_config::AlertRule| {
        matches!(
            r.when,
            wrendns_config::AlertWhen::DnsDown
                | wrendns_config::AlertWhen::DnsSlow
                | wrendns_config::AlertWhen::DnsLocal
        )
    };
    let changed_rule = after
        .alerts
        .rule
        .iter()
        .filter(|r| is_net_dns_rule(r))
        .any(|r| !before.alerts.rule.iter().any(|b| b == r));
    if !changed_probe && !changed_rule {
        return Ok(());
    }
    enforce(cluster, Feature::NetworkDnsChecks)
}

/// REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — whether any configured SNMP agent opts into a
/// milestone B health table (`if_counters`, `etherlike`, `host_resources`, `entity_sensor`).
pub(crate) fn uses_snmp_health_tables(cfg: &wrendns_config::Config) -> bool {
    cfg.discovery
        .snmp_agents
        .iter()
        .any(|a| a.tables.iter().any(|t| t.is_health_table()))
}

/// REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — `Ok` unless `after` adds or modifies an SNMP agent
/// carrying a health table not identically present in `before` while a cluster member does not
/// announce `snmp_health_tables`. Removing health tables is always allowed.
pub(crate) fn enforce_snmp_health_tables(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .discovery
        .snmp_agents
        .iter()
        .filter(|a| a.tables.iter().any(|t| t.is_health_table()))
        .any(|a| !before.discovery.snmp_agents.iter().any(|b| b == a));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::SnmpHealthTables)
}

/// REQ: DSC-919, CLU-010 (T31.10b, ADR-1118 point 2) — `Ok` unless `after` adds or modifies a
/// `device_quiet` alert rule (or a rule carrying `quiet_after_hours`) not identically present in
/// `before` while a cluster member does not announce `device_quiet`.
pub(crate) fn enforce_device_quiet(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let is_quiet_rule = |r: &wrendns_config::AlertRule| {
        r.when == wrendns_config::AlertWhen::DeviceQuiet || r.quiet_after_hours.is_some()
    };
    let changed = after
        .alerts
        .rule
        .iter()
        .filter(|r| is_quiet_rule(r))
        .any(|r| !before.alerts.rule.iter().any(|b| b == r));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::DeviceQuiet)
}

/// REQ: DSC-919, CLU-010 (T46.1, ADR-1131 point 11) — `Ok` unless `after` adds or modifies any M46
/// node alert rule (`is_network_alert_rule()`) not identically present in `before` while a cluster
/// member does not announce `network_alert_rules`.
pub(crate) fn enforce_network_alert_rules(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .alerts
        .rule
        .iter()
        .filter(|r| r.when.is_network_alert_rule())
        .any(|r| !before.alerts.rule.iter().any(|b| b == r));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::NetworkAlertRules)
}

/// REQ: DSC-926, CLU-010 (T31.15, ADR-1118 note (d)) — `Ok` unless `after` adds or modifies a
/// `cmdb_companion` alert rule not identically present in `before` while a cluster member does not
/// announce `cmdb_companion`.
pub(crate) fn enforce_cmdb_companion(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .alerts
        .rule
        .iter()
        .filter(|r| r.when == wrendns_config::AlertWhen::CmdbCompanion)
        .any(|r| !before.alerts.rule.iter().any(|b| b == r));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::CmdbCompanion)
}

/// REQ: API-917, CLU-010 (ADR-1237) — `Ok` unless `after` adds or changes a `companion_names` or
/// `companion_key_changed` alert rule while a member doesn't know the conditions.
pub(crate) fn enforce_companion_names_rule(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let changed = after
        .alerts
        .rule
        .iter()
        .filter(|r| {
            matches!(
                r.when,
                wrendns_config::AlertWhen::CompanionNames
                    | wrendns_config::AlertWhen::CompanionKeyChanged
            )
        })
        .any(|r| !before.alerts.rule.iter().any(|b| b == r));
    if !changed {
        return Ok(());
    }
    enforce(cluster, Feature::CompanionNames)
}

/// REQ: API-919, CLU-010 (ADR-1242) - `Ok` unless `after` sets `companion_discovery` or `shared_name` anew while a
/// member's build doesn't know them. Going back to a default never waits.
pub(crate) fn enforce_companion_discovery(
    cluster: Option<&Cluster>,
    before: &wrendns_config::Config,
    after: &wrendns_config::Config,
) -> Result<(), String> {
    let (b, a) = (&before.local, &after.local);
    let off = !a.companion_discovery && b.companion_discovery;
    let named = a.shared_name.is_some() && a.shared_name != b.shared_name;
    if off || named {
        enforce(cluster, Feature::CompanionDiscovery)?;
    }
    // REQ: DNS-911, CLU-010 (ADR-1245) - the same for "always" and "never" of the home's domain; going
    // back to automatic never waits.
    if a.home_domain_answer.is_some() && a.home_domain_answer != b.home_domain_answer {
        enforce(cluster, Feature::HomeDomainAnswer)?;
    }
    Ok(())
}

/// REQ: API-919, DNS-911, CLU-010 (ADR-1242, ADR-1245) - what a write of `[local]` waits for because the files
/// set one of the newer fields: it is then in every stored entry, whatever the request says. What a
/// request sets itself is [`enforce_companion_discovery`]'s.
pub(crate) fn files_set_local_feature(files: &wrendns_config::Config) -> Option<Feature> {
    let set = |key: &str| files.file_set.iter().any(|k| k == key);
    if set("local.home_domain_answer") {
        // A member that knows this one knows the two older ones.
        Some(Feature::HomeDomainAnswer)
    } else if set("local.companion_discovery") || set("local.shared_name") {
        Some(Feature::CompanionDiscovery)
    } else {
        None
    }
}

/// The gated tables a start-up hold can keep out: locations (with the clients' pins), DNS
/// providers, delegated providers, `[cloud]` with its home address, and companions. A node holds the set of
/// them its configuration uses.
pub(crate) const HOLDABLE: [Feature; 14] = [
    Feature::Locations,
    Feature::DnsProviders,
    Feature::DnsProviderDelegation,
    Feature::Cloud,
    Feature::Companions,
    Feature::DynamicDns,
    Feature::CloudHomeAddresses,
    Feature::PublicNames,
    Feature::CloudSync,
    Feature::CompanionLinks,
    Feature::Certificates,
    Feature::CompanionCertificates,
    Feature::CompanionNodeFacts,
    Feature::CompanionEdgeFacts,
];

/// Whether `cfg` uses the gated table of `f` (only the [`HOLDABLE`] ones).
pub(crate) fn uses(cfg: &wrendns_config::Config, f: Feature) -> bool {
    match f {
        Feature::Locations => uses_locations(cfg),
        Feature::DnsProviders => uses_dns_providers(cfg),
        Feature::DnsProviderDelegation => uses_dns_delegation(cfg),
        Feature::Cloud => uses_cloud(cfg),
        Feature::CloudHomeAddresses => uses_home_addresses(cfg),
        Feature::CloudSync => uses_cloud_sync(cfg),
        Feature::Companions => uses_companions(cfg),
        Feature::CompanionLinks => uses_companion_links(cfg),
        Feature::DynamicDns => uses_dynamic_dns(cfg),
        Feature::PublicNames => uses_public_names(cfg),
        Feature::Certificates => uses_certificates(cfg),
        Feature::CompanionCertificates => uses_companion_certificates(cfg),
        Feature::CompanionNodeFacts => uses_companion_node_facts(cfg),
        Feature::CompanionEdgeFacts => uses_companion_edge_facts(cfg),
        _ => false,
    }
}

/// The holdable features `cfg` uses.
pub(crate) fn features_used(cfg: &wrendns_config::Config) -> Vec<Feature> {
    HOLDABLE.into_iter().filter(|f| uses(cfg, *f)).collect()
}

/// Takes the entries of `f` out of `cfg`.
pub(crate) fn strip(cfg: &mut wrendns_config::Config, f: Feature) {
    match f {
        // A dynamic DNS entry names a location and a provider: it goes when either table does. So does a
        // published name (REQ: DSC-917): without the locations nobody knows which names are private.
        Feature::Locations => {
            strip_locations(cfg);
            cfg.dynamic_dns.clear();
            cfg.public_name.clear();
            cfg.certificate.clear();
        }
        Feature::DnsProviders => {
            cfg.dns_provider.clear();
            cfg.dynamic_dns.clear();
            cfg.public_name.clear();
            cfg.certificate.clear();
        }
        Feature::DynamicDns => cfg.dynamic_dns.clear(),
        Feature::PublicNames => cfg.public_name.clear(),
        Feature::Certificates => cfg.certificate.clear(),
        // REQ: API-918 - the cluster's own entries stay and are renewed.
        Feature::CompanionCertificates => cfg.certificate.retain(|c| !c.is_companions()),
        Feature::DnsProviderDelegation => cfg.dns_provider.retain(|p| !p.is_delegated()),
        Feature::Cloud => cfg.cloud = wrendns_config::CloudConfig::default(),
        Feature::CloudHomeAddresses => cfg.cloud.home_addresses.clear(),
        Feature::CloudSync => cfg.cloud.sync = wrendns_config::CloudSync::default(),
        Feature::Companions => cfg.companion.clear(),
        Feature::CompanionLinks => cfg.companion.retain(|c| !c.link),
        // REQ: API-920 - only the key goes. The node judges the right from the configuration with
        // it (`node_facts::entry`), so an `off` still holds here.
        Feature::CompanionNodeFacts => {
            for c in &mut cfg.companion {
                c.node_facts = wrendns_config::companion::CompanionNodeFacts::Automatic;
            }
        }
        // REQ: API-921 - the same for the edge facts.
        Feature::CompanionEdgeFacts => {
            for c in &mut cfg.companion {
                c.edge_facts = wrendns_config::companion::CompanionEdgeFacts::Automatic;
            }
        }
        _ => {}
    }
}

/// A [`HOLDABLE`] feature as a bit (locations 1, DNS providers 2, delegated providers 4, cloud 8,
/// companions 16, dynamic DNS 32, the home address 64, published names 128, the policy sync
/// 256, companions that are only a link 512, certificates 1024, certificates for companions 2048,
/// who may read node facts 4096, who may read
/// edge facts 8192).
/// The set is this process's own and is never stored or sent.
const fn bit(f: Feature) -> u16 {
    match f {
        Feature::Locations => 1,
        Feature::DnsProviders => 2,
        Feature::DnsProviderDelegation => 4,
        Feature::Cloud => 8,
        Feature::Companions => 16,
        Feature::DynamicDns => 32,
        Feature::CloudHomeAddresses => 64,
        Feature::PublicNames => 128,
        Feature::CloudSync => 256,
        Feature::CompanionLinks => 512,
        Feature::Certificates => 1024,
        Feature::CompanionCertificates => 2048,
        Feature::CompanionNodeFacts => 4096,
        Feature::CompanionEdgeFacts => 8192,
        _ => 0,
    }
}

/// REQ: DSC-908 (T36.10a; ADR-1104 point 5, the owner's decision of 2026-11-26) - the locations a
/// primary holds out until the gate can pass. REQ: CLD-904 (T36.10b) - generalised to a set of
/// features: the DNS providers are held the same way (they change no DNS answer, so the hold only
/// strips them from what is served and published). A primary (or a standalone node made a primary)
/// that starts with a file holding a location, or a client pin, does not know yet whether every
/// member announces the feature: it starts and serves DNS, but leaves the location entries and
/// the device pins out of the configuration it serves and publishes, and says why in health. When
/// the members have been heard and all announce the feature the entries are applied without a
/// restart. A node with no cluster is never held.
pub(crate) struct Hold {
    /// Entries are held out.
    active: AtomicBool,
    /// The features held out, as bits (see [`bit`]); meaningful while `active`.
    features: AtomicU16,
    /// REQ: API-918 - the features that stay held after the release reload that runs now.
    keep: AtomicU16,
    /// A release reload is running: it builds the configuration with the entries, and the hold
    /// stays on (the blob stays stripped) until that reload has applied them.
    releasing: AtomicBool,
    /// The last release reload did not apply the entries.
    reload_failed: AtomicBool,
    /// Why the entries were dropped, when the node stopped leading before they were published.
    lost: Mutex<Option<String>>,
}

/// The hold of this process.
pub(crate) static HOLD: Hold = Hold::new();

impl Hold {
    pub(crate) const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            features: AtomicU16::new(0),
            keep: AtomicU16::new(0),
            releasing: AtomicBool::new(false),
            reload_failed: AtomicBool::new(false),
            lost: Mutex::new(None),
        }
    }

    fn lost(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.lost.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The gate for every held feature: the first one a member does not know is the refusal.
    fn judge_held(&self, cluster: Option<&Cluster>) -> Result<(), gate::Refusal> {
        for f in self.held_features() {
            judge(cluster, f)?;
        }
        Ok(())
    }

    /// Whether the locations are being held out now.
    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// The features held out now (empty when no hold stands).
    pub(crate) fn held_features(&self) -> Vec<Feature> {
        if !self.active() {
            return Vec::new();
        }
        let bits = self.features.load(Ordering::Relaxed);
        HOLDABLE
            .into_iter()
            .filter(|f| bits & bit(*f) != 0)
            .collect()
    }

    /// At start-up: when `clustered_primary` and `cfg` uses locations or DNS providers, takes
    /// them out of `cfg` and starts holding. Returns whether it did. `already_published`: the
    /// version the cluster last got already carried them, so every member knew the tables when it
    /// was let in and a restart holds nothing (ADR-1096 point 5; ADR-1104 point 5).
    #[cfg(test)] // the server calls `at_start_for` with what was published per feature
    pub(crate) fn at_start(
        &self,
        cfg: &mut wrendns_config::Config,
        clustered_primary: bool,
        already_published: bool,
    ) -> bool {
        let published: &[Feature] = if already_published { &HOLDABLE } else { &[] };
        self.at_start_for(cfg, clustered_primary, published)
    }

    /// [`Hold::at_start`] with the features the last published version already carried named
    /// one by one: a cluster that runs locations has not yet run DNS providers, so the first
    /// provider in a file is held although the locations are not.
    pub(crate) fn at_start_for(
        &self,
        cfg: &mut wrendns_config::Config,
        clustered_primary: bool,
        already_published: &[Feature],
    ) -> bool {
        if !clustered_primary {
            return false;
        }
        let held: Vec<Feature> = features_used(cfg)
            .into_iter()
            .filter(|f| !already_published.contains(f))
            .collect();
        if held.is_empty() {
            return false;
        }
        for f in &held {
            strip(cfg, *f);
        }
        self.begin_with(&held);
        true
    }

    /// Starts holding `features`.
    pub(crate) fn begin_with(&self, features: &[Feature]) {
        *self.lost() = None;
        self.reload_failed.store(false, Ordering::Relaxed);
        self.releasing.store(false, Ordering::Relaxed);
        self.keep.store(0, Ordering::Relaxed);
        self.features.store(
            features.iter().fold(0, |b, f| b | bit(*f)),
            Ordering::Relaxed,
        );
        self.active.store(true, Ordering::Relaxed);
    }

    /// Puts the hold back after a release whose reload did not apply the entries.
    pub(crate) fn resume(&self) {
        self.keep.store(0, Ordering::Relaxed);
        self.releasing.store(false, Ordering::Relaxed);
        self.reload_failed.store(true, Ordering::Relaxed);
        self.active.store(true, Ordering::Relaxed);
    }

    /// Ends the hold once the release reload has applied the entries. After a release of a part, it
    /// goes on for the rest.
    pub(crate) fn finish(&self) {
        let keep = self.keep.swap(0, Ordering::Relaxed);
        self.features.store(keep, Ordering::Relaxed);
        self.active.store(keep != 0, Ordering::Relaxed);
        self.releasing.store(false, Ordering::Relaxed);
        self.reload_failed.store(false, Ordering::Relaxed);
    }

    /// Tests only: ends the hold of the process.
    #[cfg(test)]
    pub(crate) fn clear(&self) {
        self.keep.store(0, Ordering::Relaxed);
        self.finish();
        *self.lost() = None;
    }

    /// For every later configuration the node builds while the hold stands (a release reload
    /// builds with the entries).
    pub(crate) fn apply(&self, cfg: &mut wrendns_config::Config) {
        if !self.active() {
            return;
        }
        let releasing = self.releasing.load(Ordering::Relaxed);
        let keep = self.keep.load(Ordering::Relaxed);
        for f in self.held_features() {
            if !releasing || keep & bit(f) != 0 {
                strip(cfg, f);
            }
        }
    }

    /// The words for health while the hold stands: the member that does not know the feature, or
    /// that the members have not been heard from yet; or, once the node stopped leading with the
    /// entries unpublished, that they were dropped.
    pub(crate) fn reason(&self, cluster: Option<&Cluster>) -> Option<String> {
        if !self.active() {
            return self.lost().clone();
        }
        Some(match self.judge_held(cluster) {
            Err(r) => hold_words(&r),
            Ok(()) if self.reload_failed.load(Ordering::Relaxed) => RELOAD_FAILED.to_owned(),
            Ok(()) => READY_WORDS.to_owned(),
        })
    }

    /// Decides whether the entries can be applied now (the gate passes, or this node is no longer
    /// the primary): `true` when the caller should reload. The hold stays on until the reload has
    /// applied the entries ([`Hold::finish`]), so nothing is published before. A node that no
    /// longer leads never published them: that is logged with the entries (`held`) and kept in
    /// health, and the hold ends without a reload (`false`), as a replica serves its primary's version.
    pub(crate) fn release(&self, cluster: Option<&Cluster>, held: &str) -> bool {
        if !self.active() {
            return false;
        }
        if cluster.is_some_and(|c| !c.is_primary()) {
            tracing::error!(
                entries = held,
                "locations: this node stopped leading before the held entries were published; they are not part of the cluster's configuration"
            );
            *self.lost() = Some(format!(
                "the held locations ({held}) were not published before this node stopped leading; entries that only a config file holds are not carried to the new primary, so keep the same file on that node, or create them through the API there"
            ));
            self.finish();
            return false;
        }
        // REQ: API-918 - `_companions` alone never keeps the cluster's own entries out (design
        // section 1): when only it is refused, the others are applied and it stays held.
        let refused: Vec<Feature> = (self.held_features().into_iter())
            .filter(|f| judge(cluster, *f).is_err())
            .collect();
        let keep = match refused.as_slice() {
            [] => 0,
            [Feature::CompanionCertificates] if self.held_features().len() > 1 => {
                bit(Feature::CompanionCertificates)
            }
            _ => return false,
        };
        self.keep.store(keep, Ordering::Relaxed);
        self.releasing.store(true, Ordering::Relaxed);
        self.reload_failed.store(false, Ordering::Relaxed);
        true
    }
}

/// Health's words when the gate passes but the reload that applies the held entries failed.
pub(crate) const RELOAD_FAILED: &str = "the reload that applies them failed; see the log";

/// Health's words when the gate passes and the entries have not been applied yet.
pub(crate) const READY_WORDS: &str = "every member knows them; applying the held entries";

/// The held entries, named: the `[[location]]` slugs, the pinned devices and the
/// `[[dns_provider]]` names of `cfg` (the build with them in).
pub(crate) fn describe_held(cfg: Option<&wrendns_config::Config>) -> String {
    let Some(cfg) = cfg else {
        return "none known".to_owned();
    };
    let slugs: Vec<&str> = cfg.location.iter().map(|l| l.slug.as_str()).collect();
    let pins: Vec<&str> = cfg
        .client
        .iter()
        .filter(|c| c.location.is_some())
        .map(|c| c.name.as_str())
        .collect();
    let providers: Vec<&str> = cfg.dns_provider.iter().map(|p| p.name.as_str()).collect();
    let companions: Vec<&str> = cfg.companion.iter().map(|c| c.id.as_str()).collect();
    // Name only what is actually held: a list with nothing in it is left out.
    let mut parts: Vec<String> = Vec::new();
    if !slugs.is_empty() {
        parts.push(format!("locations: {}", slugs.join(", ")));
    }
    if !pins.is_empty() {
        parts.push(format!("pinned devices: {}", pins.join(", ")));
    }
    if !providers.is_empty() {
        parts.push(format!("DNS providers: {}", providers.join(", ")));
    }
    if !cfg.cloud.lan_networks.is_empty() {
        parts.push(format!(
            "cloud LAN networks: {}",
            cfg.cloud.lan_networks.join(", ")
        ));
    }
    if !cfg.cloud.home_addresses.is_empty() {
        parts.push(format!(
            "home addresses: {}",
            cfg.cloud.home_addresses.join(", ")
        ));
    }
    if uses_cloud_sync(cfg) {
        parts.push("the policy sync of WrenDNS Cloud".to_owned());
    }
    if !companions.is_empty() {
        parts.push(format!("companions: {}", companions.join(", ")));
    }
    if !cfg.certificate.is_empty() {
        let names: Vec<&str> = cfg.certificate.iter().map(|d| d.name.as_str()).collect();
        parts.push(format!("certificates: {}", names.join(", ")));
    }
    if !cfg.public_name.is_empty() {
        let names: Vec<&str> = cfg.public_name.iter().map(|d| d.name.as_str()).collect();
        parts.push(format!("published names: {}", names.join(", ")));
    }
    if !cfg.dynamic_dns.is_empty() {
        let names: Vec<&str> = cfg
            .dynamic_dns
            .iter()
            .map(|d| d.location.as_str())
            .collect();
        parts.push(format!("dynamic DNS: {}", names.join(", ")));
    }
    if parts.is_empty() {
        return "none known".to_owned();
    }
    parts.join("; ")
}

/// Takes the `[[location]]` entries and the clients' `location` pins out of `cfg`.
pub(crate) fn strip_locations(cfg: &mut wrendns_config::Config) {
    cfg.location.clear();
    for c in &mut cfg.client {
        c.location = None;
    }
}

/// The hold's words: names the member (and its build) or says the members are not heard yet.
pub(crate) fn hold_words(r: &gate::Refusal) -> String {
    if r.blockers.iter().all(|b| b.version.is_empty()) {
        return "waiting to hear from the members".to_owned();
    }
    r.to_string()
}

/// REQ: DSC-908 - the hold, polled until it ends: every couple of seconds the gate is judged
/// again (members arrive, announce, or are upgraded), and when it passes the locations are applied
/// by a reload. A reload that does not apply them (the gate refused it after a member changed
/// between the two judgements, or the file was invalid) puts the hold back and the loop goes on,
/// so the entries are never dropped silently.
pub(crate) async fn release_loop(
    sources: std::sync::Arc<crate::http::Sources>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    release_loop_inner(sources, stop).await;
    LOOPING.store(false, Ordering::SeqCst);
}

/// Whether a [`release_loop`] runs (one per process).
static LOOPING: AtomicBool = AtomicBool::new(false);

/// Starts the release loop unless one runs.
pub(crate) fn ensure_release_loop(
    sources: &std::sync::Arc<crate::http::Sources>,
    stop: &tokio::sync::watch::Receiver<bool>,
) {
    if !LOOPING.swap(true, Ordering::SeqCst) {
        tokio::spawn(release_loop(std::sync::Arc::clone(sources), stop.clone()));
    }
}

/// REQ: DSC-908 (ADR-1104 point 5) - after a role change to primary: whether the reload was
/// refused by the locations or DNS providers gate (a promoted replica adopted entries an older member cannot
/// read). Then the hold begins on this node as well, the entries stay out of what it serves, and
/// the release loop applies them once the gate passes.
pub(crate) fn hold_after_refusal() -> bool {
    let refused: Vec<Feature> = {
        let h = held();
        HOLDABLE.into_iter().filter(|f| h.contains(f)).collect()
    };
    if refused.is_empty() {
        return false;
    }
    HOLD.begin_with(&refused);
    true
}

/// The pause before the next release attempt: 2 s after a success, else doubling up to 60 s.
pub(crate) fn next_wait(wait: u64, applied: bool) -> u64 {
    if applied { 2 } else { (wait * 2).min(60) }
}

async fn release_loop_inner(
    sources: std::sync::Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut wait = 2u64;
    while HOLD.active() {
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
        }
        let held = describe_held(sources.unheld.load_full().as_deref());
        if HOLD.release(sources.cluster.as_deref(), &held) {
            tracing::info!(
                "locations and DNS providers: every member knows them; applying the held entries"
            );
            let (tx, rx) = tokio::sync::oneshot::channel();
            let applied = sources.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false);
            if applied {
                // REQ: API-918 - the loop goes on when a part stays held.
                HOLD.finish();
                wait = next_wait(wait, true);
            } else {
                tracing::warn!(
                    "the reload did not apply the held locations and DNS providers; holding them and trying again"
                );
                HOLD.resume();
                wait = next_wait(wait, false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HOLDABLE, bit};

    // REQ: CLU-010 — two features with one bit would be held back and let through together.
    #[test]
    fn clu_010_every_holdable_feature_has_its_own_bit() {
        let mut seen = 0;
        for f in HOLDABLE {
            assert_eq!(bit(f).count_ones(), 1, "{f:?}");
            assert_eq!(seen & bit(f), 0, "{f:?} shares its bit");
            seen |= bit(f);
        }
    }
}
