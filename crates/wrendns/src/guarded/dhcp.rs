// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905, CLU-903, API-902 (T51.3 stage 3; ADR-1132, ADR-956, ADR-978) — guarded appliers
//! for DHCPv4 serving switch-on (`dhcp-serve`), lease store restored (`dhcp-store-restored`), and
//! early end of the long safety wait (`dhcp-wait-end`).

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::BoxFuture;
use wrendns_api::guarded::GuardedCheck;
use wrendns_api::model::RouterStatus;
use wrendns_api::problem::{Code, Problem};
use wrendns_config::guarded::{
    DHCP_MEMBER_REMOVE_STATEMENT, DHCP_RECORD_NEW, DHCP_SERVE, DHCP_STORE_RESTORED, DHCP_V6_SERVE,
    DHCP_WAIT_END,
};
use wrendns_config::{Config, RouterConfig, RouterKind};
use wrendns_dhcp::control::Command;
use wrendns_dhcp::rules::guard::{
    GatewayReadStatus, PoolRange, RouterDhcpRange, SwitchOnInput, SwitchOnOutcome, SwitchOnRefusal,
    UnreadablePolicy, switch_on_check,
};
use wrendns_dhcp::types::{DurMs, WaitKind};

use super::engine::{Applier, CheckCx, Checked};
use super::host::{DhcpRouterView, Host};
use crate::routers::Network;

/// Primary router view payload tuple `(networks, statuses, networks_unreadable)`.
pub(crate) type PrimaryRouterPayload = (Vec<Network>, Vec<(String, RouterStatus)>, Vec<String>);

/// Domain audit action name for the DHCP guarded rows (kept alongside `settings.guarded`).
pub(crate) fn domain_audit_action(id: &str, value: &Value) -> Option<&'static str> {
    match id {
        DHCP_SERVE => {
            if parse_serve(value).unwrap_or(false) {
                Some("dhcp.serving.enable")
            } else {
                Some("dhcp.serving.disable")
            }
        }
        DHCP_V6_SERVE => Some(if parse_serve(value).unwrap_or(false) {
            "dhcp.v6.serving.enable"
        } else {
            "dhcp.v6.serving.disable"
        }),
        DHCP_STORE_RESTORED => Some("dhcp.store.restored"),
        DHCP_WAIT_END => Some("dhcp.wait.end"),
        DHCP_MEMBER_REMOVE_STATEMENT => Some("dhcp.member.remove_statement"),
        DHCP_RECORD_NEW => Some("dhcp.record.new"),
        _ => None,
    }
}

/// Parses `{"serve": true|false}` (or a bare boolean) for `dhcp-serve`.
pub(super) fn parse_serve(value: &Value) -> Result<bool, Problem> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Object(m) => match m.get("serve") {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(Problem::new(
                Code::InvalidConfig,
                "`serve` must be true or false",
            )),
        },
        _ => Err(Problem::new(
            Code::InvalidConfig,
            "expected `{\"serve\": true}` or `{\"serve\": false}`",
        )),
    }
}

/// Builds the merged [`DhcpRouterView`] from configured routers, local poll results, local
/// `rest/networkconf` readability, and (on a non-primary eligible node) the primary's router view.
///
/// REQ: OPS-905 (T51.3 stage 3) — a `rest/networkconf` failure counts as unreadable, not empty.
pub(crate) fn build_router_view(
    configured: &[RouterConfig],
    local_nets: &[Network],
    local_statuses: &HashMap<String, RouterStatus>,
    local_unreadable: &[String],
    primary: Option<&PrimaryRouterPayload>,
) -> DhcpRouterView {
    let mut nets: Vec<Network> = local_nets.to_vec();
    if let Some((primary_nets, _, _)) = primary {
        for n in primary_nets {
            if !nets
                .iter()
                .any(|x| x.subnet == n.subnet && x.prefix == n.prefix && x.router == n.router)
            {
                nets.push(n.clone());
            }
        }
    }

    let ranges: Vec<RouterDhcpRange> = nets
        .iter()
        .filter_map(|n| {
            let (start, end) = (n.dhcp_start?, n.dhcp_stop?);
            Some(RouterDhcpRange {
                router: n.router.clone(),
                network_name: n.name.clone(),
                start,
                end,
            })
        })
        .collect();

    let unifi_names: Vec<&str> = configured
        .iter()
        .filter(|r| r.kind == RouterKind::Unifi)
        .map(|r| r.name.as_str())
        .collect();

    let gateway_status = if unifi_names.is_empty() {
        GatewayReadStatus::NoUniFiConfigured
    } else {
        let mut unreadable: Vec<String> = Vec::new();
        for name in unifi_names {
            let local_st = local_statuses.get(name);
            let local_skipped = local_st.is_some_and(|st| st.state == "skipped");
            let ok = if local_skipped {
                primary.is_some_and(|(_, p_statuses, p_unreadable)| {
                    !p_unreadable.iter().any(|u| u == name)
                        && p_statuses
                            .iter()
                            .find(|(n, _)| n == name)
                            .is_some_and(|(_, st)| st.state == "ok" && st.error.is_none())
                })
            } else {
                !local_unreadable.iter().any(|u| u == name)
                    && local_st.is_some_and(|st| st.state == "ok" && st.error.is_none())
            };
            if !ok {
                unreadable.push(name.to_owned());
            }
        }
        if unreadable.is_empty() {
            GatewayReadStatus::ReadOk
        } else {
            GatewayReadStatus::Unreadable {
                routers: unreadable,
            }
        }
    };

    DhcpRouterView {
        ranges,
        gateway_status,
    }
}

/// Formats every refusal reason from [`switch_on_check`] into one operator-readable refusal.
fn format_refusals(reasons: &[SwitchOnRefusal], now_ms: i64) -> String {
    let parts: Vec<String> = reasons
        .iter()
        .map(|r| match r {
            SwitchOnRefusal::MinimumListenOnlyNotElapsed { until } => {
                let rem_secs = (until.0.saturating_sub(now_ms)).max(0) / 1000;
                format!(
                    "listen-only has not run for the required minimum yet ({rem_secs}s remaining)"
                )
            }
            SwitchOnRefusal::OtherServerSeen { servers } => {
                let list: Vec<String> = servers.iter().map(ToString::to_string).collect();
                format!(
                    "another DHCP server was observed on the network ({})",
                    list.join(", ")
                )
            }
            SwitchOnRefusal::UnifiOverlap {
                pool,
                router,
                network_name,
                range_start,
                range_end,
            } => format!(
                "pool `{pool}` overlaps UniFi router `{router}` network `{network_name}` DHCP range ({range_start}–{range_end})"
            ),
            SwitchOnRefusal::UnreadableGateway { routers } => format!(
                "configured UniFi gateway(s) could not be read so router DHCP overlap cannot be verified ({})",
                routers.join(", ")
            ),
        })
        .collect();
    format!("DHCP serving refused: {}", parts.join("; "))
}

/// REQ: OPS-905, API-902 (T51.3 stage 3; owner Q1 Option B decided 2026-12-05) — guarded
/// switch-on (`dhcp-serve`, `Immediate`).
pub(crate) struct DhcpServe {
    /// Policy when a configured UniFi gateway cannot be read (owner decision 2026-12-05:
    /// `WarnAndAudit`).
    pub(crate) unreadable_policy: UnreadablePolicy,
}

impl Default for DhcpServe {
    fn default() -> Self {
        Self {
            unreadable_policy: UnreadablePolicy::WarnAndAudit,
        }
    }
}

impl DhcpServe {
    #[cfg(test)]
    pub(crate) const fn with_policy(policy: UnreadablePolicy) -> Self {
        Self {
            unreadable_policy: policy,
        }
    }
}

struct EnablePreview {
    warnings: Vec<String>,
    checks: Vec<GuardedCheck>,
    acknowledgements: Vec<String>,
    pool_count: usize,
}

impl Applier for DhcpServe {
    fn current(&self, cfg: &Config) -> Value {
        json!({"serve": cfg.node.dhcp_serve})
    }

    fn overlay(&self, cfg: &mut Config, value: &Value) {
        if let Ok(serve) = parse_serve(value) {
            cfg.node.dhcp_serve = serve;
        }
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        let serve = parse_serve(cx.value)?;
        if !serve {
            return Ok(Checked {
                effect: format!(
                    "Stops DHCPv4 serving on {} and returns every pool to listen-only. Existing leases stay in the lease store.",
                    cx.node
                ),
                ..Checked::default()
            });
        }

        if !cx.cfg.dhcp.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "cannot switch DHCP serving on while `[dhcp] enabled` is false",
            ));
        }
        if cx.cfg.dhcp.pool.is_empty() {
            return Err(Problem::new(
                Code::InvalidConfig,
                "cannot switch DHCP serving on with no configured pools",
            ));
        }

        // REQ: CLU-010, CLU-903 (T51.6 AC4) — refuse cluster serving when any member lacks
        // `Feature::DhcpReplication`, and keep cluster serving (>1 eligible node) refused until T51.7.
        let cluster_info = cx.host.dhcp_cluster_info();
        if !cluster_info.old_nodes.is_empty() {
            return Err(Problem::new(
                Code::MembersTooOld,
                format!(
                    "cluster member(s) {} do not support DHCP lease replication; upgrade them first",
                    cluster_info.old_nodes.join(", ")
                ),
            ));
        }
        if let Some(reason) = cluster_info.serving_refused_reason {
            return Err(Problem::new(Code::InvalidConfig, reason));
        }

        let preview = self.build_enable_preview(cx, &cluster_info)?;
        let mode_desc = cluster_info.service_impact.as_ref().map_or_else(
            || "Single-node mode (section 1.1): no failover standby.".to_owned(),
            |si| {
                if cluster_info.clustered && cluster_info.eligible_count > 1 {
                    format!(
                        "{} (section 1.1: W {}s, Wl {}s): {}",
                        si.mode_label, si.w_secs, si.wl_secs, si.current_summary
                    )
                } else {
                    "Single-node mode (section 1.1): no failover standby.".to_owned()
                }
            },
        );
        Ok(Checked {
            effect: format!(
                "Enables DHCPv4 serving on {} for {} pool(s). {}",
                cx.node, preview.pool_count, mode_desc
            ),
            warnings: preview.warnings,
            checks: preview.checks,
            acknowledgements: preview.acknowledgements,
            weakening: true,
            ..Checked::default()
        })
    }
}

impl DhcpServe {
    fn build_enable_preview(
        &self,
        cx: &CheckCx<'_>,
        cluster_info: &wrendns_api::dhcp_api::DhcpClusterResponse,
    ) -> Result<EnablePreview, Problem> {
        let status = cx.host.dhcp_status();
        let obs = cx.host.dhcp_observations();
        let router_view = cx.host.dhcp_router_view();
        let now = cx.host.dhcp_boot_now();

        let pools: Vec<PoolRange> = cx
            .cfg
            .dhcp
            .pool
            .iter()
            .map(|p| PoolRange {
                name: p.name.as_str().to_owned(),
                start: p.range_start,
                end: p.range_end,
            })
            .collect();

        let min_secs = cx
            .cfg
            .dhcp
            .pool
            .iter()
            .map(|p| u64::from(p.listen_only_min_secs))
            .max()
            .unwrap_or(600);
        let minimum: DurMs = {
            #[cfg(feature = "e2e")]
            {
                crate::dhcp::e2e_fixture::listen_min_override_ms().unwrap_or_else(|| {
                    i64::try_from(min_secs.saturating_mul(1000)).unwrap_or(600_000)
                })
            }
            #[cfg(not(feature = "e2e"))]
            {
                i64::try_from(min_secs.saturating_mul(1000)).unwrap_or(600_000)
            }
        };

        let listen_since = status
            .pools
            .iter()
            .filter_map(|p| p.listen_only_since)
            .max()
            .unwrap_or(now);

        let mut servers_set: BTreeSet<Ipv4Addr> = BTreeSet::new();
        for p in &status.pools {
            for s in &p.servers_seen {
                servers_set.insert(s.addr);
            }
        }
        for s in &obs.servers_seen {
            servers_set.insert(s.server);
        }
        let servers_seen: Vec<Ipv4Addr> = servers_set.into_iter().collect();

        let input = SwitchOnInput {
            listen_since,
            now,
            minimum,
            servers_seen: &servers_seen,
            pools: &pools,
            router_ranges: &router_view.ranges,
            gateway_status: &router_view.gateway_status,
            unreadable_policy: self.unreadable_policy,
        };

        let warnings = match switch_on_check(&input) {
            SwitchOnOutcome::Refused(reasons) => {
                return Err(Problem::new(
                    Code::InvalidConfig,
                    format_refusals(&reasons, now.0),
                ));
            }
            SwitchOnOutcome::Allowed { warnings } => warnings,
        };

        let warnings = build_enable_warnings(warnings, &obs, cluster_info);
        let checks = build_enable_checks(min_secs, &router_view.gateway_status);
        let mut acknowledgements = Vec::new();
        if self.unreadable_policy == UnreadablePolicy::WarnAndAudit
            && let GatewayReadStatus::Unreadable { routers } = &router_view.gateway_status
        {
            acknowledgements.push(format!(
                "I verified that DHCP is off or non-overlapping on unreadable UniFi router(s): {}",
                routers.join(", ")
            ));
        }

        Ok(EnablePreview {
            warnings,
            checks,
            acknowledgements,
            pool_count: pools.len(),
        })
    }
}

fn build_enable_warnings(
    mut warnings: Vec<String>,
    obs: &crate::dhcp::observe::ObservationSnapshot,
    cluster_info: &wrendns_api::dhcp_api::DhcpClusterResponse,
) -> Vec<String> {
    let mut seen_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for c in &obs.claims {
        seen_ips.insert(c.ip);
    }
    for c in &obs.conflicts {
        seen_ips.insert(c.ip);
    }
    if seen_ips.is_empty() {
        warnings
            .push("Pool addresses already seen during listen-only: none observed yet.".to_owned());
    } else {
        let list: Vec<String> = seen_ips.iter().map(ToString::to_string).collect();
        warnings.push(format!(
            "Pool addresses already seen during listen-only: {}.",
            list.join(", ")
        ));
    }
    warnings.push(
        "Static devices must be outside the configured pool range (or given a reservation); listen-only cannot observe a static device that stayed silent."
            .to_owned(),
    );
    if cluster_info.clustered
        && cluster_info.eligible_count > 1
        && let Some(si) = cluster_info.service_impact.as_ref()
    {
        warnings.push(format!(
            "Cluster mode ({}, section 1.1): W = {}s, Wl = {}s. {}",
            si.mode_label, si.w_secs, si.wl_secs, si.current_summary
        ));
    } else {
        warnings.push(
            "Single-node mode (section 1.1): if this node stops, leased devices keep their addresses until expiry and no new addresses are handed out until this node returns."
                .to_owned(),
        );
    }
    warnings
}

fn build_enable_checks(min_secs: u64, gateway_status: &GatewayReadStatus) -> Vec<GuardedCheck> {
    vec![
        GuardedCheck {
            name: "listen_only_minimum".to_owned(),
            ok: true,
            detail: format!("Listen-only ran for at least {min_secs}s."),
        },
        GuardedCheck {
            name: "other_servers".to_owned(),
            ok: true,
            detail: "No other DHCP server observed.".to_owned(),
        },
        GuardedCheck {
            name: "unifi_overlap".to_owned(),
            ok: true,
            detail: match gateway_status {
                GatewayReadStatus::NoUniFiConfigured => "No UniFi router configured.".to_owned(),
                GatewayReadStatus::ReadOk => {
                    "No configured pool overlaps an active router DHCP range.".to_owned()
                }
                GatewayReadStatus::Unreadable { routers } => format!(
                    "Router overlap check skipped (unreadable: {}).",
                    routers.join(", ")
                ),
            },
        },
    ]
}

/// REQ: CLU-903, API-902 (T51.3 stage 3) — guarded `dhcp-store-restored` action.
/// Starts the long safety wait (`Wl`) through `Command::StoreRestored`.
pub(crate) struct DhcpStoreRestored;

impl Applier for DhcpStoreRestored {
    fn current(&self, _cfg: &Config) -> Value {
        Value::Null
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        if !cx.cfg.dhcp.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "DHCP is not enabled on this node",
            ));
        }
        Ok(Checked {
            effect: format!(
                "Marks {}'s DHCP lease store as restored from a backup and starts the long safety wait (Wl): no new addresses are handed out until Wl ends, while existing clients can still renew.",
                cx.node
            ),
            warnings: vec![
                "Single-node documented exception (ADR-1132): restoring an old disk image or rebuilding from a configuration backup taken before a lease-time raise without this typed action can hand one IPv4 address to two devices (no extra automatic wait is added)."
                    .to_owned(),
            ],
            ..Checked::default()
        })
    }

    fn act(
        &self,
        host: Arc<dyn Host>,
        node: String,
        _value: Value,
        _options: Value,
    ) -> BoxFuture<Result<String, Problem>> {
        Box::pin(async move {
            host.dhcp_command(Command::StoreRestored)?;
            Ok(format!(
                "Marked DHCP lease store restored on {node}; long safety wait (Wl) started."
            ))
        })
    }
}

/// REQ: CLU-903, API-902 (T51.3 stage 3) — guarded `dhcp-wait-end` action.
/// Ends the long safety wait (`Wl`) early through `Command::EndWait`, after showing seen and
/// renewed addresses in the preview and auditing the typed text under `dhcp.wait.end`.
pub(crate) struct DhcpWaitEnd;

impl Applier for DhcpWaitEnd {
    fn current(&self, _cfg: &Config) -> Value {
        Value::Null
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        if !cx.cfg.dhcp.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "DHCP is not enabled on this node",
            ));
        }
        let status = cx.host.dhcp_status();
        let obs = cx.host.dhcp_observations();
        let waiting_pools: Vec<&str> = status
            .pools
            .iter()
            .filter(|p| p.wait.is_some_and(|w| w.kind == WaitKind::Wl))
            .map(|p| p.pool.as_str())
            .collect();
        if waiting_pools.is_empty() {
            return Err(Problem::new(
                Code::InvalidConfig,
                "no DHCP pool on this node is currently in a long safety wait (Wl)",
            ));
        }

        let renewed_total: u32 = status
            .pools
            .iter()
            .map(|p| p.renewed_in_wait)
            .fold(0u32, u32::saturating_add);
        let mut seen_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
        for c in &obs.claims {
            seen_ips.insert(c.ip);
        }
        for c in &obs.conflicts {
            seen_ips.insert(c.ip);
        }
        let seen_summary = if seen_ips.is_empty() {
            "none".to_owned()
        } else {
            seen_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };

        Ok(Checked {
            effect: format!(
                "Ends the long safety wait (Wl) early on {} for pool(s): {}. Addresses seen during wait: {}. Clients renewed during wait: {}.",
                cx.node,
                waiting_pools.join(", "),
                seen_summary,
                renewed_total
            ),
            warnings: vec![
                "Confirming this action states that this node's lease store was not restored from an older copy; if older leases are still active on the network, ending Wl early can hand out a duplicate address."
                    .to_owned(),
            ],
            weakening: true,
            ..Checked::default()
        })
    }

    fn act(
        &self,
        host: Arc<dyn Host>,
        node: String,
        _value: Value,
        _options: Value,
    ) -> BoxFuture<Result<String, Problem>> {
        Box::pin(async move {
            host.dhcp_command(Command::EndWait)?;
            Ok(format!("Ended DHCP long safety wait (Wl) early on {node}."))
        })
    }
}

/// Parses `{"node": "<cluster-node-id>", "statement": "<typed text>"}` for removal by statement.
fn parse_remove_statement(value: &Value) -> Result<(String, String), Problem> {
    let obj = value.as_object().ok_or_else(|| {
        Problem::new(
            Code::InvalidConfig,
            "expected `{\"node\": \"<node-id>\", \"statement\": \"<statement>\"}`",
        )
    })?;
    let node = obj
        .get("node")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .ok_or_else(|| Problem::new(Code::InvalidConfig, "`node` must name a cluster member ID"))?;
    let statement = obj
        .get("statement")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.len() >= 10 && s.len() <= 512 && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            Problem::new(
                Code::InvalidConfig,
                "`statement` must state that the node is off and will not serve again (at least 10 characters)",
            )
        })?;
    Ok((node.to_owned(), statement.to_owned()))
}

/// REQ: CLU-903, API-902 (T51.6 AC3; ADR-1132 point 14) — guarded `dhcp-member-remove-statement`
/// action (admin-only, no agent token). Removes an unreachable member from the DHCP serving set,
/// starts `Wl`, records its confirm-by time on every node that stores the new version, and audits
/// under `dhcp.member.remove_statement` keeping the typed statement and preview.
pub(crate) struct DhcpMemberRemoveStatement;

impl Applier for DhcpMemberRemoveStatement {
    fn current(&self, _cfg: &Config) -> Value {
        Value::Null
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        if !cx.cfg.dhcp.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "DHCP is not enabled on this node",
            ));
        }
        let (target, statement) = parse_remove_statement(cx.value)?;
        let info = cx.host.dhcp_cluster_info();
        if !info.clustered {
            return Err(Problem::new(
                Code::InvalidConfig,
                "removal by statement requires a clustered DHCP deployment",
            ));
        }
        let Some(rec) = info.record.as_ref() else {
            return Err(Problem::new(
                Code::InvalidConfig,
                "no DHCP serving record exists on this node yet",
            ));
        };
        if !rec.set.iter().any(|id| id == &target) {
            return Err(Problem::new(
                Code::InvalidConfig,
                format!("member `{target}` is not in the DHCP serving set"),
            ));
        }
        let wl_secs = rec.lease_secs.saturating_add(rec.mclt_secs);
        Ok(Checked {
            effect: format!(
                "Removes `{target}` from DHCP serving record (e={}, v={}) by administrator statement (\"{}\"), starts the long safety wait Wl (~{} s), and records a confirm-by deadline on every serving node. After this completes, cluster removal (`DELETE /api/v1/cluster/nodes/{target}`) can proceed.",
                rec.epoch, rec.version, statement, wl_secs
            ),
            warnings: vec![format!(
                "Only confirm if `{target}` is permanently powered off and will never serve DHCP again (returning only with a fresh join token, empty data directory, and new node ID). A false statement while `{target}` still runs can hand one IPv4 address to two devices."
            )],
            weakening: true,
            ..Checked::default()
        })
    }

    fn act(
        &self,
        host: Arc<dyn Host>,
        node: String,
        value: Value,
        _options: Value,
    ) -> BoxFuture<Result<String, Problem>> {
        Box::pin(async move {
            let (target, _) = parse_remove_statement(&value)?;
            host.dhcp_remove_by_statement(target.clone()).await?;
            Ok(format!(
                "Removed `{target}` from the DHCP serving set by statement on {node}; long safety wait (Wl) started."
            ))
        })
    }
}

/// REQ: CLU-903, CLU-010, API-902 (T51.6; rule 2, ADR-1132 point 12) — guarded `dhcp-record-new`
/// action (admin-only, no agent token). Starts a new DHCP serving record naming this primary
/// active with all reachable eligible members in `set`, starts `Wl`, and audits under
/// `dhcp.record.new`.
pub(crate) struct DhcpRecordNew;

impl Applier for DhcpRecordNew {
    fn current(&self, _cfg: &Config) -> Value {
        Value::Null
    }

    fn check(&self, cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        if !cx.cfg.dhcp.enabled {
            return Err(Problem::new(
                Code::InvalidConfig,
                "DHCP is not enabled on this node",
            ));
        }
        let info = cx.host.dhcp_cluster_info();
        if !info.clustered {
            return Err(Problem::new(
                Code::InvalidConfig,
                "starting a new serving record requires a clustered DHCP deployment",
            ));
        }
        if !info.old_nodes.is_empty() {
            return Err(Problem::new(
                Code::MembersTooOld,
                format!(
                    "cluster member(s) {} do not support DHCP lease replication; upgrade them first",
                    info.old_nodes.join(", ")
                ),
            ));
        }
        let members: Vec<&str> = info
            .nodes
            .iter()
            .filter(|n| n.role != "witness")
            .map(|n| n.node_id.as_str())
            .collect();
        let member_list = if members.is_empty() {
            cx.node.to_owned()
        } else {
            members.join(", ")
        };
        let max_lease = cx
            .cfg
            .dhcp
            .pool
            .iter()
            .map(|p| u64::from(p.lease_time_secs))
            .max()
            .unwrap_or(u64::from(wrendns_config::dhcp::LEASE_DEFAULT_SECS));
        let max_mclt = cx
            .cfg
            .dhcp
            .pool
            .iter()
            .map(|p| u64::from(p.mclt_secs))
            .max()
            .unwrap_or(u64::from(wrendns_config::dhcp::MCLT_DEFAULT_SECS));
        Ok(Checked {
            effect: format!(
                "Starts a brand-new DHCP serving record on {} covering serving member(s): {}. Unreachable serving members are marked removed with confirm-by Wl (~{} s), and Wl starts immediately (existing clients can still renew).",
                cx.node,
                member_list,
                max_lease.saturating_add(max_mclt)
            ),
            warnings: vec![
                "Only switch on a new serving record after verifying no other cluster node is still actively handing out DHCP leases under a previous record; otherwise two devices can receive the same IPv4 address."
                    .to_owned(),
            ],
            weakening: true,
            ..Checked::default()
        })
    }

    fn act(
        &self,
        host: Arc<dyn Host>,
        node: String,
        _value: Value,
        _options: Value,
    ) -> BoxFuture<Result<String, Problem>> {
        Box::pin(async move {
            host.dhcp_new_record().await?;
            Ok(format!(
                "Started a new DHCP serving record on {node}; long safety wait (Wl) started."
            ))
        })
    }
}
