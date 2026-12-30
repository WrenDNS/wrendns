// REQ: OBS-010 (T27.1), API-901 — every `when` an alert rule accepts (the server's `AlertWhen`,
// wrendns-config). The Alerts form offers this list; the Rust test `obs_010_alert_conditions_match_ui`
// fails when the enum gains or loses a value this list doesn't have. Keep the order: the
// conditions the form offered first, then the ones added by T27.1.
export const alertConditions: string[] = [
  'upstream_down',
  'node_down',
  'sync_lag',
  'primary_unreachable',
  'list_failing',
  'list_stale',
  'servfail_rate',
  'anomaly',
  'new_device',
  'disk_full',
  'plan_pending',
  'update_available',
  'maintenance',
  'credential_redirected',
  'secrets_exported',
  'guarded_setting_changed',
  'slo_burn',
  'probe_failing',
  'cert_expiring',
  'rollout_failed',
  'cluster_pinned',
  'chatty_loop',
  'drill_report',
  // REQ: API-910 (T43.6) — updates from the web UI: a rollout that restored a node, and every
  // start, Retry and Continue the primary performed (sent to every destination without a rule).
  'update_failed',
  'update_action',
  // REQ: OBS-020 (T47.1, ADR-1161) — opt-in checks of the network DNS servers.
  'dns_down',
  'dns_slow',
  'dns_local',
  // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — configured device unseen for quiet_after_hours.
  'device_quiet',
  // REQ: DSC-919 (T46.1, ADR-1131 point 11) — M46 node alert rules.
  'infra_offline',
  'half_duplex',
  'interface_errors',
  'link_flapping',
  'infra_cpu',
  'infra_memory',
  'infra_temperature',
  'ip_conflict',
  'new_devices_burst',
  'dhcp_pool_full',
  // REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — alerts raised by the CMDB companion.
  'cmdb_companion',
  // REQ: API-917 (ADR-1237) — a companion that sets its own DNS names needs an administrator.
  'companion_names',
  // Sent to every destination without a rule, like the update conditions.
  'companion_key_changed',
];
