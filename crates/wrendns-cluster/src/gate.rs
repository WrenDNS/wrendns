// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-908, CLD-920 (ADR-1096 point 5; T36.10a0) — the compatibility gate for new shared
//! sections and secret kinds.
//!
//! A released replica refuses a shared section it does not know and keeps its last applied
//! version, so the first entry of a new section (or the first secret of a new kind) must wait
//! until every member runs a build that knows it. Each member's heartbeat carries its build
//! version and the features it announces; `features!` is the table of them. One check
//! ([`check`]) serves the API and the file loader; it is pure and off the query path.

use std::fmt;

use crate::net::Member;

/// The one table of the gated features. A row makes the variant, its place in [`Feature::ALL`], the
/// name it is announced under and the words of a refusal, so there is no list to keep in step and no
/// count.
///
/// **To add a feature:** add a row at the end, in the commit that handles it end to end (what stands
/// here is announced: a row for something this build refuses would let the gate pass it), and its name
/// to `dsc_908_a_build_announces_only_the_features_it_handles`. When a merge conflicts here, keep both
/// rows. A name on the wire never changes.
macro_rules! features {
    ($($(#[$doc:meta])* $variant:ident: $name:literal, $what:literal;)+) => {
        /// A shared section or secret kind that older builds do not know.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Feature {
            $($(#[$doc])* $variant,)+
        }

        impl Feature {
            /// Every gated feature.
            pub const ALL: [Feature; [$($name,)+].len()] = [$(Self::$variant,)+];

            /// The name a build announces the feature under (wire: Hello `features`).
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// How the refusal names it ("which does not know ...").
            pub const fn what(self) -> &'static str {
                match self {
                    $(Self::$variant => $what,)+
                }
            }
        }
    };
}

features! {
    /// The `[[location]]` table (DSC-908).
    Locations: "locations", "locations";
    /// The `[[dns_provider]]` table (CLD-904).
    DnsProviders: "dns_providers", "DNS providers";
    /// The `pem` secret kind (CLD-920).
    PemSecrets: "pem_secrets", "secrets of the `pem` kind";
    /// The `access` settings kind, the cluster-wide allowed networks (DNS-014, T27.14h).
    Access: "access", "the allowed networks";
    /// The `dnstap_settings` kind, the whole `[telemetry.dnstap]` section (OBS-007, API-905, T40.13).
    Dnstap: "dnstap", "the dnstap settings";
    /// A list with `format = "rpz"` (FLT-906, T40.9): an older member reads the unknown field as
    /// a refusal of the whole lists section (or, were it lenient, a zone file as plain lines).
    RpzLists: "rpz_lists", "lists in the RPZ format";
    /// The peer read of a node's root trust anchors (DNS-906, T40.5). Nothing is replicated: an
    /// older member does not know the read, and is listed as not supporting it.
    Rfc5011: "rfc5011", "the trust anchor read";
    /// `compression = "gzip"` in the OTLP export entry; a build that does not know the field
    /// refuses the whole entry (OBS-006, issue #155).
    OtlpCompression: "otlp_compression", "gzip compression of the OpenTelemetry export";
    /// The DNS-provider write engine's ownership ledger and its test, records and adopt actions
    /// (CLD-919, T36.10b step b3): the ledger rows ride the node-managed blob and the actions are
    /// forwarded writes, which an older primary does not know.
    DnsProviderLedger: "dns_provider_ledger", "the DNS-provider ownership ledger";
    /// The API URL a member announces and the per-node read of its web UI and API settings
    /// (API-902, T27.14g0, ADR-1113). Nothing is replicated: an older member announces no URL and
    /// does not know the read, so a card says so plainly instead of asking it.
    MemberApiAddress: "member_api_address", "the web UI and API address read";
    /// `encoding` (protobuf, grpc), `resource_attributes`, `tls_ca` and `tls_ca_ref` in the OTLP export entry; a
    /// build that does not know the fields refuses the whole entry (OBS-006, T41.2).
    OtlpOptions: "otlp_options", "the protobuf and gRPC encodings, resource attributes and private CA of the OpenTelemetry export";
    /// The `delegated` DNS-provider kind (CLD-904, T36.10b step b5, ADR-1115): a build that does
    /// not know the kind refuses the whole `[[dns_provider]]` section, so the first delegated
    /// entry waits for every member to announce it, though they all know the table.
    DnsProviderDelegation: "dns_provider_delegation", "delegated DNS providers";
    /// The `listen` confirm the primary relays for an admin whose browser cannot open the node's own
    /// web UI (API-904, T27.14g, ADR-1116). Nothing is replicated: the relay is one more operation on
    /// the guarded forwarding channel, which an older member cannot decode, so the primary refuses to
    /// send it to any member that does not announce this.
    GuardedConfirmRelay: "guarded_confirm_relay", "the confirm relayed by the primary";
    /// Query-log segment version 2 with the answer address (OBS-003, OBS-902, T26.7, ADR-1122
    /// section 2, CLU-010): an older build reads only version 1 and skips a version 2 segment, so a
    /// node in ship mode writes version 1 until its target announces this; and an older member
    /// refuses a stored `[telemetry.qlog]` entry that names `record_answers`, so the first `false`
    /// waits for every member.
    QlogAnswers: "qlog_answers", "answer addresses in the query log (segment version 2)";
    /// `own_fetches_bypass_lists` in the stored `[filter]` entry (UPS-009, T26.8, ADR-1127,
    /// CLU-010): `filter` refuses unknown fields, so an older member refuses an entry that names
    /// the key, and the first `false` waits for every member.
    OwnFetchBypass: "own_fetch_bypass", "the switch for the node's own downloads past its block lists";
    /// `databases` in the stored `[map]` entry's `geoip` (OBS-902, T26.10, ADR-1122 section 4,
    /// CLU-010): `[map.geoip]` refuses unknown fields, so an older member refuses an entry that
    /// names the key, and the first stored value waits for every member.
    GeoipDatabases: "geoip_databases", "the city and network-owner GeoIP databases";
    /// The update orders `update.step`, `update.commit`, `update.restore` and `update.extend` and the
    /// heartbeat fields of the helper, its job and the rollout record (CLU-902, OPS-903, T43.4,
    /// ADR-1124 point 11): nothing is replicated; a member that does not announce it is updated by
    /// hand, and the primary hands over only to members that announce it.
    UiUpdates: "ui_updates", "updates from the web UI";
    /// The registry ID on `[[client]]` (`id`, DSC-919, T42.1, ADR-1118 point 3): `client` refuses
    /// unknown fields, so an older member refuses a shared configuration whose devices carry one.
    /// Until every member announces this, the primary publishes the devices without it and the IDs
    /// travel in the node-managed blob's `client_id` entries, which an older member skips.
    RegistryIds: "registry_ids", "the device IDs of configured devices";
    /// The owner on `[[client]]` (`owner`, DSC-919, T31.10a, ADR-1118 point 2): `client` refuses
    /// unknown fields, so an older member refuses a shared configuration whose devices carry one.
    /// Until every member announces this, the primary publishes the devices without it and the API
    /// refuses to set one.
    ClientOwners: "client_owners", "the owners of configured devices";
    /// REQ: CLU-903, CLU-010 (T51.6; ADR-1132) — DHCP lease replication (`Body::Dhcp` frames,
    /// serving record, generations, and the DHCP-first member removal gate). An older member skips
    /// tag 8 frames and cannot acknowledge leases or removals, so a cluster with any member that
    /// does not announce this refuses DHCP replication / serving.
    DhcpReplication: "dhcp_replication", "DHCP lease replication";
    /// REQ: OPS-008, CLU-010 (T51.8; ADR-1132 point 4; owner decision 2026-12-05) — `relay_agents`
    /// on `[[dhcp.pool]]`: `DhcpPoolConfig` has `deny_unknown_fields`, so an older replica refuses
    /// the whole pool entry if `relay_agents` is non-empty.
    DhcpRelay: "dhcp_relay", "relayed DHCP pools";
    /// REQ: OPS-906, CLU-010 (T52.2; ADR-1210) — `boot` on `[[dhcp.pool]]`: an older replica refuses
    /// the whole pool entry if it holds a boot entry.
    DhcpBoot: "dhcp_boot", "DHCP boot options";
    /// REQ: OPS-907, CLU-010 (T52.3; ADR-1210) — `vendor` on `[[dhcp.pool]]`, for the same reason.
    DhcpVendor: "dhcp_vendor", "DHCP vendor options";
    /// REQ: OPS-908, CLU-010 (T52.4; ADR-1210) — `[dhcp.v6]`, for the same reason.
    DhcpV6: "dhcp_v6", "DHCPv6";
    /// REQ: OPS-908, CLU-010 (T52.5; ADR-1210) — `dns`, `search` and `refresh_secs` in `[dhcp.v6]`: a
    /// replica that only listens refuses the table if one is set.
    DhcpV6Answers: "dhcp_v6_answers", "DHCPv6 answers";
    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — WrenDNS Cloud: `[cloud]` shared settings
    /// (`lan_networks`) and the replicated `cloud_binding` cluster-channel RPCs and heartbeat
    /// head. An older member refuses the unknown `[cloud]` section and ignores the binding RPCs,
    /// so linking and `[cloud]` changes wait until every member announces this.
    Cloud: "cloud", "WrenDNS Cloud";
    /// REQ: API-906, CLU-010 (T31.20; ADR-1121 point 2) — the `[[companion]]` shared registry.
    /// An older member refuses the unknown `companion` key, so the first companion waits until
    /// every member announces this.
    Companions: "companions", "companion pages";
    /// REQ: API-004, CLU-010 (T36.3; ADR-1049 points 5, 6) — custom RBAC roles replicated with
    /// identities (`custom_roles` table) and carried as `role_name` on forwarded writes. An older
    /// member would drop custom roles and fall back on unknown role names, so creating or
    /// assigning a custom role waits until every member announces this.
    CustomRoles: "custom_roles", "custom roles";
    /// REQ: FLT-005, OBS-903, CLU-010 (T58.3; ADR-1148 point 4) — a `match` on a quick rule other
    /// than the default, and `names` in the log exclusions (the match kinds `exact` and `regex`).
    /// `[[rule]]` and the exclusions refuse unknown fields, so an older member refuses the whole
    /// section, and would read a regular expression as a plain name were it lenient. The first
    /// entry that uses a kind waits for every member to announce this.
    MatchKinds: "match_kinds", "exact and regular-expression matches in quick rules and log exclusions";
    /// REQ: CLD-919 (T36.10b, release) - the release action on a DNS-provider ownership ledger row:
    /// an older primary does not know the `release` action of the forwarded provider op, and would
    /// refuse it. The first release waits until every member announces this.
    DnsProviderRelease: "dns_provider_release", "releasing DNS-provider records from the ownership ledger";
    /// REQ: OBS-003, CLU-002, CLU-010 (#202) — forward query-log cursor and stable row IDs
    /// (`order=asc`, `after`): an older peer does not know `Read::QueriesForward`, so forward
    /// searches skip peers that do not announce this and list them in `missingNodes`.
    QlogForward: "qlog_forward", "forward query-log cursor and stable row IDs (order=asc, after)";
    /// REQ: OBS-902, CLU-010 (T26.11) — provider fields (`provider`, `account_id`,
    /// `license_key_ref`, `maxmind_editions`, `url`, `path`, `attribution`) in `[map.geoip]`:
    /// `[map.geoip]` refuses unknown fields, so an older member refuses an entry carrying any of
    /// them until every member announces this.
    GeoipProviders: "geoip_providers", "MaxMind, custom URL and file GeoIP providers";
    /// REQ: OBS-905, OBS-906, CLU-010 (T55.1, ADR-1139) — CEF/LEEF/ECS formats and `events` on
    /// `[[telemetry.sink]]`: older members refuse unknown `SinkFormat` variants and the `events`
    /// field.
    SiemSinks: "siem_sinks", "SIEM formats (cef, leef, ecs) and event selection on event sinks";
    /// REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — `[probe.network_dns]` settings and the `dns_down`,
    /// `dns_slow`, and `dns_local` alert rule conditions: older members refuse the unknown nested
    /// field and alert variants.
    NetworkDnsChecks: "network_dns_checks", "network DNS checks and the dns_down/dns_slow/dns_local alert conditions";
    /// REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — per-node guarded assertion keys
    /// (`assertion.key` + `NodeRecord.assertion_key`): distinguishes T27.19 nodes from N-1 builds
    /// during rolling upgrades.
    PerNodeAssertionKeys: "per_node_assertion_keys", "per-node guarded assertion keys";
    /// REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — opt-in SNMP health table variants
    /// (`if_counters`, `etherlike`, `host_resources`, `entity_sensor`) in
    /// `[[discovery.snmp_agent]].tables`: older members reject unknown `SnmpTable` variants.
    SnmpHealthTables: "snmp_health_tables", "opt-in SNMP health tables (if_counters, etherlike, host_resources, entity_sensor)";
    /// REQ: DSC-919, CLU-010 (T31.10b, ADR-1118 point 2) — the `device_quiet` alert rule
    /// condition and `quiet_after_hours` field: older members reject unknown `AlertWhen` variants
    /// and fields.
    DeviceQuiet: "device_quiet", "the device_quiet alert condition and quiet_after_hours setting";
    /// REQ: DSC-919, CLU-010 (T46.1, ADR-1131 point 11) — the 10 M46 node alert rule conditions
    /// (`infra_offline`, `half_duplex`, `interface_errors`, `link_flapping`, `infra_cpu`,
    /// `infra_memory`, `infra_temperature`, `ip_conflict`, `new_devices_burst`, `dhcp_pool_full`):
    /// older members reject unknown `AlertWhen` variants.
    NetworkAlertRules: "network_alert_rules", "the network, health, inventory and DHCP pool alert conditions";
    /// REQ: CLD-923, CLU-010 (T36.8a, ADR-1177) — the keys of roaming devices (the node-managed kind
    /// `device_key`): an older member skips the kind, so it would refuse a key the others accept.
    /// The first key waits until every member announces this; a revocation never waits.
    DeviceKeys: "device_keys", "the DoH keys and DoT labels of roaming devices";
    /// REQ: CLU-901, CLU-010 (T42.2, ADR-1123) - device links: an older member answers 404 to a linked
    /// computer. The first link waits until every member announces this; ending one never waits.
    DeviceLinks: "device_links", "device links";
    /// REQ: DSC-915, CLU-010 (T36.10e, ADR-1230) - the `[[dynamic_dns]]` table and its forwarded actions:
    /// an older member refuses the unknown shared section.
    DynamicDns: "dynamic_dns", "dynamic DNS";
    /// REQ: DNS-909, CLU-010 (T40.8, ADR-1201) — `local_root` in a `recursive://` upstream's
    /// options: older members refuse the unknown field, and with it the upstreams section.
    LocalRoot: "local_root", "the local copy of the root zone";
    /// REQ: CLD-927, CLU-010 (T36.7a, ADR-1180 point 8) - `home_addresses` in `[cloud]`: the section
    /// refuses unknown fields, so an older member refuses the whole shared configuration. The first
    /// address waits until every member announces this.
    CloudHomeAddresses: "cloud_home_addresses", "the home address of the DNS site";
    /// REQ: DNS-908, CLU-010 (T40.7, ADR-1202) — the `[edns]` section and its settings kind, and
    /// `cookies` in a `recursive://` upstream's options: older members refuse both.
    EdnsOptions: "edns_options", "DNS cookies, padding and keepalive";
    /// REQ: DNS-908, CLU-010 (T40.7, ADR-1204) — the cluster's DNS cookie secret, a stored secret
    /// with a name of its own. Each node uses its own secret until every member knows it.
    SharedCookieSecret: "shared_cookie_secret", "the cluster's shared DNS cookie secret";
    /// REQ: DSC-926, CLU-010 (T31.15, ADR-1118 note (d)) — the `cmdb_companion` alert rule
    /// condition: older members reject unknown `AlertWhen` variants.
    CmdbCompanion: "cmdb_companion", "the cmdb_companion alert rule condition";
    /// REQ: DSC-917, CLU-010 (T36.10f, ADR-1231) - the `[[public_name]]` table and its forwarded actions: an
    /// older member refuses the unknown table and does not know the actions.
    PublicNames: "public_names", "published names";
    /// REQ: API-908, CLU-010 (T42.5, ADR-1223) - `fixed` on `[[client]]`, `display_name` on `[[group]]` and
    /// `resolvers` in `[clients]`: an older member refuses a configuration that has one of them.
    DeviceLinkSettings: "device_link_settings", "the settings of device links";
    /// REQ: DSC-917, CLU-010 (ADR-1231 point 12) - `location`, `router` and `wan` in `[[public_name]]`: older
    /// members refuse the unknown fields.
    PublicWanNames: "public_wan_names", "published names for the home's internet address";
    /// REQ: CLD-922, CLU-010 (T36.16b, ADR-1176) — `[cloud.sync]`: the section refuses unknown fields, so
    /// an older member refuses the whole shared configuration. The switch and the ticked lists wait
    /// until every member announces this.
    CloudSync: "cloud_sync", "the policy sync of WrenDNS Cloud";
    /// REQ: API-912, CLU-010 (T55.2, ADR-1160) — the `block:write` companion scope and companion block
    /// entries: older members refuse the unknown scope on `[[companion]]`.
    CompanionBlocks: "companion_blocks", "companion block entries (block:write scope)";
    /// REQ: CLU-003, CLU-010 (ADR-045 amended 2026-12-19) — identity changes made on a replica
    /// (users, passwords, two-factor settings, tokens, wall displays, custom roles) that the
    /// replica forwards to the primary. An older primary does not know the call: while any member
    /// lacks this, the replica keeps the 409 that says to make the change on the primary.
    IdentityForward: "identity_forward", "identity changes from any node";
    /// REQ: API-906, CLU-003, CLU-010 (ADR-1234) — a companion's pairing bundle made on a replica, and
    /// a companion's pull of its rotated token there: both go to the primary as an identity change. A
    /// primary with `identity_forward` alone refuses these two routes, so they wait for this.
    CompanionTokens: "companion_tokens", "companion tokens from any node";
    /// REQ: API-016, CLU-003, CLU-010 (ADR-1235) — a sign-in provider added or changed on a replica goes
    /// to the primary with the identity changes, which asks for the caller's password. A primary
    /// without this would take it as a plain forwarded write, so a replica sends it nothing: it
    /// answers 409 and names the primary.
    ProviderChanges: "provider_changes", "sign-in provider changes from any node";
    /// REQ: API-906, CLU-010 (issue #555, ADR-1236) — `link` on `[[companion]]`: an older member refuses the
    /// unknown field, and with it the shared configuration. The first link waits until every member
    /// announces this, so no member ever takes a link for a full companion.
    CompanionLinks: "companion_links", "companions that are only a link";
    /// REQ: API-917, CLU-010 (ADR-1237) - name grants: the node-managed kind `name_grant`, the call by which
    /// a node passes a companion's request on, and the `names:own` scope. An older member would not
    /// answer the names and would give them to devices, so approvals wait until every member announces
    /// this. Taking a grant away never waits on the primary.
    CompanionNames: "companion_names", "names that a companion sets itself";
    /// REQ: API-919, CLU-010 (ADR-1242) - `companion_discovery` and `shared_name` in `[local]`: the section
    /// refuses unknown fields, so an older member refuses a configuration that has one of them. Both are
    /// left out while they have their defaults.
    CompanionDiscovery: "companion_discovery", "the settings by which companions find WrenDNS";
    /// REQ: API-917, CLU-010 (ADR-1243) - a companion that is reached at another address than it calls from: the
    /// pair of a grant, and `separateAddress` in a request and an approval. An older member refuses such a
    /// companion's calls, and an older primary drops the pair, so approvals of one wait until every member
    /// announces this.
    CompanionSeparateAddress: "companion_separate_address", "a companion that is reached at another address than it calls from";
    /// REQ: CLD-903, CLU-010 (T36.10d, ADR-1232) - the `[[certificate]]` table and its forwarded actions: an
    /// older member refuses the unknown table and does not know the actions.
    Certificates: "certificates", "certificates";
    /// REQ: API-918, CLU-010 - the `_companions` entry of `[[certificate]]`, the three signed calls and
    /// the admin's revocation: an older member refuses the entry, and with it the shared
    /// configuration, and does not know the calls.
    CompanionCertificates: "companion_certificates", "certificates for companions";
    /// REQ: API-920, CLU-010 (ADR-1248) - `node_facts` on `[[companion]]` set to `on` or `off`: an older
    /// member refuses the unknown key. Not set, the field is left out and nothing waits.
    CompanionNodeFacts: "companion_node_facts", "the setting that says which companion may read node facts";
    /// REQ: API-921, CLU-010 (ADR-1254) - `edge_facts` on `[[companion]]` set to `on` or `off`: an older
    /// member refuses the unknown key. Not set, the field is left out and nothing waits.
    CompanionEdgeFacts: "companion_edge_facts", "the setting that says which companion may read the gateway's port forwards";
    /// REQ: DNS-911, CLU-010 (ADR-1245) - `home_domain_answer` in `[local]`: the section refuses unknown
    /// fields, so an older member refuses a configuration that has it. It is left out while not set
    /// (automatic, the default), so only setting it to on or off waits.
    HomeDomainAnswer: "home_domain_answer", "the setting by which the home's domain answers";
}

/// The gated features this build knows, as it announces them in its Hello. A build from before
/// this field announces none, so a development build of the same version number (`1.1.0-edge.N`,
/// `-pr.N`, `-dev`), which refuses the feature, is refused here too.
pub fn own_features() -> Vec<String> {
    Feature::ALL.iter().map(|f| f.name().to_owned()).collect()
}

/// Whether a peer that announced `features` knows `f`. An empty list (a peer older than the
/// field, or one that has not reported yet) knows none.
pub fn knows(features: &[String], f: Feature) -> bool {
    features.iter().any(|n| n == f.name())
}

/// A member whose build does not know the feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocker {
    pub node: String,
    pub version: String,
}

/// Why a gated change is held back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub feature: Feature,
    pub blockers: Vec<Blocker>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(first) = self.blockers.first() else {
            return Ok(());
        };
        let runs = if first.version.is_empty() {
            "an unknown version".to_owned()
        } else {
            format!("version {}", first.version)
        };
        write!(
            f,
            "node {} runs {runs}, which does not know {}; upgrade it first",
            first.node,
            self.feature.what()
        )?;
        let more = self.blockers.len() - 1;
        if more > 0 {
            write!(
                f,
                " ({more} more member{} too)",
                if more == 1 { "" } else { "s" }
            )?;
        }
        Ok(())
    }
}

/// REQ: DSC-908 (ADR-1096 point 5) — `Ok` once every member's build knows `f`; otherwise a
/// [`Refusal`] naming the members that do not. `members` are `(node ID, build version, announced
/// features)` of the peers (this node's own build is the one asking, so it knows). Named in
/// node-ID order.
pub fn check<'a>(
    members: impl IntoIterator<Item = (&'a str, &'a str, &'a [String])>,
    f: Feature,
) -> Result<(), Refusal> {
    let mut blockers: Vec<Blocker> = members
        .into_iter()
        .filter(|(_, _, feats)| !knows(feats, f))
        .map(|(n, v, _)| Blocker {
            node: n.to_owned(),
            version: v.to_owned(),
        })
        .collect();
    if blockers.is_empty() {
        return Ok(());
    }
    blockers.sort_by(|a, b| a.node.cmp(&b.node));
    Err(Refusal {
        feature: f,
        blockers,
    })
}

/// [`check`] over the cluster's members as this node sees them, plus every `registered` member
/// ID (the identity registry, minus this node and removed nodes) not among them: one that has not
/// connected since this process started has not reported, and counts as not knowing.
pub fn check_members(members: &[Member], registered: &[String], f: Feature) -> Result<(), Refusal> {
    let none: Vec<String> = Vec::new();
    check(
        members
            .iter()
            .map(|m| {
                (
                    m.node_id.as_str(),
                    m.version.as_str(),
                    m.features.as_slice(),
                )
            })
            .chain(
                registered
                    .iter()
                    .filter(|id| !members.iter().any(|m| &m.node_id == *id))
                    .map(|id| (id.as_str(), "", none.as_slice())),
            ),
        f,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feats(f: &[Feature]) -> Vec<String> {
        f.iter().map(|f| f.name().to_owned()).collect()
    }

    #[test]
    fn dsc_908_a_peer_knows_what_it_announces_and_nothing_else() {
        assert!(knows(&own_features(), Feature::PemSecrets));
        assert!(knows(&own_features(), Feature::Locations));
        assert!(knows(&feats(&[Feature::Locations]), Feature::Locations));
        assert!(!knows(&feats(&[Feature::Locations]), Feature::PemSecrets));
        assert!(!knows(&[], Feature::Locations));
    }

    // REQ: DSC-908, CLD-904 - a build announces what it handles, and only that: the tables of
    // locations (T36.10a) and DNS providers (T36.10b) are in this build, so it claims them; a member
    // cut before they landed announces neither and is counted as not knowing them.
    #[test]
    fn dsc_908_a_build_announces_only_the_features_it_handles() {
        let own = own_features();
        assert_eq!(
            own,
            vec![
                "locations".to_owned(),
                "dns_providers".to_owned(),
                "pem_secrets".to_owned(),
                "access".to_owned(),
                "dnstap".to_owned(),
                "rpz_lists".to_owned(),
                "rfc5011".to_owned(),
                "otlp_compression".to_owned(),
                "dns_provider_ledger".to_owned(),
                "member_api_address".to_owned(),
                "otlp_options".to_owned(),
                "dns_provider_delegation".to_owned(),
                "guarded_confirm_relay".to_owned(),
                "qlog_answers".to_owned(),
                "own_fetch_bypass".to_owned(),
                "geoip_databases".to_owned(),
                "ui_updates".to_owned(),
                "registry_ids".to_owned(),
                "client_owners".to_owned(),
                "dhcp_replication".to_owned(),
                "dhcp_relay".to_owned(),
                "dhcp_boot".to_owned(),
                "dhcp_vendor".to_owned(),
                "dhcp_v6".to_owned(),
                "dhcp_v6_answers".to_owned(),
                "cloud".to_owned(),
                "companions".to_owned(),
                "custom_roles".to_owned(),
                "match_kinds".to_owned(),
                "dns_provider_release".to_owned(),
                "qlog_forward".to_owned(),
                "geoip_providers".to_owned(),
                "siem_sinks".to_owned(),
                "network_dns_checks".to_owned(),
                "per_node_assertion_keys".to_owned(),
                "snmp_health_tables".to_owned(),
                "device_quiet".to_owned(),
                "network_alert_rules".to_owned(),
                "device_keys".to_owned(),
                "device_links".to_owned(),
                "dynamic_dns".to_owned(),
                "local_root".to_owned(),
                "cloud_home_addresses".to_owned(),
                "edns_options".to_owned(),
                "shared_cookie_secret".to_owned(),
                "cmdb_companion".to_owned(),
                "public_names".to_owned(),
                "device_link_settings".to_owned(),
                "public_wan_names".to_owned(),
                "cloud_sync".to_owned(),
                "companion_blocks".to_owned(),
                "identity_forward".to_owned(),
                "companion_tokens".to_owned(),
                "provider_changes".to_owned(),
                "companion_links".to_owned(),
                "companion_names".to_owned(),
                "companion_discovery".to_owned(),
                "companion_separate_address".to_owned(),
                "certificates".to_owned(),
                "companion_certificates".to_owned(),
                "companion_node_facts".to_owned(),
                "companion_edge_facts".to_owned(),
                "home_domain_answer".to_owned(),
            ]
        );
        assert!(knows(&own, Feature::Locations));
        assert!(knows(&own, Feature::DnsProviders));
        assert!(knows(&own, Feature::CmdbCompanion));
        assert!(Feature::ALL.iter().all(|f| knows(&own, *f)));
    }

    // REQ: DSC-908, CLU-010 - every feature is in `ALL` once, in the order of the enum, and no two
    // share a name: a peer that announced one would seem to know the other.
    #[test]
    fn dsc_908_every_feature_is_listed_once_under_a_name_of_its_own() {
        let names: std::collections::BTreeSet<&str> =
            Feature::ALL.iter().map(|f| f.name()).collect();
        assert_eq!(names.len(), Feature::ALL.len());
        for (i, f) in Feature::ALL.iter().enumerate() {
            assert_eq!(*f as usize, i, "{f:?}");
            assert!(
                f.name()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{f:?}"
            );
            assert!(!f.what().is_empty(), "{f:?}");
        }
    }

    // REQ: DSC-926, CLU-010 (T31.15, ADR-1118 note (d)) — a member without `cmdb_companion` blocks
    // the feature check and is named with its version.
    #[test]
    fn clu_010_cmdb_companion_gate() {
        let all = feats(&Feature::ALL);
        let without: Vec<String> = all
            .iter()
            .filter(|f| f.as_str() != "cmdb_companion")
            .cloned()
            .collect();
        let ms = [
            ("pi-a", "1.2.0", all.as_slice()),
            ("pi-b", "1.1.0", without.as_slice()),
        ];
        let r = check(ms, Feature::CmdbCompanion).unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.1.0, which does not know the cmdb_companion alert rule condition; upgrade it first"
        );
        assert!(check([("pi-a", "1.2.0", all.as_slice())], Feature::CmdbCompanion).is_ok());
    }

    #[test]
    fn dsc_908_gate_names_the_member_and_its_version() {
        let all = feats(&Feature::ALL);
        let ms = [
            ("pi-b", "1.0.0", &[][..]),
            ("pi-a", "1.1.0", all.as_slice()),
        ];
        let r = check(ms, Feature::Locations).unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.0.0, which does not know locations; upgrade it first"
        );
        let ms = [("pi-b", "1.0.0", &[][..]), ("pi-a", "", &[][..])];
        let r = check(ms, Feature::DnsProviders).unwrap_err();
        assert!(
            r.to_string()
                .starts_with("node pi-a runs an unknown version"),
            "{r}"
        );
        assert!(r.to_string().contains("(1 more member too)"), "{r}");
    }

    // REQ: DSC-908 - development builds of 1.1.0 refuse the feature yet carry the version
    // number, so the number must never decide.
    #[test]
    fn dsc_908_development_builds_without_the_field_are_refused() {
        for v in [
            "1.1.0-edge.40",
            "1.1.0-dev",
            "1.1.0-pr.3",
            "1.1.0",
            "v1.1.0-rc.1",
        ] {
            let r = check([("old", v, &[][..])], Feature::PemSecrets).unwrap_err();
            assert_eq!(r.blockers[0].version, v);
        }
    }

    #[test]
    fn dsc_908_gate_drops_away_once_every_member_knows() {
        let all = feats(&Feature::ALL);
        let ms = [
            ("a", "1.1.0", all.as_slice()),
            ("b", "1.2.0", all.as_slice()),
        ];
        for f in Feature::ALL {
            assert!(check(ms, f).is_ok());
        }
        assert!(check([], Feature::PemSecrets).is_ok());
    }

    // REQ: CLU-902 (T43.4 AC 3) - this build announces `ui_updates`, and the gate lists a member
    // whose build does not (it is updated by hand), and one that never reported.
    #[test]
    fn clu_902_the_gate_lists_a_member_without_ui_updates() {
        assert!(knows(&own_features(), Feature::UiUpdates));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Locations, Feature::GeoipDatabases]);
        let ms = [
            ("pi-a", "1.4.0", all.as_slice()),
            ("pi-b", "1.3.0", old.as_slice()),
        ];
        let r = check(ms, Feature::UiUpdates).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.3.0, which does not know updates from the web UI; upgrade it first"
        );
        let r = check_members(&[], &["pi-c".to_owned()], Feature::UiUpdates).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-c");
    }

    // REQ: DSC-919 (T42.1) - this build announces `registry_ids`, and a member whose build does not
    // holds the IDs out of the shared configuration.
    #[test]
    fn dsc_919_the_gate_lists_a_member_without_registry_ids() {
        assert!(knows(&own_features(), Feature::RegistryIds));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Locations, Feature::UiUpdates]);
        let ms = [
            ("pi-a", "1.4.0", all.as_slice()),
            ("pi-b", "1.3.0", old.as_slice()),
        ];
        let r = check(ms, Feature::RegistryIds).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.3.0, which does not know the device IDs of configured devices; upgrade it first"
        );
    }

    // REQ: DSC-919 (T31.10a) - this build announces `client_owners`, and a member whose build does
    // not holds the owners out of the shared configuration.
    #[test]
    fn dsc_919_the_gate_lists_a_member_without_client_owners() {
        assert!(knows(&own_features(), Feature::ClientOwners));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Locations, Feature::RegistryIds]);
        let ms = [
            ("pi-a", "1.5.0", all.as_slice()),
            ("pi-b", "1.4.0", old.as_slice()),
        ];
        let r = check(ms, Feature::ClientOwners).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.4.0, which does not know the owners of configured devices; upgrade it first"
        );
    }

    // REQ: DSC-908 - a registered member that never connected counts as not knowing.
    #[test]
    fn dsc_908_a_registered_member_that_never_reported_blocks() {
        let r = check_members(&[], &["node-c".to_owned()], Feature::PemSecrets).unwrap_err();
        assert_eq!(r.blockers[0].node, "node-c");
        assert!(r.to_string().contains("unknown version"), "{r}");
        assert!(check_members(&[], &[], Feature::PemSecrets).is_ok());
    }

    // REQ: CLU-010, CLU-903 (T51.6 AC4) — this build announces `dhcp_replication`, and a member
    // whose build does not (or a registered member that has never reported) is refused.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_dhcp_replication() {
        assert!(knows(&own_features(), Feature::DhcpReplication));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Locations, Feature::ClientOwners]);
        let ms = [
            ("pi-a", "1.6.0", all.as_slice()),
            ("pi-b", "1.5.0", old.as_slice()),
        ];
        let r = check(ms, Feature::DhcpReplication).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.5.0, which does not know DHCP lease replication; upgrade it first"
        );
        let r = check_members(&[], &["pi-c".to_owned()], Feature::DhcpReplication).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-c");
    }

    // REQ: CLU-010, OPS-008 (T51.8) — this build announces `dhcp_relay`, and a member whose build
    // does not is refused.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_dhcp_relay() {
        assert!(knows(&own_features(), Feature::DhcpRelay));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::DhcpReplication]);
        let ms = [
            ("pi-a", "1.6.0", all.as_slice()),
            ("pi-b", "1.5.0", old.as_slice()),
        ];
        let r = check(ms, Feature::DhcpRelay).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.5.0, which does not know relayed DHCP pools; upgrade it first"
        );
    }

    // REQ: CLD-902, CLU-010 (T36.5, ADR-1120 point 5) — this build announces `cloud`, and a
    // member whose build does not (or a registered member that has never reported) blocks the gate.
    #[test]
    fn cld_902_the_gate_lists_a_member_without_cloud() {
        assert!(knows(&own_features(), Feature::Cloud));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Locations, Feature::DhcpReplication]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::Cloud).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know WrenDNS Cloud; upgrade it first"
        );
        let r = check_members(&[], &["pi-c".to_owned()], Feature::Cloud).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-c");
    }

    // REQ: CLD-922, CLU-010 — the same for `[cloud.sync]`.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_the_cloud_sync() {
        assert!(knows(&own_features(), Feature::CloudSync));
        let old = feats(&[Feature::Cloud, Feature::CloudHomeAddresses]);
        let r = check([("pi-b", "1.6.0", old.as_slice())], Feature::CloudSync).unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know the policy sync of WrenDNS Cloud; upgrade it first"
        );
    }

    // REQ: CLD-927, CLU-010 — this build announces `cloud_home_addresses`, and a member that knows the
    // rest of `[cloud]` but not this blocks the gate.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_home_addresses() {
        assert!(knows(&own_features(), Feature::CloudHomeAddresses));
        let old = feats(&[Feature::Cloud]);
        let r = check(
            [("pi-b", "1.6.0", old.as_slice())],
            Feature::CloudHomeAddresses,
        )
        .unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know the home address of the DNS site; upgrade it first"
        );
    }

    // REQ: API-004, CLU-010 (T36.3; ADR-1049 points 5, 6) — this build announces `custom_roles`,
    // and a member whose build does not (or a registered member that has never reported) blocks
    // the gate.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_custom_roles() {
        assert!(knows(&own_features(), Feature::CustomRoles));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::Cloud, Feature::Companions]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::CustomRoles).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know custom roles; upgrade it first"
        );
        let r = check_members(&[], &["pi-c".to_owned()], Feature::CustomRoles).unwrap_err();
        assert_eq!(r.blockers[0].node, "pi-c");
    }

    // REQ: OBS-902, CLU-010 (T26.11) — this build announces `geoip_providers`, and a member
    // without it blocks writing provider fields into `[map.geoip]`.
    #[test]
    fn clu_010_geoip_providers_gate() {
        assert!(knows(&own_features(), Feature::GeoipProviders));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::GeoipDatabases]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::GeoipProviders).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know MaxMind, custom URL and file GeoIP providers; upgrade it first"
        );
    }

    // REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — this build announces `network_dns_checks`, and a
    // member without it blocks non-default `[probe.network_dns]` or dns_down/dns_slow/dns_local.
    #[test]
    fn clu_010_network_dns_checks_gate() {
        assert!(knows(&own_features(), Feature::NetworkDnsChecks));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::SiemSinks]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::NetworkDnsChecks).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know network DNS checks and the dns_down/dns_slow/dns_local alert conditions; upgrade it first"
        );
    }

    // REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — this build announces
    // `per_node_assertion_keys`, distinguishing upgraded nodes from N-1 builds during rollout.
    #[test]
    fn clu_010_per_node_assertion_keys_gate() {
        assert!(knows(&own_features(), Feature::PerNodeAssertionKeys));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::NetworkDnsChecks]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::PerNodeAssertionKeys).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know per-node guarded assertion keys; upgrade it first"
        );
    }

    // REQ: DSC-004, CLU-010 (T45.1, ADR-1166) — this build announces `snmp_health_tables`, and a
    // member without it blocks enabling any opt-in health table on an SNMP agent.
    #[test]
    fn clu_010_snmp_health_tables_gate() {
        assert!(knows(&own_features(), Feature::SnmpHealthTables));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::PerNodeAssertionKeys]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::SnmpHealthTables).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know opt-in SNMP health tables (if_counters, etherlike, host_resources, entity_sensor); upgrade it first"
        );
    }

    // REQ: DSC-919, CLU-010 (T31.10b, ADR-1118 point 2) — this build announces `device_quiet`, and
    // a member without it blocks adding or editing a `device_quiet` alert rule.
    #[test]
    fn clu_010_device_quiet_gate() {
        assert!(knows(&own_features(), Feature::DeviceQuiet));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::SnmpHealthTables]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::DeviceQuiet).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know the device_quiet alert condition and quiet_after_hours setting; upgrade it first"
        );
    }

    // REQ: DSC-919, CLU-010 (T46.1, ADR-1131 point 11) — this build announces
    // `network_alert_rules`, and a member without it blocks adding or editing any M46 node alert
    // rule.
    #[test]
    fn clu_010_network_alert_rules_gate() {
        assert!(knows(&own_features(), Feature::NetworkAlertRules));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::DeviceQuiet]);
        let ms = [
            ("pi-a", "1.7.0", all.as_slice()),
            ("pi-b", "1.6.0", old.as_slice()),
        ];
        let r = check(ms, Feature::NetworkAlertRules).unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.6.0, which does not know the network, health, inventory and DHCP pool alert conditions; upgrade it first"
        );
    }

    // REQ: CLD-923, CLU-010 (T36.8a, ADR-1177) — this build announces `device_keys`, and a member
    // without it blocks the first key.
    #[test]
    fn clu_010_device_keys_gate() {
        assert!(knows(&own_features(), Feature::DeviceKeys));
        let all = feats(&Feature::ALL);
        let old = feats(&[Feature::NetworkAlertRules]);
        let ms = [
            ("pi-a", "1.8.0", all.as_slice()),
            ("pi-b", "1.7.0", old.as_slice()),
        ];
        let r = check(ms, Feature::DeviceKeys).unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.7.0, which does not know the DoH keys and DoT labels of roaming devices; upgrade it first"
        );
    }

    // REQ: CLU-010, API-918 - a member that knows certificates but not the companions' holds back the
    // entry `_companions`.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_companion_certificates() {
        let old = feats(&[Feature::Certificates, Feature::CompanionNames]);
        let all = own_features();
        let r = check(
            [
                ("pi-a", "1.3.0", all.as_slice()),
                ("pi-b", "1.2.0", old.as_slice()),
            ],
            Feature::CompanionCertificates,
        )
        .unwrap_err();
        assert_eq!(
            r.to_string(),
            "node pi-b runs version 1.2.0, which does not know certificates for companions; upgrade it first"
        );
    }

    // REQ: CLU-010, API-917 - a member without name grants holds back the approvals.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_companion_names() {
        let old = feats(&[Feature::CompanionLinks]);
        let all = own_features();
        let r = check(
            [
                ("pi-a", "1.2.0", all.as_slice()),
                ("pi-b", "1.1.0", old.as_slice()),
            ],
            Feature::CompanionNames,
        )
        .unwrap_err();
        assert_eq!(r.blockers.len(), 1);
        assert_eq!(r.blockers[0].node, "pi-b");
        assert!(check([("pi-a", "1.2.0", all.as_slice())], Feature::CompanionNames).is_ok());
    }

    // REQ: CLU-010, API-917 (ADR-1243) - a member that knows names but no second address holds back such an
    // approval only.
    #[test]
    fn clu_010_the_gate_lists_a_member_without_a_separate_address() {
        let old = feats(&[Feature::CompanionNames]);
        let ms = [("pi-b", "1.1.0", old.as_slice())];
        assert!(check(ms, Feature::CompanionSeparateAddress).is_err());
        assert!(check(ms, Feature::CompanionNames).is_ok());
    }
}
