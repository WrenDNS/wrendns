//! The WrenDNS configuration schema (`wrendns.toml`).
//!
//! REQ: OPS-005 — every struct uses `deny_unknown_fields`; defaults live here so the
//! file only needs to say what differs. Sections mirror `spec/03`, `04`, `06`, `08`, `12`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::name_match::MatchKind;
use crate::types::{ByteSize, Cidr, SafeString};

/// Current config schema version. Bump with a migration when the schema changes incompatibly.
pub const CONFIG_VERSION: u32 = 1;

/// Root of `wrendns.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Schema version of this file (currently 1).
    pub config_version: u32,
    /// This node's role and local settings.
    pub node: NodeConfig,
    /// Cluster identity (full cluster settings arrive with M5).
    pub cluster: ClusterConfig,
    /// DNS listeners. Setting `[[listen]]` replaces the defaults entirely.
    pub listen: Vec<Listener>,
    /// Upstream resolvers.
    pub upstream: Vec<Upstream>,
    /// Named groups of upstreams with a selection strategy.
    pub upstream_group: Vec<UpstreamGroup>,
    /// Per-domain / per-group / per-qtype routing to upstream groups.
    pub route: Vec<Route>,
    /// Local DNS records answered authoritatively (DNS-010).
    pub record: Vec<LocalRecord>,
    /// REQ: DNS-018 (T7.22) — authoritative zones, optionally per group (split horizon).
    pub zone: Vec<ZoneConfig>,
    /// Local data settings (hosts files, PTR generation).
    pub local: LocalConfig,
    /// Filter lists: blocklists and allowlists from URLs, files, or inline rules (`spec/05`).
    pub list: Vec<FilterList>,
    /// Client groups (FLT-005). A `default` group (every list) exists even if not declared.
    pub group: Vec<GroupConfig>,
    /// REQ: FLT-010 (T7.10) — weekly schedules that groups use (`schedules` in a group).
    pub schedule: Vec<ScheduleConfig>,
    /// REQ: DSC-908 (T36.10a, ADR-1081, ADR-1096) - locations: parts of the network with a device
    /// name subtree of their own. Shared by the cluster; the first entry waits for every member's
    /// build to know the table (the compatibility gate).
    pub location: Vec<crate::location::LocationConfig>,
    /// REQ: CLD-904 (T36.10b, ADR-1084) - DNS providers: accounts at a DNS host the node may write
    /// record sets in (ACME DNS-01, dynamic DNS). Shared by the cluster, admin only; the credential is
    /// a stored secret named by `credential_ref`. The first entry waits for every member's build to
    /// know the table (the compatibility gate). A provider is written to only through the write
    /// engine: dry run until the first successful test, an ownership ledger, per-entry rate limits.
    pub dns_provider: Vec<crate::dns_provider::DnsProviderConfig>,
    /// REQ: DSC-915 (T36.10e, ADR-1083, ADR-1230) - dynamic DNS: a location's public name that follows
    /// the router's WAN address, written through a DNS provider. Shared by the cluster, admin only,
    /// empty by default; the first entry waits for every member's build to know the table.
    pub dynamic_dns: Vec<crate::dynamic_dns::DynamicDnsConfig>,
    /// REQ: DSC-917 (T36.10f, ADR-1097, ADR-1231) - the local names an admin chose to publish in a public
    /// zone, one entry each, written through a DNS provider. Shared by the cluster, admin only,
    /// empty by default; the first entry waits for every member's build to know the table.
    pub public_name: Vec<crate::public_name::PublicNameConfig>,
    /// REQ: CLD-903 (T36.10d, ADR-1082, ADR-1232) - the certificates the cluster gets for its own names, by
    /// DNS-01 through a DNS provider. Shared by the cluster, admin only, empty by default; the first
    /// entry waits for every member's build to know the table.
    pub certificate: Vec<crate::certificate::CertificateConfig>,
    /// REQ: API-906 (T31.20, ADR-1121 point 2) — companion products framed inside the WrenDNS
    /// shell under their own trusted HTTPS name. Shared by the cluster; the first entry waits for
    /// every member's build to announce the `companions` feature (CLU-010).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion: Vec<crate::companion::CompanionConfig>,
    /// REQ: OBS-038 (ADR-161) — kinds of anomaly finding muted for devices or groups. Shared by
    /// the cluster (the `[telemetry]` section is not), so one entry reaches every node.
    pub anomaly_mute: Vec<AnomalyMuteConfig>,
    /// REQ: OBS-010 (T7.12) — alert rules and where they go.
    pub alerts: AlertsConfig,
    /// REQ: T8.2 — routers whose DHCP names devices (UniFi, OPNsense), and (API-012, T22.3)
    /// Home Assistant's device registry.
    pub router: Vec<RouterConfig>,
    /// Known devices and how to recognize them (FLT-006).
    pub client: Vec<ClientConfig>,
    /// Quick rules (T6.12, ADR-067): allow or block a domain for some devices, some groups,
    /// or everyone, optionally until a time. They decide before any list.
    pub rule: Vec<RuleConfig>,
    /// Client identification settings.
    pub clients: ClientsConfig,
    /// List download and compile settings.
    pub filter: FilterConfig,
    /// Who may query (refuse everyone else).
    pub access: AccessConfig,
    /// Per-client query rate limits (DNS-014).
    pub ratelimit: RateLimitConfig,
    /// REQ: OBS-022 (T12.1) — names and devices kept out of the query log and analytics.
    /// Always serialized, like every top-level section: a replica merges the primary's shared
    /// sections into its own by key (`shared::with_shared`).
    pub exclusions: ExclusionsConfig,
    /// REQ: OBS-024 (T13.1) — change simulation over the query log.
    pub simulate: SimulateConfig,
    /// REQ: OBS-901 (T26.2, ADR-958) — the live network map: its sampler and the health
    /// thresholds that colour it. Shared by the whole cluster.
    pub map: MapConfig,
    /// REQ: OPS-011 (ADR-156) — the support package's settings. Node-local: it names this node's
    /// own disk.
    pub support: SupportConfig,
    /// REQ: OPS-012 (ADR-163) — the watchdog: a node that stops answering writes a dump and
    /// restarts. Node-local: it watches this process.
    pub watchdog: WatchdogConfig,
    /// REQ: OBS-025 (T13.3) — what kind of device each address is, guessed from its MAC
    /// vendor, the names it announces, and the domains it talks to.
    pub identify: IdentifyConfig,
    /// REQ: FLT-017 (T15.1) — Kubernetes workloads as devices: the controller watches pods
    /// and names each pod address by its workload (`media/deploy/jellyfin`).
    pub kubernetes: KubernetesConfig,
    /// REQ: CLU-014 (T15.2, owner 2026-10-19) — scheduled failover drills: once a month, at night,
    /// the nodes named here drill themselves and the report goes out as a `drill_report` alert.
    pub drill: DrillConfig,
    /// REQ: DNS-005 — settings of the DNS answers themselves.
    pub dns: DnsConfig,
    /// Special-name handling (RFC 6761 etc.).
    pub special: SpecialConfig,
    /// REQ: DSC-001 (T25.2, ADR-907) — the network inventory (`[discovery]`): off by default,
    /// one designated node, admin-only writes. Serialized only when set (CLU-010).
    #[serde(
        default,
        skip_serializing_if = "crate::discovery::DiscoveryConfig::is_default"
    )]
    pub discovery: crate::discovery::DiscoveryConfig,
    /// REQ: DSC-901, DSC-906 (T31.2, ADR-1005) — the CMDB (`[cmdb]`): off by default, runs on the
    /// node `[discovery]` designates, admin-only writes. Serialized only when set (CLU-010).
    #[serde(default, skip_serializing_if = "crate::cmdb::CmdbConfig::is_default")]
    pub cmdb: crate::cmdb::CmdbConfig,
    /// REQ: DSC-918 (T31.9b, ADR-1118 point 4) — the observation feed the CMDB companion pulls
    /// (`[cmdb_feed]`): off by default, produced on the node `[discovery]` designates, admin-only
    /// writes. Serialized only when set (CLU-010).
    #[serde(
        default,
        skip_serializing_if = "crate::cmdb_feed::CmdbFeedConfig::is_default"
    )]
    pub cmdb_feed: crate::cmdb_feed::CmdbFeedConfig,
    /// REQ: OPS-008, OPS-905, CLU-903 (T51.3, ADR-1132) - the DHCPv4 server (`[dhcp]`): off by
    /// default, pools and reservations shared by the cluster. Stored and validated only in this
    /// stage. Serialized only when set (CLU-010).
    #[serde(default, skip_serializing_if = "crate::dhcp::DhcpConfig::is_default")]
    pub dhcp: crate::dhcp::DhcpConfig,
    /// REQ: CLD-902, CLD-901 (T36.5, `spec/14` §12.2, ADR-1120 point 5) — WrenDNS Cloud relay
    /// settings (`[cloud]`): replicated configuration holding `lan_networks` only. Serialized
    /// only when set (CLU-010).
    #[serde(default, skip_serializing_if = "CloudConfig::is_default")]
    pub cloud: CloudConfig,
    /// Response cache.
    pub cache: CacheConfig,
    /// DNSSEC validation of forwarded answers (DNS-011).
    pub dnssec: DnssecConfig,
    /// AI agents and automation using agent tokens (AGT-004, AGT-009). Shared across a
    /// cluster, so `enabled = false` switches every agent off everywhere.
    pub agents: AgentsConfig,
    /// REQ: AGT-904 (T59.2, ADR-1149) - the troubleshooting assistant: off by default, on only
    /// with a monthly cap; shared across a cluster. The key is the secret
    /// `assistant.anthropic_key`, never a field here.
    pub assistant: crate::assistant::AssistantConfig,
    /// Whether to check for newer builds (OPS-004, ADR-046).
    pub updates: UpdatesConfig,
    /// Telemetry, query log, and metrics.
    pub telemetry: TelemetryConfig,
    /// REQ: OBS-016 (T11.1) — service-level objectives: how reliably and how fast DNS should
    /// answer, the error budget that leaves, and how fast it's being spent.
    pub slo: SloConfig,
    /// REQ: OBS-020 (T11.3) — synthetic probes: each DNS listener asked through its own
    /// protocol on a schedule, plus extra targets; TLS certificate expiry.
    pub probe: ProbeConfig,
    /// REQ: OBS-019 (T11.4) — second opinions: a sample of forwarded questions asked again of
    /// another upstream, and the answers compared. Off by default.
    pub upstream_check: UpstreamCheckConfig,
    /// REQ: DNS-908 — the EDNS options answers carry. Left out while at its defaults: an older
    /// cluster member refuses a section it doesn't know (CLU-010).
    #[serde(skip_serializing_if = "EdnsConfig::is_default")]
    pub edns: EdnsConfig,
    /// The REST API (and, later, the web UI).
    pub api: ApiConfig,
    /// Sign-in: sessions, HTTP Basic, two-factor policy (API-003).
    pub auth: AuthConfig,
    /// REQ: API-010 (ADR-914) — the dotted keys (`special.ddr_name`, `local.device_domain`,
    /// `clients.mdns`) that the config files or environment set explicitly, filled in by
    /// [`crate::Loader::load`]. A value set here wins over one made through the API, which is
    /// shown as "set by file" (ADR-040, ADR-914). Not part of the TOML.
    #[serde(skip)]
    pub file_set: Vec<String>,
    /// REQ: DSC-919 (second review of T42.1) - the names of the `[[client]]` devices in force that
    /// came from rows stored through the UI or API, filled in by the merge that adds them (empty
    /// for the files alone and for a cluster version). It says where a device comes from, so the
    /// node that keeps the registry IDs never takes a file's device for the stored one it shadows.
    /// Not part of the TOML.
    #[serde(skip)]
    pub client_stored: Vec<String>,
    /// REQ: DSC-919 (second review of T42.1) - the names of the `[[client]]` devices whose
    /// registry ID the build gave them from the node's name-to-ID map (no `id` of their own), filled
    /// in where the map is applied. Every other device with an `id` holds it itself. Not part of
    /// the TOML.
    #[serde(skip)]
    pub client_id_from_map: Vec<String>,
    /// REQ: CLD-923 (T36.8a, ADR-1177) - the device keys in force, filled in by the merge that reads
    /// them from the node-managed entries. Not part of the TOML, so no copy of the configuration
    /// (a file, an API answer, a support package) carries one.
    #[serde(skip)]
    pub device_key: Vec<crate::device_key::DeviceKey>,
    /// REQ: API-917 (ADR-1237) - the name grants in force and what they answer, filled in as the device
    /// keys are. Not part of the TOML, and of no version of the configuration.
    #[serde(skip)]
    pub name_grant: Vec<crate::name_grant::NameGrant>,
}

impl Default for Config {
    fn default() -> Self {
        let any4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        Self {
            config_version: CONFIG_VERSION,
            node: NodeConfig::default(),
            cluster: ClusterConfig::default(),
            // REQ: DNS-001 — UDP and TCP on IPv4 and IPv6 by default.
            listen: vec![
                Listener::plain(ListenProto::Udp, SocketAddr::new(any4, 53)),
                Listener::plain(ListenProto::Tcp, SocketAddr::new(any4, 53)),
                Listener::plain(ListenProto::Udp, SocketAddr::new(any6, 53)),
                Listener::plain(ListenProto::Tcp, SocketAddr::new(any6, 53)),
            ],
            upstream: Vec::new(),
            upstream_group: Vec::new(),
            route: Vec::new(),
            record: Vec::new(),
            local: LocalConfig::default(),
            list: Vec::new(),
            group: Vec::new(),
            schedule: Vec::new(),
            location: Vec::new(),
            dns_provider: Vec::new(),
            dynamic_dns: Vec::new(),
            public_name: Vec::new(),
            certificate: Vec::new(),
            companion: Vec::new(),
            anomaly_mute: Vec::new(),
            zone: Vec::new(),
            alerts: AlertsConfig::default(),
            router: Vec::new(),
            client: Vec::new(),
            rule: Vec::new(),
            clients: ClientsConfig::default(),
            filter: FilterConfig::default(),
            access: AccessConfig::default(),
            ratelimit: RateLimitConfig::default(),
            exclusions: ExclusionsConfig::default(),
            simulate: SimulateConfig::default(),
            map: MapConfig::default(),
            support: SupportConfig::default(),
            watchdog: WatchdogConfig::default(),
            identify: IdentifyConfig::default(),
            kubernetes: KubernetesConfig::default(),
            drill: DrillConfig::default(),
            dns: DnsConfig::default(),
            special: SpecialConfig::default(),
            discovery: crate::discovery::DiscoveryConfig::default(),
            cmdb: crate::cmdb::CmdbConfig::default(),
            cmdb_feed: crate::cmdb_feed::CmdbFeedConfig::default(),
            dhcp: crate::dhcp::DhcpConfig::default(),
            cloud: CloudConfig::default(),
            file_set: Vec::new(),
            client_stored: Vec::new(),
            client_id_from_map: Vec::new(),
            device_key: Vec::new(),
            name_grant: Vec::new(),
            cache: CacheConfig::default(),
            dnssec: DnssecConfig::default(),
            agents: AgentsConfig::default(),
            assistant: crate::assistant::AssistantConfig::default(),
            updates: UpdatesConfig::default(),
            telemetry: TelemetryConfig::default(),
            slo: SloConfig::default(),
            probe: ProbeConfig::default(),
            upstream_check: UpstreamCheckConfig::default(),
            edns: EdnsConfig::default(),
            api: ApiConfig::default(),
            auth: AuthConfig::default(),
        }
    }
}

/// Process role (`spec/02` §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Resolver + controller in one process (Pi / single node).
    #[default]
    All,
    /// Data plane only.
    Resolver,
    /// Control plane only.
    Controller,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct NodeConfig {
    /// Process role.
    pub role: Role,
    /// Node name; empty means the hostname.
    pub name: SafeString,
    /// UDP worker threads; 0 means `min(cgroup CPU limit, cores)`.
    pub workers: u16,
    /// The only writable directory (snapshots, state.db, query log).
    pub data_dir: SafeString,
    /// REQ: OPS-007 — on shutdown, keep answering this many seconds after reporting not ready,
    /// so load balancers and Kubernetes Services stop sending queries first (the Helm charts
    /// set 5). 0 stops as soon as in-flight lookups finish. At most 60.
    pub drain_delay_secs: u32,
    /// REQ: OPS-010 (T13.4) — how long maintenance lasts when a request doesn't say, in
    /// seconds: 60 to 86400 (a day). Maintenance itself is started from the Cluster page,
    /// `wrendns ctl maintenance start`, or the API; it's the node's state, not configuration.
    pub maintenance_default_secs: u32,
    /// REQ: OPS-014, API-014 (ADR-903 §3) — a file holding this node's secrets key
    /// (`ttsk1:...`), for example a mounted Kubernetes Secret. It keys the hashes kept for
    /// `Idempotency-Key` retries. Empty: the `WRENDNS_SECRETS_KEY` variable, else
    /// `<data_dir>/secrets.key` (made, mode 0600, on first start). Set it from the environment as
    /// `WRENDNS_NODE_SECRETS_KEY_FILE`.
    pub secrets_key_file: SafeString,
    /// REQ: OPS-014 — the key before a rotation, in a file (or `WRENDNS_SECRETS_PREVIOUS_KEY`).
    pub secrets_previous_key_file: SafeString,
    /// REQ: API-014 (ADR-903 §4) — where a file holding a credential (an alert destination's
    /// `token_file` or `password_file`, an upstream's `tls_client_key`) set through the UI or
    /// API may be. Paths in the config files aren't limited. Only this node's own files set it:
    /// the cluster never shares it.
    pub secret_file_dirs: Vec<SafeString>,
    /// REQ: OPS-905, API-901 (T51.3, ADR-1132; owner Q2 Option A) - this node's own intent to
    /// serve DHCP. Node-local, never shared. May be set in the config file or via the guarded
    /// `dhcp-serve` entry; the node still starts listen-only at every start and serves only after
    /// its switch-on guard passes (minimum listen-only elapsed, no foreign server, no known UniFi
    /// overlap), raising `DHCPServingHeldBack` until clear.
    pub dhcp_serve: bool,
    /// REQ: OPS-908, API-902 (T52.5, ADR-1210) - this node's own intent to answer DHCPv6 (DNS
    /// settings only, no addresses). Node-local, never shared, and separate from `dhcp_serve`. Set in
    /// the config file or via the guarded `dhcp-v6-serve` entry; the node still starts listen-only at
    /// every start and answers only after its own checks pass.
    pub dhcp_v6_serve: bool,
}

/// REQ: API-014 — `[node] secret_file_dirs` when not set: where Docker, Kubernetes and the
/// packages put secrets.
pub const DEFAULT_SECRET_FILE_DIRS: &[&str] = &[
    "/run/secrets",
    "/var/run/secrets",
    "/etc/wrendns/secrets",
    "/etc/telltale/secrets", // rebrand:keep (ADR-1028: the pre-rename directory, for one release)
];

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            role: Role::All,
            name: SafeString::default(),
            workers: 0,
            data_dir: SafeString::from("/var/lib/wrendns"),
            drain_delay_secs: 0,
            maintenance_default_secs: 3600,
            secrets_key_file: SafeString::default(),
            secrets_previous_key_file: SafeString::default(),
            secret_file_dirs: DEFAULT_SECRET_FILE_DIRS
                .iter()
                .map(|d| SafeString::from(*d))
                .collect(),
            dhcp_serve: false,
            dhcp_v6_serve: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterConfig {
    /// Cluster name.
    pub name: SafeString,
    /// Site label used to group nodes in the UI (e.g. `home-pi`, `k8s`).
    pub site: SafeString,
    /// Whether this node may become the cluster primary.
    pub eligible: bool,
    /// The cluster port (mTLS, node-to-node; REQ: CLU-001). Opened only once this node has
    /// joined or created a cluster (`wrendns cluster init|join`). Peers dial the URLs given
    /// with `--advertise`, so map this port to those.
    pub listen: SafeString,
    /// How this node's own configuration is managed (ADR-048): `file` (edited on the node or
    /// in its UI) or `gitops` (rendered from Git, e.g. by the Helm chart under Argo CD). In a
    /// cluster whose config authority is `gitops`, only `gitops` nodes may become primary.
    pub config_source: SafeString,
    /// Create a cluster on first start when this node isn't in one (CLU-009; the Helm chart's
    /// controller). Same as `wrendns cluster init`.
    pub init: Option<ClusterInitConfig>,
    /// A shared join secret, in a file (e.g. a Kubernetes Secret). A node holding the cluster
    /// key accepts it like a join token that never expires; a node with `join_url` joins with
    /// it on first start.
    pub bootstrap_secret_file: Option<SafeString>,
    /// On first start, join the cluster at this URL with `bootstrap_secret_file` (resolver
    /// pods). The node checks the primary proves it knows the secret before trusting its CA.
    pub join_url: Option<SafeString>,
    /// Join as an ephemeral member (CLU-009): never primary, never a voter, dropped from the
    /// registry `ephemeral_ttl_secs` after it was last heard from, shown grouped by site.
    /// An ephemeral node reports ready only once it has the cluster's configuration.
    pub ephemeral: bool,
    /// How long the primary keeps an ephemeral member it no longer hears from.
    pub ephemeral_ttl_secs: u32,
    /// Take the cluster's shared configuration from a Git repository (ADR-049): the primary
    /// fetches it, validates it, and publishes it to every node. Set it on every node that
    /// may become primary.
    pub git: Option<GitSourceConfig>,
    /// REQ: CLU-013 (T13.2) — staged rollouts: new configuration reaches the canary nodes
    /// first and everyone else after a bake under a guard. Off until `canaries` is set. Shared
    /// by the whole cluster (the one part of `[cluster]` the primary replicates); also in
    /// Settings → Cluster → Staged rollouts.
    pub rollout: RolloutConfig,
}

/// REQ: CLU-013 (T13.2, ADR-116) — `[cluster.rollout]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RolloutConfig {
    /// The nodes that get a new version first: node IDs, `site:<name>`, or `ephemeral` (the
    /// resolver pods). Empty (the default): no rollouts, every node gets a change at once.
    pub canaries: Vec<SafeString>,
    /// How long the canaries run a new version before everyone else gets it, in seconds
    /// (at least 5).
    pub bake_secs: u32,
    /// The guard fails a version when the canaries' SERVFAIL share over the bake is above the
    /// larger of this (percent) and their share before plus 2 points.
    pub servfail_pct: f64,
    /// Judge only with at least 50 answers in the bake: keep baking until then, up to
    /// `max_bake_secs`, then fail. Off: too few answers passes.
    pub require_traffic: bool,
    /// With `require_traffic`: the longest bake, in seconds.
    pub max_bake_secs: u32,
    /// A canary that disconnects for over a minute after applying the version fails it.
    pub fail_on_disconnect: bool,
    /// Published versions kept (and their files protected) for pinning back to.
    pub history: u32,
}

impl Default for RolloutConfig {
    fn default() -> Self {
        Self {
            canaries: Vec::new(),
            bake_secs: 300,
            servfail_pct: 5.0,
            require_traffic: false,
            max_bake_secs: 3600,
            fail_on_disconnect: true,
            history: 20,
        }
    }
}

/// `[cluster.git]`: the cluster's configuration from a file in a Git repository (ADR-049).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitSourceConfig {
    /// The repository's HTTPS URL, e.g. `https://github.com/me/homelab`.
    pub repo: SafeString,
    /// Branch, tag, or commit ID.
    #[serde(rename = "ref", default = "default_git_ref")]
    pub git_ref: SafeString,
    /// The WrenDNS file with the shared settings, e.g. `wrendns/shared.toml`.
    pub path: SafeString,
    /// A file with an access token (or `user:password`) for private repositories.
    #[serde(default)]
    pub credentials_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding it (Settings → Integrations & secrets); at most one of `credentials_file` and `credentials_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_ref: Option<SafeString>,
    /// How often to check the ref, in seconds.
    #[serde(default = "default_git_poll")]
    pub poll_secs: u32,
    /// Accept only commits SSH-signed by a key in `allowed_signers_file`.
    #[serde(default)]
    pub require_signed: bool,
    /// `git`'s allowed-signers format: `<principal> ssh-ed25519 <key>` per line.
    #[serde(default)]
    pub allowed_signers_file: Option<SafeString>,
    /// Accept a commit that doesn't descend from the one in use (a force-push or rewind).
    #[serde(default)]
    pub allow_rewind: bool,
    /// Largest file accepted, at most 64 MiB. A fetch reads at most 16 times this in all.
    #[serde(default = "default_git_max")]
    pub max_bytes: ByteSize,
    /// A file with the secret for `POST /api/v1/hooks/git` (GitHub's `X-Hub-Signature-256`),
    /// which checks the ref at once instead of at the next poll.
    #[serde(default)]
    pub webhook_secret_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding it; at most one of `webhook_secret_file` and `webhook_secret_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret_ref: Option<SafeString>,
}

fn default_git_ref() -> SafeString {
    SafeString::from("main")
}

fn default_git_poll() -> u32 {
    60
}

fn default_git_max() -> ByteSize {
    ByteSize::mib(1)
}

/// `[cluster.init]`: create a cluster on first start.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClusterInitConfig {
    /// URLs other nodes reach this node's cluster port at.
    pub advertise: Vec<SafeString>,
    /// `api` or `gitops` (ADR-048).
    #[serde(default = "default_init_authority")]
    pub config_authority: SafeString,
}

fn default_init_authority() -> SafeString {
    SafeString::from("api")
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            name: SafeString::from("wrendns"),
            site: SafeString::from("default"),
            eligible: true,
            listen: SafeString::from("0.0.0.0:8443"),
            config_source: SafeString::from("file"),
            init: None,
            bootstrap_secret_file: None,
            join_url: None,
            ephemeral: false,
            ephemeral_ttl_secs: 600,
            git: None,
            rollout: RolloutConfig::default(),
        }
    }
}

/// Listener protocol (DNS-001..004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListenProto {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doh3,
    Doq,
}

impl ListenProto {
    /// Protocols that require a TLS certificate.
    pub const fn needs_tls(self) -> bool {
        matches!(self, Self::Dot | Self::Doh | Self::Doh3 | Self::Doq)
    }
    /// HTTP-based protocols (have a URL path).
    pub const fn is_http(self) -> bool {
        matches!(self, Self::Doh | Self::Doh3)
    }
    /// Stream protocols over TCP (where PROXY protocol v2 applies).
    pub const fn is_tcp_based(self) -> bool {
        matches!(self, Self::Tcp | Self::Dot | Self::Doh)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// `udp`, `tcp`, `dot`, `doh`, `doh3`, or `doq`.
    pub proto: ListenProto,
    /// Address and port to bind.
    pub addr: SocketAddr,
    /// URL path for DoH (default `/dns-query`; `/dns-query/{client-id}` also matches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<SafeString>,
    /// Certificate and key for dot/doh/doh3/doq, reloaded on change. Without them the listener uses the
    /// certificate that the node gets from WrenDNS Cloud for its DNS site, and waits until it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsFiles>,
    /// REQ: CLD-903 (ADR-1232) - in place of `tls`: the name of a `[[certificate]]` entry, whose certificate
    /// this listener then uses. It answers as soon as there is one, and takes each renewal over
    /// without a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<SafeString>,
    /// Accept PROXY protocol v2 (TCP-based listeners only).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Connections open at once on this listener (default 1,024); more are refused. Not for
    /// `udp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,
    /// Connections open at once from one client address, an IPv6 /64 counting as one (default
    /// 32; 0 = no limit), so one host can't take every slot. The address is the client's:
    /// from the PROXY header when `proxy_protocol` is on. Behind a load balancer that hides
    /// client addresses (no PROXY protocol, source NAT), raise it or set 0. Not for `udp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_address: Option<u32>,
    /// REQ: DNS-901 (T36.2, ADR-1050) — a public listener is never an open resolver: with this on
    /// (`dot`, `doh`, `doh3` and `doq` only), a query is answered only when it carries a known
    /// device key, as the DoH path (`/dns-query/<key>`) or the first label of the DoT, DoH3 or
    /// DoQ server name. A key is at least 128 random bits (26 base32 characters) and must be
    /// the `id:` match key of a device in `[[client]]`. Unknown, revoked and missing keys are
    /// refused the same way (DoH 404; DoT and DoQ REFUSED with an extended error) and counted.
    /// A known key is let in from any address, outside `[access] allowed_networks` too.
    ///
    /// REQ: DNS-901 (ADR-1090 point 1, owner decision 2026-11-25) — three states: unset means on
    /// on for a listener bound to a public address (not loopback, RFC 1918, CGNAT, link-local or unique-local) and off otherwise;
    /// a wildcard bind (`0.0.0.0`, `[::]`, `[::ffff:0.0.0.0]`) is on only when the host holds a public IPv4 address
    /// on an interface (or the interface list cannot be read), and off when it has only private IPv4 addresses or a global IPv6 address
    /// alone (a warning is logged then). `true` forces it on; `false` turns it off, which is allowed
    /// but logs a warning at start and at every reload on a public or public-resolving wildcard listener, whether the file or the web UI set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_client_id: Option<bool>,
    /// REQ: CLD-931 (ADR-1185 point 5) — on a `doh` listener: pass connections for the web UI's hosted names
    /// (`<slug>.<suffix>` and `<label>.<slug>.<suffix>`) to the web UI, for clients in the home's own
    /// networks only, so that the address works at home as it does away. Off by default. It needs HTTPS
    /// on an API listener that is not on loopback, and is not for a listener with `proxy_protocol` or
    /// `require_client_id`. Without a certificate for the names (WrenDNS Cloud) it has no effect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ui: bool,
}

/// REQ: DNS-901 (ADR-1090 point 1) — whether a bind address is public, deliberately
/// conservative: only an address known to be private is not. Loopback, RFC 1918, CGNAT
/// (100.64.0.0/10), link-local (169.254.0.0/16, `fe80::/10`) and unique-local (`fc00::/7`) are not
/// public; every other address is, including documentation ranges, multicast and 0.0.0.0/8.
/// An IPv4-mapped IPv6 address is judged as its IPv4 address.
///
/// An unspecified bind (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) is NOT public here: it is not one
/// address. Whether it is gated by default depends on the host's addresses (ADR-1090 point 2),
/// which `crate::default_gate` decides with the facts the node passes in.
#[must_use]
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return false;
            }
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 0x40))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return false;
            }
            let s = v6.segments()[0];
            !(v6.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80)
        }
    }
}

impl Listener {
    fn plain(proto: ListenProto, addr: SocketAddr) -> Self {
        Self {
            proto,
            addr,
            path: None,
            certificate: None,
            tls: None,
            proxy_protocol: false,
            max_connections: None,
            max_connections_per_address: None,
            require_client_id: None,
            ui: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub cert: SafeString,
    pub key: SafeString,
}

/// REQ: UPS-011 (T9.9) — the DoH request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub enum DohMethod {
    #[default]
    #[serde(rename = "post")]
    Post,
    #[serde(rename = "get")]
    Get,
}

impl DohMethod {
    pub fn is_post(&self) -> bool {
        *self == Self::Post
    }
}

/// DoH HTTP version preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub enum HttpVersion {
    /// HTTP/2, or HTTP/1.1 when the server does not offer HTTP/2 (the TLS handshake offers both and the server chooses). `"2"` offers HTTP/2 only; `"3"` uses HTTP/3.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2")]
    H2,
    #[serde(rename = "3")]
    H3,
}

/// One upstream resolver (`spec/04` §1–2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Unique name referenced by upstream groups.
    pub name: SafeString,
    /// Scheme selects the protocol: `udp://`, `tcp://`, `tls://`, `https://`, `h3://`,
    /// `quic://`, `sdns://`, `recursive://`, `unix://`, `exec://`.
    pub url: SafeString,
    /// TLS SNI / certificate name override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<SafeString>,
    /// DNS servers used to resolve a hostname URL (UPS-009); default: the system resolvers
    /// from /etc/resolv.conf, minus our own listeners. To pin the server address instead, put
    /// the IP in the URL and set `tls_server_name`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<IpAddr>,
    /// Weight for the `weighted` strategy.
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Per-attempt timeout in milliseconds.
    #[serde(default = "default_upstream_timeout_ms")]
    pub timeout_ms: u32,
    /// DoH HTTP version: `"auto"`, `"2"`, or `"3"`.
    #[serde(default)]
    pub http_version: HttpVersion,
    /// REQ: UPS-011 (T9.9) — DoH request method: `post` (default) or `get` (RFC 8484 §4.1:
    /// the query in `?dns=`, which some providers and HTTP caches prefer).
    #[serde(default, skip_serializing_if = "DohMethod::is_post")]
    pub doh_method: DohMethod,
    /// Extra HTTP headers for DoH (e.g. an auth token).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<SafeString, SafeString>,
    /// REQ: UPS-013 (T24.31, ADR-997) — the local address this upstream's sockets are bound to
    /// before they connect (`udp://`, `tcp://`, `tls://`, `https://`): `198.51.100.252` or
    /// `198.51.100.252:0`, or a network, `198.51.100.0/24`, meaning "the address this node
    /// holds in it" (so a shared upstream works on nodes whose addresses differ; in a cluster
    /// name a network, not one node's address). The address must be on a real interface (a VLAN
    /// interface, not an alias on an untagged one). Binding it does not choose the interface the
    /// packet leaves by: Linux routes by destination, so add a source-based routing rule for it
    /// (see docs/running.md). Saving an address the node doesn't hold is refused; a node that
    /// lacks it at start or on a replica runs only this upstream degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SafeString>,
    /// Max pooled connections for TCP/DoT/DoH.
    #[serde(default = "default_pool_size")]
    pub pool_size: u16,
    /// Idle connection timeout in milliseconds.
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u32,
    /// Base64 SHA-256 SPKI pins: the server's key must match one (see `docs/running.md`,
    /// "Pinning and client certificates", for how to get a server's pin).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spki_pins: Vec<SafeString>,
    /// REQ: UPS-011 (T7.16) — a PEM file of CA certificates to trust for this upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<SafeString>,
    /// A client certificate and key (PEM files) for servers that require one (mTLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_cert: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_key: Option<SafeString>,
    /// Disable certificate verification (dangerous; logs a warning).
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
    /// `socks5://host:port` or `http://host:port` proxy (P1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<SafeString>,
    /// REQ: UPS-003 (T9.9) — an anonymized DNSCrypt relay for a DNSCrypt (`sdns://`)
    /// upstream: a relay stamp (`sdns://g…`) or `ip:port`. The relay sees who asks but not
    /// what; the resolver sees what is asked but not by whom.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<SafeString>,
    /// REQ: DNS-015 (T7.23) — EDNS Client Subnet: `strip` (default: clients' subnets are
    /// never sent), a subnet to send instead (`203.0.113.0/24`), so CDNs answer for that
    /// area without learning client addresses, or (T9.9) `client`: each client's own /24
    /// (IPv4) or /56 (IPv6), for public clients only, with answers cached per subnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecs: Option<SafeString>,
    /// Free-form labels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<SafeString>,
    /// REQ: UPS-011 (T7.16) — `exec://` only: the plugin program's arguments.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<SafeString>,
    /// REQ: DNS-012 (T7.15) — `recursive://` only: how the resolver asks the root servers
    /// and below.
    #[serde(default, skip_serializing_if = "RecursiveConfig::is_default")]
    pub recursive: RecursiveConfig,
    /// REQ: CLU-006, FLT-017 — keep this upstream on this node only: a cluster primary doesn't
    /// share it, and a replica keeps it next to the cluster's upstreams (an address only this
    /// node can reach, like a Kubernetes cluster's `CoreDNS`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_only: bool,
}

/// Options for a `recursive://` upstream (`spec/03` §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
#[allow(clippy::struct_excessive_bools)] // independent on/off switches, not a state machine
pub struct RecursiveConfig {
    /// RFC 9156: each server sees only as much of the name as it needs.
    pub qname_minimization: bool,
    /// 0x20: random letter case in queries, checked in answers (spoofing defense; servers
    /// that don't echo the case are asked again without it).
    pub case_randomization: bool,
    /// Ask servers over IPv6 too (needs an IPv6 route to the Internet).
    pub ipv6: bool,
    /// REQ: DNS-022 — a stub zone (BIND's `static-stub`): names at or under it are asked of
    /// `stub_servers` instead of the root servers, and the delegations those servers give are
    /// followed. Send the zone here with a `[[route]]`. Its health check asks for the zone's
    /// SOA, which authoritative-only servers answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stub_zone: Option<SafeString>,
    /// REQ: DNS-022 — the stub zone's servers (IP addresses, port 53), asked iteratively.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stub_servers: Vec<IpAddr>,
    /// REQ: DNS-902 — also ask servers at loopback, unspecified, link-local, multicast and
    /// broadcast addresses (Unbound's `do-not-query-localhost: no`). Off by default: a public
    /// delegation must not be able to aim the resolver at this host. Turn it on only for a
    /// test setup or an authoritative server on this machine.
    pub allow_local_servers: bool,
    /// REQ: DNS-902 — also ask servers at private addresses (RFC 1918, carrier-grade NAT,
    /// unique-local) outside the stub zone. Off by default: private servers are asked only
    /// inside the stub zone, so a public delegation can't aim the resolver at the home
    /// network.
    pub allow_private_servers: bool,
    /// REQ: DNS-909 — keep a local copy of the root zone (RFC 8806) and answer the root's part
    /// of each lookup from it, so the root servers see no question. The copy is fetched from
    /// root servers that allow it, checked (ZONEMD and DNSSEC) before it is used, and refreshed.
    /// Without a good copy the root servers are asked as usual. Off by default.
    // Left out while off: an older cluster member refuses a field it doesn't know (CLU-010).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub local_root: bool,
    /// REQ: DNS-908 — send DNS cookies (RFC 7873) to authoritative servers: a reply with another
    /// cookie is dropped, and a server that insists on cookies can be asked. Off by default.
    // Left out while off: an older cluster member refuses a field it doesn't know (CLU-010).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cookies: bool,
}

impl Default for RecursiveConfig {
    fn default() -> Self {
        Self {
            qname_minimization: true,
            case_randomization: false,
            ipv6: false,
            stub_zone: None,
            stub_servers: Vec::new(),
            allow_local_servers: false,
            allow_private_servers: false,
            local_root: false,
            cookies: false,
        }
    }
}

impl RecursiveConfig {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

const fn default_weight() -> u32 {
    1
}
// 02 §8: 400 ms per attempt by default.
const fn default_upstream_timeout_ms() -> u32 {
    400
}
const fn default_pool_size() -> u16 {
    4
}
const fn default_idle_timeout_ms() -> u32 {
    30_000
}
const fn default_parallel_fanout() -> u8 {
    2
}

/// Upstream selection strategy (UPS-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    Failover,
    RoundRobin,
    Weighted,
    Fastest,
    Parallel,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamGroup {
    /// Unique group name. Queries that match no route use the group named `default`.
    pub name: SafeString,
    /// Upstream names, in priority order for `failover`.
    pub members: Vec<SafeString>,
    #[serde(default)]
    pub strategy: Strategy,
    /// How many members to race (strategy `parallel` only).
    #[serde(default = "default_parallel_fanout")]
    pub parallel_fanout: u8,
    /// REQ: CLU-006, FLT-017 — keep this group on this node only (like `upstream.node_only`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_only: bool,
}

/// Conditional forwarding / routing rule (UPS-007, DNS-017).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// Domain suffixes (subtree match), e.g. `corp.example.com`, `168.192.in-addr.arpa`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_suffix: Vec<SafeString>,
    /// Client group names this route applies to (empty = all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_group: Vec<SafeString>,
    /// Query types this route applies to, e.g. `["PTR"]` (empty = all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_qtype: Vec<SafeString>,
    /// Target upstream group.
    pub upstream_group: SafeString,
    /// Add a DNSSEC negative trust anchor for the suffixes (local zones are usually unsigned).
    #[serde(default)]
    pub dnssec_nta: bool,
    /// REQ: CLU-006, FLT-017 — keep this route on this node only (like `upstream.node_only`);
    /// other nodes answer these names as if the route weren't there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_only: bool,
}

/// A local DNS record (DNS-010). Value formats by type:
/// `A`/`AAAA`: an address; `CNAME`/`PTR`: a domain name; `TXT`: text;
/// `MX`: `"<preference> <exchange>"`; `SRV`: `"<priority> <weight> <port> <target>"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalRecord {
    /// Owner name; a leading `*.` makes it a wildcard for names below it.
    pub name: SafeString,
    /// `A`, `AAAA`, `CNAME`, `PTR`, `TXT`, `MX`, or `SRV`.
    #[serde(rename = "type")]
    pub rtype: SafeString,
    pub value: SafeString,
    /// TTL in seconds (default: `[local] default_ttl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Keep this record on this node only (CLU-006): a cluster primary doesn't share it, and
    /// a replica keeps it next to the cluster's records.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub node_only: bool,
}

/// Local data settings (`spec/03` §3 step 5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct LocalConfig {
    /// Hosts files (`IP name [alias...]` per line) to import as A/AAAA records.
    pub hosts_files: Vec<SafeString>,
    /// Generate PTR records for every local A/AAAA record.
    pub auto_ptr: bool,
    /// TTL for local records without their own.
    pub default_ttl: u32,
    /// REQ: DNS-023 (T22.1) — answer A and PTR records for the devices WrenDNS knows by
    /// name (named devices with one address, routers' DHCP clients, Home Assistant, and with
    /// `device_mdns` the names devices announce) as `<name>.<device_domain>`, such as
    /// `kitchen-tablet.home.arpa`. Off when unset. Records in `[[record]]`, hosts files, and
    /// zones win over these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_domain: Option<SafeString>,
    /// TTL of those answers, in seconds (they follow DHCP, so keep it short).
    pub device_ttl: u32,
    /// Also answer for names devices announce over mDNS (`[clients] mdns`).
    pub device_mdns: bool,
    /// REQ: API-919 (ADR-1242) - let companions find WrenDNS by themselves: `companion.<device_domain>`,
    /// `_wrendns._tcp.<device_domain>` and the list of services, answered to clients in the home's
    /// networks only, and `/.well-known/wrendns` over HTTPS. Needs `device_domain` and `[api] tls`. A
    /// record of your own with one of these names wins. Default: on.
    #[serde(default = "default_true", skip_serializing_if = "discovery_is_on")]
    pub companion_discovery: bool,
    /// REQ: API-919 (ADR-1242) - the name that leads to whichever node is up (the name of the shared
    /// address), such as `dns.home.example.net`: companions are sent there. It needs a record of its own.
    /// Default: none, and companions are told of each node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_name: Option<SafeString>,
    /// REQ: DNS-911 (ADR-1245) - whether `<device_domain>` itself answers, for clients in the home's networks,
    /// with the shared address or the nodes' addresses; and whether the SOA and name servers of the zones
    /// that WrenDNS answers name the nodes, not `localhost`. Not set (automatic, the default): it answers,
    /// unless the upstream servers give the domain an address that is not WrenDNS's own, public or
    /// private. `true`: always. `false`: never. A record, a route or a rewrite of your own for the domain
    /// wins. Needs `device_domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_domain_answer: Option<bool>,
}

/// REQ: API-919, CLU-010 - on (the default) is left out of the shared configuration, which a build that does
/// not know the field then still reads.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn discovery_is_on(on: &bool) -> bool {
    *on
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            hosts_files: Vec::new(),
            auto_ptr: true,
            default_ttl: 300,
            device_domain: None,
            device_ttl: 60,
            device_mdns: false,
            companion_discovery: true,
            shared_name: None,
            home_domain_answer: None,
        }
    }
}

/// A client group (FLT-005, `spec/05` §1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // independent per-group switches
pub struct GroupConfig {
    /// Unique name; `default` applies to clients that match nothing else.
    pub name: SafeString,
    /// Lists (by name) this group uses. Omitted = every enabled list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists: Option<Vec<SafeString>>,
    /// When a client is in several groups, the union of their lists applies and other
    /// settings come from the highest-priority group.
    #[serde(default)]
    pub priority: i32,
    /// How blocked queries are answered (FLT-008).
    #[serde(default)]
    pub block_mode: BlockMode,
    /// Addresses for `block_mode = "custom_ip"` (IPv4 for A, IPv6 for AAAA).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_ips: Vec<IpAddr>,
    /// TTL of block answers (and of the SOA that lets clients cache a negative block).
    #[serde(default = "default_block_ttl")]
    pub block_ttl: u32,
    /// Extended DNS Error on block answers: `blocked` (15) or `filtered` (17, RFC 8914: at
    /// the client's request, e.g. parental controls).
    #[serde(default)]
    pub ede: EdeKind,
    /// Include which list blocked the name in the EDE text.
    #[serde(default = "default_true")]
    pub ede_text: bool,
    /// Networks whose devices belong to this group (ADR-050), as IPs or CIDRs, e.g.
    /// `["10.20.2.0/24"]` for a VLAN of smart-home devices. A device gets the group of the most specific
    /// matching network; a `[[client]]` entry with its own `groups` still wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Cidr>,
    /// REQ: API-010 (T24.9, ADR-973) — router names (`kitchen-tablet`, the label form) of devices
    /// that belong to this group, the way a network's devices do. A `[[client]]` that matches the
    /// device by its address or MAC still wins, and the match is by the name the router gave
    /// the device at its current address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub router_names: Vec<SafeString>,
    /// Color for this group in charts and chips (`#rrggbb`); one is picked when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<SafeString>,
    /// REQ: API-908 (T42.5, ADR-1123) - what a linked computer in this group shows as its group (at most
    /// 64 characters). Unset: it shows none. The group's own name never leaves the node this way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<SafeString>,
    /// REQ: FLT-012 (T7.9) — services this group blocks (`tiktok`, `fortnite`, ...: see
    /// `wrendns services list`), on top of its lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_services: Vec<SafeString>,
    /// REQ: FLT-010 (T7.10) — `[[schedule]]` names that apply to this group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schedules: Vec<SafeString>,
    /// REQ: FLT-011 (T7.11) — safe search: Google, Bing, DuckDuckGo, Yandex, and Pixabay
    /// answer with their safe-search service, and YouTube with Restricted Mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub safe_search: bool,
    /// With `safe_search`: YouTube's restriction (`strict`, `moderate`, or `off`).
    #[serde(default, skip_serializing_if = "YoutubeRestrict::is_default")]
    pub youtube_restrict: YoutubeRestrict,
    /// REQ: FLT-015 (T7.20) — DNS rebinding protection: answers in private, loopback,
    /// link-local, or shared (CGNAT) ranges are blocked for names that aren't yours.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rebinding_protection: bool,
    /// Domains allowed to answer with private addresses (your own domain, `plex.direct`).
    /// Domains with a `[[route]]` (conditional forwarding) always are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rebinding_allow: Vec<SafeString>,
    /// Answers inside these networks are blocked, whatever the name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_answer_ips: Vec<Cidr>,
    /// REQ: FLT-014 (T7.20) — rewrites: a domain answered with an address or another name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite: Vec<RewriteConfig>,
    /// REQ: DNS-016 (T7.21) — DNS64 (RFC 6147): IPv6-only devices behind NAT64 get AAAA
    /// answers made from A records when a name has no AAAA.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns64: bool,
    /// The NAT64 prefix (a /96; default the well-known `64:ff9b::/96`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns64_prefix: Option<Cidr>,
    /// REQ: DNS-016 (T9.10) — the exclusion set (RFC 6147 §5.1.4): AAAA records in these IPv6
    /// networks count as missing (so the name gets made-up ones), and A records in these IPv4
    /// networks are never made into AAAA. `::ffff:0:0/96` is always excluded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns64_exclude: Vec<Cidr>,
    /// REQ: FLT-016 (T12.5) — answer AAAA questions with no data, so the group's devices use
    /// IPv4 (a network with broken IPv6). Local records and zones still answer; names blocked
    /// stay blocked. Not with `dns64`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub filter_aaaa: bool,
    /// REQ: UPS-007 (T9.25) — the `[[upstream_group]]` this group's queries go to (instead of
    /// `default`). A `[[route]]` for a domain, or one that names the group, still wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstreams: Option<SafeString>,
    /// REQ: OBS-025 (T13.3) — kinds of device that belong in this group (`camera`, `plug`,
    /// ...): a device identified as one of them, and not in this group yet, gets this group
    /// suggested. Nothing moves on its own. A kind can be claimed by one group only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_classes: Vec<DeviceClass>,
    /// REQ: FLT-902 (T24.29, ADR-994) — which engines safe search covers (`google`, `bing`,
    /// `youtube`, `duckduckgo`, `yandex`, `pixabay`: `presets/safesearch.toml`). Empty with
    /// `safe_search = true` means every engine, as before; a non-empty list is the set of
    /// engines (and turns safe search on). `youtube_restrict` applies to YouTube whenever it is
    /// set, whatever this list says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub safe_search_engines: Vec<SafeString>,
    /// REQ: FLT-901, FLT-902 (T24.29, ADR-994) — content categories and ad block for this group
    /// (see [`GroupContent`]). Absent = never set: nothing is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<GroupContent>,
}

/// REQ: FLT-902 (ADR-994) — a group's filtering level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContentLevel {
    /// No category applies (the selection is kept, so switching back loses nothing).
    #[default]
    Off,
    /// The catalog's `basic` preset (adult content, malware, phishing and scam).
    Basic,
    /// The categories in `categories`.
    Enhanced,
}

/// REQ: FLT-901, FLT-902 (T24.29, ADR-994, ADR-995) — what a group filters by category. A group's
/// category lists are fetched once for every group that uses them and are never part of another
/// group's "every enabled list" default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupContent {
    /// `off` (default), `basic` or `enhanced`.
    #[serde(default)]
    pub level: ContentLevel,
    /// With `enhanced`: category IDs from the catalog (`GET /api/v1/categories`). An ID this
    /// version does not know (a newer node wrote it) is ignored and reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<SafeString>,
    /// A tier per category (`gambling = "extended"`); a category without one uses its default.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tiers: std::collections::BTreeMap<String, String>,
    /// Ad block: the `ads` category, whose size is `[filter] ads_tier`. Independent of `level`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ads: bool,
}

/// REQ: OBS-025 (T13.3, ADR-117) — the kinds of device identification tells apart (a fixed
/// list, so metrics stay small).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Phone,
    Tablet,
    Laptop,
    Desktop,
    Tv,
    Streaming,
    Speaker,
    Console,
    Camera,
    Doorbell,
    Plug,
    Bulb,
    Thermostat,
    Hub,
    Vacuum,
    Printer,
    Nas,
    Network,
    Appliance,
    Wearable,
    Car,
    Other,
    /// Unknown, or (as a device's `kind`) "stop guessing".
    Unknown,
}

impl DeviceClass {
    pub const ALL: [Self; 23] = [
        Self::Phone,
        Self::Tablet,
        Self::Laptop,
        Self::Desktop,
        Self::Tv,
        Self::Streaming,
        Self::Speaker,
        Self::Console,
        Self::Camera,
        Self::Doorbell,
        Self::Plug,
        Self::Bulb,
        Self::Thermostat,
        Self::Hub,
        Self::Vacuum,
        Self::Printer,
        Self::Nas,
        Self::Network,
        Self::Appliance,
        Self::Wearable,
        Self::Car,
        Self::Other,
        Self::Unknown,
    ];

    /// The snake-case name (`streaming`), as in the configuration and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Tablet => "tablet",
            Self::Laptop => "laptop",
            Self::Desktop => "desktop",
            Self::Tv => "tv",
            Self::Streaming => "streaming",
            Self::Speaker => "speaker",
            Self::Console => "console",
            Self::Camera => "camera",
            Self::Doorbell => "doorbell",
            Self::Plug => "plug",
            Self::Bulb => "bulb",
            Self::Thermostat => "thermostat",
            Self::Hub => "hub",
            Self::Vacuum => "vacuum",
            Self::Printer => "printer",
            Self::Nas => "nas",
            Self::Network => "network",
            Self::Appliance => "appliance",
            Self::Wearable => "wearable",
            Self::Car => "car",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s.trim())
    }
}

/// REQ: OBS-025 (T13.3, ADR-117) — device identification. Shared by the whole cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct IdentifyConfig {
    /// Off: no guesses (devices you named keep their names; `kind` still shows).
    pub enabled: bool,
    /// Most devices one node identifies (the most recently seen, over the last day).
    pub max_clients: u32,
    /// More signatures, in the shape of the shipped catalog (`[[device]]` tables). One with a
    /// shipped `id` replaces it; `enabled = false` on it removes it.
    pub signatures_file: SafeString,
}

impl Default for IdentifyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_clients: 1024,
            signatures_file: SafeString::default(),
        }
    }
}

/// REQ: FLT-017 (T15.1, ADR-150) — Kubernetes workloads as devices. Shared by the whole
/// cluster; only a node running in a pod with a service-account token (the Helm chart's
/// controller) watches the API server, and every other node gets its table over the cluster
/// channel. Elsewhere `enabled = true` does nothing (one `info` line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct KubernetesConfig {
    /// Watch pods and namespaces (read-only) and name pod addresses by their workload.
    pub enabled: bool,
    /// Namespaces to watch; empty: all.
    pub namespaces: Vec<SafeString>,
    /// Namespaces never watched (their pods stay plain addresses).
    pub exclude_namespaces: Vec<SafeString>,
    /// The group of a workload no label or map rule places; empty: its network's group, or
    /// `default`, as for any unknown device.
    pub default_group: SafeString,
    /// The pod or namespace label that names a workload's group.
    pub label: SafeString,
    /// Groups by namespace (and optionally kind and name), first match wins, after the
    /// labels and before `default_group`.
    pub map: Vec<KubernetesMapRule>,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            namespaces: Vec::new(),
            exclude_namespaces: Vec::new(),
            default_group: SafeString::default(),
            label: SafeString::from("wrendns.com/group"),
            map: Vec::new(),
        }
    }
}

/// REQ: FLT-017 — one `[[kubernetes.map]]` rule: a workload whose namespace matches the glob
/// (`media*`, `*`), and kind and name when given, is in `group`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KubernetesMapRule {
    /// Namespace glob (`*` matches any run of characters).
    pub namespace: SafeString,
    /// `deploy`, `sts`, `ds`, `job`, `cronjob`, `rs`, or `pod`; empty: any.
    #[serde(default, skip_serializing_if = "str::is_empty")]
    pub kind: SafeString,
    /// One workload's name; empty: any.
    #[serde(default, skip_serializing_if = "str::is_empty")]
    pub name: SafeString,
    /// The group (it must exist).
    pub group: SafeString,
}

impl KubernetesMapRule {
    /// The rule's key, `namespace/kind/name` with `*` for what it leaves open: how the API
    /// names a rule (`/api/v1/kubernetes/map/{key}`).
    pub fn key(&self) -> String {
        let or_any = |s: &SafeString| {
            if s.is_empty() {
                "*".to_owned()
            } else {
                s.as_str().to_owned()
            }
        };
        format!(
            "{}/{}/{}",
            self.namespace.as_str(),
            or_any(&self.kind),
            or_any(&self.name)
        )
    }
}

/// REQ: CLU-014 — how often scheduled drills run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DrillSchedule {
    /// No scheduled drills (drills still run when someone starts one).
    #[default]
    Off,
    /// Once a month: on a day in the first week (the same day each month for a node, picked
    /// from its name), at `hour`.
    Monthly,
}

/// REQ: CLU-014 — what a drilled node does with its targets' queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DrillMode {
    /// No answer at all (UDP dropped, TCP and DoT closed): a dead server, which every stub
    /// resolver fails over from after its timeout. The realistic drill.
    #[default]
    Drop,
    /// REFUSED at once: faster, but some stub resolvers don't try their next server on it.
    Refused,
}

/// REQ: CLU-014 (owner 2026-10-19) — scheduled failover drills (`[drill]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DrillConfig {
    /// `off` (default) or `monthly`.
    pub schedule: DrillSchedule,
    /// The nodes that drill themselves on the schedule: sites, pod names, or node IDs.
    pub nodes: Vec<SafeString>,
    /// Drill one group's devices; with neither `group` nor `clients`, everyone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<SafeString>,
    /// Drill these devices (addresses, device names, or workloads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<SafeString>,
    /// How long, in seconds (15 to 300).
    pub for_secs: u32,
    /// The local hour it starts in (0 to 23; default 3, at night).
    pub hour: u8,
    /// The time zone of `hour` (IANA, e.g. `Europe/Berlin`); default the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tz: Option<SafeString>,
    /// `drop` (default) or `refused`.
    pub mode: DrillMode,
}

impl Default for DrillConfig {
    fn default() -> Self {
        Self {
            schedule: DrillSchedule::Off,
            nodes: Vec::new(),
            group: None,
            clients: Vec::new(),
            for_secs: 30,
            hour: 3,
            tz: None,
            mode: DrillMode::Drop,
        }
    }
}

/// REQ: FLT-017 — the workload kinds a map rule may name.
pub const WORKLOAD_KINDS: &[&str] = &["deploy", "sts", "ds", "job", "cronjob", "rs", "pod"];

/// REQ: FLT-011 (T7.11) — YouTube Restricted Mode for a group with safe search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum YoutubeRestrict {
    /// Strict restricted mode.
    #[default]
    Strict,
    /// Moderate restricted mode.
    Moderate,
    /// YouTube is left alone (search engines are still restricted).
    Off,
}

impl YoutubeRestrict {
    pub fn is_default(&self) -> bool {
        *self == Self::Strict
    }
}

/// A kind of device anomaly finding (`spec/06` §7.1), as named in `[[anomaly_mute]] kinds`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Many more queries than usual.
    RateSpike,
    /// Unusual traffic to one domain.
    DomainVolume,
    /// Many new domains.
    Drift,
    /// Regular phone-home.
    Beacon,
    /// Burst of failed lookups.
    NxdomainStorm,
    /// Machine-generated-looking domains.
    Dga,
    /// A steady fast rhythm to one domain (informational).
    ChattyLoop,
}

impl AnomalyKind {
    /// The name in the API, metrics and the config file.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RateSpike => "rate_spike",
            Self::DomainVolume => "domain_volume",
            Self::Drift => "drift",
            Self::Beacon => "beacon",
            Self::NxdomainStorm => "nxdomain_storm",
            Self::Dga => "dga",
            Self::ChattyLoop => "chatty_loop",
        }
    }
}

/// REQ: OBS-038 (ADR-161) — a mute: the listed kinds of anomaly finding stop counting for the
/// listed devices and groups (the finding is still recorded and listed, marked muted). The
/// same kind still counts for every other device. Needs at least one device or group: there is
/// no "everyone", because that is switching the engine off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnomalyMuteConfig {
    /// Unique name; the key the API and the Anomalies page use.
    pub name: SafeString,
    /// Devices it applies to: device names (`[[client]] name`), IPs, or CIDRs. A name stands for
    /// the IPs and networks its `match` lists (a MAC address or client ID can't be muted by:
    /// the address changes with the lease, and the engine sees addresses).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<SafeString>,
    /// Groups it applies to: the networks of the group and the devices that name it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SafeString>,
    /// The kinds of finding to mute (at least one).
    pub kinds: Vec<AnomalyKind>,
    /// When it stops applying (RFC 3339). Absent: never. A finding created after this counts
    /// again; one created while the mute held stays muted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<SafeString>,
    /// Why it exists ("a smart TV's hourly PTR sweep"), shown with every muted finding. Who made
    /// it and when is in the audit log (`config.anomaly_mute`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<SafeString>,
}

/// Most anomaly mutes a configuration may hold.
pub const MAX_ANOMALY_MUTES: usize = 200;

/// REQ: FLT-010 (T7.10, `spec/05` §3) — a weekly schedule: during its windows, the groups
/// that name it block everything, or get extra lists or blocked services.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    /// Unique name, used in a group's `schedules`.
    pub name: SafeString,
    /// What happens during the windows.
    pub action: ScheduleAction,
    /// `enable_lists`: these lists apply during the windows, and not outside them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<SafeString>,
    /// `block_services`: these services (`wrendns services list`) are blocked during the
    /// windows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<SafeString>,
    /// IANA time zone, e.g. `Europe/Berlin`. Default: the system's (`TZ`, `/etc/localtime`),
    /// else UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tz: Option<SafeString>,
    /// When it's on.
    pub window: Vec<ScheduleWindow>,
}

/// One weekly window: the days it starts on, and local start and end times. An end at or
/// before the start runs past midnight (`21:00` to `07:00`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleWindow {
    /// `mon` … `sun`, or `weekdays`, `weekends`, `daily`.
    pub days: Vec<SafeString>,
    /// `HH:MM`, 24-hour.
    pub start: SafeString,
    /// `HH:MM`, 24-hour (`24:00` is the end of the day).
    pub end: SafeString,
}

/// REQ: DNS-018 (T7.22) — an authoritative zone: every name under `name` is answered from
/// it (names it doesn't have get NXDOMAIN), for everyone or only `groups`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneConfig {
    /// The zone's apex (`home.example.com`).
    pub name: SafeString,
    /// An RFC 1035 zone file (BIND, Technitium's export, `PowerDNS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<SafeString>,
    /// Records, as in `[[record]]` (names under the zone).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub record: Vec<LocalRecord>,
    /// Only these groups see this zone (split horizon); empty: everyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SafeString>,
    /// TTL of negative answers (NXDOMAIN, no data), in seconds.
    #[serde(default = "default_zone_negative_ttl")]
    pub negative_ttl: u32,
}

const fn default_zone_negative_ttl() -> u32 {
    300
}

/// REQ: T8.2 — a router whose DHCP clients name devices; or (API-012, T22.3) a Home Assistant
/// whose device registry names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    /// Unique name (logs, the leases' source).
    pub name: SafeString,
    /// `unifi` (UniFi OS consoles and the Network application), `opnsense`, or
    /// `home_assistant`.
    #[serde(rename = "type")]
    pub kind: RouterKind,
    /// The console or controller: `https://192.168.1.1` (UniFi OS), `https://controller:8443`
    /// (Network application), `https://opnsense.lan`, `http://homeassistant.local:8123`.
    pub url: SafeString,
    /// UniFi: the site (default `default`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<SafeString>,
    /// UniFi: an API key (UniFi Network 9+); OPNsense: the API key; Home Assistant: a
    /// long-lived access token. A file holding it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding it (`api_key_ref = "unifi"`); at most one of `api_key_file` and `api_key_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<SafeString>,
    /// OPNsense: the API secret (a file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_secret_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_secret_ref: Option<SafeString>,
    /// UniFi without an API key: a local (read-only is enough) user and a file holding its
    /// password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<SafeString>,
    /// A PEM file with the console's certificate (or its CA), for self-signed consoles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<SafeString>,
    /// REQ: API-016 (T23.7, ADR-921) — the same certificate as PEM text, for a router entered
    /// through the API or UI (16 KiB at most). Exclusive with `tls_ca`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_pem: Option<String>,
    /// The name the console's certificate is checked against, when `url` uses another (its
    /// address). A UniFi console's own certificate names `unifi.local`: with that here and the
    /// certificate as `tls_ca`, it's verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_server_name: Option<SafeString>,
    /// Skip certificate verification (dangerous; logs a warning).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_insecure_skip_verify: bool,
    /// Seconds between reads.
    #[serde(default = "default_router_interval")]
    pub interval_secs: u32,
    /// UniFi: also name the clients that are offline now, if UniFi saw them within this many
    /// days (their queries then show a name, not a bare address); at most 1,024 of them, most
    /// recently seen first. 0: only the connected clients.
    #[serde(
        default = "default_router_offline_days",
        skip_serializing_if = "is_default_offline_days"
    )]
    pub offline_days: u32,
    /// REQ: DSC-001 (T50.1, ADR-1131 point 16, ADR-1135) — UniFi only: take encrypted read-only
    /// configuration snapshots (sorted JSON, diff only, never restored, at most 50 versions per
    /// device) during router polls. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub config_backup: bool,
}

const fn default_router_interval() -> u32 {
    300
}

const fn default_router_offline_days() -> u32 {
    30
}

// REQ: T8.2, CLU-003 — not written while it is the default, so a node that doesn't know the
// field (a rolling upgrade; the section refuses unknown fields) still reads the shared config.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` takes a reference
const fn is_default_offline_days(d: &u32) -> bool {
    *d == default_router_offline_days()
}

/// A router integration's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouterKind {
    Unifi,
    Opnsense,
    /// REQ: API-012 (T22.3) — Home Assistant: device names from its device registry, matched
    /// by MAC address; read-only.
    HomeAssistant,
}

/// REQ: OBS-010 (T7.12, `spec/06` §8) — alerts: rules checked on the primary (or a standalone
/// node), sent to destinations when they start and when they clear.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AlertsConfig {
    /// How often rules are checked, in seconds.
    pub interval_secs: u32,
    /// Where alerts go.
    pub destination: Vec<AlertDestination>,
    /// What to alert on.
    pub rule: Vec<AlertRule>,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            interval_secs: 30,
            destination: Vec::new(),
            rule: Vec::new(),
        }
    }
}

/// One place alerts go.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlertDestination {
    /// Unique name, used in a rule's `to`.
    pub name: SafeString,
    /// `webhook` (JSON POST), `ntfy`, `gotify`, `pushover`, `slack` (Slack-compatible webhooks:
    /// Slack, Mattermost, Discord's `/slack` endpoint), or `email`.
    #[serde(rename = "type")]
    pub kind: AlertKind,
    /// The webhook URL, the ntfy topic URL (`https://ntfy.sh/my-topic`), the Gotify server,
    /// Pushover's messages endpoint (empty: `https://api.pushover.net/1/messages.json`; a
    /// self-hosted proxy otherwise), or the mail server: `smtp://smtp.gmail.com:587` (STARTTLS), `smtps://host:465` (TLS),
    /// or `smtp+insecure://127.0.0.1:1025` (no encryption: a local mail catcher only).
    #[serde(default)]
    pub url: SafeString,
    /// A file holding the token (ntfy access token, Gotify or Pushover application token), so it stays
    /// out of the config and Git.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding the token; at most one of `token_file` and `token_ref`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<SafeString>,
    /// REQ: OBS-010 (T9.4) — `email`: the sender address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<SafeString>,
    /// `email`: the recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<SafeString>,
    /// `email`: the mail server account, and a file holding its password (a Gmail app
    /// password, for example). Sent only over an encrypted connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — or the name of a stored secret holding the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<SafeString>,
    /// `email`: a PEM file with the mail server's certificate (or its CA), for a private
    /// server; public ones are trusted already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<SafeString>,
    /// REQ: OBS-010 (T24.43) — `pushover`: a file holding the user or group key (a secret, like
    /// the application token in `token_file`), or the name of a stored secret holding it
    /// (`user_key_ref`); at most one of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key_file: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key_ref: Option<SafeString>,
    /// `pushover`: one of the account's devices by name (empty: all of them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<SafeString>,
    /// `pushover`: the priority of a firing alert (-2 to 1; default 0) and of a resolved one
    /// (default -1, a message without a sound). 2 (emergency) needs a retry policy and is not
    /// offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_firing: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_resolved: Option<i8>,
    /// `pushover`: the notification sound's name (`siren`; empty: the account's default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound: Option<SafeString>,
}

/// A destination's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Webhook,
    Ntfy,
    Gotify,
    /// REQ: OBS-010 (T24.43)
    Pushover,
    Slack,
    /// REQ: OBS-010 (T9.4)
    Email,
}

/// One alert rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    /// Unique name, shown in every alert.
    pub name: SafeString,
    /// The condition.
    pub when: AlertWhen,
    /// How long it must hold before the alert goes out (not for `anomaly` and
    /// `update_available`, which go out once each).
    #[serde(default = "default_alert_for")]
    pub for_secs: u32,
    /// `servfail_rate`: the percentage of queries (default 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
    /// REQ: DSC-919 (T31.10b, ADR-1118 point 2) — `device_quiet`: hours without seeing any
    /// matcher or key of a configured device before alerting (default 24, 1 to 720).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_after_hours: Option<u32>,
    /// Destination names.
    pub to: Vec<SafeString>,
    /// Off: the rule is kept but not checked.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// REQ: DSC-919 (T31.10b) — default and valid bounds (hours) for `device_quiet`.
pub const DEVICE_QUIET_DEFAULT_HOURS: u32 = 24;
pub const DEVICE_QUIET_MIN_HOURS: u32 = 1;
pub const DEVICE_QUIET_MAX_HOURS: u32 = 720;

/// REQ: DSC-919 (T46.1, ADR-1131 point 11) — defaults and valid bounds for M46 node alert rules.
pub const INTERFACE_ERRORS_DEFAULT: f64 = 1.0;
pub const INTERFACE_ERRORS_MIN: f64 = 1.0;
pub const INTERFACE_ERRORS_MAX: f64 = 1_000_000.0;
pub const LINK_FLAPPING_DEFAULT: f64 = 3.0;
pub const LINK_FLAPPING_MIN: f64 = 2.0;
pub const LINK_FLAPPING_MAX: f64 = 16.0;
pub const INFRA_CPU_DEFAULT: f64 = 90.0;
pub const INFRA_MEMORY_DEFAULT: f64 = 90.0;
pub const INFRA_PCT_MIN: f64 = 1.0;
pub const INFRA_PCT_MAX: f64 = 100.0;
pub const INFRA_TEMPERATURE_DEFAULT: f64 = 80.0;
pub const INFRA_TEMPERATURE_MIN: f64 = 20.0;
pub const INFRA_TEMPERATURE_MAX: f64 = 150.0;
pub const NEW_DEVICES_BURST_DEFAULT: f64 = 5.0;
pub const NEW_DEVICES_BURST_MIN: f64 = 2.0;
pub const NEW_DEVICES_BURST_MAX: f64 = 1000.0;
pub const DHCP_POOL_FULL_DEFAULT: f64 = 85.0;

const fn default_alert_for() -> u32 {
    60
}

/// What an alert rule watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertWhen {
    /// An upstream's circuit breaker is open (one alert per upstream).
    UpstreamDown,
    /// A cluster node isn't connected (one alert per node).
    NodeDown,
    /// A list fails to download (one alert per list).
    ListFailing,
    /// REQ: OBS-023 (T12.3) — a URL list's content hasn't changed in `[filter]
    /// stale_after_days` (one alert per list).
    ListStale,
    /// A device anomaly was found (OBS-013; one alert per finding).
    Anomaly,
    /// SERVFAIL above `threshold` percent of queries over the last 5 minutes (at least 50).
    ServfailRate,
    /// A newer WrenDNS build is available (once per version).
    UpdateAvailable,
    /// REQ: OBS-010 (T9.5) — a replica is behind the primary's configuration (one alert per
    /// node; `for_secs` says for how long).
    SyncLag,
    /// REQ: OBS-010 (T24.5, fork #2) — a replica hasn't reached its primary for `threshold`
    /// seconds (default 60; 15 to 86400), so a silent split is seen (one alert per replica).
    /// Witnesses and resolver pods are left out.
    PrimaryUnreachable,
    /// A device WrenDNS has never seen starts asking (once per device; quiet for the
    /// first day after a fresh start, while every device is new).
    NewDevice,
    /// A node's data disk is more than `threshold` percent full (default 90; one alert per
    /// node).
    DiskFull,
    /// An AI agent's change waits for approval (`[agents] require_approval`; once per plan).
    PlanPending,
    /// REQ: OBS-016 (T11.1) — a service-level objective spends its error budget too fast:
    /// 14.4 times the sustainable rate over the last hour and 5 minutes, or 6 times over 6
    /// hours and 30 minutes (one alert per objective; `[slo]`).
    SloBurn,
    /// REQ: OBS-020 (T11.3) — a listener or extra target hasn't answered its probe twice in a
    /// row, on any node (one alert per node and target; `[probe]`).
    ProbeFailing,
    /// A DoT/DoH/DoQ listener's certificate expires within `threshold` days (default 14), on
    /// any node (one alert per node and listener).
    CertExpiring,
    /// REQ: OPS-010 (T13.4) — a node is in maintenance (one alert per node, sent when it
    /// enters and resolved when it leaves; set `for_secs = 0` to hear at once).
    Maintenance,
    /// REQ: CLU-013 (T13.2) — a staged rollout's guard failed a version and pinned the cluster
    /// to the one before (once per version, with the reason and the readings).
    RolloutFailed,
    /// REQ: CLU-013 — the cluster is pinned to an older version, so configuration changes wait
    /// (while pinned; raise `for_secs` if you pin on purpose for long).
    ClusterPinned,
    /// REQ: OBS-036 — a device asks a domain at a steady rhythm faster than every 30 s
    /// (informational findings, which `anomaly` leaves out; one alert per finding).
    ChattyLoop,
    /// REQ: CLU-014 — a failover drill's report is ready (scheduled or started by hand; once
    /// per drill): who followed, who was stuck, coverage.
    DrillReport,
    /// REQ: API-014 (T23.2, ADR-903 §4) — an admin changed where an entry's credential is sent
    /// (an upstream's URL or TLS name, an alert destination's URL): once per change, from the
    /// audit log's `credential.redirect` records.
    CredentialRedirected,
    /// REQ: API-007 (T23.9, ADR-903 §8) — a backup with the stored secrets was made (through the
    /// API; once per backup, from the audit log's `backup.create` records): the secrets left the
    /// node, under a passphrase.
    SecretsExported,
    /// REQ: API-902 (T27.13, ADR-956 §6) — an admin changed a guarded setting (a listener, the API
    /// address, TLS, proxies, secret keys, cluster, restart): once when it is applied or staged and
    /// again on its outcome (confirmed, rolled back with the reason, restarting), from the audit
    /// log's `settings.guarded*` records, so a second channel sees what an attacker with an admin
    /// session does.
    GuardedSettingChanged,
    /// REQ: API-910 (T43.6, ADR-1124 point 19) — an update rollout stopped with a node restored or
    /// one that could not be restored (warning; once per rollout). The primary sends it through
    /// every alert destination whatever the rules: a rule for it can only add destinations, never
    /// take one away.
    UpdateFailed,
    /// REQ: API-910 (T43.6, ADR-1124 points 18 and 19, design 5.2) — the primary performed an
    /// update's start, Retry or Continue (the account, the node it was entered on, the kind of
    /// proof, the operation), or locked a node's forwarded proofs after too many failures (info;
    /// once each, from the primary's audit log). The primary sends it through every alert
    /// destination whatever the rules (a rule for it can only add destinations): it is how an admin
    /// learns of an update they did not make.
    UpdateAction,
    /// REQ: OBS-020 (T47.1, ADR-1161) — a network DNS server (router/DHCP gateway, DHCP DNS server,
    /// or `[probe.network_dns] targets` entry) failed its external DNS check twice in a row (one
    /// alert per node and server; `[probe.network_dns]`).
    DnsDown,
    /// REQ: OBS-020 (T47.1, ADR-1161) — a network DNS server answered its external DNS check slower
    /// than `slow_ms` (default 500 ms; or this rule's `threshold` in milliseconds, 50 to 10000)
    /// twice in a row (one alert per node and server).
    DnsSlow,
    /// REQ: OBS-020 (T47.1, ADR-1161) — a private network DNS server answered externally but failed
    /// its local-name query twice in a row (one alert per node and server).
    DnsLocal,
    /// REQ: DSC-919 (T31.10b, ADR-1118 point 2, ADR-102) — a configured registry device none
    /// of whose matchers or keys has been seen for `quiet_after_hours` (default 24, 1 to 720).
    /// Off at privacy level 1 and above; runs on the primary with no companion required.
    DeviceQuiet,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — an infrastructure device in the health store was
    /// missing for two consecutive poll rounds (off at privacy level 2 and above).
    InfraOffline,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — an active port in the health store is running at
    /// half duplex (off at privacy level 2 and above).
    HalfDuplex,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — a port in the health store recorded at least
    /// `threshold` new receive+transmit errors in the latest poll round (default 1, 1 to 1000000;
    /// off at privacy level 2 and above).
    InterfaceErrors,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — a port in the health store changed operational
    /// state at least `threshold` times in the last hour (default 3, 2 to 16; off at privacy
    /// level 2 and above).
    LinkFlapping,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — an infrastructure device's CPU usage is at or
    /// above `threshold` percent (default 90, 1 to 100; off at privacy level 2 and above).
    InfraCpu,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — an infrastructure device's memory usage is at or
    /// above `threshold` percent (default 90, 1 to 100; off at privacy level 2 and above).
    InfraMemory,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — an infrastructure device's temperature is at or
    /// above `threshold` degrees Celsius (default 80, 20 to 150; off at privacy level 2 and above).
    InfraTemperature,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — two MAC entries claimed the same IP address in
    /// the inventory (unmuted finding; no device names at level 1; off at level 2 and above).
    IpConflict,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — at least `threshold` unmuted new devices joined
    /// the inventory within 10 minutes (default 5, 2 to 1000; off at privacy level 2 and above).
    NewDevicesBurst,
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — a DHCP address pool (WrenDNS DHCP server or
    /// router range) is at or above `threshold` percent full (default 85, 1 to 100; CIDR only at
    /// privacy level 1 and above).
    DhcpPoolFull,
    /// REQ: DSC-926 (T31.15, ADR-1118 note (d), ADR-1131 point 11) — alerts raised by the CMDB
    /// companion (`companion:cmdb`) through `POST /api/v1/alerts/companion`. At privacy level 1,
    /// `unconfirmed_change` is dropped and the remaining kinds carry fixed wording and count only;
    /// refused with 409 `privacy_level` at level 2 and above.
    CmdbCompanion,
    /// REQ: API-917 (ADR-1237) — a companion that sets its own DNS names needs you: silent for more than
    /// an hour, a new address together with a new MAC, two copies with one key, an address or name that
    /// went to somebody else, a new address that waits for you, a confirmation after a restore, or names
    /// that end soon. Clears when it is settled or marked as seen.
    CompanionNames,
    /// REQ: API-917 (ADR-1237 point 18) — a companion that sets its own DNS names changed its key (once each,
    /// from the primary's audit log): somebody with a copy of the key would do the same. The primary
    /// sends it through every alert destination whatever the rules: a rule for it can only add
    /// destinations, never take one away.
    CompanionKeyChanged,
}

impl AlertWhen {
    /// REQ: DSC-919, CLU-010 (T46.1, ADR-1131 point 11) — whether this condition is one of the 10
    /// M46 node alert rules gated by `Feature::NetworkAlertRules`.
    pub const fn is_network_alert_rule(self) -> bool {
        matches!(
            self,
            Self::InfraOffline
                | Self::HalfDuplex
                | Self::InterfaceErrors
                | Self::LinkFlapping
                | Self::InfraCpu
                | Self::InfraMemory
                | Self::InfraTemperature
                | Self::IpConflict
                | Self::NewDevicesBurst
                | Self::DhcpPoolFull
        )
    }
}

/// REQ: FLT-014 (T7.20) — one rewrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RewriteConfig {
    /// The name (`nas.example.com`), or `*.example.com` for every name under it.
    pub domain: SafeString,
    /// An address (answered as A or AAAA) or a name (answered as a CNAME to it, with its
    /// addresses).
    pub answer: SafeString,
}

/// What a schedule does during its windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleAction {
    /// Block every name (bedtime), except quick allow rules and local names.
    BlockAll,
    /// Apply extra lists.
    EnableLists,
    /// Block extra services.
    BlockServices,
}

const fn default_block_ttl() -> u32 {
    60
}

/// Block response (FLT-008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    /// A → 0.0.0.0, AAAA → ::, anything else → NODATA (Pi-hole and Technitium default).
    #[default]
    NullIp,
    Nxdomain,
    Nodata,
    Refused,
    /// A/AAAA → `block_ips` (e.g. a "blocked" landing page); other types → NODATA.
    CustomIp,
}

/// EDE code on block answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EdeKind {
    #[default]
    Blocked,
    Filtered,
}

/// A known device (FLT-006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Device name, shown everywhere and usable in `$client=` rules.
    pub name: SafeString,
    /// How to recognize it: an IP (`192.168.1.20`), a CIDR (`10.0.5.0/24`), a MAC
    /// (`aa:bb:cc:dd:ee:ff`), or a client ID from DoH/DoT (`id:kids-tablet`).
    #[serde(rename = "match")]
    pub match_keys: Vec<SafeString>,
    /// Groups it belongs to, highest priority first.
    /// Empty (the default): the group of the device's network (`[[group]] networks`), else
    /// `default` (ADR-050).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SafeString>,
    /// REQ: OBS-025 (T13.3) — what kind of device it is (`camera`, `tv`, ...), which wins
    /// over any guess; `unknown` stops the guessing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<DeviceClass>,
    /// REQ: DSC-910 (T36.10a, ADR-1096) - pin the device to a location (a `[[location]]` slug),
    /// whatever its address: the manual override of the location its network gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SafeString>,
    /// REQ: DSC-919 (T42.1, ADR-1118 point 3) - the device's opaque registry ID: `ci_` or `dev_`
    /// followed by 32 lowercase hexadecimal characters. The node mints it once and never reissues
    /// it; it stays the same through a rename, a MAC change and a group change. Leave it out and
    /// the node gives the entry one (kept on the node by the entry's name, so a rename in the file
    /// makes a new device); copy the line the web UI offers into the entry to keep it for good.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<SafeString>,
    /// REQ: DSC-919 (T31.10a, ADR-1118 point 2) - the person the device belongs to, set by hand
    /// (at most 128 bytes). Shown with the device and nothing else: it never names a device in DNS,
    /// matches a client or chooses a group. At privacy level 1 and above the web UI and the API
    /// show it hashed, as they show names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<SafeString>,
    /// REQ: API-908 (T42.5, ADR-1223) - the addresses in `match` that always belong to this one computer, for
    /// example by a DHCP reservation: `["192.168.1.20"]`. A linked computer is shown its own data only
    /// when the device is known by a MAC, a client ID or an address marked here; an address that may
    /// pass to another computer would show that one's. A network cannot be marked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed: Vec<SafeString>,
}

/// REQ: DSC-919 (T31.10a) - the most bytes a device's `owner` may hold.
pub const OWNER_MAX: usize = 128;

/// REQ: DSC-919 (T42.1, ADR-1118 point 3) - whether `s` has the form of a registry device ID:
/// `ci_` or `dev_` and exactly 32 lowercase hexadecimal characters. The form says nothing more:
/// an ID is opaque, and nothing reads meaning into its prefix.
#[must_use]
pub fn is_device_id(s: &str) -> bool {
    let hex = s.strip_prefix("ci_").or_else(|| s.strip_prefix("dev_"));
    hex.is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// REQ: FLT-005, FLT-006 (T6.12, ADR-067) — a quick rule: allow or block a domain and its
/// subdomains for chosen devices, groups, or everyone, optionally until a time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    /// A unique ID (the API assigns one; in a file, any unique name).
    pub id: SafeString,
    pub action: RuleAction,
    /// The domain; with the default `match` its subdomains are included (`example.com` covers
    /// `www.example.com`). With `match = "regex"`, a regular expression instead.
    pub domain: SafeString,
    /// REQ: FLT-005 (T58.3, ADR-1148 point 4) — what `domain` matches: `subdomains` (the name and
    /// everything under it; the default, and left out of stored rules), `exact` (only that name),
    /// or `regex` (a regular expression matched against the whole lower-case name: at most 256
    /// characters, no backreferences or look-around).
    #[serde(
        default,
        rename = "match",
        skip_serializing_if = "MatchKind::is_default"
    )]
    pub match_kind: MatchKind,
    /// Devices it applies to: device names (`[[client]] name`), IPs, or CIDRs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<SafeString>,
    /// Groups it applies to. With neither `devices` nor `groups`, it applies to everyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<SafeString>,
    /// When it stops applying (RFC 3339, e.g. `2026-10-05T21:30:00Z`). Absent: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<SafeString>,
    /// Why it exists ("Mom's game"), shown with every decision it makes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<SafeString>,
    /// Who made it (a user or `agent:<token>`), filled in by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<SafeString>,
    /// When it was made (RFC 3339), filled in by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<SafeString>,
}

impl RuleConfig {
    /// REQ: FLT-005 (T58.3) — which of the three sets a regular-expression rule belongs to: 0 for
    /// everyone, 1 for groups, 2 for devices (the scope the rule applies to, as the engine reads it).
    pub fn scope_class(&self) -> usize {
        if self.devices.is_empty() {
            usize::from(!self.groups.is_empty())
        } else {
            2
        }
    }
}

/// What a quick rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Block,
}

/// Most quick rules a configuration may hold (ADR-067).
pub const MAX_RULES: usize = 1000;

/// Client identification (`spec/03` §3 step 2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ClientsConfig {
    /// Read the kernel neighbor table (ARP/NDP) to recognize clients by MAC. Needs host
    /// networking to see real devices (inside a bridge network only the gateway shows up).
    pub neighbor_table: bool,
    /// How often the neighbor table is re-read.
    pub neighbor_refresh_secs: u32,
    /// Forwarders whose EDNS MAC option (dnsmasq `add-mac`) is trusted. Empty = ignore the
    /// option: any client could send it and claim another device's identity.
    pub trust_edns_mac_from: Vec<Cidr>,
    /// Addresses that are infrastructure, not devices: Kubernetes node and pod networks, a
    /// Docker bridge, a forwarding router. When > 90% of queries come from ≤ 3 of them, the
    /// UI warns that client IPs appear masked (OPS-003). Loopback, this host's default
    /// gateways, and `WRENDNS_NODE_IPS` (set by the Helm chart) are always included.
    pub infrastructure: Vec<Cidr>,
    /// REQ: T8.3 — name unnamed devices by the `<name>.local` they announce over mDNS
    /// (listen only). Needs to be on the LAN: a native install or host networking.
    pub mdns: bool,
    /// The mDNS port (5353; shared with avahi or the OS responder).
    pub mdns_port: u16,
    /// REQ: API-908 (T42.5, ADR-1123) - the addresses your devices should use for DNS, as a linked computer
    /// is told them (at most 16, addresses only). Add a router that forwards to WrenDNS here if the
    /// devices are given its address. Empty (the default): every member's plain DNS listeners.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<IpAddr>,
}

impl Default for ClientsConfig {
    fn default() -> Self {
        Self {
            neighbor_table: true,
            neighbor_refresh_secs: 60,
            trust_edns_mac_from: Vec::new(),
            infrastructure: Vec::new(),
            mdns: false,
            mdns_port: 5353,
            resolvers: Vec::new(),
        }
    }
}

/// Whether a list's rules block or allow (`spec/05` §1). Exception rules (@@) allow regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListKind {
    #[default]
    Block,
    Allow,
}

/// How plain domain entries match (FLT-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListMatch {
    /// The domain and every name below it (Technitium semantics).
    #[default]
    Subtree,
    /// Only the exact name (Pi-hole "exact" lists).
    Exact,
}

/// REQ: FLT-906 (T40.9, ADR-1110) - how a list's text is read. `auto` (the default) detects each
/// line's syntax (hosts, domains, AdBlock, regex). `rpz` reads the whole text as a DNS response
/// policy zone in master-file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListFormat {
    #[default]
    Auto,
    Rpz,
}

impl ListFormat {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
    pub fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
}

/// A filter list (`spec/05` §1). Exactly one source: `url`, `path`, or `rules`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilterList {
    /// Stable ID: lowercase letters, digits, `-` and `_`, at most 64 characters. Used in file
    /// names, metrics, and the API, so renaming a list re-downloads it.
    pub name: SafeString,
    /// `https://` (or `http://`) source, refreshed every `refresh_secs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<SafeString>,
    /// Local file, re-read on every refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<SafeString>,
    /// Inline rules, one per entry, in any supported syntax.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<SafeString>,
    #[serde(default)]
    pub kind: ListKind,
    /// REQ: FLT-906 (T40.9) - `auto` (the default: each line's syntax is detected) or `rpz` (the
    /// text is a response policy zone). A list with `rpz` is held back in a cluster until every
    /// member's build can read it.
    #[serde(default, skip_serializing_if = "ListFormat::is_auto")]
    pub format: ListFormat,
    /// `subtree` (default) or `exact`.
    #[serde(default, rename = "match")]
    pub match_mode: ListMatch,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// REQ: OBS-018 (T11.5) — `enforce` (the default) blocks; `shadow` compiles the list but
    /// never blocks with it: what it would have blocked is counted (Lists page), so a new list
    /// can be judged before it's turned on. Block lists only.
    #[serde(default, skip_serializing_if = "ListMode::is_enforce")]
    pub mode: ListMode,
    /// Overrides `[filter] refresh_secs` for this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_secs: Option<u32>,
    /// Overrides `[filter] max_list_bytes` for this list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<ByteSize>,
    /// REQ: OBS-023 (T12.3) — overrides `[filter] stale_after_days` for this list (0: never
    /// stale, for a list that rarely changes on purpose).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after_days: Option<u32>,
}

const fn default_true() -> bool {
    true
}

/// REQ: OBS-018 (T11.5) — whether a list blocks or only counts what it would block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListMode {
    #[default]
    Enforce,
    /// Compiled and checked, never blocks: its would-be blocks are counted.
    Shadow,
}

impl ListMode {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
    pub fn is_enforce(&self) -> bool {
        *self == Self::Enforce
    }
}

/// List download settings (`spec/05` §3.4, FLT-004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct FilterConfig {
    /// How often URL and file lists are refreshed (default 24 h, minimum 15 min).
    pub refresh_secs: u32,
    /// Lists downloaded at the same time.
    pub fetch_concurrency: u8,
    /// Time limit for one download attempt, including the body.
    pub fetch_timeout_secs: u32,
    /// Extra attempts after a failed download (network errors, HTTP 5xx, 429).
    pub fetch_retries: u8,
    /// Downloads larger than this fail and the previous copy is kept.
    pub max_list_bytes: ByteSize,
    /// A download is refused, and the previous copy kept, when more than this percentage of its
    /// rule-bearing lines is invalid (a JSON error page, a compressed body, or a mirror that
    /// changed format parses mostly to invalid lines). Cosmetic and unsupported rules don't
    /// count as invalid. 50 = refuse when invalid lines outnumber rules; 0 = refuse any list
    /// with an invalid line; 100 = accept anything that isn't empty or HTML.
    pub max_invalid_percent: u8,
    /// REQ: FLT-004 (ADR-147) — a URL list's download that has lost more than this percentage
    /// of the stored copy's lines (a truncated mirror, a source mid-rewrite) isn't used yet: the
    /// previous copy stays until a later refresh brings the same content, or a manual refresh
    /// accepts it. Lists under 1,000 lines, files, and inline rules aren't held. 100 = off.
    pub max_shrink_percent: u8,
    /// Most regex rules a compiled snapshot keeps (default 1,000; 0 = no limit). Every query
    /// that no exact or suffix rule settles is tried against all of them, about a microsecond
    /// per thousand, and a few thousand that share a prefix can overwhelm the matcher's
    /// automaton: in a synthetic test of patterns sharing a prefix, 1,500 cost 1.6 µs per query
    /// and 41 MiB, while 2,000 grew past 5 GiB in a minute. The rules past the limit, in list
    /// order, are left out and reported on the Lists page (and by `wrendns lists compile`).
    pub max_regexes: u32,
    /// Allow list URLs on link-local addresses (169.254.0.0/16, `fe80::/10`). Off: they're
    /// refused, like cloud-metadata addresses, so a list URL (from the UI, the API, or an
    /// agent's pre-save check) can't read what a cloud instance serves there.
    pub allow_link_local_urls: bool,
    /// Threads for compiling lists (at low CPU priority). 0 = auto: half the cores, between
    /// 1 and 4 (2 on a Pi 4, which compiles 2M names in about 6 s).
    pub compile_threads: u8,
    /// Memory for sorting list entries before spilling to disk (`spec/05` §3.4).
    pub compile_memory: ByteSize,
    /// Sync a compiled snapshot's files and directory to disk before it counts as published, so
    /// a power cut can't leave a snapshot whose files are short. Costs a few hundred
    /// milliseconds per large compile on an SD card, off the query path.
    pub fsync: bool,
    /// REQ: OBS-023 (T12.3) — a URL list whose content hasn't changed in this many days is
    /// "stale": its source may be abandoned while still answering (health reason `list_stale`,
    /// alert rule `list_stale`). 0 = never. Per list: `stale_after_days`.
    pub stale_after_days: u32,
    /// REQ: FLT-901 (T24.29, ADR-994 item 5) — the most distinct blocklist entries the selected
    /// categories may add before the Categories view warns (a soft limit; default 1,000,000, the
    /// NFR number). A node too small for a selection refuses it whatever this says.
    pub entry_budget: u64,
    /// REQ: FLT-901 (T24.29) — the size of the Ad Block category: `light`, `pro` (default, the
    /// list the bundles used to name by hand), `pro_plus` or `ultimate`.
    pub ads_tier: AdsTier,
    /// REQ: UPS-009, OBS-902, API-901 (T26.8, ADR-1122 section 7, owner decision 2026-11-29) - the
    /// node's own fetches (the update check, the GeoIP download, list downloads, alert and sink
    /// endpoints, provider and router clients) find their servers through the configured
    /// upstreams and the system's name servers, not through this node's own block lists. On by
    /// default. Turn it off when you block a host on purpose that this node itself contacts: its
    /// fetches then follow the block lists, and one that fails because of them says so
    /// (`blocked_by_own_list`, with the list's name). The key sits here and not under `[upstream]`
    /// because `upstream` is the array of `[[upstream]]` tables and cannot also be a table
    /// (ADR-1127). Written to the shared configuration only when off, so a build that does not
    /// know it still reads the file (CLU-010).
    #[serde(skip_serializing_if = "own_fetches_bypass_is_on")]
    pub own_fetches_bypass_lists: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // the signature serde's `skip_serializing_if` requires
fn own_fetches_bypass_is_on(on: &bool) -> bool {
    *on
}

/// REQ: FLT-901 (T24.29) — which of `HaGeZi`'s ad and tracker lists the `ads` category uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdsTier {
    Light,
    #[default]
    Pro,
    ProPlus,
    Ultimate,
}

impl AdsTier {
    /// The tier ID in the catalog's `ads` category.
    pub fn id(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Pro => "pro",
            Self::ProPlus => "pro-plus",
            Self::Ultimate => "ultimate",
        }
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            refresh_secs: 86_400,
            fetch_concurrency: 4,
            fetch_timeout_secs: 120,
            fetch_retries: 3,
            max_list_bytes: ByteSize::mib(64),
            max_invalid_percent: 50,
            max_shrink_percent: 50,
            max_regexes: 1000,
            allow_link_local_urls: false,
            compile_threads: 0,
            compile_memory: ByteSize::mib(128),
            fsync: true,
            stale_after_days: 30,
            entry_budget: 1_000_000,
            ads_tier: AdsTier::Pro,
            own_fetches_bypass_lists: true,
        }
    }
}

/// Who may use this resolver (`spec/08` §6: never an open resolver by default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AccessConfig {
    /// Clients outside these networks get REFUSED. Default: private (RFC 1918), CGNAT /
    /// Tailscale (100.64/10), ULA, link-local, and loopback.
    pub allowed_networks: Vec<Cidr>,
}

impl Default for AccessConfig {
    fn default() -> Self {
        let nets = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "fc00::/7",
            "fe80::/10",
            "::1/128",
        ];
        Self {
            allowed_networks: nets.iter().filter_map(|n| Cidr::parse(n).ok()).collect(),
        }
    }
}

/// REQ: DNS-005 (review 01-12) — what WrenDNS advertises in its answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    /// The UDP payload size advertised in EDNS(0) (RFC 6891), and the largest UDP answer sent
    /// to a client that advertises at least as much; 512 to 4096 (the UDP workers' send buffer).
    /// 1232 (the DNS Flag Day 2020 value) avoids IP fragmentation on almost every path; raise
    /// it on a network known to carry larger datagrams. Needs a restart.
    pub edns_payload: u16,
    /// REQ: DNS-021 (T12.4) — answer the NSID option (RFC 5001) with this node's name, so
    /// `dig +nsid` says which node or pod answered (behind a shared address, say). Only for
    /// queries that ask for it.
    pub nsid: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            edns_payload: 1232,
            nsid: false,
        }
    }
}

/// `[edns]`: options answers carry for clients that ask for them (REQ: DNS-908, T40.7). All off
/// by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct EdnsConfig {
    /// DNS cookies (RFC 7873, RFC 9018) over UDP and TCP: a client that sends a cookie gets a
    /// server cookie back, which makes a forged answer harder. No query is refused for a wrong
    /// one. Each node has its own secret.
    pub cookies: bool,
    /// Padding (RFC 7830, RFC 8467), so the size of an encrypted message says less about it:
    /// answers over DoT, DoH, DoH3 and DoQ to clients that pad, in blocks of 468 bytes, and
    /// queries to `tls://`, `https://`, `h3://` and `quic://` upstreams, in blocks of 128.
    pub padding: bool,
    /// The idle timeout (RFC 7828), told over TCP and DoT to clients that ask, so they keep the
    /// connection for their next question.
    pub keepalive: bool,
}

impl EdnsConfig {
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What to do with a rate-limited query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RateLimitAction {
    #[default]
    Refused,
    Drop,
}

/// Per-client rate limiting (DNS-014).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    /// Queries allowed per `window_secs` per client (token bucket; bursts up to this).
    pub queries: u32,
    pub window_secs: u32,
    pub action: RateLimitAction,
    /// Clients never limited.
    pub exempt: Vec<Cidr>,
    /// Count IPv4 clients per /N (32 = per address).
    pub ipv4_prefix: u8,
    /// Count IPv6 clients per /N (64 groups a device's rotating privacy addresses).
    pub ipv6_prefix: u8,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            queries: 1000,
            window_secs: 60,
            action: RateLimitAction::Refused,
            exempt: ["127.0.0.0/8", "::1/128"]
                .iter()
                .filter_map(|n| Cidr::parse(n).ok())
                .collect(),
            ipv4_prefix: 32,
            ipv6_prefix: 64,
        }
    }
}

/// REQ: OBS-022 (T12.1, ADR-111) — queries left out of the query log, the live view, the
/// analytics (dashboard, top lists, anomalies), and every export: noise like connectivity checks,
/// time servers, or a monitoring probe. They're still answered normally, and still counted in
/// `/metrics`. Shared by the whole cluster.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ExclusionsConfig {
    /// Turns the exclusions on or off without losing the lists.
    pub enabled: bool,
    /// Names left out, each with its subdomains (`ntp.org` covers `pool.ntp.org`; a leading
    /// `*.` means the same).
    pub names: Vec<SafeString>,
    /// Devices left out: addresses or networks.
    pub clients: Vec<Cidr>,
    /// REQ: OBS-903 (T24.35, ADR-1014) — queries kept out of the query log (and the live view and
    /// event sinks) only. Unlike the lists above they are still counted in the statistics
    /// (dashboard, top lists, anomalies) and `/metrics`.
    #[serde(skip_serializing_if = "LogExclusions::is_default")]
    pub log: LogExclusions,
}

impl Default for ExclusionsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            names: Vec::new(),
            clients: Vec::new(),
            log: LogExclusions::default(),
        }
    }
}

impl ExclusionsConfig {
    /// Whether this is the default (left out when the configuration is written back).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// Whether anything is excluded from the statistics too (`names` and `clients`).
    pub fn active(&self) -> bool {
        self.enabled && !(self.names.is_empty() && self.clients.is_empty())
    }
    /// Whether anything is kept out of the query log only (`log`).
    pub fn log_active(&self) -> bool {
        self.enabled && !self.log.is_default()
    }
}

/// REQ: OBS-903 (T24.35, ADR-1014) — what stays out of the query log but still counts in the
/// statistics. Applied when the event is written, on the aggregator thread.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct LogExclusions {
    /// Clients left out of the log: addresses (`192.168.1.10`), networks (`10.20.0.0/24`), or
    /// device names (`[[client]] name`, resolved on every reload).
    pub clients: Vec<SafeString>,
    /// Domains left out of the log: `localhost` is that name only; `*.lan` is every name under it
    /// (not `lan` itself).
    pub domains: Vec<SafeString>,
    /// REQ: OBS-903 (T58.3, ADR-1148 point 4) — names left out of the log with a match kind: each
    /// entry is a `name` and a `match` (`subdomains`, the default: the name and everything under
    /// it; `exact`; or `regex`: a regular expression matched against the whole lower-case name).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<LogName>,
    /// This node's own lookups (loopback and the node's own addresses: a health check, a
    /// watchdog, programs on the host) stay out of the log.
    pub own_lookups: bool,
}

/// REQ: OBS-903 (T58.3, ADR-1148 point 4) — one name kept out of the query log, and how it matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogName {
    /// The name, or with `match = "regex"` the regular expression.
    pub name: SafeString,
    /// What `name` matches; the default is the name and its subdomains.
    #[serde(
        default,
        rename = "match",
        skip_serializing_if = "MatchKind::is_default"
    )]
    pub match_kind: MatchKind,
}

impl LogExclusions {
    /// Whether nothing is left out (the default; not written back).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// REQ: OBS-024 (T13.1, ADR-115) — change simulation: what a configuration change would have
/// done to the queries in the query log (newly blocked, newly allowed, changed routes and
/// answers), asked for with `simulate=` on a dry run, `POST /api/v1/simulate`, or by agents.
/// Shared by the whole cluster; also in Settings → Query handling → Change simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SimulateConfig {
    /// Off: every simulation answers "unavailable" (dry runs still work, without it).
    pub enabled: bool,
    /// AI agents' plans simulate only when the agent asks (`simulate` on a `plan_*` tool);
    /// on, every plan carries one over `default_window`. A person sets this, never an agent.
    pub plans_by_default: bool,
    /// Longest a simulation reads the query log, in seconds (1 to 300); past it the answer
    /// is partial (the newest queries).
    pub max_secs: u32,
    /// Most logged queries one simulation reads (at least 1,000), newest first.
    pub max_rows: u64,
    /// The window when a request doesn't name one: `30m`, `24h`, `7d` (at most 7 days).
    pub default_window: SafeString,
}

impl Default for SimulateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            plans_by_default: false,
            max_secs: 20,
            max_rows: 2_000_000,
            default_window: SafeString::from("24h"),
        }
    }
}

/// REQ: OBS-901 (T26.2, ADR-958 section 4) — the live network map: a sampler on the aggregator
/// thread (never on the DNS path) and the thresholds that colour the map green, yellow or red.
/// Shared by the whole cluster; also in Settings -> Monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct MapConfig {
    /// Off: the sampler isn't subscribed and the map routes answer `404 map_disabled`.
    pub enabled: bool,
    /// Lookups per second each node samples for the map (10 to 2,000). Above it the sample is
    /// thinned and each kept lookup counts for more; the map says "sampled, 1 in N".
    pub event_rate: u32,
    /// Sampled answers a device, edge or upstream needs in the 60 s window before it is
    /// coloured; fewer is grey ("idle"), not green (1 to 1,000).
    pub min_sample: u32,
    /// An answer slower than this many milliseconds is slow (1 to 60,000). Unset: the
    /// latency objective's `[slo] latency_ms`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_latency_ms: Option<u32>,
    /// Yellow when this percent of answers or more are slow (1 to 100).
    pub warn_slow_pct: u32,
    /// Yellow when this percent of answers or more are SERVFAIL or timeouts (1 to 100).
    pub warn_error_pct: u32,
    /// Red when this percent of answers or more are SERVFAIL or timeouts (1 to 100; at least
    /// `warn_error_pct`).
    pub error_pct: u32,
    /// Yellow for a device when this percent of its answers or more are blocked (1 to 100).
    pub warn_blocked_pct: u32,
    /// REQ: OBS-902 (T26.4, ADR-959) - the GeoIP database the world view places answers with.
    /// Admin-only: an operator's change to it is refused, and a request that leaves it out keeps
    /// the current one.
    pub geoip: MapGeoipConfig,
}

/// REQ: OBS-902 (T26.4, ADR-959) - the optional country database for the world view: nothing is
/// downloaded until an admin turns this on, and it is never bundled. Each node that serves the
/// console fetches its own copy from the source below, at most once a day, in the background.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct MapGeoipConfig {
    /// Off (the default): nothing is fetched and the world view says GeoIP is off. On: this node
    /// downloads the database and keeps it current.
    pub enabled: bool,
    /// Where the CSV (`start,end,CC`, gzip) comes from: an HTTPS URL. Unset: DB-IP's "IP to
    /// Country Lite" for this month (CC BY 4.0), falling back to the month before. Set it to your
    /// own HTTPS mirror for an air-gapped site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<SafeString>,
    /// Pin the download to this SHA-256 (64 hex digits). Useful only with a fixed mirror URL
    /// whose content you control: the publisher's monthly file changes digest every month.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<SafeString>,
    /// Two-letter country code arcs start from. Unset: arcs start at "Your network".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_country: Option<SafeString>,
    /// REQ: OBS-902, NFR-001 (T26.9, ADR-1122 section 5) - the largest file a download may be
    /// (16 MiB to 4 GiB; default 2 GiB). A file whose announced length is above it is refused
    /// before a byte is written, with both numbers.
    pub max_size: ByteSize,
    /// The space that must stay free on the database's disk after an install (0 to 64 GiB).
    /// Unset: the larger of 64 MiB and 10 % of the space the install needs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_free: Option<ByteSize>,
    /// Keep the database in use as `.prev` while a new one is installed: `auto` (up to 256 MiB),
    /// `always` or `never`.
    pub keep_previous: GeoipKeepPrevious,
    /// Where the database is kept: an absolute path this node can write. Unset: `geoip` in the
    /// data directory. A Pi can keep it on a USB disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<SafeString>,
    /// The most bytes a second an install writes (1 MiB/s to 1 GiB/s; default 8 MiB/s), so the
    /// page cache and the disk's queue stay free for DNS.
    pub write_rate: ByteSize,
    /// REQ: OBS-902 (T26.10, ADR-1122 section 4) - which databases this node keeps: the country
    /// file (the default), DB-IP's City Lite and its ASN Lite (the network owner). Left out of the
    /// stored entry while it is the default, so a member that does not know the key still reads it.
    #[serde(skip_serializing_if = "GeoipDatabases::is_default")]
    pub databases: GeoipDatabases,
    /// REQ: OBS-902 (T26.11, ADR-1122 section 2) - where the GeoIP databases come from:
    /// `dbip_lite` (the default), `maxmind`, `url`, or `file` (placed or uploaded). Left out of
    /// the stored entry while default so older cluster members still read `[map]`.
    #[serde(default, skip_serializing_if = "GeoipProvider::is_default")]
    pub provider: GeoipProvider,
    /// REQ: OBS-902 (T26.11) - `MaxMind` account ID (non-secret; used with `license_key_ref` for
    /// HTTP Basic Auth against `download.maxmind.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<SafeString>,
    /// REQ: OBS-902, OPS-014 (T26.11, ADR-903) - name of a stored `text` secret holding the
    /// `MaxMind` licence key. The key itself never appears in configuration, logs, or status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_key_ref: Option<SafeString>,
    /// REQ: OBS-902 (T26.11) - optional `MaxMind` edition ID overrides (for paid `GeoIP2`
    /// subscriptions such as `GeoIP2-Country`, `GeoIP2-City`, `GeoIP2-ISP`). Defaults to
    /// `GeoLite2-Country`, `GeoLite2-City`, and `GeoLite2-ASN`.
    #[serde(default, skip_serializing_if = "GeoipEditionStrings::is_empty")]
    pub maxmind_editions: GeoipEditionStrings,
    /// REQ: OBS-902 (T26.11) - per-edition HTTPS URLs for `provider = "url"` (`.mmdb`, `.mmdb.gz`,
    /// `.tar.gz`, or `.csv.gz` for `country`).
    #[serde(default, skip_serializing_if = "GeoipEditionStrings::is_empty")]
    pub url: GeoipEditionStrings,
    /// REQ: OBS-902 (T26.11) - per-edition absolute file paths on disk for `provider = "file"`.
    /// Each file is copied into `dir` through the same validation and swap path as a download.
    #[serde(default, skip_serializing_if = "GeoipEditionStrings::is_empty")]
    pub path: GeoipEditionStrings,
    /// REQ: OBS-902 (T26.11) - attribution text for `url` and `file` providers (or an override
    /// for `maxmind`), shown as plain text in the GeoIP card and world view footer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<SafeString>,
}

impl MapGeoipConfig {
    /// REQ: OBS-902, CLU-010 (T26.11) - whether any provider field added in T26.11 is set to a
    /// non-default value (so older cluster members refuse `[map]` only when one is present).
    #[must_use]
    pub fn has_provider_fields(&self) -> bool {
        !self.provider.is_default()
            || self.account_id.is_some()
            || self.license_key_ref.is_some()
            || !self.maxmind_editions.is_empty()
            || !self.url.is_empty()
            || !self.path.is_empty()
            || self.attribution.is_some()
    }
}

/// REQ: OBS-902 (T26.11, ADR-1122 section 2) - the source of GeoIP databases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GeoipProvider {
    /// DB-IP's free monthly Lite databases (default; CC BY 4.0).
    #[default]
    DbipLite,
    /// `MaxMind` `GeoLite` or `GeoIP2` databases downloaded with `account_id` + `license_key_ref`.
    Maxmind,
    /// Custom HTTPS URLs per edition (`[map.geoip.url]`).
    Url,
    /// Files placed on disk (`[map.geoip.path]`) or uploaded through the UI/API.
    File,
}

impl GeoipProvider {
    /// Whether this is the default provider (`dbip_lite`).
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::DbipLite
    }
}

/// REQ: OBS-902 (T26.11) - optional per-edition string values (URLs, paths, or `MaxMind` edition
/// IDs) for `country`, `city`, and `network_owner`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct GeoipEditionStrings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<SafeString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_owner: Option<SafeString>,
}

impl GeoipEditionStrings {
    /// Whether none of the three edition strings is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.city.is_none() && self.network_owner.is_none()
    }

    /// Value for `country`, `city`, or `network_owner`.
    #[must_use]
    pub fn get(&self, edition: &str) -> Option<&str> {
        match edition {
            "country" => self.country.as_deref(),
            "city" => self.city.as_deref(),
            "network_owner" => self.network_owner.as_deref(),
            _ => None,
        }
    }
}

/// REQ: OBS-902 (T26.10, ADR-1122 section 4) - the editions of the GeoIP database a node keeps.
/// Each is its own file in the database directory and has its own status; the switches are read
/// only while `[map.geoip] enabled` is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct GeoipDatabases {
    /// The country file (`source_url`'s CSV, DB-IP's "IP to Country Lite" by default; 5.9 MB on
    /// disk). On by default.
    pub country: bool,
    /// DB-IP's "IP to City Lite" in the `MaxMind` DB format (about 60 MB to download and 127 MB
    /// unpacked; CC BY 4.0): region, city and coordinates. Off by default.
    pub city: bool,
    /// DB-IP's "IP to ASN Lite" in the `MaxMind` DB format (about 5 MB to download and 10 MB
    /// unpacked; CC BY 4.0): the network owner and its AS number. Off by default.
    pub network_owner: bool,
}

impl Default for GeoipDatabases {
    fn default() -> Self {
        Self {
            country: true,
            city: false,
            network_owner: false,
        }
    }
}

impl GeoipDatabases {
    /// Whether this is what a node that never set it has.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether any database is switched on.
    #[must_use]
    pub fn any(&self) -> bool {
        self.country || self.city || self.network_owner
    }
}

/// REQ: OBS-902 (T26.9) - when the database in use is kept as `.prev` during an install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GeoipKeepPrevious {
    /// On up to 256 MiB.
    #[default]
    Auto,
    Always,
    Never,
}

impl Default for MapGeoipConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            source_url: None,
            sha256: None,
            home_country: None,
            max_size: ByteSize::gib(2),
            min_free: None,
            keep_previous: GeoipKeepPrevious::Auto,
            dir: None,
            write_rate: ByteSize::mib(8),
            databases: GeoipDatabases::default(),
            provider: GeoipProvider::default(),
            account_id: None,
            license_key_ref: None,
            maxmind_editions: GeoipEditionStrings::default(),
            url: GeoipEditionStrings::default(),
            path: GeoipEditionStrings::default(),
            attribution: None,
        }
    }
}

impl Default for MapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            event_rate: 200,
            min_sample: 20,
            warn_latency_ms: None,
            warn_slow_pct: 10,
            warn_error_pct: 5,
            error_pct: 25,
            warn_blocked_pct: 60,
            geoip: MapGeoipConfig::default(),
        }
    }
}

/// REQ: OPS-011 (ADR-156) — the support package (`wrendns support-package`, System page). No
/// platform lets the process read its own stderr back, so it keeps a small log of its own: the
/// last 2,000 lines (INFO and up) in memory, and, unless turned off here, two rotating files of
/// about 1 MiB each under `<data_dir>/logs/`, so lines from before a restart reach the package.
/// The files are not redacted (they hold client addresses; mode 0640): the package redacts when
/// it is made. Node-local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SupportConfig {
    /// Keep the log files. Off: only the in-memory lines, which a restart loses. About 21 KB a
    /// day at INFO on a quiet node; nothing is written if the data directory is read-only.
    pub persist_logs: bool,
}

impl Default for SupportConfig {
    fn default() -> Self {
        Self { persist_logs: true }
    }
}

/// REQ: OPS-012 (ADR-163, GitHub issue #7) — the watchdog. A thread outside the runtime checks
/// every 5 s that the runtime runs a task and that this node's own UDP listener answers; when
/// neither has passed for `stall_secs` it writes a dump under `<data_dir>/watchdog/` and, with
/// `action = "restart"`, exits (status 70) so the supervisor (systemd, Compose, Kubernetes)
/// starts the node again. Restart-only. Node-local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct WatchdogConfig {
    /// Watch this node. Off: nothing checks, nothing is written.
    pub enabled: bool,
    /// Seconds a check may go without passing before the node counts as stuck (20 to 600). A
    /// busy node still passes within a few seconds; a stuck one never does.
    pub stall_secs: u32,
    /// `restart` (the default) writes the dump and exits for the supervisor to restart the
    /// node; `dump` writes the dump and keeps running.
    pub action: WatchdogAction,
    /// At most this many watchdog restarts in an hour (0 to 60); past it the node only writes
    /// the dump, so a false alarm can't become an endless loop. 0: never restart.
    pub max_restarts_per_hour: u32,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            stall_secs: 60,
            action: WatchdogAction::Restart,
            max_restarts_per_hour: 6,
        }
    }
}

/// REQ: OPS-012 — what the watchdog does with a stuck node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogAction {
    /// Write the dump, then exit for the supervisor to restart the node.
    #[default]
    Restart,
    /// Write the dump and keep running.
    Dump,
}

/// REQ: OBS-024 — a simulation window (`90m`, `24h`, `7d`; `m`, `h`, `d`) in seconds.
pub fn window_secs(text: &str) -> Option<u64> {
    let t = text.trim();
    let split = t.find(|c: char| !c.is_ascii_digit())?;
    let (n, unit) = t.split_at(split);
    let n: u64 = n.parse().ok()?;
    let mult = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(mult).filter(|s| *s > 0)
}

/// Built-in handling of special names (`spec/03` §3 step 4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
// Independent on/off switches, one per rule; an enum set would only obscure the TOML.
#[allow(clippy::struct_excessive_bools)]
pub struct SpecialConfig {
    /// `use-application-dns.net` → NXDOMAIN, so Firefox doesn't switch to its own DoH.
    pub block_firefox_canary: bool,
    /// `localhost` and `*.localhost` → `127.0.0.1` / `::1` (RFC 6761 §6.3).
    pub localhost: bool,
    /// Reverse lookups for private addresses → NXDOMAIN instead of asking public upstreams,
    /// unless a local record or route covers them (Pi-hole "bogus-priv"). Also for the addresses
    /// no computer has: the documentation networks, `255.255.255.255` and `::` (RFC 6303).
    pub private_ptr_nxdomain: bool,
    /// CHAOS-class `version.bind`, `id.server`, ... → REFUSED.
    pub refuse_chaos: bool,
    /// `mask.icloud.com` and `mask-h2.icloud.com` → NXDOMAIN, so Apple devices turn iCloud
    /// Private Relay off on this network and their queries keep coming here, filtered
    /// (ADR-904; Pi-hole's `iCloudPrivateRelay`).
    pub block_icloud_private_relay: bool,
    /// Single-label names (`nas`, no dot) asked for A, AAAA, or HTTPS that no local record,
    /// zone, or device name answers → NXDOMAIN instead of forwarding them, unless a
    /// `[[route]]` matches them (ADR-904; Pi-hole and dnsmasq `domain-needed`).
    pub single_label_nxdomain: bool,
    /// The name the certificates of this node's DoT, DoH, and DoQ listeners carry (such as
    /// `dns.example.com`). Set, `_dns.resolver.arpa` SVCB answers advertise those listeners
    /// for Discovery of Designated Resolvers (RFC 9462), except listeners bound to loopback or
    /// with `proxy_protocol` on; unset, `resolver.arpa` queries get no data. `resolver.arpa`
    /// is never forwarded (ADR-904).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ddr_name: Option<SafeString>,
}

impl Default for SpecialConfig {
    fn default() -> Self {
        Self {
            block_firefox_canary: true,
            localhost: true,
            private_ptr_nxdomain: true,
            refuse_chaos: true,
            block_icloud_private_relay: true,
            single_label_nxdomain: false,
            ddr_name: None,
        }
    }
}

/// Cache settings (`spec/03` §4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    /// Memory budget for cached responses.
    pub max_bytes: ByteSize,
    /// Optional cap on entry count (0 = limited by bytes only).
    pub max_entries: u32,
    /// Minimum TTL served, seconds.
    pub min_ttl: u32,
    /// Maximum TTL served, seconds.
    pub max_ttl: u32,
    /// Cap for negative-answer TTLs, seconds (RFC 2308).
    pub negative_ttl_max: u32,
    /// How long SERVFAIL is cached, seconds (RFC 9520).
    pub servfail_ttl: u32,
    /// Serve expired answers when upstreams fail (RFC 8767, DNS-007).
    pub serve_stale: bool,
    /// How long expired entries are kept for serve-stale, seconds.
    pub stale_max_age: u32,
    /// Answer from stale data if upstreams haven't replied within this many ms.
    pub stale_answer_client_timeout_ms: u32,
    /// TTL on stale answers, seconds.
    pub stale_answer_ttl: u32,
    /// Refresh hot entries before they expire (DNS-008).
    pub prefetch: bool,
    /// Prefetch when remaining TTL drops below this percentage.
    pub prefetch_threshold_pct: u8,
    /// Minimum hits before an entry is prefetched.
    pub prefetch_min_hits: u32,
    /// Dump the cache on shutdown and reload it on start (DNS-009).
    pub persist: bool,
    /// REQ: CLU-011 (T8.1) — in a cluster, resolve this many of the cluster's hot names when
    /// this node starts, so its first clients find them cached (0: off).
    pub warm_names: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: ByteSize::mib(32),
            max_entries: 0,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_ttl_max: 3_600,
            servfail_ttl: 5,
            serve_stale: true,
            stale_max_age: 86_400,
            stale_answer_client_timeout_ms: 1_800,
            stale_answer_ttl: 30,
            prefetch: true,
            prefetch_threshold_pct: 10,
            prefetch_min_hits: 3,
            persist: false,
            warm_names: 300,
        }
    }
}

/// How DNSSEC is checked (DNS-011, `spec/03` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnssecMode {
    /// Answers pass through as the upstream sent them (every query asks the upstream for the
    /// AD bit, which is kept for clients that set DO or AD).
    #[default]
    Off,
    /// Validate every forwarded answer against the root trust anchor: bogus answers become
    /// SERVFAIL with EDE 6, and AD is set only on answers proven here.
    Validate,
    /// Validate and count, but serve bogus answers anyway (for trying validation out).
    Permissive,
}

/// `[dnssec]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DnssecConfig {
    pub mode: DnssecMode,
    /// Domains not validated (negative trust anchors, RFC 7646), e.g. an internal domain
    /// forwarded to a server that isn't signed. Routes with `dnssec_nta = true` add theirs.
    pub negative_trust_anchors: Vec<SafeString>,
    /// REQ: DNS-011 (T9.8) — root trust anchors from a file instead of the built-in ones
    /// (KSK-2017 and KSK-2024): DNSKEY records in zone-file form, as `dig DNSKEY . +noall
    /// +answer` prints them or Unbound's `root.key` holds. Read at start and on reload; a
    /// file that can't be read or has no keys leaves the built-in anchors in place (logged).
    /// REQ: DNS-906 (T40.5) — without a file the built-in anchors follow the root's key
    /// changes (RFC 5011); a file turns that off, and the file's keys are the anchors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_anchors_file: Option<SafeString>,
    /// REQ: DNS-011 (T9.16), DNS-907 (T40.6) — RFC 8198: answer names that validated NSEC or
    /// NSEC3 records prove don't exist (or lack the type) from the cache, without asking
    /// upstream. NSEC3 opt-out spans never deny a name. On by default.
    pub aggressive_nsec: bool,
}

impl Default for DnssecConfig {
    fn default() -> Self {
        Self {
            mode: DnssecMode::Off,
            negative_trust_anchors: Vec::new(),
            trust_anchors_file: None,
            aggressive_nsec: true,
        }
    }
}

/// `[updates]` (REQ: OPS-004, ADR-046).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpdatesConfig {
    /// Read this build's channel's signed release index (every `check_interval_secs`) to see
    /// whether a newer build exists. `false`: nothing leaves the node, and the status is `off`.
    pub check: bool,
    /// Where to read the index instead of GitHub (a mirror); its signature is still checked
    /// with the release key built into the binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_url: Option<SafeString>,
    /// `false` turns off updates from the web UI on this node: the root update helper reads
    /// this key from the root-owned configuration files and refuses every install
    /// (`disabled`). `sudo wrendns self-update` is unaffected.
    // REQ: OPS-903 (ADR-1124 point 3, design 4.3) — the node only loads the key; the helper
    // reads it itself (`updatehelper/unitview.rs`).
    pub from_ui: bool,
    /// REQ: OPS-004, CLU-902 (ADR-1125 point 31) — how often, in seconds, this node reads the
    /// signed release index (900 to 604800). Unset: the channel's default, 3600 (an hour) on edge
    /// and 86400 (a day) on stable. A failed check is tried again after the interval or an hour,
    /// whichever is shorter. Applies on reload. In a cluster the primary's value decides how fresh
    /// the release every node shows is (the primary is the source), so set it there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_interval_secs: Option<u32>,
}

/// REQ: OPS-004 (ADR-1125 point 31) — the range of `[updates] check_interval_secs`.
pub const UPDATE_CHECK_INTERVAL_MIN_SECS: u32 = 900;
pub const UPDATE_CHECK_INTERVAL_MAX_SECS: u32 = 604_800;

impl UpdatesConfig {
    /// REQ: OPS-004 (ADR-1125 point 31) — the seconds between index checks for a build on
    /// `channel`: the setting, else 3600 on `edge` and 86400 on anything else.
    #[must_use]
    pub fn effective_check_interval_secs(&self, channel: &str) -> u32 {
        // Clamped whatever is stored, so no value (a row another node wrote, a file that predates
        // the range) can make the loop fetch every second.
        self.check_interval_secs
            .unwrap_or(if channel == "edge" { 3_600 } else { 86_400 })
            .clamp(
                UPDATE_CHECK_INTERVAL_MIN_SECS,
                UPDATE_CHECK_INTERVAL_MAX_SECS,
            )
    }
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            check: true,
            index_url: None,
            from_ui: true,
            check_interval_secs: None,
        }
    }
}

/// `[agents]` (REQ: AGT-009, ADR-064).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    /// The kill switch: `false` refuses every agent token at once (users and their own
    /// tokens are unaffected).
    pub enabled: bool,
    /// Requests per minute per agent token, unless the token sets its own.
    pub rate_per_minute: u32,
    /// REQ: AGT-007 — agents' planned changes wait for an operator's approval ("Agent
    /// changes" in the web UI) before `apply_plan` succeeds.
    pub require_approval: bool,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rate_per_minute: 120,
            require_approval: false,
        }
    }
}

/// Where detailed query events go (`spec/12` CLU-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TelemetryMode {
    /// Keep the query log on this node.
    #[default]
    Local,
    /// Ship the query log to another cluster node (the primary by default), keeping only a
    /// small local buffer until it's delivered (store-and-forward, CLU-007): for nodes with
    /// little or wear-sensitive storage, such as a Pi on an SD card, and ephemeral pods.
    Ship,
}

/// Ship mode (`[telemetry] mode = "ship"`, CLU-007, ADR-055).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ShipConfig {
    /// The node that stores this node's query log: a node ID or site. Default: the primary.
    pub to: Option<SafeString>,
    /// Most query log kept here while it can't be delivered; the oldest goes first beyond it.
    /// Put `[node] data_dir` on tmpfs (or accept the writes) on an SD card.
    pub buffer_bytes: ByteSize,
    /// Close and ship the query log at least this often, in seconds (it's searchable from
    /// this node until then, through the cluster).
    pub interval_secs: u32,
}

impl Default for ShipConfig {
    fn default() -> Self {
        Self {
            to: None,
            buffer_bytes: ByteSize::mib(64),
            interval_secs: 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct TelemetryConfig {
    pub mode: TelemetryMode,
    pub ship: ShipConfig,
    /// Event ring size per producing thread, in events of ~128 bytes (power of two, at
    /// least 1024). The default, 4096 (512 KiB), holds about 170 ms of a fully loaded
    /// worker; a full ring drops events (counted), never queries (ADR-026).
    pub ring_slots: u32,
    pub qlog: QlogConfig,
    pub metrics: MetricsConfig,
    /// Per-device anomaly detection (OBS-013): alert-only, deterministic, explainable.
    pub anomaly: AnomalyConfig,
    /// REQ: OBS-010 (T7.13) — query events copied to files, syslog, or HTTP collectors.
    pub sink: Vec<SinkConfig>,
    /// REQ: OBS-006 (T7.17) — metrics pushed to an OpenTelemetry collector.
    pub otlp: OtlpConfig,
    /// REQ: OBS-007 (T7.18) — client queries and responses as dnstap.
    pub dnstap: DnstapConfig,
    /// REQ: OBS-037 (ADR-152) — more internal names, each with its subdomains (e.g. `lan`,
    /// `home.arpa`): they count in the dashboard's internal top list instead of the top
    /// domains and NXDOMAIN lists, and stay in the query log. Reverse lookups of private
    /// addresses always do, and so does `cluster.local` with `[kubernetes] enabled`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub internal_names: Vec<SafeString>,
    /// REQ: API-016 (T23.11, ADR-984) — the sinks made in the UI (a `node_managed` kind),
    /// merged by this node at load. Never in a file, never serialized and never part of the
    /// shared configuration (the primary publishes them in the manifest's `node_managed`
    /// blob); a file's sink of the same name wins. Read through [`Self::all_sinks`].
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_sink: Vec<SinkConfig>,
    /// REQ: API-016 (T23.11, ADR-984) — the OTLP export made in the UI, likewise; used only
    /// while the files set no `endpoint`, `headers` or `header_refs`. Read through
    /// [`Self::otlp_effective`].
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_otlp: Option<OtlpConfig>,
    /// REQ: API-014, CLU-004 (ADR-1118) — the sinks made in the UI that were left out at load,
    /// each with why (no secret in it): the sinks list shows them as not running with the
    /// reason, not only the log. Never serialized.
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_sink_left_out: Vec<(SinkConfig, String)>,
    /// REQ: API-014, CLU-004 (ADR-1118) — the OTLP export made in the UI, when it was left out
    /// at load, with why: the export's page shows it as not exporting with the reason.
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_otlp_left_out: Option<(OtlpConfig, String)>,
    /// REQ: API-016, API-014 (ADR-1129) — the sinks made in the UI that a sink of the same name in
    /// the files hides: not in [`Self::all_sinks`], never started, never touching the file sink's
    /// kept batches. Listed (marked hidden) so that an admin can delete the stored row. Never
    /// serialized.
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_sink_hidden: Vec<SinkConfig>,
}

impl TelemetryConfig {
    /// Every sink in effect: the files' first, then the ones made in the UI.
    pub fn all_sinks(&self) -> impl Iterator<Item = &SinkConfig> {
        self.sink.iter().chain(&self.managed_sink)
    }

    /// Whether the files set the OTLP destination (`endpoint`, `headers` or `header_refs`):
    /// then they win over an entry made in the UI (ADR-040).
    #[must_use]
    pub fn otlp_set_by_file(&self) -> bool {
        self.otlp.endpoint.is_some()
            || !self.otlp.headers.is_empty()
            || !self.otlp.header_refs.is_empty()
    }

    /// The OTLP settings in effect: the files', or, when they set no destination, the UI's
    /// `endpoint`, `interval_secs`, `header_refs`, `compression`, `encoding`,
    /// `resource_attributes` and `tls_ca_ref` over the files' trace settings. A file that sets only `compression` (or `interval_secs`) is not a destination,
    /// so the UI entry's value wins over it; a file's private CA (`tls_ca`, `tls_ca_ref`) stays in
    /// effect unless the UI entry names its own `tls_ca_ref`; a file that sets a destination wins whole,
    /// `compression` included.
    #[must_use]
    pub fn otlp_effective(&self) -> std::borrow::Cow<'_, OtlpConfig> {
        match &self.managed_otlp {
            Some(m) if !self.otlp_set_by_file() => {
                let mut o = self.otlp.clone();
                o.endpoint.clone_from(&m.endpoint);
                o.interval_secs = m.interval_secs;
                o.header_refs.clone_from(&m.header_refs);
                o.compression = m.compression;
                o.encoding = m.encoding;
                o.resource_attributes.clone_from(&m.resource_attributes);
                // A CA the UI names wins; without one, the files' `tls_ca` / `tls_ca_ref` still
                // apply (a CA is not a destination, like `compression` before it, ADR-040).
                if m.tls_ca_ref.is_some() {
                    o.tls_ca_ref.clone_from(&m.tls_ca_ref);
                    o.tls_ca = None;
                }
                std::borrow::Cow::Owned(o)
            }
            _ => std::borrow::Cow::Borrowed(&self.otlp),
        }
    }
}

/// Thresholds the latency objective may use, in milliseconds: the `/metrics` latency
/// histogram's bucket bounds, so Prometheus can compute the same objective (ADR-105).
pub const SLO_LATENCY_MS: &[u32] = &[1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

/// REQ: OBS-016 (T11.1, ADR-105, `spec/06` §8.2) — two service-level objectives over every
/// node's answers: availability (answers that aren't SERVFAIL) and latency (answers within
/// `latency_ms`). Each leaves an error budget over `window_days`; burn rates say how fast it
/// goes. Queries dropped without an answer (rate limits, junk) count for neither.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SloConfig {
    /// Off: no objectives (nothing to show, and `slo_burn` alerts never fire).
    pub enabled: bool,
    /// Percent of answers that must not be SERVFAIL (default 99.9).
    pub availability_target: f64,
    /// Percent of answers that must arrive within `latency_ms` (default 99).
    pub latency_target: f64,
    /// The latency objective's threshold: one of 1, 5, 10, 25, 50, 100, 250, 500, 1000,
    /// 2500, 5000 ms (the bucket bounds of `wrendns_query_duration_seconds`). Default 250.
    pub latency_ms: u32,
    /// Days the error budget covers (1 to 90; default 30). The burn-rate alerts are tuned
    /// for 30.
    pub window_days: u32,
}

impl Default for SloConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            availability_target: 99.9,
            latency_target: 99.0,
            latency_ms: 250,
            window_days: 30,
        }
    }
}

/// REQ: OBS-019 (T11.4, ADR-108, `spec/04` §9) — second opinions: one forwarded question in
/// `sample_every` is asked again, off the query path, of another upstream (another member of
/// the same upstream group, or the `reference` group), and the two answers are compared: the
/// same, different addresses (CDNs do this), a different response code, or filtered (one side
/// has addresses, the other none or only `0.0.0.0`/loopback). Off by default: the second
/// upstream sees the sampled names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamCheckConfig {
    /// One forwarded question in this many gets a second opinion (0 = off, the default).
    pub sample_every: u32,
    /// The upstream group asked for second opinions. Unset: another upstream of the group
    /// that answered (a group with one upstream gets none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<SafeString>,
    /// Disagreements kept for the API and the Upstreams page, newest first (1 to 1000).
    pub keep: u32,
}

impl Default for UpstreamCheckConfig {
    fn default() -> Self {
        Self {
            sample_every: 0,
            reference: None,
            keep: 100,
        }
    }
}

/// REQ: OBS-020 (T11.3, ADR-107, `spec/06` §9) — synthetic probes: every `interval_secs`,
/// each DNS listener is asked `probe.wrendns.invalid` through its own protocol (UDP, TCP, DoT,
/// DoH, DoH3, DoQ) from this node, and so is every extra target; each TLS listener's
/// certificate expiry is read from its file. Probes don't show in the query log or analytics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ProbeConfig {
    pub enabled: bool,
    /// Seconds between rounds (at least 5).
    pub interval_secs: u32,
    /// How long one probe may take, in milliseconds (100 to 10000).
    pub timeout_ms: u32,
    /// Extra addresses to probe, by IP: `udp://10.50.5.112:53` (a load balancer's address),
    /// `tcp://…`, `tls://…:853`, `https://…:443/dns-query`, `h3://…`, `quic://…:853`.
    /// Certificates aren't verified (the listeners' own expiry is checked from their files).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<SafeString>,
    /// A listener certificate expiring within this many days degrades the health level.
    pub cert_warn_days: u32,
    /// REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — opt-in active DNS checks of the network's DNS
    /// servers (router/DHCP gateways, DHCP DNS servers, and configured targets). Omitted when at
    /// defaults so older cluster members can still parse `[probe]`.
    #[serde(default, skip_serializing_if = "NetworkDnsProbeConfig::is_default")]
    pub network_dns: NetworkDnsProbeConfig,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 30,
            timeout_ms: 2000,
            targets: Vec::new(),
            cert_warn_days: 14,
            network_dns: NetworkDnsProbeConfig::default(),
        }
    }
}

/// REQ: OBS-020, CLU-010 (T47.1, ADR-1161) — opt-in UDP checks of the network's DNS servers:
/// each server gets an external `A` query (`external_name`), and private servers also get a
/// local-name query (`local_name` or the first non-wildcard `[[record]]` `A`/`AAAA`). Off by
/// default because queries go to DNS servers WrenDNS does not own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkDnsProbeConfig {
    pub enabled: bool,
    /// Seconds between rounds (5 to 3600).
    pub interval_secs: u32,
    /// How long one UDP query may take, in milliseconds (100 to 10000).
    pub timeout_ms: u32,
    /// External answer latency threshold in milliseconds (50 to 10000). Two consecutive slow
    /// answers raise `dns_slow`.
    pub slow_ms: u32,
    /// External domain asked via UDP `A` on each server.
    pub external_name: SafeString,
    /// Optional local domain asked only on private/loopback/link-local/CGNAT/ULA servers. When
    /// unset, derived from the alphabetically first non-wildcard `[[record]]` `A`/`AAAA` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_name: Option<SafeString>,
    /// Extra DNS servers to check (`IP` or `IP:port`, UDP, default port 53; at most 32).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<SafeString>,
}

impl Default for NetworkDnsProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 60,
            timeout_ms: 2000,
            slow_ms: 500,
            external_name: SafeString::from("example.com"),
            local_name: None,
            targets: Vec::new(),
        }
    }
}

impl NetworkDnsProbeConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// REQ: OBS-007 (T7.18, `spec/06` §5) — dnstap over Frame Streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DnstapConfig {
    /// A Unix socket a dnstap reader listens on (`/run/dnstap.sock`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<SafeString>,
    /// Or a TCP reader: `tcp://host:port`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<SafeString>,
    /// One query in this many is copied (1 = every query).
    pub sample_every: u32,
    /// Copies held while the reader is slow; beyond, they're dropped.
    pub buffer: u32,
    /// REQ: OBS-007 (T9.19) — also copy queries to upstreams and their answers
    /// (`FORWARDER_QUERY`, `FORWARDER_RESPONSE`), sampled the same way.
    pub forwarder: bool,
    /// REQ: DNS-904, OBS-007 — also copy the built-in recursive resolver's queries to
    /// authoritative servers and their answers (`RESOLVER_QUERY`, `RESOLVER_RESPONSE`),
    /// sampled the same way.
    pub resolver: bool,
}

impl Default for DnstapConfig {
    fn default() -> Self {
        Self {
            socket: None,
            address: None,
            sample_every: 1,
            buffer: 10_000,
            forwarder: false,
            resolver: false,
        }
    }
}

/// REQ: OBS-006 (T7.17, `spec/06` §5) — OTLP/HTTP (JSON) metrics export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct OtlpConfig {
    /// The collector's OTLP/HTTP base URL (`http://otel-collector:4318`); metrics go to
    /// `<endpoint>/v1/metrics`. Unset: no export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SafeString>,
    /// Seconds between exports.
    pub interval_secs: u32,
    /// Extra headers (an API key for a hosted collector).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<SafeString, SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — headers whose values are stored secrets, by header:
    /// `header_refs = { api-key = "otlp" }`. A header may be in `headers` or here, not both.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub header_refs: BTreeMap<SafeString, SafeString>,
    /// REQ: OBS-017 (T11.6) — send 1 in this many queries as a trace to
    /// `<endpoint>/v1/traces` (0: none). Needs `endpoint`.
    pub traces_sample_every: u32,
    /// REQ: OBS-017 (T11.6) — also send every query that took at least this long (ms; 0: none).
    pub traces_slow_ms: u32,
    /// REQ: OBS-006 (T7.17, issue #155) — whether the metrics and traces requests are gzip
    /// compressed (`Content-Encoding: gzip`, which every OTLP/HTTP receiver accepts; for
    /// `encoding = "grpc"` the message is compressed inside its frame, `grpc-encoding: gzip`).
    /// Left out of the stored form while `none`, so a node that does not
    /// know the field keeps reading an entry that does not use it.
    #[serde(skip_serializing_if = "OtlpCompression::is_none")]
    pub compression: OtlpCompression,
    /// REQ: OBS-006 (T41.2, issue #155) — the encoding of the metrics and traces requests:
    /// `json` (the default), `protobuf` (`application/x-protobuf`, the OTLP/HTTP binary form
    /// every collector accepts) or `grpc` (OTLP/gRPC over HTTP/2, usually port 4317). Left out of the stored form while `json`.
    #[serde(skip_serializing_if = "OtlpEncoding::is_json")]
    pub encoding: OtlpEncoding,
    /// REQ: OBS-006 (T41.2) — extra resource attributes on every exported signal
    /// (`deployment.environment = "home"`), beside `service.name`, `service.version`,
    /// `host.name`, `service.instance.id` and, in a cluster, `wrendns.cluster.name`, which are
    /// reserved. At most [`OTLP_MAX_ATTRIBUTES`], names and values bounded.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub resource_attributes: BTreeMap<SafeString, SafeString>,
    /// REQ: OBS-006 (T41.2) — a file of PEM certificates (a private CA) the collector's TLS
    /// certificate may chain to, in addition to the built-in public roots. File only: the API
    /// takes `tls_ca_ref`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<SafeString>,
    /// REQ: OBS-006 (T41.2) — the name of a stored secret of kind `pem` holding the private CA's
    /// certificate(s); trusted in addition to the built-in public roots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca_ref: Option<SafeString>,
}

/// REQ: OBS-006 (T41.2) — the most resource attributes an export may add.
pub const OTLP_MAX_ATTRIBUTES: usize = 16;
/// The longest resource attribute name and value, in bytes.
pub const OTLP_MAX_ATTRIBUTE_KEY: usize = 64;
pub const OTLP_MAX_ATTRIBUTE_VALUE: usize = 256;
/// Resource attribute names the export sets itself; a configured one of these is refused.
pub const OTLP_RESERVED_ATTRIBUTES: [&str; 5] = [
    "service.name",
    "service.version",
    "service.instance.id",
    "host.name",
    "wrendns.cluster.name",
];

/// REQ: OBS-006 (T41.2) — the body encoding of the OTLP export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OtlpEncoding {
    /// OTLP JSON (`application/json`).
    #[default]
    Json,
    /// OTLP protobuf (`application/x-protobuf`).
    Protobuf,
    /// OTLP/gRPC: the same protobuf messages in a gRPC unary call over HTTP/2 (the collector's
    /// port 4317).
    Grpc,
}

impl OtlpEncoding {
    /// Whether the encoding is the default.
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
    pub fn is_json(&self) -> bool {
        matches!(self, Self::Json)
    }

    /// The name used in the API and the files.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Protobuf => "protobuf",
            Self::Grpc => "grpc",
        }
    }
}

/// REQ: OBS-006 (issue #155) — request compression of the OTLP export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OtlpCompression {
    /// Plain JSON.
    #[default]
    None,
    /// gzip-compressed JSON.
    Gzip,
}

impl OtlpCompression {
    /// Whether requests go out uncompressed (the default).
    #[must_use]
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// The name used in the API and the files.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
        }
    }
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            interval_secs: 60,
            headers: BTreeMap::new(),
            header_refs: BTreeMap::new(),
            traces_sample_every: 0,
            traces_slow_ms: 0,
            compression: OtlpCompression::None,
            encoding: OtlpEncoding::Json,
            resource_attributes: BTreeMap::new(),
            tls_ca: None,
            tls_ca_ref: None,
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            mode: TelemetryMode::Local,
            ship: ShipConfig::default(),
            ring_slots: 4096,
            qlog: QlogConfig::default(),
            metrics: MetricsConfig::default(),
            anomaly: AnomalyConfig::default(),
            sink: Vec::new(),
            otlp: OtlpConfig::default(),
            dnstap: DnstapConfig::default(),
            internal_names: Vec::new(),
            managed_sink: Vec::new(),
            managed_otlp: None,
            managed_sink_left_out: Vec::new(),
            managed_otlp_left_out: None,
            managed_sink_hidden: Vec::new(),
        }
    }
}

/// REQ: OBS-010 (T7.13, `spec/06` §5) — one event sink: every query event (after the query
/// log's privacy level) as one JSON object, written off the query path; a sink that can't
/// keep up drops events (counted), never slows DNS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SinkConfig {
    /// Unique name (logs and metrics).
    pub name: SafeString,
    /// `file` (JSON lines, rotated), `syslog` (RFC 5424), or `webhook` (batched HTTP POST).
    #[serde(rename = "type")]
    pub kind: SinkKind,
    /// `file`: the file to append to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<SafeString>,
    /// `file`: rotate when the file reaches this size (to `<path>.1`, ...).
    #[serde(default = "default_sink_max_bytes")]
    pub max_bytes: ByteSize,
    /// `file`: rotated files kept.
    #[serde(default = "default_sink_keep")]
    pub keep: u32,
    /// `syslog`: `udp://host:514`, `tcp://host:514`, or (T9.11) `tls://host:6514` (RFC 5425).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SafeString>,
    /// `syslog` over `tls://`: a PEM file of CAs trusted besides the public roots (a private
    /// collector's CA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<SafeString>,
    /// `syslog`: the facility number (16 = local0).
    #[serde(default = "default_sink_facility")]
    pub facility: u8,
    /// `webhook`: where batches are posted (newline-delimited JSON, or a JSON array with
    /// `format = "json_array"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<SafeString>,
    /// `webhook`: `json_lines` (Loki-style collectors, Vector, Fluent Bit), `json_array`,
    /// `otlp_logs`, `cef`, `leef`, or `ecs`. `file` and `syslog` take `json_lines`, `cef`, `leef`,
    /// or `ecs` (REQ: OBS-905, T55.1).
    #[serde(default)]
    pub format: SinkFormat,
    /// `webhook`: a file holding a token sent as `Authorization: <token_scheme> <token>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — `webhook`: or the name of a stored secret holding the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<SafeString>,
    /// `webhook`: the scheme for the token (`Bearer`; Splunk HEC uses `Splunk`).
    #[serde(default = "default_token_scheme")]
    pub token_scheme: SafeString,
    /// `webhook`: events per batch, and the most seconds an event waits for one.
    #[serde(default = "default_sink_batch")]
    pub batch: u32,
    #[serde(default = "default_sink_flush")]
    pub flush_secs: u32,
    /// Events held while the destination is slow or down; beyond it, events are dropped.
    #[serde(default = "default_sink_buffer")]
    pub max_buffer: u32,
    /// REQ: OBS-010 (T9.11) — `webhook`: keep batches the collector refused (after the
    /// retries) on disk, up to this size, and send them once it's back. Off by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_max_bytes: Option<ByteSize>,
    /// Only these statuses (`blocked`, `cached`, ...); empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statuses: Vec<SafeString>,
    /// REQ: OBS-906 (T55.1, ADR-1139 point 10) — event kinds to export (`query`, `block`, `audit`).
    /// Empty/omitted means `query` and `block` (audit is off unless named).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<SinkEvent>,
}

impl SinkConfig {
    /// True when this sink exports non-blocked DNS query events.
    pub fn exports_query(&self) -> bool {
        self.events.is_empty() || self.events.contains(&SinkEvent::Query)
    }

    /// True when this sink exports blocked DNS query events.
    pub fn exports_block(&self) -> bool {
        self.events.is_empty() || self.events.contains(&SinkEvent::Block)
    }

    /// True when this sink exports this node's own audit log entries.
    pub fn exports_audit(&self) -> bool {
        self.events.contains(&SinkEvent::Audit)
    }

    /// True when this sink uses T55.1 fields or variants that older cluster members reject.
    pub fn uses_siem_features(&self) -> bool {
        matches!(
            self.format,
            SinkFormat::Cef | SinkFormat::Leef | SinkFormat::Ecs
        ) || !self.events.is_empty()
    }
}

/// REQ: OBS-906 (T55.1, ADR-1139 point 10) — which kinds of events an event sink exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SinkEvent {
    /// Non-blocked DNS query events.
    Query,
    /// Blocked DNS query events.
    Block,
    /// This node's own audit log entries (off unless explicitly listed).
    Audit,
}

/// An event sink's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    File,
    Syslog,
    Webhook,
}

/// An event sink's body format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SinkFormat {
    #[default]
    JsonLines,
    JsonArray,
    /// REQ: OBS-006 (T7.17) — OpenTelemetry logs (OTLP/HTTP JSON): point `url` at
    /// `<collector>/v1/logs`.
    OtlpLogs,
    /// REQ: OBS-905 (T55.1, ADR-1139) — Common Event Format (CEF version 0).
    Cef,
    /// REQ: OBS-905 (T55.1, ADR-1139) — Log Event Extended Format (LEEF 2.0).
    Leef,
    /// REQ: OBS-905 (T55.1, ADR-1139) — Elastic Common Schema (ECS 8.x, one JSON object per line).
    Ecs,
}

const fn default_sink_max_bytes() -> ByteSize {
    ByteSize::mib(100)
}
const fn default_sink_keep() -> u32 {
    3
}
const fn default_sink_facility() -> u8 {
    16
}
fn default_token_scheme() -> SafeString {
    SafeString::new("Bearer").unwrap_or_default()
}
const fn default_sink_batch() -> u32 {
    500
}
const fn default_sink_flush() -> u32 {
    5
}
const fn default_sink_buffer() -> u32 {
    10_000
}

/// How readily the anomaly engine reports (`spec/06` §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AnomalySensitivity {
    /// Only large departures from a device's baseline.
    Low,
    #[default]
    Normal,
    /// Smaller departures too (more findings, more false alarms).
    High,
}

/// Device anomaly detection (OBS-013, ADR-019): rate spikes, heavy volume to one domain,
/// drift to many new domains, and regular phone-home beacons, each against the device's own
/// learned baseline. Findings never block anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AnomalyConfig {
    pub enabled: bool,
    /// Days a device is watched before it can raise a finding.
    pub learning_days: u32,
    pub sensitivity: AnomalySensitivity,
    /// Devices with state; the least recently seen are evicted first.
    pub max_clients: u32,
    /// Registrable domains never reported (e.g. connectivity checks you expect).
    pub ignore_domains: Vec<SafeString>,
    /// REQ: OBS-009 (T7.14) — an NXDOMAIN storm: at least this many NXDOMAIN answers to one
    /// device in a minute...
    pub nxdomain_per_minute: u32,
    /// ...that are at least this percentage of its queries in that minute.
    pub nxdomain_percent: u32,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            learning_days: 7,
            sensitivity: AnomalySensitivity::Normal,
            max_clients: 1024,
            ignore_domains: Vec::new(),
            nxdomain_per_minute: 30,
            nxdomain_percent: 50,
        }
    }
}

/// Query-log store (`spec/06` §4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct QlogConfig {
    pub enabled: bool,
    /// Delete segments older than this many days.
    pub retention_days: u32,
    /// Delete oldest segments beyond this total size.
    pub retention_bytes: ByteSize,
    /// 0 full; 1 hide domains; 2 hide domains + clients; 3 aggregates only.
    pub privacy_level: u8,
    /// fsync each block flush.
    pub fsync: bool,
    /// Flush the in-progress block after this many seconds.
    pub flush_interval_secs: u32,
    /// REQ: OBS-003, OBS-902 (T26.7, ADR-1122 section 2) — keep, with each A or AAAA lookup's row,
    /// the address the answer pointed at (the first A or AAAA record sent). It is the log's own
    /// copy: privacy levels 1 and above keep none at any setting, and the live map's address
    /// prefixes are not affected. Applies from the next row, without a restart. Default on, new
    /// installs and upgrades alike (owner decision, 2026-11-29): an upgraded node stores addresses
    /// like a new one, the release notes name the change, and an admin sees a notice on the Query
    /// log page with a link to this switch.
    pub record_answers: bool,
}

impl Default for QlogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 30,
            retention_bytes: ByteSize::gib(2),
            privacy_level: 0,
            fsync: false,
            flush_interval_secs: 10,
            record_answers: true,
        }
    }
}

/// REST API listener (API-001). It also serves `/metrics` (signed in) and the health probes,
/// only to clients in `[access] allowed_networks` (ADR-029).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
// REQ: AGT-904 - independent switches, each its own setting.
#[allow(clippy::struct_excessive_bools)]
pub struct ApiConfig {
    pub enabled: bool,
    /// Where the API listens (default `0.0.0.0:8053`).
    pub listen: SocketAddr,
    /// Reverse proxies or ingress controllers in front of the API (e.g. the pod network,
    /// `10.0.0.0/8`). For requests from them, the client address comes from
    /// `X-Forwarded-For` (sign-in lockouts, break-glass networks, the audit log), and
    /// `X-Forwarded-Proto: https` counts as HTTPS (HTTP Basic, the `Secure` cookie flag); from
    /// anyone else that header is ignored. Loopback always counts for `X-Forwarded-Proto`, so
    /// a TLS terminator on the same host needs nothing here (except to take stored secrets'
    /// values, see `allow_secrets_over_http`). Default: none (the connection's
    /// address is the client).
    pub trusted_proxies: Vec<Cidr>,
    /// REQ: API-003 (ADR-149) — serve the web UI and API over HTTPS on `listen`: with
    /// `{ self_signed = true }` a certificate is made on first start and kept in the data
    /// directory (browsers warn until you trust it); with `{ cert = "...", key = "..." }`, your
    /// own PEM files (re-read within 10 s of a change, like the DNS listeners'). A plain
    /// `http://` request on the same port is redirected to `https://`, except the health
    /// probes. Default: none (plain HTTP, for a TLS proxy or ingress in front).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<ApiTls>,
    /// REQ: API-003 (T24.44, ADR-1053) — a second, plain-HTTP listener at this address (for
    /// example `"0.0.0.0:80"`) that answers every request with a `308` to the same path over
    /// `https://`, on this host's own name (the request's `Host` without its port, plus the API's
    /// port when it isn't 443), so `http://host/` reaches the UI on 443. It also answers `/livez`,
    /// `/readyz` and `/healthz` as the API does, and serves nothing else. Needs `tls` above. A bind
    /// failure (port 80 needs `CAP_NET_BIND_SERVICE`, which the systemd unit grants) is logged and
    /// affects neither DNS nor the API. Default: off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_redirect: Option<SocketAddr>,
    /// REQ: API-015 (ADR-903 §4) — accept stored secrets' values (`PUT /api/v1/secrets`) over
    /// plain HTTP from other hosts. Off (the default): a value is taken only over HTTPS (`tls`
    /// above, or a proxy in `trusted_proxies` saying `X-Forwarded-Proto: https`) or from the node
    /// itself (loopback, with no `X-Forwarded-For`/`Forwarded`/`X-Real-IP`), since over plain
    /// HTTP it would cross the network in clear. A forwarded request's `X-Forwarded-Proto` counts
    /// only from `trusted_proxies` here, loopback included: list `127.0.0.1/32` for a TLS proxy
    /// on the same host. Read from this node's own files; the API can't set it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_secrets_over_http: bool,
    /// REQ: API-902 (T27.13, ADR-956 §3) — how long a guarded change to an address, certificate
    /// or proxy list waits to be confirmed through the new address before it is rolled back, in
    /// seconds: 30 to 600. Read from this node's own files; the API can't set it.
    pub confirm_window_secs: u32,
    /// REQ: API-902, API-901 (T27.14g, ADR-1116; owner decision 2026-11-27) - the address people open
    /// this node's web UI and API at, when it is not the one the node would announce: a node behind
    /// NAT or a load balancer's name, say `https://pi-a.example.com`. It replaces the address this
    /// node announces to the cluster as its own, so the member list and the link that confirms a
    /// guarded change on this node use it. Plain `http://` or `https://`, a host and an optional
    /// port, no user name or password, no path, query or fragment, at most 255 bytes. Nothing listens
    /// on it: it only has to reach this node's API. Default: the node works one out from `listen`,
    /// `tls` and the cluster's `advertise` address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<SafeString>,
    /// REQ: API-906, API-902 (owner decision 2026-12-08, issue 310) - the `https` origins a paired
    /// companion should call this node's API at, for a node whose derived names do not resolve from
    /// the companion's network (a wildcard certificate, a companion in a container, another
    /// resolver): a name or an address (an IPv6 address in brackets) and an optional port, for
    /// example `["https://192.0.2.11", "https://node-a.example.com:8443"]`. One to four entries,
    /// no path, user name, password or query, none twice once written in the normal form (lower
    /// case, port 443 left out). They come first in the pairing bundle's `members[].api`, in this
    /// order. They are API-call origins only: never the web UI's launch or shell origins, the
    /// `frame-ancestors` list or the confirm link. Every origin must reach this node's API
    /// certificate key (`tls_pins`). Node-local. Default: empty (the node derives its origins).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub companion_origins: Vec<SafeString>,
    /// REQ: AGT-904, API-913 (T59.2; ADR-1149 decision 5 as amended 2026-12-17; design section
    /// 6.7) - whether a person signed in through the WrenDNS Cloud relay may chat with the
    /// troubleshooting assistant on this node. Node-local and guarded (`assistant-remote`): turned
    /// on only from the node's own network after a fresh sign-in, never through the relay, whatever
    /// `allow_remote_guarded` says. Default: off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub assistant_remote_chat: bool,
    /// REQ: AGT-904, API-913 (T59.2; ADR-1149 decision 3 as amended) - whether a proposal may be
    /// approved through the relay on this node (needs `assistant_remote_chat`). Node-local and
    /// guarded (`assistant-remote`), like it. Default: off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub assistant_remote_approve: bool,
}

/// REQ: API-902 — `[api] confirm_window_secs` when not set (ADR-956 §3).
pub const DEFAULT_CONFIRM_WINDOW_SECS: u32 = 120;

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8053),
            trusted_proxies: Vec::new(),
            tls: None,
            http_redirect: None,
            allow_secrets_over_http: false,
            confirm_window_secs: DEFAULT_CONFIRM_WINDOW_SECS,
            public_url: None,
            companion_origins: Vec::new(),
            assistant_remote_chat: false,
            assistant_remote_approve: false,
        }
    }
}

/// REQ: API-003 (ADR-149) — the API listener's certificate: made by WrenDNS, or yours.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ApiTls {
    /// Make a self-signed certificate on first start (`<data_dir>/api-tls/`), for this host's
    /// name and addresses. Delete that directory to make a new one.
    pub self_signed: bool,
    /// Your certificate chain (PEM, the server's first). With `key`; not with `self_signed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<SafeString>,
    /// Its private key (PEM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<SafeString>,
}

/// Sign-in settings (API-003, `spec/08` §6). Users, sessions, and tokens live in
/// `<data_dir>/state.db`. The first admin comes from the one-time setup token (in
/// `<data_dir>/setup-token`; the log names the file) or from `WRENDNS_BOOTSTRAP_ADMIN_USER` with
/// `WRENDNS_BOOTSTRAP_ADMIN_PASSWORD` or `WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// A UI session ends this long after sign-in (default 168 = 7 days).
    pub session_ttl_hours: u32,
    /// ... or after this long unused (default 24).
    pub session_idle_hours: u32,
    /// Accept HTTP Basic over plain HTTP. Off: Basic only behind HTTPS (a proxy that sends
    /// `X-Forwarded-Proto: https`).
    pub allow_insecure_basic: bool,
    /// Roles that must use two-factor sign-in (TOTP), e.g. `["admin"]`.
    pub totp_required_roles: Vec<UserRole>,
    /// Days the audit log keeps entries (default 365; 0 keeps them forever). Older entries
    /// are removed hourly; the rest still verifies from a checkpoint, and each trim is
    /// itself recorded (`audit.trim`).
    pub audit_retention_days: u32,
    /// Sign-in through `OpenID Connect` providers (Keycloak, Authentik, ...; API-004).
    pub oidc: OidcConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_hours: 168,
            session_idle_hours: 24,
            allow_insecure_basic: false,
            totp_required_roles: Vec::new(),
            audit_retention_days: 365,
            oidc: OidcConfig::default(),
        }
    }
}

/// `OpenID Connect` sign-in (API-004, `spec/08` §6, ADR-034). Each provider gets a "Sign in
/// with ..." button; users are created on first sign-in and their role comes from a claim
/// (groups) at every sign-in. Changes need a restart.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct OidcConfig {
    /// Where people open the UI, e.g. `https://dns.example.com` or `http://192.168.1.2:8053`.
    /// Each provider's redirect URI is `<public_url>/api/v1/auth/oidc/<id>/callback`, and
    /// after sign-out the provider returns to `<public_url>/`; register both with it.
    pub public_url: SafeString,
    /// Turn off password sign-in (and HTTP Basic) except for admins signing in from
    /// `allowed_admin_networks` (break-glass, for when the provider is down). Unless you set that
    /// list, it is loopback only (ADR-944), so the sign-in form is hidden from the rest of your
    /// network; set it to your LAN to keep a password way in from other devices, or to `[]` to turn
    /// password sign-in off for everyone (then nobody can sign in with a password while the
    /// provider is down).
    pub disable_local_login: bool,
    /// Where break-glass admin sign-in is allowed. Absent: loopback only (`127.0.0.0/8`,
    /// `::1`), so a reverse proxy or a Docker port publish on this host needs its own entry
    /// here or `[api] trusted_proxies`. Set (even to `[]`, which allows nothing): exactly this
    /// list. REQ: API-004 (ADR-944).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_admin_networks: Option<Vec<Cidr>>,
    pub provider: Vec<OidcProvider>,
    /// REQ: AGT-008 (T7.4) — MCP clients (AI assistants) sign in through this provider (its
    /// `id`) with OAuth 2.1: WrenDNS accepts the provider's JWT access tokens issued for
    /// `mcp_audience`, as an agent with the scopes the user consented to. Empty: off.
    pub mcp_provider: SafeString,
    /// The audience (`aud`) MCP access tokens must carry. Default: `<public_url>/mcp`.
    pub mcp_audience: SafeString,
    /// REQ: API-016 (T23.10, ADR-903 §6) — the providers made in the UI (a `node_managed`
    /// kind), merged by this node at load. Never in a file, never serialized and never
    /// replicated as part of the shared configuration (the primary publishes them in the
    /// manifest's `node_managed` blob); a file's provider of the same id wins. Kept out of
    /// `provider` so that a node without `public_url` shows them as inactive instead of
    /// failing the whole configuration (CLU-004).
    #[serde(skip)]
    #[schemars(skip)]
    pub managed_provider: Vec<OidcProvider>,
}

impl OidcConfig {
    /// The networks break-glass admin sign-in is allowed from: the configured list, or
    /// loopback when none is set (ADR-944). REQ: API-004.
    pub fn break_glass_networks(&self) -> Vec<Cidr> {
        self.allowed_admin_networks.clone().unwrap_or_else(|| {
            vec![
                Cidr {
                    addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    prefix: 8,
                },
                Cidr {
                    addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                    prefix: 128,
                },
            ]
        })
    }
}

/// One `OpenID Connect` provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcProvider {
    /// Short ID used in URLs: lowercase letters, digits, and `-` (`keycloak`, `authentik`).
    pub id: SafeString,
    /// Button label ("Sign in with ..."). Default: the ID.
    #[serde(default)]
    pub name: SafeString,
    /// Issuer URL (discovery is `<issuer>/.well-known/openid-configuration`).
    pub issuer: SafeString,
    pub client_id: SafeString,
    /// The client secret, or ...
    #[serde(default)]
    pub client_secret: Option<SafeString>,
    /// ... a file holding it (a mounted Kubernetes Secret). Neither: a public client (PKCE).
    #[serde(default)]
    pub client_secret_file: Option<SafeString>,
    /// REQ: OPS-014 (ADR-903 §2) — ... or the name of a stored secret holding it. At most one of the three.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<SafeString>,
    /// Scopes to request. Default: `openid`, `profile`, `email`.
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<SafeString>,
    /// Claim that becomes the WrenDNS username (dotted paths reach into objects).
    /// Default `preferred_username`; falls back to `email`, then `sub`.
    #[serde(default = "default_username_claim")]
    pub username_claim: SafeString,
    /// Claim listing the user's groups or roles (`groups`, `roles`,
    /// `realm_access.roles`). Default `groups`.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: SafeString,
    /// Group → role rules; a user gets the highest role any of their groups maps to.
    #[serde(default)]
    pub role: Vec<OidcRoleRule>,
    /// Role for users whose groups match no rule. Unset: they can't sign in.
    #[serde(default)]
    pub default_role: Option<UserRole>,
    /// Refuse users whose provider says their email isn't verified.
    #[serde(default)]
    pub require_verified_email: bool,
}

/// Users in `group` get `role`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OidcRoleRule {
    pub group: SafeString,
    pub role: UserRole,
}

fn default_oidc_scopes() -> Vec<SafeString> {
    ["openid", "profile", "email"]
        .into_iter()
        .map(SafeString::from)
        .collect()
}

fn default_username_claim() -> SafeString {
    SafeString::from("preferred_username")
}

fn default_groups_claim() -> SafeString {
    SafeString::from("groups")
}

/// What a user may do (`spec/08` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    /// Dashboards and the query log.
    Viewer,
    /// Viewer, plus pause, cache flush, and managing lists, clients, and groups.
    Operator,
    /// Everything.
    Admin,
}

/// Most entries `[cloud] lan_networks` may hold (`spec/14` §12.2).
pub const MAX_CLOUD_LAN_NETWORKS: usize = 64;

/// REQ: CLD-902, CLD-901 (T36.5, `spec/14` §12.2, ADR-1120 point 5) — WrenDNS Cloud relay
/// configuration (`[cloud]`): shared across the cluster. The cluster's
/// cloud binding is cluster state replicated outside the configuration manifest, and the relay
/// opt-ins stay node-local guarded settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CloudConfig {
    /// Additional CIDRs refused as relayed source addresses (`spec/14` §12.2), beyond the
    /// built-in non-global ranges: IPv4 `/8` to `/32` and IPv6 `/32` to `/128`, at most 64.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lan_networks: Vec<String>,
    /// REQ: CLD-927 (ADR-1180 point 8) — the address that the names of the cluster's DNS site get at
    /// home, one IPv4 and one IPv6 address at most: the shared address (VIP) of a cluster, or the
    /// address of a load balancer or a container's host. Without it a node answers a client on one of
    /// its own networks with its own address there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub home_addresses: Vec<String>,
    /// REQ: CLD-922 (T36.16b, `spec/14` §6.4) — what the cloud is told about the filtering policy. Off
    /// by default.
    #[serde(default, skip_serializing_if = "CloudSync::is_default")]
    pub sync: CloudSync,
}

/// Most entries `[cloud.sync] lists` may hold: as many as a view may (`spec/14` Appendix A).
pub const MAX_CLOUD_SYNC_LISTS: usize = 1024;

/// REQ: CLD-922 (T36.16b, `spec/14` §6.4, ADR-1176) — `[cloud.sync]`: whether the cluster tells WrenDNS
/// Cloud its filtering policy, so that roaming devices get the same answers while home is
/// unreachable. DNS at home never depends on it (CLU-004).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CloudSync {
    /// Whether the policy is sent. An admin turns it on, on the LAN.
    pub enabled: bool,
    /// The lists that may be sent although they are not public (typed in, from a file, or from an
    /// address with a token). Their text goes word for word.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<CloudSyncTick>,
}

/// REQ: CLD-922 (ADR-1191 point 10) — one list that an admin allowed, and what it was allowed for: a name
/// alone would let whoever may change lists put another text behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloudSyncTick {
    /// The list's name.
    pub name: SafeString,
    /// The SHA-256 of the list's source, in hexadecimal: its address, its file, or its typed rules.
    /// The policy sync page shows it. When the list has another source, it stays home again.
    pub source: SafeString,
}

impl CloudSync {
    /// True when the section is left at its defaults (it is then not serialized, CLU-010).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl CloudConfig {
    /// True when the section is left at its defaults (it is then not serialized, CLU-010).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Prometheus endpoint (OBS-005).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    /// Export per-client series (high cardinality; capped).
    pub per_client: bool,
    /// At most this many clients get their own series (default 100); the rest are "other".
    pub per_client_cap: u32,
    /// REQ: OBS-017 (T11.6) — a scraper that asks for OpenMetrics gets it, with an exemplar
    /// (a recent query's trace ID) on each `wrendns_query_duration_seconds` bucket. `false`:
    /// always the plain Prometheus text format.
    pub exemplars: bool,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9153),
            per_client: false,
            per_client_cap: 100,
            exemplars: true,
        }
    }
}

#[cfg(test)]
mod api_004_break_glass_tests {
    use super::OidcConfig;
    use crate::types::Cidr;

    // REQ: API-004 (ADR-944) - break-glass defaults to loopback; an explicit list wins, and
    // an empty list is a choice too (absent and set differ).
    #[test]
    fn api_004_break_glass_defaults_to_loopback() {
        let o = OidcConfig::default();
        assert_eq!(o.allowed_admin_networks, None);
        let nets = o.break_glass_networks();
        assert!(
            nets.iter()
                .any(|n| n.contains("127.0.0.1".parse().unwrap()))
        );
        assert!(nets.iter().any(|n| n.contains("::1".parse().unwrap())));
        assert!(
            !nets
                .iter()
                .any(|n| n.contains("192.168.1.20".parse().unwrap()))
        );
    }

    #[test]
    fn api_004_set_break_glass_networks_are_not_overwritten() {
        let lan = Cidr::parse("192.168.1.0/24").unwrap();
        let set = OidcConfig {
            allowed_admin_networks: Some(vec![lan]),
            ..OidcConfig::default()
        };
        assert_eq!(set.break_glass_networks(), vec![lan]);
        let none = OidcConfig {
            allowed_admin_networks: Some(Vec::new()),
            ..OidcConfig::default()
        };
        assert!(
            none.break_glass_networks().is_empty(),
            "an empty list allows nothing"
        );
    }

    #[test]
    fn api_004_absent_and_empty_parse_differently() {
        let absent: OidcConfig = toml::from_str("disable_local_login = true").unwrap();
        assert_eq!(absent.allowed_admin_networks, None);
        let empty: OidcConfig = toml::from_str("allowed_admin_networks = []").unwrap();
        assert_eq!(empty.allowed_admin_networks, Some(Vec::new()));
        let back = toml::to_string(&absent).unwrap();
        assert!(
            !back.contains("allowed_admin_networks"),
            "absent stays absent"
        );
    }
}
