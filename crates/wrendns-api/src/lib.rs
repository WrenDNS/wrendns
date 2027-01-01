//! REST API, auth, OpenAPI, live tail, and embedded UI.
//!
//! Part of WrenDNS. See `spec/02-architecture.md` §2 and `spec/07`.
//!
//! This crate owns the HTTP surface: routes under `/api/v1`, request/response types,
//! problem+json errors, pagination, and the OpenAPI 3.1 document (REQ: API-001). It reaches
//! the server only through [`Backend`], which the `wrendns` binary implements, so the API
//! never depends on pipeline internals.

// REQ: NFR-003 — no unsafe outside wrendns-net.
#![forbid(unsafe_code)]

pub mod annotations_api;
// REQ: AGT-904, API-913 (T59.2, ADR-1149) - the assistant's settings and usage routes.
pub mod anomaly_api;
pub mod assistant_api;
pub mod attribution;
pub mod auth;
pub mod blocking_api;
pub mod cache_api;
pub mod categories_api;
pub mod certificates_api;
pub mod cloud_api;
pub mod cloud_sync_api;
pub mod cluster_nodes_api;
pub mod cmdb_api;
pub mod cmdb_hint_api;
pub mod companion_alerts_api;
pub mod companions_api;
pub mod compare;
pub mod config_api;
pub mod device_backups_api;
pub mod device_keys_api;
pub mod device_link;
pub mod dhcp_actions_api;
pub mod dhcp_api;
pub mod dhcp_config_api;
pub mod discovery_api;
pub mod dns_providers_api;
pub mod drill_api;
pub mod dynamic_dns_api;
pub mod edge_facts;
pub mod federation;
pub mod flow;
pub mod guarded;
pub mod guarded_api;
#[cfg(test)]
mod guarded_tests;
pub mod heatmap;
pub mod hosted_api;
pub mod identify_api;
pub mod kubernetes_api;
pub mod latency_heatmap;
pub mod legacy;
pub mod lists_api;
pub mod lists_overlap;
pub mod locate;
pub mod locations_api;
pub mod maintenance_api;
pub mod map;
pub mod map_api;
pub mod match_preview;
pub mod mcp;
pub mod model;
pub mod name_grants;
pub mod node_facts;
pub mod node_settings_api;
pub mod observations_api;
pub mod oidc_providers_api;
pub mod pihole_api;
mod pihole_import_api;
pub mod plans;
pub mod policy_api;
pub mod problem;
pub mod queries_compare;
pub mod recursor_api;
pub mod rhythm_api;
pub mod rollout_api;
pub mod routers_api;
pub mod secrets_api;
pub mod simulate_api;
pub mod sinks_api;
pub mod slo;
pub mod support_api;
pub mod time;
pub mod timeline;
pub mod ui;
pub mod updates_api;
pub mod vqlog;

use auth::identity_forward::ForwardedAnswers;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use utoipa::OpenApi;

use crate::model::{
    AnomalyFinding, AnomalyParams, ClientChange, ClientInfo, ClientInput, ClusterCheck,
    ClusterConflict, ClusterEvent, ClusterFailover, ClusterGitCredential, ClusterInfo, ClusterNode,
    ClusterPeer, ClusterSource, ClusterView, ConfigChange, ConfigEntry, DhcpLease, EntriesQuery,
    ExplainBlock, ExplainClient, ExplainFilter, ExplainLine, ExplainParams, ExplainRoute,
    ExplainRule, Explanation, ForwardInfo, ForwardInput, GroupInfo, HostInfo, HostPoint,
    HostReport, Hour, Items, LatencyBy, LatencyParams, LatencyRow, ListInfo, ListShare, LocalName,
    MaskedClients, NameMatch, NewDomain, NewDomainParams, PromoteRequest, QueryPage, QueryParams,
    QueryRow, RecordInput, RecordsInput, ScanStats, Step, Summary, SummaryParams, SystemInfo,
    TailDropped, TailItem, TailParams, TimeBucket, TimeseriesParams, TopItem, TopKind, TopParams,
    UpstreamInfo, VqlogCost, VqlogParams, VqlogResult, ZoneInfo, ZoneInput, ZoneRecordInput,
};
use crate::problem::Problem;

/// REQ: API-007 (T23.9) — a backup as the API hands it over.
#[derive(Debug)]
pub struct BackupOutput {
    /// `wrendns-<node>-<time>.ttbk`.
    pub name: String,
    pub bytes: Vec<u8>,
    /// The archive holds the node's stored secrets (encrypted with the passphrase).
    pub secrets_included: bool,
    /// Included: how many are in it. Left out: how many the node stores.
    pub secrets_count: usize,
    /// Things worth telling the admin (inline credentials copied as they are, secrets that
    /// couldn't be read).
    pub warnings: Vec<String>,
}

/// What the API needs from the server. Implemented by the `wrendns` binary; calls may block
/// (query-log search reads files) and run on a blocking thread.
/// REQ: OBS-902, NFR-001 (T26.11) — streaming sink for `PUT /api/v1/map/geoip/file`.
/// Chunks are written directly to disk under `max_size`; dropping without calling [`finish`](Self::finish)
/// removes the temporary upload file and releases the busy flag.
pub trait GeoipUpload: Send {
    fn chunk(&mut self, data: &[u8]) -> Result<(), Problem>;
    fn finish(self: Box<Self>) -> Result<model::GeoipStatus, Problem>;
}

pub trait Backend: Send + Sync + 'static {
    /// Seconds since the Unix epoch (overridable for tests).
    fn now_unix_seconds(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
    fn system_info(&self) -> SystemInfo;
    /// REQ: OBS-902 (T26.7, ADR-1122 section 2) — whether the one-time notice on the Query log page
    /// (rows now keep the address each answer pointed at) is still to be shown to this admin: the
    /// log keeps answers now and the admin has not dismissed it. Never for anyone else.
    fn answers_notice_pending(&self, admin: &str) -> bool {
        let _ = admin;
        false
    }
    /// REQ: OBS-902 (T26.7) — records that `admin` dismissed the notice `id` (node-local, per admin).
    ///
    /// # Errors
    /// A 404 for a notice this node does not have.
    fn dismiss_notice(&self, id: &str, admin: &str) -> Result<(), Problem> {
        let _ = admin;
        Err(Problem::not_found(format!("no notice `{id}`")))
    }
    /// This node's own data only, for `scope=node:local` (CLU-002); `None` when reads aren't
    /// federated (a standalone node).
    fn local(&self) -> Option<Shared> {
        None
    }
    /// Cluster nodes that couldn't be read just now (shown as `missingNodes`). A clustered
    /// node answers for the handle a request holds (see [`request_backend`]), never for
    /// another request.
    fn missing_nodes(&self) -> Vec<String> {
        Vec::new()
    }
    /// REQ: CLU-003, T24.11 — a handle of its own for one request: its reads and its
    /// [`Backend::missing_nodes`] are that request's alone. `None` when reads keep no
    /// per-request state (a standalone node).
    fn for_request(&self) -> Option<Shared> {
        None
    }
    /// REQ: AGT-011, CLU-002 (T7.3) — the same reads over the nodes `scope` names
    /// (`site:<name>`, `node:<id, site, or pod>`). A standalone node has no other nodes.
    fn scoped(&self, scope: &str) -> Result<Shared, Problem> {
        Err(Problem::new(
            problem::Code::UnsupportedScope,
            format!("scope `{scope}`: this node isn't in a cluster"),
        )
        .hint("Use scope=cluster (or omit it): on a standalone node that's this node."))
    }
    /// Makes this node the cluster's primary (ADR-051).
    fn promote(&self, req: PromoteRequest, by: String) -> Result<ClusterView, Problem> {
        let _ = (req, by);
        Err(Problem::unavailable("this node isn't in a cluster"))
    }
    /// What [`Backend::promote`] would do, without doing it (AGT-002).
    fn promote_plan(&self, req: &PromoteRequest) -> Result<model::PromotePlan, Problem> {
        let _ = req;
        Err(Problem::unavailable("this node isn't in a cluster"))
    }
    /// A backup of this node (ADR-063, ADR-903 §8): a file name and the archive. With a
    /// `passphrase` (at least 12 characters) the node's stored secrets are encrypted into it;
    /// with `include_qlog` the query log too (refused above a size the API won't hold in memory).
    /// May take a moment (it copies the databases, and a passphrase runs a key derivation, one at
    /// a time: a second is [`Code::RateLimited`]); called on a blocking thread.
    fn backup_create(
        &self,
        include_qlog: bool,
        passphrase: Option<zeroize::Zeroizing<String>>,
    ) -> Result<BackupOutput, Problem> {
        let _ = (include_qlog, passphrase);
        Err(Problem::unavailable(
            "backups aren't available on this node",
        ))
    }
    /// REQ: OPS-011 (ADR-156) — a support package: the archive (or, with `dry_run`, only its
    /// manifest). May take a few seconds (each part has a deadline); called on a blocking thread.
    fn support_package(
        &self,
        req: &model::SupportPackageRequest,
        dry_run: bool,
    ) -> Result<SupportPackageOutput, Problem> {
        let _ = (req, dry_run);
        Err(Problem::unavailable(
            "support packages aren't available on this node",
        ))
    }
    /// REQ: OPS-011 (ADR-172) — this node's part of a cluster support package, made and redacted
    /// here under the asking node's key: gzip-compressed JSON that fits one cluster answer
    /// (about a mebibyte). May take a few seconds; called on a blocking thread.
    fn support_part(&self, req: &model::SupportCollectRequest) -> Result<Vec<u8>, Problem> {
        let _ = req;
        Err(Problem::unavailable(
            "support packages aren't available on this node",
        ))
    }
    /// REQ: OPS-011 — the pseudonym map of the package `id`, once, if it is still held.
    fn support_map(&self, id: &str) -> Option<String> {
        let _ = id;
        None
    }
    /// A Git push webhook (ADR-049): checks the signature, then the ref at once.
    fn git_hook(&self, signature: Option<String>, body: Vec<u8>) -> Result<(), Problem> {
        let _ = (signature, body);
        Err(Problem::not_found(
            "this node has no Git configuration source",
        ))
    }
    /// The cluster as this node sees it (CLU-008).
    fn cluster(&self) -> ClusterView {
        ClusterView {
            enabled: false,
            cluster_id: None,
            name: None,
            this_node: None,
            newest_config_seq: 0,
            healthy: true,
            checks: Vec::new(),
            nodes: Vec::new(),
            events: Vec::new(),
            authority: None,
            conflicts: Vec::new(),
            failover: None,
            source: None,
            host: None,
            rollout: None,
        }
    }
    /// Buckets with start in `[from_s, to_s)`, oldest first.
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket>;
    /// Live queries matching `p` as they happen (REQ: OBS-008). The stream ends when the
    /// receiver is dropped. `Err` when the tail is unavailable (privacy level 3, too many
    /// subscribers) or a filter is invalid.
    fn tail(&self, p: &TailParams) -> Result<tokio::sync::mpsc::Receiver<TailItem>, Problem> {
        let _ = p;
        Err(Problem::unavailable(
            "the live tail isn't available on this node",
        ))
    }
    /// Heaviest items, heaviest first; `client` narrows `domains` to one client.
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem>;
    /// REQ: OBS-004 (ADR-160) — heaviest items over the hours `[from_s, to_s)` overlaps: the
    /// stored hours plus the ones still in memory, summed per key.
    fn top_range(&self, kind: TopKind, from_s: u64, to_s: u64, limit: usize) -> Vec<TopItem> {
        let _ = (kind, from_s, to_s, limit);
        Vec::new()
    }
    /// Top items among one group's queries (ADR-050).
    fn top_in_group(
        &self,
        kind: TopKind,
        hour: Hour,
        limit: usize,
        group: &str,
    ) -> Result<Vec<TopItem>, Problem> {
        let _ = (kind, hour, limit, group);
        Err(Problem::unavailable(
            "per-group lists aren't available on this node",
        ))
    }
    /// REQ: API-005 (ADR-158) — the clients with the most queries in the last hour (60–65
    /// minutes, whole 5-minute slots), most first, exact counts; with `group`, only clients
    /// whose settings come from it (their first group).
    fn top_clients_rolling(
        &self,
        limit: usize,
        group: Option<&str>,
    ) -> Result<Vec<TopItem>, Problem> {
        let _ = (limit, group);
        Err(Problem::unavailable(
            "the last-hour client list isn't available on this node",
        ))
    }
    fn latency(&self, by: LatencyBy, hour: Hour) -> Vec<LatencyRow>;
    /// REQ: OBS-010 (T9.6) — alerts firing now and the last delivery per destination.
    /// REQ: DSC-014 (T25.3) — the network inventory's status (off unless the node runs it).
    fn discovery_status(&self) -> model::DiscoveryStatus {
        model::DiscoveryStatus::default()
    }
    /// REQ: DSC-004, API-901 (T38.11) — the node's in-memory network health store snapshot.
    fn discovery_health(&self) -> observations_api::DiscoveryHealthResponse {
        observations_api::DiscoveryHealthResponse::default()
    }
    /// REQ: DSC-004, API-901 (T38.11) — the node's health store snapshot capped at `min_level`
    /// (empty at level >= 2), used for federated reads.
    fn discovery_health_at(&self, min_level: u8) -> observations_api::DiscoveryHealthResponse {
        let mut h = self.discovery_health();
        if min_level >= 2 || h.privacy_level >= 2 {
            h.privacy_level = h.privacy_level.max(min_level);
            h.device_count = 0;
            h.offline_devices = 0;
            h.port_count = 0;
            h.flapping_ports = 0;
            h.wifi_count = 0;
            h.weak_signal_count = 0;
            h.roaming_wifi_count = 0;
            h.devices.clear();
            h.ports.clear();
            h.wifi.clear();
        }
        h
    }
    /// REQ: DSC-906 (T31.2) — the CMDB's status (off unless the node runs it).
    fn cmdb_status(&self) -> cmdb_api::CmdbStatus {
        cmdb_api::CmdbStatus::default()
    }
    /// REQ: DSC-902 (T31.2) — a page of CIs; a node that doesn't run the CMDB says 503.
    fn cmdb_cis(&self, q: cmdb_api::CmdbQuery) -> BoxFuture<Result<cmdb_api::CmdbCiPage, Problem>> {
        let _ = q;
        Box::pin(async { Err(cmdb_api::not_here(false, None)) })
    }
    /// REQ: DSC-902 (T31.2) — one CI with its records.
    fn cmdb_ci(&self, id: String) -> BoxFuture<Result<cmdb_api::CmdbCiDetail, Problem>> {
        let _ = id;
        Box::pin(async { Err(cmdb_api::not_here(false, None)) })
    }
    /// REQ: DSC-903 (T31.2) — the open merge proposals.
    fn cmdb_proposals(&self) -> BoxFuture<Result<Vec<cmdb_api::CmdbProposal>, Problem>> {
        Box::pin(async { Err(cmdb_api::not_here(false, None)) })
    }
    /// REQ: DSC-903 (T31.2) — a manual link, unlink, merge or split (or its dry run), run by the
    /// node that runs the CMDB.
    fn cmdb_manual(
        &self,
        w: cmdb_api::CmdbWrite,
    ) -> BoxFuture<Result<cmdb_api::CmdbChange, Problem>> {
        let _ = w;
        Box::pin(async { Err(cmdb_api::not_here(false, None)) })
    }
    /// REQ: DSC-918 (T31.9c, ADR-1118 point 10) — one page of the CMDB export (`wrendns.cmdb-export/1`,
    /// JSON lines) from this node's CMDB.
    fn cmdb_export(
        &self,
        after: Option<String>,
        limit: usize,
    ) -> BoxFuture<Result<String, Problem>> {
        let _ = (after, limit);
        Box::pin(async { Err(cmdb_api::not_here(false, None)) })
    }
    /// REQ: DSC-918 (T31.9b) — a page of observations after a cursor, from the producer (a node
    /// that is not it forwards the read).
    fn observations(
        &self,
        req: &observations_api::FeedRequest,
    ) -> Result<observations_api::ObservationPage, Problem> {
        let _ = req;
        Err(observations_api::not_producer())
    }
    /// REQ: DSC-918 (T31.9b) — a page of the snapshot of every present record.
    fn observations_snapshot(
        &self,
        req: &observations_api::FeedRequest,
    ) -> Result<observations_api::ObservationSnapshot, Problem> {
        let _ = req;
        Err(observations_api::not_producer())
    }
    /// REQ: DSC-918 (T38.11) — latest health store snapshot from the observation producer.
    fn observations_live(
        &self,
        req: &observations_api::FeedRequest,
    ) -> Result<observations_api::ObservationLive, Problem> {
        let _ = req;
        Err(observations_api::not_producer())
    }
    /// REQ: DSC-918 (T31.9b) — the feed's status, with the node's privacy level.
    fn observations_status(&self) -> Result<observations_api::ObservationStatus, Problem> {
        Err(observations_api::not_producer())
    }
    fn alerts_status(&self) -> model::AlertsStatus {
        model::AlertsStatus::default()
    }
    /// REQ: OBS-010 (T9.6) — sends a test alert to destination `name` from this node.
    fn alert_test(&self, name: &str) -> BoxFuture<Result<model::AlertTest, Problem>> {
        let _ = name;
        Box::pin(async { Err(Problem::unavailable("alerts aren't available on this node")) })
    }
    /// REQ: DSC-926 (T31.15) — checks primary role (421) and privacy level (409) before reading a
    /// companion alert body.
    fn companion_alert_preflight(&self) -> Result<(), Problem> {
        Err(Problem::unavailable(
            "companion alerts aren't available on this node",
        ))
    }
    /// REQ: DSC-926 (T31.15) — validates, limits, audits, and queues a companion alert on the
    /// primary.
    fn submit_companion_alert(
        &self,
        caller: companion_alerts_api::CompanionAlertCaller,
        req: model::CompanionAlertRequest,
    ) -> Result<model::CompanionAlertReply, Problem> {
        let _ = (caller, req);
        Err(Problem::unavailable(
            "companion alerts aren't available on this node",
        ))
    }
    /// REQ: DSC-926 (T31.15) — closes all open CMDB companion alerts without sending notices.
    fn close_all_companion_alerts(&self) -> u32 {
        0
    }
    /// REQ: API-002 (T9.12) — a draft upstream (the `PUT /upstreams/{name}` body) asked a
    /// probe from this node, before it's saved.
    fn check_upstream(
        &self,
        body: serde_json::Value,
    ) -> BoxFuture<Result<model::CheckResult, Problem>> {
        let _ = body;
        Box::pin(async { Err(Problem::unavailable("checks aren't available on this node")) })
    }
    /// REQ: API-002 (T9.12) — a draft list (the `PUT /lists/{name}` body) downloaded and
    /// parsed on this node, before it's saved.
    fn check_list(
        &self,
        body: serde_json::Value,
    ) -> BoxFuture<Result<model::CheckResult, Problem>> {
        let _ = body;
        Box::pin(async { Err(Problem::unavailable("checks aren't available on this node")) })
    }
    /// REQ: CLU-002 (ADR-125) — what this node calls the device at `ip` (its configured name,
    /// else what a router or mDNS knows), for rows a peer sent without one.
    fn client_name(&self, ip: std::net::IpAddr) -> Option<String> {
        let _ = ip;
        None
    }
    /// REQ: OBS-010 (T9.5) — devices first seen since `since_s` (every node, in a cluster).
    fn new_devices(&self, since_s: u64) -> Vec<model::NewDevice> {
        let _ = since_s;
        Vec::new()
    }
    /// REQ: CLU-007 (T9.3) — counts other nodes shipped here, except those of `live` nodes.
    fn shipped_timeseries(
        &self,
        step: Step,
        from_s: u64,
        to_s: u64,
        live: &[String],
    ) -> Vec<TimeBucket> {
        let _ = (step, from_s, to_s, live);
        Vec::new()
    }
    /// REQ: CLU-002 (T9.2) — the histograms behind `latency`, for an exact cluster merge.
    fn latency_hists(&self, by: LatencyBy, hour: Hour) -> Vec<model::LatencyHist> {
        let _ = (by, hour);
        Vec::new()
    }
    /// One page of the query log; `from_us`/`to_us` are already parsed.
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem>;
    /// REQ: OBS-003, CLU-002 (#202) — one forward (`order=asc`) page of this node's own query log
    /// strictly after a per-node cursor `after` (a raw `qlog::Cursor` or, with shipped logs, a
    /// nested `fwd:` cursor).
    fn queries_local_forward(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
        after: Option<&str>,
    ) -> Result<QueryPage, Problem> {
        let _ = after;
        self.queries(q, from_us, to_us, limit)
    }
    /// REQ: OBS-907 (#352) — resolves one `client` value (comma-separated IPs,
    /// `hostname:<label>` router names, or `namespace/kind/name` Kubernetes workloads)
    /// to its canonical IP addresses in `[from_us, to_us]`, for `/queries/compare`
    /// overlap detection. Backends without router/workload tables parse literal IPs.
    fn resolve_client_addresses(
        &self,
        client: &str,
        from_us: u64,
        to_us: u64,
    ) -> Result<Vec<std::net::IpAddr>, Problem> {
        let _ = (from_us, to_us);
        let mut out = Vec::new();
        for t in client.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if let Ok(ip) = t.parse::<std::net::IpAddr>() {
                let ip = match ip {
                    std::net::IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                    std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
                };
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        Ok(out)
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem>;
    /// REQ: DNS-906 (T40.5) — each node's root trust anchors and their RFC 5011 states.
    fn trust_anchors(&self) -> Vec<model::TrustAnchorStatus> {
        Vec::new()
    }
    /// REQ: DNS-904 (T40.3) — resolves a name through a `recursive://` upstream of this node
    /// and returns the steps taken (the trace is built only for this call).
    fn recursor_trace(
        &self,
        p: &model::RecursorTraceParams,
    ) -> BoxFuture<Result<model::RecursorTrace, Problem>> {
        let _ = p;
        Box::pin(async { Err(Problem::unavailable("tracing isn't available on this node")) })
    }
    /// Configured lists; `GET /api/v1/lists` fills each one's `hits` from
    /// [`Backend::list_hits`].
    fn lists(&self) -> Vec<ListInfo>;
    /// REQ: OBS-009 (T7.14) — queries each list blocked or allowed since start, by list name:
    /// this node's, and in a cluster every node's added up (the nodes serving DNS needn't be
    /// the one serving the API).
    fn list_hits(&self) -> std::collections::BTreeMap<String, u64> {
        self.lists().into_iter().map(|l| (l.name, l.hits)).collect()
    }
    /// REQ: FLT-004, OBS-009, T24.11 — the lists and every node's hits, with the nodes that
    /// didn't answer, from one read round (a clustered node asks the primary and the peers
    /// together, so the answer takes one deadline).
    fn lists_and_hits(&self) -> ListsAndHits {
        ListsAndHits {
            lists: self.lists(),
            hits: self.list_hits(),
            missing: self.missing_nodes(),
        }
    }
    fn groups(&self) -> Vec<GroupInfo>;
    /// REQ: API-013, CLU-004 (T24.42) - the groups from this node alone: for the callers that
    /// only need their contents (the category and list pages, the support package), so they never
    /// wait on the primary's router read. A backend with no remote data answers as `groups`.
    fn groups_local(&self) -> Vec<GroupInfo> {
        self.groups()
    }
    /// REQ: API-013 (T24.41) - the groups over the networks the caller read (a replica's include
    /// the primary's routers'); a backend without its own router data ignores them.
    fn groups_with(&self, networks: &[model::NetworkInfo]) -> Vec<GroupInfo> {
        let _ = networks;
        self.groups()
    }
    fn clients(&self) -> Vec<ClientInfo>;
    /// REQ: DSC-919, API-909 (T42.1) - the configured name of the device whose registry ID is
    /// `id`, from the configuration in force (no cluster call: every member holds it).
    fn client_name_of_id(&self, id: &str) -> Option<String> {
        let _ = id;
        None
    }
    fn upstreams(&self) -> Vec<UpstreamInfo>;
    /// The configuration version (bumped by every change made through the API; ADR-040).
    /// Device anomaly findings whose window started at or after `since_s`, newest first.
    fn anomalies(&self, since_s: u64) -> Vec<AnomalyFinding> {
        let _ = since_s;
        Vec::new()
    }
    /// REQ: OBS-014 — sets each finding's `acknowledged` from this node's acknowledgements.
    fn annotate_acks(&self, items: &mut [AnomalyFinding]) {
        let _ = items;
    }
    /// REQ: DSC-919 (T31.10a, ADR-1118 point 2) - stores the CMDB companion's display hint for the
    /// registry device `w.id` (one per device, replacing the last): on this node when it takes the
    /// writes, else on the primary (a replica forwards). 404 when no configured device holds the ID.
    fn write_cmdb_hint(
        &self,
        w: cmdb_hint_api::CmdbHintWrite,
    ) -> BoxFuture<Result<cmdb_hint_api::CmdbHintChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::unavailable(
                "CMDB hints can't be written on this node",
            ))
        })
    }
    /// REQ: CLD-923 (T36.8a) - the keys of the registry device `id`; 404 when no device holds it.
    fn device_keys(&self, id: &str) -> Result<device_keys_api::DeviceKeys, Problem> {
        let _ = id;
        Err(Problem::unavailable(
            "device keys aren't available on this node",
        ))
    }
    /// REQ: CLD-923 (T36.8a, ADR-1177) - makes, rotates or revokes a device key: on this node when it
    /// takes the writes, else on the primary (a replica forwards).
    fn device_key_op(
        &self,
        op: device_keys_api::DeviceKeyOp,
    ) -> BoxFuture<Result<device_keys_api::DeviceKeyChange, Problem>> {
        let _ = op;
        Box::pin(async {
            Err(Problem::unavailable(
                "device keys aren't available on this node",
            ))
        })
    }
    /// REQ: CLU-901, API-907 (T42.2, ADR-1123 point 4) - a write on device links: on this node when it
    /// takes the writes, else on the primary (a replica forwards), also under a `GitOps` authority.
    fn device_link_write(
        &self,
        w: device_link::ops::LinkWrite,
    ) -> BoxFuture<Result<Option<device_link::ops::LinkNow>, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::unavailable(
                "device links aren't available on this node",
            ))
        })
    }
    /// REQ: API-909 (T42.4) - the configured device of `segment`, its registry ID or its name; `None`: no
    /// device, or one without a registry ID.
    fn device_link_device(&self, segment: &str) -> Option<device_link::api::LinkDevice> {
        let _ = segment;
        None
    }
    /// REQ: API-909 (ADR-1123 point 13) - what this node itself sees of `ip`, for the device `id`.
    fn device_link_source(&self, id: &str, ip: std::net::IpAddr) -> device_link::api::SourceView {
        let _ = (id, ip);
        device_link::api::SourceView::default()
    }
    /// REQ: API-909 (ADR-1123 point 14) - where a linked computer reaches the API, and what it checks
    /// there: every member's.
    fn device_link_addresses(&self) -> BoxFuture<device_link::api::Addresses> {
        Box::pin(async { device_link::api::Addresses::default() })
    }

    /// REQ: API-908 (T42.5) - the keys of this node's API certificate. Blocking.
    fn api_key(&self) -> Result<device_link::keys::ApiKey, Problem> {
        Err(Problem::not_found("this node has no API certificate"))
    }

    /// REQ: API-908 (T42.5) - changes them; the pins it was about. Blocking.
    fn api_key_change(&self, op: device_link::keys::ApiKeyOp) -> Result<Vec<String>, Problem> {
        let _ = op;
        Err(Problem::not_found("this node has no API certificate"))
    }

    /// REQ: API-908 (T42.5) - what the cluster knows of the device with the registry ID `device`, whose linked
    /// computer calls from `from`.
    fn device_link_self(
        &self,
        device: String,
        from: std::net::IpAddr,
    ) -> BoxFuture<device_link::api::SelfFacts> {
        let _ = (device, from);
        Box::pin(async { device_link::api::SelfFacts::default() })
    }
    /// REQ: API-908 (T42.6) - what every member logged as blocked for the device with the registry ID `device`
    /// in `from..to` (microseconds), in whole hours or not.
    fn device_link_blocked(
        &self,
        device: String,
        window: (u64, u64),
        hours: bool,
    ) -> BoxFuture<device_link::blocked::BlockedNames> {
        let _ = (device, window, hours);
        Box::pin(async {
            device_link::blocked::BlockedNames {
                not: Some("querylog_off".to_owned()),
                ..Default::default()
            }
        })
    }
    /// REQ: DSC-922 (T42.7) - the last report of the link `link` of the device `device`, from the node that
    /// takes the writes.
    fn device_link_report(
        &self,
        device: String,
        link: String,
    ) -> BoxFuture<Result<Option<device_link::report::Stored>, Problem>> {
        let _ = (device, link);
        Box::pin(async { Ok(None) })
    }
    /// REQ: OBS-014 (ADR-103) — acknowledges findings, or takes acknowledgements back. In a
    /// cluster the primary records them (a replica forwards) and every node takes the set with
    /// the next configuration version.
    fn anomaly_ack(
        &self,
        w: AnomalyAckWrite,
    ) -> BoxFuture<Result<model::AnomalyAckResult, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::unavailable(
                "acknowledging anomalies isn't available on this node",
            ))
        })
    }
    /// REQ: FLT-004 — queues a download of `w.names` (or every enabled list) now, regardless
    /// of schedule, where lists are downloaded: this node, or in a cluster the primary (a
    /// replica forwards). With `w.dry_run`, says what it would queue.
    fn lists_refresh(
        &self,
        w: ListsRefreshWrite,
    ) -> BoxFuture<Result<model::ListsRefreshResult, Problem>> {
        let _ = w;
        Box::pin(async { Err(lists_api::not_here()) })
    }
    /// REQ: DSC-004 (T25.6, ADR-1002) — probes one configured SNMP agent (`w.agent` is a name, never
    /// an address) on the node that runs the poller, or with `w.dry_run` lists the OIDs it would
    /// query. A node that doesn't run the poller says so (`discovery_not_here`).
    fn snmp_test(&self, w: SnmpTestWrite) -> BoxFuture<Result<model::SnmpTestResult, Problem>> {
        let _ = w;
        Box::pin(async { Err(discovery_api::not_here(false, None)) })
    }
    /// REQ: OBS-020 (ADR-107) — the synthetic probes' latest results (every node, in a
    /// cluster).
    fn probes(&self) -> Vec<model::ProbeResult> {
        Vec::new()
    }
    /// REQ: OBS-020 (T47.1, ADR-1161) — opt-in checks of the network's DNS servers (every node, in
    /// a cluster).
    fn network_dns_checks(&self) -> Vec<model::NetworkDnsCheck> {
        Vec::new()
    }
    /// REQ: DSC-919 (T31.10b, ADR-1118 point 2, ADR-102) — per-device and per-matcher last-seen
    /// timestamps (local node's observations on `ApiBackend`; cluster-merged on `Federated`).
    /// Empty at privacy level 1 and above.
    fn device_last_seen(&self) -> Vec<model::DeviceLastSeenRecord> {
        Vec::new()
    }
    /// REQ: CLD-931 (T36.7, ADR-1185 point 9) — whether this node passes the web UI on behind a DoH listener.
    fn serves_ui_at_home(&self) -> bool {
        false
    }
    /// REQ: CLD-903 (T36.7, ADR-1186) — the devices that used the names of the DNS site (this node's on
    /// `ApiBackend`; the cluster's on `Federated`).
    fn hosted_use(&self) -> cloud_api::HostedUse {
        cloud_api::HostedUse::default()
    }
    /// REQ: CLD-929 (T36.7, ADR-1183) — the certificates that this home's nodes asked for (as this node
    /// knows them on `ApiBackend`; with every member's answer on `Federated`).
    fn own_certificates(&self) -> Vec<cloud_api::CloudCertificate> {
        Vec::new()
    }
    /// REQ: CLD-929 (T36.7, ADR-1183) — the certificate watch, as this node has it.
    fn ct_watch(&self) -> cloud_api::CloudCtWatch {
        cloud_api::CloudCtWatch::default()
    }
    /// REQ: CLD-929 (T36.7, ADR-1183) — acknowledges certificates, on the primary.
    fn ct_watch_ack(
        &self,
        _w: cloud_api::CtWatchAck,
    ) -> BoxFuture<Result<cloud_api::CloudCtWatch, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "the certificate watch isn't available on this node",
        ))))
    }
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — privacy-filtered inventory alert snapshot
    /// (`ip_conflict`, `new_devices_burst`) from the node `[discovery]` designates.
    fn inventory_alerts(&self, now: u64) -> model::InventoryAlertsSnapshot {
        self.inventory_alerts_at(0, now)
    }
    /// REQ: DSC-919 (T46.1, ADR-1131 point 11) — local inventory alert snapshot filtered at
    /// `min_level` (or higher if this node's privacy level is higher).
    fn inventory_alerts_at(&self, min_level: u8, now: u64) -> model::InventoryAlertsSnapshot {
        let _ = (min_level, now);
        model::InventoryAlertsSnapshot::default()
    }
    /// REQ: OBS-033 (ADR-133) — change markers in `f`'s window, newest first, at most
    /// `f.limit` (every node's, each with its `node`, in a cluster).
    fn annotations(&self, f: &model::AnnotationFilter) -> Vec<model::Annotation> {
        let _ = f;
        Vec::new()
    }
    /// REQ: OBS-033 — appends `a` to this node's markers (a note, or a pause or flush asked
    /// here) and returns it as written. Never forwarded: each node keeps its own.
    fn annotate(&self, a: model::Annotation) -> Result<model::Annotation, Problem> {
        let _ = a;
        Err(Problem::unavailable(
            "change markers aren't available on this node",
        ))
    }
    /// REQ: OBS-901 (ADR-958) — `[map]` as this node has it; `None`: this backend has no map.
    fn map_settings(&self) -> Option<map::MapSettings> {
        None
    }
    /// REQ: OBS-901 (ADR-958) — this node's own part of the map (its window of sampled lookups
    /// and what it knows of its own health); `None` while the map is off. Never waits on a peer.
    fn map_part(&self) -> Option<map::MapPart> {
        None
    }
    /// REQ: OBS-901 (ADR-958 section 6) — every node's part, from what the cluster read has
    /// last heard (the snapshot never waits on a peer), and the nodes that didn't answer.
    fn map_parts(&self) -> map::MapParts {
        map::MapParts {
            parts: self.map_part().into_iter().collect(),
            missing: Vec::new(),
            unseen: Vec::new(),
            pending: Vec::new(),
        }
    }
    /// REQ: OBS-902 (T26.4, ADR-959) - this node's GeoIP database: its state. `None`: this
    /// backend has none (a resolver pod never fetches one).
    fn geoip_status(&self) -> Option<model::GeoipStatus> {
        None
    }
    /// REQ: OBS-902 (T26.4) - "Update now": starts a fetch on this node (it runs in the
    /// background; the status says how it went). 409 `conflict` when one is running and
    /// `geoip_off` when the toggle is off.
    ///
    /// REQ: OBS-902 (T26.10) - `edition` is `country`, `city` or `network_owner`.
    fn geoip_update(&self, edition: &str) -> Result<model::GeoipStatus, Problem> {
        let _ = edition;
        Err(Problem::not_found("this node has no GeoIP database"))
    }
    /// REQ: OBS-902, API-901 (T26.9) - "Check": asks the source for the size of the download and
    /// reports what the install would need, with nothing written (blocking: a request is made).
    fn geoip_check(&self, edition: &str) -> Result<model::GeoipCheck, Problem> {
        let _ = edition;
        Err(Problem::not_found("this node has no GeoIP database"))
    }
    /// REQ: OBS-902 (T26.4) - "Delete database": removes this node's copy.
    fn geoip_delete(&self, edition: &str) -> Result<model::GeoipStatus, Problem> {
        let _ = edition;
        Err(Problem::not_found("this node has no GeoIP database"))
    }
    /// REQ: OBS-902, NFR-001 (T26.11) - begins a streamed GeoIP database upload (`PUT
    /// /api/v1/map/geoip/file?edition=`). Chunks go straight to disk under `max_size`.
    fn geoip_upload_begin(
        &self,
        edition: &str,
        announced_bytes: Option<u64>,
    ) -> Result<Box<dyn GeoipUpload>, Problem> {
        let _ = (edition, announced_bytes);
        Err(Problem::not_found("this node has no GeoIP database"))
    }
    /// REQ: OBS-902 (T26.4, T26.5) - the countries of `ips` from this node's database, read by
    /// position from the file (blocking: call it inside `blocking()`).
    fn geoip_locate(&self, ips: &[std::net::IpAddr]) -> map::GeoAnswer {
        let _ = ips;
        map::GeoAnswer::default()
    }
    /// REQ: OBS-902, OBS-003 (T26.12, ADR-1122 sections 2 and 6) - where addresses are, in this
    /// node's GeoIP databases (country, city, network owner), for `locate=true` rows: one entry per
    /// address, the database's time and the node's one-semaphore limit applied (blocking: call it
    /// inside `blocking()`). The state says why nothing is placed (`geoip_off`, `geoip_missing`,
    /// `privacy`: the query-log privacy level is above 0).
    fn geoip_place(&self, ips: &[std::net::IpAddr]) -> locate::PlaceAnswer {
        let _ = ips;
        locate::PlaceAnswer::default()
    }
    /// REQ: OBS-018 (ADR-109) — what the shadow lists would have blocked (every node, merged).
    fn shadow_lists(&self) -> Vec<model::ShadowListStats> {
        Vec::new()
    }
    /// REQ: OBS-018 (ADR-109) — blocked names that look like over-blocking, best first.
    fn overblocking(&self, limit: usize) -> Vec<model::OverblockSuspect> {
        let _ = limit;
        Vec::new()
    }
    /// REQ: OBS-019 (ADR-108) — each node's upstream answer quality and second opinions.
    fn upstream_checks(&self) -> Vec<model::UpstreamChecks> {
        Vec::new()
    }
    /// REQ: OBS-016 (ADR-105) — the objectives as configured (`[slo]`). The status itself is
    /// worked out from [`Backend::timeseries`] ([`slo::status`]), so it covers what that
    /// covers (every node, in a cluster).
    /// REQ: OBS-027 (ADR-127) — the error-budget attribution's data: this node's (and, on the
    /// node that keeps shipped minutes, the shipping pods' not in `q.live`), one part per node.
    fn slo_parts(&self, q: &attribution::PartQuery) -> Vec<attribution::Part> {
        let _ = q;
        Vec::new()
    }
    /// REQ: OBS-030 (ADR-130) — recent exemplars in `[from_us, to_us)` (of one path, when
    /// given), every node's.
    fn exemplars(
        &self,
        from_us: u64,
        to_us: u64,
        path: Option<&str>,
    ) -> Vec<latency_heatmap::LatencyExemplar> {
        let _ = (from_us, to_us, path);
        Vec::new()
    }
    /// REQ: OBS-032 — the query log's privacy level (0 to 3; a device's flow needs 1 or lower).
    fn qlog_privacy_level(&self) -> u8 {
        0
    }
    /// REQ: OBS-029 (ADR-129) — the network's queries (or blocked queries) per slot, from the
    /// time buckets (every node's, summed; each node sums its own).
    fn heatmap_network(&self, q: &heatmap::NetworkQuery) -> Vec<u64> {
        q.slots_of(&self.timeseries(q.step(), q.from_s, q.to_s))
    }
    /// REQ: OBS-029 (ADR-129) — a device's or a name's hours from the hourly top lists (every
    /// node's, summed); `privacy_level` when the privacy level hides them.
    fn heatmap_key(&self, q: &heatmap::KeyQuery) -> Result<heatmap::KeyPart, Problem> {
        let _ = q;
        Err(Problem::unavailable(
            "heatmaps aren't available on this node",
        ))
    }
    fn slo_settings(&self) -> slo::Settings {
        slo::Settings::default()
    }
    /// REQ: OBS-015 (ADR-104) — healthy, degraded, or severe, with the reasons (every node, in
    /// a cluster).
    fn health(&self) -> model::Health {
        model::Health {
            level: "healthy".into(),
            reasons: Vec::new(),
            checked_at: String::new(),
            missing_nodes: Vec::new(),
            maintenance: Vec::new(),
        }
    }
    /// REQ: API-010 (T8.2, T8.3) — devices named by the routers' DHCP and by mDNS.
    fn dhcp_leases(&self) -> Vec<DhcpLease> {
        Vec::new()
    }
    /// REQ: API-013 (T22.2) — the networks the routers reported and the groups' networks.
    fn networks(&self) -> Vec<model::NetworkInfo> {
        Vec::new()
    }
    /// REQ: FLT-901 (T24.29, ADR-994 item 10) — what bounds a category selection: `[filter]
    /// entry_budget` and `ads_tier`, the merge budget and the node's memory. In a cluster the
    /// primary's, which fetches and compiles.
    fn category_env(&self) -> categories_api::CategoryEnv {
        categories_api::CategoryEnv::default()
    }
    /// REQ: API-010, API-013 (T24.41) - the picker over the networks and leases the caller read.
    fn profile_devices_with(
        &self,
        networks: &[model::NetworkInfo],
        leases: &[DhcpLease],
    ) -> categories_api::ProfileDevices {
        let _ = (networks, leases);
        self.profile_devices()
    }
    /// REQ: FLT-902 (T24.29) — the picker's networks and devices.
    fn profile_devices(&self) -> categories_api::ProfileDevices {
        categories_api::ProfileDevices {
            networks: Vec::new(),
            devices: Vec::new(),
        }
    }
    /// REQ: UPS-004, API-002 (T24.36) — the public resolvers the simple picker offers, and whether
    /// this node has an IPv6 route.
    fn upstream_presets(&self) -> model::UpstreamPresets {
        model::UpstreamPresets::default()
    }
    /// REQ: DSC-913 (T36.10a) — the locations, with the networks as resolved, the devices that
    /// answer under each and the collisions (this node's device table).
    fn locations(&self) -> model::LocationList {
        model::LocationList::default()
    }
    /// REQ: CLD-904 (T36.10b) - the DNS providers in the configuration (the credential as a stored
    /// secret's name, never a value), with whether this node holds them out.
    fn dns_providers(&self) -> model::DnsProviderList {
        model::DnsProviderList::default()
    }
    /// REQ: OPS-008, CLU-903 (T51.3) - the DHCP pools in effect (the section's switches too).
    fn dhcp_pools(&self) -> dhcp_config_api::DhcpPoolList {
        dhcp_config_api::DhcpPoolList::default()
    }
    /// REQ: OPS-008, DSC-919 (T51.3) - the DHCP reservations in effect.
    fn dhcp_reservations(&self) -> dhcp_config_api::DhcpReservationList {
        dhcp_config_api::DhcpReservationList::default()
    }
    /// REQ: OPS-008, OPS-905 (T51.3 stage 2) - DHCP runtime status per pool.
    fn dhcp_status(&self) -> dhcp_api::DhcpStatusResponse {
        dhcp_api::DhcpStatusResponse::default()
    }
    /// REQ: OPS-905 (T51.3 stage 2) - DHCP listen-only observations.
    fn dhcp_observations(&self) -> dhcp_api::DhcpObservationsResponse {
        dhcp_api::DhcpObservationsResponse::default()
    }
    /// REQ: CLU-903, OPS-905, API-901 (T51.6) - DHCP cluster serving record, roles, waits, and
    /// replication state.
    fn dhcp_cluster(&self) -> dhcp_api::DhcpClusterResponse {
        dhcp_api::DhcpClusterResponse::default()
    }
    /// REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1135) — list stored encrypted UniFi
    /// configuration backup versions for a router (admin only; metadata only).
    fn list_device_backups(
        &self,
        _router: &str,
    ) -> BoxFuture<Result<device_backups_api::DeviceBackupListResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "device configuration backups are not available on this node",
        ))))
    }
    /// REQ: DSC-001, API-901 (T50.1 AC1, T50.2; ADR-1135) — compute a secret-omitted diff between
    /// two stored versions for `(router, device_key)` (admin only).
    fn diff_device_backups(
        &self,
        _router: &str,
        _device_key: &str,
        _from: u64,
        _to: u64,
    ) -> BoxFuture<Result<device_backups_api::DeviceBackupDiffResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "device configuration backups are not available on this node",
        ))))
    }
    /// REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1135) — trigger an on-demand read-only
    /// encrypted configuration snapshot of a UniFi router (admin only).
    fn snapshot_device_backups(
        &self,
        _router: &str,
    ) -> BoxFuture<Result<device_backups_api::DeviceBackupSnapshotResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "device configuration backups are not available on this node",
        ))))
    }
    /// REQ: DSC-001, API-901 (T50.1, ADR-1135) — delete all stored configuration backups for a
    /// router on this node (admin only).
    fn delete_device_backups(&self, _router: &str) -> BoxFuture<Result<u64, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "device configuration backups are not available on this node",
        ))))
    }
    /// REQ: OPS-905, ADR-907 (T51.3 stage 3) - active "Check now" single DHCPDISCOVER probe
    /// (called ONLY from `POST /api/v1/dhcp/check`, admin session only).
    fn dhcp_check_now(&self) -> BoxFuture<Result<dhcp_actions_api::DhcpCheckResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "DHCP check is not available on this node",
        ))))
    }
    /// REQ: OPS-908, ADR-1210 (T52.5) - "Check now" for DHCPv6: one Information-request (called ONLY
    /// from `POST /api/v1/dhcp/v6/check`, admin session only).
    fn dhcp_v6_check_now(
        &self,
    ) -> BoxFuture<Result<dhcp_actions_api::DhcpV6CheckResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "DHCPv6 check is not available on this node",
        ))))
    }
    /// REQ: OPS-008 (T51.3 stage 3) - admin lease release (RESET) for a MAC address.
    fn dhcp_release_lease(
        &self,
        _mac: [u8; 6],
        _mac_text: &str,
    ) -> BoxFuture<Result<dhcp_actions_api::DhcpReleaseResponse, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "DHCP lease release is not available on this node",
        ))))
    }
    /// REQ: ADR-102 (T51.3 stage 2) - active telemetry privacy level (0..=3).
    fn privacy_level(&self) -> u8 {
        0
    }
    /// REQ: CLD-904, CLD-919 (T36.10b step b3) - a test, a record read or an adopt of a DNS provider,
    /// run on the primary (a replica forwards it). The answer is the JSON of the model the route
    /// documents.
    fn dns_provider_op(&self, op: DnsProviderOp) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = op;
        Box::pin(async {
            Err(Problem::unavailable(
                "DNS providers aren't available on this node",
            ))
        })
    }
    /// REQ: DSC-915 (T36.10e) - the dynamic DNS entries as this node configures them; the state of each
    /// record comes from the primary, through [`Backend::dynamic_dns_op`].
    fn dynamic_dns(&self) -> model::DynamicDnsList {
        model::DynamicDnsList::default()
    }
    /// REQ: CLD-903 (T36.10d) - the certificates as this node configures them; their state comes from the
    /// primary, through [`Backend::certificate_op`].
    fn certificates(&self) -> model::CertificateList {
        model::CertificateList::default()
    }
    /// REQ: CLD-903 (T36.10d) - the state of the certificates, or a renewal now, on the primary (a replica
    /// forwards it).
    fn certificate_op(&self, op: CertificateOp) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = op;
        Box::pin(async {
            Err(Problem::unavailable(
                "certificates aren't available on this node",
            ))
        })
    }
    /// REQ: DSC-917 (T36.10f) - the published names, the same way.
    fn public_names(&self) -> model::PublicNameList {
        model::PublicNameList::default()
    }
    /// REQ: DSC-915 (T36.10e) - the state of dynamic DNS, an update now or a withdrawal, run on the
    /// primary (a replica forwards it).
    fn dynamic_dns_op(&self, op: DynamicDnsOp) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = op;
        Box::pin(async {
            Err(Problem::unavailable(
                "dynamic DNS isn't available on this node",
            ))
        })
    }
    /// REQ: API-016 (T23.7, T23.8) — the router integrations in the configuration, with each one's
    /// status on this node.
    fn router_entries(&self) -> Vec<model::RouterEntry> {
        Vec::new()
    }
    /// REQ: OPS-905 (T51.3 stage 3) — routers whose `rest/networkconf` read failed or had an
    /// unparsable DHCP range on this node (used by the primary's `RouterView` for DHCP guards).
    fn router_networks_unreadable(&self) -> Vec<String> {
        Vec::new()
    }
    /// REQ: API-016 (T23.8) — one read of a router draft (`POST /checks/router`).
    fn check_router(
        &self,
        draft: serde_json::Value,
    ) -> BoxFuture<Result<model::RouterCheck, Problem>> {
        let _ = draft;
        Box::pin(async { Err(Problem::unavailable("checks aren't available on this node")) })
    }
    /// REQ: API-016 (T23.8) — the certificate a router console presents at `url`.
    fn router_certificate(
        &self,
        url: String,
    ) -> BoxFuture<Result<model::RouterCertificate, Problem>> {
        let _ = url;
        Box::pin(async { Err(Problem::unavailable("checks aren't available on this node")) })
    }
    /// REQ: API-016 (T23.10) — the OIDC providers in the configuration (the files' and the ones
    /// made in the UI), with their status on this node.
    fn oidc_provider_entries(&self) -> model::OidcProviderList {
        model::OidcProviderList {
            items: Vec::new(),
            public_url: String::new(),
            unlisted_proxy: None,
            unreadable_proxy: None,
        }
    }
    /// REQ: API-016 (T23.11) — the event sinks in the configuration (the files' and the ones made
    /// in the UI), with what this node does with each.
    fn sink_entries(&self) -> model::SinkList {
        model::SinkList::default()
    }
    /// REQ: API-016 (T23.11) — the OTLP export in effect on this node.
    fn otlp_entry(&self) -> model::OtlpEntry {
        model::OtlpEntry::default()
    }
    /// REQ: DNS-006, OPS-011, OPS-012 (T27.2, T27.11, ADR-1006) — the per-node sections of `node`
    /// (`[cache]`, `[support]`, `[updates]`) in effect there.
    fn node_settings(&self, node: Option<&str>) -> Result<model::NodeSettings, problem::Problem> {
        let _ = node;
        Err(problem::Problem::not_found(
            "the node settings aren't available here",
        ))
    }
    /// REQ: AGT-012 — runs a parsed `vqlog` query over `[from_us, to_us)` (or only
    /// estimates its cost).
    fn vqlog(
        &self,
        q: &vqlog::Query,
        from_us: u64,
        to_us: u64,
        dry_run: bool,
    ) -> Result<VqlogResult, Problem> {
        let _ = (q, from_us, to_us, dry_run);
        Err(Problem::unavailable("vqlog isn't available on this node"))
    }
    /// REQ: OBS-009 — domains devices contacted for the first time since `since_s`, newest
    /// first, optionally for one device, at most `limit`.
    fn new_domains(&self, since_s: u64, client: Option<&str>, limit: usize) -> Vec<NewDomain> {
        let _ = (since_s, client, limit);
        Vec::new()
    }
    /// Names WrenDNS answers itself (files and API), by name.
    fn local_names(&self) -> Vec<LocalName> {
        Vec::new()
    }
    /// REQ: DNS-018 — the authoritative zones (`[[zone]]`), by name.
    fn zones(&self) -> Vec<ZoneInfo> {
        Vec::new()
    }
    /// Domains sent to other servers (files and API).
    fn forwards(&self) -> Vec<ForwardInfo> {
        Vec::new()
    }
    /// Quick rules (files and API), by ID (T6.12).
    fn rules(&self) -> Vec<crate::model::RuleInfo> {
        Vec::new()
    }
    /// Cache counters, one row per node (T6.13).
    fn cache_stats(&self) -> Vec<crate::model::CacheNodeStats> {
        Vec::new()
    }
    /// REQ: DNS-006, OBS-003 (T6.15) — each node's `limit` top entries by `sort` (`hits`,
    /// `bytes`, `expiring`) and what its cache holds by kind; `node` limits it to one node.
    fn cache_entries(
        &self,
        sort: &str,
        limit: usize,
        node: Option<&str>,
    ) -> Result<Vec<crate::model::CacheNodeEntries>, Problem> {
        let _ = (sort, limit, node);
        Ok(Vec::new())
    }
    /// REQ: API-002 (T7.5, ADR-069) — upstreams, upstream groups, lists, and groups: each
    /// definition in effect and its source (`kind` limits it to one kind).
    fn config_entries(&self, kind: Option<&str>) -> Vec<crate::model::ConfigEntry> {
        let _ = kind;
        Vec::new()
    }
    /// REQ: OBS-007, API-905 (T40.13) - this node's own dnstap view: `{file, file_set, pending}`, the
    /// section its files give, the fields they set, and the section it will run after its next start
    /// (files plus its own reviewed entry). A replica sends it with a dnstap write it forwards.
    fn dnstap_view(&self) -> Option<serde_json::Value> {
        None
    }
    /// REQ: FLT-009 (T7.1) — each node's active pauses.
    fn blocking_state(&self) -> Vec<crate::model::BlockingNode> {
        Vec::new()
    }
    /// Pauses blocking for `minutes` (everyone, or `group`), on every node or `node`.
    fn blocking_pause(
        &self,
        group: Option<&str>,
        minutes: u32,
        node: Option<&str>,
    ) -> Result<Vec<crate::model::BlockingNode>, Problem> {
        let _ = (group, minutes, node);
        Err(Problem::unavailable("pausing isn't available here"))
    }
    /// Ends `group`'s pause, or every pause, on every node or `node`.
    fn blocking_resume(
        &self,
        group: Option<&str>,
        node: Option<&str>,
    ) -> Result<Vec<crate::model::BlockingNode>, Problem> {
        let _ = (group, node);
        Err(Problem::unavailable("pausing isn't available here"))
    }
    /// What the cache holds for `name`, on every node (T6.13).
    fn cache_lookup(&self, name: &str) -> Result<Vec<crate::model::CacheEntry>, Problem> {
        let _ = name;
        Ok(Vec::new())
    }
    /// Flushes what `req` says (T6.13: a name, a subtree or everything; T40.4: a type, a kind,
    /// or the recursor's memory) on every node, or on `req.node` only. The request is valid.
    fn cache_flush(
        &self,
        req: &crate::model::CacheFlushRequest,
    ) -> Result<Vec<crate::model::CacheFlushNode>, Problem> {
        let _ = req;
        Ok(Vec::new())
    }
    /// Sets (`body` set) or removes (`body` None) a local name or a forwarded domain made
    /// through the API (ADR-042). Validates the resulting configuration and, unless `dry_run`,
    /// stores and applies it.
    fn write_managed(&self, w: ManagedWrite) -> BoxFuture<Result<ConfigChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::unavailable(
                "configuration changes aren't available on this node",
            ))
        })
    }
    /// REQ: API-007 (T24.18, ADR-940) — reads a Pi-hole export and keeps the plan it makes;
    /// changes nothing. The answer is the plan (see `pihole_import_api`).
    fn pihole_import_preview(
        &self,
        req: PiholeImportRequest,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = req;
        Box::pin(async {
            Err(Problem::unavailable(
                "importing a Pi-hole configuration isn't available on this node",
            ))
        })
    }
    /// REQ: API-007 (T24.18, ADR-940) — applies a previewed plan as one configuration change.
    fn pihole_import_apply(
        &self,
        id: String,
        by: String,
    ) -> BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = (id, by);
        Box::pin(async {
            Err(Problem::unavailable(
                "importing a Pi-hole configuration isn't available on this node",
            ))
        })
    }
    /// REQ: API-007 (T24.18) — discards a previewed plan.
    fn pihole_import_discard(&self, id: &str, by: &str) -> Result<serde_json::Value, Problem> {
        let _ = by;
        let _ = id;
        Err(Problem::unavailable(
            "importing a Pi-hole configuration isn't available on this node",
        ))
    }
    fn config_version(&self) -> u64 {
        0
    }
    /// REQ: API-014 (ADR-903 §4, AGT-003) — what an `Idempotency-Key` record keeps of a write:
    /// never its text, a hash of it. The node keys it under its secrets key; `kind` and `body`
    /// say whether the body sets a credential, which can't be kept without that key (503
    /// `secrets_locked`). This default (an unkeyed hash) is for backends that hold no
    /// configuration.
    fn idempotency_request(
        &self,
        kind: Option<ManagedKind>,
        request: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, Problem> {
        let _ = (kind, body);
        Ok(blake3::hash(request.as_bytes())
            .to_hex()
            .as_bytes()
            .to_vec())
    }
    /// REQ: OBS-025 (T13.3) — what each device seen lately looks like.
    fn identities(&self) -> Vec<model::DeviceIdentity> {
        Vec::new()
    }
    /// REQ: FLT-017 — the Kubernetes workload `client` names (its text form
    /// `media/deploy/jellyfin` or its analytics key `100::…`): (text form, analytics key).
    fn workload(&self, client: &str) -> Option<(String, String)> {
        let _ = client;
        None
    }
    /// REQ: FLT-017 — the Kubernetes workloads, from the table this node holds (every node
    /// gets the watcher's), with this node's counts (a cluster sums every node's).
    fn kubernetes_workloads(&self) -> Result<Vec<model::WorkloadInfo>, Problem> {
        Err(kubernetes_api::disabled())
    }
    /// REQ: FLT-017 — this node's per-workload counts over the last day, by analytics key.
    fn workload_counts(&self) -> Vec<model::WorkloadCount> {
        Vec::new()
    }
    /// REQ: FLT-017 — the watcher's (or the peer side's) status.
    fn kubernetes_status(&self) -> model::KubernetesStatus {
        model::KubernetesStatus::default()
    }
    /// REQ: OBS-034 (T14.8) — days the query log keeps (`[telemetry.qlog] retention_days`; 0:
    /// unknown).
    fn qlog_retention_days(&self) -> u32 {
        0
    }
    /// REQ: OBS-031 (T14.5) — one device's rhythm per tracked domain (by address, or a named
    /// device's name), unfinished: `rhythm_api::finish` adds the dominant bin and the words.
    fn client_rhythm(&self, client: &str) -> Result<rhythm_api::ClientRhythm, Problem> {
        Ok(rhythm_api::ClientRhythm {
            client: client.to_owned(),
            reason: Some("disabled".into()),
            ..rhythm_api::ClientRhythm::default()
        })
    }
    /// REQ: FLT-006, API-010 (T24.30, ADR-996) — a device's effective policy (a configured
    /// device's name, an address, or a workload), resolved the way a query's is.
    fn client_policy(&self, client: &str) -> Result<policy_api::ClientPolicy, Problem> {
        let _ = client;
        Err(Problem::unavailable(
            "device policy isn't available on this node",
        ))
    }
    /// REQ: FLT-006 (ADR-996) — what this node observed of the device (address, neighbor-table
    /// MAC, client ID), for a replica to send the primary. `None`: the device has no address here.
    fn policy_observation(
        &self,
        client: &str,
    ) -> Result<Option<policy_api::PolicyObservation>, Problem> {
        let _ = client;
        Ok(None)
    }
    /// REQ: FLT-006 (ADR-996) — the policy of a device as `observed` (by another node) describes it,
    /// under this node's configuration.
    fn client_policy_observed(
        &self,
        client: &str,
        observed: &policy_api::PolicyObservation,
    ) -> Result<policy_api::ClientPolicy, Problem> {
        let _ = observed;
        self.client_policy(client)
    }
    /// REQ: OBS-025 — one device's identity (by address, or a named device's name), with the
    /// evidence.
    fn identity(&self, client: &str) -> Result<model::DeviceIdentity, Problem> {
        let _ = client;
        Err(Problem::unavailable(
            "device identification isn't available on this node",
        ))
    }
    /// REQ: OBS-024 (T13.1) — what the shared configuration `config` (JSON) would have done to
    /// the logged queries over `opts`' window, compared with the configuration in effect
    /// (`POST /api/v1/simulate`).
    fn simulate(
        &self,
        config: serde_json::Value,
        opts: SimulateOpts,
    ) -> BoxFuture<Result<model::Simulation, Problem>> {
        let _ = (config, opts);
        Box::pin(async {
            Err(Problem::unavailable(
                "simulation isn't available on this node",
            ))
        })
    }
    /// REQ: FLT-012 (T7.9) — the blockable services catalog.
    fn services(&self) -> Vec<crate::model::ServiceInfo> {
        Vec::new()
    }
    /// REQ: OPS-004 (ADR-046) — checks the signed release index now instead of waiting for the
    /// daily check, and returns the new status. At most one check a minute: sooner, the
    /// current status comes back without a fetch.
    fn check_updates(&self) -> BoxFuture<Result<crate::model::UpdateStatus, Problem>> {
        Box::pin(async {
            Err(Problem::unavailable(
                "update checks aren't available on this node",
            ))
        })
    }
    /// REQ: API-910 (T43.6) — every member's build and update helper, and the rollout, as this
    /// node knows them (`GET /api/v1/updates`).
    fn update_overview(&self) -> BoxFuture<Result<updates_api::UpdateOverview, Problem>> {
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// REQ: API-910, CLU-902 (T43.6, ADR-1125 point 21k) — the primary's plan (`POST
    /// /api/v1/updates/plan`): made here on the primary or a single node, asked of the primary on a
    /// replica. `by` is the user asking.
    fn update_plan(&self, by: String) -> BoxFuture<Result<updates_api::UpdatePlan, Problem>> {
        let _ = by;
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// REQ: API-910, CLU-902 (T43.6, ADR-1124 points 11 and 18) — a start, Retry, Continue or
    /// Cancel: performed here on the primary or a single node, forwarded to the primary with the
    /// proof on a replica.
    fn update_operate(
        &self,
        call: updates_api::UpdateCall,
    ) -> BoxFuture<Result<updates_api::UpdateDone, Problem>> {
        let _ = call;
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// REQ: API-910, CLU-902 (T43.6, ADR-1124 point 18) — an OIDC administrator's proof flow,
    /// begun on the primary (here, or forwarded to it): the provider's authorization URL.
    fn update_proof_begin(
        &self,
        begin: updates_api::UpdateOidcBegin,
    ) -> BoxFuture<Result<String, Problem>> {
        let _ = begin;
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// REQ: API-910, CLU-902 (T43.6, ADR-1124 point 18) — the provider's return of an update proof
    /// flow, handed to the primary (never exchanged on a replica).
    fn update_proof_callback(
        &self,
        callback: updates_api::UpdateOidcCallback,
    ) -> BoxFuture<Result<updates_api::UpdateOidcReturn, Problem>> {
        let _ = callback;
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// REQ: API-910, CLU-902 (T43.6, ADR-1124 point 18) — the authenticator code of a code wait,
    /// handed to the primary.
    fn update_proof_code(
        &self,
        call: updates_api::UpdateCodeCall,
    ) -> BoxFuture<Result<updates_api::UpdateProofDone, Problem>> {
        let _ = call;
        Box::pin(async {
            Err(Problem::unavailable(
                "updates from the web UI aren't available on this node",
            ))
        })
    }
    /// Creates, renames, changes (`input` set), or deletes (`input` None) a device made
    /// through the API (API-010). Validates the resulting configuration and, unless
    /// `dry_run`, stores and applies it.
    fn write_client(&self, w: ClientWrite) -> BoxFuture<Result<ClientChange, Problem>> {
        let _ = w;
        Box::pin(async {
            Err(Problem::unavailable(
                "configuration changes aren't available on this node",
            ))
        })
    }
    /// REQ: OPS-010 (ADR-118) — starts or ends maintenance on `node` (`local`, or a cluster
    /// node's ID, site, or pod name). It's the node's own state, so a cluster sends it to that
    /// node, not to the primary; an unreachable node is `node_unreachable`.
    fn maintenance(
        &self,
        node: &str,
        w: MaintenanceWrite,
    ) -> BoxFuture<Result<model::MaintenanceResult, Problem>> {
        let _ = (node, w);
        Box::pin(async {
            Err(Problem::unavailable(
                "maintenance isn't available on this node",
            ))
        })
    }
    /// REQ: CLU-014 (ADR-151) — starts (or dry-runs) or ends a failover drill on `node`
    /// (`local`, or a cluster node's ID, site, or pod name), sent to that node like maintenance.
    fn drill(&self, node: &str, w: DrillWrite) -> BoxFuture<Result<model::DrillStart, Problem>> {
        let _ = (node, w);
        Box::pin(async { Err(drill_api::no_drills()) })
    }
    /// REQ: CLU-014 — the drill running on `node`, if any.
    fn drill_active(&self, node: &str) -> BoxFuture<Result<Option<model::ActiveDrill>, Problem>> {
        let _ = node;
        Box::pin(async { Err(drill_api::no_drills()) })
    }
    /// REQ: CLU-014 — drill reports, newest first, from every node (federated).
    fn drills(&self, limit: usize, offset: usize) -> BoxFuture<Result<model::DrillPage, Problem>> {
        let _ = (limit, offset);
        Box::pin(async { Err(drill_api::no_drills()) })
    }
    /// REQ: CLU-014 — one drill's full report (from the node that ran it).
    fn drill_report(&self, id: &str) -> BoxFuture<Result<model::DrillReport, Problem>> {
        let _ = id;
        Box::pin(async { Err(drill_api::no_drills()) })
    }
    /// REQ: CLU-014 — how each device's queries spread over the nodes (federated over the seen
    /// tables).
    fn affinity(&self, days: u32) -> BoxFuture<Result<model::AffinityPage, Problem>> {
        let _ = days;
        Box::pin(async { Err(drill_api::no_drills()) })
    }
    /// REQ: CLU-013 (T13.2) — the staged rollout in progress, the guard, and the pin (from the
    /// primary).
    fn rollout_status(&self) -> BoxFuture<Result<model::RolloutStatus, Problem>> {
        Box::pin(async { Err(rollout_api::no_cluster()) })
    }
    /// REQ: CLU-013 — the versions the primary keeps for pinning back to, newest first.
    fn cluster_versions(&self) -> BoxFuture<Result<model::ClusterVersions, Problem>> {
        Box::pin(async { Err(rollout_api::no_cluster()) })
    }
    /// REQ: CLU-013 — promote, abort, pin, or unpin, on the primary's publisher.
    fn rollout_command(&self, w: RolloutWrite) -> BoxFuture<Result<model::RolloutAction, Problem>> {
        let _ = w;
        Box::pin(async { Err(rollout_api::no_cluster()) })
    }
    /// REQ: CLU-001 (ADR-155, GitHub issue #5) — removes a node from the cluster, on the primary
    /// (a replica sends the request there).
    fn remove_node(&self, w: NodeRemoveWrite) -> BoxFuture<Result<model::NodeRemoval, Problem>> {
        let _ = w;
        Box::pin(async { Err(cluster_nodes_api::no_cluster()) })
    }
    /// REQ: API-015 (ADR-903 §4) — the stored secrets (never a value), this node's store and its
    /// credential fields; on a replica, the primary's list when it answers. Called on a blocking
    /// thread.
    /// REQ: AGT-904 (T59.2, design section 9) — the assistant's price table and ledgers, for the
    /// settings card and the usage view. On a replica, queries the primary live and falls back
    /// to the last replicated snapshot when unreachable.
    fn assistant_status(&self) -> BoxFuture<assistant_api::AssistantStatus> {
        Box::pin(async { assistant_api::AssistantStatus::default() })
    }
    /// REQ: AGT-901, AGT-903, API-913 (T59.3) — the built-in assistant conversation engine.
    fn assistant_backend(&self) -> Option<&dyn assistant_api::AssistantBackend> {
        None
    }
    fn secrets_status(&self) -> Result<secrets_api::SecretsStatus, Problem> {
        Err(Problem::unavailable(
            "stored secrets aren't available on this node",
        ))
    }
    /// REQ: API-015 (ADR-903 §4, §6) — the references this node's own configuration makes to
    /// stored secrets, each with the secret's name (what a delete on the primary checks across
    /// nodes).
    fn secret_refs(&self) -> Vec<(String, secrets_api::SecretUse)> {
        Vec::new()
    }
    /// REQ: API-015 — sets or deletes a stored secret (on the primary; a replica forwards it).
    fn secret_write(
        &self,
        w: secrets_api::SecretWrite,
    ) -> BoxFuture<Result<secrets_api::SecretChange, Problem>> {
        let _ = w;
        secrets_api::unavailable()
    }
    /// REQ: AGT-003 (ADR-903 §4) — what an `Idempotency-Key` record of a secret write keeps:
    /// `request` and the keyed hash of the value under the node key's idempotency subkey.
    fn secret_idempotency(
        &self,
        request: &str,
        value: Option<&secrets_api::SecretText>,
    ) -> Result<Vec<u8>, Problem> {
        let _ = (request, value);
        Err(Problem::unavailable(
            "stored secrets aren't available on this node",
        ))
    }
    /// REQ: CLD-901, CLD-902 (T36.4, T36.5) — WrenDNS Cloud status and guarded admin operations.
    fn cloud_backend(&self) -> Option<&dyn cloud_api::CloudBackend> {
        None
    }

    /// REQ: API-902 (T27.13, ADR-956) — what is guarded on each node, what is pending.
    fn guarded_status(&self) -> BoxFuture<Result<guarded::GuardedStatus, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 — the dry run of a guarded change on `node` (default: this one).
    fn guarded_preview(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
        req: guarded::GuardedPreviewRequest,
    ) -> BoxFuture<Result<guarded::GuardedPreview, Problem>> {
        let _ = (caller, id, req);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902, API-901 (T27.14g0, ADR-1113) - the web UI and API settings and the DNS listeners
    /// `node` runs now (admin only; the route has checked who is asking).
    fn guarded_node_api(
        &self,
        caller: guarded::GuardedCaller,
        node: String,
    ) -> BoxFuture<Result<guarded::GuardedNodeApi, Problem>> {
        let _ = (caller, node);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 — makes a guarded change (the routes have checked who is asking).
    fn guarded_apply(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
        req: guarded::GuardedApplyRequest,
    ) -> BoxFuture<Result<guarded::GuardedApplied, Problem>> {
        let _ = (caller, id, req);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-904 (T27.14g, ADR-1116) - the primary passes the admin's confirm of a `listen` change
    /// on another node on to that node (the route has checked who is asking).
    fn guarded_confirm_relay(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
        token: String,
    ) -> BoxFuture<Result<guarded::GuardedResult, Problem>> {
        let _ = (caller, id, token);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 — confirms the pending window change `id` with the single-use token (or the
    /// same admin's session).
    fn guarded_confirm(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
        token: Option<String>,
    ) -> BoxFuture<Result<guarded::GuardedResult, Problem>> {
        let _ = (caller, id, token);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 (T27.14b) — reads the pending window change `id`: the seconds left and the
    /// node's own probe of each staged socket. The confirm route's own checks apply (the single-use
    /// token or the same admin's session).
    fn guarded_pending(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
        token: Option<String>,
    ) -> BoxFuture<Result<guarded::GuardedPendingView, Problem>> {
        let _ = (caller, id, token);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 — cancels the pending window change `id`.
    fn guarded_cancel(
        &self,
        caller: guarded::GuardedCaller,
        id: String,
    ) -> BoxFuture<Result<guarded::GuardedResult, Problem>> {
        let _ = (caller, id);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "guarded settings aren't available here",
        ))))
    }
    /// REQ: API-902 (ADR-956 §3) — the trusted-proxy list a pending `trusted-proxies` change
    /// would put in force: only the confirm route's address evaluation uses it.
    fn guarded_pending_proxies(&self) -> Option<Vec<(IpAddr, u8)>> {
        None
    }
    /// REQ: API-015 — `[api] allow_secrets_over_http`: secret values may come over plain HTTP.
    fn secrets_over_http_allowed(&self) -> bool {
        false
    }
    /// REQ: API-906 (T31.20, ADR-1121) — registered companion pages and their latest health state
    /// (tokens are never returned).
    fn companions(&self, admin: bool) -> companions_api::CompanionsList {
        let _ = admin;
        companions_api::CompanionsList::default()
    }
    /// REQ: API-906 (T31.20 AC 1, T31.22) — enabled HTTPS companion origins for the shell CSP
    /// (`frame-src` / `form-action`). Empty when no HTTPS companion is enabled, keeping [`ui::CSP`]
    /// byte-equal.
    fn companion_origins(&self) -> Vec<String> {
        Vec::new()
    }
    /// REQ: API-906 (#395) — diagnostic view of console/shell origins, resolution checks, and
    /// per-companion `frame_origins` (admin-only).
    fn companion_origins_status(
        &self,
    ) -> BoxFuture<Result<companions_api::CompanionOriginsStatus, Problem>> {
        Box::pin(std::future::ready(Ok(
            companions_api::CompanionOriginsStatus::default(),
        )))
    }
    /// REQ: API-906 (T31.20) — probe a candidate companion on the `wrendns-companion` thread.
    fn companion_discover(
        &self,
        req: companions_api::CompanionDiscoverRequest,
    ) -> BoxFuture<Result<companions_api::CompanionDiscovery, Problem>> {
        let _ = req;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion discovery isn't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.20) — update non-weakening companion fields through the primary.
    fn companion_patch(
        &self,
        id: String,
        patch: companions_api::CompanionPatch,
        list_version: Option<String>,
        by: String,
    ) -> BoxFuture<Result<companions_api::CompanionEntry, Problem>> {
        let _ = (id, patch, list_version, by);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion editing isn't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.20, P3) — remove a companion entry (and its managed record unless
    /// `keep_record` is true) through the primary.
    fn companion_delete(
        &self,
        id: String,
        keep_record: bool,
        list_version: Option<String>,
        by: String,
    ) -> BoxFuture<Result<(), Problem>> {
        let _ = (id, keep_record, list_version, by);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion removal isn't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.21, §7.14.2) — fast pre-check before ticket rate-limiting/step-up:
    /// verifies companion exists & is enabled (`404 companion_not_found`), is licensed if
    /// `product` is set (`403 companion_needs_cloud_link` / `companion_not_licensed`), and caller
    /// meets `min_role` (`403 below_min_role`).
    fn companion_ticket_precheck(&self, id: &str, role: auth::Role) -> Result<(), Problem> {
        let _ = (id, role);
        Err(Problem::new(
            problem::Code::CompanionNotFound,
            "companion tickets aren't available on this node",
        ))
    }
    /// REQ: API-906 (T31.21, §7.14.4) — signs a 60-second compact `EdDSA` JWS companion handoff
    /// ticket using this node's sealed Ed25519 key ring (`503 secrets_locked` if locked).
    fn companion_sign_ticket(
        &self,
        req: companions_api::CompanionTicketSignInput,
    ) -> BoxFuture<Result<companions_api::CompanionTicketAnswer, Problem>> {
        let _ = req;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion ticket signing isn't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.21, §7.14.2) — `GET /api/v1/companions/self` view for a companion token.
    fn companion_self(
        &self,
        id: String,
    ) -> BoxFuture<Result<companions_api::CompanionSelf, Problem>> {
        let _ = id;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion self view isn't available on this node",
        ))))
    }
    /// REQ: API-920 (ADR-1248) — what this node is and which upstreams it asks. With `as_companion`
    /// the companion `id` must have the right; without it the caller is an administrator who sees
    /// what that companion would read.
    fn companion_node_facts(
        &self,
        id: String,
        as_companion: bool,
    ) -> BoxFuture<Result<node_facts::CompanionNodeFacts, Problem>> {
        let _ = (id, as_companion);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "node facts aren't available on this node",
        ))))
    }
    /// REQ: API-921 (issue #630) — `GET /api/v1/companions/self/edge-facts`. With `as_companion` the
    /// companion `id` must have the right; without it the caller is an administrator.
    fn companion_edge_facts(
        &self,
        id: String,
        as_companion: bool,
    ) -> BoxFuture<Result<edge_facts::CompanionEdgeFacts, Problem>> {
        let _ = (id, as_companion);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "edge facts aren't available on this node",
        ))))
    }
    /// REQ: API-921 — the port forwards of one router, for its page.
    fn router_port_forwards(
        &self,
        name: String,
    ) -> BoxFuture<Result<edge_facts::EdgeRouter, Problem>> {
        let _ = name;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "port forwards aren't available on this node",
        ))))
    }
    /// REQ: API-921 — what this node's own reads found, for a member that asks. With `page` an
    /// administrator looks at it, so the routers are read.
    fn edge_routers_own(&self, page: bool) -> Vec<edge_facts::EdgeRouter> {
        let _ = page;
        Vec::new()
    }
    /// REQ: API-906, CLD-912 (T31.21, T36.18, §7.14.2, §8.18) — verifies live platform
    /// entitlement for a licensed companion before introspecting an API-client token.
    fn companion_introspect_precheck(&self, id: &str) -> Result<(), Problem> {
        let _ = id;
        Ok(())
    }
    /// REQ: API-906, CLD-912 (T31.21, T36.18, §7.14.2, §7.14.13, §8.18) — returns the verified
    /// cloud-signed entitlement bundle and key manifest for `GET /api/v1/companions/self/entitlement`.
    fn companion_self_entitlement(
        &self,
        id: String,
    ) -> BoxFuture<Result<companions_api::CompanionEntitlementAnswer, Problem>> {
        let _ = id;
        Box::pin(std::future::ready(Err(Problem::new(
            problem::Code::NotInVersion1,
            "this companion does not declare a licensed product entitlement",
        )
        .hint(
            "Unlicensed companions work without a WrenDNS Cloud entitlement.",
        ))))
    }
    /// REQ: API-906 (T31.21, §7.14.5) — `GET /api/v1/companions/self/keys` JWKS & member list.
    fn companion_keys(&self) -> BoxFuture<Result<companions_api::CompanionKeys, Problem>> {
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion keys aren't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.21, §8.5) — rotates this node's Ed25519 signing key on demand.
    fn companion_rotate_keys(
        &self,
        by: String,
    ) -> BoxFuture<Result<companions_api::CompanionKeys, Problem>> {
        let _ = by;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion key rotation isn't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.21, §7.14.5) — issues/rotates a companion token and builds its version 1
    /// pairing bundle.
    fn companion_issue_token(
        &self,
        id: String,
        by: String,
    ) -> BoxFuture<Result<companions_api::CompanionPairingBundle, Problem>> {
        let _ = (id, by);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion pairing bundles aren't available on this node",
        ))))
    }
    /// REQ: API-906 (T31.21, §7.14.2, §8.5) — returns `(node_name, registry_id)` for deriving
    /// deterministic per-companion `sid` values on `GET /api/v1/companions/self/ended-sessions`.
    fn companion_registry_id(&self) -> Option<(String, String)> {
        None
    }
    /// REQ: API-906 (T31.21, §8.5) — rotates companion tokens and queues empty `revoke` hints
    /// after the removal of cluster member `node` completes.
    fn companion_member_removed(&self, node: &str) {
        let _ = node;
    }
    /// REQ: API-906, CLU-003 (issue #558, ADR-1234) — `Ok` when a change of the companion tokens made
    /// on this node reaches the whole cluster.
    fn companion_tokens_kept_here(&self) -> Result<(), Problem> {
        Ok(())
    }
    /// REQ: API-906 (T31.27, §8.6) — returns true if `host` (under `https`/`relayed`) matches one
    /// of this node's shell origins.
    fn companion_host_allowed(&self, host: &str, https: bool, relayed: bool) -> bool {
        let _ = (host, https, relayed);
        false
    }
    /// REQ: API-906 (T31.27, §8.3) — pre-checks companion existence, enabled state, `allow_relay`
    /// when `relayed`, licensed status, and `min_role` before minting a browser pass.
    fn companion_pass_precheck(
        &self,
        id: &str,
        role: auth::Role,
        relayed: bool,
    ) -> Result<(), Problem> {
        let _ = (id, role, relayed);
        Err(Problem::new(
            problem::Code::CompanionNotFound,
            "companion passes aren't available on this node",
        ))
    }
    /// REQ: API-906 (T31.27, §8.3) — creates a Stage 2 browser pass bound to the caller's session,
    /// companion, node, tenant, relay state, theme, and client addresses.
    fn companion_create_pass(
        &self,
        input: companions_api::CompanionPassInput,
    ) -> Result<companions_api::CompanionPassAnswer, Problem> {
        let _ = input;
        Err(Problem::unavailable(
            "companion passes aren't available on this node",
        ))
    }
    /// REQ: API-906 (T31.27, §8.3) — ends active browser passes for `(session, companion)` on
    /// route leave.
    fn companion_delete_pass(&self, id: &str, session_id_hash: &[u8]) {
        let _ = (id, session_id_hash);
    }
    /// REQ: API-912 (T55.2, ADR-1139) — lists active block entries owned by companion `id`.
    fn companion_list_blocks(
        &self,
        id: &str,
        as_companion: bool,
    ) -> Result<companions_api::CompanionBlocksList, Problem> {
        let _ = (id, as_companion);
        Err(Problem::unavailable(
            "companion blocks aren't available on this node",
        ))
    }
    /// REQ: API-912 (T55.2, ADR-1139) — adds or replaces block entry `entry` for companion `id`.
    fn companion_put_block(
        &self,
        id: String,
        entry: String,
        input: companions_api::CompanionBlockInput,
        as_companion: bool,
    ) -> BoxFuture<Result<companions_api::CompanionBlockEntry, Problem>> {
        let _ = (id, entry, input, as_companion);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion blocks aren't available on this node",
        ))))
    }
    /// REQ: API-912 (T55.2, ADR-1139) — removes one block entry `entry` owned by companion `id`.
    fn companion_delete_block(
        &self,
        id: String,
        entry: String,
        as_companion: bool,
    ) -> BoxFuture<Result<companions_api::CompanionBlockEntry, Problem>> {
        let _ = (id, entry, as_companion);
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion blocks aren't available on this node",
        ))))
    }
    /// REQ: API-912 (T55.2, ADR-1139) — removes all block entries owned by companion `id`.
    fn companion_delete_all_blocks(
        &self,
        id: String,
    ) -> BoxFuture<Result<companions_api::CompanionBlocksRemoved, Problem>> {
        let _ = id;
        Box::pin(std::future::ready(Err(Problem::unavailable(
            "companion blocks aren't available on this node",
        ))))
    }
    /// REQ: API-917 (ADR-1237) — a companion's call about its own names, which the primary answers.
    fn name_grant_call(
        &self,
        call: name_grants::model::CompanionCall,
    ) -> BoxFuture<Result<name_grants::model::CompanionReply, Problem>> {
        let _ = call;
        no_name_grants()
    }
    /// REQ: API-917 — the name grants, for an administrator.
    fn name_grants(&self) -> BoxFuture<Result<name_grants::model::NameGrantList, Problem>> {
        no_name_grants()
    }
    /// REQ: API-917 — what an alert says of them now: a subject and a sentence each. On the primary.
    fn name_grant_notices(&self, now: u64) -> Vec<(String, String)> {
        let _ = now;
        Vec::new()
    }
    /// REQ: API-919 — the answer to `GET /.well-known/wrendns` for a caller at `source`: made ahead, for
    /// addresses of the home only, and counted.
    fn companion_discovery(&self, source: std::net::IpAddr) -> Result<Arc<str>, Problem> {
        let _ = source;
        Err(name_grants::discovery::nothing_here())
    }
    /// REQ: API-917 — an administrator's change, on the primary.
    fn name_grant_admin(
        &self,
        op: name_grants::model::AdminOp,
        by: name_grants::model::AdminCaller,
    ) -> BoxFuture<Result<name_grants::model::AdminReply, Problem>> {
        let _ = (op, by);
        no_name_grants()
    }
    /// REQ: API-917 — the grant of a paired companion with the scope `names:own`, on the primary.
    fn name_grant_pair(
        &self,
        companion: String,
        public_key: String,
    ) -> BoxFuture<Result<name_grants::model::NameGrantPaired, Problem>> {
        let _ = (companion, public_key);
        no_name_grants()
    }
    /// REQ: API-906 (T31.27, §8.10) — returns this node's shell origins for narrowing the UI's
    /// `script-src` and `style-src` to `<origin>/assets/` when companions are enabled and the
    /// request's `(scheme, Host)` matches a verified shell origin with no untrusted proxy headers.
    fn companion_shell_origins_for_csp(
        &self,
        host: &str,
        https: bool,
        relayed: bool,
        has_forwarding: bool,
    ) -> Vec<String> {
        let _ = (host, https, relayed, has_forwarding);
        Vec::new()
    }
    /// REQ: API-004, CLU-010 (T36.3; ADR-1049 points 5, 6) — enforces the `custom_roles` N-1
    /// compatibility gate before creating a custom role or assigning a custom role to a user or
    /// hosted subject. Default `Ok(())` on standalone or test backends.
    fn check_custom_roles_gate(&self) -> Result<(), Problem> {
        Ok(())
    }
}

/// REQ: CLU-001 (ADR-155) — a request to remove a node, as the API checked it (and as it crosses
/// the cluster channel to the primary).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeRemoveWrite {
    /// The node's ID, as the Cluster page lists it.
    pub node: String,
    /// Remove it although it is up (its connection is closed and it is refused afterwards).
    pub force: bool,
    /// Only check, and say what would happen.
    pub dry_run: bool,
    /// Who: the actor's name.
    pub by: String,
}

/// REQ: CLU-013 — a rollout or pin command, as the API checked it (and as it crosses the
/// cluster channel to the primary).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RolloutWrite {
    Promote {
        by: String,
    },
    Abort {
        by: String,
    },
    Pin {
        epoch: u64,
        seq: u64,
        reason: String,
        dry_run: bool,
        /// `If-Match`: the configuration version the request was made against.
        expect: Option<u64>,
        by: String,
    },
    Unpin {
        dry_run: bool,
        expect: Option<u64>,
        by: String,
    },
}

impl RolloutWrite {
    /// Whether it only checks.
    pub fn dry_run(&self) -> bool {
        matches!(
            self,
            Self::Pin { dry_run: true, .. } | Self::Unpin { dry_run: true, .. }
        )
    }

    /// The same, made by `who`.
    #[must_use]
    pub fn with_by(mut self, who: String) -> Self {
        match &mut self {
            Self::Promote { by }
            | Self::Abort { by }
            | Self::Pin { by, .. }
            | Self::Unpin { by, .. } => {
                *by = who;
            }
        }
        self
    }
}

/// REQ: OPS-010 — a maintenance start or end, as the API checked it (and as it crosses the
/// cluster channel to the node it's for).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum MaintenanceWrite {
    Start {
        /// Seconds; `None` takes the node's default.
        for_secs: Option<u32>,
        /// The longest allowed for whoever asked (a day; two hours for agents).
        max_secs: u32,
        reason: String,
        handover: bool,
        /// Who: the actor's name.
        by: String,
        /// REQ: CLU-902 (T43.5, ADR-1124 point 13) - an administrator's interactive session asked
        /// (not a token, not Basic): only it, or the rollout, may replace or end a window an update
        /// rollout owns. Sent only when true; an older entry node's request reads as false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        admin_session: bool,
    },
    End {
        by: String,
        /// As for `Start`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        admin_session: bool,
    },
}

/// REQ: CLU-014 — a drill start or end, as the API checked it (and as it crosses the cluster
/// channel to the node it's for).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DrillWrite {
    Start {
        /// Seconds, checked (15 to 300).
        for_secs: u32,
        targets: model::DrillTargets,
        reason: String,
        handover: bool,
        /// Who: the actor's name.
        by: String,
        /// Only check the preconditions and resolve the targets.
        dry_run: bool,
        /// REFUSED instead of no answer (absent from older nodes: drop).
        #[serde(default)]
        mode: model::DrillMode,
    },
    End {
        by: String,
    },
}

pub type Shared = Arc<dyn Backend>;

/// REQ: CLU-003, T24.11 — the backend one request reads through: its own handle when the
/// backend keeps per-request state ([`Backend::for_request`]), else the shared one.
pub fn request_backend(b: &Shared) -> Shared {
    b.for_request().unwrap_or_else(|| Arc::clone(b))
}

/// What [`Backend::lists_and_hits`] answers: the lists, every node's hits by list name, and
/// the nodes that didn't answer.
#[derive(Debug)]
pub struct ListsAndHits {
    pub lists: Vec<ListInfo>,
    pub hits: std::collections::BTreeMap<String, u64>,
    pub missing: Vec<String>,
}

/// REQ: OPS-011 — a support package made by the backend.
#[derive(Debug)]
pub struct SupportPackageOutput {
    /// `wrendns-support-<node>-<time>.tar.gz`: letters, digits, `-`, and `.`.
    pub file_name: String,
    /// Set when the pseudonym map is being held (`keepMap`): the ID that fetches it.
    pub id: Option<String>,
    /// `MANIFEST.json`'s content.
    pub manifest: serde_json::Value,
    /// The archive (empty for a dry run).
    pub archive: Vec<u8>,
}

/// A boxed future returned by backend writes.
pub type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'static>>;

/// What kind of entry a [`ManagedWrite`] changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedKind {
    /// A local name and its records (`/records/{name}`).
    Record,
    /// REQ: OBS-016 (T27.5, ADR-1007) — `[slo]` (`/slo-settings/default`): one entry; operators.
    Slo,
    /// REQ: OBS-020 (T27.5, ADR-1007) — `[probe]` (`/probe-settings/default`): one entry; operators.
    Probe,
    /// REQ: OBS-019 (T27.5, ADR-1007) — `[upstream_check]` (`/upstream-check-settings/default`):
    /// one entry; operators.
    UpstreamCheck,
    /// REQ: DNS-908 (T40.7, ADR-1202) — `[edns]` (`/edns-settings/default`): cookies, padding and
    /// keepalive; one entry; operators. The first change waits for every member's build.
    Edns,
    /// REQ: AGT-904 (T59.2, ADR-1149, design section 11.1) — `[assistant]`: one entry, admins
    /// only, written only through `PUT /api/v1/assistant/settings` (the write refuses this kind
    /// from any other path) and the configuration file.
    Assistant,
    /// REQ: OBS-013 (T27.5, ADR-1007) — `[telemetry.anomaly]` (`/anomaly-settings/default`): a
    /// node-managed entry, admin-only (the whole kind; the files win field by field).
    TelemetryAnomaly,
    /// REQ: OBS-003 (T27.5, ADR-1007) — `[telemetry.qlog]` (`/qlog-settings/default`): a
    /// node-managed entry, admin-only (privacy and retention are at stake).
    TelemetryQlog,
    /// REQ: OBS-005 (T27.5, ADR-1007) — `[telemetry.metrics]` (`/metrics-settings/default`):
    /// `per_client` and its cap; a node-managed entry, admin-only.
    TelemetryMetrics,
    /// REQ: OBS-007, API-905 (T40.13, ADR-1107) - `[telemetry.dnstap]` (`/dnstap-settings/default`): the
    /// whole section; a node-managed entry, admin-only, no agent; read at start, so a change needs a
    /// restart; held until every member announces it.
    TelemetryDnstap,
    /// REQ: DNS-010 (T27.7, ADR-1007) — an authoritative zone (`/zones/{name}`): its records
    /// and groups, made through the API; a zone the files define is read-only here.
    Zone,
    /// REQ: DSC-913 (T36.10a, ADR-1081, ADR-1096) - a location (`/locations/{slug}`): a part of the
    /// network with a device-name subtree of its own, shared by the cluster; a location the files
    /// define is read-only here. The first one waits for every member's build to know the table.
    Location,
    /// REQ: CLD-904 (T36.10b, ADR-1084, ADR-1104) - a DNS provider (`/dns-providers/{name}`): an
    /// account at a DNS host the node may one day write record sets in. Admin-only (an agent is
    /// refused), shared by the cluster, the credential only a stored secret's name; a provider the
    /// files define is read-only here. The first one waits for every member's build to know the table.
    DnsProvider,
    /// REQ: DSC-915 (T36.10e, ADR-1083, ADR-1230) - a location's dynamic DNS (`/dynamic-dns/{location}`):
    /// admin-only, never an agent, shared by the cluster; an entry the files define is read-only here.
    DynamicDns,
    /// REQ: DSC-917 (T36.10f, ADR-1231) - a published local name (`/public-names/{name}`), as above.
    PublicName,
    /// REQ: CLD-903 (T36.10d, ADR-1232) - a certificate of the cluster (`/certificates/{name}`): admin-only,
    /// never an agent, shared by the cluster; an entry the files define is read-only here.
    Certificate,
    /// REQ: OPS-008, CLU-903 (T51.3, ADR-1132) - a DHCP pool (`/dhcp/pools/{name}`): a `[[dhcp.pool]]`
    /// made through the API, shared by the cluster. Admin-only, no agent; a pool the files define is
    /// read-only here. The first one waits for every member to run a build that knows the section.
    DhcpPool,
    /// REQ: OPS-008, DSC-919 (T51.3, ADR-1132) - a DHCP reservation (`/dhcp/reservations/{mac}`): a
    /// `[[dhcp.reservation]]` by MAC. Same rules as a pool. Never changes a client's group or the CMDB.
    DhcpReservation,
    /// A domain sent to other servers (`/forwards/{domain}`).
    Forward,
    /// A quick rule (`/rules/{id}`, T6.12).
    Rule,
    /// REQ: API-002 (T7.5, ADR-069) — an upstream (`/upstreams/{name}`): may override or hide
    /// the files' entry of the same name.
    Upstream,
    /// An upstream group (`/upstream-groups/{name}`).
    UpstreamGroup,
    /// A filter list (`/lists/{name}`).
    List,
    /// A client group (`/groups/{name}`).
    Group,
    /// REQ: FLT-902, API-010 (T24.29) — who a group applies to (`/groups/{name}/sources`): its
    /// networks and router names and the devices that name it, written as one change.
    GroupSources,
    /// REQ: OBS-010 (T9.6) — an alert destination (`/alerts/destinations/{name}`).
    AlertDestination,
    /// An alert rule (`/alerts/rules/{name}`).
    AlertRule,
    /// REQ: API-016 (T23.7, ADR-921) — a router integration (`/routers/{name}`): admin-only; a
    /// router the config files define is read-only through the API (ADR-040).
    Router,
    /// REQ: API-016 (T23.10, ADR-967) — an OIDC provider (`/oidc-providers/{id}`): admin-only, a
    /// node-managed kind (ADR-903 §6); a provider the config files define is read-only here.
    OidcProvider,
    /// REQ: API-016, OBS-010 (T23.11, ADR-984) — an event sink (`/sinks/{name}`): admin-only, a
    /// node-managed kind; a sink the config files define is read-only here.
    Sink,
    /// REQ: API-016, OBS-006 (T23.11, ADR-984) — the OTLP export (`/otlp/default`): one entry,
    /// admin-only, a node-managed kind; the files win when they set a destination.
    Otlp,
    /// REQ: FLT-010 (T9.7) — a schedule (`/schedules/{name}`).
    Schedule,
    /// REQ: OBS-038 (ADR-161) — an anomaly mute (`/anomaly-mutes/{name}`): kinds of finding that
    /// stop counting for some devices or groups.
    AnomalyMute,
    /// REQ: DNS-014 (review 01 q1) — the per-client rate limit, `[ratelimit]` (`/ratelimit/default`):
    /// one entry, named `default`, that replaces the files' section until it's reverted.
    RateLimit,
    /// REQ: OBS-022 (T12.1) — `[exclusions]` (`/exclusions/default`): names and devices kept
    /// out of the query log and analytics; one entry, like the rate limit.
    Exclusions,
    /// REQ: OBS-024 (T13.1) — `[simulate]` (`/simulate-settings/default`): change simulation's
    /// switches and bounds; one entry, like the rate limit.
    Simulate,
    /// REQ: OBS-901 (T26.2, ADR-958) — `[map]` (`/map-settings/default`): the live map's sampler
    /// and the thresholds that colour it; one entry, like the rate limit. Operators.
    Map,
    /// REQ: CLU-013 (T13.2) — `[cluster.rollout]` (`/cluster/rollout-settings/default`): staged
    /// rollouts' canaries, bake, and guard; one entry, like the rate limit. Admins only.
    Rollout,
    /// REQ: FLT-017 (T15.1) — a `[[kubernetes.map]]` rule (`/kubernetes/map/{namespace}/{kind}/{name}`,
    /// `*` for any): the group of the workloads it matches. API rules come before the files'.
    KubernetesMap,
    /// REQ: DNS-019 (T24.12, ADR-904, ADR-914) — `[special]` (`/special-names/default`): one
    /// entry, like the rate limit; the files' fields win; `ddr_name` is admin-only.
    Special,
    /// REQ: DNS-023 (T24.13, ADR-901, ADR-914) — `[local]` (`/local-settings/default`): the
    /// device-name settings, without `hosts_files`; one entry, the files' fields win.
    Local,
    /// REQ: DNS-023 (T24.13, ADR-914) — `[clients]` (`/clients-settings/default`): `mdns` only,
    /// admin-only; one entry, the files' fields win.
    Clients,
    /// REQ: DSC-001 (T25.2, ADR-907) — `[discovery]` (`/discovery-settings/default`): the network
    /// inventory's switch, node and subnets; admin-only, no agent scope; one entry, the files' fields win.
    Discovery,
    /// REQ: DSC-901, DSC-906 (T31.2, ADR-1005) — `[cmdb]` (`/cmdb-settings/default`): the CMDB's
    /// switch and thresholds; admin-only, no agent scope; one entry, the files' fields win.
    Cmdb,
    /// REQ: DSC-918 (T31.9b, ADR-1118 point 4) — `[cmdb_feed]` (`/cmdb-feed-settings/default`): the
    /// observation feed's switch and ring size; admin-only, no agent scope; one entry, the files'
    /// fields win.
    CmdbFeed,
    /// REQ: API-016, OBS-025 (T23.13) — `[identify]` (`/identify-settings/default`): `enabled` and
    /// `max_clients`, admin-only, no agent scope; `signatures_file` stays file-only; the files'
    /// fields win.
    Identify,
    /// REQ: DNS-006 (T27.2, ADR-914, ADR-1006) — `[cache]` for one node (`/cache-settings/{node}`):
    /// a node-managed kind named by the node it applies to; admins only.
    Cache,
    /// REQ: OPS-011 (T27.11, ADR-1006) — `[support] persist_logs` for one node
    /// (`/support-settings/{node}`): node-managed, admins only.
    Support,
    /// REQ: OPS-012 (T27.11, ADR-1006) — `[updates] check` for one node (`/updates-settings/{node}`):
    /// node-managed, admins only.
    Updates,
    /// REQ: DNS-011 (T27.11, ADR-1006) — `[dnssec]` `mode` and negative trust anchors
    /// (`/dnssec-settings/default`): one entry, the files' fields win.
    Dnssec,
    /// REQ: FLT-004 (T27.11, ADR-1006), FLT-901 (T24.29) — `[filter]` `refresh_secs`,
    /// `stale_after_days`, `entry_budget` and `ads_tier` (`/filter-settings/default`): one entry,
    /// the files' fields win.
    Filter,
    /// REQ: CLU-014 (T27.11, ADR-1006) — `[drill] schedule` (`/drill-settings/default`): one
    /// entry, the files' fields win; admins only.
    Drill,
    /// REQ: DNS-014, API-901 (T27.14h, ADR-1098 point 4) — `[access] allowed_networks`
    /// (`/access-settings/default`): one list for the whole cluster; admins only, no agent; the
    /// file wins.
    Access,
}

/// A write to a local name or a forwarded domain.
#[derive(Debug, Clone)]
pub struct ManagedWrite {
    pub kind: ManagedKind,
    /// The name or domain in the path.
    pub name: String,
    /// The new definition ([`model::RecordsInput`] or [`model::ForwardInput`] as JSON); `None`
    /// deletes.
    pub body: Option<serde_json::Value>,
    pub dry_run: bool,
    pub expect: Option<u64>,
    pub by: String,
    /// REQ: OBS-024 — with `dry_run`: also replay the query log (`simulation`).
    pub simulate: Option<SimulateOpts>,
    /// REQ: API-014, CLU-010 (T23.2, ADR-903 §4) — the role of whoever asks (a token's scope
    /// applied). `None`: not known, as for a write an older node forwarded; a change that
    /// touches a credential is then refused (409 `upgrade_required`).
    pub role: Option<auth::Role>,
    /// REQ: API-004 (T36.3; ADR-1049 point 6) — canonical role name of the caller (`viewer`,
    /// `operator`, `admin`, or custom role slug) so the primary resolves custom-role create vs
    /// update permissions under `If-Match`. `None` from older nodes.
    pub role_name: Option<String>,
    /// REQ: API-004 (T56.3, ADR-1142) — whether the caller was a signed-in session (not a token,
    /// Basic or an agent). Set by the entry node from the principal, never from the body; `false`
    /// from an older node that forwarded the write. A sign-in provider change is refused without it.
    pub session: bool,
    /// REQ: API-014 — the agent token's name when an agent asks: agents never make the
    /// admin-only credential changes, whatever their scopes.
    pub agent: Option<String>,
    /// REQ: OBS-007, API-905 (T40.13) - the node a write was forwarded from, set by the primary that
    /// applies it (the connection's node ID, never read from the body); `None` for a write that
    /// starts here. A change that is the node's own (the dnstap settings' confirmed tap) is read as
    /// that node's.
    pub origin: Option<String>,
    /// REQ: OBS-007, API-905 (T40.13) - with `origin`: the sending node's own dnstap view (its files
    /// and the section it will run after its next start), which the primary cannot see. A replica fills
    /// it in when it forwards a dnstap write (`Backend::dnstap_view`); the primary judges the write
    /// against it, never against its own files. `None` for a write that starts here.
    pub node_view: Option<serde_json::Value>,
}

/// REQ: API-007 (T24.18, ADR-940) — an uploaded Pi-hole export to preview.
#[derive(Debug, Clone)]
pub struct PiholeImportRequest {
    /// The export's bytes (a Teleporter zip or tar.gz, or a gravity.db). Shared, not copied.
    pub data: axum::body::Bytes,
    /// A Pi-hole address (`ip` or `ip:port`) to compare a sample with (ADR-941).
    pub compare: Option<String>,
    /// The WrenDNS to compare with (`ip` or `ip:port`; default `127.0.0.1:53`).
    pub wrendns: Option<String>,
    /// Names to add to the comparison's sample.
    pub samples: Vec<String>,
    /// Who asked (the audit actor's name).
    pub by: String,
    /// REQ: API-903 (T40.10) — `data` is a set of `unbound.conf` files (an [`UnboundFiles`] as
    /// JSON), not a Pi-hole export.
    pub unbound: bool,
}

/// REQ: API-903 (T40.10) — the files of an `unbound.conf` import.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UnboundFiles {
    /// `unbound.conf` first, then the files it includes. Nothing else is read.
    pub files: Vec<UnboundFile>,
}

/// One file of an `unbound.conf` import.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UnboundFile {
    /// Its base name (`unbound.conf`), which an `include:` is matched with.
    pub name: String,
    pub text: String,
}

/// REQ: OBS-024 (T13.1) — a dry run's `simulate` and `simulateUntil` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SimulateOpts {
    /// `24h`, `7d`, ...; `None`: `[simulate] default_window`.
    pub window: Option<String>,
    /// `simulate=auto`: only when `[simulate] plans_by_default` is on (what the MCP plan
    /// tools send by default); otherwise no `simulation`.
    pub auto: bool,
    /// The window ends here (Unix seconds); `None`: now.
    pub until_s: Option<u64>,
}

/// REQ: FLT-004 — a list refresh, as the API checked it (and as it crosses the cluster channel
/// to the primary).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ListsRefreshWrite {
    /// The lists named; `None` is every enabled list.
    pub names: Option<Vec<String>>,
    /// Say what would be queued; queue nothing.
    pub dry_run: bool,
    /// Who asked: the actor's name.
    pub by: String,
    /// Why, as the user gave it (`X-Wrendns-Reason`), for the primary's audit entry (AGT-005).
    #[serde(default)]
    pub reason: Option<String>,
}

/// REQ: DSC-004 (ADR-1002) — an SNMP agent test, as the API checked it (and as it crosses the
/// cluster channel to the primary).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnmpTestWrite {
    /// The agent's name (checked: never an address).
    pub agent: String,
    /// List the OIDs a test would query; send no packet.
    pub dry_run: bool,
    /// Who asked: the actor's name.
    pub by: String,
    /// Why, as the user gave it (`X-Wrendns-Reason`), for the audit entry (AGT-005).
    #[serde(default)]
    pub reason: Option<String>,
}

/// REQ: CLD-904, CLD-919 (T36.10b step b3, ADR-1112) - an action on a DNS provider that runs on the
/// primary (it owns the ownership ledger and the audit log of provider writes): a test of the
/// credential, a read of the zone with who owns each record set, or an adopt. As the API checked it
/// (admin only), and as it crosses the cluster channel.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DnsProviderOp {
    /// The provider's name.
    pub name: String,
    pub action: DnsProviderAction,
    /// Who asked: the actor's name.
    pub by: String,
    /// Where from, for the audit entry.
    #[serde(default)]
    pub remote: Option<String>,
    /// Why, as the user gave it (`X-Wrendns-Reason`), for the audit entry (AGT-005).
    #[serde(default)]
    pub reason: Option<String>,
}

/// What a [`DnsProviderOp`] does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DnsProviderAction {
    /// Check the credential and report what it may change; a first success ends dry run.
    Test,
    /// The zone's record sets and who owns each.
    Records,
    /// Take a record set into the ledger.
    Adopt { record: String, record_type: String },
    /// Take a record set out of the ledger: the node no longer changes or deletes it. Nothing is sent
    /// to the provider (CLD-919, T36.10b release).
    Release { record: String, record_type: String },
    /// Check the CNAME of a `delegated` entry at the zone's authoritative servers (T36.10b step
    /// b5). A read that touches no ledger and writes nothing, so it runs on the node asked.
    Verify,
}

/// REQ: DSC-915 (T36.10e, ADR-1230) - an action on dynamic DNS that runs on the primary, which owns the
/// ownership ledger. As the API checked it, and as it crosses the cluster channel.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DynamicDnsOp {
    pub action: DynamicDnsAction,
    /// REQ: DSC-917 (ADR-1231 point 12) - whether a signed-in session asked (not a token or Basic), set by the
    /// entry node. `false` from an older node.
    #[serde(default)]
    pub session: bool,
    /// Who asked: the actor's name.
    pub by: String,
    /// Where from, for the audit entry.
    #[serde(default)]
    pub remote: Option<String>,
    /// Why, as the user gave it (`X-Wrendns-Reason`), for the audit entry (AGT-005).
    #[serde(default)]
    pub reason: Option<String>,
}

/// REQ: CLD-903 (T36.10d, ADR-1232) - an action on the certificates that runs on the primary. As the API
/// checked it, and as it crosses the cluster channel.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CertificateOp {
    pub action: CertificateAction,
    /// Who asked: the actor's name.
    pub by: String,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// What a [`CertificateOp`] does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CertificateAction {
    /// Every entry with its state.
    Status,
    /// Order a certificate now; `dry_run` only checks whether one could be ordered.
    Renew { name: String, dry_run: bool },
    /// Drop a count of orders that can't be read; `dry_run` only checks whether there is one.
    ClearCount { name: String, dry_run: bool },
    /// REQ: API-918 - revoke every certificate of one companion's name (`name` is the full name);
    /// `dry_run` only says how many.
    Revoke { name: String, dry_run: bool },
}

/// What a [`DynamicDnsOp`] does.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DynamicDnsAction {
    /// Every entry with the state of its records.
    Status,
    /// Write the current address now, without waiting for the debounce; `dry_run` only computes it.
    Update {
        location: String,
        dry_run: bool,
    },
    /// Delete the published records of an entry that is off.
    Withdraw {
        location: String,
        dry_run: bool,
    },
    /// REQ: DSC-917 (T36.10f) - the same three for the published names. Sent to a primary only when every
    /// member's build knows them.
    NameStatus,
    NameUpdate {
        name: String,
        dry_run: bool,
    },
    NameWithdraw {
        name: String,
        dry_run: bool,
    },
}

impl DynamicDnsAction {
    /// Whether it only reads.
    #[must_use]
    pub const fn is_read(&self) -> bool {
        matches!(self, Self::Status | Self::NameStatus)
    }
    /// Whether it is about a published name (else a location's dynamic DNS).
    #[must_use]
    pub const fn is_public_name(&self) -> bool {
        matches!(
            self,
            Self::NameStatus | Self::NameUpdate { .. } | Self::NameWithdraw { .. }
        )
    }
}

/// REQ: OBS-014 — an acknowledge (`ack`) or unacknowledge of findings by ID.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnomalyAckWrite {
    /// Valid finding IDs ([`model::anomaly_id`]).
    pub ids: Vec<String>,
    pub note: Option<String>,
    pub ack: bool,
    /// Who (stored with each acknowledgement).
    pub by: String,
}

/// A device write (`PUT`/`DELETE /api/v1/clients/{name}`).
#[derive(Debug, Clone)]
pub struct ClientWrite {
    /// The name in the path: the device's current name, or the new device's name.
    pub name: String,
    /// The new definition; `None` deletes.
    pub input: Option<ClientInput>,
    pub dry_run: bool,
    /// `If-Match`: refuse unless the config version is still this.
    pub expect: Option<u64>,
    /// Who made the change (stored with the entry).
    pub by: String,
    /// REQ: OBS-024 — with `dry_run`: also replay the query log (`simulation`).
    pub simulate: Option<SimulateOpts>,
    /// REQ: DSC-925 (T44.0) - what kind of caller wrote it, kept with the device's name when the
    /// write changes the name: `admin_session`, `operator`, `agent`, `api_token` or `basic`
    /// ([`config_api::name_origin`]). `None` (an older entry node): `unknown`.
    pub origin: Option<String>,
    /// REQ: DSC-919, API-909 (review of T42.1) - the registry ID the path named, when it named a
    /// device by ID (`name` is then that device's name as the entry node saw it). The node that
    /// applies the write finds the device by this ID again, under its write lock, and answers 404
    /// when no device holds it there: a rename meanwhile never sends the write to another device.
    pub id: Option<String>,
    /// REQ: API-004 (T36.3) — caller's built-in role (`Role::Viewer` for custom roles).
    pub role: Option<auth::Role>,
    /// REQ: API-004 (T36.3; ADR-1049 point 6) — canonical role name of the caller so the primary
    /// enforces custom-role `clients:create` vs `clients:update` under `If-Match`.
    pub role_name: Option<String>,
}

/// REQ: DSC-919 (review of T42.1) - the registry ID a `/clients/{id}` write's path named, kept in
/// the request's extensions for [`ClientWrite::id`].
#[derive(Debug, Clone)]
pub(crate) struct PathDeviceId(pub(crate) String);

/// The `/api/v1` routes (REQ: API-001, API-003). Everything except sign-in, first-run setup,
/// and the OpenAPI document needs authentication; reads need `viewer`, user management
/// `admin`.
#[allow(clippy::needless_pass_by_value)] // shared by every route
pub fn router(backend: Shared, auth: Arc<auth::Auth>) -> Router {
    // REQ: AGT-006 (ADR-065) — MCP at /mcp, calling the REST routes with the caller's
    // credentials.
    let api = rest_router(Arc::clone(&backend), Arc::clone(&auth));
    let mcp = mcp::Mcp {
        api: api.clone(),
        sessions: Arc::new(mcp::Sessions::default()),
        auth: Arc::clone(&auth),
        on_behalf_of: None,
        forwarded_https: false,
        through_tunnel: false,
        relay_context: None,
    };
    // REQ: AGT-008 (T7.4) — RFC 9728 protected-resource metadata (public), for OAuth sign-in
    // from MCP clients.
    let well_known = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(resource_metadata),
        )
        .with_state(Arc::clone(&auth));
    let auth_for_gate = Arc::clone(&auth);
    let mcp_routes = Router::new()
        .route("/mcp", axum::routing::post(mcp::post).get(mcp::get))
        .with_state(mcp)
        .layer(axum::middleware::from_fn_with_state(
            auth,
            auth::routes::authenticate,
        ));
    // REQ: API-906 (T31.20 AC 6 & AC 7, ADR-1121 point 7) — 431 cookie-flood page, duplicate
    // session cookie refusal & clearing, Fetch Metadata gate, non-GET Origin check, and CORP
    // across `/api/v1`, `/mcp`, and UI.
    api.merge(mcp_routes)
        .merge(well_known)
        .layer(axum::middleware::from_fn_with_state(
            auth_for_gate,
            auth::routes::same_site_gate,
        ))
}

/// The answer of a backend without name grants.
fn no_name_grants<T: Send + 'static>() -> BoxFuture<Result<T, Problem>> {
    Box::pin(std::future::ready(Err(Problem::unavailable(
        "names that companions set aren't available on this node",
    ))))
}

/// RFC 9728 metadata for `/mcp`: the resource, its authorization server (the configured OIDC
/// provider), and the scopes agents may ask for. 404 when OAuth for MCP isn't configured.
async fn resource_metadata(State(auth): State<Arc<auth::Auth>>) -> Response {
    match auth.oidc().and_then(|o| o.resource_metadata()) {
        Some(v) => Json(v).into_response(),
        None => Problem::not_found("OAuth sign-in for MCP isn't configured on this node")
            .hint("Use an agent token, or set [auth.oidc] mcp_provider.")
            .into_response(),
    }
}

/// The `/api/v1` routes without MCP.
#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)] // the route table
fn rest_router(backend: Shared, auth: Arc<auth::Auth>) -> Router {
    use axum::middleware::{from_fn, from_fn_with_state};
    let data = Router::new()
        .route("/api/v1/system/info", get(system_info))
        .route(
            "/api/v1/system/notices/{id}/dismiss",
            axum::routing::post(system_notice_dismiss),
        )
        .route("/api/v1/system/health", get(system_health))
        .route("/api/v1/system/probes", get(system_probes))
        .route("/api/v1/system/network-dns", get(system_network_dns))
        .route("/api/v1/cluster", get(cluster))
        .route("/api/v1/cluster/compare", get(compare::cluster_compare))
        .route("/api/v1/stats/summary", get(stats_summary))
        .route("/api/v1/stats/timeseries", get(stats_timeseries))
        .route("/api/v1/stats/top", get(stats_top))
        .route("/api/v1/stats/latency", get(stats_latency))
        .route("/api/v1/stats/slo", get(stats_slo))
        .route(
            "/api/v1/stats/slo/attribution",
            get(attribution::slo_attribution),
        )
        .route("/api/v1/stats/heatmap", get(heatmap::stats_heatmap))
        .route("/api/v1/stats/flow", get(flow::stats_flow))
        .route(
            "/api/v1/stats/latency/heatmap",
            get(latency_heatmap::latency_heatmap),
        )
        .route(
            "/api/v1/stats/latency/exemplars",
            get(latency_heatmap::latency_exemplars),
        )
        .route("/api/v1/queries", get(queries))
        .route(
            "/api/v1/queries/match-preview",
            get(match_preview::match_preview),
        )
        .route("/api/v1/queries/stream", get(queries_stream))
        // REQ: OBS-907 (T58.4) - what several devices had blocked, side by side.
        .route(
            "/api/v1/queries/compare",
            get(queries_compare::queries_compare),
        )
        .route("/api/v1/explain", get(explain))
        .route("/api/v1/recursor/trace", get(recursor_api::trace))
        .route("/api/v1/dnssec/anchors", get(recursor_api::anchors))
        .route("/api/v1/lists", get(lists))
        .route("/api/v1/groups", get(groups))
        .route("/api/v1/services", get(services))
        .route("/api/v1/clients", get(clients))
        .route("/api/v1/analytics/anomalies", get(anomalies))
        .route("/api/v1/analytics/new-domains", get(new_domains))
        .route("/api/v1/analytics/vqlog", get(vqlog_query))
        .route("/api/v1/analytics/upstream-checks", get(upstream_checks))
        .route("/api/v1/analytics/shadow-lists", get(shadow_lists))
        .route("/api/v1/analytics/overblocking", get(overblocking))
        .route("/api/v1/dhcp/leases", get(dhcp_leases))
        .route("/api/v1/networks", get(networks))
        .route("/api/v1/upstream-presets", get(upstream_presets))
        .route("/api/v1/records", get(local_names))
        .route("/api/v1/zones", get(zones))
        .route("/api/v1/alerts", get(alerts_status))
        .route("/api/v1/discovery/status", get(discovery_status))
        .route("/api/v1/discovery/health", get(discovery_health))
        .route("/api/v1/forwards", get(forwards))
        .route("/api/v1/rules", get(rules))
        .route("/api/v1/config/entries", get(config_entries))
        .route("/api/v1/upstreams", get(upstreams))
        .with_state(Arc::clone(&backend))
        .merge(cache_api::read_routes(Arc::clone(&backend)))
        .merge(blocking_api::read_routes(Arc::clone(&backend)))
        .merge(plans::read_routes(Arc::clone(&auth)))
        // REQ: CLD-923 (T36.8a) - a device's keys, without their values.
        .merge(device_keys_api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: API-909 (T42.4) - a device's links (claimed values for operators, no secret for anyone).
        .merge(device_link::api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: OBS-024 — a simulation changes nothing: viewers may run one.
        .merge(simulate_api::routes(Arc::clone(&backend)))
        // REQ: API-016 (T23.8) — the admin-only checks of a router draft.
        .merge(routers_api::check_routes(Arc::clone(&backend)))
        // REQ: OBS-025 — what kind of device each address is.
        .merge(identify_api::routes(Arc::clone(&backend)))
        // REQ: FLT-017 — Kubernetes workloads and the watcher's status.
        .merge(kubernetes_api::routes(Arc::clone(&backend)))
        // REQ: DSC-902 (T31.2) — the CMDB's reads: viewers; no agent scope reaches them (T31.5).
        .merge(cmdb_api::read_routes(Arc::clone(&backend)))
        // REQ: CLU-014 — the running drill, reports, and the affinity view.
        .merge(drill_api::read_routes(Arc::clone(&backend)))
        .merge(rhythm_api::routes(Arc::clone(&backend)))
        .merge(policy_api::routes(Arc::clone(&backend)))
        // REQ: FLT-901, FLT-902 (T24.29) — the category catalog, what a selection costs, a group's
        // content and the picker's data.
        .merge(categories_api::read_routes(Arc::clone(&backend)))
        .merge(timeline::routes(Arc::clone(&backend)))
        // REQ: CLU-013 — the rollout in progress and the kept versions.
        .merge(rollout_api::read_routes(Arc::clone(&backend)))
        // REQ: API-016 (T23.8) — router integrations and their status.
        .merge(routers_api::read_routes(Arc::clone(&backend)))
        // REQ: DSC-913 (T36.10a) — the locations and the names each composes.
        .merge(locations_api::read_routes(Arc::clone(&backend)))
        // REQ: OPS-008, CLU-903 (T51.3) - the DHCP pools and reservations in effect (viewers; no agent).
        .merge(dhcp_config_api::read_routes(Arc::clone(&backend)))
        // REQ: OPS-008, OPS-905 (T51.3 stage 2) - DHCP runtime status and listen-only observations.
        .merge(dhcp_api::read_routes(Arc::clone(&backend)))
        // REQ: CLD-904 (T36.10b) - the DNS providers (the credential as a name, never a value).
        .merge(certificates_api::routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(dynamic_dns_api::routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(dns_providers_api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: API-906 (T31.20, ADR-1121) — registered companion pages (viewer+; never tokens).
        .merge(companions_api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: OBS-901 (T26.2, ADR-958) — the live network map: snapshot, stream, world, health.
        .merge(map_api::read_routes(Arc::clone(&backend)))
        // REQ: API-016 (T23.10) — OIDC providers and their status (admin-only, by the handler).
        .merge(oidc_providers_api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: FLT-004 (T24.28) — which lists add little, and the plan to turn them off.
        .merge(lists_overlap::read_routes(Arc::clone(&backend)))
        // REQ: API-016 (T23.11) — event sinks and the OTLP export (read: any signed-in role).
        .merge(sinks_api::read_routes(Arc::clone(&backend)))
        .merge(node_settings_api::read_routes(Arc::clone(&backend)))
        // REQ: API-902 (T27.13) — what is guarded and what is pending (no value, ever).
        .merge(guarded_api::read_routes(Arc::clone(&backend)))
        // REQ: API-910 (T43.6) — every member's build and update helper, and the rollout.
        .merge(updates_api::read_routes(Arc::clone(&backend)))
        // REQ: CLD-901, CLD-902 (T36.4, T36.5) — WrenDNS Cloud status read (MCP `cloud_status`).
        .merge(cloud_api::read_routes(Arc::clone(&backend)))
        .merge(cloud_sync_api::read_routes(Arc::clone(&backend)))
        // REQ: API-004 (T36.3) — built-in and custom RBAC roles read-only listing (`config:read`).
        .merge(auth::roles_api::read_routes(Arc::clone(&auth)))
        .route_layer(from_fn(auth::routes::require_viewer));
    // REQ: AGT-901 (T59.3; design §8.1, §10.1) — read-only in-process router for assistant
    // read tools: carries only viewer read routes + GET /annotations + GET /observations/snapshot,
    // never any write, plan, secret, guarded, or assistant route.
    let assistant_reads = data
        .clone()
        .merge(annotations_api::read_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(
            observations_api::routes(Arc::clone(&backend))
                .route_layer(from_fn(auth::routes::require_operator)),
        )
        .layer(from_fn_with_state(
            Arc::clone(&auth),
            auth::routes::authenticate,
        ));
    // REQ: AGT-902 (T59.4; ADR-1149 decision 3; design §8.4-8.5) — dedicated in-process router
    // carrying ONLY the 12 allowlisted proposal routes for dry runs and approved replays.
    let assistant_proposals = Router::new()
        .route(
            "/api/v1/rules/{id}",
            axum::routing::put(config_api::put_rule).delete(config_api::delete_rule),
        )
        .route(
            "/api/v1/exclusions/default",
            axum::routing::put(config_api::put_exclusions),
        )
        .route(
            "/api/v1/clients/{id}",
            axum::routing::put(config_api::put_client),
        )
        .route(
            "/api/v1/records/{name}",
            axum::routing::put(config_api::put_records).delete(config_api::delete_records),
        )
        .route(
            "/api/v1/forwards/{domain}",
            axum::routing::put(config_api::put_forward).delete(config_api::delete_forward),
        )
        .route(
            "/api/v1/upstream-groups/{name}",
            axum::routing::put(config_api::put_upstream_group),
        )
        .route(
            "/api/v1/lists/{name}",
            axum::routing::put(config_api::put_list),
        )
        .route(
            "/api/v1/groups/{name}",
            axum::routing::put(config_api::put_group),
        )
        .with_state((Arc::clone(&backend), Arc::clone(&auth)))
        .merge(cache_api::flush_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .route_layer(from_fn(auth::routes::require_operator))
        .layer(from_fn_with_state(
            Arc::clone(&auth),
            auth::routes::authenticate,
        ));
    let protected =
        data.merge(auth::routes::self_service(Arc::clone(&auth)))
            .merge(hosted_api::self_service_routes(Arc::clone(&auth)))
            // REQ: API-002, API-010 — configuration changes need operator (or a `write` token).
            .merge(
                config_api::routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DNS-006, OPS-011, OPS-012, DNS-011, FLT-004, CLU-014 (T27.2, T27.11, ADR-1006) — the
            // per-node sections and the small settings: operators at least (the plans refuse the rest).
            .merge(
                config_api::node_settings_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: FLT-004 — "update lists now" needs operator (agents: config:write:lists).
            .merge(
                lists_api::routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: FLT-901 (T24.29) — a group's content: operators (agents plan, an operator approves).
            .merge(
                categories_api::write_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DSC-919 (T31.10a) - the CMDB companion's display hint: operators (agents:
            // cmdb:writeback).
            .merge(
                cmdb_hint_api::routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DSC-926 (T31.15, ADR-1118 note (d)) — companion alert intake checks
            // `companion:cmdb` + `cmdb:alert` directly inside the handler (no require_operator).
            .merge(companion_alerts_api::routes(
                Arc::clone(&backend),
                Arc::clone(&auth),
            ))
            // REQ: DSC-926 (T31.15) — admin-only button to close all open companion alerts.
            .merge(
                companion_alerts_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: CLD-923 (T36.8a) - the keys of roaming devices: an admin (agents: a plan).
            .merge(device_keys_api::write_routes(
                Arc::clone(&backend),
                Arc::clone(&auth),
            ))
            // REQ: API-909 (T42.4) - making, confirming and ending device links: admin sessions only (never
            // agents, never another token); the handlers refuse those again.
            .merge(
                device_link::api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: DSC-903 (T31.2) — link, unlink, merge and split: operators (no agent scope, T31.5).
            .merge(
                cmdb_api::write_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DSC-918 (T31.9b, ADR-1118) — the observation feed: operators (agents: `cmdb:observe`,
            // in no default or wildcard grant).
            .merge(
                observations_api::routes(Arc::clone(&backend))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DSC-918 (T31.9c, ADR-1118 point 10) — the CMDB export for the companion's import:
            // an admin, or a token holding `ops:cmdb_export` (checked in the handler).
            .merge(
                cmdb_api::export_routes(Arc::clone(&backend))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DSC-004 (T25.6, ADR-1002) — the SNMP test sends packets to a device: admin (agents:
            // ops:discovery_test).
            .merge(
                discovery_api::routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: FLT-004 (T24.28) — turning the lists a prune plan names off needs operator, and a
            // person: agent tokens only read the plan.
            .merge(
                lists_overlap::write_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: DNS-006 (T6.13) — flushing the cache needs operator (agents: ops:cache).
            .merge(
                cache_api::flush_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: AGT-007 (T7.1) — operators approve or reject agents' plans.
            .merge(
                plans::decide_routes(Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: OBS-014 — acknowledging anomalies needs operator (agents: ops:anomalies).
            .merge(
                anomaly_api::routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: OBS-033 — change markers: viewers read, operators add notes (agents:
            // ops:annotate).
            .merge(annotations_api::routes(
                Arc::clone(&backend),
                Arc::clone(&auth),
            ))
            // REQ: API-908 (T42.5) - the keys of the API certificate: admin only, changes with a session.
            .merge(
                device_link::keys::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: FLT-009 (T7.1) — pausing blocking needs operator (agents: ops:pause).
            .merge(
                blocking_api::write_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: CLU-013 — the rollout settings decide what every node serves: admin (agents:
            // cluster:admin).
            .merge(
                config_api::rollout_settings_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: CLU-013 — promoting, aborting, pinning, and unpinning change what every node
            // serves: admin (agents: cluster:admin).
            .merge(
                rollout_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: CLU-001 (ADR-155) — removing a node changes who is in the cluster: admin (agents:
            // cluster:admin).
            .merge(
                cluster_nodes_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: OPS-010 — maintenance needs operator (agents: ops:maintenance).
            .merge(
                maintenance_api::routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            // REQ: CLU-014 — drills need operator (agents: ops:drill).
            .merge(
                drill_api::write_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            .merge(
                auth::routes::admin(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: API-004 (T36.3) — custom RBAC role CRUD: admin-only, LAN-only, never agents.
            .merge(
                auth::roles_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: OPS-004 — "Check now" for updates is an admin action.
            .merge(
                Router::new()
                    .route(
                        "/api/v1/system/update-check",
                        axum::routing::post(update_check),
                    )
                    .with_state(Arc::clone(&backend))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: CLU-005 — promotion is an admin action (ADR-051).
            .merge(
                config_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: OPS-011 (ADR-156) — a support package reads logs and state: admin, no agent scope.
            .merge(
                support_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API's settings: operators read
            // the status (agents: config:read), admins change it (never agents: the token is a
            // credential).
            .merge(
                pihole_api::read_routes(Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            .merge(
                pihole_api::admin_routes(Arc::clone(&auth)).route_layer(from_fn_with_state(
                    (Arc::clone(&backend), Arc::clone(&auth)),
                    auth::routes::require_admin_guarded,
                )),
            )
            // REQ: API-007 (T24.18, ADR-940) — importing a Pi-hole export: admins only, never agents.
            .merge(
                pihole_import_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: API-902 (T27.13, ADR-956) — guarded changes: admin sessions only (never agents,
            // never another token); the handlers refuse those again.
            .merge(
                guarded_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: OPS-905, OPS-008 (T51.3 stage 3) — active DHCP Check now probe (admin session only)
            // and lease release (admin only; never agent tokens).
            .merge(
                dhcp_actions_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: DSC-001, OPS-014, API-901 (T50.1, T50.2; ADR-1135) — encrypted UniFi device
            // configuration backups (admin only, never agents, diff-only, never restored).
            .merge(
                device_backups_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: API-910 (T43.6, ADR-1124 points 18 and 19) — the update plan: operators (agents:
            // config:read); start, Retry, Continue and Cancel: admin sessions only, with the proof made
            // at the click (never agents, never another token); the handlers refuse those again.
            .merge(
                updates_api::plan_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn(auth::routes::require_operator)),
            )
            .merge(
                updates_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: CLD-901, CLD-902 (T36.5, ADR-1048 point 5) — guarded admin-only WrenDNS Cloud
            // actions (Link, Unlink, Make a new cloud key, MoveSlugConfirm, Retry, `[cloud]` settings);
            // LAN interactive admin session only, never for agents (`403 agent_not_allowed`).
            .merge(
                cloud_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .merge(cloud_sync_api::admin_routes(
                        Arc::clone(&backend),
                        Arc::clone(&auth),
                    ))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            // REQ: API-004, API-016, CLD-902 (T36.6) — hosted OIDC subject approvals, node factors,
            // `max_role` cap, and CT-alert acknowledgement (LAN admin session only; never for agents).
            .merge(
                hosted_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: OBS-902 (T26.4, ADR-959) - the GeoIP database's "Update now" and "Delete": admin
            // sessions only, no agent scope (a node downloading from the internet is an admin's call).
            .merge(
                map_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: API-015 (ADR-903 §4) — stored secrets: operators read metadata, admins set and
            // clear values (never agents); each route checks its own role.
            .merge(secrets_api::routes(Arc::clone(&backend), Arc::clone(&auth)))
            // REQ: AGT-904, API-913 (T59.2, ADR-1149) — the assistant: signed-in sessions only,
            // each route checks its own role.
            .merge(assistant_api::routes(
                Arc::clone(&backend),
                Arc::clone(&auth),
                assistant_reads,
                assistant_proposals,
            ))
            // REQ: API-906 (T31.20, ADR-1121) — companion discovery, non-weakening edits, and
            // removal (admin sessions only, never agent tokens).
            .merge(
                companions_api::admin_routes(Arc::clone(&backend), Arc::clone(&auth)).route_layer(
                    from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    ),
                ),
            )
            // REQ: API-917 (ADR-1237) — the names that companions set: an administrator's session at
            // home only; and the key of a paired companion, by its own token.
            .merge(
                name_grants::routes::admin_routes(Arc::clone(&backend), Arc::clone(&auth))
                    .route_layer(from_fn_with_state(
                        (Arc::clone(&backend), Arc::clone(&auth)),
                        auth::routes::require_admin_guarded,
                    )),
            )
            .merge(name_grants::routes::paired_route(
                Arc::clone(&backend),
                Arc::clone(&auth),
            ))
            .layer(from_fn_with_state(
                Arc::clone(&auth),
                auth::routes::authenticate,
            ));
    let backend_for_ui = (Arc::clone(&backend), Arc::clone(&auth));
    Router::new()
        .route("/api/v1/openapi.json", get(openapi_json))
        // REQ: CLU-003 (ADR-049) — authenticated by its HMAC signature, not a session.
        .route(
            "/api/v1/hooks/git",
            axum::routing::post(git_hook).with_state(Arc::clone(&backend)),
        )
        // REQ: API-005 (T24.10, ADR-961) — Pi-hole's own paths, authenticated by the token (or a
        // session made with it) and answering 404 while the setting is off.
        .merge(pihole_api::compat_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: API-902 (ADR-956 §3) — the confirm route of a guarded change: a session of the same
        // admin, or the single-use token on the new address (no session exists there).
        .merge(
            guarded_api::confirm_routes(Arc::clone(&backend), Arc::clone(&auth)).layer(
                axum::middleware::from_fn_with_state(
                    Arc::clone(&auth),
                    auth::routes::authenticate_confirm,
                ),
            ),
        )
        .merge(hosted_api::public_routes(Arc::clone(&auth)))
        // REQ: API-907, API-909 (T42.4) - a linked computer's own routes, behind their own gate.
        .merge(device_link::api::own_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        // REQ: API-917 (ADR-1237) - a companion's own calls, each checked by its signature on the primary; and
        // the removal of a grant, which is the companion's or an administrator's.
        .merge(name_grants::discovery::route(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(name_grants::routes::companion_routes(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(name_grants::routes::removal_route(
            Arc::clone(&backend),
            Arc::clone(&auth),
        ))
        .merge(auth::routes::public(auth, Arc::clone(&backend)))
        .merge(protected)
        .fallback_service(axum::handler::Handler::with_state(fallback, backend_for_ui))
}

/// `/api/*` misses are problem+json; everything else is the web UI (REQ: API-005).
async fn fallback(
    State((backend, auth)): State<(Shared, Arc<auth::Auth>)>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    if uri.path() == "/api" || uri.path().starts_with("/api/") {
        not_found(&uri).into_response()
    } else {
        let origins = backend.companion_origins();
        let shells = if origins.is_empty() {
            Vec::new()
        } else {
            let https = auth::routes::is_https(&auth, &ext, &headers);
            let relayed = auth::is_relayed(&ext);
            let has_fwd = auth::routes::has_forwarding_headers(&headers);
            let host = headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            backend.companion_shell_origins_for_csp(host, https, relayed, has_fwd)
        };
        ui::serve_with_companions_and_shells(&method, &uri, &headers, &origins, &shells)
    }
}
/// The OpenAPI 3.1 document for every route above.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "WrenDNS API",
        description = "Read and control a WrenDNS resolver. JSON is camelCase; field names \
            carry units (`totalMs`, `ttlSeconds`). Errors are RFC 9457 problem+json with a stable \
            `code` and a `hint`. Time parameters take RFC 3339 or a relative offset (`-24h`). \
            Collections page with `cursor`/`limit` (and `order=asc`/`after` for forward polling \
            of `/api/v1/queries`). Port 8053 is only the default (`[api] listen`); nodes published \
            on HTTPS port 443 (directly or behind a reverse proxy or Ingress) are reached on 443 \
            without `:8053`. Analytics calls take `scope` (`cluster` or `node:local`; both mean \
            this node until clustering is available).",
        license(name = "AGPL-3.0-or-later", identifier = "AGPL-3.0-or-later")
    ),
    paths(
        system_info, system_notice_dismiss, system_health, system_probes, system_network_dns, cloud_api::cloud_status, cloud_api::cloud_hosted_devices, cloud_api::cloud_certificates, cloud_api::cloud_ct_watch, cloud_api::cloud_ct_watch_ack, cloud_sync_api::cloud_sync_status, cloud_sync_api::cloud_sync_preview, cloud_sync_api::cloud_sync_update, cloud_sync_api::cloud_sync_send, cloud_api::cloud_link_start, cloud_api::cloud_link_poll, cloud_api::cloud_unlink, cloud_api::cloud_new_key, cloud_api::cloud_move_slug, cloud_api::cloud_retry, cloud_api::cloud_update_settings, hosted_api::hosted_verify, hosted_api::self_totp_setup, hosted_api::self_totp_enable, hosted_api::self_passkey_begin, hosted_api::self_passkey_finish, hosted_api::get_hosted_state, hosted_api::approve_pending, hosted_api::reject_pending, hosted_api::upsert_subject, hosted_api::delete_subject, hosted_api::admin_subject_totp_setup, hosted_api::admin_subject_totp_enable, hosted_api::admin_subject_totp_disable, hosted_api::admin_subject_passkey_begin, hosted_api::admin_subject_passkey_finish, hosted_api::admin_subject_passkey_delete, hosted_api::update_hosted_settings, hosted_api::ack_ct_alert, map_api::get_map, map_api::map_stream, map_api::get_world, map_api::get_geoip, map_api::update_geoip, map_api::delete_geoip, map_api::check_geoip, map_api::upload_geoip, map_api::get_health, map_api::get_settings, maintenance_api::start, maintenance_api::end, drill_api::start, drill_api::end, drill_api::active, drill_api::list, drill_api::report, drill_api::affinity, upstream_checks, shadow_lists, overblocking, update_check, updates_api::update_status, updates_api::update_plan, updates_api::update_start, updates_api::update_cancel, updates_api::update_retry, updates_api::update_skip, updates_api::update_proof_oidc, updates_api::update_proof_code, plans::list, plans::approve, plans::reject, cluster, compare::cluster_compare, rhythm_api::client_rhythm, policy_api::client_policy, categories_api::categories, categories_api::categories_budget, categories_api::get_group_content, categories_api::put_group_content, categories_api::put_group_sources, categories_api::profile_devices, timeline::client_timeline, config_api::cluster_promote, config_api::backup_download, config_api::backup_create, secrets_api::list_secrets, secrets_api::get_secret, secrets_api::put_secret, secrets_api::delete_secret, assistant_api::get_settings, assistant_api::put_settings, assistant_api::get_usage, assistant_api::list_conversations, assistant_api::create_conversation, assistant_api::get_conversation, assistant_api::delete_conversation, assistant_api::send_message, assistant_api::send_answer, assistant_api::get_sent, assistant_api::approve_proposal, assistant_api::reject_proposal, pihole_api::get_status, pihole_api::put_settings, pihole_api::issue_token, pihole_api::revoke_token, pihole_api::v6_login, pihole_api::v6_session, pihole_api::v6_logout, pihole_api::v6_summary, pihole_api::v6_top_domains, pihole_api::v6_top_clients, pihole_api::v6_upstreams, pihole_api::v6_version, pihole_api::v6_blocking, pihole_api::v6_set_blocking, pihole_api::v5, support_api::make, support_api::map, git_hook, stats_summary, stats_timeseries, stats_top, stats_latency, stats_slo, attribution::slo_attribution, heatmap::stats_heatmap, flow::stats_flow, latency_heatmap::latency_heatmap, latency_heatmap::latency_exemplars, queries, match_preview::match_preview, queries_compare::queries_compare,
        queries_stream,
        explain, lists, groups, services, clients, upstreams,
        auth::routes::status, auth::routes::setup, auth::routes::login, auth::routes::logout,
        auth::routes::get_me, auth::routes::change_password, auth::routes::totp_setup,
        auth::routes::totp_enable, auth::routes::totp_disable, auth::routes::list_tokens,
        auth::routes::create_token, auth::routes::delete_token, auth::routes::open_display, auth::routes::list_displays, auth::routes::create_display, auth::routes::revoke_display, auth::routes::list_users,
        auth::routes::create_user, auth::routes::update_user, auth::routes::delete_user,
        auth::routes::user_tokens, auth::routes::revoke_user_token,
        auth::routes::audit_log, auth::routes::audit_verify, auth::routes::oidc_start,
        auth::routes::oidc_callback, config_api::get_client, config_api::put_client, config_api::delete_client,
        cmdb_hint_api::put_cmdb_hint,
        companion_alerts_api::post_companion_alert,
        companion_alerts_api::close_all_companion_alerts,
        device_keys_api::list_device_keys, device_keys_api::create_device_key,
        device_keys_api::rotate_device_key, device_keys_api::revoke_device_key,
        device_link::api::list_device_links, device_link::api::create_device_link, device_link::api::patch_device_answers,
        device_link::api::patch_device_link, device_link::api::confirm_device_link, device_link::api::remove_device_link,
        device_link::api::revoke_device_link, device_link::api::clear_device_link_installs, device_link::api::settle_device_link_conflict,
        device_link::api::exchange_link_code, device_link::api::read_self, device_link::blocked::read_self_blocked, device_link::api::unlink_self, device_link::api::report_self, device_link::api::read_device_link_report, device_link::keys::get_api_key, device_link::keys::make_next_api_key, device_link::keys::cancel_next_api_key, device_link::keys::announce_api_keys, device_link::keys::dismiss_api_key_warning,
        local_names, zones, alerts_status, config_api::put_zone, config_api::delete_zone, locations_api::list_locations, locations_api::get_location, config_api::put_location, config_api::delete_location, dynamic_dns_api::list_dynamic_dns, dynamic_dns_api::update_dynamic_dns, dynamic_dns_api::withdraw_dynamic_dns, config_api::put_dynamic_dns, config_api::delete_dynamic_dns, certificates_api::list_certificates, certificates_api::renew_certificate, certificates_api::clear_certificate_count, certificates_api::revoke_companion_certificate, config_api::put_certificate, config_api::delete_certificate, dynamic_dns_api::list_public_names, dynamic_dns_api::update_public_name, dynamic_dns_api::withdraw_public_name, config_api::put_public_name, config_api::delete_public_name, dns_providers_api::list_dns_providers, dns_providers_api::get_dns_provider, config_api::put_dns_provider, config_api::delete_dns_provider, dhcp_config_api::list_dhcp_pools, dhcp_config_api::get_dhcp_pool, dhcp_config_api::list_dhcp_reservations, dhcp_config_api::get_dhcp_reservation, dhcp_api::dhcp_status, dhcp_api::dhcp_observations, dhcp_api::dhcp_cluster, dhcp_actions_api::dhcp_check_now, dhcp_actions_api::dhcp_v6_check_now, dhcp_actions_api::dhcp_release_lease, device_backups_api::list_router_config_backups, device_backups_api::diff_router_config_backups, device_backups_api::snapshot_router_config_backup, device_backups_api::delete_router_config_backups, config_api::put_dhcp_pool, config_api::delete_dhcp_pool, config_api::put_dhcp_reservation, config_api::delete_dhcp_reservation, dns_providers_api::test_dns_provider, dns_providers_api::dns_provider_records, dns_providers_api::adopt_dns_provider_record, dns_providers_api::release_dns_provider_record, dns_providers_api::verify_dns_provider, config_api::put_alert_destination,
        config_api::put_slo_settings, config_api::delete_slo_settings, config_api::put_probe_settings, config_api::delete_probe_settings,
        config_api::put_upstream_check_settings, config_api::delete_upstream_check_settings, config_api::put_edns_settings, config_api::delete_edns_settings, config_api::put_anomaly_settings, config_api::delete_anomaly_settings,
        config_api::put_qlog_settings, config_api::delete_qlog_settings, config_api::put_metrics_settings, config_api::delete_metrics_settings, config_api::put_dnstap_settings, config_api::delete_dnstap_settings,
        config_api::delete_alert_destination, config_api::put_alert_rule, config_api::delete_alert_rule, config_api::test_alert_destination, config_api::check_upstream, config_api::check_list, config_api::put_schedule, config_api::delete_schedule, config_api::put_anomaly_mute, config_api::delete_anomaly_mute, config_api::put_ratelimit, config_api::delete_ratelimit, config_api::put_exclusions, config_api::delete_exclusions, config_api::put_simulate_settings, config_api::delete_simulate_settings, config_api::put_map_settings, config_api::delete_map_settings, config_api::put_special, config_api::delete_special, config_api::put_local, config_api::delete_local, config_api::put_clients_settings, config_api::delete_clients_settings, config_api::put_discovery_settings, config_api::delete_discovery_settings, config_api::put_cmdb_settings, config_api::delete_cmdb_settings, config_api::put_cmdb_feed_settings, config_api::delete_cmdb_feed_settings, config_api::put_identify_settings, config_api::delete_identify_settings, cmdb_api::cmdb_status, cmdb_api::cmdb_cis, cmdb_api::cmdb_ci, cmdb_api::cmdb_proposals, cmdb_api::cmdb_link, cmdb_api::cmdb_unlink, cmdb_api::cmdb_merge, cmdb_api::cmdb_split, cmdb_api::cmdb_export, observations_api::observations, observations_api::observations_snapshot, observations_api::observations_live, observations_api::observations_status, discovery_status, discovery_health, discovery_api::snmp_test, config_api::put_rollout_settings, config_api::delete_rollout_settings, rollout_api::rollout_status, rollout_api::cluster_versions, rollout_api::rollout_promote, rollout_api::rollout_abort, rollout_api::pin_version, rollout_api::unpin_cluster, cluster_nodes_api::remove_node, simulate_api::simulate, identify_api::identities, identify_api::identity, kubernetes_api::workloads, kubernetes_api::status, config_api::put_kubernetes_map, config_api::delete_kubernetes_map, forwards, rules, anomalies, annotations_api::list_annotations, annotations_api::add_note, anomaly_api::acknowledge, anomaly_api::unacknowledge, new_domains, vqlog_query, dhcp_leases, networks, cache_api::stats, recursor_api::trace, recursor_api::anchors, cache_api::lookup, cache_api::entries, cache_api::flush, lists_api::refresh_lists, blocking_api::state, blocking_api::pause, blocking_api::resume, config_entries, upstream_presets, pihole_import_api::preview, pihole_import_api::apply, pihole_import_api::discard, pihole_import_api::preview_unbound, pihole_import_api::apply_unbound, pihole_import_api::discard_unbound, config_api::put_upstream, config_api::delete_upstream, config_api::put_upstream_group, config_api::delete_upstream_group, config_api::put_list, config_api::delete_list, config_api::put_group, config_api::delete_group, config_api::put_records, config_api::delete_records, config_api::put_rule, config_api::delete_rule, config_api::put_router, config_api::delete_router, routers_api::list_routers, routers_api::check_router, routers_api::check_router_certificate, oidc_providers_api::list_oidc_providers, config_api::put_oidc_provider, config_api::delete_oidc_provider, guarded_api::guarded_status, guarded_api::guarded_node_api, guarded_api::guarded_preview, guarded_api::guarded_apply, guarded_api::guarded_confirm, guarded_api::guarded_pending, guarded_api::guarded_cancel, guarded_api::guarded_confirm_relay, sinks_api::list_sinks, sinks_api::get_otlp, node_settings_api::get_node_settings, node_settings_api::get_this_node_settings, config_api::put_cache_settings, config_api::delete_cache_settings, config_api::put_support_settings, config_api::delete_support_settings, config_api::put_updates_settings, config_api::delete_updates_settings, config_api::put_dnssec_settings, config_api::delete_dnssec_settings, config_api::put_filter_settings, config_api::delete_filter_settings, config_api::put_drill_settings, config_api::delete_drill_settings, config_api::put_access_settings, config_api::delete_access_settings, config_api::put_sink, config_api::delete_sink, config_api::put_otlp, config_api::delete_otlp, lists_overlap::overlap, lists_overlap::prune_plan, lists_overlap::prune,
        config_api::put_forward, config_api::delete_forward,
        companions_api::list_companions, companions_api::companion_origins_status,
        companions_api::discover_companion,
        companions_api::patch_companion, companions_api::delete_companion,
        companions_api::issue_companion_token, companions_api::rotate_companion_keys,
        companions_api::issue_companion_ticket, companions_api::issue_companion_pass,
        companions_api::delete_companion_pass, companions_api::step_up_companion_pass,
        companions_api::companion_self,
        companions_api::companion_self_keys, companions_api::companion_self_ended_sessions,
        companions_api::companion_self_introspect, companions_api::companion_self_rotated_token,
        companions_api::companion_self_entitlement,
        companions_api::companion_self_node_facts,
        companions_api::admin_companion_node_facts,
        companions_api::companion_self_edge_facts,
        companions_api::admin_companion_edge_facts,
        companions_api::admin_router_port_forwards,
        companions_api::companion_self_blocks,
        companions_api::put_companion_self_block,
        companions_api::delete_companion_self_block,
        companions_api::admin_list_companion_blocks,
        companions_api::admin_delete_companion_block,
        companions_api::admin_delete_all_companion_blocks,
        name_grants::routes::ask_for_names, name_grants::routes::reveal_nonce,
        name_grants::routes::request_result, name_grants::routes::put_own_records,
        name_grants::routes::sign_off, name_grants::routes::new_name_key,
        name_grants::routes::read_devices, name_grants::routes::read_home_assistant,
        name_grants::discovery::find_wrendns,
        name_grants::routes::list_name_grants, name_grants::routes::open_name_window,
        name_grants::routes::close_name_window, name_grants::routes::clear_name_requests,
        name_grants::routes::match_name_code, name_grants::routes::approve_name_grant,
        name_grants::routes::refuse_name_request, name_grants::routes::patch_name_grant,
        name_grants::routes::decide_name_address, name_grants::routes::confirm_restored_grants,
        name_grants::routes::put_companion_certificate, name_grants::routes::get_companion_certificate,
        name_grants::routes::drop_companion_certificate, name_grants::routes::decide_companion_certificate,
        name_grants::routes::remove_name_grant, name_grants::routes::companion_self_name_key,
        auth::roles_api::list_roles, auth::roles_api::get_role,
        auth::roles_api::create_role, auth::roles_api::update_role,
        auth::roles_api::delete_role
    ),
    components(schemas(
        guarded::GuardedStatus, guarded::GuardedNodeApi, guarded::GuardedNodeStatus, guarded::GuardedSetting, guarded::GuardedPending, guarded::GuardedOutcome, guarded::Supervisor, guarded::GuardedPreviewRequest, guarded::GuardedPreview, guarded::GuardedCheck, guarded::GuardedApplyRequest, guarded::GuardedApplied, guarded::GuardedConfirmRequest, guarded::GuardedRelayRequest, guarded::GuardedResult, guarded::GuardedPendingView, guarded::GuardedProbeLine, guarded::GuardedListenerLine, guarded::ListenValue, guarded::ListenEntry, guarded::ListenTls,
        cloud_api::CloudStatus, cloud_api::CloudPlatformStatus, cloud_api::CloudPlatformEntitlement, cloud_api::CloudPendingMoveSlug, cloud_api::CloudHostedCertificate, cloud_api::CloudHostedDevices, cloud_api::CloudCertificates, cloud_api::CloudCtWatch, cloud_sync_api::CloudSyncStatus, cloud_sync_api::CloudSyncList, cloud_sync_api::CloudSyncOmitted, cloud_sync_api::CloudSyncPreviewRequest, cloud_sync_api::CloudSyncPreview, cloud_sync_api::CloudSyncEntry, cloud_sync_api::CloudSyncPreviewList, cloud_sync_api::CloudSyncDevice, cloud_sync_api::CloudSyncRequest, cloud_sync_api::CloudSyncSendRequest, cloud_sync_api::CloudSyncProgress, cloud_sync_api::CloudSyncVersion, cloud_api::CloudCtCertificate, cloud_api::CloudCtWatchAckRequest, cloud_api::CloudCertificate, cloud_api::CloudHostedDevice, cloud_api::CloudRemovalStatus, cloud_api::CloudNodeNameStatus, cloud_api::CloudMemberStatus, cloud_api::CloudLinkStartRequest, cloud_api::CloudLinkMemberPreview, cloud_api::CloudLinkStartResponse, cloud_api::CloudLinkPollResponse, cloud_api::CloudActionRequest, cloud_api::CloudUnlinkResponse, cloud_api::CloudNewKeyResponse, cloud_api::CloudMoveSlugRequestBody, cloud_api::CloudMoveSlugResponse, cloud_api::CloudRetryResponse, cloud_api::CloudSettingsRequest, cloud_api::CloudSettingsResponse,
        map::MapSnapshot, map::MapNode, map::MapEdge, map::MapHealth, map::MapNodeKind, map::MapReason, map::MapRecent, map::MapCounts, map::MapWorld, model::GeoipStatus, model::GeoipEditionStatus, map::WorldRegion, map::WorldCity, map::WorldOwner, map::WorldMarker, map::WorldUnlocated, map::NetworkHealth, map::HealthProblem, map::HealthFlow,
        dhcp_config_api::DhcpPoolBody, dhcp_config_api::DhcpPoolEntry, dhcp_config_api::DhcpPoolList, dhcp_config_api::DhcpReservationBody, dhcp_config_api::DhcpReservationEntry, dhcp_config_api::DhcpReservationList, dhcp_api::DhcpWaitInfo, dhcp_api::DhcpServerSeenInfo, dhcp_api::DhcpPoolStatusInfo, dhcp_api::DhcpStatusResponse, dhcp_api::DhcpV6Status, dhcp_api::DhcpV6Link, dhcp_api::DhcpV6Server, dhcp_api::DhcpConflictInfo, dhcp_api::DhcpClaimInfo, dhcp_api::DhcpWouldHaveDoneInfo, dhcp_api::DhcpRouterOverlapInfo, dhcp_api::DhcpObservationsResponse, dhcp_actions_api::DhcpCheckResponse, dhcp_actions_api::DhcpV6CheckResponse, dhcp_actions_api::DhcpReleaseResponse, device_backups_api::DeviceBackupDiffLine, device_backups_api::DeviceBackupVersionInfo, device_backups_api::DeviceBackupDeviceSummary, device_backups_api::DeviceBackupListResponse, device_backups_api::DeviceBackupDiffResponse, device_backups_api::DeviceBackupSnapshotResponse, device_backups_api::DeviceBackupDeleteResponse, model::NetworkDhcpPool, model::DnsProviderEntry, model::DnsProviderList, model::DnsProviderScope, model::DnsProviderTestResult, model::DnsProviderRecord, model::DnsProviderRecords, model::DnsProviderAdoptRequest, model::DnsProviderAdopted, model::DnsProviderReleased, model::DnsProviderDelegation, model::DnsProviderDelegationRecord, model::DnsProviderVerifyResult, model::LocationInput, model::LocationInfo, model::LocationList, model::LocationDevice, model::LocationNetworkInfo, model::LocationCollision, model::RouterEntry, model::RouterCredential, model::RouterStatus, model::RouterList, model::RouterCheck, model::RouterCertificate, model::OidcProviderEntry, model::OidcRoleRuleInfo, model::OidcProviderList, model::SinkEntry, model::SinkList, model::OtlpEntry, model::OtlpHeader, model::OtlpCa,
        Problem, problem::Code, UnboundFiles, UnboundFile, SystemInfo, MaskedClients, ClusterInfo, ClusterPeer, ClusterView, ClusterNode, ClusterEvent, ClusterCheck, ClusterConflict, ClusterFailover, ClusterSource, ClusterGitCredential, HostReport, HostInfo, HostPoint, model::RuleInput, model::RuleInfo, match_preview::MatchPreview, match_preview::MatchedName, model::CacheNodeStats, model::RecursorTrace, model::TrustAnchorKey, model::TrustAnchorStatus, model::RecursorTraceStep, model::CacheEntry, model::CacheLookup, model::CacheFlushRequest, model::CacheFlushNode, model::CacheFlushResult, model::ListsRefreshRequest, model::ListsRefreshResult, model::ListRefreshSkip, model::ListCover, model::ListOverlapRow, model::ListPruneCandidate, model::ListPruneKept, model::ListPrunePlan, model::ListsPruneRequest, model::ListsPruneResult, model::CacheSettings, model::CacheWarmStart, model::CachePoint, model::CacheSizing, model::CacheSizingStep, model::CacheMakeup, model::CacheTopEntry, model::CacheNodeEntries, model::BlockingRequest, model::BlockingNode, model::PauseInfo, model::ConfigEntry, model::CredentialIssue, plans::Plan, model::ServiceInfo, PromoteRequest, model::PromotePlan, config_api::BackupRequest, Summary, TimeBucket, TopItem, model::ClientStatusCounts, LatencyRow, QueryPage, QueryRow, model::QueryLocation, model::QueryOrder,
        TailDropped, model::UpdateHelperStatus, model::UpdateHelperSwitches, model::UpdateHelperJob, updates_api::Secret, updates_api::UpdateStartRequest, updates_api::UpdateProofRequest, updates_api::UpdateTargetInfo, updates_api::UpdateNodeInfo, updates_api::UpdateStepInfo, updates_api::UpdateRolloutInfo, updates_api::UpdateOverview, updates_api::UpdatePlanStep, updates_api::UpdatePlanSkip, updates_api::UpdatePlan, updates_api::UpdateOidcBeginRequest, updates_api::UpdateOidcBegun, updates_api::UpdateCodeRequest,
        ScanStats, Explanation, ExplainClient, ExplainBlock, ExplainFilter, ExplainRule,
        ExplainLine, ExplainRoute, ListInfo, GroupInfo, ClientInfo, ClientInput, ClientChange, LocalName, RecordInput, RecordsInput, ForwardInfo, ForwardInput, ZoneInput, ZoneRecordInput, ConfigChange, AnomalyFinding, model::AnomalyAckInfo, model::AnomalyAckRequest, model::AnomalyAckResult, model::Annotation, model::AnnotationPage, model::NoteRequest, model::Health, model::HealthReason, model::NodeMaintenance, model::MaintenanceRequest, model::MaintenanceResult, model::DrillAll, model::DrillTargets, model::DrillRequest, model::DrillMode, model::DrillCheck, model::DrillTargetDevice, model::DrillStart, model::ActiveDrill, model::DrillDevice, model::DrillNodeCount, model::DrillSummary, model::DrillReport, model::DrillPage, model::AffinityNode, model::AffinityRow, model::AffinityPage, model::GuardReadings, model::ClusterPin, model::ClusterRollout, model::RolloutFailure, model::RolloutNode, model::RolloutStatus, model::ClusterVersion, model::ClusterVersions, model::PinRequest, model::RolloutAction, model::NodeRemoval, model::SupportPackageRequest, secrets_api::SecretPut, assistant_api::AssistantSettingsView, assistant_api::AssistantStatus, assistant_api::AssistantUsage, assistant_api::AssistantPersonDay, assistant_api::AssistantPrice, assistant_api::InitialReadRequest, assistant_api::CreateConversationRequest, assistant_api::AssistantConversationSummary, assistant_api::AssistantConversationList, assistant_api::AssistantReadEntry, assistant_api::AssistantQuestionOption, assistant_api::AssistantQuestionView, assistant_api::AssistantEvidenceView, assistant_api::AssistantFindingView, assistant_api::AssistantChatItem, assistant_api::AssistantConversationDetail, assistant_api::SendMessageRequest, assistant_api::SendAnswerRequest, assistant_api::AssistantSentCall, assistant_api::AssistantSentView, assistant_api::AssistantDeviceMatch, assistant_api::AssistantUndoInfo, assistant_api::AssistantProposalView, assistant_api::AssistantLinkView, assistant_api::ApproveProposalRequest, assistant_api::RejectProposalRequest, assistant_api::AssistantProposalDecision, pihole_api::PiholeApiStatus, pihole_api::PiholeApiSettings, pihole_api::PiholeApiToken, pihole_api::LoginBody, pihole_api::BlockingBody, secrets_api::SecretStamp, secrets_api::SecretsHead, secrets_api::SecretUse, secrets_api::SecretNode, secrets_api::SecretMeta, secrets_api::CredentialField, secrets_api::SecretsStore, secrets_api::SecretsStatus, secrets_api::SecretChange, model::DeviceIdentity, model::IdentityEvidence, model::WorkloadEvidence, model::ExplainWorkload, model::WorkloadInfo, model::WorkloadPod, model::WorkloadPage, model::KubernetesStatus, model::MatchedDomain, model::IdentityRunnerUp, model::Simulation, model::SimulatedClass, model::SimulatedName, model::SimulatedDevice, model::SimulatedGroup, model::SimulateRequest, model::SloStatus, attribution::SloAttribution, attribution::AttributionBudget, attribution::AttributionPoint, attribution::AttributionRow, attribution::AttributionCoverage, heatmap::Heatmap, flow::QueryFlow, flow::FlowNode, flow::FlowLink, compare::NodeCompare, queries_compare::DeviceCompare, queries_compare::CompareDevice, queries_compare::CompareName, queries_compare::CompareBlock, compare::NodeNumbers, compare::NodeSeries, compare::NodeFinding, rhythm_api::ClientRhythm, rhythm_api::RhythmDomain, categories_api::CategoryEnv, categories_api::GroupContentInfo, categories_api::ContentInput, categories_api::TierView, categories_api::CategoryView, categories_api::CategoryGroupView, categories_api::SourceState, categories_api::SourceView, categories_api::PresetView, categories_api::NotOfferedView, categories_api::GroupSelection, categories_api::CategoriesView, categories_api::BudgetView, categories_api::GroupContentView, categories_api::ProfileSource, categories_api::ProfileKey, categories_api::ProfileDevices, model::ListOwner, policy_api::ClientPolicy, policy_api::PolicySection, policy_api::PolicyItem, policy_api::PolicyLink, policy_api::PolicyRung, timeline::DeviceTimeline, timeline::TimelineLane, timeline::TimelineEvent, latency_heatmap::LatencyHeatmap, latency_heatmap::LatencyExemplar, latency_heatmap::LatencyExemplars, model::SloObjective, model::SloBurn, model::ProbeResult, model::NetworkDnsCheck, model::UpstreamChecks, model::UpstreamQuality, model::EdeCount, model::UpstreamDisagreement, model::ShadowListStats, model::NameCount, model::OverblockSuspect, NewDomain, VqlogResult, VqlogCost, ZoneInfo, model::RewriteInfo, model::AlertsStatus, cmdb_api::CmdbStatus, cmdb_api::CmdbCount, cmdb_api::CmdbSourceStatus, cmdb_api::CmdbDropped, cmdb_api::CmdbCaps, cmdb_api::CmdbCi, cmdb_api::CmdbCiPage, cmdb_api::CmdbRecord, cmdb_api::CmdbProposal, cmdb_api::CmdbPin, cmdb_api::CmdbAlias, cmdb_api::CmdbCiDetail, cmdb_api::CmdbRecordRef, cmdb_api::CmdbLinkRequest, cmdb_api::CmdbUnlinkRequest, cmdb_api::CmdbMergeRequest, cmdb_api::CmdbSplitRequest, cmdb_api::CmdbMove, cmdb_api::CmdbChange, observations_api::ObservationPage, observations_api::ObservationSnapshot, observations_api::ObservationStatus, observations_api::Puller, observations_api::SourceBatchStatus, observations_api::LiveDeviceHealth, observations_api::LivePortHealth, observations_api::LiveWifiHealth, observations_api::ObservationLive, observations_api::DiscoveryHealthResponse, model::DiscoveryStatus, model::DiscoveryWorker, model::DiscoveryRead, model::DiscoveryAgent, model::DiscoveryAgentTable, model::AgentCapability, model::AgentCapabilityPart, model::DiscoveryAgentCounts, model::SnmpTestRequest, model::SnmpTestOid, model::SnmpTestResult, model::FiringAlert, model::AlertDelivery, model::AlertTest, model::CheckResult, ListShare, DhcpLease, model::StaleRouterName, model::NetworkInfo, model::UpstreamPresets, model::UpstreamPreset, model::UpstreamPresetEndpoint, UpstreamInfo, Step, TopKind,
        device_keys_api::DeviceKeyInput, device_keys_api::DeviceKeyRotateInput, device_keys_api::DeviceKeyInfo,
        device_keys_api::DeviceKeys, device_keys_api::DeviceKeyChange, device_keys_api::DeviceKeyTransport,
        device_link::api::DeviceLinks, device_link::api::DeviceLinkInfo, device_link::api::DeviceLinkState, device_link::api::DeviceLinkFinding,
        device_link::api::DeviceLinkSource, device_link::api::DeviceLinkClaims, device_link::api::DeviceLinkMatcher, device_link::api::DeviceLinkConflict,
        device_link::api::DeviceLinkInput, device_link::api::DeviceReportConflict, device_link::report::DeviceReport, device_link::report::DeviceLinkReport, device_link::api::NewDeviceLink, device_link::api::DeviceAnswersInput, device_link::api::DeviceLinkPatch,
        device_link::api::DeviceLinkConfirm, device_link::api::DeviceLinkConflictInput, device_link::api::LinkExchange, device_link::api::LinkExchangeOs,
        device_link::api::LinkToken, device_link::api::SelfLink, device_link::api::SelfDeviceName, device_link::api::SelfState, device_link::api::SelfDevice, device_link::api::SelfAttribution, device_link::api::SelfUsage, device_link::api::SelfRead, device_link::keys::ApiKey, device_link::keys::ApiKeyNext, device_link::keys::ApiKeyAnnounced, device_link::keys::ApiKeyUnannounced, device_link::keys::ApiKeyAnnounce,
        cmdb_hint_api::CmdbHintInput, cmdb_hint_api::CmdbHintInfo, cmdb_hint_api::CmdbHintChange,
        model::CompanionAlertRequest, model::CompanionAlertReply, model::CompanionAlertsClosed,
        Hour, model::TopHour, LatencyBy, NameMatch, auth::Role, auth::Scope, auth::routes::Me,
        auth::routes::AuthStatus, auth::routes::SetupRequest, auth::routes::LoginRequest,
        auth::routes::LoginResponse, auth::routes::PasswordChange, auth::routes::TotpSetup,
        auth::routes::TotpCode, auth::routes::PasswordConfirm, auth::routes::RecoveryCodes,
        auth::routes::TokenInfo, auth::routes::TokenKind, auth::routes::CreateToken, auth::routes::NewToken, auth::routes::DisplayInfo, auth::routes::CreateDisplay, auth::routes::NewDisplay, auth::routes::OpenDisplay, auth::routes::DisplayOpened,
        auth::routes::UserInfo, auth::routes::CreateUser, auth::routes::UpdateUser,
        auth::roles::Verb, auth::roles::ObjectKind, auth::roles::RoleKindInfo,
        auth::roles_api::RoleInfo, auth::roles_api::RoleList,
        auth::roles_api::CreateRoleRequest, auth::roles_api::UpdateRoleRequest,
        auth::routes::AuditInfo, auth::routes::AuditPage, auth::routes::AuditVerify,
        auth::routes::OidcButton, auth::routes::LogoutResult,
        auth::hosted::SessionOrigin, auth::hosted::SessionAuthKind, auth::hosted::HostClass,
        auth::hosted::HostedFactorChallenge, auth::hosted::PasskeyAssertionInput,
        auth::hosted::HostedVerifyRequest, auth::hosted::HostedVerifyResponse,
        auth::hosted::PasskeyRegisterBeginResponse, auth::hosted::PasskeyRegisterFinishRequest,
        auth::hosted::HostedPasskeyInfo, auth::hosted::HostedSubjectInfo,
        auth::hosted::HostedPendingInfo, auth::hosted::CtAlertInfo,
        auth::hosted::HostedAuthState, auth::hosted::ApprovePendingRequest,
        auth::hosted::UpsertHostedSubjectRequest, auth::hosted::HostedSettingsUpdateRequest,
        auth::hosted::CtAlertAckRequest,
        companions_api::CompanionPageInfo, companions_api::CompanionCertInfo,
        companions_api::CompanionNodeHealth, companions_api::CompanionEntry,
        companions_api::CompanionOriginCheck, companions_api::CompanionOriginsStatus,
        companions_api::CompanionsList, companions_api::CompanionDiscoverRequest,
        companions_api::CompanionDiscoverTls, companions_api::CompanionNameHolder,
        companions_api::CompanionDiscoverManifest, companions_api::CompanionDiscovery,
        companions_api::CompanionPatch, companions_api::CompanionShellOrigins,
        companions_api::CompanionMemberInfo, companions_api::CompanionJwk,
        companions_api::CompanionJwks, companions_api::CompanionKeys,
        companions_api::CompanionSelf, companions_api::CompanionPairingBundle,
        companions_api::CompanionTicketReauth, companions_api::CompanionTicketRequest,
        companions_api::CompanionTicketAnswer, companions_api::CompanionEndedSessions,
        companions_api::CompanionIntrospectRequest, companions_api::CompanionIntrospectAnswer,
        companions_api::CompanionRotatedToken, companions_api::CompanionEntitlementStatement,
        companions_api::CompanionEntitlementAnswer, companions_api::CompanionPassRequest,
        companions_api::CompanionPassAnswer, companions_api::CompanionPassStepUpRequest,
        companions_api::CompanionPassStepUpAnswer, companions_api::CompanionBlockInput,
        companions_api::CompanionBlockEntry, companions_api::CompanionBlocksList,
        companions_api::CompanionBlocksRemoved, auth::CompanionEndedEntry,
        edge_facts::CompanionEdgeFacts, edge_facts::EdgeFactsSetting, edge_facts::EdgeFactsKind,
        edge_facts::EdgeReadState, edge_facts::EdgeReadSource, edge_facts::EdgePortProtocol,
        edge_facts::EdgePortRange, edge_facts::EdgeSourceKind, edge_facts::EdgeSources,
        edge_facts::EdgePortForward, edge_facts::EdgePortForwards, edge_facts::EdgeRouter,
        node_facts::CompanionNodeFacts, node_facts::NodeFactsSetting,
        node_facts::NodeFactsListenerProtocol, node_facts::NodeFactsListener,
        node_facts::NodeFactsShared, node_facts::NodeFactsUpstreamProtocol,
        node_facts::NodeFactsUpstream, node_facts::NodeFactsTrafficKind,
        node_facts::NodeFactsServer, node_facts::NodeFactsTraffic, node_facts::NodeFactsLinkKind,
        node_facts::NodeFactsLink, node_facts::NodeFactsPlannedKind,
        node_facts::NodeFactsPlannedState, node_facts::NodeFactsPlanned,
        name_grants::model::NameGrantAsk, name_grants::model::NameGrantAsked, name_grants::model::NameGrantReveal, name_grants::model::NameGrantRevealed, name_grants::model::NameGrantMember, name_grants::model::NameGrantResult, name_grants::model::NameGrantService, name_grants::model::NameGrantRecords, name_grants::model::NameGrantAnswer, name_grants::model::NameGrantNewKey, name_grants::model::NameGrantPairedKey, name_grants::model::NameGrantPaired, name_grants::model::NameGrantList, name_grants::model::NameGrantWindow, name_grants::model::NameGrantOpen, name_grants::model::NameGrantMatch, name_grants::model::NameGrantApprove, name_grants::model::NameGrantObstacle, name_grants::model::NameGrantPreview, name_grants::model::NameGrantRefuse, name_grants::model::NameGrantPatch, name_grants::model::NameGrantAddress, name_grants::model::NameGrantConfirm, name_grants::model::NameGrantFinding, name_grants::model::NameGrantWaiting, name_grants::model::NameGrantConflict, name_grants::model::NameGrantInfo,
        name_grants::model::NameGrantCertificateAsk, name_grants::model::NameGrantCertificateRequest, name_grants::model::NameGrantCertificate, name_grants::model::NameGrantCertificateState, name_grants::model::NameGrantCertificateAllow, name_grants::model::NameGrantCertificateOffer, name_grants::model::NameGrantCertificateInfo, name_grants::model::NameGrantCertificateKey, name_grants::model::NameGrantCertificateAction,
        model::CompanionCertificates, model::CompanionCertificateName, model::CertificateRevoke, model::CertificateRevocation,
        name_grants::discovery::NameGrantDiscovery, name_grants::discovery::DiscoveryDocument, name_grants::discovery::DiscoveryNode, name_grants::discovery::DiscoveryService,
        name_grants::model::NameGrantDevicesAsk, name_grants::model::NameGrantDevice, name_grants::model::NameGrantDevices, name_grants::model::NameGrantHomeAssistant, name_grants::model::NameGrantHomeAssistants
    )),
    modifiers(&Security, &AssistantProposable, &ForwardedAnswers),
    security(("session" = []), ("bearer" = []), ("basic" = [])),
    tags(
        (name = "system", description = "Node information."),
        (name = "stats", description = "Counters, top lists, and latency percentiles. Live \
            windows in memory (15 minutes per second, 48 hours per minute) plus rollups on disk \
            (7 days per minute, 400 days per hour, days forever)."),
        (name = "queries", description = "The query log and explanations of decisions."),
        (name = "map", description = "REQ: OBS-901 - the live network map: the gateway, networks, devices, WrenDNS nodes and upstreams, coloured by health, from a sample of the lookups (never from the query path)."),
        (name = "config", description = "Lists, groups, clients, and upstreams as running."),
        (name = "alerts", description = "REQ: OBS-010, DSC-926 — alerts and the CMDB companion alert intake route."),
        (name = "dhcp", description = "REQ: OPS-008 (T51.3, ADR-1132) - the DHCPv4 server's configuration: pools and reservations. This build stores and validates them; it serves no address."),
        (name = "cloud", description = "REQ: CLD-901, CLD-902 (T36.4, T36.5; ADR-1047, ADR-1048, ADR-1120) — WrenDNS Cloud status (`cloud:read` for MCP) and guarded LAN-only admin actions (Link, Unlink, Make a new cloud key, MoveSlugConfirm, Retry, `[cloud]` settings); never for agent tokens."),
        (name = "agents", description = "Changes AI agents planned through MCP, and their approval."),
        (name = "assistant", description = "REQ: AGT-904, API-913 (ADR-1149) - the troubleshooting assistant: its settings and usage. Signed-in sessions only (`403 session_required` for tokens, companions and Basic); no MCP tool."),
        (name = "pihole-compat", description = "REQ: API-005 (T24.10, ADR-961) - the part of Pi-hole's v6             (`/api/...`) and v5 (`/admin/api.php`) interfaces that dashboards, phone apps and the             Home Assistant Pi-hole integration use. Off unless an admin turns it on (Settings,             Pi-hole); authenticated by its own token, not by the sign-in methods under the auth             tag; it reads the statistics and turns blocking off for a while and on again, and             changes nothing else."),
        (name = "auth", description = "Sign-in, two-factor, API tokens, and users. Everything \
            else needs one of: the session cookie from POST /auth/login (plus X-CSRF-Token on \
            changes), Authorization: Bearer <token>, or HTTP Basic for users who allow it.")
    )
)]
pub struct ApiDoc;

/// Marks the version 1 assistant-proposable route templates in OpenAPI (design §8.4).
struct AssistantProposable;

impl utoipa::Modify for AssistantProposable {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        assistant_api::AssistantProposable.modify(api);
    }
}

/// Declares the three ways to authenticate.
struct Security;

impl utoipa::Modify for Security {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme,
        };
        let c = api.components.get_or_insert_with(Default::default);
        c.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(auth::routes::COOKIE))),
        );
        c.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("tt_<id>_<secret>")
                    .build(),
            ),
        );
        c.add_security_scheme(
            "basic",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Basic).build()),
        );
    }
}

/// The document as pretty JSON, what `GET /api/v1/openapi.json` serves. REQ: API-001, NFR-001
/// (ADR-168) — it is the committed `docs/api/openapi.json`, compiled in, and not built from
/// [`ApiDoc`] while running: building it linked utoipa's whole document builder (about 0.6 MiB
/// of the compressed image) and made a 677 KB document on every request. The test
/// `api_001_committed_openapi_matches_the_code` keeps the file equal to what the code generates.
pub fn openapi_document() -> &'static str {
    include_str!("../../../docs/api/openapi.json").trim_end()
}

/// What the code generates (tests only: the drift check, and `UPDATE_OPENAPI=1`).
#[cfg(test)]
pub(crate) fn generated_openapi_document() -> String {
    ApiDoc::openapi().to_pretty_json().unwrap_or_default()
}

async fn openapi_json() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        openapi_document(),
    )
        .into_response()
}

fn not_found(uri: &axum::http::Uri) -> Problem {
    Problem::not_found(format!("no API route `{}`", uri.path()))
        .hint("See /api/v1/openapi.json for every route.")
}

/// The backend a read's `scope` selects (`spec/12` §6, CLU-002, AGT-011): the whole cluster by
/// default (federated when this node is in one), `node:local` for this node alone, or
/// `site:<name>` / `node:<id, site, or pod>` for some of the nodes.
pub(crate) fn pick(b: &Shared, scope: Option<&str>) -> Result<Shared, Problem> {
    check_scope(scope)?;
    Ok(match (scope, b.local()) {
        (None | Some("" | "cluster"), _) | (Some("node:local"), None) => Arc::clone(b),
        (Some("node:local"), Some(local)) => local,
        (Some(s), _) => b.scoped(s)?,
    })
}

/// `scope` is `cluster` (default), `node:local`, `site:<name>`, or `node:<name>`.
fn check_scope(scope: Option<&str>) -> Result<(), Problem> {
    match scope {
        None | Some("" | "cluster" | "node:local") => Ok(()),
        Some(s)
            if (s.starts_with("site:") || s.starts_with("node:"))
                && s.len() > 5
                && s.len() <= 128 =>
        {
            Ok(())
        }
        Some(s) => Err(Problem::new(
            problem::Code::UnsupportedScope,
            format!("scope `{s}` isn't supported"),
        )
        .hint("Use cluster (the default), site:<name>, node:<name or ID>, or node:local.")),
    }
}

fn time_param(text: Option<&str>, default_s: u64, now_s: u64, name: &str) -> Result<u64, Problem> {
    match text {
        None => Ok(default_s),
        Some(t) => time::parse_time(t, now_s).map_err(|e| {
            Problem::invalid(format!("`{name}`: {e}")).hint(
                "Use a relative offset such as -24h, or RFC 3339 such as 2026-10-03T00:00:00Z.",
            )
        }),
    }
}

/// Runs a blocking backend call off the async runtime. REQ: API-910 (T43.6, ADR-1125 point 27) —
/// under the caller's log subscriber: a line written on the blocking thread (an audit row's) goes
/// where the request's own lines go, so a test that captures them sees it too.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || tracing::dispatcher::with_default(&dispatch, f))
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))
}

/// REQ: DSC-919, API-909 (T42.1, ADR-1123 point 12) - a `/api/v1/clients/{id}` segment as the
/// paths below it take it: a device's registry ID names that device (its configured name is
/// passed on), anything else is passed on as it is. An ID wins over a device named like one.
pub(crate) fn device_key(b: &dyn Backend, key: String) -> String {
    if !wrendns_config::is_device_id(&key) {
        return key;
    }
    b.client_name_of_id(&key).unwrap_or(key)
}

/// [`device_key`] for a write: also the ID, whenever the segment has an ID's form (the applying node
/// resolves it again, [`ClientWrite::id`]). REQ: DSC-919 (second review of T42.1) - even one no
/// device holds here: a replica a few seconds behind its primary forwards it as the ID, and the
/// primary that holds it applies the write to its device (the name is then the segment itself);
/// one that holds it nowhere answers 404 (third review of T42.1).
pub(crate) fn device_key_of_write(b: &dyn Backend, key: String) -> (String, Option<String>) {
    if !wrendns_config::is_device_id(&key) {
        return (key, None);
    }
    match b.client_name_of_id(&key) {
        Some(name) => (name, Some(key)),
        None => (key.clone(), Some(key)),
    }
}

/// The configuration version as an `ETag` (ADR-040, for `If-Match`). A replica asks its
/// primary for the version, so it is read off the runtime (CLU-004, upstream #7).
async fn config_etag(b: &Shared) -> Result<String, Problem> {
    let bk = Arc::clone(b);
    let version = blocking(move || Ok(bk.config_version())).await?;
    Ok(format!("\"{version}\""))
}

/// REQ: API-902 (T27.14c; owner decision, 2026-11-27) — whether the caller is an admin's own
/// session (not a viewer, an operator, an agent token, a wall display or an unknown principal).
fn is_admin_session(ext: &axum::http::Extensions) -> bool {
    ext.get::<auth::Principal>()
        .is_some_and(|p| p.role == auth::Role::Admin && p.agent.is_none() && p.display.is_none())
}

/// Node and build information.
///
/// Version, role, uptime, listeners, whether the query log is on, and the active filter
/// snapshot. Cheap; suitable for health dashboards.
#[utoipa::path(get, path = "/api/v1/system/info", tag = "system",
    responses((status = 200, body = SystemInfo, description = "The result.")))]
async fn system_info(State(b): State<Shared>, ext: axum::http::Extensions) -> Json<SystemInfo> {
    let mut info = b.system_info();
    // REQ: API-902 (T27.14c; owner decision, 2026-11-27) — each listener's certificate and key
    // paths, limits and options are for admins' own sessions; every other caller (viewer, operator,
    // an agent token, a wall display, or no known principal) gets the rest.
    if !is_admin_session(&ext) {
        for l in &mut info.listener_access {
            l.without_admin_fields();
        }
        // REQ: API-902 (T27.14f) - the API's own address, certificate and proxy list, likewise.
        info.api = None;
    } else if let Some(p) = ext.get::<auth::Principal>() {
        // REQ: OBS-902 (T26.7, ADR-1122 section 2) - the one-time notice is an admin's own.
        // The lookup reads the state store: off the async task, as the dismissal is.
        let (b, name) = (Arc::clone(&b), p.username.clone());
        info.answers_notice = blocking(move || Ok(b.answers_notice_pending(&name)))
            .await
            .unwrap_or(false);
    }
    Json(info)
}

/// Dismiss a one-time notice.
///
/// An admin's own session dismisses the notice `query_log_answers` (the Query log page's notice that
/// rows now keep the address each answer pointed at, with a link to `[telemetry.qlog]
/// record_answers`). The dismissal is stored on the node, for that admin; `answersNotice` in
/// `/system/info` is then absent. It is not a setting and not an MCP tool.
#[utoipa::path(post, path = "/api/v1/system/notices/{id}/dismiss", tag = "system",
    params(("id" = String, Path, description = "`query_log_answers`.")),
    responses((status = 204, description = "Dismissed."),
        (status = 403, body = Problem, description = "Not an admin's own session."),
        (status = 404, body = Problem, description = "No such notice.")))]
async fn system_notice_dismiss(
    State(b): State<Shared>,
    axum::extract::Path(id): axum::extract::Path<String>,
    ext: axum::http::Extensions,
) -> Result<axum::http::StatusCode, Problem> {
    let Some(p) = ext
        .get::<auth::Principal>()
        .filter(|_| is_admin_session(&ext))
    else {
        return Err(Problem::new(
            problem::Code::Forbidden,
            "only an admin's own session dismisses this notice",
        ));
    };
    let name = p.username.clone();
    blocking(move || b.dismiss_notice(&id, &name)).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// How WrenDNS is doing: healthy, degraded, or severe, and why.
///
/// `severe`: DNS is failing for some devices (every upstream of a group down, no node serving,
/// SERVFAIL for 25% or more of the last 5 minutes' queries). `degraded`: DNS answers, but
/// something needs a look (one upstream down, a cluster node unreachable or behind, a list
/// failing to download, devices rate-limited in the last 5 minutes, SERVFAIL for 5% or more, a
/// data disk over 90% full). Each reason names its node and where to look in the web UI. In a
/// cluster every node is asked; one that doesn't answer is listed in `missingNodes`. Each
/// condition is judged over its own window (the circuit breaker, the last 5 minutes, the
/// cluster heartbeat), so a brief blip doesn't change the level. Device anomalies don't count.
#[utoipa::path(get, path = "/api/v1/system/health", tag = "system",
    responses((status = 200, body = model::Health, description = "The level and its reasons.")))]
async fn system_health(State(b): State<Shared>) -> Result<Json<model::Health>, Problem> {
    tokio::task::spawn_blocking(move || b.health())
        .await
        .map(Json)
        .map_err(|e| Problem::internal(format!("health: {e}")))
}

/// Synthetic probes of the DNS listeners.
///
/// Every `[probe] interval_secs` (30), each node asks each of its own DNS listeners a question
/// (`probe.wrendns.invalid`, answered NXDOMAIN locally) through the listener's protocol (UDP,
/// TCP, DoT, DoH, DoH3, DoQ), plus any extra `[probe] targets` (a load balancer's address). Per
/// probe: whether the last one answered, how long it took, the error, failures in a row, and for
/// TLS listeners the certificate's expiry. Two failures in a row, or a certificate within
/// `cert_warn_days`, degrade the health level (an expired one is severe). Every node, in a
/// cluster; one that doesn't answer is in `missingNodes`.
#[utoipa::path(get, path = "/api/v1/system/probes", tag = "system",
    responses((status = 200, body = Items<model::ProbeResult>, description = "Every probe, by node.")))]
async fn system_probes(
    State(b): State<Shared>,
    ext: axum::http::Extensions,
) -> Result<Json<Items<model::ProbeResult>>, Problem> {
    let b = request_backend(&b);
    let bk = Arc::clone(&b);
    let mut items = blocking(move || Ok(bk.probes())).await?;
    // REQ: API-902 (T27.14c; owner decision, 2026-11-27) — a listener's URL path and PROXY setting
    // are for admins: every other caller gets the target without its path and a generic reason.
    if !is_admin_session(&ext) {
        for p in items.iter_mut().filter(|p| p.listener) {
            p.without_admin_fields();
        }
    }
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Active DNS checks of the network's DNS servers (OBS-020, T47.1, ADR-1161).
///
/// When `[probe.network_dns] enabled = true`, each node checks every DNS server routers and
/// WrenDNS DHCP hand out, each gateway, and any configured `[probe.network_dns] targets` entry
/// with an external UDP `A` query (`external_name`, default `example.com`) and, for private,
/// loopback, link-local, CGNAT, or ULA addresses only, a local-name query (`local_name` or the
/// first non-wildcard `[[record]]` `A`/`AAAA`). Two consecutive external failures raise
/// `dns_down`; two slow external answers raise `dns_slow`; two local failures while external
/// succeeds raise `dns_local`. Failures never degrade WrenDNS's own health or `/readyz`.
#[utoipa::path(get, path = "/api/v1/system/network-dns", tag = "system",
    responses((status = 200, body = Items<model::NetworkDnsCheck>, description = "Every network DNS server check, by node.")))]
async fn system_network_dns(
    State(b): State<Shared>,
) -> Result<Json<Items<model::NetworkDnsCheck>>, Problem> {
    let b = request_backend(&b);
    let bk = Arc::clone(&b);
    let items = blocking(move || Ok(bk.network_dns_checks())).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// What the shadow lists would have blocked.
///
/// A list with `mode = "shadow"` is compiled and checked but never blocks. For each query
/// answered normally, the telemetry thread checks it against the device's group's shadow lists
/// too; this is what they would have blocked since start: queries, devices, the names most
/// often, the last one. Every list in shadow mode is listed (with zero until it would block
/// something). Use it to judge a new list before turning it on. In a cluster, every node's
/// counts add up. Names follow the query-log privacy level.
#[utoipa::path(get, path = "/api/v1/analytics/shadow-lists", tag = "stats",
    responses((status = 200, body = Items<model::ShadowListStats>, description = "One entry per list in shadow mode.")))]
async fn shadow_lists(
    State(b): State<Shared>,
) -> Result<Json<Items<model::ShadowListStats>>, Problem> {
    let b = request_backend(&b);
    let bk = Arc::clone(&b);
    let items = blocking(move || Ok(bk.shadow_lists())).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Likely over-blocking.
///
/// Blocked names that look like they shouldn't be, best first (at most `limit`, default 50):
/// `allowedAfterBlock` counts devices that got the name answered normally within 10 minutes of
/// a block (someone paused blocking or allowed it: the strongest sign), `retryBursts` the times
/// a device asked for it 10 or more times within a minute while blocked (apps that break retry;
/// ad libraries do too, so weigh it lower). With the lists that blocked it. Since start; every
/// node's, merged by name. Names follow the query-log privacy level.
#[utoipa::path(get, path = "/api/v1/analytics/overblocking", tag = "stats", params(model::LimitParam),
    responses((status = 200, body = Items<model::OverblockSuspect>, description = "The suspects, best first.")))]
async fn overblocking(
    State(b): State<Shared>,
    Query(p): Query<model::LimitParam>,
) -> Result<Json<Items<model::OverblockSuspect>>, Problem> {
    let b = request_backend(&b);
    let limit = p.limit.unwrap_or(50).clamp(1, 500);
    let bk = Arc::clone(&b);
    let items = blocking(move || Ok(bk.overblocking(limit))).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Upstream answer quality and second opinions.
///
/// Per node, per upstream since start: the DNSSEC verdicts on its answers (when validating),
/// the Extended DNS Error codes it returned (EDE 15 Blocked, 16 Censored, 17 Filtered mean the
/// upstream filters), and, when `[upstream_check] sample_every` is set, how sampled answers
/// compared with a second upstream's: `same`, `differentAddresses` (CDNs and geo-DNS answer per
/// resolver, usually harmless), `differentRcode`, `filtered` (one side had addresses, the other
/// none or only 0.0.0.0/loopback), or `unanswered`. `recent` lists the latest disagreements with
/// both answers. Names follow the query-log privacy level.
#[utoipa::path(get, path = "/api/v1/analytics/upstream-checks", tag = "stats",
    responses((status = 200, body = Items<model::UpstreamChecks>, description = "One entry per node.")))]
async fn upstream_checks(
    State(b): State<Shared>,
) -> Result<Json<Items<model::UpstreamChecks>>, Problem> {
    let b = request_backend(&b);
    let bk = Arc::clone(&b);
    let items = blocking(move || Ok(bk.upstream_checks())).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Check for updates now.
///
/// Reads this node's channel's signed release index (`releases.json`) at once instead of at
/// the next daily check, and returns the update status (the same as `update` in
/// `GET /api/v1/system/info`). At most one check a minute: a sooner request returns the
/// current status without fetching. Nothing is installed. With `[updates] check = false` the
/// status stays `off` and nothing leaves the node. Needs the admin role.
#[utoipa::path(post, path = "/api/v1/system/update-check", tag = "system",
    responses((status = 200, body = crate::model::UpdateStatus, description = "The update status after the check."),
        (status = 403, body = Problem, description = "Needs the admin role.")))]
async fn update_check(
    State(b): State<Shared>,
) -> Result<Json<crate::model::UpdateStatus>, Problem> {
    b.check_updates().await.map(Json)
}

/// Git push webhook.
///
/// Point the repository's push webhook here (content type JSON, with the secret from
/// `[cluster.git] webhook_secret_file` or `webhook_secret_ref`): the primary checks the ref at once instead of at
/// the next poll. Authenticated by the `X-Hub-Signature-256` HMAC, not a session.
#[utoipa::path(post, path = "/api/v1/hooks/git", tag = "system",
    responses((status = 202, description = "The ref will be checked now."),
        (status = 401, body = Problem, description = "Not signed in, or the credentials are wrong."), (status = 404, body = Problem, description = "Not found.")))]
async fn git_hook(
    State(b): State<Shared>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<axum::http::StatusCode, Problem> {
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    b.git_hook(sig, body.to_vec())?;
    Ok(axum::http::StatusCode::ACCEPTED)
}

/// The cluster's health.
///
/// Every node this node knows: role, link state and round-trip time, configuration version
/// and lag, and whether it's serving DNS (queries per second, SERVFAIL share, upstream p90).
/// Plus `checks` (each with a plain-language fix when failing) and recent `events`. On a
/// standalone node, `enabled` is false. Use it to answer "is the cluster healthy and serving?".
#[utoipa::path(get, path = "/api/v1/cluster", tag = "system",
    responses((status = 200, body = ClusterView, description = "The result.")))]
async fn cluster(State(b): State<Shared>) -> Result<Json<ClusterView>, Problem> {
    blocking(move || Ok(b.cluster())).await.map(Json)
}

/// Totals over a time range.
///
/// Queries, blocked (count and percent), cache hits, forwarded, NXDOMAIN and SERVFAIL counts
/// over the range (per-minute data up to 48 hours back, hourly rollups beyond), the devices
/// seen in the hours the range overlaps (active clients), and this hour's latency
/// percentiles by answer path. Example:
/// `GET /api/v1/stats/summary?from=-24h` or `?from=-30d`.
#[utoipa::path(get, path = "/api/v1/stats/summary", tag = "stats", params(SummaryParams),
    responses((status = 200, body = Summary, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn stats_summary(
    State(b): State<Shared>,
    Query(p): Query<SummaryParams>,
) -> Result<Json<Summary>, Problem> {
    let b = pick(&request_backend(&b), p.scope.as_deref())?;
    let now = b.now_unix_seconds();
    let from = time_param(p.from.as_deref(), now.saturating_sub(86_400), now, "from")?;
    let to = time_param(p.to.as_deref(), now + 1, now, "to")?;
    let mut s = Summary {
        from_unix_seconds: from,
        to_unix_seconds: to,
        ..Summary::default()
    };
    let step = if now.saturating_sub(from) > 48 * 3600 {
        Step::Hour
    } else {
        Step::Minute
    };
    let bk = Arc::clone(&b);
    let buckets = blocking(move || Ok(bk.timeseries(step, from, to))).await?;
    for bucket in buckets {
        let st = |k: &str| u64::from(bucket.by_status.get(k).copied().unwrap_or(0));
        s.queries += u64::from(bucket.total);
        s.blocked += st("blocked");
        s.cached += st("cached") + st("stale") + st("refreshed");
        s.refreshed += st("refreshed");
        s.forwarded += st("forwarded");
        s.servfail += st("servfail");
        s.nxdomain += u64::from(bucket.by_rcode.get("NXDOMAIN").copied().unwrap_or(0));
    }
    #[allow(clippy::cast_precision_loss)]
    let pct = |a: u64, b: u64| {
        if b == 0 {
            0.0
        } else {
            (a as f64 * 1000.0 / b as f64).round() / 10.0
        }
    };
    s.blocked_percent = pct(s.blocked, s.queries);
    s.cache_hit_percent = pct(s.cached, s.cached + s.forwarded);
    let bk = Arc::clone(&b);
    let (clients, latency) = blocking(move || {
        Ok((
            // REQ: OBS-004 (ADR-160) — devices seen in the range's hours.
            bk.top_range(TopKind::Clients, from, to, 1000).len() as u64,
            bk.latency(LatencyBy::Path, Hour::Current),
        ))
    })
    .await?;
    s.active_clients = clients;
    s.latency = latency;
    s.missing_nodes = b.missing_nodes();
    Ok(Json(s))
}

/// Service-level objectives and error budgets.
///
/// Two objectives over every node's answers (`[slo]`): `availability`, the share of answers
/// that aren't SERVFAIL (default target 99.9%), and `latency`, the share sent within
/// `latency_ms` (default 99% within 250 ms). For each: the SLI and error budget left over
/// `window_days` (default 30), burn rates over 5m, 30m, 1h, 6h, and 3d (1 = spending exactly
/// the budget), and `alert`: `fast` (14.4× over 1h and 5m) or `slow` (6× over 6h and 30m)
/// degrade the health level and fire `slo_burn` alert rules; `ticket` (1× over 3d and 6h) is
/// shown only. Queries dropped without an answer count for neither. Example:
/// `GET /api/v1/stats/slo`.
#[utoipa::path(get, path = "/api/v1/stats/slo", tag = "stats", params(model::ScopeParam),
    responses((status = 200, body = model::SloStatus, description = "The objectives."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn stats_slo(
    State(b): State<Shared>,
    Query(p): Query<model::ScopeParam>,
) -> Result<Json<model::SloStatus>, Problem> {
    let b = pick(&request_backend(&b), p.scope.as_deref())?;
    let now = b.now_unix_seconds();
    let s = b.slo_settings();
    if !s.enabled {
        return Ok(Json(slo::status(&s, now, &[], &[])));
    }
    // The window's hours, from the hour it starts in (as `slo::status` counts them).
    let from = now.saturating_sub(u64::from(s.window_days) * 86_400);
    let bk = Arc::clone(&b);
    let (minutes, hours) = blocking(move || {
        Ok((
            bk.timeseries(
                Step::Minute,
                now.saturating_sub(slo::MINUTE_SPAN_S),
                now + 1,
            ),
            bk.timeseries(Step::Hour, from - from % 3600, now + 1),
        ))
    })
    .await?;
    let mut st = slo::status(&s, now, &minutes, &hours);
    st.missing_nodes = b.missing_nodes();
    Ok(Json(st))
}

/// Query counts over time.
///
/// Buckets by status, query type, and response code, plus upstream exchanges. `step=second`
/// covers the last 15 minutes, `step=minute` 7 days (48 hours live), `step=hour` 400 days,
/// `step=day` everything. Buckets without queries are omitted. Example:
/// `GET /api/v1/stats/timeseries?from=-30d&step=hour`.
#[utoipa::path(get, path = "/api/v1/stats/timeseries", tag = "stats", params(TimeseriesParams),
    responses((status = 200, body = Items<TimeBucket>, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn stats_timeseries(
    State(b): State<Shared>,
    Query(p): Query<TimeseriesParams>,
) -> Result<Json<Items<TimeBucket>>, Problem> {
    let b = pick(&request_backend(&b), p.scope.as_deref())?;
    let now = b.now_unix_seconds();
    let step = p.step.unwrap_or(Step::Minute);
    let default_from = now.saturating_sub(match step {
        Step::Second => 300,
        Step::Minute => 3600,
        Step::Hour => 7 * 86_400,
        Step::Day => 90 * 86_400,
    });
    let from = time_param(p.from.as_deref(), default_from, now, "from")?;
    let to = time_param(p.to.as_deref(), now + 1, now, "to")?;
    let bk = Arc::clone(&b);
    let items = blocking(move || Ok(bk.timeseries(step, from, to))).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Live query stream.
///
/// Server-Sent Events, newest as they happen: `event: query` carries a `QueryRow` (same
/// fields as GET /queries), `event: dropped` a `TailDropped` when matching queries were
/// skipped (over `rate`, or this client fell behind), and a comment every 15 s keeps the
/// connection open. Filters, and their `…Not` forms (`status=blocked&statusNot=true`), are
/// applied on the server. In a browser:
/// `new EventSource('/api/v1/queries/stream?status=blocked')` (the session cookie signs it
/// in). Honors the query-log privacy level; at most 16 streams per node.
#[utoipa::path(get, path = "/api/v1/queries/stream", tag = "queries", params(TailParams),
    responses(
        (status = 200, description = "`text/event-stream` of `query` (QueryRow) and `dropped` (TailDropped) events.",
            content_type = "text/event-stream", body = String),
        (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 503, body = Problem, description = "Not available on this node right now.")))]
async fn queries_stream(
    State(b): State<Shared>,
    Query(p): Query<TailParams>,
) -> Result<Response, Problem> {
    use axum::response::sse::{Event, KeepAlive, Sse};
    check_scope(p.scope.as_deref())?;
    if p.rate.is_some_and(|r| !(1..=2000).contains(&r)) {
        return Err(Problem::invalid("`rate`: 1 to 2000 events per second"));
    }
    check_negations(&[
        ("nameNot", p.name_not, "name", p.name.is_some()),
        ("clientNot", p.client_not, "client", p.client.is_some()),
        (
            "statusNot",
            p.status_not,
            "status",
            listed(p.status.as_ref()),
        ),
        ("qtypeNot", p.qtype_not, "qtype", listed(p.qtype.as_ref())),
    ])?;
    // REQ: OBS-902 (T26.12, ADR-1122 section 6) - a located stream keeps a table of its last 1,024
    // addresses and places at most 200 new ones a second, here, with this node's databases.
    let locate = p.locate.unwrap_or(false);
    let rx = b.tail(&p)?;
    let placing = locate.then(|| {
        (
            locate::StreamLocator::new(std::time::Instant::now()),
            request_backend(&b),
        )
    });
    let stream = futures_util::stream::unfold((rx, placing), |(mut rx, mut placing)| async move {
        let event = match rx.recv().await? {
            TailItem::Query(mut q) => {
                if let Some((loc, backend)) = placing.as_mut() {
                    let now = std::time::Instant::now();
                    if let Some(ip) = loc.prepare(&mut q, now) {
                        let bk = Arc::clone(backend);
                        let ans = blocking(move || Ok(bk.geoip_place(&[ip]))).await.unwrap_or(
                            locate::PlaceAnswer {
                                state: locate::PlaceState::Ready,
                                places: Vec::new(),
                                budget: true,
                            },
                        );
                        loc.finish(&mut q, ip, ans, std::time::Instant::now());
                    }
                }
                Event::default()
                    .event("query")
                    .id(q.ts_unix_micros.to_string())
                    .json_data(&q)
            }
            TailItem::Dropped(d) => Event::default().event("dropped").json_data(&d),
        }
        .unwrap_or_else(|_| Event::default().comment("encode error"));
        Some((Ok::<_, std::convert::Infallible>(event), (rx, placing)))
    });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)))
        .into_response())
}

/// Top domains, blocked domains, NXDOMAIN names, or clients.
///
/// Ranked by a Space-Saving sketch per hour: `count` is an upper bound and `errorBound` how
/// far it may be over. Example: `GET /api/v1/stats/top?kind=blocked&limit=10`. With
/// `kind=domains&client=192.168.1.20`, one client's top domains (recently active clients only).
/// With `kind=clients&hour=rolling`, the clients of the last hour (60–65 minutes, whole
/// 5-minute slots) rather than of the clock hour, with exact counts (`errorBound` 0); with
/// `group`, the clients whose settings come from that group.
/// With `from=-24h`, the hours the window overlaps, summed per key (stored hours and the
/// current one).
#[utoipa::path(get, path = "/api/v1/stats/top", tag = "stats", params(TopParams),
    responses((status = 200, body = Items<TopItem>, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn stats_top(
    State(b): State<Shared>,
    Query(p): Query<TopParams>,
) -> Result<Json<Items<TopItem>>, Problem> {
    let b = pick(&request_backend(&b), p.scope.as_deref())?;
    let limit = p.limit.unwrap_or(10).clamp(1, 100);
    let client = match &p.client {
        None => None,
        Some(c) => Some(
            c.parse::<IpAddr>()
                .map_err(|_| Problem::invalid(format!("`client`: `{c}` is not an IP address")))?,
        ),
    };
    if client.is_some() && p.kind != TopKind::Domains {
        return Err(Problem::invalid("`client` only applies to kind=domains"));
    }
    if p.group.is_some() {
        if client.is_some() {
            return Err(Problem::invalid("use either `client` or `group`"));
        }
        if p.kind == TopKind::Nxdomain {
            return Err(Problem::invalid(
                "`group` isn't available for kind=nxdomain",
            ));
        }
    }
    // REQ: OBS-004 (ADR-160) — a window of hours.
    if p.to.is_some() && p.from.is_none() {
        return Err(Problem::invalid("`to` needs `from`"));
    }
    let window = match p.from.as_deref() {
        None => None,
        Some(f) => {
            if p.hour.is_some() || client.is_some() || p.group.is_some() {
                return Err(Problem::invalid(
                    "`from` doesn't combine with `hour`, `client`, or `group`",
                )
                .hint(
                    "Group and per-device lists are kept for the current and previous hour only.",
                ));
            }
            let now = b.now_unix_seconds();
            let from = time_param(Some(f), 0, now, "from")?;
            let to = time_param(p.to.as_deref(), now + 1, now, "to")?;
            if from >= to {
                return Err(Problem::invalid("`from` must be before `to`"));
            }
            Some((from, to))
        }
    };
    // REQ: API-005 (ADR-158) — the rolling hour is kept for clients only. `group` works with
    // it, so a group-restricted agent (AGT-004 adds its group) can read it too.
    let hour = p.hour.unwrap_or_default();
    if hour == model::TopHour::Rolling && p.kind != TopKind::Clients {
        return Err(
            Problem::invalid("`hour=rolling` only applies to kind=clients")
                .hint("Use hour=current or hour=previous for the other lists."),
        );
    }
    let bk = Arc::clone(&b);
    let (kind, group) = (p.kind, p.group);
    let items = blocking(move || match (window, hour.hour(), group) {
        (Some((from, to)), _, _) => Ok(bk.top_range(kind, from, to, limit)),
        (None, None, g) => bk.top_clients_rolling(limit, g.as_deref()),
        (None, Some(h), Some(g)) => bk.top_in_group(kind, h, limit, &g),
        (None, Some(h), None) => Ok(bk.top(kind, h, limit, client)),
    })
    .await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// Latency percentiles.
///
/// By answer path and transport, query type, upstream server, or the upstream stage, for the
/// current or previous hour, in milliseconds (HDR histograms, 2 significant digits).
#[utoipa::path(get, path = "/api/v1/stats/latency", tag = "stats", params(LatencyParams),
    responses((status = 200, body = Items<LatencyRow>, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn stats_latency(
    State(b): State<Shared>,
    Query(p): Query<LatencyParams>,
) -> Result<Json<Items<LatencyRow>>, Problem> {
    let b = pick(&request_backend(&b), p.scope.as_deref())?;
    let bk = Arc::clone(&b);
    let (by, hour) = (p.by, p.hour.unwrap_or_default());
    let items = blocking(move || Ok(bk.latency(by, hour))).await?;
    Ok(Json(Items {
        missing_nodes: b.missing_nodes(),
        items,
    }))
}

/// REQ: OBS-003 (ADR-171) — a `…Not` flag keeps what its filter does not match, so it needs
/// that filter.
fn check_negations(flags: &[(&str, Option<bool>, &str, bool)]) -> Result<(), Problem> {
    for &(flag, on, filter, given) in flags {
        if on == Some(true) && !given {
            return Err(Problem::invalid(format!("`{flag}` needs `{filter}`")).hint(format!(
                "`{flag}=true` keeps the rows that do not match `{filter}`: give `{filter}` too, or drop `{flag}`."
            )));
        }
    }
    Ok(())
}

/// Whether a comma-separated filter names anything.
fn listed(v: Option<&String>) -> bool {
    v.is_some_and(|s| s.split(',').any(|x| !x.trim().is_empty()))
}

/// Search the query log.
///
/// Newest first by default (`order=desc`, page backward with `cursor` ← `nextCursor`), or oldest
/// first (`order=asc`, page forward with `after` ← `nextCursor`, surviving late-arriving rows from
/// peers that were unreachable earlier). Each row carries a stable `id`. Filters combine with AND:
/// name (substring by default; `match=exact|suffix|glob|regex`), client, the address an answer
/// pointed at (`answer`), status, query type, response code, upstream, minimum latency, and time
/// range. Example: `GET /api/v1/queries?name=doubleclick&status=blocked&from=-1h&limit=50`. To keep
/// what a filter does NOT match, add `nameNot`, `clientNot`, `statusNot`, `qtypeNot`, or `rcodeNot`
/// (`=true`): `?name=doubleclick&nameNot=true&from=-1h` is every query in the last hour whose
/// name does not contain `doubleclick`. A negated search reads every block the time range and
/// the other filters leave, so give a time range or another filter on a long log. Port 8053 is
/// only the default (`[api] listen`); nodes published on HTTPS port 443 are reached there without
/// `:8053`.
#[utoipa::path(get, path = "/api/v1/queries", tag = "queries", params(QueryParams),
    responses((status = 200, body = QueryPage, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it."),
        (status = 503, body = Problem, description = "The query log is off.")))]
async fn queries(
    State(shared): State<Shared>,
    Query(p): Query<QueryParams>,
) -> Result<Json<QueryPage>, Problem> {
    let b = pick(&request_backend(&shared), p.scope.as_deref())?;
    let now = b.now_unix_seconds();
    let from = time_param(p.from.as_deref(), 0, now, "from")?;
    let to = time_param(p.to.as_deref(), 0, now, "to")?;
    let limit = p.limit.unwrap_or(100).clamp(1, 1000);
    if p.name_match.is_some_and(|m| m != NameMatch::Substring) && p.name.is_none() {
        return Err(Problem::invalid("`match` needs `name`"));
    }
    // REQ: OBS-003 (#202) — validate forward/backward cursor combinations before asking any node.
    if p.after.is_some() && p.cursor.is_some() {
        return Err(Problem::invalid("`after` cannot be combined with `cursor`")
            .hint("Use `cursor` for backward paging (order=desc) or `after` for forward polling (order=asc)."));
    }
    if p.after.is_some() && p.order == Some(model::QueryOrder::Desc) {
        return Err(
            Problem::invalid("`after` cannot be combined with `order=desc`")
                .hint("Use `order=asc` (or omit `order`) when passing `after`."),
        );
    }
    if p.order == Some(model::QueryOrder::Asc) && p.cursor.is_some() {
        return Err(
            Problem::invalid("`order=asc` cannot be combined with `cursor`")
                .hint("Pass `after` from a previous `order=asc` page's `nextCursor`."),
        );
    }
    if p.trace.is_some() && p.is_forward() {
        return Err(
            Problem::invalid("`trace` cannot be combined with `order=asc` or `after`")
                .hint("Pass `trace` without pagination parameters."),
        );
    }
    if let Some(a) = p.after.as_deref()
        && federation::decode_forward_cursor(a).is_none()
    {
        return Err(
            Problem::invalid("`after`: not a cursor from this API").hint(
                "Pass the nextCursor value from a previous forward (order=asc) page unchanged.",
            ),
        );
    }
    // REQ: OBS-003 (T26.7) - a bad `answer` is a 400 naming it, before any node is asked.
    parse_answer_filter(p.answer.as_deref())?;
    check_negations(&[
        ("nameNot", p.name_not, "name", p.name.is_some()),
        ("clientNot", p.client_not, "client", p.client.is_some()),
        (
            "statusNot",
            p.status_not,
            "status",
            listed(p.status.as_ref()),
        ),
        ("qtypeNot", p.qtype_not, "qtype", listed(p.qtype.as_ref())),
        ("rcodeNot", p.rcode_not, "rcode", listed(p.rcode.as_ref())),
    ])?;
    // REQ: OBS-017 (ADR-110) — a trace ID names the microsecond its query started; of the rows
    // logged then, the one whose fields give the same ID. Checked here, after every node
    // answered, so nodes that don't know `trace` still help.
    let trace = match p.trace.as_deref() {
        None => None,
        Some(t) => Some(wrendns_telemetry::event::parse_trace(t).ok_or_else(|| {
            Problem::invalid("`trace`: 32 hex digits")
                .hint("A trace ID from an exemplar on /metrics or from an exported trace.")
        })?),
    };
    let (from_us, to_us) = match trace {
        Some(id) => {
            let ts = wrendns_telemetry::event::trace_time_us(&id);
            (ts, ts.saturating_add(1))
        }
        None => (from.saturating_mul(1_000_000), to.saturating_mul(1_000_000)),
    };
    // REQ: OBS-902 (T26.12) - `locate` is the serving node's own work (never sent to a peer).
    let locate = p.locate.unwrap_or(false);
    let mut p = p;
    p.locate = None;
    let bk = Arc::clone(&b);
    let mut page = blocking(move || bk.queries(&p, from_us, to_us, limit)).await?;
    if let Some(id) = trace {
        page.items.retain(|r| {
            wrendns_telemetry::event::trace_id(r.ts_unix_micros, &r.client, &r.qtype, &r.name) == id
        });
        page.next_cursor = None;
    }
    page.missing_nodes = b.missing_nodes();
    if locate {
        // REQ: OBS-902 (T26.12) - the rows are placed where the request is served, with this
        // node's databases, after the page is assembled (peers' rows included).
        let serving = request_backend(&shared);
        page = blocking(move || {
            locate::locate_page(&*serving, &mut page);
            Ok(page)
        })
        .await?;
    }
    Ok(Json(page))
}

/// REQ: OBS-003 (T26.7, ADR-1122 section 1) — most values one `answer` filter may list, as `client` has.
pub const MAX_ANSWER_TOKENS: usize = 100;

/// REQ: OBS-003 (T26.7, ADR-1122 section 1) — the addresses a `GET /queries` `answer` filter lists
/// (comma-separated, spaces around a value and empty values dropped, as for `client`), each in the form
/// of the field: an IPv4 or IPv6 address with no zone and no brackets. At most [`MAX_ANSWER_TOKENS`]
/// values; a value that is not an address, or too many values, is a 400 naming `answer`, as for `client`. An address
/// given as IPv4-mapped IPv6 is the IPv4 one.
///
/// # Errors
/// A problem naming `answer`.
pub fn parse_answer_filter(answer: Option<&str>) -> Result<Vec<std::net::IpAddr>, Problem> {
    let tokens: Vec<&str> = answer
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if tokens.len() > MAX_ANSWER_TOKENS {
        return Err(
            Problem::invalid(format!("`answer`: at most {MAX_ANSWER_TOKENS} addresses"))
                .hint("List fewer addresses, or search by name."),
        );
    }
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for t in tokens {
        let ip = t.parse::<std::net::IpAddr>().map_err(|_| {
            Problem::invalid(format!("`answer`: `{t}` is not an IP address")).hint(
                "Give addresses as in the `answer` field: 192.0.2.7 or 2001:db8::1, comma-separated.",
            )
        })?;
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
            v4 @ std::net::IpAddr::V4(_) => v4,
        };
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

/// Explain a decision.
///
/// Why `name` is or isn't blocked for a client: how the client is identified, its groups,
/// every matching rule in every list (with the list line), which rule decides, and where the
/// query would be forwarded. Example: `GET /api/v1/explain?name=ads.example.com&client=192.168.1.20`.
#[utoipa::path(get, path = "/api/v1/explain", tag = "queries", params(ExplainParams),
    responses((status = 200, body = Explanation, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn explain(
    State(b): State<Shared>,
    Query(p): Query<ExplainParams>,
) -> Result<Json<Explanation>, Problem> {
    blocking(move || b.explain(&p)).await.map(Json)
}

/// Filter lists and their download state.
///
/// Every configured list with its kind (block/allow), source, download state (`ok`, `failed`,
/// `pending`) and last error, size, and how many names it contributes to the active snapshot;
/// when it was last checked, last confirmed current, and last changed, and whether a refresh is
/// queued or downloading it now (`refreshing`). `hits` adds up every node's in a cluster. On a
/// cluster replica the download state is the primary's (it downloads and compiles the lists
/// every node serves). `missingNodes` names the nodes whose hits are left out and, when the
/// primary doesn't answer, the primary (the download state shown is then this node's own).
#[utoipa::path(get, path = "/api/v1/lists", tag = "config",
    responses((status = 200, body = Items<ListInfo>, description = "The result.")))]
async fn lists(State(b): State<Shared>) -> Result<Json<Items<ListInfo>>, Problem> {
    // REQ: FLT-004, OBS-009 (T24.11) — a cluster replica asks the primary for the download state
    // and every node for its hits in one round (both block on cluster calls); the nodes that
    // didn't answer come back with the result, for this request alone.
    let b = request_backend(&b);
    let ListsAndHits {
        lists: mut items,
        hits,
        missing,
    } = blocking(move || Ok(b.lists_and_hits())).await?;
    for l in &mut items {
        l.hits = hits.get(&l.name).copied().unwrap_or(0);
    }
    Ok(Json(Items {
        items,
        missing_nodes: missing,
    }))
}

/// Blockable services.
///
/// The catalog of services a group can block with one switch (`blocked_services` in a group:
/// `tiktok`, `fortnite`, `netflix`, ...), each with the domains it blocks. Compiled into the
/// binary; a service blocks its domains and everything under them for that group only.
#[utoipa::path(get, path = "/api/v1/services", tag = "config",
    responses((status = 200, body = Items<model::ServiceInfo>, description = "Every service, by category.")))]
async fn services(State(b): State<Shared>) -> Json<Items<model::ServiceInfo>> {
    Json(Items {
        missing_nodes: Vec::new(),
        items: b.services(),
    })
}

/// Client groups, their lists, block mode, and pause state.
///
/// Groups decide which lists apply to a device and how blocked queries are answered. `lists`
/// null means every enabled list; `pausedUntilUnixSeconds` is set while blocking is paused.
#[utoipa::path(get, path = "/api/v1/groups", tag = "config",
    responses((status = 200, body = Items<GroupInfo>, description = "The result.")))]
async fn groups(State(b): State<Shared>) -> Json<Items<GroupInfo>> {
    Json(Items {
        missing_nodes: Vec::new(),
        items: b.groups(),
    })
}

/// Configured clients (devices) and how they're recognized.
///
/// Each device's name, the IPs, CIDRs, MACs, or client IDs that identify it, and its groups in
/// priority order (the first group's settings apply). Unknown devices use the `default` group.
#[utoipa::path(get, path = "/api/v1/clients", tag = "config",
    responses((status = 200, body = Items<ClientInfo>, description = "The result.")))]
async fn clients(State(b): State<Shared>, ext: axum::http::Extensions) -> axum::response::Response {
    // The config version for `If-Match` on writes (ADR-040), and the devices: both are
    // federated reads that wait on the cluster, so they run off the runtime (CLU-004).
    let bk = Arc::clone(&b);
    let (version, mut items) = match blocking(move || Ok((bk.config_version(), bk.clients()))).await
    {
        Ok(read) => read,
        Err(e) => return e.into_response(),
    };
    let etag = format!("\"{version}\"");
    // REQ: AGT-004 — a group-restricted agent sees its group's devices only.
    if let Some(g) = ext
        .get::<auth::Principal>()
        .and_then(|p| p.agent.as_ref())
        .and_then(|a| a.group.as_deref())
    {
        items.retain(|c| {
            c.groups.iter().any(|x| x == g) || c.effective_groups.iter().any(|x| x == g)
        });
    }
    (
        [(axum::http::header::ETAG, etag)],
        Json(Items {
            missing_nodes: Vec::new(),
            items,
        }),
    )
        .into_response()
}

/// Device anomalies: rate spikes, heavy volume to one domain, drift, beaconing (OBS-013).
///
/// Each finding compares a device with its own learned baseline (after a learning period,
/// 7 days by default) and carries the evidence: observed value, usual value ± spread, the
/// threshold, and the window. Findings are alert-only; WrenDNS never blocks on them.
/// Newest first. In a cluster every node's findings are included (each node learns from the
/// queries it answers), with `nodes` saying which found each. Each has a stable `id` for
/// acknowledging it (OBS-014); `acknowledged` says who did and when, and `acknowledged=false`
/// returns only the ones nobody has. A finding an anomaly mute matched (OBS-038) is left out
/// unless `muted=true`; it then carries `mutedBy`, the mute's name.
#[utoipa::path(get, path = "/api/v1/analytics/anomalies", tag = "stats",
    params(AnomalyParams),
    responses((status = 200, body = Items<AnomalyFinding>, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn anomalies(
    State(b): State<Shared>,
    Query(p): Query<AnomalyParams>,
) -> Result<Json<Items<AnomalyFinding>>, Problem> {
    let b = request_backend(&b);
    let now = b.now_unix_seconds();
    let since = time_param(
        p.since.as_deref(),
        now.saturating_sub(7 * 86_400),
        now,
        "since",
    )?;
    let want = p.acknowledged;
    let (mut items, missing_nodes) = tokio::task::spawn_blocking(move || {
        let items = b.anomalies(since);
        (items, b.missing_nodes())
    })
    .await
    .map_err(|e| Problem::internal(format!("anomalies: {e}")))?;
    if let Some(w) = want {
        items.retain(|f| f.acknowledged.is_some() == w);
    }
    // REQ: OBS-038 — muted findings are kept, but only listed when asked for.
    if !p.muted.unwrap_or(false) {
        items.retain(|f| f.muted_by.is_none());
    }
    Ok(Json(Items {
        items,
        missing_nodes,
    }))
}

/// Devices found on the network and active DHCPv4 leases (API-010, OPS-008; T8.2, T8.3, T51.3).
///
/// Own DHCPv4 leases when WrenDNS serves DHCP (`source = "dhcp"`, shaped by privacy level:
/// clear at level 0, hashed host names at level 1, counts only for non-admins and no host names
/// at level 2+), plus the DHCP clients of configured routers (`[[router]]`: UniFi, OPNsense,
/// and devices Home Assistant names) and names devices announce over mDNS (`[clients] mdns`),
/// each with the name the device has in WrenDNS and, with `[local] device_domain`, the name it
/// answers as in DNS.
#[utoipa::path(get, path = "/api/v1/dhcp/leases", tag = "config",
    responses((status = 200, body = Items<DhcpLease>, description = "The result.")))]
async fn dhcp_leases(
    State(b): State<Shared>,
    ext: axum::http::Extensions,
) -> Json<Items<DhcpLease>> {
    // REQ: API-010, CLU-002 (T24.41), OPS-008 (T51.3 stage 2) - router leases, mDNS names, and
    // own DHCP leases, shaped by privacy level (section 9.1).
    let is_admin = is_admin_session(&ext);
    let b = request_backend(&b);
    let (items, missing_nodes) = tokio::task::spawn_blocking(move || {
        let level = b.privacy_level();
        let items = dhcp_api::shape_leases(b.dhcp_leases(), level, is_admin);
        (items, b.missing_nodes())
    })
    .await
    .unwrap_or_default();
    Json(Items {
        items,
        missing_nodes,
    })
}

/// Networks on your network: subnets, VLANs, and how full they are (API-013; T22.2).
///
/// The LANs and VLANs your routers report (`[[router]]`, UniFi: subnet, VLAN, DHCP pool,
/// domain), then any client group's `networks` that no router reported. Each with the group
/// that covers it and how many known devices are in it (the routers' DHCP clients, Home
/// Assistant's devices, and mDNS names), so you can see which networks are filling up. Read
/// where the routers are read: a replica asks the primary and adds the networks it is directly
/// on; with the primary away it answers from its own data and `missingNodes` names the primary.
#[utoipa::path(get, path = "/api/v1/networks", tag = "config",
    responses((status = 200, body = Items<model::NetworkInfo>, description = "The result.")))]
async fn networks(State(b): State<Shared>) -> Json<Items<model::NetworkInfo>> {
    // REQ: API-013 (T24.41) - a replica asks the primary, which reads the routers.
    let b = request_backend(&b);
    let (items, missing_nodes) = tokio::task::spawn_blocking(move || {
        let items = b.networks();
        (items, b.missing_nodes())
    })
    .await
    .unwrap_or_default();
    Json(Items {
        items,
        missing_nodes,
    })
}

/// The public DNS resolvers the simple upstream picker offers (UPS-004; T24.36).
///
/// The built-in catalog (`presets/upstreams.toml`), one row per provider variant: its addresses
/// (plain, DNS over TLS, DNS over HTTPS), the TLS name, what it filters and a line on its
/// privacy, and whether this node has an IPv6 route (so the picker can grey IPv6 out). The
/// picker writes the upstreams and the `default` group through `PUT /api/v1/upstreams/{name}`
/// and `PUT /api/v1/upstream-groups/{name}`; this only reads. Presets that need a parameter (a
/// NextDNS profile) are listed with `simple` false.
#[utoipa::path(get, path = "/api/v1/upstream-presets", tag = "config",
    responses((status = 200, body = model::UpstreamPresets, description = "The result.")))]
async fn upstream_presets(State(b): State<Shared>) -> Json<model::UpstreamPresets> {
    Json(b.upstream_presets())
}

/// Domains devices contacted for the first time (OBS-009).
///
/// Each device's first-seen registrable domains (after its first day, so the initial learning
/// doesn't flood the feed), with a score for how machine-generated the name looks (DGA
/// likelihood, 0 to 1). Newest first. A device that contacts several high-scoring new domains
/// in an hour also shows up in `/analytics/anomalies` as `dga`.
#[utoipa::path(get, path = "/api/v1/analytics/new-domains", tag = "stats",
    params(NewDomainParams),
    responses((status = 200, body = Items<NewDomain>, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says which parameter and how to fix it.")))]
async fn new_domains(
    State(b): State<Shared>,
    Query(p): Query<NewDomainParams>,
) -> Result<Json<Items<NewDomain>>, Problem> {
    let now = b.now_unix_seconds();
    let since = time_param(p.since.as_deref(), now.saturating_sub(86_400), now, "since")?;
    Ok(Json(Items {
        missing_nodes: Vec::new(),
        items: b.new_domains(
            since,
            p.client.as_deref(),
            p.limit.unwrap_or(200).clamp(1, 2000),
        ),
    }))
}

/// Analytics over the query log in one query (`vqlog`, AGT-012).
///
/// A small pipe language: `from -24h | where status = blocked and group = kids | top 10 name`,
/// `from -7d | where client = 192.168.1.20 | bucket 1h | stats count, p95(latency)`,
/// `where name under roku.com | by client | stats count, distinct(name)`. Stages: `from TIME
/// [to TIME]`, `where FIELD OP VALUE [and …]` (fields name, client, group, status, qtype,
/// rcode, upstream, proto, latency, `upstream_latency`; ops =, !=, in (…), not in (…), and for
/// names ~ glob, has, under; for latencies >, >=, <, <= in ms), `bucket 5m|1h|1d`, `by KEY,
/// …` (name, domain, client, group, status, qtype, rcode, upstream, proto), `stats count,
/// distinct(KEY), avg|min|max|p50|p90|p95|p99(latency|upstream_latency|answers|bytes)`, `top N
/// KEY`, `sort COLUMN [asc|desc]`, `limit N` (≤ 200). The answer is a table, the query as
/// understood, and its cost; `dryRun=true` only estimates. Never SQL; read-only. A query that
/// would read more than 100 million logged queries is refused with a 400 (narrow the time or
/// filter).
#[utoipa::path(get, path = "/api/v1/analytics/vqlog", tag = "queries",
    params(VqlogParams),
    responses((status = 200, body = VqlogResult, description = "The result."), (status = 400, body = Problem, description = "Invalid request: problem+json says what's wrong in the query and how to fix it."),
        (status = 503, body = Problem, description = "The query log is off.")))]
async fn vqlog_query(
    State(b): State<Shared>,
    Query(p): Query<VqlogParams>,
) -> Result<Json<VqlogResult>, Problem> {
    let b = request_backend(&b);
    let q = vqlog::parse(&p.q).map_err(|e| {
        let p = Problem::invalid(format!("`q`: {}", e.message));
        if e.hint.is_empty() { p } else { p.hint(e.hint) }
    })?;
    let now = b.now_unix_seconds();
    let from = time_param(Some(q.from.as_deref().unwrap_or("-24h")), 0, now, "from")?;
    let to = time_param(q.to.as_deref(), 0, now, "to")?;
    let (from_us, to_us) = (from.saturating_mul(1_000_000), to.saturating_mul(1_000_000));
    let dry = p.dry_run.unwrap_or(false);
    let bk = Arc::clone(&b);
    let mut r = blocking(move || bk.vqlog(&q, from_us, to_us, dry)).await?;
    r.missing_nodes = b.missing_nodes();
    Ok(Json(r))
}

/// Alerts now (OBS-010).
///
/// The alerts firing at this moment and the last delivery to each destination (with its
/// error, if it failed). Rules are checked on the cluster's primary; on another node
/// `evaluating` is false. The destinations and rules themselves are configuration:
/// `GET /api/v1/config/entries?kind=alert_destination` and `kind=alert_rule`.
#[utoipa::path(get, path = "/api/v1/alerts", tag = "stats",
    responses((status = 200, body = model::AlertsStatus, description = "The result.")))]
async fn alerts_status(State(b): State<Shared>) -> Json<model::AlertsStatus> {
    Json(b.alerts_status())
}

/// The network inventory's status (DSC-014).
///
/// Whether the inventory runs on this node, and each discovery worker process. The inventory itself
/// (`GET /api/v1/discovery`) comes with T25.12.
#[utoipa::path(get, path = "/api/v1/discovery/status", tag = "stats",
    responses((status = 200, body = model::DiscoveryStatus, description = "The result.")))]
async fn discovery_status(State(b): State<Shared>) -> Json<model::DiscoveryStatus> {
    Json(b.discovery_status())
}

/// Network health store snapshot (DSC-004, API-901).
///
/// REQ: DSC-004, DSC-918, API-901 (T38.11; ADR-1131 point 2). Returns latest in-memory
/// infrastructure device presence and health, port state and 1-hour change counts, and Wi-Fi
/// signal, channel, and 24-hour roam counts (no place) from the node `[discovery]` designates.
/// Populated whenever discovery is enabled, even with `[cmdb_feed]` off; empty at privacy level
/// 2 or 3.
#[utoipa::path(get, path = "/api/v1/discovery/health", tag = "stats",
    responses((status = 200, body = observations_api::DiscoveryHealthResponse, description = "The health store snapshot.")))]
async fn discovery_health(State(b): State<Shared>) -> axum::response::Response {
    match tokio::task::spawn_blocking(move || b.discovery_health()).await {
        Ok(h) => Json(h).into_response(),
        Err(_) => Problem::internal("the discovery health read failed").into_response(),
    }
}

/// Authoritative zones (DNS-018).
///
/// The zones from `[[zone]]` in the configuration files: WrenDNS answers everything under
/// each one itself (NXDOMAIN for names it doesn't have), for the listed groups only when
/// `groups` is set (split horizon). Read-only here; zones live in the files.
#[utoipa::path(get, path = "/api/v1/zones", tag = "config",
    responses((status = 200, body = Items<ZoneInfo>, description = "The result.")))]
async fn zones(State(b): State<Shared>) -> Json<Items<ZoneInfo>> {
    Json(Items {
        missing_nodes: Vec::new(),
        items: b.zones(),
    })
}

/// Names on my network: the names WrenDNS answers itself.
///
/// Every local name with its records and where it's defined (`file`: read-only here; `api`:
/// editable with `PUT /records/{name}`). The `ETag` is the config version for `If-Match`.
#[utoipa::path(get, path = "/api/v1/records", tag = "config",
    responses((status = 200, body = Items<LocalName>, description = "The result.")))]
async fn local_names(State(b): State<Shared>) -> axum::response::Response {
    let etag = match config_etag(&b).await {
        Ok(etag) => etag,
        Err(e) => return e.into_response(),
    };
    (
        [(axum::http::header::ETAG, etag)],
        Json(Items {
            missing_nodes: Vec::new(),
            items: b.local_names(),
        }),
    )
        .into_response()
}

/// Domains sent to other DNS servers (conditional forwarding).
///
/// Each domain whose names are asked of specific servers instead of the public upstreams,
/// with where it's defined (`file` or `api`). The `ETag` is the config version for `If-Match`.
#[utoipa::path(get, path = "/api/v1/forwards", tag = "config",
    responses((status = 200, body = Items<ForwardInfo>, description = "The result.")))]
async fn forwards(State(b): State<Shared>) -> axum::response::Response {
    let etag = match config_etag(&b).await {
        Ok(etag) => etag,
        Err(e) => return e.into_response(),
    };
    (
        [(axum::http::header::ETAG, etag)],
        Json(Items {
            missing_nodes: Vec::new(),
            items: b.forwards(),
        }),
    )
        .into_response()
}

/// The configuration's upstreams, upstream groups, lists, and groups, with their sources.
///
/// Each definition in effect, with the same fields as in `wrendns.toml`, and where it comes
/// from (ADR-069): `file`, `added` (made through the UI or API), `override` (replaces the
/// config files' entry of the same name), or `hidden` (the files' entry is left out; listed so
/// it can be brought back). `DELETE` on an override's or a hidden entry's path brings the
/// files' version back.
///
/// Credentials never come back (API-014): upstream `headers` and `args`, and the password in a
/// URL (`https://me:<redacted>@host/`) read `<redacted>`, and `redacted` lists where. Sending
/// `<redacted>` back in a `PUT` keeps the stored value while the entry's destination (`url`,
/// `proxy`, `host`, `tls_server_name`, `tls_ca`, `bootstrap`, `tls_insecure_skip_verify`,
/// `spki_pins`, a destination's `type`) is unchanged; with a new destination the
/// credential has to be entered again (422 `credential_reentry_required`).
#[utoipa::path(get, path = "/api/v1/config/entries", tag = "config",
    params(EntriesQuery),
    responses((status = 200, body = Items<ConfigEntry>, description = "The entries, by kind and name.")))]
async fn config_entries(
    State(b): State<Shared>,
    Query(q): Query<EntriesQuery>,
    ext: axum::http::Extensions,
) -> Result<axum::response::Response, Problem> {
    // REQ: API-902 (ADR-956 §2) — the reserved kind `guarded` is read and written only through
    // `/api/v1/guarded`: the generic kind routes refuse it.
    if q.kind.as_deref() == Some("guarded") {
        return Err(Problem::new(
            crate::problem::Code::GuardedOnly,
            "`guarded` is a reserved kind: guarded settings are changed only through /api/v1/guarded",
        )
        .hint("GET /api/v1/guarded lists what is guarded and what is pending."));
    }
    let custom_filter = ext
        .get::<auth::Principal>()
        .filter(|p| p.is_custom_role)
        .cloned();
    if let Some(p) = &custom_filter
        && let Some(kind_str) = q.kind.as_deref()
    {
        let allowed = auth::roles::config_entry_object_kind(kind_str)
            .is_some_and(|ok| p.permissions.contains(ok, auth::Verb::Read));
        if !allowed {
            return Err(Problem::new(
                crate::problem::Code::Forbidden,
                format!(
                    "custom role `{}` lacks read permission for config kind `{kind_str}`",
                    p.role_name
                ),
            ));
        }
    }
    // A replica's entries come from its primary (CLU-002): the read waits on the cluster.
    let etag = config_etag(&b).await?;
    let bk = Arc::clone(&b);
    let mut items = blocking(move || Ok(bk.config_entries(q.kind.as_deref()))).await?;
    if let Some(p) = &custom_filter {
        items.retain(|e| {
            auth::roles::config_entry_object_kind(&e.kind)
                .is_some_and(|ok| p.permissions.contains(ok, auth::Verb::Read))
        });
    }
    // REQ: API-901 (T58.2) — the `ETag` is the configuration version read before the entries, so a
    // write that follows with `If-Match` is refused if anything changed after they were read.
    Ok((
        [(axum::http::header::ETAG, etag)],
        Json(Items {
            missing_nodes: Vec::new(),
            items,
        }),
    )
        .into_response())
}

/// Quick rules: per-device and per-group allow and block (T6.12, ADR-067).
///
/// Every rule with whom it applies to, its expiry and how long it has left, its note, who made
/// it, and where it's defined (`file` or `api`). Quick rules decide before any list: a device
/// rule beats a group rule beats an everyone rule. The `ETag` is the config version for
/// `If-Match`.
#[utoipa::path(get, path = "/api/v1/rules", tag = "config",
    responses((status = 200, body = Items<crate::model::RuleInfo>, description = "The result.")))]
async fn rules(State(b): State<Shared>) -> axum::response::Response {
    let etag = match config_etag(&b).await {
        Ok(etag) => etag,
        Err(e) => return e.into_response(),
    };
    // REQ: CLU-002 (#349) - the items are read the same way as the ETag (the primary's on a
    // replica), and off the runtime, as a replica may ask the primary for them.
    let bk = Arc::clone(&b);
    let items = match blocking(move || Ok(bk.rules())).await {
        Ok(items) => items,
        Err(e) => return e.into_response(),
    };
    (
        [(axum::http::header::ETAG, etag)],
        Json(Items {
            missing_nodes: Vec::new(),
            items,
        }),
    )
        .into_response()
}

/// Upstream servers with health and latency.
///
/// Every upstream with its stable ID, endpoint, groups, circuit-breaker state (`closed` means
/// healthy), request and failure counts, and smoothed answer time in milliseconds.
#[utoipa::path(get, path = "/api/v1/upstreams", tag = "config",
    responses((status = 200, body = Items<UpstreamInfo>, description = "The result.")))]
async fn upstreams(State(b): State<Shared>) -> Json<Items<UpstreamInfo>> {
    Json(Items {
        missing_nodes: Vec::new(),
        items: b.upstreams(),
    })
}

#[cfg(test)]
mod tests;
