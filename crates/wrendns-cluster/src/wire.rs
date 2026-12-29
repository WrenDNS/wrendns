//! Node-to-node messages (REQ: CLU-001, CLU-010; `spec/12` §3): protobuf (`prost`), each frame
//! a 4-byte big-endian length then the encoded [`Frame`]. Fields are only ever added (never
//! renumbered), so version N and N-1 interoperate: unknown fields are ignored.

use prost::Message;
use zeroize::Zeroize as _;

/// The protocol version this build speaks (CLU-010). Raised when a message changes meaning,
/// not when fields are added.
pub const PROTOCOL: u32 = 1;

/// Whether a peer's protocol works with ours: N and N-1 interoperate (`spec/12` §9), so a
/// rolling upgrade never splits the cluster. Further apart, the stream is refused.
pub fn protocol_compatible(peer: u32) -> bool {
    peer.abs_diff(PROTOCOL) <= 1
}
/// Largest frame accepted (snapshot manifests arrive later; blobs go over their own requests).
pub const MAX_FRAME: usize = 1 << 20;

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — cluster RPC kind for the primary pushing a new
/// `cloud_binding` copy (`BindingFile` JSON) to a full member outside the configuration manifest.
pub const CLOUD_BINDING_PUSH: &str = "cloud.binding.push";
/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — cluster RPC kind for a full member pulling the
/// primary's current `cloud_binding` copy when behind or reconnecting.
pub const CLOUD_BINDING_FETCH: &str = "cloud.binding.fetch";
/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — cluster RPC kind for a confirmed full member reporting
/// a confirmed `move_applied` to the primary so it records the `slug_moved` unlink marker.
pub const CLOUD_BINDING_SLUG_MOVED: &str = "cloud.binding.slug_moved";
/// REQ: CLD-902 (T36.5, `spec/14` §4, §4.4) — cluster RPC kind for the primary querying a full
/// member's cloud SPKI (creating the member's Ed25519 cloud key if absent) during device-code link.
pub const CLOUD_KEY_QUERY: &str = "cloud.key.query";
/// REQ: CLD-902 (T36.5, `spec/14` §4, §4.1, §4.5) — cluster RPC kind for a full member sending its
/// Ed25519 CSR to the primary for countersigning (`first` or expired `renew`) and tunnel relay.
pub const CLOUD_CERT_RELAY: &str = "cloud.cert.relay";
/// REQ: CLD-902 (T36.5, `spec/14` §4.4) — cluster RPC kind for the primary immediately telling a
/// full member named in `needs_new_key` to generate a new cloud key and request `first`.
pub const CLOUD_NEEDS_NEW_KEY: &str = "cloud.needs_new_key";

/// REQ: CLU-901 (T42.2, ADR-1123 point 5) - cluster RPC kind for a full member reading the primary's
/// device-link rows, outside the configuration manifest.
pub const DEVICE_LINKS_FETCH: &str = "device.links.fetch";

/// The first message on a stream, both ways.
#[derive(Clone, PartialEq, Message)]
pub struct Hello {
    #[prost(uint32, tag = "1")]
    pub protocol: u32,
    #[prost(string, tag = "2")]
    pub cluster_id: String,
    #[prost(string, tag = "3")]
    pub node_id: String,
    #[prost(string, tag = "4")]
    pub version: String,
    #[prost(string, tag = "5")]
    pub site: String,
    #[prost(bool, tag = "6")]
    pub eligible: bool,
    #[prost(string, repeated, tag = "7")]
    pub advertise: Vec<String>,
    /// The highest epoch this node has seen (CLU-005).
    #[prost(uint64, tag = "8")]
    pub epoch: u64,
    /// The config version it has applied (CLU-003).
    #[prost(uint64, tag = "9")]
    pub applied_seq: u64,
    #[prost(bool, tag = "10")]
    pub primary: bool,
    /// How this node's own configuration is managed: `gitops` or `file` (ADR-048).
    #[prost(string, tag = "11")]
    pub config_source: String,
    /// The Git commit of the configuration it serves (ADR-049).
    #[prost(string, tag = "12")]
    pub source_commit: String,
    /// REQ: CLU-005 (T24.38, ADR-1018) — a random id of the sending process, new at each start:
    /// a link that ends and comes back with another id was a restart, not a flapping link.
    /// Empty from a peer older than this field (prost skips unknown tags, so older peers ignore it).
    #[prost(string, tag = "13")]
    pub instance: String,
    /// REQ: DSC-908 (ADR-1096 point 5) - the gated shared sections and secret kinds this build
    /// knows (`gate::own_features`). Empty from a build older than this field: it knows none.
    #[prost(string, repeated, tag = "14")]
    pub features: Vec<String>,
    /// REQ: API-902 (T27.14g0, ADR-1113) - the URL this node's web UI and API answer on
    /// (`https://host:port`), so a card can link to another node. Empty from a build older than this
    /// field (prost skips unknown tags, so an older peer ignores it) and from a node that cannot name it.
    #[prost(string, tag = "15")]
    pub api_url: String,
}

/// A federated read (CLU-002, T5.6): `kind` names the call, `body` carries its arguments
/// (JSON). Answered on the same stream with the same `id`.
#[derive(Clone, PartialEq, Message)]
pub struct RpcRequest {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
}

/// REQ: CLU-003 (ADR-045 amended 2026-12-19) — the RPC of a forwarded identity change. Its request
/// and its answer carry passwords, codes and tokens, so both are wiped from memory when dropped.
pub const IDENTITY_KIND: &str = "api.identity";

impl Drop for RpcRequest {
    fn drop(&mut self) {
        if self.kind == IDENTITY_KIND {
            self.body.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct RpcResponse {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    /// Empty on success.
    #[prost(string, tag = "2")]
    pub error: String,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    /// REQ: CLU-003 — the body holds a secret (the answer to an [`IDENTITY_KIND`] request): it is
    /// wiped when dropped, on both nodes. An older peer skips the field.
    #[prost(bool, tag = "4")]
    pub secret: bool,
}

impl Drop for RpcResponse {
    fn drop(&mut self) {
        if self.secret {
            self.body.zeroize();
        }
    }
}

/// The cluster CA key, from the primary to an eligible node (ADR-051).
#[derive(Clone, PartialEq, Message)]
pub struct KeyShare {
    #[prost(string, tag = "1")]
    pub ca_key_pem: String,
    /// During a CA rotation, the new CA's key (T5.4c).
    #[prost(string, tag = "2")]
    pub next_ca_key_pem: String,
}

/// Sent every few seconds both ways; its absence marks a peer down.
#[derive(Clone, PartialEq, Message)]
#[allow(clippy::struct_excessive_bools)] // independent wire flags, each with its own tag
pub struct Heartbeat {
    /// Sender's clock (Unix ms), for lag display only.
    #[prost(uint64, tag = "1")]
    pub ts_ms: u64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(uint64, tag = "3")]
    pub applied_seq: u64,
    /// Queries per second over the last minute (CLU-008).
    #[prost(uint64, tag = "4")]
    pub qps: u64,
    /// The `ts_ms` of the last heartbeat received from this peer, echoed back, and how long
    /// ago it arrived: the peer computes the round-trip time from them.
    #[prost(uint64, tag = "5")]
    pub echo_ms: u64,
    #[prost(uint32, tag = "6")]
    pub echo_delay_ms: u32,
    /// Serving DNS: listeners bound and not shutting down.
    #[prost(bool, tag = "7")]
    pub ready: bool,
    /// SERVFAIL answers per thousand over the last minute.
    #[prost(uint32, tag = "8")]
    pub servfail_permille: u32,
    /// Upstream p90 this hour, in microseconds.
    #[prost(uint64, tag = "9")]
    pub p90_us: u64,
    #[prost(uint64, tag = "10")]
    pub uptime_s: u64,
    /// The Git commit of the configuration it serves (ADR-049), if the cluster's config
    /// comes from Git.
    #[prost(string, tag = "11")]
    pub source_commit: String,
    /// The CAs it trusts, as [`crate::pki::trust_fp`] (CA rotation readiness, T5.4c).
    #[prost(string, tag = "12")]
    pub trust_fp: String,
    /// The fingerprint of the CA that issued its certificate (T5.4c).
    #[prost(string, tag = "13")]
    pub issuer_fp: String,
    /// The machine it runs on, sampled every 15 s (T6.11). Absent from older nodes.
    #[prost(message, optional, boxed, tag = "14")]
    pub host: Option<Box<HostStats>>,
    /// REQ: CLU-008 (T6.14) — where it runs in Kubernetes (the downward API's node and pod
    /// names); empty outside Kubernetes or from older nodes.
    #[prost(string, tag = "15")]
    pub kube_node: String,
    #[prost(string, tag = "16")]
    pub pod: String,
    /// When this process started (Unix ms): a change means it restarted.
    #[prost(uint64, tag = "17")]
    pub started_ms: u64,
    /// Its cache: entries, and hits per thousand lookups over the last minute.
    #[prost(uint64, optional, tag = "18")]
    pub cache_entries: Option<u64>,
    #[prost(uint32, optional, tag = "19")]
    pub cache_hit_permille: Option<u32>,
    /// REQ: OPS-010 (T13.4) — when its maintenance window ends (Unix ms, its clock); 0 when it
    /// isn't in maintenance, and from older nodes. The reason, who started it, and when.
    #[prost(uint64, tag = "20")]
    pub maintenance_until_ms: u64,
    #[prost(string, tag = "21")]
    pub maintenance_reason: String,
    #[prost(string, tag = "22")]
    pub maintenance_by: String,
    #[prost(uint64, tag = "23")]
    pub maintenance_since_ms: u64,
    /// REQ: CLU-013 (T13.2) — it takes part in staged rollouts (it can be a canary). False
    /// from older nodes, which are only ever sent stable versions.
    #[prost(bool, tag = "24")]
    pub rollouts: bool,
    /// REQ: CLU-013 — why it couldn't apply the newest version, if it couldn't (the rollout
    /// guard reads it). Empty from older nodes.
    #[prost(string, tag = "25")]
    pub sync_error: String,
    /// REQ: CLU-013 — one of its own listener probes is failing (the rollout guard reads it).
    #[prost(bool, tag = "26")]
    pub probe_failing: bool,
    /// REQ: CLU-013 — while it runs a canary version: the stable version (`seq`) that one
    /// would replace, so nodes still on stable don't count as behind during a bake. 0 otherwise
    /// (and from older nodes).
    #[prost(uint64, tag = "27")]
    pub canary_of: u64,
    /// REQ: CLU-008 — the queries it answered over the last minute: `qps` rounds down, so a
    /// node under 1 q/s showed 0. Absent from older nodes (read as `qps` × 60).
    #[prost(uint64, optional, tag = "28")]
    pub queries_last_minute: Option<u64>,
    /// REQ: CLU-014 (ADR-151) — it understands failover drills (false from older nodes, which
    /// a drill report lists as missing).
    #[prost(bool, tag = "29")]
    pub drills: bool,
    /// REQ: CLU-014 — the drill it runs, if any: its ID, start, and end (Unix ms, its clock);
    /// every node records a window for it while it lasts.
    #[prost(string, tag = "30")]
    pub drill_id: String,
    #[prost(uint64, tag = "31")]
    pub drill_since_ms: u64,
    #[prost(uint64, tag = "32")]
    pub drill_until_ms: u64,
    /// REQ: CLU-015 (ADR-903 §6) — the newest secrets head this node holds (the primary's is the
    /// cluster's). Absent from older nodes, which ignore the tags.
    #[prost(message, optional, tag = "33")]
    pub secrets_head: Option<SecretsHeadMsg>,
    /// REQ: CLU-015 — the head of this node's own store after it applied the primary's rows.
    #[prost(message, optional, tag = "34")]
    pub secrets_applied: Option<SecretsHeadMsg>,
    /// REQ: CLU-015 — live secrets this node can't read (encrypted under a key it doesn't have).
    #[prost(uint32, tag = "35")]
    pub secrets_unreadable: u32,
    /// REQ: CLU-015 — secrets the primary holds but couldn't decrypt for this answer ("held").
    #[prost(uint32, tag = "36")]
    pub secrets_held: u32,
    /// REQ: CLU-015 — configuration paths this node refuses to read as credentials (at most 32).
    #[prost(string, repeated, tag = "37")]
    pub credential_issues: Vec<String>,
    /// REQ: CLU-015 — names its node-local fields reference (at most 128), so `DELETE` checks them.
    #[prost(string, repeated, tag = "38")]
    pub secret_refs: Vec<String>,
    /// REQ: OBS-010 (T24.5, fork #2) — for a replica: how long it has gone without a heartbeat
    /// from its primary, in seconds (absent when it reaches the primary or is the primary, and
    /// from older nodes, which ignore the tag).
    #[prost(uint64, optional, tag = "40")]
    pub primary_silent_s: Option<u64>,
    /// REQ: CLU-005 (ADR-051) — whether the sender is the primary now. A Hello says it only when a
    /// stream opens, so a promotion after that is seen only here. Absent from older nodes (`None`):
    /// the flag a peer already holds stays.
    #[prost(bool, optional, tag = "39")]
    pub primary: Option<bool>,
    /// REQ: CLU-001 (ADR-960) — the members the sender has heard from within the `up` window, and
    /// how long ago. A replica in manual failover has a stream only to its primary, so this is how
    /// it learns that the other replicas are up. Absent from older nodes, which ignore the tag.
    #[prost(message, repeated, tag = "41")]
    pub peers: Vec<PeerHealth>,
    /// REQ: API-902 (T27.14g0, ADR-1113) - the sender's API URL as it is now, so a change of the API
    /// address (a confirmed move) reaches the others within a heartbeat. Absent from older nodes: the
    /// URL a peer holds from its Hello stays. An empty string is "no URL".
    #[prost(string, optional, tag = "42")]
    pub api_url: Option<String>,
    /// REQ: OPS-903, CLU-902 (T43.4, ADR-1124 point 11, design 6.2) - the sender's update helper as
    /// its node reads it (absent from older nodes, which ignore the tag, and from a node that does not
    /// read one yet).
    #[prost(message, optional, tag = "43")]
    pub update_helper: Option<UpdateHelperMsg>,
    /// REQ: OPS-903, CLU-902 (T43.4) - the helper's last job, from its `status.json`.
    #[prost(message, optional, tag = "44")]
    pub update_job: Option<UpdateJobMsg>,
    /// REQ: CLU-902 (T43.4) - the last update order this node took or refused, and what came of it.
    #[prost(message, optional, tag = "45")]
    pub update_order: Option<UpdateOrderMsg>,
    /// REQ: CLU-902 (T43.4, T43.5; ADR-1124 point 16) - the rollout record, stamped `(epoch, rev)`,
    /// carried by the primary only. A node reads it from the member it knows as primary.
    #[prost(message, optional, tag = "46")]
    pub update_rollout: Option<UpdateRolloutMsg>,
    /// REQ: CLU-902 (T43.4, ADR-1124 point 11, ADR-1125 point 19d) - whether the sender is an
    /// emergency primary now (`Role::Emergency`, ADR-048). The Hello's `config_source` stays as it
    /// was when the stream opened, so a promotion to emergency primary after that is seen only here.
    /// Absent from older nodes (`None`): the flag a peer already holds stays.
    #[prost(bool, optional, tag = "47")]
    pub emergency: Option<bool>,
    /// REQ: CLU-902, OPS-010 (T43.5, ADR-1125 point 21m) - the update rollout that owns the
    /// sender's maintenance window, if one does: the primary tells a step's window from an
    /// operator's by this, never by the free-text `maintenance_by`. Absent from older nodes and for
    /// a window no rollout owns.
    #[prost(string, optional, tag = "48")]
    pub maintenance_update: Option<String>,
    /// REQ: CLU-005 (ADR-1130, 3c) - the replica the primary names as its election fallback, sent by
    /// the primary only; absent when it names none and from older nodes. Shown on the Cluster page
    /// (it also covers manual failover); the election never reads it (the name there comes from
    /// the renewal ask).
    #[prost(string, optional, tag = "49")]
    pub fallback: Option<String>,
    /// REQ: CLU-005 (ADR-1130, 3c) - the sender's data epoch (`local_state().epoch`), which `epoch`
    /// (the larger of the role epoch and the data epoch) does not give: the primary ranks replicas
    /// by `(applied_epoch, applied_seq)`, the pair the vote check compares. Absent from older nodes.
    #[prost(uint64, optional, tag = "50")]
    pub applied_epoch: Option<u64>,
    /// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the `(epoch, seq)` head of this node's stored
    /// `cloud_binding` copy, so full members detect a missed push and catch up via
    /// [`CLOUD_BINDING_FETCH`]. Absent when unlinked and from older nodes (which ignore tag 51).
    #[prost(message, optional, tag = "51")]
    pub cloud_binding_head: Option<CloudBindingHeadMsg>,
    /// REQ: CLU-902, OPS-004 (ADR-1125 point 31, issue #323) - the newest release index this node
    /// verified, as a summary: every node shows the primary's, so the cluster says one thing and
    /// the primary's plan is the one the screen names. Absent before the node's first check and
    /// from older nodes (which ignore tag 52): a node that reads none from the primary shows its
    /// own index, as before.
    #[prost(message, optional, tag = "52")]
    pub update_latest: Option<UpdateLatestMsg>,
    /// REQ: CLU-901 (T42.2, ADR-1123 point 5) - the version of the device-link rows this node has
    /// applied; the primary's says which is the latest. Absent from older nodes (which ignore tag
    /// 53) and from a node that can't read its rows.
    #[prost(message, optional, tag = "53")]
    pub links_head: Option<LinksHeadMsg>,
}

/// REQ: CLU-901 (T42.2) - [`crate::links::LinksHead`]: no row and no secret.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct LinksHeadMsg {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub digest: Vec<u8>,
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) - the newest verified release as a node's heartbeat
/// carries it: for display only. Nothing is installed or planned from it; the plan is the
/// primary's own, from its own verified index.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateLatestMsg {
    #[prost(string, tag = "1")]
    pub version: String,
    #[prost(string, tag = "2")]
    pub commit: String,
    #[prost(string, tag = "3")]
    pub channel: String,
    #[prost(string, tag = "4")]
    pub date: String,
    /// The release notes address, empty when none.
    #[prost(string, tag = "5")]
    pub notes_url: String,
    /// When the node read the index (Unix seconds, the node's clock).
    #[prost(uint64, tag = "6")]
    pub checked_s: u64,
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — the `(epoch, seq)` head of `cloud_binding` carried in
/// [`Heartbeat::cloud_binding_head`]. Holds no binding fields or secrets.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct CloudBindingHeadMsg {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
}

/// REQ: OPS-903, CLU-902 (T43.4, design 6.2) - a node's update helper as the node reads it: the
/// socket, the helper's `status.json` and the node's own switch.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateHelperMsg {
    /// `absent`, `present`, `unreachable`, `off` or `units_outdated`.
    #[prost(string, tag = "1")]
    pub state: String,
    /// What turns updates from the UI off on the node: `marker` (`update-helper disable`), `file`
    /// (`[updates] from_ui = false` in the files), `environment` (the unit's environment) and `ui`
    /// (the node-managed switch, which is not a lock).
    #[prost(string, repeated, tag = "2")]
    pub off_by: Vec<String>,
    /// The helper's version and its installed units version, from `status.json`.
    #[prost(string, tag = "3")]
    pub helper_version: String,
    #[prost(uint32, tag = "4")]
    pub units: u32,
    /// The severe note the helper's status gave (`restore_mismatch`), empty when none.
    #[prost(string, tag = "5")]
    pub note: String,
    /// REQ: CLU-902 (T43.5, design 6.3, 6.10) - how the node is installed (`native`, `container`,
    /// `helm`), its build's channel and the target triple it was compiled for, so the primary's
    /// plan skips containers, Helm, other channels and targets the index has no asset for. Empty
    /// from a T43.4 build, which the plan reads as "update this node by hand".
    #[prost(string, tag = "6")]
    pub install: String,
    #[prost(string, tag = "7")]
    pub channel: String,
    #[prost(string, tag = "8")]
    pub target: String,
}

/// REQ: OPS-903, CLU-902 (T43.4, ADR-1124 point 8) - the helper's last job, as `status.json` shows it.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateJobMsg {
    #[prost(string, tag = "1")]
    pub id: String,
    /// `downloading`, `verifying`, `installing`, `waiting_ready` or `probation` (mid-job), or a
    /// terminal state.
    #[prost(string, tag = "2")]
    pub state: String,
    /// The helper's code (`start_failed`, `service_failed`, ...), empty when none.
    #[prost(string, tag = "3")]
    pub code: String,
    #[prost(string, tag = "4")]
    pub from_version: String,
    #[prost(string, tag = "5")]
    pub to_version: String,
    /// When the job started (Unix seconds, the node's clock).
    #[prost(uint64, tag = "6")]
    pub started_s: u64,
    /// While in probation: when it is judged at the latest (Unix seconds); 0 otherwise.
    #[prost(uint64, tag = "7")]
    pub probation_until_s: u64,
}

/// REQ: CLU-902 (T43.4, design 6.4 step 1) - the last `update.*` order a node took or refused.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateOrderMsg {
    #[prost(string, tag = "1")]
    pub rollout_id: String,
    #[prost(uint32, tag = "2")]
    pub step: u32,
    /// `update.step`, `update.commit`, `update.restore` or `update.extend`.
    #[prost(string, tag = "3")]
    pub kind: String,
    /// `refused` (the node's own checks: `step_refused`), `asked` (sent to the helper), `answered`
    /// (the helper took it) or `helper_refused` (the helper refused it, with its code).
    #[prost(string, tag = "4")]
    pub outcome: String,
    /// The reason or the helper's code.
    #[prost(string, tag = "5")]
    pub code: String,
    /// The helper's job ID, when it answered with one.
    #[prost(string, tag = "6")]
    pub job_id: String,
    /// When (Unix ms, the node's clock).
    #[prost(uint64, tag = "7")]
    pub at_ms: u64,
}

/// REQ: CLU-902 (T43.4, T43.5; ADR-1124 point 16, design 6.9) - the rollout record as the primary's
/// heartbeat carries it. T43.4 reads the fields a node checks an order against; T43.5 writes them.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateRolloutMsg {
    #[prost(string, tag = "1")]
    pub id: String,
    /// The stamp, under the primary's lease.
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(uint64, tag = "3")]
    pub rev: u64,
    /// `running`, `paused`, `stopped`, `cancelled`, `finished` or `finished_with_skips`.
    #[prost(string, tag = "4")]
    pub state: String,
    /// The number of the step under way (0: none).
    #[prost(uint32, tag = "5")]
    pub current: u32,
    #[prost(message, repeated, tag = "6")]
    pub steps: Vec<UpdateStepMsg>,
    /// REQ: CLU-902 (T43.5, design 6.9) - what a primary needs to resume the rollout: the target
    /// and its commit and channel, who started it, on which node and why, the bake, the reason
    /// for a pause or a stop and since when, when it started and when it last advanced (a record
    /// that has not advanced for 60 minutes is not resumed), and a single node's acknowledged gap.
    #[prost(string, tag = "7")]
    pub target_version: String,
    #[prost(string, tag = "8")]
    pub target_commit: String,
    #[prost(string, tag = "9")]
    pub channel: String,
    #[prost(string, tag = "10")]
    pub by: String,
    #[prost(string, tag = "11")]
    pub entry: String,
    #[prost(string, tag = "12")]
    pub why: String,
    #[prost(uint32, tag = "13")]
    pub bake_secs: u32,
    /// `too_few_nodes`, `cluster_pinned`, `config_bake`, `drill_running`, `node_offline`,
    /// `paused_too_long`, `stale`, `step_failed`, `timed_out`, `index_moved`, `helper_missing`,
    /// `handover_unsafe`, `handover_failed`, `handover_timed_out`, `cancelled`; empty when none.
    #[prost(string, tag = "14")]
    pub reason: String,
    /// When the pause or stop began (Unix seconds, the primary's clock).
    #[prost(uint64, tag = "15")]
    pub since_s: u64,
    #[prost(uint64, tag = "16")]
    pub started_s: u64,
    #[prost(uint64, tag = "17")]
    pub advanced_s: u64,
    #[prost(bool, tag = "18")]
    pub dns_gap_acknowledged: bool,
}

/// REQ: CLU-902 (T43.4) - one node's step in the rollout record.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct UpdateStepMsg {
    #[prost(uint32, tag = "1")]
    pub number: u32,
    #[prost(string, tag = "2")]
    pub node_id: String,
    #[prost(string, tag = "3")]
    pub state: String,
    /// The helper's job ID for this step, once the node reported one.
    #[prost(string, tag = "4")]
    pub job_id: String,
    /// Continue without this node (ADR-1124 point 17): the others ignore its mid-job claim.
    #[prost(bool, tag = "5")]
    pub skipped: bool,
    /// REQ: CLU-902 (T43.5, design 6.4, 6.5) - the helper's code or the guard's reason (at most
    /// 24 bytes); the step is the primary's own (it hands over first, or updates in place); when
    /// it was ordered, when its bake began, when it began to settle and the start time it settles
    /// on (Unix seconds; a node counted as lost until its start time holds for the bake, then
    /// `settled`); when a primary's hand-over began. An ended step keeps only its code and the
    /// settling fields, so 64 members fit the 8 KiB bound.
    #[prost(string, tag = "6")]
    pub code: String,
    #[prost(bool, tag = "7")]
    pub primary: bool,
    #[prost(uint64, tag = "8")]
    pub ordered_s: u64,
    #[prost(uint64, tag = "9")]
    pub bake_from_s: u64,
    #[prost(uint64, tag = "10")]
    pub settle_from_s: u64,
    #[prost(uint64, tag = "11")]
    pub node_started_s: u64,
    #[prost(uint64, tag = "12")]
    pub handover_s: u64,
    #[prost(bool, tag = "13")]
    pub settled: bool,
}

/// REQ: CLU-902 (ADR-1124 point 16) - the largest rollout record a node keeps (8 KiB for 64 members).
pub const UPDATE_ROLLOUT_MAX_BYTES: usize = 8 * 1024;
pub const UPDATE_ROLLOUT_MAX_STEPS: usize = 64;

impl UpdateRolloutMsg {
    /// REQ: CLU-902 (ADR-1124 point 16) - within the bound a node keeps: at most 64 steps and
    /// 8 KiB encoded.
    pub fn within_bounds(&self) -> bool {
        self.steps.len() <= UPDATE_ROLLOUT_MAX_STEPS
            && self.encoded_len() <= UPDATE_ROLLOUT_MAX_BYTES
    }
}

/// REQ: CLU-001 (ADR-960) — what a node tells its peers about another member it hears from (a relay).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct PeerHealth {
    #[prost(string, tag = "1")]
    pub node_id: String,
    /// How long ago the sender last heard it, in milliseconds.
    #[prost(uint64, tag = "2")]
    pub age_ms: u64,
    #[prost(bool, tag = "3")]
    pub ready: bool,
    #[prost(uint64, tag = "4")]
    pub applied_seq: u64,
}

/// REQ: CLU-015 (ADR-903 §6) — a secrets head on the wire: the highest stamp and the BLAKE3
/// digest of the sorted `(name, kind, stamp, deleted)` list. Holds no value.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SecretsHeadMsg {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub digest: Vec<u8>,
}

/// REQ: CLU-008 (T6.11) — the resources of the machine a node runs on, for monitoring and
/// triage. Each value is optional: absent means the node couldn't read it (another OS, a
/// locked-down container), never zero. Sizes are bytes; ratios are permille.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HostStats {
    /// When it was sampled (the sender's clock, Unix ms).
    #[prost(uint64, tag = "1")]
    pub ts_ms: u64,
    #[prost(uint64, optional, tag = "2")]
    pub mem_total: Option<u64>,
    /// `MemAvailable`: what can be used without swapping.
    #[prost(uint64, optional, tag = "3")]
    pub mem_available: Option<u64>,
    #[prost(uint64, optional, tag = "4")]
    pub swap_total: Option<u64>,
    #[prost(uint64, optional, tag = "5")]
    pub swap_free: Option<u64>,
    /// The container's memory limit (cgroup), when it has one.
    #[prost(uint64, optional, tag = "6")]
    pub cgroup_mem_limit: Option<u64>,
    #[prost(uint64, optional, tag = "7")]
    pub cgroup_mem_current: Option<u64>,
    /// Processes the kernel killed in this cgroup for lack of memory, ever.
    #[prost(uint64, optional, tag = "8")]
    pub oom_kills: Option<u64>,
    /// This process's resident memory.
    #[prost(uint64, optional, tag = "9")]
    pub process_rss: Option<u64>,
    #[prost(uint32, optional, tag = "10")]
    pub cpus: Option<u32>,
    /// Load averages over 1, 5, and 15 minutes, times 1000.
    #[prost(uint32, optional, tag = "11")]
    pub load1_milli: Option<u32>,
    #[prost(uint32, optional, tag = "12")]
    pub load5_milli: Option<u32>,
    #[prost(uint32, optional, tag = "13")]
    pub load15_milli: Option<u32>,
    /// Host CPU busy over the last sample interval.
    #[prost(uint32, optional, tag = "14")]
    pub cpu_permille: Option<u32>,
    /// The container's CPU quota in thousandths of a core (`cpu.max`), when limited.
    #[prost(uint32, optional, tag = "15")]
    pub cgroup_cpu_quota_milli: Option<u32>,
    /// Share of the last interval the container was throttled by its quota.
    #[prost(uint32, optional, tag = "16")]
    pub throttled_permille: Option<u32>,
    /// The filesystem holding the data directory.
    #[prost(uint64, optional, tag = "17")]
    pub disk_total: Option<u64>,
    #[prost(uint64, optional, tag = "18")]
    pub disk_free: Option<u64>,
    #[prost(uint64, optional, tag = "19")]
    pub qlog_bytes: Option<u64>,
    #[prost(uint64, optional, tag = "20")]
    pub snapshot_bytes: Option<u64>,
    /// Bytes this process wrote to storage per second over the last interval.
    #[prost(uint64, optional, tag = "21")]
    pub write_bytes_per_s: Option<u64>,
    #[prost(uint64, optional, tag = "22")]
    pub host_uptime_s: Option<u64>,
    /// The hottest thermal zone, in thousandths of a degree Celsius.
    #[prost(int32, optional, tag = "23")]
    pub temp_millic: Option<i32>,
    #[prost(string, tag = "24")]
    pub os: String,
    #[prost(string, tag = "25")]
    pub kernel: String,
    #[prost(string, tag = "26")]
    pub arch: String,
    #[prost(uint32, optional, tag = "27")]
    pub open_fds: Option<u32>,
    #[prost(uint32, optional, tag = "28")]
    pub max_fds: Option<u32>,
    #[prost(uint32, optional, tag = "29")]
    pub threads: Option<u32>,
    /// Sources that couldn't be read (e.g. `cgroup`, `thermal`), so "absent" can be explained.
    #[prost(string, repeated, tag = "30")]
    pub unavailable: Vec<String>,
}

/// A signed cluster manifest (CLU-003, `crate::sync`): the primary sends it on connect and
/// whenever it changes.
#[derive(Clone, PartialEq, Message)]
pub struct ManifestMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub json: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
}

/// REQ: CLU-005 (T24.38, ADR-1018) - the last frame of a stream that its sender ends on purpose
/// (it moves its main link to another node, or back to the primary): the receiver does not
/// count the end as a link drop. A crash, a timeout or a broken connection cannot send it. An
/// older peer skips it (prost ignores the unknown field) and counts the end as it always did.
#[derive(Clone, PartialEq, Message)]
pub struct Leaving {}

/// REQ: CLU-903 (T51.6; ADR-1132) — a DHCP lease-replication or serving-record message carried on
/// its own bounded per-peer lane of the cluster stream so lease traffic never starves election
/// RPCs (`elect.ask`, 2 s deadline). `epoch` is the sender's cluster epoch so the receiver fences
/// a stale primary (`Cluster::observe_peer_epoch`) before delivering or acknowledging the message.
/// An older peer skips unknown tag 8 (prost ignores unknown fields).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DhcpFrame {
    #[prost(uint64, tag = "1")]
    pub epoch: u64,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(bytes = "vec", tag = "3")]
    pub payload: Vec<u8>,
}

/// One message on a stream.
#[derive(Clone, PartialEq, Message)]
pub struct Frame {
    #[prost(oneof = "Body", tags = "1, 2, 3, 4, 5, 6, 7, 8")]
    pub body: Option<Body>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
// A frame is built, encoded and dropped at once; boxing the heartbeat would change every call site.
#[allow(clippy::large_enum_variant)]
pub enum Body {
    #[prost(message, tag = "1")]
    Hello(Hello),
    #[prost(message, tag = "2")]
    Heartbeat(Heartbeat),
    #[prost(message, tag = "3")]
    Manifest(ManifestMsg),
    #[prost(message, tag = "4")]
    KeyShare(KeyShare),
    #[prost(message, tag = "5")]
    RpcRequest(RpcRequest),
    #[prost(message, tag = "6")]
    RpcResponse(RpcResponse),
    #[prost(message, tag = "7")]
    Leaving(Leaving),
    #[prost(message, tag = "8")]
    Dhcp(DhcpFrame),
}

/// A frame with its length prefix.
pub fn encode(f: &Frame) -> Vec<u8> {
    let body = f.encode_to_vec();
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Splits complete frames off the front of `buf` (incomplete bytes stay for the next read).
pub fn decode_all(buf: &mut Vec<u8>) -> Result<Vec<Frame>, String> {
    let mut out = Vec::new();
    while let Some(len) = buf.first_chunk::<4>().map(|b| u32::from_be_bytes(*b)) {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len > MAX_FRAME {
            return Err(format!("frame of {len} bytes is over the limit"));
        }
        if buf.len() < 4 + len {
            break;
        }
        let f = Frame::decode(&buf[4..4 + len]).map_err(|e| format!("bad frame: {e}"))?;
        buf.drain(..4 + len);
        out.push(f);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLU-010 — N and N-1 interoperate both ways; two versions apart don't.
    #[test]
    fn clu_010_protocols_one_version_apart_interoperate() {
        assert!(protocol_compatible(PROTOCOL));
        assert!(protocol_compatible(PROTOCOL + 1));
        assert!(protocol_compatible(PROTOCOL - 1));
        assert!(!protocol_compatible(PROTOCOL + 2));
    }

    // REQ: DSC-908 - the announced features round-trip, and a Hello from a build older than the
    // field decodes with none (it knows no gated feature).
    #[test]
    fn dsc_908_hello_features_round_trip_and_default_to_none() {
        let h = Hello {
            features: vec!["pem_secrets".into()],
            ..Hello::default()
        };
        assert_eq!(Hello::decode(&h.encode_to_vec()[..]).unwrap(), h);
        let old = Hello {
            version: "1.1.0-edge.40".into(),
            ..Hello::default()
        };
        let back = Hello::decode(&old.encode_to_vec()[..]).unwrap();
        assert_eq!(back.features, Vec::<String>::new());
    }

    /// A heartbeat as a build from before T43.4 decodes it: the tags it knows, none of 43 to 46.
    #[derive(Clone, PartialEq, Message)]
    struct HeartbeatN1 {
        #[prost(uint64, tag = "1")]
        ts_ms: u64,
        #[prost(uint64, tag = "2")]
        epoch: u64,
        #[prost(bool, tag = "7")]
        ready: bool,
        #[prost(bool, optional, tag = "39")]
        primary: Option<bool>,
        #[prost(string, optional, tag = "42")]
        api_url: Option<String>,
    }

    // REQ: CLU-902, OPS-903, CLU-010 (T43.4 AC 3) - the update fields round-trip; an older peer
    // decodes a heartbeat that carries them and reads every field it knows unchanged (N-1); and a
    // heartbeat from an older peer reads as no helper, no job, no order and no record.
    #[test]
    fn clu_902_heartbeat_update_fields_and_an_older_peer() {
        let hb = Heartbeat {
            ts_ms: 7,
            epoch: 3,
            ready: true,
            primary: Some(true),
            api_url: Some("https://192.0.2.7:8443".into()),
            update_helper: Some(UpdateHelperMsg {
                state: "off".into(),
                off_by: vec!["marker".into(), "ui".into()],
                helper_version: "1.4.0".into(),
                units: 1,
                note: String::new(),
                ..UpdateHelperMsg::default()
            }),
            update_job: Some(UpdateJobMsg {
                id: "a".repeat(32),
                state: "probation".into(),
                code: String::new(),
                from_version: "1.3.0".into(),
                to_version: "1.4.0".into(),
                started_s: 100,
                probation_until_s: 5500,
            }),
            update_order: Some(UpdateOrderMsg {
                rollout_id: "r1".into(),
                step: 2,
                kind: "update.step".into(),
                outcome: "refused".into(),
                code: "not_primary".into(),
                job_id: String::new(),
                at_ms: 9,
            }),
            update_rollout: Some(UpdateRolloutMsg {
                id: "r1".into(),
                epoch: 3,
                rev: 4,
                state: "running".into(),
                current: 2,
                steps: vec![UpdateStepMsg {
                    number: 2,
                    node_id: "pi-b".into(),
                    state: "running".into(),
                    job_id: String::new(),
                    skipped: false,
                    ..UpdateStepMsg::default()
                }],
                ..UpdateRolloutMsg::default()
            }),
            update_latest: Some(UpdateLatestMsg {
                version: "1.4.0-edge.277".into(),
                commit: "abc1234".into(),
                channel: "edge".into(),
                date: "2026-12-10".into(),
                notes_url: String::new(),
                checked_s: 1_000,
            }),
            emergency: Some(true),
            ..Heartbeat::default()
        };
        let bytes = hb.encode_to_vec();
        assert_eq!(Heartbeat::decode(&bytes[..]).unwrap(), hb);
        let old = HeartbeatN1::decode(&bytes[..]).unwrap();
        assert_eq!(
            old,
            HeartbeatN1 {
                ts_ms: 7,
                epoch: 3,
                ready: true,
                primary: Some(true),
                api_url: Some("https://192.0.2.7:8443".into()),
            }
        );
        let from_old = Heartbeat::decode(&old.encode_to_vec()[..]).unwrap();
        assert_eq!(from_old.update_helper, None);
        assert_eq!(from_old.update_job, None);
        assert_eq!(from_old.update_order, None);
        assert_eq!(from_old.update_rollout, None);
        // REQ: CLU-902 (ADR-1125 point 31) - an older peer's heartbeat has no summary.
        assert_eq!(from_old.update_latest, None);
        assert_eq!(from_old.emergency, None);
        assert!(from_old.ready);
    }

    // REQ: CLU-902 (ADR-1125 point 31) - a node from before the release summary decodes a heartbeat
    // that carries it (tag 52) and reads every field it knows unchanged, and a new node reads the
    // old node's heartbeat as "no summary".
    #[test]
    fn clu_902_old_node_accepts_new_heartbeat() {
        let hb = Heartbeat {
            ts_ms: 9,
            epoch: 2,
            ready: true,
            primary: Some(true),
            api_url: Some("https://192.0.2.9:8443".into()),
            update_latest: Some(UpdateLatestMsg {
                version: "1.4.0-edge.277".into(),
                checked_s: 5,
                ..UpdateLatestMsg::default()
            }),
            ..Heartbeat::default()
        };
        let old = HeartbeatN1::decode(&hb.encode_to_vec()[..]).unwrap();
        assert_eq!(old.ts_ms, 9);
        assert_eq!(old.primary, Some(true));
        let from_old = Heartbeat::decode(&old.encode_to_vec()[..]).unwrap();
        assert_eq!(from_old.update_latest, None);
    }

    /// The rollout record and a step as a T43.4 build decodes them: tags 1 to 6 and 1 to 5.
    #[derive(Clone, PartialEq, Message)]
    struct RolloutT434 {
        #[prost(string, tag = "1")]
        id: String,
        #[prost(uint64, tag = "2")]
        epoch: u64,
        #[prost(uint64, tag = "3")]
        rev: u64,
        #[prost(string, tag = "4")]
        state: String,
        #[prost(uint32, tag = "5")]
        current: u32,
        #[prost(message, repeated, tag = "6")]
        steps: Vec<StepT434>,
    }

    #[derive(Clone, PartialEq, Message)]
    struct StepT434 {
        #[prost(uint32, tag = "1")]
        number: u32,
        #[prost(string, tag = "2")]
        node_id: String,
        #[prost(string, tag = "3")]
        state: String,
        #[prost(string, tag = "4")]
        job_id: String,
        #[prost(bool, tag = "5")]
        skipped: bool,
    }

    /// An ended step as large as one gets (its times cleared, the settling fields kept): a
    /// 16-digit node ID, a 32-digit job ID, the longest state and a 24-byte code; the last one,
    /// the step under way, with every time set.
    fn largest_step(n: u32) -> UpdateStepMsg {
        let under_way = n == 64;
        UpdateStepMsg {
            number: n,
            node_id: format!("{n:016x}"),
            state: "restore_failed".into(),
            job_id: "f".repeat(32),
            skipped: true,
            code: "c".repeat(24),
            primary: under_way,
            ordered_s: if under_way { 1_796_040_000 } else { 0 },
            bake_from_s: if under_way { 1_796_040_100 } else { 0 },
            settle_from_s: 1_796_040_200,
            node_started_s: 1_796_040_300,
            handover_s: if under_way { 1_796_040_400 } else { 0 },
            settled: true,
        }
    }

    // REQ: CLU-902, CLU-010 (T43.5, ADR-1124 point 16) - the record's T43.5 fields round-trip; a
    // T43.4 node reads every field it checks an order against unchanged (N-1); and a record of 64
    // members, each step as large as one gets and every text at its bound, fits the 8 KiB a node
    // keeps.
    #[test]
    fn clu_902_rollout_record_fields_an_older_node_and_the_size_bound() {
        let r = UpdateRolloutMsg {
            id: "u".repeat(32),
            epoch: 9,
            rev: 1_000_000,
            state: "finished_with_skips".into(),
            current: 64,
            steps: (1..=64).map(largest_step).collect(),
            target_version: "1.40.0-edge.123456".into(),
            target_commit: "a".repeat(40),
            channel: "stable".into(),
            by: "b".repeat(64),
            entry: "e".repeat(16),
            why: "w".repeat(200),
            bake_secs: 3600,
            reason: "handover_timed_out".into(),
            since_s: 1_796_040_500,
            started_s: 1_796_040_000,
            advanced_s: 1_796_040_600,
            dns_gap_acknowledged: true,
        };
        let bytes = r.encode_to_vec();
        assert!(
            bytes.len() <= UPDATE_ROLLOUT_MAX_BYTES,
            "{} bytes",
            bytes.len()
        );
        assert_eq!(UpdateRolloutMsg::decode(&bytes[..]).unwrap(), r);
        // The bounds are in bytes (ADR-1125 point 21e): multi-byte text at them fits as well; the
        // same number of characters would not have.
        let multi = UpdateRolloutMsg {
            by: "\u{e9}".repeat(32),
            entry: "\u{e9}".repeat(32),
            why: "\u{1f600}".repeat(50),
            ..r.clone()
        };
        assert!(multi.within_bounds(), "{} bytes", multi.encoded_len());
        let chars = UpdateRolloutMsg {
            by: "\u{e9}".repeat(64),
            entry: "\u{e9}".repeat(64),
            why: "\u{1f600}".repeat(200),
            ..r.clone()
        };
        assert!(!chars.within_bounds(), "{} bytes", chars.encoded_len());
        let old = RolloutT434::decode(&bytes[..]).unwrap();
        assert_eq!(
            (old.id.as_str(), old.epoch, old.rev),
            (r.id.as_str(), 9, 1_000_000)
        );
        assert_eq!(
            (old.state.as_str(), old.current),
            ("finished_with_skips", 64)
        );
        assert_eq!(old.steps.len(), 64);
        assert_eq!(old.steps[3].node_id, r.steps[3].node_id);
        assert_eq!(old.steps[3].job_id, r.steps[3].job_id);
        assert!(old.steps[3].skipped);
        // A T43.4 node's record reads as the new one with the new fields empty.
        let back = UpdateRolloutMsg::decode(&old.encode_to_vec()[..]).unwrap();
        assert_eq!(back.target_version, "");
        assert_eq!(back.steps[0].code, "");
        // The helper's install, channel and target reach a T43.5 primary; a T43.4 node's read empty.
        let h = UpdateHelperMsg {
            state: "present".into(),
            install: "native".into(),
            channel: "edge".into(),
            target: "aarch64-unknown-linux-musl".into(),
            ..UpdateHelperMsg::default()
        };
        assert_eq!(UpdateHelperMsg::decode(&h.encode_to_vec()[..]).unwrap(), h);
    }

    // REQ: API-902 (T27.14g0) - the announced API URL round-trips in the Hello and in a heartbeat, and
    // frames from a build older than the field decode with none (a Hello: empty; a heartbeat: absent).
    #[test]
    fn api_902_hello_and_heartbeat_api_url_round_trip_and_default_to_none() {
        let h = Hello {
            api_url: "https://192.0.2.7:8443".into(),
            ..Hello::default()
        };
        assert_eq!(
            Hello::decode(&h.encode_to_vec()[..]).unwrap().api_url,
            h.api_url
        );
        let hb = Heartbeat {
            api_url: Some("https://192.0.2.7:8443".into()),
            ..Heartbeat::default()
        };
        assert_eq!(
            Heartbeat::decode(&hb.encode_to_vec()[..]).unwrap().api_url,
            hb.api_url
        );
        // A frame without the tags (what an older build sends) reads as empty and absent.
        let old_hello = Hello::decode(&Hello::default().encode_to_vec()[..]).unwrap();
        assert_eq!(old_hello.api_url, "");
        let old_hb = Heartbeat::decode(&Heartbeat::default().encode_to_vec()[..]).unwrap();
        assert_eq!(old_hb.api_url, None);
        // Bytes an older sender wrote (no tag 15, no tag 42) are what `default()` encodes to.
        let old = Hello {
            version: "1.1.0-edge.40".into(),
            ..Hello::default()
        };
        assert_eq!(
            Hello::decode(&old.encode_to_vec()[..]).unwrap().api_url,
            String::new()
        );
    }

    #[test]
    fn clu_010_frames_round_trip_in_pieces() {
        let hello = Frame {
            body: Some(Body::Hello(Hello {
                source_commit: String::new(),
                protocol: PROTOCOL,
                cluster_id: "c".into(),
                node_id: "n1".into(),
                version: "0.1.0".into(),
                site: "k8s".into(),
                eligible: true,
                advertise: vec!["https://10.0.0.1:8443".into()],
                epoch: 3,
                applied_seq: 9,
                primary: false,
                config_source: String::new(),
                instance: "0123456789abcdef".into(),
                features: Vec::new(),
                api_url: String::new(),
            })),
        };
        let hb = Frame {
            body: Some(Body::Heartbeat(Heartbeat {
                source_commit: String::new(),
                ts_ms: 1,
                epoch: 3,
                applied_seq: 9,
                qps: 42,
                ..Heartbeat::default()
            })),
        };
        let mut wire = encode(&hello);
        wire.extend(encode(&hb));
        // Fed byte by byte, frames come out whole and in order.
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for b in wire {
            buf.push(b);
            got.extend(decode_all(&mut buf).unwrap());
        }
        assert_eq!(got, [hello, hb]);
        assert_eq!(buf, Vec::<u8>::new());
        // A huge length is refused before any allocation.
        let mut bad = (u32::MAX).to_be_bytes().to_vec();
        assert!(decode_all(&mut bad).is_err());
    }

    /// REQ: CLU-005 (ADR-051) — the heartbeat's primary flag is optional both ways: an older node's
    /// heartbeat decodes with no flag (so a peer keeps the one it holds), and an older node skips it.
    #[test]
    fn clu_005_the_heartbeat_primary_flag_is_optional_both_ways() {
        let old = Heartbeat {
            epoch: 2,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        assert_eq!(Heartbeat::decode(&old[..]).unwrap().primary, None);
        let new = Heartbeat {
            epoch: 2,
            primary: Some(true),
            ..Heartbeat::default()
        };
        let back = Heartbeat::decode(&new.encode_to_vec()[..]).unwrap();
        assert_eq!(back.primary, Some(true));
        // A flag set to false is still sent (present, not the default): it says "stepped down".
        let stepped = Heartbeat {
            primary: Some(false),
            ..Heartbeat::default()
        };
        assert_eq!(
            Heartbeat::decode(&stepped.encode_to_vec()[..])
                .unwrap()
                .primary,
            Some(false)
        );
    }

    /// REQ: CLU-010 (T6.14) — a heartbeat from an older node (no pod, start time, or cache
    /// fields) decodes with them empty, and an older node skips them.
    #[test]
    fn clu_010_t614_fields_are_optional_both_ways() {
        let old = Heartbeat {
            qps: 3,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        let hb = Heartbeat::decode(&old[..]).unwrap();
        assert_eq!(
            (hb.pod.as_str(), hb.started_ms, hb.cache_entries),
            ("", 0, None)
        );
        let new = Heartbeat {
            qps: 3,
            kube_node: "k3s-1".into(),
            pod: "wrendns-resolver-7d9f".into(),
            started_ms: 1_759_000_000_000,
            cache_entries: Some(1200),
            cache_hit_permille: Some(812),
            ..Heartbeat::default()
        };
        let back = Heartbeat::decode(&new.encode_to_vec()[..]).unwrap();
        assert_eq!(back, new);
    }

    /// REQ: CLU-008, CLU-010 — the exact per-minute count is optional both ways: absent from an
    /// older node, and it survives a round trip.
    #[test]
    fn clu_008_queries_last_minute_is_optional_both_ways() {
        let old = Heartbeat {
            qps: 3,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        assert_eq!(
            Heartbeat::decode(&old[..]).unwrap().queries_last_minute,
            None
        );
        let new = Heartbeat {
            qps: 0,
            queries_last_minute: Some(22),
            ..Heartbeat::default()
        };
        assert_eq!(Heartbeat::decode(&new.encode_to_vec()[..]).unwrap(), new);
    }

    /// REQ: CLU-005, CLU-010 (ADR-1130, 3c) - the fallback name (tag 49) and the data epoch (tag 50)
    /// are optional both ways: an older node's heartbeat decodes with neither, they survive a round
    /// trip, and a node that does not know them (tags it has never seen) decodes ours and skips them.
    #[test]
    fn clu_005_fallback_the_heartbeat_field_is_optional_both_ways() {
        #[derive(Clone, PartialEq, Message)]
        struct Before {
            #[prost(uint64, tag = "4")]
            qps: u64,
        }
        let old = Heartbeat {
            qps: 3,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        let hb = Heartbeat::decode(&old[..]).unwrap();
        assert_eq!((hb.fallback, hb.applied_epoch), (None, None));
        let new = Heartbeat {
            qps: 3,
            fallback: Some("n2".into()),
            applied_epoch: Some(4),
            ..Heartbeat::default()
        };
        assert_eq!(Heartbeat::decode(&new.encode_to_vec()[..]).unwrap(), new);
        // An absent field costs nothing on the wire.
        assert_eq!(
            Heartbeat {
                fallback: None,
                applied_epoch: None,
                ..new.clone()
            }
            .encode_to_vec(),
            old
        );
        // A node of the version before: the same message without tags 49 and 50.
        let seen = Before::decode(&new.encode_to_vec()[..]).unwrap();
        assert_eq!(seen.qps, 3);
    }

    /// REQ: OPS-010, CLU-010 (T13.4) — the maintenance fields are optional both ways: an older
    /// node's heartbeat decodes as "not in maintenance", and they survive a round trip.
    #[test]
    fn ops_010_maintenance_fields_are_optional_both_ways() {
        let old = Heartbeat {
            qps: 3,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        let hb = Heartbeat::decode(&old[..]).unwrap();
        assert_eq!(
            (hb.maintenance_until_ms, hb.maintenance_reason.as_str()),
            (0, "")
        );
        let new = Heartbeat {
            maintenance_until_ms: 1_760_025_600_000,
            maintenance_since_ms: 1_760_022_000_000,
            maintenance_reason: "SD card swap".into(),
            maintenance_by: "alice via pi".into(),
            ..Heartbeat::default()
        };
        assert_eq!(Heartbeat::decode(&new.encode_to_vec()[..]).unwrap(), new);
        assert_eq!(hb.maintenance_update, None);
        // REQ: CLU-902 (ADR-1125 point 21m) - the rollout owning the window round-trips.
        let owned = Heartbeat {
            maintenance_update: Some("r1".into()),
            ..new
        };
        assert_eq!(
            Heartbeat::decode(&owned.encode_to_vec()[..]).unwrap(),
            owned
        );
    }

    /// REQ: CLU-015, CLU-010 (ADR-903 §6) — the secrets fields are optional both ways: an older
    /// node's heartbeat decodes with no head, and a node that doesn't know them (N-1) decodes
    /// ours and ignores them, the other fields unchanged.
    #[test]
    fn clu_015_n_minus_1_ignores_fields() {
        // What an N-1 node knows: the tags up to 32, nothing more.
        #[derive(Clone, PartialEq, Message)]
        struct HeartbeatN1 {
            #[prost(uint64, tag = "2")]
            epoch: u64,
            #[prost(uint64, tag = "3")]
            applied_seq: u64,
            #[prost(uint64, tag = "4")]
            qps: u64,
            #[prost(uint64, tag = "32")]
            drill_until_ms: u64,
        }
        let new = Heartbeat {
            epoch: 4,
            applied_seq: 9,
            qps: 7,
            drill_until_ms: 11,
            secrets_head: Some(SecretsHeadMsg {
                epoch: 4,
                seq: 12,
                digest: vec![7; 32],
            }),
            secrets_applied: Some(SecretsHeadMsg {
                epoch: 4,
                seq: 12,
                digest: vec![7; 32],
            }),
            secrets_unreadable: 2,
            secrets_held: 1,
            credential_issues: vec!["upstream[0].tls_ca".into()],
            secret_refs: vec!["router.unifi.api_key".into()],
            ..Heartbeat::default()
        };
        let bytes = new.encode_to_vec();
        let n1 = HeartbeatN1::decode(&bytes[..]).unwrap();
        assert_eq!(
            (n1.epoch, n1.applied_seq, n1.qps, n1.drill_until_ms),
            (4, 9, 7, 11)
        );
        // And an N-1 heartbeat (no secrets fields) decodes with them empty.
        let old = HeartbeatN1 {
            epoch: 1,
            applied_seq: 0,
            qps: 0,
            drill_until_ms: 0,
        }
        .encode_to_vec();
        let back = Heartbeat::decode(&old[..]).unwrap();
        assert_eq!(back.secrets_head, None);
        assert_eq!(back.secrets_applied, None);
        assert_eq!((back.secrets_unreadable, back.secrets_held), (0, 0));
        assert!(back.credential_issues.is_empty() && back.secret_refs.is_empty());
        // The new one round-trips.
        assert_eq!(Heartbeat::decode(&bytes[..]).unwrap(), new);
    }

    #[test]
    fn clu_010_unknown_fields_are_ignored() {
        // A newer peer's Heartbeat with an extra field 99 still decodes.
        let mut body = Heartbeat {
            source_commit: String::new(),
            ts_ms: 5,
            epoch: 1,
            applied_seq: 2,
            qps: 3,
            ..Heartbeat::default()
        }
        .encode_to_vec();
        body.extend_from_slice(&[0x98, 0x06, 0x07]); // field 99, varint 7
        assert_eq!(Heartbeat::decode(&body[..]).unwrap().qps, 3);
    }

    // REQ: CLU-903, CLU-010 (T51.6) — `Body::Dhcp` round-trips at tag 8 and an older N-1 frame
    // decoder (tags 1..=7 only) ignores it cleanly instead of failing the stream.
    #[test]
    fn clu_903_dhcp_frame_round_trips_and_n1_skips_tag_8() {
        #[derive(Clone, PartialEq, Message)]
        struct FrameN1 {
            #[prost(oneof = "BodyN1", tags = "1, 7")]
            body: Option<BodyN1>,
        }
        #[derive(Clone, PartialEq, prost::Oneof)]
        enum BodyN1 {
            #[prost(message, tag = "1")]
            Hello(Box<Hello>),
            #[prost(message, tag = "7")]
            Leaving(Leaving),
        }

        let dhcp = DhcpFrame {
            epoch: 7,
            kind: "dhcp.lease".into(),
            payload: b"{\"ip\":\"10.0.0.10\"}".to_vec(),
        };
        let frame = Frame {
            body: Some(Body::Dhcp(dhcp.clone())),
        };
        let mut wire = encode(&frame);
        let decoded = decode_all(&mut wire).unwrap();
        assert_eq!(decoded, vec![frame.clone()]);
        assert_eq!(wire.len(), 0);

        let old = FrameN1::decode(&frame.encode_to_vec()[..]).unwrap();
        assert_eq!(old.body, None);
    }

    // REQ: CLD-902, CLU-010 (T36.5, ADR-1120 point 5) — Heartbeat tag 51 (`cloud_binding_head`)
    // round-trips cleanly, is skipped by N-1 peers that lack tag 51, and decodes as `None` when
    // sent by an older peer.
    #[test]
    fn cld_902_heartbeat_tag_51_cloud_binding_head_roundtrip_and_n_minus_1() {
        #[derive(Clone, PartialEq, Message)]
        struct HeartbeatPreCloud {
            #[prost(uint64, tag = "2")]
            epoch: u64,
            #[prost(uint64, tag = "3")]
            applied_seq: u64,
            #[prost(uint64, optional, tag = "50")]
            applied_epoch: Option<u64>,
        }

        let hb = Heartbeat {
            epoch: 9,
            applied_seq: 42,
            applied_epoch: Some(8),
            cloud_binding_head: Some(CloudBindingHeadMsg { epoch: 9, seq: 7 }),
            ..Heartbeat::default()
        };
        let bytes = hb.encode_to_vec();
        assert_eq!(Heartbeat::decode(&bytes[..]).unwrap(), hb);

        let older = HeartbeatPreCloud::decode(&bytes[..]).unwrap();
        assert_eq!(
            (older.epoch, older.applied_seq, older.applied_epoch),
            (9, 42, Some(8))
        );

        let from_old = HeartbeatPreCloud {
            epoch: 3,
            applied_seq: 10,
            applied_epoch: Some(3),
        }
        .encode_to_vec();
        let decoded = Heartbeat::decode(&from_old[..]).unwrap();
        assert_eq!(decoded.cloud_binding_head, None);
        assert_eq!(decoded.epoch, 3);
        assert_eq!(decoded.applied_epoch, Some(3));
    }
}
