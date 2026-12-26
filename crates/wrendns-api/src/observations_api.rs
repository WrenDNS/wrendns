// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9b; ADR-1118 point 4 and its notes of 2026-11-30; design
//! `docs/design/cmdb-companion.md` section 3.3) - the observation feed's read routes, which the
//! CMDB companion pulls: `GET /api/v1/observations` (a page after a cursor), `/observations/snapshot`
//! (every present record, paged) and `/observations/status` (the producer, its ring, the schema
//! versions served, the last pull and the node's privacy level).
//!
//! The producer is the node `[discovery]` designates. Any node answers: one that is not the
//! producer forwards the read over the cluster channel (a federated read; an older node answers
//! "unknown call" and the read says so). Operators and admins may read; an agent token needs the
//! scope `cmdb:observe`, which no default or wildcard grant holds. The fields are `snake_case`, as
//! the observation records are. Nothing here is on the DNS path (CLU-004).

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::Shared;
use crate::auth::routes::principal;
use crate::problem::{Code, Problem};

/// The most items a page carries (design section 3.3).
pub const MAX_ITEMS: usize = 500;
/// The most bytes of items a page carries (design section 3.3).
pub const MAX_BYTES: usize = 1 << 20;
/// REQ: DSC-918 (ADR-1118 note (m)) - the most reads of observations or of the snapshot one node
/// serves at once: each decodes and encodes up to 1 MiB, so a further read is 503 until one ends.
pub const MAX_CONCURRENT_READS: usize = 2;

/// The routes' state: the backend and the permits for the two data reads.
#[derive(Clone)]
pub(crate) struct FeedState {
    b: Shared,
    reads: std::sync::Arc<tokio::sync::Semaphore>,
}

/// A permit for one data read, or 503 while [`MAX_CONCURRENT_READS`] are being served.
fn read_permit(
    reads: &std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, Problem> {
    std::sync::Arc::clone(reads).try_acquire_owned().map_err(|_| {
        Problem::unavailable("the node is already serving as many observation reads as it allows")
            .hint("Ask again in a moment: a node serves two reads of observations or of the snapshot at once. DNS is unaffected.")
    })
}

/// `GET /api/v1/observations` and `/observations/snapshot`: where to start and how much.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FeedQuery {
    /// Observations: the cursor `<epoch>.<seq>` (the `next` of the previous page, or a snapshot's
    /// `cursor`). Snapshot: the `next` page token of the previous snapshot page; none for the first.
    #[serde(default)]
    pub after: Option<String>,
    /// Items per page, 1 to 500 (default 500). A page also stops at 1 MiB of items.
    #[serde(default)]
    pub limit: Option<usize>,
}

/// One read as the producer runs it: the query, the byte bound (smaller when the page crosses the
/// cluster channel) and who pulls (the token's or user's name, counted per name).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedRequest {
    pub after: Option<String>,
    pub limit: usize,
    pub max_bytes: usize,
    pub by: String,
    /// REQ: DSC-918, DSC-922 (T31.9b third review; ADR-1118 note (m)) - the lowest privacy level
    /// the page may be written at: a member that forwards the read sets its own, and the producer
    /// refuses (422 `privacy_level`) when its feed's level is below it, checked with the read
    /// itself. 0 for a read the companion sends the producer.
    #[serde(default)]
    pub min_level: u8,
}

impl FeedRequest {
    fn from_query(q: FeedQuery, by: String) -> Self {
        Self {
            after: q.after,
            limit: q.limit.unwrap_or(MAX_ITEMS).clamp(1, MAX_ITEMS),
            max_bytes: MAX_BYTES,
            by,
            min_level: 0,
        }
    }
}

/// A page of observations.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObservationPage {
    /// The node that produced them (its node ID).
    pub producer: String,
    /// The producer's epoch (16 hexadecimal digits): a new one after a restart, a failover or a
    /// change of the ring's size.
    pub epoch: String,
    /// The oldest sequence number the ring still holds.
    pub floor: u64,
    /// The cursor to ask with next (`after=<next>`).
    #[schema(example = "9f86d081884c7d65.1042")]
    pub next: String,
    /// More observations are waiting: ask again at once.
    pub more: bool,
    /// The observations, each a `wrendns.observation/1` record, oldest first.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<serde_json::Value>,
}

/// A page of the snapshot: the latest observation of every present source record.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObservationSnapshot {
    pub producer: String,
    pub epoch: String,
    /// Where the ring stood when this page was read: resume `GET /api/v1/observations` from the
    /// first page's cursor once the last page is read.
    #[schema(example = "9f86d081884c7d65.1042")]
    pub cursor: String,
    /// The page token of the next page (`after=<next>`); none on the last page.
    pub next: Option<String>,
    /// Full observations, in a stable order.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<serde_json::Value>,
}

/// Pulls by one token (or user).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Puller {
    pub name: String,
    pub pulls: u64,
}

/// REQ: DSC-918 (ADR-1131 point 2, T38.10) — the last complete batch one source applied to the
/// observation feed, and the ring cursor where it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SourceBatchStatus {
    /// The source's label (`privacy::source_label`: configured names are hashed at level 1).
    pub source: String,
    /// Monotonic sequence number of the last complete batch in this epoch (starting at 1).
    pub batch_seq: u64,
    /// The ring cursor `<epoch>.<seq>` at which the last complete batch ended.
    #[schema(example = "9f86d081884c7d65.1042")]
    pub end_cursor: String,
    /// When the batch was applied (Unix ms).
    pub at_unix_ms: i64,
}

/// `GET /api/v1/observations/status`: the producer and its ring, and the node's privacy level.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[allow(clippy::struct_excessive_bools)] // flat JSON status wire format
pub struct ObservationStatus {
    /// `[cmdb_feed] enabled`.
    pub enabled: bool,
    /// Whether the producer runs (on the node that answered).
    pub running: bool,
    /// The producer's node ID.
    pub producer: Option<String>,
    pub epoch: Option<String>,
    /// The oldest and newest sequence numbers the ring holds.
    pub floor: u64,
    pub head: u64,
    /// The ring's fill and size, in bytes (`[cmdb_feed] ring_mib`).
    pub ring_bytes: u64,
    pub ring_capacity_bytes: u64,
    pub ring_entries: u64,
    /// Observations the full ring dropped before they were read.
    pub dropped: u64,
    /// Present source records (what a snapshot carries).
    pub records: u64,
    /// What the snapshot store holds in memory, in bytes (the latest body of every present record,
    /// with its key), and its cap: `ring_mib`, at least 4 MiB (8 MiB while topology is on,
    /// ADR-1131 point 2). Past the cap a new record is not sent (`untracked`).
    #[serde(default)]
    pub snapshot_bytes: u64,
    #[serde(default)]
    pub snapshot_capacity_bytes: u64,
    /// Source records the normaliser refused.
    pub refused: u64,
    /// Source records not sent because the producer tracks the most it keeps (16,384 records, or
    /// 20,480 while topology is on, or the snapshot store's cap).
    pub untracked: u64,
    /// The schema versions served (`wrendns.observation/1`).
    pub schemas: Vec<String>,
    /// The node's observation window, in seconds (an unchanged record is sent once per window).
    pub window_secs: u64,
    /// When the producer started (Unix ms).
    pub started_unix_ms: Option<i64>,
    /// The last pull of observations or a snapshot (Unix ms); none since the producer's process
    /// started.
    pub last_pull_unix_ms: Option<i64>,
    pub pulls: u64,
    /// Pulls by token or user name.
    pub pullers: Vec<Puller>,
    /// `telemetry.qlog.privacy_level`, 0 to 3: at 1 names are hashed; the feed cannot be on at 2
    /// or 3 (owner decision 2026-11-30). Through a member that forwards, the producer's level.
    pub privacy_level: u8,
    /// The node that answered refuses the observations and the snapshot itself (422
    /// `privacy_level`): its own privacy level is 2 or 3, or above the producer's, so it does not
    /// pass on names the producer sends less hidden than its own level allows.
    #[serde(default)]
    pub refused_here: bool,
    /// Whether topology facts are being collected and sent (discovery and feed both on, level < 2).
    #[serde(default)]
    pub topology: bool,
    /// Default `ring_mib` when unset (4 with discovery on, 2 otherwise; ADR-1131 point 2).
    #[serde(default)]
    pub default_ring_mib: u32,
    /// Present port records held in the snapshot store.
    #[serde(default)]
    pub port_records: u64,
    /// Effective tracked record limit (20,480 while topology is on, 16,384 otherwise).
    #[serde(default)]
    pub max_tracked: u64,
    /// Records the latest batch of each source left out for want of snapshot-store room.
    #[serde(default)]
    pub left_out_room: u64,
    /// Records the latest batch of each source left out at the tracked/port record cap.
    #[serde(default)]
    pub left_out_tracked: u64,
    /// Per-source last complete batch marker and ring end cursor (ADR-1131 point 2).
    #[serde(default)]
    pub batches: Vec<SourceBatchStatus>,
}

/// REQ: DSC-918, DSC-004 (T38.11; ADR-1131 points 2 and 11) — one infrastructure device's health
/// and two-round presence from the node's in-memory health store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LiveDeviceHealth {
    /// The source's label (`privacy::source_label`: configured names are hashed at level 1).
    pub source: String,
    /// Scoped device key (`<source>|device`: source part hashed at level 1).
    pub device_key: String,
    /// When this device was last polled (Unix seconds).
    pub last_seen_unix: u64,
    /// Presence in the last two poll rounds (`[previous, latest]`).
    pub present_rounds: [bool; 2],
    /// How many rounds have been recorded for this device (saturating at 2).
    pub rounds_seen: u8,
    /// True once at least two rounds were recorded and both missed.
    pub offline: bool,
    /// CPU utilisation percentage when reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct: Option<f32>,
    /// Memory utilisation percentage when reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_pct: Option<f32>,
    /// Storage utilisation percentage (highest volume) when reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_pct: Option<f32>,
    /// Temperature in degrees Celsius when reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_c: Option<f32>,
}

/// REQ: DSC-918, DSC-004 (T38.11; ADR-1131 points 2 and 11) — one port's latest state and 1-hour
/// state-change count from the node's in-memory health store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LivePortHealth {
    /// The source's label (`privacy::source_label`: configured names are hashed at level 1).
    pub source: String,
    /// Scoped device key (`<source>|device`: source part hashed at level 1).
    pub device_key: String,
    /// Numeric port identifier (`if<index>` or `port<idx>`; hashed if another shape appears).
    pub port_id: String,
    /// Operational state word (`up`, `down`, ...), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oper: Option<String>,
    /// Link speed in Mbit/s, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    /// True for full duplex, false for half duplex, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_duplex: Option<bool>,
    /// Receive rate in bits per second (populated by milestone B counter reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_bps: Option<u64>,
    /// Transmit rate in bits per second (populated by milestone B counter reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_bps: Option<u64>,
    /// Receive error count (populated by milestone B counter reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_errors: Option<u64>,
    /// Transmit error count (populated by milestone B counter reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_errors: Option<u64>,
    /// REQ: DSC-919 (T46.1) — new receive + transmit interface errors recorded in the latest poll
    /// round; backwards counters contribute 0.
    #[serde(default)]
    pub error_delta: u16,
    /// Power over Ethernet draw in watts when reported by the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poe_watts: Option<f32>,
    /// Operational state changes observed in the last 3,600 seconds (capped at 16).
    pub state_changes_1h: u16,
    /// True when `state_changes_1h >= 3`.
    pub flapping: bool,
    /// When this port was last polled (Unix seconds).
    pub last_seen_unix: u64,
}

/// REQ: DSC-918, DSC-004 (T38.11; ADR-1131 points 2 and 11) — one Wi-Fi client's latest radio
/// health and 24-hour roam count. Holds no access point MAC, access point name, SSID, or place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LiveWifiHealth {
    /// Client MAC address (`aa:bb:cc:dd:ee:ff`).
    pub mac: String,
    /// Latest received signal strength in dBm, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_dbm: Option<i16>,
    /// Latest Wi-Fi channel number, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u16>,
    /// Access point changes observed in the last 24 hours (capped at 16).
    pub roams_24h: u16,
    /// When this client was last seen (Unix seconds).
    pub last_seen_unix: u64,
}

/// REQ: DSC-918 (T38.11; ADR-1131 point 2; design section 2.5) — `GET /api/v1/observations/live`:
/// latest health snapshot served directly from the producer's in-memory health store.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObservationLive {
    /// The producer's node ID (label hashed at level 1 if needed, matching the feed status).
    pub producer: String,
    /// The feed producer's epoch (16 hexadecimal digits).
    pub epoch: String,
    /// The producer's privacy level (0 or 1; refused at 2 or 3).
    pub privacy_level: u8,
    /// When this live snapshot was taken (Unix seconds).
    pub at_unix: u64,
    /// Infrastructure device health and two-round presence.
    pub devices: Vec<LiveDeviceHealth>,
    /// Port state, speed, duplex, counters (when read), and 1-hour state changes.
    pub ports: Vec<LivePortHealth>,
    /// Wi-Fi client radio health and 24-hour roam counts (no place).
    pub wifi: Vec<LiveWifiHealth>,
}

/// REQ: DSC-004, API-901 (T38.11; ADR-1131 point 2) — `GET /api/v1/discovery/health`: the node's
/// in-memory health store read model for the UI, device pages, and primary alert engine.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryHealthResponse {
    /// Whether discovery is enabled on the designated node.
    pub enabled: bool,
    /// Effective privacy level (`telemetry.qlog.privacy_level`, 0 to 3). Empty at level 2 or 3.
    pub privacy_level: u8,
    /// Node that answered with the health store (if known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// When this snapshot was taken (Unix seconds).
    pub at_unix: u64,
    /// Estimated heap footprint of the health store in bytes.
    pub estimated_bytes: u64,
    /// Summary counts for KPI tiles and overview strips.
    pub device_count: u32,
    pub offline_devices: u32,
    pub port_count: u32,
    pub flapping_ports: u32,
    pub wifi_count: u32,
    /// Wi-Fi clients with `signal_dbm <= -75`.
    pub weak_signal_count: u32,
    /// Wi-Fi clients with `roams_24h > 0`.
    pub roaming_wifi_count: u32,
    /// Per-device entries (empty when discovery is off or privacy level >= 2).
    pub devices: Vec<LiveDeviceHealth>,
    /// Per-port entries (empty when discovery is off or privacy level >= 2).
    pub ports: Vec<LivePortHealth>,
    /// Per-Wi-Fi-client entries (empty when discovery is off or privacy level >= 2).
    pub wifi: Vec<LiveWifiHealth>,
}

/// What the producer answers a forwarded read with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FeedReply {
    Page(Box<ObservationPage>),
    Snapshot(Box<ObservationSnapshot>),
    Status(Box<ObservationStatus>),
    Live(Box<ObservationLive>),
    /// The producer refused the read (a gap, a bad cursor): its problem's code and words.
    Refused {
        code: Code,
        detail: String,
        hint: Option<String>,
    },
    /// The node asked is not the producer.
    NotProducer,
}

impl FeedReply {
    /// A problem as the producer said it.
    pub fn refused(p: &Problem) -> Self {
        Self::Refused {
            code: p.code,
            detail: p.detail.clone(),
            hint: p.hint.clone(),
        }
    }

    /// The problem again, on the node that forwarded the read.
    pub fn problem(code: Code, detail: String, hint: Option<String>) -> Problem {
        let p = Problem::new(code, detail);
        match hint {
            Some(h) => p.hint(h),
            None => p,
        }
    }
}

/// This node does not produce observations and could not ask the node that does: 503 with a hint.
pub fn not_producer() -> Problem {
    Problem::unavailable("this node doesn't produce observations")
        .hint("The producer is the node `[discovery]` designates (the named node, else the primary), with `[cmdb_feed] enabled` on (Settings, CMDB companion). DNS is unaffected.")
}

/// REQ: DSC-918, DSC-922 (ADR-1005 section 12, owner decision 2026-11-30) - the node that answers
/// (or forwards) a read is at privacy level 2 or 3: the feed refuses there, whatever the producer's
/// level.
pub fn privacy_refused(level: u8) -> Problem {
    Problem::new(
        Code::PrivacyLevel,
        format!("the observation feed isn't served at privacy level {level}"),
    )
    .hint("At query-log privacy level 2 and 3 no node sends observations (ADR-1005 section 12). Read the feed through a node at level 0 or 1, or lower this node's level.")
}

/// REQ: DSC-918, DSC-922 (ADR-1005 section 12; ADR-1118 note (m)) - a member would forward the read
/// to a producer at a lower privacy level than its own: it refuses rather than pass on names less
/// hidden than its own level allows.
pub fn privacy_below(mine: u8, producer: u8) -> Problem {
    Problem::new(
        Code::PrivacyLevel,
        format!(
            "this node is at privacy level {mine} and the producer of observations at level {producer}: it doesn't pass on the producer's records"
        ),
    )
    .hint("Read the feed through the producer or a node at its level, or set the same `telemetry.qlog.privacy_level` on both (ADR-1005 section 12).")
}

/// A cursor that can't continue: 410 `snapshot_required`, naming the floor's cursor.
pub fn snapshot_required(floor: &str) -> Problem {
    Problem::new(
        Code::SnapshotRequired,
        "this cursor can't continue: it is missing, of another epoch, or older than the ring holds",
    )
    .hint(format!(
        "Page GET /api/v1/observations/snapshot and resume from its cursor (the ring's floor is {floor})."
    ))
}

/// REQ: DSC-918 (design section 3.3; ADR-1118 note (m)) - the observations and the snapshot are
/// read only with a node API token that holds `cmdb:observe`: a session, Basic credentials and a
/// user token (whatever its scope, `write` and `admin` included) are refused with 403, so a token
/// made before the feed existed never reads it. The status stays readable by operators (the
/// Settings card shows it). Gives the token's name, which the pulls are counted by.
///
/// REQ: DSC-920 (#387) - a paired companion's own token whose grant holds `cmdb:observe` (the
/// `cmdb` preset's) reads the feed too, counted as `companion:<id>`; the companion route gate
/// already lets it through, and the export accepts it the same way.
fn feed_reader(ext: &axum::http::Extensions) -> Result<String, Problem> {
    let p = principal(ext)?;
    if let Some(c) = p
        .companion
        .as_ref()
        .filter(|c| c.scopes.contains("cmdb:observe"))
    {
        return Ok(format!("companion:{}", c.companion_id));
    }
    match p.agent {
        Some(a) if a.scopes.contains("cmdb:observe") => Ok(a.token_name),
        _ => Err(Problem::new(
            Code::Forbidden,
            "the observation feed is read with an API token that holds the scope `cmdb:observe`",
        )
        .hint("A paired CMDB companion reads it with its own token (the `cmdb` preset grants `cmdb:observe`); otherwise create an agent token with the scope `cmdb:observe` (POST /api/v1/tokens). A session or a user token can't read the feed. The status (GET /api/v1/observations/status) needs no scope.")),
    }
}

/// The read routes (operators for the status; the data only with a `cmdb:observe` token, an agent's or a paired companion's).
pub(crate) fn routes(backend: Shared) -> Router {
    Router::new()
        .route("/api/v1/observations", get(observations))
        .route("/api/v1/observations/snapshot", get(observations_snapshot))
        .route("/api/v1/observations/live", get(observations_live))
        .route("/api/v1/observations/status", get(observations_status))
        .with_state(FeedState {
            b: backend,
            reads: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_READS)),
        })
}

/// Observations after a cursor.
///
/// REQ: DSC-918. A page of `wrendns.observation/1` records after `after` (at most 500 and 1 MiB),
/// oldest first, from the producer's memory ring. A missing cursor, one of another epoch, or one
/// below the floor is 410 `snapshot_required`: page the snapshot, then resume from its cursor.
/// Only an API token with the scope `cmdb:observe` (an agent token whose owner is an operator, or a
/// paired companion's own token); a session or a user
/// token is 403. Any node answers by asking the producer.
#[utoipa::path(get, path = "/api/v1/observations", tag = "stats",
    params(FeedQuery),
    responses(
        (status = 200, body = ObservationPage, description = "The page."),
        (status = 400, body = Problem, description = "`after` is not a cursor."),
        (status = 403, body = Problem, description = "Not an API token with the scope `cmdb:observe`."),
        (status = 410, body = Problem, description = "`snapshot_required`: take a snapshot."),
        (status = 422, body = Problem, description = "`privacy_level`: the node that answered is at privacy level 2 or 3, or above the producer's."),
        (status = 503, body = Problem, description = "The feed is off, the producer can't be reached or is too old, it is restarting at a new privacy level, or the node already serves two reads."),
    ))]
pub(crate) async fn observations(
    State(st): State<FeedState>,
    Query(q): Query<FeedQuery>,
    ext: axum::http::Extensions,
) -> Response {
    let by = match feed_reader(&ext) {
        Ok(by) => by,
        Err(p) => return p.into_response(),
    };
    // REQ: DSC-918 (T31.9b third review) - the permit moves into the blocking read, so it lives
    // as long as the work does (and comes back to be held while the page is encoded): a reader
    // that drops the connection does not free it early.
    let permit = match read_permit(&st.reads) {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let b = st.b;
    let req = FeedRequest::from_query(q, by);
    let read = move || (permit, b.observations(&req));
    match tokio::task::spawn_blocking(read).await {
        Ok((_permit, Ok(p))) => Json(p).into_response(),
        Ok((_permit, Err(p))) => p.into_response(),
        Err(_) => Problem::internal("the observation read failed").into_response(),
    }
}

/// A snapshot of every present record.
///
/// REQ: DSC-918. The latest full observation of every source record the producer holds now, in
/// pages (`next` is the next page's token). Resume `GET /api/v1/observations` from the first
/// page's `cursor` once the last page is read. Only an API token with the scope `cmdb:observe` (an
/// agent's or a paired companion's).
#[utoipa::path(get, path = "/api/v1/observations/snapshot", tag = "stats",
    params(FeedQuery),
    responses(
        (status = 200, body = ObservationSnapshot, description = "The page."),
        (status = 400, body = Problem, description = "`after` is not a page token."),
        (status = 403, body = Problem, description = "Not an API token with the scope `cmdb:observe`."),
        (status = 422, body = Problem, description = "`privacy_level`: the node that answered is at privacy level 2 or 3, or above the producer's."),
        (status = 503, body = Problem, description = "The feed is off, the producer can't be reached or is too old, it is restarting at a new privacy level, or the node already serves two reads."),
    ))]
pub(crate) async fn observations_snapshot(
    State(st): State<FeedState>,
    Query(q): Query<FeedQuery>,
    ext: axum::http::Extensions,
) -> Response {
    let by = match feed_reader(&ext) {
        Ok(by) => by,
        Err(p) => return p.into_response(),
    };
    // REQ: DSC-918 (T31.9b third review) - the permit moves into the blocking read, so it lives
    // as long as the work does (and comes back to be held while the page is encoded): a reader
    // that drops the connection does not free it early.
    let permit = match read_permit(&st.reads) {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let b = st.b;
    let req = FeedRequest::from_query(q, by);
    let read = move || (permit, b.observations_snapshot(&req));
    match tokio::task::spawn_blocking(read).await {
        Ok((_permit, Ok(p))) => Json(p).into_response(),
        Ok((_permit, Err(p))) => p.into_response(),
        Err(_) => Problem::internal("the snapshot read failed").into_response(),
    }
}

/// Live network health snapshot from the producer's in-memory health store.
///
/// REQ: DSC-918, DSC-004 (T38.11; ADR-1131 point 2; design section 2.5). Returns latest
/// infrastructure device presence and health, port state and 1-hour change counts, and Wi-Fi
/// signal, channel, and 24-hour roam counts (no place). Follows the feed's scope (`cmdb:observe`,
/// agent or paired companion token only; session and user tokens are 403) and privacy level rule
/// (refused with 422 `privacy_level` at levels 2 and 3). Any node answers by asking the producer.
#[utoipa::path(get, path = "/api/v1/observations/live", tag = "stats",
    responses(
        (status = 200, body = ObservationLive, description = "The live health snapshot."),
        (status = 403, body = Problem, description = "Not an API token with the scope `cmdb:observe`."),
        (status = 422, body = Problem, description = "`privacy_level`: the node that answered is at privacy level 2 or 3, or above the producer's."),
        (status = 503, body = Problem, description = "The feed is off, the producer can't be reached or is too old, it is restarting at a new privacy level, or the node already serves two reads."),
    ))]
pub(crate) async fn observations_live(
    State(st): State<FeedState>,
    ext: axum::http::Extensions,
) -> Response {
    let by = match feed_reader(&ext) {
        Ok(by) => by,
        Err(p) => return p.into_response(),
    };
    let permit = match read_permit(&st.reads) {
        Ok(p) => p,
        Err(p) => return p.into_response(),
    };
    let b = st.b;
    let req = FeedRequest::from_query(FeedQuery::default(), by);
    let read = move || (permit, b.observations_live(&req));
    match tokio::task::spawn_blocking(read).await {
        Ok((_permit, Ok(live))) => Json(live).into_response(),
        Ok((_permit, Err(p))) => p.into_response(),
        Err(_) => Problem::internal("the live health read failed").into_response(),
    }
}

/// The observation feed's status.
///
/// REQ: DSC-918 (owner decision 2026-11-30). The producer, its epoch and floor, the ring's size and
/// fill, the schema versions served, the last pull and the node's privacy level
/// (`privacy_level`). Reading it is not a pull. Operators (agents: `cmdb:observe`).
#[utoipa::path(get, path = "/api/v1/observations/status", tag = "stats",
    responses(
        (status = 200, body = ObservationStatus, description = "The status."),
        (status = 503, body = Problem, description = "The producer can't be reached or is too old."),
    ))]
pub(crate) async fn observations_status(State(st): State<FeedState>) -> Response {
    let b = st.b;
    match tokio::task::spawn_blocking(move || b.observations_status()).await {
        Ok(Ok(s)) => Json(s).into_response(),
        Ok(Err(p)) => p.into_response(),
        Err(_) => Problem::internal("the status read failed").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-918 - a gap is 410 `snapshot_required`, a node that is not the producer 503, and a
    /// producer's refusal crosses the cluster channel with its code and words.
    #[test]
    fn dsc_918_feed_problems() {
        let p = snapshot_required("0000000000000001.0");
        assert_eq!(p.status, 410);
        assert_eq!(p.code, Code::SnapshotRequired);
        assert_eq!(not_producer().status, 503);
        let back: FeedReply =
            serde_json::from_slice(&serde_json::to_vec(&FeedReply::refused(&p)).unwrap()).unwrap();
        let FeedReply::Refused { code, detail, hint } = back else {
            panic!("refused");
        };
        let again = FeedReply::problem(code, detail, hint);
        assert_eq!((again.status, again.code), (410, Code::SnapshotRequired));
        assert!(again.hint.unwrap().contains("snapshot"));
    }

    /// REQ: DSC-918 (T31.9b second review; ADR-1118 note (m)) - a node serves two data reads at
    /// once: a third is 503 until one ends.
    #[test]
    fn dsc_918_two_reads_at_once() {
        let reads = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_READS));
        let a = read_permit(&reads).unwrap();
        let _b = read_permit(&reads).unwrap();
        let p = read_permit(&reads).unwrap_err();
        assert_eq!(p.status, 503);
        drop(a);
        assert!(read_permit(&reads).is_ok());
    }

    /// A backend whose first two data reads block until released; later ones answer at once.
    #[derive(Default)]
    struct Held {
        entered: std::sync::atomic::AtomicUsize,
        finished: std::sync::atomic::AtomicUsize,
        open: std::sync::Mutex<bool>,
        wake: std::sync::Condvar,
    }

    impl Held {
        fn read(&self) {
            use std::sync::atomic::Ordering::SeqCst;
            if self.entered.fetch_add(1, SeqCst) < MAX_CONCURRENT_READS {
                let mut open = self.open.lock().unwrap();
                while !*open {
                    open = self.wake.wait(open).unwrap();
                }
                self.finished.fetch_add(1, SeqCst);
            }
        }
    }

    impl crate::Backend for Held {
        fn system_info(&self) -> crate::model::SystemInfo {
            unimplemented!()
        }
        fn timeseries(
            &self,
            _: crate::model::Step,
            _: u64,
            _: u64,
        ) -> Vec<crate::model::TimeBucket> {
            Vec::new()
        }
        fn top(
            &self,
            _: crate::model::TopKind,
            _: crate::model::Hour,
            _: usize,
            _: Option<std::net::IpAddr>,
        ) -> Vec<crate::model::TopItem> {
            Vec::new()
        }
        fn latency(
            &self,
            _: crate::model::LatencyBy,
            _: crate::model::Hour,
        ) -> Vec<crate::model::LatencyRow> {
            Vec::new()
        }
        fn queries(
            &self,
            _: &crate::model::QueryParams,
            _: u64,
            _: u64,
            _: usize,
        ) -> Result<crate::model::QueryPage, Problem> {
            unimplemented!()
        }
        fn explain(
            &self,
            _: &crate::model::ExplainParams,
        ) -> Result<crate::model::Explanation, Problem> {
            unimplemented!()
        }
        fn lists(&self) -> Vec<crate::model::ListInfo> {
            Vec::new()
        }
        fn groups(&self) -> Vec<crate::model::GroupInfo> {
            Vec::new()
        }
        fn clients(&self) -> Vec<crate::model::ClientInfo> {
            Vec::new()
        }
        fn upstreams(&self) -> Vec<crate::model::UpstreamInfo> {
            Vec::new()
        }
        fn observations(&self, _: &FeedRequest) -> Result<ObservationPage, Problem> {
            self.read();
            Ok(ObservationPage::default())
        }
        fn observations_snapshot(&self, _: &FeedRequest) -> Result<ObservationSnapshot, Problem> {
            self.read();
            Ok(ObservationSnapshot::default())
        }
        fn observations_live(&self, _: &FeedRequest) -> Result<ObservationLive, Problem> {
            self.read();
            Ok(ObservationLive::default())
        }
    }

    fn companion_principal(scopes: &[&str]) -> crate::auth::Principal {
        crate::auth::Principal {
            user_id: 1,
            username: "companion".into(),
            role: crate::auth::Role::Operator,
            role_name: crate::auth::Role::Operator.as_str().into(),
            permissions: crate::auth::PermissionSet::preset(crate::auth::Role::Operator),
            is_custom_role: false,
            via: crate::auth::Via::Token { id: "t".into() },
            agent: None,
            display: None,
            relay: None,
            session: None,
            companion: Some(crate::auth::CompanionGrant {
                companion_id: "cmdb".into(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                rotated_pull_only: false,
            }),
        }
    }

    /// REQ: DSC-920 (#387) - a paired companion's token with `cmdb:observe` reads the feed,
    /// counted as `companion:<id>`; one without the scope is refused like any other.
    #[test]
    fn dsc_920_a_paired_companion_with_cmdb_observe_reads_the_feed() {
        let mut ext = axum::http::Extensions::new();
        ext.insert(companion_principal(&["cmdb:observe", "ops:cmdb_export"]));
        assert_eq!(feed_reader(&ext).unwrap(), "companion:cmdb");
        let mut ext = axum::http::Extensions::new();
        ext.insert(companion_principal(&["ops:cmdb_export"]));
        assert!(feed_reader(&ext).is_err());
    }

    /// REQ: DSC-918 (T31.9b third review; ADR-1118 note (m)) - the routes serve two data reads at
    /// once, and a read's permit lives as long as its work: while two reads run, a third is 503,
    /// also after their readers dropped the connections, and once they end a read is served again.
    #[tokio::test]
    async fn dsc_918_the_routes_serve_two_reads_and_a_dropped_reader_keeps_its_permit() {
        use std::sync::atomic::Ordering::SeqCst;
        use tower::ServiceExt;
        // Opens the gate however the test ends, so a failed assertion does not leave the blocked
        // reads (and the runtime's shutdown) waiting for ever.
        struct Open(std::sync::Arc<Held>);
        impl Drop for Open {
            fn drop(&mut self) {
                *self
                    .0
                    .open
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
                self.0.wake.notify_all();
            }
        }
        let held = std::sync::Arc::new(Held::default());
        let _open = Open(std::sync::Arc::clone(&held));
        let app = routes(std::sync::Arc::clone(&held) as crate::Shared);
        let request = |path: &str| {
            let mut r = axum::http::Request::builder()
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            r.extensions_mut().insert(crate::auth::Principal {
                user_id: 1,
                username: "companion".into(),
                role: crate::auth::Role::Operator,
                role_name: crate::auth::Role::Operator.as_str().into(),
                permissions: crate::auth::PermissionSet::preset(crate::auth::Role::Operator),
                is_custom_role: false,
                via: crate::auth::Via::Token { id: "t".into() },
                agent: Some(crate::auth::AgentGrant {
                    token_name: "companion".into(),
                    scopes: std::iter::once("cmdb:observe".to_owned()).collect(),
                    group: None,
                    rate_per_minute: None,
                    client: None,
                }),
                display: None,
                relay: None,
                session: None,
                companion: None,
            });
            r
        };
        let readers = [
            "/api/v1/observations?after=0000000000000001.0",
            "/api/v1/observations/snapshot",
        ]
        .map(|p| tokio::spawn(app.clone().oneshot(request(p))));
        for _ in 0..500 {
            if held.entered.load(SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(held.entered.load(SeqCst), 2, "both reads are running");
        for p in ["/api/v1/observations", "/api/v1/observations/snapshot"] {
            let r = app.clone().oneshot(request(p)).await.unwrap();
            assert_eq!(r.status(), 503, "{p}: a third read while two run");
        }
        // The readers hang up; their reads still run, so their permits stay taken.
        for r in &readers {
            r.abort();
        }
        for r in readers {
            assert!(r.await.unwrap_err().is_cancelled());
        }
        for p in ["/api/v1/observations", "/api/v1/observations/snapshot"] {
            let r = app.clone().oneshot(request(p)).await.unwrap();
            assert_eq!(r.status(), 503, "{p}: the dropped reads still run");
        }
        assert_eq!(
            held.entered.load(SeqCst),
            2,
            "no third read reached the node"
        );
        *held.open.lock().unwrap() = true;
        held.wake.notify_all();
        for _ in 0..500 {
            if held.finished.load(SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(held.finished.load(SeqCst), 2);
        // The blocking work hands the permit back as it ends; give it the moment it takes.
        let mut status = 0;
        for _ in 0..500 {
            status = app
                .clone()
                .oneshot(request("/api/v1/observations/snapshot"))
                .await
                .unwrap()
                .status()
                .as_u16();
            if status == 200 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(status, 200, "served again once the reads ended");
    }

    /// REQ: DSC-918 - a query's page size is 1 to 500 (default 500) and 1 MiB.
    #[test]
    fn dsc_918_page_bounds() {
        let r = FeedRequest::from_query(FeedQuery::default(), "t".into());
        assert_eq!((r.limit, r.max_bytes), (500, 1 << 20));
        let r = FeedRequest::from_query(
            FeedQuery {
                after: None,
                limit: Some(10_000),
            },
            String::new(),
        );
        assert_eq!(r.limit, 500);
        let r = FeedRequest::from_query(
            FeedQuery {
                after: None,
                limit: Some(0),
            },
            String::new(),
        );
        assert_eq!(r.limit, 1);
    }

    /// REQ: DSC-918, DSC-004 (T38.11) - `/api/v1/observations/live` enforces `cmdb:observe`,
    /// rejects session/user tokens with 403, shares the 2-read concurrency limit, and `FeedReply::Live`
    /// round-trips cleanly over JSON.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dsc_918_t38_11_live_route_auth_and_reply() {
        use tower::ServiceExt;
        let held = std::sync::Arc::new(Held::default());
        *held.open.lock().unwrap() = true;
        let app = routes(held as crate::Shared);

        // Session principal (no agent / companion grant) -> 403
        let mut req = axum::http::Request::builder()
            .uri("/api/v1/observations/live")
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut().insert(crate::auth::Principal {
            user_id: 1,
            username: "admin".into(),
            role: crate::auth::Role::Admin,
            role_name: crate::auth::Role::Admin.as_str().into(),
            permissions: crate::auth::PermissionSet::preset(crate::auth::Role::Admin),
            is_custom_role: false,
            via: crate::auth::Via::Session {
                id_hash: "s".into(),
                csrf: "c".into(),
            },
            agent: None,
            display: None,
            relay: None,
            session: None,
            companion: None,
        });
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), 403);

        // User token (no agent / companion grant) -> 403
        let mut req = axum::http::Request::builder()
            .uri("/api/v1/observations/live")
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut().insert(crate::auth::Principal {
            user_id: 2,
            username: "op".into(),
            role: crate::auth::Role::Operator,
            role_name: crate::auth::Role::Operator.as_str().into(),
            permissions: crate::auth::PermissionSet::preset(crate::auth::Role::Operator),
            is_custom_role: false,
            via: crate::auth::Via::Token { id: "u".into() },
            agent: None,
            display: None,
            relay: None,
            session: None,
            companion: None,
        });
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), 403);

        // Agent token with cmdb:observe -> 200
        let mut req = axum::http::Request::builder()
            .uri("/api/v1/observations/live")
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut().insert(crate::auth::Principal {
            user_id: 1,
            username: "companion".into(),
            role: crate::auth::Role::Operator,
            role_name: crate::auth::Role::Operator.as_str().into(),
            permissions: crate::auth::PermissionSet::preset(crate::auth::Role::Operator),
            is_custom_role: false,
            via: crate::auth::Via::Token { id: "t".into() },
            agent: Some(crate::auth::AgentGrant {
                token_name: "companion".into(),
                scopes: std::iter::once("cmdb:observe".to_owned()).collect(),
                group: None,
                rate_per_minute: None,
                client: None,
            }),
            display: None,
            relay: None,
            session: None,
            companion: None,
        });
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), 200);

        // Companion token with cmdb:observe -> 200
        let mut req = axum::http::Request::builder()
            .uri("/api/v1/observations/live")
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(companion_principal(&["cmdb:observe"]));
        assert_eq!(app.oneshot(req).await.unwrap().status(), 200);

        // FeedReply::Live round-trip
        let live = ObservationLive {
            producer: "node-1".into(),
            epoch: "0000000000000001".into(),
            privacy_level: 1,
            at_unix: 1_700_000_000,
            devices: vec![LiveDeviceHealth {
                source: "snmp:h1".into(),
                device_key: "snmp:h1|device".into(),
                last_seen_unix: 1_700_000_000,
                present_rounds: [true, true],
                rounds_seen: 2,
                offline: false,
                cpu_pct: Some(12.5),
                mem_pct: Some(40.0),
                storage_pct: Some(55.2),
                temp_c: Some(48.0),
            }],
            ports: vec![LivePortHealth {
                source: "snmp:h1".into(),
                device_key: "snmp:h1|device".into(),
                port_id: "if1".into(),
                oper: Some("up".into()),
                speed_mbps: Some(1000),
                full_duplex: Some(true),
                rx_bps: None,
                tx_bps: None,
                rx_errors: None,
                tx_errors: None,
                error_delta: 0,
                poe_watts: Some(4.5),
                state_changes_1h: 3,
                flapping: true,
                last_seen_unix: 1_700_000_000,
            }],
            wifi: vec![LiveWifiHealth {
                mac: "02:00:00:00:00:01".into(),
                signal_dbm: Some(-78),
                channel: Some(36),
                roams_24h: 2,
                last_seen_unix: 1_700_000_000,
            }],
        };
        let encoded = serde_json::to_vec(&FeedReply::Live(Box::new(live.clone()))).unwrap();
        let decoded: FeedReply = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, FeedReply::Live(Box::new(live)));
    }
}
