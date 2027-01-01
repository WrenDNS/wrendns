//! RFC 9457 problem details (`application/problem+json`) with a stable `code` and an
//! actionable `hint` (`spec/07` §1, AGT-001).

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

/// Stable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// A parameter is missing, malformed, or out of range.
    InvalidParameter,
    /// No such route or object.
    NotFound,
    /// The `scope` needs clustering.
    UnsupportedScope,
    /// The feature is off or not ready (for example, the query log).
    Unavailable,
    /// REQ: CLU-003 (ADR-045 amended 2026-12-19) — a change was sent to the primary and no answer
    /// came back: it may have been applied. Look before trying again.
    OutcomeUnknown,
    /// REQ: CLU-003 (ADR-045, owner decision 2026-12-29) — a change made on another node than the
    /// primary hands out or takes over admin power: send it again with the caller's password in
    /// `X-Wrendns-Password`. The reason is `missing` or `wrong`.
    PasswordRequired,
    /// A server-side failure; retrying may help.
    Internal,
    /// Not signed in, or the credentials are wrong.
    Unauthorized,
    /// The password was right; a TOTP code (or recovery code) is needed too.
    TotpRequired,
    /// Signed in, but the role or token scope doesn't allow this.
    Forbidden,
    /// A session-authenticated change without a valid `X-CSRF-Token` header.
    CsrfRejected,
    /// Conflicts with existing state (a duplicate name, the last admin).
    Conflict,
    /// The configuration changed since the version in `If-Match`: re-read and retry.
    VersionConflict,
    /// The change is well-formed but the resulting configuration is invalid (the detail
    /// names the field).
    InvalidConfig,
    /// Too many failed sign-ins; wait and retry.
    RateLimited,
    /// The cluster's configuration comes from Git (ADR-048): change it there.
    GitopsManaged,
    /// REQ: OPS-010 — a maintenance window longer than allowed (a day; two hours for agents).
    MaintenanceTooLong,
    /// REQ: OPS-010 — a maintenance request without a usable reason, or shorter than a minute.
    MaintenanceInvalid,
    /// REQ: OPS-010 — the node a request is for isn't reachable over the cluster channel.
    NodeUnreachable,
    /// REQ: OPS-010 — no cluster node by that ID, site, or pod name.
    NodeUnknown,
    /// REQ: OBS-024 — this node is already running a simulation (one at a time per node).
    SimulationBusy,
    /// REQ: OBS-024 — a simulation window that isn't a duration, or is longer than 7 days.
    SimulationWindow,
    /// REQ: CLU-013 — the cluster is pinned to an older version: configuration changes wait
    /// until it's unpinned (`diff` says what the pin holds back).
    ClusterPinned,
    /// REQ: CLU-013 — no version is baking (nothing to promote or abort).
    NoRollout,
    /// REQ: CLU-013 — no kept version by that number.
    VersionUnknown,
    /// REQ: CLU-013 — the version is listed but its files are no longer kept.
    VersionBlobsMissing,
    /// REQ: OBS-033 — a note's text is empty, longer than 200 characters, or not one line.
    AnnotationText,
    /// REQ: OBS-033 — a note's time is in the future or more than 7 days back.
    AnnotationTime,
    /// The route exists but not for this method (annotations are append-only).
    MethodNotAllowed,
    /// REQ: OBS-029 — a heatmap window too long for its grain, or a finer grain than the data.
    HeatmapWindow,
    /// The query log's privacy level hides what was asked for (names, or devices).
    PrivacyLevel,
    /// REQ: FLT-017 — Kubernetes workloads aren't on (`[kubernetes] enabled`, the chart's
    /// `kubernetes.enabled`).
    KubernetesDisabled,
    /// REQ: CLU-014 — a drill a precondition refuses (the detail says which: no other node,
    /// maintenance, a recent drill, a pinned or baking rollout, severe health).
    DrillRefused,
    /// REQ: CLU-014 — a drill is already running on the node.
    DrillActive,
    /// REQ: CLU-014 — a drill's targets, length, or reason are unusable (an unknown group, no
    /// device seen, more than 300 seconds).
    DrillTargets,
    /// REQ: CLU-001 (ADR-155) — the node to remove is the primary (it keeps the member list and
    /// can't remove itself).
    NodeIsPrimary,
    /// REQ: CLU-001 (ADR-155) — the node to remove is up: pass `force` to cut it off anyway.
    NodeIsUp,
    /// REQ: FLT-004 — this node doesn't download lists (role `resolver`, or the list fetcher
    /// didn't start): ask a node that does.
    ListsNotHere,
    /// REQ: DSC-004 (T25.6, ADR-1002) - this node doesn't run the network inventory's SNMP poller:
    /// the inventory is off, or another node is the designated one.
    DiscoveryNotHere,
    /// REQ: DSC-918 (T31.9b, ADR-1118 point 4) - the observation cursor can't continue: it is
    /// missing, of another epoch (a restart, a failover, a new producer), or below the ring's
    /// floor. Take a snapshot and resume from its cursor.
    SnapshotRequired,
    /// REQ: API-014 (ADR-903 §4) — a write sent `<redacted>` back for a credential whose entry
    /// now points somewhere else (or that has no stored value): enter the credential again.
    CredentialReentryRequired,
    /// REQ: API-014, OPS-014 (ADR-903 §3) — this node's secrets key can't be read, so nothing
    /// that needs it (a write with an `Idempotency-Key` that sets a credential) can be done.
    SecretsLocked,
    /// REQ: API-014, CLU-010 (ADR-903 §4) — the change needs a newer primary: it sends
    /// `<redacted>` back, which an older primary would store as the value; or (T23.2) it
    /// touches a credential and was forwarded by a node too old to say who made it.
    UpgradeRequired,
    /// REQ: DSC-001 (T25.2, ADR-907, CLU-010) — the network inventory's first write waits until no
    /// member runs an older version than the one that knows `[discovery]`.
    MembersTooOld,
    /// REQ: API-014 (T23.2, ADR-903 §4) — a path set through the API points where none may
    /// (under `/proc`, `/sys`, `/dev`, the data directory, or a key file), or a file holding a
    /// credential isn't under `[node] secret_file_dirs`.
    PathNotAllowed,
    /// REQ: OPS-014 (ADR-903 §2, decision 4) — the configuration files set this credential
    /// (inline or by file), and they win: the API can't set, replace or remove it.
    SetByFile,
    /// REQ: OPS-014 (ADR-903 §2) — a `*_ref` names a secret this node doesn't store.
    SecretMissing,
    /// REQ: API-015 (ADR-903 §4) — an entry or a node still uses the secret: remove those
    /// references first (or, when a member's references can't be read, `?force=true`).
    SecretInUse,
    /// REQ: API-015 (ADR-903 §4) — a secret's value (or a backup's passphrase) would cross the
    /// network in clear: use HTTPS, or the node itself (loopback).
    InsecureTransport,
    /// REQ: API-908 (ADR-1123 point 10) - the device link is not active; `reason` says `pending` or
    /// `removing`.
    LinkNotActive,
    /// REQ: API-909 (ADR-1123 point 3) - a managed link is ended by an administrator, not by the
    /// computer.
    ManagedLink,
    /// REQ: API-015, AGT-004 (ADR-903 §5) — agent tokens never do this, whatever their scopes
    /// (secret values, backups, router checks: a value would sit in an agent's plan and transcript).
    AgentNotAllowed,
    /// REQ: OBS-901 (ADR-958) — the live network map is off (`[map] enabled = false`).
    MapDisabled,
    /// REQ: OBS-901 (ADR-958) — 8 map streams are already open on this node.
    MapStreamsBusy,
    /// REQ: API-007 (T23.9, ADR-903 §8) — a backup with a passphrase needs an interactive session
    /// signed in within the last 10 minutes: sign in again (a token or Basic sign-in never can).
    ReauthRequired,
    /// REQ: API-902 (T27.13, ADR-956) — a managed kind that only the guarded module writes (`guarded`): use `/api/v1/guarded` (ADR-956 §2).
    GuardedOnly,
    /// REQ: API-902 (T27.13, ADR-956) — this node already has a guarded change waiting to be confirmed (or a restart waiting for its start): confirm, cancel or wait for it (ADR-956 §3).
    GuardedChangePending,
    /// REQ: API-902 (T27.13, ADR-956) — the value, the configuration or the node changed since the preview, or the preview is older than 5 minutes, or it was made by someone else: preview again.
    PreviewStale,
    /// REQ: DSC-918 (T31.9b eighth review) — the inventory's labels changed since the page was loaded (the node took a new hash key, or another privacy level): reload the inventory and choose the record again.
    LabelsChanged,
    /// REQ: API-902 (T27.13, ADR-956) — the node can't reach the primary to record the change, so it was not kept (it rolls back when the window ends).
    PrimaryUnreachable,
    /// REQ: API-904 (T27.14g, ADR-1098 point 3, ADR-1116) — the confirm the primary relayed was refused, by the primary or by the node itself; the detail says why and the window runs on.
    RelayRefused,
    /// REQ: API-902 (T27.13, ADR-956) — the change would leave the node with no API listener or no DNS listener, or removes the listener this request came in on.
    WouldDisconnectYou,
    /// REQ: API-902 (T27.13, ADR-956) — no admin could sign in afterwards.
    WouldLockOutAdmins,
    /// REQ: API-902 (T27.13, ADR-956) — the node declares no supervisor (`WRENDNS_SUPERVISOR`), so it won't exit: restart it yourself.
    NoSupervisor,
    /// REQ: API-910, OPS-903 (T43.4, ADR-1124 point 7) — an update is in probation on this node:
    /// **Restart now** waits until it is judged (a restart inside the probation restores the
    /// previous binary).
    UpdateRunning,
    /// REQ: API-910 (T43.6, ADR-1124 point 19) — nothing to update: no verified release index yet,
    /// or every node already runs the newest build it may get.
    UpdateNotAvailable,
    /// REQ: API-910 (ADR-1124 point 19) — the index, the members or their versions changed since the
    /// plan, or it is older than 10 minutes (`reason: index_moved` for a Retry after the index
    /// moved): make a new plan.
    PlanStale,
    /// REQ: API-910 (ADR-1124 point 19) — the update can't start now; `reason` says why
    /// (`cluster_pinned`, `config_bake`, `drill_running`, `protocol_window`, `too_few_nodes`,
    /// `dns_gap_unacknowledged`, `emergency_primary`, `record_too_large`).
    UpdateBlocked,
    /// REQ: API-910 (ADR-1124 point 19) — every node that could be updated has updates from the web
    /// UI turned off.
    UpdateDisabled,
    /// REQ: API-910 (ADR-1124 point 19) — that node's step can't be retried or skipped now
    /// (`reason: job_not_closed` while its update job is not finished).
    UpdateRetryInvalid,
    /// REQ: API-910 (ADR-1124 point 18) — the primary could not reach the identity provider to check
    /// a fresh sign-in.
    ProviderUnreachable,
    /// REQ: API-910 (ADR-1124 point 18) — the proof made at the click was checked and refused;
    /// `reason` says which part (`wrong_password`, `wrong_code`, `flow_expired`,
    /// `binding_mismatch`, `stale_sign_in`, `wrong_user`, `not_admin`, `provider_unknown`).
    ReauthFailed,
    /// REQ: API-910 (ADR-1124 point 18) — the identity provider did not say when you signed in, and
    /// the account has no authenticator old enough to stand in for it.
    LocalFactorRequired,
    /// REQ: API-910 (ADR-1124 point 18) — refused for a session that arrives through the cloud's
    /// tunnel until the remote UI and its rule are recorded.
    RemoteNotAllowed,
    /// REQ: API-910 (ADR-1124 point 18) — too many failed proofs: wait and try again
    /// (`reason: entry_node_limited` when the node the request came through is locked).
    TooManyAttempts,
    /// REQ: API-902 (T27.13, ADR-956) — the new directory already holds state that a copy would overwrite.
    TargetNotEmpty,
    /// REQ: API-902 (T27.13, ADR-956) — this change needs the extra acknowledgement named in the preview.
    AcknowledgementRequired,
    /// REQ: API-902 (T27.13, ADR-956) — leave the cluster first, make the change, then join again.
    ClusteredNode,
    /// REQ: API-902 (T27.13, ADR-956) — a restart was accepted: guarded requests wait until the node is back.
    Restarting,
    /// REQ: API-902 (T27.13, ADR-956) — some stored secrets are still under the previous key.
    RotationIncomplete,
    /// REQ: API-902 (T27.13, ADR-956) — the target is on storage the node was told is ephemeral.
    DataDirNotPersistent,
    /// REQ: API-902 (T27.13, ADR-956) — only the primary forwards a guarded request for another node (the detail names it).
    NotPrimary,
    /// REQ: FLT-901 (T24.29, ADR-994) — a category list belongs to the catalog: it can be refreshed
    /// and put in shadow mode, not edited or deleted.
    OwnedByCategory,
    /// REQ: FLT-901 (T24.29, ADR-994 item 5) — this node is too small for the selection (the detail
    /// says what it would need).
    BudgetRefused,
    /// REQ: FLT-901 (T24.29, ADR-994 item 5) — a heavy selection (or one over `[filter]
    /// entry_budget`) needs `confirm=true` after its cost is shown.
    ConfirmRequired,
    /// REQ: API-004, API-016, CLD-902 (T36.6 AC 6, ADR-1049) — a session created on the local
    /// network was presented over the cloud relay; sign in through the hosted provider instead.
    SessionNotRelayed,
    /// REQ: API-004, CLD-902 (T36.6 AC 4, ADR-1049) — hosted OIDC subject has not yet been
    /// approved and assigned a local role by an administrator on the local network.
    PendingApproval,
    /// REQ: API-004, CLD-902 (T36.6 AC 5, ADR-1049) — relayed hosted sign-in requires a node-held
    /// second factor (TOTP or passkey) enrolled on the local network.
    NodeFactorRequired,
    /// REQ: API-004, CLD-902 (T36.6 AC 8, ADR-1049) — relayed sign-in is blocked while an
    /// unacknowledged Certificate Transparency alert is active on this node.
    CtAlertActive,
    /// REQ: API-004, CLD-902 (T36.6 AC 10, ADR-1049, ADR-1063) — direct write to a synced
    /// configuration kind over a hosted name is refused; sign the change on the signing page.
    SigningRequired,
    /// REQ: API-004, API-016, CLD-902 (T36.6 AC 11, ADR-1049) — this action requires an
    /// interactive session created directly on the local network (`session_made_on_lan`).
    LanSessionRequired,
    /// REQ: AGT-904, API-913 (T59.2, ADR-1149, design section 11.1) — the assistant's routes are
    /// for signed-in sessions only: an agent token, a companion, an API token or Basic credentials
    /// cannot stand in for the person.
    SessionRequired,
    /// REQ: API-906 (T31.20, ADR-1121 point 7) — more than one session cookie arrived on the
    /// request; every session cookie name is cleared on the response.
    DuplicateSessionCookie,
    /// REQ: API-906 (T31.20, ADR-1121 point 7) — refused by the Fetch Metadata gate on `/api/v1`
    /// and `/mcp`.
    CrossSiteRefused,
    /// REQ: API-906 (T31.20, ADR-1121 point 7) — a non-GET carried an `Origin` header outside this
    /// node's shell origins.
    OriginRefused,
    /// REQ: API-906 (T31.20, ADR-1121 point 4) — the local DNS record is managed by a companion
    /// entry and cannot be edited or deleted through the records API.
    ManagedByCompanion,
    /// REQ: API-906 (T31.20, ADR-1121 point 3) — this companion change widens trust or access and
    /// must go through `/api/v1/guarded/companions`.
    WeakeningNeedsGuarded,
    /// REQ: API-906 (T31.20, ADR-1121) — no companion entry with that ID.
    CompanionNotFound,
    /// REQ: API-906 (ADR-1253) - the companion list is not the one that the change was made from, or
    /// the change registers again a removed companion along with other changes.
    CompanionListChanged,
    /// REQ: API-906 (T31.20, ADR-1121 point 2) — the companion upstream URL is malformed or uses
    /// an IP literal where a name is required.
    BadUpstream,
    /// REQ: API-906 (T31.20, ADR-1121 point 2) — the companion address is in a refused class or
    /// equals a cluster member's address.
    AddressRefused,
    /// REQ: API-906 (T31.20, ADR-1121) — the companion did not answer discovery in time.
    CompanionUnreachable,
    /// REQ: API-906 (T31.20, ADR-1121) — the companion manifest failed validation.
    BadManifest,
    /// REQ: API-906 (T31.20, ADR-1121 point 4) — the proposed managed name is already held by
    /// another record, zone, hosts entry, companion, or node.
    NameTaken,
    /// REQ: API-906 (T31.20, ADR-1121 point 17) — a licensed companion requires the cluster to be
    /// linked to WrenDNS Cloud first.
    CompanionNeedsCloudLink,
    /// REQ: API-906 (T31.20, ADR-1121 point 17) — this cluster has no active entitlement for this
    /// licensed companion.
    CompanionNotLicensed,
    /// REQ: API-906 (T31.21, §7.14.2) — ticket `nonce` is not 22 unpadded base64url characters.
    BadNonce,
    /// REQ: API-906 (T31.21, §7.14.2) — companion tickets require an HTTPS shell origin.
    CompanionNeedsHttps,
    /// REQ: API-906 (issue #555, ADR-1236) — the companion entry is only a link, so it has no pairing
    /// bundle, no ticket and no pass.
    CompanionIsLink,
    /// REQ: API-917 (ADR-1237) — the companion's name grant ended: for good, until an admin approves again.
    NameGrantRemoved,
    /// REQ: API-917 — the counter of a signed call isn't higher than the last one, which is the reason.
    NameCounterOld,
    /// REQ: API-917 — another running copy with the same key was there first.
    NameGrantInUse,
    /// REQ: API-917 — the grant came back with a backup and waits for an admin; its records stay.
    NameGrantOnHold,
    /// REQ: API-918 — the companion has no right to a certificate. With the reason `revoked` its
    /// certificate was revoked and its key must not be used any more.
    NameCertificateNotGranted,
    /// REQ: API-917 — the companion doesn't have this read: an admin didn't give it, or took it away. The
    /// grant itself goes on.
    NameReadNotGranted,
    /// REQ: API-906 (T31.21, §7.14.2) — companion tickets require an interactive browser session
    /// (API tokens, HTTP Basic, and wall displays are refused).
    SessionNotInteractive,
    /// REQ: API-906 (T31.21, §7.14.2) — the caller's role is below the companion's `min_role`.
    BelowMinRole,
    /// REQ: API-906 (T31.21, §7.14.2) — step-up password, authenticator code, or OIDC proof failed.
    StepUpFailed,
    /// REQ: API-906 (T31.21, §7.14.2) — step-up required a second factor, and the user has none.
    NoSecondFactor,
    /// REQ: API-906 (T31.21, §7.14.2) — a step-up was requested within 30 s of the last one for
    /// this companion.
    StepUpTooSoon,
    /// REQ: API-906 (T31.21, §7.14.2, §8.12) — a companion token attempted a route outside its
    /// `self` endpoints and granted scopes.
    CompanionTokenRefused,
    /// REQ: API-920 (ADR-1248) — the companion has no right to read the node facts.
    CompanionNodeFactsOff,
    /// REQ: API-921 (ADR-1254) — the companion has no right to read the edge facts.
    CompanionEdgeFactsOff,
    /// REQ: API-906 (T31.21, §7.14.5) — the presented companion token is unknown or was rotated by
    /// an administrator.
    TokenInvalid,
    /// REQ: API-906 (T31.21, §7.14.5, §8.5) — the companion token was rotated after a member
    /// removal; pull the replacement once from `POST /api/v1/companions/self/token/rotated`.
    TokenRotated,
    /// REQ: API-906 (T31.21, §7.14.5, §7.14.12) — this companion was removed from the cluster
    /// registry (kept as a 30-day tombstone).
    CompanionRemoved,
    /// REQ: API-906 (#389) — this companion is currently disabled in the cluster registry.
    CompanionDisabled,
    /// REQ: API-906 (T31.21, §7.14.5, §8.5) — the rotated companion token was already pulled;
    /// both old and new tokens have been revoked.
    TokenAlreadyPulled,
    /// REQ: API-906 (T31.21, §7.14.2, §7.14.6) — the `since` cursor is older than the 24-hour
    /// ended-sessions retention window.
    CursorExpired,
    /// REQ: API-906 (T31.21, §7.14.13) — endpoint not active in version 1 (entitlements wait for
    /// T36.18).
    #[serde(rename = "not_in_version_1")]
    NotInVersion1,
    /// REQ: API-906 (T31.27, §8.3, §8.10) — `/api/v1` and `/mcp` refuse `Origin: null` on every
    /// method and scheme so an opaque pass-through frame can never reach the node's own API.
    OriginNull,
    /// REQ: API-906 (T31.27, §8.3, §8.14) — companion pass or API-client request arrived over a
    /// relayed stream for an entry with `allow_relay = false`.
    CompanionNotRelayed,
    /// REQ: API-906 (T31.27, §8.6) — request `Host` is not one of this node's shell origins.
    MisdirectedRequest,
    /// REQ: API-906 (T31.27, §8.3, §8.8) — browser pass is unknown, expired, idle, ended, or
    /// mismatched on companion, session, address, relay flag, or tenant.
    PassExpired,
    /// REQ: API-906 (T31.27, §8.3, §8.14) — browser pass carries another cluster member's node tag
    /// (front-end proxy lacks session affinity).
    PassOtherNode,
    /// REQ: API-906 (T31.27, §8.3) — path under `/c/` contains forbidden encoded slashes, dots,
    /// backslashes, semicolons, empty segments, or control characters.
    BadPath,
    /// REQ: DSC-922 (T42.7) - a device report over 16 KiB.
    TooLarge,
    /// REQ: API-906 (T31.27, §8.7) — request body exceeds the 8 MiB pass-through cap.
    BodyTooLarge,
    /// REQ: API-906 (T31.27, §8.4, §8.7) — protocol upgrades (WebSocket) are not supported over
    /// `/c/`.
    UpgradeUnsupported,
    /// REQ: API-906 (T31.27, §8.6) — upstream redirect targeted a URL outside this companion's
    /// prefix.
    RedirectOffCompanion,
    /// REQ: API-906 (T31.27, §8.7) — upstream companion did not return headers within
    /// `header_timeout_s`.
    CompanionTimeout,
    /// REQ: API-906 (T31.27, §8.7) — pass-through concurrency cap (per pass, companion, node, or
    /// relay) reached after queue wait.
    CompanionBusy,
    /// REQ: OBS-907 (T58.4) — a person already has a device comparison being read, or the node has as many as it
    /// allows. Not the query log being off.
    CompareBusy,
    /// REQ: AGT-902 (T59.4; ADR-1149 decision 3) — only the person who started the conversation
    /// can decide on its proposals.
    NotYourProposal,
    /// REQ: AGT-902 (T59.4; ADR-1149 decision 3) — the proposal hash sent with Approve does not
    /// match the hash recomputed over the stored proposal and approving user.
    ProposalChanged,
    /// REQ: AGT-902 (T59.4; ADR-1149 decision 3) — the configuration changed since the proposal was
    /// prepared, so it must be proposed again.
    Stale,
    /// REQ: DSC-926 (T31.15, ADR-1118 note (d)) — `cmdb:alert` cannot be granted through the token
    /// API, OAuth, or MCP tools.
    ScopeNotGrantable,
    /// REQ: DSC-926 (T31.15, ADR-1131 point 11) — companion alert `kind` is not in the closed set.
    UnknownKind,
    /// REQ: DSC-926 (T31.15, ADR-1118 note (d)) — companion alert `summary` contains a link or
    /// email marker (`://`, `www.`, or `@`).
    SummaryNotAccepted,
}

impl Code {
    #[allow(clippy::too_many_lines)] // one match arm per problem code
    const fn uri(self) -> &'static str {
        match self {
            Self::InvalidParameter => "https://wrendns.com/problems/invalid_parameter",
            Self::NotFound => "https://wrendns.com/problems/not_found",
            Self::UnsupportedScope => "https://wrendns.com/problems/unsupported_scope",
            Self::Unavailable => "https://wrendns.com/problems/unavailable",
            Self::OutcomeUnknown => "https://wrendns.com/problems/outcome_unknown",
            Self::PasswordRequired => "https://wrendns.com/problems/password_required",
            Self::Internal => "https://wrendns.com/problems/internal",
            Self::Unauthorized => "https://wrendns.com/problems/unauthorized",
            Self::TotpRequired => "https://wrendns.com/problems/totp_required",
            Self::Forbidden => "https://wrendns.com/problems/forbidden",
            Self::CsrfRejected => "https://wrendns.com/problems/csrf_rejected",
            Self::Conflict => "https://wrendns.com/problems/conflict",
            Self::RateLimited => "https://wrendns.com/problems/rate_limited",
            Self::VersionConflict => "https://wrendns.com/problems/version_conflict",
            Self::InvalidConfig => "https://wrendns.com/problems/invalid_config",
            Self::GitopsManaged => "https://wrendns.com/problems/gitops_managed",
            Self::MaintenanceTooLong => "https://wrendns.com/problems/maintenance_too_long",
            Self::MaintenanceInvalid => "https://wrendns.com/problems/maintenance_invalid",
            Self::NodeUnreachable => "https://wrendns.com/problems/node_unreachable",
            Self::NodeUnknown => "https://wrendns.com/problems/node_unknown",
            Self::SimulationBusy => "https://wrendns.com/problems/simulation_busy",
            Self::SimulationWindow => "https://wrendns.com/problems/simulation_window",
            Self::ClusterPinned => "https://wrendns.com/problems/cluster_pinned",
            Self::NoRollout => "https://wrendns.com/problems/no_rollout",
            Self::VersionUnknown => "https://wrendns.com/problems/version_unknown",
            Self::VersionBlobsMissing => "https://wrendns.com/problems/version_blobs_missing",
            Self::AnnotationText => "https://wrendns.com/problems/annotation_text",
            Self::AnnotationTime => "https://wrendns.com/problems/annotation_time",
            Self::MethodNotAllowed => "https://wrendns.com/problems/method_not_allowed",
            Self::HeatmapWindow => "https://wrendns.com/problems/heatmap_window",
            Self::PrivacyLevel => "https://wrendns.com/problems/privacy_level",
            Self::KubernetesDisabled => "https://wrendns.com/problems/kubernetes_disabled",
            Self::DrillRefused => "https://wrendns.com/problems/drill_refused",
            Self::DrillActive => "https://wrendns.com/problems/drill_active",
            Self::DrillTargets => "https://wrendns.com/problems/drill_targets",
            Self::NodeIsPrimary => "https://wrendns.com/problems/node_is_primary",
            Self::NodeIsUp => "https://wrendns.com/problems/node_is_up",
            Self::ListsNotHere => "https://wrendns.com/problems/lists_not_here",
            Self::DiscoveryNotHere => "https://wrendns.com/problems/discovery_not_here",
            Self::SnapshotRequired => "https://wrendns.com/problems/snapshot_required",
            Self::CredentialReentryRequired => {
                "https://wrendns.com/problems/credential_reentry_required"
            }
            Self::SecretsLocked => "https://wrendns.com/problems/secrets_locked",
            Self::UpgradeRequired => "https://wrendns.com/problems/upgrade_required",
            Self::MembersTooOld => "https://wrendns.com/problems/members_too_old",
            Self::PathNotAllowed => "https://wrendns.com/problems/path_not_allowed",
            Self::SetByFile => "https://wrendns.com/problems/set_by_file",
            Self::SecretMissing => "https://wrendns.com/problems/secret_missing",
            Self::SecretInUse => "https://wrendns.com/problems/secret_in_use",
            Self::InsecureTransport => "https://wrendns.com/problems/insecure_transport",
            Self::LinkNotActive => "https://wrendns.com/problems/link_not_active",
            Self::ManagedLink => "https://wrendns.com/problems/managed_link",
            Self::AgentNotAllowed => "https://wrendns.com/problems/agent_not_allowed",
            Self::MapDisabled => "https://wrendns.com/problems/map_disabled",
            Self::MapStreamsBusy => "https://wrendns.com/problems/map_streams_busy",
            Self::ReauthRequired => "https://wrendns.com/problems/reauth_required",
            Self::GuardedOnly => "https://wrendns.com/problems/guarded_only",
            Self::GuardedChangePending => "https://wrendns.com/problems/guarded_change_pending",
            Self::PreviewStale => "https://wrendns.com/problems/preview_stale",
            Self::LabelsChanged => "https://wrendns.com/problems/labels_changed",
            Self::PrimaryUnreachable => "https://wrendns.com/problems/primary_unreachable",
            Self::RelayRefused => "https://wrendns.com/problems/relay_refused",
            Self::WouldDisconnectYou => "https://wrendns.com/problems/would_disconnect_you",
            Self::WouldLockOutAdmins => "https://wrendns.com/problems/would_lock_out_admins",
            Self::NoSupervisor => "https://wrendns.com/problems/no_supervisor",
            Self::UpdateRunning => "https://wrendns.com/problems/update_running",
            Self::UpdateNotAvailable => "https://wrendns.com/problems/update_not_available",
            Self::PlanStale => "https://wrendns.com/problems/plan_stale",
            Self::UpdateBlocked => "https://wrendns.com/problems/update_blocked",
            Self::UpdateDisabled => "https://wrendns.com/problems/update_disabled",
            Self::UpdateRetryInvalid => "https://wrendns.com/problems/update_retry_invalid",
            Self::ProviderUnreachable => "https://wrendns.com/problems/provider_unreachable",
            Self::ReauthFailed => "https://wrendns.com/problems/reauth_failed",
            Self::LocalFactorRequired => "https://wrendns.com/problems/local_factor_required",
            Self::RemoteNotAllowed => "https://wrendns.com/problems/remote_not_allowed",
            Self::TooManyAttempts => "https://wrendns.com/problems/too_many_attempts",
            Self::TargetNotEmpty => "https://wrendns.com/problems/target_not_empty",
            Self::AcknowledgementRequired => {
                "https://wrendns.com/problems/acknowledgement_required"
            }
            Self::ClusteredNode => "https://wrendns.com/problems/clustered_node",
            Self::Restarting => "https://wrendns.com/problems/restarting",
            Self::RotationIncomplete => "https://wrendns.com/problems/rotation_incomplete",
            Self::DataDirNotPersistent => "https://wrendns.com/problems/data_dir_not_persistent",
            Self::NotPrimary => "https://wrendns.com/problems/not_primary",
            Self::OwnedByCategory => "https://wrendns.com/problems/owned_by_category",
            Self::BudgetRefused => "https://wrendns.com/problems/budget_refused",
            Self::ConfirmRequired => "https://wrendns.com/problems/confirm_required",
            Self::SessionNotRelayed => "https://wrendns.com/problems/session_not_relayed",
            Self::PendingApproval => "https://wrendns.com/problems/pending_approval",
            Self::NodeFactorRequired => "https://wrendns.com/problems/node_factor_required",
            Self::CtAlertActive => "https://wrendns.com/problems/ct_alert_active",
            Self::SigningRequired => "https://wrendns.com/problems/signing_required",
            Self::LanSessionRequired => "https://wrendns.com/problems/lan_session_required",
            Self::SessionRequired => "https://wrendns.com/problems/session_required",
            Self::DuplicateSessionCookie => "https://wrendns.com/problems/duplicate_session_cookie",
            Self::CrossSiteRefused => "https://wrendns.com/problems/cross_site_refused",
            Self::OriginRefused => "https://wrendns.com/problems/origin_refused",
            Self::ManagedByCompanion => "https://wrendns.com/problems/managed_by_companion",
            Self::WeakeningNeedsGuarded => "https://wrendns.com/problems/weakening_needs_guarded",
            Self::CompanionNotFound => "https://wrendns.com/problems/companion_not_found",
            Self::CompanionListChanged => "https://wrendns.com/problems/companion_list_changed",
            Self::BadUpstream => "https://wrendns.com/problems/bad_upstream",
            Self::AddressRefused => "https://wrendns.com/problems/address_refused",
            Self::CompanionUnreachable => "https://wrendns.com/problems/companion_unreachable",
            Self::BadManifest => "https://wrendns.com/problems/bad_manifest",
            Self::NameTaken => "https://wrendns.com/problems/name_taken",
            Self::CompanionNeedsCloudLink => {
                "https://wrendns.com/problems/companion_needs_cloud_link"
            }
            Self::CompanionNotLicensed => "https://wrendns.com/problems/companion_not_licensed",
            Self::BadNonce => "https://wrendns.com/problems/bad_nonce",
            Self::CompanionNeedsHttps => "https://wrendns.com/problems/companion_needs_https",
            Self::CompanionIsLink => "https://wrendns.com/problems/companion_is_link",
            Self::NameGrantRemoved => "https://wrendns.com/problems/name_grant_removed",
            Self::NameCounterOld => "https://wrendns.com/problems/name_counter_old",
            Self::NameGrantInUse => "https://wrendns.com/problems/name_grant_in_use",
            Self::NameGrantOnHold => "https://wrendns.com/problems/name_grant_on_hold",
            Self::NameCertificateNotGranted => {
                "https://wrendns.com/problems/name_certificate_not_granted"
            }
            Self::NameReadNotGranted => "https://wrendns.com/problems/name_read_not_granted",
            Self::SessionNotInteractive => "https://wrendns.com/problems/session_not_interactive",
            Self::BelowMinRole => "https://wrendns.com/problems/below_min_role",
            Self::StepUpFailed => "https://wrendns.com/problems/step_up_failed",
            Self::NoSecondFactor => "https://wrendns.com/problems/no_second_factor",
            Self::StepUpTooSoon => "https://wrendns.com/problems/step_up_too_soon",
            Self::CompanionTokenRefused => "https://wrendns.com/problems/companion_token_refused",
            Self::CompanionNodeFactsOff => "https://wrendns.com/problems/companion_node_facts_off",
            Self::CompanionEdgeFactsOff => "https://wrendns.com/problems/companion_edge_facts_off",
            Self::TokenInvalid => "https://wrendns.com/problems/token_invalid",
            Self::TokenRotated => "https://wrendns.com/problems/token_rotated",
            Self::CompanionRemoved => "https://wrendns.com/problems/companion_removed",
            Self::CompanionDisabled => "https://wrendns.com/problems/companion_disabled",
            Self::TokenAlreadyPulled => "https://wrendns.com/problems/token_already_pulled",
            Self::CursorExpired => "https://wrendns.com/problems/cursor_expired",
            Self::NotInVersion1 => "https://wrendns.com/problems/not_in_version_1",
            Self::OriginNull => "https://wrendns.com/problems/origin_null",
            Self::CompanionNotRelayed => "https://wrendns.com/problems/companion_not_relayed",
            Self::MisdirectedRequest => "https://wrendns.com/problems/misdirected_request",
            Self::PassExpired => "https://wrendns.com/problems/pass_expired",
            Self::PassOtherNode => "https://wrendns.com/problems/pass_other_node",
            Self::BadPath => "https://wrendns.com/problems/bad_path",
            Self::TooLarge => "https://wrendns.com/problems/too_large",
            Self::BodyTooLarge => "https://wrendns.com/problems/body_too_large",
            Self::UpgradeUnsupported => "https://wrendns.com/problems/upgrade_unsupported",
            Self::RedirectOffCompanion => "https://wrendns.com/problems/redirect_off_companion",
            Self::CompanionTimeout => "https://wrendns.com/problems/companion_timeout",
            Self::CompanionBusy => "https://wrendns.com/problems/companion_busy",
            Self::CompareBusy => "https://wrendns.com/problems/compare_busy",
            Self::NotYourProposal => "https://wrendns.com/problems/not_your_proposal",
            Self::ProposalChanged => "https://wrendns.com/problems/proposal_changed",
            Self::Stale => "https://wrendns.com/problems/stale",
            Self::ScopeNotGrantable => "https://wrendns.com/problems/scope_not_grantable",
            Self::UnknownKind => "https://wrendns.com/problems/unknown_kind",
            Self::SummaryNotAccepted => "https://wrendns.com/problems/summary_not_accepted",
        }
    }

    #[allow(clippy::too_many_lines)] // one match arm per problem code
    const fn title(self) -> &'static str {
        match self {
            Self::InvalidParameter => "Invalid parameter",
            Self::NotFound => "Not found",
            Self::UnsupportedScope => "Unsupported scope",
            Self::Unavailable => "Temporarily unavailable",
            Self::OutcomeUnknown => "The change may have been applied",
            Self::PasswordRequired => "Your password is needed",
            Self::Internal => "Internal error",
            Self::Unauthorized => "Authentication required",
            Self::TotpRequired | Self::NoSecondFactor => "Second factor required",
            Self::Forbidden => "Not allowed",
            Self::CsrfRejected => "CSRF check failed",
            Self::Conflict => "Conflict",
            Self::RateLimited => "Too many attempts",
            Self::VersionConflict => "Configuration changed",
            Self::InvalidConfig => "Invalid configuration",
            Self::GitopsManaged => "Managed in Git",
            Self::MaintenanceTooLong => "Maintenance window too long",
            Self::MaintenanceInvalid => "Invalid maintenance request",
            Self::NodeUnreachable => "Node unreachable",
            Self::NodeUnknown => "Unknown node",
            Self::SimulationBusy => "Simulation already running",
            Self::SimulationWindow => "Invalid simulation window",
            Self::ClusterPinned => "Cluster pinned",
            Self::NoRollout => "No rollout in progress",
            Self::VersionUnknown => "Unknown version",
            Self::VersionBlobsMissing => "Version no longer kept",
            Self::AnnotationText => "Invalid note text",
            Self::AnnotationTime => "Invalid note time",
            Self::MethodNotAllowed => "Method not allowed",
            Self::HeatmapWindow => "Heatmap window too long",
            Self::PrivacyLevel => "Hidden by the privacy level",
            Self::KubernetesDisabled => "Kubernetes workloads are off",
            Self::DrillRefused => "Drill refused",
            Self::DrillActive => "A drill is already running",
            Self::DrillTargets => "Invalid drill request",
            Self::NodeIsPrimary => "The node is the primary",
            Self::NodeIsUp => "The node is up",
            Self::ListsNotHere => "Lists aren't downloaded here",
            Self::DiscoveryNotHere => "The network inventory doesn't run here",
            Self::SnapshotRequired => "Take a snapshot",
            Self::CredentialReentryRequired => "Enter the credential again",
            Self::SecretsLocked => "Secrets key unavailable",
            Self::UpgradeRequired => "Upgrade needed",
            Self::MembersTooOld => "A member runs an older version",
            Self::PathNotAllowed => "Path not allowed",
            Self::SetByFile => "Set by the configuration files",
            Self::SecretMissing => "No such stored secret",
            Self::SecretInUse => "Secret in use",
            Self::InsecureTransport => "HTTPS needed",
            Self::LinkNotActive => "Device link not active",
            Self::ManagedLink => "Managed device link",
            Self::AgentNotAllowed => "Not for agents",
            Self::MapDisabled => "The network map is off",
            Self::MapStreamsBusy => "Too many map streams",
            Self::ReauthRequired => "Recent sign-in needed",
            Self::GuardedOnly => "The setting is changed from the guarded form",
            Self::GuardedChangePending => "A guarded change is already pending",
            Self::PreviewStale => "The preview is out of date",
            Self::LabelsChanged => "The inventory's labels changed",
            Self::PrimaryUnreachable => "The primary can't be reached",
            Self::RelayRefused => "The relayed confirm was refused",
            Self::WouldDisconnectYou => "The change would cut you off",
            Self::WouldLockOutAdmins => "The change would lock every admin out",
            Self::NoSupervisor => "Nothing will restart the node",
            Self::UpdateRunning => "An update is running on this node",
            Self::UpdateNotAvailable => "Nothing to update",
            Self::PlanStale => "The plan is out of date",
            Self::UpdateBlocked => "The update can't start now",
            Self::UpdateDisabled => "Updates from the web UI are off",
            Self::UpdateRetryInvalid => "That step can't be retried or skipped now",
            Self::ProviderUnreachable => "The identity provider can't be reached",
            Self::ReauthFailed => "The proof was refused",
            Self::LocalFactorRequired => "An authenticator code is needed",
            Self::RemoteNotAllowed => "Not through the remote connection",
            Self::TooManyAttempts => "Too many failed proofs",
            Self::TargetNotEmpty => "The target directory isn't empty",
            Self::AcknowledgementRequired => "A second acknowledgement is needed",
            Self::ClusteredNode => "The node is a cluster member",
            Self::Restarting => "The node is restarting",
            Self::RotationIncomplete => "A key rotation isn't finished",
            Self::DataDirNotPersistent => "The directory isn't persistent",
            Self::NotPrimary => "Ask the primary",
            Self::OwnedByCategory => "Owned by a category",
            Self::BudgetRefused => "The node is too small for that selection",
            Self::ConfirmRequired => "Confirm the cost",
            Self::SessionNotRelayed => "Session not valid over the remote connection",
            Self::PendingApproval => "Waiting for administrator approval",
            Self::NodeFactorRequired => "Node second factor required",
            Self::CtAlertActive => "Certificate Transparency alert active",
            Self::SigningRequired => "Signing required for synced configuration",
            Self::LanSessionRequired => "Local network session required",
            Self::SessionRequired => "Signed-in session required",
            Self::DuplicateSessionCookie => "Multiple session cookies sent",
            Self::CrossSiteRefused => "Cross-site request refused",
            Self::OriginRefused => "Origin not allowed",
            Self::ManagedByCompanion => "Managed by a companion",
            Self::WeakeningNeedsGuarded => "Change needs guarded confirmation",
            Self::CompanionNotFound => "Companion not found",
            Self::CompanionListChanged => "The companion list has changed",
            Self::BadUpstream => "Invalid companion upstream",
            Self::AddressRefused => "Companion address refused",
            Self::CompanionUnreachable => "Companion unreachable",
            Self::BadManifest => "Invalid companion manifest",
            Self::NameTaken => "Managed name is already taken",
            Self::CompanionNeedsCloudLink => "Cluster must be linked to WrenDNS Cloud",
            Self::CompanionNotLicensed => "Companion is not licensed",
            Self::BadNonce => "Invalid ticket nonce",
            Self::CompanionNeedsHttps => "HTTPS is required for companions",
            Self::CompanionIsLink => "Companion is only a link",
            Self::NameGrantRemoved => "The companion's names were taken away",
            Self::NameCounterOld => "The counter is too old",
            Self::NameGrantInUse => "Another copy uses these names",
            Self::NameGrantOnHold => "The names wait for an administrator",
            Self::NameCertificateNotGranted => "The companion may not have a certificate",
            Self::NameReadNotGranted => "The companion may not read this",
            Self::SessionNotInteractive => "Interactive browser session required",
            Self::BelowMinRole => "Role below companion minimum",
            Self::StepUpFailed => "Step-up verification failed",
            Self::StepUpTooSoon => "Step-up requested too soon",
            Self::CompanionTokenRefused => "Companion token refused on this route",
            Self::CompanionNodeFactsOff => "Companion may not read the node facts",
            Self::CompanionEdgeFactsOff => "Companion may not read the edge facts",
            Self::TokenInvalid => "Companion token is invalid",
            Self::TokenRotated => "Companion token was rotated",
            Self::CompanionRemoved => "Companion was removed",
            Self::CompanionDisabled => "Companion is disabled",
            Self::TokenAlreadyPulled => "Rotated token was already pulled",
            Self::CursorExpired => "Ended-sessions cursor expired",
            Self::NotInVersion1 => "Not available in version 1",
            Self::OriginNull => "Opaque origin refused",
            Self::CompanionNotRelayed => "Companion is not available through WrenDNS Cloud",
            Self::MisdirectedRequest => "Unknown host for this node",
            Self::PassExpired => "Companion pass expired",
            Self::PassOtherNode => "Companion pass belongs to another node",
            Self::BadPath => "Malformed companion path",
            Self::TooLarge => "Report too large",
            Self::BodyTooLarge => "Request body too large",
            Self::UpgradeUnsupported => "Protocol upgrades are not supported",
            Self::RedirectOffCompanion => "Companion redirected outside its prefix",
            Self::CompanionTimeout => "Companion timed out",
            Self::CompanionBusy => "Companion proxy is busy",
            Self::CompareBusy => "A device comparison is already being read",
            Self::NotYourProposal => {
                "Only the person who started the conversation can decide on this proposal"
            }
            Self::ProposalChanged => "The proposal hash does not match",
            Self::Stale => "The proposal is out of date",
            Self::ScopeNotGrantable => "Scope cannot be granted",
            Self::UnknownKind => "Unknown companion alert kind",
            Self::SummaryNotAccepted => "Summary not accepted",
        }
    }

    #[allow(clippy::too_many_lines)] // one match arm per problem code
    const fn status(self) -> StatusCode {
        match self {
            Self::InvalidParameter
            | Self::UnsupportedScope
            | Self::DuplicateSessionCookie
            | Self::BadUpstream
            | Self::BadNonce
            | Self::BadPath => StatusCode::BAD_REQUEST,
            Self::NotFound
            | Self::NodeUnknown
            | Self::VersionUnknown
            | Self::MapDisabled
            | Self::CompanionNotFound
            | Self::NotInVersion1 => StatusCode::NOT_FOUND,
            Self::Unavailable
            | Self::NodeUnreachable
            | Self::SecretsLocked
            | Self::ProviderUnreachable
            | Self::CompanionBusy
            | Self::CompareBusy => StatusCode::SERVICE_UNAVAILABLE,
            Self::CompanionUnreachable | Self::RedirectOffCompanion => StatusCode::BAD_GATEWAY,
            Self::CompanionTimeout | Self::OutcomeUnknown => StatusCode::GATEWAY_TIMEOUT,
            Self::TooLarge | Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UpgradeUnsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unauthorized
            | Self::TotpRequired
            | Self::TokenInvalid
            | Self::TokenRotated
            | Self::CompanionRemoved
            | Self::CompanionDisabled
            | Self::NameGrantRemoved
            | Self::PassExpired
            | Self::PassOtherNode => StatusCode::UNAUTHORIZED,
            Self::Forbidden
            | Self::CsrfRejected
            | Self::InsecureTransport
            | Self::LinkNotActive
            | Self::ManagedLink
            | Self::AgentNotAllowed
            | Self::RelayRefused
            | Self::ReauthFailed
            | Self::LocalFactorRequired
            | Self::RemoteNotAllowed
            | Self::SessionNotRelayed
            | Self::PendingApproval
            | Self::NodeFactorRequired
            | Self::CtAlertActive
            | Self::SigningRequired
            | Self::LanSessionRequired
            | Self::SessionRequired
            | Self::CrossSiteRefused
            | Self::OriginRefused
            | Self::OriginNull
            | Self::CompanionNotRelayed
            | Self::CompanionNeedsCloudLink
            | Self::CompanionNotLicensed
            | Self::CompanionNeedsHttps
            | Self::SessionNotInteractive
            | Self::BelowMinRole
            | Self::StepUpFailed
            | Self::NoSecondFactor
            | Self::CompanionTokenRefused
            | Self::CompanionNodeFactsOff
            | Self::CompanionEdgeFactsOff
            | Self::NameReadNotGranted
            | Self::NameCertificateNotGranted
            | Self::NotYourProposal
            | Self::PasswordRequired
            | Self::ReauthRequired => StatusCode::FORBIDDEN,
            Self::Conflict
            | Self::GitopsManaged
            | Self::SimulationBusy
            | Self::ClusterPinned
            | Self::NoRollout
            | Self::VersionBlobsMissing
            | Self::KubernetesDisabled
            | Self::DrillRefused
            | Self::DrillActive
            | Self::NodeIsPrimary
            | Self::NodeIsUp
            | Self::ListsNotHere
            | Self::DiscoveryNotHere
            | Self::UpgradeRequired
            | Self::MembersTooOld
            | Self::SetByFile
            | Self::GuardedOnly
            | Self::GuardedChangePending
            | Self::PreviewStale
            | Self::LabelsChanged
            | Self::PrimaryUnreachable
            | Self::WouldDisconnectYou
            | Self::WouldLockOutAdmins
            | Self::NoSupervisor
            | Self::UpdateRunning
            | Self::UpdateNotAvailable
            | Self::PlanStale
            | Self::UpdateBlocked
            | Self::UpdateDisabled
            | Self::UpdateRetryInvalid
            | Self::TargetNotEmpty
            | Self::AcknowledgementRequired
            | Self::ClusteredNode
            | Self::Restarting
            | Self::RotationIncomplete
            | Self::DataDirNotPersistent
            | Self::OwnedByCategory
            | Self::ConfirmRequired
            | Self::ManagedByCompanion
            | Self::WeakeningNeedsGuarded
            | Self::CompanionIsLink
            | Self::NameCounterOld
            | Self::NameGrantInUse
            | Self::NameGrantOnHold
            | Self::NameTaken
            | Self::CompanionListChanged
            | Self::TokenAlreadyPulled
            | Self::ProposalChanged
            | Self::Stale
            | Self::SecretInUse => StatusCode::CONFLICT,
            Self::NotPrimary | Self::MisdirectedRequest => StatusCode::MISDIRECTED_REQUEST,
            Self::RateLimited
            | Self::MapStreamsBusy
            | Self::TooManyAttempts
            | Self::StepUpTooSoon => StatusCode::TOO_MANY_REQUESTS,
            Self::VersionConflict => StatusCode::PRECONDITION_FAILED,
            Self::InvalidConfig
            | Self::MaintenanceTooLong
            | Self::MaintenanceInvalid
            | Self::SimulationWindow
            | Self::AnnotationText
            | Self::AnnotationTime
            | Self::HeatmapWindow
            | Self::PrivacyLevel
            | Self::DrillTargets
            | Self::CredentialReentryRequired
            | Self::PathNotAllowed
            | Self::BudgetRefused
            | Self::AddressRefused
            | Self::BadManifest
            | Self::SecretMissing
            | Self::ScopeNotGrantable
            | Self::UnknownKind
            | Self::SummaryNotAccepted => StatusCode::UNPROCESSABLE_ENTITY,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::SnapshotRequired | Self::CursorExpired => StatusCode::GONE,
        }
    }
}

/// An API error.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(example = json!({
    "type": "https://wrendns.com/problems/invalid_parameter",
    "title": "Invalid parameter",
    "status": 400,
    "code": "invalid_parameter",
    "detail": "`from`: `yesterday`: expected RFC 3339 time (2026-10-03T12:00:00Z) or a relative offset (-24h)",
    "hint": "Use a relative offset such as -24h, or RFC 3339 such as 2026-10-03T00:00:00Z."
}))]
pub struct Problem {
    /// URI identifying the problem type.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// Short, human-readable summary of the problem type.
    pub title: &'static str,
    /// HTTP status code.
    pub status: u16,
    /// Stable machine-readable code.
    pub code: Code,
    /// What went wrong in this request.
    pub detail: String,
    /// What to do about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// REQ: CLU-013 — with `cluster_pinned`: what the pin holds back, as JSON Patch operations
    /// from the pinned version's shared configuration to the one this node would publish.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<Object>>)]
    pub diff: Option<Box<serde_json::Value>>,
    // REQ: API-910 (ADR-1124 point 19) — `reason` and `field`, where the code has them (boxed:
    // every handler's error stays small; flattened into the problem's own fields).
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    #[schema(inline, value_type = ProblemExtra)]
    pub extra: Option<Box<ProblemExtra>>,
    /// Seconds to wait, sent as `Retry-After` (rate limits).
    #[serde(skip)]
    pub retry_after: Option<u64>,
}

/// REQ: API-910 (ADR-1124 point 19) — what some codes add to a problem.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ProblemExtra {
    /// The code's own reason, where it has several (`update_blocked`, `reauth_failed`,
    /// `plan_stale`, `too_many_attempts`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// With `invalid_parameter`: the field at fault (`bakeSecs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl Problem {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self {
            kind: code.uri(),
            title: code.title(),
            status: code.status().as_u16(),
            code,
            detail: detail.into(),
            hint: None,
            diff: None,
            extra: None,
            retry_after: None,
        }
    }

    /// REQ: API-910 — attaches the code's reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.extra.get_or_insert_default().reason = Some(reason.into());
        self
    }

    /// REQ: API-910 — names the field at fault.
    #[must_use]
    pub fn field(mut self, field: impl Into<String>) -> Self {
        self.extra.get_or_insert_default().field = Some(field.into());
        self
    }

    /// The code's reason, if it has one.
    pub fn reason_of(&self) -> Option<&str> {
        self.extra.as_ref().and_then(|e| e.reason.as_deref())
    }

    /// The field at fault, if named.
    pub fn field_of(&self) -> Option<&str> {
        self.extra.as_ref().and_then(|e| e.field.as_deref())
    }

    /// REQ: API-910 (ADR-1124 point 19) — sends the problem with `status` instead of its code's own
    /// (`primary_unreachable` is 503 for an update, 409 for a guarded change). Ignored outside
    /// 400 to 599.
    #[must_use]
    pub fn with_status(mut self, status: u16) -> Self {
        if (400..600).contains(&status) {
            self.status = status;
        }
        self
    }

    /// Attaches the diff a `cluster_pinned` problem shows.
    #[must_use]
    pub fn diff(mut self, diff: serde_json::Value) -> Self {
        self.diff = Some(Box::new(diff));
        self
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Sends `Retry-After: <seconds>` with the problem.
    #[must_use]
    pub fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Self::new(Code::InvalidParameter, detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(Code::NotFound, detail)
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(Code::Unavailable, detail)
    }

    /// The HTTP status this problem is sent with.
    pub fn code_status(&self) -> StatusCode {
        self.code.status()
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(Code::Internal, detail)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or_else(|_| self.code.status());
        let body = serde_json::to_vec(&self).unwrap_or_default();
        let mut resp = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        if let Some(s) = self.retry_after
            && let Ok(v) = header::HeaderValue::from_str(&s.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}
