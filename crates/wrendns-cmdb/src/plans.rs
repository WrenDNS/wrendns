// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-907, AGT-002, AGT-007 (T31.16; ADR-1005 §§8–10, ADR-1118 point 8, ADR-1187) -
//! plan-only agent write queue for the CMDB companion.
//!
//! Agents create short-lived (10-minute) plans backed by read-only dry-run previews for:
//! - `link` (`plan_cmdb_link`)
//! - `unlink` (`plan_cmdb_unlink`)
//! - `value` (`plan_cmdb_value`; never `protected` or protected CIs/attrs for agents)
//! - `review_resolution` (`plan_cmdb_review_resolution`)
//!
//! Applying a plan is strictly human-only (`403 agent_not_allowed` for any agent token). Plans
//! live in the `agent_plan` table so human apply executes atomically with the CMDB write and
//! survives brief companion restarts; they are wiped on restore and excluded from backups.

use std::fmt::Write as _;

use ring::rand::{SecureRandom as _, SystemRandom};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::http::{Code, Problem};
use crate::identity;
use crate::queries::paginate_values;
use crate::resolve::{self, AttrEditInput};
use crate::review::{self, MemberRef, ResolveReviewInput};
use crate::signin::{Principal, Role};
use crate::store::{Result, Tx};

/// How long a pending plan remains applicable (10 minutes, AGT-007).
pub const TTL_MS: i64 = 600_000;
/// How long finished plans remain visible before pruning (24 hours).
pub const KEEP_MS: i64 = 24 * 3_600_000;
/// Maximum plans retained in `agent_plan`.
pub const MAX_PLANS: usize = 500;
/// Open plans one agent token may have.
pub const MAX_AGENT_OPEN: i64 = 10;
/// Plans one agent token may make in an hour (a day of them stays under [`MAX_PLANS`]).
pub const MAX_AGENT_PER_HOUR: i64 = 20;
const HOUR_MS: i64 = 3_600_000;
/// Maximum bytes of one plan field. A longer field is refused, never cut.
pub const MAX_FIELD_BYTES: usize = 255;
/// Maximum source records one review plan may change, so that a person can read them all.
pub const MAX_MEMBERS: usize = 64;
/// Maximum bytes of a stored plan payload.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum bytes of a cleaned plan reason.
pub const MAX_REASON_BYTES: usize = 256;

/// Application-level error returned by plan operations.
#[derive(Debug, Clone)]
pub struct PlanError {
    pub status: u16,
    pub code: Code,
    pub detail: String,
    pub hint: Option<String>,
    pub retry_after: Option<u64>,
}

impl PlanError {
    fn new(status: u16, code: Code, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
            hint: None,
            retry_after: None,
        }
    }

    fn invalid(detail: impl Into<String>) -> Self {
        Self::new(422, Code::InvalidParameter, detail)
    }

    fn rate_limited(detail: impl Into<String>, wait_ms: i64) -> Self {
        let mut e = Self::new(429, Code::RateLimited, detail);
        e.retry_after = Some(u64::try_from((wait_ms / 1_000).clamp(1, 3_600)).unwrap_or(60));
        e
    }

    /// REQ: AGT-007 - the state behind the preview changed, so the plan no longer applies.
    fn stale(id: &str, detail: &str) -> Self {
        Self::new(
            409,
            Code::Conflict,
            format!("the CMDB changed since plan `{id}` was made: {detail}"),
        )
        .with_hint("Discard this plan, look at the item again and create a new plan.")
    }

    fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn from_pair(status: u16, detail: String) -> Self {
        let code = match status {
            403 => Code::Forbidden,
            404 => Code::NotFound,
            409 => Code::Conflict,
            _ => Code::InvalidParameter,
        };
        Self::new(status, code, detail)
    }

    pub fn into_problem(self) -> Problem {
        let mut p = Problem::new(self.status, self.code, self.detail);
        if let Some(secs) = self.retry_after {
            p = p.retry_after(secs);
        }
        match self.hint {
            Some(h) => p.hint(h),
            None => p,
        }
    }
}

/// Whether `who` represents a human principal rather than an introspected agent token.
pub fn is_human(who: &Principal) -> bool {
    matches!(who.source, "wrendns" | "dev")
}

/// Stable owner key isolating an agent token's plans from other callers.
pub fn owner_key(who: &Principal) -> String {
    if who.source == "wrendns_token" {
        format!("token:{}", who.sub.as_deref().unwrap_or(&who.name))
    } else {
        format!("{}:{}", who.source, who.sub.as_deref().unwrap_or(&who.name))
    }
}

/// Audit attribution string (`agent:<name> (owner: <user>)` for agents, AGT-005).
pub fn requested_by_label(who: &Principal, mcp_client: Option<&str>) -> String {
    let base = if who.source == "wrendns_token" {
        let owner = who.owner.as_deref().unwrap_or("unknown");
        format!("agent:{} (owner: {owner})", who.name)
    } else {
        who.name.clone()
    };
    if let Some(c) = mcp_client.map(|s| wrendns_observation::clean_text(s, 64))
        && !c.is_empty()
    {
        format!("{base} via {c}")
    } else {
        base
    }
}

/// Query filters for `GET /api/v1/plans`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlanFilter {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<usize>,
}

/// Strict closed enum of actions supported by `POST /api/v1/plans`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlanAction {
    Link {
        uid: String,
        source_system: String,
        source_instance: String,
        source_record_id: String,
    },
    Unlink {
        uid: String,
        source_system: String,
        source_instance: String,
        source_record_id: String,
    },
    Value {
        uid: String,
        attribute: String,
        #[serde(default)]
        manual_value: Option<String>,
        #[serde(default)]
        clear_manual: bool,
        #[serde(default)]
        pin_source: Option<String>,
        #[serde(default)]
        clear_pin: bool,
    },
    ReviewResolution {
        review_id: i64,
        resolution: PlanReviewResolution,
    },
}

/// Serializable review-resolution payload embedded in a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanReviewResolution {
    pub action: String,
    #[serde(default)]
    pub target_uid: Option<String>,
    #[serde(default)]
    pub secondary_uid: Option<String>,
    #[serde(default)]
    pub members: Vec<MemberRef>,
}

/// Request payload for `POST /api/v1/plans`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreatePlanInput {
    #[serde(flatten)]
    pub action: PlanAction,
    #[serde(default)]
    pub reason: String,
}

impl PlanAction {
    fn tool_name(&self) -> &'static str {
        match self {
            Self::Link { .. } => "plan_cmdb_link",
            Self::Unlink { .. } => "plan_cmdb_unlink",
            Self::Value { .. } => "plan_cmdb_value",
            Self::ReviewResolution { .. } => "plan_cmdb_review_resolution",
        }
    }

    fn action_name(&self) -> &'static str {
        match self {
            Self::Link { .. } => "link",
            Self::Unlink { .. } => "unlink",
            Self::Value { .. } => "value",
            Self::ReviewResolution { .. } => "review_resolution",
        }
    }
}

struct StoredPlan {
    id: String,
    tool: String,
    summary: String,
    action: String,
    target_uid: Option<String>,
    payload_json: String,
    preview_json: String,
    reason: String,
    requested_by: String,
    owner_key: String,
    created_at: i64,
    expires_at: i64,
    state: String,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    result_json: Option<String>,
}

impl StoredPlan {
    fn effective_state(&self, now_ms: i64) -> &str {
        if self.state == "pending" && self.expires_at < now_ms {
            "expired"
        } else {
            &self.state
        }
    }

    fn to_json(&self, now_ms: i64) -> Value {
        let preview: Value = serde_json::from_str(&self.preview_json).unwrap_or_else(|_| json!({}));
        let result: Option<Value> = self
            .result_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let state = self.effective_state(now_ms);
        json!({
            "id": self.id,
            "plan_id": self.id,
            "tool": self.tool,
            "action": self.action,
            "summary": self.summary,
            "target_uid": self.target_uid,
            "preview": preview,
            "reason": self.reason,
            "requested_by": self.requested_by,
            "state": state,
            "human_apply_required": true,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "ttl_seconds": TTL_MS / 1_000,
            "decided_by": self.decided_by,
            "decided_at": self.decided_at,
            "result": result,
        })
    }
}

const PLAN_COLS: &str = "id, tool, summary, action, target_uid, payload_json, preview_json,
    reason, requested_by, owner_key, created_at, expires_at, state, decided_by, decided_at,
    result_json";

fn plan_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredPlan> {
    Ok(StoredPlan {
        id: r.get(0)?,
        tool: r.get(1)?,
        summary: r.get(2)?,
        action: r.get(3)?,
        target_uid: r.get(4)?,
        payload_json: r.get(5)?,
        preview_json: r.get(6)?,
        reason: r.get(7)?,
        requested_by: r.get(8)?,
        owner_key: r.get(9)?,
        created_at: r.get(10)?,
        expires_at: r.get(11)?,
        state: r.get(12)?,
        decided_by: r.get(13)?,
        decided_at: r.get(14)?,
        result_json: r.get(15)?,
    })
}

fn load_plan(tx: &Tx<'_>, id: &str) -> Result<Option<StoredPlan>> {
    Ok(tx
        .c
        .query_row(
            &format!("SELECT {PLAN_COLS} FROM agent_plan WHERE id = ?1"),
            [id],
            plan_row,
        )
        .optional()?)
}

fn mint_plan_id() -> std::result::Result<String, PlanError> {
    let mut bytes = [0u8; 12];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| PlanError::new(500, Code::Internal, "random source failed"))?;
    let mut out = String::with_capacity(28);
    out.push_str("pln_");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Marks overdue plans as expired and drops finished ones after [`KEEP_MS`]. Also part of the
/// store's upkeep.
pub fn prune(tx: &Tx<'_>, now_ms: i64) -> Result<()> {
    tx.c.execute(
        "UPDATE agent_plan SET state = 'expired' WHERE state = 'pending' AND expires_at < ?1",
        [now_ms],
    )?;
    tx.c.execute(
        "DELETE FROM agent_plan WHERE state <> 'pending' AND expires_at < ?1",
        [now_ms.saturating_sub(KEEP_MS)],
    )?;
    Ok(())
}

/// Makes room for one plan. Only finished plans are dropped: a pending plan never makes way for
/// another caller's plan.
fn make_room(tx: &Tx<'_>, now_ms: i64) -> Result<std::result::Result<(), PlanError>> {
    let count = || -> Result<i64> {
        Ok(tx
            .c
            .query_row("SELECT COUNT(*) FROM agent_plan", [], |r| r.get(0))?)
    };
    let cap = i64::try_from(MAX_PLANS).unwrap_or(i64::MAX);
    let over = count()? - cap + 1;
    if over <= 0 {
        return Ok(Ok(()));
    }
    tx.c.execute(
        "DELETE FROM agent_plan WHERE id IN (
            SELECT id FROM agent_plan WHERE state <> 'pending'
            ORDER BY created_at ASC, id ASC LIMIT ?1
        )",
        [over],
    )?;
    if count()? < cap {
        return Ok(Ok(()));
    }
    let first: i64 = tx.c.query_row(
        "SELECT COALESCE(MIN(expires_at), 0) FROM agent_plan WHERE state = 'pending'",
        [],
        |r| r.get(0),
    )?;
    Ok(Err(PlanError::rate_limited(
        format!("{MAX_PLANS} plans are waiting for a person"),
        first - now_ms,
    )))
}

/// REQ: DSC-907 - the open and hourly caps of one agent token.
fn check_agent_caps(
    tx: &Tx<'_>,
    owner: &str,
    now_ms: i64,
) -> Result<std::result::Result<(), PlanError>> {
    let (open, first): (i64, Option<i64>) = tx.c.query_row(
        "SELECT COUNT(*), MIN(expires_at) FROM agent_plan WHERE owner_key = ?1 AND state = 'pending'",
        [owner],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if open >= MAX_AGENT_OPEN {
        return Ok(Err(PlanError::rate_limited(
            format!("agent token has {open} pending plans (cap {MAX_AGENT_OPEN})"),
            first.map_or(TTL_MS, |t| t - now_ms),
        )));
    }
    let (hour, oldest): (i64, Option<i64>) = tx.c.query_row(
        "SELECT COUNT(*), MIN(created_at) FROM agent_plan WHERE owner_key = ?1 AND created_at > ?2",
        params![owner, now_ms.saturating_sub(HOUR_MS)],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if hour >= MAX_AGENT_PER_HOUR {
        return Ok(Err(PlanError::rate_limited(
            format!("agent token made {hour} plans in the last hour (cap {MAX_AGENT_PER_HOUR})"),
            oldest.map_or(HOUR_MS, |o| o.saturating_add(HOUR_MS) - now_ms),
        )));
    }
    Ok(Ok(()))
}

/// Refuses an oversized plan and returns the payload to store.
fn checked_payload(action: &PlanAction) -> std::result::Result<String, PlanError> {
    let mut fields: Vec<(&str, &str)> = Vec::new();
    match action {
        PlanAction::Link {
            uid,
            source_system,
            source_instance,
            source_record_id,
        }
        | PlanAction::Unlink {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => fields.extend([
            ("uid", uid.as_str()),
            ("source_system", source_system),
            ("source_instance", source_instance),
            ("source_record_id", source_record_id),
        ]),
        PlanAction::Value {
            uid,
            attribute,
            manual_value,
            pin_source,
            ..
        } => fields.extend([
            ("uid", uid.as_str()),
            ("attribute", attribute),
            ("manual_value", manual_value.as_deref().unwrap_or("")),
            ("pin_source", pin_source.as_deref().unwrap_or("")),
        ]),
        PlanAction::ReviewResolution { resolution: r, .. } => {
            if r.members.len() > MAX_MEMBERS {
                return Err(PlanError::invalid(format!(
                    "a plan may name at most {MAX_MEMBERS} members"
                )));
            }
            fields.extend([
                ("action", r.action.as_str()),
                ("target_uid", r.target_uid.as_deref().unwrap_or("")),
                ("secondary_uid", r.secondary_uid.as_deref().unwrap_or("")),
            ]);
            for m in &r.members {
                fields.extend([
                    ("source_system", m.source_system.as_str()),
                    ("source_instance", &m.source_instance),
                    ("source_record_id", &m.source_record_id),
                ]);
            }
        }
    }
    if let Some((name, _)) = fields.iter().find(|(_, v)| v.len() > MAX_FIELD_BYTES) {
        return Err(PlanError::invalid(format!(
            "`{name}` is longer than {MAX_FIELD_BYTES} bytes"
        )));
    }
    let payload = serde_json::to_string(action)
        .map_err(|e| PlanError::new(500, Code::Internal, format!("plan payload: {e}")))?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(PlanError::invalid(format!(
            "the plan is larger than {MAX_PAYLOAD_BYTES} bytes; name fewer members"
        )));
    }
    Ok(payload)
}

/// The crosswalk row of a source record: its CI, that CI's name, and the row's state.
fn record_link(
    tx: &Tx<'_>,
    system: &str,
    instance: &str,
    record: &str,
) -> Result<Option<(String, Option<String>, String)>> {
    Ok(tx
        .c
        .query_row(
            "SELECT x.uid, COALESCE(c.confirmed_name, c.name), x.state
             FROM xwalk x LEFT JOIN ci c ON c.uid = x.uid
             WHERE x.source_system = ?1 AND x.source_instance = ?2 AND x.source_record_id = ?3",
            params![system, instance, record],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?)
}

fn ci_exists_and_name(tx: &Tx<'_>, uid_or_alias: &str) -> Result<Option<(String, String, bool)>> {
    let resolved = identity::resolve(tx, uid_or_alias)?;
    Ok(tx
        .c
        .query_row(
            "SELECT uid, COALESCE(confirmed_name, name, uid), protected FROM ci WHERE uid = ?1",
            [&resolved],
            |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
        )
        .optional()?)
}

fn build_attr_input(
    manual_value: Option<&String>,
    clear_manual: bool,
    pin_source: Option<&String>,
    clear_pin: bool,
    reason: &str,
    dry_run: bool,
) -> std::result::Result<AttrEditInput, PlanError> {
    if manual_value.is_some() && clear_manual {
        return Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "cannot pass both manual_value and clear_manual",
        ));
    }
    if pin_source.is_some() && clear_pin {
        return Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "cannot pass both pin_source and clear_pin",
        ));
    }
    let mv = if clear_manual {
        Some(None)
    } else {
        manual_value.map(|s| Some(s.clone()))
    };
    let ps = if clear_pin {
        Some(None)
    } else {
        pin_source.map(|s| Some(s.clone()))
    };
    if mv.is_none() && ps.is_none() {
        return Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "specify at least one change: manual_value, clear_manual, pin_source, or clear_pin",
        ));
    }
    Ok(AttrEditInput {
        manual_value: mv,
        pin_source: ps,
        protected: None,
        reason: Some(reason.to_owned()),
        dry_run,
    })
}

type PreviewOutcome = std::result::Result<(Option<String>, String, Value), PlanError>;

fn preview_link(
    tx: &Tx<'_>,
    uid: &str,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
) -> Result<PreviewOutcome> {
    if source_system.trim().is_empty()
        || source_instance.trim().is_empty()
        || source_record_id.trim().is_empty()
    {
        return Ok(Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "source_system, source_instance, and source_record_id are required",
        )));
    }
    let Some((target, ci_name, _)) = ci_exists_and_name(tx, uid)? else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no CI `{uid}`"),
        )));
    };
    let previous = record_link(tx, source_system, source_instance, source_record_id)?;
    let summary = format!(
        "Link {source_system}:{source_instance}/{source_record_id} to {ci_name} ({target})"
    );
    let preview = json!({
        "action": "link",
        "uid": target,
        "ci_name": ci_name,
        "source_system": source_system,
        "source_instance": source_instance,
        "source_record_id": source_record_id,
        "previous_uid": previous.as_ref().map(|p| &p.0),
        "previous_name": previous.as_ref().map(|p| &p.1),
        "previous_state": previous.as_ref().map(|p| &p.2),
    });
    Ok(Ok((Some(target), summary, preview)))
}

fn preview_unlink(
    tx: &Tx<'_>,
    uid: &str,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
) -> Result<PreviewOutcome> {
    if source_system.trim().is_empty()
        || source_instance.trim().is_empty()
        || source_record_id.trim().is_empty()
    {
        return Ok(Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "source_system, source_instance, and source_record_id are required",
        )));
    }
    let Some((target, ci_name, _)) = ci_exists_and_name(tx, uid)? else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no CI `{uid}`"),
        )));
    };
    let linked = record_link(tx, source_system, source_instance, source_record_id)?
        .filter(|(uid, _, state)| *uid == target && state != "unlinked");
    let Some((_, _, record_state)) = linked else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!(
                "source record {source_system}:{source_instance}/{source_record_id} is not linked to `{target}`"
            ),
        )));
    };
    let summary = format!(
        "Unlink {source_system}:{source_instance}/{source_record_id} from {ci_name} ({target})"
    );
    let preview = json!({
        "action": "unlink",
        "uid": target,
        "ci_name": ci_name,
        "source_system": source_system,
        "source_instance": source_instance,
        "source_record_id": source_record_id,
        "record_state": record_state,
    });
    Ok(Ok((Some(target), summary, preview)))
}

#[derive(Clone, Copy)]
struct ValuePreviewArgs<'a> {
    uid: &'a str,
    attribute: &'a str,
    manual_value: Option<&'a String>,
    clear_manual: bool,
    pin_source: Option<&'a String>,
    clear_pin: bool,
}

fn preview_value(
    tx: &Tx<'_>,
    args: ValuePreviewArgs<'_>,
    who: &Principal,
    actor: &str,
    reason: &str,
    now_ms: i64,
) -> Result<PreviewOutcome> {
    let human = is_human(who);
    let attr = args.attribute.trim();
    if attr == "protected" {
        return Ok(Err(PlanError::new(
            403,
            Code::AgentNotAllowed,
            "`protected` is admin-only and cannot be planned",
        )
        .with_hint(
            "Ask an administrator to change CI protection in the CMDB UI.",
        )));
    }
    let Some((target, ci_name, ci_prot)) = ci_exists_and_name(tx, args.uid)? else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no CI `{}`", args.uid),
        )));
    };
    if ci_prot && !human {
        return Ok(Err(PlanError::new(
            403,
            Code::AgentNotAllowed,
            "protected CIs are admin-only and cannot be modified by agent plans",
        )));
    }
    let attr_input = match build_attr_input(
        args.manual_value,
        args.clear_manual,
        args.pin_source,
        args.clear_pin,
        reason,
        true,
    ) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let is_admin = human && who.role == Role::Admin;
    match resolve::put_ci_attribute(tx, &target, attr, &attr_input, is_admin, actor, now_ms)? {
        Ok(mut preview) => {
            // The person sees what the plan replaces, and whether it clears something.
            let now = resolve::resolve_ci(tx, &target, now_ms)?
                .and_then(|r| r.attributes.into_iter().find(|a| a.name == attr));
            preview["ci_name"] = json!(ci_name);
            preview["manual_value"] = json!(
                args.manual_value
                    .map(|v| wrendns_observation::clean_text(v, MAX_FIELD_BYTES))
            );
            preview["clear_manual"] = json!(args.clear_manual);
            preview["clear_pin"] = json!(args.clear_pin);
            preview["current"] = json!({
                "value": now.as_ref().and_then(|a| {
                    a.value
                        .clone()
                        .or_else(|| (!a.values.is_empty()).then(|| a.values.join(", ")))
                }),
                "manual_value": now.as_ref().and_then(|a| a.manual_value.clone()),
                "pin_source": now.as_ref().and_then(|a| a.pin_source.clone()),
            });
            let summary = format!("Update attribute `{attr}` on {ci_name} ({target})");
            Ok(Ok((Some(target), summary, preview)))
        }
        Err((403, msg)) if !human => Ok(Err(PlanError::new(403, Code::AgentNotAllowed, msg))),
        Err((s, msg)) => Ok(Err(PlanError::from_pair(s, msg))),
    }
}

fn preview_review_resolution(
    tx: &Tx<'_>,
    review_id: i64,
    resolution: &PlanReviewResolution,
    actor: &str,
    reason: &str,
    now_ms: i64,
) -> Result<PreviewOutcome> {
    let r_in = ResolveReviewInput {
        action: resolution.action.clone(),
        target_uid: resolution.target_uid.clone(),
        secondary_uid: resolution.secondary_uid.clone(),
        reason: Some(reason.to_owned()),
        dry_run: true,
        members: resolution.members.clone(),
    };
    let dry = match review::resolve_review(tx, review_id, &r_in, actor, now_ms)? {
        Ok(v) => v,
        Err((s, msg)) => return Ok(Err(PlanError::from_pair(s, msg))),
    };
    let records: Vec<MemberRef> =
        serde_json::from_value(dry["records"].clone()).unwrap_or_default();
    if records.len() > MAX_MEMBERS {
        return Ok(Err(PlanError::invalid(format!(
            "review item #{review_id} has {} open records and a plan may change at most {MAX_MEMBERS}",
            records.len()
        ))
        .with_hint("Name the records of this plan in `members`.")));
    }
    let mut preview = json!({
        "action": resolution.action,
        "review_id": review_id,
        "kind": dry["kind"],
        "affected_records": dry["affected_records"],
    });
    let mut listed = Vec::with_capacity(records.len());
    for m in &records {
        let link = record_link(
            tx,
            &m.source_system,
            &m.source_instance,
            &m.source_record_id,
        )?;
        listed.push(json!({
            "source_system": m.source_system,
            "source_instance": m.source_instance,
            "source_record_id": m.source_record_id,
            "current_uid": link.as_ref().map(|l| &l.0),
            "current_name": link.as_ref().map(|l| &l.1),
            "current_state": link.as_ref().map(|l| &l.2),
        }));
    }
    preview["records"] = json!(listed);

    // Only these actions use the CIs, so only they name them.
    let mut named = Vec::new();
    for key in ["target", "secondary"] {
        let used = match resolution.action.as_str() {
            "merge" => true,
            "link" | "split" => key == "target",
            _ => false,
        };
        let Some(uid) = dry[format!("{key}_uid")].as_str().filter(|_| used) else {
            continue;
        };
        let Some((uid, name, _)) = ci_exists_and_name(tx, uid)? else {
            return Ok(Err(PlanError::new(
                404,
                Code::NotFound,
                format!("no CI `{uid}`"),
            )));
        };
        preview[format!("{key}_uid")] = json!(uid);
        preview[format!("{key}_name")] = json!(name);
        named.push((uid, name));
    }
    let what = match (resolution.action.as_str(), named.as_slice()) {
        ("merge", [(into, into_name), (from, from_name)]) => {
            if into == from {
                return Ok(Err(PlanError::invalid("a CI cannot be merged with itself")));
            }
            let mut cands = Vec::new();
            for c in dry["candidates"].as_array().into_iter().flatten() {
                cands.push(identity::resolve(tx, c.as_str().unwrap_or_default())?);
            }
            // REQ: AGT-002 - an agent may not use an item to merge CIs the item is not about.
            if !cands.contains(into) || !cands.contains(from) {
                return Ok(Err(PlanError::invalid(format!(
                    "a merge plan may only join candidates of review item #{review_id}"
                ))));
            }
            format!("merge {from_name} ({from}) into {into_name} ({into})")
        }
        ("link", [(uid, name)]) => format!("link {} record(s) to {name} ({uid})", records.len()),
        ("split", [(uid, name)]) => {
            format!("split {} record(s) from {name} ({uid})", records.len())
        }
        (other, _) => format!("action `{other}` on {} record(s)", records.len()),
    };
    let target = named.first().map(|(uid, _)| uid.clone());
    Ok(Ok((
        target,
        format!("Resolve review item #{review_id}: {what}"),
        preview,
    )))
}

/// The parts of a preview that must still hold at apply. A CI's label may drift with each pull,
/// so names are left out; the UIDs are compared.
fn compared(mut preview: Value) -> Value {
    if let Some(o) = preview.as_object_mut() {
        o.retain(|k, _| !k.ends_with("_name"));
        for r in o
            .get_mut("records")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            if let Some(r) = r.as_object_mut() {
                r.retain(|k, _| !k.ends_with("_name"));
            }
        }
    }
    preview
}

fn build_preview(
    tx: &Tx<'_>,
    action: &PlanAction,
    who: &Principal,
    reason: &str,
    now_ms: i64,
) -> Result<PreviewOutcome> {
    let actor = requested_by_label(who, None);
    match action {
        PlanAction::Link {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => preview_link(tx, uid, source_system, source_instance, source_record_id),
        PlanAction::Unlink {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => preview_unlink(tx, uid, source_system, source_instance, source_record_id),
        PlanAction::Value {
            uid,
            attribute,
            manual_value,
            clear_manual,
            pin_source,
            clear_pin,
        } => preview_value(
            tx,
            ValuePreviewArgs {
                uid,
                attribute,
                manual_value: manual_value.as_ref(),
                clear_manual: *clear_manual,
                pin_source: pin_source.as_ref(),
                clear_pin: *clear_pin,
            },
            who,
            &actor,
            reason,
            now_ms,
        ),
        PlanAction::ReviewResolution {
            review_id,
            resolution,
        } => preview_review_resolution(tx, *review_id, resolution, &actor, reason, now_ms),
    }
}

/// Creates a new pending 10-minute plan without mutating any CMDB data (other than `agent_plan`).
pub fn create_plan(
    tx: &Tx<'_>,
    input: &CreatePlanInput,
    who: &Principal,
    mcp_client: Option<&str>,
    now_ms: i64,
) -> Result<std::result::Result<Value, PlanError>> {
    if who.role < Role::Operator {
        return Ok(Err(PlanError::new(
            403,
            Code::Forbidden,
            "this needs the operator role",
        )));
    }
    let reason = wrendns_observation::clean_text(&input.reason, MAX_REASON_BYTES);
    if reason.is_empty() {
        return Ok(Err(PlanError::new(
            422,
            Code::InvalidParameter,
            "reason is required for plans",
        )
        .with_hint(
            "Provide a short explanation of why this change is proposed.",
        )));
    }
    let payload_json = match checked_payload(&input.action) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    prune(tx, now_ms)?;
    let owner = owner_key(who);
    if !is_human(who)
        && let Err(e) = check_agent_caps(tx, &owner, now_ms)?
    {
        return Ok(Err(e));
    }
    let (target_uid, summary, preview) =
        match build_preview(tx, &input.action, who, &reason, now_ms)? {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
    if let Err(e) = make_room(tx, now_ms)? {
        return Ok(Err(e));
    }
    let id = match mint_plan_id() {
        Ok(id) => id,
        Err(e) => return Ok(Err(e)),
    };
    let tool = input.action.tool_name();
    let action_name = input.action.action_name();
    let preview_json = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
    let requested_by = requested_by_label(who, mcp_client);
    let expires_at = now_ms.saturating_add(TTL_MS);

    tx.c.execute(
        "INSERT INTO agent_plan (
            id, tool, summary, action, target_uid, payload_json, preview_json,
            reason, requested_by, owner_key, created_at, expires_at, state
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'pending')",
        params![
            id,
            tool,
            summary,
            action_name,
            target_uid,
            payload_json,
            preview_json,
            reason,
            requested_by,
            owner,
            now_ms,
            expires_at,
        ],
    )?;
    let Some(stored) = load_plan(tx, &id)? else {
        return Ok(Err(PlanError::new(
            500,
            Code::Internal,
            "failed to read stored plan",
        )));
    };
    Ok(Ok(stored.to_json(now_ms)))
}

/// Counts currently open (unexpired `pending`) agent plans.
pub fn pending_count(tx: &Tx<'_>, now_ms: i64) -> Result<i64> {
    Ok(tx.c.query_row(
        "SELECT COUNT(*) FROM agent_plan WHERE state = 'pending' AND expires_at >= ?1",
        [now_ms],
        |r| r.get(0),
    )?)
}

/// Lists plans visible to `who` (agents see only their own plans; humans see all).
pub fn list_plans(tx: &Tx<'_>, filter: &PlanFilter, who: &Principal, now_ms: i64) -> Result<Value> {
    let trimmed = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let owner = (!is_human(who)).then(|| owner_key(who));
    let state = trimmed(&filter.state).unwrap_or_else(|| "pending".into());
    let tool = trimmed(&filter.tool);
    let matching = "FROM agent_plan
         WHERE (?1 IS NULL OR owner_key = ?1) AND (?2 IS NULL OR tool = ?2)
           AND (?3 = 'all' OR ?3 = CASE WHEN state = 'pending' AND expires_at < ?4
                                        THEN 'expired' ELSE state END)";
    let total: usize = tx.c.query_row(
        &format!("SELECT COUNT(*) {matching}"),
        params![owner, tool, state, now_ms],
        |r| Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0)),
    )?;
    let pending: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM agent_plan
         WHERE (?1 IS NULL OR owner_key = ?1) AND state = 'pending' AND expires_at >= ?2",
        params![owner, now_ms],
        |r| r.get(0),
    )?;
    let cursor = filter.cursor.unwrap_or(0).min(total);
    let limit = filter.limit.unwrap_or(50).clamp(1, 200);
    let mut st = tx.c.prepare(&format!(
        "SELECT {PLAN_COLS} {matching} ORDER BY created_at DESC, id DESC LIMIT ?5 OFFSET ?6"
    ))?;
    let rows: Vec<Value> = st
        .query_map(
            params![
                owner,
                tool,
                state,
                now_ms,
                i64::try_from(limit).unwrap_or(i64::MAX),
                i64::try_from(cursor).unwrap_or(i64::MAX)
            ],
            |r| Ok(plan_row(r)?.to_json(now_ms)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let (items, _) = paginate_values(&rows, 0, limit);
    let next = cursor + items.len();
    Ok(json!({
        "items": items,
        "next_cursor": (next < total).then_some(next),
        "total": total,
        "pending_count": pending,
    }))
}

/// Fetches one plan if visible to `who`.
pub fn get_plan(tx: &Tx<'_>, id: &str, who: &Principal, now_ms: i64) -> Result<Option<Value>> {
    let Some(row) = load_plan(tx, id)? else {
        return Ok(None);
    };
    if !is_human(who) && row.owner_key != owner_key(who) {
        return Ok(None);
    }
    Ok(Some(row.to_json(now_ms)))
}

/// Runs a checked plan's action.
fn execute(
    tx: &Tx<'_>,
    action: PlanAction,
    actor: &str,
    reason: &str,
    is_admin: bool,
    now_ms: i64,
) -> Result<std::result::Result<Value, PlanError>> {
    let done = match action {
        PlanAction::Link {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => {
            let target = identity::resolve(tx, &uid)?;
            identity::manual_link(
                tx,
                &target,
                &source_system,
                &source_instance,
                &source_record_id,
                "manual",
                actor,
                reason,
                now_ms,
            )?;
            Ok(json!({ "dry_run": false, "uid": target, "linked": true }))
        }
        PlanAction::Unlink {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => {
            let target = identity::resolve(tx, &uid)?;
            identity::unlink(
                tx,
                &target,
                &source_system,
                &source_instance,
                &source_record_id,
                actor,
                reason,
                now_ms,
            )?;
            Ok(json!({ "dry_run": false, "uid": target, "unlinked": true }))
        }
        PlanAction::Value {
            uid,
            attribute,
            manual_value,
            clear_manual,
            pin_source,
            clear_pin,
        } => {
            let edit = match build_attr_input(
                manual_value.as_ref(),
                clear_manual,
                pin_source.as_ref(),
                clear_pin,
                reason,
                false,
            ) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            resolve::put_ci_attribute(tx, &uid, attribute.trim(), &edit, is_admin, actor, now_ms)?
        }
        PlanAction::ReviewResolution {
            review_id,
            resolution,
        } => {
            let r_in = ResolveReviewInput {
                action: resolution.action,
                target_uid: resolution.target_uid,
                secondary_uid: resolution.secondary_uid,
                reason: Some(reason.to_owned()),
                dry_run: false,
                members: resolution.members,
            };
            review::resolve_review(tx, review_id, &r_in, actor, now_ms)?
        }
    };
    Ok(done.map_err(|(s, msg)| PlanError::from_pair(s, msg)))
}

/// Applies (or previews) a pending plan. Strictly human-only (`403 agent_not_allowed` for agents).
#[allow(clippy::too_many_lines)]
pub fn apply_plan(
    tx: &Tx<'_>,
    id: &str,
    who: &Principal,
    dry_run: bool,
    now_ms: i64,
) -> Result<std::result::Result<Value, PlanError>> {
    if !is_human(who) {
        return Ok(Err(PlanError::new(
            403,
            Code::AgentNotAllowed,
            "applying a CMDB plan is human-only; an agent token cannot apply plans",
        )
        .with_hint(
            "Open Changes -> Pending agent plans in the CMDB UI to review and apply this plan.",
        )));
    }
    if who.role < Role::Operator {
        return Ok(Err(PlanError::new(
            403,
            Code::Forbidden,
            "this needs the operator role",
        )));
    }
    let Some(row) = load_plan(tx, id)? else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no plan `{id}`"),
        )
        .with_hint(
            "Plans expire after 10 minutes; list pending plans to see current IDs.",
        )));
    };
    if row.state == "pending" && row.expires_at < now_ms {
        if !dry_run {
            tx.c.execute(
                "UPDATE agent_plan SET state = 'expired' WHERE id = ?1",
                [id],
            )?;
        }
        return Ok(Err(PlanError::new(
            409,
            Code::Conflict,
            format!("plan `{id}` is expired"),
        )
        .with_hint("Create a new plan to preview and apply this change.")));
    }
    if row.state != "pending" {
        return Ok(Err(PlanError::new(
            409,
            Code::Conflict,
            format!("plan `{id}` is {}", row.state),
        )));
    }
    let action: PlanAction = match serde_json::from_str(&row.payload_json) {
        Ok(a) => a,
        Err(e) => {
            return Ok(Err(PlanError::new(
                500,
                Code::Internal,
                format!("corrupt plan payload: {e}"),
            )));
        }
    };
    // REQ: AGT-007 - apply only what the person was shown: the same preview, made again, must
    // still say the same.
    let (target, preview) = match build_preview(tx, &action, who, &row.reason, now_ms)? {
        Ok((target, _, preview)) => (target, preview),
        Err(e) if e.status == 403 => return Ok(Err(e)),
        Err(e) => return Ok(Err(PlanError::stale(id, &e.detail))),
    };
    let shown: Value = serde_json::from_str(&row.preview_json).unwrap_or_default();
    if target != row.target_uid || compared(preview.clone()) != compared(shown) {
        return Ok(Err(PlanError::stale(id, "the preview no longer matches")));
    }
    if dry_run {
        let mut view = row.to_json(now_ms);
        view["dry_run"] = json!(true);
        view["result"] = preview;
        view["result"]["dry_run"] = json!(true);
        return Ok(Ok(view));
    }
    let actor = wrendns_observation::clean_text(
        &format!("{} (for plan {id} by {})", who.name, row.requested_by),
        200,
    );
    let reason = format!("{} [plan {id}]", row.reason);
    let is_admin = who.role == Role::Admin;

    let result_val = match execute(tx, action, &actor, &reason, is_admin, now_ms)? {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    let result_json = serde_json::to_string(&result_val).unwrap_or_else(|_| "{}".into());
    tx.c.execute(
        "UPDATE agent_plan
         SET state = 'applied', decided_by = ?2, decided_at = ?3, result_json = ?4
         WHERE id = ?1",
        params![id, who.name, now_ms, result_json],
    )?;
    let Some(updated) = load_plan(tx, id)? else {
        return Ok(Err(PlanError::new(
            500,
            Code::Internal,
            "failed to read applied plan",
        )));
    };
    let mut view = updated.to_json(now_ms);
    view["dry_run"] = json!(false);
    Ok(Ok(view))
}

/// Discards a pending plan. Agents may discard only their own plans; humans may discard any.
pub fn discard_plan(
    tx: &Tx<'_>,
    id: &str,
    who: &Principal,
    now_ms: i64,
) -> Result<std::result::Result<Value, PlanError>> {
    if who.role < Role::Operator {
        return Ok(Err(PlanError::new(
            403,
            Code::Forbidden,
            "this needs the operator role",
        )));
    }
    let Some(row) = load_plan(tx, id)? else {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no plan `{id}`"),
        )));
    };
    if !is_human(who) && row.owner_key != owner_key(who) {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!("no plan `{id}`"),
        )));
    }
    if row.state == "pending" && row.expires_at < now_ms {
        tx.c.execute(
            "UPDATE agent_plan SET state = 'expired' WHERE id = ?1",
            [id],
        )?;
        return Ok(Err(PlanError::new(
            409,
            Code::Conflict,
            format!("plan `{id}` is expired"),
        )));
    }
    if row.state != "pending" {
        return Ok(Err(PlanError::new(
            409,
            Code::Conflict,
            format!("plan `{id}` is {}", row.state),
        )));
    }
    tx.c.execute(
        "UPDATE agent_plan SET state = 'discarded', decided_by = ?2, decided_at = ?3 WHERE id = ?1",
        params![id, requested_by_label(who, None), now_ms],
    )?;
    let Some(updated) = load_plan(tx, id)? else {
        return Ok(Err(PlanError::new(
            500,
            Code::Internal,
            "failed to read discarded plan",
        )));
    };
    Ok(Ok(updated.to_json(now_ms)))
}
