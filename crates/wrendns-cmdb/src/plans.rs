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
/// Maximum bytes of a cleaned plan reason.
pub const MAX_REASON_BYTES: usize = 256;

/// Application-level error returned by plan operations.
#[derive(Debug, Clone)]
pub struct PlanError {
    pub status: u16,
    pub code: Code,
    pub detail: String,
    pub hint: Option<String>,
}

impl PlanError {
    fn new(status: u16, code: Code, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
            hint: None,
        }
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
        let p = Problem::new(self.status, self.code, self.detail);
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

fn load_plan(tx: &Tx<'_>, id: &str) -> Result<Option<StoredPlan>> {
    Ok(tx
        .c
        .query_row(
            "SELECT id, tool, summary, action, target_uid, payload_json, preview_json,
                    reason, requested_by, owner_key, created_at, expires_at, state,
                    decided_by, decided_at, result_json
             FROM agent_plan WHERE id = ?1",
            [id],
            |r| {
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
            },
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

fn expire_and_prune(tx: &Tx<'_>, now_ms: i64) -> Result<()> {
    tx.c.execute(
        "UPDATE agent_plan SET state = 'expired' WHERE state = 'pending' AND expires_at < ?1",
        [now_ms],
    )?;
    let cutoff = now_ms.saturating_sub(KEEP_MS);
    tx.c.execute(
        "DELETE FROM agent_plan WHERE state <> 'pending' AND expires_at < ?1",
        [cutoff],
    )?;
    let count: usize = tx.c.query_row("SELECT COUNT(*) FROM agent_plan", [], |r| {
        Ok(usize::try_from(r.get::<_, i64>(0)?).unwrap_or(0))
    })?;
    if count >= MAX_PLANS {
        let drop_n = i64::try_from(count - MAX_PLANS + 1).unwrap_or(1);
        tx.c.execute(
            "DELETE FROM agent_plan WHERE id IN (
                SELECT id FROM agent_plan
                ORDER BY CASE WHEN state = 'pending' THEN 1 ELSE 0 END ASC, created_at ASC, id ASC
                LIMIT ?1
            )",
            [drop_n],
        )?;
    }
    Ok(())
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
    let previous_uid: Option<String> =
        tx.c.query_row(
            "SELECT uid FROM xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![source_system, source_instance, source_record_id],
            |r| r.get(0),
        )
        .optional()?;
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
        "previous_uid": previous_uid,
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
    let linked: Option<String> =
        tx.c.query_row(
            "SELECT uid FROM xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![source_system, source_instance, source_record_id],
            |r| r.get(0),
        )
        .optional()?;
    if linked.as_deref() != Some(target.as_str()) {
        return Ok(Err(PlanError::new(
            404,
            Code::NotFound,
            format!(
                "source record {source_system}:{source_instance}/{source_record_id} is not linked to `{target}`"
            ),
        )));
    }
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
        Ok(preview) => {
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
    match review::resolve_review(tx, review_id, &r_in, actor, now_ms)? {
        Ok(preview) => {
            let target = resolution
                .target_uid
                .as_deref()
                .map(|u| identity::resolve(tx, u))
                .transpose()?;
            let summary = format!(
                "Resolve review item #{review_id} with action `{}`",
                resolution.action
            );
            Ok(Ok((target, summary, preview)))
        }
        Err((s, msg)) => Ok(Err(PlanError::from_pair(s, msg))),
    }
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
    expire_and_prune(tx, now_ms)?;
    let (target_uid, summary, preview) =
        match build_preview(tx, &input.action, who, &reason, now_ms)? {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
    let id = match mint_plan_id() {
        Ok(id) => id,
        Err(e) => return Ok(Err(e)),
    };
    let tool = input.action.tool_name();
    let action_name = input.action.action_name();
    let payload_json = serde_json::to_string(&input.action).unwrap_or_else(|_| "{}".into());
    let preview_json = serde_json::to_string(&preview).unwrap_or_else(|_| "{}".into());
    let requested_by = requested_by_label(who, mcp_client);
    let owner = owner_key(who);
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
    let human = is_human(who);
    let my_owner = owner_key(who);
    let mut st = tx.c.prepare(
        "SELECT id, tool, summary, action, target_uid, payload_json, preview_json,
                reason, requested_by, owner_key, created_at, expires_at, state,
                decided_by, decided_at, result_json
         FROM agent_plan
         ORDER BY created_at DESC, id DESC",
    )?;
    let rows: Vec<StoredPlan> = st
        .query_map([], |r| {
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
        })?
        .collect::<rusqlite::Result<_>>()?;

    let state_f = filter
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("pending");
    let tool_f = filter
        .tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut matched = Vec::new();
    let mut pending = 0i64;
    for row in rows {
        if !human && row.owner_key != my_owner {
            continue;
        }
        let eff = row.effective_state(now_ms);
        if eff == "pending" {
            pending += 1;
        }
        if state_f != "all" && eff != state_f {
            continue;
        }
        if let Some(tf) = tool_f
            && row.tool != tf
        {
            continue;
        }
        matched.push(row.to_json(now_ms));
    }
    let total = matched.len();
    let cursor = filter.cursor.unwrap_or(0);
    let limit = filter.limit.unwrap_or(50).clamp(1, 200);
    let (items, next_cursor) = paginate_values(&matched, cursor, limit);
    Ok(json!({
        "items": items,
        "next_cursor": next_cursor,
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
    let actor = wrendns_observation::clean_text(
        &format!("{} (for plan {id} by {})", who.name, row.requested_by),
        200,
    );
    let reason = format!("{} [plan {id}]", row.reason);
    let is_admin = who.role == Role::Admin;

    let exec_result: std::result::Result<Value, PlanError> = match action {
        PlanAction::Link {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => {
            let Some((target, ci_name, _)) = ci_exists_and_name(tx, &uid)? else {
                return Ok(Err(PlanError::new(
                    404,
                    Code::NotFound,
                    format!("no CI `{uid}`"),
                )));
            };
            if dry_run {
                Ok(json!({
                    "dry_run": true,
                    "action": "link",
                    "uid": target,
                    "ci_name": ci_name,
                    "source_system": source_system,
                    "source_instance": source_instance,
                    "source_record_id": source_record_id,
                }))
            } else {
                identity::manual_link(
                    tx,
                    &target,
                    &source_system,
                    &source_instance,
                    &source_record_id,
                    "manual",
                    &actor,
                    &reason,
                    now_ms,
                )?;
                Ok(json!({
                    "dry_run": false,
                    "uid": target,
                    "linked": true,
                }))
            }
        }
        PlanAction::Unlink {
            uid,
            source_system,
            source_instance,
            source_record_id,
        } => {
            let target = identity::resolve(tx, &uid)?;
            if dry_run {
                Ok(json!({
                    "dry_run": true,
                    "action": "unlink",
                    "uid": target,
                    "source_system": source_system,
                    "source_instance": source_instance,
                    "source_record_id": source_record_id,
                }))
            } else {
                identity::unlink(
                    tx,
                    &target,
                    &source_system,
                    &source_instance,
                    &source_record_id,
                    &actor,
                    &reason,
                    now_ms,
                )?;
                Ok(json!({
                    "dry_run": false,
                    "uid": target,
                    "unlinked": true,
                }))
            }
        }
        PlanAction::Value {
            uid,
            attribute,
            manual_value,
            clear_manual,
            pin_source,
            clear_pin,
        } => {
            let attr = attribute.trim();
            if attr == "protected" {
                return Ok(Err(PlanError::new(
                    403,
                    Code::AgentNotAllowed,
                    "`protected` is admin-only and cannot be applied via plan",
                )));
            }
            let attr_input = match build_attr_input(
                manual_value.as_ref(),
                clear_manual,
                pin_source.as_ref(),
                clear_pin,
                &reason,
                dry_run,
            ) {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            match resolve::put_ci_attribute(tx, &uid, attr, &attr_input, is_admin, &actor, now_ms)?
            {
                Ok(v) => Ok(v),
                Err((s, msg)) => Err(PlanError::from_pair(s, msg)),
            }
        }
        PlanAction::ReviewResolution {
            review_id,
            resolution,
        } => {
            let r_in = ResolveReviewInput {
                action: resolution.action,
                target_uid: resolution.target_uid,
                secondary_uid: resolution.secondary_uid,
                reason: Some(reason),
                dry_run,
                members: resolution.members,
            };
            match review::resolve_review(tx, review_id, &r_in, &actor, now_ms)? {
                Ok(v) => Ok(v),
                Err((s, msg)) => Err(PlanError::from_pair(s, msg)),
            }
        }
    };

    let result_val = match exec_result {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    if dry_run {
        let mut view = row.to_json(now_ms);
        view["dry_run"] = json!(true);
        view["result"] = result_val;
        return Ok(Ok(view));
    }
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
        params![id, who.name, now_ms],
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
