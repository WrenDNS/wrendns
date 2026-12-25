// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2; ADR-1123 points 3 to 5 and 15) - the writes on device links, as the
//! node that takes the writes performs them. A member sends one as it is: the primary checks who
//! may do it again, and checks a link token against its own rows, never the member's word.
//!
//! A write names a link and a token by their IDs. It never holds a token, a code or a hash.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::rows::{EndReason, LinkState, Lost, LostKind, Rows};
use super::store::{Linked, unknown};
use crate::auth::{Actor, Role};
use crate::problem::{Code, Problem};

/// The link token behind a call, by its public parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenOf {
    pub device: String,
    pub link: String,
    /// The token's ID: after a repeated exchange the earlier token has another one.
    pub token: String,
}

impl From<&Linked> for TokenOf {
    fn from(l: &Linked) -> Self {
        Self {
            device: l.link.device.clone(),
            link: l.id.clone(),
            token: l.token_id.clone(),
        }
    }
}

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LinkOp {
    /// An administrator ends a link at once.
    Revoke { device: String, link: String },
    /// An administrator applies a write that this primary never saw.
    Reapply {
        device: String,
        link: String,
        kind: LostKind,
    },
    /// An administrator drops such a write.
    Dismiss {
        device: String,
        link: String,
        kind: LostKind,
    },
    /// The computer ends its own link.
    Unlink { token: TokenOf },
    /// A node ends the link of a token that crossed the network in clear. Nobody confirmed this.
    Expose { token: TokenOf },
    /// The computer reports what its network side looks like.
    Report { token: TokenOf },
    /// A member hands over writes that this primary never saw. No person did this.
    KeepLost { lost: Vec<Lost> },
}

/// Who asked, as the node they asked vouches for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Caller {
    /// A signed-in session, and its built-in role.
    Session { name: String, role: Role },
    /// A link token: `device:<deviceId>/<linkId>`.
    Device { name: String },
    /// A cluster member, for itself.
    Node,
}

/// REQ: API-907 (ADR-1123 point 15) - how the audit log names a link: a rename doesn't change it.
#[must_use]
pub fn device_actor(device: &str, link: &str) -> String {
    format!("device:{device}/{link}")
}

/// A write with its caller, their address, and the node they asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkWrite {
    pub op: LinkOp,
    pub caller: Caller,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// The member that served the call.
    pub node: String,
}

impl LinkWrite {
    /// REQ: API-907 (ADR-1123 point 2) - whether the caller may do this at all: an administrator's
    /// signed-in session for the administrator's writes, the link itself for its own.
    pub fn allowed(&self) -> Result<(), Problem> {
        let forbidden = |why: &str| Err(Problem::new(Code::Forbidden, why));
        match (&self.op, &self.caller) {
            (LinkOp::KeepLost { .. } | LinkOp::Expose { .. }, Caller::Node)
            | (
                LinkOp::Revoke { .. } | LinkOp::Reapply { .. } | LinkOp::Dismiss { .. },
                Caller::Session {
                    role: Role::Admin, ..
                },
            ) => Ok(()),
            (LinkOp::Unlink { token } | LinkOp::Report { token }, Caller::Device { name })
                if *name == device_actor(&token.device, &token.link) =>
            {
                Ok(())
            }
            (LinkOp::Unlink { .. } | LinkOp::Report { .. }, _) => {
                forbidden("only the linked computer can do this")
            }
            _ => forbidden("device links are changed by an administrator who is signed in"),
        }
    }

    /// The audit log's name for the caller.
    #[must_use]
    pub fn actor(&self) -> Actor {
        let (name, kind) = match &self.caller {
            Caller::Session { name, .. } => (name.clone(), "session"),
            Caller::Device { name } => (name.clone(), "device"),
            Caller::Node => (self.node.clone(), "cluster"),
        };
        Actor {
            name,
            kind,
            remote: self.remote.clone(),
            reason: None,
            relay: None,
        }
    }
}

/// An entry for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub action: &'static str,
    /// `<deviceId>/<linkId>`.
    pub target: String,
    pub detail: serde_json::Value,
}

/// REQ: CLU-901 (AC 5; ADR-1123 point 4) - the check of a link token against these rows before a
/// write made with it: it exists, its link is not over, and the link's state, its managed flag and
/// the finding of two installs allow the write.
pub fn recheck(rows: &Rows, op: &LinkOp) -> Result<(), Problem> {
    let (LinkOp::Unlink { token } | LinkOp::Report { token } | LinkOp::Expose { token }) = op
    else {
        return Ok(());
    };
    let link = rows
        .links
        .get(&token.link)
        .filter(|l| l.live() && l.device == token.device)
        .filter(|l| l.token.as_ref().is_some_and(|t| t.id == token.token))
        .ok_or_else(unknown)?;
    if matches!(op, LinkOp::Expose { .. }) {
        return Ok(());
    }
    let removing = link.state == LinkState::Removing;
    if matches!(op, LinkOp::Unlink { .. }) {
        if !removing && rows.managed_reason(&token.link).is_some() {
            return Err(Problem::new(
                Code::ManagedLink,
                "an administrator removes this link",
            ));
        }
        return Ok(());
    }
    if removing {
        return Err(
            Problem::new(Code::LinkNotActive, "this link is being removed").reason("removing"),
        );
    }
    if link.install_conflict {
        return Err(Problem::new(
            Code::Forbidden,
            "this link is used by two installs of the app; an administrator must look at it",
        )
        .reason("install_conflict"));
    }
    Ok(())
}

fn no_link() -> Problem {
    Problem::not_found("this device has no such link")
}

/// Performs `op` on `rows` at `now` (Unix seconds). [`LinkWrite::allowed`] comes first.
pub fn perform(rows: &mut Rows, op: &LinkOp, now: u64) -> Result<Vec<Entry>, Problem> {
    recheck(rows, op)?;
    match op {
        LinkOp::Revoke { device, link } => {
            end(rows, device, link, now, EndReason::Revoked).map(|e| vec![e])
        }
        LinkOp::Unlink { token } => {
            end(rows, &token.device, &token.link, now, EndReason::Unlinked).map(|e| vec![e])
        }
        LinkOp::Expose { token } => {
            end(rows, &token.device, &token.link, now, EndReason::Exposed).map(|e| vec![e])
        }
        LinkOp::Report { .. } => Err(Problem::unavailable(
            "this node does not take device reports yet",
        )),
        LinkOp::KeepLost { lost } => {
            // Only what is still a difference here.
            let lost = lost
                .iter()
                .filter(|l| {
                    let here = rows.links.get(&l.link);
                    match l.kind {
                        LostKind::Ended => here.is_some_and(super::rows::Link::live),
                        LostKind::Linked => {
                            l.row.live() && here.is_none_or(|h| h.state != LinkState::Ended)
                        }
                    }
                })
                .cloned()
                .collect();
            rows.keep_lost(lost);
            Ok(Vec::new())
        }
        LinkOp::Reapply { device, link, kind } => {
            let l = take_lost(rows, device, link, *kind)?;
            match kind {
                LostKind::Ended => {
                    let e = l.row.ended.ok_or_else(no_link)?;
                    end(rows, device, link, e.at, e.reason).map(|mut e| {
                        e.detail["reapplied"] = json!(true);
                        vec![e]
                    })
                }
                LostKind::Linked => {
                    if rows
                        .links
                        .get(link)
                        .is_some_and(|h| h.state == LinkState::Ended)
                    {
                        return Err(Problem::new(
                            Code::Conflict,
                            "this link was ended since; make a new one",
                        ));
                    }
                    let entry = Entry {
                        action: "device.link.open",
                        target: format!("{device}/{link}"),
                        detail: json!({ "label": l.row.label, "reapplied": true }),
                    };
                    rows.links.insert(link.clone(), l.row);
                    Ok(vec![entry])
                }
            }
        }
        LinkOp::Dismiss { device, link, kind } => {
            let l = take_lost(rows, device, link, *kind)?;
            Ok(vec![Entry {
                action: "device.link.conflict.dismiss",
                target: format!("{device}/{link}"),
                detail: json!({ "label": l.row.label, "kind": kind }),
            }])
        }
    }
}

/// Ends a link of `device`, with the audit entry.
fn end(
    rows: &mut Rows,
    device: &str,
    link: &str,
    now: u64,
    reason: EndReason,
) -> Result<Entry, Problem> {
    let l = rows
        .links
        .get_mut(link)
        .filter(|l| l.device == device && l.state != LinkState::Ended)
        .ok_or_else(no_link)?;
    l.end(now, reason);
    let detail = json!({ "label": l.label, "reason": reason });
    // The same ending, lost by an earlier primary, is done with.
    rows.lost.retain(|x| x.link != link);
    Ok(Entry {
        action: "device.link.revoke",
        target: format!("{device}/{link}"),
        detail,
    })
}

fn take_lost(rows: &mut Rows, device: &str, link: &str, kind: LostKind) -> Result<Lost, Problem> {
    let at = rows
        .lost
        .iter()
        .position(|l| l.link == link && l.kind == kind && l.row.device == device)
        .ok_or_else(|| Problem::not_found("there is no such conflict"))?;
    Ok(rows.lost.remove(at))
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
