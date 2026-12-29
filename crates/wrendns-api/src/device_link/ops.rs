// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901, API-907 (T42.2; ADR-1123 points 3 to 5 and 15) - the writes on device links, as the
//! node that takes the writes performs them. A member sends one as it is: the primary checks who
//! may do it again, and checks a link token against its own rows, never the member's word.
//!
//! A write names a link and a token by their IDs. It never holds a token, a code or a hash.

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::rows::{
    Claimed, CodeHash, DeviceAnswers, EndReason, LastUse, Link, LinkState, Lost, LostKind,
    MAX_CODES, MAX_LINKS, MAX_SOURCES, ManagedReason, Redeemed, Rows, TokenHash,
};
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

/// What a new link is made with. The node that made the code sends its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLink {
    pub label: String,
    pub managed: bool,
    /// The two answers about the computer: given with its first link, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<DeviceAnswers>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<u64>,
    #[serde(default)]
    pub user_may_stop_dns: bool,
    pub code: CodeHash,
}

/// A code used by a computer. The node that took the call made the token, and sends its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// The code's hash.
    pub code: String,
    /// The SHA-256 of the install ID.
    pub install: String,
    pub token: TokenHash,
    pub claimed: Claimed,
    pub attributed: bool,
}

/// A call made with a link's token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Use {
    pub token: TokenOf,
    pub last: LastUse,
    /// The call named another install than the one that used the code, or none.
    pub other_install: bool,
}

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LinkOp {
    /// An administrator makes a link and its code.
    Make {
        device: String,
        link: String,
        new: NewLink,
    },
    /// A computer uses a code. The code is all it has.
    Exchange(Box<Exchange>),
    /// An administrator confirms a link, with the fingerprint typed from the computer's screen.
    Confirm {
        device: String,
        link: String,
        fingerprint: Option<String>,
    },
    /// An administrator starts the removal, which the computer finishes.
    Remove { device: String, link: String },
    /// An administrator ends a link at once, or completes its removal.
    Revoke { device: String, link: String },
    /// An administrator lets the person stop the app's DNS part, or no longer.
    MayStopDns {
        device: String,
        link: String,
        allow: bool,
    },
    /// REQ: API-908 (T42.6) - an administrator shows the names on a shared computer, or no longer.
    ShowNames {
        device: String,
        link: String,
        show: bool,
    },
    /// An administrator changes the answers about a computer.
    Answers {
        device: String,
        shared_use: Option<bool>,
        child_use: Option<bool>,
    },
    /// An administrator has looked at the finding of two installs.
    ClearInstalls { device: String, link: String },
    /// An administrator applies a write that this primary never saw.
    Reapply {
        device: String,
        link: String,
        kind: LostKind,
        /// The [`lost_version`] that the administrator saw.
        seen: String,
    },
    /// An administrator drops such a write.
    Dismiss {
        device: String,
        link: String,
        kind: LostKind,
        seen: String,
    },
    /// The computer ends its own link.
    Unlink { token: TokenOf },
    /// A node ends the link of a token that crossed the network in clear. Nobody confirmed this.
    Expose { token: TokenOf },
    /// A code crossed the network in clear: it is spent.
    ExposeCode { code: String },
    /// A node passes on the calls it answered.
    Used { uses: Vec<Use> },
    /// The computer reports what its network side looks like.
    Report {
        token: TokenOf,
        /// The SHA-256 of the install ID that the call named.
        install: Option<String>,
        report: Box<super::report::DeviceReport>,
    },
    /// A member hands over writes that this primary never saw. No person did this.
    KeepLost { lost: Vec<Lost> },
    /// The primary writes down where the members are reached.
    Members {
        members: std::collections::BTreeMap<String, super::api::Addresses>,
    },
    /// The primary writes down what is over by itself, and ends the links of removed devices.
    Tidy { gone: Vec<String> },
}

/// Who asked, as the node they asked vouches for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Caller {
    /// A signed-in session, and its built-in role.
    Session { name: String, role: Role },
    /// A link token: `device:<deviceId>/<linkId>`.
    Device { name: String },
    /// Whoever holds a one-time code: the link it opens is not known before the primary looks.
    Code,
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
            (
                LinkOp::KeepLost { .. }
                | LinkOp::Members { .. }
                | LinkOp::Expose { .. }
                | LinkOp::ExposeCode { .. }
                | LinkOp::Used { .. }
                | LinkOp::Tidy { .. },
                Caller::Node,
            )
            | (LinkOp::Exchange(_), Caller::Code)
            | (
                LinkOp::Make { .. }
                | LinkOp::Confirm { .. }
                | LinkOp::Remove { .. }
                | LinkOp::Revoke { .. }
                | LinkOp::MayStopDns { .. }
                | LinkOp::ShowNames { .. }
                | LinkOp::Answers { .. }
                | LinkOp::ClearInstalls { .. }
                | LinkOp::Reapply { .. }
                | LinkOp::Dismiss { .. },
                Caller::Session {
                    role: Role::Admin, ..
                },
            ) => Ok(()),
            (LinkOp::Unlink { token } | LinkOp::Report { token, .. }, Caller::Device { name })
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
            Caller::Code => ("device link code".to_owned(), "device"),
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
    let (LinkOp::Unlink { token } | LinkOp::Report { token, .. } | LinkOp::Expose { token }) = op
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
    // Another install, or none, is a finding too: `Used` brings it, and maybe after this.
    let other = matches!(op, LinkOp::Report { install, .. } if install.is_none() || *install != link.install);
    if link.install_conflict || other {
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

fn conflict(why: &str) -> Problem {
    Problem::new(Code::Conflict, why)
}

/// What a write did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub entries: Vec<Entry>,
    /// The link it was about, as it is now.
    pub link: Option<LinkNow>,
    /// The write is stored, and the caller is refused all the same (a code used too late leaves a
    /// finding).
    pub refused: bool,
}

/// A link and what is decided about it from its device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkNow {
    pub id: String,
    pub link: Link,
    pub managed: Option<ManagedReason>,
}

/// REQ: API-909 (ADR-1123 point 13) - the install fingerprint: the first 8 characters of the base32 of
/// `install`, the SHA-256 of the install ID in hexadecimal, in two groups of four.
#[must_use]
pub fn fingerprint(install: &str) -> Option<String> {
    let bytes: Vec<u8> = (0..5)
        .map(|i| u8::from_str_radix(install.get(2 * i..2 * i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    let text = crate::auth::crypto::base32(&bytes);
    Some(format!("{}-{}", text.get(..4)?, text.get(4..8)?))
}

/// The link `id` of `device`, unless it is over at `now`.
fn of<'a>(rows: &'a mut Rows, device: &str, id: &str, now: u64) -> Result<&'a mut Link, Problem> {
    rows.links
        .get_mut(id)
        .filter(|l| l.device == device && l.state != LinkState::Ended && l.over(now).is_none())
        .ok_or_else(no_link)
}

fn entry(action: &'static str, l: &Link, id: &str, mut detail: serde_json::Value) -> Entry {
    detail["label"] = json!(l.label);
    Entry {
        action,
        target: format!("{}/{id}", l.device),
        detail,
    }
}

/// `entries` about the link `id`, with the link as it is now.
fn done(rows: &Rows, id: &str, entries: Vec<Entry>) -> Outcome {
    Outcome {
        entries,
        link: rows.links.get(id).map(|l| LinkNow {
            id: id.to_owned(),
            link: l.clone(),
            managed: rows.managed_reason(id),
        }),
        refused: false,
    }
}

/// Performs `w` on `rows` at `now` (Unix seconds). [`LinkWrite::allowed`] comes first.
#[allow(clippy::too_many_lines)] // one arm per operation
pub fn perform(rows: &mut Rows, w: &LinkWrite, now: u64) -> Result<Outcome, Problem> {
    recheck(rows, &w.op)?;
    match &w.op {
        LinkOp::Make { device, link, new } => make(rows, w, device, link, new, now),
        LinkOp::Exchange(x) => exchange(rows, w, x, now),
        LinkOp::Confirm {
            device,
            link,
            fingerprint: typed,
        } => {
            let first = rows.live_of(device).all(|l| l.confirmed == 0);
            let answers = rows.devices.get(device).copied();
            let l = of(rows, device, link, now)?;
            if l.state != LinkState::Pending {
                return Err(conflict("only a link that waits for it can be confirmed"));
            }
            if let Some(t) = typed {
                let plain = |s: &str| s.replace('-', "").trim().to_ascii_uppercase();
                let own = l.install.as_deref().and_then(fingerprint);
                if own.is_none_or(|f| plain(&f) != plain(t)) {
                    return Err(Problem::invalid(
                        "this is not the fingerprint of the app that used the code",
                    )
                    .field("fingerprint")
                    .hint("Compare it with the computer's screen. If the app there shows no fingerprint, someone else used the code: revoke this link."));
                }
            }
            l.state = LinkState::Active;
            l.confirmed = now;
            if let Caller::Session { name, .. } = &w.caller {
                l.confirmed_by = Some(name.clone());
            }
            let mut detail = json!({ "managed": l.managed });
            if let Some(a) = answers.filter(|_| first) {
                detail["sharedUse"] = json!(a.shared_use);
                detail["childUse"] = json!(a.child_use);
            }
            let e = entry("device.link.confirm", l, link, detail);
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Remove { device, link } => {
            let l = of(rows, device, link, now)?;
            if !matches!(l.state, LinkState::Pending | LinkState::Active) {
                return Err(conflict(
                    "this link is not in use, or its removal has begun",
                ));
            }
            l.state = LinkState::Removing;
            l.removing = now;
            let e = entry("device.link.remove", l, link, json!({}));
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Revoke { device, link } => {
            let removing = of(rows, device, link, now)?.state == LinkState::Removing;
            let why = if removing {
                EndReason::Removed
            } else {
                EndReason::Revoked
            };
            let e = end(rows, device, link, now, why)?;
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::MayStopDns {
            device,
            link,
            allow,
        } => {
            of(rows, device, link, now)?;
            if rows.managed_reason(link).is_none() {
                return Err(only_managed());
            }
            let l = of(rows, device, link, now)?;
            let old = std::mem::replace(&mut l.user_may_stop_dns, *allow);
            if old == *allow {
                return Ok(done(rows, link, Vec::new()));
            }
            let what = json!({ "userMayStopDns": { "old": old, "new": allow } });
            let e = entry("device.link.update", l, link, what);
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::ShowNames { device, link, show } => {
            of(rows, device, link, now)?;
            // Off is always possible: a link that became managed keeps no switch that is on.
            if *show && rows.managed_reason(link).is_some() {
                return Err(
                    Problem::invalid("names are shown only on a link that is not managed")
                        .field("showNames"),
                );
            }
            let l = of(rows, device, link, now)?;
            let old = std::mem::replace(&mut l.show_names, *show);
            if old == *show {
                return Ok(done(rows, link, Vec::new()));
            }
            let what = json!({ "showNames": { "old": old, "new": show } });
            let e = entry("device.link.update", l, link, what);
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Answers {
            device,
            shared_use,
            child_use,
        } => {
            let several = rows.live_of(device).count() >= 2;
            let a = rows
                .devices
                .get_mut(device)
                .ok_or_else(|| Problem::not_found("this device has no link yet"))?;
            if *shared_use == Some(false) && several {
                return Err(
                    Problem::invalid("a computer with two or more links is shared")
                        .field("sharedUse"),
                );
            }
            let old = *a;
            a.shared_use = shared_use.unwrap_or(a.shared_use);
            a.child_use = child_use.unwrap_or(a.child_use);
            if *a == old {
                return Ok(Outcome::default());
            }
            let e = Entry {
                action: "device.link.answers",
                target: device.clone(),
                detail: json!({
                    "sharedUse": { "old": old.shared_use, "new": a.shared_use },
                    "childUse": { "old": old.child_use, "new": a.child_use },
                }),
            };
            Ok(Outcome {
                entries: vec![e],
                ..Outcome::default()
            })
        }
        LinkOp::ClearInstalls { device, link } => {
            let l = of(rows, device, link, now)?;
            if !std::mem::take(&mut l.install_conflict) {
                return Err(conflict("this link has no such finding"));
            }
            let e = entry(
                "device.link.installs.clear",
                l,
                link,
                json!({ "installConflict": { "old": true, "new": false } }),
            );
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Unlink { token } => {
            let e = end(rows, &token.device, &token.link, now, EndReason::Unlinked)?;
            Ok(done(rows, &token.link, vec![e]))
        }
        LinkOp::Expose { token } => {
            let e = end(rows, &token.device, &token.link, now, EndReason::Exposed)?;
            Ok(done(rows, &token.link, vec![e]))
        }
        LinkOp::ExposeCode { code } => {
            let id = rows.links.iter().find_map(|(id, l)| {
                let hit = l.code.as_ref().is_some_and(|c| c.hash == *code);
                (hit && l.state == LinkState::Offered).then(|| id.clone())
            });
            let Some(id) = id else {
                return Ok(Outcome::default());
            };
            let device = rows.links[&id].device.clone();
            let e = end(rows, &device, &id, now, EndReason::Exposed)?;
            Ok(done(rows, &id, vec![e]))
        }
        LinkOp::Used { uses } => {
            let mut entries = Vec::new();
            for u in uses {
                let Some(l) = rows.links.get_mut(&u.token.link).filter(|l| {
                    l.live() && l.token.as_ref().is_some_and(|t| t.id == u.token.token)
                }) else {
                    continue;
                };
                if l.used.as_ref().is_none_or(|x| x.at <= u.last.at) {
                    l.used = Some(u.last.clone());
                }
                if u.other_install && !std::mem::replace(&mut l.install_conflict, true) {
                    let what = json!({ "from": u.last.from });
                    entries.push(entry(
                        "device.link.installs.conflict",
                        l,
                        &u.token.link,
                        what,
                    ));
                }
            }
            Ok(Outcome {
                entries,
                ..Outcome::default()
            })
        }
        LinkOp::Report { .. } => Err(Problem::internal("a report is taken by `report::accept`")),
        LinkOp::Members { members } => {
            rows.members.clone_from(members);
            Ok(Outcome::default())
        }
        LinkOp::KeepLost { lost } => {
            // Only what is still a difference here.
            let lost = lost
                .iter()
                .filter(|l| {
                    let here = rows.links.get(&l.link);
                    match l.kind {
                        LostKind::Ended => here.is_some_and(Link::live),
                        LostKind::Linked => {
                            l.row.live() && here.is_none_or(|h| h.state != LinkState::Ended)
                        }
                    }
                })
                .cloned()
                .collect();
            rows.keep_lost(lost);
            Ok(Outcome::default())
        }
        LinkOp::Reapply {
            device,
            link,
            kind,
            seen,
        } => {
            let l = take_lost(rows, device, link, *kind, seen)?;
            let e = match kind {
                LostKind::Ended => {
                    let was = l.row.ended.ok_or_else(no_link)?;
                    let mut e = end(rows, device, link, was.at, was.reason)?;
                    e.detail["reapplied"] = json!(true);
                    e
                }
                LostKind::Linked => {
                    let here = rows.links.get(link);
                    if here.is_some_and(|h| h.state == LinkState::Ended)
                        || l.row.over(now).is_some()
                    {
                        return Err(conflict("this link is over; make a new one"));
                    }
                    if here.is_none() && rows.live_of(device).count() >= MAX_LINKS {
                        return Err(full());
                    }
                    let e = entry(
                        "device.link.open",
                        &l.row,
                        link,
                        json!({ "reapplied": true }),
                    );
                    rows.links.insert(link.clone(), l.row);
                    shared_from_two(rows, device);
                    e
                }
            };
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Dismiss {
            device,
            link,
            kind,
            seen,
        } => {
            let l = take_lost(rows, device, link, *kind, seen)?;
            let what = json!({ "kind": kind });
            let e = entry("device.link.conflict.dismiss", &l.row, link, what);
            Ok(done(rows, link, vec![e]))
        }
        LinkOp::Tidy { gone } => Ok(tidy(rows, gone, now)),
    }
}

fn only_managed() -> Problem {
    Problem::invalid("only a managed link has this switch").field("userMayStopDns")
}

fn full() -> Problem {
    conflict(
        "this device has 8 links, the most it may have; a code that nobody has used yet counts as one",
    )
}

/// REQ: API-909 - a new link with its code.
fn make(
    rows: &mut Rows,
    w: &LinkWrite,
    device: &str,
    id: &str,
    new: &NewLink,
    now: u64,
) -> Result<Outcome, Problem> {
    let codes = |l: &&Link| {
        l.device == device
            && l.state == LinkState::Offered
            && l.code.as_ref().is_some_and(|c| now < c.until)
    };
    let unused = rows.links.values().filter(codes).count();
    if unused >= MAX_CODES {
        return Err(conflict(
            "this device has 5 codes that nobody has used, the most it may have",
        ));
    }
    // A code counts as the link it will open, or codes made before the last link could pass the limit.
    if rows.live_of(device).count() + unused >= MAX_LINKS {
        return Err(full());
    }
    if rows.links.contains_key(id) {
        return Err(conflict("this link exists"));
    }
    let known = rows.devices.contains_key(device);
    match new.answers {
        Some(_) if known => {
            return Err(Problem::invalid(
                "the questions about this computer are answered; change them on the device's page",
            )
            .field("sharedUse"));
        }
        None if !known => {
            return Err(
                Problem::invalid("a computer's first link needs the two answers about it")
                    .field("sharedUse"),
            );
        }
        Some(a) => {
            rows.devices.insert(device.to_owned(), a);
        }
        None => {}
    }
    if new.user_may_stop_dns && !new.managed {
        return Err(only_managed());
    }
    let by = match &w.caller {
        Caller::Session { name, .. } => name.clone(),
        _ => w.node.clone(),
    };
    let mut l = Link::offered(
        device.to_owned(),
        new.label.clone(),
        by,
        now,
        new.code.clone(),
    );
    l.managed = new.managed;
    l.ends_at = new.ends_at;
    l.user_may_stop_dns = new.user_may_stop_dns;
    let mut detail = json!({ "managed": new.managed });
    if let Some(a) = new.answers {
        detail["sharedUse"] = json!(a.shared_use);
        detail["childUse"] = json!(a.child_use);
    }
    let e = entry("device.link.create", &l, id, detail);
    rows.links.insert(id.to_owned(), l);
    Ok(done(rows, id, vec![e]))
}

/// REQ: API-909 (design section 3, Repeating the exchange) - a code used by a computer.
fn exchange(rows: &mut Rows, w: &LinkWrite, x: &Exchange, now: u64) -> Result<Outcome, Problem> {
    let hit = |l: &Link| {
        l.code
            .as_ref()
            .is_some_and(|c| c.hash == x.code && now < c.until)
    };
    let id = rows
        .links
        .iter()
        .find(|(_, l)| hit(l))
        .map(|(id, _)| id.clone())
        .ok_or_else(unknown)?;
    let l = rows.links.get_mut(&id).ok_or_else(unknown)?;
    let same = l.install.as_deref() == Some(x.install.as_str());
    match l.state {
        LinkState::Offered if l.ends_at.is_none_or(|e| now < e) => {
            l.state = LinkState::Pending;
            l.linked = now;
            l.install = Some(x.install.clone());
        }
        LinkState::Pending if same && l.over(now).is_none() => {}
        LinkState::Active if same => {
            l.late_repeat = true;
            return Ok(Outcome {
                refused: true,
                ..Outcome::default()
            });
        }
        _ => return Err(unknown()),
    }
    l.token = Some(x.token.clone());
    l.claimed = Some(x.claimed.clone());
    if l.sources.len() >= MAX_SOURCES {
        // The first use stays: it says who opened the link.
        l.sources.remove(1);
    }
    l.sources.push(Redeemed {
        from: w.remote.clone().unwrap_or_default(),
        at: now,
        node: w.node.clone(),
        attributed: x.attributed,
    });
    let e = entry(
        "device.link.open",
        l,
        &id,
        json!({ "repeat": l.sources.len() > 1, "attributed": x.attributed }),
    );
    let device = l.device.clone();
    shared_from_two(rows, &device);
    Ok(done(rows, &id, vec![e]))
}

/// Two links make a computer shared. Nothing makes it unshared again but an administrator.
fn shared_from_two(rows: &mut Rows, device: &str) {
    if rows.live_of(device).count() >= 2
        && let Some(a) = rows.devices.get_mut(device)
    {
        a.shared_use = true;
    }
}

/// Writes down what is over: links past their time, links of devices that are `gone`, and codes that
/// ran out unused.
fn tidy(rows: &mut Rows, gone: &[String], now: u64) -> Outcome {
    let mut over = Vec::new();
    let mut unused = Vec::new();
    for (id, l) in &mut rows.links {
        if l.code.as_ref().is_some_and(|c| now >= c.until) {
            if l.state == LinkState::Offered {
                unused.push(id.clone());
                continue;
            }
            l.code = None;
        }
        if l.state == LinkState::Ended {
            continue;
        }
        let why = if gone.contains(&l.device) {
            Some(EndReason::DeviceDeleted)
        } else {
            l.over(now)
        };
        if let Some(why) = why {
            over.push((id.clone(), l.device.clone(), why));
        }
    }
    for id in unused {
        rows.links.remove(&id);
    }
    let entries = over
        .into_iter()
        .filter_map(|(id, device, why)| end(rows, &device, &id, now, why).ok())
        .collect();
    for d in gone {
        rows.devices.remove(d);
    }
    Outcome {
        entries,
        ..Outcome::default()
    }
}

/// Whether [`LinkOp::Tidy`] with `gone` would change anything.
#[must_use]
pub fn needs_tidy(rows: &Rows, gone: &[String], now: u64) -> bool {
    rows.links.values().any(|l| {
        l.code.as_ref().is_some_and(|c| now >= c.until)
            || (l.state != LinkState::Ended && (l.over(now).is_some() || gone.contains(&l.device)))
    }) || rows.devices.keys().any(|d| gone.contains(d))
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
    let e = entry("device.link.revoke", l, link, json!({ "reason": reason }));
    // The same ending, lost by an earlier primary, is done with.
    rows.lost.retain(|x| x.link != link);
    Ok(e)
}

/// REQ: CLU-901 (ADR-1222 point 1) - what an administrator sees of a change under Conflicts: the change,
/// and the state of the link here. A digest, so it tells nothing of the row.
#[must_use]
pub fn lost_version(rows: &Rows, l: &Lost) -> String {
    let here = rows.links.get(&l.link).map(|h| h.state);
    let text = json!([l, here]).to_string();
    let d = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    crate::auth::crypto::hex(&d.as_ref()[..8])
}

fn take_lost(
    rows: &mut Rows,
    device: &str,
    link: &str,
    kind: LostKind,
    seen: &str,
) -> Result<Lost, Problem> {
    let at = rows
        .lost
        .iter()
        .position(|l| l.link == link && l.kind == kind && l.row.device == device)
        .ok_or_else(|| Problem::not_found("there is no such conflict"))?;
    if lost_version(rows, &rows.lost[at]) != seen {
        return Err(conflict(
            "this link or the change to it is not as you saw it; look at it again",
        ));
    }
    Ok(rows.lost.remove(at))
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
