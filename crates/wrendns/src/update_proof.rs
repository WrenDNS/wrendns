// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910, CLU-902 (T43.6; ADR-1124 point 18, `docs/design/ui-updates.md` 8.1) — the
//! primary's own check of the proof an administrator made at the click, for one start, Retry or
//! Continue, whatever the session's age.
//!
//! A local account's proof is its password and, where the account has an authenticator, a code,
//! checked by the sign-in code itself (`Auth::check_update_proof`: Argon2id and the TOTP HMAC, a
//! code accepted once by this node's own record of used steps; recovery codes are not accepted).
//! A proof entered on the primary counts in today's sign-in lockout. A proof that arrives forwarded
//! carries the entry node's address, not the administrator's, so its failures are counted in their
//! own buckets ([`Buckets`]): 5 in 15 minutes for one entry node and user name lock that key for
//! 15 minutes, never a direct sign-in on the primary; 20 in 15 minutes from one entry node, whatever
//! the user, lock every forwarded proof from it for 15 minutes (`entry_node_limited`), audited as
//! `update.proof_locked` at the first lock, which also raises the `update_action` alert.
//!
//! The secrets are carried in a type whose `Debug` and `Display` print nothing; this module writes
//! the user, the entry node and the reason to the audit log and the log, never a password or a code.

use std::collections::HashMap;

use serde_json::json;
use tracing::warn;
use wrendns_api::auth::{Actor, ProofRefusal};

use crate::update_rollout::{Entry, Op, Refused, Request};

#[cfg(test)]
#[path = "update_proof_tests.rs"]
mod tests;

/// REQ: API-910 (ADR-1124 point 18) — failures of forwarded proofs for one entry node and user name
/// before that key is locked, within [`WINDOW_S`].
pub(crate) const USER_FAILURES: u32 = 5;
/// Failures of forwarded proofs from one entry node, whatever the user, before it is locked.
pub(crate) const ENTRY_FAILURES: u32 = 20;
/// The window failures are counted in, and how long a lock lasts (seconds).
pub(crate) const WINDOW_S: u64 = 15 * 60;
pub(crate) const LOCK_S: u64 = 15 * 60;
/// The most keys kept (user names come from the entry node: a compromised one could spray them).
const KEEP: usize = 4096;

/// One key's failures in its window, and its lock.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Count {
    /// When the window began (Unix seconds).
    since: u64,
    failures: u32,
    locked_until: u64,
}

impl Count {
    fn locked(&self, now: u64) -> Option<u64> {
        (self.locked_until > now).then(|| self.locked_until - now)
    }

    /// Counts one failure at `now`; `true` when this failure locks the key.
    fn fail(&mut self, now: u64, limit: u32) -> bool {
        if now.saturating_sub(self.since) >= WINDOW_S || now < self.since {
            self.since = now;
            self.failures = 0;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= limit && self.locked(now).is_none() {
            self.locked_until = now.saturating_add(LOCK_S);
            return true;
        }
        false
    }

    fn stale(&self, now: u64) -> bool {
        self.locked(now).is_none() && now.saturating_sub(self.since) >= WINDOW_S
    }
}

/// REQ: API-910 (ADR-1124 point 18) — the primary's counts of failed forwarded proofs: per entry
/// node and user name, and per entry node. Held in the rollout's hub (one per data directory).
#[derive(Debug, Default)]
pub(crate) struct Buckets {
    users: HashMap<(String, String), Count>,
    entries: HashMap<String, Count>,
}

impl Buckets {
    /// Whether a forwarded proof from `entry` for `user` is refused before it is checked: the entry
    /// node's lock first (`entry_node_limited`), then the key's.
    pub(crate) fn refused(&self, entry: &str, user: &str, now: u64) -> Option<Refused> {
        if let Some(wait) = self.entries.get(entry).and_then(|c| c.locked(now)) {
            return Some(Refused::new(
                429,
                "too_many_attempts",
                Some("entry_node_limited"),
                format!(
                    "too many failed proofs arrived through this node; the primary takes none from it for {wait} s"
                ),
            ));
        }
        let key = (entry.to_owned(), user.to_lowercase());
        if let Some(wait) = self.users.get(&key).and_then(|c| c.locked(now)) {
            return Some(Refused::new(
                429,
                "too_many_attempts",
                None,
                format!("too many failed proofs; try again in {wait} s"),
            ));
        }
        None
    }

    /// Counts a failed forwarded proof; `true` when it locks the entry node (its first lock in a
    /// run: audited and alerted once).
    pub(crate) fn fail(&mut self, entry: &str, user: &str, now: u64) -> bool {
        if self.users.len() >= KEEP {
            self.users.retain(|_, c| !c.stale(now));
        }
        if self.entries.len() >= KEEP {
            self.entries.retain(|_, c| !c.stale(now));
        }
        let key = (entry.to_owned(), user.to_lowercase());
        if self.users.len() < KEEP || self.users.contains_key(&key) {
            self.users.entry(key).or_default().fail(now, USER_FAILURES);
        }
        if self.entries.len() >= KEEP && !self.entries.contains_key(entry) {
            return false;
        }
        self.entries
            .entry(entry.to_owned())
            .or_default()
            .fail(now, ENTRY_FAILURES)
    }

    /// A right forwarded proof clears its key's failures (not the entry node's count).
    pub(crate) fn succeed(&mut self, entry: &str, user: &str) {
        self.users.remove(&(entry.to_owned(), user.to_lowercase()));
    }
}

fn now_s() -> u64 {
    crate::maintenance::now_ms() / 1000
}

/// The operation's name and its fields for an audit row (never the proof).
pub(crate) fn op_detail(op: &Op) -> serde_json::Value {
    match op {
        Op::Start {
            plan_id,
            bake_secs,
            why,
            acknowledge_dns_gap,
        } => json!({
            "operation": "start",
            "plan": plan_id,
            "bakeSecs": bake_secs,
            "reason": why,
            "acknowledgeDnsGap": acknowledge_dns_gap,
        }),
        Op::Retry { node } => json!({"operation": "retry", "node": node}),
        Op::Skip { node } => json!({"operation": "skip", "node": node}),
        Op::Cancel => json!({"operation": "cancel"}),
        Op::Plan => json!({"operation": "plan"}),
    }
}

/// The primary's actor for a row about a request: the administrator's name as the entry node gave
/// it, and the entry node.
pub(crate) fn actor(req: &Request, entry: &Entry) -> Actor {
    Actor {
        name: if entry.forwarded {
            format!("{} (via {})", req.by, entry.node)
        } else {
            req.by.clone()
        },
        kind: if entry.forwarded {
            "cluster"
        } else {
            "session"
        },
        remote: entry.forwarded.then(|| format!("node {}", entry.node)),
        reason: None,
    }
}

/// REQ: API-910, CLU-902 (ADR-1124 point 18) — the check `update_rollout::perform` runs on the
/// primary (or a single node) for a start, Retry or Continue: the kind of proof it accepted
/// (`password` or `password_totp`), or the refusal. Blocking (Argon2, the user store).
pub(crate) fn verify(
    src: &crate::http::Sources,
    entry: &Entry,
    req: &Request,
) -> Result<String, Refused> {
    verify_at(src, entry, req, now_s())
}

/// [`verify`] at `now` (Unix seconds).
#[allow(clippy::too_many_lines)] // the refusals in the order they are checked, then the audit
pub(crate) fn verify_at(
    src: &crate::http::Sources,
    entry: &Entry,
    req: &Request,
    now: u64,
) -> Result<String, Refused> {
    let Some(proof) = &req.proof else {
        return Err(Refused::new(
            403,
            "reauth_required",
            None,
            "this operation needs your password (and your authenticator code) made at the click",
        ));
    };
    let Some(auth) = src.auth.get() else {
        return Err(Refused::new(
            503,
            "unavailable",
            None,
            "sign-in isn't available on the primary yet",
        ));
    };
    if !matches!(proof.kind.as_str(), "password" | "password_totp") {
        return Err(Refused::new(
            403,
            "reauth_failed",
            Some("unknown_proof"),
            "the primary does not take this kind of proof",
        ));
    }
    let hub = crate::update_rollout::hub(src);
    if entry.forwarded
        && let Some(r) = hub.proofs().refused(&entry.node, &req.by, now)
    {
        return Err(r);
    }
    let checked = auth.check_update_proof(
        &req.by,
        proof.password.expose(),
        proof.totp.expose(),
        !entry.forwarded,
        now,
    );
    match checked {
        Ok(kind) => {
            if entry.forwarded {
                hub.proofs().succeed(&entry.node, &req.by);
            }
            Ok(kind.to_owned())
        }
        Err(ProofRefusal::Locked(wait)) => Err(Refused::new(
            429,
            "too_many_attempts",
            None,
            format!("too many failed sign-ins; try again in {wait} s"),
        )),
        Err(ProofRefusal::Busy) => Err(Refused::new(
            503,
            "unavailable",
            None,
            "the primary is busy checking other sign-ins; try again in a moment",
        )),
        Err(ProofRefusal::Unavailable) => Err(Refused::new(
            503,
            "unavailable",
            None,
            "the primary can't read its users now",
        )),
        Err(r) => {
            let reason = r.reason().unwrap_or("wrong_password");
            let locked = entry.forwarded && hub.proofs().fail(&entry.node, &req.by, now);
            let mut detail = op_detail(&req.op);
            if let Some(o) = detail.as_object_mut() {
                o.insert("entryNode".into(), entry.node.clone().into());
                o.insert("forwarded".into(), entry.forwarded.into());
                o.insert("user".into(), req.by.clone().into());
                o.insert("reason".into(), reason.into());
            }
            warn!(
                entry = %entry.node,
                forwarded = entry.forwarded,
                user = %req.by,
                reason,
                "update proof refused"
            );
            auth.record(&actor(req, entry), "update.proof_failed", &req.by, &detail);
            if locked {
                warn!(
                    entry = %entry.node,
                    "too many failed update proofs through this node: its forwarded proofs are refused for 15 minutes"
                );
                auth.record(
                    &Actor::system("update proofs"),
                    "update.proof_locked",
                    &entry.node,
                    &json!({
                        "entryNode": entry.node,
                        "failures": ENTRY_FAILURES,
                        "lockedSeconds": LOCK_S,
                    }),
                );
            }
            Err(Refused::new(
                403,
                "reauth_failed",
                Some(reason),
                match reason {
                    "wrong_code" => "the authenticator code is missing, wrong or already used",
                    "not_admin" => "only an admin can update the cluster",
                    _ => "the password is wrong",
                },
            ))
        }
    }
}
