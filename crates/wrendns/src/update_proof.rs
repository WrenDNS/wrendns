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
    /// REQ: API-910 (ADR-1124 point 18) — proofs of this key being checked now: each counts as a
    /// failure until its answer is known, so concurrent guesses never pass the limits.
    inflight: u32,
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
        self.inflight == 0
            && self.locked(now).is_none()
            && now.saturating_sub(self.since) >= WINDOW_S
    }

    /// The failures in the window at `now`, and the proofs being checked.
    fn pending(&self, now: u64) -> u32 {
        let failures = if now.saturating_sub(self.since) >= WINDOW_S || now < self.since {
            0
        } else {
            self.failures
        };
        failures.saturating_add(self.inflight)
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
    /// node's lock first (`entry_node_limited`), then the key's, then a limit that the failures so
    /// far and the proofs being checked now would reach (each of those may still fail).
    pub(crate) fn refused(&self, entry: &str, user: &str, now: u64) -> Option<Refused> {
        let e = self.entries.get(entry);
        if let Some(wait) = e.and_then(|c| c.locked(now)) {
            return Some(
                Refused::new(
                    429,
                    "too_many_attempts",
                    Some("entry_node_limited"),
                    format!(
                        "too many failed proofs arrived through this node; the primary takes none from it for {wait} s"
                    ),
                )
                .wait(wait),
            );
        }
        let key = (entry.to_owned(), user.to_lowercase());
        let u = self.users.get(&key);
        if let Some(wait) = u.and_then(|c| c.locked(now)) {
            return Some(
                Refused::new(
                    429,
                    "too_many_attempts",
                    None,
                    format!("too many failed proofs; try again in {wait} s"),
                )
                .wait(wait),
            );
        }
        if e.is_some_and(|c| c.pending(now) >= ENTRY_FAILURES)
            || u.is_some_and(|c| c.pending(now) >= USER_FAILURES)
        {
            return Some(
                Refused::new(
                    429,
                    "too_many_attempts",
                    None,
                    "other proofs are being checked; try again in a moment",
                )
                .wait(BUSY_WAIT_S),
            );
        }
        None
    }

    /// REQ: API-910 (ADR-1124 point 18) — [`Self::refused`] and, when it lets the proof through,
    /// the proof counted as being checked, in the same lock section: concurrent forwarded guesses
    /// get no more checks than the limits. [`Self::release`] ends it once the answer is counted.
    pub(crate) fn reserve(&mut self, entry: &str, user: &str, now: u64) -> Result<Held, Refused> {
        if let Some(r) = self.refused(entry, user, now) {
            return Err(r);
        }
        self.trim(now);
        let key = (entry.to_owned(), user.to_lowercase());
        let user_held = self.users.len() < KEEP || self.users.contains_key(&key);
        if user_held {
            let c = self.users.entry(key).or_default();
            c.inflight = c.inflight.saturating_add(1);
        }
        let entry_held = self.entries.len() < KEEP || self.entries.contains_key(entry);
        if entry_held {
            let c = self.entries.entry(entry.to_owned()).or_default();
            c.inflight = c.inflight.saturating_add(1);
        }
        Ok(Held {
            user: user_held,
            entry: entry_held,
        })
    }

    /// Ends a [`Self::reserve`]: the proof is no longer being checked.
    pub(crate) fn release(&mut self, entry: &str, user: &str, held: Held) {
        if held.user
            && let Some(c) = self.users.get_mut(&(entry.to_owned(), user.to_lowercase()))
        {
            c.inflight = c.inflight.saturating_sub(1);
        }
        if held.entry
            && let Some(c) = self.entries.get_mut(entry)
        {
            c.inflight = c.inflight.saturating_sub(1);
        }
    }

    /// Drops stale keys when a table is full.
    fn trim(&mut self, now: u64) {
        if self.users.len() >= KEEP {
            self.users.retain(|_, c| !c.stale(now));
        }
        if self.entries.len() >= KEEP {
            self.entries.retain(|_, c| !c.stale(now));
        }
    }

    /// Counts a failed forwarded proof; `true` when it locks the entry node (its first lock in a
    /// run: audited and alerted once).
    pub(crate) fn fail(&mut self, entry: &str, user: &str, now: u64) -> bool {
        self.trim(now);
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

    /// REQ: API-910 (T43.6, ADR-1124 point 18, design 8.1 step 2) — an OIDC proof flow begun
    /// through `entry`: refused while that entry node or its key is locked, else counted in the
    /// entry node's forwarded bucket (a flood of begins limits that node). `true` when this begin
    /// locks the entry node (its first lock in a run: audited and alerted once).
    pub(crate) fn begin(&mut self, entry: &str, user: &str, now: u64) -> Result<bool, Refused> {
        if let Some(r) = self.refused(entry, user, now) {
            return Err(r);
        }
        self.trim(now);
        if self.entries.len() >= KEEP && !self.entries.contains_key(entry) {
            return Ok(false);
        }
        Ok(self
            .entries
            .entry(entry.to_owned())
            .or_default()
            .fail(now, ENTRY_FAILURES))
    }

    /// A right forwarded proof clears its key's failures (not the entry node's count, nor the
    /// proofs of that key still being checked).
    pub(crate) fn succeed(&mut self, entry: &str, user: &str) {
        let key = (entry.to_owned(), user.to_lowercase());
        if let Some(c) = self.users.get_mut(&key) {
            if c.inflight == 0 {
                self.users.remove(&key);
            } else {
                *c = Count {
                    inflight: c.inflight,
                    ..Count::default()
                };
            }
        }
    }
}

/// What a [`Buckets::reserve`] counted (a full table may leave a key uncounted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held {
    user: bool,
    entry: bool,
}

/// How long a proof refused while others of its key are being checked waits (seconds).
const BUSY_WAIT_S: u64 = 5;

/// A forwarded proof being checked: released when its answer is counted ([`Self::finish`]), or
/// when the check ends any other way.
struct Reservation<'a> {
    hub: &'a crate::update_rollout::Hub,
    entry: &'a str,
    user: &'a str,
    held: Option<Held>,
}

impl Reservation<'_> {
    /// Ends the reservation and counts the answer with `f`, in one lock section.
    fn finish<R>(mut self, f: impl FnOnce(&mut Buckets) -> R) -> R {
        let mut b = self.hub.proofs();
        if let Some(h) = self.held.take() {
            b.release(self.entry, self.user, h);
        }
        f(&mut b)
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(h) = self.held.take() {
            self.hub.proofs().release(self.entry, self.user, h);
        }
    }
}

pub(crate) fn now_s() -> u64 {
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
        Op::Check => json!({"operation": "check"}),
        // REQ: API-910 — a flow's begin names the operation it is for; a return or a code names
        // nothing of the flow (its state, code, binding and handle are secrets).
        Op::OidcBegin {
            operation,
            provider,
            ..
        } => {
            let mut d = op_detail(operation);
            if let Some(o) = d.as_object_mut() {
                o.insert("provider".into(), provider.clone().into());
            }
            d
        }
        Op::OidcReturn { provider, .. } => {
            json!({"operation": "oidc_return", "provider": provider})
        }
        Op::OidcCode { .. } => json!({"operation": "oidc_code"}),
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
        relay: None,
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
    // REQ: API-910 (ADR-1124 point 18) — for a forwarded proof the limits are checked and the
    // attempt counted in one lock section before the password check, and released in the one that
    // counts its answer.
    let reservation = if entry.forwarded {
        let held = hub.proofs().reserve(&entry.node, &req.by, now)?;
        Some(Reservation {
            hub: &hub,
            entry: &entry.node,
            user: &req.by,
            held: Some(held),
        })
    } else {
        None
    };
    let checked = auth.check_update_proof(
        &req.by,
        proof.password.expose(),
        proof.totp.expose(),
        !entry.forwarded,
        now,
    );
    let counted = |r: &ProofRefusal| {
        !matches!(
            r,
            ProofRefusal::Locked(_) | ProofRefusal::Busy | ProofRefusal::Unavailable
        )
    };
    let locked = match (&checked, reservation) {
        (Ok(_), Some(r)) => {
            r.finish(|b| b.succeed(&entry.node, &req.by));
            false
        }
        (Err(e), Some(r)) if counted(e) => r.finish(|b| b.fail(&entry.node, &req.by, now)),
        (_, r) => {
            drop(r);
            false
        }
    };
    match checked {
        Ok(kind) => Ok(kind.to_owned()),
        Err(ProofRefusal::Locked(wait)) => Err(Refused::new(
            429,
            "too_many_attempts",
            None,
            format!("too many failed sign-ins; try again in {wait} s"),
        )
        .wait(wait)),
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
            record_refusal(auth, entry, &req.by, &req.op, reason, locked);
            Err(Refused::new(
                403,
                "reauth_failed",
                Some(reason),
                reason_text(reason),
            ))
        }
    }
}

/// REQ: API-910 (ADR-1124 point 19) — a `reauth_failed` reason in words.
pub(crate) fn reason_text(reason: &str) -> &'static str {
    match reason {
        "wrong_code" => "the authenticator code is missing, wrong or already used",
        "not_admin" => "only an admin can update the cluster",
        "flow_expired" => {
            "the sign-in took too long, was replaced by a newer one or was already used, or the primary changed: start again"
        }
        "binding_mismatch" => "the sign-in came back to another browser than the one that began it",
        "stale_sign_in" => {
            "the identity provider did not report a sign-in made for this request within the last 2 minutes"
        }
        "wrong_user" => "the provider's sign-in is another user's than the one who began it",
        "provider_unknown" => "the cluster's primary does not know this sign-in provider",
        "invalid_token" => "the identity provider's answer was refused",
        "bad_redirect" => "the sign-in's return address is not a callback of this cluster",
        _ => "the password is wrong",
    }
}

/// REQ: API-910 (ADR-1124 points 18 and 19) — a refused proof on the primary: its log line and
/// the `update.proof_failed` row with the entry node, the user and the reason, never a secret;
/// and, when the refusal locked the entry node (`locked`), `update.proof_locked` naming it.
pub(crate) fn record_refusal(
    auth: &wrendns_api::auth::Auth,
    entry: &Entry,
    by: &str,
    op: &Op,
    reason: &str,
    locked: bool,
) {
    let mut detail = op_detail(op);
    if let Some(o) = detail.as_object_mut() {
        o.insert("entryNode".into(), entry.node.clone().into());
        o.insert("forwarded".into(), entry.forwarded.into());
        o.insert("user".into(), by.into());
        o.insert("reason".into(), reason.into());
    }
    warn!(
        entry = %entry.node,
        forwarded = entry.forwarded,
        user = %by,
        reason,
        "update proof refused"
    );
    let who = Request {
        op: op.clone(),
        by: by.to_owned(),
        proof: None,
    };
    auth.record(&actor(&who, entry), "update.proof_failed", by, &detail);
    if locked {
        record_lock(auth, &entry.node);
    }
}

/// REQ: API-910 (ADR-1124 point 18) — the entry node's first lock in a run: its log line and the
/// `update.proof_locked` row the `update_action` alert reads.
pub(crate) fn record_lock(auth: &wrendns_api::auth::Auth, entry: &str) {
    warn!(
        entry = %entry,
        "too many failed update proofs through this node: its forwarded proofs are refused for 15 minutes"
    );
    auth.record(
        &Actor::system("update proofs"),
        "update.proof_locked",
        entry,
        &json!({
            "entryNode": entry,
            "failures": ENTRY_FAILURES,
            "lockedSeconds": LOCK_S,
        }),
    );
}
