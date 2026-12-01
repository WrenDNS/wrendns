// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910, CLU-902 (T43.6 AC 4; ADR-1124 point 18, `docs/design/ui-updates.md` 8.1 steps 1 to
//! 5, D5) — an OIDC administrator's proof for one start, Retry or Continue, on the primary.
//!
//! The flow (its `upd_` state, nonce and PKCE verifier) is the sign-in code's own
//! (`wrendns_api::auth::oidc`, `Oidc::begin_update` and the rest): kept only in this node's memory,
//! and only while it is the primary at the epoch it was begun at. This module binds it to the
//! operation, the user, the entry node and the browser, and decides on what the sign-in code
//! returns:
//!
//! - **Begin** (from the entry node, or this node's own API): counted in the entry node's forwarded
//!   bucket; the user must be an admin here who signs in through that provider; a start's plan
//!   must be current.
//! - **Return** (from the entry node's callback, the flow's redirect URI; the code is never
//!   exchanged there): the flow is taken once, the return held in that node's buckets as a
//!   forwarded proof (or refused while locked), the node and the binding compared, the code
//!   exchanged and the ID token verified by the sign-in code;
//!   then the token maps to the user who began it, an admin here, with an `auth_time` made for this
//!   flow ([`fresh_sign_in`]); the bound operation is performed exactly as for a password proof
//!   (`perform_kind`), audited with `proof: "oidc"` and the token's `sub`. With no `auth_time`, the
//!   flow becomes a code wait when the user has an authenticator stored at least 24 hours ago, else
//!   403 `local_factor_required`.
//! - **Code** (the session's user, through the node the return came through, with the same
//!   binding): taken once, checked by the sign-in code (`Auth::check_update_code`), then performed
//!   with `proof: "oidc_totp"`.
//!
//! Every refusal is `update.proof_failed` with its reason, never a state, a code, a binding or a
//! handle (a refusal because of a lock, after the flow or the code wait was taken, with the reason
//! `locked`, not counted; a state no flow has writes nothing, ADR-1125 point 27e); refusals that
//! arrive forwarded count in the entry node's buckets like a wrong password, and those made on the
//! primary itself in today's sign-in lockout by user name, except a direct return of a flow begun
//! through another node, which counts against that node (ADR-1125 point 29b).

use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::auth::oidc::{
    Oidc, UpdateBinding, UpdateFlowError, UpdateSignIn, UpdateUserRefusal, fresh_sign_in,
};
use wrendns_api::auth::{Auth, CodeRefusal};

use crate::update_proof::{now_s, reason_text, record_lock, record_refusal};
use crate::update_rollout::{
    self as ur, Entry, Op, Proof, Refused, Request, check_by, perform_kind,
};

#[cfg(test)]
#[path = "update_oidc_tests.rs"]
mod tests;

/// Off the async workers, under the caller's log subscriber (a test's capture sees the lines).
fn off_async<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let d = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || tracing::dispatcher::with_default(&d, f))
}

fn worker(e: &tokio::task::JoinError) -> Refused {
    Refused::new(
        503,
        "unavailable",
        None,
        format!("update worker failed: {e}"),
    )
}

fn unavailable() -> Refused {
    Refused::new(
        503,
        "unavailable",
        None,
        "sign-in isn't available on the primary yet",
    )
}

fn failed(reason: &str) -> Refused {
    Refused::new(403, "reauth_failed", Some(reason), reason_text(reason))
}

/// The sign-in code's error as the refusal the API shows.
fn flow_refusal(e: &UpdateFlowError) -> Refused {
    match e {
        UpdateFlowError::Unreachable(_) => Refused::new(
            503,
            "provider_unreachable",
            None,
            "the cluster's primary can't reach your identity provider",
        ),
        UpdateFlowError::Busy => Refused::new(
            503,
            "unavailable",
            None,
            "too many sign-ins are in progress on the primary; try again shortly",
        ),
        other => failed(other.reason().unwrap_or("flow_expired")),
    }
}

/// REQ: API-910 (T43.6) — answers a request about an OIDC proof flow (`Op::OidcBegin`,
/// `Op::OidcReturn`, `Op::OidcCode`), entered on this node (`entry` direct) or forwarded by the
/// node `entry` names (its certificate). The answer's shape is the forwarded channel's.
pub(crate) async fn answer(
    src: Arc<crate::http::Sources>,
    entry: Entry,
    req: Request,
) -> Result<Value, Refused> {
    check_by(&req.by)?;
    if req.proof.is_some() {
        return Err(Refused::new(
            400,
            "bad_request",
            None,
            "a sign-in proof carries no password",
        ));
    }
    match &req.op {
        Op::OidcBegin { .. } => begin(src, &entry, &req)
            .await
            .map(|url| json!({"ok": true, "authorizeUrl": url})),
        Op::OidcReturn { .. } => callback(src, &entry, &req).await,
        Op::OidcCode { .. } => code(src, &entry, &req).await,
        _ => Err(Refused::new(
            400,
            "bad_request",
            None,
            "not a sign-in proof",
        )),
    }
}

/// The node's OIDC service and its sign-in code, when it has both.
fn services(src: &crate::http::Sources) -> Result<(Arc<Auth>, Option<Arc<Oidc>>), Refused> {
    let auth = src.auth.get().cloned().ok_or_else(unavailable)?;
    let oidc = auth.oidc();
    Ok((auth, oidc))
}

/// The world this node acts on and the newest verified release: as `perform_kind` takes them.
/// Tests fix both per data directory. Blocking.
fn world_target(src: &crate::http::Sources) -> (ur::world::World, Option<ur::world::Target>) {
    #[cfg(test)]
    if let Some(fixed) = tests::fixed(src) {
        return fixed;
    }
    (ur::world_now(src), ur::target_now())
}

/// Now (Unix seconds); tests move a data directory's clock.
fn clock(src: &crate::http::Sources) -> u64 {
    #[cfg(test)]
    {
        now_s().saturating_add_signed(tests::offset(src))
    }
    #[cfg(not(test))]
    {
        let _ = src;
        now_s()
    }
}

/// REQ: API-910 (design 8.1 steps 1 and 2) — a flow begun for `req`'s operation: the provider's
/// authorization URL.
#[allow(clippy::too_many_lines)] // the begin's checks, in the order the design names them
async fn begin(
    src: Arc<crate::http::Sources>,
    entry: &Entry,
    req: &Request,
) -> Result<String, Refused> {
    let Op::OidcBegin {
        operation,
        provider,
        issuer,
        redirect_uri,
        binding_hash,
    } = &req.op
    else {
        return Err(Refused::new(400, "bad_request", None, "not a begin"));
    };
    if !matches!(
        **operation,
        Op::Start { .. } | Op::Retry { .. } | Op::Skip { .. }
    ) {
        return Err(Refused::new(
            400,
            "bad_request",
            None,
            "a sign-in proof is for a start, a Retry or a Continue",
        ));
    }
    let binding_hash = unhex(binding_hash)
        .filter(|h| h.len() == 32)
        .ok_or_else(|| Refused::new(400, "bad_request", None, "the binding's hash"))?;
    let (auth, oidc) = services(&src)?;
    let now = clock(&src);
    // The checks that read the disk: the world, the user, the plan, the forwarded bucket.
    let (s, e, r, a) = (
        Arc::clone(&src),
        entry.clone(),
        req.clone(),
        Arc::clone(&auth),
    );
    let (inner, provider_owned) = ((**operation).clone(), provider.clone());
    let epoch = off_async(move || -> Result<u64, Refused> {
        let (w, target) = world_target(&s);
        if w.emergency {
            return Err(Refused::new(
                409,
                "update_blocked",
                Some("emergency_primary"),
                "an emergency primary orders no update; promote a Git-managed node first",
            ));
        }
        if w.clustered && !w.leading {
            return Err(Refused::new(
                503,
                "primary_unreachable",
                None,
                "this node is not the primary holding its lease",
            ));
        }
        // REQ: API-910 (design 8.1 step 2) — begins count in their entry node's forwarded bucket.
        if e.forwarded {
            let locked = ur::hub(&s).proofs().begin(&e.node, &r.by, now)?;
            if locked {
                record_lock(&a, &e.node);
            }
        }
        // The user who begins must be an admin here who signs in through this provider.
        let user = a
            .state()
            .user_by_name(&r.by)
            .map_err(|_| unavailable())?;
        let refusal = match &user {
            None => Some("wrong_user"),
            Some(u) if u.oidc_provider.as_deref() != Some(provider_owned.as_str()) => {
                Some("wrong_user")
            }
            Some(u)
                if u.disabled
                    || wrendns_api::auth::Role::parse(&u.role)
                        != Some(wrendns_api::auth::Role::Admin) =>
            {
                Some("not_admin")
            }
            Some(_) => None,
        };
        if let Some(reason) = refusal {
            record_refusal(&a, &e, &r.by, &r.op, reason, false);
            return Err(failed(reason));
        }
        // A start's plan must be current (the primary checks it again when it performs).
        if let Op::Start { plan_id, .. } = &inner {
            let Some(t) = target else {
                return Err(Refused::new(
                    409,
                    "update_not_available",
                    None,
                    "no verified release index yet",
                ));
            };
            if !ur::plan::current(&ur::plan::plan(&w, &t), plan_id, w.now_ms) {
                return Err(Refused::new(
                    409,
                    "plan_stale",
                    None,
                    "the index, the members or their versions changed since the plan, or it is older than 10 minutes",
                ));
            }
        }
        Ok(w.epoch)
    })
    .await
    .map_err(|e| worker(&e))??;
    let Some(oidc) = oidc else {
        record_refusal(&auth, entry, &req.by, &req.op, "provider_unknown", false);
        return Err(failed("provider_unknown"));
    };
    let binding = UpdateBinding {
        user: req.by.clone(),
        entry: entry.node.clone(),
        operation: serde_json::to_value(&**operation)
            .map_err(|e| Refused::new(400, "bad_request", None, format!("the operation: {e}")))?,
        epoch,
        binding_hash,
        started_unix: now,
    };
    match oidc
        .begin_update(provider, issuer, redirect_uri, binding)
        .await
    {
        Ok(url) => Ok(url),
        Err(e) => {
            if let Some(reason) = e.reason() {
                record_refusal(&auth, entry, &req.by, &req.op, reason, false);
            }
            Err(flow_refusal(&e))
        }
    }
}

/// Counts a refused forwarded sign-in for `user` through `via` (as a wrong password counts), and
/// audits it; returns the refusal.
fn refuse(
    src: &crate::http::Sources,
    auth: &Auth,
    via: &Entry,
    user: &str,
    op: &Op,
    refusal: Refused,
    count: bool,
) -> Refused {
    let reason = refusal.reason.clone().unwrap_or_default();
    let locked = match (count, via.forwarded) {
        (true, true) => ur::hub(src).proofs().fail(&via.node, user, clock(src)),
        // REQ: API-910 (design 8.1, ADR-1125 point 28a) — a proof made on the primary itself
        // counts in today's sign-in lockout by user name.
        (true, false) => {
            auth.update_proof_failed(user, clock(src));
            false
        }
        _ => false,
    };
    record_refusal(auth, via, user, op, &reason, locked);
    refusal
}

/// Today's sign-in lockout as the refusal the API shows (a proof made on the primary itself).
fn locked_out(wait: u64) -> Refused {
    Refused::new(
        429,
        "too_many_attempts",
        None,
        format!("too many failed sign-ins; try again in {wait} s"),
    )
    .wait(wait)
}

/// REQ: API-910 (design 8.1, ADR-1125 points 28c and 29b) — a forwarded return held as a proof being
/// checked in its node's buckets, as a forwarded password proof is: refused while the node or its
/// key is locked, counted until its answer is known, released when dropped. A return on the primary
/// itself is not refused by the sign-in lockout: it has nothing to guess (a one-use 128-bit state,
/// the binding, a token the provider signed), and the lockout by name is one anyone can set where
/// password sign-in is on; the guessable code keeps it (`Auth::check_update_code`).
struct Hold {
    src: Arc<crate::http::Sources>,
    node: String,
    user: String,
    held: Option<crate::update_proof::Held>,
}

impl Hold {
    /// The limits for `via` and `user`: the node's forwarded buckets (none for a return on the
    /// primary itself). Blocking (none of it reads the disk, but it runs there).
    fn take(src: &Arc<crate::http::Sources>, via: &Entry, user: &str) -> Result<Self, Refused> {
        let now = clock(src);
        let held = if via.forwarded {
            Some(ur::hub(src).proofs().reserve(&via.node, user, now)?)
        } else {
            None
        };
        Ok(Self {
            src: Arc::clone(src),
            node: via.node.clone(),
            user: user.to_owned(),
            held,
        })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(h) = self.held.take() {
            ur::hub(&self.src)
                .proofs()
                .release(&self.node, &self.user, h);
        }
    }
}

/// The operation bound to a flow, as the rollout encodes it (only a start, Retry or Continue).
fn bound_op(b: &UpdateBinding) -> Result<Op, Refused> {
    match serde_json::from_value::<Op>(b.operation.clone()) {
        Ok(op @ (Op::Start { .. } | Op::Retry { .. } | Op::Skip { .. })) => Ok(op),
        _ => Err(failed("flow_expired")),
    }
}

/// `op` and `node` of an operation, for the return address.
fn op_words(op: &Op) -> (String, Option<String>) {
    match op {
        Op::Retry { node } | Op::Skip { node } => (op.name().to_owned(), Some(node.clone())),
        _ => (op.name().to_owned(), None),
    }
}

/// A primary that changed since the flow began, or a node that is not the primary now, holds no
/// flow it can use (memory only): `flow_expired`. Blocking.
fn still_primary(
    src: &crate::http::Sources,
    epoch: u64,
) -> Result<(ur::world::World, Option<ur::world::Target>), Refused> {
    let (w, t) = world_target(src);
    if (w.clustered && !w.leading) || w.emergency || w.epoch != epoch {
        return Err(failed("flow_expired"));
    }
    Ok((w, t))
}

/// Performs `op` for `by` on a proof this module checked (`kind`: `oidc` or `oidc_totp`), with the
/// entry node that began the flow. Blocking.
#[allow(clippy::too_many_arguments)] // the world, the target, and what the flow bound
fn perform_checked(
    src: &crate::http::Sources,
    w: &ur::world::World,
    t: Option<&ur::world::Target>,
    flow_entry: &str,
    op: Op,
    by: &str,
    kind: &str,
    subject: &str,
) -> Result<Value, Refused> {
    /// The proof was checked by `update_oidc` itself: the kind it built.
    fn checked(_: &crate::http::Sources, _: &Entry, req: &Request) -> Result<String, Refused> {
        req.proof
            .as_ref()
            .filter(|p| matches!(p.kind.as_str(), "oidc" | "oidc_totp"))
            .map(|p| p.kind.clone())
            .ok_or_else(|| failed("flow_expired"))
    }
    let entry = Entry {
        node: flow_entry.to_owned(),
        forwarded: flow_entry != w.me,
    };
    let (word, node) = op_words(&op);
    let req = Request {
        op,
        by: by.to_owned(),
        proof: Some(Proof {
            kind: kind.to_owned(),
            subject: subject.to_owned(),
            ..Proof::default()
        }),
    };
    let (r, proof) = perform_kind(&ur::hub(src), src, w, t, &entry, &req, checked)?;
    Ok(json!({
        "ok": true,
        "rollout": r.id,
        "state": r.state,
        "view": crate::update_api::rollout_info(&r),
        "proof": proof,
        "primary": w.me,
        "op": word,
        "node": node,
        "by": by,
    }))
}

/// REQ: API-910 (design 8.1 steps 3 to 5) — the provider's return, from the node `via` names
/// (forwarded) or this node's own callback (direct).
async fn callback(
    src: Arc<crate::http::Sources>,
    via: &Entry,
    req: &Request,
) -> Result<Value, Refused> {
    let Op::OidcReturn {
        provider,
        state,
        code,
        binding,
    } = &req.op
    else {
        return Err(Refused::new(400, "bad_request", None, "not a return"));
    };
    let (auth, oidc) = services(&src)?;
    // Taken once, before anything else: a state is never tried twice.
    let pending = oidc
        .as_ref()
        .and_then(|o| o.take_update(state.expose(), clock(&src)));
    // REQ: API-910 (ADR-1125 point 27e) — a state no flow has is refused without an audit row or a
    // count: the callback needs no sign-in, so anyone can send one (to any node), and counting it
    // would let them lock an entry node's forwarded proofs or fill the audit log; a state can't be
    // guessed (128 random bits), so nothing is learned by trying.
    let (Some(oidc), Some(pending)) = (oidc, pending) else {
        tracing::debug!(entry = %via.node, "update proof return with no flow");
        return Err(failed("flow_expired"));
    };
    let user = pending.binding.user.clone();
    let epoch = pending.binding.epoch;
    let flow_entry = pending.binding.entry.clone();
    let (s, a, v, op, u) = (
        Arc::clone(&src),
        Arc::clone(&auth),
        via.clone(),
        req.op.clone(),
        user.clone(),
    );
    let hold = off_async(move || -> Result<Hold, Refused> {
        // REQ: API-910 (design 8.1, ADR-1125 point 28c) — a forwarded return is a forwarded proof:
        // refused while its node or its key is locked, and held as being checked until counted.
        // The flow is spent: the refusal is audited (`locked`, not counted, ADR-1125 point 29c).
        let hold = Hold::take(&s, &v, &u)
            .inspect_err(|_| record_refusal(&a, &v, &u, &op, "locked", false))?;
        // REQ: API-910 (design 8.1 step 3, ADR-1125 points 28d and 29b) — the provider returns to
        // the entry node's own callback (the flow's redirect URI): a return through any other node
        // is `binding_mismatch`, counted against the node it came through; a return on the
        // primary's own callback of a flow begun through another node counts against that node
        // (which got the state back from the begin), never in the user's sign-in lockout, so a
        // compromised entry node cannot lock an admin out of the primary with it.
        if v.node != flow_entry {
            let blame = if v.forwarded {
                v.clone()
            } else {
                Entry::forwarded(&flow_entry)
            };
            return Err(refuse(
                &s,
                &a,
                &blame,
                &u,
                &op,
                failed("binding_mismatch"),
                true,
            ));
        }
        if let Err(r) = still_primary(&s, epoch) {
            return Err(refuse(&s, &a, &v, &u, &op, r, false));
        }
        Ok(hold)
    })
    .await
    .map_err(|e| worker(&e))??;
    let signed = oidc
        .complete_update(
            pending,
            provider,
            code.expose(),
            binding.expose(),
            clock(&src),
        )
        .await;
    let (s, a, v, op) = (
        Arc::clone(&src),
        Arc::clone(&auth),
        via.clone(),
        req.op.clone(),
    );
    off_async(move || {
        let answer = match signed {
            Err(e) => {
                let count = !matches!(e, UpdateFlowError::Unreachable(_) | UpdateFlowError::Busy);
                let r = flow_refusal(&e);
                if r.code == "reauth_failed" {
                    Err(refuse(&s, &a, &v, &user, &op, r, count))
                } else {
                    Err(r)
                }
            }
            Ok(sign) => signed_in(&s, &a, &oidc, &v, &op, &sign),
        };
        // The answer is counted: the return is no longer being checked.
        drop(hold);
        answer
    })
    .await
    .map_err(|e| worker(&e))?
}

/// A verified sign-in: who, when, then the operation or a code wait. Blocking.
fn signed_in(
    src: &crate::http::Sources,
    auth: &Auth,
    oidc: &Oidc,
    via: &Entry,
    op: &Op,
    sign: &UpdateSignIn,
) -> Result<Value, Refused> {
    let b = &sign.binding;
    let refuse_with = |reason: &str| Err(refuse(src, auth, via, &b.user, op, failed(reason), true));
    match auth.update_oidc_user(oidc, &sign.provider, &sign.identity, &b.user) {
        Ok(_) => {}
        Err(UpdateUserRefusal::Unavailable) => return Err(unavailable()),
        Err(UpdateUserRefusal::WrongUser) => return refuse_with("wrong_user"),
        Err(UpdateUserRefusal::NotAdmin) => return refuse_with("not_admin"),
        Err(UpdateUserRefusal::ProviderUnknown) => return refuse_with("provider_unknown"),
    }
    let now = clock(src);
    let bound = bound_op(b)?;
    let (w, t) = still_primary(src, b.epoch)?;
    match sign.auth_time {
        Some(at) if fresh_sign_in(at, now, b.started_unix) => {
            if via.forwarded {
                ur::hub(src).proofs().succeed(&via.node, &b.user);
            }
            perform_checked(
                src,
                &w,
                t.as_ref(),
                &b.entry,
                bound,
                &b.user,
                "oidc",
                &sign.identity.subject,
            )
        }
        Some(_) => refuse_with("stale_sign_in"),
        // REQ: API-910 (design 8.1 step 5) — no sign-in time: a code from an authenticator stored
        // at least 24 hours ago, else `local_factor_required`.
        None => match auth.update_code_ready(&b.user, now) {
            Ok(_) => {
                let (word, node) = op_words(&bound);
                let handle = oidc
                    .park_code(
                        b.clone(),
                        &via.node,
                        &sign.provider,
                        &sign.identity.subject,
                        now,
                    )
                    .ok_or_else(|| {
                        Refused::new(
                            503,
                            "unavailable",
                            None,
                            "too many proofs are waiting on the primary; try again shortly",
                        )
                    })?;
                Ok(json!({"ok": true, "codeWait": handle, "op": word, "node": node}))
            }
            Err(CodeRefusal::LocalFactorRequired) => {
                record_refusal(auth, via, &b.user, op, "local_factor_required", false);
                Err(local_factor())
            }
            Err(CodeRefusal::NotAdmin) => refuse_with("not_admin"),
            Err(CodeRefusal::WrongCode) => refuse_with("wrong_code"),
            Err(CodeRefusal::Locked(wait)) => {
                record_refusal(auth, via, &b.user, op, "locked", false);
                Err(locked_out(wait))
            }
            Err(CodeRefusal::Unavailable) => Err(unavailable()),
        },
    }
}

fn local_factor() -> Refused {
    Refused::new(
        403,
        "local_factor_required",
        None,
        "your identity provider does not say when you signed in; add an authenticator to your WrenDNS account to update from here (one counts for this 24 hours after it is added)",
    )
}

/// REQ: API-910 (design 8.1 step 5) — the authenticator code for a code wait, from the session's
/// user, through the node the return came through, with the same binding.
#[allow(clippy::too_many_lines)] // the code's checks, in the order the design names them
async fn code(
    src: Arc<crate::http::Sources>,
    via: &Entry,
    req: &Request,
) -> Result<Value, Refused> {
    let Op::OidcCode {
        handle,
        totp,
        binding,
    } = &req.op
    else {
        return Err(Refused::new(400, "bad_request", None, "not a code"));
    };
    let (auth, oidc) = services(&src)?;
    // Taken once, whatever follows.
    let wait = oidc
        .as_ref()
        .and_then(|o| o.take_code(handle.expose(), clock(&src)));
    let (s, v, r, totp, binding) = (
        Arc::clone(&src),
        via.clone(),
        req.clone(),
        totp.clone(),
        binding.clone(),
    );
    off_async(move || {
        let refuse_as = |reason: &str, count: bool| {
            Err(refuse(&s, &auth, &v, &r.by, &r.op, failed(reason), count))
        };
        let Some(wait) = wait else {
            return refuse_as("flow_expired", true);
        };
        let b = &wait.binding;
        let same_binding = !binding.expose().is_empty()
            && wrendns_api::auth::crypto::ct_eq(
                &wrendns_api::auth::crypto::secret_hash(binding.expose()),
                &b.binding_hash,
            );
        if wait.via != v.node || !same_binding {
            return refuse_as("binding_mismatch", true);
        }
        if b.user.to_lowercase() != r.by.to_lowercase() {
            return refuse_as("wrong_user", true);
        }
        let bound = bound_op(b)?;
        let (w, t) = still_primary(&s, b.epoch)
            .map_err(|e| refuse(&s, &auth, &v, &r.by, &r.op, e, false))?;
        let now = clock(&s);
        // As for a password proof: the limits and the attempt in one lock section first.
        // The code wait is spent: a refusal because of a lock is audited (`locked`, not counted,
        // ADR-1125 point 29c).
        let held = if v.forwarded {
            let reserved = ur::hub(&s).proofs().reserve(&v.node, &b.user, now);
            Some(reserved.inspect_err(|_| {
                record_refusal(&auth, &v, &b.user, &r.op, "locked", false);
            })?)
        } else {
            None
        };
        // REQ: API-910 (design 8.1, ADR-1125 point 28a) — a code entered on the primary itself
        // counts in today's sign-in lockout (and is refused while it holds).
        let checked = auth.check_update_code(&b.user, totp.expose(), !v.forwarded, now);
        let counted = matches!(checked, Err(CodeRefusal::WrongCode | CodeRefusal::NotAdmin));
        let locked = {
            let hub = ur::hub(&s);
            let mut buckets = hub.proofs();
            if let Some(h) = held {
                buckets.release(&v.node, &b.user, h);
            }
            match (&checked, v.forwarded) {
                (Ok(_), true) => {
                    buckets.succeed(&v.node, &b.user);
                    false
                }
                (Err(_), true) if counted => buckets.fail(&v.node, &b.user, now),
                _ => false,
            }
        };
        match checked {
            Ok(kind) => perform_checked(
                &s,
                &w,
                t.as_ref(),
                &b.entry,
                bound,
                &b.user,
                kind,
                &wait.subject,
            ),
            Err(CodeRefusal::LocalFactorRequired) => {
                record_refusal(&auth, &v, &b.user, &r.op, "local_factor_required", false);
                Err(local_factor())
            }
            Err(CodeRefusal::Unavailable) => Err(unavailable()),
            Err(CodeRefusal::Locked(wait)) => {
                record_refusal(&auth, &v, &b.user, &r.op, "locked", false);
                Err(locked_out(wait))
            }
            Err(CodeRefusal::WrongCode) => {
                record_refusal(&auth, &v, &b.user, &r.op, "wrong_code", locked);
                Err(failed("wrong_code"))
            }
            Err(CodeRefusal::NotAdmin) => {
                record_refusal(&auth, &v, &b.user, &r.op, "not_admin", locked);
                Err(failed("not_admin"))
            }
        }
    })
    .await
    .map_err(|e| worker(&e))?
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(s.get(k..k + 2)?, 16).ok())
        .collect()
}
