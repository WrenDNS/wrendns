// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (T36.10d, ADR-1232) - the state of the certificates and the admin's "renew now", on the node
//! that orders. The API has checked that the caller is an admin and not an agent. Nothing here ever
//! answers with a key.

use std::sync::Arc;

use serde_json::Value;
use wrendns_api::model::{CertificateCountCleared, CertificateRenewal, CertificateState};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::{CertificateAction, CertificateOp};
use wrendns_cluster::gate::Feature;
use wrendns_config::certificate::COMPANIONS;

use super::{Worker, ca, due, issuer, lock, store, unix_now, worker};
use crate::http::Sources;

/// Runs one action on this node (the primary, or a standalone node).
pub(crate) async fn run(src: &Arc<Sources>, op: &CertificateOp) -> Result<Value, Problem> {
    if let CertificateAction::Revoke { name, dry_run } = &op.action {
        let done =
            crate::name_grants::certificate_ops::revoke(src, name, *dry_run, &actor(op)).await?;
        return serde_json::to_value(done).map_err(|e| Problem::internal(e.to_string()));
    }
    run_on(worker(), src, op, unix_now())
}

pub(super) fn run_on(
    w: &Worker,
    src: &Arc<Sources>,
    op: &CertificateOp,
    now: i64,
) -> Result<Value, Problem> {
    let v = match &op.action {
        CertificateAction::Status => {
            let mut list = super::settings::list(src);
            for e in &mut list.items {
                e.state = state(w, src, &e.name, now);
            }
            if list.companions.is_some() {
                list.companions = crate::name_grants::certificate::listed(src, now)
                    .map_err(Problem::internal)
                    .map(Some)?;
            }
            serde_json::to_value(list)
        }
        CertificateAction::Renew { name, dry_run } => {
            serde_json::to_value(renew(w, src, op, name, *dry_run, now)?)
        }
        CertificateAction::ClearCount { name, dry_run } => {
            serde_json::to_value(clear_count(w, src, op, name, *dry_run)?)
        }
        CertificateAction::Revoke { .. } => {
            return Err(Problem::internal("a revocation has a way of its own"));
        }
    };
    v.map_err(|e| Problem::internal(e.to_string()))
}

/// REQ: API-918 - the entry `_companions` orders nothing itself, so it is only `on` or `off`. A member
/// whose build doesn't know it is the reason.
fn companions_state(src: &Sources) -> Option<CertificateState> {
    let held = crate::upgrade_gate::HOLD
        .held_features()
        .contains(&Feature::CompanionCertificates);
    let cfg = if held {
        src.unheld.load_full()?
    } else {
        src.config.load_full()
    };
    let e = wrendns_config::certificate::companions(&cfg)?;
    let reason = if held {
        crate::upgrade_gate::HOLD.reason(src.cluster.as_deref())
    } else {
        crate::upgrade_gate::judge(src.cluster.as_deref(), Feature::CompanionCertificates)
            .err()
            .map(|r| r.to_string())
    };
    Some(CertificateState {
        state: if e.enabled && !held { "on" } else { "off" }.to_owned(),
        reason,
        waits: super::restored::asks(src).filter(|_| e.enabled && super::issuer(src).is_ok()),
        not_before: None,
        not_after: None,
        renew_at: None,
        next_try: None,
        count_unreadable: super::orders::unreadable(src, e.name.as_str()),
    })
}

fn state(w: &Worker, src: &Sources, name: &str, now: i64) -> Option<CertificateState> {
    if name == COMPANIONS {
        return companions_state(src);
    }
    let cfg = src.config.load();
    let e = cfg.certificate.iter().find(|e| e.name.as_str() == name)?;
    let have = store::stored_chain(src, name).and_then(|c| store::facts(&c, &ca(e).roots, now));
    let t = w.track(src, e);
    let running = lock(&w.running).as_deref() == Some(name);
    let word = match &have {
        _ if running => "ordering",
        _ if !e.enabled => "off",
        Some(f) if now >= f.not_after => "ended",
        _ if t.error.is_some() => "failed",
        None => "waiting",
        Some(f) if f.trusted => "valid",
        Some(_) => "test",
    };
    Some(CertificateState {
        state: word.to_owned(),
        reason: t.error.clone(),
        waits: super::restored::asks(src)
            .or_else(|| super::keeps_trusted(e, have.as_ref()))
            .filter(|_| e.enabled && super::issuer(src).is_ok()),
        not_before: have.as_ref().map(|f| f.not_before),
        not_after: have.as_ref().map(|f| f.not_after),
        renew_at: have.as_ref().filter(|_| t.of > 0).map(|_| t.renew_at),
        next_try: (t.next_try > now).then_some(t.next_try),
        count_unreadable: super::orders::unreadable(src, name),
    })
}

fn renew(
    w: &Worker,
    src: &Arc<Sources>,
    op: &CertificateOp,
    name: &str,
    dry_run: bool,
    now: i64,
) -> Result<CertificateRenewal, Problem> {
    let cfg = src.config.load_full();
    let e = cfg
        .certificate
        .iter()
        .find(|e| e.name.as_str() == name)
        .ok_or_else(|| Problem::not_found(format!("there is no certificate `{name}`")))?;
    let conflict = |why: String| Problem::new(Code::Conflict, why);
    // REQ: API-918 - it has no names of its own to order.
    if e.is_companions() {
        return Err(conflict(format!(
            "the entry `{name}` orders for each approved companion, not for itself"
        ))
        .hint("Choose *Order now* on the companion's page."));
    }
    if !e.enabled {
        return Err(conflict(format!("the certificate `{name}` is off")).hint("Turn it on first."));
    }
    issuer(src).map_err(conflict)?;
    let names = e.order_names();
    if names.is_empty() {
        return Err(conflict(format!(
            "nobody confirmed the names of the certificate `{name}` yet"
        ))
        .hint("Confirm them on the Locations page, under Certificates, or set `names` in the file that has the entry."));
    }
    let t = w.track(src, e);
    super::orders::may(src, e, now).map_err(conflict)?;
    store::room(src, name).map_err(conflict)?;
    if let Some(c) = e.challenge(&cfg, "x")
        && cfg
            .dns_provider
            .iter()
            .any(|p| p.name.as_str() == c.provider && p.dry_run)
    {
        return Err(conflict(format!(
            "the DNS provider `{}` is in dry run, so the proof would not be written",
            c.provider
        ))
        .hint("Test the provider first (Settings, DNS providers)."));
    }

    let have = store::stored_chain(src, name).and_then(|c| store::facts(&c, &ca(e).roots, now));
    if let Some(why) = super::keeps_trusted(e, have.as_ref()) {
        return Err(conflict(why));
    }
    let running = lock(&w.running).as_deref() == Some(name);
    record(
        src,
        op,
        "certificate.renew",
        name,
        &serde_json::json!({ "dry_run": dry_run, "names": names, "staging": e.staging }),
    );
    if !dry_run {
        // After a restore this is the admin's yes, for every entry.
        super::restored::confirm(src)
            .map_err(|e| Problem::internal(format!("the note of the restore stays: {e}")))?;
    }
    if !dry_run && !running {
        lock(&w.asked).insert(name.to_owned());
        w.wake.notify_one();
    }
    Ok(CertificateRenewal {
        dry_run,
        started: !dry_run,
        staging: e.staging,
        due: due(e, &names, have.as_ref(), &t, now).map(str::to_owned),
        names,
    })
}

/// The admin who asked, for the audit log.
fn actor(op: &CertificateOp) -> wrendns_api::auth::Actor {
    wrendns_api::auth::Actor {
        name: op.by.clone(),
        kind: if op.by.contains(" via ") {
            "cluster"
        } else {
            "session"
        },
        remote: op.remote.clone(),
        reason: op.reason.clone(),
        relay: None,
    }
}

/// Writes the audit entry of an admin's action.
fn record(src: &Sources, op: &CertificateOp, what: &str, name: &str, detail: &Value) {
    if let Some(a) = src.auth.get() {
        a.record(&actor(op), what, name, detail);
    }
}

/// An admin's word that a count that can't be read is dropped.
fn clear_count(
    w: &Worker,
    src: &Arc<Sources>,
    op: &CertificateOp,
    name: &str,
    dry_run: bool,
) -> Result<CertificateCountCleared, Problem> {
    let cfg = src.config.load_full();
    let e = cfg
        .certificate
        .iter()
        .find(|e| e.name.as_str() == name)
        .ok_or_else(|| Problem::not_found(format!("there is no certificate `{name}`")))?;
    let conflict = |why: String| Problem::new(Code::Conflict, why);
    issuer(src).map_err(conflict)?;
    if !super::orders::unreadable(src, name) {
        return Err(conflict(
            "the count of the orders can be read, and the weekly limit stands".to_owned(),
        ));
    }
    record(
        src,
        op,
        "certificate.count_clear",
        name,
        &serde_json::json!({ "dry_run": dry_run }),
    );
    if !dry_run {
        super::orders::clear_unreadable(src, name).map_err(conflict)?;
        // The error on the card was about the count.
        let mut t = w.track(src, e);
        if t.error.take().is_some() {
            w.keep(src, name, t);
        }
    }
    Ok(CertificateCountCleared {
        dry_run,
        cleared: !dry_run,
    })
}
