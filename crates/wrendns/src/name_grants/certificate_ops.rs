// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLU-003 (design `companion-certificates`, sections 2, 5, 6 and 10) - what a companion and an
//! administrator do about a companion's certificate, on the node that decides. The orders themselves are the
//! certificate worker's (`crate::acme::companions`): nothing here talks to the authority or to a DNS
//! provider.

use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use wrendns_api::auth::Actor;
use wrendns_api::model::CertificateRevocation;
use wrendns_api::name_grants::model::{
    AdminCaller, AdminReply, CompanionReply, NameGrantCertificateAction,
    NameGrantCertificateRequest, SignedCall,
};
use wrendns_api::problem::{Code, Problem};

use super::calls::{Admitted, admit, on_hold, save};
use super::certificate::{self, Certificate, Place, REVOKED, Request, View};
use super::rules::Tables;
use super::store::{Heard, Row};
use super::{Change, admin, auth_of, commit, companion_actor, issued, on_state, reads, separate};
use crate::acme::csr;
use crate::http::Sources;

fn unix_now() -> i64 {
    i64::try_from(wrendns_verdict::unix_now()).unwrap_or(i64::MAX)
}

// ---- the companion's calls

/// Checks a call as the reads do, and keeps what it changed. The caller holds the grants' turn.
async fn admitted(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    method: &str,
    source: IpAddr,
) -> Result<Row, Problem> {
    let path = format!("/api/v1/name-grants/{id}/certificate");
    let Admitted {
        row,
        dirty,
        changed,
    } = admit(src, id, call, (method, &path), source).await?;
    if dirty {
        save(src, id, row.clone(), Vec::new()).await?;
    }
    separate::only_the_pair(changed.as_ref())?;
    if row.on_hold {
        return Err(on_hold());
    }
    reads::registered(&row, source)?;
    Ok(row)
}

fn not_granted(c: Option<&Certificate>) -> Problem {
    let p = Problem::new(
        Code::NameCertificateNotGranted,
        "this companion may not have a certificate from WrenDNS",
    );
    if c.is_some_and(Certificate::is_revoked) {
        p.reason(REVOKED)
            .hint("The certificate was revoked: stop using its key.")
    } else {
        p.hint("Go on with the certificate that you have. An administrator can allow it in Settings, Companions.")
    }
}

/// The object of a grant that has the right.
fn right(r: &Row) -> Result<Certificate, Problem> {
    (r.certificate.clone().filter(|c| c.allowed)).ok_or_else(|| not_granted(r.certificate.as_ref()))
}

async fn reply(
    src: &Arc<Sources>,
    id: &str,
    r: &Row,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let told = certificate::tell(src, id, r, Place::of(r, source)).await?;
    Ok(CompanionReply::Certificate(Box::new(told)))
}

fn bad_csr(reason: &str, text: impl Into<String>) -> Problem {
    Problem::invalid(text).field("csr").reason(reason)
}

fn may_change(src: &Sources, id: &str) -> Result<(), Problem> {
    let now = wrendns_verdict::unix_now();
    src.name_grants
        .live(id, Heard::default, |l| l.may_change(now))
}

/// REQ: API-918 (section 2) - the companion's request. The same key again changes nothing.
pub(super) async fn put(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let mut row = admitted(src, id, call, "PUT", source).await?;
    let ask: NameGrantCertificateRequest =
        serde_json::from_str(&call.body).map_err(|e| Problem::invalid(format!("the body: {e}")))?;
    if ask.port == 0 {
        return Err(Problem::invalid("`port`: the port where it serves HTTPS").field("port"));
    }
    let mut c = match right(&row) {
        Ok(c) => c,
        Err(p) => {
            // The page then offers the right: "This companion can use a certificate".
            let known = row.certificate.as_ref().map_or(0, |c| c.asked);
            if known != ask.port && may_change(src, id).is_ok() {
                row.certificate.get_or_insert_default().asked = ask.port;
                save(src, id, row, Vec::new()).await?;
            }
            return Err(p);
        }
    };
    let refused = |r: csr::Refusal| bad_csr(r.reason(), r.text(&c.name));
    let der = URL_SAFE_NO_PAD
        .decode(&ask.csr)
        .map_err(|_| refused(csr::Refusal::Form))?;
    let key = csr::check(&der, &c.name).map_err(refused)?.key();
    let name = c.name.clone();
    let kept = on_state(&auth_of(src)?, move |s| {
        issued::of(s, &name).map_err(Problem::internal)
    })
    .await?;
    if kept.revoked(&key) {
        return Err(bad_csr(
            "csr_key_revoked",
            "a certificate with this key was revoked: make a new key",
        ));
    }
    if c.refused.as_deref() == Some(key.as_str()) {
        return Err(bad_csr(
            "csr_key_refused",
            "an administrator refused this key: send another one only when the companion's administrator asks for it",
        ));
    }
    let is = |r: &Option<Request>| r.as_ref().is_some_and(|r| r.key == key);
    if is(&c.csr) || is(&c.waiting) {
        if c.asked != ask.port {
            may_change(src, id)?;
            c.asked = ask.port;
            row.certificate = Some(c);
            save(src, id, row.clone(), Vec::new()).await?;
        }
        return reply(src, id, &row, source).await;
    }
    may_change(src, id)?;
    let place = Place::of(&row, source);
    let new = Request {
        der: ask.csr,
        key: key.clone(),
        place,
        at: unix_now(),
    };
    c.asked = ask.port;
    // REQ: API-918 (section 5) - a key that got a certificate before is the companion's: nothing is asked.
    let waits = if kept.has_for(id, &key) {
        None
    } else {
        certificate::unsettled(&row, &c, place, &Tables::of(src))
    };
    if waits.is_some() {
        // `ended` stays: nothing is in use yet, and the companion may be another caller than this one.
        c.waiting = Some(new);
    } else {
        // What waited from the same place is out of date by now.
        c.waiting.take_if(|w| w.place == place);
        c.accept(new);
    }
    row.certificate = Some(c);
    save(src, id, row.clone(), Vec::new()).await?;
    auth_of(src)?.record(
        &companion_actor(id, source),
        "name_grant.certificate_request",
        id,
        &json!({ "key": key, "address": place, "waits": waits }),
    );
    crate::acme::worker().wake();
    reply(src, id, &row, source).await
}

/// REQ: API-918 (section 2) - where the certificate stands, with its chain.
pub(super) async fn get(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let mut row = admitted(src, id, call, "GET", source).await?;
    let mut c = right(&row)?;
    // Once for each chain: from then on the companion has it. An earlier key's certificate goes only after a
    // call from a confirmed place: a thief with the approval key could end the companion's own otherwise.
    if c.chain.is_some() {
        let before = c.clone();
        let now = unix_now();
        c.fetched.get_or_insert(now);
        if c.fetched_confirmed.is_none()
            && c.is_confirmed(Place::of(&row, source), &Tables::of(src))
        {
            c.fetched_confirmed = Some(now);
        }
        if c != before {
            row.certificate = Some(c);
            save(src, id, row.clone(), Vec::new()).await?;
        }
    }
    reply(src, id, &row, source).await
}

/// REQ: API-918 (sections 2 and 6) - the companion doesn't want it any more. The right stays.
pub(super) async fn drop_it(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let mut row = admitted(src, id, call, "DELETE", source).await?;
    let mut c = right(&row)?;
    if !c.is_confirmed(Place::of(&row, source), &Tables::of(src)) {
        return Err(Problem::new(
            Code::AddressRefused,
            "nobody confirmed the address of this call for the certificate",
        )
        .reason("not_confirmed")
        .hint("An administrator can turn the certificate off in Settings, Companions."));
    }
    let key = (c.csr.as_ref().or(c.waiting.as_ref())).map(|r| r.key.clone());
    if key.is_none() && c.chain.is_none() {
        return reply(src, id, &row, source).await;
    }
    may_change(src, id)?;
    c.drop_all();
    row.certificate = Some(c);
    save(src, id, row.clone(), Vec::new()).await?;
    auth_of(src)?.record(
        &companion_actor(id, source),
        "name_grant.certificate_dropped",
        id,
        &json!({ "key": key }),
    );
    reply(src, id, &row, source).await
}

// ---- the administrator's

fn conflict(why: impl Into<String>) -> Problem {
    Problem::new(Code::Conflict, why)
}

/// REQ: API-918 (section 1) - gives or takes the right with a change of the grant (`certificate.allowed`). `true`
/// when it changed something.
pub(super) fn allow(src: &Sources, id: &str, r: &mut Row, allowed: bool) -> Result<bool, Problem> {
    let had = r.certificate.as_ref().is_some_and(|c| c.allowed);
    if had == allowed {
        return Ok(false);
    }
    if !allowed {
        r.certificate = r.certificate.as_ref().map(Certificate::taken);
        return Ok(true);
    }
    let Some(port) = r.certificate.as_ref().map(|c| c.asked) else {
        return Err(
            conflict("this companion hasn't said that it can use a certificate")
                .hint("Upgrade the companion: it then asks by itself."),
        );
    };
    if r.on_hold {
        return Err(conflict(
            "confirm the companion first: it came back with a backup",
        ));
    }
    if !r.findings.is_empty() {
        return Err(conflict(
            "something was found about this companion that nobody has looked at yet",
        )
        .reason("findings")
        .hint("Look at it first, and send `seen: true` with the change."));
    }
    let name = certificate::name_now(&src.config.load(), id, r);
    let name = certificate::takeable(&certificate::offer(src, name, port))?;
    let places = certificate::places(r);
    certificate::give(r, &name, port, &places, &Tables::of(src));
    Ok(true)
}

/// The audit entry of a right that was given or taken.
pub(super) fn record_right(src: &Sources, by: &Actor, id: &str, r: &Row) -> Result<(), Problem> {
    let c = r.certificate.as_ref();
    let given = c.is_some_and(|c| c.allowed);
    auth_of(src)?.record(
        by,
        "name_grant.certificate",
        id,
        &json!({
            "allowed": given,
            "name": c.filter(|_| given).map(|c| &c.name),
        }),
    );
    Ok(())
}

/// The certificate in what `c` waits for is the one that the administrator saw.
fn seen_key(c: &Certificate, key: &str) -> Result<Request, Problem> {
    (c.waiting.clone().filter(|w| w.key == key)).ok_or_else(|| {
        conflict("this key doesn't wait any more: look at the companion again").reason("key")
    })
}

/// REQ: API-918 (section 10) - *Order now*, *Allow* and *Refuse* a key, and *Order for the new name*.
pub(super) async fn act(
    src: &Arc<Sources>,
    id: String,
    action: NameGrantCertificateAction,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let mut row = admin::row_of(src, &id).await?;
    if row.on_hold {
        return Err(conflict(
            "confirm the companion first: it came back with a backup",
        ));
    }
    let Some(mut c) = row.certificate.clone().filter(|c| c.allowed) else {
        return Err(
            conflict("this companion may not have a certificate").hint("Give it the right first.")
        );
    };
    let (what, detail) = match action {
        NameGrantCertificateAction::Order => {
            let (node, named, r) = (Arc::clone(src), id.clone(), row.clone());
            on_state(&auth_of(src)?, move |_| order_now(&node, &named, &r, &c)).await?;
            let name = row.certificate.as_ref().map(|c| &c.name);
            let detail = json!({ "action": "order", "name": name });
            auth_of(src)?.record(&by.actor, "name_grant.certificate", &id, &detail);
            return admin::shown(src, &id).await;
        }
        NameGrantCertificateAction::AllowKey { key } => {
            let mut new = seen_key(&c, &key)?;
            if !row.findings.is_empty() {
                return Err(conflict(
                    "something was found about this companion that nobody has looked at yet",
                )
                .reason("findings")
                .hint("Look at it first, then allow the key."));
            }
            let places = certificate::places(&row);
            let Some(first) = places.first() else {
                return Err(conflict(
                    "the companion's names aren't answered now, so nothing would be ordered",
                ));
            };
            // The administrator's word is for this key, also when the companion has moved since.
            if !places.contains(&new.place) {
                new.place = *first;
            }
            c.confirm_places_of(&row, &Tables::of(src));
            c.waiting = None;
            (c.refused, c.refused_from) = (None, None);
            c.accept(new);
            (
                "name_grant.certificate_key",
                json!({ "key": key, "allowed": true }),
            )
        }
        NameGrantCertificateAction::RefuseKey { key } => {
            let from = seen_key(&c, &key)?.place;
            c.waiting = None;
            c.refused = Some(key.clone());
            c.refused_from = Some(from);
            (
                "name_grant.certificate_key",
                json!({ "key": key, "allowed": false }),
            )
        }
        NameGrantCertificateAction::ConfirmName { name } => {
            let now = certificate::name_now(&src.config.load(), &id, &row);
            if now.as_ref() != Some(&name) || name == c.name {
                return Err(conflict(
                    "this isn't the companion's new name: look at the companion again",
                )
                .reason("name"));
            }
            let name = certificate::takeable(&certificate::offer(src, now, c.asked))?;
            let from = std::mem::replace(&mut c.name, name);
            c.drop_all();
            (
                "name_grant.certificate_name",
                json!({ "from": from, "to": c.name }),
            )
        }
    };
    row.certificate = Some(c);
    admin::put_row(src, &id, row, &by.actor.name).await?;
    auth_of(src)?.record(&by.actor, what, &id, &detail);
    crate::acme::worker().wake();
    admin::shown(src, &id).await
}

/// *Order now*: skips the wait after a failure, not the limits. It only sets a mark for the worker, so a trial
/// write never takes the place of a proof that is in use.
fn order_now(src: &Sources, id: &str, r: &Row, c: &Certificate) -> Result<(), Problem> {
    let memory = &src.name_grants.certificates;
    // It is being ordered: the answer says so, and nothing more is started.
    if memory.runs(&c.name) {
        return Ok(());
    }
    if c.csr.is_none() && c.waiting.is_none() {
        return Err(conflict("the companion hasn't sent its request yet")
            .hint("It does so within 10 minutes when it is on."));
    }
    let view = View::of(src);
    if let Some(s) = view.halted(id, r, c)
        && s.reason != Some("restored")
    {
        return Err(conflict(s.detail.unwrap_or_default()).reason(s.reason.unwrap_or_default()));
    }
    crate::acme::issuer(src).map_err(conflict)?;
    (view.may_order(&c.name, unix_now())).map_err(|e| conflict(e).reason("limit"))?;
    // After a restore this is the administrator's yes, for every certificate.
    confirm_restored(src)?;
    memory.ask(&c.name);
    crate::acme::worker().wake();
    Ok(())
}

fn confirm_restored(src: &Sources) -> Result<(), Problem> {
    crate::acme::restored::confirm(src)
        .map_err(|e| Problem::internal(format!("the note of the restore stays: {e}")))
}

/// REQ: API-918 (section 6) - marks every certificate that was issued for `name` as one with a stolen key, also when
/// the companion was removed since. The worker asks the authority, at once and until it has accepted.
pub(crate) async fn revoke(
    src: &Arc<Sources>,
    name: &str,
    dry_run: bool,
    by: &Actor,
) -> Result<CertificateRevocation, Problem> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    crate::acme::issuer(src).map_err(conflict)?;
    let _turn = src.name_grants.turn.lock().await;
    let auth = auth_of(src)?;
    let now = unix_now();
    let wanted = name.clone();
    let (kept, held) = on_state(&auth, move |s| {
        let kept = issued::of(s, &wanted).map_err(Problem::internal)?;
        Ok((kept, super::stored(s)?))
    })
    .await?;
    let valid = kept.valid(now).count();
    if valid == 0 && kept.sent.is_empty() {
        return Err(Problem::not_found(format!(
            "no certificate for `{name}` is valid that WrenDNS ordered for a companion"
        )));
    }
    let answer = CertificateRevocation {
        dry_run,
        name: name.clone(),
        certificates: u32::try_from(valid).unwrap_or(u32::MAX),
    };
    if dry_run {
        return Ok(answer);
    }
    confirm_restored(src)?;
    let cfg = src.config.load_full();
    let puts: Vec<(String, Row)> = (held.into_iter())
        .filter_map(|(id, mut r)| {
            let named = name_of(&cfg, &id, &r).as_deref() == Some(&name);
            let c = r.certificate.as_mut().filter(|_| named)?;
            c.drop_all();
            c.ended = Some(REVOKED.to_owned());
            Some((id, r))
        })
        .collect();
    // First the mark: when the rest fails the certificates are revoked all the same, and no order takes a
    // key that is remembered.
    let marked = name.clone();
    on_state(&auth, move |s| {
        issued::edit(s, &marked, now, |k| {
            k.mark(issued::COMPROMISED, now, |_| true);
            for s in k.sent.clone() {
                k.remember(&s.key);
            }
        })
        .map_err(Problem::internal)?;
        let mut note = issued::note(s, &marked);
        (note.revoke_next, note.revoke_error) = (0, None);
        issued::keep_note(s, &marked, &note);
        Ok(())
    })
    .await?;
    let ids: Vec<String> = puts.iter().map(|(id, _)| id.clone()).collect();
    if !puts.is_empty() {
        let change = Change {
            puts,
            ..Change::default()
        };
        commit(src, change, &by.name).await?;
    }
    auth.record(
        by,
        "name_grant.certificate_revoked",
        ids.first().map_or(name.as_str(), String::as_str),
        &json!({ "name": name, "cause": issued::COMPROMISED, "certificates": valid, "state": "asked" }),
    );
    crate::acme::worker().wake();
    Ok(answer)
}

/// The name that a grant's certificates are for: the allowed one, or without a right the one of now.
fn name_of(cfg: &wrendns_config::Config, id: &str, r: &Row) -> Option<String> {
    match &r.certificate {
        Some(c) if c.allowed => Some(c.name.clone()),
        _ => certificate::name_now(cfg, id, r),
    }
}
