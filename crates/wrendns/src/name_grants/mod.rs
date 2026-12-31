// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, API-906, DNS-010, CLU-003 (ADR-1237; design `docs/design/companion-own-names.md`) - the names that
//! companions set themselves.
//!
//! - [`rules`]: the names and addresses that no companion gets.
//! - [`separate`]: a companion that is reached at another address than it calls from.
//! - [`desk`]: the approval window, the open requests and the limits, in the primary's memory.
//! - [`store`]: the grants, as rows that travel beside the configuration.
//! - [`calls`] and [`admin`]: what a companion and an administrator do, on the primary only.
//! - [`reads`]: the two narrow reads that an administrator may give a companion.
//! - [`cluster`]: how another node passes a companion's call on.
//! - [`beacon`]: how a companion finds WrenDNS, and the list of services (API-919).
//! - [`home_public`]: whether the home's domain has a public address (DNS-911).
//! - [`certificate`], [`certificate_ops`] and [`issued`]: a companion's certificate (API-918).
//! - [`upkeep`]: silence, a lost address, and the end of a grant.
//!
//! None of this is on the path of a DNS query: the answers come from the local records that the
//! configuration in force was built into (`wrendns_policy::local`).

pub(crate) mod admin;
pub(crate) mod beacon;
pub(crate) mod calls;
pub(crate) mod certificate;
pub(crate) mod certificate_ops;
pub(crate) mod cluster;
pub(crate) mod desk;
pub(crate) mod home_public;
pub(crate) mod issued;
pub(crate) mod reads;
pub(crate) mod rules;
pub(crate) mod separate;
pub(crate) mod store;
pub(crate) mod upkeep;

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;

use wrendns_api::auth::{Actor, Auth};
use wrendns_api::name_grants::model::{
    NameGrantConflict, NameGrantFinding, NameGrantInfo, NameGrantRecords, NameGrantService,
    NameGrantWaiting, known_reads,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::Config;
use wrendns_config::name_grant::{self, MAX_GRANTS};
use wrendns_store::state::State;

use crate::http::Sources;
use desk::{Live, rfc3339};
use store::{Row, Set, Stopped};

/// How long a companion may be silent before the page says so, before its records stop, and before the
/// grant ends; and how long before that the notice comes.
pub(crate) const QUIET: u64 = 3600;
pub(crate) const SILENT: u64 = 7 * 86_400;
pub(crate) const ENDS: u64 = 90 * 86_400;
pub(crate) const NOTICE: u64 = 14 * 86_400;

fn no_primary() -> Problem {
    Problem::unavailable(
        "the cluster has no regular primary now, which keeps the names that companions set; nothing was changed",
    )
    .hint("The last records are still answered. Try again when the primary is back.")
    .retry_after(5)
}

/// REQ: API-917, CLU-004 (section 2) - whether this node decides about grants now: a standalone node, or the
/// regular primary while it may publish. Never an emergency primary, which changes nothing.
pub(crate) fn decides_here(src: &Sources) -> Result<(), Problem> {
    let Some(c) = src.cluster.as_deref() else {
        return Ok(());
    };
    if matches!(c.role().0, wrendns_cluster::node::Role::Primary) && c.may_publish() {
        return Ok(());
    }
    Err(no_primary())
}

fn auth_of(src: &Sources) -> Result<Arc<Auth>, Problem> {
    src.auth
        .get()
        .cloned()
        .ok_or_else(|| Problem::unavailable("the state database is not open yet"))
}

fn stored(state: &State) -> Result<Vec<(String, Row)>, Problem> {
    store::rows(state).map_err(Problem::internal)
}

/// REQ: API-917 (ADR-1237 point 25) - the row of `id`. One that is there and doesn't read is never told as one that
/// is gone: the companion would give its key up.
fn stored_row(state: &State, id: &str) -> Result<Option<Row>, Problem> {
    let h = store::held(state).map_err(Problem::internal)?;
    if h.unreadable.iter().any(|(g, _)| g == id) {
        return Err(Problem::unavailable(
            "what is stored of this companion's names can't be read; the last records are answered",
        )
        .hint("An administrator removes the companion's names in Settings, Companions, and approves it again.")
        .retry_after(300));
    }
    Ok(h.rows.into_iter().find(|(g, _)| g == id).map(|(_, r)| r))
}

async fn on_state<T: Send + 'static>(
    auth: &Arc<Auth>,
    f: impl FnOnce(&State) -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    let auth = Arc::clone(auth);
    tokio::task::spawn_blocking(move || f(auth.state()))
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
}

/// One change of the stored grants.
#[derive(Debug, Default)]
struct Change {
    puts: Vec<(String, Row)>,
    removes: Vec<String>,
    /// Local records made in WrenDNS that a companion takes over.
    records: Vec<String>,
}

/// Stores `change` and puts it in force on this node. The publisher takes it from there: it looks every
/// 500 ms, under the same lock. When the configuration can't be built with it, nothing has changed.
async fn commit(src: &Arc<Sources>, change: Change, by: &str) -> Result<(), Problem> {
    let auth = auth_of(src)?;
    let _writes = src.config_writes.lock().await;
    // The role may have changed while this waited.
    decides_here(src)?;
    if !change.records.is_empty() {
        // Taking a record away is a change of the configuration, which a pin and Git hold.
        if let Some(p) = crate::companion_blocks::write_refusal(src) {
            return Err(p);
        }
        crate::api_backend::refuse_unadopted(src, auth.state())?;
    }
    let by = by.to_owned();
    let now = wrendns_verdict::unix_now();
    let (undo, by_undo) = {
        let by_undo = by.clone();
        let undo = on_state(&auth, move |state| {
            let failed = |e: &dyn std::fmt::Display| Problem::internal(e.to_string());
            let mut undo: Vec<(String, String, Option<String>)> = Vec::new();
            let grants = state.managed(store::KIND).map_err(|e| failed(&e))?;
            for id in change.puts.iter().map(|(id, _)| id).chain(&change.removes) {
                let body = grants
                    .iter()
                    .find(|m| m.name == *id)
                    .map(|m| m.body.clone());
                undo.push((store::KIND.to_owned(), id.clone(), body));
            }
            if !change.records.is_empty() {
                for m in state
                    .managed(crate::managed::RECORD)
                    .map_err(|e| failed(&e))?
                {
                    let name = m.name.trim_end_matches('.').to_ascii_lowercase();
                    if change.records.contains(&name) {
                        undo.push((crate::managed::RECORD.to_owned(), m.name, Some(m.body)));
                    }
                }
            }
            let bodies: Vec<(String, String)> = change
                .puts
                .iter()
                .map(|(id, r)| (id.clone(), r.body()))
                .collect();
            let puts: Vec<(&str, &str, &str)> = bodies
                .iter()
                .map(|(id, b)| (store::KIND, id.as_str(), b.as_str()))
                .collect();
            let removes: Vec<(&str, &str)> = undo
                .iter()
                .filter(|(k, n, _)| k != store::KIND || change.removes.contains(n))
                .map(|(k, n, _)| (k.as_str(), n.as_str()))
                .collect();
            state
                .put_and_remove_managed(&puts, &removes, None, now, &by, None)
                .map_err(|e| failed(&e))?;
            Ok(undo)
        })
        .await?;
        (undo, by_undo)
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    if src.reload.send(tx).await.is_ok() && rx.await.unwrap_or(false) {
        // REQ: API-919 - a companion that was removed or stopped is off the lists at once here.
        beacon::refresh(src).await;
        return Ok(());
    }
    on_state(&auth, move |state| {
        let puts: Vec<(&str, &str, &str)> = undo
            .iter()
            .filter_map(|(k, n, b)| Some((k.as_str(), n.as_str(), b.as_deref()?)))
            .collect();
        let removes: Vec<(&str, &str)> = undo
            .iter()
            .filter(|(_, _, b)| b.is_none())
            .map(|(k, n, _)| (k.as_str(), n.as_str()))
            .collect();
        state
            .put_and_remove_managed(&puts, &removes, None, now, &by_undo, None)
            .map(|_| ())
            .map_err(|e| Problem::internal(e.to_string()))
    })
    .await?;
    Err(Problem::internal(
        "the configuration couldn't be applied, so the change was taken back; the server log says why",
    ))
}

/// REQ: API-918 - changes the grant `id` for the certificate worker, under the grants' lock.
pub(crate) async fn change_certificate(
    src: &Arc<Sources>,
    id: &str,
    f: impl FnOnce(&mut Row),
) -> Result<(), Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let named = id.to_owned();
    let row = on_state(&auth_of(src)?, move |s| stored_row(s, &named)).await?;
    let Some(before) = row else { return Ok(()) };
    let mut row = before.clone();
    f(&mut row);
    if row == before {
        return Ok(());
    }
    put_by_worker(src, id, row).await
}

/// REQ: API-918 - stores a new chain in the grant's `row`. The caller holds the grants' lock and read the
/// row under it.
pub(crate) async fn store_chain(
    src: &Arc<Sources>,
    id: &str,
    mut row: Row,
    chain: certificate::Chain,
) -> Result<(), Problem> {
    let Some(c) = &mut row.certificate else {
        return Err(Problem::internal("the companion has no right any more"));
    };
    if c.chain.as_ref().is_some_and(|k| k.leaf == chain.leaf) {
        return Ok(());
    }
    c.chain = Some(chain);
    (c.fetched, c.fetched_confirmed) = (None, None);
    c.before = None;
    put_by_worker(src, id, row).await
}

async fn put_by_worker(src: &Arc<Sources>, id: &str, row: Row) -> Result<(), Problem> {
    let change = Change {
        puts: vec![(id.to_owned(), row)],
        ..Change::default()
    };
    commit(src, change, "wrendns (certificates of companions)").await
}

/// The companion as the audit log names it.
fn companion_actor(id: &str, source: IpAddr) -> Actor {
    Actor {
        name: format!("companion:{id}"),
        kind: "companion",
        remote: Some(source.to_string()),
        reason: None,
        relay: None,
    }
}

fn no_grant(id: &str) -> Problem {
    Problem::not_found(format!("no companion `{id}` sets its own names"))
}

fn full() -> Problem {
    Problem::new(
        Code::Conflict,
        format!("{MAX_GRANTS} companions set their own names, the most there can be"),
    )
    .hint("Remove one that is no longer used.")
}

pub(crate) fn shown_records(s: &Set) -> NameGrantRecords {
    let service = |p: &store::Ports| NameGrantService {
        ports: p.ports.clone(),
        txt: p.txt.clone(),
    };
    NameGrantRecords {
        addresses: s.addresses.iter().map(ToString::to_string).collect(),
        tcp: service(&s.tcp),
        udp: service(&s.udp),
        ttl: Some(s.ttl),
    }
}

/// The first 16 digits of a public key's hash: enough for two people to compare, and no secret.
fn fingerprint(key: &str) -> String {
    use std::fmt::Write as _;
    ring::digest::digest(&ring::digest::SHA256, key.as_bytes())
        .as_ref()
        .iter()
        .take(8)
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// One grant as an administrator sees it. `live`: what the primary heard; `None` on another node.
fn info(id: &str, r: &Row, live: Option<&Live>, cfg: &Config, now: u64) -> NameGrantInfo {
    let heard = live.map(|l| l.heard.at).filter(|t| *t != 0);
    let silent_for = live.map(|l| l.heard.quiet_for(now));
    let state = match (r.stopped, &r.set) {
        (Some(s), _) => s.as_str(),
        (None, Some(_)) => "active",
        (None, None) => "unused",
    };
    NameGrantInfo {
        id: id.to_owned(),
        display_name: r.name.clone(),
        label: r.label.clone(),
        names: name_grant::zone(cfg)
            .map(|z| name_grant::names(id, &r.label, &z))
            .unwrap_or_default(),
        state: state.to_owned(),
        records: r.set.as_ref().map(shown_records),
        mac: r.mac.clone(),
        calls_from: r.pair.as_ref().map(|p| p.from.to_string()),
        key: fingerprint(&r.key),
        approved: rfc3339(r.created),
        approved_by: r.by.clone(),
        changed: (r.updated != 0).then(|| rfc3339(r.updated)),
        last_heard: heard.map(rfc3339),
        quiet: heard.is_some()
            && silent_for.is_some_and(|s| s > QUIET)
            && r.stopped != Some(Stopped::SignedOff),
        ends: heard
            .filter(|t| now + NOTICE >= t + ENDS)
            .map(|t| rfc3339(t + ENDS)),
        ask_first: r.ask_first,
        on_hold: r.on_hold,
        new_key_wanted: r.want_key,
        waiting: r.waiting.as_ref().map(|w| NameGrantWaiting {
            addresses: w.set.addresses.iter().map(ToString::to_string).collect(),
            mac: w.mac.clone(),
            calls_from: w.pair.as_ref().map(|p| p.from.to_string()),
            calls_from_device_name: None,
            device_name: None,
            calls_from_before: r.pair.as_ref().map(|p| p.from.to_string()),
            address_before: r.pair.as_ref().map(|p| p.to.to_string()),
            at: rfc3339(w.at),
        }),
        conflict: live
            .and_then(|l| l.copies.conflict())
            .map(|c| NameGrantConflict {
                first: c.first.to_string(),
                other: c.other.to_string(),
                since: rfc3339(c.since),
            }),
        findings: r
            .findings
            .iter()
            .map(|f| NameGrantFinding {
                kind: f.kind.clone(),
                at: rfc3339(f.at),
                text: f.text.clone(),
            })
            .collect(),
        companion: cfg.companion.iter().any(|c| c.id.as_str() == id),
        reads: known_reads(&r.reads),
        findable: r.findable,
        // REQ: API-918 - the caller adds it: it needs more than the row.
        certificate: None,
    }
}
