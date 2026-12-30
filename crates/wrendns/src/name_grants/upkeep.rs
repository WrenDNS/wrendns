// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-004 (ADR-1237 points 6 and 8; design section 5) - what happens to a grant without a call: a
//! silent companion's records stop, at once when another device has its address, and a grant that nobody
//! uses ends. On the node that decides, off the path of a DNS query.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tracing::{info, warn};
use wrendns_api::auth::Actor;
use wrendns_api::model::HealthReason;
use wrendns_config::Config;
use wrendns_config::name_grant;

use super::calls::KEY_LAPSES;
use super::desk::{GONE, rfc3339};
use super::rules::{self, Asker, Tables};
use super::separate;
use super::store::{self, Heard, Row, Stopped};
use super::{Change, ENDS, NOTICE, QUIET, SILENT, auth_of, commit, decides_here, on_state};
use crate::companions::{HostsIndex, ZoneIndex};
use crate::http::Sources;

const EVERY: Duration = Duration::from_secs(10);
const MEMBERS_EVERY: u64 = 60;
/// The notice of a changed key.
pub(crate) const KEY_CHANGED: &str = "companion_names_key";

pub(crate) async fn run(src: Arc<Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cleared = false;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        let decides = src
            .cluster
            .as_deref()
            .is_none_or(|c| matches!(c.role().0, wrendns_cluster::node::Role::Primary));
        if !decides {
            // What this node heard as the primary is old when it is one again.
            if (src.name_grants.reset() || !cleared)
                && let Ok(auth) = auth_of(&src)
            {
                cleared = on_state(&auth, |state| {
                    store::forget_all_heard(state);
                    super::issued::forget_notes(state);
                    Ok(())
                })
                .await
                .is_ok();
            }
            continue;
        }
        cleared = false;
        if let Err(e) = pass(&src, wrendns_verdict::unix_now()).await {
            warn!("the names that companions set can't be looked after now: {e}");
        }
    }
}

/// What a pass does to one grant.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Stays,
    Changed(&'static str),
    Ends,
}

/// Whether the names of the grant belong to something else by now: the domain changed, or a file did.
/// A device never takes them: they are reserved.
fn taken(
    src: &Sources,
    cfg: &Config,
    tables: &Tables,
    index: (&HostsIndex, &ZoneIndex),
    (id, r): (&str, &Row),
) -> Option<String> {
    let zone = name_grant::zone(cfg)?;
    let mut addresses = r
        .set
        .as_ref()
        .map(|s| s.addresses.clone())
        .unwrap_or_default();
    addresses.extend(r.pair.as_ref().map(|p| p.from));
    let found = rules::find(
        cfg,
        &src.file_config.load(),
        &crate::companion_blocks::all_protected_names(src, cfg),
        tables,
        index,
        &zone,
        &r.label,
        &Asker {
            id,
            mac: r.mac.as_deref(),
            addresses: &addresses,
        },
    );
    found
        .obstacles
        .into_iter()
        .find(|o| !rules::is_about_device(o))
        .map(|o| format!("{}: {}", o.subject.unwrap_or_default(), o.text))
        .or_else(|| {
            // A record under the new domain: the companion takes it over only with a call.
            let name = found.existing.first()?;
            r.answered()?;
            Some(format!("{name}: has a local record"))
        })
}

/// REQ: API-917 (section 5) - one grant at `now`. Pure but for what it is told.
fn look(
    r: &mut Row,
    heard: Heard,
    holder: Option<&str>,
    known_mac: Option<&str>,
    taken: Option<String>,
    now: u64,
) -> Next {
    let silent = now.saturating_sub(heard.at);
    if silent >= ENDS {
        return Next::Ends;
    }
    let mut next = Next::Stays;
    if r.next_key
        .as_ref()
        .is_some_and(|k| now.saturating_sub(k.at) > KEY_LAPSES)
    {
        r.next_key = None;
        next = Next::Changed("name_grant.key_lapsed");
    }
    match (taken, r.stopped) {
        (Some(why), None) if r.set.is_some() => {
            r.stopped = Some(Stopped::NameTaken);
            r.find("name_taken", now, format!("not answered any more: {why}"));
            return Next::Changed("name_grant.name_taken");
        }
        (None, Some(Stopped::NameTaken)) => {
            r.stopped = None;
            r.findings.retain(|f| f.kind != "name_taken");
            next = Next::Changed("name_grant.name_free");
        }
        _ => {}
    }
    if r.answered().is_none() {
        return next;
    }
    let known = r.lease_mac.clone();
    let mine = r.mac.as_deref().or(known_mac).or(known.as_deref());
    if heard.quiet_for(now) > GONE
        && let (Some(h), Some(m)) = (holder, mine)
        && rules::parse_mac(h) != rules::parse_mac(m)
    {
        r.stopped = Some(Stopped::AddressLost);
        r.find(
            "address_lost",
            now,
            format!("not answered any more: the companion is silent, and another device ({h}) has its address"),
        );
        return Next::Changed("name_grant.address_lost");
    }
    if silent >= SILENT {
        r.stopped = Some(Stopped::Silent);
        return Next::Changed("name_grant.silent");
    }
    next
}

/// One look at every grant.
#[allow(clippy::too_many_lines)] // what is read, one look at each, and the one write
pub(crate) async fn pass(src: &Arc<Sources>, now: u64) -> Result<(), String> {
    if decides_here(src).is_err() {
        return Ok(()); // nothing may change now; the records stay
    }
    let auth = auth_of(src).map_err(|p| p.detail)?;
    if src.config.load().api.tls.is_some()
        && now.saturating_sub(src.name_grants.members().0) >= MEMBERS_EVERY
    {
        super::cluster::refresh_members(src, now).await;
    }
    let _turn = src.name_grants.turn.lock().await;
    let held = on_state(&auth, move |state| {
        let mut out = Vec::new();
        let all = store::held(state).map_err(wrendns_api::problem::Problem::internal)?;
        store::keep_good(state, &all).map_err(wrendns_api::problem::Problem::internal)?;
        for (id, r) in all.rows {
            let heard = store::heard(state, &id);
            if heard.is_none() {
                // This node became the primary: silence goes on from what the row says.
                let _ = store::note_heard(state, &id, r.heard_before(now));
            }
            out.push((id, r, heard));
        }
        Ok(out)
    })
    .await
    .map_err(|p| p.detail)?;
    if held.is_empty() {
        return Ok(());
    }
    let cfg = src.config.load_full();
    let hosts = HostsIndex::read_blocking(&cfg).await;
    let zones = ZoneIndex::read_blocking(&cfg).await;
    let tables = Tables::of(src);
    let mut change = Change::default();
    let mut done: Vec<(String, &'static str)> = Vec::new();
    // Heard since the row was written, and whether one of them has to be written now.
    let mut newer: Vec<(String, Row)> = Vec::new();
    let mut due = false;
    for (id, mut r, kept) in held {
        let first = || kept.unwrap_or_else(|| r.heard_before(now));
        let (heard, known) = src
            .name_grants
            .live(&id, first, |l| (l.heard, l.lease_mac.clone()));
        // The MAC of the first address of its set that somebody else might have.
        let holder = r
            .set
            .iter()
            .flat_map(|s| s.addresses.iter())
            .find_map(|ip| tables.mac_of(*ip));
        // REQ: API-917 (ADR-1243) - "another device has its address" looks at both of a pair.
        let (holder, was) = match separate::holder(&r, &tables, known.as_deref()) {
            Some((h, was)) => (Some(h), Some(was)),
            None if r.pair.is_some() => (None, known.clone()),
            None => (holder, known.clone()),
        };
        let gone = taken(src, &cfg, &tables, (&hosts, &zones), (&id, &r));
        match look(&mut r, heard, holder.as_deref(), was.as_deref(), gone, now) {
            Next::Stays => {
                if heard.at > r.seen {
                    due |= heard.at >= r.seen.saturating_add(store::KEEP);
                    r.seen = heard.at;
                    r.counter = r.counter.max(heard.counter);
                    if r.stopped.is_none() && known.is_some() {
                        r.lease_mac = known;
                    }
                    // A second address that the router learns of only now.
                    if let Some(p) = r.pair.as_mut().filter(|p| p.to_mac.is_none()) {
                        p.to_mac = tables.mac_of(p.to);
                    }
                    newer.push((id, r));
                }
            }
            Next::Changed(what) => {
                done.push((id.clone(), what));
                change.puts.push((id, r));
            }
            Next::Ends => {
                done.push((id.clone(), "name_grant.expired"));
                change.removes.push(id);
            }
        }
    }
    // All in one step, so the rows of many companions make one small version.
    if due {
        change.puts.append(&mut newer);
    }
    if done.is_empty() && change.puts.is_empty() {
        return Ok(());
    }
    let removed = change.removes.clone();
    commit(src, change, "wrendns (names of companions)")
        .await
        .map_err(|p| p.detail)?;
    for id in &removed {
        src.name_grants.forget(id);
    }
    on_state(&auth, move |state| {
        for id in &removed {
            store::forget_heard(state, id);
        }
        Ok(())
    })
    .await
    .map_err(|p| p.detail)?;
    let by = Actor::system("names of companions");
    for (id, what) in done {
        info!(%id, what, "a companion's names");
        auth.record(&by, what, &id, &json!({}));
    }
    Ok(())
}

/// What the Health page and the alerts say of the grants, on the node that decides: a subject and a
/// sentence each.
pub(crate) fn notices(src: &Sources, now: u64) -> Vec<(&'static str, String, String)> {
    if decides_here(src).is_err() {
        return Vec::new();
    }
    let Ok(auth) = auth_of(src) else {
        return Vec::new();
    };
    let Ok(store::Held {
        rows: held,
        unreadable,
    }) = store::held(auth.state())
    else {
        return Vec::new();
    };
    let live = src.name_grants.all_live();
    let mut out = Vec::new();
    // REQ: API-917, CLU-010 (ADR-1237 point 26) - a member of an older build that joined after the approval.
    if !(held.is_empty() && unreadable.is_empty())
        && let Err(why) = crate::upgrade_gate::judge(
            src.cluster.as_deref(),
            wrendns_cluster::gate::Feature::CompanionNames,
        )
    {
        out.push((
            "companion_names_member",
            "member".to_owned(),
            format!("one node doesn't answer the names that companions set, and doesn't keep devices off them: {why}"),
        ));
    }
    for (id, _) in &unreadable {
        out.push((
            "companion_names_unreadable",
            format!("{id}:unreadable"),
            format!("what is stored of the names of the companion {id} can't be read: the last ones are answered, and it can't change them. Remove it and approve it again"),
        ));
    }
    for (id, r) in &held {
        let name = &r.name;
        if r.on_hold {
            out.push((
                "companion_names_on_hold",
                format!("{id}:on_hold"),
                format!("the names of {name} came back with a backup: confirm the companion or remove it"),
            ));
        }
        if let Some(w) = &r.waiting {
            let ips: Vec<String> = w.set.addresses.iter().map(ToString::to_string).collect();
            let from = w
                .pair
                .as_ref()
                .map_or_else(String::new, |p| format!(", called from {}", p.from));
            out.push((
                "companion_names_address",
                format!("{id}:address"),
                format!(
                    "{name} has a new address ({}{from}) that waits for you",
                    ips.join(", ")
                ),
            ));
        }
        for f in &r.findings {
            out.push((
                if f.kind == "key_changed" {
                    KEY_CHANGED
                } else {
                    "companion_names_finding"
                },
                format!("{id}:{}:{}", f.kind, f.at),
                format!("{name}: {}", f.text),
            ));
        }
        let Some(heard) = live.get(id).map(|l| l.heard).filter(|h| h.at != 0) else {
            continue;
        };
        let (at, silent) = (heard.at, now.saturating_sub(heard.at));
        if silent + NOTICE >= ENDS {
            out.push((
                "companion_names_end",
                format!("{id}:ends"),
                format!(
                    "{name} is silent since {}; its names end {}",
                    rfc3339(at),
                    rfc3339(at + ENDS)
                ),
            ));
        } else if heard.quiet_for(now) > QUIET
            && r.stopped != Some(Stopped::SignedOff)
            && r.set.is_some()
        {
            out.push((
                "companion_names_silent",
                format!("{id}:silent"),
                format!("{name} is silent since {}", rfc3339(at)),
            ));
        }
    }
    // REQ: API-918 (section 10) - and of their certificates.
    out.extend(super::certificate::notices(
        src,
        &held,
        i64::try_from(now).unwrap_or(i64::MAX),
    ));
    out
}

/// REQ: API-917 - [`notices`] as reasons of the Health page. DNS is unaffected by each. A companion that is
/// silent for less than its 7 days is no fault of WrenDNS: only an alert says that.
pub(crate) fn health_reasons(src: &Sources, now: u64) -> Vec<HealthReason> {
    notices(src, now)
        .into_iter()
        .filter(|(code, ..)| *code != "companion_names_silent")
        .map(|(code, _, text)| {
            crate::health::reason(
                if code == "companion_certificate_expiring" {
                    crate::health::SEVERE
                } else {
                    crate::health::DEGRADED
                },
                code,
                format!(
                    "{}. DNS is unaffected",
                    text.trim_end().trim_end_matches('.')
                ),
                "#/settings?tab=companions",
            )
        })
        .collect()
}

#[cfg(test)]
#[path = "upkeep_tests.rs"]
mod tests;
