// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-003 (ADR-1237 points 2, 4 and 9) - what an administrator does with name grants, on the node
//! that decides. Who may call is checked by `wrendns_api::name_grants::routes`, and on another node the
//! password by the identity channel, before anything here runs.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::json;
use wrendns_api::name_grants::model::{
    AdminCaller, AdminOp, AdminReply, NameGrantAddress, NameGrantApprove, NameGrantConfirm,
    NameGrantInfo, NameGrantList, NameGrantObstacle, NameGrantOpen, NameGrantPaired,
    NameGrantPatch, NameGrantPreview, READS, known_reads,
};
use wrendns_api::name_grants::proof;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_config::name_grant::{self, MAX_GRANTS};
use wrendns_config::{CompanionConfig, CompanionRecord, Config};

use super::calls::{TakenBy, end};
use super::certificate::{self, Certificate, Place, View};
use super::desk::{Outcome, Request, Wrong, rfc3339};
use super::rules::{self, Around, Asker};
use super::separate::{self, Pair};
use super::store::Row;
use super::{
    Change, auth_of, certificate_ops, commit, decides_here, full, info, no_grant, on_state,
    shown_records, stored,
};
use crate::companions::{HostsIndex, ZoneIndex};
use crate::http::Sources;

/// Why no companion can be approved now: a stable word, and the refusal.
fn blocked(src: &Sources, cfg: &Config) -> Option<(&'static str, Problem)> {
    if let Err(p) = decides_here(src) {
        return Some(("no_primary", p));
    }
    if name_grant::zone(cfg).is_none() {
        let p = Problem::new(
            Code::Conflict,
            "the names go directly into the domain for the home's devices, and none is set",
        )
        .hint("Set it first: Settings, Local DNS, the domain for device names.");
        return Some(("no_zone", p));
    }
    // REQ: CLU-010 (section 6) - an older member would neither answer the names nor keep devices off them.
    crate::upgrade_gate::enforce(src.cluster.as_deref(), Feature::CompanionNames)
        .err()
        .map(|why| {
            let p = Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then try again. DNS is unaffected.");
            ("upgrade_required", p)
        })
}

fn may_approve(src: &Sources, cfg: &Config) -> Result<(), Problem> {
    blocked(src, cfg).map_or(Ok(()), |(_, p)| Err(p))
}

pub(crate) async fn run(
    src: &Arc<Sources>,
    op: AdminOp,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    decides_here(src)?;
    let now = wrendns_verdict::unix_now();
    let auth = auth_of(src)?;
    let desk = &src.name_grants;
    match op {
        AdminOp::Open(o) => {
            may_approve(src, &src.config.load())?;
            let only = open_for(&o)?;
            let w = desk.open(only, &by.username, now);
            auth.record(
                &by.actor,
                "name_grant.window_open",
                "name_grants",
                &json!({ "only": only }),
            );
            Ok(AdminReply::Window(w))
        }
        AdminOp::Close => {
            let w = desk.close(now);
            auth.record(
                &by.actor,
                "name_grant.window_close",
                "name_grants",
                &json!({}),
            );
            Ok(AdminReply::Window(w))
        }
        AdminOp::Clear => {
            let w = desk.clear(now);
            auth.record(&by.actor, "name_grant.clear", "name_grants", &json!({}));
            Ok(AdminReply::Window(w))
        }
        AdminOp::Match(m) => {
            let r = by_code(src, &m.code, &by)?;
            let label = m.label.unwrap_or_else(|| r.ask.label.clone());
            let p = preview(src, &r, &label).await?;
            Ok(AdminReply::Preview(Box::new(p)))
        }
        AdminOp::Approve(a) => approve(src, a, by).await,
        AdminOp::Refuse(r) => {
            let id = desk.request(&r.request_id, now).map(|r| r.ask.id);
            if !desk.settle(&r.request_id, Outcome::Refused, now) {
                return Err(Problem::not_found("the request has ended"));
            }
            auth.record(
                &by.actor,
                "name_grant.refuse",
                id.as_deref().unwrap_or("name_grants"),
                &json!({}),
            );
            Ok(AdminReply::Window(desk.window(now)))
        }
        AdminOp::Patch(id, p) => patch(src, id, p, by).await,
        AdminOp::Address(id, a) => decide_address(src, id, a, by).await,
        AdminOp::Certificate(id, action) => certificate_ops::act(src, id, action, by).await,
        AdminOp::Confirm(c) => confirm(src, c, by).await,
        AdminOp::Remove(id) => {
            let _turn = desk.turn.lock().await;
            // One that doesn't read can be removed too.
            let gone = id.clone();
            let row = on_state(&auth, move |s| {
                let h = super::store::held(s).map_err(Problem::internal)?;
                let row = h.rows.into_iter().find(|(g, _)| *g == gone).map(|r| r.1);
                if row.is_none() && !h.unreadable.iter().any(|(g, _)| *g == gone) {
                    return Err(no_grant(&gone));
                }
                Ok(row)
            })
            .await?;
            end(src, &id, &by.actor.name).await?;
            auth.record(
                &by.actor,
                "name_grant.remove",
                &id,
                &json!({
                    "label": row.as_ref().map(|r| &r.label),
                    "records": row.as_ref().and_then(|r| r.set.as_ref()).map(shown_records),
                }),
            );
            Ok(AdminReply::Done)
        }
    }
}

fn open_for(o: &NameGrantOpen) -> Result<Option<IpAddr>, Problem> {
    let Some(a) = o.only.as_deref().map(str::trim).filter(|a| !a.is_empty()) else {
        return Ok(None);
    };
    a.parse::<IpAddr>()
        .map(|ip| Some(ip.to_canonical()))
        .map_err(|_| Problem::invalid("`only` is no IP address").field("only"))
}

/// The request that shows `code`. Wrong codes are counted and recorded, without the code.
fn by_code(src: &Sources, code: &str, by: &AdminCaller) -> Result<Request, Problem> {
    let now = wrendns_verdict::unix_now();
    src.name_grants
        .by_code(code, &by.username, now)
        .map_err(|w| {
            let Wrong {
                problem,
                counted,
                closed,
            } = w;
            if counted && let Ok(auth) = auth_of(src) {
                auth.record(
                    &by.actor,
                    "name_grant.wrong_code",
                    "name_grants",
                    &json!({ "windowClosed": closed }),
                );
            }
            *problem
        })
}

fn entry_of<'a>(cfg: &'a Config, id: &str) -> Option<&'a CompanionConfig> {
    cfg.companion.iter().find(|c| c.id.as_str() == id)
}

fn manages_record(c: &CompanionConfig) -> bool {
    c.record == CompanionRecord::Managed && !c.address.is_empty()
}

fn obstacle(kind: &str, subject: Option<String>, text: impl Into<String>) -> NameGrantObstacle {
    NameGrantObstacle {
        kind: kind.to_owned(),
        subject,
        text: text.into(),
    }
}

/// REQ: API-917 (section 2 step 5) - the request, and everything that approving it with `label` would do.
#[allow(clippy::too_many_lines)] // one thing after the other that the page shows
async fn preview(
    src: &Arc<Sources>,
    r: &Request,
    label: &str,
) -> Result<NameGrantPreview, Problem> {
    let cfg = src.config.load_full();
    may_approve(src, &cfg)?;
    let zone = name_grant::zone(&cfg).unwrap_or_default();
    let label = label.trim().to_ascii_lowercase();
    let hosts = HostsIndex::read_blocking(&cfg).await;
    let zones = ZoneIndex::read_blocking(&cfg).await;
    let around = Around::of(src, &[], &hosts, &zones);
    let id = r.ask.id.as_str();
    let mac = r.ask.mac.as_deref();
    // REQ: API-917 (ADR-1243) - where it is reached, and with a second address where it calls from.
    let reached = separate::reached(r);
    let calls_from = r.ask.separate_address.then_some(r.source);
    if calls_from.is_some() {
        separate::every_member_knows(src)?;
    }
    let held = held_rows(src).await?;
    let old = held.iter().find(|(g, _)| g == id).map(|(_, r)| r);
    // A grant whose row doesn't read is replaced like any other.
    let unreadable = unreadable(src).await?.iter().any(|g| g == id);
    let mut addresses = vec![reached];
    addresses.extend(calls_from);
    // The old grant of a companion that was made again: its address may still be in the router's data.
    addresses.extend(
        old.and_then(|o| o.set.as_ref())
            .into_iter()
            .flat_map(|s| s.addresses.iter().copied()),
    );
    let mut found = rules::find(
        &cfg,
        &src.file_config.load(),
        &crate::companion_blocks::all_protected_names(src, &cfg),
        &around.tables,
        (&hosts, &zones),
        &zone,
        &label,
        &Asker {
            id,
            mac,
            addresses: &addresses,
        },
    );
    // A global IPv6 address was judged with the prefixes of the node that took the request.
    if let Err(p) = rules::check_address(r.source, mac, &around)
        && p.reason_of() != Some("not_local")
    {
        found
            .obstacles
            .push(obstacle("address", Some(r.source.to_string()), p.detail));
    }
    if calls_from.is_some()
        && let Err(p) = separate::check_second(reached, &around, &held, id)
        && p.reason_of() != Some("not_local")
    {
        found
            .obstacles
            .push(obstacle("address", Some(reached.to_string()), p.detail));
    }
    if old.is_none() && !unreadable && held.len() >= MAX_GRANTS {
        found.obstacles.push(obstacle("full", None, full().detail));
    }
    let entry = entry_of(&cfg, id);
    let managed = entry.is_some_and(manages_record);
    if managed
        && src
            .file_config
            .load()
            .companion
            .iter()
            .any(|c| c.id.as_str() == id)
    {
        found.obstacles.push(obstacle(
            "name_taken",
            Some(id.to_owned()),
            "a configuration file gives this companion a DNS record: set `record = \"own\"` there first",
        ));
    }
    // What is known of the device goes by the address; its MAC says more only when the router or the DHCP
    // server gives it this address.
    let bound = around.tables.bound(Some(&r.source), mac);
    let host = name_grant::names(id, &label, &zone).into_iter().next();
    Ok(NameGrantPreview {
        request_id: r.id.clone(),
        id: id.to_owned(),
        display_name: r.ask.display_name.clone(),
        names: name_grant::names(id, &label, &zone),
        label,
        address: reached.to_string(),
        mac: r.ask.mac.clone(),
        device_name: device_at(src, &around.tables, reached, bound),
        calls_from: calls_from.map(|a| a.to_string()),
        calls_from_device_name: calls_from.and_then(|a| device_at(src, &around.tables, a, None)),
        mac_confirmed: bound.is_some(),
        vendor: bound
            .and_then(rules::parse_mac)
            .and_then(crate::identify::oui::lookup)
            .map(str::to_owned),
        node: r.node.clone(),
        no_services: name_grant::service_id(id).err().map(str::to_owned),
        replaces: old.is_some() || unreadable,
        companion: entry.is_some(),
        managed_record_ends: managed,
        existing_records: found.existing,
        obstacles: found.obstacles,
        reads: r.ask.reads.clone(),
        // REQ: API-918 - no box for a companion that doesn't ask.
        certificate: (r.ask.certificate)
            .map(|c| certificate::offer(src, host.map(|n| n.to_ascii_lowercase()), c.port)),
        expires: rfc3339(r.expires),
    })
}

/// What the node's own data calls the device at `ip`: the router's or the DHCP server's name, the admin's, or
/// the inventory's. `mac`: the companion's, when the router gives `ip` to it.
fn device_at(
    src: &Sources,
    tables: &rules::Tables,
    ip: IpAddr,
    mac: Option<&str>,
) -> Option<String> {
    tables.name_of(ip).or_else(|| {
        let clients = &src.pipeline.current().policy.clients;
        clients
            .by_exact_ip(ip)
            .or_else(|| clients.by_exact_mac(rules::parse_mac(mac?)?))
            .map(|c| c.name.to_string())
            .or_else(|| {
                let inventory = src.discovery.inventory()?;
                let entry = super::reads::entry_of(
                    &inventory,
                    ip,
                    tables.mac_of(ip).as_deref().and_then(rules::parse_mac),
                )?;
                Some(entry.display_name()?.label.clone())
            })
    })
}

async fn held_rows(src: &Sources) -> Result<Vec<(String, Row)>, Problem> {
    on_state(&auth_of(src)?, stored).await
}

/// The IDs of the grants whose rows don't read.
async fn unreadable(src: &Sources) -> Result<Vec<String>, Problem> {
    on_state(&auth_of(src)?, |s| {
        let h = super::store::held(s).map_err(Problem::internal)?;
        Ok(h.unreadable.into_iter().map(|(id, _)| id).collect())
    })
    .await
}

pub(super) async fn row_of(src: &Sources, id: &str) -> Result<Row, Problem> {
    let named = id.to_owned();
    on_state(&auth_of(src)?, move |s| super::stored_row(s, &named))
        .await?
        .ok_or_else(|| no_grant(id))
}

fn refusal(p: &NameGrantPreview) -> Option<Problem> {
    let found = rules::Found {
        obstacles: p.obstacles.clone(),
        existing: Vec::new(),
    };
    found.refusal()
}

/// A new grant, without records: the companion sets them with its first call.
fn new_row(
    (key, issuer): (String, String),
    label: &str,
    name: &str,
    mac: Option<String>,
    by: &str,
    now: u64,
) -> Row {
    Row {
        key,
        issuer,
        label: label.to_owned(),
        name: name.to_owned(),
        created: now,
        by: by.to_owned(),
        mac,
        instance: String::new(),
        counter: 0,
        seen: now,
        lease_mac: None,
        set: None,
        updated: 0,
        stopped: None,
        ask_first: false,
        on_hold: false,
        waiting: None,
        next_key: None,
        want_key: false,
        ended: Vec::new(),
        findings: Vec::new(),
        reads: Vec::new(),
        findable: false,
        pair: None,
        certificate: None,
    }
}

/// REQ: API-917 (ADR-1237 point 17) - the reads in `given`, when all are among `of`.
fn reads_of(given: &[String], of: &[String], why: &str) -> Result<Vec<String>, Problem> {
    match given.iter().find(|g| !of.contains(g)) {
        Some(g) => Err(Problem::invalid(format!("the read `{g}`: {why}")).field("reads")),
        None => Ok(known_reads(given)),
    }
}

/// Stores the grant in place of `old`, whose key ends.
async fn put_new(
    src: &Arc<Sources>,
    id: &str,
    mut row: Row,
    old: Option<&Row>,
    by: &str,
) -> Result<(), Problem> {
    if let Some(o) = old {
        row.ended.clone_from(&o.ended);
        if o.key == row.key {
            // The calls that it made before must not count again.
            let named = id.to_owned();
            let last =
                on_state(&auth_of(src)?, move |s| Ok(super::store::heard(s, &named))).await?;
            row.counter = row
                .counter
                .max(o.counter)
                .max(last.map_or(0, |h| h.counter));
        } else {
            // Another key starts with a counter of its own: no call of the old one verifies any more.
            let key = std::mem::replace(&mut row.key, o.key.clone());
            row.end_key(key);
        }
        row.ask_first |= o.ask_first;
    }
    let (now, counter) = (row.created, row.counter);
    let change = Change {
        puts: vec![(id.to_owned(), row)],
        ..Change::default()
    };
    commit(src, change, by).await?;
    src.name_grants.forget(id);
    let named = id.to_owned();
    on_state(&auth_of(src)?, move |state| {
        let h = super::store::Heard {
            at: now,
            counter,
            from: now,
        };
        super::store::note_heard(state, &named, h).map_err(Problem::internal)
    })
    .await
}

#[allow(clippy::too_many_lines)] // every confirmation of the design, then the one write
async fn approve(
    src: &Arc<Sources>,
    a: NameGrantApprove,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let r = by_code(src, &a.code, &by)?;
    let p = preview(src, &r, &a.label).await?;
    if let Some(refused) = refusal(&p) {
        return Err(refused);
    }
    let id = r.ask.id.clone();
    // REQ: API-917 (ADR-1243, rule 3) - nothing is approved without the box for the second address.
    if p.calls_from.is_some() && !a.separate_address {
        return Err(Problem::new(
            Code::Conflict,
            "the companion is reached at another address than it calls from",
        )
        .reason("separate_address")
        .hint("Compare both addresses, and confirm it (`separateAddress`)."));
    }
    let reads = reads_of(&a.reads, &p.reads, "the companion didn't ask for it")?;
    // REQ: API-918 (section 1) - only the call's own word gives the right, and an approval never loses it
    // without a word.
    let certificate = if a.certificate.is_some_and(|c| c.allowed) {
        let offer = p.certificate.as_ref().ok_or_else(|| {
            Problem::invalid("the companion didn't ask for a certificate").field("certificate")
        })?;
        Some(certificate::takeable(offer)?)
    } else {
        None
    };
    if p.replaces && !a.replace {
        return Err(Problem::new(
            Code::Conflict,
            format!("the companion `{id}` has a grant already, which would end"),
        )
        .reason("replaces")
        .hint("Confirm that this companion replaces it (`replace`)."));
    }
    if p.companion && !a.same_app {
        return Err(Problem::new(
            Code::Conflict,
            format!("a registered companion has the ID `{id}`"),
        )
        .reason("same_app")
        .hint("Confirm that this is the same app (`sameApp`)."));
    }
    let now = wrendns_verdict::unix_now();
    let held = held_rows(src).await?;
    let old = held.iter().find(|(g, _)| *g == id).map(|(_, r)| r);
    let mut row = new_row(
        (r.ask.public_key.clone(), r.issuer.clone()),
        &p.label,
        r.ask.display_name.trim(),
        r.ask.mac.clone(),
        &by.username,
        now,
    );
    row.counter = r.counter;
    // Only what was ticked for this request: a grant that it replaces leaves none.
    row.reads.clone_from(&reads);
    row.findable = a.findable;
    if p.calls_from.is_some() {
        let tables = rules::Tables::of(src);
        let pair = Pair::new(r.source, separate::reached(&r), &tables);
        separate::confirm(&mut row, Some(pair));
        // REQ: API-917 (ADR-1243 point 16) - a build without pairs keeps this, so it asks before a move.
        row.ask_first = true;
        row.lease_mac = tables.mac_of(r.source);
    }
    if let Some(ask) = r.ask.certificate {
        match &certificate {
            // The address of the request that the code was for is a confirmed one.
            Some(name) => {
                let place = Place::of(&row, r.source);
                certificate::give(&mut row, name, ask.port, &[place], &rules::Tables::of(src));
            }
            None => row.certificate = Some(Certificate::asked(ask.port)),
        }
    }
    let given = certificate.map(|_| row.clone());
    put_new(src, &id, row, old, &by.actor.name).await?;
    // The reservation stands. Now the entry gives up its record, so that only one sets the address.
    if p.managed_record_ends
        && let Err(e) = give_up_managed(src, &id, &by.actor.name).await
    {
        let undo = Change {
            puts: old.map(|o| (id.clone(), o.clone())).into_iter().collect(),
            removes: old.is_none().then(|| id.clone()).into_iter().collect(),
            records: Vec::new(),
        };
        commit(src, undo, &by.actor.name).await?;
        return Err(e);
    }
    src.name_grants.settle(&r.id, Outcome::Approved, now);
    auth_of(src)?.record(
        &by.actor,
        "name_grant.approve",
        &id,
        &json!({
            "displayName": r.ask.display_name,
            "names": p.names,
            "address": separate::reached(&r),
            "callsFrom": p.calls_from,
            "mac": r.ask.mac,
            "node": r.node,
            "replaces": p.replaces,
            "managedRecordEnds": p.managed_record_ends,
            "reads": reads,
            "findable": a.findable,
            "certificate": given.is_some(),
        }),
    );
    if let Some(row) = &given {
        certificate_ops::record_right(src, &by.actor, &id, row)?;
    }
    shown(src, &id).await
}

/// REQ: API-917 (section 2) - the companion's entry stops managing its DNS record.
async fn give_up_managed(src: &Arc<Sources>, id: &str, by: &str) -> Result<(), Problem> {
    let mut list = src.config.load().companion.clone();
    for c in list.iter_mut().filter(|c| c.id.as_str() == id) {
        c.record = CompanionRecord::Own;
    }
    crate::companions::write_cluster_companions(
        src,
        list,
        Vec::new(),
        Vec::new(),
        None,
        by.to_owned(),
    )
    .await
}

pub(super) async fn shown(src: &Arc<Sources>, id: &str) -> Result<AdminReply, Problem> {
    let row = row_of(src, id).await?;
    Ok(AdminReply::Grant(Box::new(one(src, id, &row))))
}

fn signed(now: u64) -> i64 {
    i64::try_from(now).unwrap_or(i64::MAX)
}

/// REQ: API-917 (ADR-1243) - names the device that a waiting pair calls from.
fn named(src: &Sources, mut g: NameGrantInfo) -> NameGrantInfo {
    if let Some(w) = &mut g.waiting
        && let Some(ip) = w.calls_from.as_deref().and_then(|a| a.parse().ok())
    {
        let tables = rules::Tables::of(src);
        w.calls_from_device_name = device_at(src, &tables, ip, None);
        w.device_name = (w.addresses.first())
            .and_then(|a| a.parse().ok())
            .and_then(|ip| device_at(src, &tables, ip, None));
    }
    g
}

fn one(src: &Sources, id: &str, row: &Row) -> NameGrantInfo {
    let live = src.name_grants.all_live().remove(id);
    let now = wrendns_verdict::unix_now();
    let mut i = info(id, row, live.as_ref(), &src.config.load(), now);
    i.certificate = certificate::info(&View::of(src), id, row, signed(now));
    named(src, i)
}

pub(super) async fn put_row(
    src: &Arc<Sources>,
    id: &str,
    row: Row,
    by: &str,
) -> Result<(), Problem> {
    let change = Change {
        puts: vec![(id.to_owned(), row)],
        ..Change::default()
    };
    commit(src, change, by).await
}

async fn patch(
    src: &Arc<Sources>,
    id: String,
    p: NameGrantPatch,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let before = row_of(src, &id).await?;
    let mut row = before.clone();
    if let Some(ask) = p.ask_first {
        row.ask_first = ask;
    }
    if let Some(want) = p.new_key {
        row.want_key = want;
    }
    if let Some(f) = p.findable {
        row.findable = f;
    }
    if p.seen == Some(true) {
        row.findings.clear();
    }
    if let Some(given) = &p.reads {
        let known = READS.map(str::to_owned);
        row.reads = reads_of(given, &known, "there is no such read")?;
        separate::keep_mark(&before, &mut row);
    }
    // REQ: API-918 - nothing of the change is made when the right can't be given.
    let right = match p.certificate {
        Some(c) => certificate_ops::allow(src, &id, &mut row, c.allowed)?,
        None => false,
    };
    if row != before {
        let (from, to) = (known_reads(&before.reads), known_reads(&row.reads));
        let more = Row {
            reads: before.reads.clone(),
            certificate: before.certificate.clone(),
            ..row.clone()
        } != before;
        put_row(src, &id, row.clone(), &by.actor.name).await?;
        let auth = auth_of(src)?;
        if from != to {
            auth.record(
                &by.actor,
                "name_grant.reads",
                &id,
                &json!({ "from": from, "to": to }),
            );
        }
        if right {
            certificate_ops::record_right(src, &by.actor, &id, &row)?;
        }
        if more {
            auth.record(
                &by.actor,
                "name_grant.update",
                &id,
                &json!({ "askFirst": p.ask_first, "newKey": p.new_key, "seen": p.seen, "findable": p.findable }),
            );
        }
    }
    shown(src, &id).await
}

async fn decide_address(
    src: &Arc<Sources>,
    id: String,
    a: NameGrantAddress,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let mut row = row_of(src, &id).await?;
    if row.on_hold {
        return Err(Problem::new(
            Code::NameGrantOnHold,
            "confirm the companion first: it came back with a backup",
        ));
    }
    let saw: Vec<Option<IpAddr>> = a.addresses.iter().map(|x| x.parse().ok()).collect();
    let saw_from: Option<IpAddr> = a.calls_from.as_deref().and_then(|x| x.parse().ok());
    let Some(w) = row.waiting.take().filter(|w| {
        w.pair.as_ref().map(|p| p.from) == saw_from
            && w.set.addresses.len() == saw.len()
            && w.set.addresses.iter().all(|ip| saw.contains(&Some(*ip)))
    }) else {
        return Err(Problem::new(
            Code::Conflict,
            "this address doesn't wait any more: look at the companion again",
        ));
    };
    let now = wrendns_verdict::unix_now();
    let from = row.set.clone();
    if a.accept {
        // The rules may say something else than when the companion asked.
        let cfg = src.config.load_full();
        let hosts = HostsIndex::read_blocking(&cfg).await;
        let zones = ZoneIndex::read_blocking(&cfg).await;
        let around = Around::of(src, &[], &hosts, &zones);
        for ip in &w.set.addresses {
            if let Err(p) = rules::check_address(*ip, w.mac.as_deref(), &around)
                && p.reason_of() != Some("not_local")
            {
                return Err(p);
            }
        }
        // REQ: API-917 (ADR-1243) - both addresses of a pair pass the checks, and are what counts from now.
        if let Some(pair) = &w.pair {
            let held = held_rows(src).await?;
            separate::check_waiting(src, pair, &around, &held, &id)?;
        }
        row.set = Some(w.set.clone());
        row.mac.clone_from(&w.mac);
        if let Some(p) = &w.pair {
            let kept = (p.from != p.to).then(|| Pair::new(p.from, p.to, &around.tables));
            separate::confirm(&mut row, kept);
        }
        row.lease_mac = match &w.pair {
            Some(p) => around.tables.mac_of(p.from),
            None => w
                .set
                .addresses
                .iter()
                .find_map(|ip| around.tables.mac_of(*ip)),
        };
        row.stopped = None;
        row.updated = now;
        // REQ: API-918 (section 5) - what an administrator accepted is confirmed for the certificate too.
        if let Some(mut c) = row.certificate.take() {
            if c.allowed {
                c.confirm_places_of(&row, &around.tables);
            }
            row.certificate = Some(c);
        }
    }
    if a.accept && w.pair.is_some() {
        put_heard(src, &id, row, &by.actor.name, now).await?;
    } else {
        put_row(src, &id, row, &by.actor.name).await?;
    }
    auth_of(src)?.record(
        &by.actor,
        if a.accept {
            "name_grant.address_accept"
        } else {
            "name_grant.address_refuse"
        },
        &id,
        &json!({ "from": from.as_ref().map(shown_records), "waited": shown_records(&w.set), "callsFrom": saw_from }),
    );
    shown(src, &id).await
}

/// REQ: API-917 (ADR-1243) - stores a row whose new pair was accepted. Its calls from the new address counted as
/// none, so silence starts again.
async fn put_heard(
    src: &Arc<Sources>,
    id: &str,
    mut row: Row,
    by: &str,
    now: u64,
) -> Result<(), Problem> {
    row.seen = now;
    let first = row.heard_before(now);
    put_row(src, id, row, by).await?;
    let note = src.name_grants.live(
        id,
        || first,
        |l| {
            l.heard.at = now;
            l.heard
        },
    );
    let named = id.to_owned();
    on_state(&auth_of(src)?, move |state| {
        super::store::note_heard(state, &named, note).map_err(Problem::internal)
    })
    .await
}

async fn confirm(
    src: &Arc<Sources>,
    c: NameGrantConfirm,
    by: AdminCaller,
) -> Result<AdminReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let held = held_rows(src).await?;
    let mut puts = Vec::new();
    for id in &c.ids {
        let (_, row) = held
            .iter()
            .find(|(g, _)| g == id)
            .ok_or_else(|| no_grant(id))?;
        if puts.iter().any(|(g, _): &(String, Row)| g == id) {
            continue;
        }
        let mut row = row.clone();
        row.on_hold = false;
        puts.push((id.clone(), row));
    }
    let shown: Vec<NameGrantInfo> = puts.iter().map(|(id, r)| one(src, id, r)).collect();
    let changed: Vec<(String, Row)> = puts
        .into_iter()
        .filter(|(id, _)| held.iter().any(|(g, r)| g == id && r.on_hold))
        .collect();
    if !changed.is_empty() {
        let ids: Vec<String> = changed.iter().map(|(id, _)| id.clone()).collect();
        let change = Change {
            puts: changed,
            ..Change::default()
        };
        commit(src, change, &by.actor.name).await?;
        let auth = auth_of(src)?;
        for id in ids {
            auth.record(&by.actor, "name_grant.confirm", &id, &json!({}));
        }
    }
    Ok(AdminReply::Grants(shown))
}

/// REQ: API-917 (section 2) - a paired companion with the scope `names:own`: the grant for its own ID and the
/// host name of its entry, without a code. The token was checked on this node.
#[allow(clippy::too_many_lines)] // one check after the other, then the write
pub(crate) async fn pair(
    src: &Arc<Sources>,
    id: String,
    public_key: String,
) -> Result<NameGrantPaired, Problem> {
    decides_here(src)?;
    if proof::octets::<32>(&public_key).is_none() {
        return Err(
            Problem::invalid("an Ed25519 public key: 32 octets in base64url").field("publicKey"),
        );
    }
    let _turn = src.name_grants.turn.lock().await;
    let cfg = src.config.load_full();
    may_approve(src, &cfg)?;
    let entry = entry_of(&cfg, &id)
        .filter(|c| c.enabled && !c.link && c.scopes.iter().any(|s| s.as_str() == "names:own"))
        .ok_or_else(|| {
            Problem::new(
                Code::CompanionTokenRefused,
                "this companion doesn't have the scope `names:own`",
            )
        })?;
    if wrendns_api::name_grants::RESERVED_IDS.contains(&id.as_str()) {
        return Err(Problem::invalid("this ID can't have names of its own"));
    }
    if manages_record(entry) {
        return Err(Problem::new(
            Code::Conflict,
            "WrenDNS manages the DNS record of this companion",
        )
        .hint("An administrator sets the entry's record to the companion's own first."));
    }
    let zone = name_grant::zone(&cfg).unwrap_or_default();
    let label = entry
        .upstream_host()
        .and_then(|h| {
            h.trim_end_matches('.')
                .to_ascii_lowercase()
                .strip_suffix(&format!(".{zone}"))
                .filter(|l| !l.contains('.'))
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            Problem::invalid(format!(
                "the companion's own address isn't a name directly in `{zone}`"
            ))
        })?;
    // One that doesn't read: an administrator removes it first.
    let named = id.clone();
    on_state(&auth_of(src)?, move |s| super::stored_row(s, &named)).await?;
    let held = held_rows(src).await?;
    let old = held.iter().find(|(g, _)| *g == id).map(|(_, r)| r);
    if old.is_none() && held.len() >= MAX_GRANTS {
        return Err(full());
    }
    let hosts = HostsIndex::read_blocking(&cfg).await;
    let zones = ZoneIndex::read_blocking(&cfg).await;
    let addresses: Vec<IpAddr> = old
        .and_then(|o| o.set.as_ref())
        .map(|s| s.addresses.clone())
        .unwrap_or_default();
    let around = Around::of(src, &[], &hosts, &zones);
    // Its device is known by the MAC of the grant before, if there was one. Without an address yet, a
    // device of the same name is judged at the first write.
    let mut found = rules::find(
        &cfg,
        &src.file_config.load(),
        &crate::companion_blocks::all_protected_names(src, &cfg),
        &around.tables,
        (&hosts, &zones),
        &zone,
        &label,
        &Asker {
            id: &id,
            mac: old.and_then(|o| o.mac.as_deref()),
            addresses: &addresses,
        },
    );
    if addresses.is_empty() {
        found.obstacles.retain(|o| !rules::is_about_device(o));
    }
    if let Some(p) = found.refusal() {
        return Err(p);
    }
    let issuer = format!(
        "wrendns:reg:{}",
        crate::companion_keys::ensure_registry_id(src)?
    );
    let who = format!("companion:{id}");
    let now = wrendns_verdict::unix_now();
    let same = old.is_some_and(|o| o.key == public_key);
    if !same {
        // REQ: API-917 (ADR-1243) - a token says nothing about addresses: the new key is bound to the same two.
        if old.is_some_and(separate::pair_lost) {
            return Err(separate::no_new_key());
        }
        let mut row = new_row(
            (public_key, issuer.clone()),
            &label,
            entry.label.as_str(),
            None,
            &format!("{who} (scope names:own)"),
            now,
        );
        if let Some(o) = old.filter(|o| o.pair.is_some()) {
            separate::confirm(&mut row, o.pair.clone());
            row.lease_mac.clone_from(&o.lease_mac);
        }
        // No request came before, whose counter would say what is old: calls from before now are.
        row.counter = now.saturating_sub(300).saturating_mul(1000);
        // No administrator looked at the new key: it gets none of the reads that the old one had, and a
        // thief with the token would do the same, so the change is told.
        if old.is_some() {
            row.find(
                "key_changed",
                now,
                "the companion got a new key with its companion token".to_owned(),
            );
        }
        let key = super::fingerprint(&row.key);
        put_new(src, &id, row, old, &who).await?;
        auth_of(src)?.record(
            &wrendns_api::auth::Actor::system("companion scope names:own"),
            "name_grant.approve",
            &id,
            &json!({ "names": name_grant::names(&id, &label, &zone), "replaces": old.is_some() }),
        );
        if old.is_some() {
            auth_of(src)?.record(
                &wrendns_api::auth::Actor::system("companion scope names:own"),
                "name_grant.key_changed",
                &id,
                &json!({ "key": key, "by": "token" }),
            );
        }
    }
    Ok(NameGrantPaired {
        issuer: old.filter(|_| same).map_or(issuer, |o| o.issuer.clone()),
        names: name_grant::names(&id, &label, &zone),
        members: src.name_grants.told_members(),
    })
}

/// REQ: API-917 - the list, on the node that decides.
pub(crate) async fn list(src: &Arc<Sources>) -> Result<NameGrantList, Problem> {
    let cfg = src.config.load_full();
    let now = wrendns_verdict::unix_now();
    let held = held_rows(src).await?;
    let mut out = shown_list(src, &cfg, &held, &src.name_grants.all_live(), now);
    out.window = Some(src.name_grants.window(now));
    out.unreadable = unreadable(src).await?;
    if out.blocked.is_none() && held.len() >= MAX_GRANTS {
        out.blocked = Some("full".to_owned());
        out.blocked_detail = Some(full().detail);
    }
    Ok(out)
}

/// `held` as shown on this node, without the window.
pub(crate) fn shown_list(
    src: &Sources,
    cfg: &Config,
    held: &[(String, Row)],
    live: &HashMap<String, super::desk::Live>,
    now: u64,
) -> NameGrantList {
    let why = blocked(src, cfg);
    let view = View::of(src);
    NameGrantList {
        blocked: why.as_ref().map(|(w, _)| (*w).to_owned()),
        blocked_detail: why.map(|(_, p)| p.detail),
        zone: name_grant::zone(cfg),
        window: None,
        discovery: Some(super::beacon::shown(src)),
        grants: held
            .iter()
            .map(|(id, r)| {
                let mut i = info(id, r, live.get(id), cfg, now);
                i.certificate = certificate::info(&view, id, r, signed(now));
                named(src, i)
            })
            .collect(),
        unreadable: Vec::new(),
        max: u32::try_from(MAX_GRANTS).unwrap_or(u32::MAX),
        password_needed: false,
    }
}

/// The node itself as the one that took a call.
pub(crate) fn this_node(src: &Sources) -> Result<TakenBy, Problem> {
    let spki = super::cluster::own_spki(&src.config.load()).ok_or_else(|| {
        Problem::new(
            Code::InsecureTransport,
            "this node's web UI has no HTTPS certificate of its own, so no companion can check it",
        )
    })?;
    Ok(TakenBy {
        node: crate::companion_keys::node_name_of(src),
        spki,
        interfaces: rules::own_interfaces(),
    })
}
