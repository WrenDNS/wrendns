// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, DNS-010 (ADR-1237 points 3 and 5 to 8) - a companion's calls, on the node that decides. The
//! signature, the counter and every rule are checked here, whichever node took the call in.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use wrendns_api::name_grants::model::{
    CompanionCall, CompanionOp, CompanionReply, NameGrantAnswer, NameGrantAsk, NameGrantAsked,
    NameGrantNewKey, NameGrantRecords, NameGrantResult, NameGrantRevealed, SignedCall, known_reads,
};
use wrendns_api::name_grants::{RESERVED_IDS, proof};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::name_grant::{self, DEFAULT_TTL, RecordSet, Service};

use super::desk::{Outcome, Request, Taken, rfc3339};
use super::reads;
use super::rules::{self, Around, Asker, OnInterface};
use super::separate::{self, Pair};
use super::store::{self, Heard, NextKey, Row, Set, Stopped, Waiting};
use super::{
    Change, auth_of, certificate, certificate_ops, commit, companion_actor, decides_here, on_state,
    shown_records,
};
use crate::companions::{HostsIndex, ZoneIndex};
use crate::http::Sources;

/// REQ: API-917 (ADR-1237 point 21) - how far a counter may be from this node's clock, before and after. A call
/// that was held back is worth nothing after this time, also at a new primary or after a restore,
/// which don't know the last counter. A host without a time service is wrong by less, and the answer
/// tells the time to one that isn't. (Kerberos has the same 5 minutes for the same reason.)
pub(crate) const NEAR_MS: u64 = 300_000;
/// A new key that isn't used within this time lapses.
pub(crate) const KEY_LAPSES: u64 = 3600;

/// The node that took a call in, as the primary knows it.
#[derive(Debug, Clone)]
pub(crate) struct TakenBy {
    pub(crate) node: String,
    pub(crate) spki: [u8; 32],
    pub(crate) interfaces: Vec<OnInterface>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn removed() -> Problem {
    Problem::new(
        Code::NameGrantRemoved,
        "this companion may not set names any more",
    )
    .hint("Delete the key and ask for a new approval.")
}

fn bad_signature() -> Problem {
    Problem::new(
        Code::Unauthorized,
        "the signature isn't this companion's, or something of the call was changed on its way",
    )
}

/// REQ: API-917 (section 6) - a counter has to be higher than the last one, so no call counts twice, and near
/// this node's time, so none counts late. The reason is what the companion goes on from: the higher
/// of the last counter and the time.
fn check_counter(counter: u64, last: u64) -> Result<(), Problem> {
    let now = now_ms();
    let from = last.max(now).to_string();
    if counter <= last {
        return Err(Problem::new(
            Code::NameCounterOld,
            format!("the counter must be higher than the last one ({last})"),
        )
        .reason(from));
    }
    if counter < now.saturating_sub(NEAR_MS) {
        return Err(Problem::new(
            Code::NameCounterOld,
            format!("the call is more than 5 minutes old; the time here is {now}"),
        )
        .reason(from));
    }
    if counter > now.saturating_add(NEAR_MS) {
        return Err(Problem::invalid(format!(
            "the counter is more than 5 minutes ahead: the companion's clock is wrong; the time here is {now}"
        ))
        .field("counter")
        .reason(from));
    }
    Ok(())
}

fn issuer(src: &Sources) -> Result<String, Problem> {
    crate::companion_keys::ensure_registry_id(src).map(|id| format!("wrendns:reg:{id}"))
}

pub(crate) async fn run(
    src: &Arc<Sources>,
    by: TakenBy,
    call: CompanionCall,
) -> Result<CompanionReply, Problem> {
    decides_here(src)?;
    // REQ: API-006 - as for every change: nothing changes that the audit log can't tell.
    let auth = auth_of(src)?;
    tokio::task::spawn_blocking(move || auth.audit_ready())
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))??;
    // What a signed call states is judged against its request or grant, which only this node knows.
    let source = call.source.to_canonical();
    match call.op {
        CompanionOp::Ask { ask } => take_request(src, by, ask, source).await,
        CompanionOp::Reveal { request, reveal } => {
            let now = wrendns_verdict::unix_now();
            let ends = src
                .name_grants
                .reveal(&request, &reveal.nonce_c, source, now)?;
            Ok(CompanionReply::Revealed(NameGrantRevealed {
                expires: rfc3339(ends),
            }))
        }
        CompanionOp::Result { request, call } => result(src, &request, &call, source),
        CompanionOp::Records { id, call } => records(src, &by, &id, &call, source).await,
        CompanionOp::SignOff { id, call } => sign_off(src, &id, &call, source).await,
        CompanionOp::GiveUp { id, call } => give_up(src, &id, &call, source).await,
        CompanionOp::NewKey { id, call } => new_key(src, &id, &call, source).await,
        CompanionOp::PutCertificate { id, call } => {
            certificate_ops::put(src, &id, &call, source).await
        }
        CompanionOp::Certificate { id, call } => {
            certificate_ops::get(src, &id, &call, source).await
        }
        CompanionOp::DropCertificate { id, call } => {
            certificate_ops::drop_it(src, &id, &call, source).await
        }
        CompanionOp::Devices { id, call } => reads::devices(src, &by, &id, &call, source).await,
        CompanionOp::HomeAssistant { id, call } => {
            reads::home_assistant(src, &id, &call, source).await
        }
    }
}

// ---- the request

/// What is wrong with the form of a request. Its label may be one that an administrator has to change.
fn check_ask(ask: &NameGrantAsk) -> Result<(), Problem> {
    let bad =
        |field: &str, why: &str| Err(Problem::invalid(format!("`{field}`: {why}")).field(field));
    if !wrendns_config::companion::valid_companion_id(&ask.id)
        || RESERVED_IDS.contains(&ask.id.as_str())
    {
        return bad(
            "id",
            "2 to 32 lowercase letters, digits and hyphens, beginning with a letter",
        );
    }
    if wrendns_config::device_label(&ask.label).as_deref() != Some(ask.label.as_str()) {
        return bad(
            "label",
            "one host label: lowercase letters, digits and single hyphens",
        );
    }
    let name = &ask.display_name;
    if name.trim().is_empty()
        || name.chars().count() > 64
        || name
            .chars()
            .any(crate::companion_blocks::is_disallowed_reason_char)
    {
        return bad("displayName", "1 to 64 characters");
    }
    if ask.mac.as_deref().is_some_and(|m| !proof::is_mac(m)) {
        return bad("mac", "like 02:00:5e:10:00:01, in lowercase");
    }
    if proof::octets::<32>(&ask.public_key).is_none() {
        return bad("publicKey", "an Ed25519 public key: 32 octets in base64url");
    }
    if proof::octets::<32>(&ask.commit).is_none() {
        return bad("commit", "32 octets in base64url");
    }
    // REQ: API-918
    if ask.certificate.is_some_and(|c| c.port == 0) {
        return bad(
            "certificate",
            "the port where it serves HTTPS, from 1 to 65535",
        );
    }
    Ok(())
}

async fn take_request(
    src: &Arc<Sources>,
    by: TakenBy,
    mut ask: NameGrantAsk,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let now = wrendns_verdict::unix_now();
    src.name_grants.takes(source, now)?;
    check_ask(&ask)?;
    separate::settle_ask(&mut ask, source)?;
    ask.reads = known_reads(&ask.reads);
    let cfg = src.config.load_full();
    let hosts = HostsIndex::read_blocking(&cfg).await;
    let zones = ZoneIndex::read_blocking(&cfg).await;
    let around = Around::of(src, &by.interfaces, &hosts, &zones);
    rules::check_address(source, ask.mac.as_deref(), &around)?;
    let mut detail = json!({ "displayName": ask.display_name, "label": ask.label, "mac": ask.mac, "node": by.node, "reads": ask.reads });
    if ask.separate_address {
        separate::every_member_knows(src)?;
        let held = on_state(&auth_of(src)?, super::stored).await?;
        let to = ask.address.parse().unwrap_or(source);
        separate::check_second(to, &around, &held, &ask.id)?;
        detail["reachedAt"] = json!(ask.address);
    }
    let issuer = issuer(src)?;
    let id = ask.id.clone();
    let taken = Taken {
        node: by.node,
        spki: by.spki,
        issuer: issuer.clone(),
    };
    let (request_id, nonce, ends) = src.name_grants.ask(ask, source, taken, now)?;
    auth_of(src)?.record(
        &companion_actor(&id, source),
        "name_grant.request",
        &id,
        &detail,
    );
    Ok(CompanionReply::Asked(NameGrantAsked {
        request_id,
        nonce_n: proof::text(&nonce),
        issuer,
        expires: rfc3339(ends),
    }))
}

fn result(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let now = wrendns_verdict::unix_now();
    let gone = || Problem::not_found("this request has ended: ask again");
    let r: Request = src.name_grants.request(id, now).ok_or_else(gone)?;
    let h = &call.header;
    let message = h.message(&call.method, &call.path, call.body.as_bytes(), &r.issuer);
    if h.id != r.ask.id
        || call.method != "GET"
        || call.path != format!("/api/v1/name-grants/requests/{id}")
        || !proof::verified(&r.ask.public_key, &message, &h.signature)
    {
        return Err(bad_signature());
    }
    // REQ: API-917 (ADR-1243) - it states where it is reached, and with a second address calls from the first.
    let other = r.ask.separate_address;
    let stated = if other { separate::reached(&r) } else { source };
    if h.address.to_canonical() != stated || (other && source != r.source) {
        return Err(Problem::new(
            Code::AddressRefused,
            "the companion's address isn't the one of its request",
        )
        .reason("not_the_source")
        .hint(separate::HINT));
    }
    check_counter(h.counter, r.counter)?;
    src.name_grants.request_counter(id, h.counter, now);
    let mut out = NameGrantResult {
        state: "waiting".to_owned(),
        names: Vec::new(),
        members: Vec::new(),
        reads: Vec::new(),
    };
    match r.outcome {
        Outcome::Waiting => {}
        Outcome::Refused => "refused".clone_into(&mut out.state),
        Outcome::Approved => {
            // The grant may have been removed since, or replaced.
            let state = auth_of(src)?;
            let row = super::stored_row(state.state(), &r.ask.id)?
                .filter(|r2| r2.key == r.ask.public_key)
                .ok_or_else(removed)?;
            "approved".clone_into(&mut out.state);
            out.names = names_of(src, &r.ask.id, &row);
            out.members = src.name_grants.told_members();
            out.reads = known_reads(&row.reads);
        }
    }
    Ok(CompanionReply::Result(out))
}

fn names_of(src: &Sources, id: &str, r: &Row) -> Vec<String> {
    name_grant::zone(&src.config.load())
        .map(|z| name_grant::names(id, &r.label, &z))
        .unwrap_or_default()
}

// ---- the signed calls of a grant

/// Which key of the grant signed the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    Current,
    /// The new key, for the first time.
    Next,
}

/// REQ: API-917 (section 6) - checks the call against the grant's keys. A key that ended is told so; any other
/// signature is only wrong, so that a node in the middle can't make a companion give its key up by
/// spoiling a call.
fn signer(r: &Row, call: &SignedCall, now: u64) -> Result<Signer, Problem> {
    let h = &call.header;
    let message = h.message(&call.method, &call.path, call.body.as_bytes(), &r.issuer);
    let by = |key: &str| proof::verified(key, &message, &h.signature);
    if by(&r.key) {
        return Ok(Signer::Current);
    }
    if let Some(n) = &r.next_key
        && by(&n.key)
    {
        return if now.saturating_sub(n.at) <= KEY_LAPSES {
            Ok(Signer::Next)
        } else {
            Err(Problem::new(
                Code::Unauthorized,
                "the new key wasn't used within an hour, so the old one stays",
            )
            .reason("new_key_lapsed"))
        };
    }
    if r.ended.iter().any(|k| by(k)) {
        return Err(removed());
    }
    Err(bad_signature())
}

/// A call that is this companion's, new, and from the start that may set its names.
pub(super) struct Admitted {
    pub(super) row: Row,
    /// The row has to be stored whatever the call asks for: a new key came into use, or two copies run.
    pub(super) dirty: bool,
    /// REQ: API-917 (ADR-1243) - another pair of addresses than the grant's.
    pub(super) changed: Option<Pair>,
}

/// Everything that is checked before what a call wants. The caller holds [`super::desk::Desk::turn`].
#[allow(clippy::too_many_lines)] // one check after the other, in the order of the design
pub(super) async fn admit(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    (method, path): (&str, &str),
    source: IpAddr,
) -> Result<Admitted, Problem> {
    let now = wrendns_verdict::unix_now();
    let auth = auth_of(src)?;
    let h = &call.header;
    let wanted = id.to_owned();
    let (row, kept) = on_state(&auth, move |state| {
        let row = super::stored_row(state, &wanted)?;
        Ok((row, store::heard(state, &wanted)))
    })
    .await?;
    let mut row = row.ok_or_else(removed)?;
    if h.id != id || call.method != method || call.path != path {
        return Err(bad_signature());
    }
    let by = signer(&row, call, now)?;
    let changed = separate::stated(&row, h.address, source)?;
    // Without a note this node became the primary only now.
    let first = || kept.unwrap_or_else(|| row.heard_before(now));
    let last = src
        .name_grants
        .live(id, first, |l| l.heard.counter)
        .max(row.counter);
    check_counter(h.counter, last)?;
    // From here the call is spent, whatever becomes of it.
    let mac = rules::Tables::of(src).mac_of(source);
    let heard = src.name_grants.live(id, first, |l| {
        l.heard.counter = h.counter;
        let heard = l.copies.hear(&h.instance, source, now);
        // REQ: API-917 (ADR-1243) - silence goes by the confirmed address that calls come from.
        if heard.is_ok() && changed.is_none() {
            l.heard.at = now;
            // While the records are stopped, the address may be another device's.
            if mac.is_some() && row.stopped.is_none() {
                l.lease_mac = mac;
            }
        }
        (heard, l.heard, l.copies.conflict())
    });
    let (heard, note, conflict) = heard;
    let named = id.to_owned();
    on_state(&auth, move |state| {
        store::note_heard(state, &named, note).map_err(Problem::internal)
    })
    .await?;
    let mut dirty = false;
    let (new, refused) = match heard {
        Ok(new) => (new, false),
        Err((_, new)) => (new, true),
    };
    if new && let Some(c) = conflict {
        let text = format!(
            "two copies with the same key run at {} and {}; the records of the first stay",
            c.first, c.other
        );
        auth.record(
            &companion_actor(id, source),
            "name_grant.conflict",
            id,
            &json!({ "first": c.first, "other": c.other }),
        );
        row.find("in_use", now, text);
        dirty = true;
    }
    if refused {
        if dirty {
            let change = Change {
                puts: vec![(id.to_owned(), row)],
                ..Change::default()
            };
            commit(src, change, &format!("companion:{id}")).await?;
        }
        return Err(Problem::new(
            Code::NameGrantInUse,
            "another copy of this companion uses the same key and was there first",
        )
        .hint("Give each copy its own data volume and its own approval."));
    }
    if by == Signer::Next
        && let Some(n) = row.next_key.take()
    {
        row.end_key(n.key);
        row.want_key = false;
        row.counter = h.counter;
        row.find(
            "key_changed",
            now,
            format!("the companion uses a new key since a call from {source}"),
        );
        auth.record(
            &companion_actor(id, source),
            "name_grant.key_changed",
            id,
            &json!({ "key": super::fingerprint(&row.key) }),
        );
        dirty = true;
    }
    Ok(Admitted {
        row,
        dirty,
        changed,
    })
}

pub(super) fn on_hold() -> Problem {
    Problem::new(
        Code::NameGrantOnHold,
        "WrenDNS was restored from a backup: an administrator confirms this companion before it changes anything",
    )
    .hint("Its records of the backup are answered meanwhile. Confirm it in Settings, Companions.")
    .retry_after(60)
}

async fn answer(
    src: &Arc<Sources>,
    id: &str,
    r: &Row,
    source: IpAddr,
    state: &str,
    unconfirmed: Vec<String>,
) -> Result<CompanionReply, Problem> {
    Ok(CompanionReply::Answer(NameGrantAnswer {
        state: state.to_owned(),
        names: names_of(src, id, r),
        records: r.answered().map(shown_records),
        unconfirmed,
        new_key_wanted: r.want_key,
        members: src.name_grants.told_members(),
        reads: known_reads(&r.reads),
        // REQ: API-918 - so the companion learns of every change without a poll of its own.
        certificate: certificate::brief(src, id, r, certificate::Place::of(r, source)).await?,
    }))
}

/// The set that the companion sent, with every address that it names.
fn parse_set(id: &str, body: &str) -> Result<RecordSet, Problem> {
    let r: NameGrantRecords =
        serde_json::from_str(body).map_err(|e| Problem::invalid(format!("the body: {e}")))?;
    let mut addresses = Vec::new();
    for a in &r.addresses {
        let ip: IpAddr = a
            .parse()
            .map_err(|_| Problem::invalid(format!("`{a}` is no IP address")).field("addresses"))?;
        let ip = ip.to_canonical();
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }
    addresses.sort_unstable();
    let set = RecordSet {
        addresses,
        tcp: Service {
            ports: r.tcp.ports,
            txt: r.tcp.txt,
        },
        udp: Service {
            ports: r.udp.ports,
            txt: r.udp.txt,
        },
        ttl: r.ttl.unwrap_or(DEFAULT_TTL),
    };
    match set.problem(id) {
        Some(why) => Err(Problem::invalid(why)),
        None => Ok(set),
    }
}

pub(super) async fn save(
    src: &Arc<Sources>,
    id: &str,
    mut row: Row,
    records: Vec<String>,
) -> Result<(), Problem> {
    // The companion's own call: the row says when it was heard, for the next primary.
    row.seen = wrendns_verdict::unix_now();
    let change = Change {
        puts: vec![(id.to_owned(), row)],
        records,
        ..Change::default()
    };
    commit(src, change, &format!("companion:{id}")).await
}

/// REQ: API-917, DNS-010 (sections 3 to 5) - the whole set, replaced in one step.
async fn records(
    src: &Arc<Sources>,
    by: &TakenBy,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let path = format!("/api/v1/name-grants/{id}/records");
    let admitted = admit(src, id, call, ("PUT", &path), source).await?;
    // A key change or a finding is kept even when the set is refused.
    let done = set_records(src, by, id, call, source, &admitted).await;
    let Admitted { row, dirty, .. } = admitted;
    if done.is_err() && dirty {
        save(src, id, row, Vec::new()).await?;
    }
    done
}

#[allow(clippy::too_many_lines)] // one decision after the other, in the order of the design
async fn set_records(
    src: &Arc<Sources>,
    by: &TakenBy,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
    admitted: &Admitted,
) -> Result<CompanionReply, Problem> {
    let now = wrendns_verdict::unix_now();
    let h = &call.header;
    let Admitted {
        row,
        dirty,
        changed,
    } = admitted;
    let (dirty, changed) = (*dirty, changed.as_ref());
    let asked = parse_set(id, &call.body)?;
    // What the companion states, which `admit` judged: the call's own address unless the grant has a pair.
    let to = h.address.to_canonical();
    let other = to != source;
    if !asked.addresses.contains(&to) {
        return Err(Problem::new(
            Code::AddressRefused,
            format!("the address that the companion is reached at, {to}, isn't in the set"),
        )
        .reason("not_the_source"));
    }
    let cfg = src.config.load_full();
    let zone = name_grant::zone(&cfg).ok_or_else(|| {
        Problem::new(
            Code::Conflict,
            "WrenDNS has no domain for the home's devices now, so there are no names to answer",
        )
        .hint("An administrator sets it: Settings, Local DNS, the domain for device names.")
    })?;
    let hosts = HostsIndex::read_blocking(&cfg).await;
    let zones = ZoneIndex::read_blocking(&cfg).await;
    let around = Around::of(src, &by.interfaces, &hosts, &zones);
    // REQ: API-917 (ADR-1243) - with a second address the companion's MAC says nothing about either.
    let paired = row.pair.is_some();
    let stated_mac = h.mac.clone().filter(|_| !paired);
    let mac = stated_mac.as_deref();
    rules::check_address(source, mac, &around)?;
    if other {
        let held = on_state(&auth_of(src)?, super::stored).await?;
        separate::check_second(to, &around, &held, id)?;
    }

    // REQ: API-917 (decision 3) - only an address that a call came from: this one, and those that are
    // registered already and still may be.
    let known = |ip: &IpAddr| {
        let has = |s: Option<&Set>| s.is_some_and(|s| s.addresses.contains(ip));
        has(row.set.as_ref()) || has(row.waiting.as_ref().map(|w| &w.set))
    };
    let (addresses, left): (Vec<IpAddr>, Vec<IpAddr>) = asked.addresses.iter().partition(|ip| {
        // A pair has one address; no other counts.
        **ip == to || (!paired && known(ip) && rules::check_address(**ip, mac, &around).is_ok())
    });
    let unconfirmed: Vec<String> = left.iter().map(ToString::to_string).collect();
    let set = RecordSet { addresses, ..asked };
    let want = Set::of(&set);

    let same = |have: Option<&Set>, have_mac: Option<&str>| have == Some(&want) && have_mac == mac;
    // REQ: API-917 (ADR-1243) - a call proves only the first address of a pair.
    let taken = separate::taken_over(row, &around.tables);
    if changed.is_none()
        && same(row.set.as_ref(), row.mac.as_deref())
        && (row.on_hold || (row.stopped.is_none() && row.waiting.is_none() && taken.is_none()))
    {
        src.name_grants
            .live(id, Heard::default, |l| l.may_repeat(source.is_ipv4(), now))?;
        if dirty {
            save(src, id, row.clone(), Vec::new()).await?;
        }
        return answer(src, id, row, source, "active", unconfirmed).await;
    }
    if row.on_hold {
        return Err(on_hold());
    }
    if let Some(w) = &row.waiting
        && w.set == want
        && w.mac.as_deref() == mac
        && changed.is_none_or(|c| w.pair.as_ref().is_some_and(|p| p.same_addresses(c)))
    {
        src.name_grants
            .live(id, Heard::default, |l| l.may_repeat(source.is_ipv4(), now))?;
        if dirty {
            save(src, id, row.clone(), Vec::new()).await?;
        }
        return answer(src, id, row, source, "waiting_for_admin", unconfirmed).await;
    }
    src.name_grants
        .live(id, Heard::default, |l| l.may_change(now))?;

    let mut mine = vec![to];
    if other {
        mine.push(source);
    }
    mine.extend(row.set.iter().flat_map(|s| s.addresses.iter().copied()));
    let protected = crate::companion_blocks::all_protected_names(src, &cfg);
    let mut found = rules::find(
        &cfg,
        &src.file_config.load(),
        &protected,
        &around.tables,
        (&hosts, &zones),
        &zone,
        &row.label,
        &Asker {
            id,
            mac,
            addresses: &mine,
        },
    );
    // Once its names are set they are reserved, and no device gets them. Were a device's name still in the
    // way, any device could stop the companion's next change by calling itself the same.
    if row.updated != 0 {
        found.obstacles.retain(|o| !rules::is_about_device(o));
    }
    if let Some(p) = found.refusal() {
        return Err(p);
    }
    let names = name_grant::names(id, &row.label, &zone);
    let take = rules::takeover(&cfg, &names, &set)?;

    let mut next = row.clone();
    let before = next.set.clone();
    let moved = before
        .as_ref()
        .is_some_and(|b| want.addresses.iter().any(|ip| !b.addresses.contains(ip)));
    next.counter = h.counter;
    h.instance.clone_into(&mut next.instance);
    let actor = companion_actor(id, source);
    let auth = auth_of(src)?;
    // REQ: API-917 (ADR-1237 point 21) - records that stopped because of silence don't come back by a call from an
    // address that another MAC has now, when the companion states none to compare.
    let strangers = taken.is_some()
        || separate::strangers(row, &around.tables)
        || !paired
            && matches!(row.stopped, Some(Stopped::AddressLost | Stopped::Silent))
            && mac.is_none()
            && around.tables.mac_of(source).is_some()
            && row
                .mac
                .as_deref()
                .or(row.lease_mac.as_deref())
                .is_some_and(|was| around.tables.bound(Some(&source), Some(was)).is_none());
    // REQ: API-917 (ADR-1243) - another pair always waits, whatever *Ask me first* says.
    if changed.is_some() || (moved && next.ask_first) || strangers {
        let pair = changed
            .or(row.pair.as_ref())
            .map(|p| Pair::new(p.from, p.to, &around.tables));
        let from = changed.map(|p| p.from);
        next.waiting = Some(Waiting {
            set: want.clone(),
            mac: stated_mac.clone(),
            at: now,
            pair,
        });
        // The answered address is another device's: it is not answered while this waits.
        if let Some(by) = taken.as_ref().filter(|_| next.stopped.is_none()) {
            separate::stop_taken(&mut next, by, now);
        }
        let text = answer(src, id, &next, source, "waiting_for_admin", unconfirmed).await?;
        save(src, id, next, Vec::new()).await?;
        auth.record(
            &actor,
            "name_grant.address_waits",
            id,
            &json!({ "addresses": want.addresses, "mac": stated_mac, "callsFrom": from }),
        );
        return Ok(text);
    }
    if !moved && before.is_some() && next.mac.as_deref() != mac {
        next.find(
            "new_machine",
            now,
            format!(
                "another MAC at the same address: {} became {}. A container that was made again looks like this, and so does another device that took the address",
                next.mac.as_deref().unwrap_or("no MAC"),
                mac.unwrap_or("no MAC"),
            ),
        );
    }
    if moved && next.mac.as_deref() != mac {
        let was = before
            .as_ref()
            .map_or_else(String::new, |b| list(&b.addresses));
        next.find(
            "new_machine",
            now,
            format!(
                "a new address and a new MAC at once: {was} ({}) became {} ({}). A container that was made again looks like this, and so does a copied key",
                next.mac.as_deref().unwrap_or("no MAC"),
                list(&want.addresses),
                mac.unwrap_or("no MAC"),
            ),
        );
    }
    next.mac.clone_from(&stated_mac);
    next.lease_mac = around
        .tables
        .mac_of(source)
        .or_else(|| next.lease_mac.take().filter(|_| !moved));
    // Never another MAC than before: that would have waited above.
    separate::learn(&mut next, &around.tables, now);
    next.set = Some(want.clone());
    next.stopped = None;
    next.waiting = None;
    next.updated = now;
    let text = answer(src, id, &next, source, "active", unconfirmed).await?;
    save(src, id, next, take.clone()).await?;
    auth.record(
        &actor,
        "name_grant.records",
        id,
        &json!({
            "from": before.as_ref().map(shown_records),
            "to": shown_records(&want),
            "takenOver": take,
        }),
    );
    Ok(text)
}

fn list(ips: &[IpAddr]) -> String {
    let all: Vec<String> = ips.iter().map(ToString::to_string).collect();
    all.join(", ")
}

async fn sign_off(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let path = format!("/api/v1/name-grants/{id}/records");
    let Admitted {
        mut row,
        dirty,
        changed,
    } = admit(src, id, call, ("DELETE", &path), source).await?;
    let may = separate::only_the_pair(changed.as_ref())
        .and_then(|()| if row.on_hold { Err(on_hold()) } else { Ok(()) });
    if let Err(p) = may {
        if dirty {
            save(src, id, row, Vec::new()).await?;
        }
        return Err(p);
    }
    if row.set.is_none() && row.stopped == Some(Stopped::SignedOff) && !dirty {
        return answer(src, id, &row, source, "signed_off", Vec::new()).await;
    }
    let before = row.set.take();
    row.stopped = Some(Stopped::SignedOff);
    row.waiting = None;
    row.counter = call.header.counter;
    // Not before the first set: whether a device has the name is looked at then.
    if before.is_some() {
        row.updated = wrendns_verdict::unix_now();
    }
    let text = answer(src, id, &row, source, "signed_off", Vec::new()).await?;
    save(src, id, row, Vec::new()).await?;
    auth_of(src)?.record(
        &companion_actor(id, source),
        "name_grant.sign_off",
        id,
        &json!({ "from": before.as_ref().map(shown_records) }),
    );
    Ok(text)
}

async fn give_up(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let path = format!("/api/v1/name-grants/{id}");
    let Admitted {
        mut row,
        dirty,
        changed,
    } = admit(src, id, call, ("DELETE", &path), source).await?;
    let may = separate::only_the_pair(changed.as_ref())
        .and_then(|()| if row.on_hold { Err(on_hold()) } else { Ok(()) });
    if let Err(p) = may {
        if dirty {
            save(src, id, row, Vec::new()).await?;
        }
        return Err(p);
    }
    end(src, id, &format!("companion:{id}")).await?;
    auth_of(src)?.record(
        &companion_actor(id, source),
        "name_grant.remove",
        id,
        &json!({ "why": "given up by the companion" }),
    );
    row.set = None;
    answer(src, id, &row, source, "ended", Vec::new()).await
}

/// Ends the grant `id`: its records, the reservation and what was heard of it go in one step.
pub(crate) async fn end(src: &Arc<Sources>, id: &str, by: &str) -> Result<(), Problem> {
    let change = Change {
        removes: vec![id.to_owned()],
        ..Change::default()
    };
    commit(src, change, by).await?;
    src.name_grants.forget(id);
    let named = id.to_owned();
    on_state(&auth_of(src)?, move |state| {
        store::forget_heard(state, &named);
        Ok(())
    })
    .await
}

/// REQ: API-917 (section 6) - a new key, signed by the old one and by itself.
async fn new_key(
    src: &Arc<Sources>,
    id: &str,
    call: &SignedCall,
    source: IpAddr,
) -> Result<CompanionReply, Problem> {
    let _turn = src.name_grants.turn.lock().await;
    let path = format!("/api/v1/name-grants/{id}/key");
    let h = &call.header;
    // The start that set the records, before this call counts as one of its own.
    let running = src.name_grants.current_copy(id);
    let Admitted {
        mut row,
        dirty,
        changed,
    } = admit(src, id, call, ("POST", &path), source).await?;
    let checked = (|| {
        separate::only_the_pair(changed.as_ref())?;
        if row.on_hold {
            return Err(on_hold());
        }
        let at = row.pair.as_ref().map_or(source, |p| p.to);
        let registered = row.set.as_ref().is_some_and(|s| s.addresses.contains(&at));
        let same_start =
            running.as_deref() == Some(h.instance.as_str()) || row.instance == h.instance;
        if !(registered || same_start) {
            return Err(Problem::new(
                Code::Forbidden,
                "a new key comes from the registered address, or from the copy that set the records",
            ));
        }
        let k: NameGrantNewKey = serde_json::from_str(&call.body)
            .map_err(|e| Problem::invalid(format!("the body: {e}")))?;
        let message = proof::new_key_message(&row.issuer, id, &k.public_key, h.counter);
        if !proof::verified(&k.public_key, &message, &k.proof) {
            return Err(Problem::invalid("the new key's own signature is wrong").field("proof"));
        }
        if k.public_key == row.key || row.ended.contains(&k.public_key) {
            return Err(Problem::invalid("this key was used before").field("publicKey"));
        }
        Ok(k.public_key)
    })();
    let key = match checked {
        Ok(k) => k,
        Err(p) => {
            if dirty {
                save(src, id, row, Vec::new()).await?;
            }
            return Err(p);
        }
    };
    let detail = json!({ "key": super::fingerprint(&key) });
    row.next_key = Some(NextKey {
        key,
        at: wrendns_verdict::unix_now(),
    });
    row.counter = h.counter;
    let state = if row.answered().is_some() {
        "active"
    } else {
        "signed_off"
    };
    let text = answer(src, id, &row, source, state, Vec::new()).await?;
    save(src, id, row, Vec::new()).await?;
    auth_of(src)?.record(
        &companion_actor(id, source),
        "name_grant.key_sent",
        id,
        &detail,
    );
    Ok(text)
}
