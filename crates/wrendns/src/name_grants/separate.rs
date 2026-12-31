// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1243, issue #595) - a companion that is reached at another address than it calls from (a
//! container behind a bridge, or behind NAT). An administrator confirms the two at the approval, and the
//! grant keeps them: a call comes from the first and states the second. Any other two wait for an
//! administrator, and a companion without a confirmed pair states the address that its call comes from.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use wrendns_api::name_grants::model::NameGrantAsk;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;

use super::desk::Request;
use super::rules::{self, Around, Tables};
use super::store::{Row, Stopped, Waiting};
use crate::http::Sources;

/// What the 422 says to a companion that states another address than its call comes from.
pub(crate) const HINT: &str = "A companion that is reached at another address than it calls from (a container bridge or NAT) asks with `separateAddress: true`, and an administrator confirms both.";

/// The two addresses of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pair {
    /// Where its calls come from.
    pub(crate) from: IpAddr,
    /// Where it is reached: what its records have.
    pub(crate) to: IpAddr,
    /// The MAC that the router or the DHCP server gave for `to` while the companion was heard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) to_mac: Option<String>,
}

impl Pair {
    pub(crate) fn new(from: IpAddr, to: IpAddr, tables: &Tables) -> Self {
        Self {
            from,
            to,
            to_mac: tables.mac_of(to),
        }
    }

    pub(crate) fn same_addresses(&self, other: &Self) -> bool {
        (self.from, self.to) == (other.from, other.to)
    }
}

fn refused(detail: impl Into<String>, reason: &str) -> Problem {
    Problem::new(Code::AddressRefused, detail).reason(reason)
}

fn not_the_source() -> Problem {
    refused(
        "the companion's address isn't the one of the call",
        "not_the_source",
    )
    .hint(HINT)
}

/// REQ: API-917, CLU-010 (rule 8) - no pair is confirmed while a member would not take its calls.
pub(crate) fn every_member_knows(src: &Sources) -> Result<(), Problem> {
    crate::upgrade_gate::enforce(src.cluster.as_deref(), Feature::CompanionSeparateAddress).map_err(
        |why| {
            Problem::new(Code::UpgradeRequired, why)
                .hint("Upgrade the member named, then try again. DNS is unaffected.")
        },
    )
}

/// REQ: API-917 (ADR-1243 point 16) - a word among a row's reads that names no read: an administrator confirmed
/// two addresses. A build without pairs writes the word again and drops the pair, so the loss is seen.
const CONFIRMED: &str = "confirmed_pair";

/// What a grant is told when its pair was lost.
const LOST: &str = "a node of an older build wrote this companion's approval, and the two confirmed addresses were lost. It can't change its names until it is approved again";

/// Sets the pair that an administrator confirmed, or ends it.
pub(crate) fn confirm(r: &mut Row, pair: Option<Pair>) {
    r.reads.retain(|w| w != CONFIRMED);
    if pair.is_some() {
        r.reads.push(CONFIRMED.to_owned());
    }
    r.pair = pair;
}

/// The reads of a grant change: the word stays.
pub(crate) fn keep_mark(before: &Row, r: &mut Row) {
    if before.reads.iter().any(|w| w == CONFIRMED) {
        r.reads.push(CONFIRMED.to_owned());
    }
}

pub(crate) fn pair_lost(r: &Row) -> bool {
    r.pair.is_none() && r.reads.iter().any(|w| w == CONFIRMED)
}

/// Why the companion token can't give such a grant another key.
pub(crate) fn no_new_key() -> Problem {
    Problem::new(Code::Conflict, LOST).hint("Approve it again by its code, or remove it.")
}

/// Brings a request into one form: with `separateAddress`, `address` is another one than the call's, in its
/// shortest text, and no MAC is kept (the companion's says nothing about either address).
pub(crate) fn settle_ask(ask: &mut NameGrantAsk, source: IpAddr) -> Result<(), Problem> {
    let stated = ask
        .address
        .parse::<IpAddr>()
        .map_err(|_| Problem::invalid("`address` is no IP address").field("address"))?
        .to_canonical();
    if stated == source {
        ask.separate_address = false;
    } else if !ask.separate_address {
        return Err(not_the_source());
    }
    ask.address = stated.to_string();
    if ask.separate_address {
        ask.mac = None;
    }
    Ok(())
}

/// Where the companion of an open request is reached: what its code covers.
pub(crate) fn reached(r: &Request) -> IpAddr {
    r.ask
        .address
        .parse()
        .ok()
        .filter(|_| r.ask.separate_address)
        .unwrap_or(r.source)
}

/// REQ: API-917 (rule 5) - every check of an address, and that no other grant has it. A device that the router
/// knows there is no refusal: the page names it.
pub(crate) fn check_second(
    to: IpAddr,
    around: &Around,
    held: &[(String, Row)],
    id: &str,
) -> Result<(), Problem> {
    rules::check_address(to, None, around)?;
    let has = |r: &Row| {
        r.pair.as_ref().is_some_and(|p| p.to == to)
            || r.set.as_ref().is_some_and(|s| s.addresses.contains(&to))
    };
    match held.iter().find(|(g, r)| g != id && has(r)) {
        Some((g, _)) => Err(refused(
            format!("{to}: belongs to the companion `{g}`"),
            "another_grant",
        )),
        None => Ok(()),
    }
}

/// REQ: API-917 (rule 5) - the addresses of a pair that waited pass the checks again: the rules may say something
/// else by now. A global IPv6 address was judged with the prefixes of the node that took the call.
pub(crate) fn check_waiting(
    src: &Sources,
    pair: &Pair,
    around: &Around,
    held: &[(String, Row)],
    id: &str,
) -> Result<(), Problem> {
    let but_local = |r: Result<(), Problem>| match r {
        Err(p) if p.reason_of() != Some("not_local") => Err(p),
        _ => Ok(()),
    };
    but_local(rules::check_address(pair.from, None, around))?;
    if pair.to == pair.from {
        return Ok(());
    }
    every_member_knows(src)?;
    but_local(check_second(pair.to, around, held, id))
}

/// REQ: API-917 (rule 4) - what a signed call states, against its grant. `Some`: a companion with a pair calls
/// with another one, which only an administrator takes.
pub(crate) fn stated(r: &Row, stated: IpAddr, source: IpAddr) -> Result<Option<Pair>, Problem> {
    let stated = stated.to_canonical();
    if pair_lost(r) {
        return Err(refused(LOST, "pair_lost").hint("Ask for a new approval."));
    }
    match &r.pair {
        None if stated == source => Ok(None),
        None => Err(not_the_source()),
        Some(p) if (p.from, p.to) == (source, stated) => Ok(None),
        Some(_) => Ok(Some(Pair {
            from: source,
            to: stated,
            to_mac: None,
        })),
    }
}

/// What a call other than the records gets with another pair than the grant's.
pub(crate) fn only_the_pair(changed: Option<&Pair>) -> Result<(), Problem> {
    match changed {
        None => Ok(()),
        Some(_) => Err(refused(
            "this companion was confirmed with other addresses than this call's",
            "not_the_pair",
        )
        .hint("Set the records: the new addresses then wait for an administrator.")),
    }
}

/// The MAC that the router or the DHCP server gives `ip` to now, when `was` is none of those.
fn moved_on(tables: &Tables, ip: IpAddr, was: Option<&str>) -> Option<String> {
    was.filter(|w| tables.others(ip, w))?;
    tables.mac_of(ip)
}

/// REQ: API-917 (rule 6) - for a grant with a pair: the MAC that has one of its two addresses now although
/// another one had it, and that other one.
pub(crate) fn holder(r: &Row, tables: &Tables, known: Option<&str>) -> Option<(String, String)> {
    let p = r.pair.as_ref()?;
    [
        (p.from, known.or(r.lease_mac.as_deref())),
        (p.to, p.to_mac.as_deref()),
    ]
    .into_iter()
    .find_map(|(ip, was)| Some((moved_on(tables, ip, was)?, was?.to_owned())))
}

/// REQ: API-917 (rule 6) - the MAC that has the address where the companion is reached, when it was another
/// one. No call comes from that address, so nothing else says that it is still the companion's.
pub(crate) fn taken_over(r: &Row, tables: &Tables) -> Option<String> {
    let p = r.pair.as_ref()?;
    moved_on(tables, p.to, p.to_mac.as_deref())
}

/// REQ: API-917 (rule 6) - keeps the MAC of the address where the companion is reached, when the router learns of
/// it only after the approval. No call proves that it is the companion's, so an administrator is told, unless
/// it is the machine that the calls come from. Whether the row changed.
pub(crate) fn learn(r: &mut Row, tables: &Tables, now: u64) -> bool {
    let Some(p) = r.pair.as_mut().filter(|p| p.to_mac.is_none()) else {
        return false;
    };
    let Some(mac) = tables.mac_of(p.to) else {
        return false;
    };
    let to = p.to;
    p.to_mac = Some(mac.clone());
    if r.lease_mac.as_deref() != Some(mac.as_str()) {
        r.find(
            "new_machine",
            now,
            format!(
                "the router shows a device ({mac}) at {to}, where the companion is reached, for the first time. If that isn't the companion's machine, remove the companion"
            ),
        );
    }
    true
}

/// Stops the records, because `by` has the address where the companion is reached.
pub(crate) fn stop_taken(r: &mut Row, by: &str, now: u64) {
    r.stopped = Some(Stopped::AddressLost);
    r.find(
        "address_lost",
        now,
        format!(
            "not answered any more: another device ({by}) has the address where the companion is reached"
        ),
    );
}

/// REQ: API-917 - what a look at a grant with a pair finds before anything else, also while it is heard.
pub(crate) fn lose(r: &mut Row, tables: &Tables, now: u64) -> Option<&'static str> {
    if pair_lost(r) && !r.findings.iter().any(|f| f.kind == "pair_lost") {
        r.find("pair_lost", now, LOST.to_owned());
        return Some("name_grant.pair_lost");
    }
    r.answered()?;
    let by = taken_over(r, tables)?;
    stop_taken(r, &by, now);
    Some("name_grant.address_lost")
}

/// REQ: API-917 (ADR-1237 point 21) - records of a pair that stopped because of silence don't come back by a call
/// when one of the two addresses is another device's by now.
pub(crate) fn strangers(r: &Row, tables: &Tables) -> bool {
    matches!(r.stopped, Some(Stopped::AddressLost | Stopped::Silent))
        && holder(r, tables, None).is_some()
}

/// What the notice says of a change that waits. Of a pair it says each of the two addresses, changed or not.
pub(crate) fn waiting_notice(r: &Row, w: &Waiting) -> String {
    let name = &r.name;
    let (Some(was), Some(now)) = (&r.pair, &w.pair) else {
        let ips: Vec<String> = w.set.addresses.iter().map(ToString::to_string).collect();
        return format!(
            "{name} has a new address ({}) that waits for you",
            ips.join(", ")
        );
    };
    let part = |what: &str, was: IpAddr, now: IpAddr| {
        if was == now {
            format!("{what} {now} as before")
        } else {
            format!("{what} {now} now, not {was}")
        }
    };
    format!(
        "{name} waits for you: it {} and {}",
        part("calls from", was.from, now.from),
        part("is reached at", was.to, now.to)
    )
}
