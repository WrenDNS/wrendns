// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLU-015 (T36.10d; ADR-1232 point 6) - how many orders were made for each entry in the last
//! 7 days, so that the authority's weekly limit is never reached.
//!
//! The count is a node-managed kind (`acme_orders`), as the DNS-provider ledger is: the primary's rows
//! ride the signed manifest, and a replica that is promoted counts on from them. An older build
//! skips the kind. An order that can't be counted is not made.

use serde::{Deserialize, Serialize};
use wrendns_config::CertificateConfig;
use wrendns_config::certificate::COMPANIONS;
use wrendns_store::state::State;

use super::{DAY, HOUR};
use crate::http::Sources;

/// The managed kind of a row; its name is the entry's.
pub(crate) const KIND: &str = "acme_orders";
/// Let's Encrypt gives 5 certificates for one set of names in 7 days; a new order is refused here before
/// that. The staging service allows far more.
pub(super) const WEEKLY: usize = 5;
const WEEKLY_STAGING: usize = 30;
/// REQ: API-918 - the most orders for all companions together. The rest of what Let's Encrypt gives for a
/// domain is for the cluster and for other programs.
pub(crate) const COMPANIONS_WEEKLY: usize = 20;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Row {
    /// Unix seconds.
    orders: Vec<i64>,
}

/// Whether an order still counts. One that is a little ahead does: the clock was set back since.
pub(crate) fn counts(at: i64, now: i64) -> bool {
    at > now - 7 * DAY && at <= now + DAY
}

/// Whether one more order is allowed after `orders`.
pub(super) fn allowed(orders: &[i64], now: i64, staging: bool) -> Result<(), String> {
    let most = if staging { WEEKLY_STAGING } else { WEEKLY };
    within(
        orders,
        now,
        most,
        "the most Let's Encrypt gives for one set of names",
    )
}

/// Whether fewer than `most` of `orders` count now; `what` says what `most` is.
pub(crate) fn within(orders: &[i64], now: i64, most: usize, what: &str) -> Result<(), String> {
    let left: Vec<i64> = (orders.iter().copied())
        .filter(|t| counts(*t, now))
        .collect();
    match left.first() {
        Some(first) if left.len() >= most => Err(format!(
            "{} orders were made in the last 7 days, {what}: the next is possible in {} hours",
            left.len(),
            (first + 7 * DAY - now) / HOUR + 1
        )),
        _ => Ok(()),
    }
}

/// REQ: API-918 (design `companion-certificates`, section 3) - the orders for all companions, as they are kept.
pub(crate) fn of_companions(state: &State) -> Result<Vec<i64>, String> {
    let all = state.managed(KIND).map_err(|e| e.to_string())?;
    (all.iter().find(|m| m.name == COMPANIONS)).map_or(Ok(Vec::new()), |m| read(&m.body))
}

/// Those that count now.
pub(crate) fn for_companions(state: &State, now: i64) -> Result<Vec<i64>, String> {
    let mut orders = of_companions(state)?;
    orders.retain(|t| counts(*t, now));
    Ok(orders)
}

pub(crate) fn may_for_companions(state: &State, now: i64) -> Result<(), String> {
    room_for_companions(&of_companions(state)?, now)
}

/// Whether one more order for a companion is allowed after `orders`.
pub(crate) fn room_for_companions(orders: &[i64], now: i64) -> Result<(), String> {
    within(
        orders,
        now,
        COMPANIONS_WEEKLY,
        "the most WrenDNS orders for all companions",
    )
}

/// The row for the companions with one order more, or why there may be none.
pub(crate) fn one_more_for_companions(state: &State, now: i64) -> Result<String, String> {
    may_for_companions(state, now)?;
    let mut orders = for_companions(state, now)?;
    orders.push(now);
    serde_json::to_string(&Row { orders }).map_err(|e| e.to_string())
}

fn read(body: &str) -> Result<Vec<i64>, String> {
    serde_json::from_str(body)
        .map(|r: Row| r.orders)
        .map_err(|e| format!("the count of the orders can't be read: {e}"))
}

/// The orders that were made for the entry `name`.
pub(super) fn made(src: &Sources, name: &str) -> Result<Vec<i64>, String> {
    let auth = src.auth.get().ok_or("the node is starting")?;
    let all = auth.state().managed(KIND).map_err(|e| e.to_string())?;
    (all.iter().find(|m| m.name == name)).map_or(Ok(Vec::new()), |m| read(&m.body))
}

/// Whether a count is stored for the entry `name` and can't be read, which stops its orders.
pub(super) fn unreadable(src: &Sources, name: &str) -> bool {
    src.auth.get().is_some_and(|a| {
        (a.state().managed(KIND))
            .is_ok_and(|all| all.iter().any(|m| m.name == name && read(&m.body).is_err()))
    })
}

/// REQ: CLD-903 (ADR-1232 point 6) - removes a count that can't be read, on an admin's word. One that can
/// be read stays: nothing gets round the weekly limit.
pub(super) fn clear_unreadable(src: &Sources, name: &str) -> Result<(), String> {
    let auth = src.auth.get().ok_or("the node is starting")?;
    if !unreadable(src, name) {
        return Err("the count of the orders can be read, and the weekly limit stands".to_owned());
    }
    (auth.state().delete_managed(KIND, name, None))
        .map(|_| ())
        .map_err(|e| format!("the count can't be removed: {e}"))
}

/// Whether one more order for `e` is allowed now.
pub(super) fn may(src: &Sources, e: &CertificateConfig, now: i64) -> Result<(), String> {
    allowed(&made(src, e.name.as_str())?, now, e.staging)
}

/// Counts an order for `e`, before it is made: a crash must not make the cluster forget it. An error
/// when none is allowed, or when it can't be kept. Rows that count for nothing any more go.
pub(super) fn count(src: &Sources, e: &CertificateConfig, now: i64) -> Result<(), String> {
    let auth = src.auth.get().ok_or("the node is starting")?;
    let mut orders = made(src, e.name.as_str())?;
    for m in auth.state().managed(KIND).unwrap_or_default() {
        if m.name != e.name.as_str()
            && read(&m.body).is_ok_and(|o| !o.iter().any(|t| counts(*t, now)))
        {
            let _ = auth.state().delete_managed(KIND, &m.name, None);
        }
    }
    allowed(&orders, now, e.staging)?;
    orders.retain(|t| counts(*t, now));
    orders.push(now);
    let body = serde_json::to_string(&Row { orders }).map_err(|e| e.to_string())?;
    let at = u64::try_from(now).unwrap_or_default();
    auth.state()
        .put_managed(
            KIND,
            e.name.as_str(),
            &body,
            None,
            None,
            at,
            "system: certificates",
        )
        .map(|_| ())
        .map_err(|e| format!("the order can't be counted, so it is not made: {e}"))
}
