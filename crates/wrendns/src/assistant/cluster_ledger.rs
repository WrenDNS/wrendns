// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, CLU-004, CLU-010, CLU-015 (T59.2(b); ADR-1149; design sections 6.6, 9 and 12) -
//! persistent per-node assistant books, authoritative primary cluster RPCs (`assistant.ledger`
//! and `assistant.usage`), and replica fallback to the persisted 10% local allowance.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wrendns_api::assistant_api::AssistantStatus;
use wrendns_cluster::net::Cluster;
use wrendns_store::state::State;

use super::call::{BookKeeper, BoxFuture, ReserveError};
use super::ledger::{Allowance, AllowanceReport, Caps, Ledger, Refusal, Snapshot};
use super::store;
use crate::http::Sources;

/// Cluster order RPC for primary ledger mutations (`reserve`, `settle`, `release`, report).
pub(crate) const KIND_LEDGER: &str = "assistant.ledger";
/// Cluster read RPC returning the primary's live ledger snapshot.
pub(crate) const KIND_USAGE: &str = "assistant.usage";

const MAX_RPC_BYTES: usize = 64 * 1024;
const MAX_USAGE_REQ_BYTES: usize = 1024;
const LEDGER_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const USAGE_RPC_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "op")]
enum LedgerRpc {
    Reserve {
        person: String,
        amount: u64,
        caps: Caps,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowance_report: Option<AllowanceReport>,
    },
    Settle {
        id: u64,
        cost: Option<u64>,
    },
    Release {
        id: u64,
    },
    ReportAllowance {
        report: AllowanceReport,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "status")]
enum LedgerReply {
    Reserved { id: u64 },
    Refused { refusal: Refusal },
    Settled { charged: u64 },
    Released,
    Reported,
    Error { message: String },
}

#[derive(Debug, Default)]
struct NodeBooksInner {
    loaded: bool,
    was_primary: bool,
    loaded_version: u64,
    ledger: Ledger,
    allowance: Allowance,
    primary_unreachable: bool,
}

/// Per-node persistent wrapper around the primary ledger and this node's local allowance.
#[derive(Debug, Default)]
pub(crate) struct NodeBooks {
    inner: Mutex<NodeBooksInner>,
}

impl NodeBooks {
    fn lock(&self) -> std::sync::MutexGuard<'_, NodeBooksInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sync_with_store(g: &mut NodeBooksInner, state: &State, is_primary: bool, now: i64) {
        if !g.loaded {
            let mut allowance = store::load_allowance(state).unwrap_or_default();
            if allowance.settle_orphans(now) {
                let _ = store::save_allowance(state, &allowance);
            }
            g.allowance = allowance;
            g.loaded = true;
        }
        if is_primary {
            let disk_ver = store::version(state);
            if !g.was_primary || disk_ver != g.loaded_version {
                let mut ledger = store::load_ledger(state).unwrap_or_default();
                let mut ver = disk_ver;
                if ledger.settle_orphans(now)
                    && let Ok(next) = store::save_ledger(state, &ledger)
                {
                    ver = next;
                }
                g.ledger = ledger;
                g.loaded_version = ver;
                g.was_primary = true;
            }
        } else if g.was_primary {
            g.ledger = Ledger::default();
            g.loaded_version = 0;
            g.was_primary = false;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reserve_primary(
        &self,
        state: &State,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
        node: &str,
        allowance_report: Option<&AllowanceReport>,
    ) -> Result<u64, Refusal> {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, true, now);
        let mut dirty = g.ledger.reap_stale(now);
        if let Some(report) = allowance_report
            && g.ledger.record_allowance_report(now, node, report)
        {
            dirty = true;
        }
        let res = g.ledger.reserve_for(now, person, amount, caps, node);
        if res.is_ok() {
            dirty = true;
        }
        if dirty && let Ok(ver) = store::save_ledger(state, &g.ledger) {
            g.loaded_version = ver;
        }
        res
    }

    pub(crate) fn settle_primary(
        &self,
        state: &State,
        now: i64,
        id: u64,
        node: &str,
        cost: Option<u64>,
    ) -> u64 {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, true, now);
        let had = g.ledger.snapshot(now).open_reservations;
        let charged = g.ledger.settle_for(now, id, node, cost);
        let now_open = g.ledger.snapshot(now).open_reservations;
        if had != now_open
            && let Ok(ver) = store::save_ledger(state, &g.ledger)
        {
            g.loaded_version = ver;
        }
        charged
    }

    pub(crate) fn release_primary(&self, state: &State, now: i64, id: u64, node: &str) {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, true, now);
        let had = g.ledger.snapshot(now).open_reservations;
        let released = g.ledger.release_for(id, node);
        let now_open = g.ledger.snapshot(now).open_reservations;
        if (released || had != now_open)
            && let Ok(ver) = store::save_ledger(state, &g.ledger)
        {
            g.loaded_version = ver;
        }
    }

    pub(crate) fn report_allowance_primary(
        &self,
        state: &State,
        now: i64,
        node: &str,
        report: &AllowanceReport,
    ) -> bool {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, true, now);
        let changed = g.ledger.record_allowance_report(now, node, report);
        if changed && let Ok(ver) = store::save_ledger(state, &g.ledger) {
            g.loaded_version = ver;
        }
        changed
    }

    pub(crate) fn snapshot_primary(&self, state: &State, now: i64) -> Snapshot {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, true, now);
        if g.ledger.reap_stale(now)
            && let Ok(ver) = store::save_ledger(state, &g.ledger)
        {
            g.loaded_version = ver;
        }
        g.ledger.snapshot(now)
    }

    pub(crate) fn reserve_allowance(
        &self,
        state: &State,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
    ) -> Result<u64, Refusal> {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, false, now);
        let mut dirty = g.allowance.reap_stale(now);
        let res = g.allowance.reserve(now, person, amount, caps);
        if res.is_ok() {
            dirty = true;
        }
        if dirty {
            let _ = store::save_allowance(state, &g.allowance);
        }
        res
    }

    pub(crate) fn settle_allowance(
        &self,
        state: &State,
        now: i64,
        id: u64,
        cost: Option<u64>,
    ) -> u64 {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, false, now);
        let had = g.allowance.snapshot(now).open_reservations;
        let charged = g.allowance.settle(now, id, cost);
        let now_open = g.allowance.snapshot(now).open_reservations;
        if had != now_open {
            let _ = store::save_allowance(state, &g.allowance);
        }
        charged
    }

    pub(crate) fn release_allowance(&self, state: &State, now: i64, id: u64) {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, false, now);
        let had = g.allowance.snapshot(now).open_reservations;
        g.allowance.release(id);
        let now_open = g.allowance.snapshot(now).open_reservations;
        if had != now_open {
            let _ = store::save_allowance(state, &g.allowance);
        }
    }

    pub(crate) fn allowance_snapshot_and_flag(
        &self,
        state: Option<&State>,
        now: i64,
    ) -> (Snapshot, bool) {
        let mut g = self.lock();
        if let Some(st) = state {
            Self::sync_with_store(&mut g, st, false, now);
            if g.allowance.reap_stale(now) {
                let _ = store::save_allowance(st, &g.allowance);
            }
        }
        (g.allowance.snapshot(now), g.primary_unreachable)
    }

    pub(crate) fn allowance_report(&self, state: &State, now: i64) -> Option<AllowanceReport> {
        let mut g = self.lock();
        Self::sync_with_store(&mut g, state, false, now);
        if g.allowance.reap_stale(now) {
            let _ = store::save_allowance(state, &g.allowance);
        }
        g.allowance.report(now)
    }

    pub(crate) fn set_primary_unreachable(&self, unreachable: bool) {
        self.lock().primary_unreachable = unreachable;
    }
}

/// Returns this node's lazily initialized persistent assistant books.
pub(crate) fn books_of(src: &Sources) -> Arc<NodeBooks> {
    Arc::clone(src.assistant_books.get_or_init(Default::default))
}

fn is_primary_or_standalone(src: &Sources) -> bool {
    src.cluster.as_ref().is_none_or(|c| c.is_primary())
}

fn auth_state(src: &Sources) -> Option<Arc<State>> {
    src.auth.get().map(|a| Arc::clone(a.state()))
}

fn primary_caps_of(cfg: &wrendns_config::AssistantConfig) -> Result<Caps, String> {
    if !cfg.enabled {
        return Err("assistant is disabled on the primary".to_owned());
    }
    let Some(month) = cfg.monthly_cap_usd.filter(|c| c.is_finite() && *c > 0.0) else {
        return Err("assistant has no monthly cap configured on the primary".to_owned());
    };
    let day = cfg.daily_budget_usd.unwrap_or(month * 0.2);
    Ok(Caps::from_usd(month, day))
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn check_primary_full_member(cluster: &Cluster, peer: &str, what: &str) -> Result<(), String> {
    if !cluster.is_primary() {
        return Err(format!("only the primary handles {what}"));
    }
    if cluster.is_ephemeral() || cluster.identity.meta.witness {
        return Err(format!("witness and ephemeral nodes cannot serve {what}"));
    }
    if !crate::maintenance::full_member(&cluster.identity.registry(), peer) {
        return Err(format!("only a full member may call {what}"));
    }
    Ok(())
}

/// Primary RPC handler for `KIND_LEDGER` (`assistant.ledger`, order lane).
pub(crate) async fn handle_ledger(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    check_primary_full_member(&cluster, &peer, KIND_LEDGER)?;
    if body.len() > MAX_RPC_BYTES {
        return Err("assistant ledger request too large".to_owned());
    }
    let req: LedgerRpc =
        serde_json::from_slice(&body).map_err(|e| format!("bad assistant ledger request: {e}"))?;
    let Some(state) = auth_state(&src) else {
        let reply = LedgerReply::Error {
            message: "the primary's state store is not ready yet".to_owned(),
        };
        return serde_json::to_vec(&reply).map_err(|e| e.to_string());
    };
    let books = books_of(&src);
    let now = now_unix_secs();
    let cfg = src.config.load_full();
    let reply = tokio::task::spawn_blocking(move || match req {
        LedgerRpc::Reserve {
            person,
            amount,
            caps,
            allowance_report,
        } => {
            let auth_caps = match primary_caps_of(&cfg.assistant) {
                Ok(c) => Caps {
                    month: c.month.min(caps.month),
                    day: c.day.min(caps.day),
                },
                Err(message) => return LedgerReply::Error { message },
            };
            let clamped_report = allowance_report.as_ref().map(|r| r.clamped(auth_caps));
            match books.reserve_primary(
                &state,
                now,
                &person,
                amount,
                auth_caps,
                &peer,
                clamped_report.as_ref(),
            ) {
                Ok(id) => LedgerReply::Reserved { id },
                Err(refusal) => LedgerReply::Refused { refusal },
            }
        }
        LedgerRpc::Settle { id, cost } => LedgerReply::Settled {
            charged: books.settle_primary(&state, now, id, &peer, cost),
        },
        LedgerRpc::Release { id } => {
            books.release_primary(&state, now, id, &peer);
            LedgerReply::Released
        }
        LedgerRpc::ReportAllowance { report } => {
            let auth_caps = match primary_caps_of(&cfg.assistant) {
                Ok(c) => c,
                Err(message) => return LedgerReply::Error { message },
            };
            let clamped = report.clamped(auth_caps);
            books.report_allowance_primary(&state, now, &peer, &clamped);
            LedgerReply::Reported
        }
    })
    .await
    .map_err(|e| format!("assistant ledger worker failed: {e}"))?;
    serde_json::to_vec(&reply).map_err(|e| e.to_string())
}

/// Primary RPC handler for `KIND_USAGE` (`assistant.usage`, read lane).
pub(crate) async fn handle_usage(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    check_primary_full_member(&cluster, &peer, KIND_USAGE)?;
    if body.len() > MAX_USAGE_REQ_BYTES {
        return Err("assistant usage request too large".to_owned());
    }
    let Some(state) = auth_state(&src) else {
        return Err("the primary's state store is not ready yet".to_owned());
    };
    let books = books_of(&src);
    let now = now_unix_secs();
    let snap = tokio::task::spawn_blocking(move || books.snapshot_primary(&state, now))
        .await
        .map_err(|e| format!("assistant usage worker failed: {e}"))?;
    serde_json::to_vec(&snap).map_err(|e| e.to_string())
}

/// Which ledger issued a reservation ticket held by [`ClusterBooks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ticket {
    PrimaryLocal(u64),
    LocalAllowance(u64),
    Remote { primary: String, id: u64 },
}

/// [`BookKeeper`] backed by this node's persistent `state.db` and the cluster primary RPC.
#[derive(Clone)]
pub(crate) struct ClusterBooks {
    src: Arc<Sources>,
}

impl ClusterBooks {
    pub(crate) fn new(src: Arc<Sources>) -> Self {
        Self { src }
    }

    /// Sends this replica's cumulative local allowance spending to the primary if reachable.
    /// Returns `Ok(true)` when a report was sent, `Ok(false)` when none was due or this node is
    /// already the primary/standalone.
    pub(crate) async fn sync_allowance_to_primary(&self, now: i64) -> Result<bool, String> {
        let Some(cluster) = self.src.cluster.as_ref() else {
            return Ok(false);
        };
        if cluster.is_primary() {
            return Ok(false);
        }
        let Some(primary) = cluster.reachable_primary() else {
            books_of(&self.src).set_primary_unreachable(true);
            return Err("the primary is unreachable".to_owned());
        };
        let Some(state) = auth_state(&self.src) else {
            return Ok(false);
        };
        let books = books_of(&self.src);
        let report = tokio::task::spawn_blocking(move || books.allowance_report(&state, now))
            .await
            .map_err(|e| format!("assistant allowance worker failed: {e}"))?;
        let Some(report) = report else {
            books_of(&self.src).set_primary_unreachable(false);
            return Ok(false);
        };
        let body = serde_json::to_vec(&LedgerRpc::ReportAllowance { report })
            .map_err(|e| e.to_string())?;
        let reply_bytes = cluster
            .call(&primary, KIND_LEDGER, body, LEDGER_RPC_TIMEOUT)
            .await?;
        let reply: LedgerReply =
            serde_json::from_slice(&reply_bytes).map_err(|e| format!("bad ledger reply: {e}"))?;
        match reply {
            LedgerReply::Reported => {
                books_of(&self.src).set_primary_unreachable(false);
                Ok(true)
            }
            LedgerReply::Error { message } => Err(message),
            _ => Err("unexpected reply to allowance report".to_owned()),
        }
    }

    async fn reserve_local_allowance(
        &self,
        now: i64,
        person: &str,
        amount: u64,
        caps: Caps,
    ) -> Result<Ticket, ReserveError> {
        let Some(state) = auth_state(&self.src) else {
            return Err(ReserveError::Unavailable(
                "this node's state store is not ready yet".to_owned(),
            ));
        };
        let books = books_of(&self.src);
        let person = person.to_owned();
        let res = tokio::task::spawn_blocking(move || {
            books.reserve_allowance(&state, now, &person, amount, caps)
        })
        .await
        .map_err(|e| ReserveError::Unavailable(format!("assistant ledger worker failed: {e}")))?;
        res.map(Ticket::LocalAllowance)
            .map_err(ReserveError::Refused)
    }

    fn local_node_id(&self) -> String {
        self.src
            .cluster
            .as_ref()
            .map_or_else(String::new, |c| c.identity.meta.node_id.clone())
    }
}

impl BookKeeper for ClusterBooks {
    type Ticket = Ticket;

    fn reserve<'a>(
        &'a self,
        now: i64,
        person: &'a str,
        amount: u64,
        caps: Caps,
    ) -> BoxFuture<'a, Result<Self::Ticket, ReserveError>> {
        Box::pin(async move {
            if self
                .src
                .cluster
                .as_ref()
                .is_some_and(|c| c.is_ephemeral() || c.identity.meta.witness)
            {
                return Err(ReserveError::Unavailable(
                    "witness and ephemeral nodes cannot make assistant calls".to_owned(),
                ));
            }
            let books = books_of(&self.src);
            if is_primary_or_standalone(&self.src) {
                let Some(state) = auth_state(&self.src) else {
                    return Err(ReserveError::Unavailable(
                        "this node's state store is not ready yet".to_owned(),
                    ));
                };
                let node = self.local_node_id();
                let person = person.to_owned();
                let res = tokio::task::spawn_blocking(move || {
                    books.reserve_primary(&state, now, &person, amount, caps, &node, None)
                })
                .await
                .map_err(|e| {
                    ReserveError::Unavailable(format!("assistant ledger worker failed: {e}"))
                })?;
                return res.map(Ticket::PrimaryLocal).map_err(ReserveError::Refused);
            }

            let Some(cluster) = self.src.cluster.as_ref() else {
                return Err(ReserveError::Unavailable(
                    "this node has no cluster link".to_owned(),
                ));
            };
            let Some(primary) = cluster.reachable_primary() else {
                books.set_primary_unreachable(true);
                return self
                    .reserve_local_allowance(now, person, amount, caps)
                    .await;
            };
            let allowance_report = if let Some(state) = auth_state(&self.src) {
                let b = Arc::clone(&books);
                tokio::task::spawn_blocking(move || b.allowance_report(&state, now))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            let req = LedgerRpc::Reserve {
                person: person.to_owned(),
                amount,
                caps,
                allowance_report,
            };
            let body =
                serde_json::to_vec(&req).map_err(|e| ReserveError::Unavailable(e.to_string()))?;
            match cluster
                .call(&primary, KIND_LEDGER, body, LEDGER_RPC_TIMEOUT)
                .await
            {
                Ok(reply_bytes) => {
                    books.set_primary_unreachable(false);
                    let reply: LedgerReply = serde_json::from_slice(&reply_bytes)
                        .map_err(|e| ReserveError::Unavailable(format!("bad ledger reply: {e}")))?;
                    match reply {
                        LedgerReply::Reserved { id } => Ok(Ticket::Remote { primary, id }),
                        LedgerReply::Refused { refusal } => Err(ReserveError::Refused(refusal)),
                        LedgerReply::Error { message } => Err(ReserveError::Unavailable(message)),
                        _ => Err(ReserveError::Unavailable(
                            "unexpected reply to assistant reservation".to_owned(),
                        )),
                    }
                }
                Err(e) if e.starts_with("unknown call `") => Err(ReserveError::UpgradeRequired),
                Err(_) => {
                    books.set_primary_unreachable(true);
                    self.reserve_local_allowance(now, person, amount, caps)
                        .await
                }
            }
        })
    }

    fn settle(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>) -> BoxFuture<'_, u64> {
        Box::pin(async move {
            match ticket {
                Ticket::PrimaryLocal(id) => {
                    let Some(state) = auth_state(&self.src) else {
                        return 0;
                    };
                    let books = books_of(&self.src);
                    let node = self.local_node_id();
                    tokio::task::spawn_blocking(move || {
                        books.settle_primary(&state, now, id, &node, cost)
                    })
                    .await
                    .unwrap_or(0)
                }
                Ticket::LocalAllowance(id) => {
                    let Some(state) = auth_state(&self.src) else {
                        return 0;
                    };
                    let books = books_of(&self.src);
                    tokio::task::spawn_blocking(move || {
                        books.settle_allowance(&state, now, id, cost)
                    })
                    .await
                    .unwrap_or(0)
                }
                Ticket::Remote { primary, id } => {
                    let Some(cluster) = self.src.cluster.as_ref() else {
                        return cost.unwrap_or(0);
                    };
                    let Ok(body) = serde_json::to_vec(&LedgerRpc::Settle { id, cost }) else {
                        return cost.unwrap_or(0);
                    };
                    match cluster
                        .call(&primary, KIND_LEDGER, body, LEDGER_RPC_TIMEOUT)
                        .await
                    {
                        Ok(bytes) => match serde_json::from_slice::<LedgerReply>(&bytes) {
                            Ok(LedgerReply::Settled { charged }) => charged,
                            _ => cost.unwrap_or(0),
                        },
                        Err(_) => cost.unwrap_or(0),
                    }
                }
            }
        })
    }

    fn release(&self, ticket: Self::Ticket) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let now = now_unix_secs();
            match ticket {
                Ticket::PrimaryLocal(id) => {
                    if let Some(state) = auth_state(&self.src) {
                        let books = books_of(&self.src);
                        let node = self.local_node_id();
                        let _ = tokio::task::spawn_blocking(move || {
                            books.release_primary(&state, now, id, &node);
                        })
                        .await;
                    }
                }
                Ticket::LocalAllowance(id) => {
                    if let Some(state) = auth_state(&self.src) {
                        let books = books_of(&self.src);
                        let _ = tokio::task::spawn_blocking(move || {
                            books.release_allowance(&state, now, id);
                        })
                        .await;
                    }
                }
                Ticket::Remote { primary, id } => {
                    if let Some(cluster) = self.src.cluster.as_ref()
                        && let Ok(body) = serde_json::to_vec(&LedgerRpc::Release { id })
                    {
                        let _ = cluster
                            .call(&primary, KIND_LEDGER, body, LEDGER_RPC_TIMEOUT)
                            .await;
                    }
                }
            }
        })
    }

    fn settle_on_drop(&self, now: i64, ticket: Self::Ticket, cost: Option<u64>) {
        match ticket {
            Ticket::PrimaryLocal(id) => {
                if let Some(state) = auth_state(&self.src) {
                    let books = books_of(&self.src);
                    let node = self.local_node_id();
                    // Offload SQLite write and mutex acquisition off the async worker thread.
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            books.settle_primary(&state, now, id, &node, cost);
                        });
                    } else {
                        books.settle_primary(&state, now, id, &node, cost);
                    }
                }
            }
            Ticket::LocalAllowance(id) => {
                if let Some(state) = auth_state(&self.src) {
                    let books = books_of(&self.src);
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            books.settle_allowance(&state, now, id, cost);
                        });
                    } else {
                        books.settle_allowance(&state, now, id, cost);
                    }
                }
            }
            Ticket::Remote { primary, id } => {
                if let Some(cluster) = self.src.cluster.clone()
                    && let Ok(handle) = tokio::runtime::Handle::try_current()
                    && let Ok(body) = serde_json::to_vec(&LedgerRpc::Settle { id, cost })
                {
                    handle.spawn(async move {
                        let _ = cluster
                            .call(&primary, KIND_LEDGER, body, LEDGER_RPC_TIMEOUT)
                            .await;
                    });
                }
            }
        }
    }
}

fn replicated_snapshot(cfg: &wrendns_config::Config, now: i64) -> Snapshot {
    let entries = crate::node_managed::applied_entries(cfg);
    store::of_entries(&entries).map_or_else(|| Ledger::default().snapshot(now), |l| l.snapshot(now))
}

/// Reads this node's view of assistant status (primary/standalone reads live `state.db`; a
/// replica called locally falls back to its last replicated `assistant_ledger` snapshot).
pub(crate) async fn local_status(src: Arc<Sources>, now: i64) -> AssistantStatus {
    let cfg = src.config.load_full();
    let books = books_of(&src);
    let primary = is_primary_or_standalone(&src);
    let state = auth_state(&src);
    let (ledger_snap, allowance_snap, allowance_in_use) = tokio::task::spawn_blocking(move || {
        let (al, flag) = books.allowance_snapshot_and_flag(state.as_deref(), now);
        let l = if primary {
            state.as_deref().map_or_else(
                || Ledger::default().snapshot(now),
                |st| books.snapshot_primary(st, now),
            )
        } else {
            replicated_snapshot(&cfg, now)
        };
        (l, al, flag)
    })
    .await
    .unwrap_or_else(|_| {
        (
            Ledger::default().snapshot(now),
            Ledger::default().snapshot(now),
            false,
        )
    });
    super::status_from_snapshots(
        now,
        &src.config.load(),
        ledger_snap,
        &allowance_snap,
        allowance_in_use,
    )
}

/// Reads cluster-wide assistant status: on a replica, asks the primary live over `KIND_USAGE`,
/// falling back to the last replicated `assistant_ledger` blob with `allowance_in_use = true`
/// when the primary cannot be reached.
pub(crate) async fn federated_status(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    now: i64,
) -> AssistantStatus {
    if cluster.is_primary() {
        return local_status(src, now).await;
    }
    let books = books_of(&src);
    let live = match cluster.reachable_primary() {
        Some(primary) => cluster
            .call(&primary, KIND_USAGE, Vec::new(), USAGE_RPC_TIMEOUT)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Snapshot>(&bytes).ok()),
        None => None,
    };
    let cfg = src.config.load_full();
    let state = auth_state(&src);
    let allowance_in_use = live.is_none();
    books.set_primary_unreachable(allowance_in_use);
    let (ledger_snap, allowance_snap) = tokio::task::spawn_blocking(move || {
        let (al, _) = books.allowance_snapshot_and_flag(state.as_deref(), now);
        let l = live.unwrap_or_else(|| replicated_snapshot(&cfg, now));
        (l, al)
    })
    .await
    .unwrap_or_else(|_| {
        (
            Ledger::default().snapshot(now),
            Ledger::default().snapshot(now),
        )
    });
    super::status_from_snapshots(
        now,
        &src.config.load(),
        ledger_snap,
        &allowance_snap,
        allowance_in_use,
    )
}
