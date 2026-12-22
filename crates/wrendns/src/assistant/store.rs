// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, CLU-015, CLU-010 (T59.2(b); ADR-1149; design sections 6.6 and 9) - persistence
//! and cluster replication for the assistant's cost ledgers.
//!
//! The primary's monthly and per-person daily ledger lives in `state.db` (`meta`, key
//! `assistant.ledger`) alongside a monotonic version counter (`assistant.ledger_version`), never
//! in `managed`, so spending never bumps `config_version`. It travels to full members inside
//! `node-managed.json` under the node-managed kind `assistant_ledger` (an older member ignores
//! unknown kinds, CLU-010). A replica never writes the primary's ledger and clears any stale copy
//! left from an earlier time as primary; on promotion it seeds the inherited ledger once and
//! settles orphaned open reservations.
//!
//! Each node's 10% local allowance lives separately in `state.db` (`meta`, key
//! `assistant.allowance`), is never replicated, and is never wiped by demotion or `clear_stale`,
//! so a node cannot reset its monthly offline allowance by restarting or changing roles.

use wrendns_store::state::State;

use super::ledger::{Allowance, Ledger};

/// The node-managed kind carried inside `node-managed.json`.
pub(crate) const KIND: &str = "assistant_ledger";
const ENTRY_NAME: &str = "default";
const LEDGER_KEY: &str = "assistant.ledger";
const LEDGER_VERSION_KEY: &str = "assistant.ledger_version";
const ALLOWANCE_KEY: &str = "assistant.allowance";

/// Monotonic version of the primary's stored ledger, bumped on every primary mutation.
pub(crate) fn version(state: &State) -> u64 {
    state
        .meta_get(LEDGER_VERSION_KEY)
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn load_ledger(state: &State) -> Option<Ledger> {
    let raw = state.meta_get(LEDGER_KEY).ok().flatten()?;
    serde_json::from_str(&raw).ok()
}

pub(crate) fn save_ledger(state: &State, ledger: &Ledger) -> Result<u64, String> {
    let json = serde_json::to_string(ledger).map_err(|e| e.to_string())?;
    let next = version(state).saturating_add(1);
    state
        .meta_set(LEDGER_KEY, Some(&json))
        .map_err(|e| e.to_string())?;
    state
        .meta_set(LEDGER_VERSION_KEY, Some(&next.to_string()))
        .map_err(|e| e.to_string())?;
    Ok(next)
}

pub(crate) fn load_allowance(state: &State) -> Option<Allowance> {
    let raw = state.meta_get(ALLOWANCE_KEY).ok().flatten()?;
    serde_json::from_str(&raw).ok()
}

pub(crate) fn save_allowance(state: &State, allowance: &Allowance) -> Result<(), String> {
    let json = serde_json::to_string(allowance).map_err(|e| e.to_string())?;
    state
        .meta_set(ALLOWANCE_KEY, Some(&json))
        .map_err(|e| e.to_string())
}

/// The primary's ledger row as `node_managed::encode` takes it; empty while no ledger has been
/// stored yet so nodes that never enabled the assistant emit zero extra entries.
pub(crate) fn export_rows(state: &State) -> Vec<(String, String, String)> {
    let Some(raw) = state.meta_get(LEDGER_KEY).ok().flatten() else {
        return Vec::new();
    };
    vec![(KIND.to_owned(), ENTRY_NAME.to_owned(), raw)]
}

/// Decodes the replicated `assistant_ledger` entry from a `node-managed.json` blob, if present
/// and valid. Malformed entries degrade to `None` (CLU-004).
pub(crate) fn of_entries(entries: &[crate::node_managed::Entry]) -> Option<Ledger> {
    entries
        .iter()
        .find(|e| e.kind == KIND && e.name == ENTRY_NAME)
        .and_then(|e| serde_json::from_value(e.body.clone()).ok())
}

/// Seeds a promoted primary's `assistant.ledger` from the inherited blob without touching
/// `config_version`, settling any orphaned open reservations at their full amount.
pub(crate) fn seed_entries(
    state: &State,
    entries: &[crate::node_managed::Entry],
    now: i64,
) -> wrendns_store::state::Result<()> {
    let Some(mut ledger) = of_entries(entries) else {
        return Ok(());
    };
    ledger.settle_orphans(now);
    let Ok(json) = serde_json::to_string(&ledger) else {
        return Ok(());
    };
    let next = version(state).saturating_add(1).to_string();
    state.meta_set(LEDGER_KEY, Some(&json))?;
    state.meta_set(LEDGER_VERSION_KEY, Some(&next))?;
    Ok(())
}

/// Clears any stale primary ledger left on a demoted replica while preserving this node's own
/// local allowance (`ALLOWANCE_KEY`).
pub(crate) fn clear_stale(state: &State) {
    let _ = state.meta_set(LEDGER_KEY, None);
    let _ = state.meta_set(LEDGER_VERSION_KEY, None);
}
