// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904, OPS-014 (T59.2; ADR-1149; `docs/design/assistant.md`) - the troubleshooting
//! assistant's model client and money: the event-stream reader ([`sse`]), the Messages API client
//! on the node's hyper and rustls stack ([`client`]), the request body with its fixed cached
//! prefix ([`request`]), the price table ([`price`]), the ledgers ([`ledger`]), one call with its
//! reservation and retries ([`call`]) and error masking ([`mask`]). The conversation engine that
//! drives them is T59.3; until it lands only the settings, the price table and the usage view use
//! this module at run time, so the rest is allowed to be unused outside tests.
//!
//! Off costs nothing (design section 3): [`runtime_needed`] is false with the assistant off, no
//! monthly cap or no key, and nothing here spawns a task or opens a connection on its own.

#![allow(dead_code)] // REQ: AGT-904 - the engine of T59.3 is the caller; tests drive it until then.

pub(crate) mod call;
pub(crate) mod client;
pub(crate) mod ledger;
pub(crate) mod mask;
pub(crate) mod price;
pub(crate) mod request;
pub(crate) mod sse;

#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

use wrendns_config::AssistantConfig;

/// REQ: AGT-904 (T59.2 AC1; design section 3) - whether anything of the assistant may run: on,
/// with a monthly cap above zero, and with a key stored. False means no task, no memory held and
/// no outbound connection.
pub(crate) fn runtime_needed(cfg: &AssistantConfig, key_stored: bool) -> bool {
    cfg.enabled && cfg.monthly_cap_usd.is_some_and(|c| c > 0.0) && key_stored
}
