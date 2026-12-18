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

/// REQ: AGT-904 (T59.2, design section 6.6) - this node's books: the primary's ledgers when it is
/// the primary, and its own local allowance. Held in memory from the first use; nothing is
/// allocated while the assistant is never used. Storing them in `state.db` and replicating them
/// with the primary's state is part of the cluster work still open (see the task note).
pub(crate) fn books() -> &'static std::sync::Mutex<call::Books> {
    static BOOKS: std::sync::OnceLock<std::sync::Mutex<call::Books>> = std::sync::OnceLock::new();
    BOOKS.get_or_init(Default::default)
}

/// REQ: AGT-904 (design section 5 item 4) - the Anthropic key for the model client: the one
/// reader of the secret (`SecretStore::get_assistant_key`); every `*_ref` credential field is
/// refused it, so it goes only to the Anthropic API through [`client::Client`].
pub(crate) fn api_key(store: &crate::secrets::SecretStore) -> Option<client::ApiKey> {
    store
        .get_assistant_key()
        .ok()
        .map(|v| client::ApiKey::new(zeroize::Zeroizing::new(v.expose().to_owned())))
}

/// Nano-dollars to US dollars, for the API's views.
fn dollars(n: u64) -> f64 {
    // REQ: AGT-904 - a display value; the ledgers count in exact nano-dollars.
    #[allow(clippy::cast_precision_loss)]
    let d = n as f64 / price::NANO as f64;
    d
}

/// REQ: AGT-904 (T59.2, design section 9) - the price table and the ledgers as the settings card
/// and the usage view show them.
pub(crate) fn status(
    now: i64,
    cfg: &wrendns_config::Config,
) -> wrendns_api::assistant_api::AssistantStatus {
    use wrendns_api::assistant_api::{
        AssistantPersonDay, AssistantPrice, AssistantStatus, AssistantUsage,
    };
    // REQ: AGT-904 - per-token nano-dollars times a million over a billion: dollars per million.
    #[allow(clippy::cast_precision_loss)]
    let per_mtok = |n: u64| n as f64 / 1_000.0;
    let prices = price::TABLE
        .iter()
        .map(|p| AssistantPrice {
            model: p.model.to_owned(),
            input: per_mtok(p.input),
            cache_write: per_mtok(p.cache_write),
            cache_read: per_mtok(p.cache_read),
            output: per_mtok(p.output),
        })
        .collect();
    let b = books()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = b.ledger.snapshot(now);
    let a = b.allowance.snapshot(now);
    AssistantStatus {
        prices,
        prices_checked: price::CHECKED.to_owned(),
        prices_stale: price::table_stale(now.div_euclid(86_400)),
        usage: AssistantUsage {
            month: s.month,
            month_spent_usd: dollars(s.month_spent),
            month_reserved_usd: dollars(s.month_reserved),
            today: s
                .today
                .into_iter()
                .map(|(person, n)| AssistantPersonDay {
                    person,
                    spent_usd: dollars(n),
                })
                .collect(),
            allowance_in_use: b.primary_unreachable,
            allowance_spent_usd: dollars(a.month_spent),
        },
        call_floor_usd: wrendns_config::assistant::call_floor_usd(
            wrendns_config::assistant::CEILING_RATES_USD_PER_MTOK,
        ),
        conversation_floor_usd: wrendns_config::assistant::call_floor_usd(
            wrendns_config::assistant::DEAREST_MODEL_RATES_USD_PER_MTOK,
        ),
        remote_chat: cfg.api.assistant_remote_chat,
        remote_approve: cfg.api.assistant_remote_approve,
    }
}
