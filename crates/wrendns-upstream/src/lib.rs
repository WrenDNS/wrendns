//! Upstream transports, pools, strategies, health checks, and breakers.
//!
//! Part of WrenDNS. See `spec/02-architecture.md` §2 and `spec/04`.
//!
//! - [`Upstream`]: one server and its [`health::Health`] (EWMA, rolling window, breaker).
//! - [`Group`]: members + a strategy; [`Group::resolve`] retries within a time budget and
//!   hedges slow attempts (ADR-013).
//! - [`Router`]: picks a group per query (suffix / client group / qtype routes).

// REQ: NFR-003 — no unsafe outside wrendns-net.
#![forbid(unsafe_code)]

mod bootstrap;
mod conn;
pub mod dnscrypt;
pub mod dnssec;
mod doh;
mod doh3;
mod doq;
mod endpoint;
mod group;
pub mod health;
mod http1;
mod nsec;
mod nsec3;
/// REQ: UPS-011 (T7.16)
mod plugin;
pub mod presets;
/// REQ: UPS-010 (T7.16)
pub mod proxy;
pub mod rfc5011;
/// REQ: DNS-909 (T40.8)
pub mod rootzone;
mod router;
/// REQ: UPS-013 (T24.31)
mod source;
mod tls;
mod upstream;

use std::sync::Arc;
use std::time::{Duration, Instant};

pub use bootstrap::Bootstrap;
pub use conn::{Close, ConnSnapshot, ConnStats};
pub use endpoint::{Endpoint, Host, Protocol};
pub use group::{Answer, Group, ResolveError, Strategy};
pub use router::{Router, Selection, parse_qtype};
pub use source::{resolve_source, source_warnings};
pub use tls::{TlsOptions, UpstreamTls, spki_pin, tbs_hash};
pub use upstream::{
    Exchange, ExchangeError, ExchangeObserver, Question, RouteState, Upstream, UpstreamOptions,
    client_subnet, encode_query, is_own_loop_tag, matches_query, route_to, set_exchange_observer,
    set_node_tag, set_query_padding,
};
pub use wrendns_recursor::{is_local_address, is_private_address};
// REQ: DNS-904 — what the recursor shows: counters, trace steps, and the tap for dnstap.
pub use wrendns_recursor::{
    Exchange as ResolverExchange, ExchangeTap as ResolverTap, StatsSnapshot as RecursorStats,
    TraceStep as RecursorStep, set_exchange_observer as set_resolver_observer,
};

/// Total time budget per client query (`spec/02` §8.3).
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(2);

/// Interval for active health checks (`spec/04` §5).
pub const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Periodically probes upstreams that haven't been used recently ([`Upstream::health_check`]:
/// the root's NS, or whether a stub zone's servers answer), so a recovered or idle upstream's
/// health stays current. Runs until the task is aborted.
pub async fn active_health_checks(upstreams: Vec<Arc<Upstream>>, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        // REQ: UPS-006 — the first tick fires at once (the check at start), then every interval:
        // a UDP connect() picks a route and sends nothing.
        tick.tick().await;
        for up in &upstreams {
            up.check_route();
        }
        let now = Instant::now();
        for up in &upstreams {
            let idle = up
                .health
                .last_used()
                .is_none_or(|t| now.duration_since(t) >= interval);
            if idle {
                let up = Arc::clone(up);
                tokio::spawn(async move { up.health_check().await });
            }
        }
    }
}
