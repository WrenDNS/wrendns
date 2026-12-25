// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908 (T40.7, ADR-1204) — the DNS cookie secret of a cluster. The primary makes it and
//! replaces it every day; it reaches the members as one more replicated stored secret, under a
//! name of its own. A client that moves between the nodes then keeps a good cookie.
//!
//! DNS never waits for it (CLU-004): each node makes a secret of its own at start and uses that
//! until, and whenever, there is no shared one. The work here is one pass a minute, off the
//! runtime that answers queries.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wrendns_cluster::gate::Feature;
use zeroize::Zeroizing;

use crate::http::Sources;
use crate::secrets::hex;
use crate::secrets::value::{Kind, SecretValue};

/// The stored secret that holds it.
pub(crate) const NAME: &str = wrendns_api::secrets_api::DNS_COOKIE_SECRET;
/// How often a node looks for a change.
const TICK: Duration = Duration::from_mins(1);
/// How long a secret is used (RFC 9018 §5 leaves it open; a cookie lives an hour).
const PERIOD: u64 = 24 * 3600;

/// `1:<made at>:<current>:<previous>`, the keys in hex.
struct Shared {
    made: u64,
    current: [u8; 16],
    previous: [u8; 16],
}

impl Shared {
    fn parse(text: &str) -> Option<Self> {
        let mut p = text.split(':');
        let (v, made) = (p.next()?, p.next()?.parse().ok()?);
        let (current, previous) = (key(p.next()?)?, key(p.next()?)?);
        (v == "1" && p.next().is_none()).then_some(Self {
            made,
            current,
            previous,
        })
    }

    fn text(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "1:{}:{}:{}",
            self.made,
            hex(&self.current),
            hex(&self.previous)
        ))
    }
}

fn key(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(s, 16).ok().map(u128::to_be_bytes)
}

/// One pass at `now` (Unix seconds): the primary makes or replaces the secret when it is due, and
/// every node takes the one it holds, or goes on with its own. Reads files: for a blocking thread.
pub(crate) fn pass(src: &Sources, now: u64) {
    let edns = &src.pipeline.edns;
    let shared = src
        .cluster
        .as_ref()
        .filter(|_| edns.cookies())
        .and_then(|c| {
            let held = read(src);
            // Only a primary that may publish writes: not a replica, an emergency primary or one
            // that lost its lease. All of them go on with the secret they hold.
            let Ok(epoch) = c.primary_epoch() else {
                return held;
            };
            let fresh = |s: &Shared| now.checked_sub(s.made).is_some_and(|age| age < PERIOD);
            if held.as_ref().is_some_and(fresh) {
                return held;
            }
            // REQ: CLU-010 — the first one waits until every member knows it: an older member
            // shows it as somebody's secret. One that is held is used and replaced whoever is
            // missing: after a restart no member has reported its build yet.
            if held.is_none() && !crate::upgrade_gate::known(Some(c), Feature::SharedCookieSecret) {
                return None;
            }
            let next = Shared {
                made: now,
                current: rand::random(),
                previous: held.as_ref().map_or_else(rand::random, |h| h.current),
            };
            let stored = SecretValue::new(Kind::Text, next.text())
                .map_err(|e| e.to_string())
                .and_then(|v| {
                    src.secrets
                        .put(NAME, Kind::Text, &v, epoch, "cluster", "cluster", now)
                        .map_err(|e| e.to_string())
                });
            match stored {
                Ok(_) => Some(next),
                Err(e) => {
                    tracing::debug!("the shared DNS cookie secret couldn't be stored: {e}");
                    held
                }
            }
        });
    match shared {
        Some(s) => edns.share(s.current, s.previous),
        None => edns.keep_own(now, PERIOD),
    }
}

/// The secret this node holds, when it can read one.
fn read(src: &Sources) -> Option<Shared> {
    let v = src.secrets.get_dns_cookie_secret().ok()?;
    Shared::parse(v.expose())
}

/// REQ: DNS-908 — a pass a minute until the server stops.
pub(crate) async fn run(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    loop {
        let s = Arc::clone(&src);
        let _ = tokio::task::spawn_blocking(move || pass(&s, crate::pipeline::unix_now())).await;
        tokio::select! {
            () = tokio::time::sleep(TICK) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

#[cfg(test)]
mod tests;
