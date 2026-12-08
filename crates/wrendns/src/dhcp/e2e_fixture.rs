// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905 (T51.3 stage 2, ADR-1132) - e2e-only observation fixture source.
//!
//! Compiled ONLY under `--features e2e`. Reads `WRENDNS_E2E_DHCP_FIXTURE` (a JSON file path)
//! when set, seeding listen-only observations (foreign servers, conflicts, UniFi overlap, wait
//! counts) for guarded Playwright flows in stage 3 (S3-U).

use std::net::Ipv4Addr;

use serde::Deserialize;
use wrendns_dhcp::types::BootMs;

use super::observe::{
    ClaimRecord, ConflictRecord, ObserveState, RouterOverlap, ServerSeenRecord, WouldHaveDone,
};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FixtureDoc {
    servers_seen: Vec<FixtureServer>,
    conflicts: Vec<FixtureConflict>,
    claims: Vec<FixtureClaim>,
    would_have_done: Vec<FixtureWouldHave>,
    router_overlaps: Vec<FixtureOverlap>,
    unifi_unreadable: bool,
    bind_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FixtureServer {
    pool: String,
    server: Ipv4Addr,
    #[serde(default = "one")]
    count: u64,
}

#[derive(Debug, Deserialize)]
struct FixtureConflict {
    pool: String,
    ip: Ipv4Addr,
    source: String,
    mac: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FixtureClaim {
    pool: String,
    ip: Ipv4Addr,
    client: String,
    kind: String,
}

#[derive(Debug, Deserialize)]
struct FixtureWouldHave {
    pool: String,
    client: String,
    ip: Option<Ipv4Addr>,
    action: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct FixtureOverlap {
    pool: String,
    router: String,
    network: String,
    range_start: Ipv4Addr,
    range_end: Ipv4Addr,
}

const fn one() -> u64 {
    1
}

/// Optional e2e-only override for the minimum listen-only duration (`WRENDNS_E2E_DHCP_LISTEN_MIN_SECS`),
/// compiled out of all release builds so `deploy/dhcp/{e2e,powercut}.sh` can test switch-on without
/// waiting 10 idle minutes.
pub(crate) fn listen_min_override_ms() -> Option<wrendns_dhcp::types::DurMs> {
    let raw = std::env::var("WRENDNS_E2E_DHCP_LISTEN_MIN_SECS").ok()?;
    let secs: u64 = raw.trim().parse().ok()?;
    i64::try_from(secs.saturating_mul(1000)).ok()
}

/// Optional e2e-only override for MCLT (`WRENDNS_E2E_DHCP_MCLT_SECS`), compiled out of all release
/// builds so Docker cluster kill tests can exercise real `W` and `Wl` waits in seconds rather than
/// waiting 16 minutes.
pub(crate) fn mclt_override_ms() -> Option<wrendns_dhcp::types::DurMs> {
    let raw = std::env::var("WRENDNS_E2E_DHCP_MCLT_SECS").ok()?;
    let secs: u64 = raw.trim().parse().ok()?;
    if secs == 0 {
        return None;
    }
    i64::try_from(secs.saturating_mul(1000)).ok()
}

/// Loads fixture observations from `WRENDNS_E2E_DHCP_FIXTURE` into `state`, if the env var is set.
/// Passing `"default"` seeds a standard stage-3 fixture containing a foreign DHCP server
/// (`192.0.2.254`) and an overlapping UniFi network (`Default`, `192.0.2.100`–`192.0.2.250`).
pub(crate) fn apply_env(state: &mut ObserveState, now: BootMs) {
    let Ok(path) = std::env::var("WRENDNS_E2E_DHCP_FIXTURE") else {
        return;
    };
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed == "default" {
        apply_default_fixture(state, now);
        return;
    }
    let Ok(bytes) = std::fs::read(trimmed) else {
        tracing::warn!(path, "e2e DHCP fixture could not be read");
        return;
    };
    let Ok(doc) = serde_json::from_slice::<FixtureDoc>(&bytes) else {
        tracing::warn!(path, "e2e DHCP fixture is invalid JSON");
        return;
    };
    apply_doc(state, doc, now);
}

/// Seeds the stage-3 default e2e fixture: one foreign DHCP server (`192.0.2.254`), one
/// overlapping UniFi network (`Default`), one passive conflict, and one rebinding claim.
pub(crate) fn apply_default_fixture(state: &mut ObserveState, now: BootMs) {
    apply_doc(
        state,
        FixtureDoc {
            servers_seen: vec![FixtureServer {
                pool: "lan".to_owned(),
                server: Ipv4Addr::new(192, 0, 2, 254),
                count: 2,
            }],
            conflicts: vec![FixtureConflict {
                pool: "lan".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 105),
                source: "neighbour".to_owned(),
                mac: Some("02:00:00:00:00:55".to_owned()),
            }],
            claims: vec![FixtureClaim {
                pool: "lan".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 110),
                client: "02:00:00:00:00:60".to_owned(),
                kind: "rebinding".to_owned(),
            }],
            would_have_done: vec![FixtureWouldHave {
                pool: "lan".to_owned(),
                client: "02:00:00:00:00:61".to_owned(),
                ip: Some(Ipv4Addr::new(192, 0, 2, 111)),
                action: "would-offer".to_owned(),
                reason: "listen-only".to_owned(),
            }],
            router_overlaps: vec![FixtureOverlap {
                pool: "lan".to_owned(),
                router: "udm".to_owned(),
                network: "Default".to_owned(),
                range_start: Ipv4Addr::new(192, 0, 2, 100),
                range_end: Ipv4Addr::new(192, 0, 2, 250),
            }],
            unifi_unreadable: false,
            bind_error: None,
        },
        now,
    );
}

fn apply_doc(state: &mut ObserveState, doc: FixtureDoc, now: BootMs) {
    for s in doc.servers_seen {
        state.insert_server(ServerSeenRecord {
            pool: s.pool,
            server: s.server,
            last_seen: now,
            count: s.count.max(1),
        });
    }
    for c in doc.conflicts {
        state.insert_conflict(ConflictRecord {
            pool: c.pool,
            ip: c.ip,
            source: c.source,
            mac: c.mac,
            last_seen: now,
        });
    }
    for cl in doc.claims {
        state.insert_claim(ClaimRecord {
            pool: cl.pool,
            ip: cl.ip,
            client: cl.client,
            kind: cl.kind,
            last_seen: now,
        });
    }
    for w in doc.would_have_done {
        state.push_would_have_done(WouldHaveDone {
            pool: w.pool,
            client: w.client,
            ip: w.ip,
            action: w.action,
            reason: w.reason,
            at: now,
        });
    }
    if !doc.router_overlaps.is_empty() {
        let overlaps = doc
            .router_overlaps
            .into_iter()
            .map(|o| RouterOverlap {
                pool: o.pool,
                router: o.router,
                network: o.network,
                range_start: o.range_start,
                range_end: o.range_end,
            })
            .collect();
        state.set_router_overlaps(overlaps);
    }
    state.set_unifi_unreadable(doc.unifi_unreadable);
    if doc.bind_error.is_some() {
        state.set_bind_error(doc.bind_error);
    }
}
