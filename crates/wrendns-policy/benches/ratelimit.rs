// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-014 (ADR-250) — the per-client rate limit on the query path: a handful of clients (the
//! normal case: a home, a small site) and very many distinct addresses (a full table, with every
//! entry in use, and with entries that are full again). Only the public API is used, so the same
//! file builds against the code before and after the table was bounded.

// Made-up addresses from small counters; a bench's set-up may unwrap.
#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

use std::hint::black_box;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use wrendns_config::RateLimitConfig;
use wrendns_policy::RateLimiter;

fn limiter(queries: u32, window_secs: u32) -> RateLimiter {
    RateLimiter::new(&RateLimitConfig {
        queries,
        window_secs,
        ..RateLimitConfig::default()
    })
    .unwrap()
}

fn client(n: u32) -> IpAddr {
    IpAddr::from((0x0A00_0000 + n).to_be_bytes())
}

/// A few clients that never run out: one shard lock, one lookup, a few float operations.
fn few_clients(c: &mut Criterion) {
    let rl = limiter(u32::MAX, 1);
    let t = Instant::now();
    let ips: Vec<IpAddr> = (0..8).map(client).collect();
    assert!(ips.iter().all(|ip| rl.check(*ip, t)));
    let mut g = c.benchmark_group("ratelimit");
    let mut n = 0usize;
    g.bench_function("8 clients, allowed", |b| {
        b.iter(|| {
            n += 1;
            black_box(rl.check(ips[n % 8], t + Duration::from_micros(n as u64)))
        });
    });
    g.finish();
}

/// Many queries from as many distinct addresses on a fresh limiter. The time of an iteration is
/// that many times a call's.
fn many_distinct_clients(c: &mut Criterion) {
    // 400,000 by default; BENCH_CLIENTS sets another size (the table before the cap had a cost that grew with it).
    let calls: u32 = std::env::var("BENCH_CLIENTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400_000);
    let mut g = c.benchmark_group("ratelimit many distinct clients");
    g.sample_size(10);
    // Every entry stays in use: a window of an hour, a microsecond between queries.
    g.bench_function("all in use", |b| {
        b.iter_batched(
            || limiter(2, 3600),
            |rl| {
                let t = Instant::now();
                for n in 0..calls {
                    black_box(rl.check(client(n), t + Duration::from_micros(u64::from(n))));
                }
                black_box(rl.tracked())
            },
            BatchSize::LargeInput,
        );
    });
    // Entries are full again 0.15 s after their last query, and a query comes every microsecond: the
    // table is at its cap, and the oldest entries are the ones that can go.
    g.bench_function("churn, old entries idle", |b| {
        b.iter_batched(
            || limiter(1000, 150),
            |rl| {
                let t = Instant::now();
                for n in 0..calls {
                    black_box(rl.check(client(n), t + Duration::from_micros(u64::from(n))));
                }
                black_box(rl.tracked())
            },
            BatchSize::LargeInput,
        );
    });
    g.finish();
}

criterion_group!(benches, few_clients, many_distinct_clients);
criterion_main!(benches);
