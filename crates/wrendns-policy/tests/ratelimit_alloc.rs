// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-014 (ADR-250, spec/02 §3) — the rate limit is on the query path: a client it already
//! knows, a new client that takes the place of one that is full again, and a new client a full
//! table has no room for all allocate nothing. Its own test binary: the allocation counter replaces
//! the global allocator.

use std::hint::black_box;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use wrendns_config::RateLimitConfig;
use wrendns_policy::RateLimiter;
use wrendns_policy::ratelimit::MAX_TRACKED;

/// A fixed seed of the shard choice, so that the counts below do not vary from run to run.
const SEED: u64 = 0x5EED_0250;

fn client(n: u32) -> IpAddr {
    IpAddr::from((0x0A00_0000 + n).to_be_bytes())
}

#[test]
fn dns_014_a_full_table_allocates_nothing_per_query() {
    let rl = RateLimiter::with_seed(
        &RateLimitConfig {
            queries: 2,
            window_secs: 3600,
            ..RateLimitConfig::default()
        },
        SEED,
    )
    .expect("enabled");
    let t = Instant::now();
    // Far past the cap of every shard (MAX_TRACKED buckets in all): the table is full and in use.
    for n in 0..400_000 {
        black_box(rl.check(client(n), t));
    }
    let full = rl.tracked();
    assert_eq!(full, MAX_TRACKED, "every shard is at its cap");
    // A known client, and clients with no room: not one allocation.
    let info = allocation_counter::measure(|| {
        for n in 400_000..450_000 {
            black_box(rl.check(black_box(client(n)), t));
            black_box(rl.check(black_box(client(n % 3)), t));
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
    assert_eq!(rl.tracked(), full);
    // Two hours later every bucket is full again: each new client takes the place of one.
    let later = t + Duration::from_secs(7200);
    let info = allocation_counter::measure(|| {
        for n in 450_000..500_000 {
            black_box(rl.check(black_box(client(n)), later));
        }
    });
    assert_eq!(info.count_total, 0, "{info:?}");
    assert_eq!(rl.tracked(), full);
}

/// REQ: DNS-014 (ADR-250) — the memory of the table is bounded, however many clients ask.
#[test]
fn dns_014_the_table_memory_is_bounded() {
    let rl = RateLimiter::with_seed(
        &RateLimitConfig {
            queries: 2,
            window_secs: 3600,
            ..RateLimitConfig::default()
        },
        SEED,
    )
    .expect("enabled");
    let t = Instant::now();
    let mut held = 0;
    let info = allocation_counter::measure(|| {
        for n in 0..600_000 {
            black_box(rl.check(client(n), t));
        }
        held = rl.tracked();
    });
    println!("buckets {held}, {info:?}");
    assert_eq!(held, MAX_TRACKED);
    // About 160 bytes a bucket at the cap (map slots at half load, and a queue entry); 8 MiB is a
    // margin of half as much again.
    assert!(info.bytes_max < 8 << 20, "{info:?}");
}
