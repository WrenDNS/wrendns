//! Per-client rate limiting with token buckets (REQ: DNS-014).
//!
//! Sharded maps keyed by the client's address prefix. A known client's check is a shard lock,
//! a hash lookup, and a few float operations — no allocation. New clients take a map slot, up to
//! a fixed cap per shard (ADR-250): at the cap, a few buckets are looked at in clock order and the
//! first one that is full again (idle long enough that dropping it changes nothing) makes room;
//! if none is, the new client shares one overflow bucket with the others that find no room. The
//! shard of an address is chosen by a hash with a seed that each limiter draws when it is built,
//! so which addresses meet in one shard is not a function of the addresses alone.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use wrendns_config::{Cidr, RateLimitConfig};

const SHARDS: usize = 32;
/// REQ: DNS-014 (ADR-250) — max tracked buckets per shard: a hard bound, not a prune threshold. A
/// power of two, so the cap is a whole number of the map's slots. Removals leave tombstones in the
/// map, so under long churn its table can rehash in place once, to 4,096 slots (about 200 KB a
/// shard), and then stays there; the maps are not pre-sized, so a small node pays for that only
/// once a shard has churned. The rehash runs under the shard's lock.
const MAX_PER_SHARD: usize = 1024;
/// REQ: DNS-014 (ADR-250) — the most buckets the whole table holds: 32 shards of [`MAX_PER_SHARD`],
/// 32,768 addresses.
pub const MAX_TRACKED: usize = SHARDS * MAX_PER_SHARD;
/// REQ: DNS-014 (ADR-250) — how many buckets a new client's arrival at a full shard looks at, at
/// most, for one that is full again: a fixed cost, never a scan.
const PROBES: usize = 8;
/// REQ: DNS-014 (ADR-250) — the clients a full shard has no room for share one bucket, this many
/// clients' worth of queries.
const OVERFLOW_SHARE: f64 = 10.0;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// One shard: the buckets, the order they are looked at in when the shard is full, and the bucket
/// of the clients it has no room for.
#[derive(Debug, Default)]
struct Part {
    map: HashMap<u128, Bucket>,
    /// Exactly the keys of `map` (they leave only through [`RateLimiter::make_room`]): the front is
    /// looked at next, and a bucket still in use goes to the back.
    order: VecDeque<u128>,
    /// One bucket for every client the shard has no room for, [`OVERFLOW_SHARE`] clients' worth.
    overflow: Option<Bucket>,
}

type Shard = Mutex<Part>;

/// Token-bucket limiter: each client may burst up to `queries` and refills at
/// `queries / window` per second.
#[derive(Debug)]
pub struct RateLimiter {
    shards: Box<[Shard]>,
    capacity: f64,
    per_sec: f64,
    exempt: Vec<Cidr>,
    v4_prefix: u8,
    v6_prefix: u8,
    /// Mixed into the choice of shard (see [`RateLimiter::shard`]).
    seed: u64,
    /// Queries that drew on a shard's overflow bucket (DNS-014, operators' view of a flood).
    overflow_draws: AtomicU64,
    /// Of those, the queries the overflow bucket refused.
    overflow_refused: AtomicU64,
}

/// The seed of a limiter's shard choice. `RandomState` is what every `HashMap` of the process is
/// seeded from (the maps of this module included), so this needs nothing the process does not
/// already need and has no failure of its own.
fn random_seed() -> u64 {
    RandomState::new().hash_one(0x7E11_7A1E_u64)
}

impl RateLimiter {
    /// `None` when rate limiting is disabled. The seed of the shard choice is drawn here, once.
    pub fn new(cfg: &RateLimitConfig) -> Option<Self> {
        Self::with_seed(cfg, random_seed())
    }

    /// [`RateLimiter::new`] with the seed of the shard choice given: the same seed puts the same
    /// addresses in the same shards (tests and benchmarks use a fixed one), another seed does not.
    pub fn with_seed(cfg: &RateLimitConfig, seed: u64) -> Option<Self> {
        if !cfg.enabled || cfg.queries == 0 || cfg.window_secs == 0 {
            return None;
        }
        Some(Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Part::default())).collect(),
            capacity: f64::from(cfg.queries),
            per_sec: f64::from(cfg.queries) / f64::from(cfg.window_secs),
            exempt: cfg.exempt.clone(),
            v4_prefix: cfg.ipv4_prefix.min(32),
            v6_prefix: cfg.ipv6_prefix.min(128),
            seed,
            overflow_draws: AtomicU64::new(0),
            overflow_refused: AtomicU64::new(0),
        })
    }

    /// Bucket key: the client address masked to the configured prefix. IPv4 keys carry a
    /// marker bit so they never collide with IPv6 keys.
    fn key(&self, ip: IpAddr) -> u128 {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        match ip {
            IpAddr::V4(v4) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.v4_prefix))
                    .unwrap_or(0);
                (1u128 << 127) | u128::from(u32::from(v4) & mask)
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.v6_prefix))
                    .unwrap_or(0);
                (u128::from(v6) & mask) & !(1u128 << 127)
            }
        }
    }

    /// True if the query is allowed; consumes one token.
    pub fn check(&self, ip: IpAddr, now: Instant) -> bool {
        if self.exempt.iter().any(|n| n.contains(ip)) {
            return true;
        }
        let key = self.key(ip);
        let mut guard = self.shard(key).lock();
        let part = &mut *guard;
        if let Some(b) = part.map.get_mut(&key) {
            return self.draw(b, 1.0, now);
        }
        // REQ: DNS-014 (ADR-250) — at the cap, a bucket that is full again makes room; with none
        // (all in use) the client has no bucket of its own and draws on the shared one. A bucket in
        // use is never dropped for a new client, so no one's limit is reset by others asking.
        if part.map.len() >= MAX_PER_SHARD && !self.make_room(part, now) {
            let shared = part.overflow.get_or_insert(Bucket {
                tokens: self.capacity * OVERFLOW_SHARE,
                last: now,
            });
            // REQ: DNS-014 — one relaxed add on this path only; no lock, no allocation.
            let allowed = self.draw(shared, OVERFLOW_SHARE, now);
            self.overflow_draws.fetch_add(1, Ordering::Relaxed);
            if !allowed {
                self.overflow_refused.fetch_add(1, Ordering::Relaxed);
            }
            return allowed;
        }
        part.map.insert(
            key,
            Bucket {
                tokens: self.capacity - 1.0,
                last: now,
            },
        );
        part.order.push_back(key);
        true
    }

    /// The shard of a key: Fibonacci hashing of its two halves, mixed with the limiter's seed, so
    /// which keys meet in one shard depends on a value a sender does not have. Two multiplies and
    /// a few xors: no allocation, no lock.
    fn shard(&self, key: u128) -> &Shard {
        const FIB: u64 = 0x9E37_79B9_7F4A_7C15;
        let bytes = key.to_le_bytes();
        let half = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
        let (lo, hi) = (half(&bytes[..8]), half(&bytes[8..]));
        let mut h = (lo ^ self.seed).wrapping_mul(FIB);
        h = ((h ^ (h >> 32)) ^ hi ^ self.seed.rotate_left(32)).wrapping_mul(FIB);
        &self.shards[usize::try_from(h >> 59).unwrap_or(0) % SHARDS]
    }

    /// Refills `b` for the time since it was used (at most `capacity * share`) and takes a token.
    fn draw(&self, b: &mut Bucket, share: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec * share).min(self.capacity * share);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            return true;
        }
        false
    }

    /// Would `b` be full by `now` (idle long enough that forgetting it changes nothing)?
    fn idle(&self, b: &Bucket, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens + elapsed * self.per_sec >= self.capacity
    }

    /// Frees one slot of a full shard if a bucket among the next [`PROBES`] is full again: a fixed
    /// number of lookups under the lock, however large the shard.
    fn make_room(&self, part: &mut Part, now: Instant) -> bool {
        for _ in 0..PROBES {
            let Some(key) = part.order.pop_front() else {
                return false;
            };
            match part.map.get(&key) {
                // Not reached (`order` and `map` hold the same keys); no slot is freed.
                None => {}
                Some(b) if self.idle(b, now) => {
                    part.map.remove(&key);
                    return true;
                }
                Some(_) => part.order.push_back(key),
            }
        }
        false
    }

    /// Queries that drew on a shard's overflow bucket since the limiter was built, and how many
    /// of them it refused (for metrics). Counters only: they never change a decision.
    pub fn overflow_counts(&self) -> (u64, u64) {
        (
            self.overflow_draws.load(Ordering::Relaxed),
            self.overflow_refused.load(Ordering::Relaxed),
        )
    }

    /// Tracked clients (for metrics).
    pub fn tracked(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn limiter(queries: u32, window: u32) -> RateLimiter {
        RateLimiter::new(&RateLimitConfig {
            queries,
            window_secs: window,
            ..RateLimitConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn dns_014_burst_then_refill() {
        let rl = limiter(10, 10); // 10 burst, 1/s refill
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        let t = Instant::now();
        assert!((0..10).all(|_| rl.check(ip, t)));
        assert!(!rl.check(ip, t), "11th query in the burst is limited");
        assert!(!rl.check(ip, t + Duration::from_millis(500)));
        assert!(
            rl.check(ip, t + Duration::from_millis(1600)),
            "refilled after ~1 s"
        );
        let other: IpAddr = "192.168.1.6".parse().unwrap();
        assert!(rl.check(other, t), "limits are per client");
    }

    #[test]
    fn dns_014_exempt_and_ipv6_prefix_grouping() {
        let rl = limiter(2, 60);
        let t = Instant::now();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(
            (0..100).all(|_| rl.check(lo, t)),
            "loopback exempt by default"
        );
        // Two privacy addresses in the same /64 share a bucket.
        assert!(rl.check("2001:db8:1:1::a".parse().unwrap(), t));
        assert!(rl.check("2001:db8:1:1::b".parse().unwrap(), t));
        assert!(!rl.check("2001:db8:1:1::c".parse().unwrap(), t));
        assert!(
            rl.check("2001:db8:1:2::a".parse().unwrap(), t),
            "different /64"
        );
    }

    #[test]
    fn dns_014_disabled_returns_none() {
        let cfg = RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        };
        assert!(RateLimiter::new(&cfg).is_none());
    }

    impl RateLimiter {
        /// How many buckets the shard of `ip` holds.
        fn shard_len(&self, ip: IpAddr) -> usize {
            self.shard(self.key(ip)).lock().map.len()
        }

        /// Whether `ip` has a client bucket.
        fn has(&self, ip: IpAddr) -> bool {
            let key = self.key(ip);
            self.shard(key).lock().map.contains_key(&key)
        }

        /// Which shard `ip` is in.
        fn shard_index(&self, ip: IpAddr) -> usize {
            let shard = self.shard(self.key(ip));
            self.shards
                .iter()
                .position(|s| std::ptr::eq(s, shard))
                .unwrap()
        }
    }

    /// Distinct client addresses that all hash into the shard of `anchor`.
    fn same_shard(rl: &RateLimiter, anchor: IpAddr) -> impl Iterator<Item = IpAddr> + '_ {
        let shard = rl.shard(rl.key(anchor));
        (0u32..)
            .map(|n| IpAddr::from((0x0A00_0000 + n).to_be_bytes()))
            .filter(move |ip| std::ptr::eq(rl.shard(rl.key(*ip)), shard))
    }

    fn anchor() -> IpAddr {
        IpAddr::from([10, 0, 0, 1])
    }

    /// REQ: DNS-014 (ADR-250) — however many distinct clients ask, a shard (and so the table) stays
    /// within its cap.
    #[test]
    fn dns_014_the_table_stays_within_its_cap() {
        let rl = limiter(2, 3600);
        let t = Instant::now();
        for ip in same_shard(&rl, anchor()).take(4 * MAX_PER_SHARD) {
            rl.check(ip, t);
            assert!(rl.shard_len(ip) <= MAX_PER_SHARD);
        }
        assert_eq!(rl.shard_len(anchor()), MAX_PER_SHARD);
        assert!(rl.tracked() <= MAX_TRACKED);
    }

    /// REQ: DNS-014 (ADR-250) — a client over its limit is not forgotten because the shard is full
    /// of others: new addresses, however many, do not lift its limit.
    #[test]
    fn dns_014_a_limited_client_stays_limited_in_a_full_shard() {
        let rl = limiter(2, 3600);
        let t = Instant::now();
        let limited = anchor();
        assert!(rl.check(limited, t) && rl.check(limited, t));
        assert!(!rl.check(limited, t));
        for (n, ip) in same_shard(&rl, limited)
            .skip(1)
            .take(3 * MAX_PER_SHARD)
            .enumerate()
        {
            rl.check(ip, t);
            if n % 64 == 0 {
                assert!(!rl.check(limited, t), "still limited after {n} new clients");
            }
        }
        assert!(!rl.check(limited, t + Duration::from_secs(1)));
        assert!(rl.has(limited), "and still tracked");
    }

    /// REQ: DNS-014 (ADR-250) — when a shard is full, a bucket that is full again (idle long enough
    /// that dropping it changes nothing) is the one that goes: at once when it is among the next few
    /// to be looked at, and within `MAX_PER_SHARD / PROBES` new clients wherever it sits.
    #[test]
    fn dns_014_the_longest_idle_client_is_the_one_dropped() {
        for before in [0, 3, MAX_PER_SHARD - 1] {
            let rl = limiter(2, 60); // a bucket is full again after 30 s
            let t0 = Instant::now();
            let t1 = t0 + Duration::from_secs(3600);
            let mut ips = same_shard(&rl, anchor());
            let idle = ips.next().unwrap();
            let busy: Vec<IpAddr> = ips.by_ref().take(MAX_PER_SHARD - 1).collect();
            // The busy ones were asked at t1, the idle one at t0; `before` of them came first.
            for ip in &busy[..before] {
                assert!(rl.check(*ip, t1));
            }
            assert!(rl.check(idle, t0));
            for ip in &busy[before..] {
                assert!(rl.check(*ip, t1));
            }
            assert_eq!(rl.shard_len(idle), MAX_PER_SHARD);
            let (mut asked, mut last) = (0, idle);
            while rl.has(idle) {
                asked += 1;
                assert!(asked <= 1 + before / PROBES, "the idle one stays too long");
                last = ips.next().unwrap();
                rl.check(last, t1);
                assert_eq!(rl.shard_len(idle), MAX_PER_SHARD);
            }
            assert!(rl.has(last), "the client that found the room has a bucket");
            assert!(busy.iter().all(|ip| rl.has(*ip)), "the busy ones stay");
        }
    }

    /// REQ: DNS-014 (ADR-250) — a client the full shard has no room for (every bucket in it is still
    /// in use) shares one limit with the others like it, ten clients' worth: it is not let through
    /// without limit, and the buckets in use are not touched.
    #[test]
    fn dns_014_clients_a_full_shard_has_no_room_for_share_one_limit() {
        let rl = limiter(2, 3600);
        let t = Instant::now();
        let mut ips = same_shard(&rl, anchor());
        let held: Vec<IpAddr> = ips.by_ref().take(MAX_PER_SHARD).collect();
        for ip in &held {
            assert!(rl.check(*ip, t));
        }
        let allowed = ips.by_ref().take(500).filter(|ip| rl.check(*ip, t)).count();
        assert_eq!(allowed, 20, "ten clients' worth of two queries");
        assert_eq!(rl.shard_len(anchor()), MAX_PER_SHARD);
        assert!(held.iter().all(|ip| rl.has(*ip)));
        // Once the buckets are full again, a new client has a bucket of its own.
        let later = t + Duration::from_secs(7200);
        let new = ips.next().unwrap();
        assert!(rl.check(new, later) && rl.check(new, later));
        assert!(!rl.check(new, later), "its own limit of two");
        assert!(rl.has(new));
        assert_eq!(rl.shard_len(anchor()), MAX_PER_SHARD);
    }

    /// REQ: DNS-014 — a few clients, far from the cap, count exactly as a token bucket does.
    /// REQ: DNS-014 — the overflow path counts its draws and its refusals, and nothing else.
    #[test]
    fn dns_014_overflow_draws_and_refusals_are_counted() {
        let rl = limiter(2, 3600);
        let t = Instant::now();
        let mut ips = same_shard(&rl, anchor());
        let held: Vec<IpAddr> = ips.by_ref().take(MAX_PER_SHARD).collect();
        for ip in &held {
            assert!(rl.check(*ip, t));
        }
        assert_eq!(
            rl.overflow_counts(),
            (0, 0),
            "room left before the shard is full"
        );
        let allowed = ips.by_ref().take(500).filter(|ip| rl.check(*ip, t)).count();
        assert_eq!(allowed, 20);
        assert_eq!(rl.overflow_counts(), (500, 480));
        // A known client, and a client that takes a freed slot, draw nothing from the overflow.
        assert!(
            rl.check(held[0], t) && !rl.check(held[0], t),
            "its own bucket, over its limit"
        );
        assert_eq!(rl.overflow_counts(), (500, 480));
    }

    #[test]
    fn dns_014_a_few_clients_are_counted_exactly() {
        let rl = limiter(3, 30); // 3 burst, 0.1 a second
        let t = Instant::now();
        let (a, b) = (
            IpAddr::from([192, 168, 1, 10]),
            IpAddr::from([192, 168, 1, 11]),
        );
        assert!((0..3).all(|_| rl.check(a, t)));
        assert!(!rl.check(a, t));
        assert!(rl.check(b, t + Duration::from_secs(5)));
        assert!(!rl.check(a, t + Duration::from_secs(5)), "half a token");
        assert!(rl.check(a, t + Duration::from_secs(11)), "one token again");
        assert!(!rl.check(a, t + Duration::from_secs(11)));
        let fill = t + Duration::from_secs(1000);
        assert_eq!(
            (0..10).filter(|_| rl.check(a, fill)).count(),
            3,
            "never more than 3"
        );
        assert_eq!(rl.tracked(), 2);
    }

    fn seeded(seed: u64) -> RateLimiter {
        RateLimiter::with_seed(
            &RateLimitConfig {
                queries: 2,
                window_secs: 60,
                ..RateLimitConfig::default()
            },
            seed,
        )
        .unwrap()
    }

    /// The `n`th address of 10.0.0.0/8.
    fn v4(n: u32) -> IpAddr {
        IpAddr::from((0x0A00_0000 + n).to_be_bytes())
    }

    /// REQ: DNS-014 (ADR-250) — the shard of an address is a function of the address and the seed:
    /// the same seed gives the same shards (a test can rely on them), however many limiters have it.
    #[test]
    fn dns_014_a_fixed_seed_picks_the_same_shards() {
        let (a, b) = (seeded(7), seeded(7));
        let ips: Vec<IpAddr> = (0..4096).map(v4).collect();
        let first: Vec<usize> = ips.iter().map(|ip| a.shard_index(*ip)).collect();
        let again: Vec<usize> = ips.iter().map(|ip| a.shard_index(*ip)).collect();
        let other: Vec<usize> = ips.iter().map(|ip| b.shard_index(*ip)).collect();
        assert_eq!(first, again);
        assert_eq!(first, other);
        // And they are all used.
        let used: std::collections::HashSet<usize> = first.into_iter().collect();
        assert_eq!(used.len(), SHARDS);
    }

    /// REQ: DNS-014 (ADR-250) — another seed puts the same addresses in other shards, so a sender
    /// cannot know which addresses meet in one shard without knowing the seed.
    #[test]
    fn dns_014_another_seed_spreads_the_same_addresses_differently() {
        let (a, b) = (seeded(1), seeded(2));
        let moved = (0..4096)
            .map(v4)
            .filter(|ip| a.shard_index(*ip) != b.shard_index(*ip))
            .count();
        // About 31 in 32 move by chance.
        assert!(moved > 4096 * 3 / 4, "only {moved} of 4096 moved");
    }

    /// REQ: DNS-014 (ADR-250) — addresses picked to meet in one shard under one seed are spread over
    /// the shards under another: they are not left together.
    #[test]
    fn dns_014_addresses_that_share_a_shard_under_one_seed_do_not_under_another() {
        let (a, b) = (seeded(11), seeded(12));
        let meet = a.shard_index(v4(0));
        let group: Vec<IpAddr> = (0..)
            .map(v4)
            .filter(|ip| a.shard_index(*ip) == meet)
            .take(1024)
            .collect();
        let mut per_shard = [0usize; SHARDS];
        for ip in &group {
            per_shard[b.shard_index(*ip)] += 1;
        }
        // 32 a shard on average; four times that is far out by chance.
        assert!(per_shard.iter().all(|n| *n < 128), "{per_shard:?}");
    }

    /// REQ: DNS-014 (ADR-250) — whatever the seed, the shards are used about evenly: by addresses one
    /// after the other, by /24s, and by IPv6 /64s (whose host half is zero).
    #[test]
    #[allow(clippy::cast_possible_truncation)] // made-up addresses from small counters
    fn dns_014_every_seed_uses_the_shards_about_evenly() {
        let v6 =
            |n: u32| IpAddr::from(((0x2001_0db8_u128 << 96) | (u128::from(n) << 64)).to_be_bytes());
        let by_24 = |n: u32| IpAddr::from([10, (n >> 8) as u8, n as u8, 1]);
        for seed in [0, 1, 0x9E37_79B9_7F4A_7C15, u64::MAX, 0x1234_5678_9ABC_DEF0] {
            let rl = seeded(seed);
            let kinds: [(&str, &dyn Fn(u32) -> IpAddr); 3] = [
                ("v4 one after the other", &v4),
                ("v4 /24s", &by_24),
                ("v6 /64s", &v6),
            ];
            for (what, ip) in kinds {
                let mut per_shard = [0usize; SHARDS];
                for n in 0..32_768 {
                    per_shard[rl.shard_index(ip(n))] += 1;
                }
                // 1,024 a shard on average.
                let (lo, hi) = (
                    *per_shard.iter().min().unwrap(),
                    *per_shard.iter().max().unwrap(),
                );
                assert!(
                    lo > 700 && hi < 1400,
                    "seed {seed:#x}, {what}: {lo} to {hi} a shard"
                );
            }
        }
    }

    /// REQ: DNS-014 (ADR-250) — `new` draws its own seed, so two limiters do not share one.
    #[test]
    fn dns_014_each_limiter_draws_its_own_seed() {
        let cfg = RateLimitConfig::default();
        let seeds: std::collections::HashSet<u64> = (0..8)
            .map(|_| RateLimiter::new(&cfg).unwrap().seed)
            .collect();
        assert!(seeds.len() > 1, "{seeds:?}");
    }
}
