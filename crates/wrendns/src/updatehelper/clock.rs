// SPDX-License-Identifier: AGPL-3.0-or-later
//! The helper's clocks (REQ: OPS-903; ADR-1124 points 4 and 7, design 4.5 and 4.7): every stamp
//! holds the boot ID, `CLOCK_BOOTTIME` and the wall time. Within one boot the boot-time clock
//! counts (the node cannot steer it); across boots the wall time, with a stamp ahead of now read
//! as now.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// One moment, read three ways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stamp {
    pub(crate) boot_id: String,
    /// `CLOCK_BOOTTIME`, milliseconds.
    pub(crate) boottime_ms: u64,
    /// Seconds since the Unix epoch.
    pub(crate) wall: u64,
}

impl Stamp {
    /// Both stamps were taken in the same boot (an unknown boot ID never matches).
    pub(crate) fn same_boot(&self, other: &Stamp) -> bool {
        !self.boot_id.is_empty() && self.boot_id == other.boot_id
    }

    /// REQ: OPS-903 (design 4.5) — how long ago `self` was at `now`, for the rate limits: by
    /// the boot-time clock within one boot, else by the wall time with a stamp ahead of now
    /// clamped to now.
    pub(crate) fn age(&self, now: &Stamp) -> Duration {
        if self.same_boot(now) {
            Duration::from_millis(now.boottime_ms.saturating_sub(self.boottime_ms))
        } else {
            Duration::from_secs(now.wall.saturating_sub(self.wall.min(now.wall)))
        }
    }

    /// REQ: OPS-903 (design 4.7) — the stricter reading of how long ago `self` was: the larger
    /// of the two clocks, and `None` when the wall clock went back past it or the boot changed
    /// (both read as "expired" by the caller).
    pub(crate) fn strict_elapsed(&self, now: &Stamp) -> Option<Duration> {
        if !self.same_boot(now) || now.wall < self.wall {
            return None;
        }
        let boot = Duration::from_millis(now.boottime_ms.saturating_sub(self.boottime_ms));
        let wall = Duration::from_secs(now.wall - self.wall);
        Some(boot.max(wall))
    }
}

/// Where the helper reads the time, and how it waits.
pub(crate) trait Clock {
    fn now(&self) -> Stamp;
    fn sleep(&self, d: Duration);
}

/// The host's clocks: `/proc/sys/kernel/random/boot_id`, `CLOCK_BOOTTIME`, the wall time.
#[derive(Debug, Default)]
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Stamp {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        let boottime_ms = boottime_ms();
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Stamp {
            boot_id,
            boottime_ms,
            wall,
        }
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn boottime_ms() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(t.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1000)
        .saturating_add(u64::try_from(t.tv_nsec).unwrap_or(0) / 1_000_000)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn boottime_ms() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(t.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1000)
        .saturating_add(u64::try_from(t.tv_nsec).unwrap_or(0) / 1_000_000)
}
