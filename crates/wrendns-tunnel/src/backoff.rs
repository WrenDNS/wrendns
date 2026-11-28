// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §8.1, §14.4) — reconnect backoff: full jitter from 1 s to a 5-minute cap,
//! a floor of 200 ms, `Close{retry_after_s}` clamped to 300 s, reset only after a full tunnel has
//! stayed up with its hellos exchanged for 60 s.

use std::time::Duration;

/// The longest wait, and the clamp for `retry_after_s`.
pub const CAP_SECS: u64 = 300;
/// The shortest wait.
pub const FLOOR: Duration = Duration::from_millis(200);
/// How long a full tunnel must stay up (hellos exchanged) before the attempt count resets.
pub const RESET_AFTER: Duration = Duration::from_secs(60);

/// The cap for attempt `n` counting from 0: `min(300 s, 1 s * 2^n)`.
#[must_use]
pub fn cap(n: u32) -> Duration {
    Duration::from_secs(if n >= 9 {
        CAP_SECS
    } else {
        (1u64 << n).min(CAP_SECS)
    })
}

/// The wait for attempt `n`: `unit` (uniform in `[0, 1)`) of the cap, at least 200 ms, and at least
/// `retry_after_s` clamped to 300 s.
#[must_use]
pub fn wait(n: u32, unit: f64, retry_after_s: u32) -> Duration {
    let draw = cap(n).mul_f64(unit.clamp(0.0, 1.0)).max(FLOOR);
    draw.max(Duration::from_secs(u64::from(retry_after_s).min(CAP_SECS)))
}

/// [`wait`] with a random draw.
#[must_use]
pub fn draw(n: u32, retry_after_s: u32) -> Duration {
    wait(n, rand::random::<f64>(), retry_after_s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLD-901 (§14.4) — the caps by attempt.
    #[test]
    fn cld_901_caps_by_attempt() {
        for (n, secs) in [
            (0, 1),
            (1, 2),
            (4, 16),
            (8, 256),
            (9, 300),
            (10, 300),
            (40, 300),
            (u32::MAX, 300),
        ] {
            assert_eq!(cap(n), Duration::from_secs(secs), "attempt {n}");
        }
    }

    // REQ: CLD-901 (§14.4) — the draw is uniform from 0 to the cap with a floor of 200 ms.
    #[test]
    fn cld_901_draw_has_a_floor_and_stays_under_the_cap() {
        assert_eq!(wait(0, 0.0, 0), FLOOR);
        assert_eq!(wait(0, 0.99, 0), Duration::from_secs(1).mul_f64(0.99));
        assert_eq!(wait(9, 1.0, 0), Duration::from_secs(300));
        for n in 0..20 {
            for _ in 0..50 {
                let d = draw(n, 0);
                assert!(d >= FLOOR && d <= cap(n).max(FLOOR));
            }
        }
    }

    // REQ: CLD-901 (§14.4) — `retry_after_s: 600` makes the node wait max(draw, 300 s).
    #[test]
    fn cld_901_retry_after_is_clamped_and_lengthens_only() {
        assert_eq!(wait(0, 0.5, 600), Duration::from_secs(300));
        assert_eq!(wait(9, 1.0, 600), Duration::from_secs(300));
        assert_eq!(wait(0, 0.5, 30), Duration::from_secs(30));
        // It never shortens a longer draw.
        assert_eq!(wait(9, 1.0, 5), Duration::from_secs(300));
    }
}
