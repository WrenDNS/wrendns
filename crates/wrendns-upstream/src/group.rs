//! Upstream groups: selection strategies, retries within a time budget, and hedging.
//!
//! REQ: UPS-005 (`failover`, `round_robin`, `weighted`, `fastest`, `parallel`), UPS-006 (failover within
//! one query, never SERVFAIL without at least one attempt). ADR-013 (hedged attempts).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::task::JoinSet;
use wrendns_proto::{rcode, summarize};

use crate::health::Admission;
use crate::upstream::{ExchangeError, Question, Upstream};

/// Selection strategy (`spec/04` §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Failover,
    RoundRobin,
    Weighted,
    Fastest,
    Parallel { fanout: usize },
}

/// Probability that `fastest` explores another member (`spec/04` §4: ε = 5%).
const EPSILON: f64 = 0.05;

/// A successful resolution.
#[derive(Clone, Debug)]
pub struct Answer {
    pub bytes: Vec<u8>,
    /// Upstream that answered.
    pub upstream_id: u16,
    pub attempts: u8,
}

/// Why resolution failed entirely.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("all upstreams failed ({attempts} attempts); last error: {last}")]
    AllFailed { attempts: u8, last: String },
    #[error("time budget exhausted after {attempts} attempts")]
    Budget { attempts: u8 },
    #[error("group has no members")]
    Empty,
}

/// The attempts of one query. Dropping it, however the query ends (an answer, the deadline, or the
/// caller dropping the `resolve` future under its own timeout, as the DNSSEC validator does), detaches
/// them instead of aborting them, so each still records its outcome with the health tracker and a
/// half-open probe is never left in flight (REQ: UPS-006, ADR-1145). No allocation: the set is the
/// same one.
struct Attempts(JoinSet<(u16, Result<Vec<u8>, ExchangeError>)>);

impl std::ops::Deref for Attempts {
    type Target = JoinSet<(u16, Result<Vec<u8>, ExchangeError>)>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Attempts {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Attempts {
    fn drop(&mut self) {
        self.0.detach_all();
    }
}

/// A named set of upstreams with a strategy.
#[derive(Debug)]
pub struct Group {
    pub name: String,
    members: Vec<Arc<Upstream>>,
    strategy: Strategy,
    rr: AtomicUsize,
    /// Smooth weighted round-robin state (current weights).
    wrr: Mutex<Vec<i64>>,
    /// REQ: DNS-015 (T9.9) — a member sends clients' subnets, so answers are cached per subnet.
    ecs_client: bool,
    /// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — a member is `recursive://`.
    has_recursive: bool,
}

impl Group {
    pub fn new(name: impl Into<String>, members: Vec<Arc<Upstream>>, strategy: Strategy) -> Self {
        let n = members.len();
        let ecs_client = members.iter().any(|u| u.ecs_client);
        let has_recursive = members.iter().any(|u| u.is_recursive());
        Self {
            ecs_client,
            has_recursive,
            name: name.into(),
            members,
            strategy,
            rr: AtomicUsize::new(0),
            wrr: Mutex::new(vec![0; n]),
        }
    }

    /// REQ: DNS-015 (T9.9) — true if answers depend on the client's subnet.
    pub fn ecs_client(&self) -> bool {
        self.ecs_client
    }

    /// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — true if any member is `recursive://`.
    #[must_use]
    pub(crate) fn has_recursive(&self) -> bool {
        self.has_recursive
    }

    pub fn members(&self) -> &[Arc<Upstream>] {
        &self.members
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// Attempt order: admitted members in strategy order (probes marked), then the rest
    /// least-recently-failed first as a last resort. Each entry:
    /// `(upstream, must_hedge, patient)`, where a patient attempt ([`Upstream::timeout_for`],
    /// ADR-165) is the last member with a closed breaker and, for `parallel`, every member with a
    /// closed breaker among the first `fanout`, which start together (ADR-1145). None is patient
    /// when every breaker is open or probing.
    fn attempt_order(&self, now: Instant) -> Vec<(Arc<Upstream>, bool, bool)> {
        let mut ready = Vec::with_capacity(self.members.len());
        let mut rest = Vec::new();
        let mut closed = Vec::with_capacity(self.members.len());
        for (i, m) in self.members.iter().enumerate() {
            match m.health.admit(now) {
                // Hedge right away behind a member whose last attempt failed.
                Admission::Yes => {
                    closed.push(i);
                    ready.push((i, m.health.consecutive_failures() > 0));
                }
                Admission::Probe => ready.push((i, true)),
                Admission::No => rest.push(i),
            }
        }
        match self.strategy {
            Strategy::RoundRobin if !ready.is_empty() => {
                let k = self.rr.fetch_add(1, Ordering::Relaxed) % ready.len();
                ready.rotate_left(k);
            }
            Strategy::Weighted if !ready.is_empty() => {
                let first = self.pick_weighted(&ready);
                ready.retain(|&(i, _)| i != first.0);
                ready.sort_by_key(|&(i, _)| std::cmp::Reverse(self.members[i].weight));
                ready.insert(0, first);
            }
            Strategy::Fastest | Strategy::Parallel { .. } => {
                // Unknown latency sorts first so new members get measured (hedged anyway).
                ready
                    .sort_by_key(|&(i, _)| self.members[i].health.ewma().unwrap_or(Duration::ZERO));
                if ready.len() > 1 && rand::random::<f64>() < EPSILON {
                    let j = 1 + rand::random_range(0..ready.len() - 1);
                    ready.swap(0, j);
                    // An exploratory pick must not cost the client latency.
                    ready[0].1 = true;
                }
            }
            Strategy::Failover | Strategy::RoundRobin | Strategy::Weighted => {}
        }
        rest.sort_by_key(|&i| self.members[i].health.last_failure());
        let last_closed = ready.iter().rposition(|(i, _)| closed.contains(i));
        // REQ: UPS-005, UPS-006 (ADR-165, ADR-1145; upstream 3ff5de3ae, issue 75) — the adaptive
        // timeout is there to give up on one member and hand over to the next. `parallel` starts
        // its first `fanout` members at once, so none of them has anyone to hand over to:
        // cutting one off only throws away its answer (a name it had to resolve itself) while
        // the other is still waiting.
        let racing = match self.strategy {
            Strategy::Parallel { fanout } => fanout.max(1),
            _ => 0,
        };
        ready
            .iter()
            .enumerate()
            .map(|(pos, &(i, hedge))| {
                let patient = closed.contains(&i) && (pos < racing || Some(pos) == last_closed);
                (Arc::clone(&self.members[i]), hedge, patient)
            })
            .chain(
                rest.into_iter()
                    .map(|i| (Arc::clone(&self.members[i]), true, false)),
            )
            .collect()
    }

    /// Smooth weighted round robin (nginx algorithm) over the admitted members.
    fn pick_weighted(&self, ready: &[(usize, bool)]) -> (usize, bool) {
        let mut cur = self.wrr.lock();
        let total: i64 = ready
            .iter()
            .map(|&(i, _)| i64::from(self.members[i].weight))
            .sum();
        let mut best = ready[0];
        let mut best_w = i64::MIN;
        for &(i, h) in ready {
            cur[i] += i64::from(self.members[i].weight);
            if cur[i] > best_w {
                best_w = cur[i];
                best = (i, h);
            }
        }
        cur[best.0] -= total;
        best
    }

    /// Resolves `q` within `budget`.
    ///
    /// Attempts run in strategy order. If an attempt hasn't answered within its upstream's
    /// hedge delay, the next one starts in parallel; the first good answer wins and the rest
    /// are cancelled. Probes and exploration are always hedged immediately behind a known-good
    /// member, so they never add client latency. SERVFAIL/REFUSED answers are kept as a
    /// fallback while other members are tried.
    pub async fn resolve(&self, q: Question, budget: Duration) -> Result<Answer, ResolveError> {
        self.resolve_with_prover(&q, budget, None).await
    }

    /// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — like [`Self::resolve`], passing an
    /// optional DNSSEC NXDOMAIN prover to any `recursive://` member.
    #[allow(clippy::too_many_lines)] // one hedging/failover loop
    pub(crate) async fn resolve_with_prover(
        &self,
        q: &Question,
        budget: Duration,
        prover: Option<wrendns_recursor::NxDomainProver>,
    ) -> Result<Answer, ResolveError> {
        let start = Instant::now();
        let order = self.attempt_order(start);
        if order.is_empty() {
            return Err(ResolveError::Empty);
        }
        let deadline = tokio::time::Instant::now() + budget;
        let mut set = Attempts(JoinSet::new());
        let mut next = 0usize;
        let mut attempts = 0u8;
        let mut fallback: Option<Answer> = None;
        let mut last_err = String::new();
        let mut next_hedge = tokio::time::Instant::now();

        let launch =
            |set: &mut Attempts, next: &mut usize, attempts: &mut u8| -> Option<(Duration, bool)> {
                let (up, hedge_now, patient) = order.get(*next)?.clone();
                // REQ: UPS-006 (ADR-165) — the last healthy member, and `parallel`'s racing ones,
                // have nobody to hand over to.
                let timeout = up.timeout_for(patient);
                *next += 1;
                *attempts = attempts.saturating_add(1);
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let timeout = timeout.min(remaining);
                let delay = if hedge_now {
                    Duration::ZERO
                } else {
                    up.hedge_delay()
                };
                let q = *q;
                let prover = prover.clone();
                set.spawn(async move {
                    (
                        up.id,
                        up.exchange_with_prover(&q, timeout, prover.as_ref()).await,
                    )
                });
                Some((delay, hedge_now))
            };

        // Initial launches: `fanout` members for parallel, else one (plus whatever follows a
        // must-hedge probe immediately).
        let initial = match self.strategy {
            Strategy::Parallel { fanout } => fanout.max(1),
            _ => 1,
        };
        for _ in 0..initial {
            if let Some((d, _)) = launch(&mut set, &mut next, &mut attempts) {
                next_hedge = tokio::time::Instant::now() + d;
            }
        }

        loop {
            // A zero hedge delay means "start the next one right away".
            while next_hedge <= tokio::time::Instant::now() && next < order.len() {
                match launch(&mut set, &mut next, &mut attempts) {
                    Some((d, _)) => next_hedge = tokio::time::Instant::now() + d,
                    None => break,
                }
            }
            if set.is_empty() {
                if next >= order.len() {
                    break;
                }
                next_hedge = tokio::time::Instant::now();
                continue;
            }
            let hedge_sleep = if next < order.len() {
                next_hedge
            } else {
                deadline
            };
            tokio::select! {
                joined = set.join_next() => {
                    let Some(Ok((upstream_id, res))) = joined else { continue };
                    match res {
                        Ok(bytes) => {
                            let rc = summarize(&bytes).map_or(rcode::SERVFAIL, |s| s.rcode);
                            let answer = Answer { bytes, upstream_id, attempts };
                            if rc == rcode::NOERROR || rc == rcode::NXDOMAIN {
                                // Let losing attempts finish in the background so their real
                                // outcome (often a timeout) reaches the health tracker. Aborting
                                // them would hide a dead upstream forever.
                                set.detach_all();
                                return Ok(answer);
                            }
                            fallback.get_or_insert(answer);
                            last_err = format!("rcode {rc}");
                        }
                        Err(e) => last_err = e.to_string(),
                    }
                    // A failure ends the wait for this attempt: start the next one now.
                    next_hedge = tokio::time::Instant::now();
                }
                () = tokio::time::sleep_until(hedge_sleep) => {
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                }
            }
        }
        // REQ: UPS-006 (ADR-165, ADR-1145; upstream 768326fc7) — attempts still running when the
        // query ends (at its deadline, or with only a SERVFAIL or REFUSED in hand) finish in the
        // background, as the losers above do, so their outcome reaches the health tracker:
        // dropping the set would abort them, and a dead sole upstream would never be benched.
        // Each still ends at its own timeout (`Upstream::exchange` is bounded by the `timeout`
        // set above from what was left of the budget).
        set.detach_all();
        match fallback {
            Some(mut a) => {
                a.attempts = attempts;
                Ok(a)
            }
            None if tokio::time::Instant::now() >= deadline => {
                Err(ResolveError::Budget { attempts })
            }
            None => Err(ResolveError::AllFailed {
                attempts,
                last: last_err,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Endpoint;

    fn member(id: u16, addr: &str) -> Arc<Upstream> {
        let ep = Endpoint::parse(addr).expect("valid endpoint");
        Arc::new(
            Upstream::new(id, format!("u{id}"), ep, Duration::from_millis(400), 1)
                .expect("valid upstream"),
        )
    }

    /// REQ: UPS-005 (#209) — `Strategy::Failover` always orders healthy members in configured
    /// order without hedging immediately, skips an open breaker, and restores the first member
    /// once its half-open probe succeeds.
    #[test]
    fn ups_005_failover_attempt_order_prefers_first_healthy() {
        let m1 = member(1, "udp://192.0.2.1:53");
        let m2 = member(2, "udp://192.0.2.2:53");
        let m3 = member(3, "udp://192.0.2.3:53");
        let g = Group::new(
            "fo",
            vec![Arc::clone(&m1), Arc::clone(&m2), Arc::clone(&m3)],
            Strategy::Failover,
        );
        let now = Instant::now();
        let ids = |t: Instant| -> Vec<u16> {
            g.attempt_order(t)
                .into_iter()
                .map(|(u, _, _)| u.id)
                .collect()
        };
        for _ in 0..5 {
            let order = g.attempt_order(now);
            assert_eq!(
                order.iter().map(|(u, _, _)| u.id).collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            assert!(order.iter().all(|(_, must_hedge, _)| !must_hedge));
        }

        for _ in 0..3 {
            m1.health.record(false, Duration::from_millis(50), now);
        }
        assert_eq!(m1.health.admit(now), Admission::No);
        assert_eq!(ids(now), vec![2, 3, 1]);

        let after_backoff = now + Duration::from_secs(11);
        assert_eq!(m1.health.admit(after_backoff), Admission::Probe);
        m1.health
            .record(true, Duration::from_millis(1), after_backoff);
        assert_eq!(ids(after_backoff), vec![1, 2, 3]);
    }
}
