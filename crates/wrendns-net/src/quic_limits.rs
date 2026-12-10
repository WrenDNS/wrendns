// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-004 (ADR-259) — what the `doq` and `doh3` listeners share about the life of a
//! connection: how many handshakes may be unfinished at once, how long one may take, and the
//! place a finished connection holds.
//!
//! A connection goes through three states, each with its own limit:
//! 1. *Pending* (its handshake is not done): one of [`MAX_PENDING_HANDSHAKES`] places, for at most
//!    [`HANDSHAKE_TIMEOUT`]. It holds no place of `max_connections`, so handshakes that never finish
//!    leave the places of established connections alone. ADR-099 still holds: nothing is counted
//!    per source address before the handshake, since that address is not yet proved.
//! 2. *Established*: one place of `max_connections` and of its address's `max_connections_per_address`,
//!    taken when the handshake is done.
//! 3. *Idle*: an established connection with no stream open for about `idle_timeout` is closed,
//!    however many PINGs it answers (one check per idle period; see [`Streams::idle_check`]).
//!
//! Address validation (QUIC Retry, RFC 9000 §8.1.2) sits in front of the pending places: while the
//! pending places are at least half in use ([`RETRY_SHARE_DENOMINATOR`]), a new connection from an
//! address the listener has not validated is answered with one small Retry packet instead of
//! taking a pending place, and takes one only when it comes back with the token. Below that, a new
//! connection takes a place at once and no client sees an extra round trip. Quinn's own settings
//! stay: a Retry token is good for 15 s and is keyed with a random per-listener key. quinn is built
//! without its `bloom` feature (`default-features = false`), so it sends no `NEW_TOKEN` tokens and
//! accepts none: an address is validated only by answering a Retry, each time the places are busy
//! (turning the feature on adds one small crate and would let a returning client skip that round
//! trip; not done here). Since an address that has come back is proved, a count of pending
//! connections per address is possible on top of this; it is not done here.

use std::collections::VecDeque;
use std::future::Future;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Connections whose handshake is unfinished, at most, on one listener.
pub(crate) const MAX_PENDING_HANDSHAKES: usize = 128;

/// Pending places one validated client address (an IPv4 address, an IPv6 /64) may hold at once.
/// An address that answered a Retry is real, so it can be counted: without this one host could
/// fill every pending place for `HANDSHAKE_TIMEOUT` each by answering the Retry and stalling.
pub(crate) const MAX_PENDING_PER_ADDRESS: usize = 8;

/// The pending places are "busy" when at least `1 / RETRY_SHARE_DENOMINATOR` of them are in use
/// (2: half); from then on a connection from an unvalidated address is asked for a Retry.
pub(crate) const RETRY_SHARE_DENOMINATOR: usize = 2;

/// A QUIC handshake is given up after this long: the time a DoH client has for its TLS handshake
/// (`handshake_timeout` in `doh.rs`).
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How a handshake ended.
#[derive(Debug)]
pub(crate) enum Handshake {
    Done(quinn::Connection),
    Failed(quinn::ConnectionError),
    TimedOut,
}

/// Whether a pool of `capacity` pending places with `available` free is busy: at least half of
/// them (`RETRY_SHARE_DENOMINATOR`) are in use.
pub(crate) fn pool_is_busy(capacity: usize, available: usize) -> bool {
    capacity.saturating_sub(available) >= capacity.div_ceil(RETRY_SHARE_DENOMINATOR)
}

/// REQ: DNS-004 (ADR-259) — while the pending places are busy, a connection from an address that
/// is not validated (and may still be asked, `may_retry`) gets a Retry packet: no connection, no
/// pending place, no handshake work. An address that is validated (a Retry answered, or a token
/// from an earlier connection) goes on, as does everything while the places are not busy.
///
/// `Some` is the connection to go on with; `None`: a Retry was sent and it is gone.
pub(crate) fn admit(
    incoming: quinn::Incoming,
    capacity: usize,
    available: usize,
) -> Option<quinn::Incoming> {
    if !pool_is_busy(capacity, available)
        || incoming.remote_address_validated()
        || !incoming.may_retry()
    {
        return Some(incoming);
    }
    match incoming.retry() {
        Ok(()) => None,
        Err(e) => Some(e.into_incoming()),
    }
}

/// REQ: DNS-004 (ADR-1144) — the pending place of one validated client address. `Ok(None)`: the
/// address is not validated (it may be spoofed, so it is not counted: ADR-099); `Err`: it already
/// holds its share of the pending places and the connection is to be refused.
pub(crate) fn address_place(
    limit: &std::sync::Arc<crate::peer_limit::PeerLimit>,
    incoming: &quinn::Incoming,
) -> Result<Option<crate::peer_limit::PeerSlot>, ()> {
    if !incoming.remote_address_validated() {
        return Ok(None);
    }
    limit
        .acquire(incoming.remote_address().ip())
        .map(Some)
        .ok_or(())
}

/// Runs a connection's handshake for at most `limit`. A handshake that is given up is dropped
/// with its future, which closes the connection.
pub(crate) async fn complete(incoming: quinn::Incoming, limit: Duration) -> Handshake {
    match timeout(limit, incoming).await {
        Ok(Ok(conn)) => Handshake::Done(conn),
        Ok(Err(e)) => Handshake::Failed(e),
        Err(_) => Handshake::TimedOut,
    }
}

/// What the idle check of a connection found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleCheck {
    /// No stream has been open for the idle time: close the connection.
    Close,
    /// Not idle yet: look again at this time.
    Until(Instant),
}

/// A pass over the whole list of handles is made when it has this many, at least, or twice the
/// number found running at the last pass (the handles of ended tasks are also dropped from the
/// front as streams are opened).
const KEPT_HANDLES: usize = 8;

/// REQ: DNS-004 (ADR-259) — the stream (request) tasks of one QUIC connection: they end with it,
/// and a connection with none open for the idle time is idle.
///
/// This is on the path of every query, so a stream costs one task and one clock reading on the
/// connection's own task: nothing is shared with the stream task, no timer is armed and no task set
/// is locked per stream. The idle timer is one per connection and is looked at when it fires
/// ([`Streams::idle_check`]), not moved at each stream. The connection holds the handle of each
/// task and aborts the ones still running when it is dropped; the handles of tasks that have
/// ended are dropped from the front of the list as each stream is opened (streams end about in
/// the order they were opened), and in a pass over the whole list when it has grown to twice what
/// was running at the last pass (and at least [`KEPT_HANDLES`]).
///
/// Times are `std::time::Instant`: the listeners turn the one returned by the idle check into the
/// timer's `tokio::time::Instant` (`from_std`) when they set it again, and no test of this crate
/// runs on paused tokio time (the idle tests below pass the clock in).
#[derive(Debug)]
pub(crate) struct Streams {
    tasks: VecDeque<JoinHandle<()>>,
    /// The list is cleaned when it reaches this length.
    clean_at: usize,
    /// When the last stream was opened (or the connection was set up, before any).
    last_open: Instant,
    /// The last check found a stream open.
    open_at_last_check: bool,
}

impl Streams {
    pub(crate) fn new() -> Self {
        Self {
            tasks: VecDeque::new(),
            clean_at: KEPT_HANDLES,
            last_open: Instant::now(),
            open_at_last_check: false,
        }
    }

    /// Runs `task` as one stream of this connection (it is aborted when `self` is dropped).
    pub(crate) fn spawn<F>(&mut self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.last_open = Instant::now();
        // Streams end about in the order they were opened: the handles of the ones that have are
        // dropped from the front, one look at the oldest handle for each stream opened. A task
        // that is still open at the front is passed by a pass over the whole list, when it has
        // grown to `clean_at`.
        while self.tasks.front().is_some_and(JoinHandle::is_finished) {
            self.tasks.pop_front();
        }
        if self.tasks.len() >= self.clean_at {
            self.tasks.retain(|t| !t.is_finished());
            self.clean_at = (2 * self.tasks.len()).max(KEPT_HANDLES);
        }
        self.tasks.push_back(tokio::spawn(task));
    }

    /// Whether the connection has had no stream open for `limit`, as of now: closed when the last
    /// stream was opened `limit` ago and none is open. A stream that is open at a check keeps the
    /// connection for another `limit` from that check, and from the first check after it has
    /// ended (the time it ended is not recorded: that would cost every stream a write to memory
    /// the connection shares). A connection can therefore stay open for up to about two `limit`
    /// after its last stream ended, and can close soon after a slow stream ended.
    pub(crate) fn idle_check(&mut self, limit: Duration) -> IdleCheck {
        self.idle_check_at(Instant::now(), limit)
    }

    /// [`Streams::idle_check`] as of `now` (the clock is a parameter so that the tests need no
    /// sleeps).
    fn idle_check_at(&mut self, now: Instant, limit: Duration) -> IdleCheck {
        if self.tasks.iter().any(|t| !t.is_finished()) {
            self.open_at_last_check = true;
            return IdleCheck::Until(now + limit);
        }
        if std::mem::take(&mut self.open_at_last_check) {
            return IdleCheck::Until(now + limit);
        }
        let due = self.last_open + limit;
        if due <= now {
            IdleCheck::Close
        } else {
            IdleCheck::Until(due)
        }
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{IdleCheck, KEPT_HANDLES, Streams, pool_is_busy};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    /// Sets a flag when it is dropped (the task holding it ended or was aborted).
    struct Flag(Arc<AtomicBool>);
    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    const LIMIT: Duration = Duration::from_secs(30);

    fn secs(n: f64) -> Duration {
        Duration::from_secs_f64(n)
    }

    /// Lets the other tasks of the (current-thread) test runtime run until `h` has ended.
    async fn ended(h: &JoinHandle<()>) {
        for _ in 0..10_000 {
            if h.is_finished() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the task did not end");
    }

    /// A set of streams whose last stream was opened at `base` (no clock is read after this).
    fn streams_opened_at(base: Instant) -> Streams {
        let mut s = Streams::new();
        s.last_open = base;
        s
    }

    /// A stream that stays open until the returned sender is used.
    fn open_stream(s: &mut Streams) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel::<()>();
        s.spawn(async move {
            let _ = rx.await;
        });
        tx
    }

    /// REQ: DNS-004 (ADR-259) — a connection with no stream is idle `limit` after it was set up.
    #[tokio::test]
    async fn dns_004_a_connection_without_streams_is_idle_after_the_idle_time() {
        let base = Instant::now();
        let mut s = streams_opened_at(base);
        assert_eq!(
            s.idle_check_at(base + secs(29.999), LIMIT),
            IdleCheck::Until(base + LIMIT)
        );
        assert_eq!(s.idle_check_at(base + LIMIT, LIMIT), IdleCheck::Close);
    }

    /// REQ: DNS-004 (ADR-259) — the idle time counts from the last stream opened, and the next
    /// check is due exactly then.
    #[tokio::test]
    async fn dns_004_the_idle_time_counts_from_the_last_stream_opened() {
        let base = Instant::now();
        let mut s = streams_opened_at(base);
        s.spawn(async {});
        s.last_open = base + secs(20.0);
        ended(&s.tasks[0]).await;
        // The timer set at the connection's set-up fires at 30 s: the stream was opened at 20 s
        // and has ended, so the check says "look again at 50 s", not "close".
        assert_eq!(
            s.idle_check_at(base + LIMIT, LIMIT),
            IdleCheck::Until(base + secs(50.0))
        );
        assert_eq!(
            s.idle_check_at(base + secs(49.999), LIMIT),
            IdleCheck::Until(base + secs(50.0))
        );
        assert_eq!(s.idle_check_at(base + secs(50.0), LIMIT), IdleCheck::Close);
    }

    /// REQ: DNS-004 (ADR-259) — opening a stream records the time, on the connection's own task
    /// (the clock is read once, in `spawn`).
    #[tokio::test]
    async fn dns_004_opening_a_stream_records_the_time() {
        let mut s = Streams::new();
        let old = s.last_open;
        // A clock reading after the one made at set-up (the loop ends at the next tick).
        let before = loop {
            let t = Instant::now();
            if t > old {
                break t;
            }
        };
        s.spawn(async {});
        assert!(s.last_open >= before, "the open time was not recorded");
        assert!(s.last_open <= Instant::now());
    }

    /// REQ: DNS-004 (ADR-259) — a stream that is open keeps the connection from being idle, and
    /// the connection is given another idle time from the first check after it ended.
    #[tokio::test]
    async fn dns_004_an_open_stream_keeps_the_connection_and_its_end_starts_the_time_again() {
        let base = Instant::now();
        let mut s = streams_opened_at(base);
        let tx = open_stream(&mut s);
        s.last_open = base;
        tokio::task::yield_now().await;
        // Open, and opened more than a limit ago: not idle, look again a whole limit from now.
        assert_eq!(
            s.idle_check_at(base + secs(45.0), LIMIT),
            IdleCheck::Until(base + secs(75.0))
        );
        let _ = tx.send(());
        ended(&s.tasks[0]).await;
        // It ended since: another whole limit before the connection can be closed.
        assert_eq!(
            s.idle_check_at(base + secs(75.0), LIMIT),
            IdleCheck::Until(base + secs(105.0))
        );
        assert_eq!(s.idle_check_at(base + secs(105.0), LIMIT), IdleCheck::Close);
    }

    /// REQ: DNS-004 (ADR-259) — the upper end of the idle rule: a stream opened just before a
    /// check that ends after it leaves the connection open for about two idle times.
    #[tokio::test]
    async fn dns_004_a_connection_can_stay_open_for_two_idle_times_after_its_last_stream() {
        let base = Instant::now();
        let mut s = streams_opened_at(base);
        let tx = open_stream(&mut s);
        s.last_open = base + secs(29.9);
        tokio::task::yield_now().await;
        // The check at 30 s finds the stream open.
        assert_eq!(
            s.idle_check_at(base + LIMIT, LIMIT),
            IdleCheck::Until(base + secs(60.0))
        );
        // It ends at 30.5 s. The check at 60 s finds nothing open, but one was open at the last
        // check: another idle time.
        let _ = tx.send(());
        ended(&s.tasks[0]).await;
        assert_eq!(
            s.idle_check_at(base + secs(60.0), LIMIT),
            IdleCheck::Until(base + secs(90.0))
        );
        // Closed at 90 s: 59.5 s after the stream ended.
        assert_eq!(s.idle_check_at(base + secs(90.0), LIMIT), IdleCheck::Close);
    }

    /// REQ: DNS-004 (ADR-259) — the lower end: a slow stream that ended before a check does not
    /// keep the connection past that check, when the idle time from its start is up.
    #[tokio::test]
    async fn dns_004_a_connection_closes_at_the_check_after_a_slow_stream_ended() {
        let base = Instant::now();
        let mut s = streams_opened_at(base);
        let tx = open_stream(&mut s);
        s.last_open = base;
        tokio::task::yield_now().await;
        // Opened at 0 s, ended at 25 s, the check at 30 s finds nothing open.
        let _ = tx.send(());
        ended(&s.tasks[0]).await;
        assert_eq!(s.idle_check_at(base + LIMIT, LIMIT), IdleCheck::Close);
    }

    /// REQ: DNS-004 (ADR-259) — the stream tasks end with their connection, every one of them:
    /// a handle of a task that has ended at the front of the list does not stop the others.
    #[tokio::test]
    async fn dns_004_stream_tasks_are_aborted_when_the_connection_is_dropped() {
        let (dropped_a, dropped_b) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let mut s = Streams::new();
        // Front: a task that ends. Behind it: two that stay open until they are aborted.
        let tx = open_stream(&mut s);
        for flag in [Flag(Arc::clone(&dropped_a)), Flag(Arc::clone(&dropped_b))] {
            s.spawn(async move {
                let _flag = flag;
                std::future::pending::<()>().await;
            });
        }
        tokio::task::yield_now().await;
        let _ = tx.send(());
        ended(&s.tasks[0]).await;
        assert_eq!(
            s.tasks.len(),
            3,
            "the ended front handle is still in the list"
        );
        assert!(!s.tasks[1].is_finished() && !s.tasks[2].is_finished());
        assert!(!dropped_a.load(Ordering::SeqCst) && !dropped_b.load(Ordering::SeqCst));
        drop(s);
        for _ in 0..10_000 {
            if dropped_a.load(Ordering::SeqCst) && dropped_b.load(Ordering::SeqCst) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("a stream task was not aborted with its connection");
    }

    /// REQ: DNS-004 (ADR-259) — one stream open at a time: the handle of each ended task is
    /// dropped from the front when the next stream opens.
    #[tokio::test]
    async fn dns_004_ended_stream_tasks_are_dropped_from_the_front() {
        let mut s = Streams::new();
        for _ in 0..200 {
            s.spawn(async {});
            let h = s.tasks.back().expect("just spawned");
            ended(h).await;
            assert!(s.tasks.len() <= 2, "{} handles kept", s.tasks.len());
        }
    }

    /// REQ: DNS-004 (ADR-259) — an open stream at the front of the list does not make the
    /// handles of the ended ones behind it pile up: the pass over the list drops them.
    #[tokio::test]
    async fn dns_004_ended_stream_tasks_behind_an_open_one_are_dropped_in_a_pass() {
        let mut s = Streams::new();
        let _tx = open_stream(&mut s);
        for _ in 0..1_000 {
            s.spawn(async {});
            let h = s.tasks.back().expect("just spawned");
            ended(h).await;
            assert!(
                s.tasks.len() <= KEPT_HANDLES + 1,
                "{} handles kept",
                s.tasks.len()
            );
        }
        assert!(!s.tasks[0].is_finished(), "the front task is still open");
    }

    /// REQ: DNS-004 (ADR-259) — the pending places are busy from half in use.
    #[test]
    fn dns_004_the_pending_places_are_busy_from_half_in_use() {
        // 128 places: places 0..=63 in use is not busy, 64 is.
        assert!(!pool_is_busy(128, 128));
        assert!(!pool_is_busy(128, 65));
        assert!(pool_is_busy(128, 64));
        assert!(pool_is_busy(128, 0));
        // Odd and tiny pools round the threshold up: 1 of 1, 2 of 3, 1 of 2.
        assert!(!pool_is_busy(1, 1));
        assert!(pool_is_busy(1, 0));
        assert!(!pool_is_busy(3, 3));
        assert!(!pool_is_busy(3, 2));
        assert!(pool_is_busy(3, 1));
        assert!(!pool_is_busy(2, 2));
        assert!(pool_is_busy(2, 1));
    }
}
