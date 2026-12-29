//! UPS-001/005/006 against in-process fake upstreams, plus the T1.5 chaos acceptance test.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use wrendns_proto::{NameBuf, ResponseBuilder, parse_query, rcode, rtype, summarize};
use wrendns_upstream::health::{Admission, Breaker};
use wrendns_upstream::{Endpoint, Group, Question, Strategy, Upstream};

#[derive(Clone, Copy)]
enum Fake {
    /// Answers A 192.0.2.<tag>, after `delay`.
    Healthy {
        tag: u8,
        delay: Duration,
    },
    ServFail,
    /// Never answers.
    Blackhole,
    /// Answers over UDP with TC=1 and properly over TCP on the same port.
    Truncating,
    /// Answers A 192.0.2.1 at once, except names whose first label is `slow`, which it
    /// answers after `delay` (a name it has to resolve itself, under a cached-answer EWMA).
    SlowName {
        delay: Duration,
    },
    /// Answers A 192.0.2.<tag> after `base`, and names whose first label is `slow` after
    /// `slow`: a public resolver with its own cached-answer latency.
    Paced {
        tag: u8,
        base: Duration,
        slow: Duration,
    },
    /// Answers over UDP with TC=1; over TCP it reads the query and never answers.
    TruncatingSilentTcp,
}

fn answer(req: &[u8], rc: u16, tag: u8, tc: bool) -> Option<Vec<u8>> {
    let q = parse_query(req).ok()?;
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rc).ok()?;
    if rc == rcode::NOERROR && !tc {
        b.answer_a(300, Ipv4Addr::new(192, 0, 2, tag)).ok()?;
    }
    let len = b.finish(None).ok()?;
    if tc {
        out[2] |= 0x02;
    }
    Some(out[..len].to_vec())
}

/// Starts a fake upstream on 127.0.0.1 and returns its UDP address.
async fn fake(kind: Fake) -> SocketAddr {
    // The truncating fake needs TCP on the same port as UDP: a random UDP port's TCP twin can
    // be taken by something else, so try a few.
    let mut bound = None;
    for _ in 0..50 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        if !matches!(kind, Fake::Truncating | Fake::TruncatingSilentTcp) {
            bound = Some((sock, None));
            break;
        }
        if let Ok(tcp) = TcpListener::bind(addr).await {
            bound = Some((sock, Some(tcp)));
            break;
        }
    }
    let (sock, tcp) = bound.unwrap();
    let sock = Arc::new(sock);
    let addr = sock.local_addr().unwrap();
    if let Some(tcp) = tcp {
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    s.read_exact(&mut len).await.ok()?;
                    let mut req = vec![0; usize::from(u16::from_be_bytes(len))];
                    s.read_exact(&mut req).await.ok()?;
                    if matches!(kind, Fake::TruncatingSilentTcp) {
                        // Keep the connection open, and never answer.
                        std::future::pending::<()>().await;
                    }
                    let resp = answer(&req, rcode::NOERROR, 99, false)?;
                    let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
                    framed.extend(resp);
                    s.write_all(&framed).await.ok()
                });
            }
        });
    }
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            let sock = Arc::clone(&sock);
            tokio::spawn(async move {
                let resp = match kind {
                    Fake::Healthy { tag, delay } => {
                        tokio::time::sleep(delay).await;
                        answer(&req, rcode::NOERROR, tag, false)
                    }
                    Fake::ServFail => answer(&req, rcode::SERVFAIL, 0, false),
                    Fake::Blackhole => None,
                    Fake::Truncating | Fake::TruncatingSilentTcp => {
                        answer(&req, rcode::NOERROR, 0, true)
                    }
                    Fake::SlowName { delay } => {
                        if req.get(12..17) == Some(b"\x04slow".as_slice()) {
                            tokio::time::sleep(delay).await;
                        }
                        answer(&req, rcode::NOERROR, 1, false)
                    }
                    Fake::Paced { tag, base, slow } => {
                        let slow_name = req.get(12..17) == Some(b"\x04slow".as_slice());
                        tokio::time::sleep(if slow_name { slow } else { base }).await;
                        answer(&req, rcode::NOERROR, tag, false)
                    }
                };
                if let Some(r) = resp {
                    let _ = sock.send_to(&r, peer).await;
                }
            });
        }
    });
    addr
}

/// A fake that answers at once with `tag` and stamps the instant just before each reply is sent.
async fn fake_stamped(tag: u8) -> (SocketAddr, Arc<std::sync::Mutex<Option<Instant>>>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let stamp = Arc::new(std::sync::Mutex::new(None));
    let stamp_task = Arc::clone(&stamp);
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Some(r) = answer(&buf[..n], rcode::NOERROR, tag, false) else {
                continue;
            };
            *stamp_task.lock().unwrap() = Some(Instant::now());
            let _ = sock.send_to(&r, peer).await;
        }
    });
    (addr, stamp)
}

fn upstream(id: u16, addr: SocketAddr, weight: u32) -> Arc<Upstream> {
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    Arc::new(Upstream::new(id, format!("u{id}"), ep, Duration::from_millis(400), weight).unwrap())
}

fn question(name: &str) -> Question {
    Question {
        name: NameBuf::from_presentation(name).unwrap(),
        qtype: rtype::A,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        client_subnet: 0,
    }
}

fn answer_tag(bytes: &[u8]) -> u8 {
    // Last byte of the single A record.
    bytes[bytes.len() - 1]
}

const HEALTHY: Fake = Fake::Healthy {
    tag: 1,
    delay: Duration::ZERO,
};

#[tokio::test]
async fn ups_001_udp_exchange_validates_and_tc_falls_back_to_tcp() {
    let up = upstream(1, fake(HEALTHY).await, 1);
    let resp = up
        .exchange(&question("example.com"), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(summarize(&resp).unwrap().answers, 1);

    let tc = upstream(2, fake(Fake::Truncating).await, 1);
    let resp = tc
        .exchange(&question("big.example"), Duration::from_secs(1))
        .await
        .unwrap();
    assert!(!wrendns_proto::header::flags(&resp).tc());
    assert_eq!(answer_tag(&resp), 99, "answer came over TCP");
}

/// A fake that answers immediately with `tag` while `active` is true, and drops packets otherwise.
async fn fake_switchable(tag: u8, active: Arc<AtomicBool>) -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if !active.load(Ordering::Acquire) {
                continue;
            }
            if let Some(r) = answer(&buf[..n], rcode::NOERROR, tag, false) {
                let _ = sock.send_to(&r, peer).await;
            }
        }
    });
    addr
}

/// A fake that holds replies until `open` is set true and `wake` is notified.
async fn fake_gated(tag: u8, open: Arc<AtomicBool>, wake: Arc<Notify>) -> SocketAddr {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req = buf[..n].to_vec();
            let sock = Arc::clone(&sock);
            let open = Arc::clone(&open);
            let wake = Arc::clone(&wake);
            tokio::spawn(async move {
                loop {
                    let notified = wake.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if open.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
                if let Some(r) = answer(&req, rcode::NOERROR, tag, false) {
                    let _ = sock.send_to(&r, peer).await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn ups_005_failover_prefers_first_healthy_member() {
    // REQ: UPS-005 (#209) — ADR-013 intentionally keeps the 20 ms hedge floor on
    // `Strategy::Failover` so a blackholed primary meets the 1.5x p99 tail-latency budget
    // (`ups_006_chaos_one_upstream_blackholed`). Under CI load a >20 ms scheduling pause on `a`
    // would let an ungated `b` win that hedge race; gate `b` until `a` is turned off so healthy
    // preference and failover are both tested deterministically without retries or sleeps.
    let a_up = Arc::new(AtomicBool::new(true));
    let b_open = Arc::new(AtomicBool::new(false));
    let b_wake = Arc::new(Notify::new());
    let a = upstream(1, fake_switchable(1, Arc::clone(&a_up)).await, 1);
    let b = upstream(
        2,
        fake_gated(2, Arc::clone(&b_open), Arc::clone(&b_wake)).await,
        1,
    );
    let g = Group::new("default", vec![a, b], Strategy::Failover);
    for _ in 0..10 {
        let ans = g
            .resolve(question("x.example"), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(ans.upstream_id, 1);
    }

    a_up.store(false, Ordering::Release);
    b_open.store(true, Ordering::Release);
    b_wake.notify_waiters();
    let ans = g
        .resolve(question("x.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ans.upstream_id, 2);
}

#[tokio::test]
async fn ups_005_round_robin_and_weighted_distribute() {
    let a = upstream(1, fake(HEALTHY).await, 3);
    let b = upstream(
        2,
        fake(Fake::Healthy {
            tag: 2,
            delay: Duration::ZERO,
        })
        .await,
        1,
    );
    let rr = Group::new(
        "rr",
        vec![Arc::clone(&a), Arc::clone(&b)],
        Strategy::RoundRobin,
    );
    let mut counts = [0u32; 3];
    for _ in 0..40 {
        counts[usize::from(
            rr.resolve(question("x.example"), Duration::from_secs(2))
                .await
                .unwrap()
                .upstream_id,
        )] += 1;
    }
    assert_eq!((counts[1], counts[2]), (20, 20));

    let w = Group::new("w", vec![a, b], Strategy::Weighted);
    let mut counts = [0u32; 3];
    for _ in 0..40 {
        counts[usize::from(
            w.resolve(question("x.example"), Duration::from_secs(2))
                .await
                .unwrap()
                .upstream_id,
        )] += 1;
    }
    assert_eq!((counts[1], counts[2]), (30, 10), "smooth WRR 3:1");
}

#[tokio::test]
async fn ups_005_fastest_prefers_lower_latency() {
    let slow = upstream(
        1,
        fake(Fake::Healthy {
            tag: 1,
            delay: Duration::from_millis(30),
        })
        .await,
        1,
    );
    let fast = upstream(
        2,
        fake(Fake::Healthy {
            tag: 2,
            delay: Duration::ZERO,
        })
        .await,
        1,
    );
    let g = Group::new("f", vec![slow, fast], Strategy::Fastest);
    let mut fast_wins = 0;
    for _ in 0..50 {
        if g.resolve(question("x.example"), Duration::from_secs(2))
            .await
            .unwrap()
            .upstream_id
            == 2
        {
            fast_wins += 1;
        }
    }
    assert!(
        fast_wins >= 45,
        "fastest picked the fast upstream {fast_wins}/50 times"
    );
}

/// REQ: UPS-005 (`parallel`) — the first good answer wins, and the group does not wait for the
/// slower member.
///
/// The bound is the slow member's own attempt cap (`attempt_timeout`, 1 s), not the 150 ms this
/// test used to check: in Docker Desktop every UDP `bind()` takes about 10 ms and they queue one at
/// a time across the process (`bench/README.md`), so a tight bound measured sibling tests' socket
/// setup, not the race (issue #20). A group that waited for the slow member could not return before
/// that cap; the correct group returns in the time its own two socket setups take. The second check
/// (the gap from the fast reply being sent to the group returning) carries no bind cost at all.
#[tokio::test]
async fn ups_005_parallel_races_and_first_answer_wins() {
    // The slow member's configured timeout (the budget, 5 s) is above its attempt cap (1 s), which
    // is what ends its attempt. Only the group could stop waiting for it sooner.
    let budget = Duration::from_secs(5);
    let slow_addr = fake(Fake::Healthy {
        tag: 1,
        delay: Duration::from_secs(30),
    })
    .await;
    let slow = Arc::new(
        Upstream::new(
            1,
            "u1",
            Endpoint::parse(&format!("udp://{slow_addr}")).unwrap(),
            budget,
            1,
        )
        .unwrap(),
    );
    let (fast_addr, fast_sent) = fake_stamped(2).await;
    let fast = upstream(2, fast_addr, 1);
    let g = Group::new("p", vec![slow, fast], Strategy::Parallel { fanout: 2 });
    let t = Instant::now();
    let ans = g
        .resolve(question("x.example"), budget)
        .await
        .expect("the fast member's answer");
    let returned = Instant::now();
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "waited for the slow member's attempt: {:?}",
        t.elapsed()
    );
    assert_eq!(ans.upstream_id, 2);
    assert_eq!(answer_tag(&ans.bytes), 2, "answered by the fast member");
    // The group must hand the fast answer back as soon as it arrives. The fake stamps the instant
    // it sent the reply, so this gap is the reply's path plus the group's wake-up, with no socket
    // bind in it (binds happen before the query is sent, and the bind cost is what the bound
    // above cannot separate from the race).
    let sent = fast_sent.lock().unwrap().expect("the fast member replied");
    assert!(
        returned.saturating_duration_since(sent) < Duration::from_millis(150),
        "the group held the fast answer for {:?} after it was sent",
        returned.saturating_duration_since(sent)
    );
}

#[tokio::test]
async fn ups_006_servfail_retries_next_member_and_is_kept_as_fallback() {
    let bad = upstream(1, fake(Fake::ServFail).await, 1);
    let good = upstream(2, fake(HEALTHY).await, 1);
    let g = Group::new("g", vec![Arc::clone(&bad), good], Strategy::Failover);
    let ans = g
        .resolve(question("x.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(ans.upstream_id, 2);
    assert_eq!(summarize(&ans.bytes).unwrap().rcode, rcode::NOERROR);

    let only_bad = Group::new("b", vec![bad], Strategy::Failover);
    let ans = only_bad
        .resolve(question("x.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        summarize(&ans.bytes).unwrap().rcode,
        rcode::SERVFAIL,
        "upstream SERVFAIL passed through"
    );
}

#[tokio::test]
async fn ups_006_all_dead_still_attempts_and_reports() {
    let dead = upstream(1, fake(Fake::Blackhole).await, 1);
    let g = Group::new("d", vec![dead], Strategy::Failover);
    let err = g
        .resolve(question("x.example"), Duration::from_millis(600))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("attempt") || err.to_string().contains("budget"),
        "{err}"
    );
}

/// An upstream with the default `timeout_ms` (400 ms).
fn upstream_default(id: u16, addr: SocketAddr) -> Arc<Upstream> {
    upstream(id, addr, 1)
}

/// Brings each member's EWMA down to the fast, cached answers most queries get.
async fn warm(g: &Group) {
    for m in g.members() {
        let one = Group::new("warm", vec![Arc::clone(m)], Strategy::Failover);
        for i in 0..30 {
            one.resolve(question(&format!("w{i}.example")), Duration::from_secs(2))
                .await
                .unwrap();
        }
        assert!(
            m.attempt_timeout() < Duration::from_millis(600),
            "{:?}",
            m.attempt_timeout()
        );
    }
}

/// REQ: UPS-006 (ADR-165, issue #35) — a group of one: a name the upstream needs 600 ms for
/// is answered, not cut off at the adaptive 3 × EWMA + 50 ms (or the default 400 ms `timeout_ms`)
/// and turned into SERVFAIL.
#[tokio::test]
async fn ups_006_single_member_waits_for_a_slow_answer() {
    let up = upstream_default(
        1,
        fake(Fake::SlowName {
            delay: Duration::from_millis(600),
        })
        .await,
    );
    let g = Group::new("one", vec![up], Strategy::Failover);
    // The adaptive timeout is now below the slow answer (`warm` checks).
    warm(&g).await;
    let a = g
        .resolve(question("slow.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(summarize(&a.bytes).unwrap().rcode, rcode::NOERROR);
    assert_eq!(answer_tag(&a.bytes), 1);
    assert_eq!(a.attempts, 1, "answered by its one attempt, not a retry");
    // The query's budget still bounds it.
    let t = Instant::now();
    let err = g
        .resolve(question("slow.example"), Duration::from_millis(150))
        .await
        .unwrap_err();
    // The slow answer arrives at 600 ms. A group that honoured the budget returns near 150 ms
    // (more when socket binds queue behind sibling tests); one that ignored it returns at 600 ms.
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{err}: {:?}",
        t.elapsed()
    );
}

/// REQ: UPS-006 (ADR-165) — with several members, the earlier ones keep the adaptive timeout
/// (hedging moves on from them) and the last healthy one waits for the slow answer.
#[tokio::test]
async fn ups_006_last_healthy_member_waits_for_a_slow_answer() {
    let slow = Fake::SlowName {
        delay: Duration::from_millis(600),
    };
    let a = upstream_default(1, fake(slow).await);
    let b = upstream_default(2, fake(slow).await);
    let g = Group::new("two", vec![a, b], Strategy::Failover);
    warm(&g).await;
    let ans = g
        .resolve(question("slow.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(summarize(&ans.bytes).unwrap().rcode, rcode::NOERROR);
    assert_eq!(
        ans.upstream_id, 2,
        "the first member was cut off at its adaptive timeout"
    );
}

/// REQ: UPS-005, UPS-006 (ADR-165, ADR-1145; upstream issue 75) — `parallel` starts its members
/// together, so none has anyone to hand over to: the faster one isn't cut off at its adaptive
/// timeout on a name it has to resolve itself (its answer would be thrown away, the client would
/// wait for the slower member, and a timeout would be counted against an upstream that was only
/// resolving).
#[tokio::test]
async fn ups_005_parallel_members_each_wait_for_a_slow_answer() {
    let _one = SERIAL.lock().await;
    // Like two public resolvers: the faster answers cached names at once and a cold one in
    // 300 ms; the other answers 20 ms later and the cold name in 700 ms.
    let fast = upstream_default(
        1,
        fake(Fake::Paced {
            tag: 1,
            base: Duration::ZERO,
            slow: Duration::from_millis(300),
        })
        .await,
    );
    let slower = upstream_default(
        2,
        fake(Fake::Paced {
            tag: 2,
            base: Duration::from_millis(20),
            slow: Duration::from_millis(700),
        })
        .await,
    );
    let g = Group::new(
        "p",
        vec![Arc::clone(&fast), Arc::clone(&slower)],
        Strategy::Parallel { fanout: 2 },
    );
    warm(&g).await;
    assert!(
        fast.attempt_timeout() < Duration::from_millis(300),
        "the adaptive timeout is below the cold answer: {:?}",
        fast.attempt_timeout()
    );
    let before = timeouts_of(&fast);
    let t = Instant::now();
    let ans = g
        .resolve(question("slow.example"), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        ans.upstream_id, 1,
        "the faster member's answer was used, not cut off at its adaptive timeout"
    );
    assert_eq!(answer_tag(&ans.bytes), 1);
    assert!(
        t.elapsed() < Duration::from_millis(600),
        "did not wait for the slower member: {:?}",
        t.elapsed()
    );
    assert_eq!(timeouts_of(&fast), before, "no timeout counted against it");
}

/// How many of an upstream's attempts timed out.
fn timeouts_of(u: &Upstream) -> u64 {
    use wrendns_upstream::health::Outcome;
    let s = u.health.snapshot();
    Outcome::FAILURES
        .iter()
        .zip(s.failures_by_kind)
        .find(|(k, _)| **k == Outcome::Timeout)
        .map_or(0, |(_, n)| n)
}

/// Waits until `ok` holds, for at most `secs`.
async fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < until, "not met in time: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// REQ: UPS-006 (ADR-165, ADR-1145; upstream 768326fc7) — a query that ends at its deadline with
/// only a SERVFAIL in hand lets the silent member's patient attempt finish in the background: its
/// timeout is recorded, so three such queries bench it. The client still gets the SERVFAIL at the
/// deadline.
#[tokio::test]
async fn ups_006_silent_member_behind_a_servfail_is_benched() {
    let _one = SERIAL.lock().await;
    let silent = upstream(1, fake(Fake::Blackhole).await, 1);
    let servfail = upstream(2, fake(Fake::ServFail).await, 1);
    let g = Group::new(
        "p",
        vec![Arc::clone(&silent), Arc::clone(&servfail)],
        Strategy::Parallel { fanout: 2 },
    );
    let budget = Duration::from_millis(400);
    for i in 0..3 {
        let t = Instant::now();
        let ans = g
            .resolve(question(&format!("q{i}.example")), budget)
            .await
            .unwrap();
        let took = t.elapsed();
        assert_eq!(summarize(&ans.bytes).unwrap().rcode, rcode::SERVFAIL);
        assert!(
            took < budget + Duration::from_millis(500), // slack for a loaded host
            "answered at the deadline: {took:?}"
        );
        wait_until("the silent member's attempt is recorded", 2, || {
            silent.health.snapshot().requests == i + 1
        })
        .await;
    }
    assert_eq!(timeouts_of(&silent), 3);
    assert_eq!(silent.health.snapshot().breaker, Breaker::Open);
    assert_eq!(servfail.health.snapshot().breaker, Breaker::Closed);
}

/// REQ: UPS-006 (ADR-165, ADR-1145) — a dead sole upstream: each query waits for it up to the
/// budget and ends at its deadline, and the attempt's timeout is still recorded, so three queries
/// bench it.
#[tokio::test]
async fn ups_006_dead_sole_upstream_is_benched() {
    let _one = SERIAL.lock().await;
    let dead = upstream(1, fake(Fake::Blackhole).await, 1);
    let g = Group::new("one", vec![Arc::clone(&dead)], Strategy::Failover);
    let budget = Duration::from_millis(400);
    for i in 0..3 {
        let t = Instant::now();
        let err = g
            .resolve(question(&format!("q{i}.example")), budget)
            .await
            .unwrap_err();
        let took = t.elapsed();
        assert!(
            took < budget + Duration::from_millis(500), // slack for a loaded host
            "{err}: answered at the deadline: {took:?}"
        );
        wait_until("the dead member's attempt is recorded", 2, || {
            dead.health.snapshot().requests == i + 1
        })
        .await;
    }
    assert_eq!(timeouts_of(&dead), 3);
    assert_eq!(dead.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-006 (ADR-165, ADR-1145) — the client gets its answer at the query's deadline and
/// doesn't wait for an attempt that runs past it: this one retries a truncated answer over TCP
/// with `timeout_ms` (400 ms) of its own, after a 200 ms budget. The attempt still finishes in
/// the background, within its own timeout, and its outcome is recorded.
#[tokio::test]
async fn ups_006_query_ends_at_its_deadline_while_its_attempt_finishes() {
    let _one = SERIAL.lock().await;
    let up = upstream(1, fake(Fake::TruncatingSilentTcp).await, 1);
    let g = Group::new("one", vec![Arc::clone(&up)], Strategy::Failover);
    let t = Instant::now();
    let err = g
        .resolve(question("big.example"), Duration::from_millis(200))
        .await
        .unwrap_err();
    let took = t.elapsed();
    // The deadline is 200 ms; upstream allows 100 ms over, this host's container needs 250.
    assert!(
        took >= Duration::from_millis(200) && took < Duration::from_millis(450),
        "{err}: answered at the deadline: {took:?}"
    );
    assert_eq!(
        up.health.snapshot().requests,
        0,
        "the attempt was still running when the client got its answer"
    );
    wait_until("the attempt's outcome is recorded", 3, || {
        up.health.snapshot().requests == 1
    })
    .await;
    let ended = t.elapsed();
    assert!(
        ended > Duration::from_millis(350) && ended < Duration::from_secs(1),
        "it ended at its own timeout: {ended:?}"
    );
    assert_eq!(timeouts_of(&up), 1);
}

/// REQ: UPS-006 (ADR-1145) — a burst of cache misses through two silent members: every attempt
/// the burst started (at most one per member per query) ends within its own timeout and records
/// its outcome, and the runtime is back to the tasks it had before: nothing is left running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ups_006_burst_of_misses_leaves_no_attempt_behind() {
    const N: u64 = 32;
    let _one = SERIAL.lock().await;
    let first = upstream(1, fake(Fake::Blackhole).await, 1);
    let second = upstream(2, fake(Fake::Blackhole).await, 1);
    let group = Arc::new(Group::new(
        "p",
        vec![Arc::clone(&first), Arc::clone(&second)],
        Strategy::Parallel { fanout: 2 },
    ));
    let budget = Duration::from_millis(300);
    let recorded = || first.health.snapshot().requests + second.health.snapshot().requests;
    let alive = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let tasks_before = alive();
    let start = Instant::now();
    let burst: Vec<_> = (0..N)
        .map(|i| {
            let group = Arc::clone(&group);
            tokio::spawn(async move {
                let t = Instant::now();
                let r = group
                    .resolve(question(&format!("b{i}.example")), budget)
                    .await;
                (r, t.elapsed())
            })
        })
        .collect();
    let mut launched = 0;
    let mut slowest = Duration::ZERO;
    for query in burst {
        let (result, took) = query.await.unwrap();
        slowest = slowest.max(took);
        launched += match result {
            Ok(ans) => u64::from(ans.attempts),
            Err(
                wrendns_upstream::ResolveError::Budget { attempts }
                | wrendns_upstream::ResolveError::AllFailed { attempts, .. },
            ) => u64::from(attempts),
            Err(other) => panic!("{other}"),
        };
    }
    // Every query answered at its deadline (upstream allows 300 ms over for the whole burst; 600 ms
    // here, per query, because a UDP bind costs about 10 ms on this host, in a debug build).
    assert!(
        slowest < budget + Duration::from_secs(1),
        "every query answered at its deadline: slowest {slowest:?}"
    );
    assert!(
        launched <= 2 * N,
        "at most one attempt per member per query: {launched}"
    );
    wait_until("every attempt has recorded its outcome", 3, || {
        recorded() == launched
    })
    .await;
    assert!(
        start.elapsed() < budget + Duration::from_secs(2),
        "within the attempts' own timeouts: {:?}",
        start.elapsed()
    );
    wait_until("no task is left running", 3, || alive() <= tasks_before).await;
}

/// REQ: UPS-006 (ADR-1145) — a `resolve` future dropped mid-flight (the DNSSEC validator wraps it in
/// timeouts of its own) still lets its attempts record their outcome: three cancelled queries bench
/// a dead sole upstream.
#[tokio::test]
async fn ups_006_a_cancelled_query_still_records_its_outcome() {
    let _one = SERIAL.lock().await;
    let dead = upstream(1, fake(Fake::Blackhole).await, 1);
    let g = Group::new("one", vec![Arc::clone(&dead)], Strategy::Failover);
    for i in 0..3 {
        let r = tokio::time::timeout(
            Duration::from_millis(100),
            g.resolve(question(&format!("c{i}.example")), Duration::from_secs(2)),
        )
        .await;
        assert!(r.is_err(), "cancelled by the caller's timeout");
        wait_until("the cancelled attempt is recorded", 3, || {
            dead.health.snapshot().requests == i + 1
        })
        .await;
    }
    assert_eq!(timeouts_of(&dead), 3);
    assert_eq!(dead.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-006 (ADR-1145) — a half-open probe whose query is cancelled records its outcome and
/// clears the probe flag: the next backoff ends with another probe, not with a breaker stuck
/// waiting for one that is gone.
#[tokio::test]
async fn ups_006_a_cancelled_probe_is_not_left_in_flight() {
    let _one = SERIAL.lock().await;
    let dead = upstream(1, fake(Fake::Blackhole).await, 1);
    bench(&dead, Duration::from_secs(11));
    let g = Group::new("one", vec![Arc::clone(&dead)], Strategy::Failover);
    let r = tokio::time::timeout(
        Duration::from_millis(100),
        g.resolve(question("probe.example"), Duration::from_secs(2)),
    )
    .await;
    assert!(r.is_err(), "cancelled by the caller's timeout");
    wait_until("the cancelled probe is recorded", 3, || {
        dead.health.snapshot().requests == 4
    })
    .await;
    assert_eq!(dead.health.snapshot().breaker, Breaker::Open);
    // The failed probe doubled the backoff to 20 s; after it, a new probe is admitted.
    assert_eq!(
        dead.health.admit(Instant::now() + Duration::from_secs(25)),
        Admission::Probe
    );
}

fn p99(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[(v.len() * 99 / 100).min(v.len() - 1)]
}

async fn run_load(g: &Group, n: usize) -> (Vec<Duration>, usize) {
    let mut lat = Vec::with_capacity(n);
    let mut failures = 0;
    for i in 0..n {
        let t = Instant::now();
        match g
            .resolve(question(&format!("q{i}.example")), Duration::from_secs(2))
            .await
        {
            Ok(a) if summarize(&a.bytes).is_ok_and(|s| s.rcode == rcode::NOERROR) => {}
            _ => failures += 1,
        }
        lat.push(t.elapsed());
    }
    (lat, failures)
}

/// T1.5 AC: one upstream at 100% loss → no client-visible failures; p99 within 1.5× of the
/// healthy baseline. (In-process stand-in for the toxiproxy chaos test, which needs Docker.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ups_006_chaos_one_upstream_blackholed() {
    const N: usize = 1000;
    let healthy_addr = fake(HEALTHY).await;
    let baseline = Group::new(
        "base",
        vec![upstream(1, healthy_addr, 1)],
        Strategy::Fastest,
    );
    let (base_lat, base_fail) = run_load(&baseline, N).await;
    assert_eq!(base_fail, 0);
    let base_p99 = p99(base_lat);

    for strategy in [
        Strategy::Fastest,
        Strategy::Failover,
        Strategy::RoundRobin,
        Strategy::Parallel { fanout: 2 },
    ] {
        // Latency on shared CI runners is noisy: a strategy passes if one of three measurements
        // (each against a fresh baseline) is within bounds. Failures must be zero every time.
        let mut results = Vec::new();
        for attempt in 0..3 {
            let base_p99 = if attempt == 0 {
                base_p99
            } else {
                p99(run_load(&baseline, N).await.0)
            };
            let dead = upstream(10, fake(Fake::Blackhole).await, 1);
            let live = upstream(11, healthy_addr, 1);
            let g = Group::new("chaos", vec![dead, live], strategy);
            let (lat, failures) = run_load(&g, N).await;
            let chaos_p99 = p99(lat);
            println!(
                "{strategy:?} #{attempt}: baseline p99 {base_p99:?}, chaos p99 {chaos_p99:?}, failures {failures}"
            );
            assert_eq!(failures, 0, "{strategy:?}: client-visible failures");
            // 1.5× plus 1 ms absolute slack for scheduler noise.
            let limit = base_p99.mul_f64(1.5) + Duration::from_millis(1);
            if chaos_p99 <= limit {
                results.clear();
                break;
            }
            results.push(format!("p99 {chaos_p99:?} > {limit:?}"));
        }
        assert!(results.is_empty(), "{strategy:?}: {results:?}");
    }
}

/// REQ: UPS-006, OBS-011 — what went wrong is counted by kind, not only as "failure".
#[tokio::test]
async fn ups_006_failure_kinds_are_counted() {
    use wrendns_upstream::health::Outcome;
    let kind = |u: &Upstream, k: Outcome| {
        let s = u.health.snapshot();
        Outcome::FAILURES
            .iter()
            .zip(s.failures_by_kind)
            .find(|(x, _)| **x == k)
            .map_or(0, |(_, n)| n)
    };
    let bad = upstream(1, fake(Fake::ServFail).await, 1);
    let _ = bad
        .exchange(&question("x.example"), Duration::from_millis(400))
        .await;
    let dead = upstream(2, fake(Fake::Blackhole).await, 1);
    let _ = dead
        .exchange(&question("x.example"), Duration::from_millis(100))
        .await;
    assert_eq!(
        (kind(&bad, Outcome::ServFail), kind(&bad, Outcome::Timeout)),
        (1, 0)
    );
    assert_eq!(
        (
            kind(&dead, Outcome::Timeout),
            kind(&dead, Outcome::ServFail)
        ),
        (1, 0)
    );
    assert_eq!(dead.health.snapshot().failures, 1);
}

/// REQ: UPS-006 (upstream b9a3e793d) — members with a `timeout_ms` under the hedge delay's 20 ms
/// floor answer the first lookup through them (no latency measured yet), in groups of one and two
/// and with each kind of first launch.
#[tokio::test]
async fn ups_006_short_timeout_member_answers_a_first_miss() {
    let addr = fake(HEALTHY).await;
    let short = |id: u16| {
        let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
        Arc::new(Upstream::new(id, format!("u{id}"), ep, Duration::from_millis(10), 1).unwrap())
    };
    for strategy in [
        Strategy::Failover,
        Strategy::Fastest,
        Strategy::Parallel { fanout: 2 },
    ] {
        for n in [1, 2] {
            let g = Group::new("short", (1..=n).map(short).collect(), strategy);
            let ans = g
                .resolve(question("x.example"), Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(
                summarize(&ans.bytes).unwrap().rcode,
                rcode::NOERROR,
                "{strategy:?}, {n} members"
            );
        }
    }
}

/// REQ: UPS-006 — a healthy upstream that answers SERVFAIL (a broken domain a browser keeps
/// retrying) stays in service, with its real latency; a dead one is benched after three.
#[tokio::test]
async fn ups_006_servfail_is_an_answer_not_a_dead_upstream() {
    let timeout = Duration::from_millis(500);
    let healthy = upstream(1, fake(Fake::ServFail).await, 1);
    for _ in 0..5 {
        let _ = healthy.exchange(&question("broken.example"), timeout).await;
    }
    let s = healthy.health.snapshot();
    assert_eq!((s.failures, s.breaker), (5, Breaker::Closed));
    assert_eq!(healthy.health.consecutive_failures(), 0);
    assert!(
        healthy.health.ewma().unwrap() < timeout / 2,
        "SERVFAIL is recorded at its real latency, not the timeout: {:?}",
        healthy.health.ewma()
    );
    let dead = upstream(2, fake(Fake::Blackhole).await, 1);
    for _ in 0..3 {
        let _ = dead
            .exchange(&question("x.example"), Duration::from_millis(50))
            .await;
    }
    assert_eq!(dead.health.snapshot().breaker, Breaker::Open);
}

/// The tests of T56.6 that time an upstream's outcome run one at a time: they are timing-bound and
/// the older ones in this file are too, and a dozen of them at once on a loaded host starve each
/// other.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Opens `up`'s breaker with three timeouts recorded `ago`: its 10 s backoff runs out 10 s
/// after that.
fn bench(up: &Upstream, ago: Duration) {
    let then = Instant::now().checked_sub(ago).unwrap();
    for _ in 0..3 {
        // Timeouts, as in an outage: the adaptive timeout stays at the upstream's own.
        up.health.record(false, Duration::from_millis(400), then);
    }
    assert_eq!(up.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-006 (ADR-1145; upstream issue 116) — an upstream benched during an outage, on a node
/// whose clients send it no queries, is closed again by the first active check after its backoff:
/// the check is the half-open probe.
#[tokio::test]
async fn ups_006_active_check_closes_a_recovered_idle_upstream() {
    let _one = SERIAL.lock().await;
    let up = upstream(
        1,
        fake(Fake::Healthy {
            tag: 1,
            delay: Duration::ZERO,
        })
        .await,
        1,
    );
    bench(&up, Duration::from_secs(11));
    up.health_check().await;
    assert_eq!(up.health.snapshot().breaker, Breaker::Closed);
    assert_eq!(up.health.admit(Instant::now()), Admission::Yes);
}

/// REQ: UPS-006 (ADR-1145) — before its backoff runs out, a benched upstream stays benched
/// whatever the check sees, as with a query's last-resort attempt.
#[tokio::test]
async fn ups_006_active_check_waits_for_the_backoff() {
    let _one = SERIAL.lock().await;
    let up = upstream(
        1,
        fake(Fake::Healthy {
            tag: 1,
            delay: Duration::ZERO,
        })
        .await,
        1,
    );
    bench(&up, Duration::ZERO);
    up.health_check().await;
    assert_eq!(up.health.snapshot().breaker, Breaker::Open);
}

/// REQ: UPS-006 (ADR-1145) — a check that fails as the probe opens the breaker again with the
/// backoff doubled, as a query's failed probe does.
#[tokio::test]
async fn ups_006_failed_active_check_doubles_the_backoff() {
    let _one = SERIAL.lock().await;
    let up = upstream(1, fake(Fake::Blackhole).await, 1);
    bench(&up, Duration::from_secs(11));
    up.health_check().await;
    assert_eq!(up.health.snapshot().breaker, Breaker::Open);
    let now = Instant::now();
    assert_eq!(
        up.health.admit(now + Duration::from_secs(15)),
        Admission::No,
        "backoff now 20 s"
    );
    assert_eq!(
        up.health.admit(now + Duration::from_secs(21)),
        Admission::Probe
    );
}

/// REQ: DNS-015 (T9.9) — `ecs = "client"`: the query carries the client's /24, and a
/// question without a subnet (a private client) carries none.
#[tokio::test]
async fn dns_015_ecs_client_reaches_the_upstream() {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let q = parse_query(&buf[..n]).unwrap();
            let _ = tx.send(q.edns.and_then(|e| e.client_subnet()).map(<[u8]>::to_vec));
            if let Some(r) = answer(&buf[..n], rcode::NOERROR, 1, false) {
                let _ = s.send_to(&r, from).await;
            }
        }
    });
    let ep = Endpoint::parse(&format!("udp://{addr}")).unwrap();
    let opts = wrendns_upstream::UpstreamOptions {
        ecs_client: true,
        ..wrendns_upstream::UpstreamOptions::default()
    };
    let up = Upstream::build(
        1,
        "ecs",
        ep,
        &opts,
        &wrendns_upstream::TlsOptions::default(),
    )
    .unwrap();
    let mut q = question("cdn.example");
    q.client_subnet = wrendns_upstream::client_subnet("198.51.100.77".parse().unwrap());
    up.exchange(&q, Duration::from_secs(2)).await.unwrap();
    // family 1, source /24, scope 0, three address bytes.
    assert_eq!(
        rx.recv().await.unwrap().unwrap(),
        vec![0, 1, 24, 0, 198, 51, 100]
    );
    let q = question("cdn.example");
    up.exchange(&q, Duration::from_secs(2)).await.unwrap();
    assert_eq!(rx.recv().await.unwrap(), None);
}

/// REQ: OBS-007 (T9.19) — the exchange observer sees the query exactly as sent, the answer,
/// the upstream's address, and its protocol.
#[tokio::test]
async fn obs_007_exchange_observer() {
    use std::sync::Mutex;
    type Seen = Vec<(
        Vec<u8>,
        Option<Vec<u8>>,
        Option<SocketAddr>,
        wrendns_upstream::Protocol,
    )>;
    static SEEN: Mutex<Seen> = Mutex::new(Vec::new());
    wrendns_upstream::set_exchange_observer(Box::new(|e| {
        SEEN.lock().unwrap().push((
            e.query.to_vec(),
            e.response.map(<[u8]>::to_vec),
            e.addr,
            e.protocol,
        ));
    }));
    let addr = fake(Fake::Healthy {
        tag: 7,
        delay: Duration::ZERO,
    })
    .await;
    let up = upstream(1, addr, 1);
    let resp = up
        .exchange(&question("seen.example"), Duration::from_secs(2))
        .await
        .unwrap();
    let seen = SEEN.lock().unwrap();
    let (q, r, a, p) = seen.iter().find(|x| x.2 == Some(addr)).expect("observed");
    assert_eq!(&q[..2], &resp[..2], "the query as sent (same ID)");
    assert_eq!(r.as_deref(), Some(resp.as_slice()));
    assert_eq!((*a, *p), (Some(addr), wrendns_upstream::Protocol::Udp));
}
