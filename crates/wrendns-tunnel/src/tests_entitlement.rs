// SPDX-License-Identifier: AGPL-3.0-or-later

//! REQ: CLD-912 (spec/14 §6.9, ADR-1249) — the request for the tenant's entitlements and the sets
//! that come back, against the fake broker.

use std::sync::atomic::Ordering;
use std::time::Duration;

use prost::Message as _;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::Instant;

use crate::conn::IdentityEvent;
use crate::entitlement::{
    ENTITLEMENT_V1, EntitlementBudget, EntitlementObject, EntitlementRequest, EntitlementSet,
    KEPT_STATEMENTS, Lead, MAX_SET_FRAME, TimestampObject, lead,
};
use crate::fake_broker::fixture::{Fixture, Opts};
use crate::fake_broker::server::{BrokerConn, Control};
use crate::proto::{Body, BrokerHello, CloudCertRenew, TunnelFrame, frame};
use crate::requests::UpQueue;
use crate::status::State;
use crate::tests_support::*;

const ID: [u8; 16] = [7; 16];

fn request(id: u8) -> TunnelFrame {
    frame(Body::EntitlementRequest(EntitlementRequest {
        request_id: vec![id; 16],
    }))
}

fn set(status: &str) -> EntitlementSet {
    EntitlementSet {
        status: status.to_owned(),
        ..EntitlementSet::default()
    }
}

fn set_frame(set: EntitlementSet) -> TunnelFrame {
    frame(Body::EntitlementSet(set))
}

fn features(with_entitlement: bool) -> Vec<String> {
    let mut f = vec![crate::proto::IDENTITY_V1.to_owned()];
    if with_entitlement {
        f.push(ENTITLEMENT_V1.to_owned());
    }
    f
}

struct Rig {
    f: Fixture,
    events: UnboundedReceiver<IdentityEvent>,
    // Held so that the connection stays open.
    #[allow(dead_code)]
    conn: BrokerConn,
    ctl: Control,
}

/// A hello of a broker that lists the group or not.
fn hello(listed: bool) -> BrokerHello {
    BrokerHello {
        features: features(listed),
        ..broker_hello()
    }
}

async fn greet(f: &mut Fixture, h: BrokerHello) -> (BrokerConn, Control) {
    let mut c = f.broker.accept().await;
    let mut ctl = c.open_control().await;
    next_hello(&mut ctl).await;
    ctl.send(&frame(Body::BrokerHello(h))).await;
    (c, ctl)
}

/// A tunnel past its hellos; `node` and `listed` say which side lists the group.
async fn rig(node: bool, listed: bool) -> Rig {
    let mut f = Fixture::with(Opts {
        features: features(node),
        ..Opts::default()
    })
    .await;
    let events = f.tunnel.identity_events();
    let (c, mut ctl) = greet(&mut f, hello(listed)).await;
    let hb = next_heartbeat(&mut ctl).await;
    ctl.send(&ack(hb.seq, "")).await;
    Rig {
        f,
        events,
        conn: c,
        ctl,
    }
}

fn ignored(f: &Fixture) -> u64 {
    f.tunnel
        .status
        .metrics
        .frames_ignored
        .load(Ordering::Relaxed)
}

impl Rig {
    async fn next_event(&mut self) -> IdentityEvent {
        tokio::time::timeout(WAIT, self.events.recv())
            .await
            .expect("an event")
            .expect("the channel")
    }

    /// The unasked set that the next event announces.
    async fn unasked(&mut self) -> EntitlementSet {
        let e = self.next_event().await;
        assert!(matches!(e, IdentityEvent::EntitlementUnasked), "{e:?}");
        self.f.tunnel.take_unasked_entitlements().expect("a set")
    }

    fn ask(&self, id: u8) {
        self.f.tunnel.send_identity(request(id)).expect("queued");
    }

    async fn request_arrives(&mut self) {
        while self.ctl.entitlement_requests == 0 {
            next(&mut self.ctl).await;
        }
    }

    /// No request arrives for a while; other frames pass.
    async fn no_request(&mut self) {
        no_request(&mut self.ctl).await;
    }

    async fn ignored_reaches(&self, n: u64) {
        until("ignored frames", || ignored(&self.f) >= n).await;
    }

    /// The next tunnel, with both sides listing the group.
    async fn redial(&mut self) {
        self.f.tunnel.retry_now();
        let (c, ctl) = greet(&mut self.f, hello(true)).await;
        self.conn = c;
        self.ctl = ctl;
    }
}

async fn no_request(ctl: &mut Control) {
    let end = Instant::now() + Duration::from_millis(600);
    while let Ok(Some(f)) = ctl
        .recv_within(end.saturating_duration_since(Instant::now()))
        .await
    {
        assert!(
            !matches!(f.body, Some(Body::EntitlementRequest(_))),
            "{f:?}"
        );
    }
}

// REQ: CLD-912 — the request goes up with its `request_id` alone, the broker counts it, and the set
// that answers it arrives as an answer, once; a pushed set arrives as unasked.
#[tokio::test]
async fn cld_912_a_request_is_answered_and_a_pushed_set_is_unasked() {
    let mut r = rig(true, true).await;
    r.ask(7);
    let mut answer = set("ok");
    answer.statements = vec![EntitlementObject::default(); 33];
    answer.timestamp = Some(TimestampObject::default());
    let id = r
        .ctl
        .answer_entitlements(answer.clone())
        .await
        .expect("request");
    assert_eq!(id, ID);
    assert_eq!(r.ctl.entitlement_requests, 1);
    // The bounds of the objects are not judged here: empty ones and a 33rd pass on as they are.
    answer.request_id = ID.to_vec();
    assert!(matches!(r.next_event().await, IdentityEvent::EntitlementAnswer(s) if s == answer));

    let mut pushed = set("ok");
    pushed.statements = vec![EntitlementObject {
        envelope: vec![1; 2_000],
        signature: vec![2; 7],
        ..EntitlementObject::default()
    }];
    r.ctl.push_entitlements(pushed.clone()).await;
    assert_eq!(r.unasked().await, pushed);

    // The same answer again matches no request any more: ignored and counted.
    let before = ignored(&r.f);
    r.ctl.send(&set_frame(answer)).await;
    r.ignored_reaches(before + 1).await;
    assert!(r.events.try_recv().is_err());
}

// REQ: CLD-912 — what Appendix A says is ignored with a status does not reach the owner; an unknown
// status does.
#[tokio::test]
async fn cld_912_what_stands_beside_another_status_is_left_out() {
    let mut r = rig(true, true).await;
    for (status, wait) in [("rate_limited", 60), ("store_unavailable", 60), ("odd", 0)] {
        let mut s = set(status);
        s.retry_after_s = 60;
        s.statements = vec![EntitlementObject::default()];
        s.timestamp = Some(TimestampObject::default());
        r.ctl.push_entitlements(s).await;
        let mut want = set(status);
        want.retry_after_s = wait;
        assert_eq!(r.unasked().await, want, "{status}");
    }
}

// REQ: CLD-912 — no request goes to a broker without the group, none from a node without it, and a
// set of such a tunnel is ignored and counted.
#[tokio::test]
async fn cld_912_without_the_group_nothing_is_asked_and_a_set_is_ignored() {
    for (node, listed) in [(true, false), (false, true)] {
        let mut r = rig(node, listed).await;
        r.ask(7);
        r.no_request().await;
        let before = ignored(&r.f);
        r.ctl.push_entitlements(set("ok")).await;
        r.ignored_reaches(before + 1).await;
        assert!(r.events.try_recv().is_err(), "{node} {listed}");
        assert_eq!(state(&r.f), State::Up);
    }
}

// REQ: CLD-912 (§4.1) — on a renew-only tunnel a set is ignored and counted and no request goes.
#[tokio::test]
async fn cld_912_a_set_on_a_renew_only_tunnel_is_ignored() {
    let mut f = Fixture::with(Opts {
        features: features(true),
        initial_renew_only: Some(CloudCertRenew {
            request_id: vec![9; 16],
            ..CloudCertRenew::default()
        }),
        ..Opts::default()
    })
    .await;
    let mut events = f.tunnel.identity_events();
    let h = BrokerHello {
        renew_only: true,
        ..hello(true)
    };
    let (_c, mut ctl) = greet(&mut f, h).await;
    f.tunnel.send_identity(request(7)).expect("queued");
    ctl.push_entitlements(set("ok")).await;
    until("the ignored set", || ignored(&f) >= 1).await;
    no_request(&mut ctl).await;
    assert_eq!(ctl.entitlement_requests, 0);
    while let Ok(e) = events.try_recv() {
        assert!(!matches!(
            e,
            IdentityEvent::EntitlementAnswer(_) | IdentityEvent::EntitlementUnasked
        ));
    }
}

/// Each way in which a set's frame closes the tunnel, answering the request `ID`.
fn malformed_answers() -> Vec<(&'static str, Vec<u8>)> {
    let answer = |f: fn(&mut EntitlementSet)| {
        let mut s = set("ok");
        s.request_id = ID.to_vec();
        f(&mut s);
        crate::frame::encode(&set_frame(s))
    };
    let raw = |payload: &[u8]| {
        let len = u32::try_from(payload.len()).expect("len");
        [&len.to_be_bytes()[..], payload].concat()
    };
    vec![
        ("request_id", answer(|s| s.request_id = vec![7; 15])),
        ("status", answer(|s| s.status = "Not a code".into())),
        ("retry_after_s", answer(|s| s.retry_after_s = 86_401)),
        ("decode", raw(&[0x8a, 0x05, 0x02, 0x22, 0x64])),
        (
            "over 256 KiB",
            answer(|s| {
                s.statements = vec![EntitlementObject {
                    payload: vec![0; MAX_SET_FRAME],
                    ..EntitlementObject::default()
                }];
            }),
        ),
    ]
}

// REQ: CLD-912 (Appendix A, §6.9) — a malformed set closes the tunnel with `protocol_error`, and
// the request that it answered is not sent again on the next one.
#[tokio::test]
async fn cld_912_a_malformed_answer_closes_and_the_request_is_not_sent_again() {
    for (what, bytes) in malformed_answers() {
        let mut r = rig(true, true).await;
        r.ask(7);
        r.request_arrives().await;
        r.ctl.send_raw(bytes).await;
        let reason = loop {
            if let Some(Body::Close(c)) = r.ctl.recv().await.expect("a Close").body {
                break c.reason;
            }
        };
        assert_eq!(reason, "protocol_error", "{what}");
        assert!(
            matches!(
                r.next_event().await,
                IdentityEvent::EntitlementTunnelClosed { given_up: Some(ID) }
            ),
            "{what}"
        );
        r.redial().await;
        r.no_request().await;
    }
}

// REQ: CLD-912 (§4.5) — a request with no answer is sent again on the next tunnel, with its ID.
#[tokio::test]
async fn cld_912_an_unanswered_request_goes_again_on_the_next_tunnel() {
    let mut r = rig(true, true).await;
    r.ask(7);
    r.request_arrives().await;
    r.ctl.end();
    r.redial().await;
    assert_eq!(
        r.ctl.answer_entitlements(set("ok")).await.expect("again"),
        ID
    );
}

fn queue(offered: bool) -> UpQueue {
    let mut q = UpQueue::default();
    q.offer_entitlement(offered);
    q
}

const RESEND: Duration = Duration::from_secs(300);

fn ids(frames: &[TunnelFrame]) -> Vec<u8> {
    frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::EntitlementRequest(r)) => Some(r.request_id[0]),
            _ => None,
        })
        .collect()
}

// REQ: CLD-912 (§6.9, §4.5) — one outstanding request: a new one replaces it, and only the newest
// is answered.
#[test]
fn cld_912_a_new_request_replaces_the_outstanding_one() {
    let mut q = queue(true);
    let now = std::time::Instant::now();
    q.push(request(1)).expect("queued");
    q.push(request(2)).expect("queued");
    assert_eq!(q.len(), 1);
    assert_eq!(ids(&q.take_due(now, RESEND)), [2]);
    assert!(!q.ack_entitlement(&[1; 16]));
    assert!(q.ack_entitlement(&[2; 16]));
    assert_eq!(q.len(), 0);
    assert_eq!(
        q.push(request(0)),
        Err(crate::requests::QueueError::InvalidFrame)
    );
}

// REQ: CLD-912 (§4.5) — unanswered, it is sent once more on the same tunnel and then waits for the
// next one.
#[test]
fn cld_912_a_request_is_sent_once_more_on_a_tunnel() {
    let mut q = queue(true);
    let t = std::time::Instant::now();
    q.push(request(1)).expect("queued");
    assert_eq!(ids(&q.take_due(t, RESEND)), [1]);
    assert_eq!(ids(&q.take_due(t + RESEND, RESEND)), [1]);
    assert!(q.take_due(t + 2 * RESEND, RESEND).is_empty());
    assert_eq!(q.next_due(t + 2 * RESEND, RESEND), None);
    q.on_new_full_tunnel(&features(true));
    assert_eq!(ids(&q.take_due(t + 3 * RESEND, RESEND)), [1]);
}

// REQ: CLD-912 (§3, §7.2) — it is dropped for a tunnel without the group, and counts in the 20.
#[test]
fn cld_912_the_request_needs_the_group_and_counts_in_the_twenty() {
    let t = std::time::Instant::now();
    let mut q = queue(true);
    q.push(request(1)).expect("queued");
    q.on_new_full_tunnel(&features(false));
    assert_eq!(q.len(), 0);
    let mut q = queue(false);
    q.push(request(1)).expect("queued");
    assert!(q.take_due(t, RESEND).is_empty());
    assert_eq!(q.len(), 0);

    let mut q = queue(true);
    for n in 1..=19u8 {
        q.push(other(n)).expect("queued");
        assert_eq!(q.take_due(t, RESEND).len(), 1, "{n}");
    }
    q.push(request(20)).expect("queued");
    assert_eq!(ids(&q.take_due(t, RESEND)), [20]);
    q.push(request(21)).expect("queued");
    assert!(q.take_due(t, RESEND).is_empty(), "the 21st waits");
    assert_eq!(ids(&q.take_due(t + Duration::from_secs(60), RESEND)), [21]);
}

/// A request of `identity-v1`, which stays in the queue unanswered.
fn other(id: u8) -> TunnelFrame {
    frame(Body::MemberRemoved(crate::proto::MemberRemoved {
        request_id: vec![id; 16],
        node_id: vec![1; 8],
    }))
}

const HOUR: Duration = Duration::from_secs(3_600);

// REQ: CLD-912 (§6.9) — at most 6 requests in any 60 minutes, re-sends included, and one of them
// only for a request after a revocation.
#[test]
fn cld_912_at_most_six_requests_an_hour_with_one_kept_for_a_revocation() {
    let t = std::time::Instant::now();
    let budget = EntitlementBudget::default();
    let mut q = queue(true);
    q.set_entitlement_budget(budget.clone());
    q.push(request(1)).expect("queued");
    // The first send, the re-send on this tunnel, and one on each of three new tunnels.
    assert_eq!(ids(&q.take_due(t, RESEND)), [1]);
    assert_eq!(ids(&q.take_due(t + RESEND, RESEND)), [1]);
    for n in 2..5 {
        q.on_new_full_tunnel(&features(true));
        assert_eq!(ids(&q.take_due(t + n * RESEND, RESEND)), [1], "{n}");
    }
    // The sixth waits until the first one is an hour old, and the queue says so.
    q.on_new_full_tunnel(&features(true));
    let now = t + 5 * RESEND;
    assert!(q.take_due(now, RESEND).is_empty(), "a sixth");
    assert_eq!(q.next_due(now, RESEND), Some(t + HOUR));
    assert_eq!(budget.free_at(now, false), Some(t + HOUR));
    assert_eq!(budget.free_at(now, true), None);
    // A request after a revocation takes the kept place at once.
    q.push_after_revocation(request(2)).expect("queued");
    assert_eq!(ids(&q.take_due(now, RESEND)), [2]);
    assert!(budget.was_sent(&[2; 16]));
    // And then there are six: not even such a request goes.
    q.push_after_revocation(request(3)).expect("queued");
    assert!(q.take_due(now, RESEND).is_empty(), "a seventh");
    assert_eq!(ids(&q.take_due(t + HOUR, RESEND)), [3]);
}

// REQ: CLD-912 (§6.9) — the count is the node's: a new tunnel and a restart go on with it.
#[test]
fn cld_912_the_count_of_requests_outlives_a_queue() {
    let t = std::time::Instant::now();
    let budget = EntitlementBudget::default();
    for n in 1..=5u8 {
        let mut q = queue(true);
        q.set_entitlement_budget(budget.clone());
        q.push(request(n)).expect("queued");
        assert_eq!(ids(&q.take_due(t, RESEND)), [n]);
    }
    let mut q = queue(true);
    q.set_entitlement_budget(budget.clone());
    q.push(request(6)).expect("queued");
    assert!(q.take_due(t, RESEND).is_empty());
    assert_eq!(budget.total(), 5);

    let restored = EntitlementBudget::default();
    let ages = budget.ages(t + 10 * RESEND);
    assert_eq!(ages, vec![10 * RESEND; 5]);
    restored.restore(t, ages);
    assert_eq!(
        restored.free_at(t, false),
        Some(t + (HOUR.saturating_sub(10 * RESEND)))
    );
}

// REQ: CLD-912 — a request of the owner goes up with its ID, and a withdrawn one is not sent
// again on the next tunnel.
#[tokio::test]
async fn cld_912_a_withdrawn_request_is_not_sent_again() {
    let mut r = rig(true, true).await;
    r.f.tunnel
        .send_entitlement_request(ID, false)
        .expect("queued");
    r.request_arrives().await;
    r.f.tunnel.withdraw_entitlement_request();
    r.ctl.end();
    r.redial().await;
    r.no_request().await;
}

// REQ: CLD-912 (Appendix A) — the largest set that the field tables allow fits in 256 KiB.
#[test]
fn cld_912_the_largest_set_fits() {
    let object = EntitlementObject {
        envelope: vec![b'e'; 1_024],
        key_id: "k".repeat(128),
        signature: vec![1; 128],
        payload: vec![b'p'; 4_096],
    };
    let largest = set_frame(EntitlementSet {
        request_id: ID.to_vec(),
        status: "s".repeat(64),
        retry_after_s: 86_400,
        statements: vec![object; 32],
        timestamp: Some(TimestampObject {
            statement: vec![b't'; 4_096],
            key_id: "k".repeat(128),
            signature: vec![1; 128],
        }),
    });
    let len = largest.encoded_len();
    assert!(len <= MAX_SET_FRAME, "{len}");
    let body = largest.body.expect("body");
    assert!(crate::entitlement::check_entitlement_frame(&body).is_ok());
    assert!(crate::entitlement::check_frame_len(&body, len).is_ok());
}

/// A frame of field 81 with `n` empty statements, two bytes each, and the status `ok`.
fn many_statements(n: usize) -> Vec<u8> {
    let mut inner = vec![0x12, 0x02, b'o', b'k'];
    for _ in 0..n {
        inner.extend_from_slice(&[0x22, 0x00]);
    }
    let mut payload = vec![0x8a, 0x05];
    prost::encoding::encode_varint(inner.len() as u64, &mut payload);
    payload.extend_from_slice(&inner);
    let len = u32::try_from(payload.len()).expect("len");
    [&len.to_be_bytes()[..], &payload].concat()
}

// REQ: CLD-912 (CLU-004) — the decoder keeps 33 statements of however many a set has, and a set
// whose 34th does not decode still does not decode.
#[test]
fn cld_912_the_decoder_keeps_a_bounded_number_of_statements() {
    let bytes = many_statements(100_000);
    let f = TunnelFrame::decode(&bytes[4..]).expect("decodes");
    let Some(Body::EntitlementSet(s)) = f.body else {
        panic!("not a set");
    };
    assert_eq!(s.statements.len(), KEPT_STATEMENTS);
    assert_eq!(s.status, "ok");

    let mut inner = [0x22, 0x00].repeat(KEPT_STATEMENTS);
    inner.extend_from_slice(&[0x22, 0x01, 0x0a]);
    assert!(EntitlementSet::decode(inner.as_slice()).is_err());
}

async fn close_reason(ctl: &mut Control) -> String {
    loop {
        if let Some(Body::Close(c)) = ctl.recv().await.expect("a Close").body {
            return c.reason;
        }
    }
}

// REQ: CLD-912 (Appendix A, CLU-004) — a long frame of many empty statements closes the tunnel, on
// a node that lists the group and on one that does not.
#[tokio::test]
async fn cld_912_a_long_frame_of_empty_statements_is_refused() {
    for node in [true, false] {
        let mut r = rig(node, true).await;
        let bytes = many_statements(MAX_SET_FRAME / 2);
        assert!(bytes.len() > MAX_SET_FRAME);
        r.ctl.send_raw(bytes).await;
        assert_eq!(close_reason(&mut r.ctl).await, "protocol_error", "{node}");
        if node {
            assert!(matches!(
                r.next_event().await,
                IdentityEvent::EntitlementTunnelClosed { given_up: None }
            ));
        }
    }
}

// REQ: CLD-912 (CLU-004) — the length of a set is judged before its payload has arrived in whole,
// so nothing of it is decoded.
#[tokio::test]
async fn cld_912_the_length_of_a_set_is_judged_before_the_decode() {
    let mut r = rig(true, true).await;
    let len = u32::try_from(MAX_SET_FRAME + 1).expect("len");
    r.ctl
        .send_raw([&len.to_be_bytes()[..], &[0x8a, 0x05]].concat())
        .await;
    assert_eq!(close_reason(&mut r.ctl).await, "protocol_error");
}

// REQ: CLD-912 (§6.9) — unasked sets that the owner has not taken are one set: the newest, with one
// event, and the replaced ones are counted.
#[tokio::test]
async fn cld_912_waiting_unasked_sets_are_one() {
    let mut r = rig(true, true).await;
    for n in 1..=20u32 {
        let mut s = set("rate_limited");
        s.retry_after_s = n;
        r.ctl.push_entitlements(s).await;
    }
    let replaced = || {
        r.f.tunnel
            .status
            .metrics
            .entitlement_sets_replaced
            .load(Ordering::Relaxed)
    };
    until("19 replaced", || replaced() == 19).await;
    assert_eq!(r.unasked().await.retry_after_s, 20);
    assert!(r.events.try_recv().is_err(), "one event");
    assert!(r.f.tunnel.take_unasked_entitlements().is_none());
}

// REQ: CLD-912 (§6.9) — an unasked set that is not `ok` never takes the place of a waiting `ok`
// one. A later `ok` one does.
#[tokio::test]
async fn cld_912_a_waiting_ok_set_stays_before_a_set_that_is_not_ok() {
    let mut r = rig(true, true).await;
    // The number of statements tells the `ok` sets apart.
    for (status, mark) in [
        ("rate_limited", 1),
        ("ok", 2),
        ("ok", 3),
        ("store_unavailable", 4),
        ("rate_limited", 5),
    ] {
        let mut s = set(status);
        s.statements = vec![crate::entitlement::EntitlementObject::default(); mark];
        r.ctl.push_entitlements(s).await;
    }
    let replaced = || {
        r.f.tunnel
            .status
            .metrics
            .entitlement_sets_replaced
            .load(Ordering::Relaxed)
    };
    until("4 not handled", || replaced() == 4).await;
    let waiting = r.unasked().await;
    assert_eq!(
        (waiting.status.as_str(), waiting.statements.len()),
        ("ok", 3)
    );
    assert!(r.events.try_recv().is_err(), "one event");
}

// REQ: CLD-912 (§6.9) — an unasked set that does not decode tells the owner, with no request open.
#[tokio::test]
async fn cld_912_an_undecodable_unasked_set_is_reported() {
    let mut r = rig(true, true).await;
    r.ctl
        .send_raw(vec![0, 0, 0, 5, 0x8a, 0x05, 0x02, 0x22, 0x64])
        .await;
    assert_eq!(close_reason(&mut r.ctl).await, "protocol_error");
    assert!(matches!(
        r.next_event().await,
        IdentityEvent::EntitlementTunnelClosed { given_up: None }
    ));
}

// REQ: CLD-912 (§4.5) — a frame of another type that does not decode leaves the request, which goes
// again on the next tunnel.
#[tokio::test]
async fn cld_912_an_undecodable_frame_of_another_type_leaves_the_request() {
    let mut r = rig(true, true).await;
    r.ask(7);
    r.request_arrives().await;
    // Field 16, two bytes: a nested field that claims more than there is.
    r.ctl
        .send_raw(vec![0, 0, 0, 5, 0x82, 0x01, 0x02, 0x0a, 0x64])
        .await;
    assert_eq!(close_reason(&mut r.ctl).await, "protocol_error");
    r.redial().await;
    assert_eq!(
        r.ctl.answer_entitlements(set("ok")).await.expect("again"),
        ID
    );
    assert!(matches!(
        r.next_event().await,
        IdentityEvent::EntitlementAnswer(_)
    ));
}

// REQ: CLD-912 (§6.9) — the first field key says what an undecodable frame was.
#[test]
fn cld_912_the_first_key_says_what_a_frame_was() {
    assert_eq!(lead(&[0x8a, 0x05, 0x02]), Lead::Set);
    assert_eq!(lead(&[0x82, 0x01, 0x02]), Lead::Other);
    // Field 40 is of no type that this build knows.
    assert_eq!(lead(&[0xc2, 0x02, 0x00]), Lead::Unknown);
    assert_eq!(lead(&[]), Lead::Unknown);
    assert_eq!(lead(&[0x8a]), Lead::Unknown);
}

// REQ: CLD-912 — the answer of another kind of request does not remove the entitlement request.
#[test]
fn cld_912_another_answer_leaves_the_entitlement_request() {
    let mut q = queue(true);
    q.push(request(1)).expect("queued");
    assert!(!q.ack(&[1; 16]));
    assert_eq!(q.len(), 1);
    assert!(q.ack_entitlement(&[1; 16]));
}
