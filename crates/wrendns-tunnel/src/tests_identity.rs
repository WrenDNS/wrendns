// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 step B1; spec/14 §4, §4.1, §4.5, §7.2, §9, Appendix A) — `CountersignSigned`,
//! renew-only tunnels within the 180-day expired grace, certificate hot-swap, bounded/rate-limited
//! `identity-v1` up-queue with re-send and `NodeNames` superseding, inbound frame correlation,
//! `Close{key_replaced}` vs `Close{removed}`, `Disconnect` confirmation, and live swappable
//! `AddressTable` / `own_name`.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::conn::IdentityEvent;
use crate::fake_broker::fixture::{Fixture, Opts, SLUG, ids};
use crate::proto::{
    Body, Close, CloudCert, CloudCertRenew, Countersign, CountersignPurpose, CountersignSigned,
    Disconnect, IDENTITY_V1, MemberRemoved, MemberRemovedResult, MoveSlugRequest, NodeName,
    NodeNames, NodeNamesResult, check_countersign_signed, decode_countersign_signed,
    encode_countersign_signed, frame, reason,
};
use crate::relay::{Acceptor, AddressTable, Budget, Net, Refusal, encode as encode_proxy};
use crate::requests::{MAX_QUEUED, MAX_UP_PER_MINUTE, QueueError, RATE_WINDOW, UpQueue};
use crate::status::{State, health};
use crate::tests_support::*;

fn req_id(b: u8) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    v[0] = 0xaa;
    v[15] = b.max(1);
    v
}

fn sample_renew_req(id_byte: u8) -> CloudCertRenew {
    CloudCertRenew {
        request_id: req_id(id_byte),
        csr: vec![0x30, 0x82, 0x01, 0x00],
        countersign: Some(Countersign {
            signed: vec![1, 2, 3, 4],
            sig: vec![9; 64],
        }),
    }
}

fn sample_member_removed(id_byte: u8, node_byte: u8) -> crate::proto::TunnelFrame {
    frame(Body::MemberRemoved(MemberRemoved {
        request_id: req_id(id_byte),
        node_id: vec![node_byte.max(1); 8],
    }))
}

fn sample_node_names(id_byte: u8, seq: u64, name: &str) -> crate::proto::TunnelFrame {
    frame(Body::NodeNames(NodeNames {
        request_id: req_id(id_byte),
        entries: vec![NodeName {
            node_id: ids().node_id.to_vec(),
            name: name.to_owned(),
        }],
        seq,
    }))
}

fn has_health(f: &Fixture, code: &str) -> bool {
    f.tunnel.status.reasons().contains(&code)
}

async fn read_member_removed(ctl: &mut crate::fake_broker::server::Control) -> MemberRemoved {
    loop {
        match next(ctl).await.body {
            Some(Body::MemberRemoved(m)) => return m,
            Some(Body::Heartbeat(_)) => {}
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

async fn read_disconnect(ctl: &mut crate::fake_broker::server::Control) -> Disconnect {
    loop {
        match next(ctl).await.body {
            Some(Body::Disconnect(d)) => return d,
            Some(Body::Heartbeat(_)) => {}
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

fn proxy_hdr(src: &str, dport: u16, authority: &str) -> Vec<u8> {
    let dst: SocketAddr = format!("198.51.100.10:{dport}").parse().unwrap();
    encode_proxy(src.parse().unwrap(), dst, &[(0x02, authority.as_bytes())])
}

// REQ: CLD-902 (spec/14 §4, Appendix A) — CountersignSigned round-trips cleanly and enforces all
// structural and semantic bounds (IDs, SPKI size, 10-minute lifetime ceiling, purpose, 1 KiB cap).
#[test]
fn cld_902_countersign_signed_roundtrip_and_bounds() {
    let good = CountersignSigned {
        tenant_id: ids().tenant_id.to_vec(),
        cluster_id: ids().cluster_id.to_vec(),
        node_id: ids().node_id.to_vec(),
        member_spki: vec![0x30; 44],
        issued: 1_700_000_000,
        expires: 1_700_000_600,
        countersigner_node_id: vec![0x22; 8],
        purpose: CountersignPurpose::First as i32,
    };
    let bytes = encode_countersign_signed(&good);
    let dec = decode_countersign_signed(&bytes).expect("decode valid CountersignSigned");
    assert_eq!(dec, good);
    assert_eq!(
        check_countersign_signed(&dec).expect("valid"),
        CountersignPurpose::First
    );

    // > 1 KiB rejected on decode.
    assert!(decode_countersign_signed(&vec![0u8; 1025]).is_err());
    assert!(decode_countersign_signed(&[]).is_err());

    // Lifetime > 600 s rejected.
    let mut too_long = good.clone();
    too_long.expires = too_long.issued + 601;
    assert!(check_countersign_signed(&too_long).is_err());

    // Expires before issued rejected.
    let mut inverted = good.clone();
    inverted.expires = inverted.issued - 1;
    assert!(check_countersign_signed(&inverted).is_err());

    // Unspecified or unknown purpose rejected.
    let mut bad_purpose = good.clone();
    bad_purpose.purpose = CountersignPurpose::Unspecified as i32;
    assert!(check_countersign_signed(&bad_purpose).is_err());
    bad_purpose.purpose = 99;
    assert!(check_countersign_signed(&bad_purpose).is_err());

    // All-zero ID rejected.
    let mut zero_id = good.clone();
    zero_id.node_id = vec![0u8; 8];
    assert!(check_countersign_signed(&zero_id).is_err());

    // Empty or oversized SPKI rejected.
    let mut bad_spki = good;
    bad_spki.member_spki.clear();
    assert!(check_countersign_signed(&bad_spki).is_err());
    bad_spki.member_spki = vec![0x30; 513];
    assert!(check_countersign_signed(&bad_spki).is_err());
}

// REQ: CLD-902 (spec/14 §4.1) — within the 180-day expired grace, a renew-only tunnel sends
// CloudCertRenew (no Heartbeat), receives CloudCert + Close{renewed}, emits RenewCertReceived,
// and after swap_cert dials a full tunnel immediately with the same instance; beyond 180 days the
// broker refuses the handshake with certificate_expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_renew_only_expired_grace_succeeds_and_dials_full_immediately() {
    let now = OffsetDateTime::now_utc();
    let renew_req = sample_renew_req(7);
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    o.broker = |b| {
        b.accept_expired_grace = true;
    };
    o.cert_valid = Some((
        now - time::Duration::days(40),
        now - time::Duration::days(10),
    ));
    o.initial_renew_only = Some(renew_req.clone());
    // Long backoff cap so we prove the post-renew full dial happens immediately, not after sleep.
    o.timeouts.backoff_cap = Some(Duration::from_secs(30));

    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();

    let mut conn1 = f.broker.accept().await;
    let mut ctl1 = conn1.open_control().await;
    let hello1 = next_hello(&mut ctl1).await;
    assert_eq!(hello1.features, vec![IDENTITY_V1]);

    let mut bh = broker_hello();
    bh.renew_only = true;
    ctl1.send(&frame(Body::BrokerHello(bh))).await;

    // Next frame must be CloudCertRenew (no Heartbeat on a renew-only tunnel).
    match next(&mut ctl1).await.body {
        Some(Body::CloudCertRenew(r)) => assert_eq!(r, renew_req),
        other => panic!("expected CloudCertRenew, got {other:?}"),
    }
    assert!(f.tunnel.status.snapshot().renew_only);

    let (fresh_cert, fresh_key) = f.cloud_ca.client_cert(&ids(), 30);
    let chain_bytes = vec![
        fresh_cert.as_ref().to_vec(),
        f.cloud_ca.cert.as_ref().to_vec(),
    ];
    ctl1.send(&frame(Body::CloudCert(CloudCert {
        request_id: renew_req.request_id.clone(),
        node_id: ids().node_id.to_vec(),
        certificate_chain: chain_bytes.clone(),
        refusal: String::new(),
    })))
    .await;
    ctl1.send(&close_frame(reason::RENEWED)).await;

    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("event in time")
        .expect("event");
    assert_eq!(
        ev,
        IdentityEvent::RenewCertReceived {
            request_id: renew_req.request_id,
            node_id: ids().node_id.to_vec(),
            certificate_chain: chain_bytes,
        }
    );

    // Caller validates, stores, and swaps the renewed certificate -> immediate full dial.
    let before_swap = Instant::now();
    assert!(f.tunnel.swap_cert(vec![fresh_cert], fresh_key));
    let mut conn2 = f
        .broker
        .accept_within(Duration::from_secs(3))
        .await
        .expect("immediate full tunnel after renew-only swap_cert");
    assert!(
        before_swap.elapsed() < Duration::from_secs(3),
        "post-renew dial bypassed backoff"
    );
    let mut ctl2 = conn2.open_control().await;
    let hello2 = next_hello(&mut ctl2).await;
    assert_eq!(
        hello2.instance, hello1.instance,
        "same instance across renew-only -> full"
    );
    ctl2.send(&hello_frame()).await;
    let hb = next_heartbeat(&mut ctl2).await;
    assert_eq!(hb.seq, 1);
    ctl2.send(&ack(hb.seq, "ok")).await;
    until("full tunnel up", || state(&f) == State::Up).await;
    assert!(!f.tunnel.status.snapshot().renew_only);
    f.tunnel.stop().await;

    // Certificate expired beyond the 180-day grace is rejected at TLS handshake.
    let mut o2 = Opts::default();
    o2.broker = |b| {
        b.accept_expired_grace = true;
    };
    o2.cert_valid = Some((
        now - time::Duration::days(220),
        now - time::Duration::days(185),
    ));
    let f2 = Fixture::with(o2).await;
    until("certificate_expired raised", || {
        has_health(&f2, health::CERTIFICATE_EXPIRED) && state(&f2) == State::Stopped
    })
    .await;
    f2.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.1, ADR-1120 p2) — on a renew-only tunnel, a CloudCert carrying a
// refusal triggers Close{protocol_error}; Close{renew_refused} and Close{renew_pending} emit
// RenewRefused / RenewPending and raise cloud_certificate_expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_renew_only_refusal_cloud_cert_and_close_reasons() {
    let now = OffsetDateTime::now_utc();
    let renew_req = sample_renew_req(9);
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    o.broker = |b| {
        b.accept_expired_grace = true;
    };
    o.cert_valid = Some((
        now - time::Duration::days(40),
        now - time::Duration::days(5),
    ));
    o.initial_renew_only = Some(renew_req.clone());

    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();

    // Attempt 1: broker sends CloudCert with refusal on renew-only -> node answers protocol_error.
    let mut conn1 = f.broker.accept().await;
    let mut ctl1 = conn1.open_control().await;
    let _ = next_hello(&mut ctl1).await;
    let mut bh = broker_hello();
    bh.renew_only = true;
    ctl1.send(&frame(Body::BrokerHello(bh.clone()))).await;
    let _ = next(&mut ctl1).await; // CloudCertRenew
    ctl1.send(&frame(Body::CloudCert(CloudCert {
        request_id: renew_req.request_id.clone(),
        node_id: ids().node_id.to_vec(),
        certificate_chain: vec![],
        refusal: "countersign_refused".into(),
    })))
    .await;
    let close = until_close(&mut ctl1).await.expect("node Close");
    assert_eq!(close.reason, reason::PROTOCOL_ERROR);

    // Attempt 2: broker sends Close{renew_pending} -> RenewPending event + CERTIFICATE_EXPIRED.
    let mut conn2 = f.broker.accept().await;
    let mut ctl2 = conn2.open_control().await;
    let _ = next_hello(&mut ctl2).await;
    ctl2.send(&frame(Body::BrokerHello(bh.clone()))).await;
    let _ = next(&mut ctl2).await; // CloudCertRenew
    ctl2.send(&frame(Body::Close(Close {
        reason: reason::RENEW_PENDING.into(),
        message: "waiting for approval".into(),
        ..Close::default()
    })))
    .await;
    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("pending event")
        .expect("event");
    assert_eq!(
        ev,
        IdentityEvent::RenewPending {
            message: "waiting for approval".into(),
        }
    );
    until("certificate_expired raised", || {
        has_health(&f, health::CERTIFICATE_EXPIRED)
    })
    .await;

    // Attempt 3: broker sends Close{renew_refused} -> RenewRefused event.
    let mut conn3 = f.broker.accept().await;
    let mut ctl3 = conn3.open_control().await;
    let _ = next_hello(&mut ctl3).await;
    ctl3.send(&frame(Body::BrokerHello(bh))).await;
    let _ = next(&mut ctl3).await;
    ctl3.send(&frame(Body::Close(Close {
        reason: reason::RENEW_REFUSED.into(),
        message: "countersign_refused".into(),
        ..Close::default()
    })))
    .await;
    let ev2 = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("refused event")
        .expect("event");
    assert_eq!(
        ev2,
        IdentityEvent::RenewRefused {
            message: "countersign_refused".into(),
        }
    );
    f.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.1) — when the node dials a full tunnel and the broker answers
// BrokerHello{renew_only: true}, the node emits RenewOnlyDisagreement, sends Close{shutdown}, and
// raises cloud_certificate_expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_renew_only_disagreement_when_dialled_full() {
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();

    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let _ = next_hello(&mut ctl).await;
    let mut bh = broker_hello();
    bh.renew_only = true;
    ctl.send(&frame(Body::BrokerHello(bh))).await;

    let close = until_close(&mut ctl).await.expect("node Close{shutdown}");
    assert_eq!(close.reason, reason::SHUTDOWN);
    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("disagreement event")
        .expect("event");
    assert_eq!(ev, IdentityEvent::RenewOnlyDisagreement);
    until("certificate_expired raised", || {
        has_health(&f, health::CERTIFICATE_EXPIRED)
    })
    .await;
    f.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.1, §4.5) — swap_cert is a no-op when the leaf DER is unchanged, and
// immediately opens a superseding full tunnel with the same instance when the leaf changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_swap_cert_noop_for_same_leaf_and_supersedes_for_new_leaf() {
    let mut f = Fixture::new().await;
    let (conn1, mut ctl1, hello1) = session(&mut f).await;
    let hb1 = next_heartbeat(&mut ctl1).await;
    ctl1.send(&ack(hb1.seq, "ok")).await;
    until("Up", || state(&f) == State::Up).await;

    // Issue a new cert, swap once (true), then swap with the same leaf again (false -> no redial).
    let (cert2, key2) = f.cloud_ca.client_cert(&ids(), 60);
    let cert2_clone = cert2.clone();
    let key2_clone = key2.clone_key();
    assert!(f.tunnel.swap_cert(vec![cert2], key2));

    // Old connection closes with shutdown; superseding connection opens immediately with same instance.
    let close = until_close(&mut ctl1).await.expect("old tunnel Close");
    assert_eq!(close.reason, reason::SHUTDOWN);

    let mut conn2 = f
        .broker
        .accept_within(Duration::from_secs(3))
        .await
        .expect("superseding connection");
    let mut ctl2 = conn2.open_control().await;
    let hello2 = next_hello(&mut ctl2).await;
    assert_eq!(hello2.instance, hello1.instance);
    ctl2.send(&hello_frame()).await;
    let hb2 = next_heartbeat(&mut ctl2).await;
    ctl2.send(&ack(hb2.seq, "ok")).await;
    until("Up again", || state(&f) == State::Up).await;

    // Swapping identical leaf DER returns false and keeps conn2 up without opening a third tunnel.
    assert!(!f.tunnel.swap_cert(vec![cert2_clone], key2_clone));
    assert!(
        f.broker
            .accept_within(Duration::from_millis(300))
            .await
            .is_none(),
        "identical leaf must not trigger redial"
    );
    let _ = conn1;
    f.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.5, §7.2, ADR-1117 p36, p61) — UpQueue caps queued frames at 64, rate
// limits sends at 20 per 60 s across tunnels, supersedes older NodeNames, and resends unanswered
// frames with the same request_id on a new full tunnel and after identity_resend until acked.
#[test]
fn cld_902_up_queue_cap_rate_limit_and_node_names_supersede() {
    let mut q = UpQueue::default();
    for i in 1..=u8::try_from(MAX_QUEUED).unwrap() {
        q.push(sample_member_removed(i, i)).expect("within cap");
    }
    assert_eq!(q.len(), MAX_QUEUED);
    assert_eq!(
        q.push(sample_member_removed(99, 99)),
        Err(QueueError::Full),
        "65th entry refused"
    );

    // Ack one, then verify NodeNames supersedes older NodeNames without growing the queue.
    assert!(q.ack(&req_id(1)));
    q.push(sample_node_names(200, 1, "pi-old"))
        .expect("first names");
    assert_eq!(q.len(), MAX_QUEUED);
    q.push(sample_node_names(201, 2, "pi-new"))
        .expect("supersede names");
    assert_eq!(q.len(), MAX_QUEUED);
    assert!(!q.ack(&req_id(200)), "old NodeNames was superseded");
    assert!(q.ack(&req_id(201)), "new NodeNames is present");

    // Cross-tunnel rate limit: at most 20 up frames in 60 s even after on_new_full_tunnel.
    let mut q2 = UpQueue::default();
    for i in 1..=25u8 {
        q2.push(sample_member_removed(i, i)).unwrap();
    }
    let t0 = Instant::now();
    let resend = Duration::from_secs(300);
    let batch1 = q2.take_due(t0, resend);
    assert_eq!(batch1.len(), MAX_UP_PER_MINUTE);
    // Even on a brand-new full tunnel 1 s later, rate limit still blocks sends until 60 s pass.
    q2.on_new_full_tunnel(&[]);
    assert!(q2.take_due(t0 + Duration::from_secs(1), resend).is_empty());
    let next_at = q2
        .next_due(t0 + Duration::from_secs(1), resend)
        .expect("rate wake");
    assert_eq!(next_at, t0 + RATE_WINDOW);
    // After 60 s, the next 20 due frames go out.
    let batch2 = q2.take_due(t0 + RATE_WINDOW, resend);
    assert_eq!(batch2.len(), MAX_UP_PER_MINUTE);
}

// REQ: CLD-902 (spec/14 §4.5) — unanswered up requests re-send with the same request_id on a new
// full tunnel and after the resend timer, and stop once answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_identity_resend_on_reconnect_and_timer_stops_on_ack() {
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    o.timeouts.identity_resend = Duration::from_millis(250);
    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();

    let (_conn1, mut ctl1, _) = up(&mut f).await;
    let id = f
        .tunnel
        .send_identity(sample_member_removed(42, 7))
        .expect("enqueue");
    assert_eq!(f.tunnel.status.snapshot().identity_queue_len, 1);

    // Initial send + timer resend on the same tunnel with the exact same request_id.
    let first = read_member_removed(&mut ctl1).await;
    assert_eq!(first.request_id, id);
    let timer_resend = read_member_removed(&mut ctl1).await;
    assert_eq!(timer_resend.request_id, id);

    // Drop tunnel with draining; on the new full tunnel the unanswered request resends at once.
    ctl1.send(&close_frame(reason::DRAINING)).await;
    let (_conn2, mut ctl2, _) = up(&mut f).await;
    let reconnect_resend = read_member_removed(&mut ctl2).await;
    assert_eq!(reconnect_resend.request_id, id);

    // Answer it: queue empties and event is delivered.
    ctl2.send(&frame(Body::MemberRemovedResult(MemberRemovedResult {
        request_id: id.to_vec(),
        node_id: vec![7; 8],
        result: "removed".into(),
    })))
    .await;
    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("result event")
        .expect("event");
    assert!(matches!(ev, IdentityEvent::MemberRemovedResult(r) if r.request_id == id));
    until("queue empty", || {
        f.tunnel.status.snapshot().identity_queue_len == 0
    })
    .await;
    f.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.5) — inbound answers with an unknown request_id and MoveSlugRequest
// naming another slug or our own cluster are ignored and counted, while a matching MoveSlugRequest
// is delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_inbound_unknown_request_id_and_foreign_move_slug_ignored() {
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();
    let (_conn, mut ctl, _) = up(&mut f).await;

    // Unknown request_id on MemberRemovedResult and NodeNamesResult.
    ctl.send(&frame(Body::MemberRemovedResult(MemberRemovedResult {
        request_id: req_id(55),
        node_id: vec![3; 8],
        result: "removed".into(),
    })))
    .await;
    ctl.send(&frame(Body::NodeNamesResult(NodeNamesResult {
        request_id: req_id(56),
        result: "names_recorded".into(),
        entries: vec![],
        recorded_seq: 0,
    })))
    .await;
    // Foreign slug MoveSlugRequest + same-cluster MoveSlugRequest -> both ignored.
    ctl.send(&frame(Body::MoveSlugRequest(MoveSlugRequest {
        move_id: req_id(1),
        slug: "other-slug".into(),
        target_cluster_id: vec![0x99; 8],
        target_cluster_name: "other".into(),
        expires_in_s: 600,
    })))
    .await;
    ctl.send(&frame(Body::MoveSlugRequest(MoveSlugRequest {
        move_id: req_id(2),
        slug: SLUG.into(),
        target_cluster_id: ids().cluster_id.to_vec(),
        target_cluster_name: "self".into(),
        expires_in_s: 600,
    })))
    .await;
    // Matching MoveSlugRequest -> delivered.
    let valid_move = MoveSlugRequest {
        move_id: req_id(3),
        slug: SLUG.to_ascii_uppercase(),
        target_cluster_id: vec![0x77; 8],
        target_cluster_name: "target-cluster".into(),
        expires_in_s: 600,
    };
    ctl.send(&frame(Body::MoveSlugRequest(valid_move.clone())))
        .await;

    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("MoveSlugRequest event")
        .expect("event");
    assert_eq!(ev, IdentityEvent::MoveSlugRequest(valid_move));
    assert_eq!(
        f.tunnel
            .status
            .metrics
            .frames_ignored
            .load(Ordering::Relaxed),
        4,
        "four non-matching inbound frames ignored and counted"
    );
    f.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.2, §9, ADR-1117 p35) — Close{key_replaced} is distinct from
// Close{removed} so the node emits KeyReplaced (and stops) rather than Removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_close_key_replaced_distinct_from_removed() {
    let mut f1 = Fixture::new().await;
    let mut ev1 = f1.tunnel.identity_events();
    let (_c1, mut ctl1, _) = up(&mut f1).await;
    ctl1.send(&close_frame(reason::KEY_REPLACED)).await;
    let got1 = tokio::time::timeout(WAIT, ev1.recv())
        .await
        .expect("key_replaced event")
        .expect("event");
    assert_eq!(got1, IdentityEvent::KeyReplaced);
    until("stopped on key_replaced", || state(&f1) == State::Stopped).await;
    f1.tunnel.stop().await;

    let mut f2 = Fixture::new().await;
    let mut ev2 = f2.tunnel.identity_events();
    let (_c2, mut ctl2, _) = up(&mut f2).await;
    ctl2.send(&close_frame(reason::REMOVED)).await;
    let got2 = tokio::time::timeout(WAIT, ev2.recv())
        .await
        .expect("removed event")
        .expect("event");
    assert_eq!(got2, IdentityEvent::Removed);
    until("stopped on removed", || state(&f2) == State::Stopped).await;
    f2.tunnel.stop().await;
}

// REQ: CLD-902 (spec/14 §4.5, §9) — Disconnect persists across Close{overloaded}, re-sends on the
// next full tunnel with the same request_id, and stops the tunnel permanently once confirmed by
// Close{removed}.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_902_disconnect_persists_across_overloaded_and_stops_on_removed() {
    let mut o = Opts::default();
    o.features = vec![IDENTITY_V1.to_owned()];
    let mut f = Fixture::with(o).await;
    let mut events = f.tunnel.identity_events();
    let (_c1, mut ctl1, _) = up(&mut f).await;

    let req = Disconnect {
        request_id: req_id(88),
        reason: "unlink".into(),
    };
    f.tunnel.disconnect(req.clone());
    assert!(f.tunnel.status.snapshot().disconnect_pending);

    let d1 = read_disconnect(&mut ctl1).await;
    assert_eq!(d1, req);

    // Broker responds overloaded instead of removed: tunnel reconnects and re-sends Disconnect.
    ctl1.send(&close_frame(reason::OVERLOADED)).await;
    let (_c2, mut ctl2, _) = up(&mut f).await;
    let d2 = read_disconnect(&mut ctl2).await;
    assert_eq!(d2, req);

    // Broker confirms with Close{removed}: tunnel stops permanently and emits Disconnected.
    ctl2.send(&close_frame(reason::REMOVED)).await;
    let ev = tokio::time::timeout(WAIT, events.recv())
        .await
        .expect("disconnected event")
        .expect("event");
    assert_eq!(ev, IdentityEvent::Disconnected);
    until("tunnel permanently off", || state(&f) == State::Off).await;
    assert!(!f.tunnel.status.snapshot().disconnect_pending);
    assert!(
        f.broker
            .accept_within(Duration::from_millis(300))
            .await
            .is_none(),
        "must not dial again after Disconnect confirmation"
    );
}

// REQ: CLD-901 (T36.5 step B1; spec/14 §2.3, §6.1, ADR-1117 p61) — set_address_table and
// set_own_name take effect on relayed streams live without reconnecting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_901_swappable_address_table_and_own_name_live() {
    let mut f = Fixture::new().await;
    let (mut conn, _ctl, _) = up(&mut f).await;

    // Before own_name is set, any <node>.example.wrendns.net is accepted by the single-label rule.
    // Once own_name is set to "pi-01", only pi-01.example.wrendns.net matches and another node
    // label is refused with host_unknown, on the same live connection.
    f.tunnel.set_own_name(Some("pi-01".into()));

    let ok_r = conn
        .relay(
            proxy_hdr("203.0.113.7:50000", 443, "pi-01.example.wrendns.net"),
            &[],
        )
        .await;
    assert_eq!(ok_r.status, 200);
    let s = f.streams.recv().await.expect("own node stream");
    assert_eq!(
        (s.class.budget, s.class.acceptor),
        (Budget::Ui, Acceptor::Https)
    );

    let foreign_r = conn
        .relay(
            proxy_hdr("203.0.113.7:50001", 443, "pi-02.example.wrendns.net"),
            &[],
        )
        .await;
    assert_eq!(foreign_r.status, 400);
    assert_eq!(foreign_r.reason.as_deref(), Some("relay_header_refused"));
    assert_eq!(
        foreign_r.detail.as_deref(),
        Some(Refusal::UnknownName.as_str())
    );

    // REQ: CLD-930 (§4.8 "Routing") — the neutral label is served beside the name, and another node's is not.
    let label = |node: [u8; 8]| {
        let l = crate::hosted::node_label(&ids().cluster_id, &node);
        format!("{l}.example.wrendns.net")
    };
    let (mine, other) = (label(ids().node_id), label([9; 8]));
    let by_label = proxy_hdr("203.0.113.7:50003", 443, &mine);
    assert_eq!(conn.relay(by_label, &[]).await.status, 200);
    let s = f.streams.recv().await.expect("own label stream");
    assert_eq!(s.class.budget, Budget::Ui);
    let by_other = proxy_hdr("203.0.113.7:50004", 443, &other);
    assert_eq!(conn.relay(by_other, &[]).await.status, 400);

    // Now swap AddressTable to reject 203.0.113.0/24 as a LAN network -> refused live without reconnect.
    let lan = Net::parse("203.0.113.0/24").expect("parse cidr");
    f.tunnel
        .set_address_table(AddressTable::for_tests(vec![lan]));
    let lan_r = conn
        .relay(
            proxy_hdr("203.0.113.7:50002", 443, "pi-01.example.wrendns.net"),
            &[],
        )
        .await;
    assert_eq!(lan_r.status, 400);
    assert_eq!(lan_r.reason.as_deref(), Some("relay_header_refused"));
    assert_eq!(lan_r.detail.as_deref(), Some(Refusal::Lan.as_str()));
    f.tunnel.stop().await;
}

// REQ: CLD-921 (§3 "The broker's features", §4.6) — a queued `ClusterKey` is replaced by a newer one,
// is sent again on a new tunnel, and never goes to a broker that does not list the group.
#[test]
fn cld_921_a_queued_cluster_key_waits_for_a_broker_that_knows_it() {
    let key = |id: u8| {
        frame(Body::ClusterKey(crate::cloud::ClusterKey {
            request_id: vec![id; 16],
            statements: vec![crate::cloud::KeyStatement {
                signed: vec![1],
                sig: vec![2; 64],
                old_sig: vec![],
            }],
        }))
    };
    let (now, resend) = (Instant::now(), Duration::from_secs(300));
    let mut q = UpQueue::default();
    q.push(key(1)).unwrap();
    q.push(key(2)).unwrap();
    assert_eq!(q.take_due(now, resend), [key(2)]);
    q.on_new_full_tunnel(&["cloud-view-v1".to_owned()]);
    assert_eq!(q.take_due(now, resend), [key(2)]);
    q.on_new_full_tunnel(&["hosted-certs-v1".to_owned()]);
    assert_eq!(q.len(), 0);
    let empty = frame(Body::ClusterKey(crate::cloud::ClusterKey::default()));
    assert!(q.push(empty).is_err());
}

// REQ: CLD-923 (§7.2, ADR-1176 p16) — the frames of the view and the device keys: 60 in 60 s, apart from
// T36.5's 20; a revocation first, and into a full queue too; a newer set replaces one that waits;
// each group only to a broker that lists it.
#[test]
fn cld_923_device_key_frames_have_a_limit_of_their_own_and_a_revocation_goes_first() {
    let set = |id: u8, seq: u64| {
        frame(Body::DeviceKeyRegistered(
            crate::cloud::DeviceKeyRegistered {
                request_id: vec![id; 16],
                generation: 1,
                seq,
                replace_all: true,
                entries: vec![],
            },
        ))
    };
    let revoked = |id: u8, seq: u64| {
        frame(Body::DeviceKeyRevoked(crate::cloud::DeviceKeyRevoked {
            request_id: vec![id; 16],
            generation: 1,
            seq,
            key_ids: vec![vec![7; 16]],
        }))
    };
    let resend = Duration::from_secs(300);
    let t0 = Instant::now();
    let mut q = UpQueue::default();
    for i in 1..=64u8 {
        q.push(sample_member_removed(i, i)).unwrap();
    }
    assert!(matches!(q.push(set(101, 1)), Err(QueueError::Full)));
    q.push(revoked(102, 1)).unwrap();
    q.ack(&req_id(64));
    q.ack(&req_id(63));
    q.push(set(103, 2)).unwrap();
    q.push(set(104, 3)).unwrap();
    // The 20 of T36.5 are full, and the two others go out all the same, the revocation first.
    let out = q.take_due(t0, resend);
    assert_eq!(out.len(), MAX_UP_PER_MINUTE + 2);
    assert_eq!(out[0], revoked(102, 1));
    assert!(out.contains(&set(104, 3)) && !out.contains(&set(103, 2)));

    // 60 in 60 s, and then none until the window moves on.
    let mut q = UpQueue::default();
    for n in 0..70u64 {
        q.push(set(1, n + 1)).unwrap();
        let sent = q.take_due(t0, resend).len();
        assert_eq!(sent, usize::from(n < 60), "frame {n}");
    }
    assert_eq!(q.next_due(t0, resend), Some(t0 + RATE_WINDOW));
    q.push(revoked(2, 99)).unwrap();
    assert!(
        q.take_due(t0, resend).is_empty(),
        "it waits, and is not dropped"
    );
    let later = q.take_due(t0 + RATE_WINDOW, resend);
    assert_eq!(later, [revoked(2, 99), set(1, 70)]);

    q.on_new_full_tunnel(&["cloud-view-v1".to_owned()]);
    assert_eq!(q.len(), 0, "this broker does not list the group");
}

// REQ: CLD-926 (§3 "The broker's features", §4.7) — the same for a request for the certificate of the
// DNS site: the newest one only, again on a new tunnel, and never to a broker without the group.
#[test]
fn cld_926_a_queued_certificate_request_waits_for_a_broker_that_knows_it() {
    let ask = |id: u8| {
        frame(Body::CertRequest(crate::hosted::CertRequest {
            request_id: vec![id; 16],
            csr: vec![0x30, id],
        }))
    };
    let (now, resend) = (Instant::now(), Duration::from_secs(300));
    let mut q = UpQueue::default();
    q.push(ask(1)).unwrap();
    q.push(ask(2)).unwrap();
    assert_eq!(q.take_due(now, resend), [ask(2)]);
    q.on_new_full_tunnel(&["hosted-certs-v1".to_owned()]);
    assert_eq!(q.take_due(now, resend), [ask(2)]);
    q.on_new_full_tunnel(&["cloud-view-v1".to_owned()]);
    assert_eq!(q.len(), 0);
    let empty = frame(Body::CertRequest(crate::hosted::CertRequest::default()));
    assert!(q.push(empty).is_err());

    // REQ: CLD-930 (§4.8) — the request for the UI's names stands beside the other, each goes only to a
    // broker that lists its group, and a newer one replaces its own kind.
    let both = [
        "hosted-certs-v1".to_owned(),
        "hosted-ui-certs-v1".to_owned(),
    ];
    q.push(ask(3)).unwrap();
    q.push_hosted_ui(ask(4)).unwrap();
    q.push_hosted_ui(ask(5)).unwrap();
    assert_eq!(q.take_due(now, resend), [ask(3), ask(5)]);
    q.on_new_full_tunnel(&both);
    assert_eq!(q.take_due(now, resend), [ask(3), ask(5)]);
    q.on_new_full_tunnel(&both[..1]);
    assert_eq!(q.take_due(now, resend), [ask(3)]);
    let other = frame(Body::Disconnect(crate::proto::Disconnect::default()));
    assert!(q.push_hosted_ui(other).is_err());
}

// REQ: CLD-926 (§4.7) — the answer to an outstanding request reaches the node once; a second one, and
// one to a request that this node did not make, are ignored and counted.
#[tokio::test]
async fn cld_926_only_the_answer_to_an_open_request_reaches_the_node() {
    use crate::hosted::{CertChain, CertRequest, HOSTED_CERTS_V1, status};
    let mut f = Fixture::with(Opts {
        features: vec![IDENTITY_V1.into(), HOSTED_CERTS_V1.into()],
        ..Opts::default()
    })
    .await;
    let mut events = f.tunnel.identity_events();
    let (_conn, mut ctrl, _) = up(&mut f).await;
    let ask = frame(Body::CertRequest(CertRequest {
        request_id: req_id(1),
        csr: vec![0x30, 1],
    }));
    f.tunnel.send_identity(ask).unwrap();
    let answer = |id: u8| CertChain {
        request_id: req_id(id),
        status: status::PENDING.into(),
        retry_after_s: 60,
        ..CertChain::default()
    };
    for id in [9, 1, 1] {
        ctrl.send(&frame(Body::CertChain(answer(id)))).await;
    }
    let got = tokio::time::timeout(WAIT, events.recv()).await;
    assert_eq!(got.unwrap(), Some(IdentityEvent::CertChain(answer(1))));
    let more = tokio::time::timeout(Duration::from_millis(300), events.recv()).await;
    assert!(more.is_err(), "{more:?}");
    f.tunnel.stop().await;
}

// REQ: CLD-922 (§6.4, §7.2) — "sync is off" goes before everything else of its groups and into a full
// queue, and stays until it is answered; an Accepted statement goes once, the newest only, and its
// owner sends it again; both only to a broker that lists the group.
#[test]
fn cld_922_switching_off_goes_first_and_a_statement_goes_once() {
    use crate::cloud::{AcceptedStatement, CloudSyncOff};
    let off = |id: u8| {
        frame(Body::CloudSyncOff(CloudSyncOff {
            request_id: vec![id; 16],
            signed: vec![1],
            sig: vec![2; 64],
        }))
    };
    let accepted = |v: u8| {
        frame(Body::AcceptedStatement(AcceptedStatement {
            signed: vec![v],
            sig: vec![2; 64],
        }))
    };
    let resend = Duration::from_secs(300);
    let now = Instant::now();
    let mut q = UpQueue::default();
    q.push(accepted(1)).unwrap();
    q.push(accepted(2)).unwrap();
    for i in 1..=63u8 {
        q.push(sample_member_removed(i, i)).unwrap();
    }
    assert!(matches!(
        q.push(sample_member_removed(99, 9)),
        Err(QueueError::Full)
    ));
    q.push(off(200)).unwrap();
    let out = q.take_due(now, resend);
    assert_eq!(out[0], off(200));
    assert!(out.contains(&accepted(2)) && !out.contains(&accepted(1)));

    // The statement has left the queue; the other one goes again on a new tunnel until its answer.
    let both = ["cloud-view-v1".to_owned()];
    q.on_new_full_tunnel(&both);
    let again = q.take_due(now + RATE_WINDOW, resend);
    assert_eq!(again[0], off(200));
    assert!(!again.contains(&accepted(2)));
    assert!(q.ack(&[200; 16]) && !q.ack(&[200; 16]));

    let mut q = UpQueue::default();
    q.push(off(1)).unwrap();
    q.push(accepted(1)).unwrap();
    q.on_new_full_tunnel(&["device-keys-v1".to_owned()]);
    assert_eq!(q.len(), 0);
}

// REQ: CLD-922 (§6.4) — a view's status reaches the node also when nothing was asked; the answer to a
// switching-off only once and only when it was asked.
#[tokio::test]
async fn cld_922_the_clouds_word_on_a_view_reaches_the_node() {
    use crate::cloud::{CLOUD_VIEW_V1, CloudSyncOff, CloudSyncOffResult, CloudViewStatus};
    let mut f = Fixture::with(Opts {
        features: vec![IDENTITY_V1.into(), CLOUD_VIEW_V1.into()],
        ..Opts::default()
    })
    .await;
    let mut events = f.tunnel.identity_events();
    let (_conn, mut ctrl, _) = up(&mut f).await;
    let none = CloudViewStatus {
        result: "view_none".into(),
        ..CloudViewStatus::default()
    };
    let off = frame(Body::CloudSyncOff(CloudSyncOff {
        request_id: req_id(1),
        signed: vec![1],
        sig: vec![2; 64],
    }));
    f.tunnel.send_identity(off).unwrap();
    let done = |id: u8| CloudSyncOffResult {
        request_id: req_id(id),
        result: "sync_off_recorded".into(),
    };
    ctrl.send(&frame(Body::CloudViewStatus(none.clone()))).await;
    for id in [9, 1, 1] {
        ctrl.send(&frame(Body::CloudSyncOffResult(done(id)))).await;
    }
    let mut got = Vec::new();
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(500), events.recv()).await {
        got.push(e);
    }
    assert_eq!(
        got,
        [
            IdentityEvent::CloudViewStatus(none),
            IdentityEvent::CloudSyncOffResult(done(1)),
        ]
    );
    f.tunnel.stop().await;
}
