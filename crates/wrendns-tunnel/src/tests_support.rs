// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — helpers shared by the behaviour tests of spec/14 §14.5.

use std::time::Duration;

use crate::fake_broker::fixture::{Fixture, SLUG, ids};
use crate::fake_broker::server::{BrokerConn, Control};
use crate::proto::{
    Body, BrokerHello, Close, Heartbeat, HeartbeatAck, NodeHello, TunnelFrame, frame,
};
use crate::status::State;

/// A good `BrokerHello` for the fixture's node.
pub fn broker_hello() -> BrokerHello {
    BrokerHello {
        protocol: 1,
        tenant_id: ids().tenant_id.to_vec(),
        slug: SLUG.into(),
        ca_rollover: None,
        renew_only: false,
        ..Default::default()
    }
}

pub fn hello_frame() -> TunnelFrame {
    frame(Body::BrokerHello(broker_hello()))
}

pub fn ack(seq: u64, lease_status: &str) -> TunnelFrame {
    frame(Body::HeartbeatAck(HeartbeatAck {
        seq,
        broker_time: now_ms(),
        lease_status: lease_status.into(),
    }))
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

pub fn close_frame(reason: &str) -> TunnelFrame {
    frame(Body::Close(Close {
        reason: reason.into(),
        ..Close::default()
    }))
}

pub const WAIT: Duration = Duration::from_secs(5);

/// Reads the node's frame, which must arrive within the wait.
pub async fn next(c: &mut Control) -> TunnelFrame {
    c.recv_within(WAIT)
        .await
        .expect("a frame in time")
        .expect("a frame")
}

pub async fn next_hello(c: &mut Control) -> NodeHello {
    match next(c).await.body {
        Some(Body::NodeHello(h)) => h,
        other => panic!("expected NodeHello, got {other:?}"),
    }
}

pub async fn next_heartbeat(c: &mut Control) -> Heartbeat {
    loop {
        match next(c).await.body {
            Some(Body::Heartbeat(h)) => return h,
            Some(Body::Close(c)) => panic!("unexpected Close {c:?}"),
            _ => {}
        }
    }
}

/// Accepts the node's connection and completes the start-up sequence: control stream, the node's
/// hello, the broker's hello. Returns the connection, the control stream and the node's hello.
pub async fn session(f: &mut Fixture) -> (BrokerConn, Control, NodeHello) {
    let mut conn = f.broker.accept().await;
    let mut ctl = conn.open_control().await;
    let hello = next_hello(&mut ctl).await;
    ctl.send(&hello_frame()).await;
    (conn, ctl, hello)
}

/// As [`session`], then reads and acknowledges the first heartbeat.
pub async fn up(f: &mut Fixture) -> (BrokerConn, Control, Heartbeat) {
    let (conn, mut ctl, _) = session(f).await;
    let hb = next_heartbeat(&mut ctl).await;
    ctl.send(&ack(hb.seq, "")).await;
    (conn, ctl, hb)
}

/// Polls until `cond` holds (up to five seconds).
pub async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

pub fn state(f: &Fixture) -> State {
    f.tunnel.status.state()
}

/// Reads frames until a `Close`, which it returns; `None` if the control stream ended first.
pub async fn until_close(c: &mut Control) -> Option<Close> {
    loop {
        match c.recv_within(WAIT).await {
            Ok(Some(TunnelFrame {
                body: Some(Body::Close(c)),
            })) => return Some(c),
            Ok(Some(_)) => {}
            Ok(None) => return None,
            Err(()) => panic!("no Close in time"),
        }
    }
}
