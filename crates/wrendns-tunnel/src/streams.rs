// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the node's side of every stream the broker opens (spec/14 §2.2, §2.5, §6.1,
//! §7.1, §9): the control stream's start, relayed streams, and blob streams. Every refusal is an
//! HTTP response with the reason header, never a reset, except the streams the rules end with
//! `RST_STREAM`.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use http_body_util::channel::Channel;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Notify;

use crate::conn::{Conn, GaugeKind, RelayedStream, StreamGuard, budget_gauge};
use crate::proto::Body as FrameBody;
use crate::proto::reason as reason_code;
use crate::relay::{self, Budget, Refusal, RelayHeader};
use crate::status::Metrics;

/// What the node holds of the caller's bytes the inner side has not read, per relayed stream, for
/// every class (§7.1).
pub(crate) const INBOUND_CAP: usize = 16 * 1024;

/// The most offers of the broker a connection tracks at once, ended ones included (they stay for
/// the 404-versus-503 rule): past it an offer is refused as `blob_limit`.
pub(crate) const MAX_TRACKED_OFFERS: usize = 64;

pub(crate) type RespBody = BoxBody<Bytes, h2::Error>;

fn empty() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|e: Infallible| match e {})
        .boxed()
}

fn refuse(status: StatusCode, reason: &str, detail: Option<&str>) -> Response<RespBody> {
    let mut b = Response::builder()
        .status(status)
        .header("wrendns-reason", reason);
    if let Some(d) = detail {
        b = b.header("wrendns-detail", d);
    }
    b.body(empty()).unwrap_or_else(|_| Response::new(empty()))
}

fn ok_full(b: Bytes) -> Response<RespBody> {
    Response::new(Full::new(b).map_err(|e: Infallible| match e {}).boxed())
}

fn cancel() -> h2::Error {
    h2::Error::from(h2::Reason::CANCEL)
}

/// The service: called once per stream, in its own task.
pub(crate) async fn handle(
    conn: Arc<Conn>,
    req: Request<Incoming>,
) -> Result<Response<RespBody>, h2::Error> {
    let seq = conn.accepted.fetch_add(1, Ordering::AcqRel) + 1;
    if seq > conn.boundary.load(Ordering::Acquire) {
        // A stream above the boundary was not processed (RFC 9113 §8.7): refuse it unread.
        Metrics::bump(&conn.metrics().refused_after_close);
        return Err(h2::Error::from(h2::Reason::REFUSED_STREAM));
    }
    let path = req.uri().path().to_owned();
    let m = req.method().clone();
    if m == Method::POST && path == "/tunnel/v1/control" {
        return Ok(control(&conn, req));
    }
    // No stream of another kind before the hellos, and never a second control stream (§3.1).
    if !conn.hello_done.load(Ordering::Acquire) {
        conn.protocol_error("a stream before the hellos").await;
        return Ok(refuse(StatusCode::BAD_REQUEST, "protocol_error", None));
    }
    if m == Method::POST && path == "/tunnel/v1/relay" {
        return Ok(relay_stream(&conn, req).await);
    }
    if let Some(h) = path.strip_prefix("/tunnel/v1/blob/") {
        let Some(hash) = parse_hash(h) else {
            return Ok(refuse(StatusCode::NOT_FOUND, "blob_unknown", None));
        };
        if m == Method::GET {
            return Ok(blob_get(&conn, hash));
        }
        if m == Method::PUT {
            return blob_put(&conn, hash, req.into_body()).await;
        }
    }
    // Not a code of §11 of its own: a stream the node does not serve is a protocol fault.
    Ok(refuse(
        StatusCode::NOT_FOUND,
        reason_code::PROTOCOL_ERROR,
        None,
    ))
}

fn parse_hash(h: &str) -> Option<[u8; 32]> {
    if h.len() != 64 || !h.is_ascii() {
        return None;
    }
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(o)
}

// ---- the control stream ------------------------------------------------------------------

fn control(conn: &Arc<Conn>, req: Request<Incoming>) -> Response<RespBody> {
    if conn.control_seen.swap(true, Ordering::AcqRel) {
        // Never a second control stream.
        let c = Arc::clone(conn);
        tokio::spawn(async move { c.protocol_error("a second control stream").await });
        return refuse(StatusCode::BAD_REQUEST, "protocol_error", None);
    }
    // One deep: the node's outbound queue is the 16 frames of the mpsc and nothing more (§7.1).
    let (tx, body) = Channel::<Bytes, h2::Error>::new(1);
    conn.control_started.notify_one();
    let c = Arc::clone(conn);
    tokio::spawn(crate::client::control_task(c, req.into_body(), tx));
    // Status 200 and no header beyond the pseudo-headers (§3.1).
    Response::new(body.boxed())
}

// ---- relayed streams ---------------------------------------------------------------------

async fn read_relay_header(body: &mut Incoming) -> Result<(RelayHeader, Bytes), Refusal> {
    let mut buf = BytesMut::new();
    loop {
        if let Some(n) = relay::total_len(&buf)? {
            if buf.len() >= n {
                let (h, _) = relay::parse(&buf[..n])?;
                let rest = buf.split_off(n).freeze();
                return Ok((h, rest));
            }
        }
        match body.frame().await {
            Some(Ok(f)) => {
                if let Ok(d) = f.into_data() {
                    buf.extend_from_slice(&d);
                }
            }
            _ => return Err(Refusal::Malformed),
        }
    }
}

async fn relay_stream(conn: &Arc<Conn>, req: Request<Incoming>) -> Response<RespBody> {
    let mut body = req.into_body();
    let sh = &conn.sh;
    let to = sh.cfg.timeouts.relay_header;
    let refuse_header = |r: Refusal| {
        sh.status.metrics.header_refused(r);
        refuse(
            StatusCode::BAD_REQUEST,
            "relay_header_refused",
            Some(r.as_str()),
        )
    };
    let (header, rest) = match tokio::time::timeout(to, read_relay_header(&mut body)).await {
        Ok(Ok(x)) => x,
        Ok(Err(r)) => return refuse_header(r),
        Err(_) => return refuse_header(Refusal::Malformed),
    };
    let (table, own_name) = (
        sh.table
            .read()
            .map_or_else(|_| sh.cfg.table.clone(), |t| t.clone()),
        sh.own_name.read().ok().and_then(|n| n.clone()),
    );
    // REQ: CLD-930 (§4.8 "Routing") — the neutral label is this node's too, renamed or not.
    let ids = &sh.cfg.ids;
    let label = crate::hosted::node_label(&ids.cluster_id, &ids.node_id);
    let own = [label.as_str(), own_name.as_deref().unwrap_or(&label)];
    let class =
        match relay::admit_named(&header, &table, &own, &sh.cfg.binding.slug, &sh.cfg.suffix) {
            Ok(c) => c,
            Err(r) => return refuse_header(r),
        };
    let (limit, reason) = match class.budget {
        Budget::Dns => (sh.cfg.limits.dns, "budget_dns"),
        Budget::Ui => (sh.cfg.limits.ui, "budget_ui"),
    };
    let grace = sh.cfg.timeouts.reset_grace;
    let Some(guard) =
        StreamGuard::take_after_resets(&sh.status, budget_gauge(class.budget), limit, grace).await
    else {
        // A stream past its budget is refused with a counted reason, never queued.
        let m = conn.metrics();
        match class.budget {
            Budget::Dns => Metrics::bump(&m.refused_dns),
            Budget::Ui => Metrics::bump(&m.refused_ui),
        }
        return refuse(StatusCode::SERVICE_UNAVAILABLE, reason, None);
    };
    // Two one-way pipes, so that each direction has its own size (§7.1): inbound (the caller's
    // bytes the inner side has not read) is 16 KiB for every class; the node's own send queue is
    // 16 KiB for DNS and 256 KiB for UI, and the pipe, the read chunk and the one-deep response
    // channel together stay inside that figure.
    let cap = match class.budget {
        Budget::Dns => 16 * 1024,
        Budget::Ui => 256 * 1024,
    };
    let chunk = (cap / 4).min(16 * 1024);
    let (in_inner, mut to_inner) = tokio::io::duplex(INBOUND_CAP);
    let (out_inner, mut from_inner) = tokio::io::duplex(cap / 2);
    let inner = crate::conn::PipeIo::new(in_inner, out_inner);
    let (tx, resp) = crate::pipe_body::pipe(1);
    let abort = Arc::new(Notify::new());
    conn.active.fetch_add(1, Ordering::AcqRel);
    let stall = sh.cfg.timeouts.unread_stall;
    // The place is counted out at the reset, not when the inner session ends (§2.2, C14), and the
    // outbound task tells the inbound one that the stream is gone.
    let slot = guard.handle();
    let gone = Arc::new(Notify::new());
    // The caller's bytes into the inner stream. A stream whose inbound data the inner side leaves
    // unread for 10 s is reset with CANCEL and counted (§7.1).
    let (c_in, a_in, gone_in, slot_in) = (
        Arc::clone(conn),
        Arc::clone(&abort),
        Arc::clone(&gone),
        slot.clone(),
    );
    tokio::spawn(async move {
        let mut chunk = rest;
        loop {
            if !chunk.is_empty() {
                let write = tokio::time::timeout(stall, to_inner.write_all(&chunk));
                let written = tokio::select! {
                    w = write => w,
                    () = gone_in.notified() => return,
                };
                match written {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {
                        Metrics::bump(&c_in.metrics().unread_resets);
                        a_in.notify_one();
                        return;
                    }
                }
            }
            match body.frame().await {
                Some(Ok(f)) => chunk = f.into_data().unwrap_or_default(),
                Some(Err(_)) => {
                    // RST_STREAM read (any code): free the place now, then end both halves.
                    slot_in.release();
                    a_in.notify_one();
                    return;
                }
                None => break,
            }
        }
        let _ = to_inner.shutdown().await;
    });
    // The node's bytes out.
    let c_out = Arc::clone(conn);
    let a_out = Arc::clone(&abort);
    tokio::spawn(async move {
        let mut buf = vec![0u8; chunk];
        loop {
            tokio::select! {
                () = a_out.notified() => {
                    tx.abort(cancel());
                    break;
                }
                // hyper dropped the body: it read RST_STREAM for this stream (or the connection
                // ended). Free the place and end both halves, whatever the inner side is doing.
                () = tx.closed() => {
                    slot.release();
                    gone.notify_one();
                    break;
                }
                n = from_inner.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            // The body is gone: the stream was reset. Write nothing more.
                            slot.release();
                            gone.notify_one();
                            break;
                        }
                    }
                }
            }
        }
        c_out.active.fetch_sub(1, Ordering::AcqRel);
    });
    sh.acceptor.accept(RelayedStream::new(
        inner,
        header,
        class,
        abort,
        Arc::clone(&sh.status),
        guard,
    ));
    Response::new(resp.boxed())
}

// ---- blob streams ------------------------------------------------------------------------

/// `GET`: the broker fetches an object the node offered.
fn blob_get(conn: &Arc<Conn>, hash: [u8; 32]) -> Response<RespBody> {
    let sh = &conn.sh;
    let (source, file) = {
        let Ok(mut b) = conn.blob.lock() else {
            return refuse(StatusCode::NOT_FOUND, "blob_unknown", None);
        };
        let Some(o) = b.outbound.get_mut(&hash).filter(|o| !o.ended) else {
            return refuse(StatusCode::NOT_FOUND, "blob_unknown", None);
        };
        o.streams += 1;
        if o.streams > 3 {
            Metrics::bump(&conn.metrics().refused_blob);
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "blob_offer_streams", None);
        }
        let source = (o.body.clone(), o.withdrawn.subscribe());
        // REQ: CLD-924 — a file goes on one stream at a time.
        let twice = (o.file.as_ref()).is_some_and(|f| f.running.load(Ordering::Acquire));
        if twice || b.gets_active >= sh.cfg.limits.blob_each_way {
            Metrics::bump(&conn.metrics().refused_blob);
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "budget_blob", None);
        }
        let file = b.outbound.get_mut(&hash).and_then(|o| o.file.as_mut());
        let file = file.map(|f| {
            f.running.store(true, Ordering::Release);
            let again = std::mem::replace(&mut f.served, true).then(|| Arc::clone(&f.again));
            (Arc::clone(&f.running), again)
        });
        b.gets_active += 1;
        (source, file)
    };
    // Asked outside the lock of the offers: the offerer takes its own lock first, then this one.
    let again = file.as_ref().and_then(|(_, again)| again.clone());
    let mut running = file.map(|(running, _)| running);
    if again.is_some_and(|may| !may()) {
        if let Some(r) = running {
            r.store(false, Ordering::Release);
        }
        if let Ok(mut b) = conn.blob.lock() {
            b.gets_active = b.gets_active.saturating_sub(1);
        }
        Metrics::bump(&conn.metrics().refused_blob);
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "budget_blob", None);
    }
    let guard = StreamGuard::take(&sh.status, GaugeKind::Blob, u64::MAX);
    let (mut tx, body) = Channel::<Bytes, h2::Error>::new(4);
    let c = Arc::clone(conn);
    c.active.fetch_add(1, Ordering::AcqRel);
    tokio::spawn(async move {
        let _guard = guard;
        let (source, mut withdrawn) = source;
        // The send buffer of a blob stream is 64 KiB: four frames of 16 KiB queue at most.
        // What is read ahead is one frame more, whatever the object's size.
        let mut at = 0u64;
        loop {
            match source.read(at, 16 * 1024).await {
                Ok(chunk) if chunk.is_empty() => {
                    // Before the end can be read: the next stream is not refused for this one.
                    if let Some(r) = running.take() {
                        r.store(false, Ordering::Release);
                    }
                    drop(tx);
                    break;
                }
                Ok(chunk) => {
                    at += chunk.len() as u64;
                    tokio::select! {
                        // REQ: CLD-924 — a file whose offer is over goes no further, also while the
                        // send waits for room.
                        biased;
                        () = taken_back(&mut withdrawn) => {
                            tx.abort(h2::Reason::CANCEL.into());
                            break;
                        }
                        sent = tx.send_data(Bytes::from(chunk)) => if sent.is_err() {
                            break;
                        }
                    }
                }
                // A short object must not look like a whole one.
                Err(_) => {
                    tx.abort(h2::Reason::INTERNAL_ERROR.into());
                    break;
                }
            }
        }
        if let Some(r) = running {
            r.store(false, Ordering::Release);
        }
        if let Ok(mut b) = c.blob.lock() {
            b.gets_active = b.gets_active.saturating_sub(1);
        }
        c.active.fetch_sub(1, Ordering::AcqRel);
    });
    Response::new(body.boxed())
}

/// Waits until the offer of a file is over. An offer of bytes never says so, and its streams go on.
async fn taken_back(withdrawn: &mut tokio::sync::watch::Receiver<bool>) {
    if withdrawn.wait_for(|w| *w).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// What a `PUT` found for its hash.
enum Standing {
    Offer { kind: String, size: u64 },
    TooManyStreams,
    Ended,
    None,
}

fn standing(conn: &Conn, hash: &[u8; 32]) -> Standing {
    let Ok(mut b) = conn.blob.lock() else {
        return Standing::None;
    };
    match b.inbound.get_mut(hash) {
        None => Standing::None,
        Some(o) if o.ended => Standing::Ended,
        Some(o) => {
            // Every stream opened for an offer counts, refused ones included.
            o.streams += 1;
            if o.streams > 3 {
                Standing::TooManyStreams
            } else {
                Standing::Offer {
                    kind: o.kind.clone(),
                    size: o.size,
                }
            }
        }
    }
}

/// How a `PUT` stream failed in transport (the offer stands; the third failure ends it).
async fn put_transport_failure(conn: &Arc<Conn>, hash: [u8; 32]) {
    let third = conn
        .blob
        .lock()
        .ok()
        .and_then(|b| b.inbound.get(&hash).map(|o| o.streams >= 3 && !o.ended))
        .unwrap_or(false);
    if third {
        conn.finish_in_offer(hash, false, "blob_stalled").await;
    }
}

/// `PUT`: the broker delivers an object it offered.
async fn blob_put(
    conn: &Arc<Conn>,
    hash: [u8; 32],
    mut body: Incoming,
) -> Result<Response<RespBody>, h2::Error> {
    let sh = &conn.sh;
    // The PUT race: the stream may arrive before the control task has read the offer.
    let hold_until = Instant::now() + sh.cfg.timeouts.put_hold;
    let st = loop {
        match standing(conn, &hash) {
            Standing::None if Instant::now() < hold_until => {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            s => break s,
        }
    };
    let (kind, size) = match st {
        Standing::Offer { kind, size } => (kind, size),
        Standing::TooManyStreams => {
            Metrics::bump(&conn.metrics().refused_blob);
            return Ok(refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "blob_offer_streams",
                None,
            ));
        }
        Standing::Ended | Standing::None => {
            return Ok(refuse(StatusCode::NOT_FOUND, "blob_unknown", None));
        }
    };
    let over = conn.blob.lock().map_or(true, |mut b| {
        if b.puts_active >= sh.cfg.limits.blob_each_way {
            true
        } else {
            b.puts_active += 1;
            false
        }
    });
    if over {
        Metrics::bump(&conn.metrics().refused_blob);
        // A refused stream is a transport failure of the offer.
        put_transport_failure(conn, hash).await;
        return Ok(refuse(StatusCode::SERVICE_UNAVAILABLE, "budget_blob", None));
    }
    let guard = StreamGuard::take(&sh.status, GaugeKind::Blob, u64::MAX);
    conn.active.fetch_add(1, Ordering::AcqRel);
    let res = read_put(conn, hash, &kind, size, &mut body).await;
    if let Ok(mut b) = conn.blob.lock() {
        b.puts_active = b.puts_active.saturating_sub(1);
    }
    conn.active.fetch_sub(1, Ordering::AcqRel);
    drop(guard);
    res
}

async fn read_put(
    conn: &Arc<Conn>,
    hash: [u8; 32],
    kind: &str,
    size: u64,
    body: &mut Incoming,
) -> Result<Response<RespBody>, h2::Error> {
    let stall = conn.sh.cfg.timeouts.blob_stall;
    let want = usize::try_from(size).unwrap_or(usize::MAX);
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(stall, body.frame()).await {
            Err(_) | Ok(Some(Err(_))) => {
                // A stall or a reset: a transport failure; the offer stands.
                put_transport_failure(conn, hash).await;
                return Err(cancel());
            }
            Ok(None) => break,
            Ok(Some(Ok(f))) => {
                if let Ok(d) = f.into_data() {
                    if buf.len() + d.len() > want {
                        // More than `size`: stop at size + 1, reset with CANCEL, the offer ends.
                        conn.finish_in_offer(hash, false, "blob_size_mismatch")
                            .await;
                        return Err(cancel());
                    }
                    buf.extend_from_slice(&d);
                }
            }
        }
    }
    let fail = |reason: &'static str| async move {
        conn.finish_in_offer(hash, false, reason).await;
        Ok(refuse(StatusCode::BAD_REQUEST, reason, None))
    };
    if buf.len() != want {
        return fail("blob_size_mismatch").await;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &buf);
    if digest.as_ref() != hash {
        return fail("blob_hash_mismatch").await;
    }
    // The offer may have ended while the body was in flight (expired, or stalled by a third stream),
    // and two streams of one offer may both have reached this point: only the one that ends the
    // offer stores, and the others answer as for an unknown offer.
    if !conn.claim_in_offer(&hash) {
        return Ok(refuse(StatusCode::NOT_FOUND, "blob_unknown", None));
    }
    if conn.sh.blobs.store(kind, buf).is_err() {
        conn.done_in_offer(hash, false, "blob_invalid").await;
        return Ok(refuse(StatusCode::BAD_REQUEST, "blob_invalid", None));
    }
    conn.done_in_offer(hash, true, "").await;
    Ok(ok_full(Bytes::new()))
}

/// Applies a `BlobOffer` from the broker (§2.5).
pub(crate) async fn on_offer(conn: &Arc<Conn>, o: crate::proto::BlobOffer) {
    let Ok(hash) = <[u8; 32]>::try_from(o.sha256.as_slice()) else {
        return;
    };
    // At most 16 outstanding; a second offer of a hash still outstanding is ignored.
    let (dup, outstanding, tracked) = {
        let Ok(b) = conn.blob.lock() else { return };
        (
            b.inbound.get(&hash).is_some_and(|x| !x.ended),
            b.inbound.values().filter(|x| !x.ended).count(),
            b.inbound.len(),
        )
    };
    if dup {
        return;
    }
    if outstanding >= 16 || tracked >= MAX_TRACKED_OFFERS {
        conn.refuse_offer(&o, "blob_limit").await;
        return;
    }
    let Some(cap) = conn.sh.blobs.kind_cap(&o.kind) else {
        conn.refuse_offer(&o, "blob_kind_unknown").await;
        return;
    };
    if o.size > cap {
        conn.refuse_offer(&o, "blob_too_large").await;
        return;
    }
    if let Ok(mut b) = conn.blob.lock() {
        b.inbound.insert(
            hash,
            crate::conn::InOffer {
                kind: o.kind,
                size: o.size,
                deadline: Instant::now() + conn.sh.cfg.timeouts.blob_valid,
                streams: 0,
                ended: false,
            },
        );
    }
}

/// Applies a `BlobDone` from the broker: it answers one of the node's offers, or is ignored and
/// counted (§2.5).
pub(crate) fn on_done(conn: &Conn, d: &crate::proto::BlobDone) {
    let Ok(hash) = <[u8; 32]>::try_from(d.sha256.as_slice()) else {
        return;
    };
    let answered = conn
        .blob
        .lock()
        .ok()
        .and_then(|mut b| b.outbound.remove(&hash));
    let known = answered.map(|mut o| o.over()).is_some();
    if known {
        if !d.ok {
            conn.metrics().blob_failed(&d.reason);
        }
    } else {
        Metrics::bump(&conn.metrics().blob_done_ignored);
        Metrics::bump(&conn.metrics().frames_ignored);
    }
}

/// Offers an object to the broker (`BlobOffer`); the broker then `GET`s it. At most 16 may be
/// outstanding.
pub(crate) async fn offer_out(
    conn: &Arc<Conn>,
    kind: &str,
    bytes: Vec<u8>,
) -> Result<[u8; 32], ()> {
    if bytes.is_empty() || kind.len() > 64 {
        return Err(());
    }
    let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(d.as_ref());
    let size = bytes.len() as u64;
    let body = crate::conn::OutBody::Bytes(Arc::new(bytes));
    offer_body(conn, kind, hash, size, body, None)?;
    Ok(hash)
}

/// REQ: CLD-924 (`spec/14` §6.5) — offers an open file whose SHA-256 and size the caller took from the same
/// open file. It is read as the broker fetches it, never whole.
pub(crate) fn offer_file(
    conn: &Arc<Conn>,
    kind: &str,
    file: std::fs::File,
    hash: [u8; 32],
    size: u64,
    again: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<(), ()> {
    if size == 0 || kind.len() > 64 {
        return Err(());
    }
    let body = crate::conn::OutBody::File(Arc::new(file), size);
    let used = crate::conn::FileUse {
        running: Arc::default(),
        served: false,
        again,
    };
    offer_body(conn, kind, hash, size, body, Some(used))
}

fn offer_body(
    conn: &Arc<Conn>,
    kind: &str,
    hash: [u8; 32],
    size: u64,
    body: crate::conn::OutBody,
    file: Option<crate::conn::FileUse>,
) -> Result<(), ()> {
    {
        let mut b = conn.blob.lock().map_err(|_| ())?;
        if b.outbound.contains_key(&hash) || b.outbound.len() >= 16 {
            return Err(());
        }
        b.outbound.insert(
            hash,
            crate::conn::OutOffer {
                body,
                sent: Instant::now(),
                streams: 0,
                ended: false,
                withdrawn: tokio::sync::watch::Sender::new(false),
                file,
            },
        );
    }
    if !conn.try_queue(crate::proto::frame(FrameBody::BlobOffer(
        crate::proto::BlobOffer {
            kind: kind.to_owned(),
            sha256: hash.to_vec(),
            size,
        },
    ))) {
        // A full queue: the offer is not made, and nothing waits for room.
        if let Ok(mut b) = conn.blob.lock() {
            b.outbound.remove(&hash);
        }
        return Err(());
    }
    Ok(())
}
