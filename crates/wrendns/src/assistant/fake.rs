// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; design section 13) - the fake model server, a test helper: hyper on
//! loopback, replaying scripted replies in order (event streams, statuses, a redirect, a stall)
//! and recording every request it gets. Like the real API it answers 405 to a method but `POST`,
//! 404 to a path but `/v1/messages`, 400 to a body that is not `application/json`, not JSON, or
//! not `"stream": true` (the client only streams), 401 to any key but the one it was given
//! (compared in constant time; its error text echoes the key it got, so a test proves the client
//! masks it), and 400 to a body holding `temperature`, `top_p` or `top_k`, as API version
//! 2026-10-21 does. No real API call runs in CI.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// One scripted reply.
#[derive(Debug, Clone)]
pub(crate) enum Reply {
    /// `200 text/event-stream` with these chunks, then the end of the body.
    Sse(Vec<String>),
    /// The chunks, then nothing more and no end (a stalled stream).
    Stall(Vec<String>),
    /// A status with headers and a body.
    Status(u16, Vec<(&'static str, String)>, String),
    /// The request is read in full, then the connection is closed with no response at all (the
    /// API got the request; the client never learns what it did).
    Hangup,
}

/// A request the fake server got.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub method: String,
    pub path: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// The running server; stops when dropped.
pub(crate) struct Fake {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    pub(crate) fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub(crate) fn request(&self, i: usize) -> Seen {
        self.seen.lock().unwrap()[i].clone()
    }

    pub(crate) async fn start(key: &str, replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        let key = Arc::new(key.to_owned());
        let (s2, q2) = (Arc::clone(&seen), Arc::clone(&queue));
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (seen, queue, key) = (Arc::clone(&s2), Arc::clone(&q2), Arc::clone(&key));
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (seen, queue, key) =
                            (Arc::clone(&seen), Arc::clone(&queue), Arc::clone(&key));
                        async move { answer(req, &seen, &queue, &key).await }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        Self { addr, seen, task }
    }
}

async fn answer(
    req: Request<Incoming>,
    seen: &Mutex<Vec<Seen>>,
    queue: &Mutex<VecDeque<Reply>>,
    key: &str,
) -> Result<Response<Chan>, std::io::Error> {
    let r = respond(req, seen, queue, key).await;
    // A service error makes hyper close the connection without writing a response.
    if r.status().as_u16() == HANGUP {
        return Err(std::io::Error::other("hang up"));
    }
    Ok(r)
}

/// The status [`respond`] gives for [`Reply::Hangup`]; [`answer`] turns it into a closed
/// connection.
const HANGUP: u16 = 599;

/// The reply to one request.
async fn respond(
    req: Request<Incoming>,
    seen: &Mutex<Vec<Seen>>,
    queue: &Mutex<VecDeque<Reply>>,
    key: &str,
) -> Response<Chan> {
    let headers = req.headers().clone();
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().to_vec())
        .unwrap_or_default();
    seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        headers: headers.clone(),
        body: body.clone(),
    });
    let error = |code: u16, kind: &str, message: &str| {
        let text =
            serde_json::json!({"type": "error", "error": {"type": kind, "message": message}});
        status(code, &[], &text.to_string())
    };
    if method != "POST" {
        return error(405, "invalid_request_error", "method not allowed");
    }
    if path != "/v1/messages" {
        return error(404, "not_found_error", "not found");
    }
    let json_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().starts_with("application/json"));
    if !json_type {
        return error(
            400,
            "invalid_request_error",
            "content-type must be application/json",
        );
    }
    let given = headers
        .get("x-api-key")
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_default();
    if !wrendns_api::auth::crypto::ct_eq(&given, key.as_bytes()) {
        // Echoes the key it got, so a test proves the client masks it in any error it keeps.
        let got = String::from_utf8_lossy(&given);
        return error(
            401,
            "authentication_error",
            &format!("invalid key {got} for this organization"),
        );
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return error(400, "invalid_request_error", "the body is not JSON");
    };
    if v["stream"] != serde_json::Value::Bool(true) {
        return error(400, "invalid_request_error", "this fake only streams");
    }
    if ["temperature", "top_p", "top_k"]
        .iter()
        .any(|k| v.get(*k).is_some())
    {
        return status(
            400,
            &[],
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"sampling parameters are removed"}}"#,
        );
    }
    let next = queue.lock().unwrap().pop_front();
    match next {
        Some(Reply::Status(code, hs, text)) => {
            let hs: Vec<(&str, &str)> = hs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            status(code, &hs, &text)
        }
        Some(Reply::Sse(chunks)) => stream(chunks, false),
        Some(Reply::Stall(chunks)) => stream(chunks, true),
        Some(Reply::Hangup) => status(HANGUP, &[], ""),
        None => status(
            500,
            &[],
            r#"{"type":"error","error":{"type":"api_error","message":"no reply scripted"}}"#,
        ),
    }
}

fn status(code: u16, headers: &[(&str, &str)], text: &str) -> Response<Chan> {
    let (tx, rx) = mpsc::channel(1);
    let _ = tx.try_send(Bytes::from(text.to_owned()));
    drop(tx);
    let mut r = Response::builder()
        .status(code)
        .header("content-type", "application/json");
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.body(Chan(rx)).unwrap()
}

fn stream(chunks: Vec<String>, stall: bool) -> Response<Chan> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        for c in chunks {
            if tx.send(Bytes::from(c)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        if stall {
            // Hold the stream open, sending nothing.
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            drop(tx);
        }
    });
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Chan(rx))
        .unwrap()
}

/// A body fed from a channel.
pub(crate) struct Chan(mpsc::Receiver<Bytes>);

impl Body for Chan {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|o| o.map(|b| Ok(Frame::data(b))))
    }
}

/// An event in the wire format.
pub(crate) fn ev(name: &str, data: &serde_json::Value) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

/// A whole text reply from `model`, with its usage.
pub(crate) fn text_reply(model: &str, text: &str, input: u64, output: u64) -> Vec<String> {
    use serde_json::json;
    vec![
        ev(
            "message_start",
            &json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": null, "usage": {"input_tokens": input, "output_tokens": 1}}}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ),
        ev("ping", &json!({"type": "ping"})),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 0}),
        ),
        ev(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": output}}),
        ),
        ev("message_stop", &json!({"type": "message_stop"})),
    ]
}
