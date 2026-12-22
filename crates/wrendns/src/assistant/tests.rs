// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2 AC1, AC5, AC6) - the client and the call against the fake model server:
//! headers and the key only to it, a call past a cap refused before it is sent, 429 retried after
//! `retry-after` with a new reservation, 401 not retried, a cut or stalled stream keeping its
//! reservation, a costlier fallback priced at its model, an oversized event, a redirect not
//! followed.

#![allow(clippy::many_single_char_names)] // a fake server, a stream, a plan and a result

use std::sync::Mutex;
use std::time::Duration;

use serde_json::json;
use tokio::time::Instant;
use wrendns_config::{AssistantConfig, AssistantEffort, AssistantModel};
use zeroize::Zeroizing;

use super::call::{Books, Done, Failure, Plan, call};
use super::client::{ApiKey, CallError, Client, Endpoint};
use super::fake::{Fake, Reply, ev, text_reply};
use super::ledger::{Caps, Refusal};
use super::price::{self, NANO};
use super::request::{self, Prefix};

/// The key planted in the fake server: it must reach only the fake server's header.
const KEY: &str = "planted-model-key-5a1f";
const NOW: i64 = 1_797_595_200;

fn client(f: &Fake) -> Client {
    Client::new(
        Endpoint::from_base(&f.base()).unwrap(),
        crate::node_resolver::shared(),
    )
    .unwrap()
}

fn key() -> ApiKey {
    ApiKey::new(Zeroizing::new(KEY.to_owned()))
}

fn plan(caps: Caps) -> Plan {
    let prefix = Prefix::new(
        vec![
            json!({"name": "ask_user", "description": "Ask.", "input_schema": {"type": "object", "properties": {}, "additionalProperties": false}}),
        ],
        "You help with DNS.",
    );
    Plan {
        person: "1".into(),
        model: "claude-sonnet-5-5".into(),
        max_tokens: request::MAX_TOKENS,
        body: request::body(
            &prefix,
            AssistantModel::Sonnet55,
            AssistantEffort::Medium,
            &[json!({"role": "user", "content": "Phone Link can't see my phone"})],
        ),
        conversation_spent: 0,
        conversation_budget: NANO / 2,
        caps,
        deadline: Instant::now() + Duration::from_secs(60),
    }
}

fn roomy() -> Caps {
    Caps {
        month: 100 * NANO,
        day: 20 * NANO,
    }
}

async fn run(f: &Fake, books: &Mutex<Books>, p: &Plan) -> Result<Done, Failure> {
    let c = client(f);
    let mut on = |_: &super::sse::Event| {};
    call(&c, &key(), books, p, &|| NOW, &mut on).await
}

fn spent(books: &Mutex<Books>) -> (u64, u64) {
    let s = books.lock().unwrap().ledger.snapshot(NOW);
    (s.month_spent, s.month_reserved)
}

fn status_reply(code: u16, retry_after: Option<&str>, kind: &str, extra: &str) -> Reply {
    Reply::Status(
        code,
        retry_after
            .map(|r| vec![("retry-after", r.to_owned())])
            .unwrap_or_default(),
        format!(r#"{{"type":"error","error":{{"type":"{kind}","message":"m"{extra}}}}}"#),
    )
}

#[test]
fn agt_904_off_or_without_key_or_cap_runs_nothing() {
    let on = AssistantConfig {
        enabled: true,
        monthly_cap_usd: Some(5.0),
        ..AssistantConfig::default()
    };
    assert!(super::runtime_needed(&on, true));
    assert!(!super::runtime_needed(&on, false), "no key");
    assert!(
        !super::runtime_needed(
            &AssistantConfig {
                enabled: false,
                ..on.clone()
            },
            true
        ),
        "off"
    );
    assert!(
        !super::runtime_needed(
            &AssistantConfig {
                monthly_cap_usd: None,
                ..on.clone()
            },
            true
        ),
        "no cap"
    );
    assert!(
        !super::runtime_needed(
            &AssistantConfig {
                monthly_cap_usd: Some(0.0),
                ..on
            },
            true
        ),
        "a zero cap"
    );
}

#[tokio::test]
async fn agt_904_a_streamed_reply_is_assembled_and_settled_at_its_cost() {
    let f = Fake::start(
        KEY,
        vec![Reply::Sse(text_reply(
            "claude-sonnet-5-5",
            "Check the firewall.",
            1_200,
            40,
        ))],
    )
    .await;
    let books = Mutex::new(Books::default());
    let d = run(&f, &books, &plan(roomy())).await.unwrap();
    assert_eq!(d.message.content[0]["text"], "Check the firewall.");
    assert_eq!(d.message.stop_reason.as_deref(), Some("end_turn"));
    // message_delta's usage is cumulative: 40 output tokens, not 41.
    assert_eq!(d.message.usage.output_tokens, 40);
    assert_eq!(d.cost.nanos, 1_200 * 2_000 + 40 * 10_000);
    assert_eq!(
        spent(&books),
        (d.cost.nanos, 0),
        "the difference was released"
    );
    // The request: the key in x-api-key, the pinned version, the fallback beta, a stream.
    let r = f.request(0);
    assert_eq!(r.headers["x-api-key"], KEY);
    assert_eq!(r.headers["anthropic-version"], "2026-10-21");
    assert_eq!(
        r.headers["anthropic-beta"],
        "server-side-fallback-2026-07-01"
    );
    assert_eq!(r.headers["accept"], "text/event-stream");
    let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["stream"], true);
    assert!(
        !String::from_utf8_lossy(&r.body).contains(KEY),
        "the key is never in the body"
    );
}

#[tokio::test]
async fn agt_904_tool_calls_and_thinking_are_kept_as_sent() {
    let s = vec![
        ev(
            "message_start",
            &json!({"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-5", "usage": {"input_tokens": 10, "output_tokens": 1}}}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Look at the log."}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "sig=="}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 0}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_1", "name": "search_queries", "input": {}}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"client\":"}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": " \"DEVICE_1\"}"}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 1}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_2", "name": "health", "input": {}}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 2}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 3, "content_block": {"type": "tool_use", "id": "toolu_3", "name": "top_items", "input": {}}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 3, "delta": {"type": "input_json_delta", "partial_json": "{\"kind\": tru"}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 3}),
        ),
        ev(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 30}}),
        ),
        ev("message_stop", &json!({"type": "message_stop"})),
    ];
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let d = run(&f, &books, &plan(roomy())).await.unwrap();
    let c = &d.message.content;
    assert_eq!(c[0]["thinking"], "Look at the log.");
    assert_eq!(c[0]["signature"], "sig==", "passed back unchanged");
    assert_eq!(c[1]["input"], json!({"client": "DEVICE_1"}));
    assert_eq!(
        c[2]["input"],
        json!({}),
        "an empty input is an empty object"
    );
    assert_eq!(
        d.message.bad_tool_input,
        vec![3],
        "a broken input is never run"
    );
    assert_eq!(d.message.stop_reason.as_deref(), Some("tool_use"));
}

#[tokio::test]
async fn agt_904_a_call_past_a_cap_is_refused_before_it_is_sent() {
    let f = Fake::start(
        KEY,
        vec![Reply::Sse(text_reply("claude-sonnet-5-5", "x", 1, 1))],
    )
    .await;
    let books = Mutex::new(Books::default());
    // The month cap is under one call's worst case at the ceiling (16,000 output at $25/MTok).
    let r = run(
        &f,
        &books,
        &plan(Caps {
            month: NANO / 10,
            day: NANO,
        }),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Month { .. })),
        "{r:?}"
    );
    // The daily budget.
    let r = run(
        &f,
        &books,
        &plan(Caps {
            month: 100 * NANO,
            day: NANO / 10,
        }),
    )
    .await
    .unwrap_err();
    assert!(matches!(r, Failure::Refused(Refusal::Day { .. })), "{r:?}");
    // The conversation budget, at the requested model's price.
    let mut p = plan(roomy());
    p.conversation_spent = NANO / 2 - NANO / 100;
    let r = run(&f, &books, &p).await.unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Conversation { .. })),
        "{r:?}"
    );
    assert_eq!(f.count(), 0, "nothing was sent");
    assert_eq!(spent(&books), (0, 0));
}

#[tokio::test]
async fn agt_904_429_is_retried_after_retry_after_with_a_new_reservation() {
    let f = Fake::start(
        KEY,
        vec![
            status_reply(429, Some("1"), "rate_limit_error", ""),
            Reply::Sse(text_reply("claude-sonnet-5-5", "ok", 10, 10)),
        ],
    )
    .await;
    let books = Mutex::new(Books::default());
    let t = std::time::Instant::now();
    let d = run(&f, &books, &plan(roomy())).await.unwrap();
    assert!(
        t.elapsed() >= Duration::from_secs(1),
        "waited for retry-after"
    );
    assert_eq!(d.attempts, 2);
    assert_eq!(f.count(), 2);
    // The 429 was released, the success charged its cost: nothing is left reserved.
    assert_eq!(spent(&books), (d.cost.nanos, 0));
}

#[tokio::test]
async fn agt_904_529_retried_twice_only_and_spend_cap_429_never() {
    let busy = || status_reply(529, Some("0"), "overloaded_error", "");
    let f = Fake::start(KEY, vec![busy(), busy(), busy(), busy()]).await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::Status { status: 529, .. },
                charged: 0
            }
        ),
        "{r:?}"
    );
    assert_eq!(f.count(), 3, "the first attempt and two retries");
    assert_eq!(spent(&books), (0, 0));
    let cap = status_reply(
        429,
        None,
        "rate_limit_error",
        r#","details":{"error_code":"enforced_spend_limit_reached"}"#,
    );
    let f = Fake::start(KEY, vec![cap]).await;
    assert!(run(&f, &books, &plan(roomy())).await.is_err());
    assert_eq!(f.count(), 1, "Anthropic's spend cap is not retried");
}

#[tokio::test]
async fn agt_904_401_is_not_retried_and_the_key_is_in_no_error() {
    let f = Fake::start("another-model-key", vec![]).await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    let Failure::Call {
        error: CallError::Status { status, kind, .. },
        charged,
    } = &r
    else {
        panic!("{r:?}")
    };
    assert_eq!(
        (*status, kind.as_str(), *charged),
        (401, "authentication_error", 0)
    );
    assert_eq!(f.count(), 1);
    // The fake's 401 text echoes the key it got: the client masks it.
    let CallError::Status { message, .. } = (match &r {
        Failure::Call { error, .. } => error,
        Failure::Refused(_) => unreachable!(),
    }) else {
        unreachable!()
    };
    assert!(message.contains("[masked]"), "{message}");
    assert!(message.contains("for this organization"), "{message}");
    assert!(!format!("{r:?}").contains(KEY), "the key is in no error");
    // A key of the real shape is masked too, in an error event inside a stream.
    let real = format!("{}{}", "sk-", "ant-api03-PlantedShape_42");
    let mut s = text_reply("claude-sonnet-5-5", "partial", 10, 10);
    s.truncate(3);
    s.push(ev(
        "error",
        &json!({"type": "error", "error": {"type": "api_error", "message": format!("bad {KEY} and {real}")}}),
    ));
    // What `on_event` (the browser's feed in T59.3) gets is masked before the callback.
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let c = client(&f);
    let mut fed = Vec::new();
    let mut on = |e: &super::sse::Event| fed.push(e.clone());
    let r = call(&c, &key(), &books, &plan(roomy()), &|| NOW, &mut on)
        .await
        .unwrap_err();
    let shown = format!("{r:?}");
    assert!(
        !shown.contains(KEY) && !shown.contains("PlantedShape"),
        "{shown}"
    );
    assert!(fed.iter().any(|e| e.event == "error"), "{fed:?}");
    for e in &fed {
        assert!(
            !e.data.contains(KEY) && !e.data.contains("PlantedShape"),
            "on_event got an unmasked key: {e:?}"
        );
    }
    // A text delta that quotes both keys: the callback gets it masked (the assembled message keeps
    // the blocks as the API sent them, for passing back unchanged).
    let f = Fake::start(
        KEY,
        vec![Reply::Sse(text_reply(
            "claude-sonnet-5-5",
            &format!("echo {KEY} {real}"),
            10,
            10,
        ))],
    )
    .await;
    let c = client(&f);
    let mut fed = Vec::new();
    let mut on = |e: &super::sse::Event| fed.push(e.clone());
    call(&c, &key(), &books, &plan(roomy()), &|| NOW, &mut on)
        .await
        .unwrap();
    assert!(
        fed.iter().any(|e| e.event == "content_block_delta"),
        "{fed:?}"
    );
    for e in &fed {
        assert!(
            !e.data.contains(KEY) && !e.data.contains("PlantedShape"),
            "on_event got an unmasked key: {e:?}"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&e.data).is_ok(),
            "{e:?}"
        );
    }
}

/// REQ: AGT-904 (design section 9) - a connection that fails after the request was sent, before
/// any response, may have been billed: the call keeps its whole reservation (charged as a cut
/// stream is), is not retried, and nothing stays reserved.
#[tokio::test]
async fn agt_904_a_failure_after_the_request_was_sent_keeps_its_reservation() {
    let f = Fake::start(KEY, vec![Reply::Hangup]).await;
    let books = Mutex::new(Books::default());
    let p = plan(roomy());
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let r = run(&f, &books, &p).await.unwrap_err();
    let Failure::Call { error, charged } = &r else {
        panic!("{r:?}")
    };
    assert!(matches!(error, CallError::Sent(_)), "{r:?}");
    assert!(error.maybe_billed() && !error.retryable());
    assert_eq!(*charged, worst, "maybe billed: the reservation is kept");
    assert_eq!(
        f.count(),
        1,
        "the API got the request; it was not sent again"
    );
    assert_eq!(spent(&books), (worst, 0));
    // A connection refused before anything was sent is not billed.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let c = Client::new(
        Endpoint::from_base(&format!("http://{closed}")).unwrap(),
        crate::node_resolver::shared(),
    )
    .unwrap();
    let books = Mutex::new(Books::default());
    let mut on = |_: &super::sse::Event| {};
    let r = call(&c, &key(), &books, &p, &|| NOW, &mut on)
        .await
        .unwrap_err();
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::Connect(_),
                charged: 0
            }
        ),
        "{r:?}"
    );
    assert_eq!(spent(&books), (0, 0));
}

#[tokio::test]
async fn agt_904_the_fake_checks_method_path_type_and_stream() {
    async fn raw(f: &Fake, method: &str, path: &str, ctype: &str, body: &str) -> u16 {
        let tcp = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        let (mut tx, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(conn);
        let req = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", f.addr.to_string())
            .header("content-type", ctype)
            .header("x-api-key", KEY)
            .body(http_body_util::Full::new(bytes::Bytes::from(
                body.to_owned(),
            )))
            .unwrap();
        tx.send_request(req).await.unwrap().status().as_u16()
    }
    let ok = Reply::Sse(text_reply("claude-sonnet-5-5", "x", 1, 1));
    let f = Fake::start(KEY, vec![ok.clone(), ok]).await;
    let json = "application/json";
    let streamed = r#"{"stream":true}"#;
    assert_eq!(raw(&f, "GET", "/v1/messages", json, streamed).await, 405);
    assert_eq!(raw(&f, "POST", "/v1/complete", json, streamed).await, 404);
    assert_eq!(
        raw(&f, "POST", "/v1/messages", "text/plain", streamed).await,
        400
    );
    assert_eq!(
        raw(&f, "POST", "/v1/messages", json, r#"{"stream":false}"#).await,
        400
    );
    assert_eq!(raw(&f, "POST", "/v1/messages", json, "{").await, 400);
    assert_eq!(raw(&f, "POST", "/v1/messages", json, streamed).await, 200);
    // The client's own request passes every check.
    let books = Mutex::new(Books::default());
    assert!(run(&f, &books, &plan(roomy())).await.is_ok());
    let seen = f.request(f.count() - 1);
    assert_eq!(
        (seen.method.as_str(), seen.path.as_str()),
        ("POST", "/v1/messages")
    );
    assert_eq!(seen.headers["content-type"], "application/json");
}

#[tokio::test]
async fn agt_904_529_waits_for_retry_after_and_gives_up_past_the_deadline() {
    let f = Fake::start(
        KEY,
        vec![
            status_reply(529, Some("1"), "overloaded_error", ""),
            Reply::Sse(text_reply("claude-sonnet-5-5", "ok", 10, 10)),
        ],
    )
    .await;
    let books = Mutex::new(Books::default());
    let t = std::time::Instant::now();
    let d = run(&f, &books, &plan(roomy())).await.unwrap();
    assert!(
        t.elapsed() >= Duration::from_secs(1),
        "waited for retry-after"
    );
    assert_eq!((d.attempts, f.count()), (2, 2));
    assert_eq!(spent(&books), (d.cost.nanos, 0));
    // A retry-after past the turn's deadline: no wait, no second request, nothing charged.
    let f = Fake::start(
        KEY,
        vec![status_reply(529, Some("120"), "overloaded_error", "")],
    )
    .await;
    let mut p = plan(roomy());
    p.deadline = Instant::now() + Duration::from_secs(5);
    let t = std::time::Instant::now();
    let r = run(&f, &books, &p).await.unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(4), "did not sleep");
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::Status { status: 529, retry_after: Some(w), .. },
                charged: 0
            } if w == Duration::from_secs(120)
        ),
        "{r:?}"
    );
    assert_eq!(f.count(), 1);
}

#[tokio::test]
async fn agt_904_the_response_bound_counts_block_starts_and_blocks() {
    // Block starts of 600 KiB each (each under the 1 MiB event limit) pass 2 MiB at the fourth.
    let big = "a".repeat(600 << 10);
    let mut s = vec![ev(
        "message_start",
        &json!({"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-5", "usage": {"input_tokens": 1, "output_tokens": 1}}}),
    )];
    for i in 0..6 {
        s.push(ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": big}}),
        ));
        s.push(ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": i}),
        ));
    }
    s.push(ev("message_stop", &json!({"type": "message_stop"})));
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(r, Failure::Call { error: CallError::TooLarge { ref partial }, .. } if partial.content.len() == 3),
        "{r:?}"
    );
    // Many small blocks: at most 512.
    let mut s = vec![ev(
        "message_start",
        &json!({"type": "message_start", "message": {"id": "m", "model": "claude-sonnet-5-5", "usage": {"input_tokens": 1, "output_tokens": 1}}}),
    )];
    for i in 0..600 {
        s.push(ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}}),
        ));
    }
    s.push(ev("message_stop", &json!({"type": "message_stop"})));
    let f = Fake::start(KEY, vec![Reply::Sse(vec![s.concat()])]).await;
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(r, Failure::Call { error: CallError::TooLarge { ref partial }, .. } if partial.content.len() == super::client::MAX_BLOCKS),
        "{r:?}"
    );
}

#[tokio::test]
async fn agt_904_a_cut_stream_keeps_its_reservation() {
    let mut s = text_reply("claude-sonnet-5-5", "partial", 10, 10);
    s.truncate(4); // message_start reported usage (10 in, 1 out), then cut before message_stop
    let f = Fake::start(KEY, vec![Reply::Sse(s), Reply::Sse(Vec::new())]).await;
    let books = Mutex::new(Books::default());
    let p = plan(roomy());
    let partial_cost = price::response_cost(
        "claude-sonnet-5-5",
        &price::Usage {
            input_tokens: 10,
            output_tokens: 1,
            ..price::Usage::default()
        },
        &[],
    )
    .nanos;
    let r = run(&f, &books, &p).await.unwrap_err();
    let Failure::Call {
        error: CallError::Cut { partial, .. },
        charged,
    } = &r
    else {
        panic!("{r:?}")
    };
    assert_eq!(partial.content[0]["text"], "partial");
    assert_eq!(
        *charged, partial_cost,
        "settled from observed partial usage"
    );
    assert_eq!(spent(&books), (partial_cost, 0));
    assert_eq!(f.count(), 1, "a cut stream is not retried");
    // A cut before any usage event still keeps the full reservation.
    let books2 = Mutex::new(Books::default());
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let r2 = run(&f, &books2, &p).await.unwrap_err();
    let Failure::Call { charged: c2, .. } = r2 else {
        panic!("{r2:?}")
    };
    assert_eq!(c2, worst, "no usage seen: the whole reservation is kept");
    assert_eq!(spent(&books2), (worst, 0));
}

#[tokio::test]
async fn agt_904_an_error_event_mid_stream_is_a_cut() {
    let mut s = text_reply("claude-sonnet-5-5", "partial", 10, 10);
    s.truncate(3);
    s.push(ev(
        "error",
        &json!({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}),
    ));
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(&r, Failure::Call { error: CallError::Cut { why, .. }, .. } if why.contains("overloaded_error")),
        "{r:?}"
    );
}

#[tokio::test]
async fn agt_904_a_stalled_stream_ends_at_the_idle_limit_or_the_deadline() {
    let mut s = text_reply("claude-sonnet-5-5", "partial", 10, 10);
    s.truncate(2);
    let f = Fake::start(KEY, vec![Reply::Stall(s)]).await;
    let c = client(&f).with_idle(Duration::from_millis(300));
    let books = Mutex::new(Books::default());
    let mut on = |_: &super::sse::Event| {};
    let r = call(&c, &key(), &books, &plan(roomy()), &|| NOW, &mut on)
        .await
        .unwrap_err();
    assert!(
        matches!(r, Failure::Call { error: CallError::Idle { .. }, charged } if charged > 0),
        "{r:?}"
    );
    // The turn's deadline ends it too, whatever the idle limit.
    let f = Fake::start(KEY, vec![Reply::Stall(vec![])]).await;
    let mut p = plan(roomy());
    p.deadline = Instant::now() + Duration::from_millis(300);
    let r = call(&client(&f), &key(), &books, &p, &|| NOW, &mut on)
        .await
        .unwrap_err();
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::Deadline { .. },
                ..
            }
        ),
        "{r:?}"
    );
}

#[tokio::test]
async fn agt_904_an_event_over_one_mib_ends_the_call() {
    let big = "a".repeat(super::sse::MAX_EVENT + 10);
    let mut s = text_reply("claude-sonnet-5-5", "x", 10, 10);
    s.insert(2, format!("event: content_block_delta\ndata: {big}\n\n"));
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::TooLarge { .. },
                ..
            }
        ),
        "{r:?}"
    );
}

#[tokio::test]
async fn agt_904_a_redirect_is_not_followed() {
    let elsewhere = Fake::start(
        KEY,
        vec![Reply::Sse(text_reply("claude-sonnet-5-5", "x", 1, 1))],
    )
    .await;
    let to = format!("{}/v1/messages", elsewhere.base());
    let f = Fake::start(
        KEY,
        vec![Reply::Status(307, vec![("location", to)], String::new())],
    )
    .await;
    let books = Mutex::new(Books::default());
    let r = run(&f, &books, &plan(roomy())).await.unwrap_err();
    assert!(
        matches!(
            r,
            Failure::Call {
                error: CallError::Redirect(307),
                charged: 0
            }
        ),
        "{r:?}"
    );
    assert_eq!(elsewhere.count(), 0, "the key went nowhere else");
}

#[tokio::test]
async fn agt_904_a_costlier_fallback_is_reserved_at_the_ceiling_and_priced_at_its_model() {
    // A refusal on Sonnet 5.5 before any output, then Opus 4.8 answers (design section 4).
    let s = vec![
        ev(
            "message_start",
            &json!({"type": "message_start", "message": {"id": "m", "model": "claude-opus-4-8", "usage": {"input_tokens": 1000, "output_tokens": 1}}}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "fallback", "from": {"model": "claude-sonnet-5-5"}, "to": {"model": "claude-opus-4-8"}, "trigger": {"type": "refusal", "category": "cyber"}}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 0}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
        ),
        ev(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Here is why."}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 1}),
        ),
        ev(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 200, "iterations": [
                {"type": "message", "model": "claude-sonnet-5-5", "input_tokens": 1000, "output_tokens": 0},
                {"type": "fallback_message", "model": "claude-opus-4-8", "input_tokens": 1000, "output_tokens": 200}
            ]}}),
        ),
        ev("message_stop", &json!({"type": "message_stop"})),
    ];
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let p = plan(roomy());
    // The month cap must hold the reservation at the ceiling: one nano-dollar under it refuses.
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let mut q = p.clone();
    q.caps = Caps {
        month: worst - 1,
        day: 20 * NANO,
    };
    assert!(matches!(
        run(&f, &books, &q).await,
        Err(Failure::Refused(Refusal::Month { .. }))
    ));
    let d = run(&f, &books, &p).await.unwrap();
    assert_eq!(
        d.message.content[0]["type"], "fallback",
        "kept where it appeared"
    );
    assert_eq!(d.message.model, "claude-opus-4-8");
    assert!(d.cost.fallback && !d.cost.unknown_model);
    assert_eq!(d.cost.nanos, 1000 * 2_000 + 1000 * 5_000 + 200 * 25_000);
    assert_eq!(spent(&books), (d.cost.nanos, 0));
}

#[tokio::test]
async fn agt_904_local_allowance_when_the_primary_is_unreachable() {
    let f = Fake::start(
        KEY,
        vec![Reply::Sse(text_reply("claude-sonnet-5-5", "x", 10, 10))],
    )
    .await;
    let books = Mutex::new(Books {
        primary_unreachable: true,
        ..Books::default()
    });
    // 10 % of a $1 month cap is $0.10: under one call's worst case, so refused as the allowance.
    let r = run(
        &f,
        &books,
        &plan(Caps {
            month: NANO,
            day: NANO,
        }),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Allowance { .. })),
        "{r:?}"
    );
    let d = run(&f, &books, &plan(roomy())).await.unwrap();
    let b = books.lock().unwrap();
    assert_eq!(b.allowance.snapshot(NOW).month_spent, d.cost.nanos);
    assert_eq!(
        b.ledger.snapshot(NOW).month_spent,
        0,
        "the primary's ledger was not touched"
    );
}

/// REQ: AGT-904 (design sections 4 and 9) - a refusal fallback bills the input twice (the first
/// attempt and the fallback's own pass) and, when the refusal comes mid-output, the output twice
/// (what the first model wrote, then up to `max_tokens` from the fallback): the reservation holds
/// both, so a month and day cap that admit the call are never passed when it settles.
#[tokio::test]
async fn agt_904_the_reservation_covers_a_fallbacks_input_and_output_on_both_attempts() {
    let p = plan(roomy());
    let est = price::estimate_tokens(p.body.len());
    let worst = price::reservation(est, p.max_tokens);
    // Both passes write the whole prompt to the cache at the ceiling's rate; the first model
    // writes all 16,000 output tokens before it is refused, and the fallback all 16,000 again.
    let s = vec![
        ev(
            "message_start",
            &json!({"type": "message_start", "message": {"id": "m", "model": "claude-opus-5", "usage": {"input_tokens": 0, "output_tokens": 1}}}),
        ),
        ev(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ),
        ev(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 0}),
        ),
        ev(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": p.max_tokens, "iterations": [
                {"type": "message", "model": "claude-opus-5", "cache_creation_input_tokens": est, "output_tokens": p.max_tokens},
                {"type": "fallback_message", "model": "claude-opus-5", "cache_creation_input_tokens": est, "output_tokens": p.max_tokens}
            ]}}),
        ),
        ev("message_stop", &json!({"type": "message_stop"})),
    ];
    let f = Fake::start(KEY, vec![Reply::Sse(s)]).await;
    let books = Mutex::new(Books::default());
    let mut q = p.clone();
    q.caps = Caps {
        month: worst,
        day: worst,
    };
    let d = run(&f, &books, &q).await.unwrap();
    assert_eq!(d.cost.nanos, 2 * est * 6_250 + 2 * p.max_tokens * 25_000);
    assert_eq!(
        d.cost.nanos, worst,
        "the worst case is exactly what was reserved"
    );
    let (month, reserved) = spent(&books);
    assert!(
        month <= q.caps.month,
        "settled {month} past the cap {}",
        q.caps.month
    );
    assert_eq!(reserved, 0);
}

/// REQ: AGT-904 (design section 9) - the caps count what was spent before: one person's day and
/// the month, through `call`.
#[tokio::test]
async fn agt_904_caps_count_earlier_spending() {
    let ok = || Reply::Sse(text_reply("claude-sonnet-5-5", "ok", 1_000, 500));
    let f = Fake::start(KEY, vec![ok(), ok(), ok()]).await;
    let books = Mutex::new(Books::default());
    let p = plan(roomy());
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let first = run(&f, &books, &p).await.unwrap().cost.nanos;
    // Ann's day: what she spent plus one more worst case, less a nano-dollar, refuses.
    let mut q = p.clone();
    q.caps = Caps {
        month: 100 * NANO,
        day: first + worst - 1,
    };
    let r = run(&f, &books, &q).await.unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Day { used, .. }) if used == first),
        "{r:?}"
    );
    q.caps.day = first + worst;
    let second = run(&f, &books, &q).await.unwrap().cost.nanos;
    // The month, for someone else: everything spent so far counts.
    let mut b = p.clone();
    b.person = "2".into();
    b.caps = Caps {
        month: first + second + worst - 1,
        day: 20 * NANO,
    };
    let r = run(&f, &books, &b).await.unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Month { used, .. }) if used == first + second),
        "{r:?}"
    );
    b.caps.month += 1;
    assert!(run(&f, &books, &b).await.is_ok());
    assert_eq!(f.count(), 3, "the refused calls sent nothing");
}

/// REQ: AGT-904 (design section 9) - a call in flight holds its reservation against the person's
/// day and the month; a cancelled call (its future dropped) settles it as a cut stream, so the
/// books are left with nothing reserved.
#[tokio::test]
async fn agt_904_in_flight_reservations_count_and_a_cancelled_call_settles() {
    let mut partial = text_reply("claude-sonnet-5-5", "partial", 10, 10);
    partial.truncate(2);
    let f = Fake::start(
        KEY,
        vec![
            Reply::Stall(partial),
            Reply::Sse(text_reply("claude-sonnet-5-5", "ok", 1_000, 500)),
        ],
    )
    .await;
    let books = std::sync::Arc::new(Mutex::new(Books::default()));
    let p = plan(roomy());
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let partial_cost = price::response_cost(
        "claude-sonnet-5-5",
        &price::Usage {
            input_tokens: 10,
            output_tokens: 1,
            ..price::Usage::default()
        },
        &[],
    )
    .nanos;
    let saw_start = std::sync::Arc::new(tokio::sync::Notify::new());
    let task = {
        let (c, b, p, n) = (
            client(&f),
            std::sync::Arc::clone(&books),
            p.clone(),
            std::sync::Arc::clone(&saw_start),
        );
        tokio::spawn(async move {
            let k = key();
            let now = || NOW;
            let mut on = |ev: &super::sse::Event| {
                if ev.event == "message_start" {
                    n.notify_one();
                }
            };
            call(&c, &k, &b, &p, &now, &mut on).await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), saw_start.notified())
        .await
        .expect("saw message_start");
    assert_eq!(
        spent(&books),
        (0, worst),
        "the first call holds its reservation"
    );
    // Ann's day holds one call: her second is refused while the first runs.
    let mut q = p.clone();
    q.caps = Caps {
        month: 100 * NANO,
        day: 2 * worst - 1,
    };
    let r = run(&f, &books, &q).await.unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Day { used, .. }) if used == worst),
        "{r:?}"
    );
    // Someone else, under a month cap that the open reservation counts towards.
    let mut b = p.clone();
    b.person = "2".into();
    b.caps = Caps {
        month: 2 * worst - 1,
        day: 20 * NANO,
    };
    let r = run(&f, &books, &b).await.unwrap_err();
    assert!(
        matches!(r, Failure::Refused(Refusal::Month { used, .. }) if used == worst),
        "{r:?}"
    );
    b.caps.month = 2 * worst;
    let other = run(&f, &books, &b).await.unwrap().cost.nanos;
    // Stop after message_start: settled at reported partial usage; nothing stays reserved.
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        spent(&books),
        (partial_cost + other, 0),
        "the cancelled call settled from observed partial usage; nothing stays reserved"
    );
}

#[tokio::test]
async fn agt_904_cancelled_call_before_usage_keeps_reservation() {
    let f = Fake::start(KEY, vec![Reply::Stall(Vec::new())]).await;
    let books = std::sync::Arc::new(Mutex::new(Books::default()));
    let p = plan(roomy());
    let worst = price::reservation(price::estimate_tokens(p.body.len()), p.max_tokens);
    let task = {
        let (c, b, p) = (client(&f), std::sync::Arc::clone(&books), p.clone());
        tokio::spawn(async move {
            let k = key();
            let now = || NOW;
            let mut on = |_: &super::sse::Event| {};
            call(&c, &k, &b, &p, &now, &mut on).await
        })
    };
    for _ in 0..500 {
        if f.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        spent(&books),
        (worst, 0),
        "no usage seen before cancellation: the full reservation is kept"
    );
}
