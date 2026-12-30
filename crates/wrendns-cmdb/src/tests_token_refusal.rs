// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (contract v1 sections 6.1 and 6.2, owner decision 2026-12-30; ADR-1234) - a
//! refused companion token is judged by all members, and the companion checks which member answered.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use crate::signin::keys::{Jwk, Member};
use crate::signin::verdict::Said;
use crate::signin::{Signin, now_secs};
use crate::tests_11b::serve;
use crate::tests_11b_signin::{
    NodeKey, companion_cred, member_at, node_key, rotated_cred, sign, signin_with,
};

/// One cluster node: its name, and what it says to the companion's token.
struct Node {
    name: String,
    /// The code of its 401 (or `down`: a 503); `None`: it takes the token.
    refuses: Option<&'static str>,
    keys: Vec<Jwk>,
    members: Vec<Member>,
    ended: Vec<Value>,
    calls: usize,
    /// How long its key answer takes, in milliseconds.
    delay: u64,
    /// The feed answers `token_rotated`, after so many milliseconds.
    feed_rotated: Option<u64>,
    /// So many more calls draw `token_invalid`.
    refusals: usize,
    /// Somebody else has pulled the rotated token.
    pulled: bool,
    /// Calls of the pull.
    pulls: usize,
    /// The node can't check the token: the pull answers 503 too.
    pull_down: bool,
}

type Shared = Arc<Mutex<Node>>;

/// What a node answers that can't check the token now (contract v1 section 6.2).
fn cannot_tell() -> Response {
    let body = axum::Json(json!({"code": "unavailable"}));
    let mut r = (StatusCode::SERVICE_UNAVAILABLE, body).into_response();
    r.headers_mut().insert("retry-after", "5".parse().unwrap());
    r
}

fn refusal(s: &Shared, h: &HeaderMap) -> Option<Response> {
    let mut n = s.lock().unwrap();
    n.calls += 1;
    if n.refusals > 0 {
        n.refusals -= 1;
        let body = axum::Json(json!({"code": "token_invalid"}));
        return Some((StatusCode::UNAUTHORIZED, body).into_response());
    }
    let bearer = h["authorization"].to_str().unwrap();
    let code = match n.refuses? {
        "down" => return Some(cannot_tell()),
        // The new token is known; the old one is to be pulled for.
        "token_rotated" if bearer.ends_with(&rotated_cred()) => return None,
        code => code,
    };
    let body = axum::Json(json!({"code": code}));
    Some((StatusCode::UNAUTHORIZED, body).into_response())
}

async fn node(name: &str, key: &NodeKey) -> (SocketAddr, Shared) {
    async fn keys(State(s): State<Shared>, h: HeaderMap) -> Response {
        let delay = s.lock().unwrap().delay;
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        if let Some(r) = refusal(&s, &h) {
            return r;
        }
        let n = s.lock().unwrap();
        axum::Json(
            json!({"schema": "wrendns.companion.keys/1", "node": n.name, "keys": n.keys,
            "members": n.members}),
        )
        .into_response()
    }
    async fn ended(State(s): State<Shared>, h: HeaderMap) -> Response {
        if let Some(r) = refusal(&s, &h) {
            return r;
        }
        let n = s.lock().unwrap();
        axum::Json(json!({"node": n.name, "cursor": n.name, "more": false, "ended": n.ended}))
            .into_response()
    }
    async fn feed(State(s): State<Shared>, h: HeaderMap) -> Response {
        let rotated = s.lock().unwrap().feed_rotated;
        if let Some(delay) = rotated {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            let body = axum::Json(json!({"code": "token_rotated"}));
            return (StatusCode::UNAUTHORIZED, body).into_response();
        }
        refusal(&s, &h).unwrap_or_else(|| s.lock().unwrap().name.clone().into_response())
    }
    async fn pull(State(s): State<Shared>) -> Response {
        s.lock().unwrap().pulls += 1;
        if s.lock().unwrap().pull_down {
            return cannot_tell();
        }
        if s.lock().unwrap().pulled {
            let body = axum::Json(json!({"code": "token_already_pulled"}));
            return (StatusCode::CONFLICT, body).into_response();
        }
        axum::Json(json!({"token": rotated_cred()})).into_response()
    }
    let s = Arc::new(Mutex::new(Node {
        name: name.into(),
        refuses: None,
        keys: vec![key.jwk.clone()],
        members: Vec::new(),
        ended: Vec::new(),
        calls: 0,
        delay: 0,
        feed_rotated: None,
        refusals: 0,
        pulled: false,
        pulls: 0,
        pull_down: false,
    }));
    let app = Router::new()
        .route("/api/v1/companions/self/keys", get(keys))
        .route("/api/v1/companions/self/ended-sessions", get(ended))
        .route("/api/v1/companions/self/token/rotated", post(pull))
        .route("/feed", get(feed))
        .with_state(s.clone());
    (serve(app).await, s)
}

struct Rig {
    dir: tempfile::TempDir,
    signin: Arc<Signin>,
    nodes: Vec<Shared>,
    keys: Vec<NodeKey>,
}

/// A cluster of `count` nodes, each at an address of its own, and a companion paired with it. With
/// `shared` the first node's address comes first in every member's list.
async fn rig(count: usize, shared: bool) -> Rig {
    let names = ["node-a", "node-b", "node-c"];
    let keys: Vec<NodeKey> = names[..count].iter().map(|n| node_key(n)).collect();
    let (mut nodes, mut addrs) = (Vec::new(), Vec::new());
    for (name, key) in names.iter().zip(&keys) {
        let (addr, n) = node(name, key).await;
        nodes.push(n);
        addrs.push(addr);
    }
    let members: Vec<Member> = names
        .iter()
        .zip(&addrs)
        .enumerate()
        .map(|(i, (n, a))| match (shared, i) {
            (true, 1..) => member_at(n, &[addrs[0], *a]),
            _ => member_at(n, &[*a]),
        })
        .collect();
    for n in &nodes {
        n.lock().unwrap().members.clone_from(&members);
    }
    let dir = tempfile::tempdir().unwrap();
    let jwks = keys.iter().map(|k| k.jwk.clone()).collect();
    Rig {
        signin: signin_with(dir.path(), members, jwks),
        dir,
        nodes,
        keys,
    }
}

impl Rig {
    fn say(&self, node: usize, refuses: Option<&'static str>) {
        self.nodes[node].lock().unwrap().refuses = refuses;
    }

    /// A sign-in with a ticket of `node`: the refusal's code.
    async fn sign_in(&self, node: usize, now: i64) -> Result<(), &'static str> {
        self.cookie(node, now).await.map(|_| ())
    }

    /// [`Self::sign_in`], giving the session's cookie.
    async fn cookie(&self, node: usize, now: i64) -> Result<String, &'static str> {
        let req = serde_json::from_value(json!({"purpose": "signin", "mode": "frame"})).unwrap();
        let pre = self.signin.pre_session(&req, None, None, "test", now);
        let (nonce, binding, _) = pre.map_err(|e| e.code)?;
        let sid = format!("{:0>22}", node + 1);
        let ticket = sign(&self.keys[node], &nonce, now, |c| c["sid"] = json!(sid));
        let done = self.signin.handoff(&ticket, Some(&binding), None, now);
        done.await
            .map(|d| d.0.expect("a cookie"))
            .map_err(|e| e.code)
    }
}

const INVALID: Option<&str> = Some("token_invalid");

/// REQ: DSC-918, API-906 - one of three nodes refuses the token: the companion goes on, `degraded`, and
/// takes no new sign-in from that node until it accepts the token again. Two of three end the pairing.
#[tokio::test]
async fn dsc_918_one_refusal_of_three_goes_on_and_two_stop() {
    let r = rig(3, false).await;
    let now = now_secs();
    r.sign_in(0, now).await.unwrap();
    r.say(0, INVALID);
    r.signin.poll_once(now).await;
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    assert_eq!(r.sign_in(0, now).await, Err("poll_failing"));
    r.sign_in(1, now).await.unwrap();
    let status = r.signin.status(now);
    assert_eq!(status["sessions"], 2, "running sessions go on");
    assert_eq!(status["refusing"], json!(["node-a"]));
    // Its sessions end by the rule for a node that doesn't answer the poll.
    r.signin.poll_once(now + 15 * 60).await;
    assert_eq!(r.signin.status(now)["sessions"], 1);

    r.say(0, None);
    r.signin.poll_once(now + 16 * 60).await;
    assert!(!r.signin.token_refused());
    r.sign_in(0, now).await.unwrap();

    r.say(0, INVALID);
    r.say(2, INVALID);
    r.signin.refresh_keys(now + 3600).await;
    assert!(r.signin.pairing_needed());
}

/// REQ: DSC-918, API-906 - a tie counts as refused, and a node that doesn't answer as neither.
#[tokio::test]
async fn dsc_918_a_tie_needs_a_new_pairing() {
    for (count, others) in [(2, None), (3, Some("down"))] {
        let r = rig(count, false).await;
        r.say(1, INVALID);
        if count == 3 {
            r.say(2, others);
        }
        r.signin.refresh_keys(now_secs()).await;
        assert!(r.signin.pairing_needed(), "{count} nodes");
    }
}

/// REQ: DSC-918, DSC-920, API-906 - a feed pull that the first node refuses goes to the next one, after
/// every node was asked about the token; and a disabled companion is no reason to pair again.
#[tokio::test]
async fn dsc_918_a_pull_passes_over_a_node_that_refuses_the_token() {
    let r = rig(3, false).await;
    r.say(0, INVALID);
    let (s, body) = r.signin.node_get(None, "/feed").await.unwrap();
    assert_eq!((s, &body[..]), (StatusCode::OK, &b"node-b"[..]));
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    assert_eq!(r.nodes[2].lock().unwrap().calls, 1, "asked");

    let r = rig(2, false).await;
    r.say(0, Some("companion_disabled"));
    r.say(1, Some("companion_disabled"));
    r.signin.refresh_keys(now_secs()).await;
    assert!(!r.signin.pairing_needed() && !r.signin.token_refused());
    r.say(0, Some("companion_removed"));
    r.say(1, Some("companion_removed"));
    r.signin.refresh_keys(now_secs()).await;
    assert!(r.signin.pairing_needed());
}

/// REQ: DSC-918, API-906 - after a rotated token that the companion pulled itself, refusals wait ten
/// minutes; without a pull they don't.
#[tokio::test]
async fn dsc_918_patience_after_the_companions_own_pull() {
    let r = rig(2, false).await;
    let now = now_secs();
    r.say(0, Some("token_rotated"));
    r.signin.refresh_keys(now).await;
    r.say(0, INVALID);
    r.say(1, INVALID);
    r.signin.refresh_keys(now + 1).await;
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    r.signin.refresh_keys(now + 500).await;
    assert!(!r.signin.pairing_needed());
    r.signin.refresh_keys(now + 700).await;
    assert!(r.signin.pairing_needed());
    assert_ne!(companion_cred(), rotated_cred());
}

/// REQ: DSC-918, API-906 (contract v1 section 6.1) - an address that leads to another member: its answer
/// is not taken for the member called (keys, sign-outs), and the member's next address is tried. Its
/// refusal is not blamed on the member called either.
#[tokio::test]
async fn dsc_918_the_companion_checks_which_member_answered() {
    let r = rig(3, true).await;
    let now = now_secs();
    let fresh = node_key("node-b");
    r.nodes[1].lock().unwrap().keys = vec![fresh.jwk.clone()];
    assert!(r.signin.refresh_keys(now).await, "node-b's own keys came");
    r.sign_in(1, now).await.unwrap_err();
    let r = Rig {
        keys: vec![node_key("node-a"), fresh, node_key("node-c")],
        ..r
    };
    r.sign_in(1, now).await.unwrap();
    // The user signs out on node-b, which node-a knows nothing of.
    let sid = format!("{:0>22}", 2);
    r.nodes[1].lock().unwrap().ended =
        vec![json!({"sid": sid, "at": now + 1, "reason": "signed_out"})];
    r.signin.poll_once(now + 1).await;
    assert_eq!(r.signin.status(now)["sessions"], 0);

    r.say(0, INVALID);
    r.signin.refresh_keys(now + 3600).await;
    assert_eq!(r.signin.status(now)["refusing"], json!(["node-a"]));
    assert!(!r.signin.pairing_needed());
    // Behind the shared address alone, with no member accepting the token: that is enough.
    r.say(1, Some("down"));
    r.say(2, Some("down"));
    r.signin.refresh_keys(now + 7200).await;
    assert!(
        !r.signin.pairing_needed(),
        "the others were there a round ago"
    );
    r.signin.refresh_keys(now + 7260).await;
    assert!(r.signin.pairing_needed());
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - while the members are asked again, a refusing one takes
/// no sign-in, and one slow round does not make two of three into a tie. Two in a row do.
#[tokio::test]
async fn dsc_918_a_slow_round_changes_nothing() {
    let r = rig(3, false).await;
    let now = now_secs();
    r.signin.refresh_keys(now).await;
    r.say(0, INVALID);
    r.signin.poll_once(now + 60).await;
    r.signin.refresh_keys(now + 61).await;
    assert_eq!(r.sign_in(0, now).await, Err("poll_failing"));
    r.nodes[2].lock().unwrap().delay = 5000;
    let meanwhile = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(r.sign_in(0, now).await, Err("poll_failing"));
    };
    tokio::join!(r.signin.refresh_keys(now + 200), meanwhile);
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    r.signin.refresh_keys(now + 260).await;
    assert!(r.signin.pairing_needed());
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - only an answer that is certainly the member's own says
/// that it accepts the token: a feed's 200 over an address that members share says nothing, nor does a
/// code that isn't about the token.
#[tokio::test]
async fn dsc_918_an_accept_over_a_shared_address_counts_for_nobody() {
    let key = node_key("node-a");
    let (addr, _node) = node("node-a", &key).await;
    let members = |shared: bool| {
        let mut m = vec![member_at("node-b", &[addr])];
        m.extend(shared.then(|| member_at("node-c", &[addr])));
        m
    };
    for (shared, said) in [(true, None), (false, Some(Said::Accepts))] {
        let dir = tempfile::tempdir().unwrap();
        let si = signin_with(dir.path(), members(shared), vec![key.jwk.clone()]);
        let (s, _) = si.node_get(None, "/feed").await.unwrap();
        assert_eq!(s, StatusCode::OK);
        assert_eq!(si.said("node-b"), said, "shared: {shared}");
        let (s, _) = si.node_get(None, "/none").await.unwrap();
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(si.said("node-b"), said);
    }
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2, ADR-1234) - a companion that needs a pairing asks again
/// with the same token after 5 to 15 minutes, and goes on once more than half of the nodes accept it.
#[tokio::test]
async fn dsc_918_the_same_token_is_tried_again() {
    let r = rig(3, false).await;
    let now = now_secs();
    let late = 15 * 60;
    r.say(0, INVALID);
    r.say(1, INVALID);
    r.sign_in(2, now).await.unwrap();
    r.signin.refresh_keys(now).await;
    assert!(r.signin.pairing_needed());
    r.say(0, None);
    let calls = || r.nodes[0].lock().unwrap().calls;
    let all = || -> usize { r.nodes.iter().map(|n| n.lock().unwrap().calls).sum() };
    let (before, everybody) = (calls(), all());
    r.signin.poll_once(now + 60).await;
    let agent = format!("tt_{}_{}", "A".repeat(16), "a".repeat(43));
    assert!(r.signin.introspect(&agent, now).await.is_err());
    r.signin.recheck(now + 299).await;
    assert_eq!(all(), everybody, "nothing is called meanwhile");
    // One of three isn't enough, and neither is a node that knows the token without naming itself.
    r.say(0, Some("companion_disabled"));
    r.signin.recheck(now + late).await;
    assert!(r.signin.pairing_needed() && calls() > before);
    r.say(0, None);
    r.signin.recheck(now + 2 * late).await;
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    assert_eq!(r.sign_in(1, now).await, Err("poll_failing"));
    r.sign_in(0, now).await.unwrap();
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a removed companion, and one whose rotated token
/// somebody else pulled, never ask again.
#[tokio::test]
async fn dsc_918_some_states_are_final() {
    for removed in [true, false] {
        let r = rig(2, false).await;
        let now = now_secs();
        let code = if removed {
            "companion_removed"
        } else {
            "token_rotated"
        };
        for i in 0..2 {
            r.say(i, Some(code));
            r.nodes[i].lock().unwrap().pulled = true;
        }
        r.signin.refresh_keys(now).await;
        assert!(r.signin.pairing_needed(), "{code}");
        r.say(0, None);
        r.say(1, None);
        let calls = r.nodes[0].lock().unwrap().calls;
        r.signin.recheck(now + 86_400).await;
        assert!(r.signin.pairing_needed());
        assert_eq!(r.nodes[0].lock().unwrap().calls, calls, "{code}");
    }
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a rotated token that another instance pulled and
/// stored gives the same patience as an own pull, and the words on the old token are gone.
#[tokio::test]
async fn dsc_918_patience_after_a_pull_by_another_instance() {
    let r = rig(2, false).await;
    let now = now_secs();
    let file = r.dir.path().join(crate::signin::FILE_NAME);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace(&companion_cred(), &rotated_cred())).unwrap();
    r.say(0, Some("token_rotated"));
    r.nodes[0].lock().unwrap().pulled = true;
    r.signin.refresh_keys(now).await;
    assert!(!r.signin.pairing_needed() && !r.signin.token_refused());
    r.say(0, INVALID);
    r.say(1, INVALID);
    r.signin.refresh_keys(now + 60).await;
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    r.signin.refresh_keys(now + 700).await;
    assert!(r.signin.pairing_needed());
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a node that refuses the token and then goes silent gets
/// no sign-in, from the refusal until it accepts the token: no gap before the 15-minute rule.
#[tokio::test]
async fn dsc_918_a_silent_node_that_refused_gets_no_sign_in() {
    let r = rig(3, false).await;
    let now = now_secs();
    r.sign_in(0, now).await.unwrap();
    r.signin.poll_once(now).await;
    r.say(0, INVALID);
    r.signin.poll_once(now + 60).await;
    r.say(0, Some("down"));
    for minute in 2..=16 {
        r.signin.poll_once(now + minute * 60).await;
        let got = r.sign_in(0, now).await;
        assert_eq!(got, Err("poll_failing"), "minute {minute}");
    }
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    r.say(0, None);
    r.signin.poll_once(now + 17 * 60).await;
    r.sign_in(0, now).await.unwrap();
    assert!(!r.signin.token_refused());
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - no node can check the token (503), as while the cluster has
/// no primary: that is no refusal on any call, so no pairing is needed and nobody is signed out. Only the
/// 15 minutes without a sign-out poll end the sessions, as with a node that is away.
#[tokio::test]
async fn dsc_918_nodes_that_cannot_check_the_token_refuse_nothing() {
    let r = rig(2, false).await;
    let now = now_secs();
    let cookie = r.cookie(0, now).await.unwrap();
    r.signin.poll_once(now).await;
    r.say(0, Some("down"));
    r.say(1, Some("down"));
    let fine = || !r.signin.pairing_needed() && !r.signin.token_refused();
    let signed_in = || r.signin.session(&cookie, now).is_some();
    for minute in 1..=14 {
        let at = now + minute * 60;
        r.signin.refresh_keys(at).await;
        r.signin.poll_once(at).await;
        let feed = r.signin.node_get(None, "/feed").await.unwrap();
        assert_eq!(feed.0.as_u16(), 503);
        assert!(fine() && signed_in(), "minute {minute}");
    }
    r.signin.poll_once(now + 15 * 60).await;
    assert!(fine() && !signed_in(), "the 15-minute rule");
    r.say(0, None);
    r.signin.poll_once(now + 16 * 60).await;
    r.sign_in(0, now).await.unwrap();

    // The pull of a rotated token: nothing was handed out, and the next call tries again.
    r.say(0, Some("token_rotated"));
    r.nodes[0].lock().unwrap().pull_down = true;
    r.signin.refresh_keys(now + 17 * 60).await;
    assert!(fine());
    assert_eq!(r.nodes[0].lock().unwrap().pulls, 1);
    r.nodes[0].lock().unwrap().pull_down = false;
    r.signin.refresh_keys(now + 18 * 60).await;
    assert!(fine());
    let stored = std::fs::read_to_string(r.dir.path().join(crate::signin::FILE_NAME)).unwrap();
    assert!(stored.contains(&rotated_cred()));
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - while a pairing is needed, most nodes say that the token
/// was rotated: it is pulled once, as always, and the companion goes on with the new one. One of three is
/// not enough, and a pull that somebody else made ends the later tries.
#[tokio::test]
async fn dsc_918_a_token_rotated_meanwhile_is_pulled() {
    let late = 15 * 60;
    for pulled in [false, true] {
        let r = rig(3, false).await;
        let now = now_secs();
        for i in 0..3 {
            r.say(i, INVALID);
            r.nodes[i].lock().unwrap().pulled = pulled;
        }
        r.signin.refresh_keys(now).await;
        assert!(r.signin.pairing_needed());
        r.say(0, Some("token_rotated"));
        r.signin.recheck(now + late).await;
        assert!(r.signin.pairing_needed(), "one of three");
        r.say(1, Some("token_rotated"));
        r.signin.recheck(now + 2 * late).await;
        assert_eq!(r.signin.pairing_needed(), pulled);
        let stored = std::fs::read_to_string(r.dir.path().join(crate::signin::FILE_NAME)).unwrap();
        assert_eq!(stored.contains(&rotated_cred()), !pulled);
        let pulls: usize = r.nodes.iter().map(|n| n.lock().unwrap().pulls).sum();
        assert_eq!(pulls, 1);
        if pulled {
            r.signin.recheck(now + 86_400).await;
            let again: usize = r.nodes.iter().map(|n| n.lock().unwrap().pulls).sum();
            assert_eq!(again, 1, "final");
        } else {
            r.sign_in(0, now).await.unwrap();
        }
    }
}

/// REQ: DSC-918, API-906 (contract v1 sections 6.1 and 6.2) - a companion that reaches three nodes only over
/// their shared name, which leads to one of them: a refusal while the token is on its way there blocks
/// nobody for good, though the two others never give an answer of their own.
#[tokio::test]
async fn dsc_918_a_refusal_over_the_only_shared_name_lapses() {
    let keys = ["node-a", "node-b", "node-c"].map(node_key);
    let (addr, answers) = node("node-b", &keys[1]).await;
    let members: Vec<Member> = keys
        .iter()
        .map(|k| member_at(&k.jwk.node, &[addr]))
        .collect();
    answers.lock().unwrap().members.clone_from(&members);
    let dir = tempfile::tempdir().unwrap();
    let jwks = keys.iter().map(|k| k.jwk.clone()).collect();
    let r = Rig {
        signin: signin_with(dir.path(), members, jwks),
        dir,
        nodes: vec![answers],
        keys: keys.into(),
    };
    let now = now_secs();
    r.nodes[0].lock().unwrap().refusals = 1;
    let (s, _) = r.signin.node_get(None, "/feed").await.unwrap();
    assert_eq!(s, StatusCode::OK, "the call for the second member");
    assert!(!r.signin.pairing_needed() && r.signin.token_refused());
    assert_eq!(r.sign_in(0, now).await, Err("poll_failing"));
    for minute in 1..=2 {
        r.signin.poll_once(now + minute * 60).await;
    }
    assert!(!r.signin.token_refused(), "health is ok again");
    assert_eq!(r.signin.status(now)["refusing"], json!([]));
    for i in 0..3 {
        r.sign_in(i, now).await.unwrap();
    }
}

/// REQ: DSC-918, API-906 (contract v1 section 6.2) - a call that was on its way when the pairing became needed
/// finds during a later try that somebody else pulled the token: the state is final, whatever that try
/// found. The rest of the call's loop asks nobody.
#[tokio::test]
async fn dsc_918_a_state_made_final_during_a_later_try_stays_final() {
    // What the later try gets: refusals, enough acceptance, and a rotated token.
    for (answer, name) in [
        (INVALID, "refused"),
        (None, "accepted"),
        (Some("token_rotated"), "rotated"),
    ] {
        let r = rig(3, false).await;
        let now = now_secs();
        for i in 0..3 {
            r.say(i, INVALID);
            r.nodes[i].lock().unwrap().pulled = true;
        }
        r.nodes[0].lock().unwrap().feed_rotated = Some(1000);
        let on_its_way = async {
            r.signin.node_get(None, "/feed").await.unwrap_err();
        };
        let later_try = async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            r.signin.refresh_keys(now).await;
            assert!(r.signin.pairing_needed());
            for i in 0..3 {
                r.say(i, answer);
                r.nodes[i].lock().unwrap().delay = 1400;
            }
            r.signin.recheck(now + 15 * 60).await;
        };
        tokio::join!(on_its_way, later_try);
        assert!(r.signin.pairing_needed(), "{name}");
        let calls = || -> usize { r.nodes.iter().map(|n| n.lock().unwrap().calls).sum() };
        assert_eq!(
            calls(),
            6,
            "{name}: a round for each, and no feed from the others"
        );
        let pulls: usize = r.nodes.iter().map(|n| n.lock().unwrap().pulls).sum();
        assert_eq!(pulls, 1, "{name}");
        r.signin.recheck(now + 86_400).await;
        assert_eq!(calls(), 6, "{name}: never again");
    }
}
