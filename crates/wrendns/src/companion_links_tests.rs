// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-002, CLU-010 (issue #555; ADR-1236) — companions that are only a link: the state
//! check, what the entry can't have, the change from and to a full companion, two nodes, and an
//! older member.

use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use wrendns_api::Backend as _;
use wrendns_api::auth::{Auth, Presented, Role, Settings};
use wrendns_api::companions_api::CompanionPatch;
use wrendns_api::guarded::{GuardedApplyRequest, GuardedPreviewRequest};
use wrendns_api::problem::Code;
use wrendns_cluster::gate::{Feature, own_features};
use wrendns_config::{CompanionConfig, Config};

use crate::api_backend::ApiBackend;
use crate::companion_keys::{now_secs, token_policies};
use crate::companions_tests::{Fixture, admin_caller, sample_companion_json};
use crate::secrets_api_tests::{GATE, pair, pair_both_features};

const TOKENS: &str = "companion.tokens";
const HOST: &str = "films.home.example.net";

fn link() -> Value {
    json!({
        "id": "films", "label": "Films", "icon": "film", "section": "Monitor",
        "upstream": format!("https://{HOST}"), "address": ["192.0.2.50"], "link": true
    })
}

fn full(scopes: &[&str]) -> Value {
    let mut v = sample_companion_json("films", HOST, "192.0.2.50");
    v["label"] = json!("Films");
    v["scopes"] = json!(scopes);
    v
}

fn config(entry: Value) -> Config {
    let mut cfg = Config::default();
    cfg.companion.push(serde_json::from_value(entry).unwrap());
    cfg
}

fn stored(auth: &Auth) -> String {
    auth.state().meta_get(TOKENS).unwrap().expect("tokens")
}

/// What the node says to a call with the companion token `token`.
pub(crate) fn present(auth: &Auth, token: &str) -> Result<(), Code> {
    let p = Presented {
        session: None,
        bearer: Some(token),
        basic: None,
        https: true,
        remote: None,
        relayed: false,
    };
    auth.authenticate(&p, now_secs())
        .map(|_| ())
        .map_err(|p| p.code)
}

/// What `HEAD /` makes of `answer`, and the request that was sent.
async fn head(answer: &str) -> (Result<u16, String>, String) {
    let (mut ours, mut app) = tokio::io::duplex(4096);
    let answer = answer.to_owned();
    let app = tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        let n = app.read(&mut buf).await.unwrap();
        app.write_all(answer.as_bytes()).await.unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    });
    let got = crate::companions::http1_head(&mut ours, HOST).await;
    (got.map(|a| a.status), app.await.unwrap())
}

/// REQ: API-906 — the state check of a link: one `HEAD /` without any sign-in, a redirect that is not
/// followed, and the statuses that count as up.
#[tokio::test]
async fn api_906_a_link_is_up_when_its_address_answers() {
    let (got, asked) = head("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n").await;
    assert_eq!(got, Ok(200));
    assert!(asked.starts_with("HEAD / HTTP/1.1\r\nHost: films.home.example.net\r\n"));
    let lower = asked.to_ascii_lowercase();
    assert!(!lower.contains("authorization") && !lower.contains("cookie"));
    assert!(!lower.contains("well-known"), "{asked}");
    let (got, _) = head("HTTP/1.1 302 Found\r\nLocation: https://other.example.org/\r\n\r\n").await;
    assert_eq!(got, Ok(302), "reported, and nobody follows it");
    let interim = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
    let (got, _) = head(&format!("{interim}{interim}HTTP/1.1 503 Busy\r\n\r\n")).await;
    assert_eq!(got, Ok(503), "an interim answer isn't the answer");
    assert!(head(interim).await.0.is_err());
    for bad in [
        "",
        "SSH-2.0-OpenSSH_9.6\r\n\r\n\r\n",
        "HTTP/1.1 abc\r\n\r\n",
    ] {
        assert!(head(bad).await.0.is_err(), "{bad:?}");
    }
    let up = crate::companions::link_answers;
    for status in [200, 204, 301, 302, 401, 403, 404, 405, 429, 501] {
        assert!(up(status), "{status}");
    }
    for status in [100, 199, 500, 502, 503, 504] {
        assert!(!up(status), "{status}");
    }
}

/// REQ: API-906 — which apps the discovery offers as a link: one without a manifest, one without the
/// sign-in part, and one whose manifest asks for it. Nothing offers more than a link.
#[test]
fn api_906_discovery_tells_what_fits_a_link() {
    use crate::companions::{is_companion_manifest, no_sign_in, wants_link};
    assert!(!is_companion_manifest(
        b"<!doctype html><title>Films</title>"
    ));
    assert!(!is_companion_manifest(br#"{"detail":"Not Found"}"#));
    assert!(is_companion_manifest(
        br#"{"schema":"wrendns.companion.manifest/1"}"#
    ));
    assert!(wants_link(br#"{"open_hint":"link"}"#));
    for other in [&br#"{"open_hint":"frame"}"#[..], b"{}", b"x"] {
        assert!(!wants_link(other));
    }
    assert!(!no_sign_in(200, br#"{"frame_origins":[]}"#));
    assert!(no_sign_in(200, b"<!doctype html>"));
    assert!(no_sign_in(404, b""));
    for unclear in [401, 403, 429, 500, 503] {
        assert!(!no_sign_in(unclear, b""), "{unclear}");
    }
}

/// REQ: API-906 — a full companion becomes a link: its token is refused at once as removed, its block
/// entries go, and there is no bundle, ticket or pass. Back again it has no pairing, and the token
/// from before stays refused.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one entry through its whole life
async fn api_906_a_link_ends_the_pairing_for_good() {
    let fx = Fixture::new(|_, _| {});
    let caller = admin_caller();
    let auth = Arc::clone(fx.src.auth.get().unwrap());
    let backend = ApiBackend {
        src: Arc::clone(&fx.src),
    };
    let scopes = ["companion:self", "block:write"];
    fx.put(&caller, vec![full(&scopes)]).await.unwrap();
    let bundle = backend
        .companion_issue_token("films".into(), "admin".into())
        .await
        .unwrap();
    let use_token = || present(&auth, &bundle.token);
    assert_eq!(use_token(), Ok(()));
    backend
        .companion_put_block(
            "films".into(),
            "one".into(),
            serde_json::from_value(json!({
                "domain": "ads.example.org", "reason": "test", "forMinutes": 60
            }))
            .unwrap(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(fx.src.config.load().rule.len(), 1);
    let paired = stored(&auth);

    let pv = fx.put(&caller, vec![link()]).await.unwrap();
    assert!(pv.weakening);
    let said = pv.warnings.join(" ");
    assert!(said.contains("Its pairing ends at once"), "{said}");
    assert_eq!(use_token(), Err(Code::CompanionRemoved));
    assert!(auth.companion_token_states().is_empty());
    // The stored record says it too, without the configuration.
    let bare = Auth::new(Arc::clone(auth.state()), Settings::default());
    assert_eq!(present(&bare, &bundle.token), Err(Code::CompanionRemoved));
    assert!(fx.src.config.load().rule.is_empty(), "its blocks went");
    let list = backend.companions(true);
    let entry = &list.companions[0];
    assert!(entry.link && entry.pages.is_empty());
    assert_eq!(entry.scopes.as_deref(), Some(&[][..]));
    assert_eq!(entry.paired, None);
    assert!(backend.companion_origins().is_empty(), "no frame-src");

    let err = backend
        .companion_issue_token("films".into(), "admin".into())
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::CompanionIsLink);
    let err = backend
        .companion_pass_precheck("films", Role::Admin, false)
        .unwrap_err();
    assert_eq!(err.code, Code::CompanionIsLink, "no ticket and no pass");
    let mut asking = link();
    asking["scopes"] = json!(["dns:queries:read"]);
    let err = fx.put(&caller, vec![asking]).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidConfig, "{}", err.detail);
    let patch: CompanionPatch = serde_json::from_value(json!({ "link": false })).unwrap();
    let err =
        crate::companions::patch_companion(&fx.src, "films".into(), patch, None, "admin".into())
            .await
            .unwrap_err();
    assert_eq!(err.code, Code::WeakeningNeedsGuarded);

    // The write ends a token by itself: here one that came back to the store while the entry was a link,
    // which no sync of the policies has seen.
    auth.state().meta_set(TOKENS, Some(&paired)).unwrap();
    let pv = fx.put(&caller, vec![full(&scopes)]).await.unwrap();
    assert!(pv.warnings.join(" ").contains("It has no pairing"));
    assert_eq!(use_token(), Err(Code::CompanionRemoved));
    assert!(auth.companion_token_states().is_empty());
    fx.reload.abort();
}

/// An `Auth` of its own that holds a token for `films`, and the token.
fn paired_auth(dir: &std::path::Path) -> (Auth, String) {
    let state = Arc::new(wrendns_store::state::State::open(&dir.join("s.db")).unwrap());
    let auth = Auth::new(state, Settings::default());
    let token = auth
        .issue_companion_token("films", &["companion:self".to_owned()], now_secs())
        .unwrap();
    (auth, token)
}

fn sync(auth: &Auth, cfg: &Config) {
    auth.sync_companion_tokens(token_policies(cfg)).unwrap();
}

/// REQ: API-906 — an entry of the files goes through no API write: the token ends when the
/// configuration is read, and no new one is made while the entry is a link.
#[test]
fn api_906_a_link_in_the_files_ends_the_token_too() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, token) = paired_auth(dir.path());
    let companion = config(full(&["companion:self"]));
    sync(&auth, &companion);
    assert_eq!(present(&auth, &token), Ok(()));
    sync(&auth, &config(link()));
    assert_eq!(present(&auth, &token), Err(Code::CompanionRemoved));
    let made = auth.issue_companion_token("films", &[], now_secs());
    assert_eq!(made.unwrap_err().code, Code::CompanionIsLink);
    sync(&auth, &companion);
    assert_eq!(present(&auth, &token), Err(Code::CompanionRemoved));
}

/// REQ: API-906, CLU-003 — a replica stores nothing, so there the configuration alone refuses the token
/// that it still holds, and the one that waits for its pull after a member's removal.
#[test]
fn api_906_a_replica_refuses_the_stored_token_of_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, token) = paired_auth(dir.path());
    let companion = config(full(&["companion:self"]));
    for rotated in [false, true] {
        if rotated {
            auth.set_identity_primary(None);
            let policies = token_policies(&companion);
            auth.rotate_companion_tokens_for_removed(&policies, &[], Some("gone"), now_secs())
                .unwrap();
        }
        auth.set_identity_primary(Some("attic".into()));
        sync(&auth, &companion);
        assert_eq!(present(&auth, &token), Ok(()), "rotated: {rotated}");
        let before = stored(&auth);
        sync(&auth, &config(link()));
        assert_eq!(present(&auth, &token), Err(Code::CompanionRemoved));
        assert_eq!(stored(&auth), before, "nothing is stored on a replica");
    }
    // The primary ends both, the old and the new one.
    auth.set_identity_primary(None);
    sync(&auth, &config(link()));
    let bare = Auth::new(Arc::clone(auth.state()), Settings::default());
    assert_eq!(present(&bare, &token), Err(Code::CompanionRemoved));
    assert!(auth.companion_token_states().is_empty());
}

/// REQ: API-906 (§8.5) — a member's removal makes no new token for a link, not even from one that is
/// still in the store.
#[test]
fn api_906_a_member_removal_makes_no_token_for_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, _) = paired_auth(dir.path());
    let ids = auth.companion_token_ids().unwrap();
    let policies = token_policies(&config(link()));
    let owed = auth.rotate_companion_tokens_for_removed(&policies, &[], Some("gone"), now_secs());
    assert!(owed.unwrap());
    assert_eq!(auth.companion_token_ids().unwrap(), ids);
}

/// REQ: API-906, CLU-010 — an entry that isn't in the configuration in force has no say: a link that the
/// start-up hold keeps back, or a companion that was taken out of the files. The answer isn't the
/// final one, since the entry can come back.
#[test]
fn api_906_a_token_without_an_entry_in_force_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, token) = paired_auth(dir.path());
    let hold = crate::upgrade_gate::Hold::new();
    let mut cfg = config(link());
    assert!(hold.at_start_for(&mut cfg, true, &[Feature::Companions]));
    sync(&auth, &cfg);
    assert_eq!(present(&auth, &token), Err(Code::CompanionDisabled));
    sync(&auth, &config(full(&["companion:self"])));
    assert_eq!(present(&auth, &token), Ok(()), "a companion that came back");
    sync(&auth, &config(link()));
    assert_eq!(present(&auth, &token), Err(Code::CompanionRemoved));
}

/// REQ: API-906, API-912 — an entry of the files that becomes a link: its block entries are out of the
/// configuration at once, and their rows go, so they don't return with the full companion.
#[tokio::test]
async fn api_912_a_link_in_the_files_loses_its_blocks() {
    let entry = |v: Value| -> CompanionConfig { serde_json::from_value(v).unwrap() };
    let companion = full(&["companion:self", "block:write"]);
    let fx = Fixture::new(|_, cfg| cfg.companion.push(entry(companion.clone())));
    let auth = Arc::clone(fx.src.auth.get().unwrap());
    let backend = ApiBackend {
        src: Arc::clone(&fx.src),
    };
    let body = json!({ "domain": "ads.example.org", "reason": "test" });
    let input = serde_json::from_value(body).unwrap();
    backend
        .companion_put_block("films".into(), "one".into(), input, false)
        .await
        .unwrap();
    let read = |v: Value| {
        let mut file = (**fx.src.file_config.load()).clone();
        file.companion = vec![entry(v)];
        let rows = crate::managed::entries(auth.state());
        crate::managed::merge_on(&file, &file, &rows).unwrap()
    };
    assert_eq!(read(companion.clone()).rule.len(), 1);
    let linked = read(link());
    assert_eq!(linked.rule.len(), 0);
    crate::companion_blocks::clear_links(&auth, &linked);
    assert!(read(companion).rule.is_empty(), "the row went too");
    fx.reload.abort();
}

/// This machine's own address, since loopback is refused for a companion. Connecting a UDP socket sends
/// nothing. `None` where there is only loopback.
fn own_address() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    wrendns_config::companion::refused_address_reason(ip)
        .is_none()
        .then_some(ip)
}

/// REQ: API-906 — a real HTTP server: the discovery offers the link in the field that the form reads, and
/// the state check finds the server up, then gone.
#[tokio::test]
async fn api_906_a_real_server_is_offered_as_a_link_and_probed() {
    let Some(ip) = own_address() else {
        eprintln!("skipped: this machine has no address but loopback");
        return;
    };
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).await.unwrap_or(0);
            let body = if buf[..n].starts_with(b"HEAD ") {
                ""
            } else {
                "<!doctype html>"
            };
            let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{body}");
            let _ = c.write_all(answer.as_bytes()).await;
        }
    });
    let mut entry = link();
    entry["upstream"] = json!(format!("http://{HOST}:{port}"));
    entry["address"] = json!([ip]);
    let ask = json!({ "upstream": entry["upstream"], "address": [ip] });
    let runtime = crate::companions::Runtime::default();
    let empty = Config::default();
    let found = runtime
        .discover(
            serde_json::from_value(ask).unwrap(),
            &Arc::new(empty.clone()),
            &empty,
            &crate::device_dns::DeviceNames::default(),
            Vec::new(),
        )
        .await
        .unwrap();
    let found = serde_json::to_value(&found).unwrap();
    assert_eq!(found["linkHint"], "no_manifest", "{found}");
    assert!(found["manifest"].is_null(), "{found}");

    let cfg = config(entry);
    runtime.reconfigure(&cfg, Vec::new());
    assert_eq!(reached(&runtime, "available").await, None);
    app.abort();
    let _ = app.await;
    runtime.reconfigure(&cfg, Vec::new());
    let why = reached(&runtime, "unavailable").await;
    assert_eq!(why.as_deref(), Some("unreachable"));
    runtime.reconfigure(&empty, Vec::new());
}

/// Waits for the state `want` of `films` and gives its reason.
async fn reached(runtime: &crate::companions::Runtime, want: &str) -> Option<String> {
    for _ in 0..200 {
        if let Some(s) = runtime.snapshots().get("films")
            && s.state == want
        {
            return s.reason.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("never {want}: {:?}", runtime.snapshots());
}

/// REQ: API-906, CLU-002 — two nodes over mutual TLS: the guarded change made on the replica goes to the
/// primary, which stores the link. The version that the replica then reads has a link there too.
#[tokio::test]
async fn api_906_a_link_made_on_a_replica() {
    let _turn = GATE.lock().await;
    let nodes = pair("1.2.0", "1.2.0").await;
    let primary = Fixture::new(|src, _| src.cluster = Some(Arc::clone(&nodes.primary)));
    let replica = Fixture::new(|src, _| src.cluster = Some(Arc::clone(&nodes.replica)));
    let _ = primary.src.guarded.set(Arc::clone(&primary.engine));
    let _ = replica.src.guarded.set(Arc::clone(&replica.engine));
    crate::http::serve_peers(&primary.src);
    let caller = admin_caller();
    let value = json!({ "companion": [link()] });
    let pv = crate::companions::forward_guarded_preview(
        &replica.src,
        &caller,
        GuardedPreviewRequest {
            node: None,
            value: value.clone(),
            options: Value::Null,
        },
    )
    .await
    .unwrap();
    assert!(pv.effect.contains("only a link"), "{}", pv.effect);
    crate::companions::forward_guarded_apply(
        &replica.src,
        &caller,
        GuardedApplyRequest {
            node: None,
            preview_id: pv.preview_id.clone(),
            confirm: pv.phrase.clone(),
            reason: Some("test".into()),
            value,
            options: Value::Null,
            acknowledge: Vec::new(),
        },
    )
    .await
    .unwrap();
    let made = primary.src.config.load().companion.clone();
    assert_eq!(made.len(), 1);
    assert!(made[0].link && made[0].scopes.is_empty());
    // What the primary publishes, read by the replica.
    let sent = serde_json::to_vec(&made).unwrap();
    let read: Vec<CompanionConfig> = serde_json::from_slice(&sent).unwrap();
    assert_eq!(read, made);
    let cfg = Config {
        companion: read,
        ..Config::default()
    };
    replica.src.config.store(Arc::new(cfg));
    let list = ApiBackend {
        src: Arc::clone(&replica.src),
    }
    .companions(true);
    assert!(list.companions[0].link);
    primary.reload.abort();
    replica.reload.abort();
}

/// REQ: API-906, CLU-010 — a member that doesn't know links: the first one waits and the refusal names
/// the member, whether or not other companions are there. A full companion goes on being accepted.
#[tokio::test]
async fn api_906_the_first_link_waits_for_an_older_member() {
    let _turn = GATE.lock().await;
    let older: Vec<String> = own_features()
        .into_iter()
        .filter(|f| f != Feature::CompanionLinks.name())
        .collect();
    let nodes = pair_both_features("1.2.0", "1.1.1", None, Some(older)).await;
    let gate = |before: &Config, after: &Config| {
        crate::upgrade_gate::enforce_companions(Some(&nodes.primary), before, after)
    };
    let (none, linked) = (Config::default(), config(link()));
    let paired = config(full(&["companion:self"]));
    assert_eq!(gate(&none, &paired), Ok(()));
    for before in [&none, &paired] {
        let why = gate(before, &linked).unwrap_err();
        assert!(
            why.contains("only a link") && why.contains("1.1.1"),
            "{why}"
        );
    }
    assert_eq!(gate(&linked, &paired), Ok(()), "taking it away never waits");
}

/// REQ: API-906, CLU-010 — the start-up hold keeps back the links only, and lets them pass when the
/// cluster has had them.
#[test]
fn api_906_the_start_up_hold_keeps_links_back() {
    let mut cfg = config(link());
    let mut other = full(&["companion:self"]);
    other["id"] = json!("hub");
    cfg.companion.push(serde_json::from_value(other).unwrap());
    let hold = crate::upgrade_gate::Hold::new();
    let mut served = cfg.clone();
    assert!(hold.at_start_for(&mut served, true, &[Feature::Companions]));
    assert_eq!(served.companion.len(), 1);
    assert!(!served.companion[0].link);
    assert_eq!(hold.held_features(), [Feature::CompanionLinks]);

    let dir = tempfile::tempdir().unwrap();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let at = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&at).unwrap();
    for (entry, has) in [(link(), true), (full(&["companion:self"]), false)] {
        let sent = serde_json::to_vec(&json!({ "companion": [entry] })).unwrap();
        std::fs::write(at.join("published-config.json"), sent).unwrap();
        let known = crate::replication::published_features(&cfg);
        assert_eq!(known.contains(&Feature::CompanionLinks), has);
    }
}
