// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-909, API-907 (T42.4) - the device-link routes on a node: its router, its store and its
//! configuration. An administrator's calls carry a session; a computer's come over TLS from its
//! address.

#![allow(clippy::unwrap_used)] // test assertions

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth::Role;
use wrendns_api::auth::routes::{HOST_COOKIE, TlsConnection};

use super::*;
use crate::credential_tests::{Harness, harness_from};

const PC: &str = "dev_abababababababababababababababab";
const TV: &str = "dev_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const PC_IP: [u8; 4] = [192, 0, 2, 70];
const INSTALL: &str = "wren-test-install-id-0001";

/// A node with TLS, two devices, and an administrator who is signed in.
struct Rig {
    h: Harness,
    cookie: String,
    csrf: String,
}

fn rig() -> Rig {
    let toml = format!(
        "[[client]]\nname = \"Sam's pc\"\nmatch = [\"192.0.2.70\"]\nfixed = [\"192.0.2.70\"]\nid = \"{PC}\"\n\
         [[client]]\nname = \"tv\"\nmatch = [\"192.0.2.80\"]\nfixed = [\"192.0.2.80\"]\nid = \"{TV}\"\n"
    );
    let allowed = ["127.0.0.0/8", "192.0.2.0/24"].map(|n| wrendns_config::Cidr::parse(n).unwrap());
    let h = harness_from(&toml, None, allowed.to_vec());
    let mut cfg = (**h.src.config.load()).clone();
    cfg.api.public_url = Some(wrendns_config::SafeString::new("https://dns.example").unwrap());
    in_force(&h.src, cfg);
    let (cookie, csrf) = session(&h, "root");
    Rig { h, cookie, csrf }
}

/// Takes `cfg` as a reload does.
fn in_force(src: &Sources, cfg: wrendns_config::Config) {
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    src.pipeline.reload(
        // No test here resolves a name, and the harness's upstream holds a planted credential.
        Arc::new(
            wrendns_upstream::Router::from_config(&wrendns_config::Config::default()).unwrap(),
        ),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    src.link_seen.reconfigure(&cfg);
    src.config.store(Arc::new(cfg));
}

fn session(h: &Harness, user: &str) -> (String, String) {
    let u = h.auth.state().user_by_name(user).unwrap().unwrap();
    let s = h
        .auth
        .start_session(&u, [127, 0, 0, 1].into(), wrendns_verdict::unix_now())
        .unwrap();
    (format!("{HOST_COOKIE}={}", s.cookie), s.csrf)
}

fn request(method: &str, path: &str, from: [u8; 4], body: Option<&Value>) -> Request<Body> {
    let b = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((from, 40_000))))
        .body(b)
        .unwrap()
}

impl Rig {
    async fn send(&self, r: Request<Body>) -> (u16, Value) {
        let (s, _, text) = self.h.send(r).await;
        (s.as_u16(), serde_json::from_str(&text).unwrap_or_default())
    }

    /// As the signed-in administrator.
    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        self.as_user(&self.cookie, &self.csrf, method, path, body)
            .await
    }

    async fn as_user(
        &self,
        cookie: &str,
        csrf: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut r = request(method, path, [127, 0, 0, 1], body.as_ref());
        r.extensions_mut().insert(TlsConnection);
        r.headers_mut().insert("cookie", cookie.parse().unwrap());
        r.headers_mut()
            .insert("x-csrf-token", csrf.parse().unwrap());
        self.send(r).await
    }

    /// As the computer at `from`, with its token and its install.
    async fn app(
        &self,
        method: &str,
        path: &str,
        from: [u8; 4],
        token: Option<(&str, Option<&str>)>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut r = request(method, path, from, body.as_ref());
        r.extensions_mut().insert(TlsConnection);
        if let Some((t, install)) = token {
            let v = format!("Bearer {t}").parse().unwrap();
            r.headers_mut().insert("authorization", v);
            if let Some(i) = install {
                r.headers_mut()
                    .insert("wren-install-id", i.parse().unwrap());
            }
        }
        self.send(r).await
    }

    async fn make(&self, label: &str, managed: bool, first: bool) -> Value {
        let mut b = json!({ "label": label, "managed": managed });
        if first {
            b["sharedUse"] = json!(false);
            b["childUse"] = json!(false);
        }
        let (s, v) = self
            .admin("POST", &format!("/clients/{PC}/links"), Some(b))
            .await;
        assert_eq!(s, 201, "{v}");
        v
    }

    async fn open(&self, code: &Value, install: &str) -> (u16, Value) {
        let b = json!({
            "code": code, "installId": install, "appVersion": "1.0.0",
            "os": { "family": "linux", "version": "6.18" },
            "hostName": "sams-pc", "osAccount": "sam",
        });
        self.app("POST", "/auth/link", PC_IP, None, Some(b)).await
    }

    async fn links(&self) -> Value {
        let (s, v) = self
            .admin("GET", &format!("/clients/{PC}/links"), None)
            .await;
        assert_eq!(s, 200, "{v}");
        v
    }

    /// A link that an administrator confirmed: its ID and its token.
    async fn linked(&self, managed: bool, first: bool) -> (String, String) {
        let made = self.make("Sam's account", managed, first).await;
        let (s, v) = self.open(&made["code"], INSTALL).await;
        assert_eq!(s, 200, "{v}");
        let id = made["info"]["id"].as_str().unwrap().to_owned();
        let path = format!("/clients/{PC}/links/{id}/confirm");
        let typed = json!({ "fingerprint": "OURA-7ZCF" });
        assert_eq!(self.admin("POST", &path, Some(typed)).await.0, 200);
        (id, v["token"].as_str().unwrap().to_owned())
    }

    fn audit(&self) -> String {
        let page = self.h.auth.state().audit_page(None, 200, None, None);
        format!("{:?}", page.unwrap())
    }
}

fn ours<'a>(list: &'a Value, id: &str) -> &'a Value {
    let l = list["links"].as_array().unwrap();
    l.iter().find(|l| l["id"] == id).unwrap()
}

// REQ: API-909 (AC 1, 3, 5) - a link from the code to the confirm: what the string holds, what each side
// sees, and what never shows: the fingerprint of a link that waits, a token or a code in the audit log.
#[tokio::test]
async fn api_909_a_link_from_code_to_confirm() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    let raw = made["linkString"].as_str().unwrap();
    let raw = raw.strip_prefix("wrendns-link:1:").unwrap();
    let dec = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .unwrap();
    let v: Value = serde_json::from_slice(&dec).unwrap();
    assert_eq!(
        (&v["code"], &v["api"][0]),
        (&made["code"], &json!("https://dns.example"))
    );

    let (s, v) = r.open(&made["code"], INSTALL).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["link"]["state"], "pending");
    assert_eq!(v["device"], json!({ "name": "Sam's pc" }));
    assert!(
        v["link"].get("userMayStopDns").is_none(),
        "not a managed link"
    );
    let id = made["info"]["id"].as_str().unwrap();

    let list = r.links().await;
    let l = ours(&list, id);
    assert!(l.get("fingerprint").is_none(), "{l}");
    assert!(
        !list.to_string().contains("OURA"),
        "a pending link's fingerprint is shown"
    );
    assert_eq!(l["claimed"]["osAccount"], "sam");
    assert_eq!(l["sources"][0]["attributed"], true);
    assert_eq!(l["sources"][0]["address"], "192.0.2.70");

    let confirm = format!("/clients/{PC}/links/{id}/confirm");
    let wrong = json!({ "fingerprint": "AAAA-AAAA" });
    let (s, v) = r.admin("POST", &confirm, Some(wrong)).await;
    assert_eq!((s, &v["field"]), (400, &json!("fingerprint")));
    let (s, v) = r
        .admin("POST", &confirm, Some(json!({ "fingerprint": "oura7zcf" })))
        .await;
    assert_eq!(
        (s, &v["state"], &v["fingerprint"]),
        (200, &json!("active"), &json!("OURA-7ZCF"))
    );

    let token = made["code"].as_str().unwrap();
    let log = r.audit();
    for a in [
        "device.link.create",
        "device.link.open",
        "device.link.confirm",
    ] {
        assert!(log.contains(a), "{a}: {log}");
    }
    assert!(!log.contains(token) && !log.contains("tt_"));
}

// REQ: API-909 (AC 2, 19), API-907 - only a signed-in administrator changes a link: not an API token of the
// same person, not an operator, not the linked computer, not nobody. Nothing is changed by any of them.
#[tokio::test]
async fn api_909_only_a_signed_in_administrator_changes_links() {
    let r = rig();
    let (id, token) = r.linked(true, true).await;
    r.h.auth
        .create_user("olive", "an operator's pass", Role::Operator, false, 1)
        .unwrap();
    let (cookie, csrf) = session(&r.h, "olive");
    let base = format!("/clients/{PC}/links");
    let one = format!("{base}/{id}");
    let calls = [
        (
            "POST",
            base.clone(),
            json!({ "label": "x", "managed": false }),
        ),
        ("PATCH", base.clone(), json!({ "childUse": true })),
        ("PATCH", one.clone(), json!({ "userMayStopDns": true })),
        ("POST", format!("{one}/confirm"), json!({})),
        ("POST", format!("{one}/remove"), json!({})),
        ("POST", format!("{one}/clear-installs"), json!({})),
        (
            "POST",
            format!("{one}/conflict"),
            json!({ "kind": "ended", "version": "00", "apply": true }),
        ),
        ("DELETE", one, json!({})),
    ];
    let before = r.links().await;
    for (m, path, b) in calls {
        let (s, _) = r.as_user(&cookie, &csrf, m, &path, Some(b.clone())).await;
        assert_eq!(s, 403, "an operator: {m} {path}");
        let mut own = r.h.request(m, &format!("/api/v1{path}"), Some(&b));
        own.extensions_mut().insert(TlsConnection);
        assert_eq!(r.send(own).await.0, 403, "an API token: {m} {path}");
        let (s, _) = r
            .app(
                m,
                &path,
                PC_IP,
                Some((&token, Some(INSTALL))),
                Some(b.clone()),
            )
            .await;
        assert_eq!(s, 403, "the computer: {m} {path}");
        assert_eq!(
            r.app(m, &path, PC_IP, None, Some(b)).await.0,
            401,
            "nobody: {m} {path}"
        );
    }
    let mut after = r.links().await;
    let mut before = before;
    for v in [&mut before, &mut after] {
        v["links"][0].as_object_mut().unwrap().remove("lastUsedAt");
    }
    assert_eq!(before, after);
}

// REQ: API-909 (AC 5) - what each reader gets: an operator the claims and addresses, a viewer neither.
#[tokio::test]
async fn api_909_a_viewer_sees_no_claimed_value() {
    let r = rig();
    r.linked(false, true).await;
    for (user, role) in [("vic", Role::Viewer), ("olive", Role::Operator)] {
        r.h.auth
            .create_user(user, "a long password", role, false, 1)
            .unwrap();
        let (cookie, csrf) = session(&r.h, user);
        let path = format!("/clients/{PC}/links");
        let (s, v) = r.as_user(&cookie, &csrf, "GET", &path, None).await;
        assert_eq!(s, 200);
        let l = &v["links"][0];
        assert_eq!(l["fingerprint"], "OURA-7ZCF");
        let private = ["192.0.2.70", "sams-pc", "\"sam\""];
        let shown = private
            .iter()
            .filter(|p| v.to_string().contains(**p))
            .count();
        assert_eq!(
            shown,
            if role == Role::Viewer { 0 } else { 3 },
            "{user}: {v}"
        );
        assert!(l.get("offeredMatcher").is_none());
    }
}

// REQ: API-909 (AC 7) - a computer ends its own link; a managed one only once an administrator began the
// removal, and a second time gets the common 401.
#[tokio::test]
async fn api_909_unlink_rules() {
    let r = rig();
    let (id, token) = r.linked(true, true).await;
    let me = Some((token.as_str(), Some(INSTALL)));
    let (s, v) = r.app("DELETE", "/self", PC_IP, me, None).await;
    assert_eq!((s, &v["code"]), (403, &json!("managed_link")));
    let remove = format!("/clients/{PC}/links/{id}/remove");
    let (s, v) = r.admin("POST", &remove, None).await;
    assert_eq!((s, &v["state"]), (200, &json!("removing")));
    assert_eq!(r.app("DELETE", "/self", PC_IP, me, None).await.0, 204);
    let (s, v) = r.app("DELETE", "/self", PC_IP, me, None).await;
    assert_eq!((s, &v["code"]), (401, &json!("unauthorized")));
    let log = r.audit();
    assert!(log.contains(&format!("device:{PC}/{id}")), "{log}");

    let (_, token) = r.linked(false, false).await;
    let me = Some((token.as_str(), Some(INSTALL)));
    assert_eq!(r.app("DELETE", "/self", PC_IP, me, None).await.0, 204);
}

// REQ: API-909 (AC 4) - over the routes: malformed is 400 with the field, the eleventh wrong code 401, the
// twelfth 429, and a right one still passes.
#[tokio::test]
async fn api_909_wrong_codes_over_the_api() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    let (s, v) = r.open(&json!("wrendns_lc_short"), INSTALL).await;
    assert_eq!((s, &v["field"]), (400, &json!("code")));
    let (s, v) = r.open(&made["code"], "too-short").await;
    assert_eq!((s, &v["field"]), (400, &json!("installId")));
    let wrong = json!(format!("wrendns_lc_{}", "a".repeat(32)));
    for i in 0..11 {
        assert_eq!(r.open(&wrong, INSTALL).await.0, 401, "{i}");
    }
    assert_eq!(r.open(&wrong, INSTALL).await.0, 429);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(r.open(&made["code"], INSTALL).await.0, 200);
    // Nobody is locked out of the sign-in.
    let now = wrendns_verdict::unix_now();
    let login = r.h.auth.login(
        "root",
        "correct horse battery",
        None,
        None,
        PC_IP.into(),
        now,
    );
    assert!(login.is_ok());
}

// REQ: API-907 (AC 4 of T42.3, moved here) - a code over plain HTTP is spent, also when the caller is the node.
#[tokio::test]
async fn api_907_a_code_in_clear_is_spent() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    let body = json!({ "code": made["code"], "installId": INSTALL });
    let (status, v) = r
        .send(request("POST", "/auth/link", [127, 0, 0, 1], Some(&body)))
        .await;
    assert_eq!((status, &v["code"]), (403, &json!("insecure_transport")));
    assert_eq!(r.open(&made["code"], INSTALL).await.0, 401);
    let list = r.links().await;
    let l = ours(&list, made["info"]["id"].as_str().unwrap());
    assert_eq!(
        (&l["endReason"], &l["findings"]),
        (&json!("exposed"), &json!(["exposed"]))
    );
}

// REQ: API-909 (AC 8, 13) - each call leaves when and from where; an address that is not the computer's, and a
// second install or none, are findings. An administrator clears the second.
#[tokio::test]
async fn api_909_last_use_and_source_finding() {
    let r = rig();
    let (id, token) = r.linked(true, true).await;
    let mut st = Progress::default();
    // `DELETE /self` on a managed link is refused, and is a call all the same.
    let call = async |from, install: Option<&str>| {
        let me = Some((token.as_str(), install));
        assert_eq!(r.app("DELETE", "/self", from, me, None).await.0, 403);
    };
    call(PC_IP, Some(INSTALL)).await;
    pass_uses(&r.h.src, &r.h.auth, &mut st).await;
    let list = r.links().await;
    let l = ours(&list, &id);
    assert_eq!(
        (&l["lastSource"], &l["findings"]),
        (&json!("192.0.2.70"), &json!([]))
    );
    assert!(l["lastUsedAt"].is_string());

    // Another device's address: passed on within the minute, not at once.
    call([192, 0, 2, 80], Some(INSTALL)).await;
    pass_uses(&r.h.src, &r.h.auth, &mut st).await;
    assert_eq!(ours(&r.links().await, &id)["findings"], json!([]));
    st.uses = None;
    pass_uses(&r.h.src, &r.h.auth, &mut st).await;
    assert_eq!(
        ours(&r.links().await, &id)["findings"],
        json!(["other_source"])
    );
}

// REQ: API-909 (AC 8) - a second install of one token, none or one of a bad form is a finding at once. The
// computer may still end its link; an administrator clears the finding.
#[tokio::test]
async fn api_909_install_conflict() {
    let r = rig();
    let (id, token) = r.linked(true, true).await;
    let mut st = Progress::default();
    let call = async |install: Option<&str>| {
        let me = Some((token.as_str(), install));
        assert_eq!(r.app("DELETE", "/self", PC_IP, me, None).await.0, 403);
    };
    for install in [None, Some("another-install-id-000002"), Some("bad form!")] {
        // Seen at once, whenever the last calls were passed on.
        call(install).await;
        pass_uses(&r.h.src, &r.h.auth, &mut st).await;
        assert_eq!(
            ours(&r.links().await, &id)["findings"],
            json!(["two_installs"]),
            "{install:?}"
        );
        let clear = format!("/clients/{PC}/links/{id}/clear-installs");
        assert_eq!(r.admin("POST", &clear, None).await.0, 200);
        assert_eq!(ours(&r.links().await, &id)["findings"], json!([]));
    }
    call(None).await;
    pass_uses(&r.h.src, &r.h.auth, &mut st).await;
    let remove = format!("/clients/{PC}/links/{id}/remove");
    assert_eq!(r.admin("POST", &remove, None).await.0, 200);
    let me = Some((token.as_str(), Some("another-install-id-000002")));
    assert_eq!(r.app("DELETE", "/self", PC_IP, me, None).await.0, 204);
}

// REQ: API-909 (AC 19) - the switch is off on a new managed link; an administrator sets it when they make the
// link or later, and each change is audited with both values. It is no switch of another link, and the
// body has no other member. (Who may call: `api_909_only_a_signed_in_administrator_changes_links`.)
#[tokio::test]
async fn api_909_user_may_stop_dns_admin_only() {
    let r = rig();
    let made = r.make("Sam's account", true, true).await;
    assert_eq!(made["info"]["userMayStopDns"], false);
    let one = |v: &Value| format!("/clients/{PC}/links/{}", v["info"]["id"].as_str().unwrap());
    let path = one(&made);
    let on = json!({ "userMayStopDns": true });
    let (s, v) = r.admin("PATCH", &path, Some(on.clone())).await;
    assert_eq!((s, &v["userMayStopDns"]), (200, &json!(true)));
    let log = r.audit();
    let entry = &log[log.find("device.link.update").unwrap()..];
    let entry: String = entry.chars().take(600).collect();
    assert!(
        entry.contains("false") && entry.contains("true"),
        "the old and the new value: {entry}"
    );
    let more = json!({ "userMayStopDns": false, "label": "x" });
    assert_eq!(r.admin("PATCH", &path, Some(more)).await.0, 400);

    let plain = r.make("Kim", false, false).await;
    let (s, v) = r.admin("PATCH", &one(&plain), Some(on)).await;
    assert_eq!((s, &v["field"]), (400, &json!("userMayStopDns")));
    let b = json!({ "label": "Alex", "managed": true, "userMayStopDns": true });
    let (s, v) = r
        .admin("POST", &format!("/clients/{PC}/links"), Some(b))
        .await;
    assert_eq!((s, &v["info"]["userMayStopDns"]), (201, &json!(true)));
    assert_eq!(
        ours(&r.links().await, made["info"]["id"].as_str().unwrap())["userMayStopDns"],
        true
    );
}

// REQ: API-909 (AC 9) - the administrator who made a link is disabled: the link goes on working, and is
// listed for the others to look at.
#[tokio::test]
async fn api_909_a_link_outlives_its_maker() {
    let r = rig();
    r.h.auth
        .create_user("ada", "another long password", Role::Admin, false, 1)
        .unwrap();
    let (cookie, csrf) = session(&r.h, "ada");
    let b = json!({ "label": "x", "managed": false, "sharedUse": false, "childUse": false });
    let path = format!("/clients/{PC}/links");
    let (s, made) = r.as_user(&cookie, &csrf, "POST", &path, Some(b)).await;
    assert_eq!(s, 201);
    let (_, v) = r.open(&made["code"], INSTALL).await;
    let ada = r.h.auth.state().user_by_name("ada").unwrap().unwrap();
    r.h.auth.state().delete_user(ada.id).unwrap();
    assert_eq!(
        r.links().await["links"][0]["findings"],
        json!(["maker_gone"])
    );
    let token = v["token"].as_str().unwrap();
    assert!(r.h.auth.links().authenticate(token).is_ok());
}

// REQ: API-909 (AC 10 of the design, the offered matcher) - offered from what the node saw, to a device that
// has no matcher of one host yet; never another device's address, and only to an administrator.
#[tokio::test]
async fn api_909_the_matcher_comes_from_the_node() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    r.open(&made["code"], INSTALL).await;
    let id = made["info"]["id"].as_str().unwrap();
    let offered = async || ours(&r.links().await, id).get("offeredMatcher").cloned();
    assert_eq!(offered().await, None, "it is matched already");
    let set = |m: &str| {
        let mut cfg = (**r.h.src.config.load()).clone();
        cfg.client[0].match_keys = vec![wrendns_config::SafeString::new(m).unwrap()];
        cfg.client[0].fixed.retain(|_| m.ends_with("/32"));
        r.h.src.config.store(Arc::new(cfg));
    };
    set("192.0.2.70/32");
    assert!(
        source(&r.h.src, PC, PC_IP.into()).attributed,
        "one host as a network"
    );
    set("192.0.2.0/24");
    let seen = source(&r.h.src, PC, [192, 0, 2, 71].into());
    assert!(!seen.per_host && !seen.attributed && !seen.other);
    assert_eq!(offered().await.unwrap()["matcher"], "192.0.2.70");
    let tv = source(&r.h.src, PC, [192, 0, 2, 80].into());
    assert!(tv.other && !tv.attributed, "another device's address");
}

// REQ: API-909 (AC 6) - a removed device's links end only when a whole configuration build says that it is
// gone and no stored row holds it. A build that fell back, and a row that does not read, end none.
#[tokio::test]
async fn api_909_a_fallback_build_ends_no_link() {
    let r = rig();
    let (id, token) = r.linked(false, true).await;
    let (src, auth) = (&r.h.src, &r.h.auth);
    let mut with = (**src.config.load()).clone();
    with.node.data_dir = wrendns_config::SafeString::new(r.h.dir_path().to_str().unwrap()).unwrap();
    let mut without = with.clone();
    without.client.remove(0);
    let live = || auth.links().authenticate(&token).is_ok();

    // Each alone is not enough: a fallback, a device in force, a stored row that holds the ID.
    src.config.store(Arc::new(without.clone()));
    note_gone_at(&without, false);
    tidy(src, auth).await;
    assert!(live(), "a build that fell back ended a link");
    src.config.store(Arc::new(with.clone()));
    note_gone_at(&without, true);
    tidy(src, auth).await;
    assert!(live(), "the device is in force");
    src.config.store(Arc::new(without.clone()));
    let broken = format!("{{\"name\": 7, \"id\": \"{PC}\"");
    auth.state()
        .put_managed(crate::managed::CLIENT, "pc", &broken, None, None, 1, "t")
        .unwrap();
    note_gone_at(&without, true);
    tidy(src, auth).await;
    assert!(live(), "a stored row that does not read is no removal");

    auth.state()
        .put_and_remove_managed(&[], &[(crate::managed::CLIENT, "pc")], None, 2, "t", None)
        .unwrap();
    note_gone_at(&without, true);
    tidy(src, auth).await;
    assert!(!live(), "the device was removed");
    let held = auth.links().held().unwrap();
    let why = held.rows.links[&id].ended.unwrap().reason;
    assert_eq!(
        why,
        wrendns_api::device_link::rows::EndReason::DeviceDeleted
    );
}

const SELF_KEYS: [&str; 11] = [
    "apiAddresses",
    "apiPins",
    "attribution",
    "contracts",
    "device",
    "group",
    "link",
    "node",
    "read",
    "resolvers",
    "usage",
];
const SHORT_KEYS: [&str; 5] = ["apiAddresses", "apiPins", "contracts", "device", "link"];

fn keys(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

impl Rig {
    async fn me(&self, token: &str, from: [u8; 4]) -> (u16, Value) {
        self.app("GET", "/self", from, Some((token, Some(INSTALL))), None)
            .await
    }

    /// The configuration, changed.
    fn configure(&self, f: impl FnOnce(&mut wrendns_config::Config)) {
        let mut cfg = (**self.h.src.config.load()).clone();
        f(&mut cfg);
        in_force(&self.h.src, cfg);
    }
}

// REQ: API-908 (AC 1, 13) - an active link reads every field; one that waits or is being removed reads the short
// answer, with the same addresses and pins.
#[tokio::test]
async fn api_908_self_answer_and_short_answer() {
    let r = rig();
    r.configure(|_| {});
    let made = r.make("Sam's account", false, true).await;
    let (_, v) = r.open(&made["code"], INSTALL).await;
    let token = v["token"].as_str().unwrap().to_owned();
    let id = made["info"]["id"].as_str().unwrap();
    let (s, waits) = r.me(&token, PC_IP).await;
    assert_eq!((s, keys(&waits)), (200, SHORT_KEYS.to_vec()), "{waits}");
    assert_eq!(waits["device"], json!({ "name": "Sam's pc" }));
    assert_eq!(waits["link"]["state"], "pending");
    assert!(waits["link"]["lapsesAt"].is_string());

    let base = format!("/clients/{PC}/links/{id}");
    let typed = json!({ "fingerprint": "OURA-7ZCF" });
    let done = r
        .admin("POST", &format!("{base}/confirm"), Some(typed))
        .await;
    assert_eq!(done.0, 200);
    let (s, v) = r.me(&token, PC_IP).await;
    assert_eq!((s, keys(&v)), (200, SELF_KEYS.to_vec()), "{v}");
    assert_eq!(v["device"], json!({ "id": PC, "name": "Sam's pc" }));
    assert_eq!(
        v["contracts"],
        json!({ "blocked": [1], "link": [1], "report": [1] })
    );
    assert_eq!(v["apiAddresses"], json!(["https://dns.example"]));
    assert_eq!(
        v["attribution"],
        json!({ "matched": true, "by": "address" })
    );
    assert_eq!(
        v["usage"],
        json!({ "available": true, "reason": null, "recentQuery": false })
    );
    assert_eq!(v["read"], json!({ "names": "shown", "namesReason": null }));
    assert_eq!(
        (&v["group"], &v["link"]["managedReason"]),
        (&Value::Null, &Value::Null)
    );
    for k in ["apiAddresses", "apiPins"] {
        assert_eq!(v[k], waits[k]);
    }

    assert_eq!(
        r.admin("POST", &format!("{base}/remove"), None).await.0,
        200
    );
    let (s, v) = r.me(&token, PC_IP).await;
    assert_eq!((s, keys(&v)), (200, SHORT_KEYS.to_vec()));
    assert_eq!(v["link"]["state"], "removing");
}

// REQ: API-908 (AC 2, 20) - a managed link is not told how its computer is recognised, and carries the switch; one
// that is not managed is told, and has no switch.
#[tokio::test]
async fn api_908_managed_link_withholds_fields() {
    let r = rig();
    let (id, token) = r.linked(true, true).await;
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(v["attribution"], json!({ "matched": true }));
    assert_eq!(v["link"]["managedReason"], "own");
    assert_eq!(v["link"]["userMayStopDns"], false);
    let on = json!({ "userMayStopDns": true });
    let path = format!("/clients/{PC}/links/{id}");
    assert_eq!(r.admin("PATCH", &path, Some(on)).await.0, 200);
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(v["link"]["userMayStopDns"], true);

    let r = rig();
    let (_, token) = r.linked(false, true).await;
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(v["attribution"]["by"], "address");
    assert!(v["link"].get("userMayStopDns").is_none());
}

// REQ: API-908 (AC 2, 3, 7), ADR-1223 - what the node may say of the use: only for a device known as one computer, at
// privacy level 0, with the query log on. The address of another device is told as no more than unknown.
#[tokio::test]
async fn api_908_per_host_rule() {
    let r = rig();
    let (_, token) = r.linked(false, true).await;
    let why = async || {
        let (_, v) = r.me(&token, PC_IP).await;
        assert!(v["usage"].get("recentQuery").is_none() || v["usage"]["available"] == true);
        (
            v["usage"]["reason"].clone(),
            v["attribution"]["matched"].clone(),
        )
    };
    assert_eq!(why().await, (Value::Null, json!(true)));
    let (_, v) = r.me(&token, [192, 0, 2, 80]).await;
    assert_eq!(v["attribution"], json!({ "matched": false, "by": null }));
    assert!(!v.to_string().contains(TV) && !v.to_string().contains("\"tv\""));
    r.configure(|c| c.client[0].fixed.clear());
    assert_eq!(why().await, (json!("shared_attribution"), json!(false)));
    r.configure(|c| {
        c.client[0].match_keys = vec![wrendns_config::SafeString::new("192.0.2.64/28").unwrap()];
    });
    assert_eq!(why().await, (json!("shared_attribution"), json!(false)));
    r.configure(|c| {
        c.client[0].match_keys = vec![wrendns_config::SafeString::new("192.0.2.70").unwrap()];
        c.client[0].fixed = c.client[0].match_keys.clone();
        c.telemetry.qlog.enabled = false;
    });
    assert_eq!(why().await, (json!("querylog_off"), json!(true)));
    r.configure(|c| c.telemetry.qlog.privacy_level = 1);
    assert_eq!(why().await.0, json!("privacy_level"));
}

// REQ: API-908 (AC 4) - a device known by its client ID alone: the call's address is its own while the ID came from
// there in a DoH path within 15 minutes, and not when another device is fixed to that address.
#[tokio::test]
async fn api_908_a_client_id_attributes_the_address() {
    let r = rig();
    r.configure(|c| {
        c.client[0].match_keys = vec![wrendns_config::SafeString::new("id:sams-pc").unwrap()];
        c.client[0].fixed.clear();
    });
    let (_, token) = r.linked(false, true).await;
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(
        v["attribution"],
        json!({ "matched": false, "by": "default" })
    );
    let now = wrendns_verdict::unix_now();
    for ip in [PC_IP, [192, 0, 2, 80]] {
        r.h.src
            .link_seen
            .note(now * 1_000_000, 1, Some(ip.into()), (true, true), |_| None);
    }
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(
        v["attribution"],
        json!({ "matched": true, "by": "client_id" })
    );
    let (_, v) = r.me(&token, [192, 0, 2, 80]).await;
    assert_eq!(
        v["attribution"]["matched"], false,
        "the television's address"
    );
}

// REQ: API-908 (AC 14) - the settings reach the computer: the resolvers, and the group's display name, never its own.
#[tokio::test]
async fn api_908_settings_reach_the_computer() {
    let r = rig();
    let (_, token) = r.linked(false, true).await;
    r.configure(|c| {
        c.clients.resolvers = vec![
            "192.0.2.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ];
    });
    let (_, v) = r.me(&token, PC_IP).await;
    assert_eq!(v["resolvers"], json!(["192.0.2.53", "2001:db8::53"]));
    let group = |shown: Option<&str>| {
        let toml = shown.map_or(String::new(), |d| format!("display_name = \"{d}\"\n"));
        let l = wrendns_config::Loader::new().toml_str(
            "t.toml",
            format!("[[group]]\nname = \"secret-kids\"\n{toml}"),
        );
        l.env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config
            .group
    };
    for (shown, want) in [(None, Value::Null), (Some("Family"), json!("Family"))] {
        r.configure(|c| {
            c.group = group(shown);
            c.client[0].groups = vec![wrendns_config::SafeString::new("secret-kids").unwrap()];
        });
        let (_, v) = r.me(&token, PC_IP).await;
        assert_eq!(v["group"], want);
        assert!(!v.to_string().contains("secret-kids"), "{v}");
    }
}

// REQ: API-908 (AC 8) - the thirteenth call in a minute is refused, with the wait; every answer counts but a 401, and
// each token has its own count.
#[tokio::test]
async fn api_908_read_limit() {
    let r = rig();
    let (_, token) = r.linked(false, true).await;
    for _ in 0..20 {
        assert_eq!(r.me("tt_AAAAAAAAAAAAAAAA_x", PC_IP).await.0, 401);
    }
    for i in 0..12 {
        assert_eq!(r.me(&token, PC_IP).await.0, 200, "{i}");
    }
    let (s, v) = r.me(&token, PC_IP).await;
    assert_eq!((s, &v["code"]), (429, &json!("rate_limited")));
    let me = Some((token.as_str(), Some(INSTALL)));
    assert_eq!(
        r.app("DELETE", "/self", PC_IP, me, None).await.0,
        204,
        "not a read"
    );
}

// REQ: API-908 (T42.5 AC 9, ADR-1224 point 7) - only a signed-in administrator changes the API's key: no operator, no API
// token, no linked computer. The change is audited with the pin, and linked computers read it.
#[tokio::test]
async fn api_908_only_a_signed_in_administrator_changes_the_key() {
    let r = rig();
    r.configure(|c| {
        c.node.data_dir =
            wrendns_config::SafeString::new(r.h.dir_path().to_str().unwrap()).unwrap();
        c.api.tls = Some(wrendns_config::ApiTls {
            self_signed: true,
            ..wrendns_config::ApiTls::default()
        });
    });
    let cfg = r.h.src.config.load_full();
    crate::api_tls::setup(&cfg, cfg.api.tls.as_ref().unwrap()).unwrap();
    let (_, token) = r.linked(false, true).await;
    r.h.auth
        .create_user("olive", "an operator's pass", Role::Operator, false, 1)
        .unwrap();
    let (cookie, csrf) = session(&r.h, "olive");
    for (m, path, b) in [
        ("POST", "/api-key/next", None),
        ("DELETE", "/api-key/next", None),
        ("PUT", "/api-key/announced", Some(json!({ "keys": [] }))),
        ("DELETE", "/api-key/unannounced", None),
    ] {
        let (s, _) = r.as_user(&cookie, &csrf, m, path, b.clone()).await;
        assert_eq!(s, 403, "an operator: {m} {path}");
        let mut own = r.h.request(m, &format!("/api/v1{path}"), b.as_ref());
        own.extensions_mut().insert(TlsConnection);
        assert_eq!(r.send(own).await.0, 403, "an API token: {m} {path}");
        let me = Some((token.as_str(), Some(INSTALL)));
        let s = r.app(m, path, PC_IP, me, b.clone()).await.0;
        assert_eq!(s, 403, "the computer: {m} {path}");
        assert_eq!(r.app(m, path, PC_IP, None, b).await.0, 401, "nobody");
    }
    let (_, before) = r.me(&token, PC_IP).await;
    assert_eq!(before["apiPins"].as_array().unwrap().len(), 1);
    let (s, v) = r.admin("POST", "/api-key/next", None).await;
    assert_eq!((s, v["next"]["servedFrom"].is_null()), (200, true), "{v}");
    let (_, after) = r.me(&token, PC_IP).await;
    assert_eq!(after["apiPins"], json!([v["pin"], v["next"]["pin"]]));
    let log = r.audit();
    assert!(
        log.contains("api_key.next.create") && log.contains(v["next"]["pin"].as_str().unwrap())
    );
    assert!(!v.to_string().contains("PRIVATE") && !log.contains("PRIVATE"));
}

/// A token of an agent that has every scope it can ask for here.
fn agent(r: &Rig) -> String {
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    let state = r.h.auth.state();
    let (hash, now) = (crypto::secret_hash(&secret), wrendns_verdict::unix_now());
    state
        .create_token(&id, r.h.admin_id, "bot", &hash, "admin", None, now)
        .unwrap();
    let scopes = "config:read config:write:clients config:write:groups analytics:read";
    state.set_token_agent(&id, scopes, None, Some(600)).unwrap();
    format!("tt_{id}_{secret}")
}

/// What the tool `list_device_links` says to `bearer`.
async fn ask_tool(r: &Rig, bearer: &str, device: &str) -> Value {
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "list_device_links", "arguments": { "id": device } },
    });
    let mut q = r.h.request("POST", "/mcp", Some(&call));
    let v = format!("Bearer {bearer}").parse().unwrap();
    q.headers_mut().insert("authorization", v);
    let (s, v) = r.send(q).await;
    assert_eq!(s, 200, "{v}");
    v["result"].clone()
}

// REQ: AGT-001, API-909 (T42.8 AC 1) - the tool gives a device's links with exactly its fields; the same agent, with
// every scope, is refused each change of a link, and nothing is changed.
#[tokio::test]
async fn agt_001_device_links_are_read_only() {
    let r = rig();
    let (id, _) = r.linked(false, true).await;
    let bot = agent(&r);
    let said = ask_tool(&r, &bot, PC).await;
    assert_eq!(said["isError"], false, "{said}");
    let device = &said["structuredContent"]["device"];
    assert_eq!(
        keys(device),
        ["conflicts", "counts", "id", "links", "max", "name"]
    );
    assert_eq!(
        (&device["id"], &device["name"]),
        (&json!(PC), &json!("Sam's pc"))
    );
    assert_eq!(device["counts"]["active"], 1);
    let one = &device["links"][0];
    assert_eq!(
        keys(one),
        [
            "createdAt",
            "fingerprint",
            "id",
            "label",
            "linkedAt",
            "state"
        ]
    );
    assert_eq!(
        (&one["id"], &one["fingerprint"]),
        (&json!(id), &json!("OURA-7ZCF"))
    );
    let none = ask_tool(&r, &bot, "dev_none").await;
    assert_eq!(none["isError"], true, "{none}");

    let base = format!("/clients/{PC}/links");
    let one = format!("{base}/{id}");
    let before = r.links().await;
    for (m, path, b) in [
        (
            "POST",
            base.clone(),
            json!({ "label": "x", "managed": false }),
        ),
        ("PATCH", base, json!({ "childUse": true })),
        ("PATCH", one.clone(), json!({ "userMayStopDns": true })),
        ("POST", format!("{one}/confirm"), json!({})),
        ("POST", format!("{one}/remove"), json!({})),
        ("POST", format!("{one}/clear-installs"), json!({})),
        (
            "POST",
            format!("{one}/conflict"),
            json!({ "kind": "ended", "version": "00", "apply": true }),
        ),
        ("DELETE", one, json!({})),
    ] {
        let mut q = r.h.request(m, &format!("/api/v1{path}"), Some(&b));
        q.extensions_mut().insert(TlsConnection);
        let v = format!("Bearer {bot}").parse().unwrap();
        q.headers_mut().insert("authorization", v);
        q.headers_mut()
            .insert("x-wrendns-reason", "a test".parse().unwrap());
        let (s, v) = r.send(q).await;
        assert_eq!(s, 403, "{m} {path}: {v}");
    }
    assert_eq!(r.links().await, before);
}

// REQ: API-909 (T42.8 AC 2) - neither an agent nor an administrator's own token gets a pending link's fingerprint, a
// claimed value or an address from the tool, though REST gives the administrator the last two.
#[tokio::test]
async fn api_909_mcp_withholds_claimed_fields() {
    let r = rig();
    let made = r.make("Sam's account", false, true).await;
    assert_eq!(r.open(&made["code"], INSTALL).await.0, 200);
    let private = ["\"sam\"", "sams-pc", "192.0.2.70", "6.18"];
    let rest = r.links().await.to_string();
    assert!(private.iter().all(|p| rest.contains(p)), "{rest}");
    for bearer in [agent(&r), r.h.bearer.clone()] {
        let v = ask_tool(&r, &bearer, PC).await;
        let l = &v["structuredContent"]["device"]["links"][0];
        assert_eq!(l["state"], "pending", "{v}");
        let said = v.to_string();
        for p in private
            .iter()
            .chain(&["\\\"sam\\\"", "OURA", "claimed", "ources"])
        {
            assert!(!said.contains(p), "{p}: {said}");
        }
    }
}

/// Logs blocked queries as the node does: (seconds ago, the client's place, its last octet, name).
fn log_blocked(r: &Rig, rows: &[(u64, u32, u8, &str)]) {
    let now = wrendns_verdict::unix_now();
    let rows: Vec<_> = rows.iter().map(|r| (now - r.0, r.1, r.2, 0, r.3)).collect();
    crate::device_blocks::tests::log(&r.h.src, &r.h.dir_path().join("qlog"), &rows);
}

impl Rig {
    async fn blocked(&self, token: &str, query: &str) -> (u16, Value) {
        let me = Some((token, Some(INSTALL)));
        self.app("GET", &format!("/self/blocked{query}"), PC_IP, me, None)
            .await
    }

    /// The names of a read, which has them.
    async fn names(&self, token: &str) -> Vec<String> {
        let (s, v) = self.blocked(token, "").await;
        assert_eq!((s, &v["available"]), (200, &json!(true)), "{v}");
        let items = v["items"].as_array().unwrap().iter();
        items
            .map(|i| i["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

/// A rig whose node keeps a query log.
fn logging() -> Rig {
    let r = rig();
    let dir = r.h.dir_path().to_str().unwrap().to_owned();
    r.configure(|c| c.node.data_dir = wrendns_config::SafeString::new(dir).unwrap());
    r
}

// REQ: API-908 (T42.6 AC 1) - a computer reads its own blocked names, and never another's: not the television's, though a
// change of the configuration gives one the other's place, and not those of an address that it gave up.
#[tokio::test]
async fn api_908_only_own_current_rows() {
    let r = logging();
    let (_, token) = r.linked(false, true).await;
    log_blocked(
        &r,
        &[
            (300, 1, 70, "own.example"),
            (200, 2, 80, "secret-of-the-tv.example"),
            (100, 1, 70, "own.example"),
            (90, 0, 99, "unknown.example"),
        ],
    );
    let (s, v) = r.blocked(&token, "").await;
    assert_eq!(s, 200, "{v}");
    let i = &v["items"];
    assert_eq!(
        (i.as_array().unwrap().len(), &i[0]["count"]),
        (1, &json!(2))
    );
    assert_eq!(
        (&i[0]["name"], &i[0]["blockedBy"]),
        (&json!("own.example"), &json!("rule"))
    );
    assert_eq!(
        (&i[0]["category"], &v["reason"], &v["nextCursor"]),
        (&Value::Null, &Value::Null, &Value::Null)
    );
    // The answer has nothing of the node's own words.
    assert_eq!(
        keys(&i[0]),
        ["blockedBy", "category", "count", "lastAt", "name"]
    );

    // The two devices change places: a row's old number is the other's now.
    r.configure(|c| c.client.reverse());
    assert_eq!(r.names(&token).await, ["own.example"]);

    // The television gets the computer's address, and the computer another one.
    let of = |ip: &str| wrendns_config::SafeString::new(ip).unwrap();
    r.configure(|c| {
        for x in &mut c.client {
            let ip = if x.id.as_ref().unwrap().as_str() == PC {
                "192.0.2.71"
            } else {
                "192.0.2.70"
            };
            x.match_keys = vec![of(ip)];
            x.fixed = vec![of(ip)];
        }
    });
    assert!(
        r.names(&token).await.is_empty(),
        "rows of the address it had"
    );
    let (seen, src) = (crate::link_seen::Host::of, r.h.src.config.load_full());
    let tv = src
        .client
        .iter()
        .find(|c| c.id.as_ref().unwrap().as_str() == TV);
    assert_eq!(seen(tv.unwrap(), &src).hashes().len(), 2);
}

// REQ: API-908 (T42.6 AC 5) - only an active link reads: one that waits or is being removed is told which, and no other
// credential gets in.
#[tokio::test]
async fn api_908_blocked_needs_an_active_link() {
    let r = logging();
    let made = r.make("Sam's account", false, true).await;
    let (_, v) = r.open(&made["code"], INSTALL).await;
    let token = v["token"].as_str().unwrap().to_owned();
    let not = |why: &str| (403, json!("link_not_active"), json!(why));
    let read = async |t: &str| {
        let (s, v) = r.blocked(t, "").await;
        (s, v["code"].clone(), v["reason"].clone())
    };
    assert_eq!(read(&token).await, not("pending"));
    let path = format!(
        "/clients/{PC}/links/{}",
        made["info"]["id"].as_str().unwrap()
    );
    let typed = json!({ "fingerprint": "OURA-7ZCF" });
    assert_eq!(
        r.admin("POST", &format!("{path}/confirm"), Some(typed))
            .await
            .0,
        200
    );
    assert_eq!(read(&token).await.0, 200);
    assert_eq!(
        r.admin("POST", &format!("{path}/remove"), None).await.0,
        200
    );
    assert_eq!(read(&token).await, not("removing"));
    assert_eq!(r.admin("DELETE", &path, None).await.0 / 100, 2);
    assert_eq!(read(&token).await.0, 401);
    assert_eq!(
        r.admin("GET", "/self/blocked", None).await.0,
        403,
        "a person"
    );
}

type Change<'a> = &'a dyn Fn(&mut wrendns_config::Config);

// REQ: API-908 (T42.6) - what the node does not log or can't tell apart is said, and nothing of it is given: each reason alone.
#[tokio::test]
async fn api_908_blocked_reasons() {
    let r = logging();
    let (_, token) = r.linked(false, true).await;
    log_blocked(
        &r,
        &[(50, 1, 70, "own.example"), (40, 1, 70, "kept.out.example")],
    );
    assert_eq!(r.names(&token).await.len(), 2);
    let base = (**r.h.src.config.load()).clone();
    let s = |t: &str| wrendns_config::SafeString::new(t).unwrap();
    let cases: [(&str, Change); 6] = [
        ("privacy_level", &|c| c.telemetry.qlog.privacy_level = 1),
        ("querylog_off", &|c| c.telemetry.qlog.enabled = false),
        ("querylog_off", &|c| {
            c.exclusions.log.clients = vec![s("Sam's pc")];
        }),
        ("unmatched", &|c| {
            c.client[0].match_keys.clear();
            c.client[0].fixed.clear();
        }),
        ("shared_attribution", &|c| {
            c.client[0].match_keys = vec![s("192.0.2.0/24")];
            c.client[0].fixed.clear();
        }),
        ("shared_attribution", &|c| c.client[0].fixed.clear()),
    ];
    for (why, change) in cases {
        r.configure(|c| {
            *c = base.clone();
            change(c);
        });
        let (st, v) = r.blocked(&token, "").await;
        assert_eq!(
            (st, &v["available"], &v["reason"]),
            (200, &json!(false), &json!(why)),
            "{v}"
        );
        assert_eq!(v["items"], json!([]));
    }
    // A name or an address that is kept out of the log now is not told either, though it was logged.
    r.configure(|c| {
        *c = base.clone();
        c.exclusions.log.domains = vec![s("kept.out.example")];
    });
    assert_eq!(r.names(&token).await, ["own.example"]);
    r.configure(|c| {
        *c = base.clone();
        c.exclusions.log.clients = vec![s("192.0.2.64/26")];
    });
    assert_eq!(r.names(&token).await, [""; 0]);
}

// REQ: API-908 (T42.6 AC 3) - on a computer that several people use no name leaves the node, unless an administrator shows
// them on a link that is not managed; and a managed link never has that switch.
#[tokio::test]
async fn api_908_names_switch() {
    let r = logging();
    let (id, token) = r.linked(false, true).await;
    log_blocked(
        &r,
        &[(4000, 1, 70, "own.example"), (3999, 1, 70, "own.example")],
    );
    assert_eq!(r.names(&token).await, ["own.example"]);
    let answers = format!("/clients/{PC}/links");
    let shared = json!({ "sharedUse": true });
    assert_eq!(r.admin("PATCH", &answers, Some(shared)).await.0, 204);
    let (s, v) = r.blocked(&token, "?from=-3h").await;
    assert_eq!((s, v["items"].as_array().unwrap().len()), (200, 1), "{v}");
    let i = &v["items"][0];
    assert_eq!((&i["name"], &i["count"]), (&Value::Null, &json!(2)));
    assert!(i["lastAt"].as_str().unwrap().contains(":00:00"), "{i}");
    assert!(!v.to_string().contains("own"));
    let (_, me) = r.me(&token, PC_IP).await;
    let hidden = json!({ "names": "hidden", "namesReason": "shared_computer" });
    assert_eq!(
        (&me["read"], &me["contracts"]["blocked"]),
        (&hidden, &json!([1]))
    );

    let one = format!("/clients/{PC}/links/{id}");
    let both = json!({ "showNames": true, "userMayStopDns": true });
    assert_eq!(r.admin("PATCH", &one, Some(both)).await.0, 400);
    assert_eq!(r.admin("PATCH", &one, Some(json!({}))).await.0, 400);
    let on = json!({ "showNames": true });
    let (s, v) = r.admin("PATCH", &one, Some(on.clone())).await;
    assert_eq!((s, &v["showNames"]), (200, &json!(true)), "{v}");
    assert_eq!(r.names(&token).await, ["own.example"]);
    assert!(r.audit().contains("showNames"));

    // A child uses it now: the link is treated as managed, and the switch counts no more.
    let child = json!({ "childUse": true });
    assert_eq!(r.admin("PATCH", &answers, Some(child)).await.0, 204);
    let (_, v) = r.blocked(&token, "?from=-3h").await;
    assert_eq!(v["items"][0]["name"], Value::Null);
    let (s, v) = r.admin("PATCH", &one, Some(on)).await;
    assert_eq!((s, &v["field"]), (400, &json!("showNames")));
    assert_eq!(ours(&r.links().await, &id)["showNames"], json!(false));
}

#[path = "device_report_tests.rs"]
mod report_tests;
