// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-010 (ADR-1253) - a change of the companion registry that was made from an old list.

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::guarded::{GuardedApplyRequest, GuardedPreviewRequest};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::guarded::COMPANIONS;

use crate::companions_tests::{admin_caller, sample_companion_json};
use crate::credential_tests::{Harness, harness};
use crate::guarded::engine::Engine;
use crate::guarded::prod::ProdHost;

const LIST: &str = "/api/v1/companions";

struct Node {
    h: Harness,
    engine: std::sync::Arc<Engine>,
}

fn node() -> Node {
    let h = harness("[local]\ndevice_domain = \"home.example.net\"\n");
    let host = ProdHost::new(h.src.clone(), axum::Router::new(), &h.auth);
    let engine = Engine::new(
        "node-a".into(),
        std::sync::Arc::clone(h.auth.state()),
        host,
        crate::guarded::appliers::rows(),
        wrendns_api::guarded::Supervisor {
            kind: "none".into(),
            how: "not declared".into(),
        },
    );
    Node { h, engine }
}

fn entry(id: &str, last: u8) -> Value {
    let host = format!("{id}.home.example.net");
    let mut entry = sample_companion_json(id, &host, &format!("192.0.2.{last}"));
    entry["label"] = json!(format!("{id} console"));
    entry
}

fn xdr() -> Value {
    entry("xdr", 20)
}

fn hub() -> Value {
    entry("hub", 21)
}

fn lab() -> Value {
    entry("lab", 22)
}

impl Node {
    async fn preview(&self, list: &[Value], options: &Value) -> Result<(), Problem> {
        let req = GuardedPreviewRequest {
            node: None,
            value: json!({ "companion": list }),
            options: options.clone(),
        };
        self.engine
            .preview(&admin_caller(), COMPANIONS, req)
            .await
            .map(|_| ())
    }

    /// Preview, then `between`, then apply.
    async fn change_with(
        &self,
        list: &[Value],
        options: &Value,
        between: impl Future<Output = ()>,
    ) -> Result<(), Problem> {
        let value = json!({ "companion": list });
        let caller = admin_caller();
        let req = GuardedPreviewRequest {
            node: None,
            value: value.clone(),
            options: options.clone(),
        };
        let pv = self.engine.preview(&caller, COMPANIONS, req).await?;
        between.await;
        let req = GuardedApplyRequest {
            node: None,
            preview_id: pv.preview_id,
            confirm: pv.phrase,
            reason: None,
            value,
            options: options.clone(),
            acknowledge: Vec::new(),
        };
        self.engine
            .apply(&caller, COMPANIONS, req)
            .await
            .map(|_| ())
    }

    async fn change(&self, list: &[Value]) {
        self.change_with(list, &Value::Null, async {})
            .await
            .expect("the change is made");
    }

    async fn version(&self) -> String {
        let (s, _, v) = self.h.call("GET", LIST, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["version"].as_str().expect("a version").to_owned()
    }

    fn ids(&self) -> Vec<String> {
        let cfg = self.h.src.config.load();
        cfg.companion.iter().map(|c| c.id.to_string()).collect()
    }

    async fn remove(&self, id: &str) {
        let uri = format!("{LIST}/{id}");
        let (s, _, v) = self.h.call_session("DELETE", &uri, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    }

    async fn rename(&self, id: &str, label: &str, query: &str) -> (StatusCode, Value) {
        let uri = format!("{LIST}/{id}{query}");
        let body = json!({ "label": label });
        let (s, _, v) = self.h.call_session("PATCH", &uri, Some(&body)).await;
        (s, v)
    }
}

fn from(version: &str) -> Value {
    json!({ "listVersion": version })
}

fn changed(r: Result<(), Problem>) {
    assert_eq!(r.expect_err("refused").code, Code::CompanionListChanged);
}

/// REQ: API-906 - the list says which state it is. A change from before a removal, or before a change of
/// an entry, is refused: the guarded preview, `PATCH` and `DELETE`. From the list as it is, all work.
#[tokio::test]
async fn api_906_a_change_from_an_old_list_is_refused() {
    let n = node();
    n.change(&[xdr(), hub()]).await;
    let old = n.version().await;
    assert_eq!(old, n.version().await, "the same list, the same version");
    n.remove("hub").await;
    let after = n.version().await;
    assert_ne!(old, after);

    changed(n.preview(&[xdr(), hub(), lab()], &from(&old)).await);
    let (s, v) = n
        .rename("xdr", "Old tab", &format!("?listVersion={old}"))
        .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("companion_list_changed"))
    );
    let uri = format!("{LIST}/xdr?listVersion={old}");
    let (s, _, v) = n.h.call_session("DELETE", &uri, None).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("companion_list_changed"))
    );
    // An entry that is gone: the old list is said first, not "no companion".
    let (s, v) = n
        .rename("hub", "Old tab", &format!("?listVersion={old}"))
        .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("companion_list_changed"))
    );
    assert_eq!(n.ids(), ["xdr"]);

    // The same with a change of an entry.
    let before = n.version().await;
    let (s, v) = n.rename("xdr", "Renamed", "").await;
    assert_eq!(s, StatusCode::OK, "a caller that sends no version: {v}");
    changed(n.preview(&[xdr(), lab()], &from(&before)).await);

    let now = n.version().await;
    let (s, v) = n.rename("xdr", "XDR", &format!("?listVersion={now}")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let now = n.version().await;
    n.change_with(&[xdr(), lab()], &from(&now), async {})
        .await
        .expect("from the list as it is");
    assert_eq!(n.ids(), ["lab", "xdr"]);
    let bad = n.preview(&[xdr()], &json!({ "listVersion": 7 })).await;
    assert_eq!(bad.expect_err("refused").code, Code::InvalidParameter);
}

/// REQ: API-906 - a removal between the preview and the apply is said as a changed list, and nothing is
/// written.
#[tokio::test]
async fn api_906_a_removal_between_preview_and_apply_is_said() {
    let n = node();
    n.change(&[xdr(), hub()]).await;
    let now = n.version().await;
    let list = [xdr(), hub(), lab()];
    changed(n.change_with(&list, &from(&now), n.remove("hub")).await);
    assert_eq!(n.ids(), ["xdr"]);
}

/// REQ: API-906 - a caller that sends no version: a removed companion is not registered again along with
/// other changes, as a page with an old list would do. Registering it alone, or from the current list, works.
#[tokio::test]
async fn api_906_without_a_version_a_removed_companion_does_not_slip_back() {
    let n = node();
    n.change(&[xdr(), hub()]).await;
    n.remove("hub").await;

    // A registration from an old list, then a change of an entry from one.
    changed(n.preview(&[xdr(), hub(), lab()], &Value::Null).await);
    let mut moved = xdr();
    moved["address"] = json!(["192.0.2.29"]);
    changed(n.preview(&[moved, hub()], &Value::Null).await);
    // The same change without the removed one is as before.
    n.preview(&[xdr(), lab()], &Value::Null).await.unwrap();

    // Said with the current version, it is meant.
    let now = n.version().await;
    n.preview(&[xdr(), hub(), lab()], &from(&now))
        .await
        .unwrap();
    // Alone, it is meant too; then nothing is remembered of it.
    n.change(&[xdr(), hub()]).await;
    assert_eq!(n.ids(), ["hub", "xdr"]);
    n.preview(&[xdr(), hub(), lab()], &Value::Null)
        .await
        .unwrap();
}

/// REQ: API-906, CLU-010 - a change made on a replica: the primary refuses the forwarded write and the
/// forwarded guarded change that name an old state.
#[tokio::test]
async fn api_906_the_primary_refuses_what_a_replica_made_from_an_old_list() {
    let n = node();
    n.change(&[xdr(), hub()]).await;
    let old = n.version().await;
    n.remove("hub").await;
    let _ = n.h.src.guarded.set(std::sync::Arc::clone(&n.engine));

    let body = json!({
        "companions": [],
        "op": { "remove": { "id": "xdr", "keep_record": false } },
        "list_version": old,
        "by": "admin",
    });
    let reply = crate::companions::run_cluster_write_for_test(
        &n.h.src,
        &serde_json::to_vec(&body).unwrap(),
    )
    .await
    .unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["code"], "CompanionListChanged", "{reply}");
    assert_eq!(n.ids(), ["xdr"]);

    let caller = json!({
        "actor_name": "admin", "actor_kind": "session", "actor_remote": "192.0.2.1",
        "actor_reason": null, "relay": null, "username": "admin", "session": "sess-1",
        "signed_in_at": crate::guarded::now_secs(), "remote": "192.0.2.1",
        "peer": "192.0.2.1", "tls": true,
    });
    let body = json!({
        "op": "preview",
        "caller": caller,
        "req": { "value": { "companion": [xdr(), hub()] }, "options": { "listVersion": old } },
    });
    let reply = crate::companions::run_cluster_guarded_for_test(
        &n.h.src,
        &serde_json::to_vec(&body).unwrap(),
    )
    .await
    .unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["code"], "companion_list_changed", "{reply}");
}

/// REQ: API-906 - what a removed companion held stays ended when it is registered again: its old token is
/// refused, and it needs a new pairing.
#[tokio::test]
async fn api_906_a_companion_that_comes_back_needs_a_new_pairing() {
    let n = node();
    n.change(&[hub()]).await;
    let issue = format!("{LIST}/hub/token");
    let (s, _, bundle) = n.h.call_session("POST", &issue, None).await;
    assert!(s.is_success(), "{bundle}");
    let token = bundle["token"].as_str().unwrap().to_owned();
    let keys = "/api/v1/companions/self/keys";
    let call = async |token: &str| {
        let user = crate::identity_forward_tests::as_token(&n.h, token, "GET", keys, Value::Null);
        user.await.0
    };
    assert_eq!(call(&token).await, StatusCode::OK);

    n.remove("hub").await;
    assert_eq!(call(&token).await, StatusCode::UNAUTHORIZED);
    n.change(&[hub()]).await;
    assert_eq!(call(&token).await, StatusCode::UNAUTHORIZED);
}
