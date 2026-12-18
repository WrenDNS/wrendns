// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-919 (release, the inverse of adopt; T36.10b) - releasing a record set from the ownership
//! ledger: an admin only, no agent token, a record set the ledger does not hold is refused, nothing is
//! sent to the provider, the audit entry names the previous owner, a write after a release is refused
//! until the record is adopted again, the release waits for every member's build, and the API answer.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth;

use crate::credential_tests::{harness, harness_in};
use crate::dns_provider::RecordType;
use crate::dns_provider::engine::{EngineError, engine};
use crate::dns_provider::fake;
use crate::dns_provider::ledger::Ledger;
use crate::dns_provider::registry;
use crate::dns_provider_engine_tests::{provider_body, set, store_secret, user};
use crate::secrets_api_tests::{GATE, json_of, req_from, token};

fn release_body(name: &str) -> Value {
    json!({ "name": name, "recordType": "TXT" })
}

/// Adopt a seeded record set through the API, then release it: the answer names the previous owner,
/// the provider is untouched, and the ledger no longer holds the row.
#[tokio::test]
async fn cld_919_release_takes_an_adopted_record_out_of_the_ledger_and_sends_nothing() {
    let h = harness("");
    store_secret(&h).await;
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dns-providers/fake-rel",
            Some(&provider_body("fake-rel")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let fake = fake::for_entry("fake-rel", "example.net");
    fake.seed(set("legacy.example.net", "theirs"));
    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel/records/adopt",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let writes_before = fake.writes();
    let calls_before = fake.calls().len();

    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel/records/release",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["name"], "legacy.example.net", "{v}");
    assert_eq!(v["recordType"], "TXT", "{v}");
    assert_eq!(v["previousOwner"], "adopted", "{v}");
    assert!(v["by"].as_str().unwrap().contains("root"), "{v}");
    assert!(v["at"].as_u64().unwrap() > 0, "{v}");
    // Nothing was sent: no write, no call, and the record is as it was.
    assert_eq!(fake.writes(), writes_before);
    assert_eq!(fake.calls().len(), calls_before, "no provider call at all");
    assert_eq!(
        fake.get("legacy.example.net", RecordType::Txt)
            .unwrap()
            .values,
        vec!["theirs".to_owned()]
    );
    // The table shows the record unowned again, and the audit names the previous owner.
    let (_, _, recs) = h
        .call("GET", "/api/v1/dns-providers/fake-rel/records", None)
        .await;
    assert!(recs["items"][0].get("owner").is_none(), "{recs}");
    let a = h.audit_text();
    assert!(
        a.contains("dns_provider.release fake-rel/legacy.example.net/TXT"),
        "{a}"
    );
    assert!(a.contains("\"previous_owner\":\"adopted\""), "{a}");
    // Kept across a restart: a new connection to the same state.db sees no row.
    let dir = h.src.config.load().node.data_dir.to_string();
    let reopened =
        wrendns_store::state::State::open(&std::path::Path::new(&dir).join("state.db")).unwrap();
    assert!(
        Ledger(&reopened)
            .get("fake-rel", RecordType::Txt, "legacy.example.net")
            .is_none()
    );
}

/// A record the node created is released as `created`; a record the ledger does not hold is 409, a
/// name outside the zone 422, an unknown provider 404, and a type the node does not manage 422.
#[tokio::test]
async fn cld_919_release_refusals_and_the_created_owner() {
    let h = harness("");
    store_secret(&h).await;
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dns-providers/fake-rel2",
            Some(&provider_body("fake-rel2")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = h
        .src
        .config
        .load_full()
        .dns_provider
        .iter()
        .find(|p| p.name.as_str() == "fake-rel2")
        .cloned()
        .unwrap();
    let (auth, handle) = (
        Arc::clone(&h.auth),
        registry::build(
            &cfg,
            Some(crate::secrets::value::SecretValue::from_text(
                zeroize::Zeroizing::new("unused-in-fake".to_owned()),
            )),
        )
        .unwrap(),
    );
    // A record the node made itself (through the write engine, out of dry run).
    let mut cfg = cfg;
    cfg.dry_run = false;
    engine()
        .ensure(
            &auth,
            &cfg,
            &handle,
            &user(),
            &set("made.example.net", "mine"),
        )
        .await
        .unwrap();
    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel2/records/release",
            Some(&release_body("made.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["previousOwner"], "created", "{v}");
    // Released again: not in the ledger any more, so 409 with nothing to release.
    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel2/records/release",
            Some(&release_body("made.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "conflict", "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("nothing to release"),
        "{v}"
    );
    // A record set nobody made is not owned either.
    let (s, _, _) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel2/records/release",
            Some(&release_body("never.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _, _) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel2/records/release",
            Some(&release_body("x.example.org")),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _, _) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel2/records/release",
            Some(&json!({ "name": "made.example.net", "recordType": "MX" })),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _, _) = h
        .call(
            "POST",
            "/api/v1/dns-providers/nope-rel/records/release",
            Some(&release_body("made.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Release works in dry run (a fresh entry is in dry run), and a write after a release is refused
/// (409) until the record is adopted again, which works.
#[tokio::test]
async fn cld_919_a_write_after_release_is_refused_until_readopted() {
    let h = harness("");
    store_secret(&h).await;
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dns-providers/fake-rel3",
            Some(&provider_body("fake-rel3")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let fake = fake::for_entry("fake-rel3", "example.net");
    fake.seed(set("legacy.example.net", "theirs"));
    let (s, _, _) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel3/records/adopt",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel3/records/release",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "dry run releases too: {v}");
    let cfg = h
        .src
        .config
        .load_full()
        .dns_provider
        .iter()
        .find(|p| p.name.as_str() == "fake-rel3")
        .cloned()
        .unwrap();
    assert!(cfg.dry_run, "the fresh entry is in dry run");
    let secret = crate::secrets::value::SecretValue::from_text(zeroize::Zeroizing::new(
        "unused-in-fake".to_owned(),
    ));
    let handle = registry::build(&cfg, Some(secret)).unwrap();
    let auth = Arc::clone(&h.auth);
    // The node no longer changes or deletes it: the engine refuses (409 through the API).
    let want = set("legacy.example.net", "mine");
    let e = engine()
        .ensure(&auth, &cfg, &handle, &user(), &want)
        .await
        .unwrap_err();
    assert!(matches!(e, EngineError::NotOwned(_)), "{e:?}");
    let e = engine()
        .delete(
            &auth,
            &cfg,
            &handle,
            &user(),
            "legacy.example.net",
            RecordType::Txt,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, EngineError::NotOwned(_)), "{e:?}");
    assert_eq!(fake.writes(), 0);
    assert_eq!(
        fake.get("legacy.example.net", RecordType::Txt)
            .unwrap()
            .values,
        vec!["theirs".to_owned()]
    );
    // Adopt again: the node may write it again.
    let (s, _, v) = h
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rel3/records/adopt",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["owner"], "adopted", "{v}");
    let (_, _, recs) = h
        .call("GET", "/api/v1/dns-providers/fake-rel3/records", None)
        .await;
    assert_eq!(recs["items"][0]["owner"], "adopted", "{recs}");
}

/// Admin only: operators, viewers and agent tokens get 403 (agents `agent_not_allowed`).
#[tokio::test]
async fn cld_919_release_is_admin_only_and_never_for_agents() {
    let h = harness("");
    store_secret(&h).await;
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/dns-providers/fake-rel4",
            Some(&provider_body("fake-rel4")),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(&h, "bot-rel", auth::Role::Admin, Some(&every.join(" ")));
    let op = token(&h, "olive-rel", auth::Role::Operator, None);
    let viewer = token(&h, "vic-rel", auth::Role::Viewer, None);
    let body = release_body("legacy.example.net");
    for (who, bearer, code) in [
        ("operator", &op, "forbidden"),
        ("viewer", &viewer, "forbidden"),
        ("agent", &agent, "agent_not_allowed"),
    ] {
        let (s, _, v) = json_of(
            &h,
            req_from(
                bearer,
                [127, 0, 0, 1],
                "POST",
                "/api/v1/dns-providers/fake-rel4/records/release",
                Some(&body),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who}: {v}");
        assert_eq!(v["code"], code, "{who}: {v}");
    }
}

/// The release waits for every member's build: a replica whose primary lacks the `release` action
/// refuses (409 `upgrade_required`, naming the member) and forwards nothing.
#[tokio::test(flavor = "multi_thread")]
async fn cld_919_release_waits_for_every_members_build() {
    let _turn = GATE.lock().await;
    crate::upgrade_gate::forget_held();
    let toml = "[[dns_provider]]\nname = \"fake-rgate\"\nkind = \"cloudflare\"\nzone = \"example.net\"\ncredential_ref = \"cf\"\n";
    let without: Vec<String> = wrendns_cluster::gate::own_features()
        .into_iter()
        .filter(|f| f != "dns_provider_release")
        .collect();
    let (replica, older) =
        crate::credential_tests::older_primary_and_replica_features("1.1.0", Some(without), None)
            .await;
    let rh = harness_in(toml, Some(replica));
    let (s, _, v) = rh
        .call(
            "POST",
            "/api/v1/dns-providers/fake-rgate/records/release",
            Some(&release_body("legacy.example.net")),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("does not know releasing"),
        "{v}"
    );
    assert!(older.got.lock().unwrap().is_empty(), "not forwarded");
    let _ = older.stop.send(true);
    crate::upgrade_gate::forget_held();
}
