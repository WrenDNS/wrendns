// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-014, DSC-902 (ADR-1118, note of 2026-12-01) - the credentials planted by
//! `credential_tests.rs` never reach the CMDB: with the CMDB on at privacy level 0, no CMDB read
//! route returns one, a search for one finds nothing, and the store's records hold none. An
//! upstream's address is kept as `redact_url` shows it (the password, else the user name, and the
//! secret query values replaced by the marker).

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::Value;

use crate::cmdb::thread::Feeds;
use crate::credential_tests::{URL_PASSWORD, harness, leaks};
use crate::discovery::runtime::Own;

/// A secret query value on a second upstream: `redact_url` replaces it as it does a password.
const QUERY_TOKEN: &str = "plantedquery5c7b";

#[tokio::test]
async fn api_014_cmdb_routes_never_return_a_planted_credential() {
    let extra = format!(
        "[[upstream]]\nname = \"tokened\"\nurl = \"https://doh2.example/dns-query?token={QUERY_TOKEN}&x=1\"\n\
         [cmdb]\nenabled = true\n[telemetry.qlog]\nprivacy_level = 0\n"
    );
    let h = harness(&extra);
    let cfg = h.src.config.load_full();
    let own = Own {
        node_id: "n1".into(),
        name: "n1".into(),
        primary: true,
        ephemeral: false,
        witness: false,
    };
    let g = h.src.cmdb.next_generation();
    h.src
        .cmdb
        .reconcile(g, &cfg, h.dir_path(), &own, Feeds::default());

    // The first tick runs at start: wait for both upstreams to be CIs.
    let mut upstreams = Vec::new();
    for _ in 0..200 {
        let (s, _, v) = h
            .call("GET", "/api/v1/cmdb/cis?type=upstream&limit=100", None)
            .await;
        if s == StatusCode::OK
            && let Some(items) = v["items"].as_array()
            && items.len() >= 2
        {
            upstreams = items.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        upstreams.len() >= 2,
        "the CMDB holds the upstreams: {upstreams:?}"
    );

    // Every read route: the status, every list (each type and none), every CI's page, the
    // proposals, and a search for each secret (which must find nothing).
    let mut uris: Vec<String> = vec![
        "/api/v1/cmdb/status".into(),
        "/api/v1/cmdb/cis?limit=500".into(),
        "/api/v1/cmdb/proposals".into(),
        format!("/api/v1/cmdb/cis?q={URL_PASSWORD}"),
        format!("/api/v1/cmdb/cis?q={QUERY_TOKEN}"),
    ];
    for t in [
        "device",
        "interface",
        "network",
        "node",
        "service",
        "upstream",
    ] {
        uris.push(format!("/api/v1/cmdb/cis?type={t}&limit=500"));
    }
    let (_, _, all) = h.call("GET", "/api/v1/cmdb/cis?limit=500", None).await;
    for ci in all["items"].as_array().cloned().unwrap_or_default() {
        if let Some(id) = ci["id"].as_str() {
            uris.push(format!("/api/v1/cmdb/cis/{id}"));
        }
    }
    let mut saw_address = false;
    for uri in &uris {
        let (s, _, text) = h.send(h.request("GET", uri, None)).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {text}");
        assert!(
            leaks(&text).is_empty(),
            "{uri} leaks {:?}: {text}",
            leaks(&text)
        );
        assert!(
            !text.contains(QUERY_TOKEN),
            "{uri} leaks the query token: {text}"
        );
        if uri.contains("?q=") {
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                v["items"],
                serde_json::json!([]),
                "{uri} finds a CI by a secret"
            );
        }
        saw_address |= text.contains("https://me:<redacted>@doh.example/dns-query");
    }
    assert!(
        saw_address,
        "the upstream's address is shown with its password replaced by the marker"
    );

    // The store itself holds no credential.
    let db = h.src.cmdb.db().unwrap();
    let rows = db.read(|o| o.records_of_source("config")).unwrap();
    let attrs: String = rows.iter().map(|r| r.attrs.clone()).collect();
    assert!(attrs.contains("<redacted>"), "{attrs}");
    assert!(
        leaks(&attrs).is_empty(),
        "the store leaks {:?}",
        leaks(&attrs)
    );
    assert!(!attrs.contains(QUERY_TOKEN), "{attrs}");
    h.src.cmdb.stop();
}

/// An API token of the admin with the agent scope the feed's reads need (`cmdb:observe`).
fn observe_bearer(h: &crate::credential_tests::Harness) -> String {
    let (id, secret) = (
        wrendns_api::auth::crypto::random_id(),
        wrendns_api::auth::crypto::random_secret(),
    );
    let state = h.auth.state();
    state
        .create_token(
            &id,
            h.admin_id,
            "observer",
            &wrendns_api::auth::crypto::secret_hash(&secret),
            "admin",
            None,
            crate::pipeline::unix_now(),
        )
        .unwrap();
    state
        .set_token_agent(&id, "cmdb:observe", None, None)
        .unwrap();
    format!("tt_{id}_{secret}")
}

/// REQ: API-014, DSC-918 (ADR-1118 notes of 2026-12-01 (i) and (m)) - the observation feed sends
/// the source's record as the CMDB keeps it: with the CMDB and the feed on at privacy level 0 (where
/// nothing is hashed), no feed page, snapshot page or status, and no forwarded read of them, holds a
/// planted credential, the source's raw record included; the upstream's address is sent with its
/// password replaced by the marker. It fails when the configuration adapter keeps the URL as
/// configured.
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one sweep of the feed's reads
async fn api_014_the_observation_feed_never_holds_a_planted_credential() {
    let extra = format!(
        "[[upstream]]\nname = \"tokened\"\nurl = \"https://doh2.example/dns-query?token={QUERY_TOKEN}&x=1\"\n\
         [cmdb]\nenabled = true\n[cmdb_feed]\nenabled = true\n[telemetry.qlog]\nprivacy_level = 0\n"
    );
    let h = harness(&extra);
    let cfg = h.src.config.load_full();
    assert_eq!(cfg.telemetry.qlog.privacy_level, 0);
    let own = Own {
        node_id: "n1".into(),
        name: "n1".into(),
        primary: true,
        ephemeral: false,
        witness: false,
    };
    let rt = std::sync::Arc::clone(&h.src.cmdb);
    let g = rt.next_generation();
    rt.reconcile(g, &cfg, h.dir_path(), &own, Feeds::default());
    let bearer = observe_bearer(&h);
    let get = |uri: String| {
        let mut req = h.request("GET", &uri, None);
        req.headers_mut()
            .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        req
    };

    // The snapshot, page by page, until both upstreams are in it (the first tick runs at start).
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut raw_address = false;
    for _ in 0..200 {
        seen.clear();
        raw_address = false;
        let mut upstreams = 0;
        let mut after = String::new();
        for _ in 0..100 {
            let uri = format!("/api/v1/observations/snapshot?limit=500{after}");
            let (s, _, t) = h.send(get(uri.clone())).await;
            if s != StatusCode::OK {
                break;
            }
            let v: Value = serde_json::from_str(&t).unwrap();
            for o in v["items"].as_array().cloned().unwrap_or_default() {
                if o["ci_category"] == "upstream" {
                    upstreams += 1;
                    raw_address |= o["raw"]["address"]
                        .as_str()
                        .is_some_and(|a| a == "https://me:<redacted>@doh.example/dns-query");
                }
            }
            seen.push((uri, t));
            match v["next"].as_str() {
                Some(n) => after = format!("&after={n}"),
                None => break,
            }
        }
        if upstreams >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The ring from the epoch's first change, every page.
    let (_, _, t) = h
        .send(get("/api/v1/observations/snapshot?limit=1".into()))
        .await;
    let v: Value = serde_json::from_str(&t).unwrap();
    let epoch = v["cursor"]
        .as_str()
        .unwrap()
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    let mut after = format!("{epoch}.0");
    let mut changes = 0;
    for _ in 0..100 {
        let uri = format!("/api/v1/observations?limit=500&after={after}");
        let (s, _, t) = h.send(get(uri.clone())).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        changes += v["items"].as_array().map_or(0, Vec::len);
        let more = v["more"] == true;
        let next = v["next"].as_str().map(str::to_owned);
        seen.push((uri, t));
        match next {
            Some(n) if more => after = n,
            _ => break,
        }
    }
    assert!(changes > 0, "the ring holds the records");
    let (s, _, t) = h.send(get("/api/v1/observations/status".into())).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    seen.push(("status".into(), t));

    // The same reads as a member forwards them to the producer.
    let backend = crate::api_backend::ApiBackend {
        src: std::sync::Arc::clone(&h.src),
    };
    let req = serde_json::json!({"after": null, "limit": 500, "max_bytes": 1 << 20, "by": "peer", "min_level": 0});
    for read in [
        serde_json::json!({"read": "observations", "req": req}),
        serde_json::json!({"read": "observations_snapshot", "req": req}),
        serde_json::json!({"read": "observations_status"}),
    ] {
        seen.push((
            format!("forwarded {}", read["read"]),
            crate::federated::answer_wire(&backend, &read),
        ));
    }
    rt.stop();

    for (what, text) in &seen {
        assert!(
            leaks(text).is_empty(),
            "{what} leaks {:?}: {text}",
            leaks(text)
        );
        assert!(
            !text.contains(QUERY_TOKEN),
            "{what} leaks the query token: {text}"
        );
    }
    assert!(
        raw_address,
        "the snapshot holds the upstream, its raw address with the password replaced: {seen:?}"
    );
}
