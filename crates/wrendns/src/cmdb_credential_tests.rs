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
