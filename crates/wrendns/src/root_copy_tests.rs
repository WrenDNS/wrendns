// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-909, CLU-010 (T40.8, ADR-1201) - an upstream with `local_root` waits (409
//! `upgrade_required`, naming the member) until every member's build knows the field, for the API
//! (dry runs too) and the file loader; the health reasons of the copy.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;
use wrendns_cluster::gate::Feature;

use crate::credential_tests::harness_in;
use crate::secrets_api_tests::{GATE, pair, pair_features};

const REC: &str = "[[upstream]]\nname = \"rec\"\nurl = \"recursive://\"\n";

fn with(extra: &str) -> wrendns_config::Config {
    crate::credential_tests::config(&format!("{REC}{extra}"))
}

#[tokio::test]
async fn dns_909_a_local_root_waits_for_every_members_build() {
    let _turn = GATE.lock().await;
    let others = Feature::ALL
        .iter()
        .filter(|f| **f != Feature::LocalRoot)
        .map(|f| f.name().to_owned())
        .collect();
    let old = pair_features("1.1.0", "1.1.0-edge.40", Some(others)).await;
    let ph = harness_in("", Some(Arc::clone(&old.primary)));
    crate::http::serve_peers(&ph.src);
    let on = json!({ "url": "recursive://", "recursive": { "local_root": true } });
    for dry in ["?dryRun=true", ""] {
        let (s, _, v) = ph
            .call("PUT", &format!("/api/v1/upstreams/rec{dry}"), Some(&on))
            .await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
        let d = v["detail"].as_str().unwrap();
        assert!(d.contains("the local copy of the root zone"), "{v}");
    }
    // Off is an ordinary upstream, and the stored entry does not name the field.
    let off = json!({ "url": "recursive://", "recursive": { "local_root": false } });
    let (s, _, v) = ph.call("PUT", "/api/v1/upstreams/rec", Some(&off)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let on_file = with("[upstream.recursive]\nlocal_root = true\n");
    let why = crate::server::reload_gate(&ph.src, &with(""), &on_file).unwrap_err();
    assert!(why.contains("the local copy of the root zone"), "{why}");
    // An unchanged one, turning it off, and one this node keeps to itself are never held.
    for (before, after) in [
        (&on_file, &on_file),
        (&on_file, &with("")),
        (
            &with(""),
            &with("node_only = true\n[upstream.recursive]\nlocal_root = true\n"),
        ),
    ] {
        assert!(crate::server::reload_gate(&ph.src, before, after).is_ok());
    }
    let _ = old.stop.send(true);

    let new = pair("1.1.0", "1.1.0").await;
    let ph = harness_in("", Some(Arc::clone(&new.primary)));
    crate::http::serve_peers(&ph.src);
    let (s, _, v) = ph.call("PUT", "/api/v1/upstreams/rec", Some(&on)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = new.stop.send(true);
}

/// REQ: DNS-909 - the reasons are degraded, never severe: DNS goes on through the root servers.
#[test]
fn dns_909_the_health_reasons_are_degraded() {
    let r = crate::health::root_copy_reasons(vec![("root_copy_unavailable", "why".into())]);
    assert_eq!(
        (r[0].code.as_str(), r[0].level.as_str()),
        ("root_copy_unavailable", "degraded")
    );
}
