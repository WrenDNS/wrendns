// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908, CLU-010 (T40.7, ADR-1202) - `[edns]` and an upstream with `cookies` wait (409
//! `upgrade_required`) until every member's build knows them, for the API and the file loader.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;
use wrendns_cluster::gate::Feature;

use crate::credential_tests::{config, harness_in};
use crate::secrets_api_tests::{GATE, pair, pair_features};

const REC: &str = "[[upstream]]\nname = \"rec\"\nurl = \"recursive://\"\n";

#[tokio::test]
async fn dns_908_edns_options_wait_for_every_members_build() {
    let _turn = GATE.lock().await;
    let others = Feature::ALL
        .iter()
        .filter(|f| **f != Feature::EdnsOptions)
        .map(|f| f.name().to_owned())
        .collect();
    let old = pair_features("1.1.0", "1.1.0-edge.40", Some(others)).await;
    let ph = harness_in("", Some(Arc::clone(&old.primary)));
    crate::http::serve_peers(&ph.src);
    let section = json!({ "cookies": true });
    let upstream = json!({ "url": "recursive://", "recursive": { "cookies": true } });
    let writes = [
        ("/api/v1/edns-settings/default", &section),
        ("/api/v1/upstreams/rec", &upstream),
    ];
    for (path, body) in writes {
        for dry in ["?dryRun=true", ""] {
            let (s, _, v) = ph.call("PUT", &format!("{path}{dry}"), Some(body)).await;
            assert_eq!(s, StatusCode::CONFLICT, "{v}");
            assert_eq!(v["code"], "upgrade_required", "{v}");
        }
    }
    let none = config(REC);
    let on = config(&format!("[edns]\npadding = true\n{REC}"));
    let sends = config(&format!("{REC}[upstream.recursive]\ncookies = true\n"));
    for after in [&on, &sends] {
        assert!(crate::server::reload_gate(&ph.src, &none, after).is_err());
        assert!(crate::server::reload_gate(&ph.src, after, after).is_ok());
        assert!(crate::server::reload_gate(&ph.src, after, &none).is_ok());
    }
    let _ = old.stop.send(true);

    let new = pair("1.1.0", "1.1.0").await;
    let ph = harness_in("", Some(Arc::clone(&new.primary)));
    crate::http::serve_peers(&ph.src);
    for (path, body) in writes {
        let (s, _, v) = ph.call("PUT", path, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let _ = new.stop.send(true);
}
