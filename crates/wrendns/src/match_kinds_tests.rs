// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-005, OBS-903, CLU-010 (T58.3, ADR-1148 point 4) — the match kind of quick rules and
//! log exclusions through the API, and the compatibility gate on real two-node clusters: a rule
//! that matches `exact` or by `regex`, and `names` in the log exclusions, are refused (409
//! `upgrade_required`, naming the member) while a member's build does not announce `match_kinds`.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;
use wrendns_cluster::gate::Feature;

use crate::credential_tests::harness_in;
use crate::secrets_api_tests::{GATE, pair, pair_both_features, pair_features};

const DOMAIN: &str = "[local]\ndevice_domain = \"home.arpa\"\n";
const MS: &str = r"^([a-z0-9-]+\.)*events\.data\.microsoft\.com$";

fn without_match_kinds() -> Vec<String> {
    Feature::ALL
        .iter()
        .filter(|f| **f != Feature::MatchKinds)
        .map(|f| f.name().to_owned())
        .collect()
}

#[tokio::test]
async fn flt_005_regex_rule_is_stored_listed_and_refused_with_reasons() {
    let h = crate::credential_tests::harness(DOMAIN);
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/rules/ms",
            Some(&json!({ "action": "block", "domain": MS, "match": "regex" })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/rules/plain",
            Some(&json!({ "action": "block", "domain": "Example.org." })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The regular expression is kept as written; a rule without a kind says `subdomains`.
    let stored = h.src.config.load().rule.clone();
    let ms = stored.iter().find(|r| r.id.as_str() == "ms").unwrap();
    assert_eq!(ms.domain.as_str(), MS);
    assert_eq!(ms.match_kind, wrendns_config::MatchKind::Regex);
    let (s, _, v) = h.call("GET", "/api/v1/rules", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows = v["items"].as_array().unwrap();
    let kind = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap()["match"].clone();
    assert_eq!(kind("ms"), "regex", "{v}");
    assert_eq!(kind("plain"), "subdomains", "{v}");
    let plain = stored.iter().find(|r| r.id.as_str() == "plain").unwrap();
    assert_eq!(plain.domain.as_str(), "example.org");
    assert!(
        serde_json::to_value(plain).unwrap().get("match").is_none(),
        "the default kind is left out of what is stored, so an older member can still read it"
    );

    // Refused at the write, each with its reason.
    let long = "a".repeat(257);
    let big = r"(\w{100}){100}";
    for (pattern, reason) in [
        (long.as_str(), "257 characters; the limit is 256"),
        ("a(b", "unclosed group"),
        (big, "too large"),
        (r"(a)\1", "backreferences"),
        (r"(?=a)b", "look-around"),
    ] {
        let (s, _, v) = h
            .call(
                "PUT",
                "/api/v1/rules/bad",
                Some(&json!({ "action": "block", "domain": pattern, "match": "regex" })),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{pattern}: {v}");
        assert!(v.to_string().contains(reason), "{pattern}: {v}");
    }
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/rules/bad",
            Some(&json!({ "action": "block", "domain": "a.example", "match": "glob" })),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        !h.src
            .config
            .load()
            .rule
            .iter()
            .any(|r| r.id.as_str() == "bad")
    );

    // The same limits hold for a configuration file.
    let toml = format!(
        "{DOMAIN}[[rule]]\nid = \"r\"\naction = \"block\"\ndomain = \"a(b\"\nmatch = \"regex\"\n"
    );
    let err = wrendns_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap_err();
    assert!(format!("{err:?}").contains("unclosed group"), "{err:?}");
}

#[tokio::test]
async fn obs_903_regex_log_exclusions_are_validated_and_applied() {
    let h = crate::credential_tests::harness(DOMAIN);
    let body = json!({ "log": { "names": [
        { "name": MS, "match": "regex" },
        { "name": "localhost", "match": "exact" },
        { "name": "example.org" },
    ] } });
    let (s, _, v) = h
        .call("PUT", "/api/v1/exclusions/default", Some(&body))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = h.src.config.load();
    let x = crate::server::log_exclusions_with(&cfg, &[]).expect("log exclusions are on");
    let wire = |n: &str| {
        wrendns_proto::NameBuf::from_presentation(n)
            .unwrap()
            .as_wire()
            .to_vec()
    };
    assert!(x.name(&wire("mobile.events.data.microsoft.com")));
    assert!(!x.name(&wire("events.data.microsoft.com.example")));
    assert!(x.name(&wire("localhost")) && !x.name(&wire("a.localhost")));
    assert!(x.name(&wire("example.org")) && x.name(&wire("www.example.org")));
    assert!(!x.name(&wire("example.com")));
    let bad = json!({ "log": { "names": [{ "name": "a(b", "match": "regex" }] } });
    let (s, _, v) = h
        .call("PUT", "/api/v1/exclusions/default", Some(&bad))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("unclosed group"), "{v}");
}

#[tokio::test]
async fn flt_005_regex_preview_refuses_what_a_write_refuses() {
    let h = crate::credential_tests::harness(DOMAIN);
    let uri = |pattern: &str| {
        format!(
            "/api/v1/queries/match-preview?match=regex&pattern={}",
            pattern
                .replace('\\', "%5C")
                .replace('^', "%5E")
                .replace('$', "%24")
        )
    };
    let (s, _, v) = h.call("GET", &uri("a(b"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("unclosed group"), "{v}");
    let (s, _, v) = h.call("GET", &uri(MS), None).await;
    // The harness keeps no query log: either an empty answer or the log being off, never a refusal
    // of a good pattern.
    assert!(
        s == StatusCode::OK || s == StatusCode::SERVICE_UNAVAILABLE,
        "{s} {v}"
    );
    if s == StatusCode::OK {
        assert_eq!(v["matchedQueries"], 0, "{v}");
    }
}

#[tokio::test]
async fn flt_005_match_kinds_wait_for_every_members_build() {
    let _turn = GATE.lock().await;
    let old = pair_features("1.1.0", "1.1.0-edge.40", Some(without_match_kinds())).await;
    let ph = harness_in(DOMAIN, Some(Arc::clone(&old.primary)));
    crate::http::serve_peers(&ph.src);
    let regex = json!({ "action": "block", "domain": MS, "match": "regex" });
    let exact = json!({ "action": "block", "domain": "example.org", "match": "exact" });
    for body in [&regex, &exact] {
        for dry in ["?dryRun=true", ""] {
            let (s, _, v) = ph
                .call("PUT", &format!("/api/v1/rules/m{dry}"), Some(body))
                .await;
            assert_eq!(s, StatusCode::CONFLICT, "{v}");
            assert_eq!(v["code"], "upgrade_required", "{v}");
            let d = v["detail"].as_str().unwrap();
            assert!(
                d.contains("version 1.1.0-edge.40")
                    && d.contains("does not know exact and regular-expression matches"),
                "{v}"
            );
        }
    }
    assert!(ph.src.config.load().rule.is_empty(), "nothing was stored");
    // A rule that keeps the default kind is never held, and nor is the removal of any rule.
    let (s, _, v) = ph
        .call(
            "PUT",
            "/api/v1/rules/plain",
            Some(&json!({ "action": "block", "domain": "example.org" })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = ph.call("DELETE", "/api/v1/rules/plain", None).await;
    assert!(s.is_success(), "{s} {v}");
    // The log exclusions: `names` is a key an older member refuses.
    let names = json!({ "log": { "names": [{ "name": MS, "match": "regex" }] } });
    let (s, _, v) = ph
        .call("PUT", "/api/v1/exclusions/default", Some(&names))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required", "{v}");
    let (s, _, v) = ph
        .call(
            "PUT",
            "/api/v1/exclusions/default",
            Some(&json!({ "log": { "domains": ["localhost"] } })),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "an exclusion without a kind is not held: {v}"
    );
    // The file loader's half.
    let none = crate::credential_tests::config(DOMAIN);
    let with = crate::credential_tests::config(&format!(
        "{DOMAIN}[[rule]]\nid = \"m\"\naction = \"block\"\ndomain = '{MS}'\nmatch = \"regex\"\n"
    ));
    let why = crate::server::reload_gate(&ph.src, &none, &with).unwrap_err();
    assert!(
        why.contains("does not know exact and regular-expression matches"),
        "{why}"
    );
    assert!(crate::server::reload_gate(&ph.src, &none, &none).is_ok());
    assert!(
        crate::server::reload_gate(&ph.src, &with, &with).is_ok(),
        "an unchanged rule is not held again"
    );
    assert!(crate::server::reload_gate(&ph.src, &with, &none).is_ok());
    assert!(crate::upgrade_gate::enforce_match_kinds(None, &none, &with).is_ok());
    let _ = old.stop.send(true);

    let new = pair("1.1.0", "1.1.0").await;
    let ph = harness_in(DOMAIN, Some(Arc::clone(&new.primary)));
    crate::http::serve_peers(&ph.src);
    let (s, _, v) = ph.call("PUT", "/api/v1/rules/m", Some(&regex)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        ph.src.config.load().rule[0].match_kind,
        wrendns_config::MatchKind::Regex
    );
    let _ = new.stop.send(true);
}

/// A replica of this build with a primary of an older one: the replica says 409 `upgrade_required`
/// itself, before it forwards (the older primary would answer 400 "unknown field"), and a plain
/// rule still goes through and carries no `match` key.
#[tokio::test]
async fn flt_005_a_replica_refuses_match_kinds_an_older_primary_would_not_read() {
    let _turn = GATE.lock().await;
    let old = pair_both_features("1.1.0-edge.40", "1.1.0", Some(without_match_kinds()), None).await;
    let rh = harness_in(DOMAIN, Some(Arc::clone(&old.replica)));
    crate::http::serve_peers(&rh.src);
    let ph = harness_in(DOMAIN, Some(Arc::clone(&old.primary)));
    crate::http::serve_peers(&ph.src);
    for body in [
        json!({ "action": "block", "domain": MS, "match": "regex" }),
        json!({ "action": "block", "domain": "example.org", "match": "exact" }),
    ] {
        let (s, _, v) = rh.call("PUT", "/api/v1/rules/m", Some(&body)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
        assert!(
            v["detail"]
                .as_str()
                .unwrap()
                .contains("version 1.1.0-edge.40"),
            "{v}"
        );
    }
    let names = json!({ "log": { "names": [{ "name": MS, "match": "regex" }] } });
    let (s, _, v) = rh
        .call("PUT", "/api/v1/exclusions/default", Some(&names))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // A plain rule (no `match` key) is forwarded; naming any kind is a key the older primary refuses.
    let plain = json!({ "action": "block", "domain": "example.org" });
    let (s, _, v) = rh.call("PUT", "/api/v1/rules/plain", Some(&plain)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let spelled = json!({ "action": "block", "domain": "example.net", "match": "subdomains" });
    let (s, _, v) = rh
        .call("PUT", "/api/v1/rules/spelled", Some(&spelled))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let _ = old.stop.send(true);
}

/// A change to a rule that names no kind keeps the rule's kind; naming `subdomains` makes it a name
/// rule (and its domain is then read as a domain).
#[tokio::test]
async fn flt_005_a_change_without_a_kind_keeps_the_rules_kind() {
    let h = crate::credential_tests::harness(DOMAIN);
    let put = |body: serde_json::Value| {
        let h = &h;
        async move { h.call("PUT", "/api/v1/rules/ms", Some(&body)).await }
    };
    let (s, _, v) = put(json!({ "action": "block", "domain": MS, "match": "regex" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Only the note changes: it is still a regular expression.
    let (s, _, v) = put(json!({ "action": "block", "domain": MS, "note": "telemetry" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let kind = |h: &crate::credential_tests::Harness| h.src.config.load().rule[0].match_kind;
    assert_eq!(kind(&h), wrendns_config::MatchKind::Regex);
    // A pattern that is no longer a good regex is refused, as for a new rule.
    let (s, _, v) = put(json!({ "action": "block", "domain": "a(b" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // Naming `subdomains` turns it into a name rule; a pattern is then not a domain.
    let (s, _, v) = put(json!({ "action": "block", "domain": MS, "match": "subdomains" })).await;
    assert!(!s.is_success(), "a pattern is not a domain: {v}");
    let (s, _, v) =
        put(json!({ "action": "block", "domain": "example.org", "match": "subdomains" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(kind(&h), wrendns_config::MatchKind::Subdomains);
}
