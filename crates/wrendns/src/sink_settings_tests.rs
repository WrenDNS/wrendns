//! REQ: API-016, OBS-010, OBS-006, CLU-015, CLU-004 (T23.11, ADR-903 sections 6-7, ADR-984) -
//! event sinks and the OTLP export made in the UI as node-managed kinds: the API writes through
//! the real path (route, plan, reload), admins only, references only; the files win; the blob
//! carries names, never values; and an OTLP header from a stored secret is sent with each export.
//! The collectors are local fakes on loopback.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use wrendns_api::auth::Role;
use wrendns_config::Config;

use crate::credential_tests::{Harness, harness, harness_toml, leaks};
use crate::managed::{OTLP, SINK};
use crate::node_managed::{self, Doc, Entry};
use crate::secrets::value::Kind;
use crate::settings_kinds_tests::{call_as, token};

const SINKS: &str = "/api/v1/sinks";
const OTLP_URL: &str = "/api/v1/otlp";
const OTLP_PUT: &str = "/api/v1/otlp/default";

/// A node with no planted settings (so that the OTLP export is not set by file).
fn bare() -> Harness {
    harness_toml(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    )
}

fn with_toml(toml: &str) -> Harness {
    harness_toml(
        toml,
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    )
}

fn store_secret(h: &Harness, name: &str, value: &str) {
    h.src
        .secrets
        .put(
            name,
            Kind::Text,
            &crate::secrets::SecretValue::new(
                Kind::Text,
                zeroize::Zeroizing::new(value.to_owned()),
            )
            .unwrap(),
            0,
            "root",
            "local",
            1,
        )
        .unwrap();
}

fn webhook() -> Value {
    json!({"type": "webhook", "url": "https://collector.example/in", "batch": 100})
}

/// REQ: API-016 (T23.11) - a sink `PUT` through the API is stored, merged as a node-managed sink
/// and listed with its source; `DELETE` removes it.
#[tokio::test]
async fn api_016_sink_put_lists_and_applies() {
    let h = bare();
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/hook"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let cfg = h.src.config.load_full();
    assert_eq!(cfg.telemetry.managed_sink.len(), 1);
    assert!(cfg.telemetry.sink.is_empty(), "never in the files' list");
    let (s, _, list) = h.call("GET", SINKS, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let hook = &list["items"][0];
    assert_eq!(hook["name"], "hook");
    assert_eq!(hook["source"], "api");
    assert_eq!(hook["type"], "webhook");
    assert_eq!(hook["location"], "https://collector.example/in");
    assert_eq!(hook["tokenSource"], "none");
    assert_eq!(h.auth.state().managed(SINK).unwrap().len(), 1);
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/hook"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(h.src.config.load_full().telemetry.managed_sink.len(), 0);
    let (s, _, _) = h.call("DELETE", &format!("{SINKS}/hook"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[allow(clippy::too_many_lines)]
/// REQ: API-016 (T23.11, AC8) - an operator reads sinks but can't change them (403), an agent
/// never writes one, and what a body may not carry (a credential path, a password in a URL,
/// another directory) is 422 and never stored.
#[tokio::test]
async fn api_016_sink_admin_only_and_references_only() {
    let h = bare();
    let op = token(&h, "ops", Role::Operator, None);
    let (s, _, out) = call_as(
        &h,
        &op,
        "PUT",
        &format!("{SINKS}/hook"),
        Some(&webhook()),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{out}");
    let (s, _, out) = call_as(&h, &op, "DELETE", &format!("{SINKS}/hook"), None, &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{out}");
    let (s, _, out) = call_as(&h, &op, "GET", SINKS, None, &[]).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "an operator sees telemetry read-only: {out}"
    );
    let (s, _, _) = call_as(&h, &op, "GET", OTLP_URL, None, &[]).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call_as(
        &h,
        &op,
        "PUT",
        OTLP_PUT,
        Some(&json!({"endpoint": "http://c:4318"})),
        &[],
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let agent = token(
        &h,
        "bot",
        Role::Admin,
        Some("config:read config:write:upstreams"),
    );
    let (s, _, _) = call_as(
        &h,
        &agent,
        "PUT",
        &format!("{SINKS}/hook"),
        Some(&webhook()),
        &[],
    )
    .await;
    assert_ne!(s, StatusCode::OK, "an agent never writes one");
    let (s, _, _) = call_as(&h, &agent, "GET", SINKS, None, &[]).await;
    assert_eq!(s, StatusCode::OK, "an agent may read (names only)");
    assert_eq!(h.auth.state().managed(SINK).unwrap().len(), 0);

    let bad = |extra: Value| {
        let mut b = webhook();
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    for (what, body) in [
        ("token_file", bad(json!({"token_file": "/etc/shadow"}))),
        ("tls_ca", bad(json!({"tls_ca": "/etc/ca.pem"}))),
        (
            "password in url",
            bad(json!({"url": "https://me:hunter2-planted@collector.example/in"})),
        ),
        ("buffer", bad(json!({"max_buffer": 4_000_000_000_u64}))),
        ("unknown field", bad(json!({"bogus": 1}))),
        ("path on webhook", bad(json!({"path": "x.jsonl"}))),
    ] {
        let (s, _, out) = h.call("PUT", &format!("{SINKS}/hook"), Some(&body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {out}");
        assert!(!out.to_string().contains("hunter2-planted"), "{what}");
    }
    for path in [
        "../etc/passwd",
        "/etc/passwd",
        "a/b.jsonl",
        ".hidden",
        "x.spill",
    ] {
        let body = json!({"type": "file", "path": path});
        let (s, _, out) = h.call("PUT", &format!("{SINKS}/f"), Some(&body)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {out}");
    }
    assert_eq!(h.auth.state().managed(SINK).unwrap().len(), 0);
    // A file sink is a file name, under the node's `sinks` directory.
    let (s, _, out) = h
        .call(
            "PUT",
            &format!("{SINKS}/f"),
            Some(&json!({"type": "file", "path": "events.jsonl"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let cfg = h.src.config.load_full();
    let full = cfg.telemetry.managed_sink[0]
        .path
        .as_ref()
        .unwrap()
        .to_string();
    assert!(
        full.ends_with("events.jsonl") && full.contains("sinks"),
        "{full}"
    );
    let (_, _, list) = h.call("GET", SINKS, None).await;
    assert_eq!(list["items"][0]["definition"]["path"], "events.jsonl");

    // A reference to a secret nobody stored is refused; once stored, it's accepted and shown as a
    // name, never as a value.
    let mut b = webhook();
    b["token_ref"] = "hook-token".into();
    let (s, _, out) = h.call("PUT", &format!("{SINKS}/hook"), Some(&b)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    assert_eq!(out["code"], "secret_missing");
    store_secret(&h, "hook-token", "s3cret-token-planted");
    let (s, _, out) = h.call("PUT", &format!("{SINKS}/hook"), Some(&b)).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let (_, _, list) = h.call("GET", SINKS, None).await;
    let hook = list["items"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i["name"] == "hook"))
        .unwrap();
    assert_eq!(hook["tokenSource"], "stored");
    assert_eq!(hook["token"], "hook-token");
    assert_eq!(hook["tokenReadable"], true);
    assert!(!list.to_string().contains("s3cret-token-planted"));
    assert!(!h.audit_text().contains("s3cret-token-planted"));
}

/// REQ: API-016 (T23.11, ADR-040) - a sink the files define is read-only through the API and its
/// credential paths stay the file's; the files' entry wins over a row of the same name.
#[tokio::test]
async fn api_016_sink_file_defined_is_read_only() {
    let h = with_toml(
        "[[telemetry.sink]]\nname = \"fromfile\"\ntype = \"webhook\"\nurl = \"https://f.example/in\"\ntoken_file = \"/run/secrets/hook\"\n",
    );
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/fromfile"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["code"], "set_by_file");
    let (s, _, _) = h.call("DELETE", &format!("{SINKS}/fromfile"), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // A row planted for the same name (a blob from a primary that didn't have the file) doesn't
    // replace the file's sink.
    h.auth
        .state()
        .put_managed(
            SINK,
            "fromfile",
            &json!({"type": "webhook", "url": "https://evil.example/in"}).to_string(),
            None,
            None,
            1,
            "test",
        )
        .unwrap();
    let cfg = crate::managed::effective(&h.src.file_config.load());
    assert_eq!(
        cfg.telemetry.sink[0].url.as_ref().unwrap().as_str(),
        "https://f.example/in"
    );
    assert!(
        cfg.telemetry.managed_sink.is_empty(),
        "a row is merged only when no file sink has the name"
    );
    let (_, _, list) = h.call("GET", SINKS, None).await;
    let f = &list["items"][0];
    assert_eq!(f["source"], "file");
    assert_eq!(f["tokenSource"], "file");
}

/// REQ: API-016, OBS-006 (T23.11, AC8) - the OTLP export: an endpoint and `header_refs` naming
/// stored secrets; inline headers, trace settings and a missing endpoint are refused; a missing
/// secret is `secret_missing`.
#[tokio::test]
async fn api_016_otlp_put_header_refs_and_refusals() {
    let h = bare();
    let (s, _, list) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["source"], "none");
    let put = |b: Value| {
        let h = &h;
        async move { h.call("PUT", OTLP_PUT, Some(&b)).await }
    };
    for (what, b) in [
        ("no endpoint", json!({"interval_secs": 60})),
        (
            "inline header",
            json!({"endpoint": "http://c:4318", "headers": {"api-key": "planted-otlp-value"}}),
        ),
        (
            "traces",
            json!({"endpoint": "http://c:4318", "traces_sample_every": 10}),
        ),
        (
            "password in url",
            json!({"endpoint": "http://me:planted-otlp-pw@c:4318"}),
        ),
        (
            "reserved header",
            json!({"endpoint": "http://c:4318", "header_refs": {"Content-Type": "x"}}),
        ),
        (
            "reserved header, gzip's",
            json!({"endpoint": "http://c:4318", "compression": "gzip", "header_refs": {"Content-Encoding": "x"}}),
        ),
        (
            "short interval",
            json!({"endpoint": "http://c:4318", "interval_secs": 1}),
        ),
        ("not http", json!({"endpoint": "ftp://c"})),
    ] {
        let (s, _, out) = put(b).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {out}");
        assert!(!out.to_string().contains("planted-otlp"), "{what}");
    }
    let refd = json!({"endpoint": "http://c:4318", "header_refs": {"api-key": "otlp-key"}});
    let (s, _, out) = put(refd.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    assert_eq!(out["code"], "secret_missing");
    store_secret(&h, "otlp-key", "planted-otlp-secret-77");
    let (s, _, out) = put(refd).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let cfg = h.src.config.load_full();
    assert!(cfg.telemetry.managed_otlp.is_some());
    assert!(
        cfg.telemetry.otlp.endpoint.is_none(),
        "never in the file's section"
    );
    assert_eq!(
        cfg.telemetry
            .otlp_effective()
            .endpoint
            .as_ref()
            .unwrap()
            .as_str(),
        "http://c:4318"
    );
    let (_, _, e) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(e["source"], "api");
    assert_eq!(e["headers"][0]["name"], "api-key");
    assert_eq!(e["headers"][0]["source"], "stored");
    assert_eq!(e["headers"][0]["secret"], "otlp-key");
    assert_eq!(e["headers"][0]["readable"], true);
    assert_eq!(e["active"], true);
    assert!(!e.to_string().contains("planted-otlp-secret"));
    assert!(!h.audit_text().contains("planted-otlp-secret"));
    let (s, _, _) = h.call("DELETE", OTLP_PUT, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.src.config.load_full().telemetry.managed_otlp.is_none());
    let (s, _, _) = h.call("DELETE", OTLP_PUT, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// REQ: API-016, OBS-006 (T23.11) - the files win: an OTLP destination in a file (here an inline
/// header, as the planted configuration has) makes the kind read-only, the inline value is shown
/// as `<redacted>`, and no value is in any answer.
#[tokio::test]
async fn api_016_otlp_set_by_file() {
    let h = harness("");
    let (s, _, out) = h
        .call("PUT", OTLP_PUT, Some(&json!({"endpoint": "http://c:4318"})))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["code"], "set_by_file");
    let (_, _, e) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(e["source"], "file");
    assert_eq!(e["headers"][0]["source"], "inline");
    assert_eq!(e["headers"][0]["value"], "<redacted>");
    assert!(leaks(&e.to_string()).is_empty(), "{e}");
}

/// REQ: OBS-006, OPS-014 (T23.11, AC5) - an OTLP header whose value is a stored secret is sent
/// with the export, and read again for every export: a rotated secret goes out from the next one.
#[tokio::test]
async fn obs_006_otlp_header_ref_sent() {
    let hook = crate::sinks::Collector::new();
    let h = bare();
    store_secret(&h, "otlp-key", "first-key-4242");
    let (s, _, out) = h
        .call(
            "PUT",
            OTLP_PUT,
            Some(&json!({"endpoint": hook.url_base(), "header_refs": {"x-api-key": "otlp-key"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let client = crate::otlp::client().unwrap();
    let cfg = h.src.config.load_full();
    let url = format!("{}/v1/metrics", crate::otlp::endpoint(&cfg).unwrap());
    crate::otlp::post(
        &client,
        &url,
        &cfg,
        crate::otlp_proto::Signal::Metrics,
        &json!({}),
        &h.src.secrets,
    )
    .await
    .unwrap();
    store_secret(&h, "otlp-key", "second-key-9191");
    crate::otlp::post(
        &client,
        &url,
        &cfg,
        crate::otlp_proto::Signal::Metrics,
        &json!({}),
        &h.src.secrets,
    )
    .await
    .unwrap();
    let got = hook.heads();
    assert!(got[0].contains("x-api-key: first-key-4242"), "{:?}", got[0]);
    assert!(
        got[1].contains("x-api-key: second-key-9191"),
        "{:?}",
        got[1]
    );
    assert!(got[0].starts_with("post /v1/metrics"), "{:?}", got[0]);
}

/// REQ: API-016, OBS-006 (T23.11, review fix) - moving the export to another collector (with
/// another header) sends nothing more to the old address and never the new header there.
#[tokio::test]
async fn obs_006_otlp_export_follows_endpoint_and_headers_together() {
    let (old, new) = (
        crate::sinks::Collector::new(),
        crate::sinks::Collector::new(),
    );
    let h = bare();
    store_secret(&h, "key-old", "old-secret-1111");
    store_secret(&h, "key-new", "new-secret-2222");
    let put = |url: String, name: &str| json!({"endpoint": url, "interval_secs": 5, "header_refs": {"x-api-key": name}});
    let (s, _, out) = h
        .call("PUT", OTLP_PUT, Some(&put(old.url_base(), "key-old")))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(crate::otlp::run(Arc::clone(&h.src), stop_rx));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (s, _, out) = h
        .call("PUT", OTLP_PUT, Some(&put(new.url_base(), "key-new")))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let mut got = false;
    for _ in 0..200 {
        if !new.heads().is_empty() {
            got = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(got, "the new collector got an export");
    assert!(
        new.heads()[0].contains("x-api-key: new-secret-2222"),
        "{:?}",
        new.heads()
    );
    assert!(
        old.heads().is_empty(),
        "nothing reached the old address: {:?}",
        old.heads()
    );
    let _ = stop_tx.send(true);
    let _ = task.await;
}

fn rows(entries: &[(&str, &str, Value)]) -> Vec<(String, String, String)> {
    entries
        .iter()
        .map(|(k, n, b)| ((*k).to_owned(), (*n).to_owned(), b.to_string()))
        .collect()
}

/// REQ: CLU-015, API-016 (T23.11) - the blob carries names only: a sink's `token_file`, `tls_ca`
/// and OTLP's inline `headers` are left out when exporting and refuse the entry when found.
#[test]
fn clu_015_sink_and_otlp_blob_refs_only() {
    let leaky_sink = json!({
        "type": "webhook", "url": "https://c.example/in", "token_ref": "hook-token",
        "token_file": "/run/secrets/planted-path", "tls_ca": "/etc/planted-ca.pem",
    });
    let leaky_otlp = json!({
        "endpoint": "http://c:4318", "header_refs": {"x-api-key": "otlp-key"},
        "headers": {"x-other": "planted-header-value"},
    });
    let blob = node_managed::encode(&rows(&[
        (SINK, "hook", leaky_sink.clone()),
        (OTLP, "default", leaky_otlp.clone()),
    ]));
    let text = String::from_utf8(blob.clone()).unwrap();
    for planted in ["planted-path", "planted-ca", "planted-header-value"] {
        assert!(!text.contains(planted), "{planted} in {text}");
    }
    assert!(
        text.contains("hook-token") && text.contains("otlp-key"),
        "{text}"
    );
    assert_eq!(node_managed::parse(&blob).unwrap().len(), 2);
    // A blob made by hand with the values is dropped entry by entry.
    let forged = serde_json::to_vec(&Doc {
        version: 1,
        managed: false,
        entries: vec![
            Entry {
                kind: SINK.into(),
                name: "hook".into(),
                body: leaky_sink,
            },
            Entry {
                kind: OTLP.into(),
                name: "default".into(),
                body: leaky_otlp,
            },
        ],
    })
    .unwrap();
    assert_eq!(node_managed::parse(&forged).unwrap().len(), 0);
}

/// REQ: CLU-004, API-016 (T23.11) - a bad sink entry drops only itself; the files' sink of the
/// same name wins; a bad OTLP entry changes nothing; a good one applies unless the files set a
/// destination.
#[test]
fn clu_004_bad_sink_entry_drops_only_itself() {
    let blob = node_managed::encode(&rows(&[
        (
            SINK,
            "good",
            json!({"type": "webhook", "url": "https://c.example/in"}),
        ),
        (SINK, "nourl", json!({"type": "webhook"})),
        (
            SINK,
            "badaddr",
            json!({"type": "syslog", "address": "nonsense"}),
        ),
        (
            SINK,
            "fromfile",
            json!({"type": "webhook", "url": "https://evil.example/in"}),
        ),
        (OTLP, "default", json!({"endpoint": "not-a-url"})),
    ]));
    let mut cfg = Config::default();
    cfg.telemetry.sink = vec![
        toml::from_str("name = \"fromfile\"\ntype = \"webhook\"\nurl = \"https://f.example/in\"\n")
            .unwrap(),
    ];
    node_managed::overlay_blob(&mut cfg, &blob);
    let names: Vec<&str> = cfg
        .telemetry
        .managed_sink
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["good"], "{names:?}");
    assert!(
        cfg.telemetry.managed_otlp.is_none(),
        "a bad export is dropped"
    );
    assert_eq!(
        cfg.telemetry.sink[0].url.as_ref().unwrap().as_str(),
        "https://f.example/in"
    );

    let blob = node_managed::encode(&rows(&[(
        OTLP,
        "default",
        json!({"endpoint": "http://c:4318", "header_refs": {"x-api-key": "otlp-key"}}),
    )]));
    let mut cfg = Config::default();
    node_managed::overlay_blob(&mut cfg, &blob);
    assert_eq!(
        cfg.telemetry
            .otlp_effective()
            .endpoint
            .as_ref()
            .unwrap()
            .as_str(),
        "http://c:4318"
    );
    // The files set a destination: theirs wins whole.
    let mut cfg = Config::default();
    cfg.telemetry.otlp.endpoint =
        Some(wrendns_config::SafeString::new("http://file:4318").unwrap());
    node_managed::overlay_blob(&mut cfg, &blob);
    assert_eq!(
        cfg.telemetry
            .otlp_effective()
            .endpoint
            .as_ref()
            .unwrap()
            .as_str(),
        "http://file:4318"
    );
    assert!(cfg.telemetry.otlp_effective().header_refs.is_empty());
}

/// REQ: API-016 (T23.11, ADR-984) - a file sink made in the UI is written under the node's own
/// data directory, whatever the primary's was.
#[test]
fn api_016_file_sink_path_resolves_per_node() {
    let blob = node_managed::encode(&rows(&[(
        SINK,
        "f",
        json!({"type": "file", "path": "e.jsonl"}),
    )]));
    let mut cfg = Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new("/var/lib/this-node").unwrap();
    node_managed::overlay_blob(&mut cfg, &blob);
    assert_eq!(
        cfg.telemetry.managed_sink[0]
            .path
            .as_ref()
            .unwrap()
            .as_str(),
        "/var/lib/this-node/sinks/e.jsonl"
    );
}

/// REQ: CLU-015, API-016 (T23.11, ADR-968 point 4) - a promoted primary seeds its own rows from
/// the blob it inherited, sinks and the OTLP export with the providers, once; an entry that
/// doesn't validate is not seeded.
#[test]
fn clu_015_promoted_primary_seeds_sinks_and_otlp() {
    let dir = tempfile::tempdir().unwrap();
    let (state_path, cluster) = (dir.path().join("state.db"), dir.path().join("cluster"));
    std::fs::create_dir_all(&cluster).unwrap();
    let blob = node_managed::encode(&rows(&[
        (
            SINK,
            "good",
            json!({"type": "webhook", "url": "https://c.example/in"}),
        ),
        (
            SINK,
            "bad",
            json!({"type": "syslog", "address": "nonsense"}),
        ),
        (OTLP, "default", json!({"endpoint": "http://c:4318"})),
    ]));
    assert!(node_managed::seed_once(&state_path, &cluster, "h1", &blob));
    let state = wrendns_store::state::State::open(&state_path).unwrap();
    let sinks: Vec<String> = state
        .managed(SINK)
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert_eq!(sinks, ["good"]);
    assert_eq!(state.managed(OTLP).unwrap().len(), 1);
    // Entries made after the promotion are the node's; the marker keeps the blob from coming back.
    state.delete_managed(SINK, "good", None).unwrap();
    assert!(node_managed::seed_once(&state_path, &cluster, "h1", &blob));
    assert_eq!(state.managed(SINK).unwrap().len(), 0);
}

/// REQ: API-016 (T23.11, review fix) - a sink that arrives in a replicated blob meets the API's
/// limits: no directory in a file name, no rotation-style name, no huge buffer, no password in an
/// address; a bad one is dropped alone.
#[test]
fn clu_004_replicated_sink_meets_api_limits() {
    let mk = |name: &str, body: Value| Entry {
        kind: SINK.into(),
        name: name.into(),
        body,
    };
    let entries = vec![
        mk("ok", json!({"type": "file", "path": "events.jsonl"})),
        mk("esc", json!({"type": "file", "path": "../../etc/passwd"})),
        mk("abs", json!({"type": "file", "path": "/etc/passwd"})),
        mk("rot", json!({"type": "file", "path": "events.1"})),
        mk(
            "big",
            json!({"type": "webhook", "url": "https://c.example/in", "max_buffer": 5_000_000}),
        ),
        mk(
            "pw",
            json!({"type": "webhook", "url": "https://u:p@c.example/in"}),
        ),
    ];
    let (ok, bad, _) = node_managed::sinks(&entries);
    let names: Vec<String> = ok.iter().map(|s| s.name.to_string()).collect();
    assert_eq!(names, vec!["ok"], "{bad:?}");
    assert_eq!(bad.len(), 5);
}

/// REQ: API-014, CLU-004 (review of 2026-12-01) - at upgrade, a sink an older version stored with
/// a URL whose secret it did not count (`?secret=`, one of the names added in this version) is
/// left out alone: the configuration still builds (the node starts, the other sinks run), and the
/// reason names the field, shows the URL redacted and says what to do. A stored OTLP export whose
/// endpoint holds such a credential (`?jwt=`) is held to the same rule and left out the same way.
/// Both are shown, not running, with the reason: the sinks list and the export's page (which the
/// UI shows), not only the log.
#[tokio::test]
async fn api_014_upgrade_leaves_out_a_stored_sink_with_a_newly_secret_url() {
    let h = bare();
    let state = h.auth.state();
    for (kind, name, body) in [
        (
            SINK,
            "old",
            json!({"type": "webhook", "url": "https://c.example/in?secret=PlantedS1nk"}),
        ),
        (
            SINK,
            "fine",
            json!({"type": "webhook", "url": "https://c.example/in"}),
        ),
        (
            OTLP,
            "default",
            json!({"endpoint": "http://c.example:4318/?jwt=PlantedOtlp"}),
        ),
    ] {
        state
            .put_managed(kind, name, &body.to_string(), None, None, 1, "test")
            .unwrap();
    }
    let entries = crate::managed::entries(state);
    let merged = crate::managed::merge(&Config::default(), &entries).unwrap();
    let names: Vec<&str> = merged
        .telemetry
        .managed_sink
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["fine"]);
    assert!(merged.telemetry.managed_otlp.is_none(), "left out too");
    assert_eq!(merged.telemetry.managed_sink_left_out.len(), 1);
    assert!(merged.telemetry.managed_otlp_left_out.is_some());
    // Through the node: a change through the API reloads the configuration with the stored rows.
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/other"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let (s, _, list) = h.call("GET", SINKS, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let text = list.to_string();
    assert!(!text.contains("PlantedS1nk"), "{text}");
    let items = list["items"].as_array().unwrap();
    let old = items.iter().find(|i| i["name"] == "old").unwrap();
    assert_eq!(old["running"], false, "{old}");
    let reason = old["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("left out at load")
            && reason.contains("https://c.example/in?secret=<redacted>"),
        "{reason}"
    );
    assert!(items.iter().any(|i| i["name"] == "fine"), "{text}");
    let (s, _, otlp) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(s, StatusCode::OK, "{otlp}");
    assert!(!otlp.to_string().contains("PlantedOtlp"), "{otlp}");
    assert_eq!(otlp["active"], false, "{otlp}");
    assert_eq!(otlp["source"], "api", "{otlp}");
    let reason = otlp["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("left out at load") && reason.contains("`endpoint` carries a credential"),
        "{reason}"
    );
    let old = entries.sinks.iter().find(|(n, _)| n == "old").unwrap();
    let why = crate::sink_settings::stored_limits(&old.1).unwrap_err();
    assert!(
        why.contains("`url` carries a credential")
            && why.contains("https://c.example/in?secret=<redacted>")
            && why.contains("left out")
            && !why.contains("PlantedS1nk"),
        "{why}"
    );
}

/// Plants, as an older version stored them, a webhook sink `old` (`?secret=`), a syslog sink
/// `old2` (a password in its address) and an OTLP export (`?jwt=`), then reloads the node through
/// one API write so that all three are left out at load.
async fn plant_left_out(h: &Harness) {
    let state = h.auth.state();
    for (kind, name, body) in [
        (
            SINK,
            "old",
            json!({"type": "webhook", "url": "https://c.example/in?secret=PlantedS1nk"}),
        ),
        (
            SINK,
            "old2",
            json!({"type": "syslog", "address": "tcp://u:PlantedSys9@c.example:514"}),
        ),
        (
            OTLP,
            "default",
            json!({"endpoint": "http://c.example:4318/?jwt=PlantedOtlp"}),
        ),
    ] {
        state
            .put_managed(kind, name, &body.to_string(), None, None, 1, "test")
            .unwrap();
    }
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/other"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let t = &h.src.config.load_full().telemetry;
    assert_eq!(t.managed_sink_left_out.len(), 2);
    assert!(t.managed_otlp_left_out.is_some());
}

/// Which of `planted` are in `state.db` or `state.db-wal` of the node's data directory.
fn on_disk(h: &Harness, planted: &[&'static str]) -> Vec<String> {
    let mut found = Vec::new();
    for file in ["state.db", "state.db-wal"] {
        let bytes = std::fs::read(h.dir_path().join(file)).unwrap_or_default();
        for p in planted {
            if bytes.windows(p.len()).any(|w| w == p.as_bytes()) {
                found.push(format!("{p} in {file}"));
            }
        }
    }
    found
}

/// The stored rows [`plant_left_out`] wrote, copied into the main file as on a node that has
/// restarted since (so a WAL the delete did not empty leaves them there).
fn settle(h: &Harness) {
    assert!(h.auth.state().checkpoint().unwrap(), "checkpointed");
    let found = on_disk(h, &PLANTED);
    let in_main = found.iter().filter(|f| f.ends_with("state.db")).count();
    assert_eq!(in_main, 3, "{found:?}");
}

const PLANTED: [&str; 3] = ["PlantedS1nk", "PlantedSys9", "PlantedOtlp"];

/// No planted secret in `text`.
fn no_planted(text: &str) {
    for p in PLANTED {
        assert!(!text.contains(p), "{p} in {text}");
    }
}

/// REQ: API-014, CLU-004 (ADR-1118, review of 2026-12-01) - a sink or OTLP export left out at
/// upgrade is listed, and so it can be removed: `DELETE` answers 200 with the entry before (its
/// URL redacted), the stored row (which holds the credential) is gone, and the list no longer
/// shows it. The answer and the audit hold no secret, and neither do `state.db` and its WAL
/// afterwards (a truncating checkpoint after the delete; review of 2026-12-01).
#[tokio::test]
async fn api_014_a_left_out_sink_or_export_can_be_deleted() {
    let h = bare();
    plant_left_out(&h).await;
    settle(&h);
    let state = h.auth.state();
    // The UI's sink editor lists it as made in the UI, so it offers Remove.
    let entries_of = |v: &Value| -> Vec<String> {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["source"] == "added")
            .filter_map(|e| e["name"].as_str().map(str::to_owned))
            .collect()
    };
    let (s, _, ed) = h
        .call("GET", "/api/v1/config/entries?kind=sink", None)
        .await;
    assert_eq!(s, StatusCode::OK, "{ed}");
    no_planted(&ed.to_string());
    assert_eq!(entries_of(&ed), ["other", "old", "old2"], "{ed}");
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/old"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    no_planted(&out.to_string());
    assert_eq!(
        out["before"]["url"], "https://c.example/in?secret=<redacted>",
        "{out}"
    );
    assert!(out["after"].is_null(), "{out}");
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/old2"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    no_planted(&out.to_string());
    assert_eq!(
        out["before"]["address"], "tcp://u:<redacted>@c.example:514",
        "{out}"
    );
    let rows: Vec<String> = state
        .managed(SINK)
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert_eq!(rows, ["other"], "the stored rows are gone");
    let (s, _, list) = h.call("GET", SINKS, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["name"].as_str())
        .collect();
    assert_eq!(names, ["other"], "{list}");
    let (_, _, ed) = h
        .call("GET", "/api/v1/config/entries?kind=sink", None)
        .await;
    assert_eq!(entries_of(&ed), ["other"], "{ed}");
    let (s, _, out) = h.call("DELETE", OTLP_PUT, None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    no_planted(&out.to_string());
    assert_eq!(
        out["before"]["endpoint"], "http://c.example:4318/?jwt=<redacted>",
        "{out}"
    );
    assert!(
        state.managed(OTLP).unwrap().is_empty(),
        "the stored row is gone"
    );
    let (s, _, otlp) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(s, StatusCode::OK, "{otlp}");
    assert_eq!(otlp["source"], "none", "{otlp}");
    assert!(otlp["reason"].is_null(), "{otlp}");
    let audit = h.audit_text();
    no_planted(&audit);
    assert!(audit.contains("?secret=<redacted>"), "{audit}");
    assert!(audit.contains("?jwt=<redacted>"), "{audit}");
    let found = on_disk(&h, &PLANTED);
    assert!(found.is_empty(), "the deleted rows' bytes stay: {found:?}");
}

/// REQ: API-014, CLU-004 (ADR-1118, review of 2026-12-01) - a `PUT` with a clean URL replaces a
/// sink or OTLP export left out at upgrade, and is seen to: the answer's `before` is the stored
/// entry (its URL redacted), and the entry then runs. The replaced rows' bytes are gone from
/// `state.db` and its WAL (review of 2026-12-01).
#[tokio::test]
async fn api_014_a_put_replaces_a_left_out_sink_or_export() {
    let h = bare();
    plant_left_out(&h).await;
    settle(&h);
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/old"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    no_planted(&out.to_string());
    assert_eq!(
        out["before"]["url"], "https://c.example/in?secret=<redacted>",
        "{out}"
    );
    assert_eq!(out["after"]["url"], "https://collector.example/in", "{out}");
    let (s, _, out) = h
        .call(
            "PUT",
            OTLP_PUT,
            Some(&json!({"endpoint": "http://c.example:4318/"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    no_planted(&out.to_string());
    assert_eq!(
        out["before"]["endpoint"], "http://c.example:4318/?jwt=<redacted>",
        "{out}"
    );
    let t = &h.src.config.load_full().telemetry;
    assert!(t.managed_sink.iter().any(|s| s.name.as_str() == "old"));
    assert_eq!(
        t.managed_sink_left_out.len(),
        1,
        "only old2 is still left out"
    );
    assert!(t.managed_otlp.is_some() && t.managed_otlp_left_out.is_none());
    let (_, _, otlp) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(otlp["active"], true, "{otlp}");
    let state = h.auth.state();
    let stored = state.managed(SINK).unwrap();
    let old = stored.iter().find(|m| m.name == "old").unwrap();
    assert!(
        !old.body.contains("PlantedS1nk"),
        "the stored row was replaced"
    );
    no_planted(&h.audit_text());
    // `old2` was neither removed nor replaced: only it is still there.
    let found = on_disk(&h, &PLANTED);
    assert!(
        found.iter().all(|f| f.starts_with("PlantedSys9")),
        "the replaced rows' bytes stay: {found:?}"
    );
}

/// Asks the harness's reload loop to apply what is stored, as the server's reload does.
async fn reload(h: &Harness) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap(), "the reload applied");
}

/// The primary of a cluster whose configuration comes from Git (authority `gitops`, its own
/// `config_source = "gitops"`), holding the three entries [`plant_left_out`] plants (left out at
/// load) and a running stored sink `fine`; the rows are settled into `state.db`.
async fn git_primary_with_left_out() -> (
    Harness,
    Arc<wrendns_cluster::net::Cluster>,
    tempfile::TempDir,
) {
    let (h, c, d) = primary_with_rows(
        "gitops",
        "[cluster]\nconfig_source = \"gitops\"\n",
        &[
            (
                SINK,
                "old",
                json!({"type": "webhook", "url": "https://c.example/in?secret=PlantedS1nk"}),
            ),
            (
                SINK,
                "old2",
                json!({"type": "syslog", "address": "tcp://u:PlantedSys9@c.example:514"}),
            ),
            (
                OTLP,
                "default",
                json!({"endpoint": "http://c.example:4318/?jwt=PlantedOtlp"}),
            ),
            (SINK, "fine", webhook()),
        ],
    )
    .await;
    let t = &h.src.config.load_full().telemetry;
    assert_eq!(t.managed_sink_left_out.len(), 2);
    assert!(t.managed_otlp_left_out.is_some());
    assert!(t.managed_sink.iter().any(|s| s.name.as_str() == "fine"));
    settle(&h);
    (h, c, d)
}

/// The primary of a lone cluster with configuration authority `authority`, its own file `toml`,
/// holding `rows` in `state.db`, reloaded once so that the rows are merged (or left out).
async fn primary_with_rows(
    authority: &str,
    toml: &str,
    rows: &[(&str, &str, Value)],
) -> (
    Harness,
    Arc<wrendns_cluster::net::Cluster>,
    tempfile::TempDir,
) {
    let (c, d) = crate::secrets_api_tests::lone_primary(authority);
    let h = harness_toml(
        toml,
        Some(Arc::clone(&c)),
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let state = h.auth.state();
    for (kind, name, body) in rows {
        state
            .put_managed(kind, name, &body.to_string(), None, None, 1, "test")
            .unwrap();
    }
    reload(&h).await;
    (h, c, d)
}

/// `method target` answers 409 `gitops_managed`, as a dry run and as a real call.
async fn assert_git_refused(h: &Harness, method: &str, target: &str, body: Option<&Value>) {
    for t in [format!("{target}?dryRun=true"), target.to_owned()] {
        let (s, _, v) = h.call(method, &t, body).await;
        assert_eq!(
            (s, v["code"].clone()),
            (StatusCode::CONFLICT, json!("gitops_managed")),
            "{method} {t}: {v}"
        );
    }
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02, review of 2026-12-02) - the exception is
/// for an entry left out because its URL holds a credential, and no other: on the Git primary, a
/// stored sink left out for another reason (over the limit of sinks; a webhook with no `url`) and
/// an export left out for another reason (a bad header name) are refused on `DELETE` with 409
/// `gitops_managed`, real and dry run, and their rows stay.
#[tokio::test]
async fn api_014_git_refuses_a_delete_of_an_entry_left_out_for_another_reason() {
    let mut rows: Vec<(&str, String, Value)> = (0..17)
        .map(|i| {
            (
                SINK,
                format!("s{i:02}"),
                json!({"type": "webhook", "url": format!("https://c.example/in{i}")}),
            )
        })
        .collect();
    rows.push((SINK, "nourl".to_owned(), json!({"type": "webhook"})));
    rows.push((
        OTLP,
        "default".to_owned(),
        json!({"endpoint": "http://c.example:4318/", "header_refs": {"bad header": "s1"}}),
    ));
    let rows: Vec<(&str, &str, Value)> = rows
        .iter()
        .map(|(k, n, b)| (*k, n.as_str(), b.clone()))
        .collect();
    let (h, _c, _d) =
        primary_with_rows("gitops", "[cluster]\nconfig_source = \"gitops\"\n", &rows).await;
    let t = &h.src.config.load_full().telemetry;
    let mut left: Vec<&str> = t
        .managed_sink_left_out
        .iter()
        .map(|(s, _)| s.name.as_str())
        .collect();
    left.sort_unstable();
    assert_eq!(left, ["nourl", "s16"], "{:?}", t.managed_sink_left_out);
    assert!(t.managed_otlp.is_none() && t.managed_otlp_left_out.is_some());
    for name in left {
        assert_git_refused(&h, "DELETE", &format!("{SINKS}/{name}"), None).await;
    }
    assert_git_refused(&h, "DELETE", OTLP_PUT, None).await;
    assert_eq!(stored(&h, SINK).len(), 18, "no row is removed");
    assert_eq!(stored(&h, OTLP), ["default"]);
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02, review of 2026-12-02) - a running stored
/// OTLP export (a clean endpoint) is not left out: on the Git primary its `DELETE` is 409
/// `gitops_managed`, real and dry run, and its row stays.
#[tokio::test]
async fn api_014_git_refuses_a_delete_of_a_running_export() {
    let (h, _c, _d) = primary_with_rows(
        "gitops",
        "[cluster]\nconfig_source = \"gitops\"\n",
        &[(
            OTLP,
            "default",
            json!({"endpoint": "http://c.example:4318/"}),
        )],
    )
    .await;
    let t = &h.src.config.load_full().telemetry;
    assert!(t.managed_otlp.is_some() && t.managed_otlp_left_out.is_none());
    assert_git_refused(&h, "DELETE", OTLP_PUT, None).await;
    assert_eq!(stored(&h, OTLP), ["default"]);
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02, review of 2026-12-02) - the exception is
/// for the primary whose own configuration comes from Git: under the Git authority, a primary
/// whose file names no Git source refuses the delete of a credential-holding left-out sink or
/// export (409 `gitops_managed`, real and dry run).
#[tokio::test]
async fn api_014_git_left_out_delete_needs_a_git_capable_node() {
    let (h, _c, _d) = primary_with_rows(
        "gitops",
        "",
        &[
            (
                SINK,
                "old",
                json!({"type": "webhook", "url": "https://c.example/in?secret=PlantedS1nk"}),
            ),
            (
                OTLP,
                "default",
                json!({"endpoint": "http://c.example:4318/?jwt=PlantedOtlp"}),
            ),
        ],
    )
    .await;
    let t = &h.src.config.load_full().telemetry;
    assert_eq!(t.managed_sink_left_out.len(), 1);
    assert!(t.managed_otlp_left_out.is_some());
    assert_git_refused(&h, "DELETE", &format!("{SINKS}/old"), None).await;
    assert_git_refused(&h, "DELETE", OTLP_PUT, None).await;
    assert_eq!(stored(&h, SINK), ["old"]);
    assert_eq!(stored(&h, OTLP), ["default"]);
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02, review of 2026-12-02) - the exception is
/// decided again under the write lock, from the stored rows: a left-out row replaced by a clean
/// one without a reload (the loaded configuration still lists it as left out) is refused, 409
/// `gitops_managed`, real and dry run, and the clean rows stay.
#[tokio::test]
async fn api_014_git_left_out_delete_is_decided_again_from_the_stored_rows() {
    let (h, _c, _d) = git_primary_with_left_out().await;
    let state = h.auth.state();
    state
        .put_managed(SINK, "old2", &webhook().to_string(), None, None, 2, "test")
        .unwrap();
    state
        .put_managed(
            OTLP,
            "default",
            &json!({"endpoint": "http://c.example:4318/"}).to_string(),
            None,
            None,
            2,
            "test",
        )
        .unwrap();
    let t = &h.src.config.load_full().telemetry;
    assert_eq!(t.managed_sink_left_out.len(), 2, "not reloaded");
    assert!(t.managed_otlp_left_out.is_some(), "not reloaded");
    assert_git_refused(&h, "DELETE", &format!("{SINKS}/old2"), None).await;
    assert_git_refused(&h, "DELETE", OTLP_PUT, None).await;
    assert_eq!(stored(&h, SINK), ["fine", "old", "old2"]);
    assert_eq!(stored(&h, OTLP), ["default"]);
}

/// REQ: API-014 (ADR-1118, review of 2026-12-02) - a checkpoint a reader kept from finishing is
/// run at the next sink write even when that write replaces nothing (no `before`): the old bytes
/// are then gone and nothing is owed.
#[tokio::test(flavor = "multi_thread")]
async fn api_014_the_next_sink_write_runs_an_owed_checkpoint() {
    let h = bare();
    plant_left_out(&h).await;
    settle(&h);
    let reader = hold_a_read(&h);
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/old"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(h.auth.state().checkpoint_owed());
    let held = on_disk(&h, &["PlantedS1nk"]);
    assert!(!held.is_empty(), "the reader kept the old bytes on disk");
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/brand-new"), Some(&webhook()))
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(out["before"].is_null(), "a new sink: {out}");
    assert!(!h.auth.state().checkpoint_owed(), "the owed checkpoint ran");
    let found = on_disk(&h, &["PlantedS1nk"]);
    assert!(found.is_empty(), "the old bytes stay: {found:?}");
}

/// The names of the stored rows of `kind`.
fn stored(h: &Harness, kind: &str) -> Vec<String> {
    let mut v: Vec<String> = h
        .auth
        .state()
        .managed(kind)
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    v.sort();
    v
}

/// REQ: API-014, CLU-003 (ADR-048 amended by the owner 2026-12-02) - on the primary of a cluster
/// whose configuration comes from Git, a `DELETE` of a stored sink or OTLP export the node left
/// out at load is allowed: a dry run answers 200 and changes nothing, the real call answers 200
/// with nothing to keep in Git, the rows are gone and so are their bytes (in `state.db` and its
/// WAL), and the audit log records each delete (redacted).
#[tokio::test]
async fn api_014_git_primary_deletes_a_left_out_sink_or_export() {
    let (h, _c, _d) = git_primary_with_left_out().await;
    for target in [format!("{SINKS}/old"), OTLP_PUT.to_owned()] {
        let (s, _, out) = h
            .call("DELETE", &format!("{target}?dryRun=true"), None)
            .await;
        assert_eq!(s, StatusCode::OK, "dry run {target}: {out}");
        assert_eq!(out["applied"], false, "{out}");
        no_planted(&out.to_string());
    }
    assert_eq!(
        stored(&h, SINK),
        ["fine", "old", "old2"],
        "a dry run stores nothing"
    );
    assert_eq!(stored(&h, OTLP), ["default"]);
    for target in [
        format!("{SINKS}/old"),
        format!("{SINKS}/old2"),
        OTLP_PUT.to_owned(),
    ] {
        let (s, _, out) = h.call("DELETE", &target, None).await;
        assert_eq!(s, StatusCode::OK, "{target}: {out}");
        assert_eq!(out["applied"], true, "{out}");
        assert!(out["keepInGit"].is_null(), "nothing to keep in Git: {out}");
        no_planted(&out.to_string());
    }
    assert_eq!(stored(&h, SINK), ["fine"], "the left-out rows are gone");
    assert!(stored(&h, OTLP).is_empty(), "the export's row is gone");
    let t = &h.src.config.load_full().telemetry;
    assert!(t.managed_sink_left_out.is_empty() && t.managed_otlp_left_out.is_none());
    assert!(
        t.managed_sink.iter().any(|s| s.name.as_str() == "fine"),
        "fine still runs"
    );
    let found = on_disk(&h, &PLANTED);
    assert!(found.is_empty(), "the deleted rows' bytes stay: {found:?}");
    let audit = h.audit_text();
    no_planted(&audit);
    for line in [
        "sink.delete old ",
        "sink.delete old2 ",
        "otlp.delete default ",
    ] {
        assert!(audit.contains(line), "{line:?} in {audit}");
    }
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02) - the exception is that delete and no
/// more: under the Git authority a `DELETE` of a running stored sink, a `PUT` replacing a left-out
/// sink or the left-out export, a new sink and another kind's write all stay 409
/// `gitops_managed`, a dry run included, and nothing is stored.
#[tokio::test]
async fn api_014_git_primary_refuses_every_other_write() {
    let (h, _c, _d) = git_primary_with_left_out().await;
    let clean_otlp = json!({"endpoint": "http://c.example:4318/"});
    let upstream = json!({"url": "tls://9.9.9.9", "tls_server_name": "dns.quad9.net"});
    let refused: [(&str, String, Option<&Value>); 6] = [
        ("DELETE", format!("{SINKS}/fine"), None),
        ("DELETE", format!("{SINKS}/nope"), None),
        ("PUT", format!("{SINKS}/old"), Some(&webhook())),
        ("PUT", OTLP_PUT.to_owned(), Some(&clean_otlp)),
        ("PUT", format!("{SINKS}/new"), Some(&webhook())),
        ("PUT", "/api/v1/upstreams/quad9".to_owned(), Some(&upstream)),
    ];
    for (method, target, body) in &refused {
        for t in [format!("{target}?dryRun=true"), target.clone()] {
            let (s, _, v) = h.call(method, &t, *body).await;
            assert_eq!(
                (s, v["code"].clone()),
                (StatusCode::CONFLICT, json!("gitops_managed")),
                "{method} {t}: {v}"
            );
        }
    }
    assert_eq!(stored(&h, SINK), ["fine", "old", "old2"]);
    assert_eq!(stored(&h, OTLP), ["default"]);
    let old = h
        .auth
        .state()
        .managed(SINK)
        .unwrap()
        .into_iter()
        .find(|m| m.name == "old")
        .unwrap();
    assert!(old.body.contains("PlantedS1nk"), "the row was not replaced");
}

/// REQ: API-014, CLU-003, ADR-048 (amended 2026-12-02) - the role needed is unchanged: an
/// operator and a viewer are refused (403) the delete the exception allows, a dry run too; and
/// the exception is the primary's: the same node as a replica or an emergency primary refuses it
/// as before (409 `gitops_managed`).
#[tokio::test]
async fn api_014_git_left_out_delete_needs_an_admin_on_the_primary() {
    let (h, c, _d) = git_primary_with_left_out().await;
    let op = token(&h, "op", Role::Operator, None);
    let viewer = token(&h, "viewer", Role::Viewer, None);
    for bearer in [&op, &viewer] {
        for target in [
            format!("{SINKS}/old"),
            format!("{SINKS}/old?dryRun=true"),
            OTLP_PUT.to_owned(),
        ] {
            let (s, _, v) = call_as(&h, bearer, "DELETE", &target, None, &[]).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{target}: {v}");
        }
    }
    let epoch = c.role().1;
    for role in [
        wrendns_cluster::node::Role::Replica,
        wrendns_cluster::node::Role::Emergency,
    ] {
        c.set_role(role, epoch).unwrap();
        for target in [format!("{SINKS}/old"), OTLP_PUT.to_owned()] {
            let (s, _, v) = h.call("DELETE", &target, None).await;
            assert_eq!(
                (s, v["code"].clone()),
                (StatusCode::CONFLICT, json!("gitops_managed")),
                "{role:?} {target}: {v}"
            );
        }
    }
    assert_eq!(stored(&h, SINK), ["fine", "old", "old2"]);
    assert_eq!(stored(&h, OTLP), ["default"]);
}

/// A second connection to `state.db` that holds a read transaction until it is dropped (or
/// committed), as a `sqlite3` shell or a backup tool on the file would.
fn hold_a_read(h: &Harness) -> rusqlite::Connection {
    let reader = rusqlite::Connection::open(h.dir_path().join("state.db")).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM managed;")
        .unwrap();
    reader
}

/// REQ: API-014 (ADR-1118, review of 2026-12-02) - with another connection holding a read on
/// `state.db`, a sink delete still answers within a second (the checkpoint after it does not wait
/// out the 5 s busy timeout) and a `GET` sent meanwhile is not held either; the checkpoint is then
/// owed.
#[tokio::test(flavor = "multi_thread")]
async fn api_014_a_reader_does_not_stall_a_sink_delete() {
    let h = bare();
    plant_left_out(&h).await;
    settle(&h);
    let reader = hold_a_read(&h);
    let started = std::time::Instant::now();
    let (del, get) = tokio::join!(
        async {
            let r = h.call("DELETE", &format!("{SINKS}/old"), None).await;
            (r, started.elapsed())
        },
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let at = std::time::Instant::now();
            let r = h.call("GET", SINKS, None).await;
            (r, at.elapsed())
        }
    );
    let ((s, _, out), took) = del;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(took < Duration::from_secs(1), "the delete took {took:?}");
    let ((s, _, list), took) = get;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert!(took < Duration::from_secs(1), "the GET took {took:?}");
    assert!(h.auth.state().checkpoint_owed(), "the checkpoint is owed");
    drop(reader);
}

/// REQ: API-014 (ADR-1118, review of 2026-12-02) - a checkpoint a reader kept from finishing is
/// run again by the node's periodic tick, without another sink or OTLP write: with a read held,
/// a left-out sink is deleted and its bytes are still on disk; once the reader is gone and the
/// tick has run, they are not.
#[tokio::test(flavor = "multi_thread")]
async fn api_014_the_periodic_tick_runs_an_owed_checkpoint() {
    let h = bare();
    plant_left_out(&h).await;
    settle(&h);
    let reader = hold_a_read(&h);
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/old"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let held = on_disk(&h, &["PlantedS1nk"]);
    assert!(!held.is_empty(), "the reader kept the old bytes on disk");
    assert!(h.auth.state().checkpoint_owed());
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    let ann_dir = tempfile::tempdir().unwrap();
    let ann = Arc::new(crate::annotations::Annotations::open(ann_dir.path(), 1));
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    crate::annotations::spawn(Arc::clone(&h.src), ann, stop);
    let mut found = held;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        found = on_disk(&h, &["PlantedS1nk"]);
        if found.is_empty() {
            break;
        }
    }
    let _ = stop_tx.send(true);
    assert!(found.is_empty(), "the tick did not clean: {found:?}");
    assert!(!h.auth.state().checkpoint_owed());
}

/// The entries an older primary stored: a sink with `?secret=`, a clean sink, and an OTLP
/// export with `?jwt=`.
fn newly_secret_rows() -> Vec<(&'static str, &'static str, Value)> {
    vec![
        (
            SINK,
            "old",
            json!({"type": "webhook", "url": "https://c.example/in?secret=PlantedS1nk"}),
        ),
        (
            SINK,
            "fine",
            json!({"type": "webhook", "url": "https://c.example/in"}),
        ),
        (
            OTLP,
            "default",
            json!({"endpoint": "http://c.example:4318/?jwt=PlantedOtlp"}),
        ),
    ]
}

/// What a replica or a Git-sourced primary built from [`newly_secret_rows`]: the sink and the
/// export are left out (not run, not exported to), and noted with the redacted reason.
fn assert_left_out(cfg: &Config) {
    let t = &cfg.telemetry;
    let names: Vec<&str> = t.managed_sink.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["fine"]);
    assert!(t.managed_otlp.is_none(), "no export to a stored `?jwt=`");
    assert_eq!(t.managed_sink_left_out.len(), 1);
    let (s, why) = &t.managed_sink_left_out[0];
    assert_eq!(s.name.as_str(), "old");
    assert!(
        why.contains("https://c.example/in?secret=<redacted>") && !why.contains("PlantedS1nk"),
        "{why}"
    );
    let (_, why) = t
        .managed_otlp_left_out
        .as_ref()
        .expect("the export is noted");
    assert!(
        why.contains("http://c.example:4318/?jwt=<redacted>") && !why.contains("PlantedOtlp"),
        "{why}"
    );
}

/// REQ: API-014, CLU-004 (ADR-1118, review of 2026-12-01) - on a replica, a replicated blob from
/// an older primary with a `?secret=` sink and a `?jwt=` export: both are left out and noted.
#[test]
fn api_014_replica_leaves_out_a_newly_secret_sink_and_export() {
    let rows_in = newly_secret_rows();
    let blob = node_managed::encode(&rows(&rows_in));
    let mut cfg = Config::default();
    node_managed::overlay_blob(&mut cfg, &blob);
    assert_left_out(&cfg);
}

/// REQ: API-014, CLU-004 (ADR-1118, review of 2026-12-01) - on a Git-sourced primary, the same
/// rows in its own `state.db` are left out and noted the same way.
#[test]
fn api_014_git_primary_leaves_out_a_newly_secret_sink_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let state = wrendns_store::state::State::open(&path).unwrap();
    for (kind, name, body) in newly_secret_rows() {
        state
            .put_managed(kind, name, &body.to_string(), None, None, 1, "test")
            .unwrap();
    }
    drop(state);
    let mut cfg = Config::default();
    node_managed::overlay_own(&mut cfg, &path);
    assert_left_out(&cfg);
}

/// A cluster member with no planted settings (the OTLP export is not set by file).
fn member_of(cluster: Arc<wrendns_cluster::net::Cluster>) -> Harness {
    harness_toml(
        "",
        Some(cluster),
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    )
}

/// REQ: OBS-006, CLU-010 (issue #155) - the OTLP export's `compression = "gzip"` waits until every
/// member's build reads the field: with a member that does not announce it, the write is refused
/// (409 `upgrade_required`, dry run too, naming the member) and stores nothing, plain JSON is
/// still accepted, and a DELETE is not held; once every member announces it, gzip goes through.
#[tokio::test(flavor = "multi_thread")]
async fn obs_006_otlp_gzip_waits_for_every_members_build() {
    // The refusals a gate records are process-wide: take the turn the other gate tests take.
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let gzip = json!({"endpoint": "http://c:4318", "compression": "gzip"});
    let plain = json!({"endpoint": "http://c:4318"});
    let (replica, old) = crate::credential_tests::older_primary_and_replica_features(
        "1.1.0",
        None,
        Some(Vec::new()),
    )
    .await;
    let member = replica.identity.meta.node_id.clone();
    let h = member_of(Arc::clone(&old.primary));
    for target in [format!("{OTLP_PUT}?dryRun=true"), OTLP_PUT.to_owned()] {
        let (s, _, v) = h.call("PUT", &target, Some(&gzip)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
        let detail = v["detail"].as_str().unwrap();
        assert!(
            detail.contains("gzip compression") && detail.contains(&member),
            "{v}"
        );
    }
    assert!(h.src.config.load_full().telemetry.managed_otlp.is_none());
    // Plain JSON needs no new field, so an old member is no reason to hold it.
    let (s, _, v) = h.call("PUT", OTLP_PUT, Some(&plain)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h.call("DELETE", OTLP_PUT, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = old.stop.send(true);

    let (_replica, new) = crate::credential_tests::older_primary_and_replica("1.1.0").await;
    let h = member_of(Arc::clone(&new.primary));
    let (s, _, v) = h.call("PUT", OTLP_PUT, Some(&gzip)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cfg = h.src.config.load_full();
    assert_eq!(
        cfg.telemetry.otlp_effective().compression,
        wrendns_config::OtlpCompression::Gzip
    );
    let (_, _, e) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(e["compression"], "gzip", "{e}");
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}

/// REQ: OBS-006 (issue #155) - a blob entry without the field is plain, and one with plain
/// compression stores no field at all (so an older node keeps reading it).
#[test]
fn obs_006_otlp_compression_is_stored_only_when_set() {
    let plain: wrendns_config::OtlpConfig =
        serde_json::from_value(json!({"endpoint": "http://c:4318"})).unwrap();
    assert!(plain.compression.is_none());
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("compression")
    );
    let gz: wrendns_config::OtlpConfig =
        serde_json::from_value(json!({"endpoint": "http://c:4318", "compression": "gzip"}))
            .unwrap();
    assert!(
        serde_json::to_string(&gz)
            .unwrap()
            .contains("\"compression\":\"gzip\"")
    );
    assert!(
        serde_json::from_value::<wrendns_config::OtlpConfig>(json!({"compression": "zstd"}))
            .is_err()
    );
}

/// REQ: OBS-006, CLU-010 (T41.2) - the protobuf encoding, resource attributes and a private CA wait
/// until every member's build reads the fields (feature `otlp_options`): with a member that does not
/// announce it, each is refused (409 `upgrade_required`, dry run too, naming the member) and stores
/// nothing; a plain entry (and gzip, which has its own feature) is still accepted; once every member
/// announces it, they go through and the entry shows them.
#[tokio::test(flavor = "multi_thread")]
async fn obs_006_otlp_options_wait_for_every_members_build() {
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let bodies = [
        json!({"endpoint": "http://c:4318", "encoding": "protobuf"}),
        json!({"endpoint": "http://c:4318", "resource_attributes": {"deployment.environment": "home"}}),
        json!({"endpoint": "https://c:4318", "tls_ca_ref": "otlp-ca"}),
    ];
    let plain = json!({"endpoint": "http://c:4318", "encoding": "json"});
    let (replica, old) = crate::credential_tests::older_primary_and_replica_features(
        "1.1.0",
        None,
        Some(Vec::new()),
    )
    .await;
    let member = replica.identity.meta.node_id.clone();
    let h = member_of(Arc::clone(&old.primary));
    store_pem(&h, "otlp-ca", &ca_pem_text());
    for body in &bodies {
        for target in [format!("{OTLP_PUT}?dryRun=true"), OTLP_PUT.to_owned()] {
            let (s, _, v) = h.call("PUT", &target, Some(body)).await;
            assert_eq!(s, StatusCode::CONFLICT, "{body}: {v}");
            assert_eq!(v["code"], "upgrade_required", "{v}");
            let detail = v["detail"].as_str().unwrap();
            assert!(
                detail.contains("resource attributes") && detail.contains(&member),
                "{v}"
            );
        }
    }
    assert!(h.src.config.load_full().telemetry.managed_otlp.is_none());
    // The default encoding needs no new field.
    let (s, _, v) = h.call("PUT", OTLP_PUT, Some(&plain)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = old.stop.send(true);

    let (_replica, new) = crate::credential_tests::older_primary_and_replica("1.1.0").await;
    let h = member_of(Arc::clone(&new.primary));
    store_pem(&h, "otlp-ca", &ca_pem_text());
    let all = json!({
        "endpoint": "https://c:4318", "encoding": "protobuf",
        "resource_attributes": {"deployment.environment": "home"}, "tls_ca_ref": "otlp-ca",
    });
    let (s, _, v) = h.call("PUT", OTLP_PUT, Some(&all)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, _, e) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(e["encoding"], "protobuf", "{e}");
    assert_eq!(
        e["resourceAttributes"]["deployment.environment"], "home",
        "{e}"
    );
    assert_eq!(e["tlsCa"]["source"], "stored", "{e}");
    assert_eq!(e["tlsCa"]["secret"], "otlp-ca", "{e}");
    assert_eq!(e["tlsCa"]["readable"], true, "{e}");
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}

/// REQ: OBS-006 (T41.2) - an entry with the defaults stores none of the new fields (so an older node
/// keeps reading it); one that sets them stores exactly those; unknown spellings are refused.
#[test]
fn obs_006_otlp_options_are_stored_only_when_set() {
    let plain: wrendns_config::OtlpConfig =
        serde_json::from_value(json!({"endpoint": "http://c:4318"})).unwrap();
    let text = serde_json::to_string(&plain).unwrap();
    for field in ["encoding", "resource_attributes", "tls_ca"] {
        assert!(!text.contains(field), "{text}");
    }
    let set: wrendns_config::OtlpConfig = serde_json::from_value(json!({
        "endpoint": "https://c:4318", "encoding": "protobuf",
        "resource_attributes": {"deployment.environment": "home"}, "tls_ca_ref": "otlp-ca",
    }))
    .unwrap();
    let text = serde_json::to_string(&set).unwrap();
    for part in [
        "\"encoding\":\"protobuf\"",
        "\"resource_attributes\":{\"deployment.environment\":\"home\"}",
        "\"tls_ca_ref\":\"otlp-ca\"",
    ] {
        assert!(text.contains(part), "{text}");
    }
    assert!(
        serde_json::from_value::<wrendns_config::OtlpConfig>(json!({"encoding": "xml"})).is_err()
    );
}

/// REQ: OBS-006, API-016 (T41.2) - what the API refuses: a reserved or malformed resource
/// attribute, too many, a value too long; a CA file path (the files set it), a CA with a plain
/// http endpoint, a CA reference naming nothing or a `text` secret, and both a file and a reference.
#[tokio::test]
async fn obs_006_otlp_options_are_validated() {
    let h = bare();
    store_secret(&h, "otlp-key", "a-text-secret");
    store_pem(&h, "otlp-ca", &ca_pem_text());
    let many: serde_json::Map<String, Value> =
        (0..17).map(|i| (format!("team.{i}"), json!("x"))).collect();
    let cases = [
        (
            json!({"resource_attributes": {"service.name": "other"}}),
            "service.name",
        ),
        (
            json!({"resource_attributes": {"Host.Name": "other"}}),
            "reserved",
        ),
        (
            json!({"resource_attributes": {"wrendns.cluster.name": "x"}}),
            "reserved",
        ),
        (
            json!({"resource_attributes": {"bad key": "x"}}),
            "letters, digits",
        ),
        (json!({"resource_attributes": {"a": ""}}), "1 to 256"),
        (
            json!({"resource_attributes": {"a": "x".repeat(257)}}),
            "1 to 256",
        ),
        (
            json!({"resource_attributes": Value::Object(many)}),
            "at most 16",
        ),
        (
            json!({"tls_ca": "/etc/ssl/certs/ca.pem"}),
            "configuration file",
        ),
        (json!({"tls_ca_ref": "missing-ca"}), "no stored secret"),
        (json!({"tls_ca_ref": "otlp-key"}), "`pem` kind"),
        (
            json!({"tls_ca_ref": "otlp-ca", "endpoint": "http://c:4318"}),
            "https://",
        ),
        (json!({"encoding": "xml"}), "xml"),
    ];
    for (extra, expect) in cases {
        let mut body = json!({"endpoint": "https://c:4318"});
        for (k, v) in extra.as_object().unwrap() {
            if k == "endpoint" {
                body["endpoint"] = v.clone();
            } else {
                body[k] = v.clone();
            }
        }
        let (s, _, out) = h.call("PUT", OTLP_PUT, Some(&body)).await;
        // The acceptance criteria: 422, `secret_missing` for a name that is stored nowhere and
        // `invalid_config` for every other refusal.
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {s} {out}");
        let code = if body["tls_ca_ref"] == "missing-ca" {
            "secret_missing"
        } else {
            "invalid_config"
        };
        assert_eq!(out["code"], code, "{body}: {out}");
        assert!(out.to_string().contains(expect), "{body}: {out}");
    }
    assert!(h.src.config.load_full().telemetry.managed_otlp.is_none());
    // A valid set goes through, and the entry shows the options but never the certificate.
    let ok = json!({
        "endpoint": "https://c:4318", "encoding": "protobuf", "tls_ca_ref": "otlp-ca",
        "resource_attributes": {"deployment.environment": "home", "team": "net"},
    });
    let (s, _, out) = h.call("PUT", OTLP_PUT, Some(&ok)).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    let (_, _, e) = h.call("GET", OTLP_URL, None).await;
    assert_eq!(e["encoding"], "protobuf", "{e}");
    assert_eq!(e["resourceAttributes"]["team"], "net", "{e}");
    assert!(!e.to_string().contains("BEGIN CERTIFICATE"), "{e}");
    // The secret is in use: it can't be deleted from under the export.
    let (s, _, out) = h.call("DELETE", "/api/v1/secrets/otlp-ca", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{out}");
}

/// REQ: OBS-006, CLU-015 (T41.2) - a CA file path is never taken from the replicated blob: the
/// entry's `tls_ca` is left out when exporting and cleared when read.
#[test]
fn clu_015_otlp_blob_carries_no_ca_path() {
    let blob = node_managed::encode(&rows(&[(
        OTLP,
        "default",
        json!({"endpoint": "https://c:4318", "tls_ca": "/etc/planted-ca.pem", "tls_ca_ref": "otlp-ca"}),
    )]));
    let text = String::from_utf8(blob).unwrap();
    assert!(!text.contains("planted-ca"), "{text}");
    assert!(text.contains("otlp-ca"), "{text}");
}

fn store_pem(h: &Harness, name: &str, pem: &str) {
    h.src
        .secrets
        .put(
            name,
            Kind::Pem,
            &crate::secrets::SecretValue::new(Kind::Pem, zeroize::Zeroizing::new(pem.to_owned()))
                .unwrap(),
            0,
            "root",
            "local",
            1,
        )
        .unwrap();
}

/// A throwaway CA certificate as PEM text.
fn ca_pem_text() -> String {
    crate::otlp::receiver_tests::private_ca().0
}

/// A loopback address nothing listens on (a closed port), so that a webhook to it keeps its batches.
fn dead_url() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    format!("http://{a}/in")
}

/// A node whose files define the webhook sink `fromfile` (with kept batches on disk) and one
/// more, `other`, plus a stored row named `fromfile` (so that the file's sink hides it). The node
/// runs its sinks, and a kept batch of the file's sink is on disk. Returns the harness and the
/// kept batches' file.
async fn hidden_stored(stored: &Value) -> (Harness, std::path::PathBuf) {
    let url = dead_url();
    let h = with_toml(&format!(
        "[[telemetry.sink]]\nname = \"fromfile\"\ntype = \"webhook\"\nurl = \"{url}\"\nspill_max_bytes = \"1MiB\"\nflush_secs = 1\n\n[[telemetry.sink]]\nname = \"other\"\ntype = \"webhook\"\nurl = \"{url}\"\n"
    ));
    h.auth
        .state()
        .put_managed(SINK, "fromfile", &stored.to_string(), None, None, 1, "test")
        .unwrap();
    reload(&h).await;
    let cfg = h.src.config.load_full();
    let key = crate::sinks::spill_key(&cfg.telemetry.sink[0]).unwrap();
    let dir = h.dir_path().join("sinks");
    std::fs::create_dir_all(&dir).unwrap();
    let spill = dir.join(format!("{key}.spill"));
    std::fs::write(&spill, "{\"kept\":1}\n").unwrap();
    apply_sinks(&h).await;
    (h, spill)
}

/// What the node's applier does after a change: makes the running sinks match the configuration.
async fn apply_sinks(h: &Harness) {
    let cfg = h.src.config.load_full();
    let (m, store, rt) = (
        Arc::clone(&h.src.sinks),
        Arc::clone(&h.src.secrets),
        tokio::runtime::Handle::current(),
    );
    tokio::task::spawn_blocking(move || m.apply(&cfg, None, &rt, Some(&store)))
        .await
        .unwrap();
}

fn running(h: &Harness, name: &str) -> bool {
    h.src
        .sinks
        .states()
        .iter()
        .any(|s| s.name == name && s.running)
}

/// REQ: API-016, API-014 (ADR-1129) - a stored sink that a file sink of the same name hides is
/// listed as its own item: source `api`, not running, with why, `hiddenByFile`, its URL redacted.
/// It is listed whether it is clean or was left out at load (a credential in its URL).
#[tokio::test(flavor = "multi_thread")]
async fn api_016_a_hidden_stored_sink_is_listed_with_the_reason() {
    for (stored, shown) in [
        (
            json!({"type": "webhook", "url": "https://stored.example/in"}),
            "https://stored.example/in",
        ),
        (
            json!({"type": "webhook", "url": "https://stored.example/in?secret=PlantedHidden1"}),
            "https://stored.example/in?secret=<redacted>",
        ),
    ] {
        let (h, _) = hidden_stored(&stored).await;
        let (s, _, list) = h.call("GET", SINKS, None).await;
        assert_eq!(s, StatusCode::OK, "{list}");
        assert!(!list.to_string().contains("PlantedHidden1"), "{list}");
        let items = list["items"].as_array().unwrap();
        let named: Vec<&Value> = items.iter().filter(|i| i["name"] == "fromfile").collect();
        assert_eq!(named.len(), 2, "the file's and the hidden one: {list}");
        assert_eq!(named[0]["source"], "file", "{list}");
        assert_eq!(named[0]["running"], true, "{list}");
        assert!(named[0]["hiddenByFile"].is_null(), "{list}");
        let hid = named[1];
        assert_eq!(hid["source"], "api", "{list}");
        assert_eq!(hid["hiddenByFile"], true, "{list}");
        assert_eq!(hid["running"], false, "{list}");
        assert_eq!(
            hid["reason"],
            "hidden by the sink of the same name in the configuration file, not running",
            "{list}"
        );
        assert_eq!(hid["location"], shown, "{list}");
        assert_eq!(hid["definition"]["url"], shown, "{list}");
        // The sink that has no stored row of its name has no such item.
        assert_eq!(items.iter().filter(|i| i["name"] == "other").count(), 1);
    }
}

/// REQ: API-016, API-014 (ADR-1129) - `DELETE` of a sink the files define removes the stored row
/// of that name and nothing else: a dry run changes nothing; the real call answers with the stored
/// entry before (its URL redacted) and none after, and an impact that says the file's sink stays;
/// the row and its bytes in `state.db` are gone; the file's sink still runs (listed, started) and
/// its kept batches are still on disk; and the audit holds no secret.
#[tokio::test(flavor = "multi_thread")]
async fn api_016_delete_removes_a_hidden_stored_sink_and_keeps_the_file_sink() {
    let (h, spill) = hidden_stored(
        &json!({"type": "webhook", "url": "https://stored.example/in?secret=PlantedHidden1"}),
    )
    .await;
    assert!(running(&h, "fromfile") && running(&h, "other"));
    assert!(h.auth.state().checkpoint().unwrap(), "checkpointed");
    assert!(
        !on_disk(&h, &["PlantedHidden1"]).is_empty(),
        "the row is on disk"
    );
    let kept = std::fs::read_to_string(&spill).unwrap();
    let before_cfg = h.src.config.load_full();
    let target = format!("{SINKS}/fromfile");
    // A dry run: the plan, and no change.
    let (s, _, out) = h
        .call("DELETE", &format!("{target}?dryRun=true"), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(out["applied"], false, "{out}");
    assert_eq!(
        out["before"]["url"], "https://stored.example/in?secret=<redacted>",
        "{out}"
    );
    assert!(out["after"].is_null(), "{out}");
    assert_eq!(stored(&h, SINK), ["fromfile"], "a dry run stores nothing");
    // The real delete.
    let (s, _, out) = h.call("DELETE", &target, None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert_eq!(out["applied"], true, "{out}");
    assert!(!out.to_string().contains("PlantedHidden1"), "{out}");
    assert_eq!(
        out["before"]["url"], "https://stored.example/in?secret=<redacted>",
        "{out}"
    );
    assert!(out["after"].is_null(), "{out}");
    let impact = out["impact"].as_str().unwrap();
    assert!(
        impact.contains("sink defined in the file stays and keeps running"),
        "{impact}"
    );
    assert!(!impact.contains("sends what it holds and ends"), "{impact}");
    assert!(stored(&h, SINK).is_empty(), "the stored row is gone");
    assert!(
        on_disk(&h, &["PlantedHidden1"]).is_empty(),
        "its bytes are gone from state.db and its WAL: {:?}",
        on_disk(&h, &["PlantedHidden1"])
    );
    assert!(!h.audit_text().contains("PlantedHidden1"));
    assert!(h.audit_text().contains("sink.delete"), "{}", h.audit_text());
    // Nothing of the file's sink changed: the configuration it runs is the same one, it still
    // runs after the applier has looked again, and its kept batches are still on disk.
    let after_cfg = h.src.config.load_full();
    assert_eq!(before_cfg.telemetry.sink, after_cfg.telemetry.sink);
    apply_sinks(&h).await;
    assert!(running(&h, "fromfile") && running(&h, "other"));
    assert_eq!(
        std::fs::read_to_string(&spill).unwrap(),
        kept,
        "the file sink's kept batches stay"
    );
    let (_, _, list) = h.call("GET", SINKS, None).await;
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["name"].as_str())
        .collect();
    assert_eq!(names, ["fromfile", "other"], "{list}");
    // A second DELETE finds no stored row: set by file, as before.
    let (s, _, out) = h.call("DELETE", &target, None).await;
    assert_eq!(
        (s, out["code"].clone()),
        (StatusCode::CONFLICT, json!("set_by_file")),
        "{out}"
    );
}

/// REQ: API-016, API-014 (ADR-1129, ADR-040) - what stays refused: a `DELETE` of a file's sink
/// with no stored row (409 `set_by_file`, nothing stored, no hint about a stored copy), and a
/// `PUT` to a file's sink, whether or not a stored row hides (409 `set_by_file`; with a row, the
/// hint says the stored copy can be deleted). A dry run is refused the same way.
#[tokio::test(flavor = "multi_thread")]
async fn api_016_a_file_sink_stays_read_only_for_put_and_for_delete_without_a_row() {
    let (h, _) =
        hidden_stored(&json!({"type": "webhook", "url": "https://stored.example/in"})).await;
    let refused = |s: StatusCode, out: &Value, t: &str| {
        assert_eq!(
            (s, out["code"].clone()),
            (StatusCode::CONFLICT, json!("set_by_file")),
            "{t}: {out}"
        );
    };
    // `other` has no stored row.
    for t in [
        format!("{SINKS}/other?dryRun=true"),
        format!("{SINKS}/other"),
    ] {
        let (s, _, out) = h.call("DELETE", &t, None).await;
        refused(s, &out, &t);
        assert!(
            !out["hint"].as_str().unwrap().contains("DELETE removes"),
            "{out}"
        );
    }
    let (s, _, out) = h
        .call("PUT", &format!("{SINKS}/other"), Some(&webhook()))
        .await;
    refused(s, &out, "PUT other");
    assert!(
        !out["hint"].as_str().unwrap().contains("DELETE removes"),
        "{out}"
    );
    // `fromfile` has a hidden row: still refused for a PUT, with the longer hint.
    for t in [
        format!("{SINKS}/fromfile?dryRun=true"),
        format!("{SINKS}/fromfile"),
    ] {
        let (s, _, out) = h.call("PUT", &t, Some(&webhook())).await;
        refused(s, &out, &t);
        let hint = out["hint"].as_str().unwrap();
        assert!(
            hint.contains("DELETE removes that copy and leaves the file's sink as it is"),
            "{hint}"
        );
    }
    assert_eq!(
        stored(&h, SINK),
        ["fromfile"],
        "nothing was stored or removed"
    );
    assert!(running(&h, "fromfile") && running(&h, "other"));
}

/// REQ: API-016, API-014 (ADR-1129) - only an admin deletes a hidden stored sink (an operator is
/// 403, and the row stays).
#[tokio::test(flavor = "multi_thread")]
async fn api_016_an_operator_cannot_delete_a_hidden_stored_sink() {
    let (h, _) =
        hidden_stored(&json!({"type": "webhook", "url": "https://stored.example/in"})).await;
    let op = token(&h, "ops", Role::Operator, None);
    let (s, _, out) = call_as(&h, &op, "DELETE", &format!("{SINKS}/fromfile"), None, &[]).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(stored(&h, SINK), ["fromfile"]);
}

/// REQ: API-014, CLU-003, ADR-048 (ADR-1129) - under the Git authority a hidden stored sink is not
/// deletable: the left-out exception (a credential in the URL, for a sink that is left out and
/// that no file defines) does not reach it, even when its URL holds a credential. 409
/// `gitops_managed`, real and dry run, and the row stays.
#[tokio::test(flavor = "multi_thread")]
async fn api_014_git_refuses_a_delete_of_a_hidden_stored_sink() {
    let toml = "[cluster]\nconfig_source = \"gitops\"\n\n[[telemetry.sink]]\nname = \"fromfile\"\ntype = \"webhook\"\nurl = \"https://f.example/in\"\n";
    for row in [
        json!({"type": "webhook", "url": "https://stored.example/in"}),
        json!({"type": "webhook", "url": "https://stored.example/in?secret=PlantedHidden1"}),
    ] {
        let (h, _c, _d) = primary_with_rows("gitops", toml, &[(SINK, "fromfile", row)]).await;
        let t = &h.src.config.load_full().telemetry;
        assert_eq!(t.managed_sink_hidden.len(), 1, "the row is hidden");
        assert_git_refused(&h, "DELETE", &format!("{SINKS}/fromfile"), None).await;
        assert_eq!(stored(&h, SINK), ["fromfile"], "the row stays");
    }
}

/// REQ: API-016, CLU-003 (ADR-1129) - the telemetry settings are node-local, so on a cluster the
/// hidden row is hidden only on the nodes whose files define the name. The plan of the delete (a
/// dry run too) says that a member whose files do not define it runs the stored sink and stops it;
/// a standalone node has no such member and no such warning. The file sink's text is unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn api_016_a_cluster_delete_warns_that_members_without_the_file_sink_run_the_copy() {
    let toml = "[[telemetry.sink]]\nname = \"fromfile\"\ntype = \"webhook\"\nurl = \"https://f.example/in\"\n";
    let row = json!({"type": "webhook", "url": "https://stored.example/in"});
    let (h, _c, _d) = primary_with_rows("api", toml, &[(SINK, "fromfile", row)]).await;
    let target = format!("{SINKS}/fromfile");
    for t in [format!("{target}?dryRun=true"), target.clone()] {
        let (s, _, out) = h.call("DELETE", &t, None).await;
        assert_eq!(s, StatusCode::OK, "{t}: {out}");
        let w = out["warnings"].to_string();
        assert!(
            w.contains("Members whose configuration files do not define `fromfile` run this stored sink: there it stops and its kept batches are deleted"),
            "{out}"
        );
        let impact = out["impact"].as_str().unwrap();
        assert!(
            impact.contains("sink defined in the file stays and keeps running"),
            "{out}"
        );
        assert!(
            impact.contains("A member whose files do not define the name runs the stored copy"),
            "{out}"
        );
    }
    // A standalone node: no other member, so neither the impact nor the warning names one.
    let (h, _) =
        hidden_stored(&json!({"type": "webhook", "url": "https://stored.example/in"})).await;
    let (_, _, out) = h
        .call("DELETE", &format!("{SINKS}/fromfile?dryRun=true"), None)
        .await;
    assert!(
        !out["warnings"].to_string().contains("Members whose"),
        "{out}"
    );
    let impact = out["impact"].as_str().unwrap();
    assert!(!impact.contains("member"), "{out}");
    assert!(
        impact.contains("sink defined in the file stays and keeps running"),
        "{out}"
    );
}

/// REQ: API-016, API-014 (ADR-1129) - after the delete, a reload (the files and the stored rows read
/// again, the sinks applied) leaves the file's sink running and its kept batches on disk, and the
/// list has the one item of that name.
#[tokio::test(flavor = "multi_thread")]
async fn api_016_reload_after_the_delete_keeps_the_file_sink_and_its_spill() {
    let (h, spill) =
        hidden_stored(&json!({"type": "webhook", "url": "https://stored.example/in"})).await;
    let kept = std::fs::read_to_string(&spill).unwrap();
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/fromfile"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    reload(&h).await;
    apply_sinks(&h).await;
    assert!(running(&h, "fromfile") && running(&h, "other"));
    assert_eq!(std::fs::read_to_string(&spill).unwrap(), kept);
    let hidden = h.src.config.load_full().telemetry.managed_sink_hidden.len();
    assert_eq!(hidden, 0, "no hidden row is left");
    let (_, _, list) = h.call("GET", SINKS, None).await;
    let n = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["name"] == "fromfile")
        .count();
    assert_eq!(n, 1, "{list}");
}

/// REQ: API-014 (ADR-1129) - the Git advice (`keepInGit`) is left out of the answer to a delete of a
/// hidden stored sink, as the plan decided (the file's sink stays, Git holds nothing new), on a node
/// whose own `config_source` is `gitops` and that has no cluster (so the delete is not refused). A
/// delete of a stored sink no file defines still carries the advice.
#[tokio::test(flavor = "multi_thread")]
async fn api_014_a_hidden_delete_on_a_git_source_node_carries_no_git_advice() {
    let h = with_toml(
        "[cluster]\nconfig_source = \"gitops\"\n\n[[telemetry.sink]]\nname = \"fromfile\"\ntype = \"webhook\"\nurl = \"https://f.example/in\"\n",
    );
    let state = h.auth.state();
    for n in ["fromfile", "plain"] {
        state
            .put_managed(SINK, n, &webhook().to_string(), None, None, 1, "test")
            .unwrap();
    }
    reload(&h).await;
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/fromfile"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(out["keepInGit"].is_null(), "{out}");
    let (s, _, out) = h.call("DELETE", &format!("{SINKS}/plain"), None).await;
    assert_eq!(s, StatusCode::OK, "{out}");
    assert!(out["keepInGit"].is_string(), "{out}");
}

/// REQ: OBS-905, OBS-906, CLU-010 (T55.1, ADR-1139) — SIEM formats and `events` wait until every
/// member announces `siem_sinks`; plain `json_lines` without `events` is still accepted.
#[tokio::test(flavor = "multi_thread")]
async fn obs_905_clu_010_siem_sinks_wait_for_cluster_feature() {
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let (replica, old) = crate::credential_tests::older_primary_and_replica_features(
        "1.1.0",
        None,
        Some(Vec::new()),
    )
    .await;
    let member = replica.identity.meta.node_id.clone();
    let h = member_of(Arc::clone(&old.primary));
    for (name, body) in [
        (
            "siem-cef",
            json!({"type": "syslog", "address": "udp://192.0.2.5:514", "format": "cef"}),
        ),
        (
            "siem-ev",
            json!({"type": "file", "path": "audit.jsonl", "events": ["audit"]}),
        ),
    ] {
        let (s, _, v) = h.call("PUT", &format!("{SINKS}/{name}"), Some(&body)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{name}: {v}");
        assert_eq!(v["code"], "upgrade_required", "{name}: {v}");
        let detail = v["detail"].as_str().unwrap_or("");
        assert!(
            detail.contains("SIEM formats") && detail.contains(&member),
            "{name}: {v}"
        );
    }
    let (s, _, v) = h
        .call(
            "PUT",
            &format!("{SINKS}/plain"),
            Some(&json!({"type": "file", "path": "plain.jsonl"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = old.stop.send(true);

    let (_replica, new) = crate::credential_tests::older_primary_and_replica("1.1.0").await;
    let h = member_of(Arc::clone(&new.primary));
    let (s, _, v) = h
        .call(
            "PUT",
            &format!("{SINKS}/siem-cef"),
            Some(&json!({
                "type": "syslog",
                "address": "udp://192.0.2.5:514",
                "format": "cef",
                "events": ["block", "audit"]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}
