// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-906, DSC-903 (T31.9b seventh review; ADR-1118 note (m), owner decisions of
//! 2026-12-01) - the class, not the paths one by one: at privacy level 1 no name a person gave
//! leaves the node by any way CMDB or feed data can leave it. A node is built with a marker word in
//! every name a person can give, and every way out is called and searched for it.

use std::sync::{Arc, Mutex, OnceLock};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::adapters::{self, NetRow, WorkloadRow};
use super::feed::{Ctx, Feed, Producer};
use super::model::{RecKind, Record, SourceBatch, SourceId};
use super::thread::Feeds;
use crate::credential_tests::{Harness, harness_with};

const MARK: &str = "zqmark";

/// The routers' names: the marker on both sides of every separator and format character the
/// configuration accepts in a router's name, and names shaped like a feed or another source.
const ROUTERS: &[&str] = &[
    "zqmark-home",
    "zqmark#zqmark",
    "zqmark|zqmark",
    "zqmark:zqmark",
    "zqmark/zqmark",
    "zqmark zqmark",
    "zqmark`zqmark",
    "zqmark'zqmark",
    "zqmark\"zqmark",
    "zqmark\\zqmark",
    "zqmark%zqmark",
    "zqmark\u{202e}zqmark",
    "zqmark\u{2066}zqmark",
    "zqmark\u{200b}zqmark",
    "zqmark\u{feff}zqmark",
    "zqmark\u{00ad}zqmark",
    "zqmark#devices",
    "zqmark|x#devices|y",
    "ha:zqmark",
    "unifi:zqmark",
    "ZQMARK-Zqmark",
];

/// The paths under `cmdb` or `observation` whose routes (every method) return no CMDB data, each
/// with its reason.
const NO_CMDB_DATA: &[(&str, &str)] = &[
    (
        "/api/v1/cmdb-settings/default",
        "the [cmdb] section's built-in defaults, read and written: configuration, no inventory",
    ),
    (
        "/api/v1/cmdb-feed-settings/default",
        "the [cmdb_feed] section's built-in defaults, read and written: configuration, no inventory",
    ),
];

/// The routes this test calls.
const SWEPT: &[&str] = &[
    "GET /api/v1/cmdb/status",
    "GET /api/v1/cmdb/cis",
    "GET /api/v1/cmdb/cis/{id}",
    "GET /api/v1/cmdb/proposals",
    "POST /api/v1/cmdb/cis/{id}/link",
    "POST /api/v1/cmdb/cis/{id}/unlink",
    "POST /api/v1/cmdb/cis/{id}/merge",
    "POST /api/v1/cmdb/cis/{id}/split",
    "GET /api/v1/observations",
    "GET /api/v1/observations/snapshot",
    "GET /api/v1/observations/status",
];

/// A log written to memory.
#[derive(Clone, Default)]
pub(super) struct Captured(pub(super) Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }
}

/// The log at info and above of every thread (the CMDB's own thread too), from the first call on.
fn global_log() -> &'static Captured {
    static LOG: OnceLock<Captured> = OnceLock::new();
    LOG.get_or_init(|| {
        let out = Captured::default();
        let w = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::set_global_default(sub)
            .expect("no other global log in the test binary");
        tracing::callsite::rebuild_interest_cache();
        out
    })
}

fn toml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

#[allow(clippy::format_push_string)] // a test's configuration
fn config_toml() -> String {
    let mut t = String::from(
        "[cmdb]\nenabled = true\n[cmdb_feed]\nenabled = true\n[telemetry.qlog]\nprivacy_level = 1\n\
         [[client]]\nname = \"zqmark-laptop\"\nmatch = [\"aa:bb:cc:00:00:02\"]\n",
    );
    for (i, n) in ROUTERS.iter().enumerate() {
        t.push_str(&format!(
            "[[router]]\nname = {}\ntype = \"unifi\"\nurl = \"https://192.0.2.{}\"\napi_key_ref = \"k\"\n",
            toml_str(n),
            i + 1
        ));
    }
    t
}

/// What each router and the SNMP agent report, through the record model the adapters write: two
/// interfaces of one device (one device key), a client on a switch port, the port, and names, a
/// network and free text in every place a person can name. The ids a device gives (a device key,
/// a switch's id, a port id, a serial) are its own text and stay clear by design (ADR-1118 note
/// (m)): they carry no marker.
fn source_batches(now: i64) -> Vec<SourceBatch> {
    let mut out = Vec::new();
    let mut origins: Vec<SourceId> = ROUTERS
        .iter()
        .map(|n| SourceId::named("unifi", n).with_feed("devices"))
        .collect();
    origins.push(SourceId::named("snmp", "zqmark-switch"));
    for (i, origin) in origins.into_iter().enumerate() {
        let src = origin.key();
        let i = u8::try_from(i).unwrap();
        let mut records = Vec::new();
        for nic in 1..=2u8 {
            let mac = format!("aa:bb:cc:10:{i:02x}:{nic:02x}");
            let mut d = Record::new(&src, &mac, RecKind::Device, now);
            d.text("mac", mac.clone())
                .text("name", format!("zqmark-dev-{nic}"))
                .text("hostname", "zqmark-host")
                // A serial is the device's own text (it stays clear by design): no marker.
                .text("serial", format!("SN{i:04}"))
                .text("device_key", format!("{src}|devkey-{i}"))
                .text("network", "zqmark-net")
                .text("note", "zqmark-note")
                .text("attached_owner", format!("{src}|sw-{i}"))
                .text("attached_port", "port 3");
            d.list("lldp", vec!["zqmark-lldp".into()]);
            records.push(d);
        }
        let mut p = Record::new(&src, &format!("{src}|sw-{i}|3"), RecKind::Port, now);
        p.text("owner", format!("{src}|sw-{i}"))
            .text("port_id", "3")
            .text("name", "zqmark-desk-port");
        records.push(p);
        out.push(SourceBatch::new(origin, records, true, now));
    }
    out
}

fn bearer_for(h: &Harness, user: i64, scope: &str, agent: Option<&str>) -> String {
    let (id, secret) = (
        wrendns_api::auth::crypto::random_id(),
        wrendns_api::auth::crypto::random_secret(),
    );
    let state = h.auth.state();
    state
        .create_token(
            &id,
            user,
            "zqmark-token",
            &wrendns_api::auth::crypto::secret_hash(&secret),
            scope,
            None,
            crate::pipeline::unix_now(),
        )
        .unwrap();
    if let Some(a) = agent {
        state.set_token_agent(&id, a, None, None).unwrap();
    }
    format!("tt_{id}_{secret}")
}

async fn call(
    h: &Harness,
    bearer: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (StatusCode, String) {
    let mut req = h.request(method, path, body);
    req.headers_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    req.headers_mut()
        .insert("x-wrendns-reason", "zqmark-reason".parse().unwrap());
    let (s, _, t) = h.send(req).await;
    (s, t)
}

async fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..400 {
        if ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Where the marker shows in `text`, with what is around it.
fn found(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    lower.find(MARK).map(|i| {
        let a = lower[..i]
            .char_indices()
            .rev()
            .nth(80)
            .map_or(0, |(j, _)| j);
        lower[a..].chars().take(200).collect()
    })
}

/// REQ: DSC-918, DSC-906, DSC-903 (T31.9b seventh review; ADR-1118 note (m)) - at privacy level 1
/// no name a person gave leaves the node: routers named with every separator and format character,
/// an SNMP agent, a configured client, a workload, a network, a user and a reason, each holding the
/// marker, go through the real adapters into a running CMDB and observation feed; then every route
/// of `cmdb_api.rs` and `observations_api.rs` (enumerated from the OpenAPI document, so a route
/// added later without being swept fails here; an explicit list holds the routes with no CMDB data,
/// each with its reason), every manual change with its answer, audit entry and log line, the feed's
/// pages, snapshot and status, a forwarded read, the metrics, the health reasons and the CMDB's log
/// at info and above are serialised and searched for the marker. The CMDB raises no event or
/// alert of its own and the support package has no CMDB part (T31.9b seventh review, by reading).
/// A record is named back in a manual change as the page shows it, and a clear name is not
/// accepted (the answer is the same as for a reference to nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect
)] // one sweep
async fn dsc_918_nothing_named_leaves_at_level_1() {
    let log = global_log();
    let h = harness_with(
        &config_toml(),
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let cfg = h.src.config.load_full();
    assert_eq!(cfg.telemetry.qlog.privacy_level, 1);
    // The routes first: every one under `cmdb` or `observation` is swept or listed as holding no
    // CMDB data.
    let doc: Value = serde_json::from_str(wrendns_api::openapi_document()).unwrap();
    let mut routes = Vec::new();
    for (path, ops) in doc["paths"].as_object().unwrap() {
        if !(path.contains("cmdb") || path.contains("observation")) {
            continue;
        }
        for m in ops.as_object().unwrap().keys() {
            if ["get", "post", "put", "patch", "delete"].contains(&m.as_str()) {
                routes.push(format!("{} {path}", m.to_uppercase()));
            }
        }
    }
    for r in &routes {
        assert!(
            SWEPT.contains(&r.as_str())
                || NO_CMDB_DATA
                    .iter()
                    .any(|(x, _)| r.split_once(' ').map(|(_, p)| p) == Some(*x)),
            "{r}: a route that may return CMDB data is not swept by this test"
        );
    }
    for r in SWEPT {
        assert!(routes.iter().any(|x| x == r), "{r} is no longer a route");
    }

    // A user named by a person makes the changes.
    let now = crate::pipeline::unix_now();
    let user = h
        .auth
        .create_user(
            "zqmark-operator",
            "correct horse battery",
            wrendns_api::auth::Role::Admin,
            false,
            now,
        )
        .unwrap();
    let op = bearer_for(&h, user.id, "admin", None);
    let companion = bearer_for(&h, h.admin_id, "admin", Some("cmdb:observe"));

    // The node: the CMDB and the feed on this node, the sources through the adapters.
    let dir = tempfile::tempdir().unwrap();
    let rt = Arc::clone(&h.src.cmdb);
    let own = crate::discovery::runtime::Own {
        node_id: "n1".into(),
        name: "n1".into(),
        primary: true,
        ephemeral: false,
        witness: false,
    };
    let g = rt.next_generation();
    rt.reconcile(
        g,
        &cfg,
        dir.path(),
        &own,
        Feeds {
            prefix: Some("cluster-1".into()),
            ..Feeds::default()
        },
    );
    wait("the CMDB and the feed", || {
        rt.status().running && rt.feed().running()
    })
    .await;
    let at = i64::try_from(now).unwrap();
    let mut batches = vec![adapters::from_config(&cfg, "n1", at)];
    batches.push(adapters::from_workloads(
        &[WorkloadRow {
            namespace: "zqmark-ns".into(),
            kind: "deployment".into(),
            name: "zqmark-app".into(),
            addresses: vec!["198.51.100.5".into()],
        }],
        at,
    ));
    batches.extend(adapters::from_networks(
        &[NetRow {
            source: SourceId::named("unifi", ROUTERS[1]).with_feed("networks"),
            name: "zqmark-iot".into(),
            cidr: "192.0.2.0/24".into(),
            vlan: Some(20),
            gateway: Some("192.0.2.1".into()),
            domain: Some("zqmark.lan".into()),
            purpose: Some("corporate".into()),
        }],
        at,
    ));
    batches.extend(source_batches(at));
    let expected = batches.iter().map(|b| b.records.len()).sum::<usize>();
    for b in batches {
        rt.sink().push(b);
    }
    let db = rt.db().unwrap();
    wait("the records", || {
        #[allow(clippy::redundant_closure_for_method_calls)]
        // a method path is not general enough here
        db.read(|o| o.record_counts())
            .is_ok_and(|(n, _)| usize::try_from(n).unwrap_or(0) >= expected.saturating_sub(4))
    })
    .await;
    wait("the status", || !rt.status().sources.is_empty()).await;

    let mut seen: Vec<(String, String)> = Vec::new();
    let mut keep = |what: &str, text: String| seen.push((what.to_owned(), text));

    // The reads.
    let (s, t) = call(&h, &op, "GET", "/api/v1/cmdb/status", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    keep("status", t);
    let mut ids = Vec::new();
    for q in [
        "",
        "&type=interface",
        "&type=network",
        "&type=service",
        "&type=upstream",
        "&type=node",
        "&q=zqmark",
    ] {
        let (s, t) = call(
            &h,
            &op,
            "GET",
            &format!("/api/v1/cmdb/cis?limit=500{q}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        for c in v["items"].as_array().unwrap() {
            ids.push(c["id"].as_str().unwrap().to_owned());
        }
        keep("list", t);
    }
    let mut details = Vec::new();
    for id in &ids {
        let (s, t) = call(&h, &op, "GET", &format!("/api/v1/cmdb/cis/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{t}");
        details.push(serde_json::from_str::<Value>(&t).unwrap());
        keep("detail", t);
    }
    let (s, t) = call(&h, &op, "GET", "/api/v1/cmdb/proposals", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    keep("proposals", t);

    // The manual changes, each named as the page shows it: a device with two interfaces of a
    // router, and another device.
    let two: Vec<&Value> = details
        .iter()
        .filter(|d| d["interfaces"].as_array().is_some_and(|i| i.len() >= 2))
        .collect();
    assert!(two.len() >= 2, "devices with two interfaces: {}", two.len());
    let (d1, d2) = (two[0], two[1]);
    let id1 = d1["ci"]["id"].as_str().unwrap();
    let id2 = d2["ci"]["id"].as_str().unwrap();
    let rec = d1["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["interface"].is_string())
        .unwrap();
    let shown = json!({"source": rec["source"], "key": rec["key"]});
    for (path, body) in [
        (
            format!("/api/v1/cmdb/cis/{id1}/unlink?dryRun=true"),
            json!({"record": shown}),
        ),
        (
            format!("/api/v1/cmdb/cis/{id2}/link?dryRun=true"),
            json!({"record": shown}),
        ),
        (
            format!("/api/v1/cmdb/cis/{id1}/split?dryRun=true"),
            json!({"records": [shown]}),
        ),
        (
            format!("/api/v1/cmdb/cis/{id2}/merge?dryRun=true"),
            json!({"into": id1}),
        ),
    ] {
        let (s, t) = call(&h, &op, "POST", &path, Some(&body)).await;
        assert_eq!(
            s,
            StatusCode::OK,
            "{path}: the record as the page shows it is found: {t}"
        );
        let v: Value = serde_json::from_str(&t).unwrap();
        assert!(!v["moves"].as_array().unwrap().is_empty(), "{path}: {t}");
        keep(&path, t);
    }
    for (path, body) in [
        (
            format!("/api/v1/cmdb/cis/{id1}/split"),
            json!({"records": [shown]}),
        ),
        (
            format!("/api/v1/cmdb/cis/{id2}/merge"),
            json!({"into": id1}),
        ),
    ] {
        let (s, t) = call(&h, &op, "POST", &path, Some(&body)).await;
        assert_eq!(s, StatusCode::OK, "{path}: {t}");
        keep(&path, t);
    }
    // A clear name is not accepted: the answer is the one for a reference to nothing.
    let clear = json!({"record": {"source": format!("unifi:{}#devices", ROUTERS[0]), "key": "aa:bb:cc:10:00:01"}});
    let nothing = json!({"record": {"source": "unifi:h0000000000000000#devices", "key": "aa:bb:cc:10:00:01"}});
    let (s1, t1) = call(
        &h,
        &op,
        "POST",
        &format!("/api/v1/cmdb/cis/{id1}/unlink?dryRun=true"),
        Some(&clear),
    )
    .await;
    let (s2, t2) = call(
        &h,
        &op,
        "POST",
        &format!("/api/v1/cmdb/cis/{id1}/unlink?dryRun=true"),
        Some(&nothing),
    )
    .await;
    assert_eq!(
        (s1, &t1),
        (s2, &t2),
        "a clear name gets the answer a reference to nothing gets"
    );
    assert_eq!(s1, StatusCode::NOT_FOUND);
    keep("a clear reference", t1);
    // What the changes left: the details again, the audit log.
    for id in &ids {
        let (_, t) = call(&h, &op, "GET", &format!("/api/v1/cmdb/cis/{id}"), None).await;
        keep("detail after", t);
    }
    keep("audit", h.audit_text());

    // The feed: its pages, its snapshot, its status, and a forwarded read.
    // The ring from its floor (the epoch's first change): no cursor is refused (410).
    let (_, t) = call(
        &h,
        &companion,
        "GET",
        "/api/v1/observations/snapshot?limit=1",
        None,
    )
    .await;
    let v: Value = serde_json::from_str(&t).unwrap();
    let epoch = v["cursor"]
        .as_str()
        .unwrap()
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    let mut after = format!("&after={epoch}.0");
    let mut changes = 0;
    for _ in 0..200 {
        let (s, t) = call(
            &h,
            &companion,
            "GET",
            &format!("/api/v1/observations?limit=500{after}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        changes += v["items"].as_array().map_or(0, Vec::len);
        keep("feed page", t);
        if v["more"] != true {
            break;
        }
        after = format!("&after={}", v["next"].as_str().unwrap());
    }
    let mut after = String::new();
    let mut items = 0;
    for _ in 0..200 {
        let (s, t) = call(
            &h,
            &companion,
            "GET",
            &format!("/api/v1/observations/snapshot?limit=500{after}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        items += v["items"].as_array().map_or(0, Vec::len);
        keep("snapshot page", t);
        match v["next"].as_str() {
            Some(n) => after = format!("&after={n}"),
            None => break,
        }
    }
    assert!(
        items >= expected / 2,
        "the snapshot holds the records: {items}"
    );
    assert!(
        changes >= expected / 2,
        "the ring holds the records: {changes}"
    );
    let (s, t) = call(&h, &companion, "GET", "/api/v1/observations/status", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    keep("feed status", t);
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    let req = json!({"after": null, "limit": 500, "max_bytes": 1 << 20, "by": "zqmark-companion-peer", "min_level": 1});
    for read in [
        json!({"read": "observations", "req": req}),
        json!({"read": "observations_snapshot", "req": req}),
        json!({"read": "observations_status"}),
    ] {
        let t = crate::federated::answer_wire(&backend, &read);
        // The caller's own `by` is not CMDB data.
        keep("forwarded read", t.replace("zqmark-companion-peer", "peer"));
    }

    // The metrics, the health reasons, the log.
    let metrics: String = crate::http::render(&h.src)
        .lines()
        .filter(|l| l.contains("cmdb"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(metrics.contains("wrendns_cmdb_records{"), "{metrics}");
    keep("metrics", metrics);
    let mut health = crate::health::cmdb_reasons(&rt.status());
    health.extend(crate::health::feed_full_reasons(rt.feed().left_out()));
    keep("health", format!("{health:?}"));
    rt.stop();
    let text = log.text();
    let cmdb_log: String = text
        .lines()
        .filter(|l| l.contains("wrendns::cmdb"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(
        cmdb_log.contains("a manual change was applied"),
        "the CMDB thread's log is read: {cmdb_log}"
    );
    keep("log", cmdb_log);

    for (what, text) in &seen {
        assert!(
            found(text).is_none(),
            "{what}: {}",
            found(text).unwrap_or_default()
        );
    }
}

/// REQ: DSC-918 (T31.9b seventh review) - a source whose records the feed refuses (a configured
/// name the configuration accepts but an observation's `source_instance` may not hold) is said
/// once in the log at level 0, not only counted.
#[test]
fn dsc_918_a_source_the_feed_refuses_is_said_once() {
    let feed = Arc::new(Feed::default());
    feed.start("node-a", 2, 0);
    let mut p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
    let origin = SourceId::named("unifi", "home\u{200b}x").with_feed("devices");
    let mut r = Record::new(
        &origin.key(),
        "aa:bb:cc:00:00:01",
        RecKind::Device,
        1_800_000_000,
    );
    r.text("mac", "aa:bb:cc:00:00:01");
    let b = SourceBatch::new(origin, vec![r], true, 1_800_000_000);
    let nowhere = |_: std::net::IpAddr| -> Option<String> { None };
    let ctx = Ctx {
        level: 0,
        locate: &nowhere,
        key_gen: 0,
    };
    let out = Captured::default();
    let w = out.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(sub, || {
        tracing::callsite::rebuild_interest_cache();
        p.observe(&b, &ctx);
        p.observe(&b, &ctx);
    });
    let log = out.text();
    assert_eq!(
        log.matches("the observation feed refused records").count(),
        1,
        "{log}"
    );
}
