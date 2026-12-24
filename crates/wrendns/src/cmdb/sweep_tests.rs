// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-906, DSC-903 (T31.9b seventh review; ADR-1118 note (m), owner decisions of
//! 2026-12-01) - the class, not the paths one by one: at privacy level 1 no name a person gave
//! leaves the node by any way CMDB or feed data can leave it. A node is built with a marker word in
//! every name a person can give, and every way out is called and searched for it.

use std::sync::{Arc, Mutex, OnceLock};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::adapters::{self, NetRow, NodeRow, WorkloadRow};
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
    (
        "/api/v1/dhcp/observations",
        "DHCPv4 listen-only observations (servers seen, conflicts, claims): DHCP protocol data, no CMDB inventory or names (T51.3 AC9)",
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
    "GET /api/v1/observations/live",
    "GET /api/v1/observations/status",
    // REQ: DSC-918 (T31.9c) - the CMDB export: every page of it, read with the export's scope.
    "GET /api/v1/cmdb/export",
    // REQ: DSC-919 (T31.10a) - the CMDB companion's display hint: its path names the CMDB, so the
    // sweep writes one whose name holds the marker, on a device whose owner holds it too.
    "PUT /api/v1/clients/{id}/cmdb-hint",
];

/// The registry ID of the configured client the sweep writes a CMDB hint for.
const HINTED: &str = "dev_abababababababababababababababab";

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
        "[node]\nname = \"zqmark-node\"\n[cmdb]\nenabled = true\n[cmdb_feed]\nenabled = true\n[telemetry.qlog]\nprivacy_level = 1\n\
         [[client]]\nname = \"zqmark-laptop\"\nmatch = [\"aa:bb:cc:00:00:02\"]\n\
         owner = \"zqmark-owner\"\nid = \"dev_abababababababababababababababab\"\n",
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
                .text("attached_port", "port3");
            d.list("lldp", vec!["zqmark-lldp".into()]);
            records.push(d);
        }
        let mut p = Record::new(&src, &format!("{src}|sw-{i}|if3"), RecKind::Port, now);
        p.text("owner", format!("{src}|sw-{i}"))
            .text("port_id", "if3")
            .text("name", "zqmark-desk-port");
        records.push(p);
        out.push(SourceBatch::new(origin, records, true, now));
    }
    out
}

/// The cluster's members as the members feed gives them: node IDs in the cluster's form, one
/// advertising an address, one a host name holding the marker.
fn members() -> Vec<NodeRow> {
    vec![
        NodeRow {
            id: "0a1b2c3d4e5f6071".into(),
            address: "https://192.0.2.50:8443".into(),
            primary: true,
            version: "1.1.0".into(),
        },
        NodeRow {
            id: "1b2c3d4e5f607182".into(),
            address: "https://zqmark-member.lan:8443".into(),
            primary: false,
            version: "1.1.0".into(),
        },
    ]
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

/// REQ: DSC-918 (T31.9b eighth review; ADR-1118 note (m)) - the routes of the CMDB's and the
/// feed's handlers, whatever their paths: every `#[utoipa::path(<method>, path = "...")]` and every
/// `.route("...", <method>(...))` in `cmdb_api.rs`, `observations_api.rs` and (DSC-919, T31.10a)
/// `cmdb_hint_api.rs`, as `METHOD /path`.
fn handler_routes() -> std::collections::BTreeSet<String> {
    const SOURCES: [&str; 3] = [
        include_str!("../../../wrendns-api/src/cmdb_api.rs"),
        include_str!("../../../wrendns-api/src/observations_api.rs"),
        include_str!("../../../wrendns-api/src/cmdb_hint_api.rs"),
    ];
    const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
    let mut out = std::collections::BTreeSet::new();
    for src in SOURCES {
        for part in src.split("#[utoipa::path(").skip(1) {
            let method = part.split(',').next().unwrap_or("").trim();
            let path = part
                .split_once("path = \"")
                .and_then(|(_, r)| r.split_once('"'))
                .map(|(p, _)| p);
            assert!(
                METHODS.contains(&method),
                "an annotation without a method: {part:.80}"
            );
            out.insert(format!("{} {}", method.to_uppercase(), path.unwrap()));
        }
        for part in src.split(".route(").skip(1) {
            let Some((path, rest)) = part.strip_prefix('"').and_then(|r| r.split_once('"')) else {
                continue;
            };
            // The handlers of this registration: up to the next registration or the router's end.
            let end = rest.find(".route(").unwrap_or(rest.len());
            let regs = &rest[..end.min(rest.find('}').unwrap_or(rest.len()))];
            let mut any = false;
            for m in METHODS {
                if regs.contains(&format!("{m}(")) {
                    out.insert(format!("{} {path}", m.to_uppercase()));
                    any = true;
                }
            }
            assert!(any, "a route with no method found: {path}");
        }
    }
    out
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
/// marker, go into a running CMDB and observation feed. The configuration, workload and network
/// batches go through the real adapters (`adapters::from_config`, `from_workloads`,
/// `from_networks`); the routers' and the SNMP agent's batches are built by hand in the record
/// model those adapters write (`source_batches`: per source one device with two MAC interfaces, a
/// device key, a serial, a switch port and its owner, and the marker in every name and free-text
/// attribute), not from raw UniFi or SNMP fixtures. The node is named with the marker (`[node]
/// name`, owner decision 2026-12-01: the node's configured name is a name a person gave), so its
/// listeners' keys and `node` attributes hold it, and the cluster's members come through a members
/// feed (`Feeds.nodes`, read by `adapters::from_cluster`), one advertising a host name holding the
/// marker. A standalone node's own record, `source_instance` prefix, `collector` and producer are
/// `dsc_918_a_standalone_node_is_one_label`'s. Then every route of the handlers of
/// `cmdb_api.rs` and `observations_api.rs` (enumerated from their `utoipa::path` annotations and
/// their router registrations, whatever the path, so a route added there without being swept
/// fails here), and every other route under a `cmdb` or `observation` path (from the OpenAPI
/// document; an explicit list holds those with no CMDB data, each with its reason); every manual
/// change, dry run and applied (unlink, link, split, merge), with its answer, audit entry (action,
/// target and detail) and log line; the feed's pages, snapshot and status, a forwarded read, the
/// metrics, the health reasons and the CMDB's log at info and above are serialised and searched for
/// the marker. The CMDB raises no event or alert of its own and the support package has no CMDB
/// part (T31.9b seventh review, by reading). A record is named back in a manual change as the page
/// shows it, and a clear name is not accepted (the answer is the same as for a reference to
/// nothing).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect
)] // one sweep
async fn dsc_918_nothing_named_leaves_at_level_1() {
    // REQ: DSC-918 (T31.9b eighth review) - labels read from one page are sent back later: no
    // test may change the process-wide key between (held across the awaits on this thread).
    let _key = crate::privacy::test_key_lock();
    let log = global_log();
    // REQ: DSC-918 (owner decision 2026-12-01; T31.9b tenth round) - this node is the designated
    // one by its configured name, which holds the marker, so the status's `node` and the 503 hint
    // name it and are swept.
    let h = harness_with(
        &config_toml().replace("[cmdb]\n", "[discovery]\nnode = \"zqmark-node\"\n[cmdb]\n"),
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let mut cfg = h.src.config.load_full();
    assert_eq!(cfg.telemetry.qlog.privacy_level, 1);
    assert_eq!(
        cfg.discovery
            .node
            .as_ref()
            .map(wrendns_config::SafeString::as_str),
        Some("zqmark-node")
    );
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
    // REQ: DSC-918 (T31.9b eighth review) - and every route of the two modules' handlers, whatever
    // its path: one under another path is swept or fails here.
    let handled = handler_routes();
    assert!(handled.len() >= SWEPT.len(), "{handled:?}");
    for r in &handled {
        assert!(
            SWEPT.contains(&r.as_str()),
            "{r}: a route of the CMDB's or the feed's handlers is not swept by this test"
        );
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

    // REQ: DSC-919, DSC-918 (T31.10a merged into T31.9b) - a CMDB hint whose name holds the marker,
    // on the device whose configured owner holds it too, written before the sources are read: its
    // answer, its audit entry and every CMDB and feed way out after it are searched.
    let mut seen: Vec<(String, String)> = Vec::new();
    let (s, t) = call(
        &h,
        &op,
        "PUT",
        &format!("/api/v1/clients/{HINTED}/cmdb-hint"),
        Some(&json!({
            "uid": "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "name": "zqmark-hinted",
            "class": "computer",
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["after"]["nameHidden"], true, "{t}");
    seen.push(("the CMDB hint's answer".to_owned(), t));
    cfg = h.src.config.load_full();
    assert!(
        cfg.client
            .iter()
            .any(|c| c.owner.as_ref().map(wrendns_config::SafeString::as_str)
                == Some("zqmark-owner")),
        "the device's owner holds the marker"
    );

    // The node: the CMDB and the feed on this node, the sources through the adapters.
    let dir = tempfile::tempdir().unwrap();
    let rt = Arc::clone(&h.src.cmdb);
    let own = crate::discovery::runtime::Own {
        node_id: "n1".into(),
        name: "zqmark-node".into(),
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
            nodes: Some(Arc::new(members)),
            ..Feeds::default()
        },
    );
    wait("the CMDB and the feed", || {
        rt.status().running && rt.feed().running()
    })
    .await;
    let at = i64::try_from(now).unwrap();
    let mut batches = vec![
        adapters::from_config(&cfg, &crate::http::node_name(&cfg), at),
        adapters::from_cluster(&members(), at),
    ];
    batches.push(adapters::from_workloads(
        &[WorkloadRow {
            namespace: "zqmark-ns".into(),
            kind: "deployment".into(),
            name: "zqmark-app".into(),
            addresses: vec!["198.51.100.5".into()],
        }],
        at,
    ));
    let mut dhcp_leases = crate::devices::Leases::new();
    let dhcp_ip = std::net::Ipv4Addr::new(192, 0, 2, 144);
    dhcp_leases.insert(
        dhcp_ip,
        crate::devices::Lease {
            mac: "aa:bb:cc:00:00:90".into(),
            ip: dhcp_ip,
            hostname: Some("zqmark-dhcp-host".into()),
            expires: 0,
            router: Some("zqmark-node".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    batches.extend(adapters::from_dhcp_leases(&dhcp_leases, "zqmark-node", at));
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

    let mut keep = |what: &str, text: String| seen.push((what.to_owned(), text));

    // The reads.
    let (s, t) = call(&h, &op, "GET", "/api/v1/cmdb/status", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    // The status names the designated node, by its label.
    let status: Value = serde_json::from_str(&t).unwrap();
    assert!(status["designated"].as_bool().unwrap(), "{t}");
    assert_eq!(
        status["node"].as_str(),
        Some(super::privacy::node_label("zqmark-node", 1).as_str()),
        "{t}"
    );
    // REQ: DSC-918 (owner decision 2026-12-02) - and says it is a label, so the page explains it.
    assert_eq!(status["nodeIsLabel"].as_bool(), Some(true), "{t}");
    keep("status", t);
    // The 503 hint of a node that does not run the CMDB names the same node by the same label.
    let hint = serde_json::to_string(&rt.not_here()).unwrap();
    assert!(
        hint.contains(&super::privacy::node_label("zqmark-node", 1)),
        "{hint}"
    );
    keep("the 503 hint", hint);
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
    // REQ: DSC-918 (T31.9b eighth review) - an applied unlink and link too: the record leaves its
    // device and is put back, named as the page shows it each time.
    let (s, t) = call(
        &h,
        &op,
        "POST",
        &format!("/api/v1/cmdb/cis/{id1}/unlink"),
        Some(&json!({"record": shown})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "unlink: {t}");
    keep("unlink", t);
    let (s, t) = call(
        &h,
        &op,
        "POST",
        &format!("/api/v1/cmdb/cis/{id1}/link"),
        Some(&json!({"record": shown})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "link: {t}");
    keep("link", t);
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
    // REQ: DSC-918, DSC-004 (T38.11) - live health route holds no clear marker name at level 1.
    h.src.discovery.health().record_source_poll(
        &SourceId::named("snmp", "zqmark-home"),
        &[crate::discovery::health_store::HealthDeviceSample {
            device_id: "device".to_owned(),
            cpu_pct: Some(10.0),
            mem_pct: Some(20.0),
            temp_c: Some(40.0),
            ..crate::discovery::health_store::HealthDeviceSample::default()
        }],
        &[crate::discovery::health_store::HealthPortSample {
            device_id: "device".to_owned(),
            port_id: "if1".to_owned(),
            oper: Some("up"),
            speed_mbps: Some(1_000),
            full_duplex: Some(true),
            ..crate::discovery::health_store::HealthPortSample::default()
        }],
        1_700_000_000,
    );
    let (s, t) = call(&h, &companion, "GET", "/api/v1/observations/live", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    keep("live health", t);
    // REQ: DSC-918 (T31.9c, ADR-1118 point 10) - the CMDB export, every page of it, with the scope
    // `ops:cmdb_export`: at level 1 no name the store holds reaches a page.
    let exporter = bearer_for(&h, h.admin_id, "admin", Some("ops:cmdb_export"));
    let mut after = String::new();
    for _ in 0..200 {
        let (s, t) = call(
            &h,
            &exporter,
            "GET",
            &format!("/api/v1/cmdb/export?limit=500{after}"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let end: Value = serde_json::from_str(t.trim_end().lines().last().unwrap()).unwrap();
        keep("export page", t);
        match end["next"].as_str() {
            Some(n) => after = format!("&after={n}"),
            None => break,
        }
    }
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    let req = json!({"after": null, "limit": 500, "max_bytes": 1 << 20, "by": "zqmark-companion-peer", "min_level": 1});
    for read in [
        json!({"read": "observations", "req": req}),
        json!({"read": "observations_snapshot", "req": req}),
        json!({"read": "observations_live", "req": req}),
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

/// REQ: DSC-918 (T31.9b seventh and ninth reviews) - a source whose records the feed refuses is
/// said once in the log at level 0, not only counted, with the observation crate's error (its field
/// and text): a configured name an observation's `source_instance` may not hold gets the rename
/// advice; a record key the crate refuses (a trailing space) names `source_record_id` and gets no
/// rename advice, since renaming the source would not help.
#[test]
fn dsc_918_a_source_the_feed_refuses_is_said_once() {
    let batch = |name: &str, key: &str| {
        let origin = SourceId::named("unifi", name).with_feed("devices");
        let mut r = Record::new(&origin.key(), key, RecKind::Device, 1_800_000_000);
        r.text("mac", "aa:bb:cc:00:00:01");
        SourceBatch::new(origin, vec![r], true, 1_800_000_000)
    };
    let nowhere = |_: std::net::IpAddr| -> Option<String> { None };
    let ctx = Ctx {
        level: 0,
        locate: &nowhere,
        key_gen: 0,
    };
    for (b, field, rename) in [
        (
            batch("home\u{200b}x", "aa:bb:cc:00:00:01"),
            "source_instance",
            true,
        ),
        (batch("ok", "port-1 "), "source_record_id", false),
    ] {
        let feed = Arc::new(Feed::default());
        feed.start("node-a", 2, 0);
        let mut p = Producer::new(Arc::clone(&feed), "cluster-1", "node-a");
        let out = Captured::default();
        let w = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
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
            "{field}: {log}"
        );
        assert!(log.contains(&format!("field=\"{field}\"")), "{log}");
        assert!(log.contains("error="), "{log}");
        assert_eq!(log.contains("rename the source"), rename, "{field}: {log}");
    }
}

/// A node with the CMDB at privacy `level`, the routers' and the SNMP agent's batches in, an
/// operator's bearer, the data directory (kept while the node runs) and every CI's detail.
#[allow(clippy::many_single_char_names)] // a status, a text and the node, as in the sweep
async fn manual_node(level: u8) -> (Harness, String, tempfile::TempDir, Vec<Value>) {
    let h = harness_with(
        &config_toml().replace("privacy_level = 1", &format!("privacy_level = {level}")),
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let cfg = h.src.config.load_full();
    let op = bearer_for(&h, h.admin_id, "admin", None);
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
    rt.reconcile(g, &cfg, dir.path(), &own, Feeds::default());
    wait("the CMDB", || rt.status().running).await;
    let at = i64::try_from(crate::pipeline::unix_now()).unwrap();
    let batches = source_batches(at);
    let expected = batches.iter().map(|b| b.records.len()).sum::<usize>();
    for b in batches {
        rt.sink().push(b);
    }
    let db = rt.db().unwrap();
    wait("the records", || {
        #[allow(clippy::redundant_closure_for_method_calls)]
        // a method path is not general enough here
        db.read(|o| o.record_counts())
            .is_ok_and(|(n, _)| usize::try_from(n).unwrap_or(0) >= expected)
    })
    .await;
    let (s, t) = call(&h, &op, "GET", "/api/v1/cmdb/cis?limit=500", None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    let mut details = Vec::new();
    for c in v["items"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let (s, t) = call(&h, &op, "GET", &format!("/api/v1/cmdb/cis/{id}"), None).await;
        assert_eq!(s, StatusCode::OK, "{t}");
        details.push(serde_json::from_str::<Value>(&t).unwrap());
    }
    (h, op, dir, details)
}

/// The devices with two interfaces, each with its first interface record as the page shows it.
fn devices_with_records(details: &[Value]) -> Vec<(String, Value)> {
    details
        .iter()
        .filter(|d| d["interfaces"].as_array().is_some_and(|i| i.len() >= 2))
        .map(|d| {
            let r = d["records"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["interface"].is_string())
                .unwrap();
            (
                d["ci"]["id"].as_str().unwrap().to_owned(),
                json!({"source": r["source"], "key": r["key"]}),
            )
        })
        .collect()
}

/// REQ: DSC-903, DSC-918 (T31.9b eighth review) - a split of one device that names a record of
/// another is refused (409): at level 1 the answer names no record (its stored source holds the
/// router's name), at level 0 it names the record by its source and key, as before the seventh
/// review.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::many_single_char_names)] // a status, a text and the device ids, as in the sweep
async fn dsc_918_a_split_refusal_names_the_record_only_at_level_0() {
    let _key = crate::privacy::test_key_lock();
    for level in [1u8, 0] {
        let (h, op, _dir, details) = manual_node(level).await;
        let devices = devices_with_records(&details);
        assert!(devices.len() >= 2, "{level}: {}", devices.len());
        let (a, _) = &devices[0];
        let (_, other) = &devices[1];
        let (s, t) = call(
            &h,
            &op,
            "POST",
            &format!("/api/v1/cmdb/cis/{a}/split?dryRun=true"),
            Some(&json!({ "records": [other] })),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "level {level}: {t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        let detail = v["detail"].as_str().unwrap();
        if level == 1 {
            assert!(found(&t).is_none(), "{t}");
            assert_eq!(detail, "a chosen record is not on this device");
        } else {
            assert_eq!(
                detail,
                format!(
                    "the record `{}` from `{}` is not on this device",
                    other["key"].as_str().unwrap(),
                    other["source"].as_str().unwrap()
                )
            );
        }
        h.src.cmdb.stop();
    }
}

/// REQ: DSC-903, DSC-918 (T31.9b eighth review; ADR-1118 note (m)) - a manual change at level 1
/// after the node took a new hash key (a member adopting the primary's between the page load and
/// the action) is told to reload (409 `labels_changed`) when it sends the labels the page was
/// shown with; the node's own labels find the record; without labels the change gets the 404 of
/// a reference to nothing, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dsc_918_a_change_after_a_new_hash_key_asks_for_a_reload() {
    let _key = crate::privacy::test_key_lock();
    let (h, op, _dir, details) = manual_node(1).await;
    let (id, rec) = devices_with_records(&details).swap_remove(0);
    let labels = details[0]["labels"].as_str().unwrap().to_owned();
    assert!(labels.starts_with("1."), "{labels}");
    let path = format!("/api/v1/cmdb/cis/{id}/unlink?dryRun=true");
    let with = json!({"record": rec, "labels": labels});
    let (s, t) = call(&h, &op, "POST", &path, Some(&with)).await;
    assert_eq!(s, StatusCode::OK, "the node's labels: {t}");
    let keys = tempfile::tempdir().unwrap();
    let before = crate::privacy::current_hex(keys.path()).unwrap();
    crate::privacy::adopt(keys.path(), &"cd".repeat(32));
    let (s, t) = call(&h, &op, "POST", &path, Some(&with)).await;
    let (s0, t0) = call(&h, &op, "POST", &path, Some(&json!({ "record": rec }))).await;
    crate::privacy::adopt(keys.path(), &before);
    assert_eq!(s, StatusCode::CONFLICT, "{t}");
    let v: Value = serde_json::from_str(&t).unwrap();
    assert_eq!(v["code"], "labels_changed", "{t}");
    assert_eq!(s0, StatusCode::NOT_FOUND, "without labels: {t0}");
    h.src.cmdb.stop();
}

/// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review; ADR-1118 note (m)) - a standalone
/// node's configured name is one label at level 1 wherever it shows: its own record's key
/// (`node:<name>`), its listeners' keys (`service:<name>|...`) and `node` attribute, and in the feed
/// the `source_instance` prefix, the `collector` and the producer the reads name. The label is the
/// same in every place, so a listener still joins its node record. At level 0 the name is shown as
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // the reads at two levels, as in the sweep
async fn dsc_918_a_standalone_node_is_one_label() {
    const NAME: &str = "zqmark-pi";
    // Labels computed here are compared with output made later.
    let _key = crate::privacy::test_key_lock();
    for level in [1u8, 0] {
        let h = harness_with(
            &format!(
                "[node]\nname = \"{NAME}\"\n[cmdb]\nenabled = true\n[cmdb_feed]\nenabled = true\n\
                 [telemetry.qlog]\nprivacy_level = {level}\n"
            ),
            None,
            vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
            wrendns_api::auth::Settings::default(),
        );
        let cfg = h.src.config.load_full();
        // A standalone node is its own ID (`discovery::runtime::own_of`).
        let own = crate::discovery::runtime::own_of(None, &cfg);
        assert_eq!(own.node_id, NAME);
        let op = bearer_for(&h, h.admin_id, "admin", None);
        let companion = bearer_for(&h, h.admin_id, "admin", Some("cmdb:observe"));
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::clone(&h.src.cmdb);
        let g = rt.next_generation();
        rt.reconcile(g, &cfg, dir.path(), &own, Feeds::default());
        let label = super::privacy::node_label(NAME, level);
        if level == 1 {
            assert!(found(&label).is_none(), "{label}");
        } else {
            assert_eq!(label, NAME);
        }

        // The feed's snapshot, once the node's and its listeners' records are in it.
        let mut items: Vec<Value> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..400 {
            let (s, t) = call(
                &h,
                &companion,
                "GET",
                "/api/v1/observations/snapshot?limit=500",
                None,
            )
            .await;
            if s == StatusCode::OK {
                let v: Value = serde_json::from_str(&t).unwrap();
                items = v["items"].as_array().cloned().unwrap_or_default();
                if items.iter().any(|o| o["ci_category"] == "node")
                    && items.iter().any(|o| o["ci_category"] == "service")
                {
                    seen.push(t);
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let node = items
            .iter()
            .find(|o| o["ci_category"] == "node")
            .expect("the node's record");
        assert_eq!(node["source_record_id"], format!("node:{label}"), "{node}");
        let services: Vec<&Value> = items
            .iter()
            .filter(|o| o["ci_category"] == "service")
            .collect();
        assert_ne!(services.len(), 0, "the listeners' records");
        for s in &services {
            assert_eq!(s["attrs"]["node"], label.as_str(), "{s}");
            assert!(
                s["source_record_id"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("service:{label}|")),
                "{s}"
            );
        }
        for o in &items {
            assert_eq!(o["collector"], label.as_str(), "{o}");
            assert!(
                o["source_instance"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("{label}/")),
                "{o}"
            );
        }
        let (_, t) = call(&h, &companion, "GET", "/api/v1/observations/status", None).await;
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["producer"], label.as_str(), "{t}");
        seen.push(t);
        let cursor = serde_json::from_str::<Value>(&seen[0]).unwrap()["cursor"]
            .as_str()
            .unwrap()
            .to_owned();
        let epoch = cursor.split('.').next().unwrap();
        let (s, t) = call(
            &h,
            &companion,
            "GET",
            &format!("/api/v1/observations?limit=500&after={epoch}.0"),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["producer"], label.as_str(), "{t}");
        seen.push(t);

        // The CMDB's view: the node CI and the listeners, by the same label. The thread gives each
        // batch to the feed's producer before the engine stores it, so the feed can show the node's
        // record while the CMDB has stored only the configuration's batch: the view is read until
        // both are in, as the feed is above. Every read is kept for the level 1 check below.
        let mut keys = Vec::new();
        for _ in 0..400 {
            let (s, t) = call(&h, &op, "GET", "/api/v1/cmdb/cis?limit=500", None).await;
            assert_eq!(s, StatusCode::OK, "{t}");
            let v: Value = serde_json::from_str(&t).unwrap();
            seen.push(t);
            keys.clear();
            for c in v["items"].as_array().unwrap() {
                let id = c["id"].as_str().unwrap();
                let (s, t) = call(&h, &op, "GET", &format!("/api/v1/cmdb/cis/{id}"), None).await;
                assert_eq!(s, StatusCode::OK, "{t}");
                let d: Value = serde_json::from_str(&t).unwrap();
                for r in d["records"].as_array().cloned().unwrap_or_default() {
                    keys.push(r["key"].as_str().unwrap_or_default().to_owned());
                }
                seen.push(t);
            }
            if keys.contains(&format!("node:{label}"))
                && keys
                    .iter()
                    .any(|k| k.starts_with(&format!("service:{label}|")))
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            keys.contains(&format!("node:{label}")),
            "level {level}: {keys:?}"
        );
        assert!(
            keys.iter()
                .any(|k| k.starts_with(&format!("service:{label}|"))),
            "level {level}: {keys:?}"
        );
        rt.stop();
        let all = seen.concat();
        if level == 1 {
            assert!(found(&all).is_none(), "{}", found(&all).unwrap_or_default());
        } else {
            // Level 0 is unchanged: the keys, the prefix and the collector above hold the name.
            assert!(all.contains(&format!("\"collector\":\"{NAME}\"")), "{all}");
        }
    }
}

/// REQ: DSC-918 (T31.9c, ADR-1118 point 10) - the export's refusals through the route: with the
/// CMDB off on the node it is 503, at privacy level 2 and above 422 (`privacy_level`), and at
/// level 1 and 0 the same node answers 200 with the format's header line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dsc_918_the_export_is_503_without_the_cmdb_and_422_at_privacy_level_2() {
    let _key = crate::privacy::test_key_lock();
    // The CMDB is off (the default): 503 with the hint, for an administrator.
    let off = harness_with(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let (s, _, v) = off.call("GET", "/api/v1/cmdb/export", None).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    for level in [3u8, 2, 1, 0] {
        let h = harness_with(
            // The configuration refuses the CMDB at level 2 and 3: those nodes have it off.
            &format!(
                "[node]\nname = \"export-node\"\n{}[telemetry.qlog]\nprivacy_level = {level}\n",
                if level < 2 {
                    "[cmdb]\nenabled = true\n"
                } else {
                    ""
                }
            ),
            None,
            vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
            wrendns_api::auth::Settings::default(),
        );
        let cfg = h.src.config.load_full();
        let own = crate::discovery::runtime::own_of(None, &cfg);
        let dir = tempfile::tempdir().unwrap();
        let rt = Arc::clone(&h.src.cmdb);
        let g = rt.next_generation();
        rt.reconcile(g, &cfg, dir.path(), &own, Feeds::default());
        if level < 2 {
            wait("the CMDB", || rt.status().running).await;
        }
        let (s, _, v) = h.call("GET", "/api/v1/cmdb/export", None).await;
        if level >= 2 {
            assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "level {level}: {v}");
            assert_eq!(v["code"], "privacy_level", "level {level}: {v}");
        } else {
            assert_eq!(s, StatusCode::OK, "level {level}: {v}");
            assert!(v.to_string().contains("wrendns.cmdb-export/1"), "{v}");
        }
        rt.stop();
    }
}
