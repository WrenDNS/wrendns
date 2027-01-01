// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, API-902, CLU-010, DNS-010 (T31.20; ADR-1121) — end-to-end node tests for
//! companion pages registration, managed DNS reservation & edit refusal (`409 managed_by_companion`),
//! P3 record adoption and `keep_record` deletion, upgrade gate holding, and `wrendns_companion_up`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::auth::Auth;
use wrendns_api::companions_api::CompanionPatch;
use wrendns_api::guarded::{GuardedApplyRequest, GuardedCaller, GuardedPreviewRequest};
use wrendns_api::problem::Code;
use wrendns_api::{Backend, ManagedKind, ManagedWrite};
use wrendns_config::{CompanionConfig, Config};

use crate::api_backend::ApiBackend;
use crate::device_dns::{self, Inputs};
use crate::devices::{Lease, Leases};
use crate::guarded::Engine;
use crate::guarded::prod::ProdHost;

pub(crate) fn sample_companion_json(id: &str, host: &str, ip: &str) -> serde_json::Value {
    json!({
        "id": id,
        "upstream": format!("https://{host}"),
        "address": [ip],
        "record": "managed",
        "tls_pin": ["webpki"],
        "label": "XDR Console",
        "icon": "cmdb",
        "section": "Companions",
        "pages": [
            { "id": "home", "label": "Overview", "path": "/" }
        ],
        "min_role": "viewer",
        "claims": ["name"],
        "scopes": ["companion:self"],
        "enabled": true
    })
}

pub(crate) fn admin_caller() -> GuardedCaller {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    GuardedCaller {
        actor: wrendns_api::auth::Actor::system("admin"),
        username: "admin".to_owned(),
        session: Some("sess-1".to_owned()),
        signed_in_at: Some(now),
        arrived_on: None,
        remote: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_under_pending: None,
        peer: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        tls: true,
    }
}

/// REQ: API-906, DNS-010 (T31.20, §7.3) — a managed companion reserves its DNS hostname against
/// device names, surfaces as `managedBy` on `list_local_names`, and refuses `PUT`/`DELETE` via
/// `/api/v1/records/{name}` with `409 managed_by_companion`.
#[tokio::test]
async fn api_906_managed_companion_dns_reserves_device_name_and_blocks_record_edits() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let comp: CompanionConfig =
        serde_json::from_value(sample_companion_json("xdr", "xdr.home.arpa", "192.0.2.20"))
            .unwrap();
    let mut cfg = Config::default();
    cfg.local.device_domain = Some(wrendns_config::SafeString::new("home.arpa").unwrap());
    cfg.companion.push(comp);
    src.config.store(Arc::new(cfg.clone()));

    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(state, wrendns_api::auth::Settings::default()));
    let _ = src.auth.set(auth);
    let src = Arc::new(src);
    let backend = ApiBackend {
        src: Arc::clone(&src),
    };

    // Device named "xdr" must lose the collision to the companion's reserved managed name.
    let settings = device_dns::Settings::from_config(&cfg).expect("device_dns on");
    // REQ: API-919 - `companion` is always reserved.
    assert_eq!(
        settings.reserved,
        ["companion.home.arpa".to_owned(), "xdr.home.arpa".to_owned()]
    );
    let mut leases: Leases = HashMap::new();
    let dev_ip = Ipv4Addr::new(192, 168, 1, 55);
    leases.insert(
        dev_ip,
        Lease {
            mac: "aa:bb:cc:dd:ee:ff".into(),
            ip: dev_ip,
            hostname: Some("xdr".into()),
            expires: 0,
            router: Some("gw".into()),
            offline: false,
            ipv6: Vec::new(),
        },
    );
    let empty = Leases::new();
    let clients = wrendns_policy::ClientTable::from_config(&cfg);
    let inputs = Inputs {
        clients: &clients,
        routers: [&leases, &empty],
        dhcp: [&empty, &empty],
        mdns: [&empty, &empty],
    };
    let composed = device_dns::compose_with_reserved(
        &inputs,
        "home.arpa",
        None,
        &settings.reserved,
        &settings.granted,
    );
    assert!(
        composed.named.is_empty(),
        "device must not claim companion managed hostname: {:?}",
        composed.named
    );
    assert_eq!(composed.collisions.len(), 1);
    assert_eq!(composed.collisions[0].name, "xdr.home.arpa");
    assert_eq!(composed.collisions[0].kept, None);

    // Local names view surfaces the managed record with managed_by = Some("XDR Console").
    let listed = backend.list_local_names();
    let xdr = listed
        .iter()
        .find(|n| n.name == "xdr.home.arpa")
        .expect("managed companion record surfaced");
    assert_eq!(xdr.source, "companion");
    assert_eq!(xdr.managed_by.as_deref(), Some("XDR Console"));

    // PUT /api/v1/records/xdr.home.arpa must refuse with 409 managed_by_companion.
    let err = backend
        .write_managed(ManagedWrite {
            session: false,
            kind: ManagedKind::Record,
            name: "xdr.home.arpa".into(),
            body: Some(json!({ "records": [{ "type": "A", "value": "192.0.2.99" }] })),
            dry_run: false,
            expect: None,
            by: "admin".into(),
            simulate: None,
            role: Some(wrendns_api::auth::Role::Admin),
            role_name: None,
            agent: None,
            origin: None,
            node_view: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::ManagedByCompanion);
}

/// REQ: API-906, API-902 (T31.20, §7.14.12 P3, §8.2) — full guarded `companions` preview/apply,
/// P3 record adoption, non-weakening `PATCH`, weakening refusal, `DELETE ?keep_record=true`,
/// and licensed `product` refusal until T31.21 entitlements exist.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_guarded_companions_preview_apply_patch_delete_and_p3_adopt() {
    let dir = tempfile::tempdir().unwrap();
    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(8);
    let mut src = crate::http::tests::sources_in(dir.path());
    src.reload = reload_tx;
    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(
        Arc::clone(&state),
        wrendns_api::auth::Settings::default(),
    ));
    let _ = src.auth.set(Arc::clone(&auth));
    let src = Arc::new(src);

    // Background reload responder that re-merges state.db into src.config just like server::reload.
    let src_reloader = Arc::clone(&src);
    let state_reloader = Arc::clone(&state);
    let reload_task = tokio::spawn(async move {
        while let Some(reply) = reload_rx.recv().await {
            let file = src_reloader.file_config.load_full();
            let entries = crate::managed::entries(&state_reloader);
            if let Ok(merged) = crate::managed::merge_on(&file, &file, &entries) {
                src_reloader.config.store(Arc::new(merged));
                let _ = reply.send(true);
            } else {
                let _ = reply.send(false);
            }
        }
    });

    // Seed an existing ordinary API record `xdr.home.example.net -> 192.0.2.20` to test P3 adopt.
    state
        .put_managed(
            crate::managed::RECORD,
            "xdr.home.example.net",
            &serde_json::to_string(&vec![crate::managed::RecordValue {
                rtype: "A".into(),
                value: "192.0.2.20".into(),
                ttl: Some(300),
                node_only: false,
            }])
            .unwrap(),
            None,
            None,
            1,
            "admin",
        )
        .unwrap();
    let merged0 = crate::managed::merge_on(
        &src.file_config.load(),
        &src.file_config.load(),
        &crate::managed::entries(&state),
    )
    .unwrap();
    src.config.store(Arc::new(merged0));

    let host = ProdHost::new(Arc::clone(&src), axum::Router::new(), &auth);
    let engine = Engine::new(
        "node-a".into(),
        Arc::clone(&state),
        host,
        crate::guarded::appliers::rows(),
        wrendns_api::guarded::Supervisor {
            kind: "none".into(),
            how: "not declared".into(),
        },
    );
    let caller = admin_caller();

    // Without adoptRecords, registering xdr.home.example.net fails with 409 name_taken.
    let comp_val = json!({
        "companion": [sample_companion_json("xdr", "xdr.home.example.net", "192.0.2.20")]
    });
    let clash = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: comp_val.clone(),
                options: Value::Null,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(clash.code, Code::NameTaken);

    // With P3 adoptRecords, preview succeeds, marks weakening=true, and apply adopts atomically.
    let adopt_opts = json!({ "adoptRecords": ["xdr.home.example.net"] });
    let pv = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: comp_val.clone(),
                options: adopt_opts.clone(),
            },
        )
        .await
        .expect("preview with P3 adopt succeeds");
    assert!(pv.weakening, "adding a companion is weakening");

    let applied = engine
        .apply(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedApplyRequest {
                node: None,
                preview_id: pv.preview_id,
                confirm: pv.phrase,
                reason: Some("register XDR".into()),
                value: comp_val,
                options: adopt_opts,
                acknowledge: Vec::new(),
            },
        )
        .await
        .expect("guarded apply succeeds");
    assert_eq!(applied.status, "applied");

    // Ordinary RECORD row was adopted (removed), and companion is now active in config.
    let entries_after = crate::managed::entries(&state);
    assert!(entries_after.records.is_empty(), "adopted record deleted");
    assert_eq!(entries_after.companions.len(), 1);
    assert_eq!(src.config.load().companion.len(), 1);

    // Non-weakening PATCH renames and disables; weakening PATCH refused with 409.
    let backend = ApiBackend {
        src: Arc::clone(&src),
    };
    let patched = backend
        .companion_patch(
            "xdr".into(),
            CompanionPatch {
                label: Some("Home XDR".into()),
                enabled: Some(false),
                ..CompanionPatch::default()
            },
            None,
            "admin".into(),
        )
        .await
        .expect("non-weakening patch succeeds");
    assert_eq!(patched.label, "Home XDR");
    assert_eq!(patched.enabled, Some(false));

    let weak_err = backend
        .companion_patch(
            "xdr".into(),
            CompanionPatch {
                enabled: Some(true),
                ..CompanionPatch::default()
            },
            None,
            "admin".into(),
        )
        .await
        .unwrap_err();
    assert_eq!(weak_err.code, Code::WeakeningNeedsGuarded);

    // Licensed companion (product set + enabled) is refused until T31.21 entitlements exist.
    let mut licensed = sample_companion_json("wrenhub", "hub.home.example.net", "192.0.2.30");
    licensed
        .as_object_mut()
        .unwrap()
        .insert("product".into(), json!("wrenhub"));
    let lic_err = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: json!({ "companion": [licensed] }),
                options: Value::Null,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(lic_err.code, Code::CompanionNeedsCloudLink);

    // DELETE ?keep_record=true removes companion and preserves ordinary A record (P3).
    backend
        .companion_delete("xdr".into(), true, None, "admin".into())
        .await
        .expect("delete keep_record=true succeeds");
    let entries_end = crate::managed::entries(&state);
    assert_eq!(entries_end.companions.len(), 0);
    assert!(
        entries_end
            .records
            .iter()
            .any(|(n, recs)| n == "xdr.home.example.net"
                && recs.len() == 1
                && recs[0].value == "192.0.2.20"),
        "keep_record=true must preserve ordinary A record: {:?}",
        entries_end.records
    );

    reload_task.abort();
}

/// A node with a state database, a reload that re-merges it, and a guarded engine, for the
/// registry tests that go through the guarded row.
pub(crate) struct Fixture {
    _dir: tempfile::TempDir,
    pub(crate) src: Arc<crate::http::Sources>,
    state: Arc<wrendns_store::state::State>,
    pub(crate) engine: Arc<Engine>,
    pub(crate) reload: tokio::task::JoinHandle<()>,
}

impl Fixture {
    pub(crate) fn new(prepare: impl FnOnce(&mut crate::http::Sources, &mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(8);
        let mut src = crate::http::tests::sources_in(dir.path());
        src.reload = reload_tx;
        let mut file_cfg = (**src.file_config.load()).clone();
        prepare(&mut src, &mut file_cfg);
        src.file_config.store(Arc::new(file_cfg.clone()));
        src.config.store(Arc::new(file_cfg));
        let state =
            Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(
            Arc::clone(&state),
            wrendns_api::auth::Settings::default(),
        ));
        let _ = src.auth.set(Arc::clone(&auth));
        let src = Arc::new(src);
        let (s2, st2) = (Arc::clone(&src), Arc::clone(&state));
        let reload = tokio::spawn(async move {
            while let Some(reply) = reload_rx.recv().await {
                let file = s2.file_config.load_full();
                let entries = crate::managed::entries(&st2);
                if let Ok(merged) = crate::managed::merge_on(&file, &file, &entries) {
                    s2.config.store(Arc::new(merged));
                    let _ = reply.send(true);
                } else {
                    let _ = reply.send(false);
                }
            }
        });
        let host = ProdHost::new(Arc::clone(&src), axum::Router::new(), &auth);
        let engine = Engine::new(
            "node-a".into(),
            Arc::clone(&state),
            host,
            crate::guarded::appliers::rows(),
            wrendns_api::guarded::Supervisor {
                kind: "none".into(),
                how: "not declared".into(),
            },
        );
        Self {
            _dir: dir,
            src,
            state,
            engine,
            reload,
        }
    }

    /// Previews `companions` with `list` and applies it when the preview is accepted.
    pub(crate) async fn put(
        &self,
        caller: &GuardedCaller,
        list: Vec<Value>,
    ) -> Result<wrendns_api::guarded::GuardedPreview, wrendns_api::problem::Problem> {
        let value = json!({ "companion": list });
        let pv = self
            .engine
            .preview(
                caller,
                wrendns_config::guarded::COMPANIONS,
                GuardedPreviewRequest {
                    node: None,
                    value: value.clone(),
                    options: Value::Null,
                },
            )
            .await?;
        self.engine
            .apply(
                caller,
                wrendns_config::guarded::COMPANIONS,
                GuardedApplyRequest {
                    node: None,
                    preview_id: pv.preview_id.clone(),
                    confirm: pv.phrase.clone(),
                    reason: Some("test".into()),
                    value,
                    options: Value::Null,
                    acknowledge: Vec::new(),
                },
            )
            .await?;
        Ok(pv)
    }

    fn local_data(&self) -> wrendns_policy::local::LocalData {
        wrendns_policy::local::LocalData::from_config(&self.src.config.load()).0
    }
}

/// REQ: API-906, DNS-010 (T31.20 AC 4; §7.3) — the managed record: made by the same write that
/// registers the companion, refused (naming the holder) when the name is taken, never editable
/// through the records API, moved with the address, kept while disabled, removed with the
/// companion unless the admin keeps it, and carried by the replicated entry to every member.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_managed_record() {
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        hosts.path(),
        "192.0.2.77 printer.home.example.net # hosts-file name\n",
    )
    .unwrap();
    let hosts_path = hosts.path().to_string_lossy().into_owned();
    let fx = Fixture::new(|_, cfg| {
        cfg.local.hosts_files = vec![wrendns_config::SafeString::new(&hosts_path).unwrap()];
    });
    let caller = admin_caller();
    let xdr = sample_companion_json("xdr", "xdr.home.example.net", "192.0.2.20");

    // A clash is refused, and the refusal names the holder: a configured record, a hosts-file
    // name, another companion.
    fx.state
        .put_managed(
            crate::managed::RECORD,
            "nas.home.example.net",
            &serde_json::to_string(&vec![crate::managed::RecordValue {
                rtype: "A".into(),
                value: "192.0.2.50".into(),
                ttl: Some(300),
                node_only: false,
            }])
            .unwrap(),
            None,
            None,
            1,
            "admin",
        )
        .unwrap();
    let entries = crate::managed::entries(&fx.state);
    let merged = crate::managed::merge_on(
        &fx.src.file_config.load(),
        &fx.src.file_config.load(),
        &entries,
    )
    .unwrap();
    fx.src.config.store(Arc::new(merged));
    let clash = fx
        .put(
            &caller,
            vec![sample_companion_json(
                "nas",
                "nas.home.example.net",
                "192.0.2.21",
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(clash.code, Code::NameTaken);
    assert!(clash.detail.contains("record"), "{}", clash.detail);
    let clash = fx
        .put(
            &caller,
            vec![sample_companion_json(
                "prn",
                "printer.home.example.net",
                "192.0.2.22",
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(clash.code, Code::NameTaken);
    assert!(clash.detail.contains("hosts"), "{}", clash.detail);
    assert!(
        fx.src.config.load().companion.is_empty(),
        "a refused write changes nothing"
    );

    // Registering writes the entry and the record together: the name answers at once, with a PTR.
    fx.put(&caller, vec![xdr.clone()])
        .await
        .expect("registered");
    let a = |d: &wrendns_policy::local::LocalData, name: &str| {
        let mut qb = [0u8; 512];
        let n = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        let len =
            wrendns_proto::build_query(&mut qb, 1, &n, wrendns_proto::rtype::A, 1, true, None)
                .unwrap();
        let q = wrendns_proto::parse_query(&qb[..len]).unwrap();
        let mut out = [0u8; 1500];
        d.answer(&q, &mut out, None).map(|l| out[l - 4..l].to_vec())
    };
    assert_eq!(
        a(&fx.local_data(), "xdr.home.example.net"),
        Some(vec![192, 0, 2, 20])
    );

    // Never editable or removable through the records API (nor from the Names page).
    let backend = ApiBackend {
        src: Arc::clone(&fx.src),
    };
    for body in [
        Some(json!({ "records": [{ "type": "A", "value": "192.0.2.99" }] })),
        None,
    ] {
        let err = backend
            .write_managed(ManagedWrite {
                session: false,
                kind: ManagedKind::Record,
                name: "xdr.home.example.net".into(),
                body,
                dry_run: false,
                expect: None,
                by: "admin".into(),
                simulate: None,
                role: Some(wrendns_api::auth::Role::Admin),
                role_name: None,
                agent: None,
                origin: None,
                node_view: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::ManagedByCompanion);
    }
    let listed = backend.list_local_names();
    let row = listed
        .iter()
        .find(|n| n.name == "xdr.home.example.net")
        .unwrap();
    assert_eq!(row.managed_by.as_deref(), Some("XDR Console"));

    // The address moves with the entry, in the same write.
    let mut moved = xdr.clone();
    moved["address"] = json!(["192.0.2.23"]);
    let pv = fx.put(&caller, vec![moved.clone()]).await.expect("moved");
    assert!(pv.weakening, "a new address is a weakening");
    assert_eq!(
        a(&fx.local_data(), "xdr.home.example.net"),
        Some(vec![192, 0, 2, 23])
    );

    // Disabling keeps the record.
    let patched = backend
        .companion_patch(
            "xdr".into(),
            CompanionPatch {
                enabled: Some(false),
                ..CompanionPatch::default()
            },
            None,
            "admin".into(),
        )
        .await
        .expect("disabled");
    assert_eq!(patched.enabled, Some(false));
    assert_eq!(
        a(&fx.local_data(), "xdr.home.example.net"),
        Some(vec![192, 0, 2, 23])
    );

    // The replicated entry carries it: a member rebuilt from the shared part answers the name.
    let shared = wrendns_config::shared::shared_part(&fx.src.config.load());
    let member = wrendns_config::shared::with_shared(&Config::default(), &shared).unwrap();
    assert_eq!(member.companion.len(), 1);
    let (d, _) = wrendns_policy::local::LocalData::from_config(&member);
    assert_eq!(a(&d, "xdr.home.example.net"), Some(vec![192, 0, 2, 23]));

    // Removal takes the record with it (the keep-as-ordinary option is tested with P3).
    backend
        .companion_delete("xdr".into(), false, None, "admin".into())
        .await
        .expect("removed");
    assert_eq!(a(&fx.local_data(), "xdr.home.example.net"), None);
    assert!(
        crate::managed::entries(&fx.state)
            .records
            .iter()
            .all(|(n, _)| n != "xdr.home.example.net")
    );
    fx.reload.abort();
}

/// REQ: API-906, API-902 (T31.20 AC 2; ADR-1121 point 3) — each weakening case is marked and
/// needs a sign-in within 10 minutes; removing, disabling, relabelling, moving and editing pages
/// are not and do not.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_weakening_needs_a_recent_sign_in() {
    let fx = Fixture::new(|_, _| {});
    let caller = admin_caller();
    let base = sample_companion_json("xdr", "xdr.home.example.net", "192.0.2.20");
    // Start from an operator-level entry so lowering the role is possible.
    let mut op = base.clone();
    op["min_role"] = json!("operator");
    op["blocked_paths"] = json!(["/api/setup", "/api/auth/"]);
    op["request_headers"] = json!(["x-one"]);
    fx.put(&caller, vec![op.clone()]).await.expect("registered");

    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = op.clone();
        f(&mut v);
        vec![v]
    };
    // Every weakening case of ADR-1121 point 3.
    let weakening: Vec<(&str, Vec<Value>)> = vec![
        (
            "added",
            vec![op.clone(), {
                let mut hub = sample_companion_json("hub", "hub.home.example.net", "192.0.2.24");
                hub["label"] = json!("Hub Console");
                hub
            }],
        ),
        (
            "upstream",
            with(&|v| v["upstream"] = json!("https://xdr2.home.example.net")),
        ),
        ("address", with(&|v| v["address"] = json!(["192.0.2.25"]))),
        (
            "tls_pin",
            with(&|v| v["tls_pin"] = json!([format!("ca_spki:{}", "a".repeat(64))])),
        ),
        (
            "http",
            with(&|v| {
                v["upstream"] = json!("http://xdr.home.example.net");
                v["tls_pin"] = json!([]);
            }),
        ),
        ("allow_relay", with(&|v| v["allow_relay"] = json!(true))),
        ("claims", with(&|v| v["claims"] = json!(["name", "email"]))),
        (
            "scopes",
            with(&|v| v["scopes"] = json!(["companion:self", "dns:queries:read"])),
        ),
        ("min_role", with(&|v| v["min_role"] = json!("viewer"))),
    ];
    let preview = |list: Vec<Value>| {
        let value = json!({ "companion": list });
        fx.engine.preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value,
                options: Value::Null,
            },
        )
    };
    for (what, list) in weakening {
        let pv = preview(list)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(pv.weakening, "{what} must be marked");
        assert!(pv.needs_recent_sign_in, "{what} must need a recent sign-in");
    }
    // Never weakening: remove, disable, relabel, move, edit pages, raise the role.
    let ordinary: Vec<(&str, Vec<Value>)> = vec![
        ("removed", Vec::new()),
        (
            "disabled",
            vec![{
                let mut v = op.clone();
                v["enabled"] = json!(false);
                v
            }],
        ),
        (
            "relabelled",
            vec![{
                let mut v = op.clone();
                v["label"] = json!("Home XDR");
                v
            }],
        ),
        (
            "moved",
            vec![{
                let mut v = op.clone();
                v["section"] = json!("Monitor");
                v
            }],
        ),
        (
            "pages",
            vec![{
                let mut v = op.clone();
                v["pages"] = json!([{ "id": "home", "label": "Overview", "path": "/" }, { "id": "hosts", "label": "Hosts", "path": "/hosts" }]);
                v
            }],
        ),
        (
            "raised",
            vec![{
                let mut v = op.clone();
                v["min_role"] = json!("admin");
                v
            }],
        ),
    ];
    for (what, list) in ordinary {
        let pv = preview(list)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(!pv.weakening, "{what} is not a weakening");
        assert!(!pv.needs_recent_sign_in, "{what} needs no recent sign-in");
    }

    // Enabling a disabled entry again is a weakening; disabling it was not.
    let mut off = op.clone();
    off["enabled"] = json!(false);
    fx.put(&caller, vec![off.clone()]).await.expect("disabled");
    let pv = preview(vec![op.clone()]).await.expect("re-enable");
    assert!(
        pv.weakening && pv.needs_recent_sign_in,
        "re-enabling must be marked"
    );
    fx.put(&caller, vec![op.clone()])
        .await
        .expect("enabled again");

    // A weakening apply with a sign-in older than 10 minutes is refused; ordinary is not.
    let mut stale = admin_caller();
    stale.signed_in_at = stale.signed_in_at.map(|t| t.saturating_sub(601));
    let err = fx
        .put(&stale, with(&|v| v["allow_relay"] = json!(true)))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::ReauthRequired);
    fx.put(
        &stale,
        vec![{
            let mut v = op.clone();
            v["label"] = json!("Home XDR");
            v
        }],
    )
    .await
    .expect("an ordinary change needs no recent sign-in");
    fx.reload.abort();
}

/// REQ: API-906 (T31.20 AC 3; §7.2) — an address class that is refused, a member's address (in
/// either form of an IPv4 address), and an IP-literal upstream under A are refused by the preview
/// alone, before anything is confirmed.
#[tokio::test]
async fn api_906_registration_refuses_member_hosts_and_bad_addresses() {
    let fx = Fixture::new(|_, cfg| {
        cfg.api.listen = "192.0.2.10:8053".parse().unwrap();
    });
    let caller = admin_caller();
    let preview = |entry: Value| {
        fx.engine.preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: json!({ "companion": [entry] }),
                options: Value::Null,
            },
        )
    };
    // A member's own address (the node listens on 192.0.2.10), plain and IPv4-mapped.
    for ip in ["192.0.2.10", "::ffff:192.0.2.10"] {
        let err = preview(sample_companion_json("xdr", "xdr.home.example.net", ip))
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::AddressRefused, "{ip}: {}", err.detail);
    }
    // A free address passes the same preview.
    preview(sample_companion_json(
        "xdr",
        "xdr.home.example.net",
        "192.0.2.11",
    ))
    .await
    .expect("a free address is accepted");
    // Refused classes.
    for ip in [
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",
        "127.0.0.1",
        "fe80::1",
    ] {
        let err = preview(sample_companion_json("xdr", "xdr.home.example.net", ip))
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::InvalidConfig, "{ip}: {}", err.detail);
    }
    // An IP-literal upstream is refused under A.
    let mut lit = sample_companion_json("xdr", "xdr.home.example.net", "192.0.2.20");
    lit["upstream"] = json!("https://192.0.2.20");
    let err = preview(lit).await.unwrap_err();
    assert_eq!(err.code, Code::InvalidConfig);
    assert!(err.detail.contains("IP literal"), "{}", err.detail);
    fx.reload.abort();
}

/// REQ: API-906 (T31.20 AC 3; §7.2) — a name that resolves to a member's address is refused at the
/// write, for a new or moved entry whether or not an address is typed (an own-record name here),
/// by the node's own data first and then by the resolver, which sees the node's own listener
/// address too. A name that does not resolve is accepted, and an entry that did not move is not
/// looked up again.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_name_resolving_to_a_member_is_refused() {
    use crate::node_resolver::TEST_NAMES;
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        hosts.path(),
        "192.0.2.10 viahosts.home.example.net\n0.0.0.0 blocked.home.example.net\nnot-an-ip stale.home.example.net\n",
    )
    .unwrap();
    let hosts_path = hosts.path().to_string_lossy().into_owned();
    let fx = Fixture::new(|_, cfg| {
        cfg.api.listen = "192.0.2.10:8053".parse().unwrap();
        cfg.local.hosts_files = vec![wrendns_config::SafeString::new(&hosts_path).unwrap()];
    });
    let caller = admin_caller();
    let own = |id: &str, host: &str, label: &str| {
        let mut v = sample_companion_json(id, host, "192.0.2.20");
        v["record"] = json!("own");
        v["address"] = json!([]);
        v["label"] = json!(label);
        v
    };
    let answer = |host: &str, ips: Option<&[&str]>| {
        TEST_NAMES.lock().unwrap().push((
            host.to_owned(),
            ips.map(|l| l.iter().map(|i| i.parse().unwrap()).collect()),
        ));
    };

    // The resolver gives a member's address, even though the fetch resolver would strip it.
    answer("resolves.home.example.net", Some(&["192.0.2.10"]));
    let err = fx
        .put(
            &caller,
            vec![own("one", "resolves.home.example.net", "One")],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::AddressRefused, "{}", err.detail);
    assert_eq!(fx.src.config.load().companion.len(), 0);
    // So does a refused class, and an IPv4-mapped member.
    answer("meta.home.example.net", Some(&["169.254.169.254"]));
    let err = fx
        .put(&caller, vec![own("two", "meta.home.example.net", "Two")])
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::AddressRefused);
    answer("mapped.home.example.net", Some(&["::ffff:192.0.2.10"]));
    let err = fx
        .put(&caller, vec![own("six", "mapped.home.example.net", "Six")])
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::AddressRefused);
    // The node's own data answers the name with a member's address: a hosts-file line.
    let err = fx
        .put(
            &caller,
            vec![own("three", "viahosts.home.example.net", "Three")],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::AddressRefused, "{}", err.detail);
    assert!(
        err.detail.contains("answered by this node"),
        "{}",
        err.detail
    );

    // A typed address does not exempt the name: the name itself still points at a member.
    answer("typed.home.example.net", Some(&["192.0.2.10"]));
    let mut typed = own("typed", "typed.home.example.net", "Typed");
    typed["address"] = json!(["192.0.2.20"]);
    let err = fx.put(&caller, vec![typed]).await.unwrap_err();
    assert_eq!(err.code, Code::AddressRefused, "{}", err.detail);

    // A name that does not resolve yet is accepted.
    fx.put(&caller, vec![own("four", "later.home.example.net", "Four")])
        .await
        .expect("an unresolved name is accepted");

    // An entry that did not move is not looked up again: the name now points at a member, and a
    // change to its label still goes through (and the other writes are not blocked by it).
    answer("later.home.example.net", Some(&["192.0.2.10"]));
    let mut four = own("four", "later.home.example.net", "Four Renamed");
    four["min_role"] = json!("viewer");
    fx.put(&caller, vec![four.clone()])
        .await
        .expect("not moved, no lookup");
    // A hosts line that skips (0.0.0.0, loopback, a first word that is no address) holds no name.
    for host in ["blocked.home.example.net", "stale.home.example.net"] {
        let mut m = sample_companion_json("five", host, "192.0.2.21");
        m["label"] = json!("Five");
        fx.put(&caller, vec![four.clone(), m])
            .await
            .unwrap_or_else(|e| panic!("{host}: {e:?}"));
        fx.put(&caller, vec![four.clone()]).await.expect("removed");
    }
    // But a name another file line really holds is a clash that names the hosts file.
    let mut m = sample_companion_json("five", "viahosts.home.example.net", "192.0.2.21");
    m["label"] = json!("Five");
    let err = fx.put(&caller, vec![four.clone(), m]).await.unwrap_err();
    assert_eq!(err.code, Code::NameTaken, "{}", err.detail);
    assert!(err.detail.contains("hosts"), "{}", err.detail);
    fx.reload.abort();
}

/// REQ: API-906, CLU-004 (T31.20) — PATCH and DELETE are applied to the list in force under the
/// write lock, so a removal made after the request was read is never undone by it.
#[tokio::test]
async fn api_906_edit_never_undoes_a_concurrent_removal() {
    let fx = Fixture::new(|_, _| {});
    let caller = admin_caller();
    let a = sample_companion_json("alpha", "alpha.home.example.net", "192.0.2.21");
    let mut b = sample_companion_json("bravo", "bravo.home.example.net", "192.0.2.22");
    b["label"] = json!("Bravo Console");
    fx.put(&caller, vec![a.clone(), b.clone()])
        .await
        .expect("two");

    let backend = ApiBackend {
        src: Arc::clone(&fx.src),
    };
    // Hold the lock; the patch waits for it. Meanwhile bravo is removed (as a guarded write would).
    let guard = fx.src.config_writes.lock().await;
    let patch = tokio::spawn({
        let backend = ApiBackend {
            src: Arc::clone(&fx.src),
        };
        async move {
            backend
                .companion_patch(
                    "alpha".into(),
                    CompanionPatch {
                        label: Some("Alpha Renamed".into()),
                        ..CompanionPatch::default()
                    },
                    None,
                    "admin".into(),
                )
                .await
        }
    });
    tokio::task::yield_now().await;
    fx.state
        .delete_managed(crate::managed::COMPANION, "bravo", None)
        .unwrap();
    let file = fx.src.file_config.load_full();
    let merged =
        crate::managed::merge_on(&file, &file, &crate::managed::entries(&fx.state)).unwrap();
    fx.src.config.store(Arc::new(merged));
    drop(guard);
    let patched = patch.await.unwrap().expect("patched");
    assert_eq!(patched.label, "Alpha Renamed");
    let ids: Vec<String> = crate::managed::entries(&fx.state)
        .companions
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, vec!["alpha".to_owned()], "bravo stays removed");

    // A clear of the certificate warning is a clear (null), not "unchanged".
    backend
        .companion_patch(
            "alpha".into(),
            CompanionPatch {
                cert_warn_days: Some(Some(9)),
                ..CompanionPatch::default()
            },
            None,
            "admin".into(),
        )
        .await
        .expect("set");
    let wire: CompanionPatch = serde_json::from_value(
        serde_json::to_value(CompanionPatch {
            cert_warn_days: Some(None),
            ..CompanionPatch::default()
        })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wire.cert_warn_days, Some(None), "null survives the wire");
    let none: CompanionPatch =
        serde_json::from_value(serde_json::to_value(CompanionPatch::default()).unwrap()).unwrap();
    assert_eq!(none.cert_warn_days, None, "absent stays absent");
    fx.reload.abort();
}

/// REQ: API-906, CLU-004 (T31.20) — an `op` that reaches the primary over the forward goes through
/// every check of a local edit: a widening patch and `enabled: true` are refused (even forged
/// into the body), a missing entry keeps its code, and a plain relabel is applied to the
/// primary's own list.
#[tokio::test]
async fn api_906_forwarded_op_is_checked_by_the_primary() {
    let fx = Fixture::new(|_, _| {});
    let caller = admin_caller();
    fx.put(
        &caller,
        vec![sample_companion_json(
            "alpha",
            "alpha.home.example.net",
            "192.0.2.21",
        )],
    )
    .await
    .expect("registered");
    let send = |body: Value| {
        let src = Arc::clone(&fx.src);
        async move {
            let reply = crate::companions::run_cluster_write_for_test(
                &src,
                &serde_json::to_vec(&body).unwrap(),
            )
            .await
            .expect("a reply");
            serde_json::from_slice::<Value>(&reply).unwrap()
        }
    };
    let patch = |id: &str, patch: Value| json!({ "companions": [], "by": "node-b", "op": { "patch": { "id": id, "patch": patch } } });
    for forged in [
        json!({ "enabled": true }),
        json!({ "upstream": "https://evil.home.example.net" }),
        json!({ "address": ["192.0.2.99"] }),
        json!({ "scopes": ["companion:self", "dns:queries:read"] }),
    ] {
        let reply = send(patch("alpha", forged.clone())).await;
        assert_eq!(reply["ok"], false, "{forged}");
        assert_eq!(reply["code"], "WeakeningNeedsGuarded", "{forged}");
    }
    let reply = send(patch("nope", json!({ "label": "X" }))).await;
    assert_eq!(reply["code"], "CompanionNotFound");
    let reply = send(json!({ "companions": [], "by": "node-b", "op": { "remove": { "id": "nope", "keep_record": true } } })).await;
    assert_eq!(reply["code"], "CompanionNotFound");
    // None of that touched the registry; a plain relabel does.
    assert_eq!(
        fx.src.config.load().companion[0].label.as_str(),
        "XDR Console"
    );
    let reply = send(patch("alpha", json!({ "label": "Renamed" }))).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(fx.src.config.load().companion[0].label.as_str(), "Renamed");
    assert_eq!(fx.src.config.load().companion.len(), 1);
    // The codes survive the way back.
    assert_eq!(
        crate::companions::code_from_wire_for_test(Some("CompanionNotFound")),
        Code::CompanionNotFound
    );
    assert_eq!(
        crate::companions::code_from_wire_for_test(Some("WeakeningNeedsGuarded")),
        Code::WeakeningNeedsGuarded
    );
    assert_eq!(
        crate::companions::code_from_wire_for_test(None),
        Code::InvalidConfig
    );
    fx.reload.abort();
}

/// REQ: API-906, CLU-010 (T31.20) — `upgrade_gate` holds/strips `Feature::Companions` and
/// `/metrics` emits `wrendns_companion_up` only when companions are configured.
#[test]
fn api_906_upgrade_gate_and_metrics_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let empty_metrics = crate::http::render(&src);
    assert!(
        !empty_metrics.contains("wrendns_companion_up"),
        "zero companions must emit no companion metric"
    );

    let comp: CompanionConfig =
        serde_json::from_value(sample_companion_json("xdr", "xdr.home.arpa", "192.0.2.20"))
            .unwrap();
    let mut with_comp = Config::default();
    with_comp.companion.push(comp);
    src.config.store(Arc::new(with_comp.clone()));

    let with_metrics = crate::http::render(&src);
    assert!(
        with_metrics.contains("wrendns_companion_up{companion=\"xdr\"} 0"),
        "configured enabled companion emits metric: {with_metrics}"
    );

    // Start-up hold strips companions until published.
    let hold = crate::upgrade_gate::Hold::new();
    let mut held_cfg = with_comp.clone();
    assert!(hold.at_start_for(&mut held_cfg, true, &[]));
    assert_eq!(held_cfg.companion.len(), 0);
    assert!(
        hold.held_features()
            .contains(&wrendns_cluster::gate::Feature::Companions)
    );
    assert!(crate::upgrade_gate::describe_held(Some(&with_comp)).contains("companions: xdr"));
}

/// REQ: API-906 (T31.21 AC 1, AC 2, AC 3, AC 4a; §7.14.2, §7.14.4, §7.14.5, §8.5) — end-to-end
/// Ed25519 JWS ticket signing & verification against `/self/keys` JWKS, exact §7.14.4 claims (no
/// `cip`, `tenant` only when cloud-linked, `step_up_*` only on `step_up`), on-demand key rotation
/// keeping retiring key in JWKS, `Self` same-site origin filtering, pairing bundle shape, and
/// `503 secrets_locked` when the node's secrets store is locked.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_ticket_claims() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::signature::{ED25519, UnparsedPublicKey};
    use wrendns_api::auth::Role;
    use wrendns_api::companions_api::CompanionTicketSignInput;

    let dir = tempfile::tempdir().unwrap();
    let mut src = crate::http::tests::sources_in(dir.path());
    let comp: CompanionConfig = serde_json::from_value(sample_companion_json(
        "xdr",
        "xdr.home.example.net",
        "192.0.2.20",
    ))
    .unwrap();
    let mut cfg = Config::default();
    cfg.node.name = wrendns_config::SafeString::new("pi-01").unwrap();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.api.public_url =
        Some(wrendns_config::SafeString::new("https://pi-01.home.example.net").unwrap());
    cfg.api.tls = Some(wrendns_config::ApiTls {
        self_signed: true,
        cert: None,
        key: None,
    });
    cfg.companion.push(comp);
    src.config.store(Arc::new(cfg.clone()));

    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(
        Arc::clone(&state),
        wrendns_api::auth::Settings::default(),
    ));
    let _ = src.auth.set(Arc::clone(&auth));
    // Unlock secrets store with a real data-directory key in `dir`.
    let secrets = Arc::new(crate::secrets::SecretStore::with_env(
        &cfg,
        Arc::new(|_| None),
        true,
        false,
    ));
    src.secrets = secrets;
    let src = Arc::new(src);
    let backend = ApiBackend {
        src: Arc::clone(&src),
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    let ans = backend
        .companion_sign_ticket(CompanionTicketSignInput {
            companion_id: "xdr".into(),
            user_id: 7,
            username: "alice".into(),
            role: Role::Operator,
            perms: Vec::new(),
            amr: vec!["pwd".into()],
            auth_time: now - 100,
            session_exp: now + 3600,
            session_id_hash: vec![0x42; 32],
            nonce: nonce.clone(),
            purpose: "signin".into(),
            step_up_at: None,
            step_up_amr: None,
            step_up_action: None,
            now,
        })
        .await
        .expect("ticket signed");
    assert!(ans.ticket.len() <= 4096);
    assert_eq!(ans.expires_at, now + 60);
    assert_eq!(ans.session_exp, now + 3600);
    assert_eq!(ans.sid.len(), 22);

    // Fetch JWKS and verify signature & exact JWS header/claims.
    let jwks = backend.companion_keys().await.expect("keys");
    assert_eq!(jwks.schema, "wrendns.companion.keys/1");
    assert_eq!(jwks.node, "pi-01");
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].status, "current");

    let parts: Vec<&str> = ans.ticket.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(
        hdr.as_object().unwrap().len(),
        3,
        "no extra JWS header keys"
    );
    assert_eq!(hdr["alg"], "EdDSA");
    assert_eq!(hdr["typ"], "wrendns-companion-ticket+jwt");
    assert_eq!(hdr["kid"], jwks.keys[0].kid);

    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let pub_raw = URL_SAFE_NO_PAD.decode(&jwks.keys[0].x).unwrap();
    let pk = UnparsedPublicKey::new(&ED25519, &pub_raw);
    pk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("Ed25519 signature verifies against JWKS");

    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert!(claims["iss"].as_str().unwrap().starts_with("wrendns:reg:"));
    assert_eq!(claims["aud"], "wrendns-companion:xdr");
    assert_eq!(claims["node"], "pi-01");
    assert_eq!(claims["via"], "lan");
    assert_eq!(claims["kind"], "user");
    assert!(
        claims.get("tenant").is_none(),
        "unlinked cluster omits tenant"
    );
    assert!(claims.get("cip").is_none(), "tickets never carry cip");
    assert_eq!(claims["sub"], "user:7");
    assert_eq!(claims["name"], "alice");
    assert_eq!(claims["role"], "operator");
    assert_eq!(claims["perms"], json!([]));
    assert_eq!(claims["amr"], json!(["pwd"]));
    assert_eq!(claims["auth_time"], now - 100);
    assert_eq!(claims["sid"], ans.sid);
    assert_eq!(claims["session_exp"], now + 3600);
    assert_eq!(claims["purpose"], "signin");
    assert!(claims.get("step_up_at").is_none());
    assert!(claims.get("step_up_amr").is_none());
    assert!(claims.get("step_up_action").is_none());
    assert_eq!(claims["nonce"], nonce);
    assert_eq!(claims["iat"], now);
    assert_eq!(claims["exp"], now + 60);
    assert_eq!(claims["jti"].as_str().unwrap().len(), 22);

    // Step-up ticket includes step_up_at, step_up_amr, step_up_action.
    let step_ans = backend
        .companion_sign_ticket(CompanionTicketSignInput {
            companion_id: "xdr".into(),
            user_id: 7,
            username: "alice".into(),
            role: Role::Operator,
            perms: Vec::new(),
            amr: vec!["pwd".into()],
            auth_time: now - 100,
            session_exp: now + 3600,
            session_id_hash: vec![0x42; 32],
            nonce: nonce.clone(),
            purpose: "step_up".into(),
            step_up_at: Some(now),
            step_up_amr: Some(vec!["pwd".into(), "otp".into()]),
            step_up_action: Some("purge_ci".into()),
            now,
        })
        .await
        .expect("step_up ticket signed");
    let sp: Vec<&str> = step_ans.ticket.split('.').collect();
    let sclaims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(sp[1]).unwrap()).unwrap();
    assert_eq!(sclaims["purpose"], "step_up");
    assert_eq!(sclaims["step_up_at"], now);
    assert_eq!(sclaims["step_up_amr"], json!(["pwd", "otp"]));
    assert_eq!(sclaims["step_up_action"], "purge_ci");

    // Self endpoint filters same-site `frame_origins` vs all `launch_origins`.
    let self_view = backend.companion_self("xdr".into()).await.expect("self");
    assert_eq!(self_view.schema, "wrendns.companion.self/1");
    assert_eq!(self_view.contract, 1);
    assert!(
        self_view
            .frame_origins
            .contains(&"https://pi-01.home.example.net".to_owned())
    );
    assert!(!self_view.frame_origins.iter().any(|o| o.contains(".local")));
    assert!(
        self_view
            .launch_origins
            .iter()
            .any(|o| o.contains("pi-01.local"))
    );
    assert_eq!(self_view.shells.len(), 1);
    assert_eq!(self_view.product, None);
    assert!(!self_view.linked);

    // Pairing bundle has exact v1 shape and issues a live `wdt_…` token.
    let bundle = backend
        .companion_issue_token("xdr".into(), "admin".into())
        .await
        .expect("pairing bundle");
    assert_eq!(bundle.schema, "wrendns.companion.pairing/1");
    assert_eq!(bundle.contract, 1);
    assert!(bundle.token.starts_with("wdt_"));
    assert_eq!(bundle.jwks.keys.len(), 1);
    assert!(
        bundle
            .frame_origins
            .contains(&"https://pi-01.home.example.net".to_owned())
    );

    // On-demand key rotation moves old key to `retiring` and activates a new `current` key.
    let rotated = backend
        .companion_rotate_keys("admin".into())
        .await
        .expect("rotate keys");
    assert_eq!(rotated.keys.len(), 2);
    assert!(
        rotated
            .keys
            .iter()
            .any(|k| k.kid == jwks.keys[0].kid && k.status == "retiring")
    );
    let new_cur = rotated
        .keys
        .iter()
        .find(|k| k.status == "current")
        .expect("new current key");
    assert_ne!(new_cur.kid, jwks.keys[0].kid);

    // Locked secret store returns 503 secrets_locked without panicking.
    let mut locked_cfg = cfg;
    locked_cfg.node.secrets_key_file =
        wrendns_config::SafeString::new(dir.path().join("missing-key-file").to_str().unwrap())
            .unwrap();
    let mut locked_src = crate::http::tests::sources_in(dir.path());
    locked_src.config.store(Arc::new(locked_cfg.clone()));
    let _ = locked_src.auth.set(Arc::clone(&auth));
    let locked_secrets = Arc::new(crate::secrets::SecretStore::with_env(
        &locked_cfg,
        Arc::new(|_| None),
        false,
        false,
    ));
    locked_src.secrets = locked_secrets;
    let locked_backend = ApiBackend {
        src: Arc::new(locked_src),
    };
    let locked_err = locked_backend
        .companion_sign_ticket(CompanionTicketSignInput {
            companion_id: "xdr".into(),
            user_id: 7,
            username: "alice".into(),
            role: Role::Operator,
            perms: Vec::new(),
            amr: vec!["pwd".into()],
            auth_time: now,
            session_exp: now + 3600,
            session_id_hash: vec![0x42; 32],
            nonce,
            purpose: "signin".into(),
            step_up_at: None,
            step_up_amr: None,
            step_up_action: None,
            now,
        })
        .await
        .unwrap_err();
    assert_eq!(locked_err.code, Code::SecretsLocked);
}

// -----------------------------------------------------------------------------------------------
// REQ: API-906, CLD-912 (ADR-1121 point 17, T31.21, T36.18) — live Companion <-> Platform
// entitlement wiring across guarded registration, tickets, introspect, Stage 2 B4 proxy, and
// `GET /api/v1/companions/self/entitlement`.

const ENT_TENANT: &str = "0123456789abcdef0123456789abcdef";
const ENT_CLUSTER: &str = "1122334455667788";
const ENT_NODE_HEX: &str = "aabbccddeeff0011";
const ENT_DAY: u64 = 86_400;

struct EntTestKeys {
    root_a: ring::signature::Ed25519KeyPair,
    root_b: ring::signature::Ed25519KeyPair,
    entitlement_p256: ring::signature::EcdsaKeyPair,
    timestamp_p256: ring::signature::EcdsaKeyPair,
}

impl EntTestKeys {
    fn generate() -> Self {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
        let rng = SystemRandom::new();
        let gen_ed = || {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
        };
        let gen_p256 = || {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap()
        };
        Self {
            root_a: gen_ed(),
            root_b: gen_ed(),
            entitlement_p256: gen_p256(),
            timestamp_p256: gen_p256(),
        }
    }

    fn roots(&self) -> wrendns_platform::RootKeys {
        use ring::signature::KeyPair as _;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a.copy_from_slice(self.root_a.public_key().as_ref());
        b.copy_from_slice(self.root_b.public_key().as_ref());
        wrendns_platform::RootKeys::from_raw(a, b)
    }

    fn sign_manifest(
        &self,
        seq: u64,
        issued: u64,
        expires: u64,
        revoked: Vec<wrendns_platform::RevokedKey>,
    ) -> Vec<u8> {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        use wrendns_platform::{
            KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, ManifestKey, PlatformScope, SignedManifest,
            canonical_json_of, domain_input,
        };
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let manifest = KeyManifest {
            seq,
            issued,
            expires,
            keys: vec![
                ManifestKey {
                    id: "ts-1".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.timestamp_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Timestamp],
                    not_before: issued,
                    not_after: expires,
                },
                ManifestKey {
                    id: "ent-1".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.entitlement_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Entitlement],
                    not_before: issued,
                    not_after: expires,
                },
            ],
            revoked,
        };
        let canonical = canonical_json_of(&manifest).unwrap();
        let input = domain_input(MANIFEST_DOMAIN, &canonical);
        let sig = self.root_a.sign(&input);
        serde_json::to_vec(&SignedManifest {
            manifest,
            key_id: "root-a".into(),
            signature: b64(sig.as_ref()),
        })
        .unwrap()
    }

    fn sign_timestamp(&self, issued: u64) -> Vec<u8> {
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use wrendns_platform::{
            SignedTimestamp, TIMESTAMP_DOMAIN, TimestampStatement, canonical_json_of, domain_input,
        };
        let statement = TimestampStatement {
            manifest_seq: 1,
            streams: [("entitlement:wrenhub".to_owned(), 1)].into(),
            issued,
            expires: issued + 3_600,
        };
        let input = domain_input(TIMESTAMP_DOMAIN, &canonical_json_of(&statement).unwrap());
        let sig = self
            .timestamp_p256
            .sign(&SystemRandom::new(), &input)
            .unwrap();
        serde_json::to_vec(&SignedTimestamp {
            statement,
            key_id: "ts-1".into(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        })
        .unwrap()
    }

    fn sign_entitlement(
        &self,
        stmt: &wrendns_platform::EntitlementStatement,
        issued: u64,
        expires: u64,
    ) -> Vec<u8> {
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use wrendns_platform::crypto::sha256_hex;
        use wrendns_platform::{
            CONTENT_DOMAIN, ContentEnvelope, PlatformScope, SignedEnvelope, canonical_json_of,
            domain_input,
        };
        let payload = canonical_json_of(stmt).unwrap();
        let env = ContentEnvelope {
            scope: PlatformScope::Entitlement,
            tenant: stmt.tenant.clone(),
            stream: format!("entitlement:{}", stmt.product),
            seq: stmt.sequence,
            issued,
            expires,
            sha256: sha256_hex(&payload),
            size: payload.len() as u64,
        };
        let canonical = canonical_json_of(&env).unwrap();
        let input = domain_input(CONTENT_DOMAIN, &canonical);
        let sig = self
            .entitlement_p256
            .sign(&SystemRandom::new(), &input)
            .unwrap();
        let signed = SignedEnvelope {
            envelope: env,
            key_id: "ent-1".into(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        };
        serde_json::to_vec(&json!({
            "signed": signed,
            "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
        }))
        .unwrap()
    }
}

pub(crate) fn write_test_cloud_binding(data_dir: &std::path::Path, tenant_id: &str, now: u64) {
    use crate::cloud::binding::{BindingFile, CloudState, FILE_FORMAT, LinkBinding};
    use crate::cloud::identity::{Identity, NodeKind};
    let id = Identity::open(
        data_dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    let file = BindingFile {
        format: FILE_FORMAT,
        epoch: 1,
        seq: 1,
        state: CloudState {
            binding: LinkBinding {
                tenant_id: tenant_id.to_owned(),
                slug: "home-lab".to_owned(),
                suffix: "wrendns.net".to_owned(),
                tunnel_host: "tunnel.wrendns.net".to_owned(),
                issuer_url: "https://auth.wrendns.net".to_owned(),
            },
            portal_base: None,
            linked_at: now,
            linked_by: ENT_NODE_HEX.to_owned(),
            needs_new_key: Vec::new(),
            removals: Vec::new(),
            names_seq: 0,
            names_result: None,
            unlink: None,
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        },
    };
    id.save_binding(&file).unwrap();
}

async fn spawn_ent_assertion_upstream() -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<Option<String>>>>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let assertions: Arc<std::sync::Mutex<Vec<Option<String>>>> = Arc::default();
    let cap = Arc::clone(&assertions);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let assertion = raw.split("\r\n").skip(1).find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("wrendns-assertion")
                        .then(|| v.trim().to_owned())
                });
                cap.lock().unwrap().push(assertion);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, assertions)
}

fn decode_jws_claims(jws: &str) -> Value {
    use base64::Engine as _;
    let parts: Vec<&str> = jws.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWS must have 3 parts");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

/// REQ: API-906, CLD-912 (ADR-1121 point 17) — unlicensed companion (`product: None`) works with
/// zero Cloud link across guarded enable, tickets (no `tenant`), Stage 2 B4 pass/assertion (no
/// `tenant`), introspect, and `GET /api/v1/companions/self/entitlement` returning `404`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_cld_912_unlicensed_companion_works_unlinked_and_returns_404_entitlement() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt as _;
    use wrendns_api::auth::{Role, Settings};
    use wrendns_api::companions_api::{CompanionPassInput, CompanionTicketSignInput};

    let dir = tempfile::tempdir().unwrap();
    let (upstream_addr, assertions) = spawn_ent_assertion_upstream().await;
    let now = crate::companion_keys::now_secs();

    let mut cfg = Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new("pi-01").unwrap();
    cfg.api.listen = "127.0.0.1:8053".parse().unwrap();
    cfg.api.public_url =
        Some(wrendns_config::SafeString::new("https://pi-01.home.example.net").unwrap());

    let mut comp_json =
        sample_companion_json("cmdb-free", "cmdb-free.home.example.net", "192.0.2.21");
    comp_json["upstream"] = json!("http://cmdb-free.home.example.net:9080");
    let comp: CompanionConfig = serde_json::from_value(comp_json).unwrap();
    cfg.companion = vec![comp];

    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(Arc::clone(&state), Settings::default()));
    let user = auth
        .create_user("alice", "correct horse battery", Role::Admin, false, now)
        .unwrap();
    let session = auth
        .start_session(&user, IpAddr::V4(Ipv4Addr::LOCALHOST), now)
        .unwrap();
    let session_hash = wrendns_api::auth::crypto::secret_hash(&session.cookie);

    let mut src_raw = crate::http::tests::sources_in(dir.path());
    src_raw.allowed.store(Arc::new(vec![
        wrendns_config::Cidr::parse("127.0.0.0/8").unwrap(),
    ]));
    src_raw.config.store(Arc::new(cfg.clone()));
    src_raw.file_config.store(Arc::new(Config::default()));
    let _ = src_raw.auth.set(Arc::clone(&auth));
    src_raw.secrets = Arc::new(crate::secrets::SecretStore::with_env(
        &cfg,
        Arc::new(|_| None),
        true,
        false,
    ));
    let src = Arc::new(src_raw);
    src.companions.reconfigure(&cfg, Vec::new());
    src.companions
        .proxy
        .set_test_upstream("cmdb-free", upstream_addr);
    let backend = Arc::new(ApiBackend {
        src: Arc::clone(&src),
    });

    // 1. Ticket succeeds with NO `tenant` claim.
    let ticket = backend
        .companion_sign_ticket(CompanionTicketSignInput {
            companion_id: "cmdb-free".into(),
            user_id: user.id,
            username: "alice".into(),
            role: Role::Admin,
            perms: Vec::new(),
            amr: vec!["pwd".into()],
            auth_time: now,
            session_exp: now + 3600,
            session_id_hash: session_hash.clone(),
            nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            purpose: "signin".into(),
            step_up_at: None,
            step_up_amr: None,
            step_up_action: None,
            now,
        })
        .await
        .expect("unlicensed companion ticket must succeed without Cloud link");
    let t_claims = decode_jws_claims(&ticket.ticket);
    assert!(t_claims.get("tenant").is_none());

    // 2. Stage 2 B4 pass & proxy succeeds with NO `tenant` claim in `WrenDNS-Assertion`.
    let pass = backend
        .companion_create_pass(CompanionPassInput {
            companion_id: "cmdb-free".into(),
            user_id: user.id,
            username: "alice".into(),
            role: Role::Admin,
            amr: vec!["pwd".into()],
            auth_time: now,
            session_exp: now + 3600,
            session_id_hash: session_hash,
            relayed: false,
            theme: "light".into(),
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            now,
        })
        .expect("unlicensed pass must succeed without Cloud link");
    let proxy_req = Request::get(format!("{}hello", pass.prefix))
        .header(header::HOST, "127.0.0.1:8053")
        .header(
            header::COOKIE,
            format!("wrendns_session={}", session.cookie),
        )
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-dest", "iframe")
        .body(Body::empty())
        .unwrap();
    let proxy_resp = crate::companion_proxy::handle_c_request(
        Arc::clone(&src),
        std::net::SocketAddr::from(([127, 0, 0, 1], 45000)),
        false,
        false,
        proxy_req,
    )
    .await
    .into_response();
    assert_eq!(proxy_resp.status(), StatusCode::OK);
    let assertion = assertions
        .lock()
        .unwrap()
        .pop()
        .flatten()
        .expect("WrenDNS-Assertion header sent");
    let a_claims = decode_jws_claims(&assertion);
    assert!(a_claims.get("tenant").is_none());

    // 3. `GET /api/v1/companions/self/entitlement` answers 404 `not_in_version_1` for unlicensed.
    let comp_tok = auth
        .issue_companion_token("cmdb-free", &["companion:self".into()], now)
        .unwrap();
    let router = wrendns_api::router(backend, Arc::clone(&auth));
    let ent_resp = router
        .oneshot(
            Request::get("/api/v1/companions/self/entitlement")
                .header(header::AUTHORIZATION, format!("Bearer {comp_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ent_resp.status(), StatusCode::NOT_FOUND);
    let ent_bytes = axum::body::to_bytes(ent_resp.into_body(), 16 * 1024)
        .await
        .unwrap();
    let ent_json: Value = serde_json::from_slice(&ent_bytes).unwrap();
    assert_eq!(ent_json["code"], "not_in_version_1");
}

/// REQ: API-906, CLD-912 (ADR-1121 point 17, T31.21, T36.18) — licensed companion
/// (`product: Some("wrenhub")`) is refused across guarded enable, tickets, introspect, Stage 2 B4
/// proxy, and `/self/entitlement` when unlinked, missing entitlement, expired past grace, or
/// revoked by manifest past billing grace; and succeeds end-to-end with a verified signed
/// `EntitlementStatement`, carrying `tenant` in tickets and `WrenDNS-Assertion` JWS.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_906_cld_912_licensed_companion_entitlement_lifecycle_end_to_end() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use base64::Engine as _;
    use std::collections::BTreeMap;
    use tower::ServiceExt as _;
    use wrendns_api::auth::{Role, Settings};
    use wrendns_api::companions_api::{CompanionPassInput, CompanionTicketSignInput};
    use wrendns_platform::crypto::sha256_hex;
    use wrendns_platform::{EntitlementStatement, PlatformScope, RevokedKey};

    let dir = tempfile::tempdir().unwrap();
    let (upstream_addr, assertions) = spawn_ent_assertion_upstream().await;
    let now = crate::companion_keys::now_secs();
    let keys = EntTestKeys::generate();

    let mut cfg = Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new("pi-01").unwrap();
    cfg.api.listen = "127.0.0.1:8053".parse().unwrap();
    cfg.api.public_url =
        Some(wrendns_config::SafeString::new("https://pi-01.home.example.net").unwrap());

    let mut licensed_json = sample_companion_json("wrenhub", "hub.home.example.net", "192.0.2.30");
    licensed_json["upstream"] = json!("http://hub.home.example.net:9080");
    licensed_json["label"] = json!("WrenHub");
    licensed_json["product"] = json!("wrenhub");
    let comp_cfg: CompanionConfig = serde_json::from_value(licensed_json.clone()).unwrap();

    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(Arc::clone(&state), Settings::default()));
    let user = auth
        .create_user("alice", "correct horse battery", Role::Admin, false, now)
        .unwrap();
    let session = auth
        .start_session(&user, IpAddr::V4(Ipv4Addr::LOCALHOST), now)
        .unwrap();
    let session_hash = wrendns_api::auth::crypto::secret_hash(&session.cookie);

    let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(8);
    let platform = Arc::new(
        crate::cloud::platform::PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap(),
    );
    platform.attach_store(Arc::clone(&state), now).unwrap();
    let manifest1 = keys.sign_manifest(1, now - 60, now + 365 * ENT_DAY, Vec::new());
    platform.ingest_manifest_json(&manifest1, now).unwrap();

    let mut src_raw = crate::http::tests::sources_in(dir.path());
    src_raw.allowed.store(Arc::new(vec![
        wrendns_config::Cidr::parse("127.0.0.0/8").unwrap(),
    ]));
    src_raw.reload = reload_tx;
    src_raw.platform = Arc::clone(&platform);
    src_raw.config.store(Arc::new(cfg.clone()));
    src_raw.file_config.store(Arc::new(Config::default()));
    let _ = src_raw.auth.set(Arc::clone(&auth));
    src_raw.secrets = Arc::new(crate::secrets::SecretStore::with_env(
        &cfg,
        Arc::new(|_| None),
        true,
        false,
    ));
    let src = Arc::new(src_raw);
    src.companions
        .proxy
        .set_test_upstream("wrenhub", upstream_addr);
    let host = ProdHost::new(Arc::clone(&src), axum::Router::new(), &auth);
    let engine = Arc::new(Engine::new(
        "pi-01".into(),
        Arc::clone(&state),
        host,
        crate::guarded::appliers::rows(),
        wrendns_api::guarded::Supervisor {
            kind: "none".into(),
            how: "not declared".into(),
        },
    ));
    let _ = src.guarded.set(Arc::clone(&engine));
    let backend = Arc::new(ApiBackend {
        src: Arc::clone(&src),
    });
    let caller = admin_caller();

    // Reload responder mirrors `managed::COMPANION` rows into `src.config`.
    let src_reload = Arc::clone(&src);
    let state_reload = Arc::clone(&state);
    let base_cfg = cfg.clone();
    tokio::spawn(async move {
        while let Some(reply) = reload_rx.recv().await {
            let mut merged = base_cfg.clone();
            let entries = crate::managed::entries(&state_reload);
            merged.companion = entries.companions.into_iter().map(|(_, c)| c).collect();
            src_reload.companions.reconfigure(&merged, Vec::new());
            src_reload.config.store(Arc::new(merged));
            let _ = reply.send(true);
        }
    });

    // === Phase A: Unlinked cluster -> refused (`companion_needs_cloud_link`) everywhere ===
    let unlinked_guard = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: json!({ "companion": [licensed_json] }),
                options: Value::Null,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(unlinked_guard.code, Code::CompanionNeedsCloudLink);

    // Temporarily place enabled licensed companion in running config to probe runtime gates.
    let mut cfg_with_comp = cfg.clone();
    cfg_with_comp.companion = vec![comp_cfg.clone()];
    src.config.store(Arc::new(cfg_with_comp.clone()));

    assert_eq!(
        backend
            .companion_ticket_precheck("wrenhub", Role::Admin)
            .unwrap_err()
            .code,
        Code::CompanionNeedsCloudLink
    );
    assert_eq!(
        backend
            .companion_introspect_precheck("wrenhub")
            .unwrap_err()
            .code,
        Code::CompanionNeedsCloudLink
    );
    assert_eq!(
        backend
            .companion_self_entitlement("wrenhub".into())
            .await
            .unwrap_err()
            .code,
        Code::CompanionNeedsCloudLink
    );
    let unlinked_list = crate::companions::list_for_api(&src, true);
    assert_eq!(unlinked_list.companions[0].state, "licence_ended");
    assert_eq!(
        unlinked_list.companions[0].reason.as_deref(),
        Some("companion_needs_cloud_link")
    );
    let proxy_unlinked = crate::companion_proxy::handle_c_request(
        Arc::clone(&src),
        std::net::SocketAddr::from(([127, 0, 0, 1], 45001)),
        false,
        false,
        Request::get("/c/wrenhub/p/notapass/hello")
            .header(header::HOST, "127.0.0.1:8053")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .into_response();
    assert_eq!(proxy_unlinked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        proxy_unlinked.headers().get("wrendns-proxy-error").unwrap(),
        "companion_needs_cloud_link"
    );

    // === Phase B: Linked cluster, NO entitlement -> refused (`companion_not_licensed`) ===
    write_test_cloud_binding(dir.path(), ENT_TENANT, now);
    platform.sync_cluster_link(Some((ENT_TENANT, ENT_CLUSTER)));
    src.config.store(Arc::new(cfg.clone()));

    let missing_guard = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: json!({ "companion": [licensed_json] }),
                options: Value::Null,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(missing_guard.code, Code::CompanionNotLicensed);

    src.config.store(Arc::new(cfg_with_comp.clone()));
    assert_eq!(
        backend
            .companion_ticket_precheck("wrenhub", Role::Admin)
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );
    assert_eq!(
        backend
            .companion_introspect_precheck("wrenhub")
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );
    assert_eq!(
        backend
            .companion_self_entitlement("wrenhub".into())
            .await
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );
    let proxy_missing = crate::companion_proxy::handle_c_request(
        Arc::clone(&src),
        std::net::SocketAddr::from(([127, 0, 0, 1], 45002)),
        false,
        false,
        Request::get("/c/wrenhub/p/notapass/hello")
            .header(header::HOST, "127.0.0.1:8053")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .into_response();
    assert_eq!(proxy_missing.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        proxy_missing.headers().get("wrendns-proxy-error").unwrap(),
        "companion_not_licensed"
    );

    // === Phase C: Valid signed EntitlementStatement -> succeeds end-to-end! ===
    let paid_end = now + 10 * ENT_DAY;
    let stmt = EntitlementStatement {
        id: "ent-wrenhub-1".into(),
        scope: PlatformScope::Entitlement,
        tenant: ENT_TENANT.into(),
        clusters: Some(vec![ENT_CLUSTER.into()]),
        product: "wrenhub".into(),
        edition: "business".into(),
        features: vec!["audit".into(), "multi-cluster".into()],
        limits: BTreeMap::from([("seats".to_owned(), 10)]),
        not_after: paid_end,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: 1,
    };
    let signed_ent = keys.sign_entitlement(&stmt, now - 10, paid_end + 30 * ENT_DAY);
    platform
        .ingest_entitlement_envelope(ENT_TENANT, ENT_CLUSTER, &signed_ent, now)
        .unwrap();

    // 1. Guarded preview & apply enabling `product: "wrenhub"` succeeds!
    src.config.store(Arc::new(cfg.clone()));
    let prev = engine
        .preview(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedPreviewRequest {
                node: None,
                value: json!({ "companion": [licensed_json] }),
                options: Value::Null,
            },
        )
        .await
        .expect("entitled licensed companion preview must succeed");
    assert!(prev.weakening);
    let _applied = engine
        .apply(
            &caller,
            wrendns_config::guarded::COMPANIONS,
            GuardedApplyRequest {
                node: None,
                preview_id: prev.preview_id,
                confirm: prev.phrase,
                reason: Some("enable entitled wrenhub".into()),
                value: json!({ "companion": [licensed_json] }),
                options: Value::Null,
                acknowledge: vec![],
            },
        )
        .await
        .expect("entitled licensed companion guarded apply must succeed");
    // The registration of a new ID ends an earlier token, so the pairing comes after it.
    let comp_tok = auth
        .issue_companion_token("wrenhub", &["companion:self".into()], now)
        .unwrap();
    let listed = crate::companions::list_for_api(&src, true);
    assert_eq!(listed.companions.len(), 1);
    assert_ne!(listed.companions[0].state, "licence_ended");

    // 2. Ticket minting succeeds and carries `tenant` from the active entitlement!
    let ticket = backend
        .companion_sign_ticket(CompanionTicketSignInput {
            companion_id: "wrenhub".into(),
            user_id: user.id,
            username: "alice".into(),
            role: Role::Admin,
            perms: Vec::new(),
            amr: vec!["pwd".into()],
            auth_time: now,
            session_exp: now + 3600,
            session_id_hash: session_hash.clone(),
            nonce: "BBBBBBBBBBBBBBBBBBBBBB".into(),
            purpose: "signin".into(),
            step_up_at: None,
            step_up_amr: None,
            step_up_action: None,
            now,
        })
        .await
        .expect("entitled ticket signing must succeed");
    let t_claims = decode_jws_claims(&ticket.ticket);
    assert_eq!(t_claims["tenant"], ENT_TENANT);

    // 3. Stage 2 B4 pass creation + live proxied request carries `tenant` in `WrenDNS-Assertion`!
    let pass = backend
        .companion_create_pass(CompanionPassInput {
            companion_id: "wrenhub".into(),
            user_id: user.id,
            username: "alice".into(),
            role: Role::Admin,
            amr: vec!["pwd".into()],
            auth_time: now,
            session_exp: now + 3600,
            session_id_hash: session_hash,
            relayed: false,
            theme: "dark".into(),
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            now,
        })
        .expect("entitled Stage 2 pass must succeed");
    let proxy_ok = crate::companion_proxy::handle_c_request(
        Arc::clone(&src),
        std::net::SocketAddr::from(([127, 0, 0, 1], 45003)),
        false,
        false,
        Request::get(format!("{}dashboard", pass.prefix))
            .header(header::HOST, "127.0.0.1:8053")
            .header(
                header::COOKIE,
                format!("wrendns_session={}", session.cookie),
            )
            .header("sec-fetch-site", "same-origin")
            .header("sec-fetch-dest", "iframe")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .into_response();
    assert_eq!(proxy_ok.status(), StatusCode::OK);
    let assertion = assertions
        .lock()
        .unwrap()
        .pop()
        .flatten()
        .expect("WrenDNS-Assertion header sent for entitled companion");
    let a_claims = decode_jws_claims(&assertion);
    assert_eq!(a_claims["tenant"], ENT_TENANT);

    // 4. `POST /api/v1/companions/self/introspect` succeeds (`active: true`)!
    let router = wrendns_api::router(
        Arc::clone(&backend) as wrendns_api::Shared,
        Arc::clone(&auth),
    );
    let tok_resp = router
        .clone()
        .oneshot(
            Request::post("/api/v1/tokens")
                .header(
                    header::COOKIE,
                    format!("wrendns_session={}", session.cookie),
                )
                .header("x-csrf-token", &session.csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "name": "hub-client",
                        "kind": "agent",
                        "scopes": ["companion:wrenhub:operator"]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::CREATED);
    let tok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let client_tok_raw = tok_json["token"].as_str().unwrap().to_owned();
    let intro_resp = router
        .clone()
        .oneshot(
            Request::post("/api/v1/companions/self/introspect")
                .header(header::AUTHORIZATION, format!("Bearer {comp_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "token": client_tok_raw })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(intro_resp.status(), StatusCode::OK);
    let intro_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(intro_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(intro_json["active"], true);

    // 5. `GET /api/v1/companions/self/entitlement` returns `200 OK` with frozen statement fields,
    // raw signed envelope, matching base64 payload SHA-256, status, and root-signed manifest!
    let ent_resp = router
        .oneshot(
            Request::get("/api/v1/companions/self/entitlement")
                .header(header::AUTHORIZATION, format!("Bearer {comp_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ent_resp.status(), StatusCode::OK);
    assert_eq!(
        ent_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let ent_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ent_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ent_json["schema"], "wrendns.companion.entitlement/1");
    assert_eq!(ent_json["status"], "licensed");
    assert_eq!(ent_json["days_left"], 10);
    assert_eq!(ent_json["statement"]["id"], "ent-wrenhub-1");
    assert_eq!(ent_json["statement"]["scope"], "entitlement");
    assert_eq!(ent_json["statement"]["tenant"], ENT_TENANT);
    assert_eq!(ent_json["statement"]["clusters"], json!([ENT_CLUSTER]));
    assert_eq!(ent_json["statement"]["product"], "wrenhub");
    assert_eq!(ent_json["statement"]["edition"], "business");
    assert_eq!(
        ent_json["statement"]["features"],
        json!(["audit", "multi-cluster"])
    );
    assert_eq!(ent_json["statement"]["limits"], json!({ "seats": 10 }));
    assert_eq!(ent_json["statement"]["not_after"], paid_end);
    assert_eq!(ent_json["statement"]["billing_grace_days"], 7);
    assert_eq!(ent_json["statement"]["offline_grace_days"], 30);
    assert_eq!(ent_json["statement"]["sequence"], 1);
    assert_eq!(ent_json["manifest"]["manifest"]["seq"], 1);
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(ent_json["payload"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        sha256_hex(&payload_bytes),
        ent_json["signed"]["envelope"]["sha256"].as_str().unwrap()
    );
    // REQ: API-906 (ADR-1244): left out without a timestamp; then exactly as it was signed.
    assert!(ent_json.get("timestamp").is_none());
    let signed_ts = keys.sign_timestamp(now);
    platform
        .ingest_tenant_timestamp_json(&signed_ts, now)
        .unwrap();
    let with_ts =
        crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", now + 1).unwrap();
    assert_eq!(
        with_ts.timestamp,
        Some(serde_json::from_slice(&signed_ts).unwrap())
    );

    // === Phase D: Expired past offline grace -> no ticket; the statement is still handed over ===
    let past_offline_grace = paid_end + 30 * ENT_DAY + 1;
    let exp_ticket =
        crate::companion_keys::ticket_precheck_at(&src, "wrenhub", Role::Admin, past_offline_grace)
            .unwrap_err();
    assert_eq!(exp_ticket.code, Code::CompanionNotLicensed);
    assert_eq!(
        crate::companion_keys::introspect_precheck_at(&src, "wrenhub", past_offline_grace)
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );
    // REQ: CLD-912 (ADR-1249 point 17) — `200` with the statement and `ended_…`.
    let ended =
        crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", past_offline_grace)
            .unwrap();
    assert_eq!(ended.status, "ended_offline_grace");
    assert_eq!(ended.days_left, Some(0));
    assert_eq!(ended.statement.sequence, 1);
    assert_eq!(ended.cluster.as_deref(), Some(ENT_CLUSTER));

    // Within offline grace still permits access and reports `offline_grace`.
    let in_offline_grace = paid_end + ENT_DAY;
    let grace_ans =
        crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", in_offline_grace)
            .expect("within offline grace must permit access");
    assert_eq!(grace_ans.status, "offline_grace");
    assert_eq!(grace_ans.days_left, Some(29));

    // === Phase E: a newer statement for other clusters takes the place of the held one ===
    let other = EntitlementStatement {
        id: "ent-wrenhub-2".into(),
        clusters: Some(vec!["99aabbccddeeff00".into()]),
        sequence: 2,
        ..stmt.clone()
    };
    platform
        .ingest_entitlement_envelope(
            ENT_TENANT,
            ENT_CLUSTER,
            &keys.sign_entitlement(&other, now - 9, paid_end + 30 * ENT_DAY),
            now,
        )
        .unwrap();
    let elsewhere =
        crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", now + 1).unwrap();
    assert_eq!(elsewhere.status, "other_clusters");
    assert_eq!(elsewhere.days_left, None);
    assert_eq!(elsewhere.statement.sequence, 2);
    assert_eq!(elsewhere.cluster.as_deref(), Some(ENT_CLUSTER));
    assert_eq!(
        crate::companion_keys::ticket_precheck_at(&src, "wrenhub", Role::Admin, now + 1)
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );

    // A newer statement that ends the licence early reaches the companion too.
    let early = EntitlementStatement {
        id: "ent-wrenhub-3".into(),
        sequence: 3,
        not_after: now - 40 * ENT_DAY,
        ..stmt.clone()
    };
    platform
        .ingest_entitlement_envelope(
            ENT_TENANT,
            ENT_CLUSTER,
            &keys.sign_entitlement(&early, now - 8, paid_end + 30 * ENT_DAY),
            now,
        )
        .unwrap();
    let cut = crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", now + 1).unwrap();
    assert_eq!(cut.status, "ended_offline_grace");
    assert_eq!(cut.statement.sequence, 3);
    assert_eq!(
        crate::companion_keys::ticket_precheck_at(&src, "wrenhub", Role::Admin, now + 1)
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );

    // === Phase F: Revoked by manifest -> no ticket after the billing grace ===
    let back = EntitlementStatement {
        id: "ent-wrenhub-4".into(),
        sequence: 4,
        ..stmt.clone()
    };
    platform
        .ingest_entitlement_envelope(
            ENT_TENANT,
            ENT_CLUSTER,
            &keys.sign_entitlement(&back, now - 7, paid_end + 30 * ENT_DAY),
            now,
        )
        .unwrap();
    let manifest2 = keys.sign_manifest(
        2,
        now - 30,
        now + 365 * ENT_DAY,
        vec![RevokedKey {
            id: "ent-1".into(),
            // After the statement was signed, so it keeps the billing grace.
            compromised_after: now + 1,
        }],
    );
    platform.ingest_manifest_json(&manifest2, now).unwrap();
    let after_revoke_grace = now + 7 * ENT_DAY + 1;
    let revoked =
        crate::companion_keys::build_self_entitlement_at(&src, "wrenhub", after_revoke_grace)
            .unwrap();
    assert_eq!(revoked.status, "ended_key_revoked");
    assert_eq!(revoked.statement.sequence, 4);
    assert_eq!(
        crate::companion_keys::ticket_precheck_at(&src, "wrenhub", Role::Admin, after_revoke_grace)
            .unwrap_err()
            .code,
        Code::CompanionNotLicensed
    );

    // The licence's days left is a metric of its companion.
    let mut metrics = wrendns_telemetry::prom::PromWriter::new();
    crate::companion_keys::render_entitlement_metrics(&src, &mut metrics);
    let metrics = metrics.finish();
    assert!(
        metrics.contains("wrendns_companion_entitlement_days_left{companion=\"wrenhub\"}"),
        "{metrics}"
    );
}

/// REQ: API-906 (#341) — `member_ips_with_host` expands `0.0.0.0` to IPv4 host addresses and `::`
/// to both IPv4 and IPv6 host addresses while ignoring unspecified addresses.
#[test]
fn api_906_member_ips_expand_wildcard_listeners() {
    let v4_host: IpAddr = "192.0.2.10".parse().unwrap();
    let v6_host: IpAddr = "2001:db8::10".parse().unwrap();
    let host_addrs = [v4_host, v6_host, "0.0.0.0".parse().unwrap()];

    let mut cfg = Config::default();
    cfg.api.listen = "0.0.0.0:8080".parse().unwrap();
    cfg.listen.clear();
    let v4_only = crate::companions::member_ips_with_host(&cfg, None, &host_addrs);
    assert!(v4_only.contains(&v4_host));
    assert!(!v4_only.contains(&v6_host));
    assert!(!v4_only.contains(&"0.0.0.0".parse::<IpAddr>().unwrap()));

    cfg.api.listen = "[::]:8080".parse().unwrap();
    let dual = crate::companions::member_ips_with_host(&cfg, None, &host_addrs);
    assert!(dual.contains(&v4_host));
    assert!(dual.contains(&v6_host));
}

/// REQ: API-906, DNS-010 (#341) — `ZoneIndex` parses `z.file` and normalizes relative/`@` inline
/// zone records; `policy.local` answers before `policy.zones`; and P3 `adoptable` stays `false`
/// when a hosts file or zone also holds the name.
#[test]
fn api_906_zone_file_holders_precedence_and_adoptable_guard() {
    let dir = tempfile::tempdir().unwrap();
    let zone_path = dir.path().join("lab.zone");
    std::fs::write(
        &zone_path,
        "$ORIGIN lab.example.\n$TTL 300\nhub IN A 192.0.2.77\n@ IN A 192.0.2.70\n",
    )
    .unwrap();
    let hosts_path = dir.path().join("hosts");
    std::fs::write(&hosts_path, "192.0.2.88 shared.lab.example\n").unwrap();

    let cfg_toml = format!(
        r#"
[[record]]
name = "hub.lab.example"
type = "A"
value = "192.0.2.55"

[[record]]
name = "shared.lab.example"
type = "A"
value = "192.0.2.88"

[[zone]]
name = "lab.example"
file = "{}"
record = [
  {{ name = "rel", type = "A", value = "192.0.2.91" }},
  {{ name = "@", type = "A", value = "192.0.2.90" }},
]

[local]
hosts_files = ["{}"]
"#,
        zone_path.display(),
        hosts_path.display()
    );
    let cfg: Config = toml::from_str(&cfg_toml).unwrap();
    let file_cfg = Config::default();
    let hosts = crate::companions::HostsIndex::read(&cfg);
    let zones = crate::companions::ZoneIndex::read(&cfg);
    let hub_ip: IpAddr = "192.0.2.55".parse().unwrap();

    // Relative inline zone record is caught as a zone holder.
    let rel = crate::companions::check_name_holder(
        "rel.lab.example",
        &["192.0.2.91".parse().unwrap()],
        &cfg,
        &file_cfg,
        None,
        &hosts,
        &zones,
    )
    .expect("relative zone record holds name");
    assert_eq!(rel.kind, "zone");
    assert!(!rel.adoptable);

    // Zone-file name shadowed by local record: local wins in local_addresses, and P3 adoptable is
    // guarded to false because the zone file also holds the name.
    assert_eq!(
        crate::companions::local_addresses("hub.lab.example", &cfg, "", &hosts, &zones),
        vec![hub_ip]
    );
    let hub = crate::companions::check_name_holder(
        "hub.lab.example",
        &[hub_ip],
        &cfg,
        &file_cfg,
        None,
        &hosts,
        &zones,
    )
    .expect("hub held by record and zone");
    assert_eq!(hub.kind, "record");
    assert!(!hub.adoptable, "zone-file co-holder blocks P3 adoption");

    // Local record also held by hosts file -> P3 adoptable guarded to false.
    let shared = crate::companions::check_name_holder(
        "shared.lab.example",
        &["192.0.2.88".parse().unwrap()],
        &cfg,
        &file_cfg,
        None,
        &hosts,
        &zones,
    )
    .expect("shared held by record and hosts");
    assert_eq!(shared.kind, "record");
    assert!(!shared.adoptable, "hosts-file co-holder blocks P3 adoption");
}

/// REQ: API-906 (#395) — `companion_origins_status` works without `SecretStore`, reports
/// `publicUrlSet`, excludes wildcard SANs from `consoleOrigins`, and returns `frameOrigins`.
#[tokio::test]
async fn api_906_origins_status_checks_public_url_and_frame_origins() {
    let fx = Fixture::new(|_, cfg| {
        cfg.api.public_url =
            Some(wrendns_config::SafeString::new("https://dns.home.example.net").unwrap());
        let comp: CompanionConfig = serde_json::from_value(sample_companion_json(
            "hub",
            "hub.home.example.net",
            "192.0.2.40",
        ))
        .unwrap();
        cfg.companion.push(comp);
    });
    let status = crate::companion_keys::companion_origins_status(&fx.src)
        .await
        .expect("origins status");
    assert!(status.public_url_set);
    assert!(
        status
            .console_origins
            .iter()
            .any(|o| o.origin == "https://dns.home.example.net"),
        "expected public_url origin in {:?}",
        status.console_origins
    );
    assert!(
        status
            .console_origins
            .iter()
            .all(|o| !o.origin.contains('*')),
        "wildcard SANs must stay excluded: {:?}",
        status.console_origins
    );
    assert_eq!(
        status.frame_origins.get("hub").map(Vec::as_slice),
        Some(&["https://dns.home.example.net".to_owned()][..])
    );
    fx.reload.abort();
}

/// REQ: API-906, CLU-010 (#399) — a restarting primary whose published config already contains
/// `[[companion]]` announces `Feature::Companions` so `upgrade_gate::HOLD` does not strip them.
#[test]
fn api_906_published_features_includes_companions() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let cdir = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(
        cdir.join("published-config.json"),
        serde_json::to_vec(&json!({
            "companion": [sample_companion_json("hub", "hub.home.example.net", "192.0.2.40")]
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        crate::replication::published_features(&cfg)
            .contains(&wrendns_cluster::gate::Feature::Companions),
        "published_features must include Feature::Companions when companion[] is non-empty"
    );
}

/// REQ: API-906, API-902, CLU-002 (#399) — a guarded `companions` preview and apply forwarded to
/// the primary runs against the primary's engine (phrase names the primary's node ID, audit lands
/// on the primary, and the companion edit takes effect).
#[tokio::test]
async fn api_906_replica_guarded_companions_forwards_preview_and_apply_to_primary() {
    let fx = Fixture::new(|_, _| {});
    let _ = fx.src.guarded.set(Arc::clone(&fx.engine));
    let val = json!({
        "companion": [sample_companion_json("hub", "hub.home.example.net", "192.0.2.41")]
    });
    let wire_caller = json!({
        "actor_name": "admin",
        "actor_kind": "session",
        "actor_remote": "192.0.2.1",
        "actor_reason": "move companion",
        "relay": null,
        "username": "admin",
        "session": "sess-1",
        "signed_in_at": crate::guarded::now_secs(),
        "remote": "192.0.2.1",
        "peer": "192.0.2.1",
        "tls": true,
    });
    let prev_body = serde_json::to_vec(&json!({
        "op": "preview",
        "caller": wire_caller,
        "req": { "value": val, "options": {} }
    }))
    .unwrap();
    let prev_bytes = crate::companions::run_cluster_guarded_for_test(&fx.src, &prev_body)
        .await
        .expect("preview rpc");
    let prev_json: serde_json::Value = serde_json::from_slice(&prev_bytes).unwrap();
    assert_eq!(prev_json["reply"], "preview", "{prev_json}");
    let phrase = prev_json["preview"]["phrase"].as_str().unwrap();
    let preview_id = prev_json["preview"]["previewId"].as_str().unwrap();
    assert!(
        phrase.contains("node-a") || prev_json["preview"]["node"].as_str().is_some(),
        "phrase targets primary node: {prev_json}"
    );
    let apply_body = serde_json::to_vec(&json!({
        "op": "apply",
        "caller": wire_caller,
        "req": {
            "previewId": preview_id,
            "confirm": phrase,
            "reason": "move companion",
            "value": val,
            "options": {}
        }
    }))
    .unwrap();
    let apply_bytes = crate::companions::run_cluster_guarded_for_test(&fx.src, &apply_body)
        .await
        .expect("apply rpc");
    let apply_json: serde_json::Value = serde_json::from_slice(&apply_bytes).unwrap();
    assert_eq!(apply_json["reply"], "applied", "{apply_json}");
    assert_eq!(apply_json["applied"]["status"], "applied", "{apply_json}");
    assert_eq!(
        fx.src.config.load().companion.len(),
        1,
        "primary applied the forwarded companion"
    );
    assert_eq!(
        fx.src.config.load().companion[0].address[0],
        "192.0.2.41".parse::<std::net::IpAddr>().unwrap()
    );
    fx.reload.abort();
}
