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

fn sample_companion_json(id: &str, host: &str, ip: &str) -> serde_json::Value {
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

fn admin_caller() -> GuardedCaller {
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
    assert_eq!(settings.reserved, vec!["xdr.home.arpa".to_owned()]);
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
    let composed =
        device_dns::compose_with_reserved(&inputs, "home.arpa", None, &settings.reserved);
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
            kind: ManagedKind::Record,
            name: "xdr.home.arpa".into(),
            body: Some(json!({ "records": [{ "type": "A", "value": "192.0.2.99" }] })),
            dry_run: false,
            expect: None,
            by: "admin".into(),
            simulate: None,
            role: Some(wrendns_api::auth::Role::Admin),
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
        .companion_delete("xdr".into(), true, "admin".into())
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
