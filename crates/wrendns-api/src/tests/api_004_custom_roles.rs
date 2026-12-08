// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-004, CLU-010 (T36.3; ADR-1049 points 5, 6, 8; ADR-1121 point 13) — custom RBAC roles:
//! built-in presets unchanged (AC 1), create-vs-update primary check + coarse upsert gate (AC 2),
//! live user & agent token intersection (AC 3), guarded and `never_for_agents` routes always 403
//! regardless of custom role permissions (AC 4), role CRUD, in-use deletion refusal, N-1 cluster
//! gate, MCP `list_roles` tool, fail-closed unknown roles, and hosted OIDC `max_role` intersection.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use wrendns_store::state::SessionMeta;

use super::*;
use crate::auth::{ObjectKind, PermissionSet, Role, Verb};

/// Wraps [`Fake`] to simulate a primary enforcing custom-role create-vs-update on `write_managed`
/// and optional `Feature::CustomRoles` cluster gate refusal.
struct CustomRoleBackend {
    inner: Fake,
    auth: Arc<crate::auth::Auth>,
    existing_records: Mutex<BTreeSet<String>>,
    gate_error: Mutex<Option<Problem>>,
    seen_role_names: Mutex<Vec<(Option<Role>, Option<String>)>>,
}

impl CustomRoleBackend {
    fn new(auth: Arc<crate::auth::Auth>) -> Self {
        let mut existing = BTreeSet::new();
        existing.insert("existing.lan".to_owned());
        Self {
            inner: Fake::default(),
            auth,
            existing_records: Mutex::new(existing),
            gate_error: Mutex::new(None),
            seen_role_names: Mutex::new(Vec::new()),
        }
    }
}

impl Backend for CustomRoleBackend {
    fn system_info(&self) -> SystemInfo {
        self.inner.system_info()
    }
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        self.inner.timeseries(step, from_s, to_s)
    }
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        self.inner.top(kind, hour, limit, client)
    }
    fn latency(&self, by: LatencyBy, hour: Hour) -> Vec<LatencyRow> {
        self.inner.latency(by, hour)
    }
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        self.inner.queries(q, from_us, to_us, limit)
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        self.inner.explain(p)
    }
    fn lists(&self) -> Vec<ListInfo> {
        self.inner.lists()
    }
    fn groups(&self) -> Vec<GroupInfo> {
        self.inner.groups()
    }
    fn clients(&self) -> Vec<ClientInfo> {
        self.inner.clients()
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        self.inner.upstreams()
    }
    fn local_names(&self) -> Vec<LocalName> {
        self.inner.local_names()
    }
    fn secrets_status(&self) -> Result<crate::secrets_api::SecretsStatus, Problem> {
        Ok(crate::secrets_api::SecretsStatus::default())
    }
    fn config_entries(&self, kind: Option<&str>) -> Vec<crate::model::ConfigEntry> {
        let all = vec![
            crate::model::ConfigEntry {
                kind: "record".into(),
                name: "existing.lan".into(),
                source: "added".into(),
                definition: Some(json!({ "records": [{ "type": "A", "value": "192.0.2.1" }] })),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            },
            crate::model::ConfigEntry {
                kind: "client".into(),
                name: "tv".into(),
                source: "added".into(),
                definition: Some(json!({ "match": ["192.0.2.50"] })),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            },
        ];
        match kind {
            Some(k) => all.into_iter().filter(|e| e.kind == k).collect(),
            None => all,
        }
    }
    fn check_custom_roles_gate(&self) -> Result<(), Problem> {
        if let Some(err) = self.gate_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(())
    }
    fn write_managed(
        &self,
        w: crate::ManagedWrite,
    ) -> crate::BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        self.seen_role_names
            .lock()
            .unwrap()
            .push((w.role, w.role_name.clone()));
        if let Some(rn) = w.role_name.as_deref()
            && Role::parse(&rn.to_ascii_lowercase()).is_none()
        {
            let auth = Arc::clone(&self.auth);
            let rn = rn.to_owned();
            let exists = w.kind == ManagedKind::Record
                && self
                    .existing_records
                    .lock()
                    .unwrap()
                    .contains(&w.name.to_ascii_lowercase());
            let kind = crate::auth::roles::object_kind_of(w.kind);
            let verb = if w.body.is_none() {
                Verb::Remove
            } else if exists {
                Verb::Update
            } else {
                Verb::Create
            };
            let resolved = match auth.resolve_role(&rn) {
                Ok(r) => r,
                Err(e) => return Box::pin(async move { Err(e) }),
            };
            if !resolved.permissions.contains(kind, verb) {
                return Box::pin(async move {
                    Err(Problem::new(
                        crate::problem::Code::Forbidden,
                        format!(
                            "custom role `{}` lacks permission `{}:{}`",
                            resolved.name,
                            kind.as_str(),
                            verb.as_str()
                        ),
                    ))
                });
            }
        }
        if w.kind == ManagedKind::Record && !w.dry_run {
            let mut set = self.existing_records.lock().unwrap();
            if w.body.is_some() {
                set.insert(w.name.to_ascii_lowercase());
            } else {
                set.remove(&w.name.to_ascii_lowercase());
            }
        }
        Box::pin(async move {
            Ok(crate::model::ConfigChange {
                applied: !w.dry_run,
                config_version: 2,
                before: None,
                after: w.body,
                recent_queries: 0,
                impact: String::new(),
                warnings: Vec::new(),
                keep_in_git: None,
                simulation: None,
                node: None,
            })
        })
    }
    fn write_client(
        &self,
        w: crate::ClientWrite,
    ) -> crate::BoxFuture<Result<crate::model::ClientChange, Problem>> {
        self.seen_role_names
            .lock()
            .unwrap()
            .push((w.role, w.role_name.clone()));
        self.inner.write_client(w)
    }
}

fn custom_app() -> (TestApp, Arc<CustomRoleBackend>) {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(crate::auth::Auth::new(
        state,
        crate::auth::Settings::default(),
    ));
    let now = auth_now();
    let admin = auth
        .create_user("root", "correct horse battery", Role::Admin, false, now)
        .unwrap();
    let sess = auth
        .start_session(&admin, IpAddr::V4(Ipv4Addr::LOCALHOST), now)
        .unwrap();
    let backend = Arc::new(CustomRoleBackend::new(Arc::clone(&auth)));
    let app = TestApp {
        router: crate::router(Arc::clone(&backend) as Shared, Arc::clone(&auth)),
        auth,
        cookie: format!("wrendns_session={}", sess.cookie),
        csrf: sess.csrf,
        bearer: String::new(),
    };
    (app, backend)
}

fn session_for(app: &TestApp, user: &wrendns_store::state::User) -> (String, String) {
    let sess = app
        .auth
        .start_session(user, IpAddr::V4(Ipv4Addr::LOCALHOST), auth_now())
        .unwrap();
    (format!("wrendns_session={}", sess.cookie), sess.csrf)
}

fn req_with_session(
    method: &str,
    path: &str,
    cookie: &str,
    csrf: &str,
    body: Option<&Value>,
) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("cookie", cookie);
    if method != "GET" && method != "HEAD" {
        b = b.header("x-csrf-token", csrf);
    }
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

// REQ: API-004 (T36.3 AC 1) — built-in presets `viewer`, `operator`, and `admin` behave
// identically to before and report `customRole: false` in `GET /api/v1/auth/me`.
#[tokio::test]
async fn api_004_ac1_builtin_presets_unchanged() {
    let (app, _) = custom_app();
    let now = auth_now();
    let viewer = app
        .auth
        .create_user("v1", "correct horse battery", Role::Viewer, false, now)
        .unwrap();
    let operator = app
        .auth
        .create_user("op1", "correct horse battery", Role::Operator, false, now)
        .unwrap();
    let (vc, vcsrf) = session_for(&app, &viewer);
    let (oc, ocsrf) = session_for(&app, &operator);

    // `/auth/me` reports `role`, `permissions`, and `customRole: false`.
    let (s, _, me_v) = send(
        &app,
        req_with_session("GET", "/api/v1/auth/me", &vc, &vcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{me_v}");
    assert_eq!(me_v["role"], "viewer");
    assert_eq!(me_v["customRole"], false);
    assert!(
        me_v["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("records:read"))
    );

    // Viewer can read records, cannot write records or list users.
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/records", &vc, &vcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let rec = json!({ "records": [{ "type": "A", "value": "192.0.2.5" }] });
    let (s, _, _) = send(
        &app,
        req_with_session("PUT", "/api/v1/records/foo.lan", &vc, &vcsrf, Some(&rec)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/users", &vc, &vcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Operator can write records and read secrets metadata, cannot manage roles or users.
    let (s, _, _) = send(
        &app,
        req_with_session("PUT", "/api/v1/records/foo.lan", &oc, &ocsrf, Some(&rec)),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/secrets", &oc, &ocsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/roles",
            &oc,
            &ocsrf,
            Some(&json!({ "name": "x", "permissions": ["records:read"] })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// REQ: API-004, CLU-010 (T36.3) — custom role REST CRUD, in-use deletion refusal, audit log,
// and N-1 `Feature::CustomRoles` gate on create and role assignment.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_roles_crud_in_use_conflict_and_gate() {
    let (app, backend) = custom_app();

    // GET /api/v1/roles returns 3 built-ins + object kinds catalog.
    let (s, _, list) = send(&app, app.signed_in("GET", "/api/v1/roles", Value::Null)).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"].as_array().unwrap().len(), 3);
    assert_eq!(
        list["kinds"].as_array().unwrap().len(),
        ObjectKind::ALL.len()
    );

    // Gate blocks creating a custom role when an older cluster member is present.
    *backend.gate_error.lock().unwrap() = Some(Problem::new(
        crate::problem::Code::UpgradeRequired,
        "node pi-b does not know custom roles",
    ));
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/roles",
            json!({
                "name": "dns-editor",
                "description": "Edits records",
                "permissions": ["records:read", "records:update"]
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required");

    // Clear gate -> create succeeds (201).
    *backend.gate_error.lock().unwrap() = None;
    let (s, _, created) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/roles",
            json!({
                "name": "DNS-Editor",
                "description": "Edits records",
                "permissions": ["records:update", "records:read"]
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["name"], "dns-editor");
    assert_eq!(created["builtin"], false);
    assert_eq!(
        created["permissions"],
        json!(["records:read", "records:update"])
    );

    // Built-in name refused (409), unknown permission refused (400).
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/roles",
            json!({ "name": "admin", "permissions": [] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/roles",
            json!({ "name": "bad-perm", "permissions": ["records:teleport"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // PATCH updates description & permissions.
    let (s, _, updated) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/roles/dns-editor",
            json!({
                "description": "Records + zones",
                "permissions": ["records:read", "records:update", "zones:read"]
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{updated}");
    assert_eq!(updated["description"], "Records + zones");
    assert_eq!(
        updated["permissions"],
        json!(["records:read", "records:update", "zones:read"])
    );

    // Gate blocks assigning a custom role via POST /api/v1/users, while built-ins still work.
    *backend.gate_error.lock().unwrap() = Some(Problem::new(
        crate::problem::Code::UpgradeRequired,
        "node pi-b does not know custom roles",
    ));
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/users",
            json!({
                "username": "bob",
                "password": "correct horse battery",
                "role": "dns-editor"
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required");

    // Clear gate -> assign custom role to bob.
    *backend.gate_error.lock().unwrap() = None;
    let (s, _, bob) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/users",
            json!({
                "username": "bob",
                "password": "correct horse battery",
                "role": "dns-editor"
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{bob}");
    assert_eq!(bob["role"], "dns-editor");
    let bob_id = bob["id"].as_i64().unwrap();

    // Unknown role rejected on user create.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/users",
            json!({
                "username": "ghost",
                "password": "correct horse battery",
                "role": "no-such-role"
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // DELETE while assigned -> 409 Conflict.
    let (s, _, v) = send(
        &app,
        app.signed_in("DELETE", "/api/v1/roles/dns-editor", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("1 user"), "{v}");

    // Reassign bob to viewer -> DELETE succeeds (204).
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{bob_id}"),
            json!({ "role": "viewer" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        app.signed_in("DELETE", "/api/v1/roles/dns-editor", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Audit records role.create, role.update, role.delete.
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("role."), None)
        .unwrap();
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"role.create"), "{actions:?}");
    assert!(actions.contains(&"role.update"), "{actions:?}");
    assert!(actions.contains(&"role.delete"), "{actions:?}");
}

// REQ: API-004 (T36.3 AC 2) — coarse upsert gate on entry node + primary create-vs-update
// enforcement using `role_name`, plus config-entries filtering, `secrets:read`, and fail-closed
// unknown roles.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_ac2_upsert_coarse_gate_and_primary_create_vs_update() {
    let (app, backend) = custom_app();
    let now = auth_now();

    app.auth
        .state()
        .create_role(
            "record-updater",
            "Updates existing records only",
            &[
                "records:read".into(),
                "records:update".into(),
                "secrets:read".into(),
            ],
            now,
        )
        .unwrap();
    app.auth
        .state()
        .create_role(
            "records-ro",
            "Read records only",
            &["records:read".into()],
            now,
        )
        .unwrap();

    let updater = app
        .auth
        .create_user_with_role("bob", "correct horse battery", "record-updater", false, now)
        .unwrap();
    let reader = app
        .auth
        .create_user_with_role("carol", "correct horse battery", "records-ro", false, now)
        .unwrap();
    // Simulate a user row referencing a role that no longer exists (must fail closed, NEVER Viewer).
    let orphan = app
        .auth
        .state()
        .create_user("orphan", "unused", "deleted-role", false, now)
        .unwrap();

    let (bc, bcsrf) = session_for(&app, &updater);
    let (cc, ccsrf) = session_for(&app, &reader);
    let (oc, ocsrf) = session_for(&app, &orphan);

    // `/auth/me` for custom role reports `customRole: true` and exact permissions.
    let (s, _, me) = send(
        &app,
        req_with_session("GET", "/api/v1/auth/me", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["role"], "record-updater");
    assert_eq!(me["customRole"], true);
    assert_eq!(
        me["permissions"],
        json!(["records:read", "records:update", "secrets:read"])
    );

    // Allowed reads vs denied reads.
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/records", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/secrets", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/clients", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/queries", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // `/api/v1/config/entries` filters to readable kinds and rejects denied `?kind=client`.
    let (s, _, entries) = send(
        &app,
        req_with_session("GET", "/api/v1/config/entries", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{entries}");
    let kinds: Vec<&str> = entries["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["record"]);
    let (s, _, _) = send(
        &app,
        req_with_session(
            "GET",
            "/api/v1/config/entries?kind=client",
            &bc,
            &bcsrf,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // PUT existing record succeeds (200) and forwards `role_name = Some("record-updater")`,
    // `role = Some(Role::Viewer)`.
    let rec = json!({ "records": [{ "type": "A", "value": "192.0.2.10" }] });
    let (s, _, v) = send(
        &app,
        req_with_session(
            "PUT",
            "/api/v1/records/existing.lan",
            &bc,
            &bcsrf,
            Some(&rec),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        backend.seen_role_names.lock().unwrap().last().cloned(),
        Some((Some(Role::Viewer), Some("record-updater".to_owned())))
    );

    // PUT new record is refused on primary (403, lacks `records:create`).
    let (s, _, v) = send(
        &app,
        req_with_session("PUT", "/api/v1/records/new.lan", &bc, &bcsrf, Some(&rec)),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("records:create"),
        "{v}"
    );

    // DELETE existing record is blocked at middleware (lacks `records:remove`).
    let (s, _, v) = send(
        &app,
        req_with_session("DELETE", "/api/v1/records/existing.lan", &bc, &bcsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("records:remove"),
        "{v}"
    );

    // Read-only custom role is blocked at coarse upsert gate before reaching backend.
    let before_seen = backend.seen_role_names.lock().unwrap().len();
    let (s, _, v) = send(
        &app,
        req_with_session(
            "PUT",
            "/api/v1/records/existing.lan",
            &cc,
            &ccsrf,
            Some(&rec),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(backend.seen_role_names.lock().unwrap().len(), before_seen);

    // Unknown/deleted role fails closed (EMPTY PermissionSet, NEVER Viewer!).
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/records", &oc, &ocsrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// REQ: API-004 (T36.3 AC 3) — both user tokens and agent tokens intersect live with their
// owner's current custom role permissions.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_ac3_token_intersection_user_and_agent_live() {
    let (app, _) = custom_app();
    let now = auth_now();

    app.auth
        .state()
        .create_role(
            "editor",
            "Records & clients editor",
            &[
                "records:read".into(),
                "records:update".into(),
                "clients:read".into(),
                "clients:update".into(),
            ],
            now,
        )
        .unwrap();
    app.auth
        .state()
        .create_role("ro-only", "Read only", &["records:read".into()], now)
        .unwrap();

    let editor = app
        .auth
        .create_user_with_role("ed", "correct horse battery", "editor", false, now)
        .unwrap();
    let ro_user = app
        .auth
        .create_user_with_role("ro", "correct horse battery", "ro-only", false, now)
        .unwrap();
    let (ec, ecsrf) = session_for(&app, &editor);
    let (rc, rcsrf) = session_for(&app, &ro_user);

    // Read-only custom role cannot create a `write` user token (403).
    let (s, _, _) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/tokens",
            &rc,
            &rcsrf,
            Some(&json!({ "name": "w", "scope": "write" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Editor cannot create an `admin` user token (403).
    let (s, _, _) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/tokens",
            &ec,
            &ecsrf,
            Some(&json!({ "name": "adm", "scope": "admin" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Create `read` and `write` user tokens for editor.
    let (s, _, v) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/tokens",
            &ec,
            &ecsrf,
            Some(&json!({ "name": "read-tok", "scope": "read" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let read_tok = v["token"].as_str().unwrap().to_owned();

    let (s, _, v) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/tokens",
            &ec,
            &ecsrf,
            Some(&json!({ "name": "write-tok", "scope": "write" })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let write_tok = v["token"].as_str().unwrap().to_owned();

    let rec = json!({ "records": [{ "type": "A", "value": "192.0.2.15" }] });

    // `read` token: can GET /records, cannot GET /queries (role lacks it), cannot PUT /records (scope strips write).
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/records")
            .header("authorization", format!("Bearer {read_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/queries")
            .header("authorization", format!("Bearer {read_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/records/existing.lan")
            .header("authorization", format!("Bearer {read_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // `write` token: can PUT existing record, cannot PUT new record (primary checks role).
    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/records/existing.lan")
            .header("authorization", format!("Bearer {write_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/records/brand-new.lan")
            .header("authorization", format!("Bearer {write_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Agent token creation for custom role: admin-only scopes and disjoint scopes refused.
    for bad_scope in [
        "cluster:admin",
        "ops:discovery_test",
        "config:write:dhcp",
        "querylog:read",
    ] {
        let (s, _, v) = send(
            &app,
            req_with_session(
                "POST",
                "/api/v1/tokens",
                &ec,
                &ecsrf,
                Some(&json!({ "name": "bad-ag", "kind": "agent", "scopes": [bad_scope] })),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "scope {bad_scope}: {v}");
    }

    // Create agent token with `config:read` + `config:write:records` (NOT `config:write:clients`).
    let (s, _, v) = send(
        &app,
        req_with_session(
            "POST",
            "/api/v1/tokens",
            &ec,
            &ecsrf,
            Some(&json!({
                "name": "rec-agent",
                "kind": "agent",
                "scopes": ["config:read", "config:write:records"]
            })),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent_tok = v["token"].as_str().unwrap().to_owned();

    // Agent token can PUT existing record with reason, CANNOT PUT client (token lacks scope).
    let (s, _, v) = send(
        &app,
        Request::put("/api/v1/records/existing.lan")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("x-wrendns-reason", "update existing")
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/clients/tv")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("x-wrendns-reason", "nope")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"match":["192.0.2.55"]}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Live update: admin removes `records:update` from `editor`; BOTH existing tokens lose it immediately!
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/roles/editor",
            json!({ "permissions": ["records:read", "clients:read"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/records/existing.lan")
            .header("authorization", format!("Bearer {write_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(
        &app,
        Request::put("/api/v1/records/existing.lan")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("x-wrendns-reason", "still trying")
            .header("content-type", "application/json")
            .body(Body::from(rec.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// REQ: API-004 (T36.3 AC 4; ADR-1049 point 5) — guarded routes (`/api/v1/guarded*`), admin routes,
// and `never_for_agents` routes ALWAYS return 403 even when a custom role explicitly names their
// kinds and verbs.
#[tokio::test]
async fn api_004_ac4_guarded_and_never_for_agents_always_403() {
    let (app, _) = custom_app();
    let now = auth_now();

    // Grant EVERY permission across all 48 kinds and all 4 verbs in a custom role.
    let all_perms = PermissionSet::preset(Role::Admin).to_wire_strings();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/roles",
            json!({
                "name": "all-perms-custom",
                "description": "Tests AC 4 boundary",
                "permissions": all_perms
            }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    let u = app
        .auth
        .create_user_with_role(
            "mallory",
            "correct horse battery",
            "all-perms-custom",
            false,
            now,
        )
        .unwrap();
    let (mc, mcsrf) = session_for(&app, &u);

    let guarded_and_admin_cases: &[(&str, &str, Option<Value>)] = &[
        ("GET", "/api/v1/guarded", None),
        (
            "POST",
            "/api/v1/guarded/listen/preview",
            Some(json!({ "value": {} })),
        ),
        (
            "POST",
            "/api/v1/guarded/listen",
            Some(json!({ "previewId": "p", "confirm": "x", "value": {} })),
        ),
        ("GET", "/api/v1/guarded/nodes/pi-a/api", None),
        (
            "PUT",
            "/api/v1/secrets/unifi",
            Some(json!({ "value": "secret-val" })),
        ),
        ("DELETE", "/api/v1/secrets/unifi", None),
        (
            "POST",
            "/api/v1/companions/discover",
            Some(json!({ "upstream": "https://192.0.2.50:8443" })),
        ),
        (
            "PATCH",
            "/api/v1/companions/xdr",
            Some(json!({ "label": "X" })),
        ),
        ("DELETE", "/api/v1/companions/xdr", None),
        (
            "POST",
            "/api/v1/roles",
            Some(json!({ "name": "escalated", "permissions": [] })),
        ),
        (
            "PATCH",
            "/api/v1/roles/all-perms-custom",
            Some(json!({ "description": "hacked" })),
        ),
        ("DELETE", "/api/v1/roles/all-perms-custom", None),
        ("GET", "/api/v1/users", None),
        ("GET", "/api/v1/audit", None),
        ("POST", "/api/v1/backup", Some(json!({}))),
        (
            "PUT",
            "/api/v1/groups/default/sources",
            Some(json!({ "networks": [] })),
        ),
        ("POST", "/api/v1/lists/prune", Some(json!({ "lists": [] }))),
    ];

    for (method, path, body) in guarded_and_admin_cases {
        let (s, _, v) = send(
            &app,
            req_with_session(method, path, &mc, &mcsrf, body.as_ref()),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "custom role must get 403 on {method} {path}, got {s}: {v}"
        );
    }
}

// REQ: API-004 (T36.3) — MCP read-only `list_roles` tool works with `config:read`, and all
// role mutation routes are refused for agent tokens (`403 agent_not_allowed`).
#[tokio::test]
async fn api_004_mcp_list_roles_and_agent_writes_forbidden() {
    let (app, _) = custom_app();
    let now = auth_now();
    app.auth
        .state()
        .create_role("dns-editor", "Local records", &["records:read".into()], now)
        .unwrap();

    // Agent route table & never_for_agents checks.
    assert_eq!(
        crate::auth::agent::required(&Method::GET, "/api/v1/roles"),
        crate::auth::agent::Need::Scope("config:read")
    );
    assert_eq!(
        crate::auth::agent::required(&Method::GET, "/api/v1/roles/dns-editor"),
        crate::auth::agent::Need::Scope("config:read")
    );
    for (m, p) in [
        (Method::POST, "/api/v1/roles"),
        (Method::PATCH, "/api/v1/roles/dns-editor"),
        (Method::PUT, "/api/v1/roles/dns-editor"),
        (Method::DELETE, "/api/v1/roles/dns-editor"),
    ] {
        assert!(crate::auth::agent::never_for_agents(&m, p), "{m} {p}");
    }

    // Create an admin agent token with `config:read`.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            json!({ "name": "mcp-bot", "kind": "agent", "scopes": ["config:read"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent_tok = v["token"].as_str().unwrap().to_owned();

    // Agent write to /api/v1/roles returns 403 agent_not_allowed.
    let (s, _, v) = send(
        &app,
        Request::post("/api/v1/roles")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("x-wrendns-reason", "try")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"x","permissions":[]}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "agent_not_allowed");

    // MCP `list_roles` tool lists all roles and reads one role by name.
    let tool = crate::mcp::tools()
        .into_iter()
        .find(|t| t.name == "list_roles")
        .expect("list_roles MCP tool registered");
    assert!(tool.description.starts_with("Read-only."));

    let rpc = |body: Value| {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent_tok}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(
        &app,
        rpc(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_roles", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["isError"], false, "{v}");
    let items = v["result"]["structuredContent"]["roles"]["items"]
        .as_array()
        .unwrap();
    assert!(items.iter().any(|r| r["name"] == "dns-editor"), "{items:?}");

    let (s, _, v) = send(
        &app,
        rpc(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_roles", "arguments": { "name": "dns-editor" } }
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(
        v["result"]["structuredContent"]["role"]["name"],
        "dns-editor"
    );
}

// REQ: API-004 (T36.3; ADR-1049 points 2, 5) — hosted OIDC subjects can hold custom roles, block
// role deletion while assigned, and have their custom permissions intersected live with `max_role`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_hosted_subject_custom_role_and_max_role_cap() {
    let (app, _) = custom_app();
    let now = auth_now();

    app.auth
        .state()
        .create_role(
            "hosted-editor",
            "Records editor",
            &["records:read".into(), "records:update".into()],
            now,
        )
        .unwrap();
    let hs = app
        .auth
        .state()
        .upsert_hosted_subject(
            "sub-custom-1",
            "https://issuer.wrendns.test",
            "hosted-editor",
            Some("h@example.com"),
            false,
            "root",
            now,
        )
        .unwrap();

    // Deleting `hosted-editor` is refused (409) because 1 hosted subject holds it.
    let (s, _, v) = send(
        &app,
        app.signed_in("DELETE", "/api/v1/roles/hosted-editor", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("1 hosted subject"),
        "{v}"
    );

    // Configure the hosted OIDC provider so `active_user` recognizes hosted accounts.
    let fetch: crate::auth::oidc::Fetch =
        Arc::new(|_| Box::pin(async { Err("no network in test".to_owned()) }));
    app.auth.set_oidc(crate::auth::oidc::Oidc::new(
        crate::auth::oidc::OidcSettings {
            public_url: String::new(),
            providers: vec![crate::auth::oidc::ProviderSettings {
                id: crate::auth::HOSTED_PROVIDER_ID.to_owned(),
                name: crate::auth::hosted::HOSTED_PROVIDER_NAME.to_owned(),
                issuer: "https://issuer.wrendns.test".to_owned(),
                client_id: "wrendns-node-test".to_owned(),
                client_secret: None,
                scopes: vec!["openid".into(), "email".into()],
                username_claim: "email".into(),
                groups_claim: String::new(),
                roles: Vec::new(),
                default_role: None,
                require_verified_email: false,
                hosted: Some(crate::auth::HostedProviderConfig {
                    tenant_id: "101112131415161718191a1b1c1d1e1f".to_owned(),
                    slug: "home".to_owned(),
                    suffix: "wrendns.cloud".to_owned(),
                    node_name: Some("pi1".to_owned()),
                    scheme: "https".to_owned(),
                }),
            }],
            mcp: None,
        },
        fetch,
    ));

    // Cap hosted `max_role` to `viewer`, open a hosted OIDC session for `sub-custom-1`.
    app.auth
        .state()
        .update_hosted_settings(Some("viewer"), None, None)
        .unwrap();

    let user = app
        .auth
        .ensure_hosted_user(&hs, "hosted-editor", now)
        .unwrap();
    let sess = app
        .auth
        .start_session_with_meta(
            &user,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            now,
            SessionMeta {
                origin: "lan",
                auth_kind: "hosted_oidc",
                host_class: "direct",
                node_factor_verified: false,
                made_on_lan: true,
                hosted_subject: Some("sub-custom-1"),
            },
        )
        .unwrap();
    let cookie = format!("wrendns_session={}", sess.cookie);

    // `records:read` survives `max_role = viewer`, while `records:update` is stripped!
    let (s, _, _) = send(
        &app,
        req_with_session("GET", "/api/v1/records", &cookie, &sess.csrf, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let rec = json!({ "records": [{ "type": "A", "value": "192.0.2.88" }] });
    let (s, _, _) = send(
        &app,
        req_with_session(
            "PUT",
            "/api/v1/records/existing.lan",
            &cookie,
            &sess.csrf,
            Some(&rec),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}
