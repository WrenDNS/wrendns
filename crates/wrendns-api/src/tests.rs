use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use super::*;

mod agt_904_assistant;
mod api_004_custom_roles;
mod api_906_companions;
mod api_910_updates;
mod cld_901_relay;
mod cld_902_cloud_api;
mod dsc_001_device_backups;
mod flt_901_content;
mod obs_901_map;
mod obs_902_geoip;
mod obs_907_compare;
mod ops_008_dhcp_mcp;
mod t36_6_hosted_auth;

/// Records what it was asked for; returns fixed data.
#[derive(Default)]
pub(crate) struct Fake {
    seen: Arc<Mutex<Vec<String>>>,
    /// REQ: OBS-014 — acknowledged finding IDs.
    acks: Mutex<Vec<String>>,
    /// REQ: OBS-033 — markers written.
    notes: Mutex<Vec<crate::model::Annotation>>,
    /// REQ: OPS-011 — the fake's one pseudonym map has been handed out.
    map_taken: std::sync::atomic::AtomicBool,
    /// REQ: API-005 (T24.10) — minutes blocking is paused for everyone, while it is.
    paused: Mutex<Option<u32>>,
    /// REQ: OBS-901 — the map's settings (`None`: no map) and what every node reports.
    map: Mutex<(Option<crate::map::MapSettings>, crate::map::MapParts)>,
    /// REQ: OBS-902 - the GeoIP database's status (`None`: this backend keeps none) and the
    /// countries it answers by address.
    geoip: Mutex<Option<FakeGeoip>>,
    /// REQ: FLT-004 (T24.28) - lists where `quiet` nearly duplicates `ads`, for the prune tests.
    prunable: std::sync::atomic::AtomicBool,
    /// REQ: FLT-901 (T24.29) - the groups the category tests read, and the memory limit the node
    /// reports (0: unknown). Group writes succeed while there are groups.
    cat_groups: Mutex<Vec<GroupInfo>>,
    cat_memory: std::sync::atomic::AtomicU64,
    /// REQ: FLT-901 - the group entries `config_entries("group")` answers (when not empty).
    cat_entries: Mutex<Vec<crate::model::ConfigEntry>>,
    /// REQ: API-010 - a group write that takes this many ms and then records itself in
    /// `slow_done` (0: it answers at once): the "client hung up" test.
    slow_ms: std::sync::atomic::AtomicU64,
    slow_done: Arc<Mutex<Vec<String>>>,
    /// REQ: API-910 (T43.6) - the update operations the routes handed to the backend.
    update_calls: Mutex<Vec<crate::updates_api::UpdateCall>>,
    /// REQ: API-910 (T43.6 AC 4) - the OIDC proof begins, provider returns and codes handed to the
    /// backend, and what a return answers (`None`: performed).
    oidc_begins: Mutex<Vec<crate::updates_api::UpdateOidcBegin>>,
    oidc_returns: Mutex<Vec<crate::updates_api::UpdateOidcCallback>>,
    oidc_answer: Mutex<Option<Result<crate::updates_api::UpdateOidcReturn, Problem>>>,
    code_calls: Mutex<Vec<crate::updates_api::UpdateCodeCall>>,
    /// REQ: OPS-008, AGT-007 (T51.9) — controllable DHCP state and privacy level for MCP tests.
    dhcp_privacy: std::sync::atomic::AtomicU8,
    dhcp_leases_override: Mutex<Option<Vec<DhcpLease>>>,
    dhcp_status_override: Mutex<Option<crate::dhcp_api::DhcpStatusResponse>>,
    dhcp_obs_override: Mutex<Option<crate::dhcp_api::DhcpObservationsResponse>>,
    /// REQ: DSC-001 (T50.1, T50.2) — mock UniFi config backups in tests.
    device_backup_list: Mutex<Option<crate::device_backups_api::DeviceBackupListResponse>>,
    device_backup_diff: Mutex<Option<crate::device_backups_api::DeviceBackupDiffResponse>>,
    /// REQ: CLD-901, CLD-902 (T36.5) — controllable WrenDNS Cloud state for API/MCP tests.
    cloud_state: Mutex<Option<crate::cloud_api::CloudStatus>>,
    cloud_calls: Mutex<Vec<String>>,
    /// REQ: CLD-903 — what the nodes know of the DNS site's devices, and the members that say nothing.
    hosted_use: Mutex<(crate::cloud_api::HostedUse, Vec<String>)>,
    /// REQ: API-004, CLD-902 (T36.6 AC 10) — accept `ManagedKind::Rule` writes when set.
    rules_ok: std::sync::atomic::AtomicBool,
    /// REQ: API-906 (T31.20) — companion entries and enabled origins served by the fake backend.
    companions: Mutex<Vec<crate::companions_api::CompanionEntry>>,
    companion_origins: Mutex<Vec<String>>,
}

/// What the fake's primary did: the rollout `r1`, performed on `pi-a` for `pi-b`.
fn fake_done(by: &str, state: &str, proof: &str) -> crate::updates_api::UpdateDone {
    crate::updates_api::UpdateDone {
        rollout: crate::updates_api::UpdateRolloutInfo {
            id: "r1".into(),
            state: state.into(),
            reason: String::new(),
            target_version: "1.4.0".into(),
            target_commit: "abc1234".into(),
            channel: "stable".into(),
            by: by.into(),
            entry_node: "pi-b".into(),
            why: String::new(),
            bake_secs: 300,
            started_unix_seconds: NOW,
            advanced_unix_seconds: NOW,
            current: 1,
            steps: Vec::new(),
        },
        primary: "pi-a".into(),
        entry: "pi-b".into(),
        proof: proof.into(),
    }
}

/// The GeoIP database the fake reports: its status and the country of each address prefix.
type FakeGeoip = (crate::model::GeoipStatus, Vec<(std::net::IpAddr, String)>);

/// The one finding the fake reports.
fn fake_finding_id() -> String {
    crate::model::anomaly_id("rate_spike", "192.168.1.20", None, NOW - 3600, 3600)
}

const NOW: u64 = 1_791_072_000;

impl Backend for Fake {
    fn hosted_use(&self) -> crate::cloud_api::HostedUse {
        self.hosted_use.lock().unwrap().0.clone()
    }
    fn own_certificates(&self) -> Vec<crate::cloud_api::CloudCertificate> {
        vec![crate::cloud_api::CloudCertificate {
            node_id: "00000000000000aa".into(),
            node: Some("pi-a".into()),
            removed: true,
            site: "example-dns.wrendns.net".into(),
            key_sha256: "ab".repeat(32),
            asked_at: NOW,
            heard_at: NOW,
            ..crate::cloud_api::CloudCertificate::default()
        }]
    }
    fn missing_nodes(&self) -> Vec<String> {
        self.hosted_use.lock().unwrap().1.clone()
    }
    fn now_unix_seconds(&self) -> u64 {
        NOW
    }
    fn privacy_level(&self) -> u8 {
        self.dhcp_privacy.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn dhcp_leases(&self) -> Vec<DhcpLease> {
        self.dhcp_leases_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default()
    }
    fn dhcp_status(&self) -> crate::dhcp_api::DhcpStatusResponse {
        self.dhcp_status_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default()
    }
    fn dhcp_observations(&self) -> crate::dhcp_api::DhcpObservationsResponse {
        self.dhcp_obs_override
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default()
    }
    fn list_device_backups(
        &self,
        router: &str,
    ) -> BoxFuture<Result<crate::device_backups_api::DeviceBackupListResponse, Problem>> {
        let resp = self
            .device_backup_list
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| crate::device_backups_api::DeviceBackupListResponse {
                router: router.to_owned(),
                max_versions: 50,
                ..Default::default()
            });
        Box::pin(std::future::ready(Ok(resp)))
    }
    fn diff_device_backups(
        &self,
        router: &str,
        device_key: &str,
        from: u64,
        to: u64,
    ) -> BoxFuture<Result<crate::device_backups_api::DeviceBackupDiffResponse, Problem>> {
        let resp = self
            .device_backup_diff
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| crate::device_backups_api::DeviceBackupDiffResponse {
                router: router.to_owned(),
                device_key: device_key.to_owned(),
                from_version: from,
                to_version: to,
                ..Default::default()
            });
        Box::pin(std::future::ready(Ok(resp)))
    }
    fn snapshot_device_backups(
        &self,
        router: &str,
    ) -> BoxFuture<Result<crate::device_backups_api::DeviceBackupSnapshotResponse, Problem>> {
        let r = router.to_owned();
        Box::pin(std::future::ready(Ok(
            crate::device_backups_api::DeviceBackupSnapshotResponse {
                router: r,
                stored_count: 1,
                unchanged_count: 0,
                controller_version: Some(1),
            },
        )))
    }
    fn delete_device_backups(&self, _router: &str) -> BoxFuture<Result<u64, Problem>> {
        Box::pin(std::future::ready(Ok(2)))
    }
    fn cloud_backend(&self) -> Option<&dyn crate::cloud_api::CloudBackend> {
        Some(self)
    }
    // REQ: API-910 (T43.6) - the update routes: the call is recorded and answered as performed.
    fn update_operate(
        &self,
        call: crate::updates_api::UpdateCall,
    ) -> BoxFuture<Result<crate::updates_api::UpdateDone, Problem>> {
        self.update_calls.lock().unwrap().push(call.clone());
        let proof = call
            .proof
            .as_ref()
            .map(|p| {
                if p.totp.is_empty() {
                    "password"
                } else {
                    "password_totp"
                }
            })
            .unwrap_or_default()
            .to_owned();
        Box::pin(async move {
            let state = if call.op == crate::updates_api::UpdateOp::Cancel {
                "cancelled"
            } else {
                "running"
            };
            Ok(fake_done(&call.by, state, &proof))
        })
    }
    // REQ: API-910 (T43.6 AC 4) - an OIDC proof's begin: recorded, answered with a provider URL.
    fn update_proof_begin(
        &self,
        begin: crate::updates_api::UpdateOidcBegin,
    ) -> BoxFuture<Result<String, Problem>> {
        self.oidc_begins.lock().unwrap().push(begin);
        Box::pin(async { Ok("https://idp.test/authorize?state=upd_00".to_owned()) })
    }
    fn update_proof_callback(
        &self,
        callback: crate::updates_api::UpdateOidcCallback,
    ) -> BoxFuture<Result<crate::updates_api::UpdateOidcReturn, Problem>> {
        self.oidc_returns.lock().unwrap().push(callback);
        let answer = self.oidc_answer.lock().unwrap().clone().unwrap_or_else(|| {
            Ok(crate::updates_api::UpdateOidcReturn::Done(Box::new(
                crate::updates_api::UpdateProofDone {
                    done: fake_done("root", "running", "oidc"),
                    op: "retry".into(),
                    node: Some("pi-c".into()),
                    by: "root".into(),
                },
            )))
        });
        Box::pin(async move { answer })
    }
    fn update_proof_code(
        &self,
        call: crate::updates_api::UpdateCodeCall,
    ) -> BoxFuture<Result<crate::updates_api::UpdateProofDone, Problem>> {
        let by = call.by.clone();
        self.code_calls.lock().unwrap().push(call);
        Box::pin(async move {
            Ok(crate::updates_api::UpdateProofDone {
                done: fake_done(&by, "running", "oidc_totp"),
                op: "start".into(),
                node: None,
                by,
            })
        })
    }
    // REQ: OBS-901 — the map the test sets up.
    fn map_settings(&self) -> Option<crate::map::MapSettings> {
        self.map.lock().unwrap().0
    }
    fn map_part(&self) -> Option<crate::map::MapPart> {
        self.map.lock().unwrap().1.parts.first().cloned()
    }
    fn config_entries(&self, kind: Option<&str>) -> Vec<crate::model::ConfigEntry> {
        if kind == Some("list") && self.prunable.load(std::sync::atomic::Ordering::SeqCst) {
            return ["ads", "quiet", "mine"]
                .iter()
                .map(|n| crate::model::ConfigEntry {
                    kind: "list".into(),
                    name: (*n).into(),
                    source: "file".into(),
                    definition: Some(serde_json::json!({
                        "name": n, "url": "https://lists.example/x", "enabled": true
                    })),
                    redacted: Vec::new(),
                    credential_issues: Vec::new(),
                    set_by_file: Vec::new(),
                    answering: None,
                })
                .collect();
        }
        if kind == Some("group") {
            return self.cat_entries.lock().unwrap().clone();
        }
        // REQ: AGT-904 - the assistant's settings, off with a cap, as a file sets them.
        if kind == Some("assistant") {
            return vec![crate::model::ConfigEntry {
                kind: "assistant".into(),
                name: "default".into(),
                source: "file".into(),
                definition: Some(serde_json::json!({
                    "enabled": false, "monthly_cap_usd": 5.0, "conversation_budget_usd": 0.5
                })),
                redacted: Vec::new(),
                credential_issues: Vec::new(),
                set_by_file: Vec::new(),
                answering: None,
            }];
        }
        if kind != Some("map") {
            return Vec::new();
        }
        vec![crate::model::ConfigEntry {
            kind: "map".into(),
            name: "default".into(),
            source: "file".into(),
            definition: serde_json::to_value(wrendns_config::MapConfig::default()).ok(),
            redacted: Vec::new(),
            credential_issues: Vec::new(),
            set_by_file: Vec::new(),
            answering: None,
        }]
    }
    fn map_parts(&self) -> crate::map::MapParts {
        self.map.lock().unwrap().1.clone()
    }
    // REQ: OBS-902 (T26.4) - the GeoIP database the test sets up.
    fn geoip_status(&self) -> Option<crate::model::GeoipStatus> {
        self.geoip.lock().unwrap().as_ref().map(|g| g.0.clone())
    }
    fn geoip_update(&self, edition: &str) -> Result<crate::model::GeoipStatus, Problem> {
        self.seen.lock().unwrap().push(if edition == "country" {
            "geoip update".into()
        } else {
            format!("geoip update {edition}")
        });
        self.geoip_status()
            .ok_or_else(|| Problem::not_found("no database"))
    }
    fn geoip_check(&self, edition: &str) -> Result<crate::model::GeoipCheck, Problem> {
        self.seen.lock().unwrap().push(if edition == "country" {
            "geoip check".into()
        } else {
            format!("geoip check {edition}")
        });
        Ok(crate::model::GeoipCheck {
            url: Some("https://mirror.example/db.csv.gz".into()),
            size_bytes: Some(4_900_000),
            inflated_estimate_bytes: Some(39_200_000),
            need_bytes: Some(120_000_000),
            min_free_bytes: Some(67_108_864),
            free_bytes: Some(5_000_000_000),
            free_checked: true,
            max_size_bytes: 2_147_483_648,
            ok: true,
            code: None,
            detail: None,
            dir: "/var/lib/wrendns/geoip".into(),
            dir_writable: true,
        })
    }
    fn geoip_delete(&self, edition: &str) -> Result<crate::model::GeoipStatus, Problem> {
        self.seen.lock().unwrap().push(if edition == "country" {
            "geoip delete".into()
        } else {
            format!("geoip delete {edition}")
        });
        self.geoip_status()
            .ok_or_else(|| Problem::not_found("no database"))
    }
    fn geoip_upload_begin(
        &self,
        edition: &str,
        announced_bytes: Option<u64>,
    ) -> Result<Box<dyn crate::GeoipUpload>, Problem> {
        const FAKE_MAX: u64 = 1024;
        struct FakeUpload {
            seen: Arc<Mutex<Vec<String>>>,
            status: crate::model::GeoipStatus,
            edition: String,
            len: u64,
        }
        impl crate::GeoipUpload for FakeUpload {
            fn chunk(&mut self, data: &[u8]) -> Result<(), Problem> {
                self.len = self.len.saturating_add(data.len() as u64);
                if self.len > FAKE_MAX {
                    return Err(Problem::new(
                        crate::problem::Code::BodyTooLarge,
                        "too_large: exceeds fake limit",
                    ));
                }
                Ok(())
            }
            fn finish(self: Box<Self>) -> Result<crate::model::GeoipStatus, Problem> {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("geoip upload {} {}", self.edition, self.len));
                Ok(self.status)
            }
        }
        if self.geoip.lock().unwrap().is_none() {
            return Err(Problem::not_found("no database"));
        }
        if announced_bytes.is_some_and(|n| n > FAKE_MAX) {
            return Err(Problem::new(
                crate::problem::Code::BodyTooLarge,
                "too_large: exceeds fake limit",
            ));
        }
        let status = self
            .geoip_status()
            .ok_or_else(|| Problem::not_found("no database"))?;
        Ok(Box::new(FakeUpload {
            seen: Arc::clone(&self.seen),
            status,
            edition: edition.to_owned(),
            len: 0,
        }))
    }
    // REQ: OBS-902 (T26.12) - 203.0.113.0/24 is in Amsterdam; 192.0.2.250 stands for "the privacy
    // level is above 0" and 192.0.2.251 for "the budget ran out"; the rest have no entry.
    fn geoip_place(&self, ips: &[std::net::IpAddr]) -> crate::locate::PlaceAnswer {
        use crate::locate::{PlaceAnswer, PlaceState};
        self.seen
            .lock()
            .unwrap()
            .push(format!("place {}", ips.len()));
        let has = |s: &str| ips.contains(&s.parse().unwrap());
        if has("192.0.2.250") {
            return PlaceAnswer {
                state: PlaceState::Privacy,
                ..PlaceAnswer::default()
            };
        }
        PlaceAnswer {
            state: PlaceState::Ready,
            budget: has("192.0.2.251"),
            places: ips
                .iter()
                .map(|ip| {
                    ip.to_string()
                        .starts_with("203.0.113.")
                        .then(|| crate::model::QueryLocation {
                            country: Some("NL".into()),
                            city: Some("Amsterdam".into()),
                            lat: Some(52.37),
                            lon: Some(4.89),
                            db: "fake 2026-11".into(),
                            ..crate::model::QueryLocation::default()
                        })
                })
                .collect(),
        }
    }
    fn geoip_locate(&self, ips: &[std::net::IpAddr]) -> crate::map::GeoAnswer {
        let g = self.geoip.lock().unwrap();
        let Some((status, table)) = g.as_ref() else {
            return crate::map::GeoAnswer::default();
        };
        if !status.enabled {
            return crate::map::GeoAnswer::default();
        }
        let attribution = (!status.attribution.is_empty()).then(|| status.attribution.clone());
        if status.state != "ready" {
            return crate::map::GeoAnswer {
                state: crate::map::GeoState::Missing,
                attribution,
                ..crate::map::GeoAnswer::default()
            };
        }
        crate::map::GeoAnswer {
            state: crate::map::GeoState::Ready,
            home: Some("NL".into()),
            countries: ips
                .iter()
                .map(|ip| {
                    table
                        .iter()
                        .find(|(a, _)| crate::map::prefix_of(*a) == crate::map::prefix_of(*ip))
                        .map(|(_, c)| c.clone())
                })
                .collect(),
            attribution,
            ..crate::map::GeoAnswer::default()
        }
    }
    // REQ: API-007 (T24.18) — the test backend discards any plan (a real one answers 404 for a plan
    // it doesn't hold; the idempotency test needs a first answer that succeeds).
    fn pihole_import_discard(&self, id: &str, by: &str) -> Result<serde_json::Value, Problem> {
        let _ = (id, by);
        Ok(serde_json::json!({ "discarded": true }))
    }
    // REQ: API-007 (ADR-940) — a plan whose change is stored but whose reload fails: the test
    // backend says so (`applied: false`), and the API audits the change before it answers 500.
    fn pihole_import_apply(
        &self,
        id: String,
        by: String,
    ) -> crate::BoxFuture<Result<serde_json::Value, Problem>> {
        let _ = by;
        Box::pin(async move {
            if id == "reload-fails" {
                return Ok(serde_json::json!({
                    "applied": false, "configVersion": 3, "added": 1, "changed": 0,
                    "skipped": 0, "entries": 1, "counts": "1 upstreams", "source": "v5"
                }));
            }
            Err(Problem::unavailable(
                "importing a Pi-hole configuration isn't available on this node",
            ))
        })
    }
    // REQ: FLT-017 — the map rule writes reach the backend as managed writes.
    #[allow(clippy::too_many_lines)]
    fn write_managed(
        &self,
        w: crate::ManagedWrite,
    ) -> crate::BoxFuture<Result<crate::model::ConfigChange, Problem>> {
        self.seen.lock().unwrap().push(format!(
            "managed {:?} {} {}{}",
            w.kind,
            w.name,
            w.body.as_ref().map(ToString::to_string).unwrap_or_default(),
            w.expect
                .map_or_else(String::new, |v| format!(" expect={v}"))
        ));
        if w.kind == crate::ManagedKind::Group && !self.cat_groups.lock().unwrap().is_empty() {
            let applied = !w.dry_run;
            let slow = self.slow_ms.load(std::sync::atomic::Ordering::SeqCst);
            let (done, name) = (Arc::clone(&self.slow_done), w.name.clone());
            return Box::pin(async move {
                if slow > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
                    done.lock().unwrap().push(name);
                }
                Ok(crate::model::ConfigChange {
                    applied,
                    config_version: 7,
                    before: None,
                    after: None,
                    recent_queries: 0,
                    impact: String::new(),
                    warnings: Vec::new(),
                    keep_in_git: None,
                    simulation: None,
                    node: None,
                })
            });
        }
        if w.kind == crate::ManagedKind::List
            && self.prunable.load(std::sync::atomic::Ordering::SeqCst)
        {
            return Box::pin(async {
                Ok(crate::model::ConfigChange {
                    applied: true,
                    config_version: 7,
                    before: None,
                    after: None,
                    recent_queries: 0,
                    impact: String::new(),
                    warnings: Vec::new(),
                    keep_in_git: None,
                    simulation: None,
                    node: None,
                })
            });
        }
        // REQ: OPS-008, AGT-007 (T51.9) — DHCP reservation plan/apply test support.
        if w.kind == crate::ManagedKind::DhcpReservation {
            let applied = !w.dry_run;
            let after = w.body.clone();
            return Box::pin(async move {
                Ok(crate::model::ConfigChange {
                    applied,
                    config_version: 7,
                    before: None,
                    after,
                    recent_queries: 0,
                    impact: "Stored and shared by the cluster with no restart.".into(),
                    warnings: Vec::new(),
                    keep_in_git: None,
                    simulation: None,
                    node: None,
                })
            });
        }
        // REQ: OBS-007, API-905 - the dnstap settings: the plan is at version 7, nothing widens.
        if w.kind == crate::ManagedKind::TelemetryDnstap {
            let applied = !w.dry_run;
            return Box::pin(async move {
                Ok(crate::model::ConfigChange {
                    applied,
                    config_version: 7,
                    before: Some(serde_json::json!({})),
                    after: Some(serde_json::json!({})),
                    recent_queries: 0,
                    impact: String::new(),
                    warnings: Vec::new(),
                    keep_in_git: None,
                    simulation: None,
                    node: None,
                })
            });
        }
        if w.kind == crate::ManagedKind::Rule
            && self.rules_ok.load(std::sync::atomic::Ordering::SeqCst)
        {
            let applied = !w.dry_run;
            return Box::pin(async move {
                Ok(crate::model::ConfigChange {
                    applied,
                    config_version: 8,
                    before: None,
                    after: Some(serde_json::json!({"ok": true})),
                    recent_queries: 0,
                    impact: String::new(),
                    warnings: Vec::new(),
                    keep_in_git: None,
                    simulation: None,
                    node: None,
                })
            });
        }
        Box::pin(async { Err(Problem::unavailable("recorded")) })
    }
    fn annotations(&self, f: &crate::model::AnnotationFilter) -> Vec<crate::model::Annotation> {
        let mut v: Vec<_> = self
            .notes
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.t_unix_ms >= f.from_ms && a.t_unix_ms < f.to_ms)
            .cloned()
            .collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.t_unix_ms));
        v.truncate(f.limit);
        v
    }
    fn annotate(&self, a: crate::model::Annotation) -> Result<crate::model::Annotation, Problem> {
        self.notes.lock().unwrap().push(a.clone());
        Ok(a)
    }
    // REQ: FLT-004 — two enabled lists and a disabled one; queuing is recorded.
    fn lists_refresh(
        &self,
        w: crate::ListsRefreshWrite,
    ) -> crate::BoxFuture<Result<crate::model::ListsRefreshResult, Problem>> {
        let configured = [
            ("hagezi".to_owned(), true),
            ("old".to_owned(), false),
            ("mine".to_owned(), true),
        ];
        let r = crate::lists_api::answer(
            &configured,
            &w,
            Some("test".into()),
            |_| false,
            |names| {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("lists_refresh {names:?} by {}", w.by));
            },
        );
        Box::pin(async move { r })
    }
    // REQ: DSC-004 (ADR-1002) - one agent, "gateway"; a second real test of it is refused.
    fn snmp_test(
        &self,
        w: crate::SnmpTestWrite,
    ) -> crate::BoxFuture<Result<crate::model::SnmpTestResult, Problem>> {
        let mut seen = self.seen.lock().unwrap();
        let again = seen
            .iter()
            .any(|s| s.starts_with("snmp_test gateway dry=false"));
        seen.push(format!(
            "snmp_test {} dry={} by {}",
            w.agent, w.dry_run, w.by
        ));
        let r = if w.agent != "gateway" {
            Err(
                Problem::not_found(format!("no SNMP agent named `{}`", w.agent))
                    .hint("Agents: gateway."),
            )
        } else if again && !w.dry_run {
            Err(Problem::new(
                crate::problem::Code::RateLimited,
                "`gateway` was tested less than a minute ago",
            )
            .retry_after(30))
        } else {
            Ok(crate::model::SnmpTestResult {
                agent: w.agent.clone(),
                dry_run: w.dry_run,
                ok: true,
                oids: vec![crate::model::SnmpTestOid {
                    table: "arp".into(),
                    part: "arp".into(),
                    alternative: "ipNetToPhysicalTable".into(),
                    probe_oid: "1.3.6.1.2.1.4.35.1.4".into(),
                    columns: vec!["1.3.6.1.2.1.4.35.1.4".into()],
                }],
                capability: (!w.dry_run).then(|| crate::model::AgentCapability {
                    probed_unix: NOW,
                    level: "authPriv".into(),
                    ..Default::default()
                }),
                error: None,
                duration_ms: None,
                node: Some("test".into()),
                note: "n".into(),
            })
        };
        Box::pin(async move { r })
    }
    fn probes(&self) -> Vec<crate::model::ProbeResult> {
        let one = |target: &str, proto: &str, skipped: Option<&str>| crate::model::ProbeResult {
            target: target.to_owned(),
            proto: proto.to_owned(),
            listener: true,
            skipped: skipped.map(str::to_owned),
            ..Default::default()
        };
        vec![
            {
                let mut p = one("https://192.168.1.2:443/secret-doh-path", "doh", None);
                p.cert_error = Some("/etc/wrendns/tls/dns.pem: not found".to_owned());
                p
            },
            one(
                "tls://192.168.1.2:853",
                "dot",
                Some("it requires a PROXY protocol header, which probes don't send"),
            ),
        ]
    }
    fn answers_notice_pending(&self, admin: &str) -> bool {
        !self
            .seen
            .lock()
            .unwrap()
            .contains(&format!("dismissed query_log_answers {admin}"))
    }
    fn dismiss_notice(&self, id: &str, admin: &str) -> Result<(), Problem> {
        if id != "query_log_answers" {
            return Err(Problem::not_found(format!("no notice `{id}`")));
        }
        self.seen
            .lock()
            .unwrap()
            .push(format!("dismissed {id} {admin}"));
        Ok(())
    }
    fn system_info(&self) -> SystemInfo {
        SystemInfo {
            version: "0.1.0".into(),
            node: "test".into(),
            role: "all".into(),
            uptime_seconds: 5,
            started_at: "2026-10-04T00:00:00.000Z".into(),
            starts: 1,
            unclean_starts: 0,
            listeners: vec!["udp://0.0.0.0:53".into()],
            listener_access: vec![crate::model::ListenerAccess {
                listener: "doh://192.168.1.2:443".into(),
                require_client_id: false,
                setting: "unset".into(),
                gated_by_default: false,
                public_address: false,
                wildcard_bind: false,
                default_on: false,
                default_reason: "off, because it binds a private address".into(),
                public_exposure: false,
                can_carry_key: true,
                tls_cert: Some("/etc/wrendns/tls/dns.pem".into()),
                tls_key: Some("/etc/wrendns/tls/dns.key".into()),
                path: Some("/dns-query".into()),
                max_connections: Some(512),
                max_connections_per_address: Some(16),
                proxy_protocol: Some(true),
                tls_cert_name: Some("dns.pem".into()),
            }],
            query_log: true,
            record_answers: false,
            answers_notice: false,
            filter_snapshot: Some(3),
            filter_names: 42,
            client_ips_masked: None,
            cluster: None,
            addresses: Vec::new(),
            api: Some(crate::model::ApiInfo {
                listen: "0.0.0.0:8053".into(),
                scheme: "https".into(),
                certificate: Some("self-signed".into()),
                trusted_proxies: vec!["10.0.0.0/8".into()],
                http_redirect: Some("0.0.0.0:80".into()),
                public_url: None,
                companion_origins: Vec::new(),
            }),
            build: crate::model::BuildInfo {
                version: "0.1.0-edge.60".into(),
                commit: "abc1234".into(),
                date: "2026-10-05T12:00:00Z".into(),
                channel: "edge".into(),
                target: "x86_64-unknown-linux-musl".into(),
                install: "native".into(),
            },
            update: crate::model::UpdateStatus {
                state: "up_to_date".into(),
                latest: Some("0.1.0-edge.60".into()),
                latest_commit: None,
                latest_date: None,
                notes_url: None,
                checked_unix_seconds: None,
                error: None,
                how: "Run: sudo wrendns self-update --channel edge --restart.".into(),
                helper: None,
            },
            maintenance: None,
        }
    }
    fn timeseries(&self, step: Step, from_s: u64, to_s: u64) -> Vec<TimeBucket> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("timeseries {step:?} {from_s} {to_s}"));
        let mut by_status = BTreeMap::new();
        by_status.insert("blocked".to_owned(), 25);
        by_status.insert("cached".to_owned(), 50);
        by_status.insert("forwarded".to_owned(), 25);
        let mut by_rcode = BTreeMap::new();
        by_rcode.insert("NXDOMAIN".to_owned(), 3);
        vec![
            TimeBucket {
                start_unix_seconds: from_s,
                total: 100,
                by_status: by_status.clone(),
                by_rcode: by_rcode.clone(),
                ..TimeBucket::default()
            };
            2
        ]
    }
    fn top(&self, kind: TopKind, hour: Hour, limit: usize, client: Option<IpAddr>) -> Vec<TopItem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top {kind:?} {hour:?} {limit} {client:?}"));
        vec![TopItem {
            groups: Vec::new(),
            by_status: None,
            key: "a.example".into(),
            name: None,
            count: 7,
            error_bound: 0,
        }]
    }
    fn top_clients_rolling(
        &self,
        limit: usize,
        group: Option<&str>,
    ) -> Result<Vec<TopItem>, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top_clients_rolling {limit} {group:?}"));
        Ok(vec![TopItem {
            groups: Vec::new(),
            key: "10.0.0.9".into(),
            name: None,
            count: 3,
            error_bound: 0,
            by_status: None,
        }])
    }
    fn top_range(&self, kind: TopKind, from_s: u64, to_s: u64, limit: usize) -> Vec<TopItem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("top_range {kind:?} {from_s} {to_s} {limit}"));
        vec![TopItem {
            groups: Vec::new(),
            key: "10.0.0.1".into(),
            name: None,
            count: 9,
            error_bound: 0,
            by_status: None,
        }]
    }
    fn latency(&self, by: LatencyBy, _: Hour) -> Vec<LatencyRow> {
        vec![LatencyRow {
            key: format!("{by:?}"),
            count: 1,
            p50_ms: 0.03,
            p90_ms: 0.05,
            p99_ms: 0.1,
            p999_ms: 0.2,
            max_ms: 0.2,
        }]
    }
    fn queries(
        &self,
        q: &QueryParams,
        from_us: u64,
        to_us: u64,
        limit: usize,
    ) -> Result<QueryPage, Problem> {
        self.seen.lock().unwrap().push(format!(
            "queries {:?} {:?} {from_us} {to_us} {limit}",
            q.name, q.name_match
        ));
        if q.locate.is_some() {
            self.seen.lock().unwrap().push("queries had locate".into());
        }
        // REQ: OBS-902 (T26.12) - rows with answer addresses for the located-rows tests.
        if q.name.as_deref() == Some("located") {
            let row = |i: u64, answer: Option<&str>| QueryRow {
                id: None,
                time: "2026-10-04T12:00:00.000Z".into(),
                ts_unix_micros: from_us + i,
                client: "198.51.100.20".into(),
                client_name: None,
                group: None,
                name: format!("h{i}.example"),
                qtype: "A".into(),
                status: "forwarded".into(),
                rcode: Some("NOERROR".into()),
                proto: "udp".into(),
                list: None,
                rule: None,
                total_ms: 1.0,
                upstream_ms: 0.5,
                response_bytes: 60,
                answers: 1,
                answer: answer.map(str::to_owned),
                location: None,
                location_unavailable: None,
                node: None,
            };
            return Ok(QueryPage {
                items: vec![
                    row(1, Some("203.0.113.9")),
                    row(2, Some("203.0.113.9")),
                    row(3, Some("198.51.100.4")),
                    row(4, None),
                ],
                next_cursor: None,
                has_more: None,
                scanned: ScanStats::default(),
                missing_nodes: Vec::new(),
                client_truncated: false,
                location_unavailable: None,
            });
        }
        // OBS-017 — two queries logged in the microsecond a trace ID names.
        let row = |name: &str| QueryRow {
            id: None,
            time: "2026-10-04T12:00:00.000Z".into(),
            ts_unix_micros: from_us,
            client: "192.168.1.20".into(),
            client_name: None,
            group: None,
            name: name.into(),
            qtype: "A".into(),
            status: "forwarded".into(),
            rcode: Some("NOERROR".into()),
            proto: "udp".into(),
            list: None,
            rule: None,
            total_ms: 30.0,
            upstream_ms: 29.0,
            response_bytes: 60,
            answers: 1,
            answer: None,
            location: None,
            location_unavailable: None,
            node: None,
        };
        let items = if q.trace.is_some() {
            vec![row("ads.example.com"), row("cdn.example.com")]
        } else if limit == crate::match_preview::PREVIEW_ROWS && q.name.is_none() {
            // REQ: FLT-005 (T58.3) - the newest logged names the match preview reads.
            [
                "mobile.events.data.microsoft.com",
                "Mobile.Events.Data.Microsoft.COM.",
                "events.data.microsoft.com",
                "events.data.microsoft.com.example",
                "example.org",
                "www.example.org",
            ]
            .into_iter()
            .map(row)
            .collect()
        } else {
            Vec::new()
        };
        Ok(QueryPage {
            next_cursor: q.trace.is_some().then(|| "more".into()),
            has_more: None,
            items,
            scanned: ScanStats::default(),
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        })
    }
    fn tail(
        &self,
        p: &crate::model::TailParams,
    ) -> Result<tokio::sync::mpsc::Receiver<crate::model::TailItem>, Problem> {
        if p.status.as_deref() == Some("off") {
            return Err(Problem::unavailable("the live tail is off"));
        }
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        if p.locate == Some(true) {
            // REQ: OBS-902 (T26.12) - rows with answer addresses for the located-stream tests.
            for (i, a) in ["203.0.113.9", "203.0.113.9", "198.51.100.4"]
                .into_iter()
                .enumerate()
            {
                tx.try_send(crate::model::TailItem::Query(Box::new(QueryRow {
                    id: None,
                    time: "2026-10-04T12:00:00.000Z".into(),
                    ts_unix_micros: 1_791_072_000_000_000 + i as u64,
                    client: "198.51.100.20".into(),
                    client_name: None,
                    group: None,
                    name: format!("h{i}.example"),
                    qtype: "A".into(),
                    status: "forwarded".into(),
                    rcode: Some("NOERROR".into()),
                    proto: "udp".into(),
                    list: None,
                    rule: None,
                    total_ms: 0.1,
                    upstream_ms: 0.0,
                    response_bytes: 60,
                    answers: 1,
                    answer: Some(a.to_owned()),
                    location: None,
                    location_unavailable: None,
                    node: None,
                })))
                .unwrap();
            }
            return Ok(rx);
        }
        tx.try_send(crate::model::TailItem::Query(Box::new(QueryRow {
            id: None,
            time: "2026-10-04T12:00:00.000Z".into(),
            ts_unix_micros: 1_791_072_000_000_000,
            client: "192.168.1.20".into(),
            client_name: Some("tablet".into()),
            group: Some("kids".into()),
            name: "ads.example.com".into(),
            qtype: "A".into(),
            status: "blocked".into(),
            rcode: Some("NOERROR".into()),
            proto: "udp".into(),
            list: Some("ads".into()),
            rule: Some("domain".into()),
            total_ms: 0.1,
            upstream_ms: 0.0,
            response_bytes: 60,
            answers: 1,
            answer: None,
            location: None,
            location_unavailable: None,
            node: None,
        })))
        .unwrap();
        tx.try_send(crate::model::TailItem::Dropped(crate::model::TailDropped {
            dropped: 7,
            reason: "rate".into(),
        }))
        .unwrap();
        Ok(rx) // the sender drops here, so the stream ends after these two
    }
    fn client_policy(&self, client: &str) -> Result<crate::policy_api::ClientPolicy, Problem> {
        if client != "tv" {
            return Err(Problem::not_found("no such device"));
        }
        Ok(crate::policy_api::ClientPolicy {
            client: "tv".into(),
            device: Some("tv".into()),
            identified_by: "ip".into(),
            matched_key: Some("192.168.1.40".into()),
            group: "kids".into(),
            group_from: "device".into(),
            groups: vec!["kids".into()],
            ..crate::policy_api::ClientPolicy::default()
        })
    }
    fn trust_anchors(&self) -> Vec<crate::model::TrustAnchorStatus> {
        let key = |tag, state: &str, since, trusted_at| crate::model::TrustAnchorKey {
            key_tag: tag,
            algorithm: 8,
            flags: 257,
            state: state.into(),
            since_s: since,
            trusted_at_s: trusted_at,
        };
        let node = |name: &str, keys| crate::model::TrustAnchorStatus {
            node: Some(name.into()),
            mode: "following".into(),
            keys,
            last_reading_s: Some(1_800_000_000),
            ..Default::default()
        };
        vec![
            node(
                "pi-a",
                vec![
                    key(20326, "valid", None, None),
                    key(11111, "add_pend", Some(1_000), Some(1_000 + 2_592_000)),
                ],
            ),
            node("pi-b", vec![key(20326, "valid", None, None)]),
        ]
    }
    fn recursor_trace(
        &self,
        p: &crate::model::RecursorTraceParams,
    ) -> crate::BoxFuture<Result<crate::model::RecursorTrace, Problem>> {
        let p = p.clone();
        Box::pin(async move {
            if p.upstream.as_deref() == Some("forwarder") {
                return Err(Problem::invalid("`upstream`: not a recursive:// upstream"));
            }
            Ok(crate::model::RecursorTrace {
                name: p.name,
                qtype: p.qtype.unwrap_or_else(|| "A".into()),
                upstream: "recursive".into(),
                rcode: Some("NOERROR".into()),
                answers: 1,
                error: None,
                total_micros: 1200,
                steps: vec![
                    crate::model::RecursorTraceStep {
                        kind: "start".into(),
                        zone: ".".into(),
                        server: None,
                        qname: "www.example.com.".into(),
                        qtype: "A".into(),
                        outcome: "root".into(),
                        detail: "13 servers".into(),
                        transport: String::new(),
                        micros: 0,
                    },
                    crate::model::RecursorTraceStep {
                        kind: "query".into(),
                        zone: ".".into(),
                        server: Some("198.41.0.4".into()),
                        qname: "com.".into(),
                        qtype: "A".into(),
                        outcome: "referral".into(),
                        detail: "com.".into(),
                        transport: "udp".into(),
                        micros: 900,
                    },
                ],
            })
        })
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        if p.name.is_empty() {
            return Err(Problem::invalid("`name` is empty"));
        }
        Ok(Explanation {
            name: p.name.clone(),
            qtype: "A".into(),
            client: ExplainClient {
                ip: "127.0.0.1".into(),
                mac: None,
                device: None,
                identified_by: "default".into(),
                matched_key: None,
                group: "default".into(),
                group_from: "default".into(),
                group_key: None,
                groups: vec!["default".into()],
                workload: None,
            },
            outcome: "resolved".into(),
            special: None,
            summary: "no rule applies; resolved normally".into(),
            block: None,
            paused_until_unix_seconds: None,
            filter: None,
            route: None,
            notes: Vec::new(),
        })
    }
    fn lists(&self) -> Vec<ListInfo> {
        // This node's own hits: 1 (the cluster's, from `list_hits`, are what the API shows).
        let list = |name: &str| ListInfo {
            name: name.into(),
            kind: "block".into(),
            format: "auto".into(),
            unsupported: 0,
            enabled: true,
            mode: "enforce".into(),
            source: "inline".into(),
            state: "ok".into(),
            error: None,
            bytes: 0,
            lines: 1,
            entries: 1,
            unique: 1,
            regex_skipped: 0,
            hits: 1,
            overlap: Vec::new(),
            rules: 0,
            last_checked_unix_seconds: None,
            last_changed_unix_seconds: None,
            stale_days: None,
            last_success_unix_seconds: None,
            refreshing: false,
            owners: Vec::new(),
        };
        if self.prunable.load(std::sync::atomic::Ordering::SeqCst) {
            let share = |n: &str, names| crate::model::ListShare {
                list: n.into(),
                names,
            };
            let mut ads = list("ads");
            (ads.entries, ads.unique, ads.overlap) = (1000, 901, vec![share("quiet", 99)]);
            let mut quiet = list("quiet");
            (quiet.entries, quiet.unique, quiet.overlap) = (100, 1, vec![share("ads", 99)]);
            let mut mine = list("mine");
            (mine.entries, mine.unique) = (100, 100);
            return vec![ads, quiet, mine];
        }
        vec![list("ads"), list("quiet")]
    }
    fn list_hits(&self) -> BTreeMap<String, u64> {
        BTreeMap::from([("ads".to_owned(), 42)])
    }
    // REQ: API-005 (T24.10, ADR-961) — a stateful pause, so `POST /blocking/pause` and the Pi-hole
    // compatible API can be told apart only by what they ask for.
    fn blocking_state(&self) -> Vec<crate::model::BlockingNode> {
        let pauses = self
            .paused
            .lock()
            .unwrap()
            .map(|m| crate::model::PauseInfo {
                group: None,
                until: "2026-10-04T00:05:00.000Z".into(),
                seconds_left: u64::from(m) * 60,
            })
            .into_iter()
            .collect();
        vec![crate::model::BlockingNode {
            node: None,
            pauses,
            error: None,
        }]
    }
    fn blocking_pause(
        &self,
        group: Option<&str>,
        minutes: u32,
        node: Option<&str>,
    ) -> Result<Vec<crate::model::BlockingNode>, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("pause {group:?} {minutes} {node:?}"));
        *self.paused.lock().unwrap() = Some(minutes);
        Ok(self.blocking_state())
    }
    fn blocking_resume(
        &self,
        group: Option<&str>,
        node: Option<&str>,
    ) -> Result<Vec<crate::model::BlockingNode>, Problem> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("resume {group:?} {node:?}"));
        *self.paused.lock().unwrap() = None;
        Ok(self.blocking_state())
    }
    fn groups(&self) -> Vec<GroupInfo> {
        self.cat_groups.lock().unwrap().clone()
    }
    // REQ: FLT-901 - the memory limit the test sets.
    fn category_env(&self) -> crate::categories_api::CategoryEnv {
        let m = self.cat_memory.load(std::sync::atomic::Ordering::SeqCst);
        crate::categories_api::CategoryEnv {
            memory_limit_bytes: (m > 0).then_some(m),
            ..crate::categories_api::CategoryEnv::default()
        }
    }
    fn clients(&self) -> Vec<ClientInfo> {
        Vec::new()
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        Vec::new()
    }
    fn support_package(
        &self,
        req: &crate::model::SupportPackageRequest,
        dry_run: bool,
    ) -> Result<crate::SupportPackageOutput, Problem> {
        Ok(crate::SupportPackageOutput {
            file_name: "wrendns-support-node-1-20261016T000000Z.tar.gz".into(),
            id: (req.keep_map && !dry_run).then(|| "abc123".to_owned()),
            manifest: serde_json::json!({ "level": req.level.clone().unwrap_or_else(|| "strict".into()), "dryRun": dry_run }),
            archive: if dry_run {
                Vec::new()
            } else {
                vec![0x1f, 0x8b, 8, 0]
            },
        })
    }
    fn support_map(&self, id: &str) -> Option<String> {
        (id == "abc123"
            && !self
                .map_taken
                .swap(true, std::sync::atomic::Ordering::SeqCst))
        .then(|| "device-1\tlg-tv\n".to_owned())
    }
    fn anomalies(&self, _: u64) -> Vec<AnomalyFinding> {
        let mut v = vec![AnomalyFinding {
            id: fake_finding_id(),
            kind: "rate_spike".into(),
            client: "198.51.100.20".into(),
            client_name: Some("tablet".into()),
            domain: None,
            window_start: "2026-10-04T11:00:00.000Z".into(),
            window_seconds: 3600,
            observed: 4100.0,
            baseline: 119.0,
            spread: 30.0,
            threshold: 400.0,
            detail: "4100 queries in an hour; usually 119 ± 30".into(),
            nodes: Vec::new(),
            acknowledged: None,
            informational: false,
            muted_by: None,
            rhythm: None,
        }];
        // REQ: OBS-038 — one a mute matched: listed only with `muted=true`.
        v.push(AnomalyFinding {
            id: crate::model::anomaly_id("nxdomain_storm", "192.168.1.30", None, NOW - 7200, 60),
            kind: "nxdomain_storm".into(),
            client: "192.168.1.30".into(),
            client_name: Some("lg-tv".into()),
            domain: None,
            window_start: "2026-10-04T10:00:00.000Z".into(),
            window_seconds: 60,
            observed: 225.0,
            baseline: 260.0,
            spread: 0.0,
            threshold: 30.0,
            detail: "225 NXDOMAIN answers in a minute".into(),
            nodes: Vec::new(),
            acknowledged: None,
            informational: false,
            muted_by: Some("tv-sweep".into()),
            rhythm: None,
        });
        self.annotate_acks(&mut v);
        v
    }
    fn annotate_acks(&self, items: &mut [AnomalyFinding]) {
        let acks = self.acks.lock().unwrap();
        for f in items {
            f.acknowledged = acks.contains(&f.id).then(|| crate::model::AnomalyAckInfo {
                by: "root".into(),
                at: "2026-10-04T12:00:00.000Z".into(),
                note: None,
            });
        }
    }
    fn anomaly_ack(
        &self,
        w: AnomalyAckWrite,
    ) -> BoxFuture<Result<crate::model::AnomalyAckResult, Problem>> {
        let mut acks = self.acks.lock().unwrap();
        let mut changed = 0;
        for id in w.ids {
            let had = acks.contains(&id);
            if w.ack && !had {
                acks.push(id);
                changed += 1;
            } else if !w.ack && had {
                acks.retain(|a| *a != id);
                changed += 1;
            }
        }
        Box::pin(async move {
            Ok(crate::model::AnomalyAckResult {
                changed,
                unknown: Vec::new(),
            })
        })
    }
    fn promote(&self, _: PromoteRequest, _: String) -> Result<ClusterView, Problem> {
        panic!("a dry run must not promote")
    }
    // REQ: CLU-001 (ADR-155) — `stale` can be removed, `up` only with force, `primary` never.
    fn remove_node(
        &self,
        w: crate::NodeRemoveWrite,
    ) -> BoxFuture<Result<crate::model::NodeRemoval, Problem>> {
        self.seen.lock().unwrap().push(format!(
            "remove {} force={} dry={} by={}",
            w.node, w.force, w.dry_run, w.by
        ));
        let r = match w.node.as_str() {
            "primary" => Err(Problem::new(
                crate::problem::Code::NodeIsPrimary,
                "it is the primary",
            )),
            "up" if !w.force => Err(Problem::new(crate::problem::Code::NodeIsUp, "it is up")),
            "stale" | "up" => Ok(crate::model::NodeRemoval {
                node_id: w.node.clone(),
                site: "pi".into(),
                up: w.node == "up",
                eligible: true,
                witness: false,
                ephemeral: false,
                held_cluster_key: true,
                voters_after: 2,
                automatic_failover_after: false,
                removed: !w.dry_run,
                notes: vec!["rotate the cluster CA".into()],
            }),
            other => Err(crate::cluster_nodes_api::unknown(other)),
        };
        Box::pin(async move { r })
    }
    fn promote_plan(&self, req: &PromoteRequest) -> Result<crate::model::PromotePlan, Problem> {
        Ok(crate::model::PromotePlan {
            applied: false,
            epoch: 4,
            emergency: req.emergency,
            impact: "would promote".into(),
        })
    }
    fn check_list(
        &self,
        _: serde_json::Value,
    ) -> BoxFuture<Result<crate::model::CheckResult, Problem>> {
        // What a page that isn't a list looks like to the parser.
        Box::pin(async {
            Ok(crate::model::CheckResult {
                ok: false,
                detail: "0 rules from 2 lines (2 invalid, 0 unsupported)".into(),
                rules: Some(0),
                warnings: vec![
                    "line 1: <title>internal dashboard</title> (not a rule)".into(),
                    "line 2: token=hunter2 (not a rule)".into(),
                ],
                ..crate::model::CheckResult::default()
            })
        })
    }
    fn companions(&self, _admin: bool) -> crate::companions_api::CompanionsList {
        crate::companions_api::CompanionsList {
            companions: self.companions.lock().unwrap().clone(),
            home_domain: Some("home.example.net".into()),
        }
    }
    fn companion_origins(&self) -> Vec<String> {
        self.companion_origins.lock().unwrap().clone()
    }
    fn companion_ticket_precheck(&self, id: &str, role: auth::Role) -> Result<(), Problem> {
        let list = self.companions.lock().unwrap();
        let Some(c) = list
            .iter()
            .find(|c| c.id == id && c.enabled.unwrap_or(true))
        else {
            return Err(Problem::new(
                problem::Code::CompanionNotFound,
                format!("no enabled companion `{id}`"),
            ));
        };
        if c.product.is_some() {
            return Err(Problem::new(
                problem::Code::CompanionNeedsCloudLink,
                format!("companion `{id}` requires a WrenDNS Cloud link"),
            ));
        }
        let min = match c.min_role.as_deref().unwrap_or("viewer") {
            "admin" => auth::Role::Admin,
            "operator" => auth::Role::Operator,
            _ => auth::Role::Viewer,
        };
        if role < min {
            return Err(Problem::new(
                problem::Code::BelowMinRole,
                "role below companion minimum",
            ));
        }
        Ok(())
    }
    fn companion_sign_ticket(
        &self,
        req: companions_api::CompanionTicketSignInput,
    ) -> BoxFuture<Result<companions_api::CompanionTicketAnswer, Problem>> {
        let sid = auth::companion_sid(
            "test-registry-00000001",
            &req.companion_id,
            &req.session_id_hash,
        );
        let payload = serde_json::json!({
            "purpose": req.purpose,
            "nonce": req.nonce,
            "step_up_at": req.step_up_at,
            "step_up_amr": req.step_up_amr,
            "step_up_action": req.step_up_action,
            "role": req.role.as_str(),
        });
        Box::pin(std::future::ready(Ok(
            companions_api::CompanionTicketAnswer {
                ticket: format!("fake.jws.{payload}"),
                sid,
                expires_at: req.now.saturating_add(60),
                session_exp: req.session_exp,
            },
        )))
    }
    fn companion_self(
        &self,
        id: String,
    ) -> BoxFuture<Result<companions_api::CompanionSelf, Problem>> {
        let found = self
            .companions
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.id == id)
            .cloned();
        Box::pin(std::future::ready(match found {
            Some(c) => Ok(companions_api::CompanionSelf {
                schema: "wrendns.companion.self/1".into(),
                contract: 1,
                companion_id: c.id,
                label: c.label,
                issuer: "wrendns:reg:test-registry-00000001".into(),
                node: "pi-01".into(),
                enabled: c.enabled.unwrap_or(true),
                upstream: c.upstream.unwrap_or(c.origin),
                record: c.record.unwrap_or_else(|| "managed".into()),
                min_role: c.min_role.unwrap_or_else(|| "viewer".into()),
                claims: c.claims.unwrap_or_else(|| vec!["name".into()]),
                scopes: c.scopes.unwrap_or_else(|| vec!["companion:self".into()]),
                product: c.product,
                linked: false,
                frame_origins: vec!["https://pi-01.home.example.net".into()],
                launch_origins: vec![
                    "https://pi-01.home.example.net".into(),
                    "https://192.0.2.11:8053".into(),
                ],
                shells: vec![companions_api::CompanionShellOrigins {
                    node: "pi-01".into(),
                    frame: vec!["https://pi-01.home.example.net".into()],
                    launch: vec![
                        "https://pi-01.home.example.net".into(),
                        "https://192.0.2.11:8053".into(),
                    ],
                }],
                time: "2026-12-05T00:00:00Z".into(),
            }),
            None => Err(Problem::new(
                problem::Code::CompanionRemoved,
                "companion removed",
            )),
        }))
    }
    fn companion_keys(&self) -> BoxFuture<Result<companions_api::CompanionKeys, Problem>> {
        Box::pin(std::future::ready(Ok(companions_api::CompanionKeys {
            schema: "wrendns.companion.keys/1".into(),
            node: "pi-01".into(),
            keys: Vec::new(),
            members: vec![companions_api::CompanionMemberInfo {
                node: "pi-01".into(),
                api: vec!["https://pi-01.home.example.net:8443".into()],
                tls_pins: vec!["webpki".into()],
            }],
            time: "2026-12-05T00:00:00Z".into(),
        })))
    }
    fn companion_registry_id(&self) -> Option<(String, String)> {
        Some(("pi-01".into(), "test-registry-00000001".into()))
    }
}

/// A router plus an admin token for authenticated requests, and the admin's signed-in
/// session for account changes (T10.7, ADR-142: tokens can't create or revoke tokens).
struct TestApp {
    router: Router,
    bearer: String,
    cookie: String,
    csrf: String,
    auth: Arc<auth::Auth>,
}

impl TestApp {
    /// A signed-in session for `user` (cookie header, CSRF token), on the real clock.
    fn session_for(&self, user: &wrendns_store::state::User) -> (String, String) {
        let s = self
            .auth
            .start_session(user, "127.0.0.1".parse().unwrap(), auth_now())
            .unwrap();
        (format!("{}={}", auth::routes::COOKIE, s.cookie), s.csrf)
    }

    /// A request from the admin's signed-in session.
    fn signed_in(&self, method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
        with_session(&self.cookie, &self.csrf, method, uri, body)
    }

    /// REQ: API-004, CLD-902 (T36.6) — creates a verified relayed hosted OIDC session (with a
    /// node-held TOTP factor enrolled and `max_role` raised to `role`) for testing route-level
    /// relay guards after AC 6 refuses LAN-made sessions over the relay.
    fn relayed_hosted_session(&self, role: auth::Role) -> (String, String) {
        let now = auth_now();
        let issuer = "https://issuer.wrendns.test";
        let sub = format!("relayed-{}", role.as_str());
        if self.auth.oidc().is_none() {
            let fetch: auth::oidc::Fetch =
                Arc::new(|_| Box::pin(async { Err("no network in test".to_owned()) }));
            self.auth.set_oidc(auth::oidc::Oidc::new(
                auth::oidc::OidcSettings {
                    public_url: String::new(),
                    providers: vec![auth::oidc::ProviderSettings {
                        id: auth::HOSTED_PROVIDER_ID.to_owned(),
                        name: auth::hosted::HOSTED_PROVIDER_NAME.to_owned(),
                        issuer: issuer.to_owned(),
                        client_id: "wrendns-node-test".to_owned(),
                        client_secret: None,
                        scopes: vec!["openid".into(), "email".into()],
                        username_claim: "email".into(),
                        groups_claim: String::new(),
                        roles: Vec::new(),
                        default_role: None,
                        require_verified_email: false,
                        hosted: Some(auth::HostedProviderConfig {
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
        }
        let hs = self
            .auth
            .state()
            .upsert_hosted_subject(
                &sub,
                issuer,
                role.as_str(),
                Some("op@example.test"),
                false,
                "root",
                now,
            )
            .unwrap();
        self.auth
            .state()
            .set_hosted_totp(&sub, Some(&[7u8; 20]), true, now)
            .unwrap();
        if role == auth::Role::Admin {
            self.auth
                .state()
                .update_hosted_settings(Some("admin"), None, None)
                .unwrap();
        }
        let user = self
            .auth
            .ensure_hosted_user(&hs, role.as_str(), now)
            .unwrap();
        let sess = self
            .auth
            .start_session_with_meta(
                &user,
                "198.51.100.42".parse().unwrap(),
                now,
                wrendns_store::state::SessionMeta {
                    origin: auth::SessionOrigin::Relayed.as_str(),
                    auth_kind: auth::SessionAuthKind::HostedOidc.as_str(),
                    host_class: auth::HostClass::Hosted.as_str(),
                    node_factor_verified: true,
                    made_on_lan: false,
                    hosted_subject: Some(&sub),
                },
            )
            .unwrap();
        self.auth
            .state()
            .set_session_provider(
                &auth::crypto::secret_hash(&sess.cookie),
                auth::HOSTED_PROVIDER_ID,
                issuer,
            )
            .unwrap();
        (
            format!("{}={}", auth::routes::HOST_COOKIE, sess.cookie),
            sess.csrf,
        )
    }
}

#[allow(clippy::needless_pass_by_value)] // called with `json!(..)` like the other helpers
fn with_session(
    cookie: &str,
    csrf: &str,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", cookie)
        .header("x-csrf-token", csrf)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if cookie.starts_with(auth::routes::HOST_COOKIE) {
        req.extensions_mut().insert(auth::routes::TlsConnection);
    }
    req
}

/// Sessions are checked against the real clock, not [`NOW`].
fn auth_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(NOW, |d| d.as_secs())
}

async fn send(
    app: &TestApp,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let resp = app.router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    // 4 MiB: the served OpenAPI document passed 1 MiB with the merge of feat/ipam-integrations
    // into feat/t26.4-t26.5-world (1,052,133 bytes).
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or_default(),
    )
}

/// GET with the admin token.
async fn get(app: &TestApp, uri: &str) -> (StatusCode, String, serde_json::Value) {
    let req = Request::get(uri)
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let (status, headers, v) = send(app, req).await;
    let ctype = headers
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (status, ctype, v)
}

fn app() -> (TestApp, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(auth::Auth::new(state, auth::Settings::default()));
    let admin = auth
        .create_user(
            "root",
            "correct horse battery",
            auth::Role::Admin,
            false,
            NOW,
        )
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    auth.state()
        .create_token(
            &id,
            admin.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            "admin",
            None,
            NOW,
        )
        .unwrap();
    let sess = auth
        .start_session(&admin, "127.0.0.1".parse().unwrap(), auth_now())
        .unwrap();
    let router = router(Arc::clone(&fake) as Shared, Arc::clone(&auth));
    (
        TestApp {
            router,
            bearer: format!("tt_{id}_{secret}"),
            cookie: format!("{}={}", auth::routes::COOKIE, sess.cookie),
            csrf: sess.csrf,
            auth,
        },
        fake,
    )
}
// REQ: OBS-014, OBS-015 — acknowledging anomalies over HTTP: an operator's change, audited,
// reflected in the list and its filter; a viewer can't; health is a plain read.
/// REQ: OPS-011 (ADR-156) — a support package is an admin's: a viewer is refused; an admin gets the
/// archive as an attachment (and the map's ID), a dry run gets the manifest, the map comes once, a
/// wrong request is refused with a hint, and each is in the audit log without its content.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: viewer, admin, dry run, map, errors, audit
async fn ops_011_a_support_package_is_an_admins() {
    let (app, _) = app();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let make = |bearer: &str, uri: &str, body: serde_json::Value| {
        Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let url = "/api/v1/system/support-package";
    let (s, _, _) = send(&app, make(&viewer, url, serde_json::json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a viewer can't");
    let req = Request::get("/api/v1/system/support-package/abc123/map")
        .header("authorization", format!("Bearer {viewer}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::FORBIDDEN);

    // An admin: the archive as an attachment, with the map's ID when asked.
    let (s, h, _) = send(
        &app,
        make(
            &app.bearer,
            url,
            serde_json::json!({"level": "standard", "keepMap": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/gzip");
    assert!(
        h["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"wrendns-support-")
    );
    assert_eq!(h["x-support-package-id"], "abc123");
    assert_eq!(h["cache-control"], "no-store");
    // No body at all is a strict package.
    let empty = Request::post(url)
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let (s, h, _) = send(&app, empty).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("x-support-package-id").is_none());
    // A dry run answers with the manifest.
    let (s, _, v) = send(
        &app,
        make(
            &app.bearer,
            &format!("{url}?dryRun=true"),
            serde_json::json!({}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["dryRun"].as_bool(), v["level"].as_str()),
        (StatusCode::OK, Some(true), Some("strict"))
    );
    // The map: once.
    let map = |bearer: &str| {
        Request::get("/api/v1/system/support-package/abc123/map")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let (s, h, _) = send(&app, map(&app.bearer)).await;
    assert_eq!(
        (s, h["content-type"].to_str().unwrap()),
        (StatusCode::OK, "text/plain; charset=utf-8")
    );
    assert_eq!(
        send(&app, map(&app.bearer)).await.0,
        StatusCode::NOT_FOUND,
        "once"
    );
    // A wrong request names the field and says what to do.
    let (s, _, v) = send(
        &app,
        make(&app.bearer, url, serde_json::json!({"level": "loose"})),
    )
    .await;
    assert!(s.is_client_error(), "{s}");
    assert!(v["detail"].as_str().unwrap().contains("level"), "{v}");
    let (s, _, _) = send(
        &app,
        make(&app.bearer, url, serde_json::json!({"querySample": 5})),
    )
    .await;
    assert!(s.is_client_error(), "no query names at strict");
    // The audit log has the package and the map, with counts and no content.
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("support.package"), None)
        .unwrap();
    assert_eq!(audit.len(), 3, "{audit:?}");
    let audit = app
        .auth
        .state()
        .audit_page(None, 20, Some("support.package.map"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
}

/// REQ: OBS-038 (ADR-161) — a finding a mute matched is left out of the list unless `muted=true`,
/// and then says which mute.
#[tokio::test]
async fn obs_038_muted_findings_are_listed_only_when_asked_for() {
    let (app, _) = app();
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies").await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert!(items[0].get("mutedBy").is_none());
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?muted=true").await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{v}");
    let muted: Vec<&serde_json::Value> = items
        .iter()
        .filter(|f| f.get("mutedBy").is_some())
        .collect();
    assert_eq!(muted.len(), 1);
    assert_eq!(muted[0]["mutedBy"], "tv-sweep");
    assert_eq!(muted[0]["kind"], "nxdomain_storm");
}

#[tokio::test]
async fn obs_014_acknowledging_anomalies_over_http() {
    let (app, fake) = app();
    let id = fake_finding_id();
    let post = |uri: &str, bearer: &str, body: serde_json::Value| {
        Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let other = crate::model::anomaly_id("beacon", "10.0.0.9", Some("x.example"), NOW, 3600);
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/acknowledge",
            &app.bearer,
            serde_json::json!({"ids": [id, other], "note": "the tablet's update"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["changed"], 2);
    assert_eq!(
        v["unknown"],
        serde_json::json!([other]),
        "not a current finding"
    );
    assert_eq!(fake.acks.lock().unwrap().len(), 2);

    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies").await;
    assert_eq!(v["items"][0]["id"], id);
    assert_eq!(v["items"][0]["acknowledged"]["by"], "root");
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?acknowledged=false").await;
    assert_eq!(v["items"].as_array().unwrap().len(), 0);

    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("anomaly.ack"), None)
        .unwrap();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].target, "2 findings");

    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/acknowledge",
            &app.bearer,
            serde_json::json!({"ids": ["not-an-id"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // A viewer reads, but can't acknowledge.
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let (s, _, _) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/unacknowledge",
            &viewer,
            serde_json::json!({"ids": [id]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/analytics/anomalies/unacknowledge",
            &app.bearer,
            serde_json::json!({"ids": [id]}),
        ),
    )
    .await;
    assert_eq!((s, v["changed"].as_u64()), (StatusCode::OK, Some(1)));
    let (_, _, v) = get(&app, "/api/v1/analytics/anomalies?acknowledged=false").await;
    assert_eq!(v["items"][0]["id"], id, "counts again");

    let (s, _, v) = get(&app, "/api/v1/system/health").await;
    assert_eq!((s, v["level"].as_str()), (StatusCode::OK, Some("healthy")));
}

// REQ: OBS-009 (T7.14, regression 2026-11-15) — a list's hits are the cluster's (the backend's
// `list_hits`), not the API node's own: on a cluster whose replicas answer the queries, the
// primary serving the UI showed 0 for every list.
#[tokio::test]
async fn obs_009_list_hits_are_the_clusters() {
    let (app, _) = app();
    let (s, _, v) = get(&app, "/api/v1/lists").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["name"], "ads");
    assert_eq!(v["items"][0]["hits"], 42);
    assert_eq!(v["items"][1]["name"], "quiet");
    assert_eq!(v["items"][1]["hits"], 0, "no node used it");
}

// REQ: OBS-016 — the objectives over HTTP: worked out from the last 6 hours' minutes and the
// window's hours of the (federated) time buckets.
#[tokio::test]
async fn obs_016_slo_over_http() {
    let (app, fake) = app();
    let (s, _, v) = get(&app, "/api/v1/stats/slo").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], true);
    assert_eq!(v["windowDays"], 30);
    let o = &v["objectives"];
    assert_eq!(o[0]["name"], "availability");
    assert_eq!(o[0]["targetPercent"], 99.9);
    assert_eq!(o[0]["sliPercent"], 100.0);
    assert_eq!(o[0]["budgetRemainingPercent"], 100.0);
    assert_eq!(o[1]["name"], "latency");
    assert_eq!(o[1]["latencyMs"], 250);
    assert_eq!(o[1]["burnRates"][2]["window"], "1h");
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&format!("timeseries Minute {} {}", NOW - 6 * 3600, NOW + 1)),
        "{seen:?}"
    );
    assert!(
        seen.contains(&format!(
            "timeseries Hour {} {}",
            NOW - 30 * 86_400,
            NOW + 1
        )),
        "{seen:?}"
    );
    let (s, _, _) = get(&app, "/api/v1/stats/slo?scope=bogus").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

// REQ: AGT-004, AGT-005, AGT-009 — an agent token over HTTP: its scopes and nothing else,
// a reason on every change, the kill switch, and `agent:` attribution.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: create, use, refuse, attribute, switch off
async fn agt_004_agent_tokens_over_http() {
    let (app, _) = app();
    let call =
        |method: &str, uri: &str, bearer: &str, body: serde_json::Value, reason: Option<&str>| {
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .header("x-wrendns-client", "test-agent/1.0");
            if let Some(r) = reason {
                b = b.header("x-wrendns-reason", r);
            }
            b.body(Body::from(body.to_string())).unwrap()
        };
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["analytics:read", "config:write:clients"], "ratePerMinute": 600}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["info"]["kind"], "agent");
    assert_eq!(
        v["info"]["scopes"],
        serde_json::json!(["analytics:read", "config:write:clients"])
    );
    let agent = v["token"].as_str().unwrap().to_owned();
    let null = serde_json::Value::Null;
    let status = |r: Request<Body>| async { send(&app, r).await.0 };

    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &agent,
            null.clone(),
            None
        ))
        .await,
        StatusCode::OK
    );
    // REQ: DNS-906 - the dnssec_trust_anchors tool's REST call works for an analytics:read agent.
    assert_eq!(
        status(call(
            "GET",
            "/api/v1/dnssec/anchors",
            &agent,
            null.clone(),
            None
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(
        status(call("GET", "/api/v1/queries", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN,
        "no querylog:read"
    );
    assert_eq!(
        status(call("GET", "/api/v1/users", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN,
        "people only"
    );
    assert_eq!(
        status(call("GET", "/api/v1/tokens", &agent, null.clone(), None)).await,
        StatusCode::FORBIDDEN
    );
    let put = serde_json::json!({"match": ["192.168.1.40"]});
    assert_eq!(
        status(call("PUT", "/api/v1/clients/tv", &agent, put.clone(), None)).await,
        StatusCode::BAD_REQUEST,
        "agents must give a reason"
    );
    let s = status(call(
        "PUT",
        "/api/v1/clients/tv",
        &agent,
        put,
        Some("name the TV"),
    ))
    .await;
    assert!(
        s != StatusCode::BAD_REQUEST && s != StatusCode::FORBIDDEN,
        "{s}"
    );

    // Attribution: the token, its owner, and the agent software.
    let p = app
        .auth
        .authenticate(
            &auth::Presented {
                bearer: Some(&agent),
                ..auth::Presented::default()
            },
            NOW,
        )
        .unwrap()
        .unwrap();
    let mut p2 = p.clone();
    if let Some(g) = p2.agent.as_mut() {
        g.client = Some("test-agent/1.0".into());
    }
    let actor = app
        .auth
        .actor(&p2, "127.0.0.1".parse().unwrap(), Some("why".into()));
    assert_eq!(actor.name, "agent:helper (owner: root) via test-agent/1.0");
    assert_eq!(actor.kind, "agent");

    // The kill switch refuses agents, not people.
    app.auth.agents().set(false, 120);
    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &agent,
            null.clone(),
            None
        ))
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(call(
            "GET",
            "/api/v1/stats/summary?from=-1h",
            &app.bearer,
            null,
            None
        ))
        .await,
        StatusCode::OK
    );
}

// REQ: AGT-004, DSC-903 (T31.2) - no agent token, whatever its scopes, can link, unlink, merge or split
// CIs: the CMDB's manual changes are people's (deny by default), reason or not.
#[tokio::test]
async fn agt_004_agent_tokens_cannot_change_the_cmdb() {
    let (app, _) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "wide", "kind": "agent",
                "scopes": ["analytics:read", "config:write:clients", "config:write:groups"],
                "ratePerMinute": 600}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let id = format!("ci_{:032x}", 1);
    let other = format!("ci_{:032x}", 2);
    let cases = [
        ("link", serde_json::json!({"mac": "aa:bb:cc:00:00:01"})),
        ("unlink", serde_json::json!({"mac": "aa:bb:cc:00:00:01"})),
        ("merge", serde_json::json!({"into": other})),
        ("split", serde_json::json!({"mac": "aa:bb:cc:00:00:01"})),
    ];
    for (op, body) in cases {
        let r = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/cmdb/cis/{id}/{op}"))
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .header("x-wrendns-client", "test-agent/1.0")
            .header("x-wrendns-reason", "tidy the inventory")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(
            send(&app, r).await.0,
            StatusCode::FORBIDDEN,
            "an agent token may not {op}"
        );
    }
}

/// REQ: DSC-919, API-014 (review 3 of T31.10a) - the entry node checks a hint write with the
/// writer as the caller is named (at most 256 bytes) before the backend sees it: the store takes
/// up to 325 bytes to leave room for the entry node of a forwarded write, so without this check a
/// longer writer would be stored directly but refused through a member. A user stored outside
/// the account routes (which allow 64 bytes) stands in for such a name; the fake backend would
/// answer 503, so a 400 shows the write never reached it.
#[tokio::test]
async fn dsc_919_the_entry_node_checks_the_writers_name() {
    let (app, _) = app();
    let path = format!("/api/v1/clients/dev_{:032x}/cmdb-hint", 1);
    let body = serde_json::json!({"uid": format!("ci_{:032x}", 2), "name": "Office printer"});
    for (name, want) in [
        ("o".repeat(256), StatusCode::SERVICE_UNAVAILABLE),
        ("o".repeat(257), StatusCode::BAD_REQUEST),
    ] {
        let user = app
            .auth
            .state()
            .create_user(&name, "unused", "operator", false, NOW)
            .unwrap();
        let (cookie, csrf) = app.session_for(&user);
        let (s, _, v) = send(
            &app,
            with_session(&cookie, &csrf, "PUT", &path, body.clone()),
        )
        .await;
        assert_eq!(s, want, "a {}-byte writer: {v}", name.len());
    }
}

// REQ: AGT-004 — a token restricted to a group: its group's devices only, other views
// refused.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: create, use, refuse
async fn agt_004_group_restricted_agent() {
    let (app, _) = app();
    let call = |method: &str, uri: &str, bearer: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "test")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "kids-helper", "kind": "agent", "group": "kids",
                "scopes": ["querylog:read", "analytics:read", "config:read", "config:write:clients"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["info"]["group"], "kids");
    let t = v["token"].as_str().unwrap().to_owned();
    let null = serde_json::Value::Null;
    let st = |r| async { send(&app, r).await.0 };
    assert_eq!(
        st(call("GET", "/api/v1/stats/summary", &t, null.clone())).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        st(call("GET", "/api/v1/clients", &t, null.clone())).await,
        StatusCode::OK
    );
    assert_eq!(
        st(call(
            "PUT",
            "/api/v1/clients/tv",
            &t,
            serde_json::json!({"match": ["192.168.1.9"], "groups": ["default"]})
        ))
        .await,
        StatusCode::FORBIDDEN,
        "only into its own group"
    );
    let s = st(call(
        "PUT",
        "/api/v1/clients/tablet",
        &t,
        serde_json::json!({"match": ["192.168.1.9"], "groups": ["kids"]}),
    ))
    .await;
    assert!(
        s != StatusCode::FORBIDDEN && s != StatusCode::BAD_REQUEST,
        "{s}"
    );
    assert_eq!(
        st(call(
            "DELETE",
            "/api/v1/clients/someone-else",
            &t,
            null.clone()
        ))
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        st(call("PUT", "/api/v1/records/x.lan", &t, null)).await,
        StatusCode::FORBIDDEN
    );
    // A viewer can't mint a token that writes.
    let viewer = app
        .auth
        .create_user(
            "kid",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (cookie, csrf) = app.session_for(&viewer);
    let (s, _, v) = send(
        &app,
        with_session(
            &cookie,
            &csrf,
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "x", "kind": "agent", "scopes": ["config:write:*"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("role"), "{v}");
}

// REQ: AGT-002 — promotion has a dry run: the checks and what would happen, no change.
#[tokio::test]
async fn agt_002_promote_dry_run() {
    let (app, _) = app();
    let req = Request::post("/api/v1/cluster/promote?dryRun=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"emergency": true}"#))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], false);
    assert_eq!(v["epoch"], 4);
    assert_eq!(v["emergency"], true);
}

// REQ: CLU-001 (ADR-155, GitHub issue #5) — removing a node: admin only, `force` and `dryRun`
// reach the backend with the actor, and the refusals carry stable codes.
#[tokio::test]
async fn clu_001_removing_a_node_over_the_api() {
    let (app, fake) = app();
    let del = |path: &str| {
        Request::delete(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/stale")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["nodeId"], "stale");
    assert_eq!(v["removed"], true);
    assert_eq!(v["heldClusterKey"], true);
    assert_eq!(v["votersAfter"], 2);
    assert_eq!(v["automaticFailoverAfter"], false);
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/stale?dryRun=true")).await;
    assert_eq!(
        (s, &v["removed"]),
        (StatusCode::OK, &serde_json::json!(false))
    );
    // Up needs force.
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/up")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["type"].as_str().unwrap().ends_with("node_is_up"), "{v}");
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/up?force=true")).await;
    assert_eq!((s, &v["up"]), (StatusCode::OK, &serde_json::json!(true)));
    // The primary, and a node nobody knows.
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/primary")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        v["type"].as_str().unwrap().ends_with("node_is_primary"),
        "{v}"
    );
    let (s, _, v) = send(&app, del("/api/v1/cluster/nodes/nobody")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let seen = fake.seen.lock().unwrap().join("\n");
    assert!(
        seen.contains("remove stale force=false dry=false by="),
        "{seen}"
    );
    assert!(seen.contains("remove stale force=false dry=true"), "{seen}");
    assert!(seen.contains("remove up force=true dry=false"), "{seen}");
    // A viewer can't.
    let viewer = app
        .auth
        .create_user(
            "kid",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (cookie, csrf) = app.session_for(&viewer);
    let req = with_session(
        &cookie,
        &csrf,
        "DELETE",
        "/api/v1/cluster/nodes/stale",
        serde_json::Value::Null,
    );
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
}

// REQ: AGT-006 — MCP over HTTP: initialize, list tools, call one; a tool needing a scope the
// agent lacks reports an error, not data (the REST checks apply inside).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one MCP session
async fn agt_006_mcp_over_http() {
    let (app, _) = app();
    let rpc = |bearer: &str, session: Option<&str>, body: serde_json::Value| {
        let mut b = Request::post("/mcp")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(sid) = session {
            b = b.header("mcp-session-id", sid);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let (s, h, v) = send(
        &app,
        rpc(&app.bearer, None, serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test-agent", "version": "1.0"}}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["serverInfo"]["name"], "wrendns");
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let sid = h
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (s, _, _) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (_, _, v) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ),
    )
    .await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"get_overview") && names.contains(&"search_queries"),
        "{names:?}"
    );

    let (_, _, v) = send(
        &app,
        rpc(
            &app.bearer,
            Some(&sid),
            serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "get_overview", "arguments": {"window": "-1h"}}}),
        ),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(v["result"]["structuredContent"]["overview"]["queries"], 200);

    // An agent without querylog:read gets an error from search_queries.
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"mcp-agent","kind":"agent","scopes":["analytics:read"]}"#,
        ))
        .unwrap();
    let (_, _, v) = send(&app, req).await;
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "search_queries", "arguments": {}}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("querylog:read"),
        "{v}"
    );
    let (_, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "get_overview", "arguments": {}}}),
        ),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    // Unknown methods are JSON-RPC errors; bad JSON is a parse error.
    let (_, _, v) = send(
        &app,
        rpc(
            &agent,
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage"}),
        ),
    )
    .await;
    assert_eq!(v["error"]["code"], -32601);
    // Without credentials, nothing.
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_001_summary_is_derived_from_the_series() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/summary?from=-1h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["queries"], 200);
    assert_eq!(v["blocked"], 50);
    assert_eq!(v["blockedPercent"], 25.0);
    assert_eq!(v["cacheHitPercent"], 66.7);
    assert_eq!(v["nxdomain"], 6);
    assert_eq!(v["activeClients"], 1);
    assert_eq!(v["latency"][0]["p50Ms"], 0.03);
    assert!(fake.seen.lock().unwrap()[0].starts_with(&format!("timeseries Minute {}", NOW - 3600)));
}

#[tokio::test]
async fn api_001_errors_are_problem_json_with_codes_and_hints() {
    let (app, _) = app();
    let (status, ctype, v) = get(&app, "/api/v1/stats/summary?from=yesterday").await;
    assert_eq!(
        (status, ctype.as_str()),
        (StatusCode::BAD_REQUEST, "application/problem+json")
    );
    assert_eq!(v["code"], "invalid_parameter");
    assert!(v["hint"].as_str().unwrap().contains("-24h"));

    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=domains&scope=node:pi").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_scope"))
    );

    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&client=10.0.0.1").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );

    let (status, _, v) = get(&app, "/api/v1/nope").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );

    let (status, _, _) = get(&app, "/api/v1/stats/top?kind=sideways").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown enum values are rejected"
    );
}

// REQ: API-005 (ADR-158) — `hour=rolling` reads the last 60 minutes, for clients only.
#[tokio::test]
async fn api_005_top_clients_over_the_rolling_hour() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&hour=rolling&limit=50").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"][0]["key"], "10.0.0.9");
    assert_eq!(v["items"][0]["errorBound"], 0);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top_clients_rolling 50 None")
    );
    // With a group (as AGT-004 forces for a group-restricted agent), narrowed to it.
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=clients&hour=rolling&group=kids",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top_clients_rolling 10 Some(\"kids\")")
    );
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=domains&hour=rolling").await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
    // The clock hours still read the hourly lists.
    let (status, _, _) = get(&app, "/api/v1/stats/top?kind=clients&hour=previous").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "top Clients Previous 10 None")
    );
}

/// REQ: OBS-004 (ADR-160) — `from` (and `to`) read a top list over a window, and the summary's
/// active clients count the window's devices; `from` doesn't mix with one hour, one client, or
/// one group.
#[tokio::test]
async fn obs_004_top_lists_take_a_window() {
    let (app, fake) = app();
    let (status, _, v) = get(&app, "/api/v1/stats/top?kind=clients&from=-24h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"][0]["count"], 9);
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=blocked&from=-7d&to=-1d&limit=5",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, v) = get(&app, "/api/v1/stats/summary?from=-48h&to=-24h").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["activeClients"], 1);
    let seen = fake.seen.lock().unwrap().clone();
    for want in [
        format!("top_range Clients {} {} 10", NOW - 86_400, NOW + 1),
        format!("top_range Blocked {} {} 5", NOW - 7 * 86_400, NOW - 86_400),
        format!(
            "top_range Clients {} {} 1000",
            NOW - 2 * 86_400,
            NOW - 86_400
        ),
    ] {
        assert!(seen.contains(&want), "{want} not in {seen:?}");
    }
    for bad in [
        "/api/v1/stats/top?kind=clients&to=-1h",
        "/api/v1/stats/top?kind=clients&from=-1h&hour=previous",
        "/api/v1/stats/top?kind=clients&from=-1h&group=iot",
        "/api/v1/stats/top?kind=domains&from=-1h&client=10.0.0.1",
        "/api/v1/stats/top?kind=clients&from=-1h&to=-2h",
        "/api/v1/stats/top?kind=clients&from=yesterday",
    ] {
        let (status, _, v) = get(&app, bad).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn api_001_parameters_reach_the_backend() {
    let (app, fake) = app();
    let (status, _, _) = get(
        &app,
        "/api/v1/stats/top?kind=domains&limit=500&client=192.168.1.5",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, v) = get(
        &app,
        "/api/v1/queries?name=ads&match=suffix&from=-15m&limit=5000",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["items"], serde_json::json!([]));
    let (status, _, _) = get(&app, "/api/v1/queries?match=regex").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "match without name");
    let (status, _, v) = get(&app, "/api/v1/explain?name=x.example").await;
    assert_eq!(
        (status, v["outcome"].as_str()),
        (StatusCode::OK, Some("resolved"))
    );
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen[0], "top Domains Current 100 Some(192.168.1.5)",
        "limit clamped to 100"
    );
    assert_eq!(
        seen[1],
        format!(
            "queries Some(\"ads\") Some(Suffix) {} 0 1000",
            (NOW - 900) * 1_000_000
        )
    );
}

// REQ: OBS-017 (ADR-110) — `trace` searches the microsecond its ID names (whatever `from`
// says) and keeps only the row whose fields give that ID; anything but 32 hex digits is
// refused.
#[tokio::test]
async fn obs_017_queries_by_trace_id() {
    let (app, fake) = app();
    let ts = 1_791_072_000_123_456;
    let id = wrendns_telemetry::event::trace_id(ts, "192.168.1.20", "A", "ads.example.com");
    let hex = wrendns_telemetry::event::trace_hex(&id);
    let (status, _, v) = get(&app, &format!("/api/v1/queries?trace={hex}&from=-15m")).await;
    assert_eq!(status, StatusCode::OK);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["name"], "ads.example.com");
    assert!(v.get("nextCursor").is_none(), "one query: no more pages");
    assert_eq!(
        fake.seen.lock().unwrap().last().unwrap(),
        &format!("queries None None {ts} {} 100", ts + 1)
    );
    for bad in ["xyz", "00", &"0".repeat(32)] {
        let (status, _, v) = get(&app, &format!("/api/v1/queries?trace={bad}")).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
            "{bad}"
        );
    }
}

// REQ: CLU-008 — a standalone node says so (the binary fills in a cluster's view).
#[tokio::test]
async fn clu_008_cluster_view_on_a_standalone_node() {
    let (app, _) = app();
    let (status, _, v) = get(&app, "/api/v1/cluster").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["enabled"], false);
    assert_eq!(v["healthy"], true);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 0);
    let anonymous = Request::get("/api/v1/cluster").body(Body::empty()).unwrap();
    assert_eq!(send(&app, anonymous).await.0, StatusCode::UNAUTHORIZED);
}

/// REQ: FLT-006, API-010, AGT-001, AGT-004 (T24.30) — a device's policy over HTTP: the admin reads
/// it, an agent needs `config:read`, a group-restricted agent reads its own group's devices and
/// gets a 404 for another group's, and an unknown device is a 404.
#[tokio::test]
async fn flt_006_client_policy_over_http() {
    let (app, _) = app();
    let (s, _, v) = get(&app, "/api/v1/clients/tv/policy").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["group"], "kids");
    assert_eq!(v["matchedKey"], "192.168.1.40");
    assert_eq!(v["identifiedBy"], "ip");
    assert_eq!(
        get(&app, "/api/v1/clients/nobody/policy").await.0,
        StatusCode::NOT_FOUND
    );
    let make = |scopes: &'static [&'static str], group: Option<&'static str>| {
        let body = serde_json::json!({"name": format!("p-{scopes:?}-{group:?}"), "kind": "agent",
            "scopes": scopes, "group": group});
        app.signed_in("POST", "/api/v1/tokens", body)
    };
    let token = |scopes: &'static [&'static str], group: Option<&'static str>| {
        let req = make(scopes, group);
        let app = &app;
        async move {
            let (s, _, v) = send(app, req).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["token"].as_str().unwrap().to_owned()
        }
    };
    let read = |bearer: String| {
        let req = Request::get("/api/v1/clients/tv/policy")
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-wrendns-client", "test-agent/1.0")
            .body(Body::empty())
            .unwrap();
        let app = &app;
        async move { send(app, req).await.0 }
    };
    assert_eq!(
        read(token(&["config:read"], None).await).await,
        StatusCode::OK
    );
    assert_eq!(
        read(token(&["analytics:read"], None).await).await,
        StatusCode::FORBIDDEN,
        "no config:read"
    );
    assert_eq!(
        read(token(&["config:read"], Some("kids")).await).await,
        StatusCode::OK
    );
    assert_eq!(
        read(token(&["config:read"], Some("adults")).await).await,
        StatusCode::NOT_FOUND,
        "another group's device"
    );
}

#[tokio::test]
async fn api_001_openapi_is_served_and_documents_every_route() {
    let (app, _) = app();
    let (status, _, v) = get(&app, "/api/v1/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["openapi"], "3.1.0");
    let paths = v["paths"].as_object().unwrap();
    // 86 with OPS-010's /nodes/{id}/maintenance, OBS-024's /simulate and
    // /simulate-settings/default, and OBS-025's /clients/identities and /clients/{id}/identity;
    // 93 with CLU-013's /cluster/rollout-settings/default, /cluster/rollout, …/promote, …/abort,
    // /cluster/versions, /cluster/versions/{version}/pin, and /cluster/pin; 94 with OBS-033's
    // /annotations; 95 with OBS-027's /stats/slo/attribution; 96 with OBS-029's
    // /stats/heatmap; 98 with OBS-030's /stats/latency/heatmap and /exemplars; 99 with
    // OBS-032's /stats/flow.
    // 100 with OBS-028's /cluster/compare; 101 with OBS-031's /clients/{id}/rhythm; 102 with
    // OBS-034's /clients/{id}/timeline.
    // 105 with OBS-035's /auth/display, /displays and /displays/{id}.
    // 108 with FLT-017's /kubernetes/workloads, /kubernetes/status and /kubernetes/map/{key}.
    // 112 with CLU-014's /nodes/{id}/drill, /drills, /drills/{id} and /clients/affinity.
    // 113 with CLU-001's /cluster/nodes/{id}.
    // 114 with OBS-038's /anomaly-mutes/{name}; 116 with OPS-011's /system/support-package and
    // /system/support-package/{id}/map.
    // 117 with API-013's /networks; 118 with FLT-004's /lists/refresh; 120 with API-015's
    // /secrets and /secrets/{name}; 123 with DNS-019's /special-names/default and DNS-023's
    // /local-settings/default and /clients-settings/default; 127 with API-016's /routers,
    // /routers/{name}, /checks/router and /checks/router-certificate; 129 with DSC-001's
    // /discovery-settings/default and DSC-014's /discovery/status; 132 with API-007's
    // /import/pihole, /import/pihole/plans/{id}/apply and /import/pihole/plans/{id}; 142 with
    // API-005's /pihole-api and /pihole-api/token (T24.10) and the Pi-hole compatible paths
    // /api/auth, /api/stats/{summary,top_domains,top_clients,upstreams}, /api/info/version,
    // /api/dns/blocking and /admin/api.php; 147 with OBS-901's /map, /map/stream, /map/world,
    // /map/health and /map-settings/default (T26.2); 149 with API-016's /oidc-providers and
    // /oidc-providers/{id} (T23.10); 153 with API-016's /sinks, /sinks/{name}, /otlp and
    // /otlp/default (T23.11); 158 with API-902's /guarded, /guarded/{id},
    // /guarded/{id}/preview, /guarded/pending/{id}/confirm and /guarded/pending/{id}/cancel (T27.13);
    // 170 with DNS-006's /node-settings, /node-settings/{node} and /cache-settings/{node}, OPS-011's
    // /support-settings/{node}, OPS-012's /updates-settings/{node}, and DNS-011's, FLT-004's and
    // CLU-014's /dnssec-settings/default, /filter-settings/default and /drill-settings/default
    // (T27.2, T27.11), plus FLT-004's /lists/overlap, /lists/prune-plan and /lists/prune (T24.28) and
    // FLT-006's /clients/{id}/policy (T24.30), which the merge of feat/ipam-integrations adds.
    // 171 with UPS-004's /upstream-presets (T24.36), from the same merge.
    // 172 with DSC-004's /discovery/snmp/test (T25.6).
    // 173 with DNS-010's /zones/{name} (T27.7), from the merge of feat/t27.5-t27.7-settings.
    // 179 with the tuning sections' /slo-settings/default, /probe-settings/default,
    // /upstream-check-settings/default, /anomaly-settings/default, /qlog-settings/default and
    // /metrics-settings/default (T27.5), from the same merge.
    // 181 with OBS-902's /map/geoip and /map/geoip/update (T26.4), from the merge of
    // feat/ipam-integrations into feat/t26.4-t26.5-world.
    // 186 with FLT-901's /categories, /categories/budget and /groups/{name}/content and FLT-902's
    // /groups/{name}/sources and /profiles/devices (T24.29; its /filter-settings/default is the one above).
    // 195 with DSC-901's /cmdb-settings/default and DSC-902's /cmdb/status, /cmdb/cis,
    // /cmdb/cis/{id}, /cmdb/proposals and DSC-903's /cmdb/cis/{id}/link, /unlink, /merge and /split
    // (T31.2).
    // 200 with DNS-904's /recursor/trace (T40.3), DNS-014's /access-settings/default (T27.14h), API-902's GET
    // /guarded/pending/{id} (T27.14b) and DSC-913's /locations and /locations/{slug} (T36.10a).
    // 201 with OBS-007's /dnstap-settings/default (T40.13).
    // 202 with DNS-906's /dnssec/anchors (T40.5).
    // 204 with CLD-904's /dns-providers and /dns-providers/{name} (T36.10b).
    // 207 with CLD-904's /dns-providers/{name}/test and CLD-919's /dns-providers/{name}/records and
    // /dns-providers/{name}/records/adopt (T36.10b step b3).
    // 208 with API-902's GET /guarded/nodes/{node}/api (T27.14g0).
    // 209 with CLD-904's /dns-providers/{name}/verify (T36.10b step b5).
    // 210 with API-904's POST /guarded/pending/{id}/confirm-relay (T27.14g).
    // 211 with OBS-902's POST /system/notices/{id}/dismiss (T26.7 stage B).
    // 212 with OBS-902's POST /map/geoip/check (T26.9).
    // 218 with API-910's /updates, /updates/plan, /updates/rollout, /updates/rollout/cancel and
    // /updates/rollout/nodes/{node}/retry and /skip (T43.6).
    // 220 with API-910's /updates/proof/oidc and /updates/proof/code (T43.6 criterion 4).
    // 221 with DSC-919's PUT /clients/{id}/cmdb-hint (T31.10a).
    // 225 with DSC-918's /cmdb-feed-settings/default, /observations, /observations/snapshot and
    // /observations/status (T31.9b).
    // 229 with OPS-008's /dhcp/pools, /dhcp/pools/{name}, /dhcp/reservations and
    // /dhcp/reservations/{mac} (T51.3 stage 1).
    // 231 with OPS-008/OPS-905's /dhcp/status and /dhcp/observations (T51.3 stage 2).
    // 233 with OPS-905/OPS-008's /dhcp/check and /dhcp/leases/{mac}/release (T51.3 stage 3).
    // 234 with CLU-903/API-901's GET /dhcp/cluster (T51.6 stage 3).
    // 236 with CLU-903's POST /dhcp/record/new and /dhcp/members/{name}/retire (T51.7).
    // 239 with API-906's /companions, /companions/discover and /companions/{id} (T31.20).
    // 248 with API-906's /companions/{id}/token, /companions/keys/rotate, /companions/{id}/ticket,
    // /companions/self, /self/keys, /self/ended-sessions, /self/introspect, /self/token/rotated,
    // and /self/entitlement (T31.21) plus Stage 2 /pass and /pass/step-up routes.
    // 256 with CLD-901/CLD-902's /cloud/status, /cloud/link/start, /cloud/link/poll/{attempt_id},
    // /cloud/unlink, /cloud/key/new, /cloud/move-slug, /cloud/retry, and /cloud/settings (T36.5 B5).
    // 273 with API-004/API-016/CLD-902's 17 hosted sign-in, self-service node-factor, subject
    // approval, hosted settings, and CT-alert routes (T36.6).
    // 276 with DSC-001/API-901's /routers/{name}/config-backups, /diff and /snapshot (T50.1/T50.2).
    // 278 with API-004's /roles and /roles/{name} (T36.3).
    // 279 with FLT-005/OBS-903's /queries/match-preview (T58.3).
    // 280 with OBS-907's /queries/compare (T58.4).
    // 281 with DSC-918's /cmdb/export (T31.9c).
    // 283 with AGT-904's /assistant/settings and /assistant/usage (T59.2).
    // 284 with CLD-919's /dns-providers/{name}/records/release (release, the inverse of adopt).
    // 285 with API-906's /companions/origins (#395).
    // 286 with OBS-902's PUT /map/geoip/file (T26.11).
    // 291 with AGT-901/AGT-903/API-913's /assistant/conversations, /conversations/{id},
    // /conversations/{id}/messages, /conversations/{id}/answers, and /conversations/{id}/sent (T59.3).
    // 293 with AGT-902/API-913's /assistant/proposals/{id}/approve and /reject (T59.4).
    // 294 with API-016/OBS-025's /identify-settings/default (T23.13).
    // 295 with OBS-020's /system/network-dns (T47.1, ADR-1161).
    // 297 with DSC-918/DSC-004's /observations/live and /discovery/health (T38.11, ADR-1131).
    // 300 with CLD-923's /clients/{id}/keys, /keys/{key_id} and /keys/{key_id}/rotate (T36.8a).
    // 304 with DSC-915's /dynamic-dns, /dynamic-dns/{location}, and its /update and /withdraw (T36.10e).
    // 312 with API-909's /auth/link, /self and /clients/{id}/links with its link paths (T42.4).
    // 315 with API-903's /import/unbound, /import/unbound/plans/{id}/apply and
    // /import/unbound/plans/{id} (T40.10).
    // 316 with DNS-908's /edns-settings/default (T40.7).
    // 318 with DSC-926's /alerts/companion and /alerts/companion/close-all (T31.15).
    // 319 with CLD-903's /cloud/hosted-devices (T36.7).
    // 320 with CLD-929's /cloud/certificates (T36.7).
    assert_eq!(paths.len(), 320);
    for (path, ops) in paths {
        for (method, op) in ops.as_object().unwrap() {
            // AGT-001: every operation has a summary and a description for agents.
            assert!(
                op["summary"].as_str().is_some_and(|s| !s.is_empty()),
                "{method} {path} summary"
            );
            assert!(
                op["description"].as_str().is_some_and(|s| s.len() > 20),
                "{method} {path} description"
            );
        }
    }
}

/// `spec/07` §1: the committed OpenAPI document must match the code. Regenerate with
/// `UPDATE_OPENAPI=1 cargo test -p wrendns-api api_001_committed_openapi`.
#[test]
fn api_001_committed_openapi_matches_the_code() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    let doc = generated_openapi_document() + "\n";
    if std::env::var_os("UPDATE_OPENAPI").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &doc).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == doc,
        "docs/api/openapi.json is out of date: run UPDATE_OPENAPI=1 cargo test -p wrendns-api api_001_committed_openapi"
    );
}

/// REQ: API-001, NFR-001 (ADR-168) — `GET /api/v1/openapi.json` serves the committed file, byte
/// for byte (the document is compiled in from it, not generated while running).
#[test]
fn api_001_the_served_openapi_is_the_committed_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    let committed = std::fs::read_to_string(path).unwrap();
    assert_eq!(openapi_document().to_owned() + "\n", committed);
}

/// API-003 over HTTP: setup, sign-in with cookie + CSRF, tokens, roles, sign-out.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one end-to-end story: sign in, CSRF, tokens, roles, sign out
async fn api_003_http_sign_in_csrf_tokens_and_roles() {
    let (app, _) = app();
    let json = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Unauthenticated: data is closed, status and the OpenAPI document are open.
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/stats/summary")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/auth/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (
            s,
            v["setupRequired"].as_bool(),
            v["authenticated"].as_bool()
        ),
        (StatusCode::OK, Some(false), Some(false))
    );
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/openapi.json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // A viewer signs in: cookie + CSRF token.
    app.auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    let (s, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "ana", "password": "nope nope nope"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    assert!(h.get("set-cookie").is_none());
    let (s, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "ANA", "password": "another long password"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let set = h.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict") && !set.contains("Secure"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_owned();
    let csrf = v["csrfToken"].as_str().unwrap().to_owned();
    assert_eq!(v["user"]["role"], "viewer");

    let with_cookie = |method: &str, uri: &str, csrf: Option<&str>, body: serde_json::Value| {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", &cookie)
            .header("content-type", "application/json");
        if let Some(c) = csrf {
            b = b.header("x-csrf-token", c);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let (s, _, v) = send(
        &app,
        with_cookie(
            "GET",
            "/api/v1/stats/summary",
            None,
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(
        &app,
        with_cookie("GET", "/api/v1/auth/status", None, serde_json::json!(null)),
    )
    .await;
    assert_eq!(
        (v["user"]["username"].as_str(), v["csrfToken"].as_str()),
        (Some("ana"), Some(csrf.as_str()))
    );
    assert_eq!(s, StatusCode::OK);

    // Changes with the cookie need the CSRF header.
    let body = serde_json::json!({"name": "grafana"});
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", None, body.clone()),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf_rejected"))
    );
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", Some("wrong"), body.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(
        &app,
        with_cookie("POST", "/api/v1/tokens", Some(&csrf), body),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("tt_"));
    assert_eq!(v["info"]["scope"], "read");
    // A viewer can't mint a write token, and can't manage users.
    let (s, _, _) = send(
        &app,
        with_cookie(
            "POST",
            "/api/v1/tokens",
            Some(&csrf),
            serde_json::json!({"name": "x", "scope": "write"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, v) = send(
        &app,
        with_cookie("GET", "/api/v1/users", None, serde_json::json!(null)),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );

    // The new token works without cookies or CSRF.
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, v["via"].as_str(), v["role"].as_str()),
        (StatusCode::OK, Some("token"), Some("viewer"))
    );

    // Admin user management; the last admin is protected.
    let admin = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, v) = send(&app, admin("GET", "/api/v1/users", serde_json::json!(null))).await;
    assert_eq!(
        (s, v["items"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(2))
    );
    // REQ: API-003 (T56.3, ADR-1142) — user changes come from the admin's signed-in session
    // (a token is refused: `api_003_user_management_requires_a_signed_in_session`).
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/users/1",
            serde_json::json!({"role": "viewer"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict"))
    );
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/users", serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}))).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict"))
    );
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "bob"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
        "bad body is problem+json"
    );
    // Disabling ana ends her session.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            "/api/v1/users/2",
            serde_json::json!({"disabled": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        with_cookie(
            "GET",
            "/api/v1/stats/summary",
            None,
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Sign-out clears the cookie (an admin session this time).
    let (_, h, v) = send(
        &app,
        json(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({"username": "root", "password": "correct horse battery"}),
        ),
    )
    .await;
    let cookie = h
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = v["csrfToken"].as_str().unwrap().to_owned();
    let out = Request::post("/api/v1/auth/logout")
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .body(Body::empty())
        .unwrap();
    let (s, h, _) = send(&app, out).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        h.get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// API-005: the UI is served at `/` without sign-in, with a strict CSP; `/api` misses stay
/// problem+json. Passes with or without a built `ui/dist`.
#[tokio::test]
async fn api_005_ui_is_served_with_security_headers() {
    let (app, _) = app();
    let get = |uri: &str| {
        Request::get(uri)
            .header("accept-encoding", "gzip")
            .body(Body::empty())
            .unwrap()
    };
    let (s, h, _) = send(&app, get("/")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
        "{csp}"
    );
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["cache-control"], "no-cache");
    let (s, h, v) = send(&app, get("/api/v1/nope")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    assert_eq!(h["content-type"], "application/problem+json");
    for bad in ["/assets/nope.js", "/assets/../Cargo.toml", "/index.html.gz"] {
        let (s, _, _) = send(&app, get(bad)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }
    let (s, _, _) = send(&app, Request::post("/").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
}

/// OBS-008: the live tail is Server-Sent Events with `query` and `dropped` events, signed in.
#[tokio::test]
async fn obs_008_live_tail_streams_server_sent_events() {
    let (app, _) = app();
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/queries/stream")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let req = Request::get("/api/v1/queries/stream?status=blocked")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("event: query\n"), "{text}");
    assert!(text.contains("id: 1791072000000000\n"), "{text}");
    assert!(text.contains("\"name\":\"ads.example.com\""), "{text}");
    assert!(
        text.contains("event: dropped\ndata: {\"dropped\":7,\"reason\":\"rate\"}"),
        "{text}"
    );
    let (s, _, v) = get(&app, "/api/v1/queries/stream?rate=0").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
    let (s, _, v) = get(&app, "/api/v1/queries/stream?status=off").await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable"))
    );
}

// REQ: API-003 (T56.3, ADR-1142; upstream ADR-254, ADR-256) — adding, changing and removing a
// user, and downloading a backup, need a signed-in session, like the other account changes: an
// API token (even an admin's), an agent token and HTTP Basic get a 403 that names the session,
// nothing changes, and reading the user list stays open to an admin token.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: token, agent, Basic, session
async fn api_003_user_management_and_backup_require_a_signed_in_session() {
    type Make<'a> = &'a dyn Fn(&str, &str, serde_json::Value) -> Request<Body>;
    let (app, _) = app();
    let ana = app
        .auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Viewer,
            false,
            NOW,
        )
        .unwrap();
    app.auth
        .create_user(
            "basic",
            "correct horse battery",
            auth::Role::Admin,
            true,
            NOW,
        )
        .unwrap();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["analytics:read", "config:write:clients"], "ratePerMinute": 600}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let with_token = |token: &str, method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "test")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let bearer = |method: &str, uri: &str, body: serde_json::Value| {
        with_token(&app.bearer, method, uri, body)
    };
    let agent_call =
        |method: &str, uri: &str, body: serde_json::Value| with_token(&agent, method, uri, body);
    // HTTP Basic from a TLS terminator on this host: `basic:correct horse battery`.
    // Built at run time from the test credential, so no encoded header sits in the source.
    let basic_header = {
        use base64::Engine as _;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("basic:correct horse battery")
        )
    };
    let basic = |method: &str, uri: &str, body: serde_json::Value| {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", basic_header.as_str())
            .header("x-forwarded-proto", "https")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40_000,
            ))));
        req
    };
    let one = format!("/api/v1/users/{}", ana.id);
    let writes = [
        (
            "POST",
            "/api/v1/users".to_owned(),
            serde_json::json!({"username": "eve", "password": "another long password",
                "role": "admin"}),
        ),
        (
            "PATCH",
            one.clone(),
            serde_json::json!({"role": "admin", "password": "a brand new password",
                "resetTotp": true}),
        ),
        ("DELETE", one, serde_json::Value::Null),
    ];
    let users_before = app.auth.state().users().unwrap().len();
    for (who, make) in [("token", &bearer as Make), ("basic", &basic as Make)] {
        for (method, uri, body) in &writes {
            let (s, _, v) = send(&app, make(method, uri, body.clone())).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {method} {uri}: {v}");
            assert!(
                v["detail"].as_str().unwrap().contains("signed-in session"),
                "{who} {method} {uri}: {v}"
            );
        }
        let (s, _, v) = send(&app, make("GET", "/api/v1/backup", serde_json::Value::Null)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who} backup: {v}");
        assert!(
            v["detail"].as_str().unwrap().contains("signed-in session"),
            "{who} backup: {v}"
        );
        assert!(
            v["hint"]
                .as_str()
                .unwrap()
                .contains("wrendns backup create"),
            "{who} backup: {v}"
        );
        let (s, _, v) = send(&app, make("POST", "/api/v1/backup", serde_json::json!({}))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{who} POST backup: {v}");
    }
    // An agent token is refused by its allow-list, whatever its scopes.
    for (method, uri, body) in &writes {
        let (s, _, v) = send(&app, agent_call(method, uri, body.clone())).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "agent {method} {uri}: {v}");
    }
    let (s, _, v) = send(
        &app,
        agent_call("GET", "/api/v1/backup", serde_json::Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "agent backup: {v}");
    // Nothing changed.
    assert_eq!(
        app.auth.state().users().unwrap().len(),
        users_before,
        "no user was added or removed"
    );
    let after = app.auth.state().user(ana.id).unwrap().unwrap();
    assert_eq!(
        (after.role.as_str(), after.password_hash.as_str()),
        ("viewer", ana.password_hash.as_str())
    );

    // Reading the list is still open to an admin token.
    let (s, _, v) = send(
        &app,
        bearer("GET", "/api/v1/users", serde_json::Value::Null),
    )
    .await;
    assert_eq!(
        (s, v["items"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(users_before)),
        "{v}"
    );

    // The signed-in session passes the session check on a backup (the test backend has none to
    // give, so what it answers is not a 403).
    let (s, _, v) = send(
        &app,
        app.signed_in("GET", "/api/v1/backup", serde_json::Value::Null),
    )
    .await;
    assert_ne!(s, StatusCode::FORBIDDEN, "{v}");

    // The signed-in session can add, change and remove.
    let (s, _, v) = send(
        &app,
        app.signed_in("POST", "/api/v1/users", writes[0].2.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let eve = v["id"].as_i64().unwrap();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{eve}"),
            serde_json::json!({"role": "operator"}),
        ),
    )
    .await;
    assert_eq!(
        (s, v["role"].as_str()),
        (StatusCode::OK, Some("operator")),
        "{v}"
    );
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "DELETE",
            &format!("/api/v1/users/{eve}"),
            serde_json::Value::Null,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
}

// REQ: API-003, API-007 (T56.3, ADR-1142; owner decision 2026-12-10) - `backup:read` is an opt-in
// scope of an admin's user token: without it a backup is 403, with it the session check passes,
// only a signed-in admin can grant it, it is never granted to an agent token or a lesser scope,
// it is not in any default, and the audit log records the grant and each download by token.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: default, grant, refusals, use, audit
async fn api_007_backup_read_is_an_opt_in_scope_of_an_admin_user_token() {
    let (app, _) = app();
    let with_token = |token: &str, method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "test")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let null = serde_json::Value::Null;
    // A default token has no backup scope, and neither has any default or preset of an agent.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "plain", "scope": "admin"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["info"].get("backupRead").is_none(), "{v}");
    assert!(
        !auth::agent::DEFAULT_SCOPES.contains(&"backup:read"),
        "never a default"
    );
    let plain = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        with_token(&plain, "GET", "/api/v1/backup", null.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "without the scope: {v}");
    let (s, _, _) = send(
        &app,
        with_token(&plain, "POST", "/api/v1/backup", serde_json::json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // An agent can't be given it, whatever it asks for.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "a", "kind": "agent", "scopes": ["backup:read"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "an unknown agent scope: {v}");
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "a", "kind": "agent", "backupRead": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // Nor a lesser scope.
    for scope in ["read", "write"] {
        let (s, _, v) = send(
            &app,
            app.signed_in(
                "POST",
                "/api/v1/tokens",
                serde_json::json!({"name": "l", "scope": scope, "backupRead": true}),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{scope}: {v}");
    }
    // A token can't grant it: tokens are made from a session only.
    let (s, _, v) = send(
        &app,
        with_token(
            &plain,
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "x", "scope": "admin", "backupRead": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("signed-in session"));
    // An admin's session grants it.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "backups", "scope": "admin", "backupRead": true}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["info"]["backupRead"], true, "{v}");
    let granted = v["token"].as_str().unwrap().to_owned();
    // With it the token passes the check (the test backend has no backup to give, so what it
    // answers is not a 403 that names the session).
    for (method, body) in [("GET", null.clone()), ("POST", serde_json::json!({}))] {
        let (s, _, v) = send(&app, with_token(&granted, method, "/api/v1/backup", body)).await;
        assert!(
            s != StatusCode::FORBIDDEN
                || !v["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("signed-in session"),
            "{method}: {s} {v}"
        );
    }
    // It opens nothing else: users are still session-only.
    let (s, _, _) = send(
        &app,
        with_token(
            &granted,
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "eve", "password": "another long password", "role": "admin"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // The token list shows the grant, and the audit log records it.
    let (_, _, v) = send(&app, app.signed_in("GET", "/api/v1/tokens", null.clone())).await;
    let listed = v["items"].as_array().unwrap();
    assert!(
        listed
            .iter()
            .any(|t| t["name"] == "backups" && t["backupRead"] == true),
        "{v}"
    );
    let (_, _, v) = get(&app, "/api/v1/audit?action=token.create").await;
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["detail"]["backupRead"] == true),
        "{v}"
    );
}

// REQ: API-003, API-016 (T56.3, ADR-1142) - adding, changing and removing a sign-in provider needs
// a signed-in session: a leaked admin token must not register an issuer it controls (with an
// admin role rule) and sign in through it. Reading the list is unchanged.
#[tokio::test]
async fn api_016_oidc_provider_changes_need_a_signed_in_session() {
    let (app, _) = app();
    let provider = serde_json::json!({
        "issuer": "https://attacker.example", "client_id": "x", "name": "Evil",
        "default_role": "admin"
    });
    let with_bearer = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    for (method, body) in [
        ("PUT", provider.clone()),
        ("DELETE", serde_json::Value::Null),
    ] {
        let (s, _, v) = send(
            &app,
            with_bearer(method, "/api/v1/oidc-providers/evil", body),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method}: {v}");
        assert!(
            v["detail"].as_str().unwrap().contains("signed-in session"),
            "{method}: {v}"
        );
    }
    // The session gets past the gate (what the test backend then answers is its own).
    let (_, _, v) = send(
        &app,
        app.signed_in("PUT", "/api/v1/oidc-providers/evil", provider),
    )
    .await;
    assert!(
        !v["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("signed-in session"),
        "{v}"
    );
    // Reading the list stays open to an admin token; a proxy that is not listed is shown on it.
    let (s, _, v) = send(
        &app,
        with_bearer("GET", "/api/v1/oidc-providers", serde_json::Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("unlistedProxy").is_none(), "{v}");
    assert!(
        app.auth
            .note_unlisted_proxy("10.9.8.7".parse().unwrap(), auth_now())
    );
    assert!(
        !app.auth
            .note_unlisted_proxy("10.9.8.7".parse().unwrap(), auth_now() + 5)
    );
    let (_, _, v) = send(
        &app,
        with_bearer("GET", "/api/v1/oidc-providers", serde_json::Value::Null),
    )
    .await;
    assert_eq!(v["unlistedProxy"]["address"], "10.9.8.7", "{v}");
}

// REQ: API-003 (T56.3, ADR-1142) - the identity-shaping routes a leaked admin token could use to
// get an admin session, each refused to a token (a survey of what the review asked about): users,
// tokens, wall displays, passwords and two-factor, hosted-subject approvals, companion tokens and
// the guarded settings (trusted proxies, the auth policy). The sign-in providers are in
// `api_016_oidc_provider_changes_need_a_signed_in_session`.
#[tokio::test]
async fn api_003_identity_routes_refuse_an_admin_token() {
    let (app, _) = app();
    for (method, uri, body) in [
        (
            "POST",
            "/api/v1/users",
            serde_json::json!({"username": "e", "password": "another long password", "role": "admin"}),
        ),
        (
            "PATCH",
            "/api/v1/users/1",
            serde_json::json!({"role": "admin", "resetTotp": true}),
        ),
        ("DELETE", "/api/v1/users/1", serde_json::Value::Null),
        (
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "t", "scope": "admin"}),
        ),
        ("POST", "/api/v1/displays", serde_json::json!({"name": "d"})),
        (
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "x", "newPassword": "another long password"}),
        ),
        (
            "POST",
            "/api/v1/auth/totp/disable",
            serde_json::json!({"password": "x"}),
        ),
        (
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-1",
            serde_json::json!({"role": "admin"}),
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/pending/sub-1/approve",
            serde_json::json!({"role": "admin"}),
        ),
        ("POST", "/api/v1/companions/x/token", serde_json::json!({})),
        (
            "POST",
            "/api/v1/guarded/trusted-proxies/preview",
            serde_json::json!({}),
        ),
        ("POST", "/api/v1/guarded/auth-policy", serde_json::json!({})),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
    }
}

/// API-006, AGT-005: changes are audited with who (token and owner), from where, why, and
/// what changed; the chain verifies; only admins read it.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: changes, reading, verifying, paging, access
async fn api_006_changes_are_audited_and_the_chain_verifies() {
    let (app, _) = app();
    // REQ: API-003 (T56.3, ADR-1142) — user changes come from the admin's signed-in session.
    let mut create = app.signed_in("POST", "/api/v1/users", serde_json::json!({"username": "ana", "password": "another long password", "role": "viewer"}));
    create
        .headers_mut()
        .insert("x-wrendns-reason", "new family member".parse().unwrap());
    let (s, _, v) = send(&app, create).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PATCH",
            &format!("/api/v1/users/{id}"),
            serde_json::json!({"role": "operator", "password": "a different password"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "ci", "scope": "read"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let token_id = v["info"]["id"].as_str().unwrap().to_owned();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "DELETE",
            &format!("/api/v1/tokens/{token_id}"),
            serde_json::json!(null),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let (s, _, v) = get(&app, "/api/v1/audit").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    let actions: Vec<&str> = items
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["token.revoke", "token.create", "user.update", "user.create"]
    );
    let create = &items[3];
    assert_eq!(create["actor"], "root");
    assert_eq!(
        (create["actorKind"].as_str(), create["target"].as_str()),
        (Some("session"), Some("ana"))
    );
    assert_eq!(create["reason"], "new family member");
    assert_eq!(create["detail"]["role"], "viewer");
    let update = &items[2]["detail"];
    assert_eq!(
        update["role"],
        serde_json::json!({"from": "viewer", "to": "operator"})
    );
    assert_eq!(update["password"], "changed", "never the password itself");
    assert!(!v.to_string().contains("a different password"));
    assert_eq!(items[1]["detail"]["name"], "ci");

    let (s, _, v) = get(&app, "/api/v1/audit/verify").await;
    assert_eq!(
        (s, v["ok"].as_bool(), v["entries"].as_u64()),
        (StatusCode::OK, Some(true), Some(4))
    );
    assert_eq!(v["headHash"], items[0]["hash"]);

    let (_, _, v) = get(&app, "/api/v1/audit?action=user.&limit=1").await;
    assert_eq!(v["items"][0]["action"], "user.update");
    let cursor = v["nextCursor"].as_str().unwrap().to_owned();
    let (_, _, v) = get(
        &app,
        &format!("/api/v1/audit?action=user.&limit=1&cursor={cursor}"),
    )
    .await;
    assert_eq!(v["items"][0]["action"], "user.create");

    // A viewer can't read the audit log.
    app.auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (_, h, v) = send(
        &app,
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"username": "vic", "password": "a viewer password"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    let cookie = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(v["csrfToken"].is_string());
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/audit")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // ... and the sign-in itself was recorded.
    let (_, _, v) = get(&app, "/api/v1/audit?action=auth.login").await;
    assert_eq!(v["items"][0]["actor"], "vic");
}

/// API-003: behind a trusted proxy, lockouts and audit entries use the forwarded client
/// address, so one client's failures don't lock everyone out through the proxy.
#[tokio::test]
async fn api_003_trusted_proxy_forwards_the_client_address() {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let settings = auth::Settings {
        // Test requests carry no peer address, which reads as 0.0.0.0: make that the proxy.
        trusted_proxies: vec![
            ("0.0.0.0".parse().unwrap(), 32),
            ("10.0.0.0".parse().unwrap(), 8),
        ],
        ..auth::Settings::default()
    };
    let a = Arc::new(auth::Auth::new(state, settings));
    a.create_user(
        "ana",
        "correct horse battery",
        auth::Role::Viewer,
        false,
        NOW,
    )
    .unwrap();
    let router = router(Arc::new(Fake::default()) as Shared, Arc::clone(&a));
    let login = |xff: &str, pw: &str| {
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .header("x-forwarded-for", xff)
            .body(Body::from(
                serde_json::json!({"username": "nobody", "password": pw}).to_string(),
            ))
            .unwrap()
    };
    // Six failures from 192.168.1.66 (forged left-hand entry ignored; 10.x is another proxy).
    for _ in 0..6 {
        let r = router
            .clone()
            .oneshot(login("6.6.6.6, 192.168.1.66, 10.1.2.3", "wrong password!"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = router
        .clone()
        .oneshot(login("192.168.1.66", "wrong password!"))
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "that client is locked"
    );
    // Another client through the same proxy is not.
    let ok = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "192.168.1.20")
        .body(Body::from(
            serde_json::json!({"username": "ana", "password": "correct horse battery"}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(ok).await.unwrap().status(),
        StatusCode::OK
    );
    let lock = a
        .state()
        .audit_page(None, 10, Some("auth.lockout"), None)
        .unwrap();
    assert!(lock.iter().any(|e| e.target == "192.168.1.66"), "{lock:?}");
    let login = a
        .state()
        .audit_page(None, 10, Some("auth.login"), None)
        .unwrap();
    assert_eq!(login[0].remote.as_deref(), Some("192.168.1.20"));
}

// REQ: AGT-009 — a pre-save list check shows the fetched sample lines to operators; an
// agent learns how many lines were unusable and why, not what they said.
#[tokio::test]
async fn agt_009_list_check_samples_are_for_operators() {
    let (app, _) = app();
    let call = |bearer: &str| {
        Request::post("/api/v1/checks/list")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "checking a list")
            .body(Body::from(r#"{"url":"http://127.0.0.1:9/x"}"#))
            .unwrap()
    };
    let (s, _, v) = send(&app, call(&app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["warnings"][1].as_str().unwrap().contains("hunter2"),
        "{v}"
    );
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"lists","kind":"agent","scopes":["config:write:lists"]}"#,
        ))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, call(&agent)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = v["warnings"].to_string();
    assert!(
        !text.contains("hunter2") && text.contains("2 line(s)") && text.contains("not a rule"),
        "{v}"
    );
}

// REQ: OPS-010, AGT-004 — maintenance requests over HTTP: a day at most and a reason required
// (422 each), agents (`ops:maintenance`) at most two hours, with the cap in the hint.
#[tokio::test]
async fn ops_010_maintenance_requests_over_http() {
    let (app, _) = app();
    let post = |token: &str, body: &str| {
        Request::post("/api/v1/nodes/local/maintenance")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "SD card swap")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"forSecs":86401,"reason":"x"}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("maintenance_too_long")
        ),
        "{v}"
    );
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"forSecs":600}"#)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("maintenance_invalid")
        ),
        "{v}"
    );
    let req = Request::post("/api/v1/tokens")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"name":"maint","kind":"agent","scopes":["ops:maintenance"]}"#,
        ))
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(&agent, r#"{"forSecs":10800,"reason":"kernel upgrade"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("2 hours"), "{v}");
    // Within the cap the request reaches the backend (this test backend has no maintenance).
    let (s, _, v) = send(
        &app,
        post(&agent, r#"{"forSecs":3600,"reason":"kernel upgrade"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: API-901 (T58.2) — `GET /config/entries` carries the configuration version as its ETag (read
// before the entries), the same version as `GET /rules`, so a write after it can send `If-Match`.
#[tokio::test]
async fn api_901_config_entries_have_the_config_version_as_etag() {
    let (app, _) = app();
    let etag = |uri: &'static str| {
        let app = &app;
        async move {
            let req = Request::get(uri)
                .header("authorization", format!("Bearer {}", app.bearer))
                .body(Body::empty())
                .unwrap();
            let (s, h, v) = send(app, req).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            h.get("etag").map(|e| e.to_str().unwrap().to_owned())
        }
    };
    let entries = etag("/api/v1/config/entries?kind=exclusions").await;
    assert!(
        entries
            .as_deref()
            .is_some_and(|e| e.starts_with('"') && e.ends_with('"')),
        "{entries:?}"
    );
    assert_eq!(entries, etag("/api/v1/rules").await);
}

// REQ: OBS-024, AGT-004 — simulations over HTTP: `simulate` needs a dry run; agents need
// `querylog:read` (and `config:read` for a whole configuration), never a group restriction;
// `POST /simulate` needs no reason header (it changes nothing).
#[tokio::test]
async fn obs_024_simulation_requests_over_http() {
    let (app, _) = app();
    let put = |token: &str, query: &str| {
        Request::put(format!("/api/v1/rules/r1{query}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "trying it")
            .body(Body::from(r#"{"action":"block","domain":"x.example"}"#))
            .unwrap()
    };
    let sim = |token: &str| {
        Request::post("/api/v1/simulate")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"config":{},"window":"24h"}"#))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(&app, put(&app.bearer, "?simulate=24h")).await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter")),
        "{v}"
    );
    let (s, _, v) = send(&app, put(&app.bearer, "?dryRun=true&simulateUntil=-1h")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // With a dry run the request reaches the backend (this one makes no changes: 503).
    let (s, _, v) = send(&app, put(&app.bearer, "?dryRun=true&simulate=24h")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, sim(&app.bearer)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");

    let token = |scopes: &str, group: Option<&str>| {
        let body = serde_json::json!({"name": format!("t-{scopes}-{group:?}"), "kind": "agent",
            "scopes": scopes.split(',').collect::<Vec<_>>(), "group": group});
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let agent = |scopes: &'static str, group: Option<&'static str>| {
        let req = token(scopes, group);
        let app = &app;
        async move {
            let (s, _, v) = send(app, req).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
            v["token"].as_str().unwrap().to_owned()
        }
    };
    let writer = agent("config:write:rules", None).await;
    let (s, _, v) = send(&app, put(&writer, "?dryRun=true&simulate=24h")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("querylog:read"),
        "{v}"
    );
    // `auto` (what plan tools send) is skipped for it, not refused.
    let (s, _, v) = send(&app, put(&writer, "?dryRun=true&simulate=auto")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let reader = agent("querylog:read", None).await;
    let (s, _, v) = send(&app, sim(&reader)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("config:read"), "{v}");
    let both = agent("querylog:read,config:read", None).await;
    let (s, _, v) = send(&app, sim(&both)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "no reason needed: {v}");
}

// REQ: OBS-025 — the identity routes answer (this backend identifies nothing).
#[tokio::test]
async fn obs_025_identity_routes() {
    let (app, _) = app();
    let get = |path: &str| {
        Request::get(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, get("/api/v1/clients/identities")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"], serde_json::json!([]));
    let (s, _, v) = send(&app, get("/api/v1/clients/192.168.1.20/identity")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: OBS-024 — `simulate` and `simulateUntil` as the backend takes them.
#[test]
fn obs_024_simulate_parameters() {
    use crate::config_api::{WriteOpts, simulate_opts};
    let opts = |dry_run: bool, simulate: Option<&str>, until: Option<&str>| WriteOpts {
        dry_run,
        simulate: simulate.map(str::to_owned),
        simulate_until: until.map(str::to_owned),
    };
    assert_eq!(simulate_opts(&opts(true, None, None), NOW).unwrap(), None);
    assert_eq!(
        simulate_opts(&opts(false, Some("auto"), None), NOW).unwrap(),
        None
    );
    assert!(simulate_opts(&opts(false, Some("24h"), None), NOW).is_err());
    let s = simulate_opts(&opts(true, Some("true"), None), NOW)
        .unwrap()
        .unwrap();
    assert_eq!((s.window, s.auto, s.until_s), (None, false, None));
    let s = simulate_opts(&opts(true, Some("auto"), None), NOW)
        .unwrap()
        .unwrap();
    assert!(s.auto);
    let s = simulate_opts(&opts(true, Some("7d"), Some("-1h")), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(
        (s.window.as_deref(), s.until_s),
        (Some("7d"), Some(NOW - 3600))
    );
    assert!(simulate_opts(&opts(true, Some("24h"), Some("soon")), NOW).is_err());
}

// REQ: AGT-005 — a change made through MCP is audited with the agent's address: the REST
// call behind the tool runs in-process and has no peer address of its own.
#[tokio::test]
async fn agt_005_mcp_changes_keep_the_client_address() {
    let (app, _) = app();
    let mut req = Request::post("/mcp")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "flush_cache", "arguments": {"reason": "stale answers"}}})
            .to_string(),
        ))
        .unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [192, 168, 1, 77],
            40_000,
        ))));
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["result"]["isError"], false, "{v}");
    let flush = app
        .auth
        .state()
        .audit_page(None, 10, Some("cache.flush"), None)
        .unwrap();
    assert_eq!(flush.len(), 1, "{flush:?}");
    assert_eq!(flush[0].remote.as_deref(), Some("192.168.1.77"));
    assert_eq!(flush[0].reason.as_deref(), Some("stale answers"));
}

// REQ: DNS-905 (T40.4) — the flush by type, kind and recursor: a viewer can't; bad combinations
// are refused before anything is flushed; each flush that runs is audited with what it was.
#[tokio::test]
async fn dns_905_flush_choices_are_validated_and_audited() {
    let (app, fake) = app();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let url = "/api/v1/cache/flush";
    let post = |uri: &str, bearer: &str, body: serde_json::Value| {
        Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (s, _, _) = send(
        &app,
        post(url, &viewer, serde_json::json!({"kind": "negative"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a viewer can't");
    for bad in [
        serde_json::json!({"kind": "stale"}),
        serde_json::json!({"recursor": "everything"}),
        serde_json::json!({"recursor": "cuts", "name": "example.com"}),
        serde_json::json!({"recursor": "rtts", "type": "A"}),
        serde_json::json!({"subtree": true}),
    ] {
        let (s, _, v) = send(&app, post(url, &app.bearer, bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let audited = || {
        app.auth
            .state()
            .audit_page(None, 10, Some("cache.flush"), None)
            .unwrap()
            .len()
    };
    assert_eq!(audited(), 0, "refused flushes leave no record");
    for ok in [
        serde_json::json!({"name": "www.example.com", "type": "AAAA"}),
        serde_json::json!({"kind": "negative"}),
        serde_json::json!({"kind": "bogus"}),
        serde_json::json!({"recursor": "cuts"}),
    ] {
        let (s, _, v) = send(&app, post(url, &app.bearer, ok.clone())).await;
        assert_eq!(s, StatusCode::OK, "{ok}: {v}");
    }
    assert_eq!(audited(), 4);
    let marks: Vec<String> = fake
        .notes
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.summary.clone())
        .collect();
    assert!(
        marks.iter().any(|m| m.contains("recursor cuts flushed")),
        "{marks:?}"
    );
    assert!(
        marks.iter().any(|m| m.contains("negative answers")),
        "{marks:?}"
    );
    assert!(
        marks.iter().any(|m| m.contains("AAAA answers")),
        "{marks:?}"
    );
}

// REQ: AGT-009 (review 06-04) — an agent's rate limit counts tool calls: the REST read behind
// `get_overview` doesn't take a second request from the bucket.
#[tokio::test]
async fn agt_009_a_tool_call_costs_one_request() {
    let (app, _) = app();
    let (s, _, v) = send(
        &app,
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": "slow", "kind": "agent",
                    "scopes": ["analytics:read"], "ratePerMinute": 2})
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let overview = || {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "get_overview", "arguments": {}}})
                .to_string(),
            ))
            .unwrap()
    };
    for n in 1..=2 {
        let (s, _, v) = send(&app, overview()).await;
        assert_eq!(s, StatusCode::OK, "call {n}: {v}");
        assert_eq!(v["result"]["isError"], false, "call {n}: {v}");
    }
    let (s, _, v) = send(&app, overview()).await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "the third in a minute: {v}"
    );
}

// REQ: AGT-009 — a JSON-RPC batch is bounded: every message in it runs in turn.
#[tokio::test]
async fn agt_009_mcp_batches_are_bounded() {
    let (app, _) = app();
    let rpc = |n: usize| {
        let msgs: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        Request::post("/mcp")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::Value::Array(msgs).to_string()))
            .unwrap()
    };
    // 16 is `mcp::MAX_BATCH` (spelled out so the test also runs against older code).
    let (s, _, v) = send(&app, rpc(16)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v.as_array().map(Vec::len), Some(16));
    let (s, _, v) = send(&app, rpc(17)).await;
    assert_eq!(
        (s, v["error"]["code"].as_i64()),
        (StatusCode::BAD_REQUEST, Some(-32600)),
        "{v}"
    );
}

// REQ: AGT-009 (review 06-07) — every message in a batch counts against an agent's rate, so a
// batch can't multiply it.
#[tokio::test]
async fn agt_009_a_batch_counts_each_message() {
    let (app, _) = app();
    let token = |name: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": name, "kind": "agent",
                    "scopes": ["analytics:read"], "ratePerMinute": 3})
                .to_string(),
            ))
            .unwrap()
    };
    let batch = |agent: &str, n: usize| {
        let msgs: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::Value::Array(msgs).to_string()))
            .unwrap()
    };
    let (_, _, v) = send(&app, token("three")).await;
    let three = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, batch(&three, 3)).await;
    assert_eq!(s, StatusCode::OK, "three messages fit a rate of 3: {v}");
    let (_, _, v) = send(&app, token("four")).await;
    let four = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, batch(&four, 4)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "four don't: {v}");
}

// REQ: AGT-007 (review 06-09) — a plan holds the write and its reason: the operators who decide
// on plans see every one, a viewer only their own.
#[tokio::test]
async fn agt_007_viewers_see_only_their_own_plans() {
    let (app, _) = app();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    app.auth.plans().add(crate::plans::Plan {
        id: "p1".into(),
        tool: "plan_block_domain".into(),
        summary: "block ads.example".into(),
        method: "PUT".into(),
        path: "/api/v1/rules/x".into(),
        body: None,
        write_body: None,
        preview: serde_json::json!({}),
        config_version: 1,
        reason: "too many ads".into(),
        requested_by: "agent:helper (owner: admin)".into(),
        owner: "token:someone-else".into(),
        created_unix_seconds: now,
        expires_unix_seconds: now + 600,
        state: "pending".into(),
        needs_approval: true,
        decided_by: None,
        result: None,
    });
    let (s, _, v) = get(&app, "/api/v1/plans").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["items"].as_array().map(Vec::len),
        Some(1),
        "an admin sees it"
    );
    app.auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (_, h, _) = send(
        &app,
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"username": "vic", "password": "a viewer password"}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    let cookie = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/plans")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["items"].as_array().map(Vec::len),
        Some(0),
        "a viewer doesn't: {v}"
    );
}

// REQ: API-003 (ADR-029, review 06-05) — `X-Forwarded-Proto: https` counts only from a trusted
// proxy or loopback: a client on plain HTTP can't claim HTTPS to use HTTP Basic.
#[tokio::test]
async fn api_003_forwarded_proto_counts_only_from_trusted_peers() {
    let (app, _) = app();
    app.auth
        .create_user(
            "prom",
            "correct horse battery",
            auth::Role::Viewer,
            true,
            NOW,
        )
        .unwrap();
    // Built at run time from the test credential, so no encoded header sits in the source.
    let prom_header = {
        use base64::Engine as _;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("prom:correct horse battery")
        )
    };
    let from = |peer: [u8; 4]| {
        let mut req = Request::get("/api/v1/stats/summary")
            .header("authorization", prom_header.as_str())
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                peer, 40_000,
            ))));
        req
    };
    let (s, _, v) = send(&app, from([192, 168, 1, 50])).await;
    assert_ne!(
        s,
        StatusCode::OK,
        "a LAN client's own header doesn't count: {v}"
    );
    let (s, _, v) = send(&app, from([127, 0, 0, 1])).await;
    assert_eq!(s, StatusCode::OK, "a TLS terminator on this host: {v}");
    // REQ: API-003 (ADR-149) — the listener's own TLS counts from anywhere, with no header.
    let mut req = from([192, 168, 1, 50]);
    req.headers_mut().remove("x-forwarded-proto");
    req.extensions_mut().insert(auth::routes::TlsConnection);
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "over the API listener's TLS: {v}");
}

// REQ: API-003, API-006 (review 06-06) — an admin lists another user's API tokens and revokes
// one without touching the user; the revocation is audited with the owner.
#[tokio::test]
async fn api_003_admins_revoke_other_users_tokens() {
    let (app, _) = app();
    let ana = app
        .auth
        .create_user(
            "ana",
            "another long password",
            auth::Role::Operator,
            false,
            NOW,
        )
        .unwrap();
    app.auth
        .state()
        .create_token("tk1", ana.id, "laptop script", b"hash", "write", None, NOW)
        .unwrap();
    let (s, _, v) = get(&app, &format!("/api/v1/users/{}/tokens", ana.id)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["id"], "tk1", "{v}");
    let delete = |path: String| {
        Request::delete(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let path = format!("/api/v1/users/{}/tokens/tk1", ana.id);
    let (s, _, v) = send(&app, delete(path.clone())).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (_, _, v) = get(&app, &format!("/api/v1/users/{}/tokens", ana.id)).await;
    assert_eq!(v["items"].as_array().map(Vec::len), Some(0), "{v}");
    let (s, _, _) = send(&app, delete(path)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "already gone");
    let revoked = app
        .auth
        .state()
        .audit_page(None, 10, Some("token.revoke"), None)
        .unwrap();
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert!(
        revoked[0].detail.contains("\"owner\":\"ana\""),
        "{revoked:?}"
    );
    assert!(
        app.auth
            .state()
            .user(ana.id)
            .unwrap()
            .is_some_and(|u| !u.disabled)
    );
}

// REQ: OBS-033, AGT-004, AGT-005 — notes over HTTP: 201 with the line as written; 422
// `annotation_text` past 200 characters and `annotation_time` ahead of now; PUT and DELETE 405;
// an agent token needs `ops:annotate` (403 without), and its note and audit entry name its
// owner; a viewer reads but can't write; the read pages with `truncated` and `nextBefore`.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: write, refuse, scope, audit, read
async fn obs_033_notes_over_http() {
    let (app, fake) = app();
    let post = |token: &str, body: serde_json::Value| {
        Request::post("/api/v1/annotations")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "recording why")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(
        &app,
        post(&app.bearer, serde_json::json!({"text": " moved the AP "})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["kind"].as_str(), v["text"].as_str(), v["actor"].as_str()),
        (
            Some("note"),
            Some("moved the AP"),
            Some("token:tests (owner: root)")
        )
    );
    assert_eq!(v["tUnixMs"], NOW * 1000);
    let (s, _, v) = send(
        &app,
        post(&app.bearer, serde_json::json!({"text": "x".repeat(201)})),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("annotation_text")),
        "{v}"
    );
    let (s, _, v) = send(
        &app,
        post(
            &app.bearer,
            serde_json::json!({"text": "later", "time": "2026-10-04T01:00:00Z"}),
        ),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("annotation_time")),
        "{v}"
    );
    for m in ["PUT", "DELETE"] {
        let req = Request::builder()
            .method(m)
            .uri("/api/v1/annotations")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(
            (s, code(&v).as_deref()),
            (StatusCode::METHOD_NOT_ALLOWED, Some("method_not_allowed")),
            "{m}: {v}"
        );
    }
    // Agents: the scope, and their owner in the note and the audit log.
    let token = |name: &str, scopes: &[&str]| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"name": name, "kind": "agent", "scopes": scopes}).to_string(),
            ))
            .unwrap()
    };
    let (s, _, v) = send(&app, token("reader", &["analytics:read"])).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let reader = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(&reader, serde_json::json!({"text": "not allowed"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, token("noter", &["ops:annotate"])).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let noter = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(
        &app,
        post(
            &noter,
            serde_json::json!({"text": "ISP outage", "time": "-2h"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["actor"], "agent:noter (owner: root)");
    assert_eq!(v["tUnixMs"], (NOW - 7200) * 1000);
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("annotation.note"), None)
        .unwrap();
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert!(
        audit.iter().any(|a| a.actor == "agent:noter (owner: root)"),
        "{audit:?}"
    );
    assert_eq!(
        fake.notes.lock().unwrap().len(),
        2,
        "refused notes never reach the backend"
    );
    // The read: newest first, one more than asked says there are more.
    let (s, _, v) = get(&app, "/api/v1/annotations?limit=1").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["text"], "moved the AP");
    assert_eq!(v["truncated"], true);
    let before = v["nextBefore"].as_str().unwrap().to_owned();
    let (_, _, v) = get(
        &app,
        &format!("/api/v1/annotations?limit=1&before={before}"),
    )
    .await;
    assert_eq!(v["items"][0]["text"], "ISP outage");
    assert_eq!(v["truncated"], false);
    let (s, _, v) = get(&app, "/api/v1/annotations?kinds=reboot").await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::BAD_REQUEST, Some("invalid_parameter"))
    );
}

// REQ: API-003 (T10.7, ADR-142) — account changes need a signed-in session: an API token
// (even an admin's) can't create or revoke tokens, change the password, or touch two-factor
// sign-in. A wrong current password counts toward the sign-in lockout.
#[tokio::test]
async fn api_003_account_changes_need_a_signed_in_session() {
    let (app, _) = app();
    let bearer = |method: &str, uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let null = serde_json::Value::Null;
    for (method, uri, body) in [
        (
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "more"}),
        ),
        ("DELETE", "/api/v1/tokens/whatever", null.clone()),
        (
            "POST",
            "/api/v1/displays",
            serde_json::json!({"name": "hall"}),
        ),
        (
            "POST",
            "/api/v1/auth/password",
            serde_json::json!({"currentPassword": "correct horse battery",
                "newPassword": "a brand new password"}),
        ),
        ("POST", "/api/v1/auth/totp/setup", null.clone()),
        (
            "POST",
            "/api/v1/auth/totp/enable",
            serde_json::json!({"code": "123456"}),
        ),
        (
            "POST",
            "/api/v1/auth/totp/disable",
            serde_json::json!({"password": "correct horse battery"}),
        ),
    ] {
        let (s, _, v) = send(&app, bearer(method, uri, body)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
        assert!(
            v["detail"].as_str().unwrap().contains("signed-in session"),
            "{method} {uri}: {v}"
        );
    }
    // The signed-in session can.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "more"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    // Guessing the current password through a session locks the account like sign-in does.
    let wrong = serde_json::json!({"currentPassword": "not the password",
        "newPassword": "a brand new password"});
    for n in 1..=5 {
        let (s, _, v) = send(
            &app,
            app.signed_in("POST", "/api/v1/auth/password", wrong.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {n}: {v}");
    }
    let (s, _, _) = send(&app, app.signed_in("POST", "/api/v1/auth/password", wrong)).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the sixth is counted and locks"
    );
    let right = serde_json::json!({"currentPassword": "correct horse battery",
        "newPassword": "a brand new password"});
    let (s, _, v) = send(&app, app.signed_in("POST", "/api/v1/auth/password", right)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "locked, even with the right password: {v}"
    );
}

// REQ: FLT-017 — the workload routes: off by default (409 with a hint), the status, and a map
// rule's key with its slashes reaching the backend whole.
#[tokio::test]
async fn flt_017_kubernetes_routes() {
    let (app, fake) = app();
    let (s, ctype, v) = get(&app, "/api/v1/kubernetes/workloads").await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(ctype, "application/problem+json");
    assert_eq!(v["code"], "kubernetes_disabled");
    assert!(v["hint"].as_str().unwrap().contains("kubernetes.enabled"));
    let (s, _, v) = get(&app, "/api/v1/kubernetes/status").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], false);
    let req = Request::put("/api/v1/kubernetes/map/media/deploy/jellyfin?dryRun=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"group":"iot"}"#))
        .unwrap();
    let _ = send(&app, req).await;
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.iter()
            .any(|x| x == r#"managed KubernetesMap media/deploy/jellyfin {"group":"iot"}"#),
        "{seen:?}"
    );
}

// REQ: CLU-014, AGT-004 (AC 2) — drill requests over HTTP: 15 to 300 seconds (301 is 422
// `drill_targets`), a reason required, agents need `ops:drill` (403 without it, even with
// `ops:maintenance`); reads are routed; a window outside 1d to 7d is 400.
#[tokio::test]
async fn clu_014_drill_requests_over_http() {
    let (app, _) = app();
    let post = |token: &str, body: &str| {
        Request::post("/api/v1/nodes/local/drill")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("x-wrendns-reason", "second server?")
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    let code = |v: &serde_json::Value| v["code"].as_str().map(str::to_owned);
    let (s, _, v) = send(
        &app,
        post(
            &app.bearer,
            r#"{"forSecs":301,"targets":"all","reason":"x"}"#,
        ),
    )
    .await;
    assert_eq!(
        (s, code(&v).as_deref()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("drill_targets")),
        "{v}"
    );
    assert!(v["hint"].as_str().unwrap().contains("5 minutes"), "{v}");
    let (s, _, v) = send(&app, post(&app.bearer, r#"{"targets":"all"}"#)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, _, v) = send(
        &app,
        post(&app.bearer, r#"{"targets":{"clients":[]},"reason":"x"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let token = |scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"drill-{}","kind":"agent","scopes":[{scopes}]}}"#,
                scopes.len()
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token(r#""ops:maintenance""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let maint = v["token"].as_str().unwrap().to_owned();
    let body = r#"{"forSecs":30,"targets":{"group":"iot"},"reason":"second server?"}"#;
    let (s, _, v) = send(&app, post(&maint, body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = send(&app, token(r#""ops:drill""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let drill = v["token"].as_str().unwrap().to_owned();
    // With the scope the request reaches the backend (this test backend has no drills).
    let (s, _, v) = send(&app, post(&drill, body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let get = |path: &str| {
        Request::get(path)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, get("/api/v1/drills")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/drills?limit=51")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/clients/affinity?window=9d")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _, v) = send(&app, get("/api/v1/nodes/local/drill")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
}

// REQ: FLT-004, AGT-002, AGT-003, AGT-004, AGT-005 — "update lists now" over HTTP: 202 with
// what was queued (every list, or the ones named), a dry run that queues nothing, an
// Idempotency-Key replay, the audit entry, 404 for an unknown list, and the roles and scope:
// operators and `config:write:lists` agents (with a reason), not viewers or read-only agents.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: queue, dry run, replay, refuse
async fn flt_004_update_lists_now_over_http() {
    let (app, fake) = app();
    let post = |uri: &str, bearer: &str, body: &str, extra: &[(&str, &str)]| {
        let mut b = Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json");
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body.to_owned())).unwrap()
    };
    let queued = |fake: &Fake| {
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.starts_with("lists_refresh"))
            .cloned()
            .collect::<Vec<_>>()
    };
    // No body: every enabled list.
    let (s, _, v) = send(&app, post("/api/v1/lists/refresh", &app.bearer, "", &[])).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["queued"], serde_json::json!(["hagezi", "mine"]));
    assert_eq!(v["dryRun"], false);
    assert_eq!(v["node"], "test");
    assert_eq!(
        queued(&fake),
        ["lists_refresh None by token:tests (owner: root)"]
    );
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("lists.refresh"), None)
        .unwrap();
    assert_eq!(
        (audit.len(), audit[0].target.as_str()),
        (1, "*"),
        "{audit:?}"
    );

    // A dry run says what it would queue, queues nothing, and isn't audited.
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/lists/refresh?dryRun=true",
            &app.bearer,
            r#"{"names":["mine","old"]}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(
        (v["dryRun"].as_bool(), v["queued"].clone()),
        (Some(true), serde_json::json!(["mine"]))
    );
    assert_eq!(v["skipped"][0]["name"], "old");
    assert_eq!(v["skipped"][0]["reason"], "disabled");
    assert_eq!(queued(&fake).len(), 1);

    // Idempotency: the same key and request replays the first answer without queuing again;
    // the same key for another request is refused.
    let key = [("idempotency-key", "refresh-1")];
    let (s, h, _) = send(
        &app,
        post(
            "/api/v1/lists/refresh",
            &app.bearer,
            r#"{"names":["mine"]}"#,
            &key,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert!(h.get("idempotency-replayed").is_none());
    let (s, h, v) = send(
        &app,
        post(
            "/api/v1/lists/refresh",
            &app.bearer,
            r#"{"names":["mine"]}"#,
            &key,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(h.get("idempotency-replayed").unwrap(), "true");
    assert_eq!(v["queued"], serde_json::json!(["mine"]));
    assert_eq!(queued(&fake).len(), 2, "{:?}", queued(&fake));
    let (s, _, _) = send(
        &app,
        post(
            "/api/v1/lists/refresh",
            &app.bearer,
            r#"{"names":["hagezi"]}"#,
            &key,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Unknown names, a malformed body, unknown fields.
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/lists/refresh",
            &app.bearer,
            r#"{"names":["nope"]}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("hagezi"), "{v}");
    for bad in ["{", r#"{"all":true}"#, r#"{"names":[""]}"#] {
        let (s, _, v) = send(&app, post("/api/v1/lists/refresh", &app.bearer, bad, &[])).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // A viewer can't.
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let (s, _, _) = send(&app, post("/api/v1/lists/refresh", &viewer, "{}", &[])).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Agents: config:write:lists and a reason.
    let token = |name: &str, scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"{name}","kind":"agent","scopes":[{scopes}]}}"#
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token("reader", r#""config:read""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let reader = v["token"].as_str().unwrap().to_owned();
    let why = [(
        "x-wrendns-reason",
        "the list maintainer fixed a false positive",
    )];
    let (s, _, v) = send(&app, post("/api/v1/lists/refresh", &reader, "{}", &why)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("config:write:lists"),
        "{v}"
    );
    let (s, _, v) = send(&app, token("lists", r#""config:write:lists""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, _) = send(&app, post("/api/v1/lists/refresh", &agent, "{}", &[])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "agents must give a reason");
    let (s, _, v) = send(&app, post("/api/v1/lists/refresh", &agent, "{}", &why)).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("lists.refresh"), None)
        .unwrap();
    assert!(audit[0].actor.starts_with("agent:lists"), "{audit:?}");
    assert_eq!(audit[0].reason.as_deref(), Some(why[0].1));

    // The MCP tool is a thin wrapper over the same route.
    let rpc = |body: serde_json::Value| {
        Request::post("/mcp")
            .header("authorization", format!("Bearer {agent}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let (_, _, v) = send(
        &app,
        rpc(serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "refresh_lists", "arguments": {"names": ["hagezi"], "dryRun": true, "reason": "check first"}}})),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(
        v["result"]["structuredContent"]["result"]["queued"],
        serde_json::json!(["hagezi"]),
        "{v}"
    );
    assert_eq!(v["result"]["structuredContent"]["result"]["dryRun"], true);
    let (_, _, v) = send(
        &app,
        rpc(
            serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "refresh_lists", "arguments": {"reason": "lists are a day old"}}}),
        ),
    )
    .await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let last = queued(&fake).last().cloned().unwrap();
    assert!(
        last.starts_with("lists_refresh None by agent:lists"),
        "{last}"
    );
}

/// REQ: DSC-004, AGT-001..005 (T25.6, ADR-1002) - `POST /api/v1/discovery/snmp/test` over HTTP: the
// admin's call with a name only (an address or another field is a 400), a dry run that is not
// audited, the audit entry `discovery.snmp_test`, an Idempotency-Key replay, 404 for an unknown
// agent, 429 with Retry-After for a second test, and the roles and scope: admins, and agents with
// `ops:discovery_test` and a reason (not operators, viewers or read-only agents).
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one story: test, dry run, replay, refuse
async fn dsc_004_snmp_test_over_http() {
    let (app, fake) = app();
    let post = |uri: &str, bearer: &str, body: &str, extra: &[(&str, &str)]| {
        let mut b = Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json");
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body.to_owned())).unwrap()
    };
    let calls = |fake: &Fake| {
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.starts_with("snmp_test"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let url = "/api/v1/discovery/snmp/test";
    // A dry run lists the OIDs and is not audited.
    let (s, _, v) = send(
        &app,
        post(
            &format!("{url}?dryRun=true"),
            &app.bearer,
            r#"{"agent":"gateway"}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["dryRun"].as_bool(), v["ok"].as_bool()),
        (Some(true), Some(true))
    );
    assert_eq!(v["oids"][0]["probeOid"], "1.3.6.1.2.1.4.35.1.4");
    assert!(v["capability"].is_null());
    let audit = |app: &TestApp| {
        app.auth
            .state()
            .audit_page(None, 10, Some("discovery.snmp_test"), None)
            .unwrap()
    };
    assert_eq!(audit(&app).len(), 0);
    // A test answers with the capability record and is audited as `discovery.snmp_test`.
    let (s, _, v) = send(&app, post(url, &app.bearer, r#"{"agent":"gateway"}"#, &[])).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["capability"]["level"], "authPriv");
    let a = audit(&app);
    assert_eq!((a.len(), a[0].target.as_str()), (1, "gateway"), "{a:?}");
    assert!(
        calls(&fake)
            .contains(&"snmp_test gateway dry=false by token:tests (owner: root)".to_owned())
    );
    // A second test is refused, with how long to wait.
    let (s, h, v) = send(&app, post(url, &app.bearer, r#"{"agent":"gateway"}"#, &[])).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(h.get("retry-after").unwrap(), "30");
    // Idempotency: a keyed success replays the first answer without reaching the backend again.
    let (app2, fake2) = self::app();
    let key = [("idempotency-key", "t-1")];
    let (s, _, _) = send(
        &app2,
        post(url, &app2.bearer, r#"{"agent":"gateway"}"#, &key),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, h, v) = send(
        &app2,
        post(url, &app2.bearer, r#"{"agent":"gateway"}"#, &key),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h.get("idempotency-replayed").unwrap(), "true");
    assert_eq!(
        calls(&fake2).len(),
        1,
        "the replay didn't reach the backend"
    );
    let (s, _, _) = send(&app2, post(url, &app2.bearer, r#"{"agent":"other"}"#, &key)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // An unknown agent is a 404 that lists the agents.
    let (s, _, v) = send(&app, post(url, &app.bearer, r#"{"agent":"nope"}"#, &[])).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    assert!(v["hint"].as_str().unwrap().contains("gateway"));
    // A name only: an address, another field, a blank name and bad JSON are 400s.
    for bad in [
        r#"{"agent":"192.168.1.1"}"#,
        r#"{"agent":"10.0.0.1:161"}"#,
        r#"{"agent":"gateway","address":"10.0.0.1"}"#,
        r#"{"agent":" "}"#,
        r#"{"address":"10.0.0.1"}"#,
        "{",
    ] {
        let (s, _, v) = send(&app, post(url, &app.bearer, bad, &[])).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let before = calls(&fake).len();

    // An operator and a viewer can't: it sends packets to a device.
    for (name, role) in [("olive", auth::Role::Operator), ("vic", auth::Role::Viewer)] {
        let u = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
        app.auth
            .state()
            .create_token(
                &tid,
                u.id,
                name,
                &auth::crypto::secret_hash(&secret),
                "write",
                None,
                NOW,
            )
            .unwrap();
        let t = format!("tt_{tid}_{secret}");
        let (s, _, _) = send(&app, post(url, &t, r#"{"agent":"gateway"}"#, &[])).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{name}");
    }
    // Agents: ops:discovery_test and a reason.
    let token = |name: &str, scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"{name}","kind":"agent","scopes":[{scopes}]}}"#
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token("reader", r#""config:read""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let reader = v["token"].as_str().unwrap().to_owned();
    let why = [("x-wrendns-reason", "the gateway was replaced")];
    let (s, _, v) = send(&app, post(url, &reader, r#"{"agent":"gateway"}"#, &why)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("ops:discovery_test"),
        "{v}"
    );
    let (s, _, v) = send(&app, token("prober", r#""ops:discovery_test""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, _) = send(&app, post(url, &agent, r#"{"agent":"gateway"}"#, &[])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "agents must give a reason");
    let (s, _, v) = send(
        &app,
        post(
            &format!("{url}?dryRun=true"),
            &agent,
            r#"{"agent":"gateway"}"#,
            &why,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(calls(&fake).len(), before + 1);
}

/// REQ: API-007 (T24.18, ADR-940) — importing a Pi-hole export is an admin's: a viewer is refused
// on every import route, an agent is refused whatever its scopes, and an admin gets past the
// role check (the test backend has no import, so it answers unavailable, not forbidden).
#[tokio::test]
async fn api_007_pihole_import_admin_only() {
    let (app, _) = app();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let raw = |method: &str, uri: &str, bearer: &str| {
        let b = match method {
            "DELETE" => Request::delete(uri),
            _ => Request::post(uri),
        };
        b.header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(b"PK\x03\x04 a file".to_vec()))
            .unwrap()
    };
    for (method, uri) in [
        ("POST", "/api/v1/import/pihole"),
        ("POST", "/api/v1/import/pihole/plans/abc/apply"),
        ("DELETE", "/api/v1/import/pihole/plans/abc"),
    ] {
        let (s, _, v) = send(&app, raw(method, uri, &viewer)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "a viewer, {method} {uri}: {v}");
    }

    // An agent with a scope for the same write, still refused.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "helper", "kind": "agent",
                "scopes": ["config:write:clients", "config:write:special"], "ratePerMinute": 600}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, raw("POST", "/api/v1/import/pihole", &agent)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // The auth layer refuses agent tokens on this path, before the handler runs.
    assert_eq!(v["code"], "forbidden", "{v}");

    // An admin passes the role check; the test backend has no import.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/import/pihole/plans/abc/apply",
            serde_json::json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

// REQ: API-007 (T24.18, ADR-940) — an operator is refused on every import route as a viewer is:
// the import is an admin's alone.
#[tokio::test]
async fn api_007_pihole_import_operator_refused() {
    let (app, _) = app();
    let op = app
        .auth
        .create_user(
            "oscar",
            "an operator password",
            auth::Role::Operator,
            false,
            NOW,
        )
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            op.id,
            "ops",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let bearer = format!("tt_{tid}_{secret}");
    for (method, uri) in [
        ("POST", "/api/v1/import/pihole"),
        ("POST", "/api/v1/import/pihole/plans/abc/apply"),
        ("DELETE", "/api/v1/import/pihole/plans/abc"),
    ] {
        let req = match method {
            "DELETE" => Request::delete(uri),
            _ => Request::post(uri),
        };
        let req = req
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(b"PK a file".to_vec()))
            .unwrap();
        let (s, _, v) = send(&app, req).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "an operator, {method} {uri}: {v}");
    }
}

// REQ: API-007 (T24.18, ADR-940) — a change stored before a failed reload is audited as
// `import.pihole`, and the caller gets a 500 that says the change was saved.
#[tokio::test]
async fn api_007_pihole_import_apply_is_audited_when_the_reload_fails() {
    let (app, _) = app();
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/import/pihole/plans/reload-fails/apply",
            serde_json::json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("was saved"),
        "{v}"
    );
    let entries = app
        .auth
        .state()
        .audit_page(None, 50, Some("import.pihole"), None)
        .unwrap();
    assert_eq!(entries.len(), 1, "one audit record for the stored change");
}

// REQ: API-007 (T24.18) — an upload over 64 MiB is refused with 413 before anything reads it, so
// a large body costs the node its limit and no more.
#[tokio::test]
async fn api_007_pihole_import_upload_limit() {
    let (app, _) = app();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/import/pihole")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .header("content-type", "application/octet-stream")
        .body(Body::from(vec![0u8; (64 << 20) + 1]))
        .unwrap();
    let (s, _, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

// REQ: API-007 (T24.18, AGT-003) — a discard sent again with its Idempotency-Key gets the first
// answer, not a 404.
#[tokio::test]
async fn api_007_pihole_import_discard_is_idempotent() {
    let (app, _) = app();
    let key = "discard-key-1";
    let del = || {
        Request::builder()
            .method("DELETE")
            .uri("/api/v1/import/pihole/plans/no-such-plan")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("idempotency-key", key)
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, _) = send(&app, del()).await;
    assert_eq!(s, StatusCode::OK);
    // The retry is answered from the record: the same status and body, marked as a replay.
    let resp = app.router.clone().oneshot(del()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("idempotency-replayed")
            .map(|v| v.to_str().unwrap()),
        Some("true")
    );
    // Without the key the same request is a second, unanswered discard.
    let plain = Request::builder()
        .method("DELETE")
        .uri("/api/v1/import/pihole/plans/no-such-plan")
        .header("cookie", &app.cookie)
        .header("x-csrf-token", &app.csrf)
        .body(Body::empty())
        .unwrap();
    let (s, _, _) = send(&app, plain).await;
    assert_eq!(s, StatusCode::OK);
}

// ---- REQ: API-005 (T24.10, ADR-961) — the Pi-hole compatible API

/// A request to the compatible API: any method, optional JSON body and headers.
fn pi(
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

/// An admin changes the settings over the API: `(status, body)`.
async fn pi_admin(
    app: &TestApp,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let (s, _, v) = send(
        app,
        pi(
            method,
            uri,
            &[("authorization", &format!("Bearer {}", app.bearer))],
            Some(body),
        ),
    )
    .await;
    (s, v)
}

/// Turns the API on with a fresh token and returns the token.
async fn pi_on(app: &TestApp) -> String {
    let (s, v) = pi_admin(
        app,
        "POST",
        "/api/v1/pihole-api/token",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let token = v["token"].as_str().unwrap().to_owned();
    let (s, v) = pi_admin(
        app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"enabled": true}),
    )
    .await;
    assert_eq!(
        (s, v["enabled"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    token
}

/// Signs in to v6 with `token`: the session id.
async fn pi_sid(app: &TestApp, token: &str) -> String {
    let (s, _, v) = send(
        app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": token})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["session"]["valid"], true);
    assert_eq!(v["session"]["validity"], 300);
    v["session"]["sid"].as_str().unwrap().to_owned()
}

fn audit_count(app: &TestApp, action: &str) -> usize {
    app.auth
        .state()
        .audit_page(None, 100, Some(action), None)
        .unwrap()
        .len()
}

/// The denied audit is written off the async threads: wait for it to land.
async fn audit_count_settled(app: &TestApp, action: &str, want: usize) -> usize {
    for _ in 0..100 {
        if audit_count(app, action) == want {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    audit_count(app, action)
}

/// REQ: API-005 (ADR-961 §3, §8) — off by default: every compatible path answers the ordinary 404
/// (a scanner learns nothing), a token that exists is useless until the API is on, and a write
/// attempt is audited once.
#[tokio::test]
async fn api_005_pihole_api_is_off_by_default_and_answers_404() {
    let (app, fake) = app();
    for (m, u) in [
        ("POST", "/api/auth"),
        ("GET", "/api/auth"),
        ("GET", "/api/stats/summary"),
        ("GET", "/api/dns/blocking"),
        ("POST", "/api/dns/blocking"),
        ("GET", "/admin/api.php?summaryRaw&auth=x"),
        ("GET", "/admin/api.php?disable=300&auth=x"),
        ("GET", "/admin/api.php?versions"),
    ] {
        let (s, _, v) = send(&app, pi(m, u, &[], None)).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{m} {u}: {v}");
    }
    let (s, v) = pi_admin(
        &app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"enabled": true}),
    )
    .await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict")),
        "no token yet: {v}"
    );
    // A token alone doesn't turn it on.
    let (s, v) = pi_admin(
        &app,
        "POST",
        "/api/v1/pihole-api/token",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let token = v["token"].as_str().unwrap();
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": token})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "off, token or not");
    let (s, _, _) = send(
        &app,
        pi(
            "GET",
            &format!("/admin/api.php?disable&auth={token}"),
            &[],
            None,
        ),
    )
    .await;
    // v5's path answers as any unknown page does (the web UI), never a Pi-hole answer.
    assert!(
        s == StatusCode::OK || s == StatusCode::NOT_FOUND,
        "off: like an unknown page, got {s}"
    );
    assert!(
        !fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("pause")),
        "nothing paused"
    );
    // Off: nothing is audited (no write path for a node that never turned it on).
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(audit_count(&app, "pihole_api.denied"), 0);
}

/// REQ: API-005, AGT-004 (ADR-961 §7) — the settings are an admin's: the token is shown once and
/// only its hash is stored; a viewer and an agent can't change them (an agent with `config:read`
/// may read the status); every change is audited without the token.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one flow: roles, token once, hash only, settings, audit
async fn api_005_pihole_api_settings_are_an_admins_and_the_token_is_shown_once() {
    let (app, _) = app();
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    for (m, u) in [
        ("GET", "/api/v1/pihole-api"),
        ("PUT", "/api/v1/pihole-api"),
        ("POST", "/api/v1/pihole-api/token"),
        ("DELETE", "/api/v1/pihole-api/token"),
    ] {
        let (s, _, _) = send(
            &app,
            pi(
                m,
                u,
                &[("authorization", &format!("Bearer {viewer}"))],
                Some(serde_json::json!({})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "a viewer: {m} {u}");
    }
    let (s, _, v) = get(&app, "/api/v1/pihole-api").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (
            v["enabled"].as_bool(),
            v["tokenSet"].as_bool(),
            v["maxPauseMinutes"].as_u64()
        ),
        (Some(false), Some(false), Some(60))
    );
    let (s, resp) = pi_admin(
        &app,
        "POST",
        "/api/v1/pihole-api/token",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let token = resp["token"].as_str().unwrap().to_owned();
    assert!(token.len() >= 40);
    // Never again: the status has no token, and the database holds only a hash.
    let (_, _, v) = get(&app, "/api/v1/pihole-api").await;
    assert_eq!(v["tokenSet"], true);
    assert!(!v.to_string().contains(&token));
    let row = app.auth.state().pihole_api().unwrap();
    let hash = row.token_hash.unwrap();
    assert_eq!(hash, auth::crypto::secret_hash(&token));
    assert!(!String::from_utf8_lossy(&hash).contains(&token));
    // Settings: the cap, on, an unknown field.
    for bad in [0, 1441] {
        let (s, _) = pi_admin(
            &app,
            "PUT",
            "/api/v1/pihole-api",
            serde_json::json!({"maxPauseMinutes": bad}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, v) = pi_admin(
        &app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"enabled": true, "maxPauseMinutes": 90}),
    )
    .await;
    assert_eq!(
        (s, v["maxPauseMinutes"].as_u64()),
        (StatusCode::OK, Some(90))
    );
    let (s, _) = pi_admin(
        &app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"token": "x"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // An agent token: reads with config:read, never writes.
    let (aid, asecret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    app.auth
        .state()
        .create_token(
            &aid,
            admin.id,
            "agent",
            &auth::crypto::secret_hash(&asecret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    app.auth
        .state()
        .set_token_agent(&aid, "config:read config:write:lists", None, None)
        .unwrap();
    let agent = format!("tt_{aid}_{asecret}");
    let (s, _, v) = send(
        &app,
        pi(
            "GET",
            "/api/v1/pihole-api",
            &[("authorization", &format!("Bearer {agent}"))],
            None,
        ),
    )
    .await;
    assert_eq!(
        (s, v["enabled"].as_bool()),
        (StatusCode::OK, Some(true)),
        "{v}"
    );
    for (m, u) in [
        ("PUT", "/api/v1/pihole-api"),
        ("POST", "/api/v1/pihole-api/token"),
        ("DELETE", "/api/v1/pihole-api/token"),
    ] {
        let (s, _, v) = send(
            &app,
            pi(
                m,
                u,
                &[("authorization", &format!("Bearer {agent}"))],
                Some(serde_json::json!({"enabled": false})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "an agent: {m} {u}: {v}");
    }
    // Revoking removes the token and turns the API off.
    let (s, v) = pi_admin(
        &app,
        "DELETE",
        "/api/v1/pihole-api/token",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        (s, v["tokenSet"].as_bool(), v["enabled"].as_bool()),
        (StatusCode::OK, Some(false), Some(false))
    );
    // The audit log has each change, never the token.
    assert_eq!(audit_count(&app, "pihole_api.token_rotate"), 1);
    assert_eq!(audit_count(&app, "pihole_api.enable"), 1);
    assert_eq!(audit_count(&app, "pihole_api.token_revoke"), 1);
    assert_eq!(audit_count(&app, "pihole_api.settings"), 1);
    let all = app
        .auth
        .state()
        .audit_page(None, 100, Some("pihole_api."), None)
        .unwrap();
    assert!(
        all.iter().all(|e| !format!("{e:?}").contains(&token)),
        "{all:?}"
    );
}

/// REQ: API-005 (ADR-961 §2-§5) — Home Assistant's v6 conversation: sign in with the token, read
/// the summary, the top lists, the version and the blocking state, switch blocking off with a
/// timer and back on; pausing is the very call `POST /api/v1/blocking/pause` makes, audited the
/// same; a wrong or missing credential, a stale session and a wrong CSRF value are refused.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one conversation, start to finish
async fn api_005_pihole_v6_reads_and_switches_blocking() {
    let (app, fake) = app();
    let token = pi_on(&app).await;
    // Wrong password, none, a malformed body.
    let (s, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": "nope"})),
        ),
    )
    .await;
    assert_eq!(
        (s, v["error"]["key"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, _, v) = send(
        &app,
        pi("POST", "/api/auth", &[], Some(serde_json::json!({}))),
    )
    .await;
    assert_eq!(
        (s, v["error"]["key"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, _, _) = send(&app, pi("POST", "/api/auth", &[], None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let sid = pi_sid(&app, &token).await;
    let hs = [("x-ftl-sid", sid.as_str())];
    // Reads need the session.
    let (s, _, _) = send(&app, pi("GET", "/api/stats/summary", &[], None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(
        &app,
        pi(
            "GET",
            "/api/stats/summary",
            &[("x-ftl-sid", "made-up")],
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, v) = send(&app, pi("GET", "/api/stats/summary", &hs, None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The fake's two buckets: 200 queries, 50 blocked, 100 cached, 50 forwarded.
    assert_eq!(v["queries"]["total"], 200);
    assert_eq!(v["queries"]["blocked"], 50);
    assert_eq!(v["queries"]["percent_blocked"], 25.0);
    assert_eq!(v["queries"]["cached"], 100);
    assert_eq!(v["queries"]["forwarded"], 50);
    assert_eq!(v["queries"]["status"]["GRAVITY"], 50);
    assert_eq!(v["queries"]["replies"]["NXDOMAIN"], 6);
    assert_eq!(v["clients"]["active"], 1);
    assert_eq!(v["gravity"]["domains_being_blocked"], 42);
    // The session id also works as a query parameter, and a wrong CSRF value is refused.
    let (s, _, _) = send(
        &app,
        pi("GET", &format!("/api/stats/summary?sid={sid}"), &[], None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        pi(
            "GET",
            "/api/stats/summary",
            &[("x-ftl-sid", &sid), ("x-ftl-csrf", "wrong")],
            None,
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "a CSRF value that doesn't match"
    );
    // Top lists, upstreams, version.
    let (s, _, v) = send(
        &app,
        pi(
            "GET",
            "/api/stats/top_domains?blocked=true&count=10",
            &hs,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["domains"][0]["count"], 9);
    assert_eq!(v["blocked_queries"], 50);
    let (s, _, v) = send(
        &app,
        pi("GET", "/api/stats/top_clients?count=10", &hs, None),
    )
    .await;
    assert_eq!(
        (s, v["clients"][0]["ip"].as_str()),
        (StatusCode::OK, Some("10.0.0.1"))
    );
    let (s, _, v) = send(&app, pi("GET", "/api/stats/upstreams", &hs, None)).await;
    assert_eq!((s, v["upstreams"].is_array()), (StatusCode::OK, true));
    let (s, _, v) = send(&app, pi("GET", "/api/info/version", &hs, None)).await;
    assert_eq!(
        (s, v["version"]["core"]["local"]["version"].as_str()),
        (StatusCode::OK, Some("0.1.0"))
    );
    // Blocking: on, off for 5 minutes (300 s), the state, on again.
    let (s, _, v) = send(&app, pi("GET", "/api/dns/blocking", &hs, None)).await;
    assert_eq!(
        (s, v["blocking"].as_str(), v["timer"].is_null()),
        (StatusCode::OK, Some("enabled"), true)
    );
    // Without a session the write is refused, and audited as denied.
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &[],
            Some(serde_json::json!({"blocking": false, "timer": 300})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(audit_count_settled(&app, "pihole_api.denied", 1).await, 1);
    assert!(
        !fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("pause"))
    );
    let (s, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": false, "timer": 300})),
        ),
    )
    .await;
    assert_eq!(
        (s, v["blocking"].as_str(), v["timer"].as_u64()),
        (StatusCode::OK, Some("disabled"), Some(300)),
        "{v}"
    );
    let (_, _, v) = send(&app, pi("GET", "/api/dns/blocking", &hs, None)).await;
    assert_eq!(v["blocking"], "disabled");
    // The same pause as POST /api/v1/blocking/pause: the same backend call, the same audit action.
    let (s, _) = pi_admin(
        &app,
        "POST",
        "/api/v1/blocking/pause",
        serde_json::json!({"minutes": 5}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let calls: Vec<String> = fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("pause"))
        .cloned()
        .collect();
    assert_eq!(
        calls,
        vec!["pause None 5 None".to_owned(); 2],
        "one call, twice"
    );
    let entries = app
        .auth
        .state()
        .audit_page(None, 20, Some("blocking.pause"), None)
        .unwrap();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert!(
        entries
            .iter()
            .any(|e| e.actor == "token:pihole-api" && e.detail.contains("pihole-api")),
        "{entries:?}"
    );
    let (s, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": true})),
        ),
    )
    .await;
    assert_eq!(
        (s, v["blocking"].as_str()),
        (StatusCode::OK, Some("enabled"))
    );
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .contains(&"resume None None".to_owned())
    );
    assert_eq!(audit_count(&app, "blocking.resume"), 1);
    // A body without `blocking` is a bad request; a long timer is cut to the cap (60 minutes).
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"timer": 5})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": false, "timer": 172_800})),
        ),
    )
    .await;
    assert_eq!(v["timer"], 3_600, "{v}");
    let (_, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": false, "timer": null})),
        ),
    )
    .await;
    assert_eq!(v["timer"], 3_600, "no timer: the cap, not forever");
    // Home Assistant's "turn off" sends `"timer": true` (its library passes its `True` duration
    // through): no timer, so the cap, and not a refusal.
    let (s, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": false, "timer": true})),
        ),
    )
    .await;
    assert_eq!(
        (s, v["timer"].as_u64()),
        (StatusCode::OK, Some(3_600)),
        "{v}"
    );
    // The admin raises the cap.
    pi_admin(
        &app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"maxPauseMinutes": 120}),
    )
    .await;
    let (_, _, v) = send(
        &app,
        pi(
            "POST",
            "/api/dns/blocking",
            &hs,
            Some(serde_json::json!({"blocking": false, "timer": 172_800})),
        ),
    )
    .await;
    assert_eq!(v["timer"], 7_200, "{v}");
    // Sign out ends the session.
    let (s, _, _) = send(&app, pi("DELETE", "/api/auth", &hs, None)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = send(&app, pi("GET", "/api/stats/summary", &hs, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// REQ: API-005 (ADR-961 §3) — rotating the token, or turning the API off, ends every session
/// and the old token stops working; the new one works.
#[tokio::test]
async fn api_005_pihole_rotation_and_off_end_sessions() {
    let (app, _) = app();
    let old = pi_on(&app).await;
    let sid = pi_sid(&app, &old).await;
    let (s, _, _) = send(
        &app,
        pi("GET", "/api/dns/blocking", &[("x-ftl-sid", &sid)], None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = pi_admin(
        &app,
        "POST",
        "/api/v1/pihole-api/token",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let new = v["token"].as_str().unwrap().to_owned();
    assert_ne!(new, old);
    let (s, _, _) = send(
        &app,
        pi("GET", "/api/dns/blocking", &[("x-ftl-sid", &sid)], None),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "the session ended with the old token"
    );
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": old})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the old token");
    let sid = pi_sid(&app, &new).await;
    let (s, _) = pi_admin(
        &app,
        "PUT",
        "/api/v1/pihole-api",
        serde_json::json!({"enabled": false}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        pi("GET", "/api/dns/blocking", &[("x-ftl-sid", &sid)], None),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "off: 404, and the session is gone"
    );
}

/// REQ: API-005 (ADR-961 §3) — repeated wrong passwords from one address lock it out (429 with
/// `Retry-After`), even for the right token, the same lockout as sign-in.
#[tokio::test]
async fn api_005_pihole_failed_attempts_are_rate_limited() {
    let (app, _) = app();
    let token = pi_on(&app).await;
    // Five misses are free; the sixth locks the address.
    for _ in 0..6 {
        let (s, _, _) = send(
            &app,
            pi(
                "POST",
                "/api/auth",
                &[],
                Some(serde_json::json!({"password": "guess"})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, h, v) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": "guess"})),
        ),
    )
    .await;
    assert_eq!(
        (s, v["error"]["key"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limiting"))
    );
    assert!(h.contains_key("retry-after"));
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": token})),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the right token is never locked out by another client's failures"
    );
    let (s, _, _) = send(
        &app,
        pi(
            "GET",
            &format!("/admin/api.php?summaryRaw&auth={token}"),
            &[],
            None,
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the right v5 token goes through the lock"
    );
    // A correct credential clears the failures counted against the address.
    assert_eq!(s, StatusCode::OK);
    assert_eq!(audit_count(&app, "auth.lockout"), 1);
}

/// REQ: API-005 (ADR-961 §2) — Home Assistant's v5 fallback: a wrong token reads `[]` (that is how
/// it recognizes v5), `versions` needs no token, `summaryRaw` and `summary` carry the totals,
/// `status` and `topItems` need the token, and `enable` and `disable` make the same pause as v6
/// (a write without the token is a 401 and audited once).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one conversation, start to finish
async fn api_005_pihole_v5_reads_and_switches_blocking() {
    let (app, fake) = app();
    let token = pi_on(&app).await;
    let get5 = |q: String| pi("GET", &format!("/admin/api.php?{q}"), &[], None);
    let (s, _, v) = send(&app, get5("summaryRaw&auth=wrong_token".into())).await;
    assert_eq!(
        (s, v),
        (StatusCode::OK, serde_json::json!([])),
        "how Home Assistant tells v5"
    );
    let (s, _, v) = send(&app, get5("versions".into())).await;
    assert_eq!(
        (s, v["core_current"].as_str(), v["core_update"].as_bool()),
        (StatusCode::OK, Some("0.1.0"), Some(false))
    );
    let (s, _, v) = send(&app, get5(format!("summaryRaw&auth={token}"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["dns_queries_today"], 200);
    assert_eq!(v["ads_blocked_today"], 50);
    assert_eq!(v["ads_percentage_today"], 25.0);
    assert_eq!(v["queries_cached"], 100);
    assert_eq!(v["queries_forwarded"], 50);
    assert_eq!(v["domains_being_blocked"], 42);
    assert_eq!(v["unique_clients"], 1);
    assert_eq!(v["status"], "enabled");
    assert_eq!(v["reply_NXDOMAIN"], 6);
    let (_, _, v) = send(&app, get5(format!("summary&auth={token}"))).await;
    assert_eq!(v["dns_queries_today"], "200");
    assert_eq!(v["ads_percentage_today"], "25.0");
    let (_, _, v) = send(&app, get5(format!("status&auth={token}"))).await;
    assert_eq!(v["status"], "enabled");
    let (_, _, v) = send(&app, get5("status&auth=nope".into())).await;
    assert_eq!(v, serde_json::json!([]), "status needs the token");
    let (_, _, v) = send(&app, get5(format!("topItems=5&auth={token}"))).await;
    assert_eq!(v["top_queries"]["10.0.0.1"], 9, "{v}");
    // A write without the token: 401, audited once for two tries.
    for _ in 0..2 {
        let (s, _, v) = send(&app, get5("disable=300&auth=nope".into())).await;
        assert_eq!((s, v), (StatusCode::UNAUTHORIZED, serde_json::json!([])));
    }
    assert_eq!(audit_count_settled(&app, "pihole_api.denied", 1).await, 1);
    assert!(
        !fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("pause"))
    );
    // disable=300 is 5 minutes; no number is the cap; enable is the resume.
    let (_, _, v) = send(&app, get5(format!("disable=300&auth={token}"))).await;
    assert_eq!(v["status"], "disabled");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .contains(&"pause None 5 None".to_owned())
    );
    let (_, _, v) = send(&app, get5(format!("disable=True&auth={token}"))).await;
    assert_eq!(v["status"], "disabled");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .contains(&"pause None 60 None".to_owned()),
        "forever is the cap"
    );
    let (_, _, v) = send(&app, get5(format!("enable=True&auth={token}"))).await;
    assert_eq!(v["status"], "enabled");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .contains(&"resume None None".to_owned())
    );
    assert_eq!(audit_count(&app, "blocking.pause"), 2);
    // An unknown call answers `[]`.
    let (s, _, v) = send(&app, get5(format!("bogus&auth={token}"))).await;
    assert_eq!((s, v), (StatusCode::OK, serde_json::json!([])));
}

/// REQ: API-005 (ADR-961 §6) — the compatible paths take no cookie: a signed-in admin's session
/// opens nothing there, and an API token for the rest of the API is not the Pi-hole token.
#[tokio::test]
async fn api_005_pihole_paths_take_only_their_own_token() {
    let (app, _) = app();
    let _token = pi_on(&app).await;
    let (s, _, _) = send(
        &app,
        pi(
            "GET",
            "/api/dns/blocking",
            &[("cookie", &app.cookie), ("x-csrf-token", &app.csrf)],
            None,
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "a session cookie is not a Pi-hole session"
    );
    let (s, _, _) = send(
        &app,
        pi(
            "POST",
            "/api/auth",
            &[],
            Some(serde_json::json!({"password": app.bearer})),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "an API token is not the Pi-hole token"
    );
    let (s, _, v) = send(
        &app,
        pi(
            "GET",
            &format!("/admin/api.php?summaryRaw&auth={}", app.bearer),
            &[],
            None,
        ),
    )
    .await;
    assert_eq!((s, v), (StatusCode::OK, serde_json::json!([])));
}

// REQ: FLT-004, AGT-004 (T24.28, ADR-992) - the overlap and the plan are reads (viewers, agents
// with `config:read`); the apply turns the plan's lists off, is an operator's, audited, refuses a
// list the plan no longer holds, and is never for agent tokens.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one story: read, plan, refuse, apply, audit
async fn flt_004_prune_lists_over_http() {
    let (app, fake) = app();
    fake.prunable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let get = |uri: &str, bearer: &str| {
        Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap()
    };
    let post = |uri: &str, bearer: &str, body: &str, extra: &[(&str, &str)]| {
        let mut b = Request::post(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json");
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body.to_owned())).unwrap()
    };
    let (s, _, v) = send(&app, get("/api/v1/lists/overlap", &app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"][0]["name"], "ads");
    assert_eq!(v["items"][1]["addsPercent"], 1.0);
    assert_eq!(v["items"][1]["coveredBy"][0]["list"], "ads");

    // The plan: at the default threshold `quiet` (1 of 100 unique) is proposed; nothing changes.
    let (s, _, v) = send(&app, get("/api/v1/lists/prune-plan", &app.bearer)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["candidates"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["candidates"][0]["name"], "quiet");
    assert_eq!(v["candidates"][0]["losesAtMost"], 1);
    assert_eq!(v["kept"].as_array().unwrap().len(), 2);
    let (s, _, v) = send(
        &app,
        get("/api/v1/lists/prune-plan?thresholdPercent=0", &app.bearer),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["candidates"].as_array().unwrap().is_empty(), "{v}");
    let (s, _, _) = send(
        &app,
        get("/api/v1/lists/prune-plan?thresholdPercent=80", &app.bearer),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let writes = |fake: &Fake| {
        fake.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.starts_with("managed List"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(writes(&fake), Vec::<String>::new());

    // A list the plan doesn't hold: nothing changes.
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/lists/prune",
            &app.bearer,
            r#"{"names":["quiet","mine"],"snapshotVersion":3,"configVersion":0}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("`mine`"), "{v}");
    assert_eq!(writes(&fake), Vec::<String>::new());
    // The preview's versions are required, and a different one is a 409 (ADR-993).
    let plan_v = send(&app, get("/api/v1/lists/prune-plan", &app.bearer))
        .await
        .2;
    assert_eq!(
        (
            plan_v["snapshotVersion"].as_u64(),
            plan_v["configVersion"].as_u64()
        ),
        (Some(3), Some(0)),
        "{plan_v}"
    );
    for stale in [
        r#"{"names":["quiet"],"snapshotVersion":2,"configVersion":0}"#,
        r#"{"names":["quiet"],"snapshotVersion":3,"configVersion":9}"#,
    ] {
        let (s, _, v) = send(&app, post("/api/v1/lists/prune", &app.bearer, stale, &[])).await;
        assert_eq!(s, StatusCode::CONFLICT, "{stale}: {v}");
    }
    assert_eq!(writes(&fake), Vec::<String>::new());
    for bad in [
        "{",
        "",
        r#"{"names":["quiet"]}"#,
        r#"{"all":true}"#,
        r#"{"names":[],"snapshotVersion":3,"configVersion":0,"thresholdPercent":99}"#,
    ] {
        let (s, _, v) = send(&app, post("/api/v1/lists/prune", &app.bearer, bad, &[])).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // The apply: `quiet` is written back with `enabled: false`, audited.
    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/lists/prune",
            &app.bearer,
            r#"{"names":["quiet"],"snapshotVersion":3,"configVersion":0}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["disabled"], serde_json::json!(["quiet"]));
    assert_eq!(v["configVersion"], 7);
    let w = writes(&fake);
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].starts_with("managed List quiet "), "{w:?}");
    assert!(
        w[0].contains(r#""enabled":false"#) && w[0].contains("lists.example"),
        "{w:?}"
    );
    let audit = app
        .auth
        .state()
        .audit_page(None, 10, Some("lists.prune"), None)
        .unwrap();
    assert_eq!(
        (audit.len(), audit[0].target.as_str()),
        (1, "quiet"),
        "{audit:?}"
    );

    // The write is checked against the version the preview read (no lost update), and the list's
    // own audit entry is written next to the prune's.
    assert!(w[0].ends_with(" expect=0"), "{w:?}");
    let own = app
        .auth
        .state()
        .audit_page(None, 10, Some("list.put"), None)
        .unwrap();
    assert_eq!((own.len(), own[0].target.as_str()), (1, "quiet"), "{own:?}");

    let (s, _, v) = send(
        &app,
        post(
            "/api/v1/lists/prune",
            &app.bearer,
            r#"{"names":["quiet","quiet"],"snapshotVersion":3,"configVersion":0}"#,
            &[],
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["disabled"], serde_json::json!(["quiet"]), "names once");

    // Agents read the plan, and never apply it, whatever their scopes.
    let token = |scopes: &str| {
        Request::post("/api/v1/tokens")
            .header("cookie", &app.cookie)
            .header("x-csrf-token", &app.csrf)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"name":"pruner","kind":"agent","scopes":[{scopes}]}}"#
            )))
            .unwrap()
    };
    let (s, _, v) = send(&app, token(r#""config:read","config:write:lists""#)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let agent = v["token"].as_str().unwrap().to_owned();
    let (s, _, v) = send(&app, get("/api/v1/lists/prune-plan", &agent)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let why = [("x-wrendns-reason", "tidy the lists")];
    let (s, _, v) = send(&app, post("/api/v1/lists/prune", &agent, "{}", &why)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["code"], "agent_not_allowed", "{v}");
    assert_eq!(writes(&fake).len(), 2, "the agent changed nothing");

    // A viewer can't apply, but reads the plan.
    let vic = app
        .auth
        .create_user("vic", "a viewer password", auth::Role::Viewer, false, NOW)
        .unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            vic.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let viewer = format!("tt_{tid}_{secret}");
    let (s, _, _) = send(&app, post("/api/v1/lists/prune", &viewer, "{}", &[])).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&app, get("/api/v1/lists/prune-plan", &viewer)).await;
    assert_eq!(s, StatusCode::OK);
}

/// REQ: DNS-904 (T40.3), AGT-001 — `GET /api/v1/recursor/trace` returns the lookup with its steps
/// in camelCase JSON, and the backend's complaint about an upstream is a 400 with the problem.
#[tokio::test]
async fn dns_904_the_trace_route_returns_the_steps() {
    let (app, _fake) = app();
    let (status, _, v) = get(&app, "/api/v1/recursor/trace?name=www.example.com").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["upstream"], "recursive");
    assert_eq!(v["rcode"], "NOERROR");
    assert_eq!(v["totalMicros"], 1200);
    assert_eq!(v["steps"][0]["kind"], "start");
    assert_eq!(v["steps"][1]["server"], "198.41.0.4");
    assert_eq!(v["steps"][1]["outcome"], "referral");
    assert!(v.get("error").is_none(), "absent, not null: {v}");
    let (status, _, _) = get(
        &app,
        "/api/v1/recursor/trace?name=a.example&upstream=forwarder",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = get(&app, "/api/v1/recursor/trace").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "name is required");
}

/// REQ: DNS-906 (T40.5, AC4), AGT-001 - `GET /api/v1/dnssec/anchors` lists every node's keys with
/// their states in camelCase JSON; a viewer may read it, and an unchanged built-in key has no date.
#[tokio::test]
async fn dns_906_the_anchors_route_lists_every_node() {
    let (app, _fake) = app();
    let (status, _, v) = get(&app, "/api/v1/dnssec/anchors").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "one entry per node: {v}");
    assert_eq!(items[0]["node"], "pi-a");
    assert_eq!(items[0]["mode"], "following");
    assert_eq!(items[0]["lastReadingS"], 1_800_000_000u64);
    assert_eq!(items[0]["keys"][1]["state"], "add_pend");
    assert_eq!(items[0]["keys"][1]["trustedAtS"], 1_000 + 2_592_000);
    assert!(
        items[0]["keys"][0].get("sinceS").is_none(),
        "absent, not null: {v}"
    );
    assert_eq!(items[1]["keys"].as_array().unwrap().len(), 1);
}

/// REQ: OBS-007, API-905 (T40.13, ADR-1107 point 4) - the judgement of a dnstap change (is it a
/// widening, which the guarded flow takes) is the backend's own plan, made inside the one write that
/// applies it, on the version the caller pinned: the route makes exactly one backend write per request
/// and passes the caller's own `If-Match` on, so a change made in between fails with 409 instead of
/// being applied unjudged.
#[tokio::test]
async fn obs_007_dnstap_write_is_judged_in_the_one_write_that_applies_it() {
    let (app, fake) = app();
    let put = |extra: Option<&str>| {
        let mut b = Request::put("/api/v1/dnstap-settings/default")
            .header("authorization", format!("Bearer {}", app.bearer))
            .header("content-type", "application/json");
        if let Some(v) = extra {
            b = b.header("if-match", v);
        }
        b.body(Body::from(r#"{"buffer":5000}"#)).unwrap()
    };
    let (s, _, v) = send(&app, put(None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = send(&app, put(Some("\"7\""))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let w: Vec<String> = fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|x| x.starts_with("managed TelemetryDnstap"))
        .cloned()
        .collect();
    // One write per request, the caller's own `If-Match` passed on as it is.
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(!w[0].contains("expect="), "{w:?}");
    assert!(w[1].ends_with(" expect=7"), "{w:?}");
}

/// REQ: API-902 (T27.14f; owner decision, 2026-11-27) - the `api` block of `system/info` (the API's
/// address, scheme, certificate name, trusted proxies and redirect) is an admin's own session's: a
/// viewer, an operator, a read-scoped token, an agent token and a wall display get none of it.
#[tokio::test]
async fn api_902_api_block_is_for_admins_only() {
    let (app, _) = app();
    let info = |cookie: String| {
        Request::get("/api/v1/system/info")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, info(app.cookie.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["api"]["listen"], "0.0.0.0:8053", "{v}");
    assert_eq!(v["api"]["scheme"], "https");
    assert_eq!(v["api"]["certificate"], "self-signed");
    assert_eq!(v["api"]["trustedProxies"][0], "10.0.0.0/8");
    assert_eq!(v["api"]["httpRedirect"], "0.0.0.0:80");
    for (name, role) in [
        ("olive3", auth::Role::Operator),
        ("vic3", auth::Role::Viewer),
    ] {
        let u = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (cookie, _) = app.session_for(&u);
        let (s, _, v) = send(&app, info(cookie)).await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        assert!(
            v.get("api").is_none(),
            "{name} must not see the api block: {v}"
        );
        assert!(v.get("listenerAccess").is_some(), "the rest stays: {v}");
    }
    // An admin's token cut to read scope.
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            admin.id,
            "ro-api",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let req = Request::get("/api/v1/system/info")
        .header("authorization", format!("Bearer tt_{tid}_{secret}"))
        .body(Body::empty())
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("api").is_none(), "{v}");
    // The predicate itself: an agent grant or a display session is never an admin's own session,
    // however high the role.
    let principal = |agent: Option<auth::AgentGrant>, display: Option<&str>| {
        let mut e = axum::http::Extensions::new();
        e.insert(auth::Principal {
            user_id: 1,
            username: "root".into(),
            role: auth::Role::Admin,
            role_name: auth::Role::Admin.as_str().into(),
            permissions: auth::PermissionSet::preset(auth::Role::Admin),
            is_custom_role: false,
            via: auth::Via::Token { id: "t".into() },
            agent,
            display: display.map(str::to_owned),
            relay: None,
            session: None,
            companion: None,
        });
        e
    };
    let grant = auth::AgentGrant {
        token_name: "bot".into(),
        scopes: std::collections::BTreeSet::new(),
        group: None,
        rate_per_minute: None,
        client: None,
    };
    assert!(crate::is_admin_session(&principal(None, None)));
    assert!(!crate::is_admin_session(&principal(Some(grant), None)));
    assert!(!crate::is_admin_session(&principal(None, Some("wall"))));
    assert!(!crate::is_admin_session(&axum::http::Extensions::new()));
}

/// REQ: API-902 (T27.14c; owner decision, 2026-11-27) — a listener's certificate and key paths, URL
/// path, limits and PROXY setting are an admin's: a viewer's and an operator's `system/info` carries
/// none of them, and an admin's token cut to read scope gets none either; the address, the protocol,
/// the certificate's file name and the gate stay for every role.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one table: every role and every read that could carry the fields
async fn api_902_listener_paths_limits_and_options_are_for_admins_only() {
    let (app, _) = app();
    let info = |cookie: String| {
        Request::get("/api/v1/system/info")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    };
    let hidden = [
        "tlsCert",
        "tlsKey",
        "path",
        "maxConnections",
        "maxConnectionsPerAddress",
        "proxyProtocol",
    ];
    // Admin: everything.
    let (s, _, v) = send(&app, info(app.cookie.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let l = &v["listenerAccess"][0];
    assert_eq!(l["tlsCert"], "/etc/wrendns/tls/dns.pem", "{l}");
    assert_eq!(l["tlsKey"], "/etc/wrendns/tls/dns.key");
    assert_eq!(l["path"], "/dns-query");
    assert_eq!(l["maxConnections"], 512);
    assert_eq!(l["maxConnectionsPerAddress"], 16);
    assert_eq!(l["proxyProtocol"], true);
    // Operator and viewer: the rest, none of those.
    for (name, role) in [("olive", auth::Role::Operator), ("vic", auth::Role::Viewer)] {
        let u = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (cookie, _) = app.session_for(&u);
        let (s, _, v) = send(&app, info(cookie)).await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        let l = &v["listenerAccess"][0];
        for k in hidden {
            assert!(l.get(k).is_none(), "{name} must not see {k}: {l}");
        }
        assert_eq!(l["listener"], "doh://192.168.1.2:443");
        assert_eq!(
            l["tlsCertName"], "dns.pem",
            "the certificate's name stays: {l}"
        );
        assert_eq!(l["requireClientId"], false);
        assert_eq!(l["canCarryKey"], true);
    }
    // The probes carry the DoH path and the PROXY setting: admins see them, no one else does.
    let probes = |cookie: String| {
        Request::get("/api/v1/system/probes")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, v) = send(&app, probes(app.cookie.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["items"][0]["target"],
        "https://192.168.1.2:443/secret-doh-path"
    );
    assert!(
        v["items"][0]["certError"]
            .as_str()
            .unwrap()
            .contains("/etc/wrendns/tls/dns.pem")
    );
    assert!(v["items"][1]["skipped"].as_str().unwrap().contains("PROXY"));
    for (name, role) in [
        ("olive2", auth::Role::Operator),
        ("vic2", auth::Role::Viewer),
    ] {
        let u = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (cookie, _) = app.session_for(&u);
        let (s, _, v) = send(&app, probes(cookie)).await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        assert_eq!(v["items"][0]["target"], "https://192.168.1.2:443", "{name}");
        let text = v.to_string();
        assert!(
            !text.contains("secret-doh-path") && !text.contains("PROXY"),
            "{name}: {text}"
        );
        assert!(!text.contains("/etc/wrendns/tls"), "{name}: {text}");
    }
    // An admin's token cut to read scope is a viewer's.
    let admin = app.auth.state().user_by_name("root").unwrap().unwrap();
    let (tid, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    app.auth
        .state()
        .create_token(
            &tid,
            admin.id,
            "ro",
            &auth::crypto::secret_hash(&secret),
            "read",
            None,
            NOW,
        )
        .unwrap();
    let req = Request::get("/api/v1/system/info")
        .header("authorization", format!("Bearer tt_{tid}_{secret}"))
        .body(Body::empty())
        .unwrap();
    let (s, _, v) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["listenerAccess"][0].get("tlsCert").is_none(), "{v}");
}

/// REQ: OBS-902 (T26.7, ADR-1122 section 2) - the one-time notice on the Query log page: an admin's
/// own session sees `answersNotice` in `system/info` until it dismisses it (per admin, so another
/// admin still sees it); a viewer and an operator never see it, and cannot dismiss it (403); an
/// unknown notice is a 404.
#[tokio::test]
async fn obs_902_answers_notice_is_an_admins_and_dismissed_once() {
    let (app, _) = app();
    let info = |cookie: String| {
        Request::get("/api/v1/system/info")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    };
    let dismiss = |cookie: &str, csrf: &str, id: &str| {
        with_session(
            cookie,
            csrf,
            "POST",
            &format!("/api/v1/system/notices/{id}/dismiss"),
            serde_json::json!({}),
        )
    };
    let (s, _, v) = send(&app, info(app.cookie.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["answersNotice"], true, "{v}");
    for (name, role) in [
        ("olive4", auth::Role::Operator),
        ("vic4", auth::Role::Viewer),
    ] {
        let u = app
            .auth
            .create_user(name, "a long enough password", role, false, NOW)
            .unwrap();
        let (cookie, csrf) = app.session_for(&u);
        let (s, _, v) = send(&app, info(cookie.clone())).await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        assert!(v.get("answersNotice").is_none(), "{name}: {v}");
        let (s, _, v) = send(&app, dismiss(&cookie, &csrf, "query_log_answers")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{name}: {v}");
    }
    let (s, _, v) = send(&app, dismiss(&app.cookie, &app.csrf, "no_such_notice")).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let (s, _, v) = send(&app, dismiss(&app.cookie, &app.csrf, "query_log_answers")).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (_, _, v) = send(&app, info(app.cookie.clone())).await;
    assert!(v.get("answersNotice").is_none(), "gone once dismissed: {v}");
    // Another admin's own notice is still to be shown.
    let other = app
        .auth
        .create_user(
            "otto4",
            "a long enough password",
            auth::Role::Admin,
            false,
            NOW,
        )
        .unwrap();
    let (cookie, _) = app.session_for(&other);
    let (_, _, v) = send(&app, info(cookie)).await;
    assert_eq!(v["answersNotice"], true, "{v}");
}

/// REQ: OBS-003 (T26.7, ADR-1122 section 1) - `answer` lists addresses as `client` does: a list, spaces
/// and empty values dropped, at most 100 values, an IPv4-mapped IPv6 address is the IPv4 one, and a value
/// that is not an address (or has a zone or brackets) or the 101st is a 400 `invalid_parameter` naming `answer` (as for `client`).
#[tokio::test]
async fn obs_003_qlog_answer_filter_list() {
    let (app, _) = app();
    let get = |q: &str| {
        Request::get(format!("/api/v1/queries?{q}"))
            .header("cookie", app.cookie.clone())
            .body(Body::empty())
            .unwrap()
    };
    // `n` distinct addresses.
    let ok = |n: usize| {
        (0..n)
            .map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1))
            .collect::<Vec<_>>()
            .join(",")
    };
    for q in [
        "answer=192.0.2.7".to_owned(),
        "answer=192.0.2.7,2001:db8::1".to_owned(),
        "answer=%20192.0.2.7%20,,2001:db8::1,".to_owned(),
        "answer=::ffff:192.0.2.7".to_owned(),
        format!("answer={}", ok(100)),
    ] {
        let (s, _, v) = send(&app, get(&q)).await;
        assert_eq!(s, StatusCode::OK, "{q}: {v}");
    }
    for q in [
        "answer=nope".to_owned(),
        "answer=192.0.2.7,example.com".to_owned(),
        "answer=fe80::1%25eth0".to_owned(),
        "answer=[2001:db8::1]".to_owned(),
        format!("answer={}", ok(101)),
    ] {
        let (s, _, v) = send(&app, get(&q)).await;
        // 400 `invalid_parameter`, as a bad `client` is (the maintainer decision of 2026-11-29; see the note under T26.7).
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}: {v}");
        assert!(
            v["detail"].as_str().is_some_and(|d| d.contains("`answer`")),
            "{q}: {v}"
        );
        assert_eq!(v["code"], "invalid_parameter", "{q}: {v}");
    }
}

// ---------------------------------------------------------------------------------------------
// REQ: OBS-902, OBS-003, AGT-001..005 (T26.12) - located query-log rows

/// `?locate=true` places the rows that have an address, with this node's databases, and says nothing
/// when everything was placed; without it a row has no `location` and the page no
/// `locationUnavailable`. The backend that reads the log is never asked to locate (peers do not).
#[tokio::test]
async fn obs_902_located_page_places_rows_when_asked() {
    let (app, fake) = app();
    let (s, _, v) = get(&app, "/api/v1/queries?name=located").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 4);
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("location").is_none()),
        "{v}"
    );
    assert!(v.get("locationUnavailable").is_none(), "{v}");
    assert!(
        !fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("place"))
    );

    let (s, _, v) = get(&app, "/api/v1/queries?name=located&locate=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!(items[0]["answer"], "203.0.113.9");
    assert_eq!(items[0]["location"]["country"], "NL");
    assert_eq!(items[0]["location"]["city"], "Amsterdam");
    assert_eq!(items[0]["location"]["db"], "fake 2026-11");
    assert_eq!(
        items[1]["location"]["city"], "Amsterdam",
        "the same address"
    );
    assert!(items[2].get("location").is_none(), "no entry for it: {v}");
    assert!(items[3].get("location").is_none(), "no answer: {v}");
    assert!(v.get("locationUnavailable").is_none(), "{v}");
    let seen = fake.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&"place 2".to_owned()),
        "asked once, for the two distinct addresses: {seen:?}"
    );
    assert!(
        !seen.contains(&"queries had locate".to_owned()),
        "`locate` is the serving node's own work: {seen:?}"
    );
    let (s, _, v) = get(&app, "/api/v1/queries?name=located&locate=nope").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

/// The page's `locationUnavailable`: `privacy` when the node places nothing, `budget` when the
/// backend's budget ran out (the page is whole all the same), and `budget` for addresses past the
/// 1,000 a page asks about.
#[test]
fn obs_902_locate_page_reports_privacy_and_budget_and_caps_addresses() {
    let fake = Fake::default();
    let row = |i: u32, answer: String| QueryRow {
        id: None,
        time: String::new(),
        ts_unix_micros: u64::from(i),
        client: "198.51.100.20".into(),
        client_name: None,
        group: None,
        name: format!("h{i}.example"),
        qtype: "A".into(),
        status: "forwarded".into(),
        rcode: None,
        proto: "udp".into(),
        list: None,
        rule: None,
        total_ms: 1.0,
        upstream_ms: 0.5,
        response_bytes: 40,
        answers: 1,
        answer: Some(answer),
        location: None,
        location_unavailable: None,
        node: None,
    };
    let page = |answers: Vec<String>| QueryPage {
        items: answers
            .into_iter()
            .enumerate()
            .map(|(i, a)| row(u32::try_from(i).unwrap(), a))
            .collect(),
        next_cursor: None,
        has_more: None,
        scanned: ScanStats::default(),
        missing_nodes: Vec::new(),
        client_truncated: false,
        location_unavailable: None,
    };
    // privacy
    let mut p = page(vec!["192.0.2.250".into(), "203.0.113.9".into()]);
    crate::locate::locate_page(&fake, &mut p);
    assert_eq!(p.location_unavailable.as_deref(), Some("privacy"));
    assert!(p.items.iter().all(|r| r.location.is_none()));
    // the backend's budget: rows that were placed keep their place, the page says so
    let mut p = page(vec!["203.0.113.9".into(), "192.0.2.251".into()]);
    crate::locate::locate_page(&fake, &mut p);
    assert_eq!(p.location_unavailable.as_deref(), Some("budget"));
    assert!(p.items[0].location.is_some());
    assert_eq!(p.items.len(), 2);
    // 1,001 distinct addresses: 1,000 are asked, the page says budget, and the row past them has no place
    fake.seen.lock().unwrap().clear();
    let many: Vec<String> = (0..=crate::locate::MAX_ADDRESSES)
        .map(|i| format!("203.0.{}.{}", i / 250, i % 250 + 1))
        .collect();
    assert_eq!(
        many.iter().collect::<std::collections::HashSet<_>>().len(),
        1001
    );
    let mut p = page(many);
    crate::locate::locate_page(&fake, &mut p);
    assert_eq!(
        fake.seen.lock().unwrap().as_slice(),
        ["place 1000".to_owned()],
        "at most 1,000 addresses are asked about"
    );
    assert_eq!(p.location_unavailable.as_deref(), Some("budget"));
    assert_eq!(p.items.len(), 1001, "no row is dropped");
    assert!(p.items[999].answer.is_some());
    assert!(
        p.items[1000].location.is_none(),
        "the 1,001st address was not asked"
    );
}

/// REQ: OBS-902 (T26.12 AC 2) - a located stream places the rows it sends, asks once for an address
/// it has seen, and a plain stream sends none of it.
#[tokio::test]
async fn obs_902_located_stream_places_rows() {
    let (app, fake) = app();
    let req = Request::get("/api/v1/queries/stream?locate=true")
        .header("authorization", format!("Bearer {}", app.bearer))
        .body(Body::empty())
        .unwrap();
    let resp = app.router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let events: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .map(|d| serde_json::from_str(d).unwrap())
        .collect();
    assert_eq!(events.len(), 3, "{text}");
    assert_eq!(events[0]["location"]["city"], "Amsterdam", "{text}");
    assert_eq!(events[1]["location"]["city"], "Amsterdam", "{text}");
    assert!(events[2].get("location").is_none(), "no entry: {text}");
    let seen = fake.seen.lock().unwrap().clone();
    let asked = seen.iter().filter(|l| l.starts_with("place")).count();
    assert_eq!(
        asked, 2,
        "the second row with 203.0.113.9 came from the stream's table: {seen:?}"
    );
    // no locate: the rows come as they are
    let (_, _, _) = get(&app, "/api/v1/queries/stream?status=blocked").await;
    let (s, _, v) = get(&app, "/api/v1/queries/stream?locate=maybe").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

fn stream_row(answer: Option<&str>) -> QueryRow {
    QueryRow {
        id: None,
        time: String::new(),
        ts_unix_micros: 1,
        client: "198.51.100.20".into(),
        client_name: None,
        group: None,
        name: "a.example".into(),
        qtype: "A".into(),
        status: "forwarded".into(),
        rcode: None,
        proto: "udp".into(),
        list: None,
        rule: None,
        total_ms: 1.0,
        upstream_ms: 0.5,
        response_bytes: 40,
        answers: 1,
        answer: answer.map(str::to_owned),
        location: None,
        location_unavailable: None,
        node: None,
    }
}

fn found(city: &str) -> crate::locate::PlaceAnswer {
    crate::locate::PlaceAnswer {
        state: crate::locate::PlaceState::Ready,
        places: vec![Some(crate::model::QueryLocation {
            city: Some(city.to_owned()),
            db: "t 2026-11".into(),
            ..crate::model::QueryLocation::default()
        })],
        budget: false,
    }
}

/// REQ: OBS-902 (T26.12 AC 2) - one stream places at most 200 new addresses a second (the rows
/// past them carry `locationUnavailable: "budget"`, and the next row with such an address is
/// placed once the second has passed), and keeps at most 1,024 addresses.
#[test]
fn obs_902_locate_stream_is_bounded() {
    use crate::locate::{STREAM_NEW_PER_SECOND, STREAM_TABLE, StreamLocator};
    use std::time::{Duration, Instant};
    assert_eq!((STREAM_NEW_PER_SECOND, STREAM_TABLE), (200, 1024));
    let t0 = Instant::now();
    let mut loc = StreamLocator::new(t0);
    let addr = |i: u32| format!("203.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255);
    // 300 distinct addresses within one second: 200 are asked, 100 are over the budget.
    let (mut asked, mut over) = (0u32, 0u32);
    for i in 0..300 {
        let mut row = stream_row(Some(addr(i).as_str()));
        if let Some(ip) = loc.prepare(&mut row, t0 + Duration::from_millis(u64::from(i))) {
            asked += 1;
            loc.finish(&mut row, ip, found("C"), t0);
            assert_eq!(row.location.as_ref().unwrap().city.as_deref(), Some("C"));
        } else {
            over += 1;
            assert_eq!(row.location_unavailable.as_deref(), Some("budget"));
            assert!(row.location.is_none());
        }
    }
    assert_eq!((asked, over), (200, 100));
    // An address already in the table is never over the budget, and costs no new lookup.
    let mut row = stream_row(Some(addr(5).as_str()));
    assert_eq!(loc.prepare(&mut row, t0 + Duration::from_millis(500)), None);
    assert_eq!(row.location.as_ref().unwrap().city.as_deref(), Some("C"));
    assert_eq!(row.location_unavailable, None);
    // The row that was over the budget is placed when it comes again, a second later.
    let mut row = stream_row(Some(addr(250).as_str()));
    let later = t0 + Duration::from_millis(1_300);
    let ip = loc.prepare(&mut row, later).expect("a new second");
    loc.finish(&mut row, ip, found("D"), later);
    assert_eq!(row.location.as_ref().unwrap().city.as_deref(), Some("D"));
    // A row with no address is left alone.
    let mut row = stream_row(None);
    assert_eq!(loc.prepare(&mut row, later), None);
    assert!(row.location.is_none() && row.location_unavailable.is_none());
    // The table holds the last 1,024 addresses: after 1,100 more, the first ones are asked again.
    let mut now = later;
    for i in 1_000..2_100 {
        now += Duration::from_millis(6); // under 200 a second
        let mut row = stream_row(Some(addr(i).as_str()));
        if let Some(ip) = loc.prepare(&mut row, now) {
            loc.finish(&mut row, ip, found("E"), now);
        } else {
            panic!("row {i} was not asked: {:?}", row.location_unavailable);
        }
    }
    now += Duration::from_secs(2);
    let mut old = stream_row(Some(addr(1_000).as_str()));
    assert!(
        loc.prepare(&mut old, now).is_some(),
        "an address past the last 1,024 is asked again"
    );
    let mut recent = stream_row(Some(addr(2_099).as_str()));
    assert!(
        loc.prepare(&mut recent, now).is_none(),
        "a recent one is kept"
    );
    assert_eq!(recent.location.unwrap().city.as_deref(), Some("E"));
}

/// A stream that is told the databases are off, missing or hidden by privacy says so on each row it
/// would place, and does not ask again for a moment; an address whose lookup ran out of time is
/// not kept as "no entry".
#[test]
fn obs_902_locate_stream_rows_say_why() {
    use crate::locate::{PlaceAnswer, PlaceState, StreamLocator};
    use std::time::{Duration, Instant};
    let t0 = Instant::now();
    let mut loc = StreamLocator::new(t0);
    let mut row = stream_row(Some("203.0.113.9"));
    let ip = loc.prepare(&mut row, t0).unwrap();
    loc.finish(
        &mut row,
        ip,
        PlaceAnswer {
            state: PlaceState::Privacy,
            ..PlaceAnswer::default()
        },
        t0,
    );
    assert_eq!(row.location_unavailable.as_deref(), Some("privacy"));
    let mut next = stream_row(Some("203.0.113.10"));
    assert_eq!(loc.prepare(&mut next, t0 + Duration::from_secs(1)), None);
    assert_eq!(next.location_unavailable.as_deref(), Some("privacy"));
    // After the pause it asks again.
    let mut again = stream_row(Some("203.0.113.10"));
    assert!(
        loc.prepare(&mut again, t0 + Duration::from_secs(3))
            .is_some()
    );
    // A budget answer with no place is not remembered.
    let mut row = stream_row(Some("203.0.113.11"));
    let at = t0 + Duration::from_secs(3);
    let ip = loc.prepare(&mut row, at).unwrap();
    loc.finish(
        &mut row,
        ip,
        PlaceAnswer {
            state: PlaceState::Ready,
            places: vec![None],
            budget: true,
        },
        at,
    );
    assert_eq!(row.location_unavailable.as_deref(), Some("budget"));
    let mut row = stream_row(Some("203.0.113.11"));
    assert!(
        loc.prepare(&mut row, at).is_some(),
        "asked again, not cached"
    );
    // "No entry" is kept: the next row is not asked again.
    let ip = "203.0.113.11".parse().unwrap();
    loc.finish(
        &mut row,
        ip,
        PlaceAnswer {
            state: PlaceState::Ready,
            places: vec![None],
            budget: false,
        },
        at,
    );
    let mut row = stream_row(Some("203.0.113.11"));
    assert!(loc.prepare(&mut row, at).is_none());
    assert!(row.location.is_none() && row.location_unavailable.is_none());
}

/// MCP: `search_queries` takes `locate` and sends it as the query parameter.
#[test]
fn obs_902_mcp_search_queries_takes_locate() {
    let tool = crate::mcp::tools()
        .into_iter()
        .find(|t| t.name == "search_queries")
        .expect("the tool");
    let schema = (tool.input_schema)();
    assert_eq!(schema["properties"]["locate"]["type"], "boolean");
    let calls =
        (tool.calls)(&serde_json::json!({ "locate": true, "answer": "192.0.2.7" })).unwrap();
    assert!(calls[0].1.contains("locate=true"), "{calls:?}");
    let calls = (tool.calls)(&serde_json::json!({})).unwrap();
    assert!(!calls[0].1.contains("locate"), "{calls:?}");
}

/// REQ: DSC-919, API-909 (second review of T42.1) - a write whose path segment has a registry ID's
/// form carries it as the ID even when this node does not know it yet (a replica a few seconds
/// behind its primary): the node that applies the write resolves it. A name is passed on as it is.
#[test]
fn dsc_919_a_write_by_an_id_unknown_here_still_carries_the_id() {
    let fake = Fake::default();
    let id = "dev_0123456789abcdef0123456789abcdef";
    assert_eq!(
        device_key_of_write(&fake, id.to_owned()),
        (id.to_owned(), Some(id.to_owned()))
    );
    assert_eq!(
        device_key_of_write(&fake, "tv".to_owned()),
        ("tv".to_owned(), None)
    );
}

/// REQ: FLT-005, OBS-903 (T58.3, ADR-1148 point 4) - the preview lists which of the newest logged
/// names a pattern matches, for each match kind, and refuses what a write refuses.
#[tokio::test]
async fn flt_005_regex_preview_lists_the_matching_logged_names() {
    let (app, _) = app();
    let ms = "%5E(%5Ba-z0-9-%5D%2B%5C.)*events%5C.data%5C.microsoft%5C.com%24";
    let (s, _, v) = get(
        &app,
        &format!("/api/v1/queries/match-preview?match=regex&pattern={ms}"),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["scanned"], 6, "{v}");
    assert_eq!(v["matchedQueries"], 3, "{v}");
    let names: Vec<&str> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    // The two spellings of one name count together; the longer name is not matched.
    assert_eq!(
        names,
        [
            "mobile.events.data.microsoft.com",
            "events.data.microsoft.com"
        ],
        "{v}"
    );
    assert_eq!(v["names"][0]["queries"], 2, "{v}");
    let (_, _, v) = get(&app, "/api/v1/queries/match-preview?pattern=example.org").await;
    assert_eq!(v["matchedQueries"], 2, "{v}");
    let (_, _, v) = get(
        &app,
        "/api/v1/queries/match-preview?match=exact&pattern=example.org",
    )
    .await;
    assert_eq!(v["matchedQueries"], 1, "{v}");
    let (s, _, v) = get(
        &app,
        "/api/v1/queries/match-preview?match=regex&pattern=a(b",
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("unclosed group"),
        "{v}"
    );
}

/// REQ: FLT-005, CLU-010 (T58.3) - a rule body that names no kind (or the default) carries no
/// `match` key when it is forwarded to a primary: an older primary refuses the key.
#[test]
fn flt_005_a_plain_rule_body_has_no_match_key() {
    use crate::model::RuleInput;
    let plain: RuleInput =
        serde_json::from_value(serde_json::json!({"action": "block", "domain": "a.example"}))
            .unwrap();
    assert!(serde_json::to_value(&plain).unwrap().get("match").is_none());
    let spelled: RuleInput = serde_json::from_value(
        serde_json::json!({"action": "block", "domain": "a.example", "match": "subdomains"}),
    )
    .unwrap();
    // Naming the kind is how a change turns a regex rule into a name rule: it is sent on.
    assert_eq!(
        serde_json::to_value(&spelled).unwrap()["match"],
        "subdomains"
    );
    let regex: RuleInput = serde_json::from_value(
        serde_json::json!({"action": "block", "domain": "a", "match": "regex"}),
    )
    .unwrap();
    assert_eq!(serde_json::to_value(&regex).unwrap()["match"], "regex");
}

// REQ: OBS-003 (#202) — validates forward cursor parameter combinations before querying any node.
#[tokio::test]
async fn obs_003_queries_forward_validation() {
    let (app, _) = app();
    let valid = crate::federation::encode_forward_cursor(&crate::federation::ForwardBounds {
        start_us: 100,
        nodes: std::collections::BTreeMap::new(),
    });
    for bad in [
        format!("/api/v1/queries?after={valid}&cursor=x"),
        format!("/api/v1/queries?after={valid}&order=desc"),
        "/api/v1/queries?order=asc&cursor=x".to_owned(),
        "/api/v1/queries?order=asc&trace=00000000000000000000000000000000".to_owned(),
        "/api/v1/queries?after=not-a-cursor".to_owned(),
    ] {
        let (s, _, v) = get(&app, &bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (s, _, v) = get(&app, "/api/v1/queries?order=asc").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = get(&app, &format!("/api/v1/queries?order=asc&after={valid}")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// REQ: AGT-902, API-913 (T59.4; design §§8.4, 8.5) — every `x-assistant-proposable` mark in the
/// OpenAPI document matches the reviewed version 1 allowlist exactly, and no forbidden or guarded
/// route is ever marked.
#[test]
fn agt_902_proposable_routes_match_reviewed_allowlist_and_never_mark_forbidden() {
    let doc: serde_json::Value =
        serde_json::from_str(&generated_openapi_document()).expect("valid OpenAPI JSON");
    let paths = doc["paths"].as_object().expect("paths object");

    let mut actual = std::collections::BTreeSet::new();
    for (path, item) in paths {
        for (method, op) in item.as_object().expect("path item object") {
            if let Some(ext) = op.get("x-assistant-proposable") {
                let m = method.to_ascii_uppercase();
                let validator = ext["validator"]
                    .as_str()
                    .expect("validator string on x-assistant-proposable");
                assert!(
                    ext["impact"].as_str().is_some(),
                    "impact missing on {m} {path}"
                );
                assert!(
                    ext["linkPage"].as_str().is_some(),
                    "linkPage missing on {m} {path}"
                );
                assert!(
                    !path.starts_with("/api/v1/plans")
                        && !path.starts_with("/api/v1/assistant")
                        && !path.starts_with("/api/v1/secrets")
                        && !path.starts_with("/api/v1/guarded"),
                    "forbidden prefix marked proposable: {m} {path}"
                );
                assert!(
                    !crate::guarded::is_guarded_path(path),
                    "guarded path marked proposable: {m} {path}"
                );
                actual.insert((m, path.clone(), validator.to_owned()));
            }
        }
    }

    let expected: std::collections::BTreeSet<(String, String, String)> = [
        ("PUT", "/api/v1/rules/{id}", "quick_rule"),
        ("DELETE", "/api/v1/rules/{id}", "quick_rule_remove"),
        ("PUT", "/api/v1/exclusions/default", "log_exclusions"),
        ("POST", "/api/v1/cache/flush", "cache_flush"),
        ("PUT", "/api/v1/clients/{id}", "client"),
        ("PUT", "/api/v1/records/{name}", "local_record"),
        ("DELETE", "/api/v1/records/{name}", "local_record_remove"),
        ("PUT", "/api/v1/forwards/{domain}", "forward"),
        ("DELETE", "/api/v1/forwards/{domain}", "forward_remove"),
        ("PUT", "/api/v1/upstream-groups/{name}", "upstream_group"),
        ("PUT", "/api/v1/lists/{name}", "list_toggle"),
        ("PUT", "/api/v1/groups/{name}", "group_filter_toggle"),
    ]
    .into_iter()
    .map(|(m, p, v)| (m.to_owned(), p.to_owned(), v.to_owned()))
    .collect();

    assert_eq!(actual, expected);

    let from_const: std::collections::BTreeSet<(String, String, String)> =
        crate::assistant_api::PROPOSABLE_ROUTES
            .iter()
            .map(|r| {
                assert!(
                    !crate::guarded::is_guarded_path(r.template),
                    "PROPOSABLE_ROUTES contains guarded path {}",
                    r.template
                );
                (
                    r.method.to_owned(),
                    r.template.to_owned(),
                    r.validator.to_owned(),
                )
            })
            .collect();
    assert_eq!(from_const, expected);

    let forbidden_ops: &[(&str, &str)] = &[
        ("PUT", "/api/v1/upstreams/{name}"),
        ("DELETE", "/api/v1/groups/{name}"),
        ("DELETE", "/api/v1/lists/{name}"),
        ("DELETE", "/api/v1/upstreams/{name}"),
        ("DELETE", "/api/v1/upstream-groups/{name}"),
        ("DELETE", "/api/v1/schedules/{name}"),
        ("PUT", "/api/v1/schedules/{name}"),
        ("PUT", "/api/v1/groups/{name}/content"),
        ("PUT", "/api/v1/groups/{name}/sources"),
        ("PUT", "/api/v1/filter-settings/default"),
        ("DELETE", "/api/v1/exclusions/default"),
        ("POST", "/api/v1/lists/refresh"),
        ("POST", "/api/v1/blocking/pause"),
    ];
    for (m, p) in forbidden_ops {
        let lower = m.to_ascii_lowercase();
        assert!(
            paths
                .get(*p)
                .and_then(|item| item.get(&lower))
                .and_then(|op| op.get("x-assistant-proposable"))
                .is_none(),
            "forbidden operation marked proposable: {m} {p}"
        );
    }
}
