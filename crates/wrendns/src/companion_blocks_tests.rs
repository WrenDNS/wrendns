// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-912, API-906, CLU-010 (T55.2 AC 1–5; ADR-1139 points 1–6 and 12) — backend, DNS
//! policy, Explain, audit, cluster RPC forwarding, and companion-removal cascade tests for
//! companion block entries (`block:write`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use wrendns_api::auth::{Auth, Role};
use wrendns_api::companions_api::CompanionBlockInput;
use wrendns_api::problem::Code;
use wrendns_api::{Backend, ManagedKind, ManagedWrite};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::node::Identity;
use wrendns_config::{CompanionConfig, Config, SafeString};

use crate::companion_blocks::{
    MAX_BLOCK_TARGETS, MAX_COMPANION_BLOCKS, delete_all_blocks, delete_block, is_public_suffix,
    list_blocks, owned_by_companion, protected_names, put_block, read_reply_for_test,
    run_cluster_blocks_for_test, validate_block_domain, validate_expiry, validate_reason,
};
use crate::http::Sources;
use crate::pipeline::Policy;

fn now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn companion(id: &str, host: &str, scopes: &[&str]) -> CompanionConfig {
    serde_json::from_value(json!({
        "id": id,
        "upstream": format!("https://{host}"),
        "address": ["192.0.2.20"],
        "record": "managed",
        "tls_pin": ["webpki"],
        "label": id.to_ascii_uppercase(),
        "icon": "inventory",
        "section": "Companions",
        "pages": [{ "id": "home", "label": "Overview", "path": "/" }],
        "min_role": "viewer",
        "claims": ["name"],
        "scopes": scopes,
        "enabled": true
    }))
    .unwrap()
}

struct BlockFixture {
    _dir: tempfile::TempDir,
    src: Arc<Sources>,
    state: Arc<wrendns_store::state::State>,
    auth: Arc<Auth>,
    reload: tokio::task::JoinHandle<()>,
}

impl BlockFixture {
    fn new(prepare: impl FnOnce(&mut Config)) -> Self {
        Self::in_cluster(prepare, |_| None)
    }

    fn in_cluster(
        prepare: impl FnOnce(&mut Config),
        cluster: impl FnOnce(&std::path::Path) -> Option<Arc<Cluster>>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel(8);
        let mut src = crate::http::tests::sources_in(dir.path());
        src.reload = reload_tx;
        src.cluster = cluster(dir.path());
        let mut file_cfg = (**src.file_config.load()).clone();
        file_cfg.local.device_domain = Some(SafeString::new("home.example.net").unwrap());
        file_cfg.node.name = SafeString::new("pi-01").unwrap();
        file_cfg.node.data_dir = SafeString::new(dir.path().to_str().unwrap()).unwrap();
        file_cfg.api.public_url = Some(SafeString::new("https://console.example.org").unwrap());
        file_cfg
            .api
            .companion_origins
            .push(SafeString::new("https://api-edge.example.org:8443").unwrap());
        prepare(&mut file_cfg);
        let state =
            Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
        let auth = Arc::new(Auth::new(
            Arc::clone(&state),
            wrendns_api::auth::Settings::default(),
        ));
        let _ = src.auth.set(Arc::clone(&auth));
        // Seed file companions into state.db so delete_companion works through managed::COMPANION.
        let mut managed_comps = Vec::new();
        for c in &file_cfg.companion {
            managed_comps.push(c.clone());
        }
        let now_u64 = u64::try_from(now_i64()).unwrap_or(0);
        for c in &managed_comps {
            let body = serde_json::to_string(c).unwrap();
            state
                .put_managed(
                    crate::managed::COMPANION,
                    c.id.as_str(),
                    &body,
                    None,
                    None,
                    now_u64,
                    "admin",
                )
                .unwrap();
        }
        file_cfg.companion.clear();
        src.file_config.store(Arc::new(file_cfg.clone()));
        let entries = crate::managed::entries(&state);
        let merged = crate::managed::merge_on(&file_cfg, &file_cfg, &entries).unwrap();
        src.config.store(Arc::new(merged.clone()));
        let (local, _) = wrendns_policy::LocalData::from_config(&merged);
        if let Ok(router) = wrendns_upstream::Router::from_config(&merged) {
            src.pipeline
                .reload(Arc::new(router), Policy::from_config(&merged, local));
        }

        let src = Arc::new(src);
        let (s2, st2) = (Arc::clone(&src), Arc::clone(&state));
        let reload = tokio::spawn(async move {
            while let Some(reply) = reload_rx.recv().await {
                let file = s2.file_config.load_full();
                let entries = crate::managed::entries(&st2);
                if let Ok(merged) = crate::managed::merge_on(&file, &file, &entries) {
                    s2.config.store(Arc::new(merged.clone()));
                    let (local, _) = wrendns_policy::LocalData::from_config(&merged);
                    if let Ok(router) = wrendns_upstream::Router::from_config(&merged) {
                        s2.pipeline
                            .reload(Arc::new(router), Policy::from_config(&merged, local));
                    }
                    let _ = reply.send(true);
                } else {
                    let _ = reply.send(false);
                }
            }
        });
        Self {
            _dir: dir,
            src,
            state,
            auth,
            reload,
        }
    }

    fn reload_now(&self) {
        let file = self.src.file_config.load_full();
        let entries = crate::managed::entries(&self.state);
        let merged = crate::managed::merge_on(&file, &file, &entries).unwrap();
        self.src.config.store(Arc::new(merged.clone()));
        let (local, _) = wrendns_policy::LocalData::from_config(&merged);
        if let Ok(router) = wrendns_upstream::Router::from_config(&merged) {
            self.src
                .pipeline
                .reload(Arc::new(router), Policy::from_config(&merged, local));
        }
    }
}

impl Drop for BlockFixture {
    fn drop(&mut self) {
        self.reload.abort();
    }
}

fn input(domain: &str, reason: &str, for_minutes: Option<u32>) -> CompanionBlockInput {
    CompanionBlockInput {
        domain: domain.to_owned(),
        reason: reason.to_owned(),
        expires: None,
        for_minutes,
        devices: Vec::new(),
        groups: Vec::new(),
        action: None,
    }
}

// REQ: API-912, CLU-010 (T55.2 AC 1) — adding a block entry blocks the domain and subdomains
// after one reload, and the `KIND_BLOCKS` RPC payload persists the rule for replica replication.
#[tokio::test]
async fn api_912_put_block_blocks_dns_and_replicates_to_replica() {
    let fx = BlockFixture::new(|cfg| {
        cfg.companion.push(companion(
            "xdr",
            "xdr.home.example.net",
            &["companion:self", "block:write"],
        ));
    });

    let saved = put_block(
        &fx.src,
        "xdr".into(),
        "inc-1".into(),
        input("evil.example", "C2 beacon", Some(30)),
        true,
    )
    .await
    .unwrap();
    assert_eq!(saved.id, "c-xdr-inc-1");
    assert_eq!(saved.domain, "evil.example");
    assert_eq!(saved.reason, "C2 beacon");

    let cfg = fx.src.config.load();
    let clients = wrendns_policy::ClientTable::from_config(&cfg);
    let quick = wrendns_policy::QuickRules::from_config(&cfg, &clients);
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
    let ident = clients.identify(
        ip,
        None,
        None,
        &wrendns_policy::Neighbors::default(),
        &wrendns_policy::Workloads::default(),
    );
    let groups = clients.group_ids(ident);
    let now = now_i64();
    for name in ["evil.example", "sub.evil.example"] {
        let wire = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        let m = quick
            .decide(wire.as_wire(), ident, ip, groups, now)
            .unwrap_or_else(|| panic!("expected {name} to be blocked"));
        assert!(!m.allow, "{name} must be blocked");
    }

    // Simulated primary RPC handler (what a replica forwards over KIND_BLOCKS).
    let rpc = json!({
        "op": "put",
        "companion_id": "xdr",
        "entry": "inc-2",
        "input": {
            "domain": "replica-bad.example",
            "reason": "replicated block",
            "forMinutes": 15
        },
        "as_companion": true
    });
    let reply_bytes = run_cluster_blocks_for_test(&fx.src, &serde_json::to_vec(&rpc).unwrap())
        .await
        .unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&reply_bytes).unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["entry"]["id"], "c-xdr-inc-2");

    // A replica re-merging the replicated `managed::RULE` rows blocks the new domain too.
    let rep_entries = crate::managed::entries(&fx.state);
    let rep_file = fx.src.file_config.load_full();
    let rep_cfg = crate::managed::merge_on(&rep_file, &rep_file, &rep_entries).unwrap();
    let rep_clients = wrendns_policy::ClientTable::from_config(&rep_cfg);
    let rep_quick = wrendns_policy::QuickRules::from_config(&rep_cfg, &rep_clients);
    let wire = wrendns_proto::NameBuf::from_presentation("replica-bad.example").unwrap();
    let rep_m = rep_quick
        .decide(wire.as_wire(), ident, ip, groups, now)
        .expect("replica blocks replicated entry");
    assert!(!rep_m.allow);
}

// REQ: API-912 (T55.2 AC 2) — an expired entry stops blocking immediately at lookup time, and
// the rule expiry sweeper removes it and emits `companion.block.expire`.
#[tokio::test]
async fn api_912_expired_block_stops_blocking_immediately_and_sweeper_audits_expire() {
    let fx = BlockFixture::new(|cfg| {
        cfg.companion.push(companion(
            "xdr",
            "xdr.home.example.net",
            &["companion:self", "block:write"],
        ));
    });
    let now = now_i64();
    let expired_at = wrendns_api::time::format_us(
        u64::try_from(now.saturating_sub(120))
            .unwrap_or(0)
            .saturating_mul(1_000_000),
    );
    let rule = json!({
        "id": "c-xdr-old",
        "action": "block",
        "domain": "lapsed.example",
        "match": "subdomains",
        "devices": [],
        "groups": [],
        "expires": expired_at,
        "note": "old incident",
        "created_by": "companion:xdr",
        "created": expired_at
    });
    fx.state
        .put_managed(
            crate::managed::RULE,
            "c-xdr-old",
            &rule.to_string(),
            None,
            None,
            u64::try_from(now).unwrap_or(0),
            "companion:xdr",
        )
        .unwrap();
    fx.reload_now();

    // Immediately ignored by lookup even before the sweeper deletes it.
    let cfg = fx.src.config.load();
    let clients = wrendns_policy::ClientTable::from_config(&cfg);
    let quick = wrendns_policy::QuickRules::from_config(&cfg, &clients);
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
    let ident = clients.identify(
        ip,
        None,
        None,
        &wrendns_policy::Neighbors::default(),
        &wrendns_policy::Workloads::default(),
    );
    let wire = wrendns_proto::NameBuf::from_presentation("lapsed.example").unwrap();
    assert!(
        quick
            .decide(wire.as_wire(), ident, ip, clients.group_ids(ident), now)
            .is_none(),
        "expired companion block must stop matching immediately"
    );

    // Sweeper removes the row and records `companion.block.expire`.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    crate::api_backend::spawn_rule_sweep(Arc::clone(&fx.src), Arc::clone(&fx.auth), stop_rx);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let gone = fx
            .src
            .config
            .load()
            .rule
            .iter()
            .all(|r| r.id.as_str() != "c-xdr-old");
        if gone || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ = stop_tx.send(true);
    assert!(
        fx.src
            .config
            .load()
            .rule
            .iter()
            .all(|r| r.id.as_str() != "c-xdr-old"),
        "sweeper did not remove expired companion rule"
    );
    let audit = fx
        .state
        .audit_page(None, 20, Some("companion.block.expire"), None)
        .unwrap();
    assert_eq!(
        audit.len(),
        1,
        "expected companion.block.expire audit entry"
    );
    assert_eq!(audit[0].target, "c-xdr-old");
}

// REQ: API-912 (T55.2 AC 3) — exact `created_by == "companion:<id>"` ownership prevents
// hyphenated companion-ID prefix collisions (`xdr` vs `xdr-lab`).
#[tokio::test]
async fn api_912_cross_companion_hyphenated_prefix_isolation() {
    let fx = BlockFixture::new(|cfg| {
        cfg.companion.push(companion(
            "xdr",
            "xdr.home.example.net",
            &["companion:self", "block:write"],
        ));
        cfg.companion.push(companion(
            "xdr-lab",
            "xdr-lab.home.example.net",
            &["companion:self", "block:write"],
        ));
    });

    let lab_entry = put_block(
        &fx.src,
        "xdr-lab".into(),
        "evil".into(),
        input("lab-bad.example", "lab detection", Some(60)),
        true,
    )
    .await
    .unwrap();
    assert_eq!(lab_entry.id, "c-xdr-lab-evil");

    // `xdr` calling entry `lab-evil` collides on rule ID `c-xdr-lab-evil`, which is owned by
    // `companion:xdr-lab`, so list, PUT, and DELETE must all keep `xdr-lab`'s entry untouched.
    let xdr_list = list_blocks(&fx.src, "xdr", true).unwrap();
    assert!(xdr_list.blocks.is_empty(), "{xdr_list:?}");

    let put_err = put_block(
        &fx.src,
        "xdr".into(),
        "lab-evil".into(),
        input("hijack.example", "prefix collision", Some(60)),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(put_err.code, Code::Forbidden, "{put_err:?}");

    let del_err = delete_block(&fx.src, "xdr".into(), "lab-evil".into(), true)
        .await
        .unwrap_err();
    assert_eq!(del_err.code, Code::NotFound, "{del_err:?}");

    let lab_list = list_blocks(&fx.src, "xdr-lab", true).unwrap();
    assert_eq!(lab_list.blocks.len(), 1);
    assert_eq!(lab_list.blocks[0].domain, "lab-bad.example");
    assert!(
        !owned_by_companion(&fx.src.config.load().rule[0], "xdr")
            && owned_by_companion(&fx.src.config.load().rule[0], "xdr-lab")
    );
}

fn assert_refused_names_and_inputs(protected: &[String], now: i64) {
    for bad in [
        "",
        ".",
        "com",
        "co.uk",
        "github.io",
        "evil.example..",
        "*.example.net",
        "192.0.2.10",
        "localhost",
        "foo.localhost",
        "wrendns.internal",
        "node.wrendns.internal",
        "home.example.net",
        "pi-01",
        "pi-01.home.example.net",
        "console.example.org",
        "example.org",
        "api-edge.example.org",
    ] {
        assert!(
            validate_block_domain(bad, protected).is_err(),
            "expected domain `{bad}` to be refused"
        );
    }
    assert!(validate_block_domain("bad.example.net", protected).is_ok());
    assert!(validate_block_domain("bad.example.net.", protected).is_ok());

    assert!(validate_reason("").is_err());
    assert!(validate_reason(&"a".repeat(201)).is_err());
    assert!(validate_reason("bad\nline").is_err());
    assert!(validate_reason("bad\u{202E}bidi").is_err());
    assert!(validate_reason(&"a".repeat(200)).is_ok());

    assert!(validate_expiry(None, Some(0), now).is_err());
    assert!(validate_expiry(None, Some(43_201), now).is_err());
    assert!(validate_expiry(Some("2030-01-01T00:00:00Z"), Some(10), now).is_err());
    assert!(validate_expiry(None, None, now).is_ok());
    assert!(validate_expiry(None, Some(1), now).is_ok());
    assert!(validate_expiry(None, Some(43_200), now).is_ok());
}

// REQ: API-912 (T55.2 AC 4) — caps (500 per companion, updating existing allowed at 500),
// reason/expiry/action validation, and refused domains (root, TLDs, public suffixes, localhost,
// wrendns.internal, device_domain, node name, public_url, companion_origins, and ancestors).
#[tokio::test]
async fn api_912_caps_refused_names_and_validation() {
    let fx = BlockFixture::new(|cfg| {
        cfg.companion.push(companion(
            "xdr",
            "xdr.home.example.net",
            &["companion:self", "block:write"],
        ));
    });
    let cfg = fx.src.config.load();
    let protected = protected_names(&cfg, None);
    let now = now_i64();
    assert_refused_names_and_inputs(&protected, now);

    // Action must be absent or "block".
    let mut allow = input("allow-me.example", "nope", Some(10));
    allow.action = Some("allow".into());
    assert_eq!(
        put_block(&fx.src, "xdr".into(), "a1".into(), allow, true)
            .await
            .unwrap_err()
            .code,
        Code::InvalidConfig
    );

    // Seed 500 active entries directly, confirm 501st is refused, and replacing existing succeeds.
    let exp = wrendns_api::time::format_us(
        u64::try_from(now + 3600)
            .unwrap_or(0)
            .saturating_mul(1_000_000),
    );
    let now_u64 = u64::try_from(now).unwrap_or(0);
    for i in 0..MAX_COMPANION_BLOCKS {
        let rid = format!("c-xdr-e{i}");
        let r = json!({
            "id": rid,
            "action": "block",
            "domain": format!("d{i}.example"),
            "match": "subdomains",
            "devices": [],
            "groups": [],
            "expires": exp,
            "note": "bulk",
            "created_by": "companion:xdr",
            "created": exp
        });
        fx.state
            .put_managed(
                crate::managed::RULE,
                &rid,
                &r.to_string(),
                None,
                None,
                now_u64,
                "companion:xdr",
            )
            .unwrap();
    }
    fx.reload_now();
    let over = put_block(
        &fx.src,
        "xdr".into(),
        "overflow".into(),
        input("over.example", "too many", Some(30)),
        true,
    )
    .await
    .unwrap_err();
    assert_eq!(over.code, Code::InvalidConfig);
    assert!(over.detail.contains("500"), "{over:?}");

    let updated = put_block(
        &fx.src,
        "xdr".into(),
        "e0".into(),
        input("updated.example", "replace existing", Some(30)),
        true,
    )
    .await
    .unwrap();
    assert_eq!(updated.domain, "updated.example");
}

// REQ: API-912 (T55.2 AC 5) — Explain names the companion, reason, and RFC 3339 expiry; Remove all
// clears only the target companion; removing a companion deletes its entries and audits
// `companion.block.remove` with `via: "companion.removed"`.
#[tokio::test]
async fn api_912_explain_audit_remove_all_and_companion_removal() {
    let fx = BlockFixture::new(|cfg| {
        cfg.companion.push(companion(
            "xdr",
            "xdr.home.example.net",
            &["companion:self", "block:write"],
        ));
        cfg.companion.push(companion(
            "other",
            "other.home.example.net",
            &["companion:self", "block:write"],
        ));
    });
    let saved = put_block(
        &fx.src,
        "xdr".into(),
        "e1".into(),
        input("beacon.example", "trojan beacon", Some(120)),
        true,
    )
    .await
    .unwrap();
    put_block(
        &fx.src,
        "other".into(),
        "e1".into(),
        input("other-bad.example", "other incident", Some(120)),
        true,
    )
    .await
    .unwrap();

    // Explain names companion, reason, and RFC 3339 expiry timestamp.
    let exp = fx
        .src
        .pipeline
        .explain(
            &crate::explain::Request {
                name: "beacon.example",
                qtype: wrendns_proto::rtype::A,
                client: IpAddr::V4(Ipv4Addr::LOCALHOST),
                mac: None,
                client_id: None,
            },
            |_| None,
        )
        .unwrap();
    assert_eq!(exp.outcome, crate::explain::Outcome::Blocked);
    let text = format!("{} {:?}", exp.summary, exp.block);
    assert!(text.contains("companion xdr"), "{text}");
    assert!(text.contains("trojan beacon"), "{text}");
    assert!(text.contains(&saved.expires), "{text}");

    // Admin `delete_all_blocks` removes only `xdr`'s entry.
    let removed = delete_all_blocks(&fx.src, "xdr".into()).await.unwrap();
    assert_eq!(removed.removed, 1);
    assert_eq!(list_blocks(&fx.src, "xdr", false).unwrap().blocks, []);
    assert_eq!(
        list_blocks(&fx.src, "other", false).unwrap().blocks.len(),
        1
    );

    // Removing companion `other` cascades deletion of its rule and audits `via: "companion.removed"`.
    crate::companions::delete_companion(&fx.src, "other".into(), false, None, "admin".into())
        .await
        .unwrap();
    assert!(
        fx.src
            .config
            .load()
            .rule
            .iter()
            .all(|r| r.id.as_str() != "c-other-e1"),
        "rule must be removed when companion is removed"
    );
    let audit = fx
        .state
        .audit_page(None, 20, Some("companion.block.remove"), None)
        .unwrap();
    assert!(
        audit.iter().any(|e| {
            e.target == "companion:other"
                && e.detail.contains("\"via\":\"companion.removed\"")
                && e.detail.contains("\"removed\":1")
        }),
        "missing companion.removed audit record: {audit:?}"
    );
}

fn xdr_only(cfg: &mut Config) {
    cfg.companion.push(companion(
        "xdr",
        "xdr.home.example.net",
        &["companion:self", "block:write"],
    ));
}

fn lone_cluster(dir: &std::path::Path, authority: &str) -> Arc<Cluster> {
    let id = Identity::init(dir, "home", vec!["https://127.0.0.1:1".into()], "attic").unwrap();
    id.save_authority(authority).unwrap();
    Cluster::new(id, crate::build_info::VERSION)
}

async fn put(fx: &BlockFixture, entry: &str, domain: &str) -> Result<(), Code> {
    let block = input(domain, "r", Some(30));
    put_block(&fx.src, "xdr".into(), entry.into(), block, true)
        .await
        .map(|_| ())
        .map_err(|p| p.code)
}

// REQ: API-912 (T55.2 AC 3, ADR-1139 point 4) — the rule write itself lets a built-in
// administrator change a companion's rule, and nobody else.
#[tokio::test]
async fn api_912_rule_write_on_a_companion_id_is_for_administrators() {
    let fx = BlockFixture::new(xdr_only);
    put(&fx, "a", "evil.example").await.unwrap();
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&fx.src),
    };
    let delete = |role, role_name: &str, agent: Option<&str>| ManagedWrite {
        session: true,
        kind: ManagedKind::Rule,
        name: "c-xdr-a".into(),
        body: None,
        dry_run: false,
        expect: None,
        by: "someone".into(),
        simulate: None,
        role: Some(role),
        role_name: Some(role_name.into()),
        agent: agent.map(Into::into),
        origin: None,
        node_view: None,
    };
    for refused in [
        delete(Role::Operator, "operator", None),
        delete(Role::Admin, "net-admins", None),
        delete(Role::Admin, "admin", Some("bot")),
    ] {
        let err = backend.write_managed(refused).await.unwrap_err();
        assert_eq!(err.code, Code::Forbidden, "{err:?}");
    }
    assert_eq!(fx.src.config.load().rule.len(), 1);
    backend
        .write_managed(delete(Role::Admin, "admin", None))
        .await
        .unwrap();
    assert_eq!(fx.src.config.load().rule.len(), 0);
}

// REQ: API-912 (T55.2 AC 4) — `devices` and `groups` together are capped on one entry.
#[tokio::test]
async fn api_912_block_targets_are_capped() {
    let fx = BlockFixture::new(xdr_only);
    let mut block = input("evil.example", "r", Some(30));
    block.devices = (0..MAX_BLOCK_TARGETS)
        .map(|i| format!("192.0.2.{i}"))
        .collect();
    put_block(&fx.src, "xdr".into(), "a".into(), block.clone(), true)
        .await
        .unwrap();
    block.groups.push("default".into());
    let err = put_block(&fx.src, "xdr".into(), "b".into(), block, true)
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::InvalidConfig);
    assert!(err.detail.contains("32"), "{err:?}");
}

// REQ: API-912 (T55.2 AC 4) — a linked node's cloud names, and their parents, are never blocked.
#[tokio::test]
async fn api_912_cloud_names_are_refused() {
    let fx = BlockFixture::in_cluster(xdr_only, |dir| Some(lone_cluster(dir, "api")));
    let data_dir = fx.src.config.load().node.data_dir.to_string();
    let data_dir = std::path::Path::new(&data_dir);
    let now = u64::try_from(now_i64()).unwrap_or(0);
    crate::companions_tests::write_test_cloud_binding(
        data_dir,
        "0123456789abcdef0123456789abcdef",
        now,
    );
    let node_site =
        crate::cloud::hosted_cert::own_ui_site(data_dir, "home-lab", "wrendns.net").unwrap();
    let node_id = &fx.src.cluster.as_deref().unwrap().identity.meta.node_id;
    let by_id = format!("{node_id}.home-lab.wrendns.net");
    for name in [
        "wrendns.net",
        "home-lab.wrendns.net",
        "home-lab-dns.wrendns.net",
        node_site.as_str(),
        by_id.as_str(),
    ] {
        assert_eq!(
            put(&fx, "a", name).await,
            Err(Code::InvalidConfig),
            "{name}"
        );
    }
    put(&fx, "a", "other.wrendns.net").await.unwrap();
}

// REQ: API-912 (T55.2 AC 4) — a name that is only in the API certificate is never blocked;
// wildcard names protect nothing.
#[tokio::test]
async fn api_912_certificate_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec![
        "UI.example.io".to_owned(),
        "*.wild.example.io".to_owned(),
    ])
    .unwrap();
    let path = dir.path().join("api-cert.pem");
    std::fs::write(&path, cert.cert.pem()).unwrap();
    let fx = BlockFixture::new(|cfg| {
        xdr_only(cfg);
        cfg.api.tls = Some(wrendns_config::ApiTls {
            self_signed: false,
            cert: Some(SafeString::new(path.to_str().unwrap()).unwrap()),
            key: Some(SafeString::new("/unused/key.pem").unwrap()),
        });
    });
    for name in ["ui.example.io", "example.io"] {
        assert_eq!(
            put(&fx, "a", name).await,
            Err(Code::InvalidConfig),
            "{name}"
        );
    }
    put(&fx, "a", "wild.example.io").await.unwrap();
}

/// Every block write is refused with `code`, on this node and as a replica reads the answer.
async fn assert_all_writes_refused(fx: &BlockFixture, code: Code) {
    assert_eq!(put(fx, "a", "evil.example").await, Err(code));
    let one = delete_block(&fx.src, "xdr".into(), "a".into(), true).await;
    assert_eq!(one.unwrap_err().code, code);
    let all = delete_all_blocks(&fx.src, "xdr".into()).await;
    assert_eq!(all.unwrap_err().code, code);
    let block = json!({"domain": "evil.example", "reason": "r"});
    for op in [
        json!({"op": "put", "companion_id": "xdr", "entry": "a", "input": block,
               "as_companion": true}),
        json!({"op": "delete_one", "companion_id": "xdr", "entry": "a", "as_companion": true}),
        json!({"op": "delete_all", "companion_id": "xdr"}),
    ] {
        let reply = run_cluster_blocks_for_test(&fx.src, &serde_json::to_vec(&op).unwrap())
            .await
            .unwrap();
        assert_eq!(read_reply_for_test(&reply).unwrap_err().code, code, "{op}");
    }
    assert_eq!(crate::managed::entries(&fx.state).rules.len(), 0);
}

// REQ: API-912, CLU-005 (T55.2) — a primary without its lease takes no block write.
#[tokio::test]
async fn api_912_no_lease_refuses_block_writes() {
    let (c, _dir) = crate::secrets_api_tests::primary_without_a_lease();
    let fx = BlockFixture::in_cluster(xdr_only, |_| Some(c));
    assert_all_writes_refused(&fx, Code::Unavailable).await;
}

// REQ: API-912, CLU-003 (T55.2, ADR-048) — configuration from Git takes no block write.
#[tokio::test]
async fn api_912_gitops_refuses_block_writes() {
    let fx = BlockFixture::in_cluster(xdr_only, |dir| Some(lone_cluster(dir, "gitops")));
    assert_all_writes_refused(&fx, Code::GitopsManaged).await;
}

// REQ: API-912, CLU-010, CLU-013 (T55.2) — a pinned refusal keeps its code and hint through a
// replica.
#[tokio::test]
async fn api_912_pinned_refusal_keeps_its_code_through_a_replica() {
    let fx = BlockFixture::in_cluster(xdr_only, |dir| Some(lone_cluster(dir, "api")));
    let data_dir = fx.src.config.load().node.data_dir.to_string();
    let cluster_dir = wrendns_cluster::node::dir_of(std::path::Path::new(&data_dir));
    crate::rollout::State {
        active: None,
        pinned: Some(wrendns_cluster::sync::PinInfo {
            to: (1, 2),
            since_ms: 1,
            by: "root".into(),
            reason: "hold".into(),
        }),
    }
    .save(&cluster_dir)
    .unwrap();
    let op = json!({"op": "delete_all", "companion_id": "xdr"});
    let reply = run_cluster_blocks_for_test(&fx.src, &serde_json::to_vec(&op).unwrap())
        .await
        .unwrap();
    let err = read_reply_for_test(&reply).unwrap_err();
    assert_eq!(err.code, Code::ClusterPinned, "{err:?}");
    assert!(err.hint.is_some(), "{err:?}");
}

// REQ: API-912 (T55.2 AC 4) — a companion cannot block a whole shared hosting suffix, a country
// second level or a reverse zone with one entry; a name one label below a suffix, and a host below
// `home.arpa`, stay allowed.
#[test]
fn api_912_shared_hosting_suffixes_and_reverse_zones_are_refused() {
    for suffix in [
        "amazonaws.com",
        "gitlab.io",
        "blogspot.com",
        "github.io",
        "herokuapp.com",
        "cloudfront.net",
        "co.uk",
        "com.au",
        "in-addr.arpa",
        "ip6.arpa",
        "home.arpa",
        "e164.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
        "10.in-addr.arpa",
        "0.10.in-addr.arpa",
        "1.0.0.10.in-addr.arpa",
    ] {
        assert!(is_public_suffix(suffix), "{suffix}");
        assert!(validate_block_domain(suffix, &[]).is_err(), "{suffix}");
    }
    for name in [
        "tracker.amazonaws.com",
        "tracker.gitlab.io",
        "tracker.blogspot.com",
        "tracker.github.io",
        "tracker.example.co.uk",
        "printer.home.arpa",
    ] {
        assert!(!is_public_suffix(name), "{name}");
        assert!(validate_block_domain(name, &[]).is_ok(), "{name}");
    }
}
