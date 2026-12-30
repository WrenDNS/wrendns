// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; spec/12 §10) - three nodes over real mTLS streams: a write reaches the members
//! while a configuration write is held, a member cut off stops saying 401, a write lost in a
//! failover waits under Conflicts, and link writes pass a `GitOps` authority.

#![allow(clippy::unwrap_used)] // test assertions
#![allow(clippy::many_single_char_names)] // the nodes, by letter

use tokio::net::TcpListener;
use wrendns_api::auth::{Role, Settings};
use wrendns_api::device_link::ops::{TokenOf, device_actor};
use wrendns_api::device_link::rows::{
    CodeHash, DeviceAnswers, Link, LinkState, Lost, LostKind, TokenHash,
};
use wrendns_api::{ManagedKind, ManagedWrite, Shared};
use wrendns_cluster::net::{dial, join, serve_on};
use wrendns_cluster::node::{Identity, JoinRequest, NodeRecord, Role as NodeRole, TokenGrants};
use wrendns_cluster::pki;

use super::*;

const DEVICE: &str = "dev_abababababababababababababababab";

struct Node {
    dir: Arc<tempfile::TempDir>,
    url: String,
    cluster: Arc<Cluster>,
    src: Arc<Sources>,
    auth: Arc<Auth>,
    api: Shared,
    /// Everything the node runs; taken when it goes down.
    tasks: std::sync::Mutex<Option<tokio::runtime::Runtime>>,
    _stop: watch::Sender<bool>,
}

impl Node {
    fn id(&self) -> String {
        self.cluster.identity.meta.node_id.clone()
    }

    fn accepts(&self, token: &str) -> bool {
        self.auth.links().authenticate(token).is_ok()
    }

    /// What it says to `token`: the status, and the reason.
    fn says(&self, token: &str) -> (u16, String) {
        match self.auth.links().authenticate(token) {
            Ok(_) => (200, String::new()),
            Err(p) => (p.status, p.reason_of().unwrap_or_default().to_owned()),
        }
    }

    /// A write as this node's API sends it.
    async fn write(&self, op: LinkOp, caller: Caller) -> Result<(), Problem> {
        self.api
            .device_link_write(LinkWrite {
                op,
                caller,
                remote: Some("192.0.2.7".into()),
                node: self.cluster.identity.meta.site.clone(),
            })
            .await
            .map(|_| ())
    }

    /// Puts a link in the rows of this node, which takes the writes, as T42.4's exchange does.
    fn link(&self, id: &str) -> String {
        let (token, secret) = (crypto::random_id(), crypto::random_secret());
        let row = Link {
            state: LinkState::Active,
            token: Some(TokenHash {
                id: token.clone(),
                hash: crypto::hex(&crypto::secret_hash(&secret)),
            }),
            code: None,
            changed: Stamp::default(),
            line: 0,
            ..Link::offered(
                DEVICE.into(),
                "Sam's account".into(),
                "root".into(),
                1,
                CodeHash {
                    hash: String::new(),
                    until: 0,
                },
            )
        };
        self.auth
            .links()
            .change(
                self.auth.state(),
                epoch(Some(&self.cluster)).unwrap(),
                |r| {
                    r.links.insert(id.into(), row);
                    Ok(())
                },
            )
            .unwrap();
        self.cluster.set_links_head(head(self.auth.links()));
        format!("tt_{token}_{secret}")
    }

    /// What an administrator at this node sees of a change under Conflicts.
    fn seen(&self, link: &str, kind: LostKind) -> String {
        let held = self.auth.links().held().unwrap();
        let l = held
            .rows
            .lost
            .iter()
            .find(|l| l.link == link && l.kind == kind);
        ops::lost_version(&held.rows, l.unwrap())
    }

    /// Ends its streams and its tasks, as a node that lost power.
    fn down(&self) {
        if let Some(rt) = self.tasks.lock().unwrap().take() {
            rt.shutdown_background();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.down();
    }
}

async fn until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) -> Duration {
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(secs) {
        if ok() {
            return start.elapsed();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("not in {secs} s: {what}");
}

/// Runs a node on what `dir` holds.
fn run(dir: Arc<tempfile::TempDir>, listener: TcpListener, url: &str) -> Node {
    let identity = Identity::load(dir.path()).unwrap().unwrap();
    let cluster = Cluster::new(identity, "1.1.0");
    let base = crate::http::tests::sources_in(dir.path());
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let src = Arc::new(Sources {
        cluster: Some(Arc::clone(&cluster)),
        config: arc_swap::ArcSwap::from_pointee(cfg.clone()),
        file_config: arc_swap::ArcSwap::from_pointee(cfg),
        ..base
    });
    crate::http::serve_peers(&src);
    let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(state, Settings::default()));
    attach(&src, &auth);
    let _ = src.auth.set(Arc::clone(&auth));
    let local: Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&src),
    });
    let api: Shared = Arc::new(crate::federated::Federated::new(
        local,
        Arc::clone(&cluster),
        Arc::clone(&src.cmdb),
    ));
    let (stop, rx) = watch::channel(false);
    let tasks = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    {
        let _in = tasks.enter();
        tokio::spawn(serve_on(Arc::clone(&cluster), listener, rx.clone()));
        tokio::spawn(dial(Arc::clone(&cluster), rx.clone()));
        spawn(Arc::clone(&src), rx);
    }
    Node {
        dir,
        url: url.to_owned(),
        cluster,
        src,
        auth,
        api,
        tasks: std::sync::Mutex::new(Some(tasks)),
        _stop: stop,
    }
}

/// The node of `dir` started again at its address, which the node that went down frees a moment later.
async fn again(dir: Arc<tempfile::TempDir>, url: &str) -> Node {
    let addr = url.strip_prefix("https://").unwrap();
    for _ in 0..200 {
        if let Ok(l) = TcpListener::bind(addr).await {
            return run(dir, l, url);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{addr} is still taken after 10 s");
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    (l, url)
}

/// A primary and two eligible members, linked, each knowing the others.
async fn three() -> [Node; 3] {
    let (l, url) = listener().await;
    let dir = Arc::new(tempfile::tempdir().unwrap());
    Identity::init(dir.path(), "links-test", vec![url.clone()], "pi-a").unwrap();
    let a = run(dir, l, &url);
    let mut nodes = vec![a];
    for site in ["pi-b", "pi-c"] {
        let (l, url) = listener().await;
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let key = pki::new_node_key().unwrap();
        let grants = TokenGrants {
            eligible: true,
            witness: false,
        };
        let from = nodes[0].url.clone();
        let token = nodes[0]
            .cluster
            .identity
            .create_token_for(600, Some(vec![from]), grants)
            .unwrap();
        let req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: token.secret.clone(),
            csr_pem: key.csr_pem.clone(),
            advertise: vec![url.clone()],
            site: site.into(),
            eligible: true,
            version: "1.1.0".into(),
            assertion_key: String::new(),
        };
        let resp = join(&token, &req).await.unwrap();
        Identity::save_joined(
            dir.path(),
            &key.key_pem,
            &resp,
            site,
            true,
            vec![url.clone()],
        )
        .unwrap();
        nodes.push(run(dir, l, &url));
    }
    // What the first manifest would carry (no configuration is published in these tests).
    let registry: Vec<NodeRecord> = nodes[0].cluster.identity.registry();
    assert_eq!(registry.len(), 3);
    for n in &nodes[1..] {
        n.cluster.identity.save_registry(&registry).unwrap();
    }
    let ids: Vec<String> = nodes.iter().map(Node::id).collect();
    until("both members are linked to the primary", 20, || {
        let p = nodes[0].cluster.reachable_peers();
        ids[1..].iter().all(|i| p.contains(i))
            && nodes[1..]
                .iter()
                .all(|n| n.cluster.reachable_primary().is_some())
    })
    .await;
    nodes.try_into().map_err(|_| "three").unwrap()
}

fn admin() -> Caller {
    Caller::Session {
        name: "root".into(),
        role: Role::Admin,
    }
}

fn revoke(link: &str) -> LinkOp {
    LinkOp::Revoke {
        device: DEVICE.into(),
        link: link.into(),
    }
}

fn audit(n: &Node) -> String {
    format!(
        "{:?}",
        n.auth.state().audit_page(None, 50, None, None).unwrap()
    )
}

// REQ: CLU-901 (AC 1) - a new row, and the end of one, reach both members well inside 30 seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_link_rows_reach_members_within_30_seconds() {
    let [a, b, c] = three().await;
    assert!(
        a.auth
            .state()
            .meta_get("device_links.rows")
            .unwrap()
            .is_none(),
        "a cluster without a link writes nothing"
    );
    let token = a.link("l1");
    until("both members take the token", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    // Current members: an unknown token is unknown.
    let unknown = format!("tt_{}_{}", crypto::random_id(), crypto::random_secret());
    until("both members are current", 20, || {
        [&b, &c].iter().all(|n| n.says(&unknown).0 == 401)
    })
    .await;

    // AC 5 and 6 of the audit rule: the write came in on a member.
    b.write(revoke("l1"), admin()).await.unwrap();
    until("the revoke ends the token on every node", 30, || {
        [&a, &b, &c].iter().all(|n| n.says(&token).0 == 401)
    })
    .await;
    let log = audit(&a);
    assert!(
        log.contains("device.link.revoke") && log.contains("pi-b") && log.contains("192.0.2.7"),
        "{log}"
    );
    let secret = &token[20..];
    assert!(!log.contains(secret));
}

// REQ: CLU-901 (AC 1; ADR-1123 point 5) - the same while an API configuration write is in flight: the
// link rows never wait for its lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_link_rows_do_not_wait_for_a_configuration_write() {
    let [a, b, c] = three().await;
    let held = [
        a.src.config_writes.lock().await,
        b.src.config_writes.lock().await,
        c.src.config_writes.lock().await,
    ];
    let token = a.link("l1");
    until("both members take the token", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    b.write(revoke("l1"), admin()).await.unwrap();
    until("the revoke arrives too", 30, || {
        !b.accepts(&token) && !c.accepts(&token)
    })
    .await;
    drop(held);
}

// REQ: CLU-901 (AC 5, AC 8) - a forwarded write made with a link token is checked against the primary's own
// rows, and only an administrator may end another's link; every member has the primary's hourly
// keys, also one that starts again from older rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_a_member_forwards_and_the_primary_decides() {
    let [a, b, c] = three().await;
    let _ = a.link("l1");
    let token = a.link("l2");
    until("the members have both links", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    let of = |n: &Node| TokenOf::from(&n.auth.links().authenticate(&token).unwrap());
    let caller = Caller::Device {
        name: device_actor(DEVICE, "l2"),
    };
    let mine = of(&b);
    // The primary ended it, and this member still holds the row: its word does not count.
    a.auth
        .links()
        .change(a.auth.state(), 1, |r| {
            r.links
                .get_mut("l2")
                .unwrap()
                .end(5, wrendns_api::device_link::rows::EndReason::Revoked);
            Ok(())
        })
        .unwrap();
    for op in [
        LinkOp::Unlink {
            token: mine.clone(),
        },
        LinkOp::Report {
            token: mine,
            install: None,
            report: Box::default(),
        },
    ] {
        let p = b.write(op, caller.clone()).await.unwrap_err();
        assert_eq!((p.status, p.reason_of()), (401, None));
    }
    let operator = Caller::Session {
        name: "olive".into(),
        role: Role::Operator,
    };
    for by in [caller, operator, Caller::Node] {
        assert_eq!(b.write(revoke("l1"), by).await.unwrap_err().status, 403);
    }
    assert!(a.auth.links().held().unwrap().rows.links["l1"].live());

    // The hourly keys: the same on every node, and again after one is rebuilt from older rows.
    let keys = |n: &Node| n.auth.links().held().unwrap().rows.hour_keys.clone();
    let older = c.auth.links().held().unwrap().text().to_owned();
    until("the keys are made and shared", 30, || {
        !keys(&a).is_empty() && keys(&a) == keys(&b) && keys(&a) == keys(&c)
    })
    .await;
    let dir = Arc::clone(&c.dir);
    c.down();
    drop(c);
    let st = State::open(&dir.path().join("state.db")).unwrap();
    st.meta_set("device_links.rows", Some(&older)).unwrap();
    drop(st);
    let (l, url) = listener().await;
    let c = run(dir, l, &url);
    until("the rebuilt member has them again", 30, || {
        keys(&c) == keys(&a) && !c.accepts(&token)
    })
    .await;
}

// REQ: DSC-922, CLU-901 (T42.7; ADR-1123 points 4 and 9) - a report sent to one member is kept by the primary, which
// decides, and is read on another; every member has its time, none its text. A member that wrongly holds
// a link cannot make the primary take its report, and without the primary nobody shows an older one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dsc_922_a_report_is_kept_by_the_primary_and_read_anywhere() {
    use wrendns_api::device_link::report;
    let [a, b, c] = three().await;
    let token = a.link("l1");
    a.auth
        .links()
        .change(a.auth.state(), epoch(Some(&a.cluster)).unwrap(), |r| {
            r.links.get_mut("l1").unwrap().install = Some("aa11".into());
            Ok(())
        })
        .unwrap();
    a.cluster.set_links_head(head(a.auth.links()));
    until("the member has the link", 30, || b.accepts(&token)).await;
    let send = async |n: &Node, link: &str| {
        let mut t = TokenOf::from(&b.auth.links().authenticate(&token).unwrap());
        t.link = link.into();
        let body = br#"{"schema":1,"hostName":{"value":"PLANTED-HOST"}}"#;
        let caller = Caller::Device {
            name: device_actor(DEVICE, link),
        };
        let op = LinkOp::Report {
            token: t,
            install: Some("aa11".into()),
            report: Box::new(report::read(body).unwrap()),
        };
        n.write(op, caller).await
    };
    assert_eq!(send(&b, "l9").await.unwrap_err().status, 401);
    send(&b, "l1").await.unwrap();
    let p = send(&b, "l1").await.unwrap_err();
    assert_eq!(p.status, 429);
    assert!(p.retry_after.is_some_and(|s| (1..=60).contains(&s)));

    let read =
        async |n: &Node, device: &str| n.api.device_link_report(device.into(), "l1".into()).await;
    for n in [&a, &b, &c] {
        until("the member has the report's time", 30, || {
            let held = n.auth.links().held().unwrap();
            held.rows
                .links
                .get("l1")
                .is_some_and(|l| l.report.is_some())
        })
        .await;
        let r = read(n, DEVICE).await.unwrap().unwrap();
        assert_eq!(r.report.host_name.unwrap().value.unwrap(), "PLANTED-HOST");
        assert!(read(n, "dev_other").await.unwrap().is_none());
        assert!(!n.auth.links().held().unwrap().text().contains("PLANTED"));
        let kept = n.auth.state().meta_keys("device_links.report.").unwrap();
        assert_eq!(kept.len(), usize::from(n.id() == a.id()));
    }
    assert!(!audit(&a).contains("PLANTED"));
    // Only a full member may ask, and only the primary answers.
    let ask = serde_json::to_vec(&(DEVICE, "l1")).unwrap();
    assert!(
        answer_report(&a.src, &a.cluster, "stranger", ask.clone())
            .await
            .is_err()
    );
    assert!(
        answer_report(&b.src, &b.cluster, &c.id(), ask)
            .await
            .is_err()
    );
    a.down();
    let gone = Instant::now();
    loop {
        match read(&b, DEVICE).await {
            Err(p) => {
                assert_eq!((p.status, p.reason_of()), (503, Some(NO_PRIMARY)));
                break;
            }
            Ok(_) => assert!(gone.elapsed() < Duration::from_secs(30), "still read"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// REQ: CLU-901 (AC 6; ADR-1123 point 16) - under a GitOps authority a replica forwards a link write and the
// primary applies it, while a configuration write is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_link_writes_pass_gitops() {
    let [a, b, _c] = three().await;
    for n in [&a, &b] {
        n.cluster.identity.save_authority("gitops").unwrap();
        n.cluster.set_config_source("gitops");
    }
    let token = a.link("l1");
    until("the member takes the token", 30, || b.accepts(&token)).await;
    let refused = b
        .api
        .write_managed(ManagedWrite {
            kind: ManagedKind::Rule,
            name: "r1".into(),
            body: Some(serde_json::json!({ "pattern": "ads.example", "action": "block" })),
            dry_run: false,
            expect: None,
            by: "root".into(),
            simulate: None,
            role: Some(Role::Admin),
            role_name: None,
            session: true,
            agent: None,
            origin: None,
            node_view: None,
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code, wrendns_api::problem::Code::GitopsManaged);
    // REQ: API-909 (ADR-1222 point 1) - so are the answers, the finding of two installs and a conflict.
    a.auth
        .links()
        .change(a.auth.state(), epoch(Some(&a.cluster)).unwrap(), |r| {
            let mut l = r.links["l1"].clone();
            r.lost = vec![Lost {
                link: "l9".into(),
                kind: LostKind::Linked,
                row: l.clone(),
            }];
            l.install_conflict = true;
            r.links.insert("l1".into(), l);
            let no = DeviceAnswers {
                shared_use: false,
                child_use: false,
            };
            r.devices.insert(DEVICE.into(), no);
            Ok(())
        })
        .unwrap();
    a.cluster.set_links_head(head(a.auth.links()));
    until("the member has the rows", 30, || {
        !b.auth.links().held().unwrap().rows.lost.is_empty()
    })
    .await;
    let (device, link) = (DEVICE.to_owned(), "l1".to_owned());
    for op in [
        LinkOp::Answers {
            device: device.clone(),
            shared_use: Some(true),
            child_use: None,
        },
        LinkOp::ClearInstalls {
            device: device.clone(),
            link,
        },
        LinkOp::Dismiss {
            device,
            link: "l9".into(),
            kind: LostKind::Linked,
            seen: b.seen("l9", LostKind::Linked),
        },
    ] {
        b.write(op, admin()).await.unwrap();
    }
    let held = a.auth.links().held().unwrap();
    let answers = held.rows.devices[DEVICE];
    assert_eq!((answers.shared_use, answers.child_use), (true, false));
    assert!(!held.rows.links["l1"].install_conflict && held.rows.lost.is_empty());
    assert!(a.accepts(&token), "none of them ends the link");
    b.write(revoke("l1"), admin()).await.unwrap();
    assert!(!a.accepts(&token));
}

// REQ: CLU-901 (AC 2 to 5; spec/12 §5 rule 3) - the primary goes away: a member says 503 to a token it does
// not know, still takes one it knows, and a write finds no primary. Another node is promoted; the
// old primary comes back with a revoke and an exchange that nobody saw. Both wait under Conflicts
// on every node, change nothing by themselves, and take effect when an administrator applies them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one failover, start to end
async fn clu_901_revoke_then_failover_is_an_orphaned_change() {
    let [a, b, c] = three().await;
    let token = a.link("l1");
    let unknown = format!("tt_{}_{}", crypto::random_id(), crypto::random_secret());
    until("the members are current", 30, || {
        [&b, &c]
            .iter()
            .all(|n| n.accepts(&token) && n.says(&unknown).0 == 401)
    })
    .await;

    // The primary loses its peers, and then ends one link and makes another.
    a.down();
    until("the streams are gone", 10, || {
        b.cluster.reachable_primary().is_none() && c.cluster.reachable_primary().is_none()
    })
    .await;
    a.auth
        .links()
        .change(a.auth.state(), 1, |r| {
            let w = LinkWrite {
                op: revoke("l1"),
                caller: admin(),
                remote: None,
                node: "pi-a".into(),
            };
            ops::perform(r, &w, 50)
        })
        .unwrap();
    let late = a.link("l2");
    assert!(!a.accepts(&token));

    let p = b.write(revoke("l1"), admin()).await.unwrap_err();
    assert_eq!((p.status, p.reason_of()), (503, Some(NO_PRIMARY)));
    let took = until("an unknown token gets 503", 20, || {
        b.says(&unknown) == (503, "identities_stale".into())
    })
    .await;
    assert!(took <= Duration::from_secs(16), "{took:?}");
    assert!(b.accepts(&token), "a token it knows still counts");

    // Failover: `b` leads in epoch 2.
    b.cluster.set_role(NodeRole::Primary, 2).unwrap();
    until("the other member follows the new primary", 40, || {
        c.cluster.reachable_primary() == Some(b.id()) && c.says(&unknown).0 == 401
    })
    .await;
    assert!(c.accepts(&token));

    // The old primary comes back, and steps down when it hears of epoch 2.
    let dir = Arc::clone(&a.dir);
    let url = a.url.clone();
    drop(a);
    let a = again(dir, &url).await;
    let lost = |n: &Node| {
        let held = n.auth.links().held().unwrap();
        let mut l: Vec<_> = held
            .rows
            .lost
            .iter()
            .map(|l| (l.link.clone(), l.kind))
            .collect();
        l.sort();
        l
    };
    let want = vec![
        ("l1".to_owned(), LostKind::Ended),
        ("l2".to_owned(), LostKind::Linked),
    ];
    until(
        "both lost writes are under Conflicts everywhere",
        60,
        || [&a, &b, &c].iter().all(|n| lost(n) == want),
    )
    .await;
    // Nothing was applied by itself.
    for n in [&a, &b, &c] {
        assert!(n.accepts(&token) && !n.accepts(&late));
    }

    for (link, kind) in want {
        let op = LinkOp::Reapply {
            device: DEVICE.into(),
            seen: c.seen(&link, kind),
            link,
            kind,
        };
        c.write(op, admin()).await.unwrap();
    }
    until("applied everywhere", 30, || {
        [&a, &b, &c]
            .iter()
            .all(|n| !n.accepts(&token) && n.accepts(&late) && lost(n).is_empty())
    })
    .await;
}

// REQ: CLU-901 (AC 2, ADR-1220 point 4) - a link revoked while a member is cut off: the member stops taking
// the token when it restarts without a primary, and does not start its 15 minutes again. Its rows
// still hold the link, so the refusal is not for want of the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_a_restart_does_not_renew_a_revoked_link() {
    let [a, b, c] = three().await;
    let token = a.link("l1");
    until("the member takes the token", 30, || c.accepts(&token)).await;
    let dir = Arc::clone(&c.dir);
    c.down();
    drop(c);
    b.write(revoke("l1"), admin()).await.unwrap();
    a.down();
    b.down();
    let (l, url) = listener().await;
    let c = run(dir, l, &url);
    // As long as the node runs without a primary, from its first moment.
    for _ in 0..40 {
        assert!(c.auth.links().held().unwrap().rows.links["l1"].live());
        assert_eq!(c.says(&token), (503, "identities_stale".into()));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// REQ: CLU-901 (ADR-1220 point 8) - a primary restored from a backup older than a revoke: the link works
// again, and the revoke that the members remember waits under Conflicts until it is re-applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clu_901_a_restored_primary_learns_of_the_revoke() {
    let [a, b, c] = three().await;
    let token = a.link("l1");
    until("the members take the token", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    let backup = a.auth.links().held().unwrap().text().to_owned();
    b.write(revoke("l1"), admin()).await.unwrap();
    until("the revoke reaches the members", 30, || {
        !b.accepts(&token) && !c.accepts(&token)
    })
    .await;

    let (dir, url) = (Arc::clone(&a.dir), a.url.clone());
    drop(a);
    let st = State::open(&dir.path().join("state.db")).unwrap();
    st.meta_set("device_links.rows", Some(&backup)).unwrap();
    drop(st);
    let a = again(dir, &url).await;
    // A write before it has heard any member takes the stamp that the revoke had.
    let early = a.link("l2");
    let waits = |n: &Node| {
        let held = n.auth.links().held().unwrap();
        held.rows.lost.len() == 1 && held.rows.lost[0].kind == LostKind::Ended
    };
    until("the revoke waits under Conflicts on every node", 60, || {
        [&a, &b, &c]
            .iter()
            .all(|n| waits(n) && n.accepts(&token) && n.accepts(&early))
    })
    .await;
    let op = LinkOp::Reapply {
        device: DEVICE.into(),
        link: "l1".into(),
        kind: LostKind::Ended,
        seen: c.seen("l1", LostKind::Ended),
    };
    c.write(op, admin()).await.unwrap();
    until("the link is over again", 30, || {
        [&a, &b, &c].iter().all(|n| !n.accepts(&token))
    })
    .await;
}

// REQ: API-907 (T42.3 AC 4) - a token sent in clear to a member: the member refuses it at once, and the
// link ends on every node, with the reason in the audit log and never the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_907_an_exposed_token_ends_its_link_everywhere() {
    let [a, b, c] = three().await;
    let token = a.link("l1");
    until("the members take the token", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    b.auth.links().expose(b.auth.state(), &token);
    assert!(!b.accepts(&token));
    until("the link is over everywhere", 30, || {
        [&a, &c].iter().all(|n| !n.accepts(&token))
            && b.auth.links().still_exposed(b.auth.state()).is_empty()
    })
    .await;
    let ended = a.auth.links().held().unwrap().rows.links["l1"].ended;
    assert_eq!(
        ended.unwrap().reason,
        wrendns_api::device_link::rows::EndReason::Exposed
    );
    let log = audit(&a);
    assert!(
        log.contains("device.link.revoke") && log.contains("exposed"),
        "{log}"
    );
    assert!(!log.contains(&token[20..]));
}

// REQ: API-907 (ADR-1221 point 3) - a node that restarts before it reached a primary still refuses the token
// that it got in clear, and ends the link when a primary is there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_907_a_restart_forgets_no_exposed_token() {
    let [a, b, c] = three().await;
    let token = a.link("l1");
    until("the members take the token", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    let (dir, url) = (Arc::clone(&a.dir), a.url.clone());
    drop(a);
    b.auth.links().expose(b.auth.state(), &token);
    let (dir_b, url_b) = (Arc::clone(&b.dir), b.url.clone());
    drop(b);
    let b = again(dir_b, &url_b).await;
    assert_eq!(b.auth.links().still_exposed(b.auth.state()).len(), 1);
    let a = again(dir, &url).await;
    until("the link is over everywhere", 60, || {
        assert!(!b.accepts(&token), "taken again after the restart");
        [&a, &c].iter().all(|n| !n.accepts(&token))
    })
    .await;
    until("the mark is gone with the link", 30, || {
        b.auth.links().still_exposed(b.auth.state()).is_empty()
    })
    .await;
    assert_eq!(
        b.auth.state().meta_get("device_links.exposed").unwrap(),
        None
    );
}

// REQ: API-907 (T42.3 AC 7) - a device's new name can't hold a character that turns the text around; one
// that has such a name already keeps it, and can be changed in every other field.
#[tokio::test]
async fn api_907_a_new_device_name_reads_as_it_is_typed() {
    let bad = "Office\u{202e}retnirp";
    let toml = format!("[[client]]\nname = \"{bad}\"\nmatch = [\"192.0.2.70\"]\n");
    let loaded = wrendns_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap();
    assert!(
        loaded
            .warnings
            .iter()
            .any(|w| w.contains("client[0].name") && w.contains("direction")),
        "{:?}",
        loaded.warnings
    );

    let h = crate::credential_tests::harness("");
    let api = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    let write = |path: &str, name: &str| {
        wrendns_api::Backend::write_client(
            &api,
            wrendns_api::ClientWrite {
                name: path.into(),
                input: Some(
                    serde_json::from_value(serde_json::json!({
                        "name": name, "match": ["192.0.2.71"]
                    }))
                    .unwrap(),
                ),
                dry_run: false,
                expect: None,
                by: "root".into(),
                simulate: None,
                origin: None,
                id: None,
                role: Some(Role::Admin),
                role_name: None,
            },
        )
    };
    let p = write(bad, bad).await.unwrap_err();
    assert_eq!((p.status, p.field_of()), (400, Some("name")));
    write("printer", "printer").await.unwrap();
    let p = write("printer", bad).await.unwrap_err();
    assert_eq!((p.status, p.field_of()), (400, Some("name")));
}

// REQ: CLU-901, API-007 (T42.2) - the rows are in a backup, and in force on the node it is restored to.
#[test]
fn clu_901_the_rows_are_kept_in_backups() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let conf = tmp.path().join("wrendns.toml");
    let toml = format!("[node]\ndata_dir = \"{}\"\n", data.display());
    std::fs::write(&conf, toml).unwrap();
    let cfg = wrendns_config::Loader::new()
        .file(&conf)
        .load()
        .unwrap()
        .config;
    let st = State::open(&data.join("state.db")).unwrap();
    let links = LinkStore::load(&st);
    let answers = wrendns_api::device_link::rows::DeviceAnswers {
        shared_use: true,
        child_use: false,
    };
    links
        .change(&st, 0, |r| {
            r.devices.insert(DEVICE.into(), answers);
            Ok(())
        })
        .unwrap();
    let out = tmp.path().join("b.ttbk");
    crate::backup::create(&[conf], &cfg, false, &out).unwrap();
    let new = tmp.path().join("new");
    crate::backup::restore(&out, Some(&new), Some(&tmp.path().join("etc")), false).unwrap();
    let st = State::open(&new.join("state.db")).unwrap();
    let held = LinkStore::load(&st).held().unwrap();
    assert_eq!(held.rows.devices.get(DEVICE), Some(&answers));
    assert_eq!(held.version, links.held().unwrap().version);
}

// REQ: CLU-901 - a call that fails waits before the next one, up to 8 seconds, which leaves room for three
// tries inside the 30-second bound; one that works ends the wait.
#[test]
fn clu_901_failed_calls_wait_before_the_next() {
    let mut p = Pause::default();
    assert!(p.over());
    let mut waits = Vec::new();
    for _ in 0..5 {
        p.after(false);
        assert!(!p.over());
        let left = p.until.unwrap().duration_since(Instant::now());
        waits.push(left.as_millis().div_ceil(1000));
    }
    assert_eq!(waits, [2, 4, 8, 8, 8]);
    p.after(true);
    assert!(p.over());
}

// REQ: API-908 (T42.5 AC 6, 16; ADR-1223) - in a cluster: an address that one member saw the client ID from counts on
// the others, a query on any member is use, and a member that cannot be asked makes a "no" unknown. The
// addresses of a member that is down stay in the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_908_doh_sightings_are_cluster_shared() {
    let [a, b, c] = three().await;
    let configure = |n: &Node, i: u8| {
        let mut cfg = (**n.src.config.load()).clone();
        let text = |s: &str| wrendns_config::SafeString::new(s).unwrap();
        cfg.api.public_url = Some(text(&format!("https://n{i}.example")));
        cfg.client = vec![wrendns_config::ClientConfig {
            name: text("phone"),
            match_keys: vec![text("id:phone")],
            groups: Vec::new(),
            kind: None,
            location: None,
            id: Some(text(DEVICE)),
            owner: None,
            fixed: Vec::new(),
        }];
        n.src.link_seen.reconfigure(&cfg);
        n.src.config.store(Arc::new(cfg));
    };
    for (n, i) in [(&a, 1), (&b, 2), (&c, 3)] {
        configure(n, i);
    }
    let token = a.link("l1");
    until("the members know the link", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    let from: IpAddr = [192, 0, 2, 7].into();
    let f = facts(&b.src, DEVICE, from).await;
    assert_eq!((f.matched, f.recent), (false, Ok(false)));

    let now = wrendns_verdict::unix_now();
    c.src
        .link_seen
        .note(now * 1_000_000, 1, Some(from), (true, true), |_| None);
    let f = facts(&a.src, DEVICE, from).await;
    assert_eq!((f.matched, f.by.as_deref()), (true, Some("client_id")));
    assert_eq!(f.recent, Ok(true), "seen by another member");
    // Two members have no stream between them: the primary passes the question on.
    assert_eq!(b.cluster.reachable_peers(), [a.id()]);
    let f = facts(&b.src, DEVICE, from).await;
    // It said "no" in this step already, so it goes on saying so (AC 5).
    assert_eq!((f.matched, f.recent), (true, Ok(false)));
    assert!(!facts(&a.src, DEVICE, [192, 0, 2, 8].into()).await.matched);

    // The primary writes the addresses down, and every member has them.
    let mut st = Progress::default();
    keep_members(&a.src, &a.auth, &mut st).await;
    a.cluster.set_links_head(head(a.auth.links()));
    let known = |n: &Node| n.auth.links().held().unwrap().rows.members.len();
    until("the addresses are everywhere", 30, || known(&b) == 3).await;
    c.down();
    until("the node is gone", 60, || {
        a.cluster.reachable_peers().len() == 1
    })
    .await;
    st.members = None;
    keep_members(&a.src, &a.auth, &mut st).await;
    let mut api = addresses(&a.src).await.api;
    api.sort_unstable();
    let want = [1, 2, 3].map(|i| format!("https://n{i}.example"));
    assert_eq!((api, known(&a)), (want.to_vec(), 3));
    let f = facts(&a.src, DEVICE, from).await;
    assert_eq!(f.recent, Err("incomplete"), "it saw the only query");
    let f = facts(&b.src, DEVICE, from).await;
    assert_eq!(f.recent, Err("incomplete"), "through the primary too");
}

// REQ: API-908 (T42.6 AC 4; ADR-1123 point 10) - in a cluster: every member gives the same names, with the counts of all
// of them, and the same order of a hidden read, whose hour keys came with the link rows. A member that is
// down is named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_908_hidden_order_is_cluster_wide() {
    use wrendns_telemetry::event::ATTEMPTS_BY_ID;
    let [a, b, c] = three().await;
    let hour = wrendns_verdict::unix_now() / 3600 * 3600 - 3600;
    let names: Vec<String> = (0..12).map(|i| format!("n{i:02}.example")).collect();
    for (at, n) in [&a, &b, &c].into_iter().enumerate() {
        let mut cfg = (**n.src.config.load()).clone();
        let text = |s: &str| wrendns_config::SafeString::new(s).unwrap();
        cfg.client = vec![wrendns_config::ClientConfig {
            name: text("phone"),
            match_keys: vec![text("id:phone")],
            groups: Vec::new(),
            kind: None,
            location: None,
            id: Some(text(DEVICE)),
            owner: None,
            fixed: Vec::new(),
        }];
        n.src.link_seen.reconfigure(&cfg);
        n.src.config.store(Arc::new(cfg));
        // Each member logged every name once, in another order and at other times of the hour.
        let mut rows: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let second = (i * 7 + at * 100) as u64;
                (hour + second, 1, 7, ATTEMPTS_BY_ID, name.as_str())
            })
            .collect();
        rows.rotate_left(at * 3);
        crate::device_blocks::tests::log(&n.src, &n.dir.path().join("qlog"), &rows);
    }
    let token = a.link("l1");
    until("the members know the link", 30, || {
        b.accepts(&token) && c.accepts(&token)
    })
    .await;
    let window = (hour * 1_000_000, (hour + 3600) * 1_000_000);
    let read = async |n: &Node, hours: bool| {
        crate::device_blocks::blocked(&n.src, DEVICE.into(), window, hours).await
    };
    let mut orders = Vec::new();
    for n in [&a, &b, &c] {
        let f = read(n, true).await;
        assert!(f.missing.is_empty() && f.not.is_none(), "{f:?}");
        assert_eq!(f.rows.len(), 12);
        assert!(
            f.rows.iter().all(|r| r.count == 3 && r.at_us == window.0),
            "{:?} {window:?}",
            f.rows
        );
        let held = n.auth.links().held().unwrap();
        orders.push(wrendns_api::device_link::blocked::hidden_names(f.rows, &held.rows).unwrap());
    }
    assert_eq!(orders[0], orders[1]);
    assert_eq!(orders[0], orders[2]);
    let shown = read(&b, false).await.rows;
    let last = shown.iter().find(|r| r.name == wire_name("n00.example"));
    assert_eq!(
        last.unwrap().at_us,
        (hour + 200) * 1_000_000,
        "the latest of the three"
    );

    c.down();
    until("the node is gone", 60, || {
        a.cluster.reachable_peers().len() == 1
    })
    .await;
    let f = read(&a, true).await;
    assert_eq!(f.missing, ["pi-c"]);
    assert!(f.rows.iter().all(|r| r.count == 2));
    let f = read(&b, true).await;
    assert_eq!(
        f.missing.len(),
        1,
        "it never met that one, and names it all the same"
    );
    let other = serde_json::json!({ "kind": "federated", "body": "{}", "nodes": [b.id()] });
    let e = answer_pass_on(&a.cluster, other.to_string().as_bytes()).await;
    assert!(e.is_err(), "nothing but these reads is passed on");
}

fn wire_name(name: &str) -> Vec<u8> {
    let n = wrendns_proto::NameBuf::from_presentation(name).unwrap();
    n.as_wire().to_vec()
}
