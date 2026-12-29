// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-001, CLU-005 (T5.4c, ADR-066, ADR-1143) — trust follows the primary's manifests in
//! order: a node takes the CAs of a manifest only if it isn't older than the one it last took
//! them from, and isn't of an epoch older than the one the node knows. A replayed or late
//! manifest that still verifies can't move trust back to a retired CA, or drop the CA a rotation
//! is adding.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::watch;

use super::*;
use crate::pki;

/// A node taken through a CA rotation by the primary's manifests: its own CA (`old`, whose key
/// it holds, like an eligible replica) and the `new` one the rotation adds. The new key came
/// first (the primary's key share), so it is held as pending until a bundle trusts its CA.
struct Rotating {
    data: tempfile::TempDir,
    node: Arc<Cluster>,
    old: pki::Ca,
    new: pki::Ca,
}

/// The mark file beside `ca.crt` (ADR-1143), as a test writes it to stand for an older state.
const MARK: &str = "ca.version";

impl Rotating {
    fn new() -> Self {
        let data = tempfile::tempdir().unwrap();
        let id = Identity::init(
            data.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "lab",
        )
        .unwrap();
        let old = pki::Ca {
            cert_pem: id.ca_pem.clone(),
            key_pem: std::fs::read_to_string(id.dir.join("ca.key")).unwrap(),
        };
        let new = pki::new_ca_labeled("home", "next").unwrap();
        assert!(!id.store_ca_key(&new.key_pem).unwrap());
        Self {
            data,
            node: Cluster::new(id, "0.1.0"),
            old,
            new,
        }
    }

    fn dir(&self) -> &std::path::Path {
        &self.node.identity.dir
    }

    // The bundles of a rotation: before it, the trust phase, the switch, and after the retire.
    fn before(&self) -> String {
        self.old.cert_pem.clone()
    }
    fn trusting(&self) -> String {
        format!("{}{}", self.old.cert_pem, self.new.cert_pem)
    }
    fn switched(&self) -> String {
        format!("{}{}", self.new.cert_pem, self.old.cert_pem)
    }
    fn retired(&self) -> String {
        self.new.cert_pem.clone()
    }

    /// A manifest of this cluster, version `(epoch, seq)`, carrying `bundle`.
    fn manifest(&self, epoch: u64, seq: u64, bundle: &str) -> ClusterManifest {
        ClusterManifest {
            cluster_id: self.node.identity.meta.cluster_id.clone(),
            epoch,
            seq,
            created_ms: seq,
            primary: "p".into(),
            config: crate::sync::blob_ref("config.json", b"{}"),
            ca_bundle: bundle.to_owned(),
            ..ClusterManifest::default()
        }
    }

    /// `m` signed the way the primary signs it: by its bundle's first CA.
    fn signed(&self, m: &ClusterManifest) -> Arc<Signed> {
        let first = pki::certs_of(&m.ca_bundle).remove(0);
        let key =
            if pki::fingerprint(&first).unwrap() == pki::fingerprint(&self.new.cert_pem).unwrap() {
                &self.new.key_pem
            } else {
                &self.old.key_pem
            };
        Arc::new(Signed::sign(m, key).unwrap())
    }

    /// The trust step as the followers take it: `m`, signed the way the primary signs it.
    fn adopt(&self, m: &ClusterManifest) -> bool {
        adopt_manifest_trust(&self.node, &self.signed(m), m)
    }

    /// Takes the CAs of each manifest in turn, as the node's follower does.
    fn take(&self, steps: &[(u64, u64, String)]) {
        for (epoch, seq, bundle) in steps {
            self.adopt(&self.manifest(*epoch, *seq, bundle));
        }
    }

    /// The CAs the node trusts now (`ca.crt` on disk), in order: `old`, `new`, or `other`.
    fn trust(&self) -> Vec<&'static str> {
        let (old, new) = (
            pki::fingerprint(&self.old.cert_pem).unwrap(),
            pki::fingerprint(&self.new.cert_pem).unwrap(),
        );
        pki::certs_of(&self.node.identity.reload().ca_pem)
            .iter()
            .map(|c| match pki::fingerprint(c).unwrap() {
                f if f == old => "old",
                f if f == new => "new",
                _ => "other",
            })
            .collect()
    }

    fn has(&self, file: &str) -> bool {
        self.dir().join(file).exists()
    }

    /// Which CA's key a key file holds: `old`, `new`, `other`, or nothing.
    fn key(&self, file: &str) -> Option<&'static str> {
        let k = std::fs::read_to_string(self.dir().join(file)).ok()?;
        let k = crate::sync::public_of(&k).ok()?;
        Some(if k == crate::sync::public_of(&self.old.key_pem).unwrap() {
            "old"
        } else if k == crate::sync::public_of(&self.new.key_pem).unwrap() {
            "new"
        } else {
            "other"
        })
    }

    /// Registers `id` in this node's member registry (`members.json`).
    fn register(&self, id: &str, eligible: bool, witness: bool, ephemeral: bool) {
        let mut reg = self.node.identity.registry();
        reg.push(crate::node::NodeRecord {
            node_id: id.to_owned(),
            site: "lab".into(),
            eligible,
            advertise: vec![],
            joined: 0,
            witness,
            ephemeral,
            assertion_key: String::new(),
        });
        self.node.identity.save_registry(&reg).unwrap();
    }

    /// Writes the mark file as a node in another state would have left it.
    fn write_mark(&self, cluster_id: &str, epoch: u64, seq: u64) {
        std::fs::write(
            self.dir().join(MARK),
            format!(r#"{{"cluster_id":"{cluster_id}","epoch":{epoch},"seq":{seq}}}"#),
        )
        .unwrap();
    }

    /// Hands `signed` to the node's running follower and returns once the follower has dealt
    /// with it. The follower is held at the key-file lock (every manifest that verifies and isn't
    /// of an older epoch reaches it), told to stop while it waits there, and joined once let go:
    /// so it can't miss the frame or have it replaced by a later one, and nothing sleeps.
    #[allow(clippy::await_holding_lock)] // holding the lock across the wait is the point
    async fn deliver(
        &self,
        signed: Arc<Signed>,
        stop: &watch::Sender<bool>,
        follower: tokio::task::JoinHandle<()>,
    ) {
        let lock = crate::node::key_files_lock(self.dir());
        let held = lock.lock().unwrap();
        self.node.incoming.send_replace(Some(signed));
        // The map of locks and this test hold one handle each; a waiting follower holds a third.
        let mut waited = 0;
        while Arc::strong_count(&lock) < 3 {
            assert!(waited < 2_000, "the follower never reached the trust step");
            waited += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        stop.send(true).unwrap();
        drop(held);
        tokio::time::timeout(Duration::from_secs(10), follower)
            .await
            .expect("the follower didn't stop")
            .unwrap();
    }
}

// The rotation's four manifests, in order (epoch 1, versions 1 to 4).
fn whole_rotation(r: &Rotating) -> Vec<(u64, u64, String)> {
    vec![
        (1, 1, r.before()),
        (1, 2, r.trusting()),
        (1, 3, r.switched()),
        (1, 4, r.retired()),
    ]
}

// REQ: CLU-001, CLU-005 (ADR-1143) — after a rotation, none of its earlier manifests (each still
// verifies against a CA the node trusted at some point) moves trust back.
#[test]
fn clu_001_trust_is_not_taken_from_an_older_manifest() {
    let r = Rotating::new();
    let steps = whole_rotation(&r);
    r.take(&steps);
    assert_eq!(r.trust(), ["new"]);
    assert!(!r.has("ca-old.key"));
    for (epoch, seq, bundle) in steps[..3].iter().rev() {
        r.adopt(&r.manifest(*epoch, *seq, bundle));
        assert_eq!(
            r.trust(),
            ["new"],
            "the CAs of the older version {seq} were taken"
        );
    }
    assert_eq!(r.key("ca.key"), Some("new"));
    for f in ["ca-old.key", "ca-next.key", "ca-pending.key"] {
        assert!(!r.has(f), "{f} is back");
    }
}

// REQ: CLU-001, CLU-003 (ADR-1143) — a replica's follower, after the retire: the switch's manifest
// (`[new, old]`, signed by the new CA, so it verifies) replayed leaves the trust at `[new]`, and
// isn't applied either, though it is newer than the configuration this node applied (it took the
// CA steps 3 and 4 but couldn't apply them).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_001_follow_ignores_the_cas_of_an_older_manifest() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r));
    let store = BlobStore::open(r.data.path()).unwrap();
    store
        .put(&crate::sync::blob_ref("config.json", b"{}"), b"{}")
        .unwrap();
    let applied = Arc::new(AtomicU64::new(0));
    let (stop_tx, stop) = watch::channel(false);
    let a = Arc::clone(&applied);
    let follower = tokio::spawn(follow(
        Arc::clone(&r.node),
        store,
        (1, 2),
        move |_| {
            let a = Arc::clone(&a);
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        },
        stop,
    ));
    let replay = r.signed(&r.manifest(1, 3, &r.switched()));
    r.deliver(replay, &stop_tx, follower).await;
    assert_eq!(r.trust(), ["new"], "the retired CA is trusted again");
    assert!(!r.has("ca-old.key"));
    assert_eq!(
        applied.load(Ordering::SeqCst),
        0,
        "an older manifest was applied"
    );
}

// REQ: CLU-001 (ADR-1143) — a witness's follower, in the trust phase: the manifest from before the
// rotation (`[old]`, still signed by the CA that signs) replayed leaves the bundle as it is, and
// the next CA's key in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_001_follow_trust_ignores_the_cas_of_an_older_manifest() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r)[..2]);
    assert_eq!(r.trust(), ["old", "new"]);
    assert_eq!(r.key("ca-next.key"), Some("new"));
    let (stop_tx, stop) = watch::channel(false);
    let follower = tokio::spawn(follow_trust(Arc::clone(&r.node), stop));
    let replay = r.signed(&r.manifest(1, 1, &r.before()));
    r.deliver(replay, &stop_tx, follower).await;
    assert_eq!(r.trust(), ["old", "new"], "the new CA was dropped");
    assert_eq!(
        r.key("ca-next.key"),
        Some("new"),
        "the next CA's key was deleted"
    );
}

// REQ: CLU-001 (ADR-1143) — a manifest of the version trust was last taken from is taken again: it
// finishes a step a crash cut short (the key files moved, `ca.crt` not yet written), it moves on a
// mark a crash left behind (`ca.crt` written, the mark not), and a second manifest of that version
// (a primary that published it, crashed before it recorded it, and published it again) counts. An
// older one still doesn't.
#[test]
fn clu_001_the_same_version_again_is_taken_and_mends_a_crash() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r)[..2]);
    // The switch (version 3) crashed after the key moves, before `ca.crt`.
    std::fs::rename(r.dir().join("ca.key"), r.dir().join("ca-old.key")).unwrap();
    std::fs::rename(r.dir().join("ca-next.key"), r.dir().join("ca.key")).unwrap();
    assert_eq!(r.trust(), ["old", "new"]);
    // The primary sends its head again (to every new stream): the step is finished.
    r.take(&[(1, 3, r.switched())]);
    assert_eq!(r.trust(), ["new", "old"]);
    assert_eq!(r.key("ca.key"), Some("new"));
    assert_eq!(r.key("ca-old.key"), Some("old"));
    assert!(!r.has("ca-next.key") && !r.has("ca-pending.key"));
    // A crash between `ca.crt` and the mark: the mark still says version 2.
    r.write_mark(&r.node.identity.meta.cluster_id, 1, 2);
    r.take(&[(1, 3, r.switched())]);
    // So version 2 again is older than what trust was taken from.
    r.take(&[(1, 2, r.trusting())]);
    assert_eq!(
        r.trust(),
        ["new", "old"],
        "the trust phase came back (the mark stayed behind)"
    );
    // Another manifest of version 3, with the bundle after the retire, is taken.
    r.take(&[(1, 3, r.retired())]);
    assert_eq!(
        r.trust(),
        ["new"],
        "a manifest of the version trust was taken from was refused"
    );
    assert!(!r.has("ca-old.key"));
    r.take(&[(1, 2, r.trusting())]);
    assert_eq!(
        r.trust(),
        ["new"],
        "the CAs of an older manifest were taken"
    );
}

// REQ: CLU-001 (ADR-1143) — the mark belongs to the cluster it was written in. A mark another
// cluster left in this directory (far ahead of this cluster's versions) never blocks this
// cluster's trust; from the first step on, this cluster's own mark counts.
#[test]
fn clu_001_a_trust_mark_from_another_cluster_is_ignored() {
    let r = Rotating::new();
    assert_ne!(r.node.identity.meta.cluster_id, "0123456789abcdef");
    r.write_mark("0123456789abcdef", 9, 999);
    r.take(&whole_rotation(&r)[..2]);
    assert_eq!(
        r.trust(),
        ["old", "new"],
        "another cluster's mark blocked this cluster's trust"
    );
    assert_eq!(r.key("ca-next.key"), Some("new"));
    r.take(&[(1, 1, r.before())]);
    assert_eq!(r.trust(), ["old", "new"], "the new CA was dropped");
    assert_eq!(r.key("ca-next.key"), Some("new"));
}

// REQ: CLU-005, CLU-001 (ADR-051, ADR-1143) — epochs come first: the first manifests of a new
// epoch (a promotion after a failover) move trust though their seq is lower than the old epoch's,
// and then a late manifest of the old epoch (its primary published it before it heard of the new
// one) doesn't. A node that knows of a newer epoch (from a voter's Hello) takes no trust from an
// older one, mark or not.
#[test]
fn clu_005_a_new_epoch_moves_trust_though_its_seq_is_lower() {
    let r = Rotating::new();
    r.take(&[(1, 5, r.before()), (1, 20, r.trusting())]);
    r.take(&[(2, 3, r.switched())]);
    assert_eq!(
        r.trust(),
        ["new", "old"],
        "the new epoch's manifest was refused"
    );
    r.take(&[(1, 21, r.trusting())]);
    assert_eq!(
        r.trust(),
        ["new", "old"],
        "the old epoch's late manifest moved trust"
    );
    // No mark, and the node has heard of epoch 3.
    let _ = std::fs::remove_file(r.dir().join(MARK));
    r.node.set_role(Role::Replica, 3).unwrap();
    r.take(&[(2, 30, r.retired())]);
    assert_eq!(
        r.trust(),
        ["new", "old"],
        "a manifest of an older epoch than the node knows moved trust"
    );
    r.take(&[(3, 1, r.retired())]);
    assert_eq!(
        r.trust(),
        ["new"],
        "the current epoch's manifest was refused"
    );
}

// REQ: CLU-001 (ADR-1143) — a node upgraded from a build without marks: it has none, so its next
// manifest is taken (nothing to trust anew, here) and gives it one; from then on an older
// manifest is refused. Downgraded again for a while (the older build moves trust and never
// touches the mark) and upgraded: the mark it finds is behind its trust, so it blocks nothing
// newer, and moves on with the next manifest.
#[test]
fn clu_001_a_node_without_a_trust_mark_starts_one_with_its_next_manifest() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r));
    // What an older build leaves: the same files, no mark.
    let _ = std::fs::remove_file(r.dir().join(MARK));
    r.take(&[(1, 5, r.retired())]);
    r.take(&[(1, 3, r.switched())]);
    assert_eq!(r.trust(), ["new"], "the retired CA is trusted again");
    assert!(r.has(MARK), "no mark was written");
    // The older build again: a second rotation's trust step (version 7), the mark left at 5.
    let third = pki::new_ca_labeled("home", "third").unwrap();
    let second = format!("{}{}", r.new.cert_pem, third.cert_pem);
    std::fs::write(r.dir().join("ca.crt"), &second).unwrap();
    r.take(&[(1, 8, second.clone())]);
    assert_eq!(r.trust(), ["new", "other"]);
    r.take(&[(1, 6, r.retired())]);
    assert_eq!(
        r.trust(),
        ["new", "other"],
        "a manifest older than the head was taken"
    );
}

use crate::wire::{Body, Frame, Hello};

/// A Hello from `node_id` saying whether it is the primary, at `epoch`.
fn hello(r: &Rotating, node_id: &str, primary: bool, epoch: u64) -> Frame {
    Frame {
        body: Some(Body::Hello(Hello {
            protocol: crate::wire::PROTOCOL,
            cluster_id: r.node.identity.meta.cluster_id.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: "x".into(),
            eligible: true,
            advertise: vec![],
            epoch,
            applied_seq: 0,
            primary,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    }
}

// REQ: CLU-001, CLU-005 (ADR-1143) — a manifest frame is taken only from the node this one
// believes is the primary, as a key share is: the same signed manifest from another peer (a
// replay) goes no further than the frame handler.
#[test]
fn clu_001_a_manifest_from_a_peer_that_isnt_the_primary_goes_nowhere() {
    let r = Rotating::new();
    r.register("node-a", true, false, false);
    r.register("node-b", true, false, false);
    let signed = r.signed(&r.manifest(1, 1, &r.before()));
    let frame = || manifest_frame(&signed);
    let mut incoming = r.node.incoming();
    let mut replayer = Some("node-a".to_owned());
    let echo = EchoSlot::default();
    for (who, primary) in [("node-a", false), ("node-b", true)] {
        let mut peer = Some(who.to_owned());
        r.node
            .on_frame(&mut peer, hello(&r, who, primary, 1), "inbound", &echo)
            .unwrap();
    }
    r.node
        .on_frame(&mut replayer, frame(), "inbound", &echo)
        .unwrap();
    assert!(
        incoming.borrow_and_update().is_none(),
        "a manifest from a peer that isn't the primary was taken"
    );
    let mut primary = Some("node-b".to_owned());
    r.node
        .on_frame(&mut primary, frame(), "inbound", &echo)
        .unwrap();
    assert!(incoming.borrow_and_update().is_some());
}

// REQ: CLU-001, CLU-005 (ADR-1143) — a node with no trust mark (a fresh join, an upgrade) takes
// no CAs from a manifest older than the configuration it runs: after the rotation finished, the
// switch's `[new, old]` (signed by the new CA, so it verifies) can't re-trust the retired CA. Red
// without the floor: the same replay on a node that doesn't know what it runs moves trust back.
#[test]
fn clu_001_with_no_mark_the_applied_version_is_the_floor() {
    let replay = |floor: (u64, u64)| {
        let r = Rotating::new();
        r.take(&whole_rotation(&r));
        // A fresh join: no mark, and no memory of the CA that signed before.
        let _ = std::fs::remove_file(r.dir().join(MARK));
        let _ = std::fs::remove_file(r.dir().join("ca.retired"));
        *r.node.applied_floor.lock().unwrap() = floor;
        r.take(&[(1, 3, r.switched())]);
        r.trust()
    };
    assert_eq!(replay((1, 4)), ["new"], "the retired CA is trusted again");
    assert_eq!(
        replay((0, 0)),
        ["new", "old"],
        "(the replay does move trust when the node doesn't know what it runs)"
    );
}

// REQ: CLU-001 (ADR-1143) — after the switch, a manifest signed by the retiring CA's key moves
// no trust, whatever it says: only the CA that signs now (or the one a switch promotes) does.
// Nor does an epoch far ahead of any this node knows of, even signed by the signing CA: that
// would pin the trust mark above every real manifest. The real steps are taken after both.
#[test]
fn clu_001_a_forged_manifest_cant_pin_trust_or_the_mark() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r)[..3]);
    assert_eq!(r.trust(), ["new", "old"]);
    let mark = r.node.identity.trust_mark().unwrap();
    // Signed by the retiring CA (the old key), at a huge version.
    assert!(!r.adopt(&r.manifest(1, 9_999, &r.before())));
    // Signed by the new (signing) CA, at an epoch far above any known.
    assert!(!r.adopt(&r.manifest(u64::MAX, u64::MAX, &r.retired())));
    assert!(!r.adopt(&r.manifest(1_000, 1, &r.retired())));
    assert_eq!(r.trust(), ["new", "old"]);
    assert_eq!(
        r.node.identity.trust_mark().unwrap(),
        mark,
        "the mark moved"
    );
    // The real retire is taken.
    assert!(r.adopt(&r.manifest(1, 4, &r.retired())));
    assert_eq!(r.trust(), ["new"]);
}

// REQ: CLU-001, CLU-005 (ADR-1143) - the operator's recovery, end to end on a replica: a forged
// manifest at a huge version (signed by a CA key the node trusts, with no CA bundle, so it passes
// the trust checks) is applied and raises the version the follower holds; every real manifest is
// then "not newer". `reset_trust_mark` (the CLI's recovery, with the applied record lowered by the
// binary) makes the running follower forget it, and the primary's next manifest is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_001_resetting_the_trust_mark_recovers_a_replica_that_took_a_forged_version() {
    let r = Rotating::new();
    let store = BlobStore::open(r.data.path()).unwrap();
    store
        .put(&crate::sync::blob_ref("config.json", b"{}"), b"{}")
        .unwrap();
    let applied = Arc::new(AtomicU64::new(0));
    let (stop_tx, stop) = watch::channel(false);
    let a = Arc::clone(&applied);
    let follower = tokio::spawn(follow(
        Arc::clone(&r.node),
        store,
        (1, 2),
        move |_| {
            let a = Arc::clone(&a);
            async move {
                a.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        },
        stop,
    ));
    let send = |epoch: u64, seq: u64| {
        let m = r.manifest(epoch, seq, &r.before());
        r.node
            .incoming
            .send_replace(Some(Arc::new(Signed::sign(&m, &r.old.key_pem).unwrap())));
    };
    let applied_is = |n: u64| {
        let applied = Arc::clone(&applied);
        async move {
            for _ in 0..400 {
                if applied.load(Ordering::SeqCst) == n {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };
    // Current signing key pins `seq` within epoch 1 (ADR-1158 blocks empty-bundle epoch jumps).
    send(1, 900);
    assert!(applied_is(1).await, "the forged version wasn't applied");
    send(1, 5);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(applied.load(Ordering::SeqCst), 1, "a real manifest passed");
    r.node.identity.reset_trust_mark().unwrap();
    send(1, 6);
    assert!(
        applied_is(2).await,
        "the real manifest wasn't applied after the reset"
    );
    let _ = stop_tx.send(true);
    follower.await.unwrap();
}

// REQ: CLU-001, CLU-005 (ADR-1143) - a manifest that arrived before this node knew its sender as
// the primary (a promotion with no epoch change: the Hello said `false`) is held, and let in on
// the sender's next frame once its heartbeat says `primary`.
#[test]
fn clu_005_a_manifest_held_for_an_unknown_primary_is_let_in_after_its_heartbeat() {
    use crate::wire::Heartbeat;
    let r = Rotating::new();
    r.register("node-a", true, false, false);
    let echo = EchoSlot::default();
    let mut incoming = r.node.incoming();
    let mut peer = Some("node-a".to_owned());
    r.node
        .on_frame(&mut peer, hello(&r, "node-a", false, 1), "inbound", &echo)
        .unwrap();
    let signed = r.signed(&r.manifest(1, 1, &r.before()));
    r.node
        .on_frame(&mut peer, manifest_frame(&signed), "inbound", &echo)
        .unwrap();
    assert!(incoming.borrow_and_update().is_none());
    let beat = |primary: Option<bool>| Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            epoch: 1,
            primary,
            ..Heartbeat::default()
        })),
    };
    // The heartbeat that says it is the primary now, then the next frame lets the manifest in.
    r.node
        .on_frame(&mut peer, beat(Some(true)), "inbound", &echo)
        .unwrap();
    r.node
        .on_frame(&mut peer, beat(None), "inbound", &echo)
        .unwrap();
    assert!(
        incoming.borrow_and_update().is_some(),
        "the held manifest was never looked at again"
    );
}

// REQ: CLU-001, CLU-005 (ADR-1158, #335) — non-voters, witnesses, and resolver pods cannot
// impersonate the primary to deliver manifests/key shares, overwrite `dropped_manifest`, or
// inflate the `+4` epoch jump bound via self-asserted Hello/heartbeat epochs.
#[test]
fn clu_001_non_voter_and_pod_cannot_impersonate_primary_or_inflate_epoch_bound() {
    let r = Rotating::new();
    r.register("real-p", true, false, false);
    r.register("pod", false, false, true);
    r.register("witness", false, true, false);
    let echo = EchoSlot::default();
    let mut incoming = r.node.incoming();

    // Real eligible primary held as not-primary yet so its manifest sits in `dropped_manifest`.
    let mut real_peer = Some("real-p".to_owned());
    r.node
        .on_frame(
            &mut real_peer,
            hello(&r, "real-p", false, 1),
            "inbound",
            &echo,
        )
        .unwrap();
    let real_signed = r.signed(&r.manifest(1, 2, &r.before()));
    r.node
        .on_frame(
            &mut real_peer,
            manifest_frame(&real_signed),
            "inbound",
            &echo,
        )
        .unwrap();
    assert!(incoming.borrow_and_update().is_none());

    // Resolver pod and unregistered member claim primary at epoch 100: ignored completely.
    // Witness (a voter, so it may announce epochs) claims primary at epoch 1: still cannot
    // deliver manifests/key shares or overwrite `dropped_manifest`.
    for (attacker, claimed_epoch) in [("pod", 100), ("unregistered", 100), ("witness", 1)] {
        let mut peer = Some(attacker.to_owned());
        r.node
            .on_frame(
                &mut peer,
                hello(&r, attacker, true, claimed_epoch),
                "inbound",
                &echo,
            )
            .unwrap();
        let forged = r.signed(&r.manifest(claimed_epoch, 1, &r.before()));
        r.node
            .on_frame(&mut peer, manifest_frame(&forged), "inbound", &echo)
            .unwrap();
        assert!(
            incoming.borrow_and_update().is_none(),
            "{attacker} must not deliver manifests"
        );
        let ks = Frame {
            body: Some(Body::KeyShare(crate::wire::KeyShare {
                ca_key_pem: "not-a-key".into(),
                next_ca_key_pem: String::new(),
            })),
        };
        assert_eq!(r.node.on_frame(&mut peer, ks, "inbound", &echo), Ok(()));
    }

    // `elected_epoch()` ignores the self-asserted epoch 100 from pod/unregistered.
    assert_eq!(r.node.elected_epoch(), 1);
    let far_m = r.manifest(1 + EPOCH_JUMP_MARGIN + 1, 1, &r.before());
    assert!(!r.adopt(&far_m));
    assert!(r.node.may_be_primary("real-p"));
    assert!(!r.node.may_be_primary("pod"));
    assert!(!r.node.may_be_primary("witness"));
    assert!(!r.node.may_be_primary("unregistered"));

    // Attacker did not overwrite `dropped_manifest`: promoting real-p lets real-p's manifest in.
    let beat = |primary: Option<bool>| Frame {
        body: Some(Body::Heartbeat(crate::wire::Heartbeat {
            ts_ms: 1,
            epoch: 1,
            primary,
            ..crate::wire::Heartbeat::default()
        })),
    };
    r.node
        .on_frame(&mut real_peer, beat(Some(true)), "inbound", &echo)
        .unwrap();
    r.node
        .on_frame(&mut real_peer, beat(None), "inbound", &echo)
        .unwrap();
    let got = incoming
        .borrow_and_update()
        .clone()
        .expect("real manifest released");
    assert_eq!(got.json, real_signed.json);
}

// REQ: CLU-001, CLU-005 (ADR-1158, #335) — empty `ca_bundle` manifests must still pass
// `cluster_id`, epoch, signing-CA, and trust-mark order checks.
#[test]
fn clu_001_empty_ca_bundle_manifest_enforces_signing_ca_epoch_and_order() {
    let r = Rotating::new();
    r.take(&whole_rotation(&r)[..3]);
    assert_eq!(r.trust(), ["new", "old"]);
    let sign = |m: &ClusterManifest, key: &str| Arc::new(Signed::sign(m, key).unwrap());

    // During `[new, old]` switch window, retiring CA (`old.key`) with empty ca_bundle is refused.
    let old_empty = r.manifest(1, 10, "");
    assert!(!adopt_manifest_trust(
        &r.node,
        &sign(&old_empty, &r.old.key_pem),
        &old_empty
    ));
    // Wrong cluster_id with active CA (`new.key`) and empty ca_bundle is refused.
    let mut wrong_cluster = r.manifest(1, 11, "");
    wrong_cluster.cluster_id = "other-cluster".into();
    assert!(!adopt_manifest_trust(
        &r.node,
        &sign(&wrong_cluster, &r.new.key_pem),
        &wrong_cluster
    ));
    // Epoch jump beyond EPOCH_JUMP_MARGIN with active CA and empty ca_bundle is refused.
    let high_epoch = r.manifest(100, 1, "");
    assert!(!adopt_manifest_trust(
        &r.node,
        &sign(&high_epoch, &r.new.key_pem),
        &high_epoch
    ));
    // Older seq than trust mark (1, 3) with active CA and empty ca_bundle is refused.
    let older_seq = r.manifest(1, 2, "");
    assert!(!adopt_manifest_trust(
        &r.node,
        &sign(&older_seq, &r.new.key_pem),
        &older_seq
    ));
    // Active CA at valid epoch and newer seq passes.
    let valid_empty = r.manifest(1, 4, "");
    assert!(adopt_manifest_trust(
        &r.node,
        &sign(&valid_empty, &r.new.key_pem),
        &valid_empty
    ));
}

// REQ: CLU-001, CLU-005 (ADR-1158, #335) — if the retiring CA key pins `(epoch, seq)` to
// `(1, u64::MAX)` during the trust phase, a verified CA switch signed by the newly promoted CA
// returns `TrustStep::Switched`, overwrites `ca.version`, and resets `follow()` so lower-seq
// post-switch manifests apply immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clu_001_ca_switch_unpins_seq_pinned_by_retiring_ca_within_current_epoch() {
    let r = Rotating::new();
    let store = BlobStore::open(r.data.path()).unwrap();
    store
        .put(&crate::sync::blob_ref("config.json", b"{}"), b"{}")
        .unwrap();
    let applied = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let (stop_tx, stop) = watch::channel(false);
    let a = Arc::clone(&applied);
    let follower = tokio::spawn(follow(
        Arc::clone(&r.node),
        store,
        (1, 1),
        move |m| {
            let a = Arc::clone(&a);
            async move {
                a.lock().unwrap().push((m.epoch, m.seq));
                Ok(())
            }
        },
        stop,
    ));
    let wait_applied = |want: Vec<(u64, u64)>| {
        let applied = Arc::clone(&applied);
        async move {
            for _ in 0..400 {
                if *applied.lock().unwrap() == want {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };

    // Trust phase completes, then retiring CA pins epoch 1 to `u64::MAX`.
    let trust_m = r.manifest(1, 2, &r.trusting());
    r.node.incoming.send_replace(Some(r.signed(&trust_m)));
    assert!(wait_applied(vec![(1, 2)]).await);
    let pinned = r.manifest(1, u64::MAX, &r.trusting());
    r.node.incoming.send_replace(Some(r.signed(&pinned)));
    assert!(wait_applied(vec![(1, 2), (1, u64::MAX)]).await);
    assert_eq!(r.node.identity.trust_mark().map(|m| m.seq), Some(u64::MAX));

    // Verified switch manifest signed by `new.key` at `(1, 3)` unpins and applies.
    let switch_m = r.manifest(1, 3, &r.switched());
    let switch_s = r.signed(&switch_m);
    r.node.incoming.send_replace(Some(switch_s));
    assert!(
        wait_applied(vec![(1, 2), (1, u64::MAX), (1, 3)]).await,
        "got {:?}",
        *applied.lock().unwrap()
    );
    assert_eq!(r.trust(), ["new", "old"]);
    assert_eq!(
        r.node.identity.trust_mark().map(|m| (m.epoch, m.seq)),
        Some((1, 3))
    );
    let _ = stop_tx.send(true);
    follower.await.unwrap();

    // Also assert direct `adopt_manifest_trust_step` returns `TrustStep::Switched`.
    let r2 = Rotating::new();
    r2.take(&whole_rotation(&r2)[..2]);
    let pin2 = r2.manifest(1, u64::MAX, &r2.trusting());
    assert!(r2.adopt(&pin2));
    let sw2 = r2.manifest(1, 3, &r2.switched());
    assert_eq!(
        adopt_manifest_trust_step(&r2.node, &r2.signed(&sw2), &sw2),
        Some(TrustStep::Switched)
    );
    assert_eq!(
        r2.node.identity.trust_mark().map(|m| (m.epoch, m.seq)),
        Some((1, 3))
    );
}

// REQ: CLU-005 (ADR-1158, #335) — before the first manifest writes `members.json`, a freshly
// joined node accepts epochs and manifests only from `joined_via`, and switches to the registry
// once `members.json` exists.
#[test]
fn clu_005_fresh_join_accepts_joined_via_epoch_and_manifest_until_registry_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let mut id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "lab",
    )
    .unwrap();
    let _ = std::fs::remove_file(id.dir.join("members.json"));
    id.meta.role = Some(Role::Replica);
    id.meta.epoch = 1;
    id.meta.joined_via = Some("issuer-p".into());
    std::fs::write(
        id.dir.join("cluster.json"),
        serde_json::to_string_pretty(&id.meta).unwrap(),
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    assert!(!c.identity.has_registry());
    assert!(c.may_be_primary("issuer-p"));
    assert!(c.may_announce_epoch("issuer-p"));
    assert!(!c.may_be_primary("stranger"));
    assert!(!c.may_announce_epoch("stranger"));

    let echo = EchoSlot::default();
    let cid = c.identity.meta.cluster_id.clone();
    let hello_for = |node_id: &str, primary: bool, epoch: u64| Frame {
        body: Some(Body::Hello(Hello {
            protocol: crate::wire::PROTOCOL,
            cluster_id: cid.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: "lab".into(),
            eligible: true,
            advertise: vec![],
            epoch,
            applied_seq: 0,
            primary,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let mut stranger = Some("stranger".to_owned());
    c.on_frame(
        &mut stranger,
        hello_for("stranger", true, 5),
        "inbound",
        &echo,
    )
    .unwrap();
    assert_eq!(c.role(), (Role::Replica, 1));
    let mut issuer = Some("issuer-p".to_owned());
    c.on_frame(
        &mut issuer,
        hello_for("issuer-p", true, 2),
        "inbound",
        &echo,
    )
    .unwrap();
    assert_eq!(c.role(), (Role::Replica, 2));

    // Once `members.json` arrives listing only `other-p`, `issuer-p` loses bootstrap privilege.
    c.identity
        .save_registry(&[crate::node::NodeRecord {
            node_id: "other-p".into(),
            site: "lab".into(),
            eligible: true,
            advertise: vec![],
            joined: 0,
            witness: false,
            ephemeral: false,
            assertion_key: String::new(),
        }])
        .unwrap();
    assert!(!c.may_be_primary("issuer-p"));
    assert!(!c.may_announce_epoch("issuer-p"));
    assert!(c.may_be_primary("other-p"));
    assert!(c.may_announce_epoch("other-p"));
}

// REQ: CLU-901 (T42.2 AC 3, ADR-1123 point 5) - only the primary of the highest epoch seen keeps a
// member current: a deposed primary's heartbeat does not, and neither does a replica's or that of a
// node that may not be primary.
#[test]
fn clu_901_deposed_primary_keeps_no_member_current() {
    use crate::links::{Currency, LinksHead};
    use crate::wire::{Frame, Heartbeat, Hello, LinksHeadMsg};
    let r = Rotating::new();
    let c = &r.node;
    for (id, eligible) in [("old-p", true), ("new-p", true), ("pod", false)] {
        r.register(id, eligible, false, !eligible);
    }
    c.set_role(crate::node::Role::Replica, 1).unwrap();
    let head = LinksHead {
        epoch: 1,
        seq: 4,
        digest: [7; 16],
    };
    c.set_links_head(Some(head));
    let send = |id: &str, body| {
        let mut peer = Some(id.to_owned());
        let f = Frame { body: Some(body) };
        c.on_frame(&mut peer, f, "outbound", &EchoSlot::default())
            .unwrap();
    };
    let beat = |id: &str, primary: bool, epoch: u64| {
        send(
            id,
            Body::Heartbeat(Heartbeat {
                ts_ms: 1,
                epoch,
                primary: Some(primary),
                links_head: Some(LinksHeadMsg {
                    epoch: 1,
                    seq: 4,
                    digest: vec![7; 16],
                }),
                ..Heartbeat::default()
            }),
        );
    };
    for id in ["old-p", "new-p", "pod"] {
        send(
            id,
            Body::Hello(Hello {
                protocol: crate::wire::PROTOCOL,
                cluster_id: c.identity.meta.cluster_id.clone(),
                node_id: id.into(),
                ..Hello::default()
            }),
        );
    }
    beat("new-p", false, 1);
    assert_eq!(c.links_currency(), Currency::CutOff, "a replica's word");
    beat("pod", true, 1);
    assert_eq!(c.links_currency(), Currency::CutOff, "a pod's word");
    beat("old-p", true, 1);
    assert_eq!(c.links_currency(), Currency::Current);

    // A new primary in epoch 2, which this member hears once; then only the deposed one goes on.
    beat("new-p", true, 2);
    c.links.lock().unwrap().heard(
        crate::clock::now_ms(),
        Some(LinksHead { seq: 5, ..head }),
        Some(head),
    );
    assert_eq!(c.links_currency(), Currency::Stale);
    beat("old-p", true, 1);
    assert_eq!(
        c.links_currency(),
        Currency::Stale,
        "a primary of a lower epoch kept the member current"
    );
    beat("new-p", true, 2);
    assert_eq!(c.links_currency(), Currency::Current);
}

// REQ: CLU-901 (ADR-1220) - the primary is current while it may write; when its lease lapses it is a
// member that is cut off.
#[test]
fn clu_901_a_primary_without_its_lease_is_not_current() {
    use crate::links::Currency;
    let r = Rotating::new();
    assert!(r.node.is_primary());
    assert_eq!(r.node.links_currency(), Currency::Current);
    r.node.set_lease_ok(false);
    assert_eq!(r.node.links_currency(), Currency::Stale);
    // 15 minutes later. Not "it led 15 minutes ago": the clock counts from the machine's start, and a
    // CI runner may have started later than that.
    let later = crate::clock::now_ms() + crate::links::CUT_OFF_MS;
    assert_eq!(r.node.links.lock().unwrap().at(later), Currency::CutOff);
}
