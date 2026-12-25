//! Cluster CA rotation (REQ: CLU-001, CLU-005; T5.4c, ADR-066).
//!
//! Three phases, driven by the primary as members report in (heartbeats carry what each node
//! trusts and who issued its certificate):
//! 1. **trust:** a new CA joins the bundle every node trusts (`ca.crt`), after the old one,
//!    which still signs. The bundle travels in the signed manifest; eligible nodes also get the
//!    new key (`ca-next.key`).
//! 2. **switch:** once every member trusts both, the new CA signs: it comes first in the
//!    bundle and its key becomes `ca.key`. Every node renews its certificate (same key) from
//!    the new CA.
//! 3. **finish:** once every member's certificate is from the new CA, the old one leaves the
//!    bundle and its key is deleted.
//!
//! Nothing is cut over until every member is ready, so links never break. A member that's
//! away holds the rotation until it's back (or is removed). Ephemeral members don't count:
//! they rejoin with the bootstrap secret.

use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use serde::{Deserialize, Serialize};

use crate::net::Cluster;
use crate::node::Identity;
use crate::pki;

const FILE: &str = "rotation.json";

/// The rotation in progress (`cluster/rotation.json` on the primary).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    /// `trust` or `switch`.
    pub phase: String,
    pub started_ms: u64,
    /// The new CA (hex fingerprint).
    pub new_fp: String,
    /// The CA being retired.
    pub old_fp: String,
    /// Members not ready for the next phase, as of the last step.
    #[serde(default)]
    pub pending: Vec<String>,
    /// REQ: CLU-001 (ADR-1143) - members running a build older than this one, which still take
    /// any CA bundle that verifies (they have no rule that trust moves forward only), so a
    /// replayed old step can undo the rotation on them. Shown by `--status`, and once as an event.
    #[serde(default)]
    pub old_nodes: Vec<String>,
}

fn path(id: &Identity) -> PathBuf {
    id.dir.join(FILE)
}

/// The rotation in progress, if any.
pub fn current(id: &Identity) -> Option<Rotation> {
    std::fs::read(path(id))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn save(id: &Identity, r: &Rotation) -> Result<(), String> {
    let b = serde_json::to_vec_pretty(r).map_err(|e| e.to_string())?;
    write(&path(id), &b, false)
}

/// REQ: CLU-001 (ADR-066, ADR-1143; upstream 3680da312) — the cluster directory's one way to write
/// a file: atomically, through a temporary file of its own (`ca.key` and `ca.crt` used to share
/// `ca.tmp`), and a secret is owner-only from its first byte, not after it is written.
fn write(p: &Path, data: &[u8], secret: bool) -> Result<(), String> {
    crate::node::write(p, data, secret).map_err(|e| e.to_string())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn fp(cert: &str) -> String {
    pki::fingerprint(cert).map_or_else(|_| String::new(), |f| pki::hex(&f))
}

/// REQ: CLU-001 (ADR-1143) - the OS lock on the cluster directory's rotation (`rotation.lock`),
/// held for a whole [`start`] and each [`step`]. The in-process key-file lock can't order two
/// processes: `wrendns cluster rotate-ca` runs apart from the server, and two runs of it at once
/// could leave `ca-next.key` holding another run's key. It is released when the file is closed,
/// or the process ends.
fn os_lock(dir: &Path, wait: bool) -> Result<Option<std::fs::File>, String> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("rotation.lock"))
        .map_err(|e| e.to_string())?;
    if wait {
        f.lock().map_err(|e| e.to_string())?;
        return Ok(Some(f));
    }
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e.to_string()),
    }
}

/// The numbers of a `major.minor.patch` version (anything after is ignored); `None` if it isn't one.
fn version_of(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split(['.', '-', '+']).map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

/// Whether a member's version predates the rule that trust moves forward only: it is older than
/// this build, or isn't a version at all.
fn predates_trust_order(version: &str) -> bool {
    match (version_of(version), version_of(env!("CARGO_PKG_VERSION"))) {
        (Some(m), Some(me)) => m < me,
        (None, _) => true,
        (Some(_), None) => false,
    }
}

/// Starts a rotation on the primary: a new CA, trusted after the current one. `label` names
/// it (a date), so the two CAs never share a subject.
pub fn start(id: &Identity, label: &str) -> Result<Rotation, String> {
    // REQ: CLU-001 (ADR-1143) - one start at a time, across processes and in this one, and not
    // while a key share or a step changes the key files.
    let _os = os_lock(&id.dir, true)?;
    let lock = crate::node::key_files_lock(&id.dir);
    let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let id = id.reload();
    if !id.is_primary() || !id.holds_ca() {
        return Err("run this on the primary".into());
    }
    if let Some(r) = current(&id) {
        return Err(format!(
            "a CA rotation is already in its `{}` phase",
            r.phase
        ));
    }
    let cas = pki::certs_of(&id.ca_pem);
    let [old] = cas.as_slice() else {
        return Err(
            "the trusted CAs aren't a single CA: finish the previous rotation first".into(),
        );
    };
    let new = pki::new_ca_labeled(&id.meta.cluster_name, label).map_err(|e| e.to_string())?;
    write(&id.dir.join("ca-next.key"), new.key_pem.as_bytes(), true)?;
    write(
        &id.dir.join("ca.crt"),
        format!("{old}{}", new.cert_pem).as_bytes(),
        false,
    )?;
    let r = Rotation {
        phase: "trust".into(),
        started_ms: now_ms(),
        new_fp: fp(&new.cert_pem),
        old_fp: fp(old),
        pending: Vec::new(),
        old_nodes: Vec::new(),
    };
    save(&id, &r)?;
    Ok(r)
}

/// The members that must be ready: every registry node but this one and ephemeral members.
fn required(id: &Identity) -> Vec<String> {
    id.registry()
        .into_iter()
        .filter(|n| n.node_id != id.meta.node_id && !n.ephemeral)
        .map(|n| n.node_id)
        .collect()
}

/// REQ: CLU-001 (ADR-1143) - a lock file the node can't open stops every step: say so (at most
/// once a minute; a step is tried every few seconds).
fn log_lock_error(e: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = now_ms();
    if now.saturating_sub(LAST.load(Ordering::Relaxed)) >= 60_000 {
        LAST.store(now, Ordering::Relaxed);
        tracing::warn!("CA rotation: can't take the rotation lock, so no step runs: {e}");
    }
}

/// REQ: CLU-001 (ADR-1143) - the key half of the switch, which can be repeated after a crash: it
/// looks at where the keys are, and does what is left. The CA being replaced is recorded in
/// `ca.retired` first. An `Err` is the message for the log.
fn switch_keys(id: &Identity, old: &str, new: &str) -> Result<(), String> {
    let held = |f: &str| {
        std::fs::read_to_string(id.dir.join(f))
            .ok()
            .and_then(|k| crate::sync::public_of(&k).ok())
    };
    let (old_pub, new_pub) = (
        crate::sync::ca_public_key(old).ok(),
        crate::sync::ca_public_key(new).ok(),
    );
    let signs_new = held("ca.key").is_some() && held("ca.key") == new_pub;
    if !signs_new && !id.dir.join("ca-next.key").exists() {
        return Err("CA rotation: the new CA's key is missing; not switching".into());
    }
    id.retire_ca(old)
        .map_err(|e| format!("CA rotation: can't record the retired CA: {e}"))?;
    if !signs_new {
        let (cur, saved) = (id.dir.join("ca.key"), id.dir.join("ca-old.key"));
        // The first rename may have happened already (ca.key is gone).
        let moved = if held("ca.key").is_some() && held("ca.key") == old_pub {
            std::fs::rename(&cur, &saved)
        } else {
            Ok(())
        };
        moved
            .and_then(|()| std::fs::rename(id.dir.join("ca-next.key"), &cur))
            .map_err(|e| format!("CA rotation: can't switch keys: {e}"))?;
    }
    Ok(())
}

/// The two CAs' keys while this node holds both, whatever the phase and also after a switch that
/// was caught half done: (the old CA's, the new CA's), found by the certificates they belong to.
fn both_keys(id: &Identity, r: &Rotation) -> Option<(String, String)> {
    let key_of = |want: &str| {
        let cert = pki::certs_of(&id.ca_pem)
            .into_iter()
            .find(|c| fp(c) == want)?;
        let public = crate::sync::ca_public_key(&cert).ok()?;
        ["ca.key", "ca-next.key", "ca-old.key"]
            .into_iter()
            .filter_map(|f| std::fs::read_to_string(id.dir.join(f)).ok())
            .find(|k| crate::sync::public_of(k).is_ok_and(|p| p == public))
    };
    Some((key_of(&r.old_fp)?, key_of(&r.new_fp)?))
}

/// Advances the rotation if every member is ready (on the primary; call every few seconds).
/// Returns what happened, for the log and the event list.
pub fn step(cluster: &Cluster) -> Option<String> {
    step_with(cluster, &|_, _| {})
}

/// REQ: CLD-921 (spec/14 §4.6, ADR-1175 point 3) — as [`step`]; `both` is called first with the old
/// and the new CA's key (PEM) while this node holds both, so before every change of a phase. It
/// runs under the key files' lock: it must be quick, must not wait for the network and must not
/// take that lock. What it does never holds the rotation back.
pub fn step_with(cluster: &Cluster, both: &dyn Fn(&str, &str)) -> Option<String> {
    // REQ: CLU-001, CLU-005 (ADR-1143; upstream 031a30eb5) — the key files change under their
    // lock, as on a replica (see `key_files_lock`): a key share must not see the switch half
    // done. The identity is read under it.
    let lock = crate::node::key_files_lock(&cluster.identity.dir);
    let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
    // A `rotate-ca` run in another process is starting a rotation: this step waits for the next
    // tick (the lock is held for moments).
    let _os = match os_lock(&cluster.identity.dir, false) {
        Ok(Some(f)) => f,
        Ok(None) => return None,
        Err(e) => {
            log_lock_error(&e);
            return None;
        }
    };
    let id = cluster.identity.reload();
    if !id.is_primary() {
        return None;
    }
    let mut r = current(&id)?;
    if let Some((old, new)) = both_keys(&id, &r) {
        both(&old, &new);
    }
    let members = cluster.members();
    let seen = |node: &str, ok: &dyn Fn(&crate::net::Member) -> bool| {
        members.iter().any(|m| m.node_id == node && ok(m))
    };
    match r.phase.as_str() {
        "trust" => {
            let want = pki::trust_fp(&id.ca_pem);
            r.pending = required(&id)
                .into_iter()
                .filter(|n| !seen(n, &|m| m.trust_fp == want))
                .collect();
            // REQ: CLU-001 (ADR-1143) - say once which members still take any bundle that verifies.
            let old_nodes: Vec<String> = required(&id)
                .into_iter()
                .filter(|n| {
                    members
                        .iter()
                        .any(|m| &m.node_id == n && predates_trust_order(&m.version))
                })
                .collect();
            if old_nodes != r.old_nodes {
                if !old_nodes.is_empty() {
                    let list = old_nodes.join(", ");
                    tracing::warn!(nodes = %list, "CA rotation: members on an older version take any CA bundle that verifies; upgrade them first");
                    cluster.event(
                        "rotation_warning",
                        &id.meta.node_id,
                        format!("members on an older version don't keep trust moving forward only: {list}"),
                    );
                }
                r.old_nodes = old_nodes;
            }
            if !r.pending.is_empty() {
                let _ = save(&id, &r);
                return None;
            }
            // Everyone trusts both: the new CA signs from now on.
            let cas = pki::certs_of(&id.ca_pem);
            let (Some(old), Some(new)) = (cas.first(), cas.get(1)) else {
                return Some("CA rotation: the bundle lost a CA; not switching".into());
            };
            if let Err(e) = switch_keys(&id, old, new) {
                return Some(e);
            }
            if let Err(e) = write(
                &id.dir.join("ca.crt"),
                format!("{new}{old}").as_bytes(),
                false,
            ) {
                return Some(format!("CA rotation: can't write the bundle: {e}"));
            }
            r.phase = "switch".into();
            r.pending.clear();
            let _ = save(&id, &r);
            cluster.bump_cert_generation();
            Some("CA rotation: every member trusts the new CA; it now signs, and nodes renew their certificates".into())
        }
        "switch" => {
            let me_stale = crate::renew::stale_issuer(&id.cert_pem, &id.ca_pem);
            r.pending = required(&id)
                .into_iter()
                .filter(|n| !seen(n, &|m| m.issuer_fp == r.new_fp))
                .collect();
            if me_stale {
                r.pending.push(id.meta.node_id.clone());
            }
            if !r.pending.is_empty() {
                let _ = save(&id, &r);
                return None;
            }
            // Everyone's certificate is from the new CA: retire the old one.
            let cas = pki::certs_of(&id.ca_pem);
            let new = cas.first()?;
            if let Err(e) = write(&id.dir.join("ca.crt"), new.as_bytes(), false) {
                return Some(format!("CA rotation: can't write the bundle: {e}"));
            }
            let _ = std::fs::remove_file(id.dir.join("ca-old.key"));
            let _ = std::fs::remove_file(path(&id));
            cluster.bump_cert_generation();
            Some(format!(
                "CA rotation finished: the old CA ({}) is retired",
                &r.old_fp[..r.old_fp.len().min(16)]
            ))
        }
        other => Some(format!("CA rotation: unknown phase `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary() -> (tempfile::TempDir, Identity) {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::init(
            dir.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "lab",
        )
        .unwrap();
        (dir, id)
    }

    /// The version of the rotation's manifest number `seq` in `id`'s cluster (epoch 1).
    fn at(id: &Identity, seq: u64) -> crate::node::TrustVersion {
        crate::node::TrustVersion {
            cluster_id: id.meta.cluster_id.clone(),
            epoch: 1,
            seq,
        }
    }

    /// Takes `bundle` as from manifest `seq`; whether trust changed.
    fn adopt(id: &Identity, bundle: &str, seq: u64) -> bool {
        id.adopt_trust(bundle, &at(id, seq), None).unwrap() == crate::node::TrustStep::Changed
    }

    // REQ: CLU-001 (T5.4c) — a rotation starts once, on the primary, with both CAs trusted and
    // the old one still signing.
    #[test]
    fn clu_001_rotation_starts_with_both_cas_trusted() {
        let (_d, id) = primary();
        let old = pki::certs_of(&id.ca_pem).remove(0);
        let r = start(&id, "test").unwrap();
        assert_eq!(r.phase, "trust");
        let now = id.reload();
        let cas = pki::certs_of(&now.ca_pem);
        assert_eq!(cas.len(), 2);
        assert_eq!(
            pki::fingerprint(&cas[0]).unwrap(),
            pki::fingerprint(&old).unwrap(),
            "the old CA still signs"
        );
        assert!(now.signs_now());
        assert!(now.next_ca_key_pem().is_some());
        assert!(start(&id, "again").is_err(), "one rotation at a time");
    }

    // A node adopts a bundle only if it keeps a CA it trusts; a key that arrives before its CA
    // is held, then used once a verified bundle trusts it.
    #[test]
    fn clu_001_trust_moves_step_by_step() {
        let (_d, id) = primary();
        let stranger = pki::new_ca("evil").unwrap();
        assert!(
            id.adopt_trust(&stranger.cert_pem, &at(&id, 1), None)
                .is_err(),
            "an unrelated CA can't replace trust"
        );
        let next = pki::new_ca_labeled("home", "next").unwrap();
        // The next key arrives first: held, not trusted.
        let (_d2, replica) = primary();
        // A replica-like node: its own single CA, and a pending key for a CA it doesn't trust yet.
        assert!(!replica.store_ca_key(&next.key_pem).unwrap());
        assert!(replica.dir.join("ca-pending.key").exists());
        let bundle = format!("{}{}", replica.ca_pem, next.cert_pem);
        assert!(adopt(&replica, &bundle, 1));
        assert!(
            replica.dir.join("ca-next.key").exists(),
            "held key promoted"
        );
        assert!(!replica.dir.join("ca-pending.key").exists());
        // The switch: the new CA first; its key becomes ca.key.
        let flipped = format!("{}{}", next.cert_pem, replica.ca_pem);
        assert!(adopt(&replica, &flipped, 2));
        assert!(replica.reload().signs_now());
        assert!(replica.dir.join("ca-old.key").exists());
        // The end: only the new CA; the old key goes.
        assert!(adopt(&replica, &next.cert_pem, 3));
        assert!(!replica.dir.join("ca-old.key").exists());
        assert_eq!(pki::certs_of(&replica.reload().ca_pem).len(), 1);
    }

    // REQ: CLU-001, CLU-005 (ADR-1143; upstream 031a30eb5) — the primary's rotation step takes
    // the key-file lock for its whole run, the one a key share and a trust change take: a share
    // arriving inside the switch waits for it.
    #[test]
    fn clu_001_the_rotation_step_waits_for_the_key_file_lock() {
        let (_d, id) = primary();
        start(&id, "test").unwrap();
        let cluster = Cluster::new(id.reload(), "0.1.0");
        let msg = crate::node::waits_for_key_files_lock(&id.dir, move || step(&cluster));
        assert!(msg.unwrap_or_default().contains("now signs"));
        assert!(id.reload().signs_now());
        assert!(!id.dir.join("ca-next.key").exists());
    }

    // REQ: CLU-001 (ADR-066, ADR-1143; upstream 3680da312) — each file a rotation writes has a
    // temporary file of its own: `ca.key` and `ca.crt` written at the same moment never trade
    // contents, and neither write fails because the other renamed its temporary file away.
    #[test]
    fn clu_001_rotation_writes_never_share_a_temporary_file() {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir().unwrap();
        let (key, crt) = (dir.path().join("ca.key"), dir.path().join("ca.crt"));
        let rounds = 500;
        let mut clashes = 0;
        for round in 0..rounds {
            let barrier = Arc::new(Barrier::new(2));
            let t = {
                let (key, barrier) = (key.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    write(&key, format!("key {round}").as_bytes(), true)
                })
            };
            barrier.wait();
            let wrote_crt = write(&crt, format!("crt {round}").as_bytes(), false);
            let wrote_key = t.join().unwrap();
            let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
            if wrote_key.is_err()
                || wrote_crt.is_err()
                || read(&key) != format!("key {round}")
                || read(&crt) != format!("crt {round}")
            {
                clashes += 1;
            }
        }
        assert_eq!(clashes, 0, "{clashes} of {rounds} rounds clashed");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.contains("tmp"))
            .collect();
        assert!(left.is_empty(), "temporary files left: {left:?}");
    }

    // REQ: CLU-001 (ADR-066, ADR-1143) — the CA keys a rotation writes are owner-only: the
    // rotation's `ca-next.key`, and the key the switch moves into place.
    #[cfg(unix)]
    #[test]
    fn clu_001_rotation_keys_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, id) = primary();
        start(&id, "test").unwrap();
        let mode = |f: &str| {
            std::fs::metadata(id.dir.join(f))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode("ca-next.key"), 0o600);
        let cluster = Cluster::new(id.reload(), "0.1.0");
        assert!(step(&cluster).is_some());
        assert_eq!(mode("ca.key"), 0o600);
        assert_eq!(mode("ca-old.key"), 0o600);
    }

    // REQ: CLU-001 (ADR-1143) - two `rotate-ca` runs at once start one rotation: the loser is told
    // so, and `ca-next.key` is the key of the CA the bundle added (it used to be possible to
    // leave one run's key beside the other's certificate).
    #[test]
    fn clu_001_two_starts_at_once_leave_one_consistent_rotation() {
        let (_d, id) = primary();
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let id = id.clone();
                std::thread::spawn(move || start(&id, &format!("run {i}")))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        let now = id.reload();
        let cas = pki::certs_of(&now.ca_pem);
        assert_eq!(cas.len(), 2);
        let next = std::fs::read_to_string(id.dir.join("ca-next.key")).unwrap();
        assert_eq!(
            crate::sync::public_of(&next).unwrap(),
            crate::sync::ca_public_key(&cas[1]).unwrap(),
            "ca-next.key isn't the key of the CA the bundle added"
        );
    }

    // REQ: CLU-001 (ADR-1143) - a step waits while another process holds the rotation lock (a
    // `rotate-ca` run starting a rotation): it does nothing this tick, and goes on the next.
    #[test]
    fn clu_001_a_step_waits_while_another_process_holds_the_rotation_lock() {
        let (_d, id) = primary();
        start(&id, "test").unwrap();
        let cluster = Cluster::new(id.reload(), "0.1.0");
        let held = os_lock(&id.dir, true).unwrap();
        assert!(step(&cluster).is_none());
        assert_eq!(current(&id).unwrap().phase, "trust");
        drop(held);
        assert!(step(&cluster).is_some_and(|m| m.contains("now signs")));
    }

    // REQ: CLU-001 (ADR-1143) - a member on a build older than this one (or with no version) is
    // named in the rotation's warning: it still takes any CA bundle that verifies.
    #[test]
    fn clu_001_members_on_older_builds_are_named() {
        assert!(predates_trust_order("0.9.0"));
        assert!(predates_trust_order(""));
        assert!(predates_trust_order("dev"));
        assert!(!predates_trust_order(env!("CARGO_PKG_VERSION")));
        assert!(!predates_trust_order("999.0.0"));
    }

    // REQ: CLU-001 (ADR-1143) - a renewal reads the bundle and the key, and issues, under the
    // key-file lock: it waits for a step in progress.
    #[test]
    fn clu_001_a_renewal_waits_for_the_key_file_lock() {
        let (_d, id) = primary();
        let cluster = Cluster::new(id.reload(), "0.1.0");
        let r = crate::node::waits_for_key_files_lock(&id.dir, move || {
            crate::renew::answer(&cluster, "node-x", b"csr")
        });
        assert!(r.is_err());
    }

    // REQ: CLU-001 (ADR-1143) - the primary's switch records the CA it replaces in `ca.retired`
    // (a primary demoted after it must not take the old CA back), and fails, changing nothing, if
    // it can't.
    #[test]
    fn clu_001_the_switch_records_the_retired_ca_and_fails_without_it() {
        let (_d, id) = primary();
        start(&id, "test").unwrap();
        let old_fp = pki::hex(&pki::fingerprint(&pki::certs_of(&id.ca_pem)[0]).unwrap());
        let cluster = Cluster::new(id.reload(), "0.1.0");
        std::fs::create_dir(id.dir.join("ca.retired")).unwrap();
        let said = step(&cluster).unwrap();
        assert!(said.contains("can't record the retired CA"), "{said}");
        assert_eq!(current(&id).unwrap().phase, "trust");
        assert_eq!(pki::certs_of(&id.reload().ca_pem).len(), 2);
        assert!(id.reload().signs_now() && id.dir.join("ca-next.key").exists());
        std::fs::remove_dir(id.dir.join("ca.retired")).unwrap();
        assert!(step(&cluster).unwrap().contains("now signs"));
        assert_eq!(id.retired_cas().unwrap(), vec![old_fp]);
    }

    // REQ: CLU-001 (ADR-1143) - a crash inside the switch (between its two renames, or after both
    // and before the bundle is written) is finished by the next step, not reported as a missing key
    // for good.
    #[test]
    fn clu_001_a_switch_cut_short_is_finished_by_the_next_step() {
        for cut in ["after_first_rename", "after_both_renames"] {
            let (_d, id) = primary();
            start(&id, "test").unwrap();
            let cluster = Cluster::new(id.reload(), "0.1.0");
            let dir = &id.dir;
            std::fs::rename(dir.join("ca.key"), dir.join("ca-old.key")).unwrap();
            if cut == "after_both_renames" {
                std::fs::rename(dir.join("ca-next.key"), dir.join("ca.key")).unwrap();
            }
            let said = step(&cluster).unwrap();
            assert!(said.contains("now signs"), "{cut}: {said}");
            let now = id.reload();
            assert!(now.signs_now(), "{cut}");
            assert!(dir.join("ca-old.key").exists() && !dir.join("ca-next.key").exists());
            assert_eq!(current(&id).unwrap().phase, "switch");
        }
    }
}
