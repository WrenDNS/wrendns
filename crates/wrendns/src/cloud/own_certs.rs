// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-929 (T36.7; ADR-1183 point 8) — the home's own record of the certificates that its nodes
//! asked WrenDNS Cloud for: which node, which key, and until when. It needs no account anywhere, and it
//! is what a certificate that somebody else finds is compared with.
//!
//! Each node writes a key down before it asks with it, in one file beside the certificate. Every member
//! gathers the records of the others, so that a promoted primary has them too, and they stay after a node
//! was removed. Hashes and dates only; no key is in here.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::warn;
use wrendns_api::cloud_api::CloudCertificate;
use wrendns_cluster::net::Cluster;

use super::hosted_cert::HostedFiles;
use super::runtime::hex_bytes;
use crate::http::Sources;
use crate::pipeline::unix_now;

pub(super) const FILE: &str = "own-certs.json";
const DAY: u64 = 86_400;
/// How long a certificate is kept after its end.
const AFTER_END: u64 = 7 * DAY;
/// How long a key without a certificate is kept after it was last heard of.
const UNUSED: u64 = 100 * DAY;
/// A key that is in use is written again only when it was last heard of longer ago than this.
const REFRESH: u64 = DAY;
/// The most records of one node; past that the one that was heard of longest ago goes.
const MAX_OF_A_NODE: usize = 64;
/// The most other nodes. Those in the cluster come before those that were removed, and this node's own
/// records are never in that contest: they are what a certificate is compared with first.
const MAX_NODES: usize = 64;
const EVERY: Duration = Duration::from_secs(600);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    /// This node's own records have no node ID here, so that they stay its own when it joins anew. In
    /// the others `removed` is as it was at the last gathering, for [`prune`].
    certificates: Vec<CloudCertificate>,
    /// When this node began to write down, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<u64>,
}

pub(crate) fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(super::identity::layout::DIR).join(FILE)
}

/// The SHA-256 of a public key (`SubjectPublicKeyInfo`, DER) or of a certificate.
pub(crate) fn sha256(der: &[u8]) -> String {
    hex_bytes(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}

fn read(path: &Path) -> io::Result<Stored> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Stored::default()),
        Err(e) => return Err(e),
    };
    match serde_json::from_slice::<Stored>(&text) {
        Ok(s) => Ok(s),
        // Put aside and not overwritten: it may be the only record of a key.
        Err(e) => {
            warn!("the record of this home's certificates can't be read and begins anew: {e}");
            std::fs::rename(path, path.with_extension("unreadable.json"))?;
            Ok(Stored::default())
        }
    }
}

/// Changes the file by `f`; `false` from it leaves the file as it is.
fn edit(
    path: &Path,
    now: u64,
    f: impl FnOnce(&mut Vec<CloudCertificate>) -> bool,
) -> io::Result<()> {
    // One file for the whole process: the request loop and the gathering both write it.
    static WRITING: Mutex<()> = Mutex::new(());
    let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    let Stored {
        certificates: mut all,
        since,
    } = read(path)?;
    let had = all.len();
    let changed = f(&mut all);
    prune(&mut all, now);
    if !changed && all.len() == had {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        super::identity::create_dir(dir)?;
    }
    // A file from before this was written down began with its first key.
    let first = all
        .iter()
        .filter(|c| c.node_id.is_empty())
        .map(|c| c.asked_at);
    let since = since.or_else(|| first.min()).or(Some(now));
    let text = serde_json::to_vec(&Stored {
        certificates: all,
        since,
    })?;
    super::identity::write_atomic(path, &text)
}

/// Whether a record says something still: a clock that was set back keeps more and never drops one.
fn live(c: &CloudCertificate, now: u64) -> bool {
    match c.not_after {
        Some(end) => end.saturating_add(AFTER_END) >= now,
        None => c.heard_at.saturating_add(UNUSED) >= now,
    }
}

fn prune(all: &mut Vec<CloudCertificate>, now: u64) {
    all.retain(|c| live(c, now));
    all.sort_by_key(|c| (c.removed, std::cmp::Reverse(c.heard_at)));
    let mut of: BTreeMap<String, usize> = BTreeMap::new();
    all.retain(|c| {
        let own = c.node_id.is_empty();
        let others = of.len() - usize::from(of.contains_key(""));
        if !own && !of.contains_key(&c.node_id) && others >= MAX_NODES {
            return false;
        }
        let n = of.entry(c.node_id.clone()).or_default();
        *n += 1;
        *n <= MAX_OF_A_NODE
    });
}

/// Puts `new` into `all`. A certificate that is known is not forgotten for a record that has none yet.
fn put(all: &mut Vec<CloudCertificate>, new: CloudCertificate) -> bool {
    let same = |c: &&mut CloudCertificate| {
        c.key_sha256 == new.key_sha256 && c.node_id == new.node_id && c.site == new.site
    };
    let Some(old) = all.iter_mut().find(same) else {
        all.push(new);
        return true;
    };
    let mut changed = false;
    if new.certificate_sha256.is_some() && old.certificate_sha256 != new.certificate_sha256 {
        old.certificate_sha256 = new.certificate_sha256;
        (old.not_before, old.not_after) = (new.not_before, new.not_after);
        changed = true;
    }
    if new.node.is_some() && old.node != new.node {
        old.node = new.node;
        changed = true;
    }
    if new.heard_at >= old.heard_at.saturating_add(REFRESH) {
        old.heard_at = new.heard_at;
        changed = true;
    }
    changed
}

/// Writes down that this node asks, or has asked, for a certificate for `site` with the key `spki`, and
/// the certificate that came for it. A failure is a warning: a renewal never waits for this.
pub(crate) fn note(file: &Path, site: &str, spki: &[u8], leaf: Option<&[u8]>, now: u64) {
    let dates = leaf.and_then(super::hosted_cert::dates);
    let unix = |at: i64| u64::try_from(at).unwrap_or(0);
    let new = CloudCertificate {
        site: site.to_owned(),
        key_sha256: sha256(spki),
        certificate_sha256: leaf.map(sha256),
        asked_at: now,
        heard_at: now,
        not_before: dates.map(|d| unix(d.not_before)),
        not_after: dates.map(|d| unix(d.not_after)),
        ..CloudCertificate::default()
    };
    if let Err(e) = edit(file, now, |all| put(all, new)) {
        warn!("a key of this node can't be written down in the record of its certificates: {e}");
    }
}

/// Which of the records that `from` told are taken: those of `from` itself, and from the primary also
/// those of nodes that are not in the cluster any more. A member never speaks for another one.
pub(crate) fn admissible(
    told: Vec<CloudCertificate>,
    from: &str,
    from_primary: bool,
    present: &HashSet<String>,
) -> Vec<CloudCertificate> {
    let hash = |s: &str| super::binding::hex_id(s, 64);
    told.into_iter()
        .filter(|c| c.node_id == from || (from_primary && !present.contains(&c.node_id)))
        .filter(|c| {
            super::binding::hex_id(&c.node_id, 16)
                && hash(&c.key_sha256)
                && c.certificate_sha256.as_deref().is_none_or(hash)
                && super::binding::host_name(&c.site)
                && c.node.as_deref().is_none_or(|n| n.len() <= 253)
        })
        .take(MAX_OF_A_NODE * MAX_NODES)
        .collect()
}

/// The nodes that are in the cluster now, this one included, and the members that it has a stream to: a
/// node that has just joined has no registry yet. Reads the registry from disk.
pub(crate) fn present(cluster: &Cluster) -> HashSet<String> {
    (cluster.identity.registry().iter())
        .map(|n| n.node_id.clone())
        .chain(cluster.reachable_peers())
        .filter(|id| !cluster.is_removed(id))
        .chain([cluster.identity.meta.node_id.clone()])
        .collect()
}

/// Whether the record can be read; [`list`] answers an empty one when it can't.
pub(crate) fn readable(data_dir: &Path) -> io::Result<()> {
    read(&path(data_dir)).map(|_| ())
}

/// When the record began: what the home asked for before then is not in it.
pub(crate) fn since(data_dir: &Path) -> Option<u64> {
    read(&path(data_dir)).ok()?.since
}

/// The record as this node has it, the newest first, with who is in the cluster still.
pub(crate) fn list(
    data_dir: &Path,
    me: &str,
    label: Option<&str>,
    present: &HashSet<String>,
    now: u64,
) -> Vec<CloudCertificate> {
    let mut all = read(&path(data_dir)).map_or_else(
        |e| {
            warn!("the record of this home's certificates can't be read: {e}");
            Vec::new()
        },
        |s| s.certificates,
    );
    prune(&mut all, now);
    for c in &mut all {
        if c.node_id.is_empty() {
            me.clone_into(&mut c.node_id);
            c.node = label.map(str::to_owned);
        }
        c.removed = !(c.node_id == me || present.contains(&c.node_id));
    }
    sorted(all)
}

fn sorted(mut all: Vec<CloudCertificate>) -> Vec<CloudCertificate> {
    all.sort_by(|a, b| {
        (b.not_after.unwrap_or(u64::MAX), &a.node_id, &a.key_sha256).cmp(&(
            a.not_after.unwrap_or(u64::MAX),
            &b.node_id,
            &b.key_sha256,
        ))
    });
    all
}

/// `mine` with what the members told just now.
pub(crate) fn merge(
    mine: Vec<CloudCertificate>,
    told: impl IntoIterator<Item = CloudCertificate>,
    present: &HashSet<String>,
) -> Vec<CloudCertificate> {
    let mut all = mine;
    for mut c in told {
        c.removed = !present.contains(&c.node_id);
        put(&mut all, c);
    }
    sorted(all)
}

/// Writes down what this node has on disk already, which an older version did not.
fn note_present(data_dir: &Path, now: u64) {
    let files = HostedFiles::new(data_dir, Arc::default());
    if let (Some(site), Some((spki, leaf))) = (files.site_in_use(), files.pair_in_use()) {
        note(&path(data_dir), &site, &spki, Some(&leaf), now);
    }
}

/// Asks every member that can be reached for its records, and keeps them. Returns the members whose newest
/// keys are not known now, by their names.
pub(crate) async fn gather(src: &Arc<Sources>, cluster: &Arc<Cluster>) -> Vec<String> {
    let primary = cluster.reachable_primary();
    let mut told = Vec::new();
    for peer in cluster.reachable_peers() {
        if let Some(rows) = crate::federated::own_certificates_of(cluster, &peer).await {
            told.push((primary.as_ref() == Some(&peer), peer, rows));
        }
    }
    let (src, cluster) = (Arc::clone(src), Arc::clone(cluster));
    let done = tokio::task::spawn_blocking(move || {
        let (now, dir) = (unix_now(), src.config.load().node.data_dir.clone());
        let dir = Path::new(dir.as_str());
        note_present(dir, now);
        let present = present(&cluster);
        let me = &cluster.identity.meta.node_id;
        let members = cluster.members();
        let away = (present.iter())
            .filter(|id| *id != me && !told.iter().any(|(_, peer, _)| peer == *id))
            // Resolver pods and witnesses ask for no certificate.
            .filter(|id| super::sync::is_full_member(&cluster, id))
            .map(|id| crate::federated::label_in(&members, id))
            .collect();
        let new: Vec<_> = told
            .into_iter()
            .flat_map(|(is_primary, peer, rows)| admissible(rows, &peer, is_primary, &present))
            .collect();
        let kept = edit(&path(dir), now, |all| {
            let mut changed = false;
            for mut c in new {
                // When it was heard of is this node's own time, not what the other clock says.
                c.heard_at = if present.contains(&c.node_id) {
                    now
                } else {
                    c.heard_at.min(now)
                };
                changed |= put(all, c);
            }
            for c in all.iter_mut().filter(|c| !c.node_id.is_empty()) {
                let removed = !present.contains(&c.node_id);
                changed |= std::mem::replace(&mut c.removed, removed) != removed;
            }
            changed
        });
        if let Err(e) = kept {
            warn!("the certificates of the other members can't be written down: {e}");
        }
        away
    });
    done.await.unwrap_or_default()
}

/// Gathers every 10 minutes until `stop`, on a node of a cluster.
pub(crate) async fn run(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first one after a minute: members have to find each other.
    tick.reset_after(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        if let Some(cluster) = &src.cluster {
            gather(&src, cluster).await;
        }
    }
}

#[cfg(test)]
#[path = "own_certs_tests.rs"]
mod tests;
