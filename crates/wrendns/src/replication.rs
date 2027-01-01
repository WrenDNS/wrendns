//! Config replication wiring (REQ: CLU-003, CLU-004, CLU-006; ADR-047).
//!
//! - The **primary** publishes a signed manifest naming its shared configuration and its
//!   newest filter snapshot whenever either changes.
//! - A **replica** follows: it fetches missing blobs, checks the merged configuration, installs
//!   the snapshot, records what it applied in `<data_dir>/cluster/applied.json`, and reloads.
//!   Once a replica has synced, its configuration is its own node-local sections plus the
//!   primary's shared ones, it stops downloading lists (the primary compiles them), and it
//!   keeps serving the last applied version whatever happens to the primary.
//!
//! None of this is on the query path, and a failure here never stops DNS (rule 5).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{error, info, warn};
use wrendns_cluster::gate::Feature;
use wrendns_cluster::net::{BlobSource, Cluster};
use wrendns_cluster::node::{self, Role};
use wrendns_cluster::sync::{
    BlobRef, BlobStore, ClusterManifest, FilterRef, PinInfo, Signed, blob_ref, hash,
};
use wrendns_config::Config;
use wrendns_config::shared::{shared_part, with_shared};
use wrendns_filter::snapshot::{MANIFEST, Manifest};

use crate::http::Sources;
use crate::lists::Publisher;
use crate::rollout;

/// How often the primary looks for a changed configuration or snapshot.
const PUBLISH_EVERY: Duration = Duration::from_millis(500);
/// How long the publisher waits for a configuration write in flight, at most (CLU-013).
const WRITE_GATE_MAX: Duration = Duration::from_secs(30);
pub(crate) const APPLIED: &str = "applied.json";
const PUBLISHED: &str = "published.json";

fn data_dir(cfg: &Config) -> &Path {
    Path::new(cfg.node.data_dir.as_str())
}

/// This node's cluster identity, if it's in a cluster.
fn identity(cfg: &Config) -> Option<node::Identity> {
    node::Identity::load(data_dir(cfg)).ok().flatten()
}

/// The last manifest this node applied as a replica (kept after a promotion: a promoted node
/// builds on it).
pub(crate) fn last_applied(cfg: &Config) -> Option<ClusterManifest> {
    let dir = node::dir_of(data_dir(cfg));
    serde_json::from_slice(&std::fs::read(dir.join(APPLIED)).ok()?).ok()
}

/// REQ: CLU-015, CLD-903 - whether this node's own node-managed rows hold what it inherited: true on a node
/// that never was a replica, and on a promoted one from the moment its rows are seeded.
pub(crate) fn rows_taken_over(file: &Config) -> bool {
    (last_applied(file).and_then(|m| m.node_managed))
        .is_none_or(|b| crate::node_managed::seeded(&node::dir_of(data_dir(file)), &b.hash))
}

/// REQ: CLU-001 (ADR-1143) - the recovery of `wrendns cluster rotate-ca --reset-trust-mark` on a
/// replica: the version of the last applied manifest (`applied.json`) goes back to 0, so the next
/// manifest from the primary counts as newer and is applied (a forged high version had raised it).
/// The configuration itself stays as it is until then. Returns whether a record was lowered.
pub(crate) fn reset_applied_version(cfg: &Config) -> Result<bool, String> {
    let Some(mut m) = last_applied(cfg) else {
        return Ok(false);
    };
    if (m.epoch, m.seq) == (0, 0) {
        return Ok(false);
    }
    (m.epoch, m.seq) = (0, 0);
    let json = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
    write_atomic(&node::dir_of(data_dir(cfg)).join(APPLIED), &json).map_err(|e| e.to_string())?;
    Ok(true)
}

/// REQ: DSC-908 (ADR-1104 point 5) - whether this node is a cluster's primary by its identity
/// (a standalone node has none): the nodes whose locations wait for the members at start-up.
pub(crate) fn is_clustered_primary(cfg: &Config) -> bool {
    identity(cfg).is_some_and(|i| matches!(i.meta.role, Some(node::Role::Primary)))
}

/// REQ: DSC-908 (ADR-1104 point 5) - whether the version this node last published already carried
/// locations (a `[[location]]` entry or a client pin). Then every member knew the table when it
/// was let in, and a restart does not hold it again. A promoted primary that has published
/// nothing yet (no `published-config.json`) looks at the version it last applied as a replica
/// instead: the cluster already runs locations when that one carried them.
#[cfg(test)] // the server asks `published_features`; the tests of the locations ask this
pub(crate) fn published_uses_locations(cfg: &Config) -> bool {
    published_features(cfg).contains(&Feature::Locations)
}

/// REQ: DSC-908, CLD-904 (ADR-1104 point 5) - the held-back tables (locations, DNS providers) the
/// version this node last published already carried, so a restart of an established cluster holds
/// none of them (every member knew each table when it was let in). The same look at the last applied
/// version for a promoted primary that has published nothing yet.
pub(crate) fn published_features(cfg: &Config) -> Vec<Feature> {
    let path = node::dir_of(data_dir(cfg)).join("published-config.json");
    let v = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .or_else(|| {
            last_applied(cfg).and_then(|m| {
                let bytes = BlobStore::open(data_dir(cfg)).ok()?.read(&m.config).ok()?;
                serde_json::from_slice::<serde_json::Value>(&bytes).ok()
            })
        });
    let Some(v) = v else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if shared_uses_locations(&v) {
        out.push(Feature::Locations);
    }
    if shared_uses_dns_providers(&v) {
        out.push(Feature::DnsProviders);
    }
    if shared_uses_dns_delegation(&v) {
        out.push(Feature::DnsProviderDelegation);
    }
    if v.get("dynamic_dns")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        out.push(Feature::DynamicDns);
    }
    if v.get("public_name")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        out.push(Feature::PublicNames);
    }
    if v.get("certificate")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        out.push(Feature::Certificates);
    }
    if v.get("certificate")
        .and_then(|a| a.as_array())
        .is_some_and(|a| {
            a.iter().any(|e| {
                e.get("name").and_then(|n| n.as_str())
                    == Some(wrendns_config::certificate::COMPANIONS)
            })
        })
    {
        out.push(Feature::CompanionCertificates);
    }
    if shared_uses_cloud(&v) {
        out.push(Feature::Cloud);
    }
    if shared_uses_home_addresses(&v) {
        out.push(Feature::CloudHomeAddresses);
    }
    // REQ: CLD-922 — left out at its defaults, as `[cloud]` is.
    if v.pointer("/cloud/sync").is_some_and(|s| !s.is_null()) {
        out.push(Feature::CloudSync);
    }
    if shared_uses_companions(&v) {
        out.push(Feature::Companions);
    }
    if shared_uses_companion_links(&v) {
        out.push(Feature::CompanionLinks);
    }
    if shared_uses_companion_node_facts(&v) {
        out.push(Feature::CompanionNodeFacts);
    }
    if shared_uses_companion_edge_facts(&v) {
        out.push(Feature::CompanionEdgeFacts);
    }
    out
}

/// Whether a shared configuration (as JSON) has a non-empty `[[companion]]` list.
fn shared_uses_companions(v: &serde_json::Value) -> bool {
    v.get("companion")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
}

/// REQ: API-906 (issue #555, ADR-1236) — whether one of them is only a link.
fn shared_uses_companion_links(v: &serde_json::Value) -> bool {
    v.get("companion")
        .and_then(|a| a.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|c| c.get("link").and_then(serde_json::Value::as_bool) == Some(true))
        })
}

/// REQ: API-920 (ADR-1248) — whether one of them has `node_facts` set (it is left out when not).
fn shared_uses_companion_node_facts(v: &serde_json::Value) -> bool {
    v.get("companion")
        .and_then(|a| a.as_array())
        .is_some_and(|a| a.iter().any(|c| c.get("node_facts").is_some()))
}

/// REQ: API-921 (ADR-1254) — whether one of them has `edge_facts` set (it is left out when not).
fn shared_uses_companion_edge_facts(v: &serde_json::Value) -> bool {
    v.get("companion")
        .and_then(|a| a.as_array())
        .is_some_and(|a| a.iter().any(|c| c.get("edge_facts").is_some()))
}

/// Whether a shared configuration (as JSON) has a `[cloud]` section: it is left out at its defaults.
fn shared_uses_cloud(v: &serde_json::Value) -> bool {
    v.get("cloud").is_some_and(|c| !c.is_null())
}

/// REQ: CLD-927 — whether it names the home address of the DNS site.
fn shared_uses_home_addresses(v: &serde_json::Value) -> bool {
    v.pointer("/cloud/home_addresses")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
}

/// Whether a shared configuration (as JSON) has a `delegated` `[[dns_provider]]` entry.
pub(crate) fn shared_uses_dns_delegation(v: &serde_json::Value) -> bool {
    v.get("dns_provider")
        .and_then(|a| a.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|p| p.get("kind").and_then(|k| k.as_str()) == Some("delegated"))
        })
}

/// Whether a shared configuration (as JSON) has a `[[dns_provider]]` entry.
fn shared_uses_dns_providers(v: &serde_json::Value) -> bool {
    v.get("dns_provider")
        .and_then(|a| a.as_array())
        .is_some_and(|a| !a.is_empty())
}

/// Whether a shared configuration (as JSON) has a `[[location]]` or a pinned client.
fn shared_uses_locations(v: &serde_json::Value) -> bool {
    let located = |k: &str| v.get(k).and_then(|a| a.as_array());
    located("location").is_some_and(|a| !a.is_empty())
        || located("client").is_some_and(|a| {
            a.iter()
                .any(|c| c.get("location").is_some_and(|l| !l.is_null()))
        })
}

/// The manifest this node follows: a synced replica's, or an emergency primary's (ADR-048: it
/// keeps the last authoritative version). `None` for a standalone node or a regular primary.
pub(crate) fn applied(cfg: &Config) -> Option<ClusterManifest> {
    match identity(cfg)?.meta.role {
        Some(node::Role::Primary) => None,
        _ => last_applied(cfg),
    }
}

/// Whether this node takes its configuration and lists from the primary.
pub(crate) fn follows_primary(cfg: &Config) -> bool {
    applied(cfg).is_some()
}

/// The effective configuration for `file` (the config files + environment), by role:
/// - standalone: the files plus what the UI/API stored (ADR-040);
/// - replica or emergency primary that has synced: its node-local sections plus the cluster's
///   shared ones (ADR-047);
/// - primary: its own files plus UI/API entries, except a primary promoted from replica (not
///   the Git-managed source itself), which builds on the last cluster version it applied so the
///   cluster's configuration carries on (ADR-051).
pub(crate) fn effective(file: &Config) -> Config {
    // REQ: CLU-013 — a pinned primary serves the pinned version, whatever its own source says.
    if let Some(id) = identity(file)
        && matches!(id.meta.role, Some(node::Role::Primary))
        && let Some(pm) = rollout::pinned_manifest(&node::dir_of(data_dir(file)))
    {
        match merged(file, &pm) {
            Ok(mut c) => {
                // REQ: CLD-923 (T36.8a) - keys are no part of a pinned version: the ones of now
                // apply, so a pin to an older version brings no revoked key back.
                // A promoted primary has them in the version it inherited until it seeds its rows.
                if let Some(m) = last_applied(file) {
                    seed_node_managed(file, &m);
                }
                if let Some(keys) = crate::device_keys::keys_at(file) {
                    c.device_key = keys;
                }
                // REQ: API-917 (ADR-1237) - nor are the names that companions set themselves.
                if let Some(grants) = crate::name_grants::store::grants_at(file) {
                    c.name_grant = grants;
                }
                // REQ: API-016 (ADR-1235) - nor are the sign-in providers: who can sign in, and
                // with which role, is what it is now.
                crate::node_managed::providers_of_now(&mut c, &crate::managed::state_path(file));
                return c;
            }
            Err(e) => {
                error!("the pinned cluster version doesn't merge with this node's settings: {e}");
            }
        }
    }
    with_device_ids(file, crate::client_ids::mints())
}

/// REQ: DSC-919 (T42.1, ADR-1118 point 3) - [`unpinned`], after every configured device was given
/// its registry ID: on the node that takes the writes (a standalone node or the primary), a device
/// with none gets one, stored, and the configuration is built again with it. A replica, an
/// emergency primary and a resolver pod mint nothing: they take the IDs the primary publishes.
/// REQ: DSC-919 (review of T42.1) - nor does a process that does not hold the data directory
/// (`mints` false: a command-line load), which applies the stored IDs and writes nothing.
pub(crate) fn with_device_ids(file: &Config, mints: bool) -> Config {
    let (cfg, whole) = unpinned_whole(file);
    if !(mints && takes_writes(file)) {
        if mints {
            // What this node noted when it took the writes is not to be acted on later.
            crate::device_links::note_gone_at(&cfg, false);
        }
        return cfg;
    }
    // REQ: DSC-919 (ADR-1190) - a build that fell back shows a device without the ID it has: a new
    // one would replace it for good, and cut the device off from its keys (CLD-923).
    let (cfg, whole) = if whole && crate::client_ids::mint(&cfg) {
        unpinned_whole(file)
    } else {
        (cfg, whole)
    };
    // REQ: DSC-919 (T31.10a) - the CMDB hints of devices that are gone are dropped, so the hints
    // never outgrow the registry (they are not configuration: nothing is built again). Not after a
    // fallback, in which devices are missing that nobody removed.
    if whole {
        crate::cmdb_hint::prune(&cfg);
    }
    // REQ: CLD-923 (T36.8a, ADR-1179) - and the keys whose grace is over end, and those of removed
    // devices. A build that fell back has devices missing that nobody removed.
    crate::device_keys::tidy_at(&cfg, whole);
    // REQ: API-909 (T42.4) - the same rule for the links of removed devices.
    crate::device_links::note_gone_at(&cfg, whole);
    cfg
}

/// REQ: DSC-919 (second review of T42.1) - the server's first build (`cfg`, of `file`) is made
/// before it holds the data directory, so it minted nothing. Once it holds it (`mints`), every
/// device without an ID gets one, `state.db` made for them on a node's very first start, and the
/// configuration is built again: the node serves nothing without its devices' IDs. A pinned
/// primary mints for what it would publish once unpinned, as a reload does.
pub(crate) fn ids_at_start(file: &Config, cfg: Config, mints: bool) -> Config {
    if !mints || !takes_writes(file) {
        return cfg;
    }
    let (own, whole) = unpinned_whole(file);
    if whole && crate::client_ids::mint_with(&own, true) {
        effective(file)
    } else {
        cfg
    }
}

/// REQ: DSC-919 (T42.1) - whether this node mints registry IDs: a standalone node or the primary,
/// never a replica, an emergency primary or a resolver pod.
pub(crate) fn takes_writes(file: &Config) -> bool {
    !file.cluster.ephemeral
        && match identity(file) {
            None => true,
            Some(id) => matches!(id.meta.role, Some(Role::Primary)),
        }
}

/// REQ: CLU-013 — [`effective`] as if the cluster weren't pinned: what the primary would
/// publish once unpinned (the pin's diff compares the two).
pub(crate) fn unpinned(file: &Config) -> Config {
    unpinned_whole(file).0
}

/// [`unpinned`], and whether it is the whole configuration of this node's own source: `false` for
/// every fallback, in which entries can be missing that nobody removed. What such a build lacks
/// must never be deleted for good.
fn unpinned_whole(file: &Config) -> (Config, bool) {
    let Some(id) = identity(file) else {
        return crate::managed::effective_whole(file, file);
    };
    let base = last_applied(file);
    // REQ: CLU-003 (ADR-049) — a primary with a Git source uses the commit in use, else
    // (before its first fetch) the last version the cluster published.
    if file.cluster.git.is_some() && matches!(id.meta.role, Some(node::Role::Primary)) {
        if let Some(shared) = crate::gitsource::shared(file) {
            match wrendns_config::shared::with_shared(file, &shared) {
                Ok(mut c) => {
                    // REQ: API-016 (T23.10) — the Git source carries the node-managed rows
                    // unchanged (writes of these kinds are refused there): this node applies them.
                    crate::node_managed::overlay_own(&mut c, &crate::managed::state_path(file));
                    return (c, true);
                }
                Err(e) => {
                    error!("the Git commit in use doesn't merge with this node's settings: {e:?}");
                }
            }
        }
        if let Some(m) = &base
            && let Ok(c) = merged(file, m)
        {
            return (c, false);
        }
        return (file.clone(), false);
    }
    let gitops_source = id.meta.config_authority == "gitops" && gitops_capable(file);
    // REQ: CLU-015 (ADR-968 point 4) — a replica holds no node-managed rows of its own.
    if matches!(id.meta.role, Some(node::Role::Replica)) {
        crate::node_managed::clear_stale(
            &crate::managed::state_path(file),
            &node::dir_of(data_dir(file)),
        );
        // REQ: CLU-015 (T24.37, ADR-1016) — the same for the shared kinds: this node's rows are
        // stale while it follows a primary, and the next promotion adopts the blob it inherits.
        crate::managed_adopt::forget(&crate::managed::state_path(file));
    }
    let m = match id.meta.role {
        Some(node::Role::Primary) if gitops_source => None,
        Some(node::Role::Primary) => base.map(|m| (m, true)),
        _ => base.map(|m| (m, false)),
    };
    let Some((m, with_managed)) = m else {
        return crate::managed::effective_whole(file, file);
    };
    if !with_managed {
        warn_ignored_once(wrendns_config::shared::ignored_on_replica(file));
    }
    // REQ: CLU-015 (T23.10) — a primary seeds its node-managed rows from the version it inherited
    // (once), and from then on they're its rows: the inherited blob isn't overlaid again.
    let overlay = !with_managed || !seed_node_managed(file, &m);
    match merged_with(file, &m, overlay) {
        // REQ: API-014 (review of T23.2) — the stored paths are judged against this node's own
        // files, not the version it builds on.
        Ok(mut c) if with_managed => {
            // REQ: CLU-015 (T24.37, ADR-1016) — the entries the cluster last published are this
            // node's rows now, and the version it builds on no longer carries them.
            adopt_shared(file, &m, &mut c);
            let (c, whole) = crate::managed::effective_whole(&c, file);
            // A primary that could not seed yet lacks the device IDs of the version it inherited.
            (c, whole && !overlay)
        }
        Ok(c) => (c, false),
        Err(e) => {
            error!(
                "cluster configuration seq {} unusable ({e}); using this node's own configuration",
                m.seq
            );
            (crate::managed::effective(file), false)
        }
    }
}

/// REQ: CLU-006 — says which of this node's own shared settings the primary replaces, once per
/// set: every replicated change rebuilt the configuration and repeated it (2026-10-14 review).
fn warn_ignored_once(ignored: Vec<String>) {
    static LAST: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *last == ignored {
        return;
    }
    if !ignored.is_empty() {
        warn!(
            sections = ?ignored,
            "this node's configuration file sets shared settings that the cluster's primary replaces; they're ignored (CLU-006)"
        );
    }
    *last = ignored;
}

fn merged(file: &Config, m: &ClusterManifest) -> Result<Config, String> {
    merged_with(file, m, true)
}

/// [`merged`], with or without the version's node-managed entries (REQ: API-016, CLU-015,
/// T23.10). They are validated and merged apart from the shared part, under this node's own
/// files: a bad blob or entry drops only itself and logs once (CLU-004). A primary that seeded
/// its own rows from the blob it inherited leaves the blob out, so an entry deleted here doesn't
/// come back from a stale copy.
fn merged_with(file: &Config, m: &ClusterManifest, node_managed: bool) -> Result<Config, String> {
    let store = BlobStore::open(data_dir(file)).map_err(|e| e.to_string())?;
    let shared: serde_json::Value = serde_json::from_slice(&store.read(&m.config)?)
        .map_err(|e| format!("shared configuration: {e}"))?;
    let mut cfg = with_shared(file, &shared).map_err(|errs| {
        errs.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    // REQ: API-902 (T27.13) — the merge loses the files' marks; the guarded overlay needs them so a
    // field this node's file sets still wins over a replicated guarded value.
    cfg.file_set.clone_from(&file.file_set);
    if node_managed && let Some(b) = &m.node_managed {
        match store.read(b) {
            Ok(bytes) => crate::node_managed::overlay_blob(&mut cfg, &bytes),
            Err(e) => warn!(
                "cluster: the version's node-managed entries can't be read ({e}); the shared configuration is applied without them"
            ),
        }
    }
    Ok(cfg)
}

/// REQ: CLU-015 (T23.10, ADR-903 §6) — a primary promoted from replica takes the node-managed
/// entries of the version it inherited as its own rows, once (a marker keeps the blob's hash).
/// Whether its rows are the source now.
fn seed_node_managed(file: &Config, m: &ClusterManifest) -> bool {
    let Some(b) = &m.node_managed else {
        return true;
    };
    let cdir = node::dir_of(data_dir(file));
    if crate::node_managed::seeded(&cdir, &b.hash) {
        return true;
    }
    let Ok(store) = BlobStore::open(data_dir(file)) else {
        return false;
    };
    let Ok(bytes) = store.read(b) else {
        return false;
    };
    crate::node_managed::seed_once(&crate::managed::state_path(file), &cdir, &b.hash, &bytes)
}

/// REQ: CLU-015 (T24.37, ADR-1016) — a primary promoted from replica adopts the API entries of the
/// version it inherited as its own rows (once per blob) and takes them out of `cfg`, the
/// configuration it builds on. Returns whether it did; a blob without the rows, or a store it
/// can't write, leaves `cfg` as it was.
fn adopt_shared(file: &Config, m: &ClusterManifest, cfg: &mut Config) -> bool {
    use crate::managed_adopt::Outcome;
    let adopted = match &m.node_managed {
        Some(b) => {
            match crate::managed_adopt::adopt(&crate::managed::state_path(file), &b.hash, || {
                BlobStore::open(data_dir(file))
                    .ok()
                    .and_then(|store| store.read(b).ok())
            }) {
                Outcome::Entries(mut e) => {
                    // REQ: API-906, CLU-015 (#399) — an already-promoted primary (or one promoted
                    // from an older primary whose `node-managed.json` set `managed: true` before
                    // `COMPANION` was in `SHARED_KINDS`) still has its pre-promotion companions in
                    // the inherited manifest and none in `e`; adopt and strip them once without
                    // overwriting edits already saved in `state.db`.
                    let has_companion_rows = e.iter().any(|r| r.kind == crate::managed::COMPANION);
                    if !has_companion_rows
                        && let Some(extra) = crate::managed_adopt::adopt_missing_companions(
                            &crate::managed::state_path(file),
                            &b.hash,
                            m.seq,
                            cfg,
                            file,
                        )
                    {
                        e.extend(extra);
                    }
                    Some(e)
                }
                Outcome::NoRows => adopt_served(file, &b.hash, m, cfg),
                Outcome::Failed => None,
            }
        }
        // REQ: CLU-015 (T24.40, ADR-1019) — a version with no blob at all (an older primary with
        // no node-managed rows) is just as silent about its API entries.
        None => adopt_served(file, "none", m, cfg),
    };
    match adopted {
        Some(entries) => {
            crate::managed_adopt::strip(cfg, &entries, file);
            true
        }
        None => false,
    }
}

/// REQ: CLU-015 (T24.40, ADR-1019) — adopts what `cfg` (the version this node serves) has that the
/// node's own files don't, for a version whose primary did not publish its rows.
fn adopt_served(
    file: &Config,
    key: &str,
    m: &ClusterManifest,
    cfg: &Config,
) -> Option<Vec<crate::node_managed::Entry>> {
    crate::managed_adopt::adopt_served(
        &crate::managed::state_path(file),
        &format!("{key}:{}", m.seq),
        m.seq,
        cfg,
        file,
    )
}

/// REQ: CLU-015 (T24.37, T24.40, ADR-1016, ADR-1019) — what the API's entries are written onto on a
/// primary promoted from replica: the cluster version it builds on, without the entries it adopted.
/// `None` on any other node (the config files are the base), and when nothing could be adopted.
pub(crate) fn managed_base(file: &Config) -> Option<Config> {
    match managed_base_state(file) {
        Base::Adopted(c) => Some(*c),
        Base::NotApplicable | Base::Unadopted => None,
    }
}

/// The base a write plan builds on (see [`managed_base`]).
pub(crate) enum Base {
    /// Not a primary promoted from replica: the config files are the base.
    NotApplicable,
    /// The version the node builds on, without the entries it holds as rows.
    Adopted(Box<Config>),
    /// A promoted primary that could not adopt what it serves: the files are not a safe base.
    Unadopted,
}

/// [`managed_base`] that says why there is none.
pub(crate) fn managed_base_state(file: &Config) -> Base {
    let Some(id) = identity(file) else {
        return Base::NotApplicable;
    };
    if !matches!(id.meta.role, Some(node::Role::Primary)) || file.cluster.git.is_some() {
        return Base::NotApplicable;
    }
    if id.meta.config_authority == "gitops" && gitops_capable(file) {
        return Base::NotApplicable;
    }
    let Some(m) = last_applied(file) else {
        return Base::NotApplicable;
    };
    let overlay = !seed_node_managed(file, &m);
    let Ok(mut c) = merged_with(file, &m, overlay) else {
        return Base::Unadopted;
    };
    if adopt_shared(file, &m, &mut c) {
        Base::Adopted(Box::new(c))
    } else {
        Base::Unadopted
    }
}

/// Whether this node is a primary that was promoted from replica (it has applied a cluster
/// version). Only such a node can serve entries it does not hold as its own.
pub(crate) fn promoted_primary(file: &Config) -> bool {
    identity(file).is_some_and(|id| matches!(id.meta.role, Some(node::Role::Primary)))
        && last_applied(file).is_some()
}

/// Whether this node's own configuration comes from Git: rendered from a repository (the Helm
/// chart under Argo CD), or fetched from a `[cluster.git]` source (ADR-048, ADR-049).
pub(crate) fn gitops_capable(cfg: &Config) -> bool {
    cfg.cluster.config_source.as_str() == "gitops" || cfg.cluster.git.is_some()
}

/// The provenance of the configuration this primary publishes, from its Git source.
fn git_source(cfg: &Config) -> Option<wrendns_cluster::sync::SourceInfo> {
    let g = cfg.cluster.git.as_ref()?;
    let s = crate::gitsource::status(cfg)?;
    Some(wrendns_cluster::sync::SourceInfo {
        repo: g.repo.to_string(),
        git_ref: g.git_ref.to_string(),
        path: g.path.to_string(),
        commit: s.commit?,
        author: s.author,
        time: s.time,
        subject: s.subject,
        signed_by: s.signed_by,
    })
}

/// The snapshot directory a filter manifest installs to.
fn snapshot_dir(cfg: &Config, f: &FilterRef) -> PathBuf {
    data_dir(cfg).join("snapshots").join(f.version.to_string())
}

fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Installs a replicated filter snapshot as `<data_dir>/snapshots/<version>` (unless that's
/// already it) and removes the others, so `explain` and cold starts see exactly what the
/// primary compiled.
fn install_filter(cfg: &Config, store: &BlobStore, f: &FilterRef) -> Result<PathBuf, String> {
    let dir = snapshot_dir(cfg, f);
    let want = f
        .blobs
        .iter()
        .find(|b| b.name == MANIFEST)
        .ok_or("the filter has no manifest")?;
    let installed = std::fs::read(dir.join(MANIFEST)).is_ok_and(|b| hash(&b) == want.hash);
    let parent = data_dir(cfg).join("snapshots");
    if !installed {
        std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
        let tmp = parent.join(format!(".incoming-{}", f.version));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        for b in &f.blobs {
            if !safe_name(&b.name) {
                return Err(format!("unsafe blob name `{}`", b.name));
            }
            let src = store.path(&b.hash).ok_or("bad blob hash")?;
            let dst = tmp.join(&b.name);
            if std::fs::hard_link(&src, &dst).is_err() {
                std::fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir).map_err(|e| e.to_string())?;
    }
    for e in std::fs::read_dir(&parent).into_iter().flatten().flatten() {
        if e.path() != dir
            && e.file_name()
                .to_str()
                .is_some_and(|n| n.parse::<u64>().is_ok())
        {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    Ok(dir)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// Starts replication: a supervisor runs the publisher while this node is primary and the
/// follower while it's a replica, switching when a promotion or fencing changes the role.
pub(crate) fn start(
    cluster: &Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: &Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    stop: &watch::Receiver<bool>,
) {
    cluster.set_config_source(if gitops_capable(&sources.config.load()) {
        "gitops"
    } else {
        "file"
    });
    tokio::spawn(serving_loop(
        Arc::clone(cluster),
        Arc::clone(sources),
        stop.clone(),
    ));
    tokio::spawn(supervise(
        Arc::clone(cluster),
        files,
        Arc::clone(sources),
        reload,
        stop.clone(),
    ));
}

async fn supervise(
    cluster: Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut roles = cluster.role_watch();
    let mut first = true;
    loop {
        let (role, epoch) = *roles.borrow_and_update();
        let (child_stop, child) = watch::channel(false);
        identities_follow_role(&cluster, &sources, role, first);
        match role {
            Role::Primary | Role::Emergency => {
                info!(
                    epoch,
                    emergency = role == Role::Emergency,
                    "cluster role: primary"
                );
                tokio::spawn(publish_loop(
                    Arc::clone(&cluster),
                    Arc::clone(&sources),
                    child,
                    role == Role::Emergency,
                ));
            }
            Role::Replica => {
                info!(epoch, "cluster role: replica");
                start_follower(&cluster, files.clone(), &sources, reload.clone(), &child);
            }
        }
        if !first {
            // The effective configuration and whether this node fetches lists depend on the
            // role: re-evaluate both now.
            let (tx, rx) = oneshot::channel();
            let applied = reload.send(tx).await.is_ok() && rx.await.unwrap_or(true);
            // REQ: DSC-908 (ADR-1104 point 5) - a promotion during the hold: the adopted
            // locations were refused (a member's build does not know them), so this node holds
            // them too and applies them when the gate passes.
            if !applied
                && matches!(role, Role::Primary | Role::Emergency)
                && crate::upgrade_gate::hold_after_refusal()
            {
                warn!(
                    "locations and DNS providers: held after the promotion until every member knows them"
                );
                let (tx, _rx) = oneshot::channel();
                let _ = reload.send(tx).await;
                crate::upgrade_gate::ensure_release_loop(&sources, &stop);
            }
        }
        // REQ: API-906 (ADR-1236 point 9) — a missing companion entry is judged by the role. The reload
        // does this too, but it can fail, and at the start there is none.
        if let Some(a) = sources.auth.get() {
            sync_companion_tokens(Some(&*cluster), a, &sources.config.load());
        }
        first = false;
        tokio::select! {
            _ = stop.changed() => {
                let _ = child_stop.send(true);
                return;
            }
            r = roles.changed() => {
                let _ = child_stop.send(true);
                if r.is_err() { return; }
            }
        }
    }
}

/// REQ: CLU-003 (T9.1) — who manages users and tokens in `role`: a primary itself, and for a replica the
/// primary. From the moment of a demotion they are changed there: what this node still changed itself, the
/// new primary's first version would undo.
pub(crate) fn identities_follow_role(
    cluster: &Cluster,
    sources: &Sources,
    role: Role,
    first: bool,
) {
    let Some(a) = sources.auth.get() else {
        return;
    };
    if matches!(role, Role::Primary | Role::Emergency) {
        a.set_identity_primary(None);
        return;
    }
    if a.identity_primary().is_some() || cluster.is_ephemeral() {
        return;
    }
    if first {
        a.set_identity_primary(identity_primary_at_start(&sources.config.load(), a));
        return;
    }
    a.set_identity_primary(Some(primary_now(cluster)));
    // This node may have changed its identities since it took a document in, so the next version's is
    // taken in again although it is the same document.
    sources
        .identities_applied
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Follows the primary (replica side, CLU-003).
fn start_follower(
    cluster: &Arc<Cluster>,
    files: Vec<PathBuf>,
    sources: &Arc<Sources>,
    reload: mpsc::Sender<oneshot::Sender<bool>>,
    stop: &watch::Receiver<bool>,
) {
    let cfg = sources.config.load_full();
    let store = match BlobStore::open(data_dir(&cfg)) {
        Ok(s) => s,
        Err(e) => {
            error!("cluster: can't open the blob store ({e}); not following the primary");
            return;
        }
    };
    let publisher = Publisher::new(Arc::clone(&sources.pipeline));
    // CLU-004 — serve the last applied snapshot right away, before any contact.
    let last = last_applied(&cfg);
    if let Some(f) = last.as_ref().and_then(|m| m.filter.as_ref()) {
        let dir = snapshot_dir(&cfg, f);
        if dir.join(MANIFEST).is_file() {
            publisher.publish(dir);
        }
    }
    let at = last.as_ref().map_or((0, 0), |m| (m.epoch, m.seq));
    let last_filter = Arc::new(std::sync::Mutex::new(
        last.and_then(|m| m.filter).map(|f| f.blobs),
    ));
    let store2 = store.clone();
    let cluster2 = Arc::clone(cluster);
    let sources2 = Arc::clone(sources);
    tokio::spawn(wrendns_cluster::net::follow(
        Arc::clone(cluster),
        store,
        at,
        move |m: ClusterManifest| {
            let (store, files, reload, publisher, last_filter, cluster, sources) = (
                store2.clone(),
                files.clone(),
                reload.clone(),
                publisher.clone(),
                Arc::clone(&last_filter),
                Arc::clone(&cluster2),
                Arc::clone(&sources2),
            );
            async move {
                let blobs = m.filter.as_ref().map(|f| f.blobs.clone());
                let changed = *last_filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    != blobs;
                apply(
                    m, &cluster, &store, &files, &reload, &publisher, changed, &sources,
                )
                .await?;
                *last_filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = blobs;
                Ok(())
            }
        },
        stop.clone(),
    ));
}

/// Applies one replicated manifest on a replica.
#[allow(clippy::too_many_arguments)]
async fn apply(
    m: ClusterManifest,
    cluster: &Cluster,
    store: &BlobStore,
    files: &[PathBuf],
    reload: &mpsc::Sender<oneshot::Sender<bool>>,
    publisher: &Publisher,
    filter_changed: bool,
    sources: &Sources,
) -> Result<(), String> {
    // Check the merged configuration before anything changes on disk.
    let file = crate::server::load_files_quiet(files)
        .ok_or("this node's own configuration files are invalid")?;
    // REQ: CLU-010 — a newer primary's settings this build doesn't know: keep serving the
    // last version and say what to do.
    merged(&file, &m).map_err(|e| {
        if m.schema > wrendns_cluster::sync::SCHEMA {
            format!(
                "the primary publishes configuration schema {} and this node reads up to {}: upgrade this node ({e})",
                m.schema,
                wrendns_cluster::sync::SCHEMA
            )
        } else {
            e
        }
    })?;
    let dir = match &m.filter {
        Some(f) => {
            let (cfg, store, f) = (file.clone(), store.clone(), f.clone());
            Some(
                tokio::task::spawn_blocking(move || install_filter(&cfg, &store, &f))
                    .await
                    .map_err(|e| e.to_string())??,
            )
        }
        None => None,
    };
    // REQ: OBS-003 (review 04-05) — hash level-1 names as the primary does.
    if let Some(k) = &m.privacy_key {
        crate::privacy::adopt(data_dir(&file), k);
    }
    let cdir = node::dir_of(data_dir(&file));
    // ADR-051 — versions this node published as primary after the new primary's base are
    // orphaned: keep them for the Conflicts list, never apply them.
    if let Err(e) = record_orphans(&cdir, store, &m) {
        warn!("cluster: can't record orphaned versions: {e}");
    }
    // The registry and the cluster's authority travel in the manifest.
    if !m.nodes.is_empty() {
        let _ = cluster.identity.save_registry(&m.nodes);
    }
    // REQ: CLU-001 (ADR-155, GitHub issue #5) — and the nodes removed from the cluster.
    cluster.adopt_removed(&m.removed);
    if !m.authority.is_empty() {
        let _ = cluster.identity.save_authority(&m.authority);
    }
    if !m.failover.is_empty() {
        let _ = cluster.identity.save_failover(&m.failover);
    }
    // ADR-049 — the Git source the cluster is pinned to, and the commit this node serves.
    if let Some(s) = &m.source {
        crate::gitsource::save_pin(&file, &s.repo, &s.git_ref, &s.path);
    }
    let commit = m
        .source
        .as_ref()
        .map(|s| s.commit.clone())
        .unwrap_or_default();
    cluster.set_local(|l| l.source_commit = commit);
    // REQ: CLU-003 (T9.1, ADR-045) — the primary's users and tokens; not on a resolver pod,
    // which serves no API and isn't sent them (T10.7, ADR-143).
    if cluster.is_ephemeral() {
        drop_identities(sources).await?;
    } else if let Some(b) = &m.identities {
        import_identities(sources, store, b, &primary_label(&m)).await?;
    }
    // REQ: OBS-014 (ADR-103) — the primary's acknowledged anomalies. Best effort: a failure
    // costs only the badge's accuracy, never the version.
    if let Some(b) = &m.anomaly_acks
        && let Err(e) = import_acks(sources, store, b).await
    {
        warn!("cluster: acknowledged anomalies not taken in: {e}");
    }
    // REQ: API-918, CLU-010 - before the version counts as applied. Best effort: it matters only when a
    // primary of an older build comes after this one.
    if let Some(b) = &m.node_managed
        && let Err(e) = learn_certificates(sources, store, b).await
    {
        warn!("cluster: what is known of the companions' certificates is not kept: {e}");
    }
    let json = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
    write_atomic(&cdir.join(APPLIED), &json).map_err(|e| e.to_string())?;
    // REQ: OBS-033 — the marker: a replica knows the version and whether Git made it, not who.
    if let Some(a) = crate::annotations::get() {
        a.set_provenance(crate::annotations::Provenance {
            source: if m.source.is_some() {
                "gitops"
            } else {
                "cluster"
            }
            .to_owned(),
            actor: None,
            seq: Some(m.seq),
            filter_version: m.filter.as_ref().map(|f| f.version),
        });
    }
    // The normal reload path: validate, swap, audit-free (the primary audited the change).
    let (tx, rx) = oneshot::channel();
    reload
        .send(tx)
        .await
        .map_err(|_| "the server is shutting down")?;
    if !rx.await.unwrap_or(false) {
        return Err("the reload with the new configuration failed".into());
    }
    if filter_changed && let Some(dir) = dir {
        publisher.publish(dir);
    }
    Ok(())
}

/// The primary's identities as published (T9.1), or `None` before the API opened `state.db`.
async fn export_identities(sources: &Arc<Sources>) -> Option<Vec<u8>> {
    let auth = Arc::clone(sources.auth.get()?);
    tokio::task::spawn_blocking(move || {
        auth.state()
            .export_identities()
            .map_err(|e| warn!("cluster: can't read users and tokens to publish: {e}"))
            .ok()
            .and_then(|d| serde_json::to_vec(&d).ok())
    })
    .await
    .ok()
    .flatten()
}

/// The acknowledged anomalies as last exported: the set's change counter, the document, and its
/// hash.
type AcksCache = Option<(u64, Vec<u8>, String)>;
/// The node-managed export as last read: `(config_version, client_names::version,
/// assistant::store::version)`, the document, and its hash.
type NodeManagedCache = Option<((u64, u64, u64), Vec<u8>, String)>;

/// REQ: OBS-014 (ADR-103) — refreshes `cache` with the acknowledged anomalies to publish and
/// returns their hash, or `None` before the API opened `state.db`. Read again only when the set
/// changed (the loop runs twice a second). An empty set is published too, so taking the last one
/// back reaches every node.
async fn export_acks(sources: &Arc<Sources>, cache: &mut AcksCache) -> Option<String> {
    let auth = Arc::clone(sources.auth.get()?);
    let known = cache.as_ref().map(|(v, _, _)| *v);
    let fresh = tokio::task::spawn_blocking(move || {
        let state = auth.state();
        let version = state.anomaly_acks_version().ok()?;
        if known == Some(version) {
            return Some(None);
        }
        state
            .anomaly_acks()
            .map_err(|e| warn!("cluster: can't read acknowledged anomalies to publish: {e}"))
            .ok()
            .and_then(|d| serde_json::to_vec(&d).ok())
            .map(|bytes| Some((version, bytes)))
    })
    .await
    .ok()
    .flatten()?;
    if let Some((version, bytes)) = fresh {
        let h = hash(&bytes);
        *cache = Some((version, bytes, h));
    }
    cache.as_ref().map(|(_, _, h)| h.clone())
}

/// REQ: CLU-015 (T23.10), DSC-925 (T44.9), AGT-904 (T59.2(b)) — refreshes `cache` with the
/// node-managed entries to publish and returns their hash, or `None` before the API opened
/// `state.db`. Read again only when the stored configuration, client-name metadata, or assistant
/// ledger changed (the loop runs twice a second). An empty document is published too, so taking
/// the last entry back reaches every node.
async fn export_node_managed(
    sources: &Arc<Sources>,
    cache: &mut NodeManagedCache,
) -> Option<String> {
    let auth = Arc::clone(sources.auth.get()?);
    let known = cache.as_ref().map(|(v, _, _)| *v);
    let fresh = tokio::task::spawn_blocking(move || {
        let state = auth.state();
        let version = (
            state.config_version().ok()?,
            crate::client_names::version(state),
            crate::assistant::store::version(state),
        );
        if known == Some(version) {
            return Some(None);
        }
        Some(Some((version, crate::node_managed::export(state))))
    })
    .await
    .ok()
    .flatten()?;
    if let Some((version, bytes)) = fresh {
        let h = hash(&bytes);
        *cache = Some((version, bytes, h));
    }
    cache.as_ref().map(|(_, _, h)| h.clone())
}

/// REQ: API-918, CLU-015 - a replica keeps what the version says of the companions' certificates, beside what
/// it knew ([`crate::name_grants::issued::learn`]).
async fn learn_certificates(
    sources: &Sources,
    store: &BlobStore,
    b: &BlobRef,
) -> Result<(), String> {
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(()); // the API isn't up yet: the next version brings them again
    };
    let entries = crate::node_managed::parse(&store.read(b)?)?;
    let rows = crate::name_grants::issued::of_entries(&entries);
    if rows.is_empty() {
        return Ok(());
    }
    let now = i64::try_from(crate::pipeline::unix_now()).unwrap_or(i64::MAX);
    tokio::task::spawn_blocking(move || crate::name_grants::issued::learn(auth.state(), &rows, now))
        .await
        .map_err(|e| e.to_string())?
}

/// REQ: OBS-014 (ADR-103) — a replica takes the primary's acknowledged anomalies.
async fn import_acks(sources: &Sources, store: &BlobStore, b: &BlobRef) -> Result<(), String> {
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(()); // the API isn't up yet: the next version brings them again
    };
    let bytes = store.read(b)?;
    let acks: Vec<wrendns_store::state::AnomalyAck> =
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let state = Arc::clone(auth.state());
    let n = acks.len();
    let changed = tokio::task::spawn_blocking(move || state.replace_anomaly_acks(&acks))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    if changed {
        info!(
            acknowledged = n,
            "cluster: acknowledged anomalies synced from the primary"
        );
    }
    Ok(())
}

/// REQ: CLU-003 — the primary whose identities this node last took in as a replica, by the name that
/// the refusals give it; `None` when it never did.
pub(crate) fn last_identity_primary(cfg: &Config) -> Option<String> {
    let m = last_applied(cfg)?;
    m.identities.as_ref()?;
    Some(primary_label(&m))
}

/// REQ: CLU-003 — [`last_identity_primary`] for a node that starts as a replica. One that was a primary
/// and was demoted just before has an unnamed one (empty): it must not change identities either. A
/// node that has never been in step with the cluster has none.
/// A store that holds a primary's companion tokens is a replica's too, whatever became of the version
/// that they came with (a restored backup).
pub(crate) fn identity_primary_at_start(
    cfg: &Config,
    auth: &wrendns_api::auth::Auth,
) -> Option<String> {
    let was_primary = || node::dir_of(data_dir(cfg)).join(PUBLISHED).is_file();
    last_identity_primary(cfg)
        .or_else(|| (was_primary() || auth.has_primarys_companion_tokens()).then(String::new))
}

/// REQ: API-906, CLU-003 (ADR-1236 point 9) — gives the companions of `cfg`, which is now in force, to the
/// token check. On a replica together with the identities that this configuration goes with; so too on an
/// emergency primary, which serves the last version it adopted and makes no tokens for the cluster.
pub(crate) fn sync_companion_tokens(
    cluster: Option<&Cluster>,
    auth: &wrendns_api::auth::Auth,
    cfg: &Config,
) {
    let policies = crate::companion_keys::token_policies(cfg);
    let done = if cluster.is_some_and(|c| c.role().0 != Role::Primary) {
        note_unmarked_tokens(auth, cfg);
        auth.sync_companion_tokens_on_replica(policies, identities_of(cfg).as_deref())
    } else {
        auth.sync_companion_tokens(policies)
    };
    if let Err(p) = done {
        warn!(
            "the companion tokens can't be brought in line with the configuration: {}",
            p.detail
        );
    }
}

/// REQ: API-906 (ADR-1236 point 9) — a store without the note of where its tokens come from: after an
/// upgrade, or after a time as primary. An up-to-date replica gets no version until something
/// changes, so the last one is looked at: with the very same tokens in it, they are from there.
fn note_unmarked_tokens(auth: &wrendns_api::auth::Auth, cfg: &Config) {
    if auth.has_primarys_companion_tokens() {
        return;
    }
    let Some(b) = last_applied(cfg).and_then(|m| m.identities) else {
        return;
    };
    let doc = BlobStore::open(data_dir(cfg))
        .ok()
        .and_then(|s| s.read(&b).ok())
        .and_then(|bytes| serde_json::from_slice::<wrendns_store::state::Identities>(&bytes).ok());
    if let Some(doc) = doc {
        let _ = auth.note_companion_tokens_from(&b.hash, doc.companion_tokens.as_deref());
    }
}

/// The hash of the identities that came with the last applied version, when `cfg` was built from that
/// version: it has each companion of it. (A node that can't merge the version falls back to its files.)
pub(crate) fn identities_of(cfg: &Config) -> Option<String> {
    let m = last_applied(cfg)?;
    let bytes = BlobStore::open(data_dir(cfg)).ok()?.read(&m.config).ok()?;
    let v = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let entries = v.get("companion").and_then(serde_json::Value::as_array);
    let whole = entries.into_iter().flatten().all(|e| {
        let id = e.get("id").and_then(serde_json::Value::as_str);
        id.is_some_and(|id| cfg.companion.iter().any(|c| c.id.as_str() == id))
    });
    if whole {
        Some(m.identities?.hash)
    } else {
        None
    }
}

/// The primary that this node is connected to, as [`primary_label`] names it; empty when there is none.
fn primary_now(cluster: &Cluster) -> String {
    let Some(id) = cluster.reachable_primary() else {
        return String::new();
    };
    let members = cluster.members();
    let site = members
        .iter()
        .find(|m| m.node_id == id)
        .map(|m| m.site.clone());
    site.filter(|s| !s.is_empty()).unwrap_or(id)
}

/// How the refusal on a replica names the primary: its site, else its node ID.
fn primary_label(m: &ClusterManifest) -> String {
    m.nodes
        .iter()
        .find(|n| n.node_id == m.primary)
        .map(|n| n.site.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| m.primary.clone())
}

/// REQ: CLU-003 (T10.7, ADR-143) — a resolver pod drops the users and tokens an older version
/// sent it (its own local users, if any, stay). Once per process.
async fn drop_identities(sources: &Sources) -> Result<(), String> {
    const DROPPED: &str = "dropped";
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(());
    };
    let applied = sources
        .identities_applied
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if applied == DROPPED {
        return Ok(());
    }
    let state = Arc::clone(auth.state());
    let rep = tokio::task::spawn_blocking(move || {
        state.import_identities(&wrendns_store::state::Identities::default())
    })
    .await
    .map_err(|e| format!("identities: {e}"))?
    .map_err(|e| format!("identities: {e}"))?;
    if rep.users_removed > 0 {
        info!(
            removed = rep.users_removed,
            "cluster: dropped the users and tokens synced to this resolver pod"
        );
    }
    DROPPED.clone_into(
        &mut sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Ok(())
}

/// Takes in the primary's identities on a replica (T9.1), skipping an unchanged document.
pub(crate) async fn import_identities(
    sources: &Sources,
    store: &BlobStore,
    b: &BlobRef,
    primary: &str,
) -> Result<(), String> {
    let Some(auth) = sources.auth.get().cloned() else {
        return Ok(()); // the API isn't up yet: the next version brings them again
    };
    auth.set_identity_primary(Some(primary.to_owned()));
    let applied = || {
        sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    if applied() == b.hash {
        // REQ: API-906 (ADR-1236 point 9) — the tokens here are from this document; the note can be
        // missing. The reload that follows judges by it.
        if !auth.companion_tokens_are_from(&b.hash) {
            auth.companion_tokens_coming(&b.hash)
                .map_err(|p| format!("identities: {}", p.detail))?;
        }
        return Ok(());
    }
    let bytes = store.read(b)?;
    let doc: wrendns_store::state::Identities =
        serde_json::from_slice(&bytes).map_err(|e| format!("identities: {e}"))?;
    // REQ: API-906 (ADR-1236 point 9) — the tokens are stored before the configuration that they came
    // with is in force, and that reload can fail.
    auth.companion_tokens_coming(&b.hash)
        .map_err(|p| format!("identities: {}", p.detail))?;
    let state = Arc::clone(auth.state());
    let rep = tokio::task::spawn_blocking(move || state.import_identities(&doc))
        .await
        .map_err(|e| format!("identities: {e}"))?
        .map_err(|e| format!("identities: {e}"))?;
    info!(
        added = rep.users_added,
        updated = rep.users_updated,
        removed = rep.users_removed,
        tokens = rep.tokens,
        "cluster: users and tokens synced from the primary"
    );
    // REQ: API-906 (ADR-1234) — what the primary said of a companion token before this is out of date.
    auth.forget_companion_answers();
    // REQ: CLU-003, API-003 (T10.7) — a password changed or account disabled on the primary
    // ends its sessions here too (the import did) and drops cached Basic results.
    for id in &rep.signed_out {
        auth.forget_basic(*id);
    }
    // REQ: API-004, CLU-003 (T36.3) — a replicated custom-role change or user-role change
    // clears cached HTTP Basic results so updated permissions take effect immediately.
    if rep.roles_changed {
        auth.clear_basic_cache();
    }
    if !rep.replaced_local.is_empty() {
        warn!(users = ?rep.replaced_local, "cluster: users made on this node now use the primary's account of the same name");
    }
    if !rep.local_kept.is_empty() {
        info!(users = ?rep.local_kept, "cluster: users only on this node are kept (manage them on the primary to share them)");
    }
    b.hash.clone_into(
        &mut sources
            .identities_applied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    Ok(())
}

/// A version this node published that the cluster moved on without (ADR-051).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct Conflict {
    pub epoch: u64,
    pub seq: u64,
    /// When it was published (Unix ms).
    pub created_ms: u64,
    /// When the newer primary's version arrived (Unix ms).
    pub detected_ms: u64,
    /// The newer primary and the version it continued from.
    pub new_primary: String,
    pub base: (u64, u64),
    /// Settings that differ from the newer primary's version (dotted paths).
    pub changed: Vec<String>,
}

fn record_orphans(cdir: &Path, store: &BlobStore, m: &ClusterManifest) -> Result<(), String> {
    let path = cdir.join(PUBLISHED);
    let Ok(bytes) = std::fs::read(&path) else {
        return Ok(()); // never published
    };
    let mine: Published = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if m.epoch <= mine.epoch {
        return Ok(()); // not a newer primary's version
    }
    if let Some((be, bs)) = m.base
        && mine.epoch == be
        && mine.seq > bs
    {
        let old = std::fs::read(cdir.join("published-config.json")).unwrap_or_default();
        let new = store.read(&m.config).unwrap_or_default();
        let (a, b) = (
            serde_json::from_slice::<serde_json::Value>(&old).unwrap_or_default(),
            serde_json::from_slice::<serde_json::Value>(&new).unwrap_or_default(),
        );
        let mut changed = Vec::new();
        crate::server::changed_paths(&b, &a, String::new(), &mut changed);
        let c = Conflict {
            epoch: mine.epoch,
            seq: mine.seq,
            created_ms: mine.created_ms,
            detected_ms: now_ms(),
            new_primary: m.primary.clone(),
            base: (be, bs),
            changed,
        };
        let dir = cdir.join("conflicts");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let name = format!("{}-{}", c.epoch, c.seq);
        write_atomic(
            &dir.join(format!("{name}.json")),
            &serde_json::to_vec_pretty(&c).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        if !old.is_empty() {
            write_atomic(&dir.join(format!("{name}.config.json")), &old)
                .map_err(|e| e.to_string())?;
        }
        warn!(
            epoch = c.epoch,
            seq = c.seq,
            "this node's last versions were never seen by the new primary: kept under Conflicts"
        );
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

/// Orphaned versions on this node, newest first.
pub(crate) fn conflicts(cfg: &Config) -> Vec<Conflict> {
    let dir = node::dir_of(data_dir(cfg)).join("conflicts");
    let mut v: Vec<Conflict> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name().to_str().is_some_and(|n| {
                std::path::Path::new(n)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    && !n.ends_with(".config.json")
            })
        })
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
        .collect();
    v.sort_by_key(|c: &Conflict| std::cmp::Reverse((c.epoch, c.seq)));
    v
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What the primary last published (persisted, so `seq` only grows across restarts).
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Published {
    #[serde(default)]
    epoch: u64,
    seq: u64,
    config: String,
    filter: Option<u64>,
    #[serde(default)]
    created_ms: u64,
    /// Hash of the cluster-level settings that travel with the configuration (the member
    /// registry and the config authority): a change there is a new version too.
    #[serde(default)]
    meta: String,
    /// The version this epoch continued from (ADR-051), carried by every manifest of the
    /// epoch: peers only see the newest, and an old primary needs it to find its orphans.
    #[serde(default)]
    base: Option<(u64, u64)>,
    /// REQ: CLU-003 (T9.1) — hash of the published identities.
    #[serde(default)]
    identities: String,
    /// REQ: OBS-014 — hash of the published acknowledged anomalies.
    #[serde(default)]
    acks: String,
    /// REQ: CLU-015 (T23.10) — hash of the published node-managed entries.
    #[serde(default)]
    node_managed: String,
}

/// REQ: CLD-922 (`spec/14` §6.4) — whether the published version `m` holds the configuration `cfg`. It does
/// not while a canary bakes, during a pin, and between a change and its version. The device IDs and
/// owners that wait for older members ([`crate::client_ids::strip_shared`]) make no difference.
pub(crate) fn holds(m: &ClusterManifest, cfg: &Config) -> bool {
    let is =
        |v: &serde_json::Value| hash(&serde_json::to_vec(v).unwrap_or_default()) == m.config.hash;
    let full = shared_part(cfg);
    let (mut no_owners, mut no_ids) = (full.clone(), full.clone());
    crate::client_ids::strip_owners(&mut no_owners);
    crate::client_ids::strip_shared(&mut no_ids);
    let mut neither = no_owners.clone();
    crate::client_ids::strip_shared(&mut neither);
    [&full, &no_owners, &no_ids, &neither].into_iter().any(is)
}

/// The newest filter snapshot as replicated blobs (its own manifest included).
fn filter_ref(dir: &Path, manifest: &Manifest) -> Option<(FilterRef, Vec<(String, PathBuf)>)> {
    let manifest_bytes = std::fs::read(dir.join(MANIFEST)).ok()?;
    let mut blobs = vec![blob_ref(MANIFEST, &manifest_bytes)];
    let mut paths = vec![(blobs[0].hash.clone(), dir.join(MANIFEST))];
    for b in &manifest.blobs {
        blobs.push(BlobRef {
            name: b.name.clone(),
            hash: b.blake3.clone(),
            bytes: b.bytes,
        });
        paths.push((b.blake3.clone(), dir.join(&b.name)));
    }
    Some((
        FilterRef {
            version: manifest.version,
            blobs,
        },
        paths,
    ))
}

/// An installed snapshot named by a filter reference (an inherited or emergency filter).
fn filter_paths(cfg: &Config, f: &FilterRef) -> Option<Vec<(String, PathBuf)>> {
    let dir = snapshot_dir(cfg, f);
    dir.join(MANIFEST).is_file().then(|| {
        f.blobs
            .iter()
            .map(|b| (b.hash.clone(), dir.join(&b.name)))
            .collect()
    })
}

/// What one pass gathered to publish: the content (the shared configuration and the snapshot)
/// and what travels with it.
struct Gathered {
    shared: Vec<u8>,
    filter: Option<(FilterRef, Vec<(String, PathBuf)>)>,
    config_hash: String,
    filter_version: Option<u64>,
    nodes: Vec<node::NodeRecord>,
    /// REQ: CLU-001 (ADR-155) — the nodes removed from the cluster.
    removed: Vec<String>,
    authority: String,
    failover: String,
    source: Option<wrendns_cluster::sync::SourceInfo>,
    ca_bundle: String,
    privacy_key: Option<String>,
    meta_hash: String,
    identities: Option<Vec<u8>>,
    identities_hash: String,
    acks: Option<Vec<u8>>,
    acks_hash: String,
    /// REQ: CLU-015 (T23.10) — the node-managed entries (references only) and their hash.
    node_managed: Option<Vec<u8>>,
    node_managed_hash: String,
    /// The key that signs (a CA rotation switches it, T5.4c).
    key: String,
}

enum Gather {
    Ready(Box<Gathered>),
    /// Nothing to publish this pass (a pinned version's files are missing, or this node's own rows
    /// that go out with it can't be read).
    Skip,
    /// Never anything to publish (an emergency primary that never synced).
    Stop,
}

/// REQ: API-917 - the name grants that `g` publishes, and the node-managed entries beside them.
fn parted_grants(g: &Gathered) -> (String, String) {
    g.node_managed
        .as_deref()
        .map_or_else(Default::default, |b| {
            crate::node_managed::parted(b, crate::node_managed::companions_own)
        })
}

/// How a version goes out.
enum Mode {
    /// To every node.
    Stable,
    /// To these canary nodes first (REQ: CLU-013).
    Canary(BTreeSet<String>),
}

/// Waiting this long after the publisher starts for a canary to come online before a change
/// goes to every node (a restart shouldn't skip the rollout because no peer reconnected yet).
const CANARY_GRACE: Duration = Duration::from_secs(60);
/// The guard looks every this often (heartbeats come every 5 s).
const GUARD_EVERY: Duration = Duration::from_secs(5);

/// The version baking, as the primary keeps it to promote: the manifest, its blobs, its
/// shared configuration, and the key it was signed with.
struct Canary {
    manifest: ClusterManifest,
    blobs: HashMap<String, BlobSource>,
    shared: Vec<u8>,
    key: String,
}

/// The primary's publisher: what it published, the rollout in progress, the pin.
struct Primary {
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    emergency: bool,
    cdir: PathBuf,
    state_path: PathBuf,
    last: Published,
    inherited: Option<ClusterManifest>,
    key: String,
    store: Option<BlobStore>,
    acks_cache: AcksCache,
    /// REQ: CLU-015 (T23.10), DSC-925 (T44.9), AGT-904 (T59.2(b)) — the node-managed export as
    /// last read: `(config_version, client_names::version, assistant::store::version)`, the
    /// document, and its hash.
    nm_cache: NodeManagedCache,
    /// REQ: API-917 (ADR-1237 point 7) — the name grants last published and the other node-managed entries
    /// beside them; `None` before the first version since the start.
    grants_out: Option<(String, String)>,
    /// The removed nodes and the companions as the companion tokens were last settled for them.
    settled: Option<(Vec<String>, Vec<String>)>,
    first: bool,
    /// Publish the content as new even if it's what was published last (a rollout that a
    /// restart interrupted, an unpin).
    force: bool,
    // REQ: CLU-013
    ro: rollout::State,
    versions: rollout::Versions,
    guard: rollout::Guard,
    last_guard: Option<std::time::Instant>,
    started: std::time::Instant,
    /// The stable head's version and shared configuration.
    stable: (u64, u64),
    stable_shared: Vec<u8>,
    /// The canary head as signed, its blobs, and its shared configuration (for promotion).
    canary: Option<Canary>,
    skipped: Option<String>,
    waiting_since_ms: Option<u64>,
    last_readings: Option<rollout::Readings>,
    last_failure: Option<rollout::Failure>,
    counts: std::collections::BTreeMap<String, u64>,
    canaries_offline_since: Option<u64>,
    /// When the warning for a write that held the publish gate too long was logged (once per
    /// episode: cleared when the pass next gets the lock).
    gate_warned: Option<std::time::Instant>,
}

impl Primary {
    fn open(cluster: Arc<Cluster>, sources: Arc<Sources>, emergency: bool) -> Option<Self> {
        let cfg = sources.config.load_full();
        let cdir = node::dir_of(data_dir(&cfg));
        let state_path = cdir.join(PUBLISHED);
        let last: Published = std::fs::read(&state_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let inherited = last_applied(&cfg);
        let key = match cluster.identity.ca_key_pem() {
            Ok(k) => k,
            Err(e) => {
                error!("cluster: {e}; not publishing configuration");
                return None;
            }
        };
        let store = BlobStore::open(data_dir(&cfg)).ok();
        let mut ro = rollout::State::load(&cdir);
        let mut versions = rollout::Versions::load(&cdir);
        let mut force = false;
        // REQ: CLU-013 — a rollout a restart interrupted starts again (the canary version is
        // published anew, to the canaries first).
        if let Some(a) = ro.active.take() {
            versions.set_outcome(a.version, rollout::outcome::SUPERSEDED, None);
            force = true;
            info!(
                seq = a.version.1,
                "cluster: the rollout in progress starts again after the restart"
            );
        }
        // REQ: CLU-013 — a pin survives failover: a replica promoted from a pinned version keeps
        // serving it, pinned.
        if ro.pinned.is_none()
            && let Some(m) = inherited.as_ref()
            && let Some(pin) = m.pinned.clone()
        {
            info!(to = ?pin.to, "cluster: the cluster is pinned: staying pinned as its primary");
            ro.pinned = Some(pin);
            if let Ok(b) = serde_json::to_vec_pretty(m) {
                let _ = write_atomic(&cdir.join(rollout::PINNED), &b);
            }
        }
        let stable = (last.epoch, last.seq);
        let stable_shared = std::fs::read(cdir.join("published-config.json")).unwrap_or_default();
        Some(Self {
            cluster,
            sources,
            emergency,
            cdir,
            state_path,
            last,
            inherited,
            key,
            store,
            acks_cache: None,
            nm_cache: None,
            grants_out: None,
            settled: None,
            first: true,
            force,
            ro,
            versions,
            guard: rollout::Guard::default(),
            last_guard: None,
            started: std::time::Instant::now(),
            stable,
            stable_shared,
            canary: None,
            skipped: None,
            waiting_since_ms: None,
            last_readings: None,
            last_failure: None,
            counts: std::collections::BTreeMap::new(),
            canaries_offline_since: None,
            gate_warned: None,
        })
    }

    /// REQ: DSC-919 (T42.1, CLU-010) - whether every member knows the registry IDs on `[[client]]`
    /// (health names a member that does not while it holds them back).
    fn ids_known(&self) -> bool {
        crate::upgrade_gate::enforce(Some(self.cluster.as_ref()), Feature::RegistryIds).is_ok()
    }

    /// REQ: DSC-919 (T31.10a, CLU-010) - whether every member knows `[[client]] owner`.
    fn owners_known(&self) -> bool {
        crate::upgrade_gate::enforce(Some(self.cluster.as_ref()), Feature::ClientOwners).is_ok()
    }

    /// The pinned manifest the primary serves, when pinned.
    fn pinned_manifest(&self) -> Option<ClusterManifest> {
        self.ro.pinned.as_ref()?;
        rollout::pinned_manifest(&self.cdir)
    }

    /// REQ: CLD-923, API-016, CLU-013 (T36.8a, ADR-1179 point 5, ADR-1235) - a pinned version's
    /// node-managed rows with the device keys and the sign-in providers of now. `None`: this node's
    /// own rows can't be read, and nothing must go out in their place.
    async fn with_rows_of_now(&mut self, pinned: Option<Vec<u8>>) -> Option<Option<Vec<u8>>> {
        if let Some(m) = &self.inherited
            && !seed_node_managed(&self.sources.config.load_full(), m)
        {
            // A promoted primary's own rows start as those it inherited. Until that worked they are
            // empty, and going out like that would take every provider away.
            return None;
        }
        export_node_managed(&self.sources, &mut self.nm_cache).await?;
        let (_, now, _) = self.nm_cache.as_ref()?;
        Some(crate::node_managed::with_rows_of_now(pinned, now))
    }

    /// A filter whose blobs are all in the store, as paths in the store.
    fn store_paths(&self, f: &FilterRef) -> Option<Vec<(String, PathBuf)>> {
        let s = self.store.as_ref()?;
        f.blobs
            .iter()
            .map(|b| {
                s.has(b)
                    .then(|| s.path(&b.hash).map(|p| (b.hash.clone(), p)))
                    .flatten()
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)] // one pass: content, metadata, users, acknowledgements
    async fn gather(&mut self) -> Gather {
        let cfg = self.sources.config.load_full();
        self.settle_removed(&cfg).await;
        let inherited = self.inherited.as_ref();
        // REQ: DSC-919 (T42.1) - the IDs held out of the shared configuration, for the blob.
        let mut shared_ids = Vec::new();
        // What to publish: this node's configuration and newest snapshot; an emergency
        // primary's last authoritative version unchanged; or a pinned version's content.
        let content = if self.emergency || self.ro.pinned.is_some() {
            let m = if self.emergency {
                inherited.cloned()
            } else {
                self.pinned_manifest()
            };
            let Some(m) = m else {
                if self.emergency {
                    error!(
                        "cluster: an emergency primary needs a version to keep, and this node never synced"
                    );
                    return Gather::Stop;
                }
                error!(
                    "cluster: the pinned version is missing ({}); not publishing",
                    rollout::PINNED
                );
                return Gather::Skip;
            };
            let Some(bytes) = self.store.as_ref().and_then(|s| s.read(&m.config).ok()) else {
                error!("cluster: the configuration to keep is missing from the blob store");
                return if self.emergency {
                    Gather::Stop
                } else {
                    Gather::Skip
                };
            };
            let filter = m.filter.as_ref().and_then(|f| {
                filter_paths(&cfg, f)
                    .or_else(|| self.store_paths(f))
                    .map(|p| (f.clone(), p))
            });
            (bytes, filter)
        } else {
            let mut shared_v = shared_part(&cfg);
            // REQ: DSC-919 (T42.1, CLU-010) - a member that does not know the registry IDs
            // refuses a device that carries one: the IDs stay out until every member knows
            // them, and travel in the node-managed blob meanwhile.
            if !self.ids_known() {
                shared_ids = crate::client_ids::strip_shared(&mut shared_v);
            }
            // REQ: DSC-919 (T31.10a, CLU-010) - nor one with an owner: the owners stay out until
            // every member knows the field (they are shown only, so a member shows none meanwhile).
            if !self.owners_known() {
                crate::client_ids::strip_owners(&mut shared_v);
            }
            let shared = serde_json::to_vec(&shared_v).unwrap_or_default();
            let compiled = self.sources.lists.load_full().and_then(|l| {
                l.compiled
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
            let filter = compiled
                .and_then(|c| {
                    let dir = data_dir(&cfg)
                        .join("snapshots")
                        .join(c.manifest.version.to_string());
                    filter_ref(&dir, &c.manifest)
                })
                // A newly promoted node serves the inherited snapshot until it compiles its own.
                .or_else(|| {
                    let f = inherited?.filter.as_ref()?;
                    filter_paths(&cfg, f).map(|p| (f.clone(), p))
                });
            (shared, filter)
        };
        let (shared, filter) = content;
        let config_hash = hash(&shared);
        let filter_version = filter.as_ref().map(|(f, _)| f.version);
        let nodes = self.cluster.identity.registry();
        let removed = self.cluster.identity.removed();
        let meta = self.cluster.identity.reload().meta;
        let (mut authority, failover) = (meta.config_authority, meta.failover);
        // REQ: CLU-003 (ADR-049) — a Git source makes the cluster GitOps-managed, and every
        // version names its commit.
        let source = git_source(&cfg);
        if source.is_some() {
            "gitops".clone_into(&mut authority);
            let _ = self.cluster.identity.save_authority("gitops");
        }
        // REQ: CLU-001 (T5.4c) — the trusted CAs travel with every version; a CA rotation
        // step is a new version.
        // REQ: CLU-001 (ADR-1143) - the bundle and the signing key are read together (under the
        // key-file lock), so a manifest names the CA that signed it first.
        let (id_now, key_now) = self.cluster.identity.reload_with_key();
        let ca_bundle = id_now.ca_pem.clone();
        // REQ: OBS-003 (review 04-05) — the cluster's level-1 hash key (an emergency primary
        // passes on the one it inherited).
        let privacy_key = if self.emergency {
            inherited.and_then(|m| m.privacy_key.clone())
        } else {
            crate::privacy::current_hex(data_dir(&cfg))
        };
        // REQ: CLU-001 (ADR-155) — the removed nodes are part of it too, but only once there are
        // any, so a cluster that never removed a node keeps the hash it had.
        let meta_hash = if removed.is_empty() {
            hash(
                &serde_json::to_vec(&(
                    &nodes,
                    &authority,
                    &failover,
                    &source,
                    &ca_bundle,
                    &privacy_key,
                ))
                .unwrap_or_default(),
            )
        } else {
            hash(
                &serde_json::to_vec(&(
                    &nodes,
                    &authority,
                    &failover,
                    &source,
                    &ca_bundle,
                    &privacy_key,
                    &removed,
                ))
                .unwrap_or_default(),
            )
        };
        // REQ: CLU-003 (T9.1, ADR-045) — users and tokens travel too (an emergency primary
        // keeps the last authoritative ones).
        let identities: Option<Vec<u8>> = if self.emergency {
            inherited
                .and_then(|m| m.identities.as_ref())
                .and_then(|b| self.store.as_ref().and_then(|s| s.read(b).ok()))
        } else {
            export_identities(&self.sources).await
        };
        let identities_hash = identities.as_deref().map(hash).unwrap_or_default();
        // REQ: OBS-014 (ADR-103) — acknowledged anomalies travel the same way. An emergency
        // primary passes on the set it inherited.
        let (acks, acks_hash) = if self.emergency {
            let a: Option<Vec<u8>> = inherited
                .and_then(|m| m.anomaly_acks.as_ref())
                .and_then(|b| self.store.as_ref().and_then(|s| s.read(b).ok()));
            let h = a.as_deref().map(hash).unwrap_or_default();
            (a, h)
        } else {
            let h = export_acks(&self.sources, &mut self.acks_cache)
                .await
                .unwrap_or_default();
            (self.acks_cache.as_ref().map(|(_, b, _)| b.clone()), h)
        };
        // REQ: CLU-015 (T23.10, ADR-903 §6) — the node-managed entries travel as one blob of
        // references. An emergency primary passes on the one it inherited, a pinned one the
        // pinned version's; otherwise this node's own rows (seeded from an inherited blob first).
        let (node_managed, node_managed_hash) = if self.emergency || self.ro.pinned.is_some() {
            let kept = if self.emergency {
                inherited.cloned()
            } else {
                self.pinned_manifest()
            };
            let b: Option<Vec<u8>> = kept
                .and_then(|m| m.node_managed)
                .and_then(|b| self.store.as_ref().and_then(|s| s.read(&b).ok()));
            let b = if self.emergency {
                b
            } else {
                match self.with_rows_of_now(b).await {
                    Some(b) => b,
                    None => return Gather::Skip, // the next pass tries again
                }
            };
            let h = b.as_deref().map(hash).unwrap_or_default();
            (b, h)
        } else {
            if let Some(m) = inherited {
                seed_node_managed(&cfg, m);
                // REQ: CLU-015 (T24.37) — adopted before this node exports its own rows.
                // REQ: CLU-015 (T24.40) - on the real merged base, never an empty config.
                let _ = managed_base_state(&self.sources.file_config.load_full());
            }
            let h = export_node_managed(&self.sources, &mut self.nm_cache)
                .await
                .unwrap_or_default();
            let blob = self.nm_cache.as_ref().map(|(_, b, _)| b.clone());
            // REQ: DSC-908 (ADR-1104 point 5) - the start-up hold keeps the locations out of the
            // blob too (the cache keeps the full export, so the release needs no new write).
            // REQ: DSC-919 (T42.1, CLU-010) - and the devices' IDs move to their own entries
            // while a member does not know them.
            let ids_known = self.ids_known();
            let owners_known = self.owners_known();
            // The IDs held out of the shared configuration need a blob to travel in.
            let blob = match blob {
                None if !ids_known && !shared_ids.is_empty() => {
                    Some(crate::node_managed::encode(&[]))
                }
                b => b,
            };
            match blob {
                Some(b) if crate::upgrade_gate::HOLD.active() || !ids_known || !owners_known => {
                    let mut held = b;
                    if crate::upgrade_gate::HOLD.active() {
                        held = crate::node_managed::strip_held(&held);
                        // REQ: API-918, CLU-010 - nor the rows with `_companions`.
                        if crate::upgrade_gate::HOLD
                            .held_features()
                            .contains(&Feature::CompanionCertificates)
                        {
                            held = crate::node_managed::hold_companions(&held);
                        }
                    }
                    if !ids_known {
                        held = crate::node_managed::strip_ids(&held, &shared_ids);
                    }
                    // REQ: DSC-919 (T31.10a, CLU-010) - an older member refuses a `client` row
                    // with an owner when it adopts the rows.
                    if !owners_known {
                        held = crate::client_ids::strip_owners_blob(&held);
                    }
                    let hh = hash(&held);
                    (Some(held), hh)
                }
                b => (b, h),
            }
        };
        let key = key_now.unwrap_or_else(|_| self.key.clone());
        Gather::Ready(Box::new(Gathered {
            shared,
            filter,
            config_hash,
            filter_version,
            nodes,
            removed,
            authority,
            failover,
            source,
            ca_bundle,
            privacy_key,
            meta_hash,
            identities,
            identities_hash,
            acks,
            acks_hash,
            node_managed,
            node_managed_hash,
            key,
        }))
    }

    /// REQ: API-906 (§8.5, ADR-1234) — makes up a rotation of the companion tokens that a removed node
    /// is owed, before the identities are read. Looks only when the list or the companions changed.
    async fn settle_removed(&mut self, cfg: &Config) {
        if self.emergency {
            return; // its identities reach nobody: the next primary settles it
        }
        let companions = cfg.companion.iter().map(|c| c.id.to_string()).collect();
        let now = (self.cluster.identity.removed(), companions);
        if self.settled.as_ref() == Some(&now) {
            return;
        }
        let src = Arc::clone(&self.sources);
        let done = tokio::task::spawn_blocking(move || crate::companion_keys::rotate_owed(&src));
        if done.await.unwrap_or(false) {
            self.settled = Some(now);
        }
    }

    /// The manifest for `g` as version `(epoch, seq)`, and the blobs it names (stored too).
    fn build(
        &self,
        g: &Gathered,
        epoch: u64,
        seq: u64,
        epoch_base: Option<(u64, u64)>,
        rollout_info: Option<wrendns_cluster::sync::RolloutInfo>,
    ) -> (ClusterManifest, HashMap<String, BlobSource>) {
        let mut blobs = HashMap::new();
        let config = blob_ref("config.json", &g.shared);
        if let Some(s) = &self.store {
            let _ = s.put(&config, &g.shared);
        }
        let _ = write_atomic(&self.cdir.join("published-config.json"), &g.shared);
        blobs.insert(
            config.hash.clone(),
            BlobSource::Bytes(Bytes::from(g.shared.clone())),
        );
        let put = |name: &str, bytes: &Option<Vec<u8>>, blobs: &mut HashMap<String, BlobSource>| {
            bytes.as_ref().map(|bytes| {
                let r = blob_ref(name, bytes);
                if let Some(s) = &self.store {
                    let _ = s.put(&r, bytes);
                }
                blobs.insert(
                    r.hash.clone(),
                    BlobSource::Bytes(Bytes::from(bytes.clone())),
                );
                r
            })
        };
        let identities = put("identities.json", &g.identities, &mut blobs);
        let anomaly_acks = put("anomaly-acks.json", &g.acks, &mut blobs);
        let node_managed = put(crate::node_managed::BLOB, &g.node_managed, &mut blobs);
        if let Some((_, paths)) = &g.filter {
            for (h, p) in paths {
                blobs.insert(h.clone(), BlobSource::File(p.clone()));
            }
        }
        let m = ClusterManifest {
            cluster_id: self.cluster.identity.meta.cluster_id.clone(),
            epoch,
            seq,
            created_ms: now_ms(),
            primary: self.cluster.identity.meta.node_id.clone(),
            config,
            filter: g.filter.as_ref().map(|(f, _)| f.clone()),
            nodes: g.nodes.clone(),
            removed: g.removed.clone(),
            authority: g.authority.clone(),
            base: epoch_base,
            emergency: self.emergency,
            failover: g.failover.clone(),
            schema: wrendns_cluster::sync::SCHEMA,
            source: g.source.clone(),
            ca_bundle: g.ca_bundle.clone(),
            identities,
            privacy_key: g.privacy_key.clone(),
            anomaly_acks,
            node_managed,
            rollout: rollout_info,
            // REQ: CLU-013 — every version published while pinned says so (and a promoted
            // node inherits the pin from it).
            pinned: self.ro.pinned.clone(),
        };
        (m, blobs)
    }

    /// The canary peers online now: connected, able to take part, and named by `spec`.
    fn canary_peers(&self, spec: &[String]) -> BTreeSet<String> {
        if spec.is_empty() {
            return BTreeSet::new();
        }
        let registry = self.cluster.identity.registry();
        self.cluster
            .members()
            .into_iter()
            .filter(|m| m.connected && m.rollouts)
            // REQ: CLU-009 (T24.33) — a witness holds no configuration: never a canary.
            .filter(|m| !registry.iter().any(|r| r.node_id == m.node_id && r.witness))
            .filter(|m| {
                let ephemeral = registry
                    .iter()
                    .any(|r| r.node_id == m.node_id && r.ephemeral);
                rollout::is_canary(spec, &m.node_id, &m.site, ephemeral)
            })
            .map(|m| m.node_id)
            .collect()
    }

    /// Whether `shared` differs from the stable version only in `[cluster.rollout]`: such a
    /// change is published at once (a bad canary set must be fixable).
    fn rollout_only(&self, shared: &[u8]) -> bool {
        let strip = |b: &[u8]| {
            let mut v: serde_json::Value = serde_json::from_slice(b).ok()?;
            v.as_object_mut()?.remove("cluster");
            Some(v)
        };
        match (strip(shared), strip(&self.stable_shared)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// The history entry for a manifest just published.
    fn entry(m: &ClusterManifest, outcome: &str) -> rollout::VersionEntry {
        rollout::VersionEntry {
            epoch: m.epoch,
            seq: m.seq,
            created_ms: m.created_ms,
            by: m.source.as_ref().map_or_else(
                || "this node's configuration".to_owned(),
                |s| {
                    format!(
                        "Git commit {}",
                        s.commit.chars().take(8).collect::<String>()
                    )
                },
            ),
            outcome: outcome.to_owned(),
            readings: None,
            config: m.config.clone(),
            filter: m.filter.clone(),
            identities: m.identities.clone(),
            acks: m.anomaly_acks.clone(),
            node_managed: m.node_managed.clone(),
            pinned_to: m.pinned.as_ref().map(|p| p.to),
            reason: m.pinned.as_ref().map(|p| p.reason.clone()),
        }
    }

    /// Records the published version, persists the state, and keeps the blobs the history,
    /// the inherited version, and the pin need (the snapshot's files hard-linked in).
    fn persist(&mut self, filter: Option<&(FilterRef, Vec<(String, PathBuf)>)>) {
        if let Ok(b) = serde_json::to_vec(&self.last)
            && let Err(e) = write_atomic(&self.state_path, &b)
        {
            warn!("cluster: can't record the published version: {e}");
        }
        let keep =
            usize::try_from(self.sources.config.load().cluster.rollout.history).unwrap_or(20);
        let trimmed = self.versions.entries.len() > keep;
        if trimmed {
            let extra = self.versions.entries.len() - keep;
            self.versions.entries.drain(..extra);
        }
        let _ = self.versions.save(&self.cdir);
        let _ = self.ro.save(&self.cdir);
        let Some(store) = &self.store else { return };
        if let Some((f, paths)) = filter {
            for b in &f.blobs {
                if let Some((_, p)) = paths.iter().find(|(h, _)| *h == b.hash)
                    && let Err(e) = store.link(b, p)
                {
                    warn!("cluster: can't keep {} for pinning: {e}", b.name);
                }
            }
        }
        let mut keep: Vec<BlobRef> = self.versions.protected();
        for m in self.inherited.iter().chain(self.pinned_manifest().as_ref()) {
            keep.extend(m.blobs().into_iter().cloned());
        }
        let refs: Vec<&BlobRef> = keep.iter().collect();
        store.retain(&refs);
    }

    /// One pass of the publisher at `epoch`: commands, gather, publish, tick. `false` when there
    /// is never anything to publish (the loop ends).
    async fn pass(&mut self, epoch: u64) -> bool {
        self.commands(epoch).await;
        // REQ: CLU-013 - a configuration write commits its rows to `state.db` and only then
        // reloads the live configuration, all under `config_writes`. A pass in between would
        // read the new rows next to the old live configuration and publish them as a stable
        // version, with no bake. So the pass takes the same lock for its gather and publish.
        // The lock is a FIFO queue, so a pass that finds a write in flight waits in line (after
        // running the rollout tick, so bake and guard timing don't wait) and gets the lock right
        // after the write holding it, however many writes follow. The wait is bounded by
        // `WRITE_GATE_MAX`: a write stuck that long stops holding the publisher back, and the
        // pass then publishes without the gate (one warning per episode). A write whose reload
        // fails ends too, and the stored rows are then published as they are: next to the live
        // configuration that did not take them, in a version that goes to every node without a
        // bake (the node is really in "saved but not applied"; a promoted primary adopts the
        // rows). An emergency or pinned primary reads no live state and doesn't wait.
        let sources = Arc::clone(&self.sources);
        let gate = if self.emergency || self.ro.pinned.is_some() {
            None
        } else if let Ok(g) = sources.config_writes.try_lock() {
            self.gate_warned = None;
            Some(g)
        } else {
            self.tick(epoch).await;
            if let Ok(g) = tokio::time::timeout(WRITE_GATE_MAX, sources.config_writes.lock()).await
            {
                self.gate_warned = None;
                Some(g)
            } else {
                if self.gate_warned.is_none() {
                    self.gate_warned = Some(std::time::Instant::now());
                    warn!(
                        "cluster: a configuration write has held the publish gate for over {WRITE_GATE_MAX:?}; publishing anyway"
                    );
                }
                None
            }
        };
        match self.gather().await {
            Gather::Ready(g) => self.publish(epoch, &g),
            Gather::Skip => {}
            Gather::Stop => return false,
        }
        drop(gate);
        self.tick(epoch).await;
        true
    }

    /// Publishes `g` if anything changed: to the canaries first when a rollout applies, else
    /// to every node.
    #[allow(clippy::too_many_lines)] // decide, build, sign, publish, record
    fn publish(&mut self, epoch: u64, g: &Gathered) {
        let new_epoch = epoch > self.last.epoch;
        let content_changed =
            self.force || g.config_hash != self.last.config || g.filter_version != self.last.filter;
        let changed = new_epoch
            || content_changed
            || g.meta_hash != self.last.meta
            || g.identities_hash != self.last.identities
            || g.acks_hash != self.last.acks
            || g.node_managed_hash != self.last.node_managed;
        // REQ: CLU-013 — while a version bakes, a change of users, tokens, or the member list
        // waits for the bake to end: a version for everyone now would carry the canary's
        // content.
        if self.ro.active.is_some() && !content_changed && !new_epoch {
            // REQ: API-917 (ADR-1237 point 7) — but not a companion's new address: the names that
            // companions set are no part of the version that bakes.
            self.publish_grants_beside(epoch, g);
            return;
        }
        if !(changed || self.first) {
            return;
        }
        // REQ: API-917 — a version that differs in nothing but the name grants takes the place of the one
        // before in the history, or addresses that change would push every configuration out of it.
        let parts = parted_grants(g);
        let grants_only = changed
            && !content_changed
            && !new_epoch
            && !self.first
            && g.meta_hash == self.last.meta
            && g.identities_hash == self.last.identities
            && g.acks_hash == self.last.acks
            && self
                .grants_out
                .as_ref()
                .is_some_and(|(grants, others)| *grants != parts.0 && *others == parts.1);
        let rcfg = self.sources.config.load().cluster.rollout.clone();
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        let mut mode = Mode::Stable;
        if content_changed
            && !self.emergency
            && self.ro.pinned.is_none()
            && !spec.is_empty()
            && !self.rollout_only(&g.shared)
        {
            let peers = self.canary_peers(&spec);
            if peers.is_empty() {
                if self.started.elapsed() < CANARY_GRACE {
                    self.waiting_since_ms.get_or_insert_with(now_ms);
                    return; // a canary may still reconnect
                }
                if self.skipped.is_none() {
                    self.count("skipped");
                    warn!(
                        "cluster: rollout skipped: no canary online; the change goes to every node"
                    );
                }
                self.skipped = Some("no canary online".to_owned());
            } else {
                self.skipped = None;
                mode = Mode::Canary(peers);
            }
        }
        self.waiting_since_ms = None;
        let base = self
            .inherited
            .as_ref()
            .map_or((self.last.epoch, self.last.seq), |m| (m.epoch, m.seq));
        // The epoch's base: set by its first manifest, then carried by every later one.
        let epoch_base = if new_epoch {
            Some(base)
        } else {
            self.last.base
        };
        let seq = if changed {
            self.last.seq.max(base.1) + 1
        } else {
            self.last.seq.max(1)
        };
        let now = now_ms();
        let rollout_info = match &mode {
            Mode::Canary(peers) => Some(wrendns_cluster::sync::RolloutInfo {
                stage: "canary".to_owned(),
                of: self.stable,
                started_ms: now,
                bake_secs: rcfg.bake_secs,
                canaries: peers.iter().cloned().collect(),
            }),
            Mode::Stable => None,
        };
        let (m, blobs) = self.build(g, epoch, seq, epoch_base, rollout_info);
        let signed = match Signed::sign(&m, &g.key) {
            Ok(s) => s,
            Err(e) => {
                error!("cluster: can't sign the configuration manifest: {e}");
                return;
            }
        };
        let to_canaries = matches!(mode, Mode::Canary(_));
        let to = match mode {
            Mode::Canary(peers) => {
                let n = peers.len();
                if !self.cluster.publish_canary_as(
                    epoch,
                    signed.clone(),
                    peers.clone(),
                    blobs.clone(),
                ) {
                    warn!(
                        epoch,
                        "cluster: no longer the primary of this epoch; not publishing"
                    );
                    return;
                }
                if let Some(old) = self.ro.active.take() {
                    self.versions
                        .set_outcome(old.version, rollout::outcome::SUPERSEDED, None);
                }
                let mut judged = peers.clone();
                judged.insert(self.cluster.identity.meta.node_id.clone());
                let bake_ms = u64::from(rcfg.bake_secs) * 1000;
                self.ro.active = Some(rollout::Active {
                    version: (epoch, seq),
                    stable: self.stable,
                    started_ms: now,
                    bake_secs: rcfg.bake_secs,
                    canaries: peers.into_iter().collect(),
                    before_pct: self.guard.pct(&judged, now.saturating_sub(bake_ms), now),
                });
                self.count("started");
                // The status shows the bake at once.
                self.last_guard = None;
                self.canary = Some(Canary {
                    manifest: m.clone(),
                    blobs,
                    shared: g.shared.clone(),
                    key: g.key.clone(),
                });
                self.versions
                    .record(Self::entry(&m, rollout::outcome::CANARY), usize::MAX);
                self.cluster.event(
                    "rollout_started",
                    &self.cluster.identity.meta.node_id,
                    format!(
                        "version {seq} to {n} canary node(s); everyone else after {} s if the guard passes",
                        rcfg.bake_secs
                    ),
                );
                rollout_marker(
                    "canary",
                    seq,
                    None,
                    format!("rollout: version {seq} to {n} canary node(s) first"),
                );
                format!(" to {n} canary node(s)")
            }
            Mode::Stable => {
                if !self.cluster.publish_as(epoch, signed, blobs) {
                    // The next pass finds the new role and waits.
                    warn!(
                        epoch,
                        "cluster: no longer the primary of this epoch; not publishing"
                    );
                    return;
                }
                if let Some(old) = self.ro.active.take() {
                    self.versions
                        .set_outcome(old.version, rollout::outcome::SUPERSEDED, None);
                }
                if grants_only {
                    self.versions.forget(self.stable);
                }
                self.stable = (epoch, seq);
                self.stable_shared.clone_from(&g.shared);
                self.canary = None;
                let outcome = if self.ro.pinned.is_some() {
                    rollout::outcome::PINNED_TO
                } else {
                    rollout::outcome::STABLE
                };
                self.versions.record(Self::entry(&m, outcome), usize::MAX);
                String::new()
            }
        };
        let commit = m
            .source
            .as_ref()
            .map(|s| s.commit.clone())
            .unwrap_or_default();
        // REQ: OBS-033 — the reload's marker gets this version's sequence (a new commit: Git).
        if changed && let Some(a) = crate::annotations::get() {
            let git = !commit.is_empty() && commit != self.cluster.local_state().source_commit;
            a.published(seq, git, now);
        }
        // REQ: CLU-013 — while a canary version bakes, the nodes waiting for it aren't behind.
        let canary_of = if self.ro.active.is_some() {
            self.stable.1
        } else {
            0
        };
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.source_commit = commit;
            l.canary_of = canary_of;
        });
        self.cluster.set_sync_status(|s| {
            s.epoch = m.epoch;
            s.seq = seq;
            s.created_ms = now;
            s.applied_ms = now;
            s.error = None;
        });
        if changed {
            info!(epoch, seq, filter = ?g.filter_version, emergency = self.emergency, "published cluster configuration{to}");
            self.cluster.event(
                "published",
                &self.cluster.identity.meta.node_id,
                format!(
                    "version {seq}{}{}{to}",
                    g.filter_version
                        .map_or(String::new(), |v| format!(", filter snapshot {v}")),
                    if new_epoch {
                        format!(" (epoch {epoch})")
                    } else {
                        String::new()
                    }
                ),
            );
        }
        self.last = Published {
            epoch,
            seq,
            config: g.config_hash.clone(),
            filter: g.filter_version,
            created_ms: now,
            meta: g.meta_hash.clone(),
            base: epoch_base,
            identities: g.identities_hash.clone(),
            acks: g.acks_hash.clone(),
            node_managed: g.node_managed_hash.clone(),
        };
        // REQ: API-917 — a canary version leaves the other nodes with the names they had: were some new in
        // it, the next pass takes them there.
        self.grants_out = Some(if to_canaries {
            let had = self.grants_out.take().map_or_else(String::new, |o| o.0);
            (had, parts.1)
        } else {
            parts
        });
        self.persist(g.filter.as_ref());
        self.first = false;
        self.force = false;
    }

    /// REQ: API-917, CLU-013 (ADR-1237 point 7; design section 4: "a rollout doesn't hold a new one") - while a
    /// version bakes, new name grants go out with both versions: the stable one for the nodes that
    /// wait, and the one that the canaries try. Nothing else of either changes, and the bake goes on.
    #[allow(clippy::too_many_lines)] // two versions, signed and recorded together
    fn publish_grants_beside(&mut self, epoch: u64, g: &Gathered) {
        let parts = parted_grants(g);
        if self
            .grants_out
            .as_ref()
            .is_none_or(|(grants, _)| *grants == parts.0)
        {
            return;
        }
        let (Some(store), Some(now), Some(canary)) =
            (&self.store, g.node_managed.as_deref(), &self.canary)
        else {
            return;
        };
        let Some(stable) = self
            .cluster
            .published()
            .and_then(|s| serde_json::from_slice::<ClusterManifest>(&s.json).ok())
        else {
            return;
        };
        let mut blobs = HashMap::new();
        let mut renewed = |mut m: ClusterManifest, seq: u64| {
            let old = match &m.node_managed {
                Some(b) => store.read(b).ok()?,
                None => crate::node_managed::encode(&[]),
            };
            let bytes =
                crate::node_managed::with_those_of(&old, now, crate::node_managed::companions_own);
            let r = blob_ref(crate::node_managed::BLOB, &bytes);
            let _ = store.put(&r, &bytes);
            blobs.insert(r.hash.clone(), BlobSource::Bytes(Bytes::from(bytes)));
            m.node_managed = Some(r);
            m.seq = seq;
            m.created_ms = now_ms();
            Some(m)
        };
        let seq = self.last.seq;
        let (Some(next), Some(mut tried)) = (
            renewed(stable, seq + 1),
            renewed(canary.manifest.clone(), seq + 2),
        ) else {
            warn!("cluster: the names that companions set wait for the rollout: a file is missing");
            return;
        };
        if let Some(r) = &mut tried.rollout {
            r.of = (epoch, seq + 1);
        }
        let signed =
            Signed::sign(&next, &g.key).and_then(|a| Ok((a, Signed::sign(&tried, &g.key)?)));
        let (a, b) = match signed {
            Ok(both) => both,
            Err(e) => {
                error!("cluster: can't sign the configuration manifest: {e}");
                return;
            }
        };
        if !self
            .cluster
            .publish_beside_canary_as(epoch, a, b, blobs.clone())
        {
            return; // the next pass finds the new role
        }
        let (was_stable, was_tried) = (self.stable, self.last.seq);
        self.versions.forget(was_stable);
        self.versions.forget((epoch, was_tried));
        self.versions
            .record(Self::entry(&next, rollout::outcome::STABLE), usize::MAX);
        self.versions
            .record(Self::entry(&tried, rollout::outcome::CANARY), usize::MAX);
        self.stable = (epoch, seq + 1);
        if let Some(a) = &mut self.ro.active {
            a.version = (epoch, seq + 2);
            a.stable = self.stable;
        }
        if let Some(c) = &mut self.canary {
            c.manifest = tried;
            c.key.clone_from(&g.key);
            c.blobs.extend(blobs);
        }
        // When something else waits for the bake too, `node_managed` stays that of the version before: it
        // then still differs, and goes out afterwards, as it always did.
        if self.grants_out.as_ref().is_some_and(|(_, o)| *o == parts.1) {
            self.last.node_managed.clone_from(&g.node_managed_hash);
        }
        self.last.seq = seq + 2;
        self.last.created_ms = now_ms();
        self.grants_out = Some((parts.0, self.grants_out.take().map_or(parts.1, |o| o.1)));
        self.cluster.set_local(|l| {
            l.applied_seq = seq + 2;
            l.canary_of = seq + 1;
        });
        self.cluster.set_sync_status(|s| {
            s.seq = seq + 2;
            s.created_ms = now_ms();
            s.applied_ms = now_ms();
        });
        info!(
            stable = seq + 1,
            canary = seq + 2,
            "cluster: the names that companions set changed during a rollout"
        );
        self.persist(None);
    }

    /// What the primary knows of every node now (the rollout's inputs).
    fn samples(&self) -> Vec<rollout::Sample> {
        let me = self.cluster.local_state();
        let mut v = vec![rollout::Sample {
            node: self.cluster.identity.meta.node_id.clone(),
            qps: me.qps,
            servfail_permille: me.servfail_permille,
            ready: me.ready,
            connected: true,
            applied_seq: self.last.seq,
            sync_error: None,
            probe_failing: me.probe_failing,
        }];
        // REQ: CLU-009 (T24.33) — a witness has no configuration version and serves no DNS: the
        // rollout's nodes leave it out.
        let registry = self.cluster.identity.registry();
        v.extend(
            self.cluster
                .members()
                .into_iter()
                .filter(|m| !registry.iter().any(|r| r.node_id == m.node_id && r.witness))
                .map(|m| rollout::Sample {
                    node: m.node_id,
                    qps: m.qps,
                    servfail_permille: m.servfail_permille,
                    ready: m.ready,
                    connected: m.connected,
                    applied_seq: m.applied_seq,
                    sync_error: (!m.sync_error.is_empty()).then_some(m.sync_error),
                    probe_failing: m.probe_failing,
                }),
        );
        v
    }

    /// Every few seconds: the guard's samples, its verdict on a version baking, and the status.
    async fn tick(&mut self, epoch: u64) {
        if self.last_guard.is_some_and(|t| t.elapsed() < GUARD_EVERY) {
            return;
        }
        self.last_guard = Some(std::time::Instant::now());
        let now = now_ms();
        let samples = self.samples();
        self.guard.observe(now, &samples);
        let rcfg = self.sources.config.load().cluster.rollout.clone();
        // REQ: CLU-013 — canaries set and none online: changes skip the bake (rollout_stuck).
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        if spec.is_empty() || !self.canary_peers(&spec).is_empty() {
            self.canaries_offline_since = None;
        } else {
            self.canaries_offline_since.get_or_insert(now);
        }
        if let Some(a) = self.ro.active.clone() {
            let mut judged: BTreeSet<String> = a.canaries.iter().cloned().collect();
            judged.insert(self.cluster.identity.meta.node_id.clone());
            match self.guard.verdict(&a, &rcfg, now, &samples, &judged) {
                rollout::Verdict::Baking => {
                    let (answers, servfails) = self.guard.share(&judged, a.started_ms, now);
                    self.last_readings = Some(rollout::Readings {
                        before_pct: a.before_pct,
                        after_pct: (answers > 0.0).then(|| servfails / answers * 100.0),
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        answers: answers as u64,
                        reason: None,
                    });
                }
                rollout::Verdict::Pass(r) => {
                    let _ = self.promote(epoch, r, "the guard");
                }
                rollout::Verdict::Fail(r) => {
                    let reason = r
                        .reason
                        .clone()
                        .unwrap_or_else(|| "the guard failed".into());
                    warn!(seq = a.version.1, "cluster: rollout failed: {reason}");
                    self.cluster.event(
                        "rollout_failed",
                        &self.cluster.identity.meta.node_id,
                        format!("version {}: {reason}", a.version.1),
                    );
                    rollout_marker(
                        "failed",
                        a.version.1,
                        None,
                        format!(
                            "rollout of version {} failed and was pinned back: {reason}",
                            a.version.1
                        ),
                    );
                    self.last_readings = Some(r.clone());
                    self.last_failure = Some(rollout::Failure {
                        version: a.version,
                        reason: reason.clone(),
                        at_ms: now,
                    });
                    self.count("failed");
                    let _ = self
                        .pin(
                            epoch,
                            a.stable,
                            "the guard",
                            &reason,
                            rollout::outcome::FAILED,
                            Some(r),
                        )
                        .await;
                }
            }
        }
        self.report(&rcfg, &samples);
    }

    /// The status the API shows.
    fn report(&self, rcfg: &wrendns_config::RolloutConfig, samples: &[rollout::Sample]) {
        let spec: Vec<String> = rcfg.canaries.iter().map(ToString::to_string).collect();
        let registry = self.cluster.identity.registry();
        let members = self.cluster.members();
        let nodes = samples
            .iter()
            .map(|s| {
                let site = members.iter().find(|m| m.node_id == s.node).map_or_else(
                    || self.cluster.identity.meta.site.clone(),
                    |m| m.site.clone(),
                );
                let ephemeral = registry.iter().any(|r| r.node_id == s.node && r.ephemeral);
                rollout::NodeRow {
                    canary: self.ro.active.as_ref().map_or_else(
                        || rollout::is_canary(&spec, &s.node, &site, ephemeral),
                        |a| a.canaries.contains(&s.node),
                    ),
                    node: s.node.clone(),
                    site,
                    applied_seq: s.applied_seq,
                    ready: s.ready,
                    connected: s.connected,
                    servfail_permille: s.servfail_permille,
                }
            })
            .collect();
        self.sources.rollout.set_status(rollout::Status {
            primary: true,
            emergency: self.emergency,
            canaries: spec,
            bake_secs: rcfg.bake_secs,
            stable: self.stable,
            active: self.ro.active.clone(),
            readings: self.last_readings.clone(),
            pinned: self.ro.pinned.clone(),
            nodes,
            skipped: self.skipped.clone(),
            waiting_since_ms: self.waiting_since_ms,
            canaries_offline_since_ms: self.canaries_offline_since,
            last_failure: self.last_failure.clone(),
            counts: self.counts.clone(),
        });
    }

    fn count(&mut self, outcome: &str) {
        *self.counts.entry(outcome.to_owned()).or_default() += 1;
    }

    /// The canary version to everyone (the guard passed, or an operator said so).
    fn promote(&mut self, epoch: u64, readings: rollout::Readings, by: &str) -> rollout::Reply {
        let Some(active) = self.ro.active.clone() else {
            return Err((
                wrendns_api::problem::Code::NoRollout,
                "no version is baking".into(),
            ));
        };
        let Some(canary) = self.canary.take() else {
            return Err((
                wrendns_api::problem::Code::NoRollout,
                "the canary version is gone".into(),
            ));
        };
        // The same content as a new version for everyone, marked stable: versions never go
        // backwards, and no node keeps a manifest that says "canary" after the bake.
        let now = now_ms();
        let seq = self.last.seq + 1;
        let mut next = canary.manifest.clone();
        next.seq = seq;
        next.created_ms = now;
        next.rollout = None;
        let signed = match Signed::sign(&next, &canary.key) {
            Ok(s) => s,
            Err(e) => {
                self.canary = Some(canary);
                return Err((
                    wrendns_api::problem::Code::Internal,
                    format!("signing: {e}"),
                ));
            }
        };
        if !self.cluster.publish_as(epoch, signed, canary.blobs) {
            return Err((
                wrendns_api::problem::Code::Conflict,
                "this node isn't the primary of the epoch any more".into(),
            ));
        }
        self.versions.set_outcome(
            active.version,
            rollout::outcome::PROMOTED,
            Some(readings.clone()),
        );
        let mut entry = Self::entry(&next, rollout::outcome::STABLE);
        entry.by = format!("version {} promoted ({by})", active.version.1);
        self.versions.record(entry, usize::MAX);
        self.stable = (epoch, seq);
        self.stable_shared = canary.shared;
        self.ro.active = None;
        self.last_readings = Some(readings);
        self.last.seq = seq;
        self.last.created_ms = now;
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.canary_of = 0;
        });
        self.cluster.set_sync_status(|s| {
            s.seq = seq;
            s.created_ms = now;
            s.applied_ms = now;
        });
        self.count("promoted");
        self.cluster.event(
            "rollout_promoted",
            &self.cluster.identity.meta.node_id,
            format!("version {} to every node as {seq} ({by})", active.version.1),
        );
        rollout_marker(
            "promoted",
            seq,
            None,
            format!(
                "rollout: version {} to every node as {seq} ({by})",
                active.version.1
            ),
        );
        info!(
            seq,
            canary = active.version.1,
            "cluster: rollout promoted ({by})"
        );
        self.persist(None);
        Ok(format!(
            "version {}.{} goes to every node (as {}.{seq})",
            active.version.0, active.version.1, epoch
        ))
    }

    /// REQ: CLU-013 — pins the cluster to `to`: a new version serving `to`'s content, on every
    /// node and on this one, until unpinned. A rollout in progress ends with `outcome`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // check, build, publish, apply
    async fn pin(
        &mut self,
        epoch: u64,
        to: (u64, u64),
        by: &str,
        reason: &str,
        outcome: &str,
        readings: Option<rollout::Readings>,
    ) -> rollout::Reply {
        use wrendns_api::problem::Code;
        if self.emergency {
            return Err((
                Code::Conflict,
                "an emergency primary doesn't publish new versions".into(),
            ));
        }
        let Some(entry) = self.versions.find(to).cloned() else {
            return Err((
                Code::VersionUnknown,
                format!("version {}.{} isn't among the kept versions", to.0, to.1),
            ));
        };
        let Some(store) = self.store.clone() else {
            return Err((Code::Internal, "the blob store isn't open".into()));
        };
        if let Some(b) = entry.blobs().iter().find(|b| !store.has(b)) {
            return Err((
                Code::VersionBlobsMissing,
                format!(
                    "version {}.{}'s file {} is no longer kept",
                    to.0, to.1, b.name
                ),
            ));
        }
        let Gather::Ready(mut g) = self.gather().await else {
            return Err((Code::Internal, "nothing to publish".into()));
        };
        let Ok(shared) = store.read(&entry.config) else {
            return Err((
                Code::VersionBlobsMissing,
                "the version's configuration is missing".into(),
            ));
        };
        g.config_hash.clone_from(&entry.config.hash);
        g.shared = shared;
        g.filter = entry
            .filter
            .as_ref()
            .and_then(|f| self.store_paths(f).map(|p| (f.clone(), p)));
        g.filter_version = entry.filter.as_ref().map(|f| f.version);
        // REQ: CLU-013 (fork #200) — take the target version's node-managed rows, not the current
        // store's (or the previous pin's), so a promoted primary adopts the pinned version's rows.
        let rows = match &entry.node_managed {
            Some(b) => Some(store.read(b).map_err(|_| {
                (
                    Code::VersionBlobsMissing,
                    "the version's node-managed rows are missing".to_owned(),
                )
            })?),
            None => None,
        };
        g.node_managed = self.with_rows_of_now(rows).await.ok_or_else(|| {
            (
                Code::Unavailable,
                "this node's sign-in providers and device keys can't be read; nothing was pinned"
                    .to_owned(),
            )
        })?;
        g.node_managed_hash = g.node_managed.as_deref().map(hash).unwrap_or_default();
        let pin = PinInfo {
            to,
            since_ms: now_ms(),
            by: by.to_owned(),
            reason: reason.to_owned(),
        };
        let previous_pin = self.ro.pinned.replace(pin.clone());
        let seq = self.last.seq + 1;
        let (m, blobs) = self.build(&g, epoch, seq, self.last.base, None);
        let signed = match Signed::sign(&m, &g.key) {
            Ok(s) => s,
            Err(e) => {
                self.ro.pinned = previous_pin;
                return Err((Code::Internal, format!("signing: {e}")));
            }
        };
        if !self.cluster.publish_as(epoch, signed, blobs) {
            self.ro.pinned = previous_pin;
            return Err((
                Code::Conflict,
                "this node isn't the primary of the epoch any more".into(),
            ));
        }
        if let Some(a) = self.ro.active.take() {
            self.versions.set_outcome(a.version, outcome, readings);
        }
        self.canary = None;
        if let Ok(b) = serde_json::to_vec_pretty(&m) {
            let _ = write_atomic(&self.cdir.join(rollout::PINNED), &b);
        }
        self.versions
            .record(Self::entry(&m, rollout::outcome::PINNED_TO), usize::MAX);
        self.stable = (epoch, seq);
        self.stable_shared.clone_from(&g.shared);
        let now = now_ms();
        self.last = Published {
            epoch,
            seq,
            config: g.config_hash.clone(),
            filter: g.filter_version,
            created_ms: now,
            meta: g.meta_hash.clone(),
            base: self.last.base,
            identities: g.identities_hash.clone(),
            acks: g.acks_hash.clone(),
            node_managed: g.node_managed_hash.clone(),
        };
        self.cluster.set_local(|l| {
            l.applied_seq = seq;
            l.canary_of = 0;
        });
        self.persist(None);
        self.cluster.event(
            "pinned",
            &self.cluster.identity.meta.node_id,
            format!("to version {}.{} by {by}: {reason}", to.0, to.1),
        );
        warn!(to = ?to, by, reason, "cluster: pinned");
        apply_pin_locally(&self.sources, &store, &m).await;
        Ok(format!(
            "pinned to version {}.{} (published as {seq})",
            to.0, to.1
        ))
    }

    /// REQ: CLU-013 — unpins: this node serves its own configuration again, and the next pass
    /// publishes it (through a rollout when canaries are set).
    async fn unpin(&mut self, by: &str) -> rollout::Reply {
        if self.ro.pinned.take().is_none() {
            return Err((
                wrendns_api::problem::Code::Conflict,
                "the cluster isn't pinned".into(),
            ));
        }
        let _ = std::fs::remove_file(self.cdir.join(rollout::PINNED));
        let _ = self.ro.save(&self.cdir);
        self.force = true;
        self.cluster.event(
            "unpinned",
            &self.cluster.identity.meta.node_id,
            format!("by {by}"),
        );
        info!(by, "cluster: unpinned");
        unapply_pin_locally(&self.sources).await;
        Ok("unpinned: the current configuration is published again".to_owned())
    }

    /// The operators' commands queued since the last pass.
    async fn commands(&mut self, epoch: u64) {
        while let Some((cmd, reply)) = self.sources.rollout.next() {
            let what = match &cmd {
                rollout::Cmd::Promote { .. } => None,
                rollout::Cmd::Abort { .. } => Some("aborted"),
                rollout::Cmd::Pin { .. } => Some("pinned"),
                rollout::Cmd::Unpin { .. } => Some("unpinned"),
            };
            let who = match &cmd {
                rollout::Cmd::Promote { by }
                | rollout::Cmd::Abort { by }
                | rollout::Cmd::Pin { by, .. }
                | rollout::Cmd::Unpin { by } => by.clone(),
            };
            let r = match cmd {
                rollout::Cmd::Promote { by } => {
                    let r = self.last_readings.clone().unwrap_or_default();
                    self.promote(epoch, r, &format!("promoted by {by}"))
                }
                rollout::Cmd::Abort { by } => match self.ro.active.clone() {
                    Some(a) => {
                        self.pin(
                            epoch,
                            a.stable,
                            &by,
                            &format!("aborted by {by}"),
                            rollout::outcome::ABORTED,
                            self.last_readings.clone(),
                        )
                        .await
                    }
                    None => Err((
                        wrendns_api::problem::Code::NoRollout,
                        "no version is baking".into(),
                    )),
                },
                rollout::Cmd::Pin { to, by, reason } => {
                    self.pin(epoch, to, &by, &reason, rollout::outcome::ABORTED, None)
                        .await
                }
                rollout::Cmd::Unpin { by } => self.unpin(&by).await,
            };
            if let (Ok(done), Some(w)) = (&r, what) {
                self.count(w);
                // REQ: OBS-033 — operators' rollout commands are markers too.
                rollout_marker(w, self.last.seq, Some(who), format!("rollout: {done}"));
            }
            // The status shows the outcome before the answer goes back.
            let rcfg = self.sources.config.load().cluster.rollout.clone();
            let samples = self.samples();
            self.report(&rcfg, &samples);
            let _ = reply.send(r);
        }
    }
}

/// REQ: OBS-033 — a `rollout.stage` marker on the primary.
fn rollout_marker(stage: &str, seq: u64, actor: Option<String>, summary: String) {
    crate::annotations::record(wrendns_api::model::Annotation {
        stage: Some(stage.to_owned()),
        version: Some(seq.to_string()),
        actor,
        href: Some("#/cluster?tab=rollouts".into()),
        ..crate::annotations::marker("rollout.stage", crate::annotations::now_ms(), summary)
    });
}

/// REQ: CLU-013 — this node serves the pinned version: its snapshot (installed beside the
/// compiled ones, under `snapshots/pinned-<version>`, which no compile prunes) and, through
/// the reload, its configuration (`replication::effective` reads `pinned.json`).
async fn apply_pin_locally(sources: &Arc<Sources>, store: &BlobStore, m: &ClusterManifest) {
    let cfg = sources.config.load_full();
    if let Some(f) = &m.filter {
        let dir = data_dir(&cfg)
            .join("snapshots")
            .join(format!("pinned-{}", f.version));
        let installed = (|| -> Result<(), String> {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            for b in &f.blobs {
                if !safe_name(&b.name) {
                    return Err(format!("unsafe blob name `{}`", b.name));
                }
                let src = store.path(&b.hash).ok_or("bad blob hash")?;
                let dst = dir.join(&b.name);
                if std::fs::hard_link(&src, &dst).is_err() {
                    std::fs::copy(&src, &dst).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        })();
        match installed {
            Ok(()) => {
                sources
                    .pipeline
                    .filter_pin
                    .store(Some(Arc::new(dir.clone())));
                Publisher::new(Arc::clone(&sources.pipeline)).publish(dir);
            }
            Err(e) => error!("cluster: can't install the pinned snapshot: {e}"),
        }
    }
    reload_now(sources).await;
}

/// Back to this node's own snapshot (the newest compiled) and configuration.
async fn unapply_pin_locally(sources: &Arc<Sources>) {
    let cfg = sources.config.load_full();
    let snapshots = data_dir(&cfg).join("snapshots");
    sources.pipeline.filter_pin.store(None);
    let newest = std::fs::read_dir(&snapshots)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let v = e.file_name().to_str()?.parse::<u64>().ok()?;
            e.path().join(MANIFEST).is_file().then(|| (v, e.path()))
        })
        .max_by_key(|(v, _)| *v);
    if let Some((_, dir)) = newest {
        Publisher::new(Arc::clone(&sources.pipeline)).publish(dir);
    }
    for e in std::fs::read_dir(&snapshots)
        .into_iter()
        .flatten()
        .flatten()
    {
        if e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("pinned-"))
        {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    reload_now(sources).await;
}

/// Reloads the configuration and waits for it (bounded).
async fn reload_now(sources: &Sources) {
    let (tx, rx) = oneshot::channel();
    if sources.reload.send(tx).await.is_ok() {
        let _ = tokio::time::timeout(Duration::from_secs(15), rx).await;
    }
}

/// Primary side (CLU-003, CLU-013): republishes whenever the shared configuration or the
/// snapshot changes, to the canary nodes first when `[cluster.rollout] canaries` names some
/// that are online, then to everyone once the guard passes. An emergency primary (ADR-048)
/// republishes the last authoritative version once, in its new epoch, and never changes it; a
/// pinned cluster publishes the pinned version's content until it's unpinned.
async fn publish_loop(
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    mut stop: watch::Receiver<bool>,
    emergency: bool,
) {
    let Some(mut p) = Primary::open(Arc::clone(&cluster), Arc::clone(&sources), emergency) else {
        return;
    };
    // REQ: CLU-013 — a pinned primary serves the pinned version from the start.
    if let (Some(m), Some(store)) = (p.pinned_manifest(), p.store.clone()) {
        apply_pin_locally(&sources, &store, &m).await;
    }
    loop {
        // REQ: CLU-005 — in automatic failover, publish only while the lease holds (ADR-056).
        // ADR-049 — with a Git source, nothing is published before the first good commit.
        let git_waiting = {
            let c = sources.config.load();
            c.cluster.git.is_some()
                && crate::gitsource::status(&c)
                    .and_then(|s| s.commit)
                    .is_none()
        };
        // ADR-051 — the role and epoch together: a node fenced since the check above must not
        // publish (least of all in the new primary's epoch); `publish_as` checks again.
        let (role, epoch) = cluster.role();
        if !cluster.may_publish()
            || git_waiting
            || !matches!(role, node::Role::Primary | node::Role::Emergency)
        {
            // REQ: CLU-013 — a node that stopped publishing doesn't report a rollout.
            if sources.rollout.status().primary {
                sources.rollout.set_status(rollout::Status::default());
            }
            tokio::select! {
                r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
                () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
            }
            continue;
        }
        if !p.pass(epoch).await {
            return;
        }
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(PUBLISH_EVERY) => {}
        }
    }
}

/// REQ: CLU-008 — what this node reports in its heartbeats: queries per second and SERVFAIL
/// share over the last minute, upstream p90 this hour, readiness, uptime, and (T6.14) where it
/// runs in Kubernetes, when it started, and its cache. Every 5 s, off the query path (the
/// aggregator's data and the cache's counters).
async fn serving_loop(
    cluster: Arc<Cluster>,
    sources: Arc<Sources>,
    mut stop: watch::Receiver<bool>,
) {
    use wrendns_telemetry::agg::{HourSel, LatencyKey, Resolution};
    let (kube_node, pod) = kube_names(|k| std::env::var(k).ok());
    let started_ms =
        now_ms().saturating_sub(u64::try_from(sources.started.elapsed().as_millis()).unwrap_or(0));
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (total, servfail, cache, p90) = {
            let agg = sources.pipeline.telemetry.aggregates();
            let mut cache = CacheAnswers::default();
            let (t, s) = agg
                .series(Resolution::Second, now.saturating_sub(60), now)
                .iter()
                .fold((0u64, 0u64), |(t, s), (_, c)| {
                    cache.add(&c.status);
                    (t + u64::from(c.total), s + u64::from(c.rcode[2]))
                });
            (
                t,
                s,
                cache,
                agg.latency(LatencyKey::StageUpstream, HourSel::Current)
                    .map_or(0, |p| p.p90),
            )
        };
        // REQ: OPS-010 — heartbeats say whether it *serves* DNS: a node in maintenance does
        // (it only asks balancers to stop sending), and carries its window separately.
        let ready = sources.readiness.serving();
        let uptime = sources.started.elapsed().as_secs();
        let host = sources.host.latest();
        let cache_hit_permille = hit_permille(cache.hits, cache.misses);
        let cache_entries = u64::try_from(sources.cache.stats().entries).ok();
        cluster.set_local(|l| {
            l.qps = total / 60;
            l.queries_last_minute = total;
            l.servfail_permille =
                u32::try_from((servfail * 1000).checked_div(total).unwrap_or(0)).unwrap_or(1000);
            l.p90_us = p90;
            l.ready = ready;
            l.uptime_s = uptime;
            l.host = host;
            l.kube_node.clone_from(&kube_node);
            l.pod.clone_from(&pod);
            l.started_ms = started_ms;
            l.cache_entries = cache_entries;
            l.cache_hit_permille = cache_hit_permille;
        });
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
}

/// REQ: CLU-008 (T6.14) — the Kubernetes node and pod this process runs in: the chart passes
/// them through the downward API (`WRENDNS_KUBE_NODE`, `WRENDNS_POD`); in a pod without them,
/// the pod name is the host name. Both are empty outside Kubernetes.
fn kube_names(env: impl Fn(&str) -> Option<String>) -> (String, String) {
    let get = |k: &str| {
        env(k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let node = get("WRENDNS_KUBE_NODE").unwrap_or_default();
    let pod = get("WRENDNS_POD")
        .or_else(|| get("KUBERNETES_SERVICE_HOST").and_then(|_| get("HOSTNAME")))
        .unwrap_or_default();
    (node, pod)
}

/// Hits per thousand lookups; none without lookups.
/// REQ: CLU-008 — a node's answers that looked in the cache, as the dashboard counts them: fresh
/// hits and expired answers served (refreshed in the background, or stale because upstreams
/// failed) are hits; forwarded answers and SERVFAILs from the upstreams are misses. The cache's
/// own counters call every expired entry a miss, so the Cluster page disagreed with the
/// dashboard (2026-10-14 review: resolvers 0 %).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CacheAnswers {
    hits: u64,
    misses: u64,
}

impl CacheAnswers {
    fn add(&mut self, status: &[u32; wrendns_telemetry::N_STATUS]) {
        use wrendns_telemetry::Status;
        let n = |s: Status| u64::from(status[s as usize]);
        self.hits += n(Status::Cached) + n(Status::Refreshed) + n(Status::Stale);
        self.misses += n(Status::Forwarded) + n(Status::ServFail);
    }
}

fn hit_permille(hits: u64, misses: u64) -> Option<u32> {
    let looked = hits.checked_add(misses)?;
    (looked > 0).then(|| u32::try_from(hits.saturating_mul(1000) / looked).unwrap_or(1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-908 (ADR-1104 point 5) - what a primary publishes while the start-up hold stands:
    /// neither the shared configuration nor the node-managed blob carries a location or a pin, and
    /// both do once the hold ends.
    #[tokio::test]
    #[allow(clippy::many_single_char_names)]
    async fn dsc_908_gather_during_the_hold_publishes_no_locations() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let (s, _, v) = h
            .call(
                "PUT",
                "/api/v1/locations/lab",
                Some(&serde_json::json!({"networks": ["198.51.100.0/24"]})),
            )
            .await;
        assert_eq!(s, axum::http::StatusCode::OK, "{v}");
        let (s, _, v) = h
            .call(
                "PUT",
                "/api/v1/clients/laptop",
                Some(&serde_json::json!({"match": ["192.0.2.9"], "kind": "tv", "location": "lab"})),
            )
            .await;
        assert_eq!(s, axum::http::StatusCode::OK, "{v}");
        let mut c = (*h.src.config.load_full()).clone();
        assert_eq!(c.location.len(), 1);
        assert!(crate::upgrade_gate::HOLD.at_start(&mut c, true, false));
        h.src.config.store(Arc::new(c));
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let Gather::Ready(g) = p.gather().await else {
            panic!("nothing to publish");
        };
        let shared = String::from_utf8_lossy(&g.shared).into_owned();
        assert!(!shared.contains("\"lab\""), "{shared}");
        let blob = crate::node_managed::parse_shared(&g.node_managed.clone().unwrap())
            .unwrap()
            .unwrap();
        assert!(
            blob.iter().any(|e| e.kind == crate::managed::LOCATION),
            "the rows travel as their own kind: {blob:?}"
        );
        let dev = blob
            .iter()
            .find(|e| e.name == "laptop" && e.kind == crate::managed::CLIENT)
            .unwrap();
        assert!(dev.body.get("location").is_none(), "{dev:?}");
        assert!(
            blob.iter()
                .any(|e| e.kind == crate::node_managed::LOCATION_PIN && e.name == "laptop"),
            "{blob:?}"
        );
        // The hold ends: the same blob carries them again.
        crate::upgrade_gate::HOLD.clear();
        let Gather::Ready(g) = p.gather().await else {
            panic!("nothing to publish");
        };
        let blob = crate::node_managed::parse_shared(&g.node_managed.unwrap())
            .unwrap()
            .unwrap();
        assert!(
            blob.iter()
                .all(|e| e.kind != crate::node_managed::LOCATION_PIN),
            "the pin is on its row again: {blob:?}"
        );
        assert!(
            blob.iter().any(|e| e.kind == crate::managed::LOCATION),
            "{blob:?}"
        );
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-003, CLU-013 - a stored change and the live configuration that applies it go out as
    /// one version: while a configuration write holds the write lock (committed to `state.db`, the
    /// reload not yet done), the publisher waits for it, so no version carries the new rows next
    /// to the old live configuration. The pass publishes once the write has ended.
    #[tokio::test]
    async fn clu_013_no_publish_between_a_stored_change_and_its_reload() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let (_, epoch) = new.primary.role();
        assert!(p.pass(epoch).await);
        let seq = p.last.seq;
        // A write has committed its row and waits for the reload: the lock is held.
        let write = h.src.config_writes.lock().await;
        let state = Arc::clone(h.auth.state());
        let before = state.config_version().unwrap();
        state
            .put_managed(
                crate::managed::LOCATION,
                "lab",
                r#"{"networks":["198.51.100.0/24"]}"#,
                None,
                None,
                1,
                "test",
            )
            .unwrap();
        assert!(state.config_version().unwrap() > before);
        let started = std::time::Instant::now();
        let (ok, ()) = tokio::join!(p.pass(epoch), async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(write);
        });
        assert!(ok);
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "the pass waited for the write to end"
        );
        assert_eq!(
            p.last.seq,
            seq + 1,
            "the change is published once, after the write"
        );
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-013 - a write that holds the lock for over `WRITE_GATE_MAX` stops holding the
    /// publisher back: the pass then publishes without the lock, and goes on.
    #[tokio::test(start_paused = true)]
    async fn clu_013_a_stuck_write_holds_the_publisher_back_for_a_bounded_time() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let (_, epoch) = new.primary.role();
        assert!(p.pass(epoch).await);
        let seq = p.last.seq;
        let _stuck = h.src.config_writes.lock().await;
        h.auth
            .state()
            .put_managed(
                crate::managed::LOCATION,
                "lab",
                r#"{"networks":["198.51.100.0/24"]}"#,
                None,
                None,
                1,
                "test",
            )
            .unwrap();
        let t0 = tokio::time::Instant::now();
        assert!(p.pass(epoch).await);
        assert!(t0.elapsed() >= WRITE_GATE_MAX, "it waited the whole bound");
        assert!(p.gate_warned.is_some(), "and said so once");
        assert!(p.last.seq > seq, "then it published without the lock");
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-003, CLU-013 - through the real write path: a PUT that changes a stored row is
    /// published together with the live configuration that applies it, as one version, while the
    /// publisher passes run all the time (no version carries the new rows next to the old live
    /// configuration), and the write lock is held until the reload answers.
    #[tokio::test]
    async fn clu_013_a_write_through_the_api_goes_out_as_one_version() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let (_, epoch) = new.primary.role();
        assert!(p.pass(epoch).await);
        let (seq, config, rows) = (
            p.last.seq,
            p.last.config.clone(),
            p.last.node_managed.clone(),
        );
        let body = serde_json::json!({"networks": ["198.51.100.0/24"]});
        let write = h.call("PUT", "/api/v1/locations/lab", Some(&body));
        tokio::pin!(write);
        let mut answer = None;
        let mut versions = Vec::new();
        let mut after = 0;
        while after < 20 {
            if answer.is_none() {
                tokio::select! {
                    r = &mut write => answer = Some(r),
                    () = tokio::task::yield_now() => {}
                }
            } else {
                after += 1;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let before = p.last.seq;
            assert!(p.pass(epoch).await);
            if p.last.seq != before {
                versions.push((p.last.config.clone(), p.last.node_managed.clone()));
            }
        }
        let (status, _, v) = answer.unwrap();
        assert_eq!(status, axum::http::StatusCode::OK, "{v}");
        assert_eq!(
            versions.len(),
            1,
            "the stored change and its reload are one version: {versions:?}"
        );
        assert!(
            versions[0].0 != config && versions[0].1 != rows,
            "that version carries the new rows and the new live configuration"
        );
        assert!(p.last.seq > seq);
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-013 - a write whose client goes away (the request future is dropped as soon as
    /// the write holds the lock) still runs to its end: committed, reloaded, the lock released.
    /// A smoke test of the detached path: the cut-off in the middle of the commit's blocking task
    /// (the case `detach_write` closes) depends on timing and is not forced here.
    #[tokio::test]
    async fn clu_013_a_write_runs_to_its_end_when_the_client_goes_away() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let body = serde_json::json!({"networks": ["198.51.100.0/24"]});
        // The client leaves the moment the write has taken the lock.
        {
            let request = h.call("PUT", "/api/v1/locations/lab", Some(&body));
            tokio::pin!(request);
            let held = async {
                while h.src.config_writes.try_lock().is_ok() {
                    tokio::task::yield_now().await;
                }
            };
            tokio::select! {
                _ = &mut request => panic!("the write answered before the client left"),
                () = held => {}
            }
        }
        // The detached write ends as soon as the condition holds; the deadline only bounds a
        // busy runner (a blocking commit and a reload queued behind other tests' work).
        let mut applied = false;
        let until = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < until {
            if h.src.config.load().location.len() == 1 && h.src.config_writes.try_lock().is_ok() {
                applied = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            applied,
            "the change was committed and reloaded all the same"
        );
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-013 - the publisher queues for the write lock (the lock is FIFO) instead of
    /// polling it: a write that starts after the publisher is waiting goes behind it, so
    /// back-to-back writes cannot starve the pass. The pass publishes right after the write in
    /// flight, before the later one.
    #[tokio::test]
    async fn clu_013_the_publisher_queues_ahead_of_later_writes() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]
device_domain = \"home.arpa\"
",
            Some(Arc::clone(&new.primary)),
        );
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let (_, epoch) = new.primary.role();
        assert!(p.pass(epoch).await);
        let seq = p.last.seq;
        let src = Arc::clone(&h.src);
        let first = src.config_writes.lock().await;
        h.auth
            .state()
            .put_managed(
                crate::managed::LOCATION,
                "lab",
                r#"{"networks":["198.51.100.0/24"]}"#,
                None,
                None,
                1,
                "test",
            )
            .unwrap();
        let later_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&later_started);
        let writers = async {
            // The pass is waiting by now; a later write queues behind it and holds the lock long.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let src2 = Arc::clone(&src);
            let later = tokio::spawn(async move {
                let _held = src2.config_writes.lock().await;
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1500)).await;
            });
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(first);
            later.await.unwrap();
        };
        let pass = async {
            let started = std::time::Instant::now();
            let ok = p.pass(epoch).await;
            (ok, started.elapsed())
        };
        let ((ok, took), ()) = tokio::join!(pass, writers);
        assert!(ok);
        assert!(
            took < Duration::from_millis(1000),
            "the pass did not wait for the later write"
        );
        assert!(
            p.last.seq > seq,
            "it published right after the write in flight"
        );
        assert!(later_started.load(std::sync::atomic::Ordering::SeqCst));
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-008 (T6.14) — node and pod names from the chart's variables, the pod name from
    /// HOSTNAME in other pods, nothing outside Kubernetes.
    #[test]
    fn clu_008_kube_names() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert_eq!(
            kube_names(env(&[
                ("WRENDNS_KUBE_NODE", "k3s-1"),
                ("WRENDNS_POD", "wrendns-0"),
                ("HOSTNAME", "x")
            ])),
            ("k3s-1".into(), "wrendns-0".into())
        );
        assert_eq!(
            kube_names(env(&[
                ("KUBERNETES_SERVICE_HOST", "10.43.0.1"),
                ("HOSTNAME", "dns-7f9c")
            ])),
            (String::new(), "dns-7f9c".into())
        );
        assert_eq!(
            kube_names(env(&[("HOSTNAME", "pi")])),
            (String::new(), String::new())
        );
        assert_eq!(hit_permille(0, 0), None);
        assert_eq!(hit_permille(812, 188), Some(812));
        assert_eq!(hit_permille(5, 0), Some(1000));
    }

    // REQ: CLU-008 (2026-10-14 review) — refreshed and stale answers came from the cache, as on
    // the dashboard; blocked and local answers never looked.
    #[test]
    fn clu_008_cache_hits_count_refreshed_answers() {
        use wrendns_telemetry::{N_STATUS, Status};
        let mut s = [0u32; N_STATUS];
        s[Status::Cached as usize] = 50;
        s[Status::Refreshed as usize] = 30;
        s[Status::Stale as usize] = 1;
        s[Status::Forwarded as usize] = 18;
        s[Status::ServFail as usize] = 1;
        s[Status::Blocked as usize] = 400;
        s[Status::Local as usize] = 9;
        let mut c = CacheAnswers::default();
        c.add(&s);
        c.add(&[0; N_STATUS]);
        assert_eq!(
            c,
            CacheAnswers {
                hits: 81,
                misses: 19
            }
        );
        assert_eq!(hit_permille(c.hits, c.misses), Some(810));
    }

    #[test]
    fn clu_003_blob_names_from_the_network_are_plain_file_names() {
        assert!(safe_name("subtree-0.fst") && safe_name("manifest.json"));
        assert!(!safe_name("../x") && !safe_name("a/b") && !safe_name(".hidden") && !safe_name(""));
    }

    /// REQ: FLT-901, CLU-003 (T24.29, AC 13) - a replica that follows its primary never starts the list
    /// fetcher (server start-up skips `Lists::start` for it), so the category lists of a group the
    /// primary holds are downloaded by the primary only; a primary and a standalone node do.
    #[test]
    fn flt_901_replica_never_fetches_category_lists() {
        let dir = tempfile::tempdir().unwrap();
        let cfg: Config = toml::from_str(&format!(
            "[node]
data_dir = {:?}
[[group]]
name = \"default\"
content = {{ level = \"enhanced\", categories = [\"adult\"] }}
",
            dir.path().to_string_lossy()
        ))
        .unwrap();
        assert!(
            wrendns_config::categories::expand_lists(&cfg)
                .list
                .iter()
                .any(|l| wrendns_config::categories::is_category_list(l.name.as_str())),
            "the selection makes a category list"
        );
        assert!(!follows_primary(&cfg), "standalone: it fetches");
        let mut id =
            node::Identity::init(dir.path(), "home", vec!["https://127.0.0.1:1".into()], "n")
                .unwrap();
        assert!(!follows_primary(&cfg), "a primary: it fetches");
        id.save_role(node::Role::Replica, 1).unwrap();
        std::fs::write(
            node::dir_of(dir.path()).join(APPLIED),
            serde_json::to_vec(&ClusterManifest::default()).unwrap(),
        )
        .unwrap();
        assert!(
            follows_primary(&cfg),
            "a synced replica takes lists from the primary"
        );
    }

    async fn pin_to(p: &mut Primary, epoch: u64, seq: u64) {
        let out = rollout::outcome::PINNED_TO;
        p.pin(epoch, (epoch, seq), "admin", "test", out, None)
            .await
            .unwrap();
    }

    /// REQ: API-918, CLU-010 - a replica keeps what a version says of the companions' certificates, also when
    /// the next version, of an older primary, says nothing.
    #[tokio::test]
    async fn api_918_a_replica_keeps_what_was_issued() {
        use crate::name_grants::issued;
        let h = crate::credential_tests::harness("");
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path()).unwrap();
        let row = r#"{"revokedKeys":["k"]}"#.to_owned();
        let name = "films.home.arpa".to_owned();
        for rows in [vec![(issued::KIND.to_owned(), name, row)], Vec::new()] {
            let bytes = crate::node_managed::encode(&rows);
            let b = blob_ref(crate::node_managed::BLOB, &bytes);
            store.put(&b, &bytes).unwrap();
            learn_certificates(&h.src, &store, &b).await.unwrap();
        }
        let state = h.auth.state();
        assert_eq!(issued::all(state), []);
        issued::recall(state, 1).unwrap();
        assert!(issued::of(state, "films.home.arpa").unwrap().revoked("k"));
    }

    /// REQ: API-917, CLU-013 (ADR-1237 point 7) - a companion's new address goes to every node while a
    /// version bakes, without that version; takes one place in the history however often it changes;
    /// and a pin to an earlier version keeps the address of now.
    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one cluster through a bake and a pin
    async fn api_917_names_wait_for_no_rollout_and_no_pin() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.2.0", "1.2.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]\ndevice_domain = \"home.arpa\"\n[cluster.rollout]\ncanaries = [\"site:pi\"]\n",
            Some(Arc::clone(&new.primary)),
        );
        let state = Arc::clone(h.auth.state());
        let grant = |last: u8, ts: u64| {
            let body = serde_json::json!({
                "key": "k", "issuer": "i", "label": "films", "name": "Films", "created": 1, "by": "t",
                "set": { "addresses": [format!("10.20.0.{last}")], "ttl": 60 },
            });
            state
                .put_managed(
                    crate::name_grants::store::KIND,
                    "films-app",
                    &body.to_string(),
                    None,
                    None,
                    ts,
                    "t",
                )
                .unwrap();
        };
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let store = p.store.clone().unwrap();
        let read = |s: &Signed| -> (ClusterManifest, String) {
            let m: ClusterManifest = serde_json::from_slice(&s.json).unwrap();
            let bytes = store.read(m.node_managed.as_ref().unwrap()).unwrap();
            let entries = crate::node_managed::parse(&bytes).unwrap();
            let grants = crate::name_grants::store::grants_of_entries(&entries);
            let at = grants
                .iter()
                .flat_map(wrendns_config::name_grant::NameGrant::addresses)
                .map(|a| a.to_string())
                .collect();
            (m, at)
        };
        let (_, epoch) = new.primary.role();
        grant(1, 1);
        // The first version waits until the canary can take part.
        for _ in 0..200 {
            assert!(p.pass(epoch).await);
            if new.primary.published().is_some() || new.primary.canary().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if p.ro.active.is_some() {
            p.promote(epoch, rollout::Readings::default(), "test")
                .unwrap();
        }
        let v1 = p.last.seq;
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.1");

        // Outside a rollout: a new version each time, and one place in the history.
        let kept = p.versions.entries.len();
        for last in 2..6 {
            grant(last, u64::from(last));
            assert!(p.pass(epoch).await);
        }
        assert_eq!(p.last.seq, v1 + 4);
        assert_eq!(p.versions.entries.len(), kept);
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.5");

        // REQ: API-918 - nor does an order for a companion's certificate, which counts in two rows.
        let now = i64::try_from(crate::pipeline::unix_now()).unwrap() - 8 * 86_400;
        let what = crate::name_grants::issued::For::Certificate;
        crate::name_grants::issued::count(&state, "music.home.arpa", now, what).unwrap();
        assert!(p.pass(epoch).await);
        assert_eq!((p.last.seq, p.versions.entries.len()), (v1 + 5, kept));
        for (kind, name) in [
            (crate::name_grants::issued::KIND, "music.home.arpa"),
            (crate::acme::orders::KIND, "_companions"),
        ] {
            state.delete_managed(kind, name, None).unwrap();
        }
        assert!(p.pass(epoch).await);
        let before = (epoch, p.last.seq);

        // A configuration change bakes on the canary. A name that changed with it doesn't wait either.
        let mut cfg = (*h.src.config.load_full()).clone();
        cfg.local.device_ttl += 1;
        h.src.config.store(Arc::new(cfg));
        grant(8, 8);
        assert!(p.pass(epoch).await);
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.5");
        assert!(p.pass(epoch).await);
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.8");
        let active = p.ro.active.clone().expect("a rollout");
        let (stable, _) = read(&new.primary.published().unwrap());
        assert_ne!(stable.config.hash, p.last.config);
        // The names go out with both versions, and neither configuration goes further.
        grant(9, 9);
        assert!(p.pass(epoch).await);
        let (now, at) = read(&new.primary.published().unwrap());
        assert_eq!(
            (now.config.hash.as_str(), at.as_str()),
            (stable.config.hash.as_str(), "10.20.0.9")
        );
        assert!(now.seq > stable.seq && now.rollout.is_none());
        let head = new.primary.canary().unwrap();
        let (tried, at) = read(&head.signed);
        assert_eq!(
            (tried.config.hash.as_str(), at.as_str()),
            (p.last.config.as_str(), "10.20.0.9")
        );
        assert_eq!(tried.rollout.as_ref().unwrap().of, (epoch, now.seq));
        let still = p.ro.active.clone().expect("the bake goes on");
        assert_eq!(still.started_ms, active.started_ms);
        assert_eq!(
            (still.version, still.stable),
            ((epoch, tried.seq), (epoch, now.seq))
        );
        let seq = p.last.seq;
        assert!(p.pass(epoch).await);
        assert_eq!(p.last.seq, seq, "once");
        // REQ: API-918 - nor does what was issued for a companion's name: a new primary has to know it.
        crate::name_grants::issued::edit(&state, "films.home.arpa", 1, |k| k.remember("k"))
            .unwrap();
        assert!(p.pass(epoch).await);
        let head = new.primary.canary().unwrap().signed;
        for signed in [&new.primary.published().unwrap(), &head] {
            let bytes = store.read(read(signed).0.node_managed.as_ref().unwrap());
            let entries = crate::node_managed::parse(&bytes.unwrap()).unwrap();
            let rows = crate::name_grants::issued::of_entries(&entries);
            assert!(rows[0].1.revoked("k"), "{rows:?}");
        }
        // An order is counted for its name and for all companions: both counts go out together.
        let now = i64::try_from(crate::pipeline::unix_now()).unwrap();
        let what = crate::name_grants::issued::For::Certificate;
        crate::name_grants::issued::count(&state, "films.home.arpa", now, what).unwrap();
        assert!(p.pass(epoch).await);
        let head = new.primary.canary().unwrap().signed;
        for signed in [&new.primary.published().unwrap(), &head] {
            let bytes = store.read(read(signed).0.node_managed.as_ref().unwrap());
            let entries = crate::node_managed::parse(&bytes.unwrap()).unwrap();
            let count = |kind: &str| {
                let of_kind = entries.iter().filter(|e| e.kind == kind);
                of_kind
                    .map(|e| e.body["orders"].clone())
                    .collect::<Vec<_>>()
            };
            let once = [serde_json::json!([now])];
            assert_eq!(count(crate::name_grants::issued::KIND), once);
            assert_eq!(count(crate::acme::orders::KIND), once);
        }
        // Taking the last grant away doesn't wait for the bake either (ADR-1237 point 7).
        let id = [(crate::name_grants::store::KIND, "films-app")];
        state
            .put_and_remove_managed(&[], &id, None, 11, "t", None)
            .unwrap();
        assert!(p.pass(epoch).await);
        assert_eq!(read(&new.primary.published().unwrap()).1, "");
        assert_eq!(read(&new.primary.canary().unwrap().signed).1, "");
        assert!(p.ro.active.is_some(), "the bake goes on");
        grant(9, 12);
        assert!(p.pass(epoch).await);
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.9");
        p.promote(epoch, rollout::Readings::default(), "test")
            .unwrap();
        let (m, at) = read(&new.primary.published().unwrap());
        assert_eq!(
            (m.config.hash.as_str(), at.as_str()),
            (p.last.config.as_str(), "10.20.0.9")
        );
        let seq = p.last.seq;
        assert!(p.pass(epoch).await);
        assert_eq!(p.last.seq, seq, "nothing is left to publish");

        // A pin to an earlier version brings no old address back.
        let target = p
            .versions
            .entries
            .first()
            .map(|e| (e.epoch, e.seq))
            .unwrap();
        assert!(target <= before || p.versions.find(before).is_none());
        pin_to(&mut p, epoch, target.1).await;
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.9");
        grant(10, 10);
        assert!(p.pass(epoch).await);
        assert_eq!(read(&new.primary.published().unwrap()).1, "10.20.0.10");
        let _ = new.stop.send(true);
    }

    /// REQ: CLU-013 (fork #200) — pinning copies the target version's `node_managed` rows (or
    /// `None` when the target entry had none), never the current store's or the previous pin's.
    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one cluster, one pin after another
    async fn clu_013_pin_uses_target_versions_node_managed_rows() {
        let _turn = crate::secrets_api_tests::GATE.lock().await;
        let new = crate::secrets_api_tests::pair("1.1.0", "1.1.0").await;
        let h = crate::credential_tests::harness_in(
            "[local]\ndevice_domain = \"home.arpa\"\n",
            Some(Arc::clone(&new.primary)),
        );
        let state = Arc::clone(h.auth.state());
        let put_loc = |name: &str, net: &str, ts: u64| {
            let body = format!(r#"{{"networks":["{net}"]}}"#);
            state
                .put_managed(crate::managed::LOCATION, name, &body, None, None, ts, "t")
                .unwrap();
        };
        put_loc("lab-a", "198.51.100.0/24", 1);
        let mut p = Primary::open(Arc::clone(&new.primary), Arc::clone(&h.src), false).unwrap();
        let (_, epoch) = new.primary.role();
        assert!(p.pass(epoch).await);
        let (v1, v1_nm_hash) = (p.last.seq, p.last.node_managed.clone());
        assert_ne!(v1_nm_hash, "");

        put_loc("lab-b", "203.0.113.0/24", 2);
        assert!(p.pass(epoch).await);
        let (v2, v2_nm_hash) = (p.last.seq, p.last.node_managed.clone());
        assert_ne!(v1_nm_hash, v2_nm_hash);

        let store = p.store.clone().unwrap();
        let names_in = |m: &ClusterManifest| -> Vec<String> {
            let Some(b) = &m.node_managed else {
                return Vec::new();
            };
            let bytes = store.read(b).unwrap();
            crate::node_managed::parse_shared(&bytes)
                .unwrap()
                .unwrap()
                .into_iter()
                .filter(|e| e.kind == crate::managed::LOCATION)
                .map(|e| e.name)
                .collect()
        };
        let pinned = |cdir: &std::path::Path| -> ClusterManifest {
            serde_json::from_slice(&std::fs::read(cdir.join(rollout::PINNED)).unwrap()).unwrap()
        };
        let published = || -> ClusterManifest {
            serde_json::from_slice(&new.primary.published().unwrap().json).unwrap()
        };

        // Pin back to v1: current store has lab-a + lab-b, so pin must copy only v1's lab-a.
        pin_to(&mut p, epoch, v1).await;
        let m = published();
        assert_eq!(names_in(&m), vec!["lab-a".to_owned()]);
        assert_eq!(m.node_managed.as_ref().unwrap().hash, v1_nm_hash);
        assert_eq!(p.last.node_managed, v1_nm_hash);
        assert_eq!(names_in(&pinned(&p.cdir)), vec!["lab-a".to_owned()]);

        // Subsequent gather() while pinned must keep v1's node_managed blob, not the store's.
        let Gather::Ready(g) = p.gather().await else {
            panic!("expected Gather::Ready while pinned");
        };
        assert_eq!(g.node_managed_hash, v1_nm_hash);

        // REQ: CLD-923 (ADR-1179 point 5) - a key made while pinned goes out with v1's rows, and
        // one revoked since is not made valid again by a pin to a version that names it.
        let key = |body: &str, ts: u64| {
            let id = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
            state
                .put_managed(crate::device_keys::KIND, id, body, None, None, ts, "t")
                .unwrap();
        };
        let keys_in = |m: &ClusterManifest| -> Vec<String> {
            let bytes = store.read(m.node_managed.as_ref().unwrap()).unwrap();
            crate::node_managed::parse(&bytes)
                .unwrap()
                .into_iter()
                .filter(|e| e.kind == crate::device_keys::KIND)
                .map(|e| e.body.to_string())
                .collect()
        };
        key(
            r#"{"device":"dev_1","transport":"dot","value":"live","created":1}"#,
            3,
        );
        assert!(p.pass(epoch).await);
        let with_key = p.last.seq;
        assert_eq!(names_in(&published()), vec!["lab-a".to_owned()]);
        assert!(keys_in(&published())[0].contains("live"));
        key(
            r#"{"device":"dev_1","transport":"dot","created":1,"revoked":4}"#,
            4,
        );
        pin_to(&mut p, epoch, with_key).await;
        assert!(!keys_in(&published())[0].contains("live"));
        state
            .delete_managed(
                crate::device_keys::KIND,
                "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
                None,
            )
            .unwrap();

        // Re-pin while already pinned to v2: must switch to v2's rows, not keep the old pin's.
        pin_to(&mut p, epoch, v2).await;
        let both = vec!["lab-a".to_owned(), "lab-b".to_owned()];
        assert_eq!(names_in(&published()), both);
        assert_eq!(p.last.node_managed, v2_nm_hash);
        assert_eq!(names_in(&pinned(&p.cdir)), both);

        // Re-pin to a target entry with node_managed: None: must clear node_managed.
        let mut legacy = p.versions.find((epoch, v1)).cloned().unwrap();
        (legacy.epoch, legacy.seq, legacy.node_managed) = (epoch, 0, None);
        p.versions.record(legacy, usize::MAX);
        pin_to(&mut p, epoch, 0).await;
        assert!(published().node_managed.is_none());
        assert!(pinned(&p.cdir).node_managed.is_none());
        assert_eq!(p.last.node_managed, "");

        let _ = new.stop.send(true);
    }
}

#[cfg(test)]
#[path = "pin_providers_tests.rs"]
mod pin_providers_tests;
