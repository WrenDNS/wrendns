//! Cluster wiring (REQ: CLU-001): the `wrendns cluster` commands, and starting the cluster
//! channel next to DNS. The channel never gates DNS (CLU-004): if the identity can't be read
//! or the port can't be bound, the node logs it and keeps answering.

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, info, warn};
use wrendns_api::model::{ClusterInfo, ClusterPeer};
use wrendns_api::time::format_us;
use wrendns_cluster::net::{self, Cluster};
use wrendns_cluster::node::{Identity, JoinRequest};
use wrendns_cluster::pki;
use wrendns_cluster::token::Token;

const VERSION: &str = crate::build_info::VERSION;

fn data_dir(cfg: &wrendns_config::Config) -> &Path {
    Path::new(cfg.node.data_dir.as_str())
}

/// REQ: CLU-001 (T5.4c, ADR-066) — a CA rotation advances as members report in.
/// REQ: CLD-921 (spec/14 §4.6) — while this node holds both keys, a linked cluster keeps the
/// statement by which the cloud follows the rotation. It starts once `src` exists; the first step
/// is 10 s later anyway.
pub(crate) fn spawn_rotation(src: &Arc<crate::http::Sources>, mut stop: watch::Receiver<bool>) {
    let Some(c) = src.cluster.clone() else {
        return;
    };
    let src = Arc::clone(src);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(Duration::from_secs(10)) => {}
            }
            rotation_step(&src, &c);
        }
    });
}

/// One step of [`spawn_rotation`].
pub(crate) fn rotation_step(src: &crate::http::Sources, c: &Cluster) {
    let msg = wrendns_cluster::rotation::step_with(c, &|old, new| {
        crate::cloud::cluster_key::keep_statement(src, c, old, new);
    });
    if let Some(msg) = msg {
        info!("cluster: {msg}");
        c.event("ca_rotation", &c.identity.meta.node_id, msg);
    }
}

/// Loads this node's cluster identity and starts its listener and dialer; `None` when the
/// node isn't clustered (or its identity is unreadable, which is logged).
pub(crate) fn start(
    cfg: &wrendns_config::Config,
    stop: &watch::Receiver<bool>,
) -> Option<Arc<Cluster>> {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return None,
        Err(e) => {
            warn!("cluster: can't read this node's identity, running standalone: {e}");
            return None;
        }
    };
    info!(cluster = %id.meta.cluster_name, node = %id.meta.node_id, primary = id.is_primary(), "cluster member");
    // REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — upgrade a pre-T27.19 primary without a
    // registered assertion key; fail closed (warn only, DNS unaffected per CLU-004) if missing.
    if id.is_primary()
        && let Err(e) = id.ensure_primary_assertion_key()
    {
        warn!("cluster: guarded assertion key unavailable: {e}");
    }
    let cluster = Cluster::new(id, VERSION);
    cluster.set_ephemeral(cfg.cluster.ephemeral);
    // REQ: CLU-005 (ADR-154, GitHub issue #3) — how this node's configuration is managed goes out in
    // its first Hello, which peers keep until the stream reconnects: set it before anything
    // connects, not when replication starts (a Hello that said `file` made a Git-managed node look
    // like any other, so an emergency primary refused its ask to hand over).
    cluster.set_config_source(if crate::replication::gitops_capable(cfg) {
        "gitops"
    } else {
        "file"
    });
    // REQ: CLU-902 (T43.4, ADR-1125 point 19f) — the helper's job in the first heartbeat too, so a
    // node its helper just restarted is seen mid-job by the others from its first frame.
    #[cfg(unix)]
    crate::update_node::seed(&cluster);
    // REQ: CLU-009 — the shared bootstrap secret works as a join token here (Helm). It's
    // re-read at every join, so a rotated Secret applies without a restart.
    if let Some(path) = &cfg.cluster.bootstrap_secret_file {
        cluster.set_bootstrap_file(std::path::PathBuf::from(path.as_str()));
        // REQ: CLU-009 (review 05-06) — the CA proof (`POST /cluster/v1/ca`) answers
        // anyone, so a short secret can be guessed offline from collected proofs. Warned,
        // not refused: refusing would stop existing resolver pods from joining.
        if let Some(s) = bootstrap_secret(cfg)
            && s.len() < MIN_BOOTSTRAP_SECRET
        {
            warn!(
                path = %path,
                length = s.len(),
                "cluster: the bootstrap secret is short; use at least {MIN_BOOTSTRAP_SECRET} random characters (anyone who guesses it can join as a resolver pod)"
            );
        }
    }
    if let Ok(addr) = cfg.cluster.listen.as_str().parse::<SocketAddr>() {
        let (c, stop) = (Arc::clone(&cluster), stop.clone());
        tokio::spawn(async move {
            if let Err(e) = net::serve(c, addr, stop).await {
                warn!(%addr, "cluster port: {e}; peers can't reach this node (DNS is unaffected)");
            }
        });
    } else {
        warn!("cluster.listen is not an address; the cluster port stays closed");
    }
    // Every node dials: replicas reach the primary, and eligible nodes reach each other so a
    // returning old primary learns of a newer epoch (ADR-051).
    tokio::spawn(net::dial(Arc::clone(&cluster), stop.clone()));
    // REQ: CLU-005 — automatic failover (ADR-056): idle unless the cluster is in `auto` mode.
    tokio::spawn(net::mesh(Arc::clone(&cluster), stop.clone()));
    tokio::spawn(wrendns_cluster::failover::run(
        Arc::clone(&cluster),
        stop.clone(),
    ));
    // REQ: CLU-001 — node certificates renew before they expire (T5.4c).
    tokio::spawn(wrendns_cluster::renew::run(
        Arc::clone(&cluster),
        stop.clone(),
    ));
    // REQ: CLU-005 (ADR-048, review 05 q2) — a Git-managed node takes over from an emergency
    // primary by itself once it's back.
    tokio::spawn(takeover(
        Arc::clone(&cluster),
        crate::replication::gitops_capable(cfg),
        stop.clone(),
    ));
    // REQ: CLU-009 — ephemeral members that went away leave the registry.
    let ttl = Duration::from_secs(u64::from(cfg.cluster.ephemeral_ttl_secs));
    // Sweep at a quarter of the TTL (5-60 s), so a gone member leaves within ~1.25 × TTL.
    let every = (ttl / 4).clamp(Duration::from_secs(5), Duration::from_secs(60));
    let (c, mut stop) = (Arc::clone(&cluster), stop.clone());
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(every) => {}
            }
            let gone = c.gc_ephemeral(ttl);
            if !gone.is_empty() {
                info!(
                    count = gone.len(),
                    "cluster: dropped ephemeral members no longer heard from"
                );
            }
            // REQ: CLU-001 (#356) — `cluster status` reads the primary from cluster.json.
            c.record_primary_urls();
        }
    });
    Some(cluster)
}

/// Shorter bootstrap secrets are warned about at startup (the chart generates 48 characters).
const MIN_BOOTSTRAP_SECRET: usize = 32;

/// The shared bootstrap secret from `[cluster] bootstrap_secret_file`, if set and readable.
fn bootstrap_secret(cfg: &wrendns_config::Config) -> Option<String> {
    let path = cfg.cluster.bootstrap_secret_file.as_ref()?;
    match std::fs::read_to_string(path.as_str()) {
        Ok(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Ok(_) => {
            warn!(path = %path, "cluster: the bootstrap secret file is empty");
            None
        }
        Err(e) => {
            warn!(path = %path, "cluster: can't read the bootstrap secret: {e}");
            None
        }
    }
}

/// REQ: CLU-009 — on first start, create the cluster (`[cluster.init]`) or join it
/// (`join_url` + bootstrap secret), as the Helm chart's controller and resolver pods do.
/// Joining retries for up to `wait`; `Err` when it never succeeded.
pub(crate) async fn bootstrap(cfg: &wrendns_config::Config, wait: Duration) -> Result<(), String> {
    let dir = data_dir(cfg);
    if Identity::load(dir)?.is_some() {
        return Ok(());
    }
    let c = &cfg.cluster;
    if let Some(init) = &c.init {
        let advertise = init.advertise.iter().map(ToString::to_string).collect();
        let id = Identity::init_with(
            dir,
            c.name.as_str(),
            advertise,
            c.site.as_str(),
            init.config_authority.as_str(),
        )?;
        info!(cluster = %id.meta.cluster_name, node = %id.meta.node_id, "created the cluster ([cluster.init])");
        return Ok(());
    }
    let Some(url) = &c.join_url else {
        return Ok(());
    };
    let secret = bootstrap_secret(cfg).ok_or("join_url needs a readable bootstrap_secret_file")?;
    let started = tokio::time::Instant::now();
    let mut last = String::new();
    while started.elapsed() < wait {
        match bootstrap_join(cfg, url.as_str(), &secret).await {
            Ok(id) => {
                info!(cluster = %id.meta.cluster_name, node = %id.meta.node_id, ephemeral = c.ephemeral, "joined the cluster (join_url)");
                return Ok(());
            }
            Err(e) => {
                if e != last {
                    warn!(%url, "cluster: joining failed, retrying: {e}");
                }
                last = e;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(format!(
        "couldn't join {url} within {}s: {last}",
        wait.as_secs()
    ))
}

async fn bootstrap_join(
    cfg: &wrendns_config::Config,
    url: &str,
    secret: &str,
) -> Result<Identity, String> {
    let c = &cfg.cluster;
    let token = net::bootstrap_token(url, secret).await?;
    let key = pki::new_node_key().map_err(|e| e.to_string())?;
    let ak = pki::new_assertion_key().map_err(|e| e.to_string())?;
    let eligible = c.eligible && !c.ephemeral;
    let req = JoinRequest {
        witness: false,
        ephemeral: c.ephemeral,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: Vec::new(),
        site: c.site.to_string(),
        eligible,
        version: VERSION.to_owned(),
        assertion_key: ak.public_hex.clone(),
    };
    let resp = net::join(&token, &req).await?;
    let id = Identity::save_joined_with_assertion_key(
        data_dir(cfg),
        &key.key_pem,
        Some(&ak.key_pem),
        &resp,
        c.site.as_str(),
        eligible,
        Vec::new(),
    )?;
    // REQ: CLU-903 (rule 6) — write the DHCP first-start marker on join so the node's first start
    // with an empty store is recognized as a real first start rather than a lost store.
    if eligible {
        let paths = wrendns_store::dhcp::DhcpPaths::in_dir(data_dir(cfg));
        if !wrendns_store::dhcp::store_present(&paths.store) {
            let _ = paths.marker_file().write();
        }
    }
    Ok(id)
}

/// The API's view of the cluster.
pub(crate) fn info(c: &Cluster) -> ClusterInfo {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let m = &c.identity.meta;
    let sync = c.sync_status();
    let expires = expiry_unix(&c.identity.reload().cert_pem);
    ClusterInfo {
        cluster_id: m.cluster_id.clone(),
        name: m.cluster_name.clone(),
        node_id: m.node_id.clone(),
        site: m.site.clone(),
        primary: c.is_primary(),
        cert_expires_at: format_us(expires.saturating_mul(1_000_000)),
        config_seq: sync.seq,
        config_created_at: (sync.created_ms > 0)
            .then(|| format_us(sync.created_ms.saturating_mul(1000))),
        config_applied_at: (sync.applied_ms > 0)
            .then(|| format_us(sync.applied_ms.saturating_mul(1000))),
        last_sync_fetched: sync.fetched as u64,
        last_sync_ms: sync.duration_ms,
        sync_error: sync.error,
        peers: c
            .members()
            .into_iter()
            .map(|p| ClusterPeer {
                up: p.up(now_ms),
                last_seen_seconds_ago: now_ms.saturating_sub(p.last_seen_ms) / 1000,
                node_id: p.node_id,
                site: p.site,
                version: p.version,
                primary: p.primary,
                via: p.via.to_owned(),
                config_seq: p.applied_seq,
            })
            .collect(),
    }
}

/// REQ: CLU-015 (ADR-903 §6) — a member's secrets as the Cluster page shows them: stamps and
/// counts, and whether its applied head is the primary's.
fn secrets_view(
    m: &wrendns_cluster::net::SecretsMark,
    primary: Option<&wrendns_cluster::net::SecretsHead>,
) -> wrendns_api::model::ClusterSecrets {
    let stamp = |h: &wrendns_cluster::net::SecretsHead| format!("{}.{}", h.epoch, h.seq);
    wrendns_api::model::ClusterSecrets {
        head: m.head.as_ref().map(stamp),
        applied: m.applied.as_ref().map(stamp),
        in_sync: matches!((m.applied.as_ref(), primary), (Some(a), Some(p)) if a == p),
        unreadable: m.unreadable,
        held: m.held,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Days a certificate must have left before the check fails.
const CERT_WARN_DAYS: u64 = 14;
/// REQ: CLU-001 (ADR-155) — how long this node runs before the Cluster view lists the registry's
/// members that haven't connected since: the others are still reconnecting before that.
const REGISTRY_ONLY_AFTER_S: u64 = 90;
/// Lag tolerated before `in_sync` fails (a sync normally takes well under a second).
const LAG_WARN_SECS: u64 = 30;

/// REQ: CLU-008 (T6.11) — the machines nodes run on: low disk, memory pressure, heat, and
/// clock drift, per node.
fn host_check(nodes: &[wrendns_api::model::ClusterNode]) -> wrendns_api::model::ClusterCheck {
    let problems: Vec<String> = nodes
        .iter()
        .filter_map(|n| {
            let w = &n.host.as_ref()?.latest.warnings;
            (!w.is_empty()).then(|| format!("{}: {}", n.node_id, w.join(", ")))
        })
        .collect();
    wrendns_api::model::ClusterCheck {
        id: "host_resources".into(),
        ok: problems.is_empty(),
        summary: if problems.is_empty() {
            "The machines look fine (disk, memory, temperature, clocks)".into()
        } else {
            problems.join("; ")
        },
        fix: (!problems.is_empty()).then(|| {
            concat!(
                "Disk: shorten the query log's retention (`[telemetry.qlog] retention_days`, ",
                "`retention_bytes`) or free space. Memory: raise the container's limit, or use ",
                "fewer or smaller lists. Heat: check the Pi's cooling. Clock: make sure every ",
                "node runs NTP (systemd-timesyncd, chrony)."
            )
            .to_owned()
        }),
    }
}

fn started_at(ms: u64) -> Option<String> {
    (ms > 0).then(|| format_us(ms.saturating_mul(1000)))
}

/// REQ: CLU-009 (T24.33, ADR-1011) — a witness only votes. Its view carries what it has: whether
/// it's up and linked, its version and uptime, and its vote state. It has no configuration, no
/// secrets and no DNS, so those fields are cleared (a witness reports no version of the
/// configuration, which would read as "behind"), and the checks and alerts skip it for them.
fn witness_view(
    nodes: &mut [wrendns_api::model::ClusterNode],
    replies: &std::collections::BTreeMap<String, wrendns_cluster::failover::VoterReply>,
    now: u64,
) {
    for n in nodes.iter_mut().filter(|n| n.witness) {
        n.config_seq = 0;
        n.config_lag = 0;
        n.behind_seconds = None;
        n.primary_silent_seconds = None;
        n.secrets = None;
        n.ready = false;
        n.qps = 0.0;
        n.servfail_percent = 0.0;
        n.upstream_p90_ms = 0.0;
        n.cache_entries = None;
        n.cache_hit_percent = None;
        n.query_share_percent = None;
        n.source_commit = None;
        n.config_source = None;
        let seen = replies.get(&n.node_id);
        n.vote = Some(wrendns_api::model::ClusterVote {
            last_reply_seconds_ago: seen.map(|r| now.saturating_sub(r.at_ms) / 1000),
            last_grant_seconds_ago: seen
                .and_then(|r| r.last_grant_ms)
                .map(|g| now.saturating_sub(g) / 1000),
            voted_epoch: seen.map(|r| r.epoch),
        });
    }
}

/// REQ: CLU-008 (T6.14) — each node's share of the queries answered by the nodes that are up.
#[allow(clippy::cast_precision_loss)] // a percentage for display
fn query_shares(nodes: &mut [wrendns_api::model::ClusterNode]) {
    let total: f64 = nodes.iter().filter(|n| n.up).map(|n| n.qps).sum();
    for n in nodes.iter_mut() {
        n.query_share_percent =
            (total > 0.0 && n.up).then(|| (n.qps * 1000.0 / total).round() / 10.0);
    }
}

/// REQ: CLU-008 — queries per second from a minute's count, to two decimals (a whole-number
/// rate showed every node under 1 q/s as 0).
#[allow(clippy::cast_precision_loss)] // a rate for display
pub(crate) fn per_second(queries_last_minute: u64) -> f64 {
    (queries_last_minute as f64 * 100.0 / 60.0).round() / 100.0
}

/// Queries per second below which a site's split isn't judged (too little to mean anything).
const BALANCE_MIN_QPS: f64 = 5.0;

/// REQ: CLU-008 (T6.14) — Kubernetes spreads queries over the pods of a site; one pod taking
/// more than twice its fair share means the spreading isn't working (a sticky client, a
/// node-local traffic policy with pods bunched on one node, or a pod the Service doesn't see).
/// Only for sites with two or more ready pods and enough traffic to judge.
#[allow(clippy::cast_precision_loss)] // ratios for display
fn balance_check(nodes: &[wrendns_api::model::ClusterNode]) -> wrendns_api::model::ClusterCheck {
    let mut sites: std::collections::BTreeMap<&str, Vec<&wrendns_api::model::ClusterNode>> =
        std::collections::BTreeMap::new();
    // REQ: OPS-010 — a pod in maintenance gets no new traffic on purpose.
    for n in nodes
        .iter()
        .filter(|n| n.up && n.ready && n.pod.is_some() && n.maintenance.is_none())
    {
        sites.entry(n.site.as_str()).or_default().push(n);
    }
    let mut problems = Vec::new();
    for (site, pods) in &sites {
        let total: f64 = pods.iter().map(|n| n.qps).sum();
        if pods.len() < 2 || total < BALANCE_MIN_QPS {
            continue;
        }
        let fair = total / pods.len() as f64;
        if let Some(top) = pods.iter().max_by(|a, b| a.qps.total_cmp(&b.qps))
            && top.qps > 2.0 * fair
        {
            problems.push(format!(
                "{site}: {} answers {:.0}% of the site's queries ({} pods, fair share {:.0}%)",
                top.pod.as_deref().unwrap_or(&top.node_id),
                top.qps * 100.0 / total,
                pods.len(),
                100.0 / pods.len() as f64
            ));
        }
    }
    wrendns_api::model::ClusterCheck {
        id: "load_balance".into(),
        ok: problems.is_empty(),
        summary: if problems.is_empty() {
            "Queries are spread evenly over each site's pods (or there's one pod)".into()
        } else {
            problems.join("; ")
        },
        fix: (!problems.is_empty()).then(|| {
            concat!(
                "With `externalTrafficPolicy: Local`, a node only sends queries to its own pods: ",
                "spread the pods over nodes (the chart's `resolvers.affinity`, e.g. podAntiAffinity on ",
                "`app.kubernetes.io/component: resolver`). A few busy clients also stick to one pod; ",
                "that evens out with more clients."
            )
            .to_owned()
        }),
    }
}

/// REQ: CLU-008 — the Cluster page's data.
#[allow(clippy::cast_precision_loss)] // per-mille and microseconds to display units
#[allow(clippy::too_many_lines)] // one view, field by field
pub(crate) fn view(
    c: &Cluster,
    host: &crate::host::HostMonitor,
) -> wrendns_api::model::ClusterView {
    use wrendns_api::model::{ClusterNode, ClusterView};
    let now = now_ms();
    let me = &c.identity.meta;
    let local = c.local_state();
    let newest = c.newest_seq();
    let expires = expiry_unix(&c.identity.reload().cert_pem);
    let lag_of = |seq: u64, since: Option<u64>| {
        (
            newest.saturating_sub(seq),
            since.map(|s| now.saturating_sub(s) / 1000),
        )
    };
    // REQ: CLU-013 — lag counts stable versions (a canary version baking doesn't make the
    // nodes waiting for it behind).
    let (my_lag, my_behind) = lag_of(c.own_stable_seq(), c.behind_since());
    let registry = c.identity.reload().registry();
    let flags = |id: &str| {
        registry
            .iter()
            .find(|n| n.node_id == id)
            .map_or((false, false), |n| (n.ephemeral, n.witness))
    };
    let key_fp = |id: &str| {
        registry
            .iter()
            .find(|n| n.node_id == id)
            .and_then(|n| wrendns_cluster::pki::assertion_key_fingerprint(&n.assertion_key))
    };
    // REQ: CLU-015 — the primary's secrets head, which each member's applied head is compared with.
    let secrets_primary = if c.is_primary() {
        local.secrets.head.clone()
    } else {
        c.members()
            .into_iter()
            .filter(|m| m.primary)
            .max_by_key(|m| m.epoch)
            .and_then(|m| m.secrets.head)
    };
    let mut nodes = vec![ClusterNode {
        secrets: Some(secrets_view(&local.secrets, secrets_primary.as_ref())),
        ephemeral: flags(&me.node_id).0,
        witness: me.witness,
        vote: None,
        protocol: wrendns_cluster::wire::PROTOCOL,
        source_commit: Some(local.source_commit.clone()).filter(|s| !s.is_empty()),
        node_id: me.node_id.clone(),
        site: me.site.clone(),
        role: match c.role().0 {
            wrendns_cluster::node::Role::Primary => "primary",
            wrendns_cluster::node::Role::Emergency => "emergency primary",
            wrendns_cluster::node::Role::Replica => "replica",
        }
        .into(),
        this_node: true,
        eligible: me.eligible,
        version: c.version.clone(),
        up: true,
        connected: true,
        link: "self".into(),
        last_seen_seconds_ago: 0,
        rtt_ms: None,
        config_seq: local.applied_seq,
        config_lag: my_lag,
        behind_seconds: my_behind,
        // REQ: OBS-010 (T24.5, fork #2) — this node's own time without its primary.
        primary_silent_seconds: c.primary_silent_secs(now),
        ready: local.ready,
        qps: per_second(local.queries_last_minute),
        servfail_percent: f64::from(local.servfail_permille) / 10.0,
        upstream_p90_ms: local.p90_us as f64 / 1000.0,
        uptime_seconds: local.uptime_s,
        cert_expires_at: Some(format_us(expires.saturating_mul(1_000_000))),
        config_source: Some(c.config_source()),
        host: crate::host::report(host.latest(), &host.history(), None),
        // REQ: API-902 (T27.14g0) - the URL this node announces for its web UI and API.
        api_url: Some(c.api_url()).filter(|u| !u.is_empty()),
        assertion_key_fingerprint: key_fp(&me.node_id),
        kube_node: Some(local.kube_node.clone()).filter(|s| !s.is_empty()),
        pod: Some(local.pod.clone()).filter(|s| !s.is_empty()),
        started_at: started_at(local.started_ms),
        restarts: 0,
        cache_entries: local.cache_entries,
        cache_hit_percent: local.cache_hit_permille.map(|p| f64::from(p) / 10.0),
        query_share_percent: None,
        maintenance: local
            .maintenance
            .as_ref()
            .filter(|w| w.active(now))
            .map(|w| crate::maintenance::api_window(w, now, None)),
    }];
    let mut peers = c.members();
    peers.sort_by(|a, b| (&a.site, &a.node_id).cmp(&(&b.site, &b.node_id)));
    // REQ: CLU-001 (ADR-960) — members this node has no stream to (the other replicas, in manual
    // failover) but that its peers hear from: up, on their word.
    let relayed = c.relayed_members();
    for p in &peers {
        let (lag, behind) = lag_of(p.stable_seq(), p.behind_since_ms);
        nodes.push(ClusterNode {
            secrets: Some(secrets_view(&p.secrets, secrets_primary.as_ref())),
            ephemeral: flags(&p.node_id).0,
            witness: flags(&p.node_id).1,
            vote: None,
            protocol: p.protocol,
            source_commit: Some(p.source_commit.clone()).filter(|s| !s.is_empty()),
            node_id: p.node_id.clone(),
            site: p.site.clone(),
            role: if p.primary { "primary" } else { "replica" }.into(),
            this_node: false,
            eligible: p.eligible,
            version: p.version.clone(),
            up: p.up(now) || relayed.iter().any(|r| r.node_id == p.node_id),
            connected: p.connected,
            link: p.via.into(),
            last_seen_seconds_ago: now.saturating_sub(p.last_seen_ms) / 1000,
            rtt_ms: p.rtt_ms,
            config_seq: p.applied_seq,
            config_lag: lag,
            behind_seconds: behind,
            // REQ: OBS-010 (T24.5, fork #2) — the peer's report, while its heartbeats are fresh.
            primary_silent_seconds: if p.up(now) { p.primary_silent_s } else { None },
            ready: p.ready,
            qps: per_second(p.queries_last_minute),
            servfail_percent: f64::from(p.servfail_permille) / 10.0,
            upstream_p90_ms: p.p90_us as f64 / 1000.0,
            uptime_seconds: p.uptime_s,
            cert_expires_at: None,
            config_source: (!p.config_source.is_empty()).then(|| p.config_source.clone()),
            host: crate::host::report(
                p.host.clone(),
                &c.host_history(&p.node_id),
                p.clock_offset_ms,
            ),
            api_url: Some(p.api_url.clone()).filter(|u| !u.is_empty()),
            assertion_key_fingerprint: key_fp(&p.node_id),
            kube_node: Some(p.kube_node.clone()).filter(|s| !s.is_empty()),
            pod: Some(p.pod.clone()).filter(|s| !s.is_empty()),
            started_at: started_at(p.started_ms),
            restarts: p.restarts,
            cache_entries: p.cache_entries,
            cache_hit_percent: p.cache_hit_permille.map(|p| f64::from(p) / 10.0),
            query_share_percent: None,
            maintenance: p
                .in_maintenance(now)
                .map(|w| crate::maintenance::api_window(w, now, None)),
        });
    }
    // REQ: CLU-001 (ADR-155, GitHub issue #5) — members the registry keeps that haven't connected
    // since this process started (a machine that's gone, or one rejoined under a new ID) are
    // listed as down, so they can be seen and removed; they still count as voters. Not in the
    // first minutes after a start, while the members are still reconnecting, and never for
    // ephemeral members (they expire by themselves).
    for r in registry
        .iter()
        .filter(|r| r.node_id != me.node_id && !peers.iter().any(|p| p.node_id == r.node_id))
    {
        let Some(rel) = relayed.iter().find(|m| m.node_id == r.node_id) else {
            continue;
        };
        let (lag, behind) = lag_of(rel.applied_seq, None);
        nodes.push(ClusterNode {
            node_id: r.node_id.clone(),
            site: r.site.clone(),
            witness: r.witness,
            eligible: r.eligible,
            ephemeral: r.ephemeral,
            role: "replica".into(),
            up: true,
            connected: false,
            link: "relayed".into(),
            protocol: 0,
            ready: rel.ready,
            config_seq: rel.applied_seq,
            config_lag: lag,
            behind_seconds: behind,
            last_seen_seconds_ago: now.saturating_sub(rel.heard_ms) / 1000,
            assertion_key_fingerprint: wrendns_cluster::pki::assertion_key_fingerprint(
                &r.assertion_key,
            ),
            ..ClusterNode::default()
        });
    }
    if local.uptime_s >= REGISTRY_ONLY_AFTER_S {
        for r in registry.iter().filter(|r| {
            !r.ephemeral
                && r.node_id != me.node_id
                && !peers.iter().any(|p| p.node_id == r.node_id)
                && !relayed.iter().any(|m| m.node_id == r.node_id)
        }) {
            nodes.push(ClusterNode {
                node_id: r.node_id.clone(),
                site: r.site.clone(),
                witness: r.witness,
                eligible: r.eligible,
                role: "replica".into(),
                link: "none".into(),
                protocol: 0,
                last_seen_seconds_ago: (now / 1000).saturating_sub(r.joined),
                assertion_key_fingerprint: wrendns_cluster::pki::assertion_key_fingerprint(
                    &r.assertion_key,
                ),
                ..ClusterNode::default()
            });
        }
    }
    witness_view(&mut nodes, &c.voter_replies(), now);
    query_shares(&mut nodes);
    let sync = c.sync_status();
    let cert_days = expires.saturating_sub(now / 1000) / 86_400;
    let mut checks = health_checks(&nodes, peers.is_empty(), newest, sync.error, cert_days);
    let failover = failover_view(c, &nodes);
    checks.push(versions_check(&nodes));
    checks.push(host_check(&nodes));
    checks.push(balance_check(&nodes));
    // T5.4c (ADR-066) — a CA rotation in progress, and whom it waits for.
    if let Some(r) = wrendns_cluster::rotation::current(&c.identity.reload()) {
        let waiting = if r.pending.is_empty() {
            "the next step comes within seconds".to_owned()
        } else {
            format!("waiting for {}", r.pending.join(", "))
        };
        checks.push(wrendns_api::model::ClusterCheck {
            id: "ca_rotation".into(),
            ok: true,
            summary: format!(
                "CA rotation in progress (phase `{}`): {waiting}",
                r.phase
            ),
            fix: (!r.pending.is_empty()).then(|| {
                "A member that's away holds the rotation until it's back; links keep working meanwhile.".to_owned()
            }),
        });
    }
    // ADR-056 — `auto` without enough voters is manual in practice: say so.
    if failover.mode == "auto" {
        checks.push(failover_check(&failover));
        if failover.active {
            checks.push(voter_links_check(&failover));
        }
    }
    let events = events_view(c);
    ClusterView {
        enabled: true,
        cluster_id: Some(me.cluster_id.clone()),
        name: Some(me.cluster_name.clone()),
        this_node: Some(me.node_id.clone()),
        newest_config_seq: newest,
        healthy: checks.iter().all(|c| c.ok),
        checks,
        nodes,
        events,
        authority: Some(c.identity.reload().meta.config_authority),
        conflicts: Vec::new(),
        failover: Some(failover),
        source: None,
        rollout: None,
        host: None,
    }
}

/// The event log, newest first.
fn events_view(c: &Cluster) -> Vec<wrendns_api::model::ClusterEvent> {
    use wrendns_api::model::ClusterEvent;
    let mut events: Vec<ClusterEvent> = c
        .events()
        .into_iter()
        .map(|e| ClusterEvent {
            at: format_us(e.ts_ms.saturating_mul(1000)),
            kind: e.kind.into(),
            node_id: e.node,
            detail: e.detail,
        })
        .collect();
    events.reverse();
    events
}

/// REQ: CLU-010 — mixed versions work (within one protocol version) but are meant to be
/// brief: an upgrade in progress.
fn versions_check(nodes: &[wrendns_api::model::ClusterNode]) -> wrendns_api::model::ClusterCheck {
    // REQ: OPS-010 — a node in maintenance may be the one being upgraded.
    // REQ: CLU-005 (T21.6, ADR-948) — a local build's `<version>-dev` is the version it names, so it
    // counts as one version with that release: the key drops the `-dev` suffix, and the text shows
    // the first node's own string for each key.
    // REQ: CLU-008 (ADR-1141; upstream bb4262c92) — a registry-only node (`link == "none"`, never
    // heard from since this process started) has no known version yet, so it counts for none.
    let mut versions: Vec<(String, String)> = nodes
        .iter()
        .filter(|n| n.maintenance.is_none() && n.link != "none")
        .map(|n| {
            let release = n.version.strip_suffix("-dev").unwrap_or(&n.version);
            (
                format!("{release} (protocol {})", n.protocol),
                format!("{} (protocol {})", n.version, n.protocol),
            )
        })
        .collect();
    versions.sort();
    versions.dedup_by(|a, b| a.0 == b.0);
    let names: Vec<&str> = versions.iter().map(|(_, shown)| shown.as_str()).collect();
    let ok = names.len() <= 1;
    wrendns_api::model::ClusterCheck {
        id: "versions".into(),
        ok,
        summary: if ok {
            format!("Every node runs {}", names.first().copied().unwrap_or("the same version"))
        } else {
            format!("Mixed versions: {}", names.join(", "))
        },
        fix: (!ok).then(|| {
            "Finish the upgrade: replicas first, then the primary. Nodes one protocol version apart keep working together meanwhile.".to_owned()
        }),
    }
}

/// Whether automatic failover can work: enough voters, and a majority reachable.
fn failover_check(f: &wrendns_api::model::ClusterFailover) -> wrendns_api::model::ClusterCheck {
    let majority = f.reachable_voters * 2 > f.voters;
    let (ok, summary, fix) = if f.active {
        (
            majority,
            format!(
                "{} of {} voters reachable (a majority elects and keeps the primary)",
                f.reachable_voters, f.voters
            ),
            "Bring voters back, or check the cluster port between them: without a majority, no primary keeps its lease and configuration changes pause (DNS keeps answering).",
        )
    } else {
        (
            false,
            format!(
                "Automatic failover needs 3 or more voters; this cluster has {}",
                f.voters
            ),
            "Add a witness (`wrendns cluster join <token> --witness`, then `wrendns cluster witness`) or another eligible node.",
        )
    };
    wrendns_api::model::ClusterCheck {
        id: "failover".into(),
        ok,
        summary,
        fix: (!ok).then(|| fix.to_owned()),
    }
}

/// REQ: CLU-005 (T24.38, ADR-1018) — a voter's link that drops this many times within
/// [`UNSTABLE_WINDOW`] is reported as reached only some of the time. A restart of either node
/// (a rolling upgrade) is not a drop: the peer comes back as another process (`Hello.instance`).
/// Nor is a main link that either side moved on purpose (`Leaving`, `Switch`): the count is of
/// unexpected losses of a link to a peer that stayed up.
const UNSTABLE_DROPS: u32 = 3;
const UNSTABLE_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);

fn unstable_voters(c: &Cluster, voters: &[String]) -> Vec<wrendns_api::model::UnstableVoter> {
    c.link_drops(UNSTABLE_WINDOW)
        .into_iter()
        .filter(|(id, (n, _))| *n >= UNSTABLE_DROPS && voters.contains(id))
        .map(
            |(node_id, (drops, last))| wrendns_api::model::UnstableVoter {
                node_id,
                drops,
                window_seconds: UNSTABLE_WINDOW.as_secs(),
                last_drop_seconds_ago: last.as_secs(),
            },
        )
        .collect()
}

/// REQ: CLU-005 (T24.38, ADR-1018) — the `voter_links` check: a voter that is up now but whose
/// link keeps dropping can't be counted on for a vote (names the voters; passes when steady).
fn voter_links_check(f: &wrendns_api::model::ClusterFailover) -> wrendns_api::model::ClusterCheck {
    let ok = f.unstable_voters.is_empty();
    wrendns_api::model::ClusterCheck {
        id: "voter_links".into(),
        ok,
        summary: if ok {
            "Every voter's link is steady".into()
        } else {
            let list: Vec<String> = f
                .unstable_voters
                .iter()
                .map(|v| format!("{} (dropped {} times in {} min)", v.node_id, v.drops, v.window_seconds / 60))
                .collect();
            format!("A voter's link comes and goes: {}", list.join(", "))
        },
        fix: (!ok).then(|| {
            "A voter reached only some of the time can lose an election or a lease renewal. Check the network and cluster port between the nodes, and whether a node restarts; the log's \"the main link ended\" lines say how long each link lasted and why it ended.".to_owned()
        }),
    }
}

/// REQ: CLU-005 (T24.46, ADR-1130) — the site of the node named as the fallback, from the node
/// list; `None` when the node is not in it.
fn fallback_site(fallback: &str, nodes: &[wrendns_api::model::ClusterNode]) -> Option<String> {
    nodes
        .iter()
        .find(|n| n.node_id == fallback)
        .map(|n| n.site.clone())
}

/// REQ: CLU-005 (T24.46, ADR-1130) — the fallback fields of the election's view as the API reports
/// them: the name, its site (the name the Cluster page shows), since when, and the epoch heard.
fn fallback_fields(
    v: &wrendns_cluster::failover::FailoverView,
    nodes: &[wrendns_api::model::ClusterNode],
) -> (Option<String>, Option<String>, Option<u64>, Option<u64>) {
    let site = v.fallback.as_deref().and_then(|f| fallback_site(f, nodes));
    (
        v.fallback.clone(),
        site,
        v.fallback_since_ms,
        v.fallback_heard_epoch,
    )
}

/// The election as the API reports it (ADR-056).
fn failover_view(
    c: &Cluster,
    nodes: &[wrendns_api::model::ClusterNode],
) -> wrendns_api::model::ClusterFailover {
    let id = c.identity.reload();
    let voters = wrendns_cluster::failover::voters(&id);
    let reachable = voters
        .iter()
        .filter(|v| **v == id.meta.node_id || nodes.iter().any(|n| n.node_id == **v && n.connected))
        .count();
    let v = c.failover_view();
    let (fallback, fallback_site, fallback_since, fallback_heard_epoch) =
        fallback_fields(&v, nodes);
    wrendns_api::model::ClusterFailover {
        fallback,
        fallback_site,
        fallback_since,
        fallback_heard_epoch,
        mode: id.meta.failover.clone(),
        active: wrendns_cluster::failover::active(&id),
        voters: u32::try_from(voters.len()).unwrap_or(u32::MAX),
        reachable_voters: u32::try_from(reachable).unwrap_or(u32::MAX),
        lease_held: v.leading.is_some() && v.lease_ms_left > 0,
        #[allow(clippy::cast_precision_loss)]
        lease_seconds_left: v.leading.map(|_| v.lease_ms_left as f64 / 1000.0),
        voted_epoch: v.ballot_epoch,
        voted_for: (!v.ballot_for.is_empty()).then(|| v.ballot_for.clone()),
        unstable_voters: unstable_voters(c, &voters),
    }
}

/// The Cluster page's pass/fail list, each failure with what to do about it.
fn health_checks(
    nodes: &[wrendns_api::model::ClusterNode],
    no_peers: bool,
    newest: u64,
    sync_error: Option<String>,
    cert_days: u64,
) -> Vec<wrendns_api::model::ClusterCheck> {
    use wrendns_api::model::ClusterCheck;
    let check = |id: &str, ok: bool, summary: String, fix: &str| ClusterCheck {
        id: id.into(),
        ok,
        summary,
        fix: (!ok).then(|| fix.to_owned()),
    };
    // REQ: OPS-010 — nodes in maintenance are expected to be down, behind, or not serving.
    let counted = || nodes.iter().filter(|n| n.maintenance.is_none());
    let down: Vec<&str> = counted()
        .filter(|n| !n.up)
        .map(|n| n.node_id.as_str())
        .collect();
    let primary_up = nodes.iter().any(|n| n.role == "primary" && n.up);
    // REQ: CLU-009 (T24.33) — a witness only votes: it is counted as up or down, never as behind
    // or not serving.
    let lagging: Vec<&str> = counted()
        .filter(|n| !n.witness && n.up && n.behind_seconds.is_some_and(|s| s > LAG_WARN_SECS))
        .map(|n| n.node_id.as_str())
        .collect();
    let not_serving: Vec<&str> = counted()
        .filter(|n| !n.witness && n.up && !n.ready)
        .map(|n| n.node_id.as_str())
        .collect();
    vec![
        check(
            "peers_up",
            down.is_empty() && !no_peers,
            if no_peers {
                "No other node has connected yet".into()
            } else if down.is_empty() {
                format!("All {} nodes are up", nodes.len())
            } else {
                format!("Not heard from in 15 s: {}", down.join(", "))
            },
            "Check that the node is running and can reach the primary's cluster port (`wrendns cluster status` on it shows the URL); DNS on every node keeps working meanwhile.",
        ),
        check(
            "primary_present",
            primary_up,
            if primary_up {
                "The primary is up".into()
            } else {
                "The primary is unreachable".into()
            },
            "Configuration changes wait until the primary is back; every node keeps serving its last version. Check the primary's pod or service, and its cluster port.",
        ),
        check(
            "in_sync",
            lagging.is_empty(),
            if lagging.is_empty() {
                format!("Every reachable node runs configuration version {newest}")
            } else {
                format!("Behind for over {LAG_WARN_SECS} s: {}", lagging.join(", "))
            },
            "Look at the node's events for `sync_failed`; a configuration the node can't use (an unknown setting from a newer primary) needs that node upgraded.",
        ),
        check(
            "sync_errors",
            sync_error.is_none(),
            sync_error.map_or_else(
                || "No replication errors on this node".into(),
                |e| format!("Last sync failed: {e}"),
            ),
            "The node retries every 2 s and keeps serving its last version; the error says what's wrong.",
        ),
        check(
            "serving",
            not_serving.is_empty(),
            if not_serving.is_empty() {
                "Every reachable node is serving DNS".into()
            } else {
                format!("Not serving DNS: {}", not_serving.join(", "))
            },
            "A node that isn't ready has a listener that failed to bind or is shutting down; see its log.",
        ),
        check(
            "certificate",
            cert_days >= CERT_WARN_DAYS,
            format!("This node's cluster certificate is valid for {cert_days} more days"),
            "Renewal is automatic once T5.4 lands; until then, re-join the node with a fresh token before it expires.",
        ),
    ]
}

/// REQ: CLU-005 — manual promotion (ADR-051): this node becomes primary in a new epoch.
/// `gitops_source` is whether this node's own configuration comes from Git (ADR-048).
/// Whether this node may be promoted now, and the epoch and mode it would take (AGT-002
/// dry run): `(epoch, emergency)`.
pub(crate) fn promote_plan(
    c: &Cluster,
    gitops_source: bool,
    emergency: bool,
) -> Result<(u64, bool), String> {
    use wrendns_cluster::node::Role;
    let id = c.identity.reload();
    if c.is_primary() {
        return Err("this node is already the primary".into());
    }
    if !id.meta.eligible {
        return Err("this node isn't eligible to be primary (it joined without --eligible)".into());
    }
    if wrendns_cluster::failover::active(&id) {
        return Err("automatic failover is on: the cluster elects its primary by vote (`wrendns cluster set-failover manual` on the primary to promote by hand)".into());
    }
    if !id.holds_ca() {
        return Err("this node doesn't have the cluster key yet: the primary shares it with eligible nodes once they connect".into());
    }
    let gitops = id.meta.config_authority == "gitops";
    let now = now_ms();
    if let Some(p) = c.members().iter().find(|m| m.primary && m.up(now)) {
        // ADR-048 — an emergency primary only holds the cluster until a node that can publish
        // is back: that node takes over without anyone stopping the emergency primary (its
        // newer epoch fences it).
        let would_publish = !emergency && (!gitops || gitops_source);
        if !takeover_allowed(applied_manifest(c).as_ref(), &p.node_id, would_publish) {
            return Err(format!(
                "the primary ({}, site {}) is up: promote a node only when the primary is gone",
                p.node_id, p.site
            ));
        }
    }
    if gitops && !gitops_source && !emergency {
        return Err("this cluster's configuration comes from Git and this node isn't GitOps-managed: promote with emergency to keep the cluster coordinated on the last version".into());
    }
    let role = if emergency || (gitops && !gitops_source) {
        Role::Emergency
    } else {
        Role::Primary
    };
    let epoch = c
        .members()
        .iter()
        .map(|m| m.epoch)
        .fold(c.role().1, u64::max)
        + 1;
    Ok((epoch, role == Role::Emergency))
}

/// REQ: CLU-005 (ADR-1130, 3f) — the advice a manual promotion plan adds: the replica the primary
/// named as its fallback in its last heartbeat (`primary` may be gone: the name is the last one
/// heard), unless it is this node. `None` when no primary named one.
pub(crate) fn fallback_advice(
    members: &[wrendns_cluster::net::Member],
    self_id: &str,
) -> Option<String> {
    let named = members
        .iter()
        .find(|m| m.primary)
        .and_then(|m| m.fallback.as_deref())?;
    Some(if named == self_id {
        "The named fallback is this node.".to_owned()
    } else {
        format!("The named fallback is {named}: promote that node first when it is up.")
    })
}

/// How long the conditions for an automatic takeover must hold before it happens: a node that
/// has just come back first settles (connections, the latest version).
const TAKEOVER_AFTER: Duration = Duration::from_secs(60);

/// REQ: CLU-005 (ADR-048, review 05 q2) — the emergency primary this node should take over
/// from now, if any: this node is Git-managed and not the primary, the version it applied is
/// an emergency primary's, that very node is up, and [`promote_plan`] agrees. Never any other
/// primary: with the primary simply gone, promotion stays a person's decision (ADR-051).
fn takeover_due(c: &Cluster, gitops_source: bool) -> Option<String> {
    if !gitops_source || c.is_primary() {
        return None;
    }
    let applied = applied_manifest(c).filter(|m| m.emergency)?;
    let now = now_ms();
    let up = c
        .members()
        .iter()
        .find(|m| m.primary && m.up(now))
        .map(|m| m.node_id.clone())?;
    (up == applied.primary && takeover_possible(c)).then_some(up)
}

/// REQ: CLU-005 (ADR-154, GitHub issue #3) — whether this node could take over now. Under
/// automatic failover the takeover is a handover and an election (the voters' leases decide who
/// is primary, so [`promote_plan`] refuses by design), which needs only a node that can stand;
/// otherwise [`promote_plan`] decides.
fn takeover_possible(c: &Cluster) -> bool {
    let id = c.identity.reload();
    if wrendns_cluster::failover::active(&id) {
        return can_stand_to_take_over(
            c.role().0,
            id.meta.eligible,
            id.meta.witness,
            id.holds_ca(),
        );
    }
    promote_plan(c, true, false).is_ok()
}

/// REQ: CLU-005 (ADR-154) — a node can take over by election when it isn't the primary and can
/// stand: eligible, not a witness, and holding the cluster key (a winner must be able to sign).
fn can_stand_to_take_over(
    role: wrendns_cluster::node::Role,
    eligible: bool,
    witness: bool,
    holds_ca: bool,
) -> bool {
    use wrendns_cluster::node::Role;
    !matches!(role, Role::Primary | Role::Emergency) && eligible && !witness && holds_ca
}

/// Takes over from an emergency primary once [`takeover_due`] has held for
/// [`TAKEOVER_AFTER`]. Checks every 10 s, off the DNS path (CLU-004).
async fn takeover(c: Arc<Cluster>, gitops_source: bool, mut stop: watch::Receiver<bool>) {
    if !gitops_source {
        return;
    }
    let mut since: Option<std::time::Instant> = None;
    // After asking for a handover, wait for it to work (the lease, an election, and the 60 s
    // give-up) before asking again.
    let mut quiet_until: Option<std::time::Instant> = None;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
        if quiet_until.is_some_and(|t| std::time::Instant::now() < t) {
            continue;
        }
        let c2 = Arc::clone(&c);
        let due = tokio::task::spawn_blocking(move || takeover_due(&c2, true))
            .await
            .ok()
            .flatten();
        let Some(from) = due else {
            since = None;
            continue;
        };
        if since.get_or_insert_with(std::time::Instant::now).elapsed() < TAKEOVER_AFTER {
            continue;
        }
        since = None;
        // REQ: CLU-005 (ADR-154, GitHub issue #3) — under automatic failover a role can't be set
        // by hand (the voters' leases decide), so ask the emergency primary to hand over: it stops
        // renewing its lease, the nodes that aren't Git-managed hold back, and this node is
        // elected. The election, not this loop, makes it the primary.
        if wrendns_cluster::failover::active(&c.identity.reload()) {
            match wrendns_cluster::failover::ask_handover(&c, &from).await {
                Ok(()) => {
                    warn!(from = %from, "cluster: asked the emergency primary to hand over (ADR-154)");
                    c.event(
                        "takeover",
                        &c.identity.meta.node_id,
                        format!("asked the emergency primary {from} to hand over: it stops renewing its lease so this node is elected"),
                    );
                    quiet_until = Some(std::time::Instant::now() + 2 * TAKEOVER_AFTER);
                }
                Err(e) => warn!("cluster: the emergency primary refused to hand over: {e}"),
            }
            continue;
        }
        let c2 = Arc::clone(&c);
        match tokio::task::spawn_blocking(move || promote(&c2, true, false)).await {
            Ok(Ok(epoch)) => {
                warn!(epoch, from = %from, "cluster: took over from the emergency primary (ADR-048)");
                c.event(
                    "takeover",
                    &c.identity.meta.node_id,
                    format!("took over from the emergency primary {from} in epoch {epoch}"),
                );
            }
            Ok(Err(e)) => warn!("cluster: couldn't take over from the emergency primary: {e}"),
            Err(e) => warn!("cluster: the takeover check failed: {e}"),
        }
    }
}

/// The manifest this node last applied (what it would take over from).
fn applied_manifest(c: &Cluster) -> Option<wrendns_cluster::sync::ClusterManifest> {
    let bytes = std::fs::read(c.identity.dir.join("applied.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// ADR-048 — whether a node may be promoted while `primary_up` is up: only when that node is
/// the emergency primary of the version this node applied, and this node would publish
/// (it isn't asking to be an emergency primary itself).
fn takeover_allowed(
    applied: Option<&wrendns_cluster::sync::ClusterManifest>,
    primary_up: &str,
    would_publish: bool,
) -> bool {
    would_publish && applied.is_some_and(|m| m.emergency && m.primary == primary_up)
}

/// Promotes this node to primary (ADR-051) after the checks in [`promote_plan`].
pub(crate) fn promote(c: &Cluster, gitops_source: bool, emergency: bool) -> Result<u64, String> {
    use wrendns_cluster::node::Role;
    let (epoch, frozen) = promote_plan(c, gitops_source, emergency)?;
    let id = c.identity.reload();
    let role = if frozen {
        Role::Emergency
    } else {
        Role::Primary
    };
    c.set_role(role, epoch)?;
    c.event(
        "promoted",
        &id.meta.node_id,
        format!(
            "epoch {epoch}{}",
            if role == Role::Emergency {
                " (emergency: configuration frozen)"
            } else {
                ""
            }
        ),
    );
    tracing::warn!(
        epoch,
        emergency = role == Role::Emergency,
        "this node is now the cluster primary"
    );
    Ok(epoch)
}

/// `wrendns cluster init`.
pub(crate) fn init(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    name: &str,
    advertise: Vec<String>,
    site: Option<&str>,
    authority: &str,
) -> ExitCode {
    let site = site.unwrap_or(cfg.cluster.site.as_str());
    match Identity::init_with(data_dir(cfg), name, advertise, site, authority) {
        Ok(id) => {
            let _ = writeln!(
                out,
                "Created cluster `{name}` (ID {}); this node ({}) is its primary and holds the cluster CA.",
                id.meta.cluster_id, id.meta.node_id
            );
            let _ = writeln!(
                out,
                "Restart wrendns to open the cluster port ({}), then: wrendns cluster token create",
                cfg.cluster.listen.as_str()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `wrendns cluster token create`.
pub(crate) fn token_create(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    ttl_s: u64,
    urls: Vec<String>,
    grants: wrendns_cluster::node::TokenGrants,
) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster: run `wrendns cluster init` first"),
        Err(e) => return fail(&e),
    };
    match id.create_token_for(ttl_s, (!urls.is_empty()).then_some(urls), grants) {
        Ok(t) => {
            // The token is the only output on stdout, so it can be piped into a Secret.
            let _ = writeln!(out, "{}", t.encode());
            eprintln!(
                "Valid for {} and usable by any number of nodes until then. Treat it like a password.\n\
                 Its ID is {}: `wrendns cluster token revoke {}` stops it early.",
                human(ttl_s),
                wrendns_cluster::node::token_id(&wrendns_cluster::token::Token::secret_hash(
                    &t.secret
                )),
                wrendns_cluster::node::token_id(&wrendns_cluster::token::Token::secret_hash(
                    &t.secret
                )),
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// REQ: CLU-001 (review 05-07) — `wrendns cluster token list`.
pub(crate) fn token_list(cfg: &wrendns_config::Config, out: &mut impl Write) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster: run `wrendns cluster init` first"),
        Err(e) => return fail(&e),
    };
    let tokens = id.tokens();
    if tokens.is_empty() {
        let _ = writeln!(out, "No join tokens are valid now.");
    }
    let now = now_ms() / 1000;
    for (token, exp, grants) in tokens {
        let may = match (grants.eligible, grants.witness) {
            (true, true) => "a member, an eligible node, or a witness",
            (true, false) => "a member or an eligible node",
            (false, true) => "a member or a witness",
            (false, false) => "a member",
        };
        let _ = writeln!(
            out,
            "{token}  expires in {}  brings {may}",
            human(exp.saturating_sub(now))
        );
    }
    ExitCode::SUCCESS
}

/// REQ: CLU-001 (review 05-07) — `wrendns cluster token revoke`: by ID, or the token itself.
pub(crate) fn token_revoke(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    which: &str,
) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster: run `wrendns cluster init` first"),
        Err(e) => return fail(&e),
    };
    let hash = match wrendns_cluster::token::Token::decode(which.trim()) {
        Ok(t) => wrendns_cluster::token::Token::secret_hash(&t.secret),
        Err(_) => which.to_owned(),
    };
    match id.revoke_token(&hash) {
        Ok(0) => fail("no valid join token has that ID (`wrendns cluster token list` shows them)"),
        Ok(n) => {
            let _ = writeln!(
                out,
                "Revoked {n} join token(s). Nodes that already joined stay members."
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `wrendns cluster join`.
pub(crate) fn join(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    token: &str,
    advertise: Vec<String>,
    site: Option<&str>,
    eligible: bool,
    witness: bool,
) -> ExitCode {
    let dir = data_dir(cfg);
    if witness && advertise.is_empty() {
        return fail("a witness needs --advertise: the voters dial it");
    }
    let eligible = eligible && !witness;
    match Identity::load(dir) {
        Ok(Some(id)) => {
            return fail(&format!(
                "this node is already in cluster `{}`",
                id.meta.cluster_name
            ));
        }
        Ok(None) => {}
        Err(e) => return fail(&e),
    }
    let token = match Token::decode(token.trim()) {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    let key = match pki::new_node_key() {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    let ak = match pki::new_assertion_key() {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    let site = site.unwrap_or(cfg.cluster.site.as_str()).to_owned();
    let req = JoinRequest {
        witness,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: advertise.clone(),
        site: site.clone(),
        eligible,
        version: VERSION.to_owned(),
        assertion_key: ak.public_hex.clone(),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e.to_string()),
    };
    let resp = match rt.block_on(net::join(&token, &req)) {
        Ok(r) => r,
        Err(e) => return fail(&format!("join failed: {e}")),
    };
    match Identity::save_joined_with_assertion_key(
        dir,
        &key.key_pem,
        Some(&ak.key_pem),
        &resp,
        &site,
        eligible,
        advertise,
    ) {
        Ok(mut id) => {
            if witness && let Err(e) = id.mark_witness() {
                return fail(&e);
            }
            // REQ: CLU-903 (rule 6) — write the DHCP first-start marker on join for eligible nodes.
            if eligible {
                let paths = wrendns_store::dhcp::DhcpPaths::in_dir(dir);
                if !wrendns_store::dhcp::store_present(&paths.store) {
                    let _ = paths.marker_file().write();
                }
            }
            let _ = writeln!(
                out,
                "Joined cluster `{}` as node {} (site {site}).",
                id.meta.cluster_name, id.meta.node_id
            );
            if witness && cfg.dhcp.enabled {
                let _ = writeln!(
                    out,
                    "DHCP: a witness holds no DHCP leases or serving state; it votes in elections so a two-node DHCP pair can fail over automatically."
                );
            }
            let _ = writeln!(out, "Restart wrendns to connect.");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `wrendns cluster status`: this node's identity, offline. Live peers are in the API
/// (`GET /api/v1/system/info`, `cluster.peers`).
pub(crate) fn status(cfg: &wrendns_config::Config, out: &mut impl Write) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => {
            let _ = writeln!(out, "Not in a cluster (standalone).");
            return ExitCode::SUCCESS;
        }
        Err(e) => return fail(&e),
    };
    let m = &id.meta;
    let expires = expiry_unix(&id.cert_pem);
    let _ = writeln!(out, "cluster    {} ({})", m.cluster_name, m.cluster_id);
    let _ = writeln!(out, "node       {}", m.node_id);
    let _ = writeln!(out, "site       {}", m.site);
    let _ = writeln!(
        out,
        "role       {}",
        if id.is_primary() {
            "primary (holds the cluster CA)"
        } else {
            "replica"
        }
    );
    let _ = writeln!(out, "eligible   {}", m.eligible);
    let _ = writeln!(
        out,
        "advertise  {}",
        if m.advertise.is_empty() {
            "-".to_owned()
        } else {
            m.advertise.join(", ")
        }
    );
    // REQ: CLU-001 (#356) — the primary as the running node last recorded it; the file is rewritten
    // at each sweep, so an empty line means it has not learned of one yet.
    if !id.is_primary() {
        if m.live_primary_urls.is_empty() {
            let _ = writeln!(
                out,
                "primary    unknown (not learned yet; the API lists the members)"
            );
        } else {
            let _ = writeln!(out, "primary    {}", m.live_primary_urls.join(", "));
        }
    }
    if let Some(fp) = id
        .assertion_public_key()
        .and_then(|k| pki::assertion_key_fingerprint(&k))
    {
        let _ = writeln!(out, "assert key {}", &fp[..16]);
    }
    let _ = writeln!(
        out,
        "cert until {}",
        format_us(expires.saturating_mul(1_000_000))
    );
    ExitCode::SUCCESS
}

/// When this node's cluster certificate expires (Unix seconds).
pub(crate) fn cert_expiry_unix(c: &Cluster) -> u64 {
    expiry_unix(&c.identity.reload().cert_pem)
}

/// When a certificate expires (Unix seconds); `validity` gives (seconds left, lifetime).
fn expiry_unix(cert_pem: &str) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    pki::validity(cert_pem).map_or(0, |(left, _)| now.saturating_add_signed(left))
}

/// `wrendns cluster promote`: offline (the running server picks it up when restarted). The
/// API and UI promote a running node without a restart.
pub(crate) fn promote_offline(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    emergency: bool,
) -> ExitCode {
    use wrendns_cluster::node::Role;
    let mut id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster"),
        Err(e) => return fail(&e),
    };
    if id.is_primary() {
        return fail("this node is already the primary");
    }
    if !id.meta.eligible || !id.holds_ca() {
        return fail(
            "this node can't be primary: it must be eligible and have received the cluster key",
        );
    }
    let gitops = id.meta.config_authority == "gitops";
    let source = crate::replication::gitops_capable(cfg);
    if gitops && !source && !emergency {
        return fail(
            "this cluster's configuration comes from Git and this node isn't GitOps-managed: use --emergency",
        );
    }
    let role = if emergency || (gitops && !source) {
        Role::Emergency
    } else {
        Role::Primary
    };
    let epoch = id.meta.epoch + 1;
    if let Err(e) = id.save_role(role, epoch) {
        return fail(&e);
    }
    if let Err(e) = id.ensure_primary_assertion_key() {
        let _ = writeln!(out, "Warning: guarded assertion key unavailable: {e}");
    }
    let _ = writeln!(
        out,
        "This node is now the primary in epoch {epoch}{}. Restart wrendns to take over.",
        if role == Role::Emergency {
            " (emergency: configuration stays at the last version)"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "Only do this when the old primary is gone: if it's still running, it steps down when it sees epoch {epoch}, and its changes since are kept under Conflicts."
    );
    ExitCode::SUCCESS
}

/// `wrendns cluster set-authority` (on the primary; restart to publish it).
pub(crate) fn set_authority(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    authority: &str,
) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster"),
        Err(e) => return fail(&e),
    };
    if !id.is_primary() {
        return fail("run this on the primary");
    }
    if !matches!(authority, "api" | "gitops") {
        return fail("the authority is `api` or `gitops`");
    }
    if let Err(e) = id.save_authority(authority) {
        return fail(&e);
    }
    let _ = writeln!(
        out,
        "Config authority is now `{authority}`. Restart wrendns to publish it; every node follows."
    );
    ExitCode::SUCCESS
}

/// `wrendns cluster set-failover manual|auto` (ADR-056), on the primary.
pub(crate) fn set_failover(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    mode: &str,
) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster"),
        Err(e) => return fail(&e),
    };
    if !id.is_primary() {
        return fail("run this on the primary");
    }
    if let Err(e) = id.save_failover(mode) {
        return fail(&e);
    }
    let voters = wrendns_cluster::failover::voters(&id).len();
    // REQ: CLU-005 (ADR-960) — a running primary takes the mode up within a second, signs it into
    // its next record, and (under `auto`) renews its lease at once: no restart is needed.
    let _ = writeln!(
        out,
        "Failover is now `{mode}`. A running primary signs it into its next record and every node follows; no restart is needed."
    );
    if mode == "auto" && voters < 3 {
        let _ = writeln!(
            out,
            "Note: the cluster has {voters} voter(s); elections need 3 or more. Add a witness \
             (`wrendns cluster join <token> --witness --advertise <url>`, then `wrendns cluster witness`)."
        );
    }
    if cfg.dhcp.enabled {
        let note = if mode == "auto" {
            "DHCP: automatic failover allows the elected primary to keep serving with its election lease once every serving node stores the updated record version."
        } else {
            "DHCP: manual failover requires direct acknowledgements from every node in the serving set (a down standby stops renewals until it returns or is removed by statement)."
        };
        let _ = writeln!(out, "{note}");
    }
    ExitCode::SUCCESS
}

/// `wrendns cluster rotate-ca [--status]` (T5.4c, ADR-066).
pub(crate) fn rotate_ca(
    cfg: &wrendns_config::Config,
    out: &mut impl Write,
    status: bool,
    reset_trust_mark: bool,
) -> ExitCode {
    use wrendns_cluster::rotation;
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) => id,
        Ok(None) => return fail("this node isn't in a cluster"),
        Err(e) => return fail(&e),
    };
    // REQ: CLU-001 (ADR-1143) - the operator's recovery if a trust mark is ever wrong.
    if reset_trust_mark {
        // A replica also forgets the version it holds as applied (a forged one may have raised
        // it); the running node is told through a flag file.
        if !id.is_primary()
            && let Err(e) = crate::replication::reset_applied_version(cfg)
        {
            return fail(&e);
        }
        return match id.reset_trust_mark() {
            Ok(had) => {
                let _ = writeln!(
                    out,
                    "{}",
                    if had {
                        "The trust mark is reset (and, on a replica, the configuration version it holds): the next configuration from the primary is taken, and starts a new mark."
                    } else {
                        "This node has no trust mark."
                    }
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        };
    }
    if status {
        match rotation::current(&id) {
            None => {
                let _ = writeln!(out, "No CA rotation in progress.");
            }
            Some(r) => {
                let waiting = match r.phase.as_str() {
                    "trust" => "members still to trust the new CA",
                    _ => "members still to get a certificate from the new CA",
                };
                let _ = writeln!(
                    out,
                    "CA rotation: phase `{}` (new CA {}).",
                    r.phase,
                    &r.new_fp[..r.new_fp.len().min(16)]
                );
                if r.pending.is_empty() {
                    let _ = writeln!(
                        out,
                        "Nothing to wait for: the next step comes within a few seconds."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "Waiting for {} {waiting}: {}",
                        r.pending.len(),
                        r.pending.join(", ")
                    );
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    let label = {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        format!("rotated {secs}")
    };
    match rotation::start(&id, &label) {
        Ok(r) => {
            let _ = writeln!(
                out,
                "Started a CA rotation (new CA {}). The running primary sends it to every node,                  switches once all trust it, and retires the old CA once all have new certificates.                  Follow it with `wrendns cluster rotate-ca --status` or on the Cluster page.",
                &r.new_fp[..r.new_fp.len().min(16)]
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `wrendns cluster witness`: a vote-only member (ADR-056). Runs the cluster channel and
/// the election, nothing else: no DNS, no lists, no API.
pub(crate) fn witness(cfg: &wrendns_config::Config) -> ExitCode {
    let id = match Identity::load(data_dir(cfg)) {
        Ok(Some(id)) if id.meta.witness => id,
        Ok(Some(_)) => return fail("this node isn't a witness (join with --witness)"),
        Ok(None) => {
            return fail(
                "this node isn't in a cluster: `wrendns cluster join <token> --witness` first",
            );
        }
        Err(e) => return fail(&e),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(&e.to_string()),
    };
    rt.block_on(async {
        let (stop_tx, stop) = watch::channel(false);
        info!(cluster = %id.meta.cluster_name, node = %id.meta.node_id, "witness: voting in elections only");
        let cluster = Cluster::new(id, VERSION);
        let c = Arc::clone(&cluster);
        cluster.set_rpc_handler(Arc::new(move |peer, kind, body| {
            let c = Arc::clone(&c);
            Box::pin(async move {
                if kind != wrendns_cluster::failover::KIND {
                    return Err("a witness only votes".to_owned());
                }
                tokio::task::spawn_blocking(move || wrendns_cluster::failover::answer(&c, &peer, &body))
                    .await
                    .map_err(|e| e.to_string())?
            })
        }));
        if let Ok(addr) = cfg.cluster.listen.as_str().parse::<SocketAddr>() {
            let (c, stop) = (Arc::clone(&cluster), stop.clone());
            tokio::spawn(async move {
                if let Err(e) = net::serve(c, addr, stop).await {
                    warn!(%addr, "cluster port: {e}");
                }
            });
        }
        tokio::spawn(net::dial(Arc::clone(&cluster), stop.clone()));
        tokio::spawn(net::mesh(Arc::clone(&cluster), stop.clone()));
        // REQ: CLU-009 (T24.33) — a witness reports its process start and uptime in its
        // heartbeats (peers already read both fields), so the Cluster page shows how long it has
        // been up. It reports nothing else: no configuration, no DNS.
        tokio::spawn(report_uptime(Arc::clone(&cluster), stop.clone()));
        tokio::spawn(wrendns_cluster::failover::run(Arc::clone(&cluster), stop.clone()));
        // T5.4c: the CAs to trust (a rotation) and the witness's own certificate renewal.
        tokio::spawn(net::follow_trust(Arc::clone(&cluster), stop.clone()));
        tokio::spawn(wrendns_cluster::renew::run(Arc::clone(&cluster), stop.clone()));
        tokio::spawn(wrendns_cluster::renew::run(Arc::clone(&cluster), stop.clone()));
        // The registry and failover mode come with the primary's signed manifests.
        let mut incoming = cluster.incoming();
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                () = terminated() => break,
                r = incoming.changed() => {
                    if r.is_err() { break; }
                    let signed = incoming.borrow_and_update().clone();
                    if let Some(s) = signed {
                        witness_keep(&cluster, &s);
                    }
                }
            }
        }
        let _ = stop_tx.send(true);
    });
    ExitCode::SUCCESS
}

/// What a witness keeps from the primary's signed manifest: the member registry and the
/// failover mode (ADR-056). Returns whether the manifest verified and was in order.
///
/// REQ: CLU-005, CLU-001 (T5.4c, ADR-1143; upstream d895e106d) — checked against the CAs the
/// witness trusts now, as the replica's follower checks them (`net::verify_now`): a rotation
/// retires the CA it started with, and checking against that one stopped the witness from
/// following until it restarted.
fn witness_keep(cluster: &Cluster, signed: &wrendns_cluster::sync::Signed) -> bool {
    let m = match net::verify_now(cluster, signed) {
        Ok(m) => m,
        Err(e) => {
            // `follow_trust` says so at `warn` for the same manifest.
            debug!("witness: ignoring a cluster manifest: {e}");
            return false;
        }
    };
    // REQ: CLU-001, CLU-005 (ADR-1158, #335) — reject manifests from another cluster before
    // touching trust, registry, or failover mode.
    if m.cluster_id != cluster.identity.meta.cluster_id {
        warn!("witness: ignoring a manifest from another cluster");
        return false;
    }
    // REQ: CLU-001, CLU-005 (ADR-1143) - in order, as the trust path takes manifests: one it
    // refuses (an older version, an epoch far ahead, not signed by the signing CA) rewrites
    // neither the registry nor the failover mode. `follow_trust` takes the same step for the
    // same frame; a version already taken is taken again without change.
    if !net::adopt_manifest_trust(cluster, signed, &m) {
        return false;
    }
    debug!(
        epoch = m.epoch,
        seq = m.seq,
        "witness: the registry and failover mode from the primary's manifest"
    );
    if !m.nodes.is_empty() {
        let _ = cluster.identity.save_registry(&m.nodes);
    }
    if !m.failover.is_empty() {
        let _ = cluster.identity.save_failover(&m.failover);
    }
    true
}

/// REQ: CLU-009 (T24.33) — keeps a witness's process start and uptime in its heartbeats.
async fn report_uptime(cluster: Arc<Cluster>, mut stop: watch::Receiver<bool>) {
    let started = std::time::Instant::now();
    let started_ms = now_ms();
    loop {
        let up = started.elapsed().as_secs();
        cluster.set_local(|l| {
            l.started_ms = started_ms;
            l.uptime_s = up;
        });
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
        }
    }
}

#[cfg(unix)]
async fn terminated() {
    if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        s.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn terminated() {
    std::future::pending::<()>().await;
}

fn human(s: u64) -> String {
    match s {
        s if s % 86_400 == 0 => format!("{} day(s)", s / 86_400),
        s if s % 3600 == 0 => format!("{} hour(s)", s / 3600),
        s if s % 60 == 0 => format!("{} minute(s)", s / 60),
        s => format!("{s} seconds"),
    }
}

fn fail(e: &str) -> ExitCode {
    eprintln!("error: {e}");
    ExitCode::FAILURE
}

/// Parses `30m`, `1h`, `7d`, or plain seconds.
pub(crate) fn parse_ttl(s: &str) -> Result<u64, String> {
    let (n, mult) = match s.as_bytes().last() {
        Some(b's') => (&s[..s.len() - 1], 1),
        Some(b'm') => (&s[..s.len() - 1], 60),
        Some(b'h') => (&s[..s.len() - 1], 3600),
        Some(b'd') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    n.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("`{s}` is not a duration like 30m, 1h or 7d"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: CLU-005, CLU-001 (ADR-1143) - a witness keeps the registry and the failover mode only
    /// from a manifest that is in order, as the trust path takes manifests: a replayed older one
    /// (it still verifies) rewrites neither.
    #[test]
    fn clu_005_a_witness_ignores_a_replayed_older_manifest() {
        use wrendns_cluster::node::NodeRecord;
        use wrendns_cluster::sync::{ClusterManifest, Signed};
        let dir = tempfile::tempdir().unwrap();
        let id =
            Identity::init(dir.path(), "home", vec!["https://127.0.0.1:1".into()], "w").unwrap();
        let witness = Cluster::new(id, "0.1.0");
        let key = std::fs::read_to_string(dir.path().join("cluster").join("ca.key")).unwrap();
        let bundle = witness.identity.reload().ca_pem;
        let signed = |seq: u64, failover: &str| {
            let m = ClusterManifest {
                cluster_id: witness.identity.meta.cluster_id.clone(),
                epoch: 1,
                seq,
                primary: "p".into(),
                ca_bundle: bundle.clone(),
                nodes: vec![NodeRecord {
                    node_id: format!("node-{seq}"),
                    site: "lab".into(),
                    eligible: true,
                    advertise: vec![],
                    joined: 0,
                    witness: false,
                    ephemeral: false,
                    assertion_key: String::new(),
                }],
                failover: failover.into(),
                ..ClusterManifest::default()
            };
            Signed::sign(&m, &key).unwrap()
        };
        assert!(witness_keep(&witness, &signed(9, "auto")));
        assert!(!witness_keep(&witness, &signed(5, "manual")));
        let now = witness.identity.reload();
        assert!(now.registry().iter().any(|n| n.node_id == "node-9"));
        assert!(!now.registry().iter().any(|n| n.node_id == "node-5"));
        assert_eq!(now.meta.failover, "auto");
        // The same version again is kept (a primary sends its head to every new stream).
        assert!(witness_keep(&witness, &signed(9, "auto")));
    }

    /// REQ: CLU-005 (ADR-056), CLU-001 (T5.4c, ADR-1143) — a witness keeps taking the registry and
    /// the failover mode from the primary's manifests after a CA rotation: it checks them against
    /// the CAs it trusts now, not the ones it started with (which the rotation retired).
    #[test]
    fn clu_005_a_witness_keeps_following_after_a_ca_rotation() {
        use wrendns_cluster::node::NodeRecord;
        use wrendns_cluster::sync::{ClusterManifest, Signed};
        let dir = tempfile::tempdir().unwrap();
        let id =
            Identity::init(dir.path(), "home", vec!["https://127.0.0.1:1".into()], "w").unwrap();
        let witness = Cluster::new(id, "0.1.0");
        let cdir = dir.path().join("cluster");
        let old_key = std::fs::read_to_string(cdir.join("ca.key")).unwrap();
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let manifest = |seq: u64, failover: &str| ClusterManifest {
            cluster_id: witness.identity.meta.cluster_id.clone(),
            epoch: 1,
            seq,
            primary: "p".into(),
            nodes: vec![NodeRecord {
                node_id: format!("node-{seq}"),
                site: "lab".into(),
                eligible: true,
                advertise: vec![],
                joined: 0,
                witness: false,
                ephemeral: false,
                assertion_key: String::new(),
            }],
            failover: failover.into(),
            ..ClusterManifest::default()
        };
        let has = |node: &str| {
            witness
                .identity
                .reload()
                .registry()
                .iter()
                .any(|n| n.node_id == node)
        };
        // Before the rotation: signed by the CA it started with.
        assert!(witness_keep(
            &witness,
            &Signed::sign(&manifest(1, "manual"), &old_key).unwrap()
        ));
        assert!(has("node-1"));
        // The rotation has ended on disk (`follow_trust` adopted each step): only the new CA.
        std::fs::write(cdir.join("ca.crt"), &new.cert_pem).unwrap();
        let after = Signed::sign(&manifest(9, "auto"), &new.key_pem).unwrap();
        assert!(
            witness_keep(&witness, &after),
            "a manifest signed by the CA the witness trusts now was refused"
        );
        assert!(has("node-9"), "the registry wasn't kept");
        assert_eq!(witness.identity.reload().meta.failover, "auto");
        // One signed by the retired CA isn't taken any more.
        assert!(!witness_keep(
            &witness,
            &Signed::sign(&manifest(10, "manual"), &old_key).unwrap()
        ));
        assert!(!has("node-10"));
        assert_eq!(witness.identity.reload().meta.failover, "auto");
    }

    /// REQ: CLU-001, CLU-005 (ADR-1158, #335) — during the `[new, old]` switch window, an
    /// empty-`ca_bundle` manifest signed by the retiring CA key, a wrong `cluster_id`, or a
    /// forged high epoch must never rewrite the witness's registry or failover mode.
    #[test]
    fn clu_005_witness_refuses_empty_ca_bundle_from_retiring_ca_during_switch() {
        use wrendns_cluster::node::NodeRecord;
        use wrendns_cluster::sync::{ClusterManifest, Signed};
        let dir = tempfile::tempdir().unwrap();
        let id =
            Identity::init(dir.path(), "home", vec!["https://127.0.0.1:1".into()], "w").unwrap();
        let witness = Cluster::new(id, "0.1.0");
        let cdir = dir.path().join("cluster");
        let old_key = std::fs::read_to_string(cdir.join("ca.key")).unwrap();
        let old_cert = witness.identity.reload().ca_pem;
        let new = pki::new_ca_labeled("home", "next").unwrap();
        let switched = format!("{}{old_cert}", new.cert_pem);
        std::fs::write(cdir.join("ca.crt"), &switched).unwrap();

        let make = |cluster_id: &str, epoch: u64, seq: u64, bundle: &str, failover: &str| {
            ClusterManifest {
                cluster_id: cluster_id.into(),
                epoch,
                seq,
                primary: "p".into(),
                ca_bundle: bundle.into(),
                nodes: vec![NodeRecord {
                    node_id: format!("node-{seq}"),
                    site: "lab".into(),
                    eligible: true,
                    advertise: vec![],
                    joined: 0,
                    witness: false,
                    ephemeral: false,
                    assertion_key: String::new(),
                }],
                failover: failover.into(),
                ..ClusterManifest::default()
            }
        };
        let cid = witness.identity.meta.cluster_id.clone();
        // Establish initial registry & failover signed by the active signing CA (`new`).
        assert!(witness_keep(
            &witness,
            &Signed::sign(&make(&cid, 1, 2, &switched, "auto"), &new.key_pem).unwrap()
        ));
        // Empty ca_bundle signed by the retiring CA (`old`) during `[new, old]` window: refused.
        assert!(!witness_keep(
            &witness,
            &Signed::sign(&make(&cid, 1, 3, "", "manual"), &old_key).unwrap()
        ));
        // Wrong cluster_id: refused.
        assert!(!witness_keep(
            &witness,
            &Signed::sign(&make("other-cluster", 1, 4, "", "manual"), &new.key_pem).unwrap()
        ));
        // Forged high epoch signed by active CA: refused.
        assert!(!witness_keep(
            &witness,
            &Signed::sign(&make(&cid, 500, 5, "", "manual"), &new.key_pem).unwrap()
        ));
        let now = witness.identity.reload();
        assert!(now.registry().iter().any(|n| n.node_id == "node-2"));
        assert!(!now.registry().iter().any(|n| n.node_id == "node-3"));
        assert!(!now.registry().iter().any(|n| n.node_id == "node-4"));
        assert!(!now.registry().iter().any(|n| n.node_id == "node-5"));
        assert_eq!(now.meta.failover, "auto");
        // Legitimate empty-bundle manifest signed by active CA (`new`) at valid epoch/seq passes.
        assert!(witness_keep(
            &witness,
            &Signed::sign(&make(&cid, 1, 6, "", "manual"), &new.key_pem).unwrap()
        ));
        let after = witness.identity.reload();
        assert!(after.registry().iter().any(|n| n.node_id == "node-6"));
        assert_eq!(after.meta.failover, "manual");
    }

    /// REQ: CLU-005 (T24.38, ADR-1018) — the `voter_links` check names a voter whose link comes
    /// and goes, and passes when every link is steady.
    #[test]
    fn clu_005_t24_38_voter_links_check_names_a_voter_that_comes_and_goes() {
        let mut f = wrendns_api::model::ClusterFailover {
            mode: "auto".into(),
            active: true,
            voters: 3,
            reachable_voters: 3,
            lease_held: false,
            lease_seconds_left: None,
            voted_epoch: 1,
            voted_for: None,
            unstable_voters: Vec::new(),
            fallback: None,
            fallback_site: None,
            fallback_since: None,
            fallback_heard_epoch: None,
        };
        let steady = voter_links_check(&f);
        assert!(steady.ok && steady.id == "voter_links" && steady.fix.is_none());
        f.unstable_voters.push(wrendns_api::model::UnstableVoter {
            node_id: "node-b".into(),
            drops: 5,
            window_seconds: 600,
            last_drop_seconds_ago: 40,
        });
        let flaky = voter_links_check(&f);
        assert!(!flaky.ok);
        assert!(flaky.summary.contains("node-b") && flaky.summary.contains("5 times in 10 min"));
        assert!(flaky.fix.is_some_and(|x| x.contains("the main link ended")));
    }

    /// REQ: CLU-005 (T24.46) — the cluster view carries the named fallback with its site, the time
    /// it was named and the epoch it was heard in; with no fallback named, nothing is shown.
    #[test]
    fn clu_005_fallback_is_in_the_cluster_view() {
        let nodes = vec![pod("pi-a", "a", 1), pod("pi-b", "b", 2)];
        let v = wrendns_cluster::failover::FailoverView {
            fallback: Some("id-b".into()),
            fallback_since_ms: Some(1_700_000_000_000),
            fallback_heard_epoch: Some(4),
            ..Default::default()
        };
        assert_eq!(
            fallback_fields(&v, &nodes),
            (
                Some("id-b".to_owned()),
                Some("pi-b".to_owned()),
                Some(1_700_000_000_000),
                Some(4)
            )
        );
        // No name: nothing is reported.
        let none = wrendns_cluster::failover::FailoverView::default();
        assert_eq!(fallback_fields(&none, &nodes), (None, None, None, None));
    }

    /// REQ: CLU-005 (ADR-1130, 3f) — the manual promotion plan's advice names the primary's fallback.
    #[test]
    fn clu_005_t24_46_the_promotion_plan_names_the_fallback() {
        let mut primary = wrendns_cluster::net::Member {
            node_id: "id-a".into(),
            primary: true,
            ..Default::default()
        };
        assert_eq!(fallback_advice(&[primary.clone()], "id-c"), None);
        primary.fallback = Some("id-b".into());
        let members = [primary];
        assert_eq!(
            fallback_advice(&members, "id-c").as_deref(),
            Some("The named fallback is id-b: promote that node first when it is up.")
        );
        assert_eq!(
            fallback_advice(&members, "id-b").as_deref(),
            Some("The named fallback is this node.")
        );
    }

    /// REQ: CLU-005 (T24.46) — the fallback's site is looked up in the node list; a node that is
    /// not listed has no site to show.
    #[test]
    fn clu_005_t24_46_fallback_site_comes_from_the_node_list() {
        let nodes = vec![pod("pi-a", "a", 1), pod("pi-b", "b", 2)];
        assert_eq!(fallback_site("id-b", &nodes).as_deref(), Some("pi-b"));
        assert_eq!(fallback_site("id-z", &nodes), None);
    }

    fn pod(site: &str, name: &str, qps: u32) -> wrendns_api::model::ClusterNode {
        wrendns_api::model::ClusterNode {
            node_id: format!("id-{name}"),
            site: site.into(),
            pod: Some(name.into()),
            up: true,
            ready: true,
            qps: f64::from(qps),
            ..Default::default()
        }
    }

    /// REQ: CLU-005 (T21.6, ADR-948) — a `-dev` build and a release of the same version are one
    /// version to the Cluster page's checks; a different release still shows as mixed.
    #[test]
    fn clu_005_dev_build_is_its_release_in_the_versions_check() {
        let mut release = pod("home", "pi", 50);
        release.version = "0.8.0".into();
        let mut dev = pod("home", "pi2", 40);
        dev.version = "0.8.0-dev".into();
        assert!(versions_check(&[release.clone(), dev.clone()]).ok);
        let mut other = pod("home", "pi3", 30);
        other.version = "0.7.9".into();
        assert!(!versions_check(&[release, dev, other]).ok);
    }

    /// REQ: CLU-008 (ADR-1141; upstream bb4262c92) — a node the registry keeps but this one never
    /// heard from (`link` "none", protocol 0) has no known version, so it doesn't make the versions
    /// check report a mix.
    #[test]
    fn clu_008_a_registry_only_node_is_left_out_of_the_versions_check() {
        let mut live = pod("home", "node-a", 50);
        live.version = "1.1.0".into();
        let mut gone = pod("home", "node-b", 0);
        gone.link = "none".into();
        gone.protocol = 0;
        gone.version = String::new();
        assert!(versions_check(&[live, gone]).ok);
    }

    /// REQ: OPS-010 — the Cluster page's checks leave nodes in maintenance out: down, behind,
    /// not serving, another version, or quiet in a site's split.
    #[test]
    fn ops_010_cluster_checks_skip_nodes_in_maintenance() {
        let window = wrendns_api::model::NodeMaintenance {
            until: "2026-10-09T14:00:00Z".into(),
            reason: "SD card swap".into(),
            ..Default::default()
        };
        let mut primary = pod("home", "pi", 50);
        primary.role = "primary".into();
        let mut away = pod("home", "pi2", 0);
        away.up = false;
        away.ready = false;
        away.version = "0.3.1".into();
        away.behind_seconds = Some(600);
        let failing = |nodes: &[wrendns_api::model::ClusterNode]| -> Vec<String> {
            let mut checks = health_checks(nodes, false, 7, None, 300);
            checks.push(versions_check(nodes));
            checks.push(balance_check(nodes));
            checks.into_iter().filter(|c| !c.ok).map(|c| c.id).collect()
        };
        let nodes = [primary.clone(), away.clone()];
        assert_eq!(failing(&nodes), ["peers_up", "versions"]);
        away.maintenance = Some(window);
        let nodes = [primary, away];
        assert_eq!(failing(&nodes), Vec::<String>::new());
    }

    /// REQ: CLU-009 (T24.33, ADR-1011) — a witness only votes: its view clears configuration,
    /// secrets and DNS, carries its vote state, and the checks count it as up or down, never as
    /// behind or not serving; one that is unreachable still fails `peers_up`.
    #[test]
    fn clu_009_t24_33_witness_is_a_voter_in_the_view_and_the_checks() {
        let mut primary = pod("home", "pi", 50);
        primary.role = "primary".into();
        let mut witness = pod("home", "pi3", 0);
        witness.witness = true;
        witness.ready = true; // stale values a witness reports must not survive
        witness.config_lag = 13;
        witness.behind_seconds = Some(1920);
        witness.secrets = Some(wrendns_api::model::ClusterSecrets::default());
        witness.uptime_seconds = 7200;
        witness.version = "0.9.0".into();
        let mut replies = std::collections::BTreeMap::new();
        replies.insert(
            "id-pi3".to_owned(),
            wrendns_cluster::failover::VoterReply {
                at_ms: 99_000,
                granted: true,
                epoch: 4,
                last_grant_ms: Some(99_000),
            },
        );
        let mut nodes = vec![primary, witness];
        witness_view(&mut nodes, &replies, 104_000);
        let w = &nodes[1];
        assert!(!w.ready && w.secrets.is_none() && w.config_lag == 0 && w.behind_seconds.is_none());
        assert_eq!((w.uptime_seconds, w.version.as_str()), (7200, "0.9.0"));
        let vote = w.vote.clone().expect("a witness has a vote state");
        assert_eq!(vote.last_reply_seconds_ago, Some(5));
        assert_eq!(vote.last_grant_seconds_ago, Some(5));
        assert_eq!(vote.voted_epoch, Some(4));
        assert!(nodes[0].vote.is_none(), "a full node has none");
        let failing = |nodes: &[wrendns_api::model::ClusterNode]| -> Vec<String> {
            health_checks(nodes, false, 7, None, 300)
                .into_iter()
                .filter(|c| !c.ok)
                .map(|c| c.id)
                .collect()
        };
        // Even a witness reporting lag and no DNS (an older build) never fails those checks.
        let mut noisy = nodes.clone();
        noisy[1].ready = false;
        noisy[1].behind_seconds = Some(600);
        assert_eq!(failing(&noisy), Vec::<String>::new());
        // Unreachable: automatic failover needs it, so it still fails `peers_up`.
        nodes[1].up = false;
        assert_eq!(failing(&nodes), ["peers_up"]);
        // No reply yet (manual failover): no vote times, but still a vote state.
        witness_view(&mut nodes, &std::collections::BTreeMap::new(), 104_000);
        let vote = nodes[1].vote.clone().expect("vote state");
        assert_eq!(
            (vote.last_reply_seconds_ago, vote.voted_epoch),
            (None, None)
        );
    }

    /// REQ: CLU-008 (T6.14) — shares add up over the nodes that are up; a site's pods are
    /// flagged only when one takes more than twice its fair share, with enough traffic.
    #[test]
    fn clu_008_query_shares_and_balance() {
        let mut nodes = vec![
            pod("k8s", "a", 30),
            pod("k8s", "b", 10),
            pod("k8s", "c", 10),
        ];
        let mut down = pod("k8s", "d", 99);
        down.up = false;
        nodes.push(down);
        query_shares(&mut nodes);
        let shares: Vec<Option<f64>> = nodes.iter().map(|n| n.query_share_percent).collect();
        assert_eq!(shares, [Some(60.0), Some(20.0), Some(20.0), None]);
        // 30 of 50 over 3 pods: 1.8× the fair share, not flagged.
        assert!(balance_check(&nodes).ok);
        nodes[0].qps = 90.0;
        let c = balance_check(&nodes);
        assert!(
            !c.ok && c.summary.contains("k8s: a answers 82%"),
            "{}",
            c.summary
        );
        // Too little traffic to judge, or a single pod: fine.
        let quiet = [pod("k8s", "a", 3), pod("k8s", "b", 0)];
        assert!(balance_check(&quiet).ok);
        let one = [pod("k8s", "a", 500), pod("home", "pi", 1)];
        assert!(balance_check(&one).ok);
        // Nodes outside Kubernetes (no pod) aren't judged.
        let mut pis = [pod("home", "x", 90), pod("home", "y", 1)];
        for n in &mut pis {
            n.pod = None;
        }
        assert!(balance_check(&pis).ok);
        // A quiet cluster still has shares (whole-number rates made them all 0, so none).
        let mut quiet = [pod("k8s", "a", 0), pod("home", "pi", 0)];
        quiet[0].qps = per_second(22);
        quiet[1].qps = per_second(66);
        query_shares(&mut quiet);
        assert_eq!((quiet[0].qps, quiet[1].qps), (0.37, 1.1));
        assert_eq!(quiet[0].query_share_percent, Some(25.2));
    }

    // REQ: CLU-005 (ADR-051, ADR-048) — who may be promoted.
    #[test]
    fn clu_005_promotion_rules() {
        use wrendns_cluster::node::{JoinRequest, Role};
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let primary = Identity::init_with(
            a.path(),
            "home",
            vec!["https://p:8443".into()],
            "k8s",
            "gitops",
        )
        .unwrap();
        let p = Cluster::new(primary.clone(), "0.1.0");
        assert!(
            promote(&p, true, false)
                .unwrap_err()
                .contains("already the primary")
        );
        // An eligible replica, joined without the network.
        let grants = wrendns_cluster::node::TokenGrants {
            eligible: true,
            witness: false,
        };
        let token = primary.create_token_for(60, None, grants).unwrap();
        let key = pki::new_node_key().unwrap();
        let resp = primary
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral: false,
                    secret: token.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: "pi".into(),
                    eligible: true,
                    version: "0.1.0".into(),
                    assertion_key: String::new(),
                },
                None,
            )
            .unwrap();
        let replica =
            Identity::save_joined(b.path(), &key.key_pem, &resp, "pi", true, vec![]).unwrap();
        replica.save_authority("gitops").unwrap();
        let r = Cluster::new(replica.clone(), "0.1.0");
        assert!(
            promote(&r, false, false)
                .unwrap_err()
                .contains("cluster key")
        );
        let ca_key = std::fs::read_to_string(a.path().join("cluster/ca.key")).unwrap();
        assert!(replica.store_ca_key(&ca_key).unwrap());
        // Configuration from Git, and this node isn't Git-managed: only an emergency promotion.
        assert!(promote(&r, false, false).unwrap_err().contains("emergency"));
        assert_eq!(promote(&r, false, true).unwrap(), 2);
        assert_eq!(r.role(), (Role::Emergency, 2));
        assert_eq!(replica.reload().meta.role, Some(Role::Emergency));
        assert_eq!(replica.reload().meta.config_authority, "gitops");
    }

    /// REQ: CLU-005 (ADR-048) — a node that can publish takes over from an emergency primary
    /// while it's up; nothing else is promoted over a running primary.
    #[test]
    fn clu_005_takeover_from_an_emergency_primary() {
        use wrendns_cluster::sync::ClusterManifest;
        let held = ClusterManifest {
            primary: "pi".into(),
            emergency: true,
            ..ClusterManifest::default()
        };
        assert!(takeover_allowed(Some(&held), "pi", true));
        assert!(
            !takeover_allowed(Some(&held), "pi", false),
            "not for another emergency"
        );
        assert!(
            !takeover_allowed(Some(&held), "other", true),
            "a different primary is up"
        );
        let real = ClusterManifest {
            primary: "pi".into(),
            ..ClusterManifest::default()
        };
        assert!(
            !takeover_allowed(Some(&real), "pi", true),
            "a real primary stays"
        );
        assert!(!takeover_allowed(None, "pi", true));
    }

    /// REQ: CLU-005 (ADR-048, review 05 q2) — the automatic takeover never fires for a node
    /// that isn't Git-managed, for the primary itself, or without an applied emergency version
    /// (a primary that's simply gone stays a person's call).
    #[test]
    fn clu_005_automatic_takeover_only_from_an_emergency_primary() {
        let a = tempfile::tempdir().unwrap();
        let primary = Identity::init(
            a.path(),
            "home",
            vec!["https://10.30.3.2:8443".into()],
            "k8s",
        )
        .unwrap();
        let p = Cluster::new(primary, "0.1.0");
        assert_eq!(takeover_due(&p, true), None, "the primary itself");
        assert_eq!(takeover_due(&p, false), None, "not Git-managed");
        assert!(applied_manifest(&p).is_none());
    }

    /// REQ: CLU-005 (ADR-154, GitHub issue #3) — under automatic failover a node can take over
    /// from an emergency primary when it can stand in the election: not the primary, eligible,
    /// not a witness, and holding the cluster key (a winner has to sign certificates).
    #[test]
    fn clu_005_a_node_takes_over_by_election_only_if_it_can_win_one() {
        use wrendns_cluster::node::Role;
        assert!(can_stand_to_take_over(Role::Replica, true, false, true));
        for (role, eligible, witness, key, why) in [
            (Role::Primary, true, false, true, "the primary"),
            (Role::Emergency, true, false, true, "the emergency primary"),
            (Role::Replica, false, false, true, "not eligible"),
            (Role::Replica, true, true, true, "a witness"),
            (Role::Replica, true, false, false, "no cluster key"),
        ] {
            assert!(
                !can_stand_to_take_over(role, eligible, witness, key),
                "{why}"
            );
        }
    }

    /// REQ: CLU-005 (ADR-154, GitHub issue #3) — how a node's configuration is managed is set
    /// before its cluster connects, so its first Hello says `gitops` (a Hello that said `file`
    /// made an emergency primary refuse the node's ask to hand over, on a slow start).
    #[tokio::test]
    async fn clu_005_the_config_source_is_set_before_the_cluster_connects() {
        let dir = tempfile::tempdir().unwrap();
        Identity::init(
            dir.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "k8s",
        )
        .unwrap();
        let mut cfg = wrendns_config::Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        let (_tx, stop) = watch::channel(false);
        let plain = start(&cfg, &stop).unwrap();
        assert_eq!(plain.config_source(), "file");
        cfg.cluster.config_source = wrendns_config::SafeString::from("gitops");
        let git = start(&cfg, &stop).unwrap();
        assert_eq!(git.config_source(), "gitops");
    }

    #[test]
    fn clu_001_token_ttl_parses_units() {
        assert_eq!(parse_ttl("90").unwrap(), 90);
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl("1h").unwrap(), 3600);
        assert_eq!(parse_ttl("7d").unwrap(), 604_800);
        assert!(parse_ttl("0h").is_err());
        assert!(parse_ttl("soon").is_err());
        assert_eq!(human(3600), "1 hour(s)");
    }

    #[test]
    fn clu_001_init_status_and_token_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = wrendns_config::Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
        let mut out = Vec::new();
        assert_eq!(status(&cfg, &mut out), ExitCode::SUCCESS);
        assert!(String::from_utf8_lossy(&out).contains("standalone"));
        assert_eq!(
            init(
                &cfg,
                &mut out,
                "home",
                vec!["https://10.30.3.2:8443".into()],
                Some("home-pi"),
                "api"
            ),
            ExitCode::SUCCESS
        );
        out.clear();
        assert_eq!(status(&cfg, &mut out), ExitCode::SUCCESS);
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("cluster    home")
                && text.contains("primary")
                && text.contains("home-pi"),
            "{text}"
        );
        assert_eq!(
            token_create(
                &cfg,
                &mut out,
                3600,
                Vec::new(),
                wrendns_cluster::node::TokenGrants::default()
            ),
            ExitCode::SUCCESS
        );
        // A second init on the same node is refused.
        assert_eq!(
            init(&cfg, &mut out, "again", vec![], None, "api"),
            ExitCode::FAILURE
        );
    }
}
