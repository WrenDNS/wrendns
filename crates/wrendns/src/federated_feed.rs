// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, CLU-002 (T31.9b; ADR-1118 point 4; design `docs/design/cmdb-companion.md`
//! section 3.3) - the observation feed read through any node.
//!
//! The producer is the node `[discovery]` designates (the named node, else the primary). A node
//! that is not it forwards the companion's read over the cluster channel as one of three federated
//! reads (`Observations`, `ObservationsSnapshot`, `ObservationsStatus`) and returns the producer's
//! answer, its refusals (a 410 gap, a bad cursor) included. A forwarded page is bounded below the
//! channel's 1 MiB frame. An older producer does not know the reads ("unknown call", or an unknown
//! variant of the read): the answer is 503 saying so, never a wrong page. Nothing here touches DNS
//! (CLU-004).

use wrendns_api::Backend;
use wrendns_api::observations_api::{
    FeedReply, FeedRequest, ObservationPage, ObservationSnapshot, ObservationStatus, not_producer,
    privacy_refused,
};
use wrendns_api::problem::Problem;

use super::{DEADLINE, Federated, Read};

/// Whether a peer's error says it does not know the read (an N-1 build).
pub(super) fn older(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    e.contains("unknown call") || e.contains("unknown variant") || e.contains("bad read")
}

/// The producer's answer to a forwarded read: from this node's own feed, or "not the producer".
pub(super) fn answer(b: &dyn Backend, read: Read) -> FeedReply {
    let running = b.observations_status().is_ok_and(|s| s.running);
    if !running {
        return FeedReply::NotProducer;
    }
    let out = match read {
        Read::Observations { mut req } => {
            req.max_bytes = req.max_bytes.min(crate::cmdb::feed::FORWARD_PAGE_BYTES);
            b.observations(&req).map(|p| FeedReply::Page(Box::new(p)))
        }
        Read::ObservationsSnapshot { mut req } => {
            req.max_bytes = req.max_bytes.min(crate::cmdb::feed::FORWARD_PAGE_BYTES);
            b.observations_snapshot(&req)
                .map(|p| FeedReply::Snapshot(Box::new(p)))
        }
        Read::ObservationsLive { req } => b
            .observations_live(&req)
            .map(|live| FeedReply::Live(Box::new(live))),
        Read::ObservationsStatus => b
            .observations_status()
            .map(|s| FeedReply::Status(Box::new(s))),
        _ => return FeedReply::NotProducer,
    };
    out.unwrap_or_else(|p| FeedReply::refused(&p))
}

/// The nodes that may be the producer, in the order to ask: the node `[discovery] node` names
/// (by its ID, site or pod name), else the primary; when the name matches no member, every
/// reachable peer. This node (`me`) is never one of them.
///
/// REQ: DSC-918 (T31.9b eleventh round) - the name is the clear `[discovery] node`
/// ([`crate::cmdb::runtime::Runtime::designated_node_clear`]), never the status's `node`: at
/// privacy level 1 that is the node's label, which matches no member's site or pod.
pub(super) fn candidates(
    cmdb: &crate::cmdb::runtime::Runtime,
    members: &[wrendns_cluster::net::Member],
    reachable: Vec<String>,
    primary: Option<String>,
    me: &str,
) -> Vec<String> {
    let mut out: Vec<String> = match cmdb.designated_node_clear() {
        Some(n) => {
            let hit: Vec<String> = members
                .iter()
                .filter(|m| m.node_id == n || m.site == n || m.pod == n)
                .map(|m| m.node_id.clone())
                .collect();
            if hit.is_empty() { reachable } else { hit }
        }
        None => primary.into_iter().collect(),
    };
    out.retain(|p| p != me);
    out.dedup();
    out
}

/// The 503 of a forwarded read whose producer `peer` runs an older version, naming it as the
/// cluster's answers do ([`super::label_in`]: its pod, else its site, else its ID).
///
/// REQ: DSC-918 (owner decision 2026-12-02, "Hash both"; ADR-1118 note (m) item (59)) - a pod or a
/// site is a name a person gave: at this node's privacy `level` 1 and above it is shown by
/// [`crate::cmdb::privacy::node_label`], the label the CMDB's status uses (a node ID stays clear).
/// The level is read here from the CMDB runtime `cmdb`, the one the status reads, so no caller can
/// pass a wrong one.
pub(super) fn older_producer(
    cmdb: &crate::cmdb::runtime::Runtime,
    members: &[wrendns_cluster::net::Member],
    peer: &str,
) -> Problem {
    let who = crate::cmdb::privacy::node_label(&super::label_in(members, peer), cmdb.level());
    Problem::unavailable(format!(
        "the producer `{who}` runs an older version that doesn't know the observation feed (unknown call)"
    ))
    .hint("Upgrade that node, or name a node that runs this version in `[discovery] node`. DNS is unaffected.")
}

impl Federated {
    /// The nodes that may be the producer, in the order to ask ([`candidates`]).
    fn feed_candidates(&self) -> Vec<String> {
        candidates(
            &self.cmdb,
            &self.cluster.members(),
            self.cluster.reachable_peers(),
            self.cluster.reachable_primary(),
            &self.cluster.identity.meta.node_id,
        )
    }

    /// Asks the producer; `Err` when none answers as the producer.
    fn ask_producer(&self, read: &Read) -> Result<FeedReply, Problem> {
        let mut older_seen: Option<String> = None;
        let mut unreachable = false;
        for peer in self.feed_candidates() {
            match self.call_one(&peer, read, DEADLINE) {
                Some(Ok(body)) => match serde_json::from_slice::<FeedReply>(&body) {
                    Ok(FeedReply::NotProducer) => {}
                    Ok(r) => return Ok(r),
                    Err(_) => older_seen = Some(peer),
                },
                Some(Err(e)) if older(&e) => older_seen = Some(peer),
                Some(Err(_)) | None => unreachable = true,
            }
        }
        if let Some(p) = older_seen {
            return Err(older_producer(&self.cmdb, &self.cluster.members(), &p));
        }
        if unreachable {
            return Err(Problem::unavailable("the producer of observations can't be reached")
                .hint("It is the node `[discovery]` designates; when it is back, the companion resumes or takes a snapshot. DNS is unaffected."));
        }
        Err(not_producer())
    }

    /// The producer's status, asked by a member for its Settings card.
    fn producer_status(&self) -> Result<ObservationStatus, Problem> {
        match self.ask_producer(&Read::ObservationsStatus)? {
            FeedReply::Status(s) => Ok(*s),
            FeedReply::Refused { code, detail, hint } => {
                Err(FeedReply::problem(code, detail, hint))
            }
            _ => Err(not_producer()),
        }
    }

    /// REQ: DSC-918, DSC-922 (ADR-1005 section 12; ADR-1118 note (m)) - the read a member forwards
    /// carries its own privacy level (`min_level`): the producer refuses (422 `privacy_level`)
    /// when the ring it reads was written at a lower level, checked under the lock the read takes
    /// (`Feed::check_level`), so a member at level 1 never passes on a level-0 producer's clear
    /// names, also when the producer's level changes between two reads.
    fn forwarded(req: &FeedRequest, mine: u8) -> FeedRequest {
        FeedRequest {
            min_level: req.min_level.max(mine),
            ..req.clone()
        }
    }

    /// REQ: DSC-918 - a page: this node's own feed when it produces, else the producer's. A node
    /// at privacy level 2 or 3 refuses before it forwards (its `telemetry` is its own, so the
    /// producer may run at a lower level; ADR-1005 section 12), and so does one above the
    /// producer's level ([`Self::forwarded`]).
    pub(super) fn feed_page(&self, req: &FeedRequest) -> Result<ObservationPage, Problem> {
        let mine = self.local.observations_status()?;
        if mine.privacy_level >= 2 {
            return Err(privacy_refused(mine.privacy_level));
        }
        if mine.running || !mine.enabled {
            return self.local.observations(req);
        }
        let req = Self::forwarded(req, mine.privacy_level);
        match self.ask_producer(&Read::Observations { req })? {
            FeedReply::Page(p) => Ok(*p),
            FeedReply::Refused { code, detail, hint } => {
                Err(FeedReply::problem(code, detail, hint))
            }
            _ => Err(not_producer()),
        }
    }

    /// REQ: DSC-918 - a snapshot page, likewise (refused at privacy level 2 and above, and above the
    /// producer's level).
    pub(super) fn feed_snapshot(&self, req: &FeedRequest) -> Result<ObservationSnapshot, Problem> {
        let mine = self.local.observations_status()?;
        if mine.privacy_level >= 2 {
            return Err(privacy_refused(mine.privacy_level));
        }
        if mine.running || !mine.enabled {
            return self.local.observations_snapshot(req);
        }
        let req = Self::forwarded(req, mine.privacy_level);
        match self.ask_producer(&Read::ObservationsSnapshot { req })? {
            FeedReply::Snapshot(p) => Ok(*p),
            FeedReply::Refused { code, detail, hint } => {
                Err(FeedReply::problem(code, detail, hint))
            }
            _ => Err(not_producer()),
        }
    }

    /// REQ: DSC-918 - the status: this node's own when it produces or the feed is off, else the
    /// producer's, with `refused_here` set when this node refuses the reads itself (its level is 2
    /// or 3, or above the producer's), so its Settings card says so.
    pub(super) fn feed_status(&self) -> Result<ObservationStatus, Problem> {
        let mine = self.local.observations_status()?;
        if mine.running || !mine.enabled {
            return Ok(mine);
        }
        let mut s = self.producer_status()?;
        s.refused_here = mine.privacy_level >= 2 || mine.privacy_level > s.privacy_level;
        Ok(s)
    }

    /// REQ: DSC-918, DSC-004 (T38.11) — live health snapshot: this node's own when it produces or
    /// the feed is off, else the producer's. Refused at privacy level >= 2 and above the producer's.
    pub(super) fn feed_live(
        &self,
        req: &FeedRequest,
    ) -> Result<wrendns_api::observations_api::ObservationLive, Problem> {
        let mine = self.local.observations_status()?;
        if mine.privacy_level >= 2 {
            return Err(privacy_refused(mine.privacy_level));
        }
        if mine.running || !mine.enabled {
            return self.local.observations_live(req);
        }
        let req = Self::forwarded(req, mine.privacy_level);
        match self.ask_producer(&Read::ObservationsLive { req })? {
            FeedReply::Live(live) => Ok(*live),
            FeedReply::Refused { code, detail, hint } => {
                Err(FeedReply::problem(code, detail, hint))
            }
            _ => Err(not_producer()),
        }
    }

    /// REQ: DSC-004, API-901 (T38.11) — health store read model: local when designated, disabled,
    /// or privacy >= 2; otherwise asks candidate designated peers with graceful local fallback.
    pub(super) fn discovery_health_federated(
        &self,
    ) -> wrendns_api::observations_api::DiscoveryHealthResponse {
        let min_level = self.cmdb.level().max(self.local.privacy_level());
        if min_level >= 2 {
            return self.local.discovery_health_at(min_level);
        }
        let st = self.local.discovery_status();
        if !st.enabled || st.designated {
            return self.local.discovery_health_at(min_level);
        }
        let read = Read::DiscoveryHealth { min_level };
        for peer in self.feed_candidates() {
            if let Some(Ok(body)) = self.call_one(&peer, &read, DEADLINE)
                && let Ok(resp) = serde_json::from_slice::<
                    wrendns_api::observations_api::DiscoveryHealthResponse,
                >(&body)
                && resp.enabled
            {
                return resp;
            }
        }
        self.local.discovery_health_at(min_level)
    }

    /// REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11) — privacy-filtered inventory alert
    /// snapshot: local when designated, disabled, or privacy >= 2; otherwise asks candidate
    /// designated peers (`[discovery] node`, else primary) with graceful local fallback.
    pub(super) fn inventory_alerts_federated(
        &self,
        now: u64,
    ) -> wrendns_api::model::InventoryAlertsSnapshot {
        let min_level = self.cmdb.level().max(self.local.privacy_level());
        if min_level >= 2 {
            return self.local.inventory_alerts_at(min_level, now);
        }
        let st = self.local.discovery_status();
        if !st.enabled || st.designated {
            return self.local.inventory_alerts_at(min_level, now);
        }
        let read = Read::InventoryAlerts { min_level, now };
        for peer in self.feed_candidates() {
            if let Some(Ok(body)) = self.call_one(&peer, &read, DEADLINE)
                && let Ok(resp) =
                    serde_json::from_slice::<wrendns_api::model::InventoryAlertsSnapshot>(&body)
                && resp.enabled
            {
                return resp;
            }
        }
        self.local.inventory_alerts_at(min_level, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-918, CLU-010 (`dsc_918_n1_peer_answers_unknown_call`) - an older producer's answers
    /// to a read it does not know read as "unknown call", never as a page.
    #[test]
    fn dsc_918_n1_peer_answers_unknown_call() {
        // What an N-1 node's handler answers: the read's tag is a variant it doesn't know.
        let body = serde_json::to_vec(&Read::ObservationsStatus).unwrap();
        let n1 = serde_json::from_slice::<OlderRead>(&body)
            .map_err(|e| format!("bad read: {e}"))
            .unwrap_err();
        assert!(older(&n1), "{n1}");
        assert!(older("unknown call `api.read`"));
        assert!(!older("timed out"));
    }

    /// The read enum as an older build has it (no observation reads).
    #[derive(Debug, serde::Deserialize)]
    #[serde(tag = "read", rename_all = "snake_case")]
    #[allow(dead_code)]
    enum OlderRead {
        Health,
        Probes,
    }

    /// REQ: DSC-918 - a node that does not produce answers "not the producer" to a forwarded read.
    #[test]
    fn dsc_918_non_producer_says_so() {
        let b = crate::api_backend::ApiBackend {
            src: std::sync::Arc::new(crate::http::tests::sources()),
        };
        assert_eq!(answer(&b, Read::ObservationsStatus), FeedReply::NotProducer);
    }

    fn member(id: &str, site: &str, pod: &str) -> wrendns_cluster::net::Member {
        wrendns_cluster::net::Member {
            node_id: id.into(),
            site: site.into(),
            pod: pod.into(),
            ..Default::default()
        }
    }

    /// REQ: DSC-918 (T31.9b eleventh round; owner decision 2026-12-02;
    /// `dsc_918_feed_candidates_find_a_node_named_by_pod_or_site_at_level_1`) - at privacy level 1
    /// the status shows the designated node by its label, but a forwarded feed read still asks the
    /// member `[discovery] node` names, the same members at levels 0 and 1: named by its ID, its
    /// pod or its site, only that member; a name that matches none, every reachable peer; this
    /// node's own name, nobody (this node is never asked); no name, the primary.
    #[test]
    fn dsc_918_feed_candidates_find_a_node_named_by_pod_or_site_at_level_1() {
        const ME: &str = "0a1b2c3d4e5f6071";
        // Labels computed here are compared with output made later.
        let _key = crate::privacy::test_key_lock();
        let members = vec![
            member(ME, "site-a", "pod-a"),
            member("0a1b2c3d4e5f6072", "site-b", "pod-b"),
            member("0a1b2c3d4e5f6073", "site-c", "pod-c"),
        ];
        let reachable: Vec<String> = members.iter().map(|m| m.node_id.clone()).collect();
        let own = crate::discovery::runtime::Own {
            node_id: ME.into(),
            name: "site-a".into(),
            primary: false,
            ephemeral: false,
            witness: false,
        };
        let dir = tempfile::tempdir().unwrap();
        let both = ["0a1b2c3d4e5f6072", "0a1b2c3d4e5f6073"];
        let table: [(Option<&str>, &[&str]); 6] = [
            (Some("0a1b2c3d4e5f6073"), &["0a1b2c3d4e5f6073"]),
            (Some("pod-b"), &["0a1b2c3d4e5f6072"]),
            (Some("site-c"), &["0a1b2c3d4e5f6073"]),
            (Some("zqmark-nobody"), &both),
            (Some("pod-a"), &[]),
            (None, &["0a1b2c3d4e5f6072"]),
        ];
        for level in [0_u8, 1] {
            for (named, want) in table {
                let node = named.map_or_else(String::new, |n| format!("node = \"{n}\"\n"));
                let toml = format!(
                    "[cmdb]\nenabled = true\n[discovery]\n{node}[telemetry.qlog]\nprivacy_level = {level}\n"
                );
                let cfg = wrendns_config::Loader::new()
                    .toml_str("t", &toml)
                    .load()
                    .unwrap()
                    .config;
                let rt = crate::cmdb::runtime::Runtime::default();
                let g = rt.next_generation();
                rt.reconcile(
                    g,
                    &cfg,
                    dir.path(),
                    &own,
                    crate::cmdb::thread::Feeds::default(),
                );
                if let Some(n) = named.filter(|_| level == 1) {
                    // The status shows the label, not the name (a node ID stays clear).
                    let shown = crate::cmdb::privacy::node_label(n, 1);
                    assert_eq!(rt.status().node.as_deref(), Some(shown.as_str()));
                }
                // `nodeIsLabel` is true only at level 1 for a name that is not a node ID: false at
                // level 0, for a node ID, and when no node is named.
                let label =
                    level == 1 && named.is_some_and(|n| !crate::cmdb::privacy::is_node_id(n));
                assert_eq!(
                    rt.status().node_is_label,
                    label,
                    "named {named:?} at level {level}"
                );
                let got = candidates(
                    &rt,
                    &members,
                    reachable.clone(),
                    Some("0a1b2c3d4e5f6072".into()),
                    &own.node_id,
                );
                let want: Vec<String> = want.iter().map(|s| (*s).to_owned()).collect();
                assert_eq!(got, want, "named {named:?} at level {level}");
                rt.stop();
            }
        }
    }

    /// REQ: DSC-918 (owner decision 2026-12-02, "Hash both"; ADR-1118 note (m) item (59);
    /// `dsc_918_an_older_producer_is_named_by_its_label_at_level_1`) - the 503 of a forwarded read
    /// whose producer runs an older version names it as the cluster does (its pod, else its site,
    /// else its ID), through `node_label` at the level of this node's CMDB runtime, built here by
    /// reconcile from a configuration at privacy level 0 and 1: clear at level 0, the label at
    /// level 1 for a pod or a site, and a node ID stays clear.
    #[test]
    fn dsc_918_an_older_producer_is_named_by_its_label_at_level_1() {
        // Labels computed here are compared with output made later.
        let _key = crate::privacy::test_key_lock();
        let members = vec![
            member("0a1b2c3d4e5f6072", "zqmark-site-b", "zqmark-pod-b"),
            member("0a1b2c3d4e5f6073", "zqmark-site-c", ""),
            member("0a1b2c3d4e5f6074", "", ""),
        ];
        let own = crate::discovery::runtime::Own {
            node_id: "0a1b2c3d4e5f6071".into(),
            name: "site-a".into(),
            primary: false,
            ephemeral: false,
            witness: false,
        };
        let dir = tempfile::tempdir().unwrap();
        for level in [0_u8, 1] {
            let toml = format!(
                "[cmdb]
enabled = true
[discovery]
node = \"0a1b2c3d4e5f6072\"
[telemetry.qlog]
privacy_level = {level}
"
            );
            let cfg = wrendns_config::Loader::new()
                .toml_str("t", &toml)
                .load()
                .unwrap()
                .config;
            let rt = crate::cmdb::runtime::Runtime::default();
            let g = rt.next_generation();
            rt.reconcile(
                g,
                &cfg,
                dir.path(),
                &own,
                crate::cmdb::thread::Feeds::default(),
            );
            assert_eq!(rt.level(), level);
            for (peer, name) in [
                ("0a1b2c3d4e5f6072", "zqmark-pod-b"),
                ("0a1b2c3d4e5f6073", "zqmark-site-c"),
                ("0a1b2c3d4e5f6074", "0a1b2c3d4e5f6074"),
            ] {
                let p = older_producer(&rt, &members, peer);
                assert_eq!(p.status, 503);
                let shown = crate::cmdb::privacy::node_label(name, level);
                assert!(p.detail.contains(&format!("`{shown}`")), "{}", p.detail);
                if level == 0 {
                    assert_eq!(shown, name);
                } else {
                    assert!(!format!("{p:?}").contains("zqmark"), "{p:?}");
                    if name.starts_with("zqmark") {
                        assert_ne!(shown, name);
                    } else {
                        assert_eq!(shown, name, "a node ID stays clear");
                    }
                }
            }
            rt.stop();
        }
    }
}
