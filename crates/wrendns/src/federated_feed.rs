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

use wrendns_api::observations_api::{
    FeedReply, FeedRequest, ObservationPage, ObservationSnapshot, ObservationStatus, not_producer,
    privacy_below, privacy_refused,
};
use wrendns_api::problem::Problem;
use wrendns_api::{Backend, Shared};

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
        Read::ObservationsStatus => b
            .observations_status()
            .map(|s| FeedReply::Status(Box::new(s))),
        _ => return FeedReply::NotProducer,
    };
    out.unwrap_or_else(|p| FeedReply::refused(&p))
}

impl Federated {
    /// The nodes that may be the producer, in the order to ask: the node `[discovery] node` names
    /// (by its ID, site or pod name), else the primary; when the name matches no member, every
    /// reachable peer.
    fn feed_candidates(&self, local: &Shared) -> Vec<String> {
        let me = self.cluster.identity.meta.node_id.clone();
        let members = self.cluster.members();
        let reachable = self.cluster.reachable_peers();
        let named = local.cmdb_status().node;
        let mut out: Vec<String> = match named {
            Some(n) => {
                let hit: Vec<String> = members
                    .iter()
                    .filter(|m| m.node_id == n || m.site == n || m.pod == n)
                    .map(|m| m.node_id.clone())
                    .collect();
                if hit.is_empty() { reachable } else { hit }
            }
            None => self.cluster.reachable_primary().into_iter().collect(),
        };
        out.retain(|p| *p != me);
        out.dedup();
        out
    }

    /// Asks the producer; `Err` when none answers as the producer.
    fn ask_producer(&self, read: &Read) -> Result<FeedReply, Problem> {
        let local = std::sync::Arc::clone(&self.local);
        let mut older_seen: Option<String> = None;
        let mut unreachable = false;
        for peer in self.feed_candidates(&local) {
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
            let who = self.label_of(&p);
            return Err(Problem::unavailable(format!(
                "the producer `{who}` runs an older version that doesn't know the observation feed (unknown call)"
            ))
            .hint("Upgrade that node, or name a node that runs this version in `[discovery] node`. DNS is unaffected."));
        }
        if unreachable {
            return Err(Problem::unavailable("the producer of observations can't be reached")
                .hint("It is the node `[discovery]` designates; when it is back, the companion resumes or takes a snapshot. DNS is unaffected."));
        }
        Err(not_producer())
    }

    /// The producer's status, asked by a member before it forwards a read.
    fn producer_status(&self) -> Result<ObservationStatus, Problem> {
        match self.ask_producer(&Read::ObservationsStatus)? {
            FeedReply::Status(s) => Ok(*s),
            FeedReply::Refused { code, detail, hint } => {
                Err(FeedReply::problem(code, detail, hint))
            }
            _ => Err(not_producer()),
        }
    }

    /// REQ: DSC-918, DSC-922 (ADR-1005 section 12; ADR-1118 note (m)) - before a member forwards
    /// the observations or the snapshot it asks the producer's level: one below its own is refused
    /// (422 `privacy_level`), so a member at level 1 never passes on a level-0 producer's clear
    /// names. The producer itself answers 503 while its level changes, so a level lowered between
    /// the two calls is not served either.
    fn may_forward(&self, mine: u8) -> Result<(), Problem> {
        let theirs = self.producer_status()?.privacy_level;
        if theirs < mine {
            return Err(privacy_below(mine, theirs));
        }
        Ok(())
    }

    /// REQ: DSC-918 - a page: this node's own feed when it produces, else the producer's. A node
    /// at privacy level 2 or 3 refuses before it forwards (its `telemetry` is its own, so the
    /// producer may run at a lower level; ADR-1005 section 12), and so does one above the
    /// producer's level ([`Self::may_forward`]).
    pub(super) fn feed_page(&self, req: &FeedRequest) -> Result<ObservationPage, Problem> {
        let mine = self.local.observations_status()?;
        if mine.privacy_level >= 2 {
            return Err(privacy_refused(mine.privacy_level));
        }
        if mine.running || !mine.enabled {
            return self.local.observations(req);
        }
        self.may_forward(mine.privacy_level)?;
        match self.ask_producer(&Read::Observations { req: req.clone() })? {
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
        self.may_forward(mine.privacy_level)?;
        match self.ask_producer(&Read::ObservationsSnapshot { req: req.clone() })? {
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
}
