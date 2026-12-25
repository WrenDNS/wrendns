// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; ADR-1123 point 5, ADR-1220) - whether this node's copy of the device-link
//! rows is current: the rule that decides between a 401 that counts and "ask another node".
//!
//! The rows travel on their own path (the `wrendns` crate's `device_links`), and their version rides
//! on every heartbeat. A member is **current** while the last heartbeat of a live primary, at most
//! [`HEARD_MS`] ago, named the version it has applied. [`CUT_OFF_MS`] after it stopped being current
//! it takes no link token at all, so a revoked link ends on a member that is cut off too.
//!
//! Times are on [`crate::clock`], which never steps and counts time spent suspended. A process that
//! has not been current yet has no such time to count from, and takes no link token: a restart must
//! not start the [`CUT_OFF_MS`] again.

/// How long after a live primary's heartbeat a member may still call itself current.
pub const HEARD_MS: u64 = 15_000;
/// How long after it stopped being current a member goes on taking the tokens it knows.
pub const CUT_OFF_MS: u64 = 15 * 60_000;

/// The version of the device-link rows: the stamp of the last write, and what the rows hash to (two
/// primaries can make the same stamp, for example after a restore from a backup).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinksHead {
    pub epoch: u64,
    pub seq: u64,
    pub digest: [u8; 16],
}

impl LinksHead {
    /// The stamp, by which versions are ordered.
    #[must_use]
    pub const fn stamp(&self) -> (u64, u64) {
        (self.epoch, self.seq)
    }
}

/// What a node may say about a link token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Currency {
    /// It has the latest rows: an unknown token is unknown.
    Current,
    /// It may have missed a write: a token it knows still counts, an unknown one may be new.
    Stale,
    /// It has been stale for [`CUT_OFF_MS`], or was never current: no link token counts.
    CutOff,
}

/// What this node has heard, and until when that makes it current.
#[derive(Debug, Default)]
pub(crate) struct Clock {
    /// The last live primary's heartbeat: when, and the version it named.
    heard: Option<(u64, Option<LinksHead>)>,
    /// The end of the time in which this node was, or is, current.
    until: Option<u64>,
}

impl Clock {
    /// A live primary's heartbeat named `head`; this node has applied `own`.
    pub(crate) fn heard(&mut self, now: u64, head: Option<LinksHead>, own: Option<LinksHead>) {
        self.heard = Some((now, head));
        if head.is_some() && head == own {
            self.until = Some(now.saturating_add(HEARD_MS));
        } else {
            // There is a write this node does not have: it is current no longer.
            self.until = self.until.map(|u| u.min(now));
        }
    }

    /// This node has applied `own` now.
    pub(crate) fn applied(&mut self, own: Option<LinksHead>) {
        if let Some((at, head)) = self.heard
            && head.is_some()
            && head == own
        {
            self.until = Some(at.saturating_add(HEARD_MS));
        }
    }

    /// This node is the primary and may write: current now, and no longer than that.
    pub(crate) fn leads(&mut self, now: u64) {
        self.until = Some(now);
    }

    pub(crate) fn at(&self, now: u64) -> Currency {
        match self.until {
            Some(u) if now < u => Currency::Current,
            Some(u) if now < u.saturating_add(CUT_OFF_MS) => Currency::Stale,
            _ => Currency::CutOff,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)] // what a heartbeat names
    fn head(seq: u64) -> Option<LinksHead> {
        Some(LinksHead {
            epoch: 1,
            seq,
            digest: [u8::try_from(seq).unwrap(); 16],
        })
    }

    // REQ: CLU-901 (AC 2) - the 15 seconds, the 15 minutes, and a new version that is not applied yet.
    #[test]
    fn clu_901_currency_follows_the_primarys_heartbeats() {
        let mut c = Clock::default();
        assert_eq!(c.at(5), Currency::CutOff, "never current: nothing counts");
        c.heard(1_000, head(1), head(1));
        assert_eq!(c.at(15_999), Currency::Current);
        assert_eq!(c.at(16_000), Currency::Stale, "15 s without a heartbeat");
        assert_eq!(c.at(16_000 + CUT_OFF_MS - 1), Currency::Stale);
        assert_eq!(c.at(16_000 + CUT_OFF_MS), Currency::CutOff);

        // A new version: stale at once, current when it is applied, for as long as was left.
        c.heard(20_000, head(1), head(1));
        c.heard(21_000, head(2), head(1));
        assert_eq!(c.at(21_000), Currency::Stale);
        c.applied(head(2));
        assert_eq!(c.at(35_999), Currency::Current);
        assert_eq!(c.at(36_000), Currency::Stale);

        // Hearing the same missing version again does not move the 15 minutes.
        c.heard(40_000, head(3), head(2));
        c.heard(400_000, head(3), head(2));
        assert_eq!(c.at(36_000 + CUT_OFF_MS), Currency::CutOff);
    }

    // REQ: CLU-901 - the same stamp over other rows is another version, and a primary that names no
    // version (an older build, or one that can't read its rows) keeps no member current.
    #[test]
    fn clu_901_another_digest_or_no_version_is_not_current() {
        let mut c = Clock::default();
        let mut other = head(1);
        other.as_mut().unwrap().digest = [9; 16];
        c.heard(1_000, other, head(1));
        assert_eq!(c.at(1_000), Currency::CutOff);
        c.heard(1_000, None, None);
        assert_eq!(c.at(1_000), Currency::CutOff);
        c.applied(None);
        assert_eq!(c.at(1_000), Currency::CutOff);
    }
}
