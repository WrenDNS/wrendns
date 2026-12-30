// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (contract v1 section 6.2, owner decision 2026-12-30) - whether the companion
//! token still counts, judged by all members and not by the first one that refuses it.
//!
//! - A member **accepts** the token when it answers a call with it (`companion_disabled` too: it knows
//!   the token), and **refuses** it with `401 token_invalid` or `401 companion_removed`. One that
//!   doesn't answer, or answers 5xx, counts as neither.
//! - A new pairing is needed when at least as many refuse as accept, a tie included.
//! - After a rotated token that the companion pulled itself there are at most [`PATIENCE_SECS`] for the
//!   members to learn it. Patience never holds back a majority of `companion_removed`.
//! - A refusal carries no member's name. One that came over an address that several members list
//!   counts only while no member accepts the token.

use std::collections::{BTreeMap, BTreeSet};

/// How long refusals of a freshly pulled token wait before they count.
pub const PATIENCE_SECS: i64 = 600;

/// What a member last said of the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    Accepts,
    Refuses,
    Removed,
    /// Refused over a shared address: it isn't known by which member.
    RefusedBySome,
}

/// What follows from all members' words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgement {
    Fine,
    /// Some member refuses the token: health is `degraded`, the calls go on.
    Refused,
    /// A new pairing bundle is needed: the calls stop.
    PairingNeeded,
}

#[derive(Debug, Default)]
pub struct Verdicts {
    said: BTreeMap<String, Said>,
    patience_until: i64,
    /// A refusal came in that hasn't been judged.
    pub open: bool,
    /// The refusals that stand have been logged.
    pub told: bool,
}

impl Verdicts {
    /// Records what member `node` said; `None`: no answer.
    pub fn note(&mut self, node: &str, said: Option<Said>) {
        match said {
            Some(s) => {
                self.open |= s != Said::Accepts;
                self.said.insert(node.to_owned(), s);
            }
            None => {
                self.said.remove(node);
            }
        }
        self.told &= self.said.values().any(|s| *s != Said::Accepts);
    }

    /// Another token is in use from now on; `pulled`: the companion pulled it after a rotation.
    pub fn new_token(&mut self, pulled: bool, now: i64) {
        *self = Self {
            patience_until: if pulled { now + PATIENCE_SECS } else { 0 },
            ..Self::default()
        };
    }

    /// Forgets the members that are gone.
    pub fn keep(&mut self, members: &BTreeSet<String>) {
        self.said.retain(|n, _| members.contains(n));
    }

    /// The members that gave no other answer than a refusal, by themselves or over a shared address:
    /// their sign-outs can't be polled, so they take no new sign-ins.
    pub fn refusing(&self) -> BTreeSet<String> {
        self.said
            .iter()
            .filter(|(_, s)| **s != Said::Accepts)
            .map(|(n, _)| n.clone())
            .collect()
    }

    pub fn judge(&self, now: i64) -> Judgement {
        let count = |want: Said| self.said.values().filter(|s| **s == want).count();
        let (accept, removed) = (count(Said::Accepts), count(Said::Removed));
        let some = count(Said::RefusedBySome);
        let mut refuse = removed + count(Said::Refuses);
        if removed * 2 > accept + refuse {
            return Judgement::PairingNeeded;
        }
        if accept == 0 {
            refuse += some;
        }
        if refuse + some == 0 {
            Judgement::Fine
        } else if refuse > 0 && refuse >= accept && now >= self.patience_until {
            Judgement::PairingNeeded
        } else {
            Judgement::Refused
        }
    }
}

#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
