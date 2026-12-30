// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, API-906 (contract v1 section 6.2, owner decision 2026-12-30) - whether the companion
//! token still counts, judged by all members and not by the first one that refuses it.
//!
//! - A member **accepts** the token when it answers a call with a 2xx, `403 companion_token_refused` or
//!   `401 companion_disabled`, and it is certain that the answer is its own: it names the member, or it
//!   came over an address that no other member lists. It **refuses** the token with `401 token_invalid`
//!   or `401 companion_removed`. Any other answer says nothing of the token.
//! - The members are asked in **rounds**, at least a minute apart. What a member said last stands until
//!   it says something else, or gives no answer in two rounds in a row; then it counts as neither. So
//!   one slow round changes nothing, and a member that refuses gets no sign-in while it is asked again.
//! - A new pairing is needed when at least as many refuse as accept, a tie included.
//! - After a rotated token that the companion pulled itself there are at most [`PATIENCE_SECS`] for the
//!   members to learn it. Patience never holds back a majority of `companion_removed`.
//! - A refusal carries no member's name. One that came over an address that several members list
//!   counts only while no member accepts the token, and lapses with the member's silence.
//! - A companion that needs a new pairing may ask again with the same token, one round every
//!   [`RECHECK_SECS`] and up to [`RECHECK_JITTER_SECS`] more: a strict majority that accepts it, in
//!   answers that name their node, ends the state.

use std::collections::{BTreeMap, BTreeSet};

/// How long refusals of a freshly pulled token wait before they count.
pub const PATIENCE_SECS: i64 = 600;

/// How long after a needed pairing, or the last look, the companion asks again with the same token.
pub const RECHECK_SECS: i64 = 300;
/// At most this much more, at random.
pub const RECHECK_JITTER_SECS: i64 = 600;
/// After a refusal of the token, all members are asked about it at most once in this long.
pub const ROUND_SECS: i64 = 60;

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
    /// Most members say that the companion was removed: as [`Self::PairingNeeded`], for good.
    Removed,
}

#[derive(Debug, Clone, Copy)]
struct Word {
    said: Said,
    /// The member gave this word, or the same again, in the round that is on.
    heard: bool,
    /// Rounds in a row without an answer.
    missed: u8,
}

#[derive(Debug, Default)]
pub struct Verdicts {
    said: BTreeMap<String, Word>,
    /// The members that refused the token themselves and have not accepted it since. Silence takes nobody
    /// out: no sign-out can be polled from such a member, and the rule for a silent one starts only
    /// later. A member blamed for a refusal over a shared address is never here: it may not have
    /// refused anything, and behind that address it may never get to give an answer of its own.
    refusing: BTreeSet<String>,
    /// When a round without an answer was last counted.
    counted_at: i64,
    patience_until: i64,
    /// A refusal came in that hasn't been judged.
    pub open: bool,
    /// The refusals that stand have been logged.
    pub told: bool,
}

impl Verdicts {
    /// Records what member `node` said.
    pub fn note(&mut self, node: &str, said: Said) {
        self.open |= said != Said::Accepts;
        let word = Word {
            said,
            heard: true,
            missed: 0,
        };
        self.said.insert(node.to_owned(), word);
        match said {
            Said::Accepts => {
                self.refusing.remove(node);
            }
            Said::Refuses | Said::Removed => {
                self.refusing.insert(node.to_owned());
            }
            Said::RefusedBySome => {}
        }
        self.told &= self.unsettled();
    }

    /// For tests: what `node` last said.
    #[cfg(test)]
    pub fn last_word(&self, node: &str) -> Option<Said> {
        self.said.get(node).map(|w| w.said)
    }

    /// Every member is asked from here on.
    pub fn begin_round(&mut self) {
        for w in self.said.values_mut() {
            w.heard = false;
        }
    }

    /// Every member was asked. One that gave no answer in this round and the one before it counts as
    /// neither from now on; rounds less than [`ROUND_SECS`] apart count as one. A refusing one goes on
    /// getting no sign-ins ([`Self::refusing`]).
    pub fn end_round(&mut self, now: i64) {
        if now - self.counted_at < ROUND_SECS {
            return;
        }
        self.counted_at = now;
        self.said.retain(|_, w| {
            w.missed += u8::from(!w.heard);
            w.missed < 2
        });
        self.told &= self.unsettled();
    }

    /// Whether some member's last word is a refusal.
    pub fn unsettled(&self) -> bool {
        self.said.values().any(|w| w.said != Said::Accepts)
    }

    /// Another token is in use from now on; `pulled`: the companion pulled it after a rotation.
    pub fn new_token(&mut self, pulled: bool, now: i64) {
        *self = Self {
            patience_until: if pulled { now + PATIENCE_SECS } else { 0 },
            ..Self::default()
        };
    }

    /// The same token counts again after a pairing was needed: the words so far are void, and who
    /// refused it still has to accept it.
    pub fn same_token_again(&mut self) {
        *self = Self {
            refusing: std::mem::take(&mut self.refusing),
            ..Self::default()
        };
    }

    /// Forgets the members that are gone.
    pub fn keep(&mut self, members: &BTreeSet<String>) {
        self.said.retain(|n, _| members.contains(n));
        self.refusing.retain(|n| members.contains(n));
    }

    /// The members whose sign-outs can't be polled because of a refusal, so they take no new sign-ins:
    /// those that refused the token themselves until they accept it, and those that only got a refusal
    /// over a shared address for as long as that word stands ([`Self::end_round`]).
    pub fn refusing(&self) -> BTreeSet<String> {
        let some = self
            .said
            .iter()
            .filter(|(_, w)| w.said == Said::RefusedBySome)
            .map(|(n, _)| n);
        self.refusing.iter().chain(some).cloned().collect()
    }

    pub fn judge(&self, now: i64) -> Judgement {
        let count = |want: Said| self.said.values().filter(|w| w.said == want).count();
        let (accept, removed) = (count(Said::Accepts), count(Said::Removed));
        let some = count(Said::RefusedBySome);
        let mut refuse = removed + count(Said::Refuses);
        if removed * 2 > accept + refuse {
            return Judgement::Removed;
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
