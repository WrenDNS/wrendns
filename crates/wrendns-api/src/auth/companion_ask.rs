// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-003 (issue #558; ADR-1234) — companion tokens on a replica.
//!
//! The primary keeps the companion tokens, and a replica only reads the copy that the identity sync
//! brings. This module covers what that copy can't:
//!
//! - **A token that this replica doesn't know** can be one that the primary has just made. The replica
//!   asks the primary before it refuses the token, so a new pairing works on every node at once.
//! - **The first use of a token** marks its companion as paired. A replica tells the primary, whose
//!   next sync takes "needs pairing" away on every node.
//!
//! Both are the same question: the token's ID and the hash of its secret, never the token. Anybody can
//! send a made-up token, so the questions are counted ([`ASKS_PER_MINUTE`]) and the answers are kept
//! for a moment. Without an answer the replica says that it can't tell (503): `token_invalid` is a
//! refusal by the contract (section 6.2), and only the primary knows that a token is no good. A made-up
//! token gets the same 503, so nobody learns from it which tokens exist.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use super::companion::{
    CompanionAuthStore, PresentedToken, cannot_tell, companion_disabled, companion_removed,
    pull_window_over, token_invalid,
};
use super::{Auth, CompanionGrant, Principal};
use crate::problem::{Code, Problem};

/// The most questions about unknown tokens that a replica sends in a minute.
pub(super) const ASKS_PER_MINUTE: usize = 30;
/// How many of those only a token may use that the primary has confirmed before: made-up ones can't
/// stop a companion that already works.
pub(super) const ASKS_KEPT: usize = 10;
/// How long a token that the primary knows is taken here without another question.
const KNOWN_SECS: u64 = 30;
/// How long a token that the primary refused isn't asked about again.
const REFUSED_SECS: u64 = 60;
/// How long to wait after a question that got no answer.
pub(super) const NO_ANSWER_SECS: u64 = 5;
/// How long after telling the primary of a token's use it is told again, if the mark still stands.
const TOLD_SECS: u64 = 3600;
/// The most tokens held in each of the maps below.
const MAX_HELD: usize = 256;

/// The primary's word on a presented token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenWord {
    Known(CompanionGrant),
    Disabled,
    Removed,
    /// A token from before a rotation whose 24 hours are over.
    PullWindowOver,
    Unknown,
}

/// The cluster side, set by the node when it runs in a cluster.
pub trait CompanionTokenAsker: Send + Sync {
    /// Asks the primary; `None` when it can't be asked or doesn't answer.
    fn ask(&self, q: PresentedToken) -> BoxFuture<'static, Option<TokenWord>>;
}

impl std::fmt::Debug for dyn CompanionTokenAsker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CompanionTokenAsker")
    }
}

/// A token's ID and the hash of its secret: another secret under a known ID is another token.
type Key = (String, Vec<u8>);

fn key(q: &PresentedToken) -> Key {
    (q.token_id.clone(), q.secret_hash.clone())
}

#[derive(Debug, Default)]
struct Asked {
    /// When the questions of the last minute were sent.
    recent: Vec<u64>,
    /// Until when a token isn't asked about, and whether that is because the primary refused it.
    quiet: HashMap<Key, (u64, bool)>,
    /// What the primary said of a token it knows, and until when that counts. An entry stays after
    /// that, up to [`MAX_HELD`]: the token may use the questions kept for confirmed ones.
    known: HashMap<Key, (CompanionGrant, u64)>,
}

/// What to do about a token that this node's records don't settle.
enum Next {
    Ask,
    /// The primary has refused it a moment ago.
    Refused,
    /// It was asked and gave no answer yet, or the questions of this minute are used up.
    CannotTell,
}

/// What a replica remembers of its questions.
#[derive(Debug, Default)]
pub(crate) struct AskStore {
    asker: Mutex<Option<Arc<dyn CompanionTokenAsker>>>,
    asked: Mutex<Asked>,
    /// Tokens used here while the stored copy still says "needs pairing": their ID, and when to tell
    /// the primary (again).
    seen: Mutex<HashMap<String, u64>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AskStore {
    pub(super) fn note_seen(&self, token_id: &str) {
        let mut seen = lock(&self.seen);
        if seen.len() >= MAX_HELD && !seen.contains_key(token_id) {
            seen.clear();
        }
        seen.entry(token_id.to_owned()).or_insert(0);
    }

    pub(super) fn seen(&self, token_id: &str) -> bool {
        lock(&self.seen).contains_key(token_id)
    }

    /// Whether the primary is to be told now that this token is in use.
    fn take_due(&self, token_id: &str, now: u64) -> bool {
        match lock(&self.seen).get_mut(token_id) {
            Some(due) if *due <= now => {
                *due = now.saturating_add(NO_ANSWER_SECS);
                true
            }
            _ => false,
        }
    }

    fn told(&self, token_id: &str, now: u64) {
        if let Some(due) = lock(&self.seen).get_mut(token_id) {
            *due = now.saturating_add(TOLD_SECS);
        }
    }

    fn known(&self, q: &PresentedToken, now: u64) -> Option<CompanionGrant> {
        lock(&self.asked)
            .known
            .get(&key(q))
            .filter(|(_, until)| *until > now)
            .map(|(grant, _)| grant.clone())
    }

    /// Drops the primary's "known" for the companions that `gone` names.
    pub(super) fn forget_companions(&self, gone: impl Fn(&str) -> bool) {
        lock(&self.asked)
            .known
            .retain(|_, (grant, _)| !gone(&grant.companion_id));
    }

    /// Whether a question about this unknown token may go out now; counts it.
    fn may_ask(&self, q: &PresentedToken, now: u64) -> Next {
        let mut a = lock(&self.asked);
        a.recent.retain(|t| t.saturating_add(60) > now);
        a.quiet.retain(|_, (until, _)| *until > now);
        let key = key(q);
        let most = if a.known.contains_key(&key) {
            ASKS_PER_MINUTE
        } else {
            ASKS_PER_MINUTE - ASKS_KEPT
        };
        match a.quiet.get(&key) {
            Some((_, true)) => return Next::Refused,
            Some((_, false)) => return Next::CannotTell,
            None if a.recent.len() >= most => return Next::CannotTell,
            None => {}
        }
        a.recent.push(now);
        a.quiet
            .insert(key, (now.saturating_add(NO_ANSWER_SECS), false));
        Next::Ask
    }

    fn keep(&self, q: &PresentedToken, word: &TokenWord, now: u64) {
        let mut a = lock(&self.asked);
        if let TokenWord::Known(grant) = word {
            a.quiet.remove(&key(q));
            if a.known.len() >= MAX_HELD {
                a.known.clear();
            }
            let until = now.saturating_add(KNOWN_SECS);
            a.known.insert(key(q), (grant.clone(), until));
        } else {
            a.known.remove(&key(q));
            a.quiet
                .insert(key(q), (now.saturating_add(REFUSED_SECS), true));
        }
    }

    fn asker(&self) -> Option<Arc<dyn CompanionTokenAsker>> {
        lock(&self.asker).clone()
    }
}

impl CompanionAuthStore {
    /// `grant` as a caller, unless this node's configuration has switched the companion off or made it a link.
    /// An entry that is missing here says nothing: the primary, whose configuration is the newest, has
    /// applied that rule before it answered ([`CompanionAuthStore::judge`]), and this node may just not
    /// have the entry yet (ADR-1236 point 9).
    fn admit(&self, token_id: &str, grant: CompanionGrant) -> Result<Principal, Problem> {
        if let Some(why) = self.refused_here(&grant.companion_id) {
            return Err(why);
        }
        Ok(Self::companion_principal(token_id, grant))
    }
}

impl Auth {
    /// REQ: API-906, CLU-003 — installs the cluster side of the questions.
    pub fn set_companion_asker(&self, asker: Option<Arc<dyn CompanionTokenAsker>>) {
        *lock(&self.companions.ask.asker) = asker;
    }

    /// REQ: API-906, CLU-003 — a sync came in: every answer from before it is out of date, and the token
    /// is either in the new copy or refused by the primary's next answer.
    pub fn forget_companion_answers(&self) {
        lock(&self.companions.ask.asked).known.clear();
    }

    /// REQ: API-906, CLU-003 — the primary's answer to a replica's question. The token is in use, so
    /// its companion counts as paired from here on. `None` when this node can't tell either: an emergency
    /// primary about a token that it doesn't have, or one that has just taken over. Blocking.
    pub fn companion_token_word(&self, q: &PresentedToken, now: u64) -> Option<TokenWord> {
        match self.companions.judge(&self.state, q, now, false) {
            Ok(grant) => Some(TokenWord::Known(grant)),
            Err(p) => match p.code {
                Code::CompanionDisabled => Some(TokenWord::Disabled),
                Code::CompanionRemoved => Some(TokenWord::Removed),
                Code::TokenRotated => Some(TokenWord::PullWindowOver),
                Code::TokenInvalid if !self.companions.borrows_tokens() => Some(TokenWord::Unknown),
                _ => None,
            },
        }
    }

    /// REQ: API-906, CLU-003 — `result` is what this node's own records say of the companion token
    /// `presented`. On a replica the primary is told of a token's first use (without waiting), and
    /// asked about a token that isn't known here, or that this node can't judge. Without its word the
    /// answer is that this node can't tell, never a refusal; so too on an emergency primary, which has
    /// nobody to ask.
    pub(crate) async fn settle_companion_token(
        self: &Arc<Self>,
        presented: &str,
        result: Result<Option<Principal>, Problem>,
        now: u64,
    ) -> Result<Option<Principal>, Problem> {
        let ask = &self.companions.ask;
        let replica = self.identity_primary().is_some();
        let Some(q) = PresentedToken::parse(presented)
            .filter(|_| replica || self.companions.borrows_tokens())
        else {
            return result;
        };
        let unknown = match &result {
            Ok(_) => false,
            Err(p) if matches!(p.code, Code::TokenInvalid | Code::Unavailable) => true,
            Err(_) => return result,
        };
        let Some(asker) = ask.asker().filter(|_| replica) else {
            return if unknown { Err(cannot_tell()) } else { result };
        };
        if !unknown {
            if ask.take_due(&q.token_id, now) {
                let auth = Arc::clone(self);
                tokio::spawn(async move {
                    let id = q.token_id.clone();
                    if let Some(TokenWord::Known(_)) = asker.ask(q).await {
                        auth.companions.ask.told(&id, now);
                    }
                });
            }
            return result;
        }
        if let Some(grant) = ask.known(&q, now) {
            return self.companions.admit(&q.token_id, grant).map(Some);
        }
        match ask.may_ask(&q, now) {
            Next::Ask => {}
            Next::Refused => return Err(token_invalid()),
            Next::CannotTell => return Err(cannot_tell()),
        }
        let Some(word) = asker.ask(q.clone()).await else {
            return Err(cannot_tell());
        };
        let id = q.token_id.clone();
        ask.keep(&q, &word, now);
        match word {
            TokenWord::Known(grant) => self.companions.admit(&id, grant).map(Some),
            TokenWord::Disabled => Err(companion_disabled()),
            TokenWord::Removed => Err(companion_removed()),
            TokenWord::PullWindowOver => Err(pull_window_over()),
            TokenWord::Unknown => Err(token_invalid()),
        }
    }
}

#[cfg(test)]
#[path = "companion_ask_tests.rs"]
mod tests;
