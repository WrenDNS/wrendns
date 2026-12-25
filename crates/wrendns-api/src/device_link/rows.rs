// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; ADR-1123 points 1, 3, 5 and 10) - the device-link rows: one document, written
//! by the primary and carried whole to every full member.
//!
//! The document holds hashes, never a token or a code. A link that ended leaves a row with its
//! label, the time and the reason, and none of its hashes or claimed values: a new primary inherits
//! it, so nothing makes the link valid again without a person's act.
//!
//! **Versions.** Every write moves the stamp `(epoch, seq)`. A new primary (or one restored from a
//! backup) starts a new line of stamps above every one it has heard of, and records the gap: the
//! stamps between the one it had and its first own one are writes it never saw ([`Gap`]). A node
//! that holds a row from inside a gap knows that the row was lost, and says so instead of dropping
//! it ([`Rows::lost_to`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The most bytes the document may have, so that it always fits one cluster message.
pub const MAX_BYTES: usize = 900 * 1024;
/// The hours a name-hidden read can cover: seven days, and the hour it begins in.
pub const KEY_HOURS: u64 = 7 * 24 + 1;
/// Gaps kept (one for each change of primary).
const MAX_GAPS: usize = 64;
/// Rows kept of links that ended; the oldest go first.
pub const MAX_ENDED: usize = 512;
/// Lost writes kept until an administrator decides.
pub const MAX_LOST: usize = 64;

/// When a row was last written: the primary's epoch, and a number that only grows.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Stamp(pub u64, pub u64);

/// Writes a primary never saw: those after `after` and before `from`, its own first one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub after: Stamp,
    pub from: Stamp,
}

/// Where a link is in its life (ADR-1123 point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// The code was made and not used yet: no token.
    Offered,
    /// A computer used the code; an administrator has not confirmed it.
    Pending,
    Active,
    /// An administrator started the removal; the computer has not finished it.
    Removing,
    /// Over, for the reason in [`Link::ended`].
    Ended,
}

/// Why a link ended, as the audit log names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// An administrator revoked it.
    Revoked,
    /// The computer unlinked itself.
    Unlinked,
    /// Its token crossed the network in clear.
    Exposed,
    /// Nobody confirmed it in time.
    Unconfirmed,
    /// Its removal is complete.
    Removed,
    /// It reached its end date.
    Ended,
    /// Its device is gone from the registry.
    DeviceDeleted,
}

/// When and why a link ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    pub at: u64,
    pub reason: EndReason,
}

/// One link. Times are Unix seconds. The hashes are in hexadecimal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// The device's registry ID (`[[client]] id`), never its name.
    pub device: String,
    /// The profile's label, set by the administrator.
    pub label: String,
    /// Made as a child's profile. Whether a link is *decided* as managed also depends on its device.
    #[serde(default)]
    pub managed: bool,
    pub state: LinkState,
    pub created: u64,
    /// The administrator who made it, for the review list. The link does not belong to them.
    pub created_by: String,
    /// The token's public part, and the hash of its secret part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<TokenHash>,
    /// Two installs used the token: its reports are refused until an administrator clears this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub install_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
    /// The stamp of the last write to this row.
    #[serde(default)]
    pub changed: Stamp,
}

/// What a link's token is checked against.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenHash {
    pub id: String,
    pub hash: String,
}

/// Leaves out the token's hash: a row may reach a log.
impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("device", &self.device)
            .field("state", &self.state)
            .field("ended", &self.ended)
            .field("changed", &self.changed)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenHash(..)")
    }
}

impl Link {
    /// Its token still counts (what the token may do depends on the state).
    #[must_use]
    pub const fn live(&self) -> bool {
        matches!(
            self.state,
            LinkState::Pending | LinkState::Active | LinkState::Removing
        )
    }

    /// Ends it and drops everything a token could be checked against.
    pub fn end(&mut self, at: u64, reason: EndReason) {
        self.state = LinkState::Ended;
        self.token = None;
        self.ended = Some(Ended { at, reason });
    }
}

/// Why a link is decided as managed (ADR-1123 point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedReason {
    Own,
    ChildUsesComputer,
    OtherLinkManaged,
}

/// What the administrator said about a computer when its first link was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAnswers {
    /// More than one person uses it.
    pub shared_use: bool,
    /// A child uses it.
    pub child_use: bool,
}

/// What an old primary did that the new one never saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LostKind {
    /// A computer was linked: re-applying it brings the same token back.
    Linked,
    /// The link was ended: re-applying it ends the token.
    Ended,
}

/// A write under Conflicts (`spec/12` §5 rule 3): kept, and never applied by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    pub link: String,
    pub kind: LostKind,
    /// The row as the old primary wrote it.
    pub row: Link,
}

/// Every device link of the cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rows {
    pub stamp: Stamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<Gap>,
    /// The key of each hour's name-hidden rows, by hour (Unix time / 3600), in hexadecimal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hour_keys: BTreeMap<u64, String>,
    /// By registry ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub devices: BTreeMap<String, DeviceAnswers>,
    /// By link ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, Link>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lost: Vec<Lost>,
}

impl Rows {
    /// Nothing was ever written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stamp == Stamp::default()
    }

    /// Why the link `id` is decided as managed; `None`: it is not.
    #[must_use]
    pub fn managed_reason(&self, id: &str) -> Option<ManagedReason> {
        let l = self.links.get(id)?;
        if l.managed {
            return Some(ManagedReason::Own);
        }
        if self.devices.get(&l.device).is_some_and(|d| d.child_use) {
            return Some(ManagedReason::ChildUsesComputer);
        }
        self.links
            .iter()
            .any(|(o, x)| o != id && x.device == l.device && x.managed && x.live())
            .then_some(ManagedReason::OtherLinkManaged)
    }

    /// Starts this primary's own line of stamps in `epoch`, above `seen`, the highest stamp of any
    /// member, and records what it may have missed.
    pub fn take_over(&mut self, epoch: u64, seen: Stamp) {
        let after = self.stamp;
        let top = after.max(seen);
        self.stamp = Stamp(epoch.max(top.0), top.1.saturating_add(1));
        self.gaps.push(Gap {
            after,
            from: self.stamp,
        });
        let over = self.gaps.len().saturating_sub(MAX_GAPS);
        self.gaps.drain(..over);
    }

    /// The writes of `old` that the author of these rows never saw: a computer linked, or a link
    /// ended. A row that differs for another reason was changed later, on purpose.
    #[must_use]
    pub fn lost_to(&self, old: &Self) -> Vec<Lost> {
        let missed = |s: Stamp| self.gaps.iter().any(|g| g.after < s && s < g.from);
        old.links
            .iter()
            .filter(|(_, l)| missed(l.changed))
            .filter_map(|(id, l)| {
                let here = self.links.get(id);
                let kind = if l.state == LinkState::Ended {
                    // Ended there, and still good here.
                    here.is_some_and(Link::live).then_some(LostKind::Ended)
                } else if l.live() {
                    // A token there that is not known here, on a link that is not over here.
                    let other =
                        here.is_none_or(|h| h.state != LinkState::Ended && h.token != l.token);
                    other.then_some(LostKind::Linked)
                } else {
                    None
                }?;
                Some(Lost {
                    link: id.clone(),
                    kind,
                    row: l.clone(),
                })
            })
            .collect()
    }

    /// Keeps `lost` for an administrator, once each. Returns whether anything was new.
    pub fn keep_lost(&mut self, lost: Vec<Lost>) -> bool {
        let before = self.lost.len();
        for l in lost {
            let known = self
                .lost
                .iter()
                .any(|k| k.link == l.link && k.kind == l.kind);
            if !known && self.lost.len() < MAX_LOST {
                self.lost.push(l);
            }
        }
        self.lost.len() != before
    }

    /// Whether [`Self::rotate_keys`] would change anything in the hour of `now`.
    #[must_use]
    pub fn keys_due(&self, now: u64) -> bool {
        if self.links.values().any(|l| l.state != LinkState::Ended) {
            !self.hour_keys.contains_key(&(now / 3600))
        } else {
            !self.hour_keys.is_empty()
        }
    }

    /// REQ: API-908 (ADR-1123 point 10) - a key for every hour a name-hidden read can cover, made
    /// once for each, while there is a link to read with; older ones go. `random` gives a key.
    pub fn rotate_keys(&mut self, now: u64, mut random: impl FnMut() -> String) {
        if !self.links.values().any(|l| l.state != LinkState::Ended) {
            self.hour_keys.clear();
            return;
        }
        let hour = now / 3600;
        let first = hour.saturating_sub(KEY_HOURS - 1);
        // A key from the future is from a clock that was wrong: it stays, for the hour it names.
        self.hour_keys.retain(|h, _| *h >= first);
        for h in first..=hour {
            self.hour_keys.entry(h).or_insert_with(&mut random);
        }
    }

    /// Drops the oldest rows of ended links past [`MAX_ENDED`].
    pub fn trim(&mut self) {
        let mut ended: Vec<(u64, String)> = self
            .links
            .iter()
            .filter_map(|(id, l)| l.ended.map(|e| (e.at, id.clone())))
            .collect();
        let over = ended.len().saturating_sub(MAX_ENDED);
        if over > 0 {
            ended.sort_unstable();
            for (_, id) in ended.drain(..over) {
                self.links.remove(&id);
            }
        }
    }
}

#[cfg(test)]
#[path = "rows_tests.rs"]
mod tests;
