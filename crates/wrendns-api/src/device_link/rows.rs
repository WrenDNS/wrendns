// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; ADR-1123 points 1, 3, 5 and 10) - the device-link rows: one document, written
//! by the primary and carried whole to every full member.
//!
//! The document holds hashes, never a token or a code. A link that ended leaves a row with its
//! label, the time and the reason, and none of its hashes or claimed values: a new primary inherits
//! it, so nothing makes the link valid again without a person's act.
//!
//! **Versions.** Every write moves the stamp `(epoch, seq)`, which orders the versions. A stamp alone
//! doesn't name a write: a primary restored from a backup can give out one that it gave out before.
//! So each run of a primary writes under a [`Line`] of its own, and the document keeps the lines and
//! where each began. A write is part of the document's history when its line is, and when it came
//! before the next line began ([`Rows::has_seen`]). A node that holds a row from outside that
//! history knows that the row was lost, and says so instead of dropping it ([`Rows::lost_to`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The most bytes the document may have, so that it always fits one cluster message.
pub const MAX_BYTES: usize = 900 * 1024;
/// The hours a name-hidden read can cover: seven days, and the hour it begins in.
pub const KEY_HOURS: u64 = 7 * 24 + 1;
/// Lines kept (one for each run of a primary that wrote something).
const MAX_LINES: usize = 256;
/// Rows kept of links that ended; the oldest go first.
pub const MAX_ENDED: usize = 512;
/// Lost writes kept until an administrator decides; ends of links go before new links.
pub const MAX_LOST: usize = 256;

/// When a row was last written: the primary's epoch, and a number that only grows.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Stamp(pub u64, pub u64);

/// One run of a primary, by a random number, and the version it began from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub id: u64,
    pub after: Stamp,
}

/// How long an administrator has to confirm a link, from its first exchange.
pub const LAPSE_SECS: u64 = 24 * 3600;
/// How long the computer has to finish a removal.
pub const REMOVAL_SECS: u64 = 14 * 24 * 3600;
/// Links and unused codes a device may have.
pub const MAX_LINKS: usize = 8;
pub const MAX_CODES: usize = 5;
/// Uses of a code kept for the administrator to see.
pub const MAX_SOURCES: usize = 16;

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
#[allow(clippy::struct_excessive_bools)] // independent facts about a link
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
    /// The one-time code, by its hash. It stays until it runs out, so that a late repeat is seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<CodeHash>,
    /// The SHA-256 of the install ID that used the code: the fingerprint is made from it, and the ID
    /// itself is kept nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<String>,
    /// What the app said about its computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed: Option<Claimed>,
    /// Where the code was used from, each time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Redeemed>,
    /// The first exchange; 0: none yet.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub linked: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub confirmed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// When its removal began.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub removing: u64,
    /// The end an administrator set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_may_stop_dns: bool,
    /// REQ: API-908 (T42.6) - an administrator shows this profile the names blocked on a shared computer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub show_names: bool,
    /// The code was used again after the link was confirmed: the computer may not have its token.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late_repeat: bool,
    /// The last call with its token, as the nodes passed it on (at most once a minute).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<LastUse>,
    /// REQ: DSC-922 (T42.7) - its last report, as far as every node needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Reported>,
    /// Two installs used the token: its reports are refused until an administrator clears this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub install_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
    /// The stamp of the last write to this row, and the line it was made under.
    #[serde(default)]
    pub changed: Stamp,
    #[serde(default)]
    pub line: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A one-time code, by the hash of its text, and when it runs out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeHash {
    pub hash: String,
    pub until: u64,
}

impl std::fmt::Debug for CodeHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeHash")
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

/// What the app claimed at the exchange, cleaned. None of it is ever a matcher.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claimed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_account: Option<String>,
    pub os_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    pub app_version: String,
}

/// The last call made with a link's token. It never proves that the app runs: any program that holds a
/// copy of the token makes such a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUse {
    pub at: u64,
    pub from: String,
    /// Whether the address was this device's.
    pub attributed: bool,
}

/// What a report shares with another device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConflictField {
    Mac,
    Serial,
}

/// REQ: DSC-922 (T42.7) - a report named what is another device's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportConflict {
    pub field: ConflictField,
    /// The other device's registry ID.
    pub device: String,
}

/// The last report of a link: when the primary got it, and what the app claimed there that is compared
/// with other devices. None of it is ever a matcher. The report itself is on the primary only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reported {
    pub at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macs: Vec<String>,
    /// A digest of the serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<ReportConflict>,
}

impl std::fmt::Debug for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reported")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// One use of a code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeemed {
    pub from: String,
    pub at: u64,
    pub node: String,
    /// Whether the address was this device's, by the node's own identification.
    pub attributed: bool,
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
    /// A link that was just made: its code is not used yet.
    #[must_use]
    pub fn offered(device: String, label: String, by: String, now: u64, code: CodeHash) -> Self {
        Self {
            device,
            label,
            managed: false,
            state: LinkState::Offered,
            created: now,
            created_by: by,
            token: None,
            code: Some(code),
            install: None,
            claimed: None,
            sources: Vec::new(),
            linked: 0,
            confirmed: 0,
            confirmed_by: None,
            removing: 0,
            ends_at: None,
            user_may_stop_dns: false,
            show_names: false,
            late_repeat: false,
            used: None,
            report: None,
            install_conflict: false,
            ended: None,
            changed: Stamp::default(),
            line: 0,
        }
    }

    /// Its token still counts (what the token may do depends on the state).
    #[must_use]
    pub const fn live(&self) -> bool {
        matches!(
            self.state,
            LinkState::Pending | LinkState::Active | LinkState::Removing
        )
    }

    /// Why it is over at `now` by itself, whether or not the primary has written that down: nobody
    /// confirmed it in time, it reached its end date, or its removal took too long. Every node
    /// judges this by its own clock, so a link does not live on where a write is late.
    #[must_use]
    pub fn over(&self, now: u64) -> Option<EndReason> {
        let past = |from: u64, secs: u64| now >= from.saturating_add(secs);
        if !self.live() {
            return None;
        }
        if self.ends_at.is_some_and(|e| now >= e) {
            return Some(EndReason::Ended);
        }
        match self.state {
            LinkState::Pending if past(self.linked, LAPSE_SECS) => Some(EndReason::Unconfirmed),
            LinkState::Removing if past(self.removing, REMOVAL_SECS) => Some(EndReason::Removed),
            _ => None,
        }
    }

    /// Ends it and drops everything a token or a code could be checked against, and all that was
    /// claimed or seen of the computer.
    pub fn end(&mut self, at: u64, reason: EndReason) {
        self.state = LinkState::Ended;
        self.token = None;
        self.code = None;
        self.install = None;
        self.claimed = None;
        self.sources.clear();
        self.used = None;
        self.report = None;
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

/// Adds `new` to `kept`, once each, at most [`MAX_LOST`]: the end of a link is kept before a new link,
/// because without it a link that someone ended goes on working. What finds no room is logged.
pub fn add_lost(kept: &mut Vec<Lost>, new: Vec<Lost>) {
    for l in new {
        if !kept.iter().any(|k| k.link == l.link && k.kind == l.kind) {
            kept.push(l);
        }
    }
    kept.sort_by_key(|l| l.kind != LostKind::Ended);
    for l in kept.drain(MAX_LOST.min(kept.len())..) {
        tracing::error!(link = %l.link, device = %l.row.device, kind = ?l.kind, "too many changes to device links wait under Conflicts, so this one is not kept: check the links of the device");
    }
}

/// Every device link of the cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rows {
    pub stamp: Stamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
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
    /// REQ: API-908 (T42.5, ADR-1223) - where each member is reached, by its node ID, as the primary last
    /// heard it: a linked computer is told of a member that is down too.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub members: BTreeMap<String, super::api::Addresses>,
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

    /// REQ: API-908 (design section 0, Profiles) - the read of the link `id` gives no names: more than one person
    /// uses the computer, or nobody said, and no administrator shows them on this link. They can only on
    /// a link that is not managed.
    #[must_use]
    pub fn names_hidden(&self, id: &str) -> bool {
        let Some(l) = self.links.get(id) else {
            return true;
        };
        let shared = self.devices.get(&l.device).is_none_or(|a| a.shared_use);
        shared && !(l.show_names && self.managed_reason(id).is_none())
    }

    /// The links of `device` whose token counts.
    pub fn live_of<'a>(&'a self, device: &'a str) -> impl Iterator<Item = &'a Link> {
        self.links
            .values()
            .filter(move |l| l.device == device && l.live())
    }

    /// Moves above `seen`, the highest version of any member, so that every member takes the next write.
    pub fn raise_above(&mut self, seen: Stamp) {
        self.stamp = self.stamp.max(seen);
    }

    /// Begins the line `id` after the version `after`.
    pub fn begin_line(&mut self, id: u64, after: Stamp) {
        self.lines.push(Line { id, after });
        let over = self.lines.len().saturating_sub(MAX_LINES);
        self.lines.drain(..over);
    }

    /// Whether the write `at`, made under `line`, is part of this document's history.
    #[must_use]
    pub fn has_seen(&self, at: Stamp, line: u64) -> bool {
        match self.lines.iter().position(|l| l.id == line) {
            Some(i) => at <= self.lines.get(i + 1).map_or(self.stamp, |next| next.after),
            // Older than the oldest line that is still kept: long settled.
            None => self.lines.first().is_some_and(|l| at <= l.after),
        }
    }

    /// The writes of `old` that the author of these rows never saw: a computer linked, or a link
    /// ended. A row that differs for another reason was changed later, on purpose.
    #[must_use]
    pub fn lost_to(&self, old: &Self) -> Vec<Lost> {
        old.links
            .iter()
            .filter(|(_, l)| !self.has_seen(l.changed, l.line))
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

    /// Keeps `lost` for an administrator, once each.
    pub fn keep_lost(&mut self, lost: Vec<Lost>) {
        add_lost(&mut self.lost, lost);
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
