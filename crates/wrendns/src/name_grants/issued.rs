// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLU-015, CLD-903 (design `companion-certificates`, sections 1, 3 and 6) - what WrenDNS keeps of the
//! certificates for one host name: when it ordered, every certificate that was signed and hasn't ended,
//! and the keys that were revoked.
//!
//! It is a row of the node-managed kind `companion_cert`, by host name, so it outlives the grant: a new
//! approval doesn't start a count again, and a certificate can be revoked after its companion was
//! removed. A row holds certificates and hashes of public keys, never a secret. An older build skips the
//! kind, and a cluster whose primary was an older build for a while has lost the rows: every member of
//! this build keeps what it knew of them ([`learn`]) and brings it back when it is promoted ([`recall`]).
//!
//! What the primary alone remembers (a wait after a failure, the last error) is a [`Note`] in its
//! `meta`: a new primary starts without waits.

use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use wrendns_store::state::State;

use crate::acme::orders;

/// The node-managed kind; a row's name is the host name.
pub(crate) const KIND: &str = "companion_cert";
/// The most orders for one name in 7 days.
pub(crate) const PER_NAME: usize = 3;
/// With this many valid certificates for a name nothing more is ordered.
pub(crate) const VALID: usize = 8;
/// How many revoked keys are remembered.
const KEYS: usize = 8;
const NOTE: &str = "acme.companion.";
const ACCOUNT: &str = "acme.account";
/// What this node knew of the rows when it last saw them, by host name.
const KNOWN: &str = "acme.issued";
const DAY: i64 = 86_400;
/// How long an order whose answer was lost is asked about.
pub(crate) const LATE_FOR: i64 = 7 * DAY;

/// Why a certificate is to be revoked, as text: an unknown one is read as [`CESSATION`].
pub(crate) const COMPROMISED: &str = "key_compromise";
pub(crate) const SUPERSEDED: &str = "superseded";
pub(crate) const CESSATION: &str = "cessation_of_operation";

/// A certificate that is to be revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Mark {
    pub(crate) why: String,
    pub(crate) at: i64,
    /// When the authority accepted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) done: Option<i64>,
}

/// A certificate that the authority signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Issued {
    /// `sha256:<base64url>` of the certificate.
    pub(crate) leaf: String,
    /// The certificate itself, base64: a revocation needs all of it. Empty once it was revoked.
    #[serde(default)]
    pub(crate) der: String,
    /// The key that it was ordered for (`spki_sha256:…`).
    pub(crate) key: String,
    /// The account that ordered it.
    #[serde(default)]
    pub(crate) account: String,
    /// The companion that it was ordered for.
    #[serde(default)]
    pub(crate) grant: String,
    #[serde(default)]
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    /// Its chain was stored for the companion. Otherwise nobody got it from here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) kept: bool,
    /// The address of the order that it was signed in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) order: String,
    /// What is known of it is out of a backup or an old copy: its key may have been revoked since, so a
    /// request with that key is judged as one with a new key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) unsure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revoke: Option<Mark>,
}

impl Issued {
    pub(crate) fn der(&self) -> Option<Vec<u8>> {
        STANDARD.decode(&self.der).ok().filter(|d| !d.is_empty())
    }

    fn done(&self) -> bool {
        self.revoke.as_ref().is_some_and(|m| m.done.is_some())
    }

    /// It is marked, and the authority hasn't accepted yet.
    pub(crate) fn pending(&self) -> bool {
        self.revoke.as_ref().is_some_and(|m| m.done.is_none())
    }

    fn mark(&mut self, why: &str, now: i64) {
        match &mut self.revoke {
            // A stolen key says more than any other reason.
            Some(m) if m.done.is_none() && why == COMPROMISED => why.clone_into(&mut m.why),
            Some(_) => {}
            None => {
                self.revoke = Some(Mark {
                    why: why.to_owned(),
                    at: now,
                    done: None,
                });
            }
        }
    }
}

/// An order whose request went out and whose certificate isn't dealt with yet: the authority may have
/// signed although no answer came, also when this node stopped or was replaced meanwhile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Sent {
    /// The order's address at the authority.
    pub(crate) order: String,
    pub(crate) account: String,
    /// The grant, its public key, and the key of the request.
    pub(crate) grant: String,
    pub(crate) by: String,
    pub(crate) key: String,
    /// No certificate had been issued for the key when the order began.
    #[serde(default)]
    pub(crate) fresh: bool,
    pub(crate) at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct ByName {
    /// Unix seconds, of the last 7 days.
    pub(crate) orders: Vec<i64>,
    pub(crate) issued: Vec<Issued>,
    pub(crate) revoked_keys: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) sent: Vec<Sent>,
}

impl ByName {
    /// Drops what counts for nothing any more.
    fn tidy(&mut self, now: i64) {
        self.orders.retain(|t| orders::counts(*t, now));
        self.give_up(now, |s| s.at + LATE_FOR <= now);
        self.issued.retain(|c| c.not_after > now);
    }

    /// The orders that `of` takes are asked about no more. A certificate that is known to be signed in one
    /// of them and that nobody got is revoked.
    pub(crate) fn give_up(&mut self, now: i64, of: impl Fn(&Sent) -> bool) {
        let (gone, stay): (Vec<Sent>, Vec<Sent>) =
            std::mem::take(&mut self.sent).into_iter().partition(of);
        self.sent = stay;
        for s in gone {
            let revoked = self.revoked(&s.key);
            let left = |c: &Issued| !c.kept && c.order == s.order && c.revoke.is_none();
            self.mark(if revoked { COMPROMISED } else { CESSATION }, now, left);
        }
    }

    /// Adds what an older copy of the row knows and this one doesn't. Where both know a certificate this
    /// one counts, but a mark and a revoked key are never lost.
    fn absorb(&mut self, old: &Self) {
        if self.is_empty() {
            self.sent.clone_from(&old.sent);
        }
        for t in &old.orders {
            if !self.orders.contains(t) {
                self.orders.push(*t);
            }
        }
        self.orders.sort_unstable();
        for o in &old.issued {
            match self.issued.iter_mut().find(|c| c.leaf == o.leaf) {
                None => self.issued.push(Issued {
                    unsure: true,
                    ..o.clone()
                }),
                Some(c) if o.revoke.is_some() && !c.done() => {
                    let stolen = o.revoke.as_ref().is_some_and(|m| m.why == COMPROMISED);
                    let better = c.revoke.is_none() || o.done() || stolen;
                    if better {
                        c.revoke.clone_from(&o.revoke);
                    }
                    if o.done() {
                        c.der.clear();
                    }
                }
                Some(_) => {}
            }
        }
        let mut keys = old.revoked_keys.clone();
        keys.retain(|k| !self.revoked(k));
        keys.append(&mut self.revoked_keys);
        for k in &keys {
            self.remember(k);
        }
    }

    /// The row without what counts for nothing any more, when that is another one.
    pub(crate) fn outdated(&self, now: i64) -> bool {
        let mut row = self.clone();
        row.tidy(now);
        row != *self
    }

    fn is_empty(&self) -> bool {
        self.orders.is_empty()
            && self.issued.is_empty()
            && self.revoked_keys.is_empty()
            && self.sent.is_empty()
    }

    /// The certificates that are valid: neither ended nor revoked.
    pub(crate) fn valid(&self, now: i64) -> impl Iterator<Item = &Issued> {
        (self.issued.iter()).filter(move |c| c.not_after > now && !c.done())
    }

    /// Whether the companion `grant` got a certificate for `key` that isn't to be revoked. One of another
    /// companion, or one that only a backup tells of, says nothing.
    pub(crate) fn has_for(&self, grant: &str, key: &str) -> bool {
        (self.issued.iter())
            .any(|c| c.kept && !c.unsure && c.grant == grant && c.key == key && c.revoke.is_none())
    }

    pub(crate) fn revoked(&self, key: &str) -> bool {
        self.revoked_keys.iter().any(|k| k == key)
    }

    pub(crate) fn remember(&mut self, key: &str) {
        self.revoked_keys.retain(|k| k != key);
        self.revoked_keys.push(key.to_owned());
        let over = self.revoked_keys.len().saturating_sub(KEYS);
        self.revoked_keys.drain(..over);
    }

    /// Marks every certificate that `of` takes. Their keys are remembered, unless only the order was
    /// unwanted: the key is still the companion's then.
    pub(crate) fn mark(&mut self, why: &str, now: i64, of: impl Fn(&Issued) -> bool) -> usize {
        let mut keys = Vec::new();
        for c in self.issued.iter_mut().filter(|c| !c.done() && of(c)) {
            c.mark(why, now);
            keys.push(c.key.clone());
        }
        if why != CESSATION {
            for k in &keys {
                self.remember(k);
            }
        }
        keys.len()
    }

    /// Whether one more order is allowed now, by what is counted for the name.
    pub(crate) fn may(&self, now: i64, what: For) -> Result<(), String> {
        let valid = self.valid(now).count();
        // An order for a proof signs nothing, and it is what a revocation needs.
        if valid >= VALID && what == For::Certificate {
            return Err(format!(
                "{valid} certificates for this name are valid, and there is no reason for more: revoke those that nobody uses"
            ));
        }
        orders::within(
            &self.orders,
            now,
            PER_NAME,
            "the most WrenDNS orders for one companion's name",
        )
    }
}

/// What an order is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum For {
    Certificate,
    /// Only the proof of the name, so that this account may revoke.
    Proof,
}

/// `sha256:<base64url>` of a certificate.
pub(crate) fn leaf_name(der: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, der);
    format!("sha256:{}", URL_SAFE_NO_PAD.encode(d))
}

pub(crate) fn text_of(der: &[u8]) -> String {
    STANDARD.encode(der)
}

fn read(name: &str, body: &str) -> Result<ByName, String> {
    serde_json::from_str(body)
        .map_err(|e| format!("what is kept of the certificates for {name} can't be read: {e}"))
}

/// Every row that reads, by host name.
pub(crate) fn all(state: &State) -> Vec<(String, ByName)> {
    let rows = state.managed(KIND).unwrap_or_else(|e| {
        tracing::warn!("the companions' certificates can't be read: {e}");
        Vec::new()
    });
    rows.into_iter()
        .filter_map(|m| match read(&m.name, &m.body) {
            Ok(r) => Some((m.name, r)),
            Err(e) => {
                tracing::warn!("{e}");
                None
            }
        })
        .collect()
}

/// The rows among a blob's entries.
pub(crate) fn of_entries(entries: &[crate::node_managed::Entry]) -> Vec<(String, ByName)> {
    (entries.iter())
        .filter(|e| e.kind == KIND)
        .filter_map(|e| Some((e.name.clone(), serde_json::from_value(e.body.clone()).ok()?)))
        .collect()
}

/// The row of `name`; empty when there is none, an error when it can't be read.
pub(crate) fn of(state: &State, name: &str) -> Result<ByName, String> {
    let rows = state.managed(KIND).map_err(|e| e.to_string())?;
    (rows.iter().find(|m| m.name == name)).map_or(Ok(ByName::default()), |m| read(name, &m.body))
}

/// One change of these rows at a time: the worker writes in the middle of an order, where it can't wait for
/// the grants' lock.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn at(now: i64) -> u64 {
    u64::try_from(now).unwrap_or_default()
}

const BY: &str = "system: certificates";

fn body(row: &ByName) -> Result<String, String> {
    serde_json::to_string(row).map_err(|e| e.to_string())
}

/// Changes the row of `name`. One that says nothing any more goes.
pub(crate) fn edit<T>(
    state: &State,
    name: &str,
    now: i64,
    f: impl FnOnce(&mut ByName) -> T,
) -> Result<T, String> {
    let _turn = turn();
    let before = of(state, name)?;
    let mut row = before.clone();
    let out = f(&mut row);
    row.tidy(now);
    if row == before {
        return Ok(out);
    }
    if row.is_empty() {
        state.delete_managed(KIND, name, None)
    } else {
        state.put_managed(KIND, name, &body(&row)?, None, None, at(now), BY)
    }
    .map_err(|e| format!("the certificates for {name} can't be kept: {e}"))?;
    Ok(out)
}

/// REQ: API-918 (section 3) - whether one more order for `name` is allowed now, by both limits.
pub(crate) fn may(state: &State, name: &str, now: i64, what: For) -> Result<(), String> {
    of(state, name)?.may(now, what)?;
    orders::may_for_companions(state, now)
}

/// Counts an order for `name` in both counts, before it is made. An error when none is allowed, or when
/// it can't be kept.
pub(crate) fn count(state: &State, name: &str, now: i64, what: For) -> Result<(), String> {
    let _turn = turn();
    let mut row = of(state, name)?;
    row.may(now, what)?;
    row.tidy(now);
    row.orders.push(now);
    let total = orders::one_more_for_companions(state, now)?;
    state
        .put_managed_batch(
            &[
                (KIND, name, &body(&row)?),
                (
                    orders::KIND,
                    wrendns_config::certificate::COMPANIONS,
                    &total,
                ),
            ],
            None,
            at(now),
            BY,
        )
        .map(|_| ())
        .map_err(|e| format!("the order can't be counted, so it is not made: {e}"))
}

// ---- what a member keeps of the rows

fn known(state: &State) -> Result<Vec<(String, ByName)>, String> {
    let Some(text) = state.meta_get(KNOWN).map_err(|e| e.to_string())? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_str(&text).unwrap_or_else(|e| {
        tracing::warn!("what this node knew of the companions' certificates can't be read: {e}");
        Vec::new()
    }))
}

/// REQ: API-918, CLU-010, CLU-015 - keeps the rows that this node sees, beside what it knew. A primary of
/// an older build publishes none of them, and what is to be revoked and which keys were revoked must
/// not be forgotten with it.
pub(crate) fn learn(state: &State, rows: &[(String, ByName)], now: i64) -> Result<(), String> {
    let before = known(state)?;
    let mut all = before.clone();
    for (name, row) in rows {
        match all.iter_mut().find(|(n, _)| n == name) {
            Some((_, k)) => {
                let old = std::mem::replace(k, row.clone());
                k.absorb(&old);
            }
            None => all.push((name.clone(), row.clone())),
        }
    }
    for (_, k) in &mut all {
        k.tidy(now);
    }
    all.retain(|(_, k)| !k.is_empty());
    if all == before {
        return Ok(());
    }
    let text = (!all.is_empty())
        .then(|| serde_json::to_string(&all))
        .transpose()
        .map_err(|e| e.to_string())?;
    state
        .meta_set(KNOWN, text.as_deref())
        .map_err(|e| e.to_string())
}

/// A promoted node brings back what it knew and the rows that it took over don't have.
pub(crate) fn recall(state: &State, now: i64) -> Result<(), String> {
    for (name, k) in known(state)? {
        // A row that doesn't read stops the orders for its name as it is.
        if let Err(e) = of(state, &name) {
            tracing::warn!("{e}");
            continue;
        }
        edit(state, &name, now, |row| row.absorb(&k))?;
    }
    Ok(())
}

/// REQ: API-918, API-007 (section 3) - a restored database: a key may have been revoked since the backup was
/// made, so none of them is ordered again without the rule for a new key. The account is another one.
pub(crate) fn mark_restored(state: &State, now: i64) -> Result<(), String> {
    for key in [KNOWN, ACCOUNT] {
        state.meta_set(key, None).map_err(|e| e.to_string())?;
    }
    for (name, _) in all(state) {
        edit(state, &name, now, |k| {
            k.issued.iter_mut().for_each(|c| c.unsure = true);
        })?;
    }
    Ok(())
}

/// What the primary remembers of the certificate for one name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Note {
    /// The entry `_companions` as it was: a change starts the waits again.
    pub(crate) settings: String,
    /// Failed orders in a row.
    pub(crate) failures: u32,
    pub(crate) next_try: i64,
    /// For an administrator only: it can have the authority's or the DNS provider's words.
    pub(crate) error: Option<String>,
    /// The trial write failed: `companion` when health says so here, `provider` when the DNS provider's own
    /// reason does.
    pub(crate) dns: Option<String>,
    /// Trial writes in a row that the DNS provider didn't answer.
    pub(crate) unanswered: u32,
    /// The certificate that [`Self::renew_at`] is about (its end), when it is to be renewed, and when the
    /// authority was last asked.
    pub(crate) of: i64,
    pub(crate) renew_at: i64,
    pub(crate) asked: i64,
    /// A trial value or a proof may still be at the DNS provider.
    pub(crate) left: bool,
    pub(crate) left_next: i64,
    /// When a revocation is tried again, and why the last one failed.
    pub(crate) revoke_next: i64,
    pub(crate) revoke_error: Option<String>,
    /// When an order whose answer was lost is asked about again.
    pub(crate) late_next: i64,
}

pub(crate) fn note(state: &State, name: &str) -> Note {
    (state.meta_get(&format!("{NOTE}{name}")).ok().flatten())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(crate) fn keep_note(state: &State, name: &str, n: &Note) {
    let text = (*n != Note::default())
        .then(|| serde_json::to_string(n).ok())
        .flatten();
    if let Err(e) = state.meta_set(&format!("{NOTE}{name}"), text.as_deref()) {
        tracing::warn!("what is remembered of the certificate for {name} can't be kept: {e}");
    }
}

/// The names that have a note.
pub(crate) fn noted(state: &State) -> Vec<String> {
    (state.meta_keys(NOTE).unwrap_or_default().iter())
        .filter_map(|k| k.strip_prefix(NOTE).map(str::to_owned))
        .collect()
}

/// Drops the notes of a node that isn't the primary: they would be old ones when it is again. So would the
/// account's address: the cluster may have another account by then.
pub(crate) fn forget_notes(state: &State) {
    if account(state).is_some() {
        forget_account(state);
    }
    for name in noted(state) {
        keep_note(state, &name, &Note::default());
    }
}

/// The account's address at Let's Encrypt, for a CAA record.
pub(crate) fn account(state: &State) -> Option<String> {
    state.meta_get(ACCOUNT).ok().flatten()
}

pub(crate) fn forget_account(state: &State) {
    if let Err(e) = state.meta_set(ACCOUNT, None) {
        tracing::warn!("an old account's address stays: {e}");
    }
}

pub(crate) fn note_account(state: &State, id: &str) {
    if account(state).as_deref() != Some(id)
        && let Err(e) = state.meta_set(ACCOUNT, Some(id))
    {
        tracing::warn!("the account's address can't be kept: {e}");
    }
}
