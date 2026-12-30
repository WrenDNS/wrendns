// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-901 (T42.2; ADR-1123 points 1, 5 and 7, ADR-1220) - this node's copy of the device-link
//! rows, in `state.db` and in memory, and the check of a link token against it.
//!
//! The text is kept as the primary wrote it, and its digest is part of the version: an older member
//! that does not know a new field still holds, hands on and compares the same document.
//!
//! **A document that does not read is never replaced by this node's own writes.** It names no
//! version, so the members stop being current, and every link token gets 503: a damaged row must
//! not end anyone's link, and must not let anyone in either.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use wrendns_store::state::State;

use super::ops::{TokenOf, Use};
use super::rows::{LastUse, Link, MAX_BYTES, Rows, Stamp};
use crate::auth::crypto;
use crate::auth::routes::now;
use crate::problem::{Code, Problem};

/// Where the rows are in `state.db` (and so in a backup).
const KEY: &str = "device_links.rows";
/// The tokens this node got in clear, by their public parts, until their links are over.
const EXPOSED_KEY: &str = "device_links.exposed";

/// Whether this node may say that a token is unknown (`wrendns_cluster::links`, seen from here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Currency {
    Current,
    Stale,
    CutOff,
}

/// Which rows a node has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub stamp: Stamp,
    /// The first 16 octets of the text's BLAKE3.
    pub digest: [u8; 16],
}

/// The rows as they are in force.
#[derive(Debug)]
pub struct Held {
    pub rows: Rows,
    pub version: Version,
    text: String,
    /// Link ID by token ID.
    tokens: HashMap<String, String>,
}

impl Held {
    fn read(text: String) -> Result<Self, String> {
        let rows: Rows = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(Self::of(rows, text))
    }

    fn of(rows: Rows, text: String) -> Self {
        let mut digest = [0; 16];
        digest.copy_from_slice(&blake3::hash(text.as_bytes()).as_bytes()[..16]);
        Self {
            version: Version {
                stamp: rows.stamp,
                digest,
            },
            tokens: rows
                .links
                .iter()
                .filter(|(_, l)| l.live())
                .filter_map(|(id, l)| Some((l.token.as_ref()?.id.clone(), id.clone())))
                .collect(),
            rows,
            text,
        }
    }

    fn empty() -> Self {
        let rows = Rows::default();
        let text = serde_json::to_string(&rows).unwrap_or_default();
        Self::of(rows, text)
    }

    /// The document, as the primary wrote it.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Who a link token is: its device and its link, from this node's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    pub id: String,
    pub token_id: String,
    pub link: Link,
}

type CurrencyFn = dyn Fn() -> Currency + Send + Sync;

/// This node's device-link rows.
pub struct LinkStore {
    /// `None`: the stored document does not read.
    held: arc_swap::ArcSwapOption<Held>,
    /// One write at a time: read, change, store, publish. It holds the line this process writes under:
    /// none after a start, so that the first write begins a new one.
    write: Mutex<Option<u64>>,
    /// How a cluster member knows whether it is current. Unset on a standalone node, which always is.
    currency: OnceLock<Box<CurrencyFn>>,
    /// REQ: API-907 (ADR-1123 point 6) - tokens that crossed the network in clear, by token ID: refused
    /// here at once, until the rows say that their links ended.
    exposed: Mutex<BTreeMap<String, TokenOf>>,
    wake: tokio::sync::Notify,
    /// REQ: API-909 (ADR-1123 points 13 and 15) - the last call of each token this node answered, until
    /// the primary has it.
    uses: Mutex<BTreeMap<String, Use>>,
    /// REQ: API-908 (ADR-1123 point 8) - the last reads of each token, on this node.
    reads: Mutex<BTreeMap<String, std::collections::VecDeque<u64>>>,
}

/// Reads a link token may make in [`READ_WINDOW`] seconds.
const READS: usize = 12;
const READ_WINDOW: u64 = 60;

impl std::fmt::Debug for LinkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkStore")
            .field("version", &self.held.load().as_ref().map(|h| h.version))
            .finish_non_exhaustive()
    }
}

fn unreadable() -> Problem {
    Problem::unavailable("the device links on this node can't be read")
        .hint("The server log says why. Restore a backup, or remove this node from the cluster and join it again.")
}

impl LinkStore {
    /// The rows in `state`.
    #[must_use]
    pub fn load(state: &State) -> Self {
        let held = match state.meta_get(KEY) {
            Ok(None) => Some(Held::empty()),
            Ok(Some(text)) => Held::read(text)
                .inspect_err(|e| {
                    tracing::error!(
                        "the stored device links don't read, so no link works on this node: {e}"
                    );
                })
                .ok(),
            Err(e) => {
                tracing::error!(
                    "the device links can't be read, so no link works on this node: {e}"
                );
                None
            }
        };
        Self {
            held: arc_swap::ArcSwapOption::from(held.map(Arc::new)),
            write: Mutex::new(None),
            currency: OnceLock::new(),
            exposed: Mutex::new(
                state
                    .meta_get(EXPOSED_KEY)
                    .ok()
                    .flatten()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or_default(),
            ),
            wake: tokio::sync::Notify::new(),
            uses: Mutex::default(),
            reads: Mutex::default(),
        }
    }

    /// The cluster's word on whether these rows are the latest. Set once, before the API answers.
    pub fn set_currency(&self, f: impl Fn() -> Currency + Send + Sync + 'static) {
        let _ = self.currency.set(Box::new(f));
    }

    /// The rows in force, unless the stored ones do not read.
    pub fn held(&self) -> Result<Arc<Held>, Problem> {
        self.held.load_full().ok_or_else(unreadable)
    }

    /// Changes the rows with `f` and stores them, on the node that takes the writes, in `epoch`.
    /// Nothing is written when `f` refuses or changes nothing. Blocking.
    pub fn change<T>(
        &self,
        state: &State,
        epoch: u64,
        f: impl FnOnce(&mut Rows) -> Result<T, Problem>,
    ) -> Result<T, Problem> {
        let mut line = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let old = self.held()?;
        let was = old.rows.stamp;
        if epoch < was.0 {
            return Err(
                Problem::unavailable("a newer primary has written the device links")
                    .reason("primary_unreachable"),
            );
        }
        let mut rows = old.rows.clone();
        let out = f(&mut rows)?;
        // The first write of an epoch goes out even when it changes no row.
        if rows == old.rows && epoch == was.0 {
            return Ok(out);
        }
        // After a start, and after another primary wrote, this node's writes are a line of their own.
        let current = rows.lines.last().map(|l| l.id);
        let id = match *line {
            Some(id) if current == Some(id) => id,
            _ => {
                let id = rand::random();
                rows.begin_line(id, was);
                id
            }
        };
        rows.stamp = Stamp(epoch.max(rows.stamp.0), rows.stamp.1.saturating_add(1));
        rows.trim();
        let stamp = rows.stamp;
        for (link, l) in &mut rows.links {
            if old.rows.links.get(link) != Some(l) {
                (l.changed, l.line) = (stamp, id);
            }
        }
        let text = serde_json::to_string(&rows).map_err(|e| Problem::internal(e.to_string()))?;
        if text.len() > MAX_BYTES {
            return Err(Problem::new(
                Code::Conflict,
                "there are too many device links for the cluster to carry",
            )
            .hint("Remove links that are no longer used."));
        }
        state
            .meta_set(KEY, Some(&text))
            .map_err(|e| Problem::internal(e.to_string()))?;
        forget_reports(state, &old.rows, &rows);
        self.held.store(Some(Arc::new(Held::of(rows, text))));
        *line = Some(id);
        Ok(out)
    }

    /// Takes the primary's document `text` on a member, and returns the rows it replaced. `None`:
    /// this member already has it, or a later one. A document this node can't read is refused.
    /// `keep` stores what must not be lost before the old rows go. Blocking.
    pub fn take(
        &self,
        state: &State,
        text: String,
        keep: impl FnOnce(&Rows, &Rows) -> Result<(), String>,
    ) -> Result<bool, String> {
        if text.len() > MAX_BYTES {
            return Err("the device links are too large".into());
        }
        let _one = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let new = Held::read(text).map_err(|e| format!("the device links don't read: {e}"))?;
        // A damaged copy holds nothing to compare or to keep: the primary's replaces it.
        if let Some(old) = self.held.load_full() {
            if new.version == old.version || new.version.stamp < old.version.stamp {
                return Ok(false);
            }
            keep(&old.rows, &new.rows)?;
        }
        state
            .meta_set(KEY, Some(&new.text))
            .map_err(|e| e.to_string())?;
        if let Some(old) = self.held.load_full() {
            forget_reports(state, &old.rows, &new.rows);
        }
        self.held.store(Some(Arc::new(new)));
        Ok(true)
    }

    /// REQ: CLU-901 (AC 2), API-907 (ADR-1123 points 5 and 7) - the link of the token `presented`.
    /// A node that may have missed a write never says that a token is unknown, and one cut off for
    /// 15 minutes takes none.
    pub fn authenticate(&self, presented: &str) -> Result<Linked, Problem> {
        let currency = self.currency.get().map_or(Currency::Current, |f| f());
        let held = self.held()?;
        if currency == Currency::CutOff {
            return Err(stale());
        }
        match find(&held, presented).filter(|l| !self.is_exposed(&l.token_id)) {
            Some(l) => Ok(l),
            None if currency == Currency::Current => Err(unknown()),
            None => Err(stale()),
        }
    }
}

impl LinkStore {
    fn is_exposed(&self, token_id: &str) -> bool {
        self.exposed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(token_id)
    }

    /// REQ: API-908 (AC 8) - counts a read at `now` made with `presented`, whatever its answer will be; the
    /// error is how long to wait. Every call of a known token counts, a refused one too; an unknown
    /// token gets its 401 and no count.
    pub fn count_read(&self, presented: &str, now: u64) -> Result<(), u64> {
        let Some(l) = self.held.load().as_ref().and_then(|h| find(h, presented)) else {
            return Ok(());
        };
        let mut reads = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
        if !reads.contains_key(&l.token_id) {
            // As many tokens as there are links read at once.
            reads.retain(|_, at| at.back().is_some_and(|t| now < t + READ_WINDOW));
        }
        let at = reads.entry(l.token_id).or_default();
        let full = at.len() >= READS && at.front().is_some_and(|t| now < t + READ_WINDOW);
        if at.len() >= READS {
            at.pop_front();
        }
        at.push_back(now);
        if full {
            let free = at.front().map_or(now, |t| t + READ_WINDOW);
            return Err(free.saturating_sub(now).max(1));
        }
        Ok(())
    }

    /// Whether `presented` is the token of a live link, current or not.
    #[must_use]
    pub fn knows(&self, presented: &str) -> bool {
        self.held
            .load()
            .as_ref()
            .is_some_and(|h| find(h, presented).is_some())
    }

    /// REQ: API-907 (ADR-1123 point 6) - `presented` crossed the network in clear. If it is a link's
    /// token, this node takes it no more, also after a restart, and the link is ended as soon as a
    /// primary can. Blocking.
    pub fn expose(&self, state: &State, presented: &str) {
        let Some(l) = self.held.load().as_ref().and_then(|h| find(h, presented)) else {
            return;
        };
        {
            let mut e = self.exposed.lock().unwrap_or_else(PoisonError::into_inner);
            e.insert(l.token_id.clone(), TokenOf::from(&l));
            keep_exposed(state, &e);
        }
        self.wake.notify_one();
    }

    /// The exposed tokens whose links have not ended yet by the rows held here; the others are done
    /// with and forgotten. Blocking when one is.
    pub fn still_exposed(&self, state: &State) -> Vec<TokenOf> {
        let held = self.held.load();
        let mut e = self.exposed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = held.as_ref() {
            let before = e.len();
            e.retain(|id, _| h.tokens.contains_key(id));
            if e.len() != before {
                keep_exposed(state, &e);
            }
        }
        e.values().cloned().collect()
    }

    /// Notes a call made with the token of `l`. One from another install goes to the primary at once.
    pub fn note_use(&self, l: &Linked, last: LastUse, other_install: bool) {
        let first = {
            let mut uses = self.uses.lock().unwrap_or_else(PoisonError::into_inner);
            let u = uses.entry(l.token_id.clone()).or_insert_with(|| Use {
                token: TokenOf::from(l),
                last: last.clone(),
                other_install: false,
            });
            u.last = last;
            let news = other_install && !u.other_install && !l.link.install_conflict;
            u.other_install |= other_install;
            news
        };
        if first {
            self.wake.notify_one();
        }
    }

    /// The calls noted since the last time.
    pub fn take_uses(&self) -> Vec<Use> {
        let mut uses = self.uses.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *uses).into_values().collect()
    }

    /// Whether a call from another install waits to be passed on.
    pub fn install_waits(&self) -> bool {
        let uses = self.uses.lock().unwrap_or_else(PoisonError::into_inner);
        uses.values().any(|u| u.other_install)
    }

    /// Gives back calls that no primary took; a later one of the same token wins.
    pub fn return_uses(&self, uses: Vec<Use>) {
        let mut now = self.uses.lock().unwrap_or_else(PoisonError::into_inner);
        for u in uses {
            let e = now.entry(u.token.token.clone());
            let e = e.or_insert_with(|| u.clone());
            e.other_install |= u.other_install;
        }
    }

    /// Resolves when a link has to be ended soon ([`Self::expose`]).
    pub async fn woken(&self) {
        self.wake.notified().await;
    }
}

/// REQ: DSC-922 (T42.7) - when a link that had reported ends, its report goes with it.
fn forget_reports(state: &State, old: &Rows, new: &Rows) {
    let ended = |(id, l): (&String, &Link)| {
        l.report.is_some() && new.links.get(id).is_none_or(|n| n.report.is_none())
    };
    if old.links.iter().any(ended) {
        super::report::sweep(state, new);
    }
}

fn keep_exposed(state: &State, exposed: &BTreeMap<String, TokenOf>) {
    let text = (!exposed.is_empty()).then(|| serde_json::to_string(exposed).unwrap_or_default());
    if let Err(e) = state.meta_set(EXPOSED_KEY, text.as_deref()) {
        tracing::error!(
            "a link token that crossed the network in clear can't be noted, so a restart may forget it: {e}"
        );
    }
}

/// The live link whose token is `presented`.
fn find(held: &Held, presented: &str) -> Option<Linked> {
    let rest = presented.trim().strip_prefix("tt_")?;
    let (token_id, secret) = rest.split_at_checked(16)?;
    let secret = secret.strip_prefix('_')?;
    let id = held.tokens.get(token_id)?;
    let link = held
        .rows
        .links
        .get(id)
        .filter(|l| l.live() && l.over(now()).is_none())?;
    let hash = crypto::hex(&crypto::secret_hash(secret));
    let good = crypto::ct_eq(hash.as_bytes(), link.token.as_ref()?.hash.as_bytes());
    good.then(|| Linked {
        id: id.clone(),
        token_id: token_id.to_owned(),
        link: link.clone(),
    })
}

/// REQ: API-907 (ADR-1123 point 7) - the one 401 of the device-link paths: the same words for a token
/// that was revoked, lapsed or never existed.
#[must_use]
pub fn unknown() -> Problem {
    Problem::new(
        Code::Unauthorized,
        "this link token or code is not accepted",
    )
}

/// REQ: CLU-901 (ADR-1123 point 5) - this member may have missed a write: ask another one.
#[must_use]
pub fn stale() -> Problem {
    Problem::unavailable("this node has not heard from the cluster's primary")
        .reason("identities_stale")
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
