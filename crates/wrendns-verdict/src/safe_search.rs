// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-011, FLT-902, CLD-922 (spec/14 §6.4 "Safe search") — the table that safe search answers from,
//! given by the caller: the node passes its built-in one, and a resolver that serves a cloud view
//! passes the view's.
//!
//! **A table that could leave a name unprotected is refused when it is built**, not worked around
//! per query. An engine's name that could not be answered would otherwise go on to the real one, and
//! nobody would see it. So [`SafeSearch::new`] refuses a target that is no host name, one that the
//! table itself covers (`www.google.com` for `www.google.com` is the real name), and a domain that
//! can match nothing. The caller then refuses the policy, and says so.

use std::sync::OnceLock;

use wrendns_config::YoutubeRestrict;
use wrendns_config::safesearch::{self, Engine, Level, matches};
use wrendns_proto::NameBuf;

/// Why a table was refused. The strings are the engine's ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeSearchError {
    /// The target, or YouTube's moderate one, is not a host name.
    Target(String),
    /// The target is a name that the table itself answers for.
    Covered(String),
    /// A domain is neither a host name nor one that ends in `.*`, or there is none.
    Domain(String),
}

impl std::fmt::Display for SafeSearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (id, why) = match self {
            Self::Target(id) => (id, "a target is not a host name"),
            Self::Covered(id) => (id, "a target is one of the names that the table replaces"),
            Self::Domain(id) => (id, "a domain can match no name"),
        };
        write!(f, "safe search engine `{id}`: {why}")
    }
}

impl std::error::Error for SafeSearchError {}

/// A checked table: every engine in it has targets that can be answered.
#[derive(Debug, Clone, Default)]
pub struct SafeSearch {
    engines: Vec<Engine>,
    /// Each engine's target and moderate target, ready to answer with.
    targets: Vec<(NameBuf, Option<NameBuf>)>,
}

/// A host name in the form that a query is matched in: lowercase letters, digits, `-` and `_`.
fn host(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}

impl SafeSearch {
    /// Checks `engines` and prepares their targets.
    ///
    /// # Errors
    /// The first engine that could leave a name it covers without an answer.
    pub fn new(engines: Vec<Engine>) -> Result<Self, SafeSearchError> {
        let mut targets = Vec::with_capacity(engines.len());
        for e in &engines {
            let domain = |d: &String| {
                let d = d.strip_suffix(".*").unwrap_or(d);
                // `_` is in no name that is matched (`safe_search_target`).
                host(d) && !d.contains('_') && NameBuf::from_presentation(d).is_ok()
            };
            if e.domains.is_empty() || !e.domains.iter().all(domain) {
                return Err(SafeSearchError::Domain(e.id.clone()));
            }
            let target = |t: &str| {
                if engines
                    .iter()
                    .flat_map(|e| &e.domains)
                    .any(|d| matches(d, t))
                {
                    return Err(SafeSearchError::Covered(e.id.clone()));
                }
                host(t)
                    .then(|| NameBuf::from_presentation(t).ok())
                    .flatten()
                    .ok_or_else(|| SafeSearchError::Target(e.id.clone()))
            };
            targets.push((
                target(&e.target)?,
                e.moderate.as_deref().map(target).transpose()?,
            ));
        }
        Ok(Self { engines, targets })
    }

    /// The table compiled into the binary (`presets/safesearch.toml`). A broken one is a mistake
    /// that the tests catch.
    pub fn builtin() -> &'static Self {
        static TABLE: OnceLock<SafeSearch> = OnceLock::new();
        TABLE.get_or_init(|| Self::new(safesearch::engines().to_vec()).unwrap_or_default())
    }

    /// The safe name for `name` (lowercase, no trailing dot), for a group that covers `engines`
    /// (empty: all) with YouTube at `youtube`. Allocation-free.
    pub(crate) fn target<S: AsRef<str>>(
        &self,
        name: &str,
        youtube: YoutubeRestrict,
        engines: &[S],
    ) -> Option<&NameBuf> {
        let (i, level) = safesearch::pick(&self.engines, name, youtube, engines)?;
        let (strict, moderate) = self.targets.get(i)?;
        match level {
            Level::Strict => Some(strict),
            Level::Moderate => moderate.as_ref(),
        }
    }
}
