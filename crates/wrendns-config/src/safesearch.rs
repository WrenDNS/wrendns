//! Safe search (REQ: FLT-011, `spec/05` §4; T7.11): which names have a safe-search target.
//!
//! The table is data (`presets/safesearch.toml`) compiled into the binary. A group with
//! `safe_search = true` gets queries for an engine's domains answered as a CNAME to the
//! engine's safe-search name (the pipeline resolves the target and adds its addresses).

use std::sync::OnceLock;

use serde::Deserialize;

use crate::schema::YoutubeRestrict;

const TABLE: &str = include_str!("../../../presets/safesearch.toml");

/// One search engine (or video site).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    pub id: String,
    pub name: String,
    /// The safe-search name answers point to.
    pub target: String,
    /// YouTube's moderate restriction (`youtube_restrict = "moderate"`).
    #[serde(default)]
    pub moderate: Option<String>,
    /// Names it applies to; `*` is a country domain.
    pub domains: Vec<String>,
}

#[derive(Deserialize)]
struct File {
    engine: Vec<Engine>,
}

/// Every engine. A broken table is a build-time mistake the tests catch: it yields none.
pub fn engines() -> &'static [Engine] {
    static ENGINES: OnceLock<Vec<Engine>> = OnceLock::new();
    ENGINES.get_or_init(|| {
        toml::from_str::<File>(TABLE)
            .map(|f| f.engine)
            .unwrap_or_default()
    })
}

/// A country domain: one or two labels of up to three letters (`de`, `co.uk`, `com.au`).
fn country_domain(s: &str) -> bool {
    // No allocation: a query runs this (REQ: FLT-011).
    s.split('.').count() <= 2
        && s.split('.')
            .all(|l| !l.is_empty() && l.len() <= 3 && l.bytes().all(|b| b.is_ascii_lowercase()))
}

/// Whether an engine's domain `pattern` covers `name` (lowercase, no trailing dot).
#[inline]
pub fn matches(pattern: &str, name: &str) -> bool {
    // By bytes, the length first: most names that a query brings match no engine at all.
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    match p.split_last() {
        Some((b'*', prefix)) => {
            n.len() > prefix.len()
                && n.starts_with(prefix)
                && name.get(prefix.len()..).is_some_and(country_domain)
        }
        _ => p.len() == n.len() && p == n,
    }
}

/// The safe-search target for `name` (lowercase, no trailing dot), or `None`. YouTube follows
/// `youtube` (`off` leaves it alone).
pub fn target(name: &str, youtube: YoutubeRestrict) -> Option<&'static str> {
    target_in::<&str>(name, youtube, &[])
}

/// REQ: FLT-902 (T24.29) — like [`target`], for a group that covers only some engines: an
/// empty `engines` means every engine (`safe_search = true` alone), otherwise only the engines
/// named. The caller adds `youtube` when the group's `youtube_restrict` is set to something other
/// than its default, so YouTube's level applies whatever the list says.
pub fn target_in<S: AsRef<str>>(
    name: &str,
    youtube: YoutubeRestrict,
    engines: &[S],
) -> Option<&'static str> {
    let (i, level) = pick(self::engines(), name, youtube, engines)?;
    let e = self::engines().get(i)?;
    match level {
        Level::Moderate => e.moderate.as_deref(),
        Level::Strict => Some(e.target.as_str()),
    }
}

/// Which of an engine's two names answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `target`.
    Strict,
    /// `moderate` (YouTube's, for an engine that has one).
    Moderate,
}

/// REQ: FLT-011, FLT-902 — the one matching function, for the built-in table and for one that a
/// caller gives: the engine of `table` (by index) that answers `name` (lowercase, no trailing dot)
/// for a group that covers `engines` (empty: all of them), and which of its names. An engine
/// that the group does not cover is passed over. YouTube follows `youtube`. Allocation-free.
pub fn pick<S: AsRef<str>>(
    table: &[Engine],
    name: &str,
    youtube: YoutubeRestrict,
    engines: &[S],
) -> Option<(usize, Level)> {
    let (i, e) = table.iter().enumerate().find(|(_, e)| {
        (engines.is_empty() || engines.iter().any(|x| x.as_ref() == e.id))
            && e.domains.iter().any(|p| matches(p, name))
    })?;
    match youtube {
        _ if e.id != "youtube" => Some((i, Level::Strict)),
        YoutubeRestrict::Off => None,
        YoutubeRestrict::Moderate if e.moderate.is_some() => Some((i, Level::Moderate)),
        YoutubeRestrict::Moderate | YoutubeRestrict::Strict => Some((i, Level::Strict)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: FLT-011 — the table parses; engines' names map to their targets; look-alikes
    /// don't.
    #[test]
    fn flt_011_safe_search_targets() {
        assert!(engines().len() >= 6);
        let s = YoutubeRestrict::Strict;
        assert_eq!(
            target("www.google.com", s),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(
            target("www.google.co.uk", s),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(target("google.de", s), Some("forcesafesearch.google.com"));
        assert_eq!(
            target("google.evil.example", s),
            None,
            "not a country domain"
        );
        assert_eq!(target("mail.google.com", s), None, "only search");
        assert_eq!(target("www.youtube.com", s), Some("restrict.youtube.com"));
        assert_eq!(
            target("www.youtube.com", YoutubeRestrict::Moderate),
            Some("restrictmoderate.youtube.com")
        );
        assert_eq!(target("www.youtube.com", YoutubeRestrict::Off), None);
        assert_eq!(target("www.bing.com", s), Some("strict.bing.com"));
        assert_eq!(target("duckduckgo.com", s), Some("safe.duckduckgo.com"));
        assert_eq!(target("example.com", s), None);
    }

    /// REQ: FLT-902 — a group's engine list is the set of engines; empty means all.
    #[test]
    fn flt_902_safe_search_engines_subset() {
        let s = YoutubeRestrict::Strict;
        let google = ["google".to_owned()];
        assert_eq!(
            target_in("www.google.com", s, &google),
            Some("forcesafesearch.google.com")
        );
        assert_eq!(target_in("www.bing.com", s, &google), None);
        assert_eq!(target_in("www.youtube.com", s, &google), None);
        assert_eq!(
            target_in("www.bing.com", s, &[] as &[String]),
            Some("strict.bing.com")
        );
    }
}
