// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-005, OBS-903, OBS-022 (T58.3, ADR-1148 point 4) — the match kind of a quick rule and
//! of a log exclusion: a name and its subdomains (the default, and what both always meant), the
//! name only, or a regular expression matched against the whole lower-case name.
//!
//! A regular expression is the `regex` crate's: linear time, no backreferences and no look-around.
//! It is at most [`MAX_PATTERN_CHARS`] characters and compiles under [`PATTERN_SIZE_LIMIT`]; a
//! pattern that does not is refused where it is written, with the reason. All patterns of one
//! scope compile once, into one [`NameSet`], when a configuration loads, never per query.

use std::fmt;

use regex::bytes::{RegexBuilder, RegexSet, RegexSetBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What a name in a quick rule or a log exclusion matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Only this name.
    Exact,
    /// This name and everything under it. What a rule meant before the kind existed.
    #[default]
    Subdomains,
    /// A regular expression, matched against the whole lower-case name (no final dot).
    Regex,
}

impl MatchKind {
    /// The default (left out of stored entries, so an older member can still read them).
    pub fn is_default(&self) -> bool {
        *self == Self::Subdomains
    }

    /// The name used in the API and in files.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Subdomains => "subdomains",
            Self::Regex => "regex",
        }
    }

    /// Reads the API's word; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "exact" => Some(Self::Exact),
            "subdomains" => Some(Self::Subdomains),
            "regex" => Some(Self::Regex),
            _ => None,
        }
    }
}

impl fmt::Display for MatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Most characters in one pattern.
pub const MAX_PATTERN_CHARS: usize = 256;

/// The compiled size one pattern may reach (the `regex` crate's `size_limit`, in bytes).
pub const PATTERN_SIZE_LIMIT: usize = 256 * 1024;

/// The compiled size all the patterns of one set may reach together.
pub const SET_SIZE_LIMIT: usize = 16 * 1024 * 1024;

/// The pattern as it is matched: the whole name, from its first byte to its last.
fn anchored(pattern: &str) -> String {
    format!(r"\A(?:{pattern})\z")
}

/// The one-line reason a pattern did not compile.
fn reason(e: &regex::Error) -> String {
    match e {
        regex::Error::Syntax(text) => {
            // The crate's message is a multi-line picture of the pattern; its last `error:` line
            // is the reason.
            let line = text
                .lines()
                .rev()
                .find_map(|l| l.trim().strip_prefix("error:"))
                .unwrap_or_else(|| text.lines().next().unwrap_or("syntax error"));
            line.trim().to_owned()
        }
        regex::Error::CompiledTooBig(limit) => {
            format!("too complex: it compiles to more than {} KiB", limit / 1024)
        }
        _ => "it can't be used".to_owned(),
    }
}

/// `Ok` when `pattern` may be saved as a regular expression, else the reason in words.
///
/// # Errors
/// An empty pattern, one over [`MAX_PATTERN_CHARS`], one that does not compile (backreferences and
/// look-around do not exist in the engine), or one over [`PATTERN_SIZE_LIMIT`] compiled.
pub fn check_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("the regular expression is empty".to_owned());
    }
    let chars = pattern.chars().count();
    if chars > MAX_PATTERN_CHARS {
        return Err(format!(
            "the regular expression is {chars} characters; the limit is {MAX_PATTERN_CHARS}"
        ));
    }
    // The pattern alone first: a stray `)` would otherwise close the wrapper's group below.
    RegexBuilder::new(pattern)
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|e| reason(&e))?;
    RegexBuilder::new(&anchored(pattern))
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|e| reason(&e))?;
    Ok(())
}

/// Several patterns compiled together; the index of a match is the position in the list given
/// to [`NameSet::build`].
#[derive(Clone)]
pub struct NameSet {
    set: RegexSet,
    patterns: Vec<Box<str>>,
}

impl fmt::Debug for NameSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameSet")
            .field("patterns", &self.patterns)
            .finish_non_exhaustive()
    }
}

impl NameSet {
    /// Compiles `patterns` as one set; `None` for no patterns.
    ///
    /// # Errors
    /// The pattern or the set that is refused, in words.
    pub fn build<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Result<Option<Self>, String> {
        let patterns: Vec<&str> = patterns.into_iter().collect();
        if patterns.is_empty() {
            return Ok(None);
        }
        for p in &patterns {
            check_pattern(p).map_err(|e| format!("`{p}`: {e}"))?;
        }
        let wrapped: Vec<String> = patterns.iter().map(|p| anchored(p)).collect();
        let set = RegexSetBuilder::new(&wrapped)
            .size_limit(SET_SIZE_LIMIT)
            .build()
            .map_err(|e| format!("the regular expressions together: {}", reason(&e)))?;
        Ok(Some(Self {
            set,
            patterns: patterns.into_iter().map(Into::into).collect(),
        }))
    }

    /// The pattern at `i`, as written.
    pub fn pattern(&self, i: usize) -> Option<&str> {
        self.patterns.get(i).map(AsRef::as_ref)
    }

    /// How many patterns.
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Whether there are none (never true for a set [`build`](Self::build) returned).
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Whether any pattern matches the dotted lower-case name `text`. Allocation-free.
    pub fn is_match(&self, text: &[u8]) -> bool {
        self.set.is_match(text)
    }

    /// The indexes of the patterns that match `text`, in order. Allocates; ask
    /// [`is_match`](Self::is_match) first on a hot path.
    pub fn matching(&self, text: &[u8]) -> Vec<usize> {
        self.set.matches(text).into_iter().collect()
    }

    /// [`is_match`](Self::is_match) for a name in wire format (labels with length bytes): it is
    /// written out dotted, lower case and without the final dot, in a stack buffer.
    pub fn is_match_wire(&self, wire: &[u8]) -> bool {
        let mut buf = [0u8; 255];
        dotted(wire, &mut buf).is_some_and(|t| self.set.is_match(t))
    }
}

/// `\x03www\x07example\x03com\x00` → `www.example.com` (lower case, no final dot) in `buf`; `None`
/// for a name that is not well formed. The root is the empty string.
pub fn dotted<'b>(wire: &[u8], buf: &'b mut [u8; 255]) -> Option<&'b [u8]> {
    let mut at = 0usize;
    let mut out = 0usize;
    loop {
        let len = usize::from(*wire.get(at)?);
        if len == 0 {
            return Some(&buf[..out.saturating_sub(1)]);
        }
        let label = wire.get(at + 1..at + 1 + len)?;
        let dest = buf.get_mut(out..out + len + 1)?;
        for (d, s) in dest.iter_mut().zip(label) {
            *d = s.to_ascii_lowercase();
        }
        dest[len] = b'.';
        out += len + 1;
        at += len + 1;
    }
}

/// The dotted lower-case form of a presentation name, as a regular expression is matched.
pub fn lower_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: &str = r"^([a-z0-9-]+\.)*events\.data\.microsoft\.com$";

    fn set(p: &[&str]) -> NameSet {
        NameSet::build(p.iter().copied()).unwrap().unwrap()
    }

    #[test]
    fn flt_005_regex_matches_the_whole_name() {
        let s = set(&[MS]);
        assert!(s.is_match(b"mobile.events.data.microsoft.com"));
        assert!(s.is_match(b"events.data.microsoft.com"));
        assert!(!s.is_match(b"events.data.microsoft.com.example"));
        assert!(!s.is_match(b"xevents.data.microsoft.com.evil"));
        // Alternation cannot match a prefix: the whole name or nothing.
        let s = set(&["a|ab"]);
        assert!(s.is_match(b"ab"));
        assert!(!s.is_match(b"abc"));
    }

    #[test]
    fn flt_005_regex_wire_form_is_dotted_lower_case() {
        let s = set(&[MS]);
        let wire = b"\x06Mobile\x06events\x04data\x09microsoft\x03COM\x00";
        assert!(s.is_match_wire(wire));
        let mut buf = [0u8; 255];
        assert_eq!(dotted(b"\x00", &mut buf), Some(&b""[..]));
        assert_eq!(dotted(b"\x03abc\x05", &mut buf), None);
    }

    #[test]
    fn flt_005_regex_refusals_say_why() {
        assert!(check_pattern(MS).is_ok());
        let long = "a".repeat(MAX_PATTERN_CHARS + 1);
        let e = check_pattern(&long).unwrap_err();
        assert!(e.contains("257 characters") && e.contains("256"), "{e}");
        let e = check_pattern("a(b").unwrap_err();
        assert!(e.contains("unclosed group"), "{e}");
        // No backreferences and no look-around.
        assert!(check_pattern(r"(a)\1").is_err());
        assert!(check_pattern(r"(?=a)b").is_err());
        let e = check_pattern(r"(\w{100}){100}").unwrap_err();
        assert!(e.contains("too complex"), "{e}");
        // The Perl classes and case folding are in; the Unicode property tables are not.
        let s = set(&[r"\w+\.test", r"(?i)ABC\.test"]);
        assert!(s.is_match(b"abc.test") && s.is_match(b"x9.test"));
        let e = check_pattern(r"\p{Greek}+").unwrap_err();
        assert!(!e.is_empty(), "{e}");
        // The wrapper cannot be closed early by the pattern.
        assert!(check_pattern("a)(b").is_err());
        assert!(check_pattern("").is_err());
    }

    #[test]
    fn flt_005_regex_set_reports_every_match_in_order() {
        let s = set(&[r"^a\.test$", r"^b\.test$", r".*\.test"]);
        assert_eq!(s.matching(b"a.test"), vec![0, 2]);
        assert_eq!(s.matching(b"b.test"), vec![1, 2]);
        assert!(!s.is_match(b"a.example"));
        assert!(NameSet::build([]).unwrap().is_none());
    }
}
