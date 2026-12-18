// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-005, OBS-903, OBS-022 (T58.3, ADR-1148 point 4) — the match kind of a quick rule and
//! of a log exclusion: a name and its subdomains (the default, and what both always meant), the
//! name only, or a regular expression matched against the whole lower-case name.
//!
//! A regular expression is `regex-syntax`'s (no backreferences, no look-around), read as bytes
//! with ASCII classes, `.` matching every byte, and upper case matching both. It is at most
//! [`MAX_PATTERN_CHARS`] characters and must become a deterministic automaton under
//! [`PATTERN_DFA_LIMIT`]: matching is then one table step per byte, whatever the pattern, so a
//! pattern that would need too many states (`.*a.{30}`) is refused where it is written, with the
//! reason, instead of being slow at query time. All patterns of one scope are one [`NameSet`],
//! built when a configuration loads, never per query.

use std::fmt;

use regex_automata::dfa::dense::{Config as DfaConfig, DFA as Dfa};
use regex_automata::dfa::{Automaton, StartKind};
use regex_automata::nfa::thompson;
use regex_automata::{Anchored, Input, MatchKind as SearchKind};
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

/// Most regular-expression quick rules in a configuration, and most regular-expression names in
/// the log exclusions.
pub const MAX_REGEX_RULES: usize = 200;

/// The bytes of automaton one pattern may need (the table of its deterministic automaton).
pub const PATTERN_DFA_LIMIT: usize = 1024 * 1024;

/// The bytes of automaton all the patterns of one set may need together.
pub const SET_DFA_LIMIT: usize = 8 * 1024 * 1024;

/// The bytes the pattern's program (before it is made deterministic) may take.
const NFA_LIMIT: usize = 256 * 1024;

/// How a pattern is read: bytes, not code points (a label may hold any byte), ASCII classes
/// (`\w` is `[0-9A-Za-z_]`), `.` matches every byte, and upper case in the pattern matches both.
fn syntax() -> regex_automata::util::syntax::Config {
    regex_automata::util::syntax::Config::new()
        .unicode(false)
        .utf8(false)
        .case_insensitive(true)
        .dot_matches_new_line(true)
}

/// The one-line reason a pattern was refused.
fn parse_reason(pattern: &str) -> Option<String> {
    let e = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .parse(pattern)
        .err()?;
    // The parser's message is a picture of the pattern; its last `error:` line is the reason.
    let text = e.to_string();
    let line = text
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("error:"))
        .unwrap_or_else(|| text.lines().next().unwrap_or("syntax error"));
    Some(line.trim().to_owned())
}

/// A deterministic automaton over `patterns` that reads a name from its first byte and reports
/// every pattern that matches the whole of it (the table is walked once, a step a byte: the time
/// to match cannot grow with the pattern, which is why a pattern that needs too many states is
/// refused instead).
fn automaton(patterns: &[&str], limit: usize, what: &str) -> Result<Dfa<Vec<u32>>, String> {
    Dfa::builder()
        .configure(
            DfaConfig::new()
                .match_kind(SearchKind::All)
                .start_kind(StartKind::Anchored)
                .dfa_size_limit(Some(limit))
                .determinize_size_limit(Some(limit)),
        )
        .syntax(syntax())
        .thompson(thompson::Config::new().utf8(false).nfa_size_limit(Some(NFA_LIMIT)))
        .build_many(patterns)
        .map_err(|e| {
            if let Some(why) = patterns.iter().find_map(|p| parse_reason(p)) {
                why
            } else if e.is_size_limit_exceeded()
                || std::error::Error::source(&e)
                    .and_then(|s| s.downcast_ref::<thompson::BuildError>())
                    .is_some_and(|n| n.size_limit().is_some())
            {
                format!(
                    "{what} too complex to match in bounded time: it needs more than {} KiB of states (a long repetition like `{{30}}` after `.*` does that)",
                    limit / 1024
                )
            } else {
                format!("{what} can't be used: {e}")
            }
        })
}

/// `Ok` when `pattern` may be saved as a regular expression, else the reason in words.
///
/// # Errors
/// An empty pattern, one over [`MAX_PATTERN_CHARS`], one that does not parse (backreferences and
/// look-around do not exist in the engine), or one whose automaton is over [`PATTERN_DFA_LIMIT`].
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
    automaton(&[pattern], PATTERN_DFA_LIMIT, "the regular expression is").map(|_| ())
}

/// Several patterns made one automaton; the index of a match is the position in the list given to
/// [`NameSet::build`]. A name is matched whole, in one step per byte.
#[derive(Clone)]
pub struct NameSet {
    dfa: Dfa<Vec<u32>>,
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
        let dfa = automaton(
            &patterns,
            SET_DFA_LIMIT,
            "the regular expressions together are",
        )?;
        Ok(Some(Self {
            dfa,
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

    /// The state after the whole of `text`, if some pattern matches all of it. At most one table
    /// step a byte, and it stops at the first byte no pattern can follow.
    fn finish(&self, text: &[u8]) -> Option<regex_automata::util::primitives::StateID> {
        let input = Input::new(text).anchored(Anchored::Yes);
        let mut sid = self.dfa.start_state_forward(&input).ok()?;
        for &b in text {
            sid = self.dfa.next_state(sid, b);
            if self.dfa.is_dead_state(sid) {
                return None;
            }
        }
        sid = self.dfa.next_eoi_state(sid);
        self.dfa.is_match_state(sid).then_some(sid)
    }

    /// Whether any pattern matches the whole of `text` (dotted, no final dot). Allocation-free.
    pub fn is_match(&self, text: &[u8]) -> bool {
        self.finish(text).is_some()
    }

    /// Calls `f` with the index of every pattern that matches the whole of `text`, in order.
    /// Allocation-free.
    pub fn for_each_match(&self, text: &[u8], mut f: impl FnMut(usize)) {
        if let Some(sid) = self.finish(text) {
            for i in 0..self.dfa.match_len(sid) {
                f(self.dfa.match_pattern(sid, i).as_usize());
            }
        }
    }

    /// The indexes of the patterns that match `text`, in order (allocates; for tests and the
    /// preview).
    pub fn matching(&self, text: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        self.for_each_match(text, |i| out.push(i));
        out.sort_unstable();
        out
    }

    /// [`is_match`](Self::is_match) for a name in wire format (labels with length bytes): it is
    /// written out dotted, lower case and without the final dot, in a stack buffer.
    pub fn is_match_wire(&self, wire: &[u8]) -> bool {
        let mut buf = [0u8; 255];
        dotted(wire, &mut buf).is_some_and(|t| self.is_match(t))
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
        // The pattern is not wrapped, so a stray `)` is what it is, and a comment is a comment.
        let e = check_pattern("a)(b").unwrap_err();
        assert!(!e.contains("too complex"), "{e}");
        assert!(check_pattern("(?x) a \\. test # the name").is_ok());
        assert!(
            NameSet::build(["(?x) a \\. test # the name"])
                .unwrap()
                .unwrap()
                .is_match(b"a.test")
        );
        assert!(check_pattern("").is_err());
    }

    /// Time to match is a table step a byte whatever the pattern, so a pattern that needs too many
    /// states to be a table is refused: these made the lazy engine take 0.1 to 5 ms a name.
    #[test]
    fn flt_005_regex_states_are_bounded() {
        for p in [
            r".*a.{29}",
            r".*[a-m].{249}",
            r"(?:i|).*a.{199}",
            r".*[a-m].{99}",
        ] {
            let e = check_pattern(p).unwrap_err();
            assert!(
                e.contains("too complex to match in bounded time"),
                "{p}: {e}"
            );
        }
        // A short repetition, and a long one with no `.*` before it, are fine.
        for p in [r".*a.{8}", r"^[a-z]{60}\.test$", r"^([a-z0-9-]+\.)*a.{12}$"] {
            assert!(check_pattern(p).is_ok(), "{p}");
        }
        // Many fine patterns together can be too much for one set.
        let many: Vec<String> = (0..200).map(|i| format!(r".*a{i}.{{7}}b{i}")).collect();
        let r = NameSet::build(many.iter().map(String::as_str));
        assert!(
            r.is_ok() || r.unwrap_err().contains("together"),
            "a set is built or refused whole"
        );
    }

    /// Names are bytes: `.` matches a raw newline and a byte that is not UTF-8; classes are ASCII;
    /// upper case in a pattern matches both cases.
    #[test]
    fn flt_005_regex_reads_names_as_bytes() {
        let s = set(&[
            r".*\.tracker\.com",
            r"^ABC\.test$",
            r"\w+\.test",
            r"(?-i)^Y\.test$",
        ]);
        assert!(s.is_match(b"\xff.tracker.com"));
        assert!(s.is_match(b"a\nb.tracker.com"));
        assert_eq!(s.matching(b"abc.test"), vec![1, 2]);
        assert_eq!(s.matching(b"x9_.test"), vec![2]);
        assert_eq!(s.matching(b"y.test"), vec![2], "(?-i) turns it off");
        assert_eq!(s.matching(b"Y.test"), vec![2, 3]);
        let wire = b"\x04\xffabc\x07tracker\x03com\x00";
        assert!(s.is_match_wire(wire));
        assert!(check_pattern(r"\bword\b").is_ok());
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
