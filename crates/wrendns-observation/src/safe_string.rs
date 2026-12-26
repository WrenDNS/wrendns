// SPDX-License-Identifier: AGPL-3.0-or-later
//! Untrusted text: `SafeString` (moved from `wrendns-config`'s `types.rs`, which re-exports it)
//! and the DSC-015 cleaning of device-supplied strings.
//!
//! REQ: DSC-918, DSC-015 (T31.9a; ADR-1118 note (a) of 2026-11-30) — the companion links this
//! crate and not the configuration crate, so both live here.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A string that contains no control characters (newlines, tabs, NUL, DEL, ...).
///
/// REQ: 08 §6 — config values with newlines/control characters are rejected at the schema
/// layer, which closes the newline-injection class of bugs at the source.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SafeString(String);

impl SafeString {
    /// Validates and wraps `s`.
    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        if let Some(c) = s.chars().find(|c| c.is_control()) {
            return Err(format!(
                "control character U+{:04X} is not allowed",
                u32::from(c)
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SafeString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SafeString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SafeString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for SafeString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&'static str> for SafeString {
    /// For compile-time constants only; panics in debug builds on control characters.
    fn from(s: &'static str) -> Self {
        debug_assert!(!s.chars().any(char::is_control));
        Self(s.to_owned())
    }
}

impl Serialize for SafeString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SafeString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        SafeString::new(s).map_err(de::Error::custom)
    }
}

impl JsonSchema for SafeString {
    fn schema_name() -> Cow<'static, str> {
        "SafeString".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[^\\u0000-\\u001F\\u007F-\\u009F]*$"
        })
    }
}

/// Names are cut to this many bytes in the inventory (DSC-015).
pub const SHORT_TEXT_MAX: usize = 64;
/// Other device strings are cut to this many bytes (DSC-015).
pub const TEXT_MAX: usize = 255;

/// Whether `c` is a character that is not shown, or changes how text around it is shown without
/// being shown itself: Unicode's default-ignorable code points (among them the soft hyphen
/// U+00AD, U+034F, the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, U+17B4, U+17B5, the
/// Mongolian selectors U+180B to U+180F, the zero-width and bidirectional characters U+200B to
/// U+200F and U+202A to U+202E, U+2060 to U+206F, the variation selectors U+FE00 to U+FE0F,
/// U+FEFF, U+FFF0 to U+FFF8, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A and the tag and selector
/// block U+E0000 to U+E0FFF), the other format characters (U+0600 to U+0605, U+061C, U+06DD,
/// U+070F, U+0890, U+0891, U+08E2, U+110BD, U+110CD, U+13430 to U+1345F, U+FFF9 to U+FFFB), and
/// the line and paragraph separators (U+2028, U+2029). REQ: DSC-015 (ADR-1118 notes (j)(6), (k)).
pub const fn is_hidden_format(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1345f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// REQ: API-907, DSC-015 (T42.3) - whether `c` changes the direction of the text around it (the
/// bidirectional controls; all of them are [`is_hidden_format`] too).
pub const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// REQ: DSC-015, DSC-918 — cleans a device-supplied string: control characters and the hidden
/// format characters of [`is_hidden_format`] removed, then cut to `max` bytes on a character
/// boundary, then trimmed. The node's inventory (`discovery::inventory::sanitize`) removes only
/// the control characters and keeps its own copy until the producer (T31.9b) uses this one
/// (the wider rule is ADR-1118 note (j), Proposed).
pub fn clean_text(raw: &str, max: usize) -> String {
    let mut out = String::new();
    for c in raw
        .chars()
        .filter(|&c| !c.is_control() && !is_hidden_format(c))
    {
        let Some(next) = out.len().checked_add(c.len_utf8()) else {
            break;
        };
        if next > max {
            break;
        }
        out.push(c);
    }
    out.trim().to_owned()
}

/// The most bytes a text of `chars` characters can take in UTF-8: a safety bound that a text
/// within a character limit never meets.
pub const fn char_limit_bytes(chars: usize) -> usize {
    chars.saturating_mul(4)
}

/// Whether `c` is removed by the DSC-015 cleaning ([`clean_text`]).
fn is_cleaned_out(c: char) -> bool {
    c.is_control() || is_hidden_format(c)
}

/// The NFC normaliser (`icu_normalizer`'s compiled data, already in the node through `idna`).
const NFC: icu_normalizer::ComposingNormalizerBorrowed<'static> =
    icu_normalizer::ComposingNormalizerBorrowed::new_nfc();

/// REQ: DSC-015, DSC-922, DSC-918 (T31.9a closure check; ADR-1118 note (l)) — [`clean_text`] for a
/// limit given in characters, as `docs/design/device-link.md` (section 0) counts them: Unicode
/// scalar values after NFC normalisation. Control and hidden format characters are removed, the
/// rest is put in NFC, cut to `max_chars` characters and trimmed. The result is in NFC, so it
/// reads back to itself. The work is bounded by the output: the input is read only as far as
/// `max_chars` normalised characters reach. The byte bound ([`char_limit_bytes`]) is a safety
/// net that a text within the character limit cannot meet.
pub fn clean_text_chars(raw: &str, max_chars: usize) -> String {
    let byte_max = char_limit_bytes(max_chars);
    let mut out = String::new();
    for c in NFC
        .normalize_iter(raw.chars().filter(|&c| !is_cleaned_out(c)))
        .take(max_chars)
    {
        if out.len().saturating_add(c.len_utf8()) > byte_max {
            break;
        }
        out.push(c);
    }
    out.trim().to_owned()
}

/// REQ: DSC-015, DSC-922, DSC-918 (T31.9a closure check; ADR-1118 note (l)) — whether `raw` is
/// already clean, in NFC and at most `max_chars` characters (counted as [`clean_text_chars`]
/// counts them): an identifier that is kept only as sent, never cut or changed.
pub fn is_clean_within_chars(raw: &str, max_chars: usize) -> bool {
    // A text in NFC of at most `max_chars` characters is at most this many bytes, so a longer
    // one is refused before any other work.
    raw.len() <= char_limit_bytes(max_chars)
        && raw.trim() == raw
        && !raw.chars().any(is_cleaned_out)
        && raw.chars().count() <= max_chars
        && NFC.normalize_iter(raw.chars()).eq(raw.chars())
}

/// [`clean_text`], with an empty result read as no value.
pub fn clean_opt(raw: &str, max: usize) -> Option<String> {
    let s = clean_text(raw, max);
    (!s.is_empty()).then_some(s)
}
