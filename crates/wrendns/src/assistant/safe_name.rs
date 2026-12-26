// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-902 (T59.4; ADR-1149; `docs/design/assistant.md` §10.2.3) — safe display and
//! left-only truncation of attacker-controlled DNS names and device labels.
//!
//! Bidi controls, hidden/zero-width/tag/control characters, and non-ASCII (potential confusable
//! or homograph) characters force punycode (`xn--...`) output with a human-readable warning.
//! Long names are truncated only on the left so the registrable part is never cut.

use std::fmt::Write as _;

/// A DNS name or label prepared for approval cards and typed confirmation phrases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SafeName {
    pub display: String,
    pub warning: Option<String>,
    pub punycode_used: bool,
}

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// Returns true if `c` is a Unicode bidirectional formatting/control character.
pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns true if `c` is a zero-width, invisible, tag, soft-hyphen, or control character.
pub(crate) fn is_hidden_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'..='\u{2064}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / DAMP } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0u32;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn encode_digit(d: u32) -> char {
    if d < 26 {
        char::from(b'a' + u8::try_from(d).unwrap_or(0))
    } else {
        char::from(b'0' + u8::try_from(d - 26).unwrap_or(0))
    }
}

/// Pure-Rust RFC 3492 punycode encoder for a single DNS label (ASCII lowercased, non-ASCII encoded).
/// Returns `None` on arithmetic overflow.
#[allow(clippy::many_single_char_names)] // matches RFC 3492 §6.3 pseudocode names (b, h, n, m, q, k, t)
fn punycode_encode_label(label: &str) -> Option<String> {
    let input: Vec<u32> = label
        .chars()
        .map(|c| {
            if c.is_ascii() {
                u32::from(c.to_ascii_lowercase())
            } else {
                u32::from(c)
            }
        })
        .collect();

    let mut output = String::with_capacity(label.len().saturating_mul(2).saturating_add(4));
    let mut h = 0u32;
    for &cp in &input {
        if cp < INITIAL_N {
            let ch = char::from_u32(cp)?;
            if ch.is_control() {
                let _ = write!(output, "\\x{cp:02x}");
            } else {
                output.push(ch);
            }
            h = h.checked_add(1)?;
        }
    }
    let b = h;
    if b > 0 {
        output.push('-');
    }

    let input_len = u32::try_from(input.len()).ok()?;
    let mut n = INITIAL_N;
    let mut delta = 0u32;
    let mut bias = INITIAL_BIAS;

    while h < input_len {
        let m = input.iter().copied().filter(|&cp| cp >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(h.checked_add(1)?)?)?;
        n = m;

        for &cp in &input {
            if cp < n {
                delta = delta.checked_add(1)?;
            }
            if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let span = BASE - t;
                    output.push(encode_digit(t + ((q - t) % span)));
                    q = (q - t) / span;
                    k = k.checked_add(BASE)?;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h = h.checked_add(1)?;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }

    Some(format!("xn--{output}"))
}

fn escape_ascii_controls(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if c.is_control() {
            let _ = write!(out, "\\x{:02x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Sanitizes a DNS name (or hostname-like string) for display and typed confirmation phrases.
///
/// Labels with bidi controls, hidden/control characters, or any non-ASCII code point are rendered
/// in punycode (`xn--...`) and a warning explains why.
#[must_use]
pub(crate) fn safe_name(raw: &str) -> SafeName {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return SafeName {
            display: String::new(),
            warning: None,
            punycode_used: false,
        };
    }

    let mut has_bidi = false;
    let mut has_hidden = false;
    let mut has_non_ascii = false;
    let mut has_punycode_prefix = false;
    let mut punycode_used = false;
    let mut labels_out = Vec::new();

    for label in trimmed.split('.') {
        let mut label_bidi = false;
        let mut label_hidden = false;
        let mut label_non_ascii = false;
        for c in label.chars() {
            if is_bidi_control(c) {
                label_bidi = true;
            }
            if is_hidden_or_control(c) {
                label_hidden = true;
            }
            if !c.is_ascii() {
                label_non_ascii = true;
            }
        }
        has_bidi |= label_bidi;
        has_hidden |= label_hidden;
        has_non_ascii |= label_non_ascii;

        if label.to_ascii_lowercase().starts_with("xn--") {
            has_punycode_prefix = true;
        }

        if label_non_ascii || label_bidi {
            punycode_used = true;
            if let Some(encoded) = punycode_encode_label(label) {
                labels_out.push(encoded);
            } else {
                // Overflow fallback: strictly ASCII hex escapes, never raw bidi/confusable chars.
                let mut fallback = String::new();
                for c in label.chars() {
                    if c.is_ascii() && !c.is_control() {
                        fallback.push(c.to_ascii_lowercase());
                    } else {
                        let _ = write!(fallback, "\\u{{{:x}}}", u32::from(c));
                    }
                }
                labels_out.push(fallback);
            }
        } else if label_hidden {
            labels_out.push(escape_ascii_controls(label));
        } else {
            labels_out.push(label.to_ascii_lowercase());
        }
    }

    let display = labels_out.join(".");
    let mut reasons = Vec::new();
    if has_bidi {
        reasons.push("bidirectional control characters");
    }
    if has_hidden {
        reasons.push("hidden or control characters");
    }
    if has_non_ascii {
        reasons.push("non-ASCII characters that may look like ASCII");
    } else if has_punycode_prefix && !punycode_used {
        reasons.push("an internationalized (punycode) label");
    }

    let warning = if reasons.is_empty() {
        None
    } else if punycode_used {
        Some(format!(
            "Name shown in punycode because it contains {}.",
            reasons.join(", ")
        ))
    } else {
        Some(format!("Name contains {}.", reasons.join(", ")))
    };

    SafeName {
        display,
        warning,
        punycode_used,
    }
}

/// Applies [`safe_name`] and truncates only on the left when the result exceeds `max_len` chars.
#[must_use]
pub(crate) fn safe_name_max(raw: &str, max_len: usize) -> SafeName {
    let mut sn = safe_name(raw);
    let truncated = truncate_left_preserving_registrable(&sn.display, max_len);
    if truncated != sn.display {
        sn.display = truncated;
        let note = "Long name shortened on the left so its registrable domain stays visible.";
        sn.warning = Some(match sn.warning {
            Some(w) => format!("{w} {note}"),
            None => note.to_owned(),
        });
    }
    sn
}

/// Shortens `name` strictly on the left while preserving the full registrable suffix (the rightmost
/// two labels, or rightmost three labels when the second-to-last label has length `<= 3`, such as
/// `.co.uk` or `.com.au`).
#[must_use]
pub(crate) fn truncate_left_preserving_registrable(name: &str, max_len: usize) -> String {
    // Reserve 2 chars for the leading ellipsis marker (`….`).
    const PREFIX: &str = "….";
    const PREFIX_LEN: usize = 2;

    let clean = name.trim().trim_end_matches('.');
    if clean.chars().count() <= max_len {
        return clean.to_owned();
    }
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() <= 2 {
        return clean.to_owned();
    }
    let keep = if labels.len() >= 3 && labels[labels.len() - 2].chars().count() <= 3 {
        3
    } else {
        2
    };
    let mut kept_start = labels.len().saturating_sub(keep);
    let mut current = labels[kept_start..].join(".");

    if current.chars().count() + PREFIX_LEN >= max_len {
        // Never truncate the registrable part even when it alone exceeds max_len.
        return format!("{PREFIX}{current}");
    }

    while kept_start > 0 {
        let next_label = labels[kept_start - 1];
        let next_len = next_label.chars().count() + 1 + current.chars().count() + PREFIX_LEN;
        if next_len <= max_len {
            kept_start -= 1;
            current = format!("{next_label}.{current}");
        } else {
            break;
        }
    }

    if kept_start == 0 {
        current
    } else {
        format!("{PREFIX}{current}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: AGT-902 (T59.4; design §10.2.3) — RFC 3492 punycode, bidi/hidden/confusable warnings,
    /// and left-only truncation preserving registrable domains.
    #[test]
    fn agt_902_safe_name_punycode_bidi_confusables_and_left_truncation() {
        // Standard RFC 3492 vector: "bücher" -> "xn--bcher-kva".
        let bucher = safe_name("bücher.example");
        assert_eq!(bucher.display, "xn--bcher-kva.example");
        assert!(bucher.punycode_used);
        assert!(bucher.warning.as_deref().unwrap().contains("punycode"));

        // Plain ASCII name has no warning.
        let plain = safe_name("API.Example.COM.");
        assert_eq!(plain.display, "api.example.com");
        assert!(!plain.punycode_used);
        assert!(plain.warning.is_none());

        // Cyrillic homograph `а` (U+0430) in "pаypal.com".
        let homograph = safe_name("p\u{0430}ypal.com");
        assert!(homograph.display.starts_with("xn--"));
        assert!(homograph.display.strip_suffix(".com").is_some());
        assert!(homograph.punycode_used);
        assert!(homograph.warning.is_some());

        // Bidi override U+202E and zero-width space U+200B.
        let bidi = safe_name("safe\u{202E}moc.evil.example");
        assert!(bidi.punycode_used);
        assert!(!bidi.display.contains('\u{202E}'));
        assert!(bidi.warning.as_deref().unwrap().contains("bidirectional"));

        let zwsp = safe_name("pay\u{200B}pal.example");
        assert!(zwsp.punycode_used);
        assert!(!zwsp.display.contains('\u{200B}'));
        assert!(zwsp.warning.as_deref().unwrap().contains("hidden"));

        // ASCII control char gets escaped, never emitted raw.
        let ctrl = safe_name("bad\nname.example");
        assert!(!ctrl.display.contains('\n'));
        assert!(ctrl.display.contains("\\x0a"));
        assert!(ctrl.warning.is_some());

        // Left-only truncation preserves 2-label registrable part.
        let long = "a-very-long-decoy-subdomain.another-decoy-label.tracker.example.com";
        let short = truncate_left_preserving_registrable(long, 32);
        assert!(short.starts_with("…."));
        assert!(short.ends_with("example.com"));
        assert!(short.chars().count() <= 32);

        // Left-only truncation preserves 3-label suffix when 2nd-last label len <= 3 (co.uk).
        let long_uk = "aaaaaaaaaa.bbbbbbbbbb.cccccccccc.shop.co.uk";
        let short_uk = truncate_left_preserving_registrable(long_uk, 20);
        assert!(short_uk.starts_with("…."));
        assert!(short_uk.ends_with("shop.co.uk"));

        // Even when registrable suffix exceeds max_len, it is never cut.
        let long_reg = "sub.very-long-registrable-domain-name.example";
        let kept = truncate_left_preserving_registrable(long_reg, 16);
        assert_eq!(kept, "….very-long-registrable-domain-name.example");
    }
}
