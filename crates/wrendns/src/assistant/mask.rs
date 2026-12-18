// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-904 (T59.2; design section 5 item 5) - masking of error text from the model API
//! before it is stored, logged or shown: `sk-ant-` keys, and everything after `x-api-key` on a
//! line. Non-admins never see the API's own text at all, only a sentence by status
//! ([`public_message`]).

/// Masks every `sk-ant-...` token and the rest of any line after `x-api-key` (any case).
pub(crate) fn mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        let (keep, cut) = match lower.find("x-api-key") {
            Some(at) => (&line[..at + "x-api-key".len()], true),
            None => (line, false),
        };
        mask_keys(keep, &mut out);
        if cut {
            out.push_str(" [masked]");
        }
    }
    out
}

/// REQ: AGT-904 (design section 5 item 5) - [`mask`], after replacing every occurrence of the
/// key that was sent (a key shorter than 8 characters is not searched for: it would match
/// ordinary words). An API error body that echoes the key, in any shape, comes back masked.
pub(crate) fn mask_key(text: &str, key: &str) -> String {
    let key = key.trim();
    if key.len() >= 8 && text.contains(key) {
        mask(&text.replace(key, "[masked]"))
    } else {
        mask(text)
    }
}

fn mask_keys(text: &str, out: &mut String) {
    let mut rest = text;
    while let Some(at) = rest.find("sk-ant-") {
        out.push_str(&rest[..at]);
        out.push_str("sk-ant-[masked]");
        let tail = &rest[at + "sk-ant-".len()..];
        let end = tail
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
}

/// What a non-admin is told about a failed call: a sentence by HTTP status, never the API's
/// text (design section 12).
pub(crate) fn public_message(status: u16) -> &'static str {
    match status {
        401 | 403 => "The API key was refused. Ask an admin to check it.",
        402 => "The model service refused the request for billing reasons. Ask an admin.",
        429 | 529 => "The model service is busy. Try again in a minute.",
        _ => "The model service could not answer.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agt_904_keys_and_header_lines_are_masked() {
        let t = "bad key sk-ant-api03-AbC_d-9 here\nheader X-Api-Key: sk-ant-zzz secret\nok";
        let m = mask(t);
        assert!(!m.contains("AbC_d"), "{m}");
        assert!(!m.contains("zzz"), "{m}");
        assert!(!m.contains("secret"), "{m}");
        assert_eq!(
            m,
            "bad key sk-ant-[masked] here\nheader X-Api-Key [masked]\nok"
        );
        assert_eq!(mask("sk-ant-"), "sk-ant-[masked]");
        assert_eq!(mask("plain text"), "plain text");
        assert_eq!(public_message(401), public_message(403));
        assert_ne!(public_message(500), "");
    }
}
