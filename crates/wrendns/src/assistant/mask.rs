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

/// REQ: AGT-904 (T59.2; design section 5 item 5) - a stream event as the caller's `on_event` gets
/// it: an `error` event's data masked as error text is ([`mask_key`]); any other event with the
/// key sent replaced and every `sk-ant-` key masked, which keeps its JSON valid. An event with
/// neither is passed through unchanged (no copy).
pub(crate) fn mask_event<'a>(
    ev: &'a super::sse::Event,
    key: &str,
) -> std::borrow::Cow<'a, super::sse::Event> {
    use std::borrow::Cow;
    let k = key.trim();
    let has_key = k.len() >= 8 && ev.data.contains(k);
    if ev.event == "error" {
        let data = match serde_json::from_str::<serde_json::Value>(&ev.data) {
            Ok(mut val) => {
                mask_json_value(&mut val, key);
                serde_json::to_string(&val).unwrap_or_else(|_| mask_key(&ev.data, key))
            }
            Err(_) => mask_key(&ev.data, key),
        };
        return Cow::Owned(super::sse::Event {
            event: ev.event.clone(),
            data,
        });
    }
    if !has_key && !ev.data.contains("sk-ant-") {
        return Cow::Borrowed(ev);
    }
    let replaced = if has_key {
        ev.data.replace(k, "[masked]")
    } else {
        ev.data.clone()
    };
    let mut data = String::with_capacity(replaced.len());
    mask_keys(&replaced, &mut data);
    Cow::Owned(super::sse::Event {
        event: ev.event.clone(),
        data,
    })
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

fn mask_json_value(val: &mut serde_json::Value, key: &str) {
    match val {
        serde_json::Value::String(s) => *s = mask_key(s, key),
        serde_json::Value::Array(items) => {
            for item in items {
                mask_json_value(item, key);
            }
        }
        serde_json::Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                mask_json_value(&mut v, key);
                map.insert(mask_key(&k, key), v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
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

    #[test]
    fn agt_904_events_are_masked_before_the_caller_sees_them() {
        use super::super::sse::Event;
        let key = "planted-model-key-5a1f";
        let e = |event: &str, data: &str| Event {
            event: event.into(),
            data: data.into(),
        };
        // An error event: the key, a real-shape key and an x-api-key line are masked.
        let err = e(
            "error",
            "{\"error\":{\"message\":\"bad planted-model-key-5a1f sk-ant-api03-Zz9\"}}\nx-api-key: secret",
        );
        let m = mask_event(&err, key);
        assert!(!m.data.contains(key) && !m.data.contains("Zz9") && !m.data.contains("secret"));
        // A text delta that quotes the key: replaced, the JSON still parses.
        let d = e(
            "content_block_delta",
            &serde_json::json!({"delta": {"text": format!("{key} and sk-ant-api03-Abc")}})
                .to_string(),
        );
        let m = mask_event(&d, key);
        assert!(
            !m.data.contains(key) && !m.data.contains("Abc"),
            "{}",
            m.data
        );
        assert!(serde_json::from_str::<serde_json::Value>(&m.data).is_ok());
        // Nothing to mask: the very event, no copy.
        let plain = e("ping", "{\"type\":\"ping\"}");
        assert!(matches!(
            mask_event(&plain, key),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn agt_904_error_event_with_x_api_key_stays_valid_json() {
        use super::super::sse::Event;
        let key = "planted-model-key-5a1f";
        let err = Event {
            event: "error".into(),
            data: serde_json::json!({
                "type": "error",
                "error": {
                    "type": "authentication_error",
                    "message": format!("bad X-Api-Key: secret sk-ant-api03-AbC {key}")
                },
                "x-api-key: raw": "nested sk-ant-api03-XyZ"
            })
            .to_string(),
        };
        let m = mask_event(&err, key);
        assert!(
            !m.data.contains(key)
                && !m.data.contains("secret")
                && !m.data.contains("AbC")
                && !m.data.contains("XyZ")
                && !m.data.contains("raw"),
            "masked data leaked secret: {}",
            m.data
        );
        let parsed: serde_json::Value = serde_json::from_str(&m.data).expect("valid JSON");
        assert_eq!(parsed["type"], "error");
        assert_eq!(parsed["error"]["type"], "authentication_error");
        assert!(
            parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("[masked]")
        );
    }
}
