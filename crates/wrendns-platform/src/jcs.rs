// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912, API-906 — RFC 8785 JSON Canonicalization Scheme (JCS), strict I-JSON parser
//! (RFC 7493), and domain-separated signing inputs (`ADR-1062` points 2–3).

use std::cmp::Ordering;
use std::fmt;

use serde::Serialize;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::PlatformError;

/// Domain separation label for offline-root-signed key manifests (`ADR-1062` point 2).
pub const MANIFEST_DOMAIN: &str = "wrendns-manifest-v1";

/// Domain separation label for platform content envelopes (`ADR-1062` point 3).
pub const CONTENT_DOMAIN: &str = "wrendns-content-v1";

/// Domain separation label for hourly freshness timestamp statements (`ADR-1062` point 2).
pub const TIMESTAMP_DOMAIN: &str = "wrendns-timestamp-v1";

/// Domain separation label for user policy change envelopes (`ADR-1061` point 4), kept here
/// so cross-role separation can be enforced and verified cleanly.
pub const CHANGE_DOMAIN: &str = "wrendns-change-v1";

/// Maximum exact integer magnitude in IEEE-754 binary64 / RFC 7493 I-JSON (`2^53 - 1`).
pub const IJSON_MAX_SAFE_INT: i64 = (1_i64 << 53) - 1;

/// Maximum exact unsigned integer in IEEE-754 binary64 / RFC 7493 I-JSON (`2^53 - 1`).
const IJSON_MAX_SAFE_UINT: u64 = (1_u64 << 53) - 1;

/// Maximum input byte length accepted by [`parse_strict_ijson`].
pub const MAX_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Maximum nesting depth accepted by [`parse_strict_ijson`].
pub const MAX_JSON_DEPTH: usize = 64;

/// Builds a domain-separated signing input: `domain || 0x00 || canonical`.
///
/// The NUL separator guarantees no prefix ambiguity between distinct domain labels even if one
/// label is a prefix of another (`ADR-1062`).
pub fn domain_input(domain: &str, canonical: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 1 + canonical.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(0x00);
    out.extend_from_slice(canonical);
    out
}

/// Parses raw UTF-8 JSON bytes under strict I-JSON (RFC 7493) rules:
///
/// - rejects UTF-8 BOM, invalid UTF-8, and trailing tokens;
/// - rejects duplicate object keys at every nesting depth (including after `\uXXXX` unescaping);
/// - rejects inputs larger than [`MAX_JSON_BYTES`] or nested deeper than [`MAX_JSON_DEPTH`];
/// - rejects non-finite numbers and integers outside `[-(2^53 - 1), 2^53 - 1]`.
pub fn parse_strict_ijson(bytes: &[u8]) -> Result<Value, PlatformError> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(PlatformError::JsonInputTooLarge {
            actual: bytes.len(),
            max: MAX_JSON_BYTES,
        });
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(PlatformError::Utf8BomNotAllowed);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| PlatformError::JsonParse(format!("invalid UTF-8: {e}")))?;

    let mut de = serde_json::Deserializer::from_str(text);
    let mut err_slot: Option<PlatformError> = None;
    let seed = StrictSeed {
        depth: 0,
        err: &mut err_slot,
    };
    let value = match seed.deserialize(&mut de) {
        Ok(v) => v,
        Err(e) => {
            if let Some(strict_err) = err_slot.take() {
                return Err(strict_err);
            }
            return Err(PlatformError::JsonParse(e.to_string()));
        }
    };
    de.end().map_err(|_| PlatformError::TrailingJsonData)?;
    Ok(value)
}

/// REQ: CLD-912 (`spec/14` §6.9 check 2) — [`parse_strict_ijson`] for bytes that must already be
/// the canonical form (RFC 8785). Other bytes are refused, never put right.
pub fn parse_canonical_ijson(bytes: &[u8]) -> Result<Value, PlatformError> {
    let value = parse_strict_ijson(bytes)?;
    if canonical_json(&value)? != bytes {
        return Err(PlatformError::NotCanonicalJson);
    }
    Ok(value)
}

/// Serializes any [`Serialize`] value into RFC 8785 canonical JSON bytes.
pub fn canonical_json_of<T: Serialize>(value: &T) -> Result<Vec<u8>, PlatformError> {
    let json_val =
        serde_json::to_value(value).map_err(|e| PlatformError::JsonParse(e.to_string()))?;
    canonical_json(&json_val)
}

/// Serializes a [`serde_json::Value`] into deterministic RFC 8785 (JCS) canonical UTF-8 bytes.
///
/// - Object keys are sorted lexicographically by UTF-16 code units (RFC 8785 §3.2.3).
/// - Non-finite floating-point numbers and out-of-range integers are refused.
/// - Strings use minimal escaping with lowercase `\u00xx` for remaining control characters.
/// - Numbers follow ECMAScript `Number::toString` serialization (RFC 8785 §3.2.2.3).
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, PlatformError> {
    let mut out = Vec::new();
    write_jcs_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_jcs_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), PlatformError> {
    if depth > MAX_JSON_DEPTH {
        return Err(PlatformError::JsonNestingTooDeep {
            max: MAX_JSON_DEPTH,
        });
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_jcs_number(num, out)?,
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Compares two strings lexicographically by UTF-16 code units (RFC 8785 §3.2.3).
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Writes an RFC 8785 §3.2.2.2 canonical JSON string.
fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{0009}' => out.extend_from_slice(b"\\t"),
            '\u{000A}' => out.extend_from_slice(b"\\n"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\u{000D}' => out.extend_from_slice(b"\\r"),
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.extend_from_slice(b"\\u00");
                out.push(HEX[((code >> 4) & 0x0f) as usize]);
                out.push(HEX[(code & 0x0f) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Writes an RFC 8785 §3.2.2.3 canonical JSON number.
fn write_jcs_number(num: &Number, out: &mut Vec<u8>) -> Result<(), PlatformError> {
    if let Some(u) = num.as_u64() {
        if u > IJSON_MAX_SAFE_UINT {
            return Err(PlatformError::IntegerOutOfRange {
                value: u.to_string(),
            });
        }
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    if let Some(i) = num.as_i64() {
        if !(-IJSON_MAX_SAFE_INT..=IJSON_MAX_SAFE_INT).contains(&i) {
            return Err(PlatformError::IntegerOutOfRange {
                value: i.to_string(),
            });
        }
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    let Some(f) = num.as_f64() else {
        return Err(PlatformError::NonFiniteNumber);
    };
    write_jcs_f64(f, out)
}

/// Formats an IEEE-754 `f64` according to ECMAScript `Number::toString` (RFC 8785 §3.2.2.3).
pub(crate) fn write_jcs_f64(f: f64, out: &mut Vec<u8>) -> Result<(), PlatformError> {
    if !f.is_finite() {
        return Err(PlatformError::NonFiniteNumber);
    }
    if f == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    let abs = if f.is_sign_negative() {
        out.push(b'-');
        -f
    } else {
        f
    };

    // Rust's `{:e}` formats the shortest decimal significand that round-trips to `abs`.
    let sci = format!("{abs:e}");
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return Err(PlatformError::NonFiniteNumber);
    };
    let exp: i32 = exp_str
        .parse()
        .map_err(|_| PlatformError::NonFiniteNumber)?;

    // Collect significant decimal digits without the decimal point or trailing zeros.
    let mut digits = String::with_capacity(mantissa.len());
    for b in mantissa.bytes() {
        if b != b'.' {
            digits.push(char::from(b));
        }
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = i32::try_from(digits.len()).map_err(|_| PlatformError::NonFiniteNumber)?;
    // `abs = 0.<digits> * 10^n`
    let n = exp + 1;

    if k <= n && n <= 21 {
        out.extend_from_slice(digits.as_bytes());
        for _ in 0..(n - k) {
            out.push(b'0');
        }
    } else if 0 < n && n < k {
        let split = usize::try_from(n).map_err(|_| PlatformError::NonFiniteNumber)?;
        out.extend_from_slice(&digits.as_bytes()[..split]);
        out.push(b'.');
        out.extend_from_slice(&digits.as_bytes()[split..]);
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-n) {
            out.push(b'0');
        }
        out.extend_from_slice(digits.as_bytes());
    } else {
        // Scientific notation: `d[.ddd]e[+|-]exp`
        let bytes = digits.as_bytes();
        out.push(bytes[0]);
        if bytes.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&bytes[1..]);
        }
        out.push(b'e');
        let e = n - 1;
        if e >= 0 {
            out.push(b'+');
            out.extend_from_slice(e.to_string().as_bytes());
        } else {
            out.extend_from_slice(e.to_string().as_bytes());
        }
    }
    Ok(())
}

struct StrictSeed<'a> {
    depth: usize,
    err: &'a mut Option<PlatformError>,
}

impl<'de> DeserializeSeed<'de> for StrictSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictSeed<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict I-JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !(-IJSON_MAX_SAFE_INT..=IJSON_MAX_SAFE_INT).contains(&v) {
            *self.err = Some(PlatformError::IntegerOutOfRange {
                value: v.to_string(),
            });
            return Err(E::custom("integer out of I-JSON safe range"));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v > IJSON_MAX_SAFE_UINT {
            *self.err = Some(PlatformError::IntegerOutOfRange {
                value: v.to_string(),
            });
            return Err(E::custom("integer out of I-JSON safe range"));
        }
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            *self.err = Some(PlatformError::NonFiniteNumber);
            return Err(E::custom("non-finite float"));
        }
        Number::from_f64(v).map(Value::Number).ok_or_else(|| {
            *self.err = Some(PlatformError::NonFiniteNumber);
            E::custom("non-finite float")
        })
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_JSON_DEPTH {
            *self.err = Some(PlatformError::JsonNestingTooDeep {
                max: MAX_JSON_DEPTH,
            });
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictSeed {
            depth: self.depth + 1,
            err: self.err,
        })? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_JSON_DEPTH {
            *self.err = Some(PlatformError::JsonNestingTooDeep {
                max: MAX_JSON_DEPTH,
            });
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                *self.err = Some(PlatformError::DuplicateJsonKey(key));
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let val = map.next_value_seed(StrictSeed {
                depth: self.depth + 1,
                err: self.err,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cld_912_jcs_rfc8785_vectors_utf16_key_sort_and_numbers() {
        // RFC 8785 §3.2.3 sorting vector: U+1F600 (UTF-16 0xD83D 0xDE00) sorts BEFORE
        // U+FB33 (UTF-16 0xFB33), opposite of UTF-8 / Unicode scalar order.
        let raw = r#"{"\ufb33":"hebrew","\ud83d\ude00":"emoji","\u20ac":"euro","\r":"cr","1":"one","\u0080":"ctrl","\u00f6":"umlaut"}"#;
        let val = parse_strict_ijson(raw.as_bytes()).expect("valid I-JSON");
        let canon = String::from_utf8(canonical_json(&val).expect("canonical")).expect("utf8");
        assert_eq!(
            canon,
            "{\"\\r\":\"cr\",\"1\":\"one\",\"\u{0080}\":\"ctrl\",\"\u{00f6}\":\"umlaut\",\"\u{20ac}\":\"euro\",\"\u{1f600}\":\"emoji\",\"\u{fb33}\":\"hebrew\"}"
        );

        // RFC 8785 §3.2.2.2 string escaping (lowercase hex for < 0x20, '/' not escaped).
        let esc = serde_json::json!({"p": "a/b\u{0000}\u{000b}\u{001f}\u{0008}\t\n\u{000c}\r\"\\"});
        let esc_canon = String::from_utf8(canonical_json(&esc).expect("canonical")).expect("utf8");
        assert_eq!(esc_canon, r#"{"p":"a/b\u0000\u000b\u001f\b\t\n\f\r\"\\"}"#);

        // RFC 8785 Appendix B number serialization vectors.
        let number_cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (100.0, "100"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (1e-21, "1e-21"),
            (1e30, "1e+30"),
            (4.50, "4.5"),
            (2e-3, "0.002"),
            (333_333_333.333_333_3, "333333333.3333333"),
            (1e-27, "1e-27"),
            (5e-324, "5e-324"),
            (-12.34, "-12.34"),
        ];
        // Also verify RFC 8785 Appendix B input "333333333.33333329" via strict I-JSON parse.
        let rfc_num = parse_strict_ijson(b"333333333.33333329").expect("rfc8785 number");
        assert_eq!(
            canonical_json(&rfc_num).expect("canon"),
            b"333333333.3333333"
        );
        for &(input, expected) in number_cases {
            let mut buf = Vec::new();
            write_jcs_f64(input, &mut buf).expect("finite f64");
            assert_eq!(
                std::str::from_utf8(&buf).expect("ascii"),
                expected,
                "JCS number mismatch for {input:?}"
            );
        }

        // Domain separation uses NUL byte between domain and canonical payload.
        let separated = domain_input(MANIFEST_DOMAIN, b"{\"a\":1}");
        assert_eq!(separated, b"wrendns-manifest-v1\x00{\"a\":1}");
    }

    #[test]
    fn cld_912_strict_ijson_rejects_duplicate_keys_non_finite_and_trailing_data() {
        // Direct duplicate key
        assert_eq!(
            parse_strict_ijson(br#"{"a":1,"a":2}"#),
            Err(PlatformError::DuplicateJsonKey("a".to_owned()))
        );
        // Duplicate key hidden behind unicode escape (\u0061 == 'a')
        assert_eq!(
            parse_strict_ijson(br#"{"a":1,"\u0061":2}"#),
            Err(PlatformError::DuplicateJsonKey("a".to_owned()))
        );
        // Nested duplicate key
        assert_eq!(
            parse_strict_ijson(br#"{"outer":{"k":1,"k":2}}"#),
            Err(PlatformError::DuplicateJsonKey("k".to_owned()))
        );
        // Trailing data
        assert_eq!(
            parse_strict_ijson(br#"{"a":1} {"b":2}"#),
            Err(PlatformError::TrailingJsonData)
        );
        // UTF-8 BOM
        assert_eq!(
            parse_strict_ijson(b"\xEF\xBB\xBF{}"),
            Err(PlatformError::Utf8BomNotAllowed)
        );
        // Integer outside exact IEEE-754 range (2^53)
        assert!(matches!(
            parse_strict_ijson(b"9007199254740992"),
            Err(PlatformError::IntegerOutOfRange { .. })
        ));
        assert!(matches!(
            parse_strict_ijson(b"-9007199254740992"),
            Err(PlatformError::IntegerOutOfRange { .. })
        ));
        // Non-finite floats refused by JCS serializer
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut out = Vec::new();
            assert_eq!(
                write_jcs_f64(bad, &mut out),
                Err(PlatformError::NonFiniteNumber)
            );
        }
        // Excessive nesting depth
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 2),
            "]".repeat(MAX_JSON_DEPTH + 2)
        );
        assert_eq!(
            parse_strict_ijson(deep.as_bytes()),
            Err(PlatformError::JsonNestingTooDeep {
                max: MAX_JSON_DEPTH
            })
        );
    }
}
