// SPDX-License-Identifier: AGPL-3.0-or-later
//! The one line a node sends (REQ: OPS-903; ADR-1124 point 2, design 4.2): JSON of at most 512
//! bytes, UTF-8, with a closed set of verbs and fields. No URL, key, channel, path, asset or
//! hash crosses; `managed` is reserved for ADR-1066 and refused like any unknown field until
//! T36.19. Reading the line from the socket within 5 s, and which socket takes which verb, is
//! T43.2's; this is the parser it calls.

use serde_json::{Map, Value};

use super::version::Version;
use super::{Code, REQUEST_MAX_BYTES, Refusal};

/// A request the helper takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    /// Install the newest release of this binary's channel, if it is `expect`.
    Install {
        expect: String,
    },
    Status,
    Ready {
        job: String,
    },
    Commit {
        job: String,
    },
    Restore {
        job: String,
    },
    Extend {
        job: String,
    },
}

fn bad(why: &str) -> Refusal {
    Refusal::new(Code::BadRequest, why)
}

/// A job ID as the helper makes them: 32 lowercase hex digits.
pub(crate) fn valid_job_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn only(obj: &Map<String, Value>, allowed: &[&str]) -> Result<(), Refusal> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) if k.len() <= 32 && k.bytes().all(|b| b.is_ascii_graphic()) => {
            Err(bad(&format!("unknown field `{k}`")))
        }
        Some(_) => Err(bad("unknown field")),
        None => Ok(()),
    }
}

fn job(obj: &Map<String, Value>) -> Result<String, Refusal> {
    only(obj, &["op", "job"])?;
    match obj.get("job") {
        Some(Value::String(j)) if valid_job_id(j) => Ok(j.clone()),
        _ => Err(bad("`job` is missing or not a job ID")),
    }
}

/// REQ: OPS-903 — parses one request line (the trailing newline optional).
pub(crate) fn parse(line: &[u8]) -> Result<Request, Refusal> {
    if line.len() > REQUEST_MAX_BYTES {
        return Err(bad("the request is longer than 512 bytes"));
    }
    let text = std::str::from_utf8(line).map_err(|_| bad("the request is not UTF-8"))?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.contains('\n') {
        return Err(bad("the request is more than one line"));
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(text) else {
        return Err(bad("the request is not a JSON object"));
    };
    let Some(Value::String(op)) = obj.get("op") else {
        return Err(bad("`op` is missing"));
    };
    match op.as_str() {
        "install" => {
            only(&obj, &["op", "expect"])?;
            match obj.get("expect") {
                Some(Value::String(v)) if Version::parse(v).is_some() => {
                    Ok(Request::Install { expect: v.clone() })
                }
                _ => Err(bad("`expect` is missing or not a version")),
            }
        }
        "status" => only(&obj, &["op"]).map(|()| Request::Status),
        "ready" => job(&obj).map(|job| Request::Ready { job }),
        "commit" => job(&obj).map(|job| Request::Commit { job }),
        "restore" => job(&obj).map(|job| Request::Restore { job }),
        "extend" => job(&obj).map(|job| Request::Extend { job }),
        _ => Err(bad("unknown verb")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB: &str = "0123456789abcdef0123456789abcdef";

    // REQ: OPS-903 — the closed request set; everything else is `bad_request`.
    #[test]
    fn ops_903_request_line_is_closed() {
        assert_eq!(
            parse(br#"{"op":"install","expect":"1.4.0"}"#).unwrap(),
            Request::Install {
                expect: "1.4.0".into()
            }
        );
        assert_eq!(parse(b"{\"op\":\"status\"}\n").unwrap(), Request::Status);
        assert_eq!(
            parse(format!(r#"{{"op":"ready","job":"{JOB}"}}"#).as_bytes()).unwrap(),
            Request::Ready { job: JOB.into() }
        );
        let long = format!(r#"{{"op":"status","x":"{}"}}"#, "a".repeat(600));
        for bad_line in [
            long.as_bytes(),
            b"\xff\xfe",
            b"not json",
            br#"{"op":"install"}"#,
            br#"{"op":"install","expect":"1.4"}"#,
            br#"{"op":"install","expect":"1.4.0","managed":true}"#,
            br#"{"op":"install","expect":"1.4.0","url":"https://x.example/"}"#,
            br#"{"op":"install","expect":"1.4.0","key":"k"}"#,
            br#"{"op":"install","expect":"1.4.0","channel":"edge"}"#,
            br#"{"op":"install","expect":"1.4.0","asset":"a"}"#,
            br#"{"op":"install","expect":"1.4.0","sha256":"00"}"#,
            br#"{"op":"reboot"}"#,
            br#"{"op":"commit","job":"nothex"}"#,
            b"{\"op\":\"status\"}\n{\"op\":\"status\"}",
        ] {
            let r = parse(bad_line).unwrap_err();
            assert_eq!(
                r.code,
                Code::BadRequest,
                "{}",
                String::from_utf8_lossy(bad_line)
            );
        }
    }
}
