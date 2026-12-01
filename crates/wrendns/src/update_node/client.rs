// SPDX-License-Identifier: AGPL-3.0-or-later
//! The node's side of the helper's two sockets (REQ: OPS-903; T43.4, ADR-1124 points 1 and 2,
//! design 4.2): one line of JSON out, one line back. The node sends only the closed set of requests
//! the helper takes (`install` with `expect`, `status`, and `ready`, `commit`, `restore`, `extend`
//! with a job ID) and reads at most [`ANSWER_MAX`] bytes of the answer within the limit given.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// The longest answer read (`status` is the largest: `status.json` and a note).
pub(crate) const ANSWER_MAX: usize = 64 * 1024;

/// REQ: OPS-903 — how long the node waits for each answer. `install` answers after the download,
/// the checks, the swap and the restart (the fetch alone may take 10 minutes); a job verb waits up to
/// 10 s for the helper's lock; `status` takes no lock.
pub(crate) const STATUS_WAIT: Duration = Duration::from_secs(15);
pub(crate) const JOB_WAIT: Duration = Duration::from_secs(30);
pub(crate) const INSTALL_WAIT: Duration = Duration::from_mins(15);

/// Why a request got no answer from the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AskError {
    /// No socket at the path: the helper is not installed (`helper_missing`).
    Missing,
    /// The socket refused the connection, or the request could not be sent
    /// (`update_helper_unreachable`).
    Unreachable(String),
    /// The connection ended with no answer (the job socket with no job open: `no_job`).
    NoAnswer,
    /// No answer within the limit, or one that is too long or not JSON.
    Bad(String),
}

impl AskError {
    /// The code the node reports for it.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Missing => "helper_missing",
            Self::Unreachable(_) => "helper_unreachable",
            Self::NoAnswer => "no_job",
            Self::Bad(_) => "helper_no_answer",
        }
    }
}

impl std::fmt::Display for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str("the update helper is not installed on this node"),
            Self::Unreachable(e) => write!(f, "the update helper's socket refused: {e}"),
            Self::NoAnswer => f.write_str("the update helper closed the connection with no answer"),
            Self::Bad(e) => write!(f, "the update helper's answer could not be read: {e}"),
        }
    }
}

/// A request line (ADR-1124 point 2): built from these shapes only.
pub(crate) fn install_line(expect: &str) -> String {
    json!({"op": "install", "expect": expect}).to_string()
}
pub(crate) fn status_line() -> String {
    json!({"op": "status"}).to_string()
}
pub(crate) fn job_line(op: &str, job: &str) -> String {
    json!({"op": op, "job": job}).to_string()
}

/// Sends one line to the socket at `path` and reads one line back within `wait`.
pub(crate) async fn ask(path: &Path, line: &str, wait: Duration) -> Result<Value, AskError> {
    let mut stream = match tokio::net::UnixStream::connect(path).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(AskError::Missing),
        Err(e) => return Err(AskError::Unreachable(e.to_string())),
    };
    let talk = async {
        let mut out = line.as_bytes().to_vec();
        out.push(b'\n');
        stream
            .write_all(&out)
            .await
            .map_err(|e| AskError::Unreachable(e.to_string()))?;
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(end) = buf.iter().position(|b| *b == b'\n') {
                buf.truncate(end);
                break;
            }
            if buf.len() > ANSWER_MAX {
                return Err(AskError::Bad("the answer is too long".into()));
            }
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(AskError::Bad(e.to_string())),
            }
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            return Err(AskError::NoAnswer);
        }
        serde_json::from_slice::<Value>(&buf).map_err(|e| AskError::Bad(e.to_string()))
    };
    match tokio::time::timeout(wait, talk).await {
        Ok(r) => r,
        Err(_) => Err(AskError::Bad(format!(
            "no answer within {} s",
            wait.as_secs()
        ))),
    }
}

/// The helper's refusal in an answer (`{"ok":false,"code":...,"sentence":...}`), if it is one.
pub(crate) fn refusal(v: &Value) -> Option<(String, String)> {
    (v.get("ok") == Some(&Value::Bool(false))).then(|| {
        (
            v.get("code")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_owned(),
            v.get("sentence")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect(),
        )
    })
}
