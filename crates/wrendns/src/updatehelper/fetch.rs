// SPDX-License-Identifier: AGPL-3.0-or-later
//! Getting bytes from the network (REQ: OPS-903; ADR-1124 point 5). The helper only ever hands
//! a URL and a size bound to a [`Fetch`] and gets raw bytes back, which root checks (signature
//! over the index, hash over the asset) before it parses or keeps anything. The helper's units
//! fetch in a child process as `wrendns-upd` (`child.rs`, T43.2); [`InProcess`] is the fetch
//! `self-update` has always used, the fetch child's own, and what the tests drive against the
//! local fake release server.

use std::sync::Arc;
use std::time::Duration;

/// Why a fetch gave no bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// The body is above the bound (`too_large` for the asset).
    TooLarge,
    /// The time limit passed (`fetch_failed`).
    TimedOut,
    /// Anything else (`fetch_failed`).
    Failed(String),
}

/// GETs `url`, at most `max` bytes, within `limit`.
pub(crate) trait Fetch {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError>;
    /// REQ: OPS-903 (design 4.9) — before the test child starts and when the instance ends:
    /// nothing the fetch started is left running (`child.rs` kills every process of its user).
    /// An error refuses the install (`fetch_failed`). A fetch in this process leaves nothing.
    fn sweep(&self) -> Result<(), String> {
        Ok(())
    }
}

/// The fetcher's HTTP client in this process, on a runtime of its own.
#[derive(Debug, Default)]
pub(crate) struct InProcess;

impl Fetch for InProcess {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        rt.block_on(get_async(url, max, limit))
    }
}

/// The same fetch from async code (`self-update` runs in a runtime already).
pub(crate) async fn get_async(url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError> {
    use wrendns_filter::fetch::{Client, Conditional, Response, SystemResolver};
    let client = Client::new(Arc::new(SystemResolver), &[]).map_err(FetchError::Failed)?;
    match tokio::time::timeout(limit, client.get(url, &Conditional::default(), max)).await {
        Err(_) => Err(FetchError::TimedOut),
        Ok(Err(e)) if e.message.starts_with("larger than the") => Err(FetchError::TooLarge),
        Ok(Err(e)) => Err(FetchError::Failed(e.message)),
        Ok(Ok(Response::Body { data, .. })) if data.len() as u64 > max => Err(FetchError::TooLarge),
        Ok(Ok(Response::Body { data, .. })) => Ok(data),
        Ok(Ok(Response::NotModified)) => Err(FetchError::Failed("unexpected 304".into())),
    }
}
