// SPDX-License-Identifier: AGPL-3.0-or-later
//! Getting bytes from the network (REQ: OPS-903; ADR-1124 point 5). The helper only ever hands
//! a URL and a size bound to a [`Fetch`] and gets raw bytes back, which root checks (signature
//! over the index, hash over the asset) before it parses or keeps anything. The helper's units
//! fetch in a child process as `wrendns-upd` (`child.rs`, T43.2); [`InProcess`] is the fetch
//! `self-update` has always used, the fetch child's own, and what the tests drive against the
//! local fake release server.

use std::sync::Arc;
use std::time::Duration;

use super::{Code, Refusal};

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

/// REQ: OPS-903 (design 4.6 step 2) — where a streamed body goes: its length first, then its
/// bytes in order, so root writes the asset while hashing it instead of holding it whole.
pub(crate) trait Sink {
    /// The body's length, before any of its bytes; an error stops the fetch.
    fn length(&mut self, len: u64) -> Result<(), Refusal>;
    /// The next bytes of the body; an error stops the fetch.
    fn write(&mut self, piece: &[u8]) -> Result<(), Refusal>;
}

/// Why a streamed fetch stopped: the fetch failed, or the sink refused.
#[derive(Debug)]
pub(crate) enum StreamError {
    Fetch(FetchError),
    Sink(Refusal),
}

/// A sink that keeps the body in memory (the index and its signature, which are small).
#[derive(Debug, Default)]
pub(crate) struct Memory(pub(crate) Vec<u8>);

impl Sink for Memory {
    fn length(&mut self, len: u64) -> Result<(), Refusal> {
        // REQ: OPS-903 (ADR-1125 point 15h) — reserved once, at the length the caller's bound
        // already allowed, so growing never holds two copies.
        let len = usize::try_from(len).map_err(|_| Refusal::new(Code::FetchFailed, "too long"))?;
        self.0
            .try_reserve_exact(len)
            .map_err(|_| Refusal::new(Code::FetchFailed, "no memory for the body"))
    }

    fn write(&mut self, piece: &[u8]) -> Result<(), Refusal> {
        self.0.extend_from_slice(piece);
        Ok(())
    }
}

/// GETs `url`, at most `max` bytes, within `limit`.
pub(crate) trait Fetch {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError>;
    /// The same GET with the body handed to `sink` as it arrives. By default the whole body is
    /// fetched first and handed over in one piece (a fetch in this process).
    fn get_into(
        &self,
        url: &str,
        max: u64,
        limit: Duration,
        sink: &mut dyn Sink,
    ) -> Result<(), StreamError> {
        let body = self.get(url, max, limit).map_err(StreamError::Fetch)?;
        sink.length(body.len() as u64).map_err(StreamError::Sink)?;
        sink.write(&body).map_err(StreamError::Sink)
    }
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

/// REQ: OPS-903 (ADR-1125 point 15h) — the size of one block of [`Blocks`].
const BLOCK: usize = 1 << 20;

/// REQ: OPS-903 (ADR-1125 point 15h) — a body kept in blocks of at most 1 MiB, each allocated
/// once at its full size, so the body is held once: a single growing buffer would copy what
/// arrived at each doubling and, with the freed copies, hold about twice the body (the fetch
/// child's measured peak for a 48 MiB body before this).
#[derive(Debug, Default)]
pub(crate) struct Blocks {
    pub(crate) blocks: Vec<Vec<u8>>,
    pub(crate) len: u64,
}

impl wrendns_filter::fetch::BodySink for Blocks {
    fn reset(&mut self) -> Result<(), String> {
        self.blocks.clear();
        self.len = 0;
        Ok(())
    }

    fn chunk(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            if self.blocks.last().is_none_or(|b| b.len() == BLOCK) {
                let mut b = Vec::new();
                b.try_reserve_exact(BLOCK).map_err(|e| e.to_string())?;
                self.blocks.push(b);
            }
            let Some(b) = self.blocks.last_mut() else {
                return Err("no block".into());
            };
            let n = (BLOCK - b.len()).min(data.len());
            b.extend_from_slice(&data[..n]);
            data = &data[n..];
            self.len += n as u64;
        }
        Ok(())
    }
}

/// REQ: OPS-903 (ADR-1125 point 15h) — the fetch child's GET: as [`get_async`], with the body
/// in [`Blocks`], on a runtime of its own.
pub(crate) fn get_blocks(url: &str, max: u64, limit: Duration) -> Result<Blocks, FetchError> {
    use wrendns_filter::fetch::{Client, Conditional, Streamed, SystemResolver};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| FetchError::Failed(e.to_string()))?;
    rt.block_on(async move {
        let client = Client::new(Arc::new(SystemResolver), &[]).map_err(FetchError::Failed)?;
        let mut body = Blocks::default();
        let got = tokio::time::timeout(
            limit,
            client.get_into(url, &Conditional::default(), max, &mut body),
        )
        .await;
        match got {
            Err(_) => Err(FetchError::TimedOut),
            Ok(Err(e)) if e.message.starts_with("larger than the") => Err(FetchError::TooLarge),
            Ok(Err(e)) => Err(FetchError::Failed(e.message)),
            Ok(Ok(Streamed::Body { .. })) if body.len > max => Err(FetchError::TooLarge),
            Ok(Ok(Streamed::Body { .. })) => Ok(body),
            Ok(Ok(Streamed::NotModified)) => Err(FetchError::Failed("unexpected 304".into())),
        }
    })
}
