// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — a capture of the HTTP/2 bytes on the fake broker's side of the TLS stream (after
//! TLS decrypts them), and a reader for HTTP/2 frames (RFC 9113 §4), so that a test can see what
//! the node really put on the wire: its SETTINGS, the order of its `Close` and its `GOAWAY`, every
//! byte it sent (for the rule that no private key leaves the node), and how many bytes the broker
//! could push at a node that reads nothing (§7.1). Test code only.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Everything that crossed the connection in plaintext, in order, per direction.
#[derive(Debug, Default, Clone)]
pub struct Wire {
    /// Bytes the node sent (read by the broker).
    pub from_node: Vec<u8>,
    /// Bytes the broker sent (written by the broker), starting with the HTTP/2 preface.
    pub to_node: Vec<u8>,
}

/// A shared capture.
pub type Capture = Arc<Mutex<Wire>>;

/// A stream that records what passes through it.
#[derive(Debug)]
pub struct Tap<S> {
    inner: S,
    wire: Option<Capture>,
}

impl<S> Tap<S> {
    /// Wraps `inner`; with `None` nothing is recorded.
    pub fn new(inner: S, wire: Option<Capture>) -> Self {
        Self { inner, wire }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tap<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some(w)) = (&r, &self.wire) {
            if let Ok(mut g) = w.lock() {
                g.from_node.extend_from_slice(&buf.filled()[before..]);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let (Poll::Ready(Ok(n)), Some(w)) = (&r, &self.wire) {
            if let Ok(mut g) = w.lock() {
                g.to_node.extend_from_slice(&buf[..*n]);
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// HTTP/2 frame types (RFC 9113 §6).
pub mod kind {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
}

/// SETTINGS identifiers (RFC 9113 §6.5.2).
pub mod setting {
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
}

/// One HTTP/2 frame as it stood on the wire.
#[derive(Debug, Clone)]
pub struct H2Frame {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    /// Where the frame's 9-byte header starts in the captured bytes.
    pub at: usize,
    pub payload: Vec<u8>,
}

impl H2Frame {
    /// The `(identifier, value)` pairs of a SETTINGS frame.
    #[must_use]
    pub fn settings(&self) -> Vec<(u16, u32)> {
        self.payload
            .as_chunks::<6>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect()
    }

    /// The error code of a GOAWAY or RST_STREAM frame.
    #[must_use]
    pub fn error_code(&self) -> Option<u32> {
        let p = match self.kind {
            kind::GOAWAY => self.payload.get(4..8)?,
            kind::RST_STREAM => self.payload.get(0..4)?,
            _ => return None,
        };
        Some(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
    }
}

/// The HTTP/2 client connection preface (RFC 9113 §3.4).
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Splits captured bytes into frames; `preface` skips the 24-byte client preface first (the
/// broker's direction). A trailing partial frame is left out.
#[must_use]
pub fn frames(bytes: &[u8], preface: bool) -> Vec<H2Frame> {
    let mut out = Vec::new();
    let mut p = if preface && bytes.starts_with(PREFACE) {
        PREFACE.len()
    } else {
        0
    };
    while p + 9 <= bytes.len() {
        let len = usize::from(bytes[p]) << 16
            | usize::from(bytes[p + 1]) << 8
            | usize::from(bytes[p + 2]);
        if p + 9 + len > bytes.len() {
            break;
        }
        out.push(H2Frame {
            kind: bytes[p + 3],
            flags: bytes[p + 4],
            stream: u32::from_be_bytes([bytes[p + 5], bytes[p + 6], bytes[p + 7], bytes[p + 8]])
                & 0x7fff_ffff,
            at: p,
            payload: bytes[p + 9..p + 9 + len].to_vec(),
        });
        p += 9 + len;
    }
    out
}

/// Whether `needle` occurs anywhere in `hay`.
#[must_use]
pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}
