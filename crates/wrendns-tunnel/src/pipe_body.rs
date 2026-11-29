// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.2 "After a reset") — the response body of a relayed stream: a channel
//! like `http_body_util`'s, whose sender can also wait until the receiver is gone. hyper drops the
//! body when it reads `RST_STREAM` for the stream, so `closed()` is how a task that is neither
//! reading nor writing learns that the broker reset the stream.

use std::future::Future as _;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use tokio::sync::{mpsc, oneshot};

pub(crate) struct PipeBody {
    rx_frame: mpsc::Receiver<Bytes>,
    rx_error: oneshot::Receiver<h2::Error>,
}

pub(crate) struct PipeSender {
    tx_frame: mpsc::Sender<Bytes>,
    tx_error: oneshot::Sender<h2::Error>,
}

/// A body that buffers `buffer` chunks (at least 1).
pub(crate) fn pipe(buffer: usize) -> (PipeSender, PipeBody) {
    let (tx_frame, rx_frame) = mpsc::channel(buffer.max(1));
    let (tx_error, rx_error) = oneshot::channel();
    (
        PipeSender { tx_frame, tx_error },
        PipeBody { rx_frame, rx_error },
    )
}

impl PipeSender {
    /// Queues `b`; fails when the body is gone.
    pub(crate) async fn send_data(&self, b: Bytes) -> Result<(), ()> {
        self.tx_frame.send(b).await.map_err(|_| ())
    }

    /// Resolves when the body has been dropped (the stream was reset or the connection ended).
    pub(crate) async fn closed(&self) {
        self.tx_frame.closed().await;
    }

    /// Ends the body with an error: the stream is reset with its code.
    pub(crate) fn abort(self, e: h2::Error) {
        let _ = self.tx_error.send(e);
    }
}

impl Body for PipeBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        if let Poll::Ready(Some(b)) = self.rx_frame.poll_recv(cx) {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        match Pin::new(&mut self.rx_error).poll(cx) {
            Poll::Ready(Ok(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Err(_)) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
