// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — the control stream's framing (spec/14 §2.4, ADR-044): a 4-byte big-endian
//! length, then one prost message, at most 1 MiB. The same shape as the cluster's framing, made
//! generic over the message type so that the two share nothing but the idea.
//!
//! Bytes from the broker are untrusted: a length above the cap is refused before its payload is
//! read, and the decoder never holds more than one frame plus the chunk that was just pushed.

use prost::Message;

use crate::proto::Fault;

/// The largest frame the tunnel accepts (§2.4).
pub const MAX_FRAME: usize = 1 << 20;

/// A frame with its length prefix.
#[must_use]
pub fn encode<M: Message>(m: &M) -> Vec<u8> {
    let body = m.encode_to_vec();
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// What went wrong with the framing (§2.4 "Framing faults"); every one is `Close{protocol_error}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameFault {
    /// A length above 1 MiB: refused without reading the payload.
    #[error("frame of {0} bytes is over the 1 MiB limit")]
    Oversize(usize),
    /// A zero-length frame.
    #[error("zero-length frame")]
    Empty,
    /// A payload that does not decode (truncated varint, wrong wire type, a length past the end).
    #[error("payload does not decode")]
    Undecodable,
}

impl From<FrameFault> for Fault {
    fn from(f: FrameFault) -> Self {
        Fault::Protocol(match f {
            FrameFault::Oversize(_) => "frame over the limit",
            FrameFault::Empty => "zero-length frame",
            FrameFault::Undecodable => "undecodable frame",
        })
    }
}

/// Splits frames off a byte stream. Push what was read, then call [`Decoder::next`] until it
/// returns `Ok(None)`.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    /// Bytes at the front of `buf` already consumed (compacted lazily, so a burst of small frames
    /// is not quadratic).
    off: usize,
}

impl Decoder {
    /// An empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds bytes read from the stream.
    pub fn push(&mut self, data: &[u8]) {
        if self.off > 0 && self.off * 2 >= self.buf.len() {
            self.buf.drain(..self.off);
            self.off = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Bytes held (for the bounded-memory tests).
    #[must_use]
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.off
    }

    /// The declared length of the next frame and as much of its payload as has arrived, for a
    /// check that comes before the decode. `None` until the length is there.
    #[must_use]
    pub fn peek(&self) -> Option<(usize, &[u8])> {
        let (head, rest) = self.buf[self.off..].split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*head)).unwrap_or(usize::MAX);
        Some((len, &rest[..rest.len().min(len)]))
    }

    /// The next complete frame, or `None` when more bytes are needed.
    pub fn next<M: Message + Default>(&mut self) -> Result<Option<M>, FrameFault> {
        Ok(self.next_sized()?.map(|(m, _)| m))
    }

    /// As [`Self::next`], with the length of the encoded frame, for a frame that has a bound of its
    /// own below the tunnel's.
    pub fn next_sized<M: Message + Default>(&mut self) -> Result<Option<(M, usize)>, FrameFault> {
        let avail = &self.buf[self.off..];
        let Some(head) = avail.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes(*head)).unwrap_or(usize::MAX);
        if len > MAX_FRAME {
            return Err(FrameFault::Oversize(len));
        }
        if len == 0 {
            return Err(FrameFault::Empty);
        }
        if avail.len() < 4 + len {
            return Ok(None);
        }
        let m = M::decode(&avail[4..4 + len]).map_err(|_| FrameFault::Undecodable)?;
        self.off += 4 + len;
        Ok(Some((m, len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Body, TunnelFrame};

    // REQ: CLD-901 (spec/14 §14.3) — an opaque 2-byte payload is framed as 00 00 00 02 08 01.
    #[test]
    fn cld_901_vector_framing_of_a_two_byte_payload() {
        #[derive(Clone, PartialEq, Message)]
        struct Raw {
            #[prost(uint32, tag = "1")]
            v: u32,
        }
        assert_eq!(
            encode(&Raw { v: 1 }),
            vec![0, 0, 0, 2, 0x08, 0x01],
            "the opaque payload 08 01"
        );
    }

    // REQ: CLD-901 (§14.3) — a length of exactly 1 MiB is accepted as a length (the payload is read).
    #[test]
    fn cld_901_vector_length_of_one_mib_is_accepted() {
        let mut d = Decoder::new();
        d.push(&[0x00, 0x10, 0x00, 0x00]);
        assert_eq!(d.next::<TunnelFrame>(), Ok(None), "waits for the payload");
    }

    // REQ: CLD-901 (§14.3) — one byte over is refused without reading the payload.
    #[test]
    fn cld_901_vector_length_over_one_mib_is_refused_unread() {
        let mut d = Decoder::new();
        d.push(&[0x00, 0x10, 0x00, 0x01]);
        assert_eq!(
            d.next::<TunnelFrame>(),
            Err(FrameFault::Oversize(1_048_577)),
            "no payload byte was pushed"
        );
    }

    // REQ: CLD-901 (§14.3, §2.4) — a zero length is invalid.
    #[test]
    fn cld_901_vector_zero_length_is_invalid() {
        let mut d = Decoder::new();
        d.push(&[0, 0, 0, 0]);
        assert_eq!(d.next::<TunnelFrame>(), Err(FrameFault::Empty));
    }

    // REQ: CLD-901 (§14.3) — field 1 claiming 5 bytes with none following does not decode.
    #[test]
    fn cld_901_vector_truncated_node_hello_does_not_decode() {
        let mut d = Decoder::new();
        d.push(&[0, 0, 0, 2, 0x0a, 0x05]);
        assert_eq!(d.next::<TunnelFrame>(), Err(FrameFault::Undecodable));
    }

    // REQ: CLD-901 (§14.3) — wrong-direction frames decode (the receiver then rejects them by
    // direction) and have the bytes the spec gives.
    #[test]
    fn cld_901_vector_wrong_direction_frames_decode_with_their_direction() {
        let mut d = Decoder::new();
        d.push(&[0, 0, 0, 2, 0x22, 0x00, 0, 0, 0, 2, 0x1a, 0x00]);
        let a: TunnelFrame = d.next().unwrap().unwrap();
        assert!(matches!(a.body, Some(Body::HeartbeatAck(_))));
        let b: TunnelFrame = d.next().unwrap().unwrap();
        assert!(matches!(b.body, Some(Body::Heartbeat(_))));
        assert_eq!(d.next::<TunnelFrame>(), Ok(None));
    }

    // REQ: CLD-901 — a frame arriving in many small pieces decodes once complete.
    #[test]
    fn cld_901_frames_split_across_pushes_decode() {
        let bytes = encode(&crate::proto::close("shutdown"));
        let mut d = Decoder::new();
        for b in &bytes[..bytes.len() - 1] {
            d.push(&[*b]);
            assert_eq!(d.next::<TunnelFrame>(), Ok(None));
        }
        d.push(&bytes[bytes.len() - 1..]);
        assert!(d.next::<TunnelFrame>().unwrap().is_some());
        assert_eq!(d.buffered(), 0);
    }

    // REQ: CLD-901 (§2.4) — a frame of a type from a newer peer decodes with no body: ignored and
    // counted by the caller, never an error.
    #[test]
    fn cld_901_unknown_frame_type_decodes_as_unset() {
        // field 40, length-delimited, 1 byte.
        let mut d = Decoder::new();
        d.push(&[0, 0, 0, 3, 0xc2, 0x02, 0x00]);
        let f: TunnelFrame = d.next().unwrap().unwrap();
        assert!(f.body.is_none());
    }

    // REQ: CLD-901 (§2.4, §12.1) — random and mutated bytes fed in random chunks never panic, and the
    // decoder never holds more than one frame plus the chunk just pushed.
    #[test]
    fn cld_901_decoder_fuzz_is_bounded_and_never_panics() {
        use crate::proto::{BlobOffer, Close, Heartbeat, frame};
        let mut x: u64 = 0xdead_beef_0bad_f00d;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seeds = [
            encode(&frame(Body::Heartbeat(Heartbeat {
                seq: 3,
                role: "primary".into(),
                ..Heartbeat::default()
            }))),
            encode(&frame(Body::Close(Close {
                reason: "draining".into(),
                retry_after_s: 9,
                ..Close::default()
            }))),
            encode(&frame(Body::BlobOffer(BlobOffer {
                kind: "k".into(),
                sha256: vec![1; 32],
                size: 5,
            }))),
        ];
        for round in 0..3000usize {
            let mut stream: Vec<u8> = Vec::new();
            for _ in 0..(next() % 5) {
                let mut f = seeds[usize::try_from(next()).unwrap() % seeds.len()].clone();
                for _ in 0..(next() % 3) {
                    let at = usize::try_from(next()).unwrap() % f.len();
                    f[at] = next().to_le_bytes()[0];
                }
                stream.extend_from_slice(&f);
            }
            if round % 7 == 0 {
                stream.extend((0..next() % 64).map(|_| next().to_le_bytes()[0]));
            }
            let mut d = Decoder::new();
            let mut pos = 0;
            while pos < stream.len() {
                let n = (usize::try_from(next()).unwrap() % 40 + 1).min(stream.len() - pos);
                d.push(&stream[pos..pos + n]);
                pos += n;
                loop {
                    match d.next::<TunnelFrame>() {
                        Ok(Some(f)) => {
                            let _ = f.body.as_ref().map(Body::dir);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            pos = stream.len();
                            break;
                        }
                    }
                }
                assert!(d.buffered() <= MAX_FRAME + 4 + 40, "bounded memory");
            }
        }
    }
}
