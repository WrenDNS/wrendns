// SPDX-License-Identifier: AGPL-3.0-or-later

//! The frames of the feature group `entitlement-v1` (spec/14 §6.9 and Appendix A, ADR-1249): the
//! request that names nothing but itself, and the set of the tenant's signed statements with its
//! signed timestamp.
//!
//! REQ: CLD-912 — only the frame is judged here: its length and its fields 1 to 3. The bounds of
//! the two signed objects, their signatures, their tenant and their numbers are passed on as they
//! arrived and are judged for each object alone by the node's store (§6.9 "What the node checks").

use bytes::{Buf, BufMut};
use prost::Message as _;
use prost::encoding::{self, DecodeContext, WireType};

use crate::proto::{Body, Fault, TunnelFrame, is_code, is_id};

/// The feature group of tags 80 and 81 (§3, §6.9).
pub const ENTITLEMENT_V1: &str = "entitlement-v1";
/// The largest encoded `EntitlementSet` frame (Appendix A).
pub const MAX_SET_FRAME: usize = 262_144;
/// The largest `retry_after_s` of a set (Appendix A).
pub const MAX_RETRY_AFTER_S: u32 = 86_400;
/// How many statements of a set the decoder keeps. A set has at most 32 (§6.9); one more says that
/// there were more, and then none is taken.
pub const KEPT_STATEMENTS: usize = 33;
/// The tag of `EntitlementSet` in `TunnelFrame`.
const SET_TAG: u32 = 81;

/// The status of a set that is complete for the tenant (§6.9).
pub const STATUS_OK: &str = "ok";
/// The node asked too often (§6.9).
pub const STATUS_RATE_LIMITED: &str = "rate_limited";
/// The cloud could not read its records (§6.9).
pub const STATUS_STORE_UNAVAILABLE: &str = "store_unavailable";

/// `EntitlementRequest` (tag 80, up).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EntitlementRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
}

/// One signed statement of a set, as it arrived.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EntitlementObject {
    #[prost(bytes = "vec", tag = "1")]
    pub envelope: Vec<u8>,
    #[prost(string, tag = "2")]
    pub key_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

/// The tenant's signed timestamp, as it arrived.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TimestampObject {
    #[prost(bytes = "vec", tag = "1")]
    pub statement: Vec<u8>,
    #[prost(string, tag = "2")]
    pub key_id: String,
    #[prost(bytes = "vec", tag = "3")]
    pub signature: Vec<u8>,
}

/// `EntitlementSet` (tag 81, down).
///
/// The `prost::Message` of this type is written out, so that the decoder keeps no more than
/// [`KEPT_STATEMENTS`] statements, however many a frame has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntitlementSet {
    /// Field 1: the request that it answers; empty in a set that is sent unasked.
    pub request_id: Vec<u8>,
    /// Field 2.
    pub status: String,
    /// Field 3.
    pub retry_after_s: u32,
    /// Field 4, repeated.
    pub statements: Vec<EntitlementObject>,
    /// Field 5.
    pub timestamp: Option<TimestampObject>,
}

// REQ: CLD-912 (CLU-004) — decoding a set takes a bounded amount of memory.
impl prost::Message for EntitlementSet {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if !self.request_id.is_empty() {
            encoding::bytes::encode(1, &self.request_id, buf);
        }
        if !self.status.is_empty() {
            encoding::string::encode(2, &self.status, buf);
        }
        if self.retry_after_s != 0 {
            encoding::uint32::encode(3, &self.retry_after_s, buf);
        }
        for s in &self.statements {
            encoding::message::encode(4, s, buf);
        }
        if let Some(t) = &self.timestamp {
            encoding::message::encode(5, t, buf);
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        match tag {
            1 => encoding::bytes::merge(wire_type, &mut self.request_id, buf, ctx),
            2 => encoding::string::merge(wire_type, &mut self.status, buf, ctx),
            3 => encoding::uint32::merge(wire_type, &mut self.retry_after_s, buf, ctx),
            4 => {
                // One past the bound is read, so that a set that does not decode still says so,
                // and dropped.
                let mut s = EntitlementObject::default();
                encoding::message::merge(wire_type, &mut s, buf, ctx)?;
                if self.statements.len() < KEPT_STATEMENTS {
                    self.statements.push(s);
                }
                Ok(())
            }
            5 => encoding::message::merge(
                wire_type,
                self.timestamp.get_or_insert_with(TimestampObject::default),
                buf,
                ctx,
            ),
            _ => encoding::skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        let mut n = encoding::message::encoded_len_repeated(4, &self.statements);
        if !self.request_id.is_empty() {
            n += encoding::bytes::encoded_len(1, &self.request_id);
        }
        if !self.status.is_empty() {
            n += encoding::string::encoded_len(2, &self.status);
        }
        if self.retry_after_s != 0 {
            n += encoding::uint32::encoded_len(3, &self.retry_after_s);
        }
        if let Some(t) = &self.timestamp {
            n += encoding::message::encoded_len(5, t);
        }
        n
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// What the first field key of a frame's payload says, read without a decode of the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lead {
    /// Field 81: the frame is an `EntitlementSet`.
    Set,
    /// Another frame type that this build knows.
    Other,
    /// No key can be read, or it is of no known type: what the frame was cannot be told.
    Unknown,
}

/// REQ: CLD-912 (§6.9) — reads the first field key of a payload.
pub(crate) fn lead(payload: &[u8]) -> Lead {
    let mut rest = payload;
    let Ok((tag, _)) = encoding::decode_key(&mut rest) else {
        return Lead::Unknown;
    };
    if tag == SET_TAG {
        return Lead::Set;
    }
    // Every frame type is a message: an empty one of this tag decodes to a body when it is known.
    let mut probe = Vec::with_capacity(8);
    encoding::encode_key(tag, WireType::LengthDelimited, &mut probe);
    probe.push(0);
    if TunnelFrame::decode(probe.as_slice()).is_ok_and(|f| f.body.is_some()) {
        Lead::Other
    } else {
        Lead::Unknown
    }
}

impl EntitlementSet {
    /// Drops what Appendix A says is ignored with this status: the objects beside any status but
    /// `ok`, and `retry_after_s` beside any status but `rate_limited` and `store_unavailable`.
    pub(crate) fn drop_ignored(&mut self) {
        if self.status != STATUS_OK {
            self.statements.clear();
            self.timestamp = None;
        }
        if self.status != STATUS_RATE_LIMITED && self.status != STATUS_STORE_UNAVAILABLE {
            self.retry_after_s = 0;
        }
    }
}

/// The fields of this group's frames that are fixed in Appendix A; every other frame passes.
///
/// # Errors
/// `Close{protocol_error}` for a field outside its bounds.
pub fn check_entitlement_frame(b: &Body) -> Result<(), Fault> {
    let (ok, what) = match b {
        Body::EntitlementRequest(m) => {
            (is_id(&m.request_id, 16), "request_id of EntitlementRequest")
        }
        Body::EntitlementSet(m) => {
            if !m.request_id.is_empty() && !is_id(&m.request_id, 16) {
                (false, "request_id of EntitlementSet")
            } else if !is_code(&m.status) {
                (false, "status of EntitlementSet")
            } else {
                (
                    m.retry_after_s <= MAX_RETRY_AFTER_S,
                    "retry_after_s of EntitlementSet",
                )
            }
        }
        _ => return Ok(()),
    };
    if ok {
        Ok(())
    } else {
        Err(Fault::Protocol(what))
    }
}

/// The length of the encoded frame, which only an `EntitlementSet` bounds below the tunnel's own.
///
/// # Errors
/// `Close{protocol_error}` for a set over [`MAX_SET_FRAME`].
pub fn check_frame_len(b: &Body, len: usize) -> Result<(), Fault> {
    match b {
        Body::EntitlementSet(_) if len > MAX_SET_FRAME => {
            Err(Fault::Protocol("EntitlementSet over 256 KiB"))
        }
        _ => Ok(()),
    }
}
