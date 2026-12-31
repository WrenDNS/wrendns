// SPDX-License-Identifier: AGPL-3.0-or-later

//! The frames of the feature group `entitlement-v1` (spec/14 §6.9 and Appendix A, ADR-1249): the
//! request that names nothing but itself, and the set of the tenant's signed statements with its
//! signed timestamp.
//!
//! REQ: CLD-912 — only the frame is judged here: its length and its fields 1 to 3. The bounds of
//! the two signed objects, their signatures, their tenant and their numbers are passed on as they
//! arrived and are judged for each object alone by the node's store (§6.9 "What the node checks").

use crate::proto::{Body, Fault, is_code, is_id};

/// The feature group of tags 80 and 81 (§3, §6.9).
pub const ENTITLEMENT_V1: &str = "entitlement-v1";
/// The largest encoded `EntitlementSet` frame (Appendix A).
pub const MAX_SET_FRAME: usize = 262_144;
/// The largest `retry_after_s` of a set (Appendix A).
pub const MAX_RETRY_AFTER_S: u32 = 86_400;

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
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EntitlementSet {
    /// The request that it answers; empty in a set that is sent unasked.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub status: String,
    #[prost(uint32, tag = "3")]
    pub retry_after_s: u32,
    #[prost(message, repeated, tag = "4")]
    pub statements: Vec<EntitlementObject>,
    #[prost(message, optional, tag = "5")]
    pub timestamp: Option<TimestampObject>,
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
