// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-925 (spec/14 §6.7, Appendix A; ADR-1178) — the blob `roaming_events`: the events of the cloud
//! resolver, sealed to the cluster's events key, so that the broker they pass through cannot read them.
//!
//! This module holds the wire forms, the opening and the checks that the bytes allow. The node does
//! not list the group yet, so no such blob reaches it. Sealing is the cloud's part: here only the
//! tests seal.

use prost::Message;
use prost::bytes::Buf as _;
use prost::encoding::{DecodeContext, WireType, decode_key, skip_field};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305 as SUITE;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke as _, HpkePrivateKey};

use crate::cloud::Owner;
use crate::proto::is_id;

/// The feature group of §6.7, and the domain that starts HPKE's `info`: the same words.
pub const ROAMING_EVENTS_V1: &str = "roaming-events-v1";
pub const EVENTS_DOMAIN: &str = "wrendns-roaming-events-v1";
/// The blob kind, its largest object and the most events in one batch.
pub const EVENTS_KIND: &str = "roaming_events";
pub const MAX_EVENTS_BYTES: usize = 1 << 20;
pub const MAX_EVENTS: usize = 5_000;
/// The layout of [`RoamingEvents`].
pub const EVENTS_FORMAT: u32 = 1;
/// The tag that ChaCha20-Poly1305 adds: no ciphertext is shorter.
const AEAD_TAG: usize = 16;

/// The blob: one sealed batch.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RoamingEvents {
    #[prost(uint32, tag = "1")]
    pub format: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub batch_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub key_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub enc: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub ciphertext: Vec<u8>,
}

/// What is sealed.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RoamingEventsBody {
    #[prost(bytes = "vec", tag = "1")]
    pub resolver_instance: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub batch_seq: u64,
    #[prost(uint64, tag = "3")]
    pub dropped: u64,
    #[prost(message, repeated, tag = "4")]
    pub events: Vec<RoamingEvent>,
    #[prost(uint64, tag = "5")]
    pub answered: u64,
    #[prost(uint64, tag = "6")]
    pub first_ms: u64,
    #[prost(uint64, tag = "7")]
    pub last_ms: u64,
}

/// One query that the cloud resolver answered. The privacy level decides what is filled in.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RoamingEvent {
    #[prost(uint64, tag = "1")]
    pub time_ms: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub key_id: Vec<u8>,
    /// 0 unspecified, 1 `DoT`, 2 `DoH`.
    #[prost(uint32, tag = "3")]
    pub transport: u32,
    #[prost(uint32, tag = "4")]
    pub qtype: u32,
    #[prost(uint32, tag = "5")]
    pub rcode: u32,
    #[prost(string, tag = "6")]
    pub status: String,
    #[prost(string, tag = "7")]
    pub rule_kind: String,
    #[prost(string, tag = "8")]
    pub rule_ref: String,
    #[prost(uint64, tag = "9")]
    pub generation: u64,
    #[prost(uint64, tag = "10")]
    pub epoch: u64,
    #[prost(uint64, tag = "11")]
    pub seq: u64,
    #[prost(uint32, tag = "12")]
    pub duration_us: u32,
    #[prost(string, tag = "13")]
    pub qname: String,
}

/// The private half of an events key. It is wiped when it is dropped.
pub struct EventsSecret {
    pub key_id: [u8; 8],
    private: HpkePrivateKey,
}

impl EventsSecret {
    #[must_use]
    pub fn new(key_id: [u8; 8], x25519_private: [u8; 32]) -> Self {
        Self {
            key_id,
            private: x25519_private.to_vec().into(),
        }
    }
}

impl std::fmt::Debug for EventsSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsSecret")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Why a batch is not taken. The answer to the broker is `blob_invalid` for every one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EventsFault {
    /// The blob itself: too large, not a message, or a field out of its range.
    #[error("the blob is malformed: {0}")]
    Blob(&'static str),
    /// It is sealed to a key that this cluster does not have.
    #[error("sealed to an unknown key")]
    UnknownKey,
    /// It does not open: another key, another cluster, or changed on its way.
    #[error("it does not open")]
    Sealed,
    /// It opened, and what is inside is not a batch.
    #[error("the batch is malformed: {0}")]
    Body(&'static str),
}

/// HPKE's `info` (§6.7): a batch of another cluster does not open.
#[must_use]
pub fn events_info(own: &Owner) -> Vec<u8> {
    let mut out = EVENTS_DOMAIN.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(&own.tenant_id);
    out.extend_from_slice(&own.cluster_id);
    out
}

/// HPKE's associated data: `format` (1) || `batch_id` (16) || `key_id` (8).
#[must_use]
pub fn events_aad(batch_id: &[u8], key_id: &[u8]) -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(batch_id);
    out.extend_from_slice(key_id);
    out
}

/// REQ: CLD-925 — opens a batch for the cluster `own` with that one of `keys` which it names, and checks
/// what is inside. Whether its `batch_id` was seen before is the caller's to know.
///
/// # Errors
/// The step that refuses it ([`EventsFault`]).
pub fn open_events(
    blob: &[u8],
    own: &Owner,
    keys: &[EventsSecret],
) -> Result<(RoamingEvents, RoamingEventsBody), EventsFault> {
    use EventsFault::{Blob, Body, Sealed, UnknownKey};
    if blob.len() > MAX_EVENTS_BYTES {
        return Err(Blob("over 1 MiB"));
    }
    let m = RoamingEvents::decode(blob).map_err(|_| Blob("not a message"))?;
    if m.format != EVENTS_FORMAT {
        return Err(Blob("another format"));
    }
    if !is_id(&m.batch_id, 16) {
        return Err(Blob("batch_id"));
    }
    if m.key_id.len() != 8 {
        return Err(Blob("key_id"));
    }
    if m.enc.len() != 32 {
        return Err(Blob("enc"));
    }
    if m.ciphertext.len() < AEAD_TAG {
        return Err(Blob("ciphertext"));
    }
    let key = keys
        .iter()
        .find(|k| k.key_id[..] == m.key_id[..])
        .ok_or(UnknownKey)?;
    let plain = SUITE
        .open(
            &EncapsulatedSecret(m.enc.clone()),
            &events_info(own),
            &events_aad(&m.batch_id, &m.key_id),
            &m.ciphertext,
            &key.private,
        )
        .map_err(|_| Sealed)?;
    // The broker can seal too (§6.7), and an empty event is two bytes on the wire and some two hundred in
    // memory: the events are counted before any is decoded.
    if count_events(&plain).ok_or(Body("not a message"))? > MAX_EVENTS {
        return Err(Body("over 5,000 events"));
    }
    let body = RoamingEventsBody::decode(plain.as_slice()).map_err(|_| Body("not a message"))?;
    check_body(&body)?;
    Ok((m, body))
}

/// The occurrences of the field `events`, or `None` where the bytes are no message.
fn count_events(mut b: &[u8]) -> Option<usize> {
    let mut n = 0;
    while b.has_remaining() {
        let (tag, wire) = decode_key(&mut b).ok()?;
        n += usize::from(tag == 4 && wire == WireType::LengthDelimited);
        skip_field(wire, tag, &mut b, DecodeContext::default()).ok()?;
    }
    Some(n)
}

/// The ranges of Appendix A. A `status` or `rule_kind` that this build does not know is no fault: it is
/// shown as "unknown".
fn check_body(b: &RoamingEventsBody) -> Result<(), EventsFault> {
    use EventsFault::Body;
    if b.resolver_instance.len() != 8 {
        return Err(Body("resolver_instance"));
    }
    if b.batch_seq == 0 {
        return Err(Body("batch_seq"));
    }
    for e in &b.events {
        if !matches!(e.key_id.len(), 0 | 16) {
            return Err(Body("an event's key_id"));
        }
        if e.transport > 2 {
            return Err(Body("an event's transport"));
        }
        if e.rule_ref.len() > 256 {
            return Err(Body("an event's rule_ref"));
        }
        if e.qname.len() > 255 {
            return Err(Body("an event's qname"));
        }
    }
    Ok(())
}
