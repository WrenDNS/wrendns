// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-925 (spec/14 §6.7; ADR-1178) — opening a sealed batch: what the vectors do not hold because the
//! file would be large, and the keys of a cluster that changed its own.

use prost::Message as _;

use crate::roaming::{
    EventsFault, EventsSecret, MAX_EVENTS, MAX_EVENTS_BYTES, RoamingEvent, RoamingEvents,
    RoamingEventsBody, events_aad, events_info, open_events,
};
use crate::vector_files::cloud::owner;
use crate::vector_files::roaming_tests::{seal, secret};

const BATCH: [u8; 16] = [7; 16];

fn body(events: usize) -> RoamingEventsBody {
    RoamingEventsBody {
        resolver_instance: vec![1; 8],
        batch_seq: 1,
        events: vec![RoamingEvent::default(); events],
        ..RoamingEventsBody::default()
    }
}

fn blob(plain: &[u8]) -> Vec<u8> {
    let key_id = secret().key_id;
    let parts = seal(&events_info(&owner()), &events_aad(&BATCH, &key_id), plain);
    RoamingEvents {
        format: 1,
        batch_id: BATCH.to_vec(),
        key_id: key_id.to_vec(),
        enc: parts.enc,
        ciphertext: parts.ciphertext,
    }
    .encode_to_vec()
}

fn open(b: &[u8]) -> Result<RoamingEventsBody, EventsFault> {
    open_events(b, &owner(), &[secret()]).map(|(_, b)| b)
}

#[test]
fn cld_925_a_batch_has_at_most_5000_events_and_a_blob_1_mib() {
    let full = body(MAX_EVENTS);
    assert_eq!(open(&blob(&full.encode_to_vec())), Ok(full));
    // Two bytes each on the wire: far below the cap in bytes, refused by the count.
    let over = blob(&body(MAX_EVENTS + 1).encode_to_vec());
    assert!(over.len() < MAX_EVENTS_BYTES / 50);
    assert_eq!(open(&over), Err(EventsFault::Body("over 5,000 events")));

    // An unknown field fills the blob to its cap, and one byte over it.
    let filled = |n: usize| {
        let mut plain = body(1).encode_to_vec();
        prost::encoding::bytes::encode(99, &vec![0u8; n], &mut plain);
        blob(&plain)
    };
    let spare = MAX_EVENTS_BYTES - filled(MAX_EVENTS_BYTES / 2).len();
    let at = filled(MAX_EVENTS_BYTES / 2 + spare);
    assert_eq!(at.len(), MAX_EVENTS_BYTES);
    assert_eq!(open(&at), Ok(body(1)));
    assert_eq!(
        open(&filled(MAX_EVENTS_BYTES / 2 + spare + 1)),
        Err(EventsFault::Blob("over 1 MiB"))
    );
}

// The key before the present one still opens, and a batch is opened with the key that it names.
#[test]
fn cld_925_the_batch_names_its_key() {
    let b = blob(&body(1).encode_to_vec());
    let newer = || EventsSecret::new([9; 8], [0x53; 32]);
    let own = owner();
    assert!(open_events(&b, &own, &[newer(), secret()]).is_ok());
    assert_eq!(
        open_events(&b, &own, &[newer()]).err(),
        Some(EventsFault::UnknownKey)
    );
    // Another private key under the same ID.
    let wrong = EventsSecret::new(secret().key_id, [0x53; 32]);
    assert_eq!(
        open_events(&b, &own, &[wrong]).err(),
        Some(EventsFault::Sealed)
    );
    assert!(
        !format!("{:?}", secret()).contains("81"),
        "0x51 is not shown"
    );
}
