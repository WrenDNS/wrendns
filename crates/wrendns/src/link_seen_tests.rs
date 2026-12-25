// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5) - what a node notes of the devices' queries for a linked computer.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;

const PHONE: &str = "dev_11111111111111111111111111111111";
const PC: &str = "dev_22222222222222222222222222222222";
const T: u64 = 1_800_000_000; // the start of a step

fn config(extra: &str) -> Config {
    let toml = format!(
        "[[client]]\nname = \"phone\"\nid = \"{PHONE}\"\nmatch = [\"id:phone\"]\n\
         [[client]]\nname = \"pc\"\nid = \"{PC}\"\nmatch = [\"192.0.2.7\", \"02:00:5e:00:53:01\", \"198.51.100.0/24\"]\nfixed = [\"192.0.2.7\"]\n{extra}"
    );
    let l = wrendns_config::Loader::new().toml_str("t.toml", &toml);
    l.env(Vec::<(String, String)>::new()).load().unwrap().config
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// REQ: API-908 (AC 4) - a client ID in a DoH path makes the address it came from the device's for 15 minutes; one
// in a server name never does, and neither does one that came through the cloud's relay.
#[test]
fn api_908_doh_sightings() {
    let s = LinkSeen::new(&config(""));
    let at = ip("203.0.113.9");
    s.note(T, 1, Some(at), (true, false), |_| None);
    assert!(!s.sighted(PHONE, at, T), "in a server name");
    s.note(T, 1, None, (true, true), |_| None);
    assert!(!s.sighted(PHONE, at, T), "relayed");
    s.note(T, 1, Some(at), (true, true), |_| None);
    assert!(s.sighted(PHONE, at, T + SIGHTING_SECS - 1));
    assert!(!s.sighted(PHONE, at, T + SIGHTING_SECS));
    assert!(!s.sighted(PC, at, T), "another device");
    assert!(!s.sighted(PHONE, ip("203.0.113.8"), T), "another address");
    // Independent of the privacy level, which forgets the times of queries.
    assert!(s.asked_since(PHONE, T));
    s.reconfigure(&config("[telemetry.qlog]\nprivacy_level = 1\n"));
    assert!(s.sighted(PHONE, at, T) && !s.asked_since(PHONE, T));
    s.note(T + 1, 1, Some(at), (true, true), |_| None);
    assert!(!s.asked_since(PHONE, T), "nothing is kept at level 1");
}

// REQ: API-908 (AC 4) - the table is bounded, and room comes back when sightings are over.
#[test]
fn api_908_sightings_are_bounded() {
    let s = LinkSeen::new(&config(""));
    let addr = |i: u32| IpAddr::from((0xCB00_7100 + i).to_be_bytes());
    for i in 0..5000 {
        s.note(T, 1, Some(addr(i)), (true, true), |_| None);
    }
    assert_eq!(s.lock().sightings.len(), MAX_SIGHTINGS);
    assert!(!s.sighted(PHONE, addr(4999), T));
    let later = T + SIGHTING_SECS;
    s.note(later, 1, Some(addr(4999)), (true, true), |_| None);
    assert!(s.sighted(PHONE, addr(4999), later));
    assert_eq!(s.lock().sightings.len(), 1);
}

// REQ: API-908 (AC 3) - only a query that is surely this computer's counts as its use: by its fixed address, its MAC
// or its client ID, not by a network that others share.
#[test]
fn api_908_only_own_queries_count_as_use() {
    let s = LinkSeen::new(&config(""));
    let mac = Some([2, 0, 0x5e, 0, 0x53, 1]);
    s.note(T, 2, Some(ip("198.51.100.4")), (false, false), |_| None);
    assert!(!s.asked_since(PC, T));
    s.note(T + 1, 2, Some(ip("198.51.100.4")), (false, false), |_| mac);
    assert!(s.asked_since(PC, T + 1));
    s.note(T + 2, 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    assert!(s.asked_since(PC, T + 2));
    // The fixed mark goes: the address may be another computer's now, and nothing of before counts.
    let toml = config("");
    let mut unmarked = toml.clone();
    unmarked.client[1].fixed.clear();
    s.reconfigure(&unmarked);
    assert!(!s.asked_since(PC, T));
    s.note(T + 3, 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    assert!(!s.asked_since(PC, T));
}

// REQ: API-908 (AC 3, ADR-1223 point 1) - an address without the mark makes a device's queries doubtful, also when it
// has a MAC: one from that address counts only when the MAC is seen there.
#[test]
fn api_908_an_unmarked_address_is_no_proof() {
    let mut cfg = config("");
    cfg.client[1].match_keys.pop();
    let s = LinkSeen::new(&cfg);
    let mac = Some([2, 0, 0x5e, 0, 0x53, 1]);
    s.note(T, 2, Some(ip("192.0.2.9")), (false, false), |_| None);
    assert!(s.asked_since(PC, T), "every matcher is this computer's");
    cfg.client[1].fixed.clear();
    let s = LinkSeen::new(&cfg);
    s.note(T, 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    assert!(!s.asked_since(PC, T));
    s.note(T, 2, Some(ip("192.0.2.7")), (false, false), |_| mac);
    assert!(s.asked_since(PC, T));
}

// REQ: API-908 (AC 5) - a query counts in its step and the three after it, and the answer changes at the start of a
// step only.
#[test]
fn api_908_recent_query_steps() {
    let s = LinkSeen::new(&config(""));
    let told = |s: &LinkSeen, now| s.tell(PC, s.asked_since(PC, recent_from(now)), now);
    assert!(!told(&s, T + 10));
    s.note(T + 20, 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    for t in [T + 21, T + STEP_SECS - 1] {
        assert!(!told(&s, t), "told no in this step");
    }
    for t in [T + STEP_SECS, T + 4 * STEP_SECS - 1] {
        assert!(told(&s, t), "{}", t - T);
    }
    assert!(!told(&s, T + 4 * STEP_SECS));

    let s = LinkSeen::new(&config(""));
    s.note(T + 20, 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    assert!(told(&s, T + 30), "in the current step");
}

// REQ: API-908 (AC 4) - the mark of a DoH path does not make a client ID another one: a table keyed by IDs finds it
// with the mark and without.
#[test]
fn api_908_the_path_mark_is_no_part_of_the_id() {
    use wrendns_net::ClientId;
    let id = ClientId::new("phone").unwrap();
    let marked = id.from_path();
    assert!(marked.in_path() && !id.in_path());
    assert_eq!((marked, marked.as_str()), (id, "phone"));
    let known: std::collections::HashSet<_> = [id].into();
    assert!(known.contains(&marked));
}
