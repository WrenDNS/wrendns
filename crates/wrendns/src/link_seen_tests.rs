// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5) - what a node notes of the devices' queries for a linked computer.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;

/// The microsecond at which second `s` begins.
const fn us(s: u64) -> u64 {
    s * 1_000_000
}

impl LinkSeen {
    /// The devices of `cfg`, with no event of before still to come.
    pub(crate) fn reconfigure(&self, cfg: &Config) {
        self.change(cfg, || 0);
    }
}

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
    s.note(us(T), 1, Some(at), (true, false), |_| None);
    assert!(!s.sighted(PHONE, at, T), "in a server name");
    s.note(us(T), 1, None, (true, true), |_| None);
    assert!(!s.sighted(PHONE, at, T), "relayed");
    s.note(us(T), 1, Some(at), (true, true), |_| None);
    assert!(s.sighted(PHONE, at, T + SIGHTING_SECS - 1));
    assert!(!s.sighted(PHONE, at, T + SIGHTING_SECS));
    assert!(!s.sighted(PC, at, T), "another device");
    assert!(!s.sighted(PHONE, ip("203.0.113.8"), T), "another address");
    // Independent of the privacy level, which forgets the times of queries.
    assert!(s.asked_since(PHONE, T));
    s.reconfigure(&config("[telemetry.qlog]\nprivacy_level = 1\n"));
    assert!(s.sighted(PHONE, at, T) && !s.asked_since(PHONE, T));
    s.note(us(T + 1), 1, Some(at), (true, true), |_| None);
    assert!(!s.asked_since(PHONE, T), "nothing is kept at level 1");
}

// REQ: API-908 (AC 4) - the table is bounded, and room comes back when sightings are over.
#[test]
fn api_908_sightings_are_bounded() {
    let s = LinkSeen::new(&config(""));
    let addr = |i: u32| IpAddr::from((0xCB00_7100 + i).to_be_bytes());
    for i in 0..5000 {
        s.note(us(T), 1, Some(addr(i)), (true, true), |_| None);
    }
    assert_eq!(s.lock().sightings.len(), MAX_SIGHTINGS);
    assert!(!s.sighted(PHONE, addr(4999), T));
    let later = T + SIGHTING_SECS;
    s.note(us(later), 1, Some(addr(4999)), (true, true), |_| None);
    assert!(s.sighted(PHONE, addr(4999), later));
    assert_eq!(s.lock().sightings.len(), 1);
}

// REQ: API-908 (AC 3) - only a query that is surely this computer's counts as its use: by its fixed address, its MAC
// or its client ID, not by a network that others share.
#[test]
fn api_908_only_own_queries_count_as_use() {
    let s = LinkSeen::new(&config(""));
    let mac = Some([2, 0, 0x5e, 0, 0x53, 1]);
    s.note(us(T), 2, Some(ip("198.51.100.4")), (false, false), |_| None);
    assert!(!s.asked_since(PC, T));
    s.note(
        us(T + 1),
        2,
        Some(ip("198.51.100.4")),
        (false, false),
        |_| mac,
    );
    assert!(s.asked_since(PC, T + 1));
    s.note(us(T + 2), 2, Some(ip("192.0.2.7")), (false, false), |_| {
        None
    });
    assert!(s.asked_since(PC, T + 2));
    // The fixed mark goes: the address may be another computer's now, and nothing of before counts.
    let toml = config("");
    let mut unmarked = toml.clone();
    unmarked.client[1].fixed.clear();
    s.reconfigure(&unmarked);
    assert!(!s.asked_since(PC, T));
    s.note(us(T + 3), 2, Some(ip("192.0.2.7")), (false, false), |_| {
        None
    });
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
    s.note(us(T), 2, Some(ip("192.0.2.9")), (false, false), |_| None);
    assert!(s.asked_since(PC, T), "every matcher is this computer's");
    cfg.client[1].fixed.clear();
    let s = LinkSeen::new(&cfg);
    s.note(us(T), 2, Some(ip("192.0.2.7")), (false, false), |_| None);
    assert!(!s.asked_since(PC, T));
    s.note(us(T), 2, Some(ip("192.0.2.7")), (false, false), |_| mac);
    assert!(s.asked_since(PC, T));
}

// REQ: API-908 (review of T42.5) - an event names its device by its place in the configuration it was answered with.
// Two devices swap places: what was asked before the change, and what is read while it is made, counts for
// neither. The same event would count for the other device after it.
#[test]
fn api_908_events_of_the_old_configuration_count_for_nobody() {
    let old = config("");
    let mut new = old.clone();
    new.client.swap(0, 1);
    let at = ip("203.0.113.9");
    let nothing = |s: &LinkSeen, when: &str| {
        for d in [PHONE, PC] {
            assert!(!s.asked_since(d, 0) && !s.sighted(d, at, T), "{when}: {d}");
        }
    };
    // Number 1 is the phone's by the old list and the computer's by the new one.
    let event = |s: &LinkSeen, t| s.note(t, 1, Some(at), (true, true), |_| None);

    let s = LinkSeen::new(&old);
    s.change(&new, || {
        // The policy is the new one here, and the devices are not yet.
        event(&s, us(T) + 5);
        us(T) + 7
    });
    nothing(&s, "read between the two");
    event(&s, us(T) - 3);
    nothing(&s, "asked before, read after");
    event(&s, us(T) + 6);
    nothing(&s, "asked between the two, read after");
    event(&s, us(T) + 7);
    nothing(&s, "asked at the very moment");
    event(&s, us(T) + 8);
    assert!(
        s.asked_since(PC, T) && !s.asked_since(PHONE, 0),
        "asked after"
    );

    // What was seen before the change stays with its device.
    let s = LinkSeen::new(&old);
    event(&s, us(T));
    s.change(&new, || us(T) + 7);
    assert!(s.sighted(PHONE, at, T) && !s.sighted(PC, at, T));
}

// REQ: API-908 (review of T42.5) - the moment of a change is forgotten when the ring is surely empty, so a wall clock that
// steps back does not make the node blind to what is asked.
#[test]
fn api_908_a_change_is_settled_after_a_minute() {
    let s = LinkSeen::new(&config(""));
    s.change(&config(""), || us(T));
    s.note(
        us(T - 3600),
        2,
        Some(ip("192.0.2.7")),
        (false, false),
        |_| None,
    );
    assert!(!s.asked_since(PC, 0));
    let past = Instant::now().checked_sub(SETTLED);
    s.lock().since = past.map(|p| (p, us(T)));
    s.note(
        us(T - 3600),
        2,
        Some(ip("192.0.2.7")),
        (false, false),
        |_| None,
    );
    assert!(s.asked_since(PC, T - 3600));
}

// REQ: API-908 (AC 5) - a query counts in its step and the three after it, and the answer changes at the start of a
// step only.
#[test]
fn api_908_recent_query_steps() {
    let s = LinkSeen::new(&config(""));
    let told = |s: &LinkSeen, now| s.tell(PC, s.asked_since(PC, recent_from(now)), now);
    assert!(!told(&s, T + 10));
    s.note(us(T + 20), 2, Some(ip("192.0.2.7")), (false, false), |_| {
        None
    });
    for t in [T + 21, T + STEP_SECS - 1] {
        assert!(!told(&s, t), "told no in this step");
    }
    for t in [T + STEP_SECS, T + 4 * STEP_SECS - 1] {
        assert!(told(&s, t), "{}", t - T);
    }
    assert!(!told(&s, T + 4 * STEP_SECS));

    let s = LinkSeen::new(&config(""));
    s.note(us(T + 20), 2, Some(ip("192.0.2.7")), (false, false), |_| {
        None
    });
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

// REQ: API-908 (T42.6 AC 1, ADR-1225) - the hash that a blocked row keeps: of the device and of the matcher that recognised
// it. It is the device's for as long as it has that matcher, whatever its place, and nobody else's ever.
#[test]
fn api_908_a_mark_is_of_the_device_and_its_matcher() {
    let of = |cfg: &Config, id: &str| {
        let c = cfg
            .client
            .iter()
            .find(|c| c.id.as_ref().unwrap().as_str() == id);
        Host::of(c.unwrap(), cfg).hashes()
    };
    let cfg = config("");
    let s = LinkSeen::new(&cfg);
    let at = ip("192.0.2.7");
    let mac = Some([2, 0, 0x5e, 0, 0x53, 1]);
    let phone = s.mark(us(T), 1, None, true, |_| None).unwrap();
    let fixed = s.mark(us(T), 2, Some(at), false, |_| None).unwrap();
    let by_mac = s
        .mark(us(T), 2, Some(ip("192.0.2.9")), false, |_| mac)
        .unwrap();
    assert_eq!(of(&cfg, PHONE).first(), Some(&phone));
    assert_eq!(of(&cfg, PC), [fixed, by_mac]);
    assert!(fixed != by_mac && !of(&cfg, PHONE).contains(&fixed));
    // Another computer of the network that the device shares, and a device of no number.
    let other = Some(ip("198.51.100.9"));
    assert_eq!(s.mark(us(T), 2, other, false, |_| None), None);
    assert_eq!(s.mark(us(T), 0, Some(at), false, |_| None), None);

    // The devices changed places: the same marks, by the new numbers.
    let mut turned = cfg.clone();
    turned.client.reverse();
    s.reconfigure(&turned);
    assert_eq!(s.mark(us(T), 1, Some(at), false, |_| None), Some(fixed));
    assert_eq!(of(&turned, PC), of(&cfg, PC));

    // The address is given up, and the MAC stays: only the rows of the MAC are its own.
    let mut less = cfg.clone();
    less.client[1].fixed.clear();
    less.client[1].match_keys.remove(0);
    assert_eq!(of(&less, PC), [by_mac]);
    // Another device that gets the address has no part in the rows of before.
    let mut moved = less.clone();
    moved.client[0].fixed = cfg.client[1].fixed.clone();
    moved.client[0]
        .match_keys
        .push(cfg.client[1].match_keys[0].clone());
    assert!(!of(&moved, PHONE).contains(&fixed));
    // Another client ID is another matcher.
    let mut renamed = cfg.clone();
    renamed.client[0].match_keys[0] = wrendns_config::SafeString::new("id:tablet").unwrap();
    assert!(!of(&renamed, PHONE).contains(&phone));
}

// REQ: API-908 (T42.6 AC 1) - a query of before a change of the devices is marked for nobody: its number may be another's.
#[test]
fn api_908_an_event_of_before_a_change_gets_no_mark() {
    let cfg = config("");
    let s = LinkSeen::new(&cfg);
    let at = Some(ip("192.0.2.7"));
    s.change(&cfg, || us(T));
    assert_eq!(s.mark(us(T), 2, at, false, |_| None), None);
    assert!(s.mark(us(T) + 1, 2, at, false, |_| None).is_some());
}
