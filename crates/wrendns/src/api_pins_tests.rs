// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5 AC 9, ADR-1224) - the keys of the API's certificate over renewals and changes.
#![allow(clippy::unwrap_used)] // test assertions

use super::*;
use crate::api_tls::setup;

const T: u64 = 1_800_000_000;

struct Node {
    _dir: tempfile::TempDir,
    cfg: Config,
    count: Count,
    up: u64,
}

/// A node that serves its API with a certificate it made.
fn node() -> Node {
    let dir = tempfile::tempdir().unwrap();
    let toml = format!(
        "[node]\ndata_dir = \"{}\"\n[api]\nlisten = \"127.0.0.1:0\"\ntls = {{ self_signed = true }}\n",
        dir.path().display()
    );
    let l = wrendns_config::Loader::new().toml_str("t.toml", &toml);
    let cfg = l.env(Vec::<(String, String)>::new()).load().unwrap().config;
    let n = Node {
        _dir: dir,
        cfg,
        count: Count::default(),
        up: 0,
    };
    n.start();
    n
}

impl Node {
    fn start(&self) -> crate::api_tls::ApiTlsSetup {
        setup(&self.cfg, self.cfg.api.tls.as_ref().unwrap()).unwrap()
    }
    fn files(&self) -> (PathBuf, PathBuf) {
        self_signed_paths(Path::new(self.cfg.node.data_dir.as_str()))
    }
    fn served(&self) -> String {
        served_pin(&self.cfg).unwrap()
    }
    /// The administrator's own certificate, with a key of its own: its pin.
    fn install_own(&mut self) -> String {
        let pair = rcgen::KeyPair::generate().unwrap();
        let (c, k) = (
            dir(&self.cfg).join("own.pem"),
            dir(&self.cfg).join("own-key.pem"),
        );
        fs::write(
            &c,
            crate::api_tls::certificate_for(&pair, self.cfg.api.listen).unwrap(),
        )
        .unwrap();
        fs::write(&k, pair.serialize_pem()).unwrap();
        let path = |p: PathBuf| Some(wrendns_config::SafeString::new(p.to_str().unwrap()).unwrap());
        self.cfg.api.tls = Some(wrendns_config::ApiTls {
            cert: path(c),
            key: path(k),
            ..wrendns_config::ApiTls::default()
        });
        pin_of_pair(&pair)
    }
    /// One look, `after` seconds after the last one, with the wall clock at `now`.
    fn look(&mut self, published: Option<&[String]>, now: u64, after: u64) -> io::Result<bool> {
        self.up += after;
        pass(&self.cfg, published, now, &mut self.count, self.up)
    }
    /// The node runs for `secs`, with a look every 5 minutes; whether a key was changed.
    fn runs(&mut self, published: Option<&[String]>, now: u64, secs: u64) -> bool {
        assert_eq!(secs % LOOK_MAX, 0);
        (1..=secs / LOOK_MAX).any(|i| self.look(published, now + i * LOOK_MAX, LOOK_MAX).unwrap())
    }
    /// The process starts again: what was only in memory is gone, and its clock is at 0.
    fn restarts(&mut self) {
        (self.count, self.up) = (Count::default(), 0);
        self.start();
    }
    fn served_from(&self, now: u64) -> Option<String> {
        status(&self.cfg, "n".into(), now)
            .unwrap()
            .next?
            .served_from
    }
    fn warned(&self) -> Option<String> {
        status(&self.cfg, "n".into(), T)
            .unwrap()
            .unannounced
            .map(|u| u.pin)
    }
}

// REQ: API-908 (AC 9) - the certificate is made again with the key it had, whether it is missing or does not fit.
#[test]
fn api_908_pins_are_kept_when_the_certificate_is_made_again() {
    let n = node();
    let (cert, key) = n.files();
    let (pin, first) = (n.served(), fs::read(&cert).unwrap());
    fs::remove_file(&cert).unwrap();
    n.start();
    assert_ne!(fs::read(&cert).unwrap(), first, "another certificate");
    assert_eq!(n.served(), pin);
    let other = rcgen::KeyPair::generate().unwrap();
    let misfit = crate::api_tls::certificate_for(&other, n.cfg.api.listen).unwrap();
    fs::write(&cert, misfit).unwrap();
    n.start();
    assert_eq!(n.served(), pin, "the key decides");
    // A key that does not read is not replaced: that would cut every linked computer off without a word.
    fs::write(&key, "no key").unwrap();
    assert!(setup(&n.cfg, n.cfg.api.tls.as_ref().unwrap()).is_err());
    assert_eq!(fs::read(&key).unwrap(), b"no key");
}

// REQ: API-908 (AC 9) - a crash while the first key was written leaves no key, and the next start makes one.
#[test]
fn api_908_pins_a_crash_at_the_first_key_is_made_good() {
    let n = node();
    let (cert, key) = n.files();
    let half = key.with_extension("tmp");
    fs::remove_file(&cert).unwrap();
    fs::remove_file(&key).unwrap();
    fs::write(&half, "-----BEGIN PRIV").unwrap();
    n.start();
    assert!(n.served().starts_with("sha256/") && !half.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "for this user only");
    }
}

const DAY: u64 = 86_400;

// REQ: API-908 (AC 9) - a next pin is told at once and served when linked computers could read it for 30 days, not a
// look sooner, and not by the time it was made.
#[test]
fn api_908_pins_next_key_is_served_after_30_days() {
    let mut n = node();
    let old = n.served();
    let next = make_next(&n.cfg, T).unwrap();
    assert_eq!(told(&n.cfg), [old.clone(), next.clone()]);
    assert_eq!(make_next(&n.cfg, T).unwrap_err().code, Code::Conflict);
    let (without, with) = ([old.clone()], [old.clone(), next.clone()]);
    // Nobody could read it for 31 days: no time has run.
    assert!(!n.runs(Some(&without), T, 31 * DAY));
    assert_eq!(n.served_from(T), None);
    // It was gone from the answers after 20 days: the 30 days begin again.
    assert!(!n.look(Some(&with), T, 0).unwrap());
    assert!(!n.runs(Some(&with), T, 20 * DAY));
    let at = |t: u64| Some(wrendns_api::time::format_us(t * 1_000_000));
    assert_eq!(n.served_from(T), at(T + 10 * DAY), "by what is left");
    assert!(!n.look(Some(&without), T, 60).unwrap());
    assert!(!n.look(Some(&with), T, 60).unwrap());
    assert_eq!(n.served_from(T), at(T + 30 * DAY));
    assert!(!n.runs(Some(&with), T, 30 * DAY - LOOK_MAX));
    assert!(!n.look(Some(&with), T, LOOK_MAX - 1).unwrap());
    assert_eq!(n.served(), old);
    let store = n.start().store;
    assert!(n.look(Some(&with), T, 1).unwrap());
    assert_eq!(
        (n.served(), told(&n.cfg)),
        (next.clone(), vec![next.clone()])
    );
    assert!(
        store.reload_if_changed().unwrap(),
        "the running listener takes it"
    );
    assert!(!next_key(&n.cfg).exists());
    // That change is no warning, and a restart keeps the new key.
    assert!(!n.look(Some(&with), T, 60).unwrap());
    n.start();
    assert_eq!((n.served(), n.warned()), (next, None));
}

// REQ: API-908 (AC 9, ADR-1224 point 3) - the clock of the machine decides nothing: neither a jump of a year forward,
// as when a machine without a battery clock is told the time, nor one back.
#[test]
fn api_908_pins_a_clock_that_is_set_changes_nothing() {
    let mut n = node();
    make_next(&n.cfg, T).unwrap();
    let year = 365 * DAY;
    assert!(!n.look(None, T, 60).unwrap());
    assert!(!n.look(None, T + year, 60).unwrap(), "forward");
    assert!(!n.look(None, T - year, 60).unwrap(), "back");
    assert_eq!(n.count.secs, 120, "what really passed");
    assert!(!n.runs(None, T + year, 30 * DAY - LOOK_MAX));
    assert!(n.look(None, T - year, LOOK_MAX).unwrap(), "and no longer");
}

// REQ: API-908 (AC 9, ADR-1224 point 3) - days on which the node was off or did not look are not days of being readable. A
// restart goes on from what was written down, which is once an hour.
#[test]
fn api_908_pins_a_gap_is_not_counted() {
    let mut n = node();
    make_next(&n.cfg, T).unwrap();
    assert!(!n.look(None, T, 0).unwrap());
    assert!(!n.runs(None, T, 10 * DAY + 2 * LOOK_MAX));
    n.restarts();
    let back = T + 50 * DAY;
    assert!(!n.look(None, back, 60).unwrap());
    assert_eq!(n.count.secs, 10 * DAY, "off for 40 days");
    assert!(!n.look(None, back, 40 * DAY).unwrap());
    assert_eq!(n.count.secs, 10 * DAY + LOOK_MAX, "it did not look");
    // Written once an hour, and not at every look.
    assert_eq!(read(&n.cfg).unwrap().next.unwrap().read_secs, 10 * DAY);
    assert!(!n.runs(None, back, 3_300 - LOOK_MAX));
    assert_eq!(read(&n.cfg).unwrap().next.unwrap().read_secs, 10 * DAY);
    assert!(!n.look(None, back, LOOK_MAX).unwrap());
    assert_eq!(
        read(&n.cfg).unwrap().next.unwrap().read_secs,
        10 * DAY + 3_600
    );
    assert!(!n.runs(None, back, 20 * DAY - 3_600 - LOOK_MAX));
    assert!(n.look(None, back, LOOK_MAX).unwrap());
}

// REQ: API-908 (AC 9) - a crash after the key was put in place: the certificate is made from it, and the change is done.
#[test]
fn api_908_pins_a_crash_between_the_files_loses_nothing() {
    let mut n = node();
    let next = make_next(&n.cfg, T).unwrap();
    n.look(None, T, 60).unwrap();
    fs::copy(next_key(&n.cfg), n.files().1).unwrap();
    n.start();
    assert_eq!(n.served(), next);
    assert!(!n.look(None, T + ANNOUNCE_SECS, 60).unwrap());
    assert_eq!((told(&n.cfg), n.warned()), (vec![next], None));
    assert!(status(&n.cfg, "n".into(), T).unwrap().next.is_none());
}

// REQ: API-908 (AC 9) - a key file that is not the announced one is never served.
#[test]
fn api_908_pins_only_the_announced_key_is_served() {
    let mut n = node();
    let old = n.served();
    make_next(&n.cfg, T).unwrap();
    n.look(None, T, 60).unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    fs::write(next_key(&n.cfg), other.serialize_pem()).unwrap();
    assert!(!n.runs(None, T, ANNOUNCE_SECS - LOOK_MAX));
    assert!(n.look(None, T, LOOK_MAX).is_err());
    assert_eq!(n.served(), old);
    assert_eq!(drop_next(&n.cfg).unwrap().len(), "sha256/".len() + 44);
    assert_eq!(told(&n.cfg), [old]);
}

// REQ: API-908 (AC 9) - an administrator's certificate with a key that was not announced warns, and says nothing to linked
// computers, which check it by its chain. The warning goes when the earlier certificate is back.
#[test]
fn api_908_pins_an_unannounced_key_warns() {
    let mut n = node();
    n.look(None, T, 60).unwrap();
    let own = n.install_own();
    assert_eq!(n.warned(), None);
    n.look(None, T + 60, 60).unwrap();
    assert_eq!((n.warned(), told(&n.cfg)), (Some(own.clone()), Vec::new()));
    // Announcing it now does not take back what happened.
    announce(&n.cfg, std::slice::from_ref(&own), T + 90).unwrap();
    n.look(None, T + 120, 60).unwrap();
    assert_eq!(n.warned(), Some(own));
    dismiss(&n.cfg).unwrap();
    n.look(None, T + 180, 60).unwrap();
    assert_eq!(n.warned(), None, "seen once");
    assert_eq!(dismiss(&n.cfg).unwrap_err().status, 404);

    let mut n = node();
    n.look(None, T, 60).unwrap();
    let before = n.cfg.clone();
    n.install_own();
    n.look(None, T + 60, 60).unwrap();
    assert!(n.warned().is_some());
    n.cfg = before;
    n.look(None, T + 120, 60).unwrap();
    assert_eq!(n.warned(), None, "the earlier certificate is back");
}

// REQ: API-908 (AC 9) - a key announced first: no warning, and linked computers are told it before and after.
#[test]
fn api_908_pins_an_announced_key_is_followed() {
    let mut n = node();
    n.look(None, T, 60).unwrap();
    let old = n.served();
    let own = n.install_own();
    let pem = fs::read_to_string(dir(&n.cfg).join("own.pem")).unwrap();
    let mine = n.cfg.api.tls.replace(wrendns_config::ApiTls {
        self_signed: true,
        ..wrendns_config::ApiTls::default()
    });
    assert_eq!(
        announce(&n.cfg, &[pem], T).unwrap(),
        std::slice::from_ref(&own),
        "by its certificate"
    );
    assert_eq!(told(&n.cfg), [old, own.clone()]);
    n.cfg.api.tls = mine;
    n.look(None, T + ANNOUNCE_SECS, 60).unwrap();
    assert_eq!((n.warned(), told(&n.cfg)), (None, vec![own]));
    assert_eq!(
        make_next(&n.cfg, T).unwrap_err().code,
        Code::Conflict,
        "not this node's to make"
    );
}

// REQ: API-908 (AC 9) - what may be announced: two pins or certificates; one that stays keeps its date.
#[test]
fn api_908_pins_announcements_are_checked() {
    let mut n = node();
    let pin = |b: u8| format!("sha256/{}", STANDARD.encode([b; 32]));
    announce(&n.cfg, &[pin(1)], T).unwrap();
    announce(&n.cfg, &[pin(2), pin(1), pin(1)][..2], T + 9).unwrap();
    let at: Vec<_> = read(&n.cfg)
        .unwrap()
        .announced
        .iter()
        .map(|a| a.at)
        .collect();
    assert_eq!(at, [T + 9, T]);
    for bad in ["", "sha256/AAAA", "md5/x", "-----BEGIN CERTIFICATE-----\nx"] {
        let p = announce(&n.cfg, &[bad.into()], T).unwrap_err();
        assert_eq!((p.status, p.field_of()), (400, Some("keys")), "{bad}");
    }
    assert!(announce(&n.cfg, &[pin(1), pin(2), pin(3)], T).is_err());
    assert_eq!(read(&n.cfg).unwrap().announced.len(), 2, "nothing changed");
    // A file that does not read is no empty one: nothing is made or dropped on its word.
    fs::write(dir(&n.cfg).join("pins.json"), "{").unwrap();
    assert!(make_next(&n.cfg, T).is_err() && n.look(None, T, 60).is_err());
}
